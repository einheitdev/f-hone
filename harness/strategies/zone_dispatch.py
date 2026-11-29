"""zone_dispatch — fuzz v0.4 zones, and only what an oracle can see.

Zones were the last v0.4 surface with no generator, and the corpus
leans harder on "the verifier accepted it" here than anywhere else:
20 redirect cases pass with no behavioral oracle at all.

**Where the ceiling is.** `BPF_PROG_TEST_RUN` executes
`xdp_do_redirect`, finds no devmap entry in a test context, and
returns XDP_ABORTED. fwl reads that as a skip when a redirect was
expected. So:

  redirect expected, program redirected    -> bpf SKIPS (unobserved)
  redirect expected, program passed/dropped -> bpf FAILS (observable)
  no redirect expected, program redirected  -> bpf FAILS (observable)
  redirect to zone A instead of zone B      -> **unobservable**

The last row is the ceiling and no amount of generating changes it:
both a correct and a misdirected redirect raise the same error, and
the interpreter's `redirect_zone` is computed from its own model of
the AST, so it agrees with itself no matter which devmap the emitter
actually wired. Catching a wrong-destination redirect needs the wire
oracle on the f-rig bench. This generator therefore does not pretend
to test it.

What is left is still most of the construct, and all of it observable
through the XDP action:

  dispatch          which `@xdp(zone)` block handles a packet
  zone_compare      `pkt.zone == <name>` in both directions
  redirect_decision whether a redirect fires at all — including the
                    negative half, where an over-eager redirect on a
                    packet that should be dropped IS caught
"""
from __future__ import annotations
from typing import Iterable, Iterator

from .common import Candidate, slug

_ZONES = ["wan", "lan", "dmz", "guest", "mgmt"]
_SRC = ["10.1.0.5", "192.168.2.7", "172.20.1.9", "10.44.0.3"]
_DST = ["1.1.1.1", "9.9.9.9", "93.184.216.34", "8.8.8.8"]
_PORTS = [80, 443, 22, 8080, 53]


def _zone_decls(zones) -> str:
  """`zone <name> = [<name>0]` for each zone, in declaration order."""
  return "".join(f"zone {z} = [{z}0]\n" for z in zones)


def _case(name, fw, ingress, builder, action, tags, zone=None) -> Candidate:
  body = (
    f'name: "{name}"\n'
    f"source_fw: |\n" + "".join(f"  {ln}\n" for ln in fw.splitlines())
    + f"ingress_zone: {ingress}\n"
    f"test_packet:\n  builder: {builder}\n"
    f"expected:\n  compiles: true\n  bpf_action: {action}\n"
  )
  if zone is not None:
    body += f"  redirect_zone: {zone}\n"
  return Candidate(
    name=slug(name), fw_source=fw, pkt_yaml=body,
    expected_action=(action if action in ("allow", "drop") else None),
    rationale=name, tags=tags,
  )


def _dispatch() -> Iterator[Candidate]:
  """Only the block matching the ingress zone may handle the packet.

  Each zone's block has a different terminal action, so the observed
  action says which block ran. A dispatch bug that fell through to the
  first block, or the last, or the wrong one, changes the answer.
  """
  for i, ingress in enumerate(_ZONES[:4]):
    for j, src in enumerate(_SRC):
      zones = _ZONES[:4]
      # The ingress zone drops; every other zone allows. If the wrong
      # block runs, the packet is allowed instead of dropped.
      blocks = "".join(
        f"@xdp({z})\n" + ("drop\n" if z == ingress else "allow\n")
        for z in zones
      )
      port = _PORTS[(i + j) % len(_PORTS)]
      yield _case(
        f"zone dispatch {ingress} drops while others allow sp{port}",
        _zone_decls(zones) + blocks,
        ingress,
        f'tcp(src_ip="{src}", dst_ip="{_DST[j % len(_DST)]}", '
        f"dst_port={port})",
        "drop",
        ["zone", "dispatch"],
      )
      # And the mirror: the ingress block allows, the others drop.
      blocks_inv = "".join(
        f"@xdp({z})\n" + ("allow\n" if z == ingress else "drop\n")
        for z in zones
      )
      yield _case(
        f"zone dispatch {ingress} allows while others drop sp{port}",
        _zone_decls(zones) + blocks_inv,
        ingress,
        f'tcp(src_ip="{src}", dst_ip="{_DST[j % len(_DST)]}", '
        f"dst_port={port})",
        "allow",
        ["zone", "dispatch"],
      )


def _zone_compare() -> Iterator[Candidate]:
  """`pkt.zone == <name>` must be true only for the ingress zone.

  Folded at compile time (v0.4 § 6.4), so a folding bug turns the
  condition into a constant and both directions stop agreeing.
  """
  for i, ingress in enumerate(_ZONES[:4]):
    for j, other in enumerate(_ZONES[:4]):
      if other == ingress:
        continue
      zones = _ZONES[:4]
      port = _PORTS[(i + j) % len(_PORTS)]
      src = _SRC[j % len(_SRC)]
      dst = _DST[i % len(_DST)]
      # Matching comparison: drops.
      fw_true = (
        _zone_decls(zones)
        + f"@xdp({ingress})\ndrop if pkt.zone == {ingress}\nallow\n"
      )
      yield _case(
        f"zone compare {ingress} matches itself sp{port}",
        fw_true, ingress,
        f'tcp(src_ip="{src}", dst_ip="{dst}", dst_port={port})',
        "drop", ["zone", "compare"],
      )
      # Non-matching comparison: falls through to allow.
      fw_false = (
        _zone_decls(zones)
        + f"@xdp({ingress})\ndrop if pkt.zone == {other}\nallow\n"
      )
      yield _case(
        f"zone compare {ingress} does not match {other} sp{port}",
        fw_false, ingress,
        f'tcp(src_ip="{src}", dst_ip="{dst}", dst_port={port})',
        "allow", ["zone", "compare"],
      )


def _redirect_decision() -> Iterator[Candidate]:
  """Whether a redirect fires at all — both directions.

  The negative half is the valuable one. A redirect that should NOT
  have fired shows up as a BPF_PROG_RUN error against an expected
  pass/drop, which the runner reports as a failure — so an over-eager
  redirect IS catchable even though a misdirected one is not.
  """
  for i, ingress in enumerate(_ZONES[:4]):
    for j, target in enumerate(_ZONES[:4]):
      if target == ingress:
        continue
      zones = _ZONES[:4]
      port = _PORTS[(i + j) % len(_PORTS)]
      src = _SRC[i % len(_SRC)]
      dst = _DST[j % len(_DST)]
      fw = (
        _zone_decls(zones)
        + f"@xdp({ingress})\n"
        f"redirect to {target} if pkt.proto == tcp and "
        f"pkt.dst_port == {port}\ndrop\n"
      )
      # Condition matches: redirect. Unobservable on the bpf side
      # (it skips), but the interpreter still checks redirect_zone.
      yield _case(
        f"redirect fires {ingress} to {target} on port {port}",
        fw, ingress,
        f'tcp(src_ip="{src}", dst_ip="{dst}", dst_port={port})',
        "redirect", ["zone", "redirect"], zone=target,
      )
      # Condition does NOT match: must drop, not redirect. This half
      # is fully observable on both oracles.
      other_port = _PORTS[(i + j + 1) % len(_PORTS)]
      if other_port == port:
        continue
      yield _case(
        f"redirect does not fire {ingress} to {target} off port "
        f"{other_port}",
        fw, ingress,
        f'tcp(src_ip="{src}", dst_ip="{dst}", dst_port={other_port})',
        "drop", ["zone", "redirect", "negative"],
      )


FAMILIES = (_dispatch, _zone_compare, _redirect_decision)


def generate(target=None) -> Iterable[Candidate]:
  """Yield candidates round-robin across every family."""
  streams = [family() for family in FAMILIES]
  while streams:
    for stream in list(streams):
      try:
        yield next(stream)
      except StopIteration:
        streams.remove(stream)
