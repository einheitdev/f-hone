"""nat_edges — the NAT-helper branches 1127 corpus cases never took.

`hone branch-coverage` listed twelve never-taken outcomes inside the
NAT helpers, present in 184 programs each. Three of them are reached by
the `truncation` strategy (short frames, a tagged stub, a non-IPv4
EtherType, IP options). This module covers what is left, and says
plainly which ones cannot be reached at all.

Covered here
------------
  snat_to_self    `old_saddr == new_saddr` true — SNAT whose target is
                  the address the packet already carries. The helper
                  returns BEFORE installing the reply mapping, so this
                  is not merely a no-op rewrite: no return-path state
                  is created either, and that only shows up on the
                  second packet of a sequence.
  udp_zero_csum   `u->check != 0` false — the RFC 768 datagram that
                  declines checksumming. All three rewrite paths
                  (snat egress, dnat ingress, de-NAT) special-case it,
                  and a rewrite that "fixed" the zero would make the
                  datagram invalid on the wire.
  denat_miss      the de-NAT lookup that finds nothing, with mappings
                  present for OTHER flows — so a miss is a miss and
                  not an empty map.
  denat_snat_type an SNAT-type reply mapping seeded directly. Every
                  seeded mapping in both corpora is `nat_type: dnat`;
                  the SNAT arm has only ever been reached by a
                  sequence that installed the mapping at runtime.

Deliberately NOT covered, with the reason
-----------------------------------------
`v->nat_type == FWL_NAT_SNAT` **false** needs a stored mapping whose
type byte is neither 1 nor 2. The `.pkt` schema restricts `nat_type` to
snat|dnat, and the only other writer of `fwl_nat` is the emitted
program itself, which stores one of those two constants. It is
unreachable in the same sense as `(void *)(eth + 1) <= data_end`'s
false arm, and is reported rather than chased. Reaching it would mean
widening the schema to let a case write a corrupt map value — a
different test (does the program survive a corrupted pin?) that should
be written as such, not smuggled in as branch coverage.
"""
from __future__ import annotations
from typing import Iterable, Iterator

from .common import Candidate, slug

_INSIDE = ["10.0.0.5", "192.168.1.50", "172.16.0.9", "10.1.2.3",
           "10.255.0.1"]
_PUBLIC = ["198.51.100.9", "203.0.113.1", "198.51.100.255",
           "203.0.113.250", "11.22.33.44"]
_REMOTE = ["93.184.216.34", "8.8.8.8", "1.1.1.1", "140.82.112.3",
           "208.67.222.222"]
_PORTS = [80, 443, 53, 8080, 12345]


def _case(name, fw, builder, action, output=None, state="", tags=None):
  """Render one single-packet .pkt."""
  body = [
    f'name: "{name}"\n', "source_fw: |\n",
    *(f"  {ln}\n" for ln in fw.splitlines()),
    state,
    f"test_packet:\n  builder: {builder}\n",
    f"expected:\n  compiles: true\n  bpf_action: {action}\n",
  ]
  if output:
    body.append("  output_packet:\n")
    body += [f"    {k}: {v}\n" for k, v in output.items()]
  return Candidate(
    name=slug(name), fw_source=fw, pkt_yaml="".join(body),
    expected_action=action, rationale=name, tags=tags or ["nat"],
  )


def _snat_to_self() -> Iterator[Candidate]:
  """SNAT to the address the packet already has: the early return.

  Asserting `output_packet` equal to the INPUT tuple is the whole
  point — the frame must come out byte-identical, and (because
  output_packet is asserted) its checksums are revalidated, so a
  helper that ran the rewrite anyway and recomputed a delta of zero
  would still have to produce a correct frame.
  """
  for i, addr in enumerate(_INSIDE):
    remote = _REMOTE[i % len(_REMOTE)]
    dport = _PORTS[i % len(_PORTS)]
    sport = _PORTS[(i + 2) % len(_PORTS)]
    fw = (
      f"@xdp(lan)\nsnat to {addr} if pkt.proto == tcp\nallow\n"
    )
    yield _case(
      f"snat to self {addr} sp{sport} dp{dport} early out",
      fw,
      f'tcp(src_ip="{addr}", dst_ip="{remote}", src_port={sport}, '
      f"dst_port={dport}, syn=true)",
      "allow",
      output={"src_ip": f'"{addr}"', "dst_ip": f'"{remote}"',
              "src_port": sport, "dst_port": dport},
      tags=["nat", "snat", "early-out"],
    )


def _udp_zero_csum() -> Iterator[Candidate]:
  """RFC 768 zero-checksum UDP through each rewrite path.

  `u->check != 0` guards every UDP checksum fix-up in the emitter. Its
  false arm means "this datagram declined checksumming, leave it
  alone" — and a rewrite that turned the zero into a computed value
  would be a wire-visible corruption of a legal datagram, because 0
  and 0xFFFF are not interchangeable in the UDP field.
  """
  for i, inside in enumerate(_INSIDE):
    public = _PUBLIC[i % len(_PUBLIC)]
    remote = _REMOTE[i % len(_REMOTE)]
    dport = _PORTS[i % len(_PORTS)]
    yield _case(
      f"snat zero checksum udp {inside} to {public} dp{dport}",
      f"@xdp(lan)\nsnat to {public} if pkt.proto == udp\nallow\n",
      f'udp(src_ip="{inside}", dst_ip="{remote}", src_port=12345, '
      f"dst_port={dport}, udp_csum_zero=true)",
      "allow",
      output={"src_ip": f'"{public}"', "dst_ip": f'"{remote}"',
              "src_port": 12345, "dst_port": dport},
      tags=["nat", "snat", "udp", "zero-checksum"],
    )
    yield _case(
      f"dnat zero checksum udp to {inside} dp{dport}",
      f"@xdp(wan)\ndnat to {inside}:{dport} if pkt.proto == udp\n"
      "allow\n",
      f'udp(src_ip="{remote}", dst_ip="{public}", src_port=40000, '
      f"dst_port=53, udp_csum_zero=true)",
      "allow",
      output={"src_ip": f'"{remote}"', "dst_ip": f'"{inside}"',
              "src_port": 40000, "dst_port": dport},
      tags=["nat", "dnat", "udp", "zero-checksum"],
    )
    # The policy must contain a NAT construct or the emitter never
    # declares `fwl_nat` and never calls the de-NAT helper: the rule
    # here is for a protocol this packet is not, so only the pre-rule
    # de-NAT can touch it.
    yield _case(
      f"denat zero checksum udp reply to {inside} dp{dport}",
      f"@xdp(wan)\nsnat to {public} if pkt.proto == tcp\nallow\n",
      f'udp(src_ip="{remote}", dst_ip="{public}", src_port=53, '
      f"dst_port={dport}, udp_csum_zero=true)",
      "allow",
      state=(
        "state:\n  nat:\n    mappings:\n"
        f'      - {{ proto: udp, src_ip: "{remote}", '
        f'dst_ip: "{public}", src_port: 53, dst_port: {dport}, '
        f'new_ip: "{inside}", new_port: {dport}, nat_type: dnat }}\n'
      ),
      output={"src_ip": f'"{remote}"', "dst_ip": f'"{inside}"',
              "src_port": 53, "dst_port": dport},
      tags=["nat", "denat", "udp", "zero-checksum"],
    )


def _denat_miss() -> Iterator[Candidate]:
  """A packet that reaches the de-NAT lookup and matches nothing.

  Seeded WITH mappings, for other flows. An empty `fwl_nat` would take
  the same branch for the wrong reason: the interesting property is
  that a populated table still declines a packet it has no entry for.
  """
  for i, inside in enumerate(_INSIDE):
    public = _PUBLIC[i % len(_PUBLIC)]
    remote = _REMOTE[i % len(_REMOTE)]
    other = _REMOTE[(i + 1) % len(_REMOTE)]
    dport = _PORTS[i % len(_PORTS)]
    yield _case(
      f"denat miss populated table {remote} to {public} dp{dport}",
      f"@xdp(wan)\nsnat to {public} if pkt.proto == udp\nallow\n",
      f'tcp(src_ip="{remote}", dst_ip="{public}", src_port=80, '
      f"dst_port={dport}, syn=true)",
      "allow",
      state=(
        "state:\n  nat:\n    mappings:\n"
        f'      - {{ proto: tcp, src_ip: "{other}", '
        f'dst_ip: "{public}", src_port: 80, dst_port: {dport}, '
        f'new_ip: "{inside}", new_port: {dport}, nat_type: dnat }}\n'
      ),
      tags=["nat", "denat", "miss"],
    )


def _denat_snat_type() -> Iterator[Candidate]:
  """A seeded SNAT-type reply mapping: the source is restored.

  Every seeded mapping in both corpora is `nat_type: dnat`. The SNAT
  arm has only ever run in a sequence where an earlier packet's
  `dnat` installed the mapping — so the arm is covered but the SEEDED
  form of it is not, and the two exercise different code in the .pkt
  loader and the map encoder.
  """
  for i, inside in enumerate(_INSIDE):
    public = _PUBLIC[i % len(_PUBLIC)]
    remote = _REMOTE[i % len(_REMOTE)]
    dport = _PORTS[i % len(_PORTS)]
    yield _case(
      f"denat snat type reply restores source {public} to {inside}",
      f"@xdp(lan)\ndnat to {inside}:80 if pkt.proto == udp\nallow\n",
      f'tcp(src_ip="{inside}", dst_ip="{remote}", src_port={dport}, '
      "dst_port=80, syn=true)",
      "allow",
      state=(
        "state:\n  nat:\n    mappings:\n"
        f'      - {{ proto: tcp, src_ip: "{inside}", '
        f'dst_ip: "{remote}", src_port: {dport}, dst_port: 80, '
        f'new_ip: "{public}", new_port: {dport}, nat_type: snat }}\n'
      ),
      output={"src_ip": f'"{public}"', "dst_ip": f'"{remote}"',
              "src_port": dport, "dst_port": 80},
      tags=["nat", "denat", "snat-type"],
    )


FAMILIES = (_snat_to_self, _udp_zero_csum, _denat_miss, _denat_snat_type)


def generate(target=None) -> Iterable[Candidate]:
  """Yield candidates round-robin across every family."""
  streams = [family() for family in FAMILIES]
  while streams:
    for stream in list(streams):
      try:
        yield next(stream)
      except StopIteration:
        streams.remove(stream)
