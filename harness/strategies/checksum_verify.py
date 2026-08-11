"""checksum_verify — generate NAT rewrites and assert the result has
valid IP + L4 checksums (Phase 5).

Every candidate is a NAT program plus a packet whose `.pkt` states the
post-rewrite 5-tuple via `expected.output_packet`. The BPF oracle
verifies those fields AND (because output_packet is asserted)
recomputes the IP and TCP/UDP checksums of the rewritten frame, failing
on any invalid checksum. Running this strategy over its full sweep
exercises "zero invalid checksums across N NAT rewrites": a checksum
bug surfaces as a `bpf fail` on the offending case.

The five families cover the paths that touch a checksum, because they
touch it differently:

  snat        source address only, port-preserving
  dnat        destination address AND port — a combined delta
  masquerade  same rewrite, address supplied by map state not the AST
  denat       the reply direction, driven by a pre-seeded mapping
  vlan_snat   the same rewrite behind an 802.1Q tag, where every header
              offset moves by four bytes

Candidates are yielded round-robin across families, so any prefix or
stride of the stream is a balanced sample — which is what makes
`hone corpus-mint` able to freeze a representative slice into a
permanent corpus rather than 32 variations of one case.
"""
from __future__ import annotations
from typing import Iterable, Iterator

from .common import Candidate, slug

# A spread of inside hosts, NAT targets, remote peers, and ports so the
# 16-bit one's-complement arithmetic is exercised across many carry
# patterns (the regime where fold/sign bugs hide).
_INSIDE = ["10.0.0.5", "192.168.1.50", "172.16.0.9", "10.1.2.3",
           "10.255.0.1", "192.168.250.250", "172.31.255.9", "10.0.0.255",
           "192.168.0.1", "172.20.30.40"]
_NAT_IP = ["198.51.100.9", "203.0.113.1", "198.51.100.255", "203.0.113.250",
           "1.2.3.4", "255.1.255.1", "200.100.50.25", "198.51.100.128",
           "203.0.113.99", "11.22.33.44"]
_REMOTE = ["93.184.216.34", "8.8.8.8", "1.1.1.1", "140.82.112.3",
           "151.101.0.1", "208.67.222.222", "9.9.9.9", "104.16.0.1",
           "13.107.21.200", "185.199.108.1"]
_PORTS = [1, 80, 443, 1024, 12345, 40000, 53, 65535, 8080, 5353]
_VLANS = [1, 100, 4094, 42, 2048]


def _case(
  name, fw, builder, output, action="allow", state="", tags=None
) -> Candidate:
  op = "\n".join(f"    {k}: {v}" for k, v in output.items())
  body = (
    f'name: "{name}"\n'
    f"source_fw: |\n" + "".join(f"  {ln}\n" for ln in fw.splitlines())
    + state
    + f"test_packet:\n  builder: {builder}\n"
    f"expected:\n  compiles: true\n  bpf_action: {action}\n"
    f"  output_packet:\n{op}\n"
  )
  return Candidate(
    name=slug(name), fw_source=fw, pkt_yaml=body,
    expected_action=action, rationale=name,
    tags=tags or ["nat", "checksum"],
  )


def _snat() -> Iterator[Candidate]:
  """SNAT TCP + UDP: source rewritten, port-preserving.

  The categorical dimension (proto) is innermost on purpose: the
  slowest-varying loop is the one a prefix of the stream never reaches,
  so putting `tcp`/`udp` outside would make the first N candidates
  entirely TCP — and N is exactly what `hone corpus-mint` freezes.
  """
  i = 0
  for inside in _INSIDE:
    for nip in _NAT_IP:
      for proto in ("tcp", "udp"):
        remote = _REMOTE[i % len(_REMOTE)]
        sport = _PORTS[i % len(_PORTS)]
        dport = _PORTS[(i + 3) % len(_PORTS)]
        i += 1
        syn = ", syn=true" if proto == "tcp" else ""
        b = (f'{proto}(src_ip="{inside}", dst_ip="{remote}", '
             f'src_port={sport}, dst_port={dport}{syn})')
        yield _case(
          f"snat {i} {proto} {inside} to {nip} sp{sport} dp{dport} csum",
          f"@xdp(lan)\nsnat to {nip} if pkt.proto == {proto}\nallow\n",
          b,
          {"src_ip": f'"{nip}"', "dst_ip": f'"{remote}"',
           "src_port": sport},
        )


def _dnat() -> Iterator[Candidate]:
  """DNAT TCP: destination addr+port rewritten in one delta."""
  i = 0
  for remote in _REMOTE:
    for nip in _INSIDE:
      for ndport in _PORTS:
        sport = _PORTS[i % len(_PORTS)]
        i += 1
        ext = _NAT_IP[i % len(_NAT_IP)]
        b = (f'tcp(src_ip="{remote}", dst_ip="{ext}", '
             f'src_port={sport}, dst_port=80, syn=true)')
        yield _case(
          f"dnat {i} tcp {ext} 80 to {nip} {ndport} sp{sport} csum",
          f"@xdp(wan)\ndnat to {nip}:{ndport} if pkt.proto == tcp "
          f"and pkt.dst_port == 80\nallow\n",
          b,
          {"src_ip": f'"{remote}"', "dst_ip": f'"{nip}"',
           "dst_port": ndport},
        )


def _masquerade() -> Iterator[Candidate]:
  """masquerade: the SNAT rewrite with the address coming from map
  state rather than the program text, so a bug in the map path shows up
  even where the literal-SNAT path is clean."""
  i = 0
  for inside in _INSIDE:
    for nip in _NAT_IP:
      for proto in ("tcp", "udp"):
        remote = _REMOTE[i % len(_REMOTE)]
        sport = _PORTS[(i + 1) % len(_PORTS)]
        dport = _PORTS[(i + 5) % len(_PORTS)]
        i += 1
        syn = ", syn=true" if proto == "tcp" else ""
        b = (f'{proto}(src_ip="{inside}", dst_ip="{remote}", '
             f'src_port={sport}, dst_port={dport}{syn})')
        yield _case(
          f"masq {i} {proto} {inside} via {nip} sp{sport} csum",
          f"@xdp(lan)\nmasquerade if pkt.proto == {proto}\nallow\n",
          b,
          {"src_ip": f'"{nip}"', "dst_ip": f'"{remote}"',
           "src_port": sport},
          state=f'state:\n  nat:\n    masq_ip: "{nip}"\n',
          tags=["nat", "checksum", "masquerade"],
        )


def _denat() -> Iterator[Candidate]:
  """The reply direction: a pre-seeded mapping rewrites the
  destination back to the inside host. The de-NAT path has its own
  checksum arithmetic and is reached before any rule evaluates."""
  i = 0
  for inside in _INSIDE:
    for nip in _NAT_IP:
      for remote in _REMOTE:
        sport = _PORTS[i % len(_PORTS)]
        i += 1
        b = (f'tcp(src_ip="{remote}", dst_ip="{nip}", '
             f'src_port=80, dst_port={sport}, ack=true)')
        mapping = (
          f'      - {{ proto: tcp, src_ip: "{remote}", '
          f'dst_ip: "{nip}", src_port: 80, dst_port: {sport}, '
          f'new_ip: "{inside}", new_port: {sport}, nat_type: dnat }}\n'
        )
        yield _case(
          f"denat {i} reply {nip} {sport} to {inside} csum",
          f"@xdp(wan)\nsnat to {nip} if pkt.proto == udp\nallow\n",
          b,
          {"src_ip": f'"{remote}"', "dst_ip": f'"{inside}"',
           "dst_port": sport},
          state=f"state:\n  nat:\n    mappings:\n{mapping}",
          tags=["nat", "checksum", "denat"],
        )


def _vlan_snat() -> Iterator[Candidate]:
  """SNAT behind an 802.1Q tag. Every header offset moves by four
  bytes, so a rewrite that hardcodes the untagged offset corrupts the
  frame — visible only as a bad checksum, and only if something looks."""
  i = 0
  for inside in _INSIDE:
    for nip in _NAT_IP:
      for vid in _VLANS:
        remote = _REMOTE[i % len(_REMOTE)]
        sport = _PORTS[(i + 2) % len(_PORTS)]
        dport = _PORTS[(i + 7) % len(_PORTS)]
        i += 1
        b = (f'tcp(src_ip="{inside}", dst_ip="{remote}", '
             f'src_port={sport}, dst_port={dport}, syn=true, '
             f'vlan_id={vid})')
        yield _case(
          f"vlan {vid} snat {i} {inside} to {nip} sp{sport} csum",
          f"@xdp(lan)\nsnat to {nip} if pkt.proto == tcp\nallow\n",
          b,
          {"src_ip": f'"{nip}"', "dst_ip": f'"{remote}"',
           "src_port": sport},
          tags=["nat", "checksum", "vlan"],
        )


FAMILIES = (_snat, _dnat, _masquerade, _denat, _vlan_snat)


def generate(target=None) -> Iterable[Candidate]:
  """Yield candidates round-robin across every NAT family."""
  streams = [family() for family in FAMILIES]
  while streams:
    for stream in list(streams):
      try:
        yield next(stream)
      except StopIteration:
        streams.remove(stream)
