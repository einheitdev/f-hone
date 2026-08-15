"""nat_conntrack — the composition 1276 cases never made.

Both corpus roots hold 201 cases naming a NAT action and 117 naming
conntrack, and the intersection is EMPTY. Every NAT case pairs
translation with a stateless `allow`, and every conntrack case runs
without NAT, so the one policy the office deployment actually needs —

    masquerade                                    # inside -> uplink
    allow if conntrack(pkt).state == established  # replies come back
    default drop                                  # nothing else in

— had never been executed by the corpus at all. `l11_04` on the rig
found it broken, and it was broken for a structural reason:
`_emit_program` orders the object `{prelude}{nat_denat}{body}`, so the
conntrack lookup runs BEFORE the de-NAT pass. A reply is looked up
under the tuple it carries on the wire (peer -> MASQUERADE ADDRESS)
while the `allow` rule created its entry under the tuple the outbound
packet had before translation (INSIDE -> peer). Two keys, one
connection, and every reply black-holed by `default drop`.

It composes now because `fwl_snat_egress` ALSO inserts the post-NAT
5-tuple, so the key a real reply arrives carrying is a key that
exists. That insertion is the entire mechanism, and it is one emitter
edit — or one careless merge — away from vanishing: the interpreter
models it in `_track_source_nat`, separately from the `fwl_nat` reply
mapping in `NatState.install_egress_reply`, and the two are easy to
mistake for two versions of one thing.

So these cases exist to fail if it goes. Verified discriminating
before being minted, by neutering `interpreter._track_source_nat` and
watching every reply step turn DROP.

Each case is a `sequence:` over one loaded program — the only shape
that can observe either side effect, since both are map writes a
single packet cannot read back. The reply step asserts BOTH halves at
once: `bpf_action: allow` can only come from the ESTABLISHED rule
(the SYN rule cannot match an ACK), and `output_packet` proves the
de-NAT that the `fwl_nat` mapping performs. One step, both maps.

The families:

  masq_established   masquerade + established, the office policy
  snat_established   the same via a literal `snat to`, which reaches
                     the install through the rule rather than through
                     `fwl_nat_cfg`
  udp_established    UDP, whose checksum path differs and whose
                     conntrack entries carry no flags
  dnat_established   the ingress direction: DNAT in, reply out, where
                     the tracked tuple is the DNAT'd one
  established_needs_the_flow  the negative control — the SAME policy
                     and the SAME reply with no preceding outbound
                     packet, which must DROP. Without it a case set
                     that allowed everything would look identical to
                     one that composes.
"""
from __future__ import annotations
from typing import Iterable, Iterator

from .common import Candidate, slug

_INSIDE = ["10.0.0.7", "10.1.2.3", "192.168.4.20", "172.16.9.1",
           "10.44.0.3", "192.168.100.200"]
_NAT_IP = ["203.0.113.5", "198.51.100.9", "203.0.113.250",
           "11.22.33.44", "200.100.50.25", "198.51.100.255"]
_REMOTE = ["8.8.8.8", "93.184.216.34", "1.1.1.1", "140.82.112.3",
           "151.101.0.1", "208.67.222.222"]
_EPHEMERAL = [51000, 40001, 1024, 65535, 33333, 12345]
_SERVICES = [443, 80, 53, 8080, 22, 5353]

# The policy under test, with the NAT line left open. `allow if ... syn`
# opens the flow; the ESTABLISHED rule is the only thing that can admit
# a reply, and `default drop` is what makes that load-bearing.
_POLICY = (
  "@xdp(lan)\n"
  "{nat}\n"
  "allow if pkt.proto == {proto} and pkt.{proto}.syn\n"
  "allow if conntrack(pkt).state == established\n"
  "default drop\n"
)
# UDP has no SYN to open the flow on, so the outbound packet is
# admitted by a plain protocol match instead.
_POLICY_UDP = (
  "@xdp(lan)\n"
  "{nat}\n"
  "allow if pkt.proto == udp and pkt.src_ip in [{cidr}]\n"
  "allow if conntrack(pkt).state == established\n"
  "default drop\n"
)


def _sequence(name, fw, steps, tags, state="") -> Candidate:
  """Build a multi-packet .pkt from (label, builder, expected) steps.

  `expected` is a dict of output_packet fields, or None for a step
  that asserts only the action — which is what the negative control
  needs, since a dropped packet has no output.
  """
  body = [
    f'name: "{name}"\n',
    "source_fw: |\n",
    *(f"  {ln}\n" for ln in fw.splitlines()),
    state,
    "sequence:\n",
  ]
  for label, builder, action, output in steps:
    body.append(f"  - name: {label}\n")
    body.append(f"    builder: {builder}\n")
    body.append(f"    expected:\n      bpf_action: {action}\n")
    if output:
      body.append("      output_packet:\n")
      for key, value in output.items():
        body.append(f"        {key}: {value}\n")
  return Candidate(
    name=slug(name), fw_source=fw, pkt_yaml="".join(body),
    # Per-step expectations; there is no single case-level action.
    expected_action=None,
    rationale=name, tags=tags,
  )


def _masq_established() -> Iterator[Candidate]:
  """The office policy, verbatim: masquerade then `allow if established`.

  The masquerade is scoped to the inside CIDR deliberately. An
  unscoped `masquerade` also matches the REPLY and translates its
  source a second time, which is correct for that program and destroys
  the property under test — the reply would never arrive bearing the
  remote's address.
  """
  i = 0
  for inside in _INSIDE:
    for nip in _NAT_IP:
      remote = _REMOTE[i % len(_REMOTE)]
      sport = _EPHEMERAL[i % len(_EPHEMERAL)]
      service = _SERVICES[(i + 2) % len(_SERVICES)]
      cidr = _cidr_for(inside)
      i += 1
      fw = _POLICY.format(
        nat=f"masquerade if pkt.src_ip in [{cidr}]", proto="tcp"
      )
      out = (f'tcp(src_ip="{inside}", dst_ip="{remote}", '
             f'src_port={sport}, dst_port={service}, syn=true)')
      back = (f'tcp(src_ip="{remote}", dst_ip="{nip}", '
              f'src_port={service}, dst_port={sport}, ack=true)')
      yield _sequence(
        f"masq established {inside} via {nip} to {remote} {service}",
        fw,
        [
          ("outbound SYN — translated, and the POST-NAT tuple tracked",
           out, "allow",
           {"src_ip": f'"{nip}"', "dst_ip": f'"{remote}"',
            "src_port": sport}),
          ("reply as the wire delivers it — reads ESTABLISHED under "
           "the post-NAT key, and is delivered de-NAT'd",
           back, "allow",
           {"src_ip": f'"{remote}"', "dst_ip": f'"{inside}"',
            "dst_port": sport}),
        ],
        ["nat", "conntrack", "composition", "masquerade"],
        state=f'state:\n  nat:\n    masq_ip: "{nip}"\n',
      )


def _snat_established() -> Iterator[Candidate]:
  """The same composition with the address from the rule, not the map.

  `snat to <literal>` reaches `fwl_snat_egress` without consulting
  `fwl_nat_cfg`, so it exercises the tracking insertion through a
  different path into the same helper.
  """
  i = 0
  for inside in _INSIDE:
    for nip in _NAT_IP:
      remote = _REMOTE[(i + 1) % len(_REMOTE)]
      sport = _EPHEMERAL[(i + 3) % len(_EPHEMERAL)]
      service = _SERVICES[i % len(_SERVICES)]
      cidr = _cidr_for(inside)
      i += 1
      fw = _POLICY.format(
        nat=f"snat to {nip} if pkt.src_ip in [{cidr}]", proto="tcp"
      )
      out = (f'tcp(src_ip="{inside}", dst_ip="{remote}", '
             f'src_port={sport}, dst_port={service}, syn=true)')
      back = (f'tcp(src_ip="{remote}", dst_ip="{nip}", '
              f'src_port={service}, dst_port={sport}, ack=true)')
      yield _sequence(
        f"snat established {inside} via {nip} to {remote} {service}",
        fw,
        [
          ("outbound SYN — translated, and the POST-NAT tuple tracked",
           out, "allow",
           {"src_ip": f'"{nip}"', "dst_ip": f'"{remote}"',
            "src_port": sport}),
          ("reply — ESTABLISHED under the post-NAT key, de-NAT'd home",
           back, "allow",
           {"src_ip": f'"{remote}"', "dst_ip": f'"{inside}"',
            "dst_port": sport}),
        ],
        ["nat", "conntrack", "composition", "snat"],
      )


def _udp_established() -> Iterator[Candidate]:
  """UDP: a different checksum path, and no flags on the entry.

  A UDP conntrack entry is opened by the first packet of the flow
  rather than by a SYN, so the opening rule is a protocol match. The
  reply still has only the ESTABLISHED rule to admit it, because that
  rule matches the inside source and the reply's source is the remote.
  """
  i = 0
  for inside in _INSIDE:
    for nip in _NAT_IP:
      remote = _REMOTE[(i + 2) % len(_REMOTE)]
      sport = _EPHEMERAL[(i + 1) % len(_EPHEMERAL)]
      service = _SERVICES[(i + 3) % len(_SERVICES)]
      cidr = _cidr_for(inside)
      i += 1
      fw = _POLICY_UDP.format(
        nat=f"masquerade if pkt.src_ip in [{cidr}]", cidr=cidr
      )
      out = (f'udp(src_ip="{inside}", dst_ip="{remote}", '
             f'src_port={sport}, dst_port={service})')
      back = (f'udp(src_ip="{remote}", dst_ip="{nip}", '
              f'src_port={service}, dst_port={sport})')
      yield _sequence(
        f"udp masq established {inside} via {nip} to {remote} {service}",
        fw,
        [
          ("outbound — translated, and the POST-NAT tuple tracked",
           out, "allow",
           {"src_ip": f'"{nip}"', "dst_ip": f'"{remote}"',
            "src_port": sport}),
          ("reply — ESTABLISHED under the post-NAT key, de-NAT'd home",
           back, "allow",
           {"src_ip": f'"{remote}"', "dst_ip": f'"{inside}"',
            "dst_port": sport}),
        ],
        ["nat", "conntrack", "composition", "udp"],
        state=f'state:\n  nat:\n    masq_ip: "{nip}"\n',
      )


def _dnat_established() -> Iterator[Candidate]:
  """The ingress direction: DNAT in, then the backend's reply out.

  The mirror image of the egress families. The inbound packet is
  translated to the backend and tracked; the backend's reply must read
  ESTABLISHED and leave with its source rewritten back to the public
  endpoint the client believes it is talking to.
  """
  i = 0
  for inside in _INSIDE:
    for public in _NAT_IP:
      remote = _REMOTE[(i + 3) % len(_REMOTE)]
      sport = _EPHEMERAL[(i + 4) % len(_EPHEMERAL)]
      backend = _SERVICES[(i + 1) % len(_SERVICES)]
      i += 1
      if backend == 80:
        continue  # the rule keys on dst_port 80; keep them distinct
      fw = (
        "@xdp(lan)\n"
        f"dnat to {inside}:{backend} if pkt.proto == tcp "
        "and pkt.dst_port == 80\n"
        "allow if pkt.proto == tcp and pkt.tcp.syn\n"
        "allow if conntrack(pkt).state == established\n"
        "default drop\n"
      )
      inbound = (f'tcp(src_ip="{remote}", dst_ip="{public}", '
                 f'src_port={sport}, dst_port=80, syn=true)')
      back = (f'tcp(src_ip="{inside}", dst_ip="{remote}", '
              f'src_port={backend}, dst_port={sport}, ack=true)')
      yield _sequence(
        f"dnat established {public} 80 to {inside} {backend} sp{sport}",
        fw,
        [
          ("inbound SYN — DNAT'd to the backend and tracked",
           inbound, "allow",
           {"src_ip": f'"{remote}"', "dst_ip": f'"{inside}"',
            "dst_port": backend}),
          ("backend reply — ESTABLISHED, source restored to public",
           back, "allow",
           {"src_ip": f'"{public}"', "dst_ip": f'"{remote}"',
            "src_port": 80}),
        ],
        # These were tagged `open_finding` and declared KNOWN_RED
        # until 2026-08-15: they assert what a correct firewall does
        # and FAILED on both oracles, because `fwl_dnat_ingress`
        # tracked nothing. f master's NAT hardening added the
        # post-translation conntrack insert the finding asked for and
        # all five now pass with the BPF oracle running as root, so
        # the tag and the declarations are gone and these are an
        # ordinary regression test for the fix —
        # `test_nat_conntrack_dnat_reply_is_admitted` pins it.
        ["nat", "conntrack", "composition", "dnat", "dnat_return"],
      )


def _established_needs_the_flow() -> Iterator[Candidate]:
  """Negative control: the same reply with no outbound packet first.

  Without this the family proves nothing. A policy that allowed every
  packet would satisfy every case above, and so would an ESTABLISHED
  rule that matched unconditionally. Here the reply arrives cold — no
  preceding outbound packet, so no tracked tuple under either key —
  and `default drop` must take it.

  It is the same shape as the positive case in every other respect, so
  a change that makes the positive pass for the wrong reason makes this
  one fail.
  """
  i = 0
  for inside in _INSIDE:
    for nip in _NAT_IP:
      remote = _REMOTE[i % len(_REMOTE)]
      sport = _EPHEMERAL[i % len(_EPHEMERAL)]
      service = _SERVICES[(i + 2) % len(_SERVICES)]
      cidr = _cidr_for(inside)
      i += 1
      fw = _POLICY.format(
        nat=f"masquerade if pkt.src_ip in [{cidr}]", proto="tcp"
      )
      back = (f'tcp(src_ip="{remote}", dst_ip="{nip}", '
              f'src_port={service}, dst_port={sport}, ack=true)')
      yield _sequence(
        f"cold reply drops {inside} via {nip} from {remote} {service}",
        fw,
        [
          ("a reply with no flow behind it — nothing tracked it, so "
           "ESTABLISHED cannot match and default drop takes it",
           back, "drop", None),
        ],
        ["nat", "conntrack", "composition", "control"],
        state=f'state:\n  nat:\n    masq_ip: "{nip}"\n',
      )


def _cidr_for(addr: str) -> str:
  """The RFC1918 block `addr` belongs to.

  The NAT rule is scoped by source so it cannot also match the reply.
  Deriving the block from the address rather than hardcoding 10.0.0.0/8
  keeps the 192.168/16 and 172.16/12 inside hosts in scope — a rule
  that silently failed to match them would make the outbound step a
  plain `allow` and quietly delete the NAT from the test.
  """
  if addr.startswith("10."):
    return "10.0.0.0/8"
  if addr.startswith("192.168."):
    return "192.168.0.0/16"
  return "172.16.0.0/12"


FAMILIES = (
  _masq_established,
  _snat_established,
  _udp_established,
  _dnat_established,
  _established_needs_the_flow,
)


def generate(target=None) -> Iterable[Candidate]:
  """Yield candidates round-robin across every composition family."""
  streams = [family() for family in FAMILIES]
  while streams:
    for stream in list(streams):
      try:
        yield next(stream)
      except StopIteration:
        streams.remove(stream)
