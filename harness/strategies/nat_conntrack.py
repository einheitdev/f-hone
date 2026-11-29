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

The ICMP-error arm (2026-08-14) is the same composition one header
deeper. An ICMP error carries no ports, so its own 5-tuple is
(error-sender, us, 0, 0, icmp) and matches nothing: it reads NEW, and
`default drop` takes it before any NAT is reached. Its flow is named in
the datagram it CARRIES, which for a translated flow is the packet this
NAT put on the wire — so the same conntrack entry and the same reply
mapping identify it, read one header deeper. `l11_05` measured what the
absence cost: admitted 20/20 under a blanket `allow if pkt.proto ==
icmp`, delivered to the masqueraded host 0/20, and path-MTU discovery
structurally broken for every flow behind the NAT.

  icmp_error_related   the office case: a router's frag-needed about a
                     masqueraded flow, delivered to the host that owns
                     it with the embedded header put back
  icmp_error_dnat    the ingress direction, and the ONLY shape in
                     which the ICMP checksum update is load-bearing:
                     the embedded IP checksum absorbs an address
                     change exactly, so an address-only translation
                     leaves the ICMP checksum unmoved and a NAT that
                     never touched it would pass. Here the embedded
                     PORT changes (backend -> published), which the
                     embedded IP checksum does not cover.
  icmp_error_needs_the_flow   negative control: the same error with no
                     flow behind it must DROP
  icmp_query_is_not_related   an ICMP QUERY after the same flow is
                     open must still DROP. RELATED is not "any ICMP",
                     and a classifier that skipped the error-type test
                     would admit every echo from anywhere.
  icmp_error_for_another_flow  the sharpest control: the identical
                     error, one port different in the EMBEDDED header,
                     which must DROP. Passing this and the positive
                     case together is what says the inner tuple is
                     read rather than merely present.
  established_alone_rejects_the_error   the operator consequence,
                     asserted rather than documented: `== established`
                     does NOT admit an error. `in [established,
                     related]` is the idiom, exactly as in nftables.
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


# The office policy with `related` in the state list. Everything else
# is `_POLICY` verbatim, so a case in this arm differs from its
# established-only twin in exactly one token.
_POLICY_RELATED = (
  "@xdp(lan)\n"
  "{nat}\n"
  "allow if pkt.proto == tcp and pkt.tcp.syn\n"
  "allow if conntrack(pkt).state in [established, related]\n"
  "default drop\n"
)
# The router that cannot forward the segment. Deliberately neither the
# inside host nor the remote peer nor the NAT address: an error comes
# from a hop in the middle, whose address appears in no mapping and no
# conntrack entry, so nothing about the OUTER header can identify it.
_ROUTER = "192.0.2.1"


def _icmperr(src, dst, inner_src, inner_dst, inner_sport, inner_dport,
             proto="tcp") -> str:
  """A frag-needed (RFC 1191) carrying one embedded datagram."""
  return (
    f'icmperr(src_ip="{src}", dst_ip="{dst}", type=3, code=4, '
    f'mtu=1400, inner_proto="{proto}", inner_src_ip="{inner_src}", '
    f'inner_dst_ip="{inner_dst}", inner_src_port={inner_sport}, '
    f'inner_dst_port={inner_dport})'
  )


def _masq_icmp_case(inside, nip, remote, sport, service):
  """The (policy, outbound builder, error builder) triple these share.

  Four families differ from each other in one step or one token, so
  the shape they have in common is built once — a control that drifts
  from its positive case stops being a control.
  """
  fw = _POLICY_RELATED.format(
    nat=f"masquerade if pkt.src_ip in [{_cidr_for(inside)}]"
  )
  out = (f'tcp(src_ip="{inside}", dst_ip="{remote}", '
         f'src_port={sport}, dst_port={service}, syn=true)')
  err = _icmperr(_ROUTER, nip, nip, remote, sport, service)
  return fw, out, err


def _icmp_error_related() -> Iterator[Candidate]:
  """A frag-needed about a masqueraded flow, delivered to its owner.

  The outbound step opens the flow and installs the mapping; the error
  arrives addressed to the MASQUERADE address, carrying the packet the
  NAT emitted. Both headers are asserted, because either rewrite alone
  is useless: an error left addressed to the firewall never reaches the
  host, and an error delivered to the host still describing the
  translated connection is discarded by that host's own stack. The
  second failure is the quieter one — it looks like delivery.
  """
  i = 0
  for inside in _INSIDE:
    for nip in _NAT_IP:
      remote = _REMOTE[i % len(_REMOTE)]
      sport = _EPHEMERAL[i % len(_EPHEMERAL)]
      service = _SERVICES[(i + 2) % len(_SERVICES)]
      i += 1
      fw, out, err = _masq_icmp_case(inside, nip, remote, sport, service)
      yield _sequence(
        f"icmp error related {inside} via {nip} from {remote} {service}",
        fw,
        [
          ("outbound SYN — translated, and the POST-NAT tuple tracked",
           out, "allow",
           {"src_ip": f'"{nip}"', "dst_ip": f'"{remote}"',
            "src_port": sport}),
          ("the frag-needed about that flow — RELATED off the embedded "
           "datagram, and translated in BOTH headers",
           err, "allow",
           {"src_ip": f'"{_ROUTER}"', "dst_ip": f'"{inside}"',
            "inner_src_ip": f'"{inside}"',
            "inner_dst_ip": f'"{remote}"',
            "inner_src_port": sport, "inner_dst_port": service}),
        ],
        ["nat", "conntrack", "composition", "icmp_error", "related"],
        state=f'state:\n  nat:\n    masq_ip: "{nip}"\n',
      )


def _icmp_error_dnat() -> Iterator[Candidate]:
  """The ingress direction, where the EMBEDDED PORT is what changes.

  This family exists for an arithmetic reason, not a symmetry one. The
  ICMP checksum covers the embedded IP header, whose own checksum
  absorbs an address change exactly — so translating only the address
  leaves the ICMP checksum correct without touching it, and a NAT that
  never updated it would pass every masquerade case. A port lives
  outside the embedded IP header's checksum, so only a case where the
  port moves can hold that update to account. Here it moves from the
  backend's port back to the published one.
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
        "allow if conntrack(pkt).state in [established, related]\n"
        "default drop\n"
      )
      inbound = (f'tcp(src_ip="{remote}", dst_ip="{public}", '
                 f'src_port={sport}, dst_port=80, syn=true)')
      # The error comes back from inside about the packet as the NAT
      # delivered it: the client's datagram addressed to the backend.
      err = _icmperr(inside, remote, remote, inside, sport, backend)
      yield _sequence(
        f"icmp error dnat {public} 80 to {inside} {backend} sp{sport}",
        fw,
        [
          ("inbound SYN — DNAT'd to the backend and tracked",
           inbound, "allow",
           {"src_ip": f'"{remote}"', "dst_ip": f'"{inside}"',
            "dst_port": backend}),
          ("the error about it, leaving — outer source and BOTH "
           "embedded endpoint fields restored to the published ones",
           err, "allow",
           {"src_ip": f'"{public}"', "dst_ip": f'"{remote}"',
            "inner_src_ip": f'"{remote}"',
            "inner_dst_ip": f'"{public}"',
            "inner_src_port": sport, "inner_dst_port": 80}),
        ],
        ["nat", "conntrack", "composition", "icmp_error", "dnat"],
      )


def _icmp_error_needs_the_flow() -> Iterator[Candidate]:
  """Negative control: the same error with no flow behind it.

  Nothing tracked the embedded tuple, so RELATED cannot match it and
  `default drop` takes it. Without this arm, a classifier that reported
  RELATED for every ICMP error — or for every ICMP packet — would
  satisfy every positive case above.
  """
  i = 0
  for inside in _INSIDE:
    for nip in _NAT_IP:
      remote = _REMOTE[i % len(_REMOTE)]
      sport = _EPHEMERAL[i % len(_EPHEMERAL)]
      service = _SERVICES[(i + 2) % len(_SERVICES)]
      i += 1
      fw, _out, err = _masq_icmp_case(inside, nip, remote, sport, service)
      yield _sequence(
        f"cold icmp error drops {inside} via {nip} from {remote} "
        f"{service}",
        fw,
        [
          ("an error naming a flow nothing ever opened — no entry "
           "under the embedded tuple, so RELATED cannot match either",
           err, "drop", None),
        ],
        ["nat", "conntrack", "composition", "icmp_error", "control"],
        state=f'state:\n  nat:\n    masq_ip: "{nip}"\n',
      )


def _icmp_query_is_not_related() -> Iterator[Candidate]:
  """An ICMP QUERY is not RELATED, however much it looks like an error.

  Two steps, because the obvious one proves less than it seems. A bare
  echo reply is 42 bytes: a classifier that skipped the error-type test
  would still find nothing behind the ICMP header and still read NEW,
  so the case would pass on the defect it was written for.

  The second step is the one that bites. It is a full-length echo
  REQUEST whose payload is a byte-perfect copy of the tracked flow's
  header — which anyone can send, because that header crossed the wire
  in the clear. Reaching past the type field to whatever follows it
  turns `default drop` into "admitted, and translated, on request".
  The type check is what stands between those two, so it is asserted
  against an input built to walk through its absence.
  """
  i = 0
  for inside in _INSIDE:
    for nip in _NAT_IP:
      remote = _REMOTE[i % len(_REMOTE)]
      sport = _EPHEMERAL[i % len(_EPHEMERAL)]
      service = _SERVICES[(i + 2) % len(_SERVICES)]
      i += 1
      fw, out, _err = _masq_icmp_case(inside, nip, remote, sport, service)
      query = f'icmp(src_ip="{remote}", dst_ip="{nip}", type=0, code=0)'
      # `icmperr` with a query type: the same 70-byte frame, one byte
      # different, and that byte is the whole of the decision.
      forged = _icmperr(remote, nip, nip, remote, sport,
                        service).replace("type=3, code=4", "type=8, code=0")
      yield _sequence(
        f"icmp query not related {inside} via {nip} from {remote} "
        f"{service}",
        fw,
        [
          ("outbound SYN — the flow IS open, so a wrong classifier has "
           "something to match against",
           out, "allow",
           {"src_ip": f'"{nip}"', "dst_ip": f'"{remote}"',
            "src_port": sport}),
          ("an echo reply from the same peer — carries no datagram, "
           "names no flow, and default drop takes it",
           query, "drop", None),
        ],
        ["nat", "conntrack", "composition", "icmp_error", "control"],
        state=f'state:\n  nat:\n    masq_ip: "{nip}"\n',
      )
      yield _sequence(
        f"forged icmp query not related {inside} via {nip} from "
        f"{remote} {service}",
        fw,
        [
          ("outbound SYN — the flow is open and its header is now "
           "public knowledge, having crossed the wire",
           out, "allow",
           {"src_ip": f'"{nip}"', "dst_ip": f'"{remote}"',
            "src_port": sport}),
          ("an echo REQUEST carrying a copy of that header as its "
           "payload. Everything an error-reader looks at is there and "
           "correct; only the type says query. It is not RELATED to "
           "anything, and default drop takes it",
           forged, "drop", None),
        ],
        ["nat", "conntrack", "composition", "icmp_error", "control",
         "forged"],
        state=f'state:\n  nat:\n    masq_ip: "{nip}"\n',
      )


def _icmp_error_for_another_flow() -> Iterator[Candidate]:
  """The identical error, one port different in the EMBEDDED header.

  Everything an outer-header reader can see is the same as the positive
  case: same router, same masquerade address, same ICMP type and code,
  same length. Only the embedded source port differs, by one. Passing
  this and `icmp_error_related` together is the assertion that the
  inner tuple is READ — a NAT that translated any error arriving at its
  own address would deliver this one to a host that has no such
  connection.
  """
  i = 0
  for inside in _INSIDE:
    for nip in _NAT_IP:
      remote = _REMOTE[i % len(_REMOTE)]
      sport = _EPHEMERAL[i % len(_EPHEMERAL)]
      service = _SERVICES[(i + 2) % len(_SERVICES)]
      i += 1
      fw, out, _err = _masq_icmp_case(inside, nip, remote, sport, service)
      other = _icmperr(_ROUTER, nip, nip, remote,
                       (sport % 65535) + 1, service)
      yield _sequence(
        f"icmp error other flow {inside} via {nip} from {remote} "
        f"{service}",
        fw,
        [
          ("outbound SYN — one flow open, on one port",
           out, "allow",
           {"src_ip": f'"{nip}"', "dst_ip": f'"{remote}"',
            "src_port": sport}),
          ("an error about a DIFFERENT flow, identical in every byte "
           "an outer-header reader can see — no entry, so drop",
           other, "drop", None),
        ],
        ["nat", "conntrack", "composition", "icmp_error", "control"],
        state=f'state:\n  nat:\n    masq_ip: "{nip}"\n',
      )


def _established_alone_rejects_the_error() -> Iterator[Candidate]:
  """The operator consequence, asserted instead of documented.

  `allow if conntrack(pkt).state == established` does NOT admit an
  ICMP error — it is RELATED, a different state — so every policy
  written before this existed keeps dropping path-MTU errors until its
  author adds `related` to the list. That is the same migration
  nftables and iptables require, and it is the sort of fact that is
  believed only when a test fails on it.
  """
  i = 0
  for inside in _INSIDE:
    for nip in _NAT_IP:
      remote = _REMOTE[i % len(_REMOTE)]
      sport = _EPHEMERAL[i % len(_EPHEMERAL)]
      service = _SERVICES[(i + 2) % len(_SERVICES)]
      i += 1
      # `_POLICY`, not `_POLICY_RELATED`: one token apart from the
      # positive family, and that token is the whole point.
      fw = _POLICY.format(
        nat=f"masquerade if pkt.src_ip in [{_cidr_for(inside)}]",
        proto="tcp",
      )
      out = (f'tcp(src_ip="{inside}", dst_ip="{remote}", '
             f'src_port={sport}, dst_port={service}, syn=true)')
      err = _icmperr(_ROUTER, nip, nip, remote, sport, service)
      yield _sequence(
        f"established alone rejects the error {inside} via {nip} from "
        f"{remote} {service}",
        fw,
        [
          ("outbound SYN — the flow is open and tracked",
           out, "allow",
           {"src_ip": f'"{nip}"', "dst_ip": f'"{remote}"',
            "src_port": sport}),
          ("its frag-needed under a policy that lists only "
           "`established` — the error is RELATED, which that list does "
           "not contain, so default drop takes it",
           err, "drop", None),
        ],
        ["nat", "conntrack", "composition", "icmp_error", "control"],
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
  _icmp_error_related,
  _icmp_error_dnat,
  _icmp_error_needs_the_flow,
  _icmp_query_is_not_related,
  _icmp_error_for_another_flow,
  _established_alone_rejects_the_error,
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
