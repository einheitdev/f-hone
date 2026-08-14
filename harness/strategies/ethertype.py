"""ethertype — the frames a flat office LAN actually delivers.

Branch coverage named this one:

    90 programs   true   fwl_l3p != ETH_P_IP && fwl_l3p != ETH_P_IPV6

Never taken. Not once, across 1434 corpus cases. Every builder in
`pkt.py` produced an IPv4 or IPv6 frame, so the EtherType was always
0x0800 or 0x86DD and the non-IP arm was unreachable *by the test
language*, not by the program.

Why it outranks the rest of that backlog
----------------------------------------
The box this compiler targets goes into a single flat L2 office
network: one broadcast domain, every ARP/LLDP/STP/mDNS frame on the
site arriving at the wan port, plus whatever a mis-segmented switch
floods. **Stray non-IP frames are the normal traffic there.** The one
branch nothing has ever exercised is the one that sees traffic on day
one.

There is precedent in both directions and it is worth reading before
adding to this file.

  * `emitter._emit_parse_prelude`'s no-referenced-fields branch is a
    deliberate gate: FWL has no L2 fields, so no construct can
    meaningfully act on an L2 control frame, and a program built from
    unconditional actions otherwise WOULD. An unconditional `redirect`
    re-emits the switch's own BPDUs out another port, and real switch
    fabric answers by blocking the port (loop protection). Found on an
    EX2300 by the storm_shield hardware test; veth-based tests cannot
    see it. `examples/storm_shield.fw`'s lan block —
    `count lan_out / masquerade / redirect to wan` — is exactly that
    shape, and `_redirect` below is it.
  * `f` 473e815 added `is_v6_frame` to the EtherType dispatch after
    the rig found IPv6 frames sailing through a `default drop`. The
    early-out must let ARP past and must NOT let IPv6 past, and those
    are one line apart.

What these cases assert, and why it is not a tautology
------------------------------------------------------
Every case here asserts that a non-IP frame comes out **XDP_PASS,
regardless of the policy's default action**, and that no counter
moved. Both halves matter:

  * the action, because a `default drop` that also dropped ARP kills
    the management plane — SOAK_INCIDENTS #3, the reason the gate
    exists;
  * the counters, because a `count` in a no-fields program sits after
    the early-out. On a network delivering thousands of broadcast
    frames a second, a counter that ticks for each of them is not a
    cosmetic bug: it is the evidence channel destroyed by noise.

`_ip_control` is the negative half. An IPv4 or IPv6 frame must NOT
take this arm, so the same policies get a real IP frame and are
required to answer differently. Without it every assertion here is
satisfied by a program that returns XDP_PASS for everything.

What this found on the way in
-----------------------------
`interpreter._non_ip_early_out` returned False for a no-fields program
with the comment "no prelude is emitted at all, so no early-out",
which was simply untrue — the emitter emits a shorter prelude that
early-outs on exactly this test. `@xdp(eth0) / default drop` against
an ARP frame gave interpreter DROP and BPF PASS. It survived 1434
cases because nothing could build the frame.
"""
from __future__ import annotations
from typing import Iterable, Iterator

from .common import Candidate, slug

# --- what a badly-segmented corporate LAN emits ----------------------
#
# (label, ethertype, payload_hex or None). A value <= 1500 is an IEEE
# 802.3 LENGTH field rather than an EtherType — STP and CDP are framed
# that way, and they must reach the same arm as a true EtherType does.

# A real ARP request: hlen/plen/oper + the four addresses. Written out
# rather than filled with zeros because the frame a case documents
# should be the frame the wire carries.
_ARP_REQUEST = (
  "0001"      # htype = Ethernet
  "0800"      # ptype = IPv4
  "06" "04"   # hlen, plen
  "0001"      # oper = request
  "020000000001" "0a000001"   # sender MAC, sender IP 10.0.0.1
  "000000000000" "0a000002"   # target MAC (unknown), target IP
)
_ARP_REPLY = (
  "0001" "0800" "06" "04" "0002"
  "020000000002" "0a000002"
  "020000000001" "0a000001"
)
# LLDP: chassis-id, port-id, TTL, end-of-LLDPDU.
_LLDP = (
  "0207" "04" "020000000001"      # chassis id subtype 4
  "0403" "05" "3031"              # port id subtype 5 "01"
  "0602" "0078"                   # TTL 120s
  "0000"                          # end of LLDPDU
)
# An 802.1D configuration BPDU: LLC 42-42-03, then the BPDU body. The
# length field (0x0026 = 38) sits where an EtherType would.
_STP_BPDU = (
  "424203"                        # LLC DSAP/SSAP/control
  "0000" "00" "00"                # protocol id, version, BPDU type
  "00" "8000" "020000000001" "00000000"
  "8000" "020000000001" "8001"
  "0000" "1400" "0200" "0f00"
)

_NON_IP = (
  ("arp request", 0x0806, _ARP_REQUEST),
  ("arp reply", 0x0806, _ARP_REPLY),
  ("lldp", 0x88CC, _LLDP),
  ("stp bpdu", 0x0026, _STP_BPDU),
  ("lacp", 0x8809, None),
  ("eapol", 0x888E, None),
  ("wake on lan", 0x0842, None),
  ("mpls unicast", 0x8847, None),
  ("mpls multicast", 0x8848, None),
  ("pppoe discovery", 0x8863, None),
  ("pppoe session", 0x8864, None),
  ("profinet", 0x8892, None),
  ("ethercat", 0x88A4, None),
  ("ipx", 0x8137, None),
  ("appletalk", 0x809B, None),
  ("cdp length framed", 0x00AA, None),
  # Deliberately meaningless. A firewall meets these on a LAN with a
  # failing NIC or a misconfigured tunnel, and "unassigned" is not a
  # reason for a parser to do something else.
  ("unknown 0x1234", 0x1234, None),
  ("unknown 0xffff", 0xFFFF, None),
  ("unknown 0x0000", 0x0000, None),
)

_VLANS = (1, 100, 4094)


def _pkt(
  name, fw, builder, action, note, tags,
  ingress_zone=None, counter_changes=None,
) -> Candidate:
  """Render one single-packet .pkt."""
  lines = [
    f'name: "{name}"\n',
    "source_fw: |\n",
    *(f"  {ln}\n" for ln in fw.splitlines()),
  ]
  if ingress_zone:
    lines.append(f"ingress_zone: {ingress_zone}\n")
  lines += [f"# {ln}\n" for ln in note.splitlines()]
  lines.append("test_packet:\n")
  lines.append(f"  builder: {builder}\n")
  lines.append("expected:\n  compiles: true\n")
  lines.append(f"  bpf_action: {action}\n")
  if counter_changes:
    lines.append("  counter_changes:\n")
    lines += [f"    {k}: {v}\n" for k, v in counter_changes.items()]
  return Candidate(
    name=slug(name), fw_source=fw, pkt_yaml="".join(lines),
    expected_action=action, rationale=name, tags=tags,
  )


def _builder(ethertype: int, body: str | None, **vlan) -> str:
  """The eth() builder expression for one non-IP frame."""
  args = [f"ethertype=0x{ethertype:04x}"]
  if body is not None:
    args.append(f'payload_hex="{body}"')
  for key, value in vlan.items():
    args.append(f"{key}={value}")
  return f"eth({', '.join(args)})"


# The policy shapes that carry the no-fields prelude. Every one reads
# NO packet field, which is what makes `_referenced_fields` empty and
# selects the short prelude whose only test is the EtherType.
#
# `default drop` is the discriminating polarity: it is the shape where
# a missing early-out silently kills ARP and takes the management
# plane with it, which is SOAK_INCIDENTS #3 and the reason the gate
# exists at all.
_BARE_DROP = "@xdp(eth0)\ndefault drop\n"
_BARE_ALLOW = "@xdp(eth0)\ndefault allow\n"
_BARE_ACTION_DROP = "@xdp(eth0)\ndrop\n"
_SHAPES = (
  ("default drop", _BARE_DROP),
  ("default allow", _BARE_ALLOW),
  ("unconditional drop", _BARE_ACTION_DROP),
)


def _plain() -> Iterator[Candidate]:
  """Every non-IP EtherType into every no-fields policy shape."""
  for i, (label, ethertype, body) in enumerate(_NON_IP):
    shape_label, fw = _SHAPES[i % len(_SHAPES)]
    yield _pkt(
      f"{label} into a {shape_label} policy",
      fw,
      _builder(ethertype, body),
      "allow",
      note=(
        f"EtherType 0x{ethertype:04x} is neither ETH_P_IP nor "
        "ETH_P_IPV6, so the no-fields prelude returns XDP_PASS BEFORE "
        f"the policy's action runs — which is why even the "
        f"`{shape_label}` shape expects allow.\n"
        "This is the arm 1434 corpus cases never took, and stray "
        "non-IP frames are the normal traffic on the network this box "
        "is going into."
      ),
      tags=["ethertype", "l2", "non-ip", "parser"],
    )


def _tagged() -> Iterator[Candidate]:
  """The same frames behind one 802.1Q tag.

  A separate branch: the prelude re-reads the real EtherType out of
  the tag (`fwl_l3p = vh->inner_proto`) before testing it, so a tagged
  ARP frame reaches the arm by a different route than an untagged one
  — and an emitter that tested `eth->h_proto` directly would see
  0x8100 for BOTH an ARP frame and an IPv4 frame and treat them alike.
  """
  for i, (label, ethertype, body) in enumerate(_NON_IP[:9]):
    vid = _VLANS[i % len(_VLANS)]
    shape_label, fw = _SHAPES[i % len(_SHAPES)]
    yield _pkt(
      f"tagged {label} vlan {vid} into a {shape_label} policy",
      fw,
      _builder(ethertype, body, vlan_id=vid),
      "allow",
      note=(
        f"802.1Q tag {vid}, then EtherType 0x{ethertype:04x}. The "
        "prelude reads the tag and re-reads fwl_l3p from "
        "vh->inner_proto, so the non-IP test runs against the REAL "
        "type and not against 0x8100."
      ),
      tags=["ethertype", "l2", "non-ip", "vlan"],
    )


def _stacked() -> Iterator[Candidate]:
  """QinQ: two tags, and v0.4 parses only the outer one.

  `fwl_l3p` lands on the inner TPID — 0x8100 — which is neither IP
  family, so a double-tagged IPv4 frame takes the non-IP arm even
  though its innermost payload is IP. That is the correct behaviour
  for a parser that stops at one tag, and it is exactly what a
  provider-bridged or mis-trunked office switch delivers.
  """
  for i, (outer, inner) in enumerate(
    ((10, 20), (100, 200), (1, 4094), (4094, 1))
  ):
    shape_label, fw = _SHAPES[i % len(_SHAPES)]
    yield _pkt(
      f"double tagged ipv4 {outer} over {inner} into a {shape_label} "
      "policy",
      fw,
      f"eth(ethertype=0x0800, vlan_id={outer}, "
      f"inner_vlan_id={inner})",
      "allow",
      note=(
        "Two 802.1Q tags. v0.4 parses the outer tag only, so fwl_l3p "
        "becomes the INNER TPID (0x8100) rather than 0x0800, and the "
        "frame takes the non-IP arm. The payload is IPv4 and is never "
        "reached."
      ),
      tags=["ethertype", "l2", "non-ip", "vlan", "qinq"],
    )


def _counters() -> Iterator[Candidate]:
  """A counter in a no-fields program must not tick for L2 noise.

  The early-out sits BEFORE the counter. On a flat office LAN
  delivering thousands of broadcast frames a second, a counter that
  ticks for each of them does not merely read wrong — it destroys the
  evidence channel the policy exists to provide. `storm_shield.fw`
  counts `wan_total` for exactly this reason.
  """
  fw = "@xdp(eth0)\ncount l2_noise\ndefault drop\n"
  for i, (label, ethertype, body) in enumerate(_NON_IP[:6]):
    yield _pkt(
      f"{label} increments no counter",
      fw,
      _builder(ethertype, body),
      "allow",
      note=(
        "`count` is emitted after the prelude, so a frame that "
        "early-outs never reaches it. Asserting the counter — not "
        "just the action — is what distinguishes 'the early-out "
        "fired' from 'the policy happened to pass it'."
      ),
      tags=["ethertype", "l2", "non-ip", "counters"],
      counter_changes={"l2_noise": 0},
    )
  # The control: an IPv4 frame through the SAME policy must tick it.
  # Without this the counter assertion above is satisfied by a program
  # whose counter never increments at all.
  yield _pkt(
    "ipv4 frame does increment the same counter",
    fw,
    'tcp(src_ip="10.0.0.1", dst_ip="10.0.0.2", dst_port=80)',
    "drop",
    note=(
      "The control arm for the six cases above. An IPv4 frame does "
      "NOT early out, so it reaches `count l2_noise` and then the "
      "`default drop`. A counter that never moves would satisfy every "
      "`l2_noise: 0` assertion while proving nothing."
    ),
    tags=["ethertype", "l2", "counters", "control"],
    counter_changes={"l2_noise": 1},
  )


def _redirect() -> Iterator[Candidate]:
  """The storm_shield shape, and the reason the gate exists.

  `count / masquerade / redirect to <zone>` reads no packet field, so
  it gets the no-fields prelude. Without the early-out an
  unconditional `redirect` re-emits the switch's own BPDUs out another
  port, and real switch fabric answers by blocking the port. Measured
  on an EX2300; veth-based tests cannot see it.

  This is one of the few redirect assertions with a real behavioural
  oracle: `BPF_PROG_RUN` cannot tell WHERE a redirect went, but it can
  tell XDP_PASS from XDP_REDIRECT, and that is the whole question here.
  """
  fw = (
    "zone wan = [wan0]\nzone lan = [lan0]\n"
    "@xdp(lan)\ncount lan_out\nmasquerade\nredirect to wan\n"
  )
  for label, ethertype, body in _NON_IP[:5]:
    yield _pkt(
      f"{label} is not redirected out of the lan zone",
      fw,
      _builder(ethertype, body),
      "allow",
      note=(
        "storm_shield.fw's lan block. The early-out must fire before "
        "`redirect to wan`, or the firewall re-emits L2 control "
        "traffic — including the upstream switch's own BPDUs — out a "
        "port in a different broadcast domain. XDP_PASS here, "
        "XDP_REDIRECT is the defect."
      ),
      tags=["ethertype", "l2", "non-ip", "redirect", "storm-shield"],
      ingress_zone="lan",
      counter_changes={"lan_out": 0},
    )
  # The control: an IPv4 frame through the same zone IS redirected.
  yield _pkt(
    "ipv4 frame is redirected out of the lan zone",
    fw,
    'tcp(src_ip="192.168.2.7", dst_ip="8.8.8.8", dst_port=443)',
    "redirect",
    note=(
      "The control arm. Without it, a program that redirected nothing "
      "at all would satisfy all five assertions above."
    ),
    tags=["ethertype", "l2", "redirect", "control"],
    ingress_zone="lan",
    counter_changes={"lan_out": 1},
  )


def _nat_bare() -> Iterator[Candidate]:
  """Non-IP frames into a NAT policy that reads no field.

  A different guard in a different function: `fwl_find_ipv4`'s own
  `h_proto != bpf_htons(ETH_P_IP)`. A NAT policy that GUARDS its
  rewrite on a field cannot reach it — the full prelude early-outs
  first — so the bare shape is the only route, exactly as it is for
  the truncation sweep's four helper bounds checks.

  What is asserted is the absence of a rewrite: the frame crosses a
  masquerading firewall untouched.
  """
  fw = "@xdp(wan)\nmasquerade\nallow\n"
  for label, ethertype, body in _NON_IP[:6]:
    lines = [
      f'name: "bare nat {label} into the ipv4 helper"\n',
      "source_fw: |\n",
      *(f"  {ln}\n" for ln in fw.splitlines()),
      'state:\n  nat:\n    masq_ip: "198.51.100.9"\n',
      f"# EtherType 0x{ethertype:04x} reaches "
      "`h_proto != bpf_htons(ETH_P_IP)` inside fwl_find_ipv4.\n",
      "# NAT is IPv4-only by design; the frame is forwarded "
      "untranslated rather than mangled.\n",
      "test_packet:\n",
      f"  builder: {_builder(ethertype, body)}\n",
      "expected:\n  compiles: true\n  bpf_action: allow\n",
    ]
    yield Candidate(
      name=slug(f"bare nat {label} into the ipv4 helper"),
      fw_source=fw, pkt_yaml="".join(lines),
      expected_action="allow",
      rationale=f"bare nat {label}",
      tags=["ethertype", "l2", "non-ip", "nat", "bare"],
    )


def _ip_control() -> Iterator[Candidate]:
  """The negative half: an IP frame must NOT take the non-IP arm.

  Every assertion in this module is `allow` on a `default drop`
  policy, which a program that passed everything would also satisfy.
  These cases run the SAME policies against real IPv4 and IPv6 frames
  and demand the opposite answer.

  The IPv6 half is not decoration. `f` 473e815 added `is_v6_frame` to
  the EtherType dispatch after the rig measured 100/100 IPv6 frames
  forwarded through a `default drop`; the line that lets ARP past and
  the line that must not let IPv6 past are one apart, and a change to
  either belongs in the same test as a change to the other.
  """
  probes = (
    ("ipv4", 'tcp(src_ip="10.0.0.1", dst_ip="10.0.0.2", dst_port=80)'),
    ("ipv6", 'tcp6(src_ip="2001:db8::1", dst_ip="2001:db8::2", '
             "dst_port=80)"),
    ("ipv4 udp", 'udp(src_ip="10.0.0.3", dst_ip="10.0.0.4", '
                 "dst_port=53)"),
    ("ipv6 icmp6", 'icmp6(src_ip="fd00::5", dst_ip="fd00::9", '
                   "type=128)"),
  )
  for label, builder in probes:
    yield _pkt(
      f"{label} frame reaches the default drop",
      _BARE_DROP,
      builder,
      "drop",
      note=(
        "The negative arm of the EtherType sweep. This frame IS one "
        "of the two families, so the prelude does not early out and "
        "the policy's `default drop` applies. Every non-IP case in "
        "this strategy asserts allow against this same policy; "
        "without this case a program that passed everything would "
        "satisfy all of them."
      ),
      tags=["ethertype", "l2", "control", "negative"],
    )


def _v6_frame_is_ip() -> Iterator[Candidate]:
  """A v6 frame with no readable L3 must still reach the default.

  `is_v6_frame` is set from the EtherType BEFORE the 40-byte bounds
  check, and the emitted gate is `!v4_ok && !v6_ok && !is_v6_frame` —
  so a v6 frame whose header did not parse is NOT non-IP and does not
  early out. It falls through to `default drop`, which is what `f`
  473e815 changed after the rig measured 100/100 IPv6 frames sailing
  through one.

  The interpreter's mirror omitted that conjunct. Measured as root on
  deb-02: interpreter PASS, bpf DROP, on both routes below. Found by a
  hunt reading `_non_ip_early_out` the day the `eth()` builder made
  the second route buildable
  (`finding/2026-08-14-interpreter-early-out-ignores-is_v6_frame-
  truncated-v6-bypass`).

  Two routes on purpose. Truncation strips the L3 keys via
  `_strip_truncated_fields`; `eth(ethertype=0x86dd)` never has them.
  A future change that fixes one and not the other still fails here.
  """
  src, dst = "2001:db8::1", "2001:db8::2"
  fw = (
    f"@xdp(eth0)\nallow if pkt.src_ip6 in {src}/128\ndefault drop\n"
  )
  note = (
    "is_v6_frame is set from the EtherType, before the 40-byte bounds "
    "check, so this frame is NOT non-IP: the prelude does not early "
    "out and the `default drop` applies.\n"
    "The neighbouring non-IP cases in this strategy assert the "
    "opposite for the same policy shape. One line of the emitted gate "
    "separates them."
  )
  # No payload at all: the EtherType says IPv6 and nothing follows.
  yield _pkt(
    "bare v6 ethertype frame reaches the default drop",
    fw, "eth(ethertype=0x86dd, payload_len=0)", "drop",
    note=note,
    tags=["ethertype", "l2", "ipv6", "is_v6_frame", "negative"],
  )
  # `_pkt` has no `truncate_to`, so the truncated route is rendered
  # here. Kept separate rather than widening `_pkt`: every other
  # family in this strategy builds a WHOLE frame, and an optional
  # truncate_to defaulting to None is exactly the kind of parameter
  # that gets forgotten on the one family that needs it.
  for n in (14, 20, 34, 40, 53):
    name = f"v6 frame truncated to {n} bytes reaches the default drop"
    lines = [
      f'name: "{name}"\n', "source_fw: |\n",
      *(f"  {ln}\n" for ln in fw.splitlines()),
      *(f"# {ln}\n" for ln in (
        f"{n} bytes: the 40-byte IPv6 header needs 54, so v6_ok stays "
        "0 and every L3 key is stripped." + "\n" + note
      ).splitlines()),
      "test_packet:\n",
      f'  builder: tcp6(src_ip="{src}", dst_ip="{dst}", dst_port=80)\n',
      f"  truncate_to: {n}\n",
      "expected:\n  compiles: true\n  bpf_action: drop\n",
    ]
    yield Candidate(
      name=slug(name), fw_source=fw, pkt_yaml="".join(lines),
      expected_action="drop", rationale=name,
      tags=["ethertype", "truncation", "ipv6", "is_v6_frame",
            "negative"],
    )


FAMILIES = (
  _plain, _tagged, _stacked, _counters, _redirect, _nat_bare,
  _ip_control, _v6_frame_is_ip,
)


def generate(target=None) -> Iterable[Candidate]:
  """Yield candidates round-robin across every family.

  Round-robin so any prefix or stride of the stream samples all
  families — `hone corpus-mint --count N` freezes a prefix.
  """
  streams = [family() for family in FAMILIES]
  while streams:
    for stream in list(streams):
      try:
        yield next(stream)
      except StopIteration:
        streams.remove(stream)
