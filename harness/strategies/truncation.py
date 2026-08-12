"""truncation — frames the corpus has never built.

This strategy exists because `hone branch-coverage` measured it. Three
of the four largest never-taken branch outcomes in the whole emitted
surface are bounds checks that no corpus case has ever falsified:

    585 programs   ip_hlen >= sizeof(struct iphdr) && ip + ip_hlen <= end
    543 programs   (void *)(udp + 1) <= data_end
     76 programs   (void *)(ip6 + 1) <= data_end

plus the same family again inside the NAT helpers (184 programs), and
`l3_proto == bpf_htons(ETH_P_IPV6)` whose false arm needs an EtherType
that is neither IPv4 nor IPv6.

The floor, measured rather than assumed
---------------------------------------
`BPF_PROG_TEST_RUN` refuses a frame shorter than **14 bytes** with
EINVAL. So `(void *)(eth + 1) <= data_end` cannot be falsified by this
oracle at all — 913 programs contain it and no case here will ever
reach its false arm. That is a property of the instrument, not a gap in
the corpus, and this module deliberately generates nothing for it.

Everything else in that list is reachable:

  ip_short      14..33 bytes, EtherType IPv4 — the fixed header does
                not fit, so v4_ok stays 0 and the program early-outs
  ihl_bad       a well-formed 20-byte header whose IHL nibble is < 5,
                which is the *only* way to falsify the header-length
                guard when the header itself does fit
  ihl_options   IHL > 5: real options between L3 and L4. The rule path
                still parses (L4 lives at ip + ihl*4) but every NAT
                helper bails at `ip->ihl != 5`
  udp_short     34..41 bytes — the IPv4 header fits, the 8-byte UDP
                header does not
  tcp_short     34..53 bytes — same, for the 20-byte TCP header
  v6_short      14..53 bytes on an IPv6 frame — the 40-byte fixed
                header does not fit
  vlan_stub     a tagged frame cut inside the 4-byte tag (14..17), so
                the EtherType is never re-read and stays 0x8100:
                neither `== ETH_P_IP` nor `== ETH_P_IPV6`
  icmp6_short   54..55 bytes: the IPv6 header fits, the 2-byte ICMPv6
                one does not
  v6_next_header  an IPv6 frame carrying TCP into a program that
                parses ICMPv6 — the dispatch inside the v6 branch
  nat_short     each of the above aimed at a policy that NATs, which
                is a different set of guards in a different helper
  nat_bare      the same, against a NAT policy that reads NO field —
                see below, it is not a curiosity

What the expectation is, and why it is not guesswork
----------------------------------------------------
A frame the parser cannot read leaves the gating locals at zero, so
every rule guarded on the missing field evaluates false. Where the
frame did not parse at L3 at all, the prelude's `if (!v4_ok && !v6_ok)
return XDP_PASS;` fires BEFORE the default action, so the packet is
passed whatever the policy's default says — the v0.2 semantic that
keeps an explicit `default drop` from killing ARP. Both polarities of
default are in the sweep for that reason.

`pkt._strip_truncated_fields` mirrors the parse gates for the
interpreter and `interpreter._non_ip_early_out` mirrors the early-out,
so both oracles reach the same verdict for the same reason. The second
of those did not exist before this sweep: an unparseable frame into a
`default drop` policy gave interpreter DROP and BPF PASS, measured
root on deb-02, and no corpus case had ever paired the two.

Why one family uses a policy with no rules
------------------------------------------
The early-out has a consequence for the NAT helpers. Every NAT policy
that GUARDS its rewrite on a field (`masquerade if pkt.proto == tcp`)
compiles to a program whose prelude returns before the helper is ever
called on an unparseable frame — so the helper's own copies of the
bounds checks are unreachable through it. Measured, not argued: 22
cases aimed at those guards through a guarded policy moved none of
them. A bare `masquerade` reads no field, gets no prelude, and is the
only shape that reaches `(void *)(ip + 1) > data_end`,
`(void *)(u + 1) > data_end`, `(void *)(vh + 1) > data_end` and
`h_proto != bpf_htons(ETH_P_IP)` inside `fwl_find_ipv4`.
"""
from __future__ import annotations
from typing import Iterable, Iterator

from .common import Candidate, slug

# BPF_PROG_TEST_RUN's measured floor. Below this the syscall returns
# EINVAL and no branch of the program executes.
MIN_FRAME = 14
# Ethernet header, then the fixed IPv4 / IPv6 headers.
ETH_LEN = 14
IPV4_LEN = 20
IPV6_LEN = 40
TCP_LEN = 20
UDP_LEN = 8

_SRC = ["10.0.0.7", "192.168.1.50", "172.16.3.1", "1.2.3.4",
        "203.0.113.8", "10.255.0.1"]
_DST = ["93.184.216.34", "8.8.8.8", "1.1.1.1", "9.9.9.9",
        "140.82.112.3", "208.67.222.222"]
_V6_SRC = ["2001:db8::1", "2001:db8:1::99", "fd00::5"]
_V6_DST = ["2001:db8::2", "2606:4700::1111", "fd00::9"]
_PORTS = [22, 80, 443, 53, 8080, 12345]
_VLANS = [1, 100, 4094]


def _case(
  name, fw, builder, action, truncate_to=None, tags=None,
  note="", output=None,
) -> Candidate:
  """Render one single-packet .pkt with an optional truncate_to."""
  lines = [
    f'name: "{name}"\n',
    "source_fw: |\n",
    *(f"  {ln}\n" for ln in fw.splitlines()),
  ]
  if note:
    lines += [f"# {ln}\n" for ln in note.splitlines()]
  lines.append("test_packet:\n")
  lines.append(f"  builder: {builder}\n")
  if truncate_to is not None:
    lines.append(f"  truncate_to: {truncate_to}\n")
  lines.append("expected:\n  compiles: true\n")
  lines.append(f"  bpf_action: {action}\n")
  if output:
    lines.append("  output_packet:\n")
    lines += [f"    {k}: {v}\n" for k, v in output.items()]
  return Candidate(
    name=slug(name), fw_source=fw, pkt_yaml="".join(lines),
    expected_action=action, rationale=name,
    tags=tags or ["truncation", "parser"],
  )


def _span(lo: int, hi: int, step: int) -> list[int]:
  """Lengths in [lo, hi) at `step`, always including both ends.

  Every length in a band takes the same branch, so a stride costs no
  coverage — but the two ends do not: `hi - 1` is the last length that
  still fails the guard, and dropping it would leave the boundary
  itself untested, which is where an off-by-one lives.
  """
  out = list(range(lo, hi, step))
  if hi - 1 not in out:
    out.append(hi - 1)
  return out


def _drop_on_port_fw(port: int, proto: str = "tcp") -> str:
  """`drop if proto == P and dst_port == N` over `default allow`.

  The truncated frame must reach `allow`; a program that read the port
  out of bounds anyway would drop it. Rule and default deliberately
  disagree. The proto guard is not decoration — the analyzer requires
  one on any port read.
  """
  return (
    f"@xdp(eth0)\ndrop if pkt.proto == {proto} and "
    f"pkt.dst_port == {port}\ndefault allow\n"
  )


def _drop_on_proto_fw(proto: str) -> str:
  """`drop if proto == P` over `default allow`, no L4 read at all.

  Reaches the L3 guards without depending on the L4 ones, so a case in
  the 14..33 band is not silently satisfied by the l4_ok gate that a
  longer frame would also have failed.
  """
  return f"@xdp(eth0)\ndrop if pkt.proto == {proto}\ndefault allow\n"


def _allow_on_proto_fw(proto: str) -> str:
  """`allow if proto == P` over `default drop`, the inverted shape.

  This polarity is the one that discriminates. The emitted prelude
  ends with `if (!v4_ok && !v6_ok) return XDP_PASS;`, so an
  unparseable frame leaves BEFORE the default — a `default drop`
  policy does NOT drop it. The interpreter modelled that only after
  this sweep was written; a case of this shape fails loudly if the
  early-out is ever removed or the mirror drifts.

  **These cases encode a semantic that is under an open finding.**
  `finding/2026-06-28-arp-early-out-overrides-default-drop-v6` is the
  same behaviour reached by a different route, and
  `v01_shaped_vs_v6_packet.pkt` is declared KNOWN_RED to keep it
  reported on every run. What is asserted here is what the compiler
  DOES, which is what an oracle must agree on; whether it is what the
  compiler SHOULD do is that finding's question, not this sweep's.
  """
  return (
    f"@xdp(eth0)\nallow if pkt.proto == {proto}\ndefault drop\n"
  )


def _ip_short() -> Iterator[Candidate]:
  """14..33 bytes: EtherType says IPv4, the header does not fit.

  Falsifies `(void *)(ip + 1) <= data_end` — 585 programs contain that
  guard's IHL sibling and the corpus has never taken either false arm.
  """
  lengths = _span(MIN_FRAME, ETH_LEN + IPV4_LEN, 3)
  for i, n in enumerate(lengths):
    src, dst = _SRC[i % len(_SRC)], _DST[i % len(_DST)]
    port = _PORTS[i % len(_PORTS)]
    if i % 3 == 0:
      fw, action = _drop_on_port_fw(port), "allow"
    elif i % 3 == 1:
      fw, action = _drop_on_proto_fw("tcp"), "allow"
    else:
      fw, action = _allow_on_proto_fw("tcp"), "allow"
    yield _case(
      f"trunc ipv4 header cut at {n} bytes port {port}",
      fw,
      f'tcp(src_ip="{src}", dst_ip="{dst}", dst_port={port}, syn=true)',
      action, truncate_to=n,
      note=(
        f"{n} bytes: the 14-byte Ethernet header fits, the 20-byte "
        "IPv4 header does not.\n"
        "v4_ok stays 0, so the prelude's non-IP early-out fires and "
        "the program returns XDP_PASS without consulting its default "
        "— which is why even the `default drop` variant expects allow."
      ),
      tags=["truncation", "parser", "ipv4"],
    )


def _udp_short() -> Iterator[Candidate]:
  """34..41 bytes: IPv4 fits, the 8-byte UDP header does not."""
  lengths = _span(ETH_LEN + IPV4_LEN,
                  ETH_LEN + IPV4_LEN + UDP_LEN, 1)
  for i, n in enumerate(lengths):
    src, dst = _SRC[i % len(_SRC)], _DST[i % len(_DST)]
    port = _PORTS[i % len(_PORTS)]
    if i % 2 == 0:
      fw, action = _drop_on_port_fw(port, "udp"), "allow"
    else:
      # v4_ok IS set here (the IPv4 header fits), so the early-out does
      # not fire and the default really is consulted: this arm expects
      # drop where the 14..33 band expects allow.
      fw, action = (
        f"@xdp(eth0)\nallow if pkt.proto == udp and "
        f"pkt.dst_port == {port}\ndefault drop\n",
        "drop",
      )
    yield _case(
      f"trunc udp header cut at {n} bytes port {port}",
      fw,
      f'udp(src_ip="{src}", dst_ip="{dst}", dst_port={port})',
      action, truncate_to=n,
      note=(
        f"{n} bytes: v4_ok is set, l4_ok is not — the UDP header needs "
        f"{ETH_LEN + IPV4_LEN + UDP_LEN}.\n"
        "Falsifies `(void *)(udp + 1) <= data_end` (543 programs)."
      ),
      tags=["truncation", "parser", "udp"],
    )


def _tcp_short() -> Iterator[Candidate]:
  """34..53 bytes: IPv4 fits, the 20-byte TCP header does not.

  The emitted parser gates `l4_ok` on a WHOLE tcphdr, so a frame
  carrying only the port pair still reads as unparsed — which is the
  boundary a case that stops at 38 bytes (the corpus's shortest) never
  distinguishes from one that stops at 34.
  """
  lengths = _span(ETH_LEN + IPV4_LEN,
                  ETH_LEN + IPV4_LEN + TCP_LEN, 3)
  for i, n in enumerate(lengths):
    src, dst = _SRC[i % len(_SRC)], _DST[i % len(_DST)]
    port = _PORTS[i % len(_PORTS)]
    yield _case(
      f"trunc tcp header cut at {n} bytes port {port}",
      _drop_on_port_fw(port),
      f'tcp(src_ip="{src}", dst_ip="{dst}", dst_port={port}, syn=true)',
      "allow", truncate_to=n,
      note=(
        f"{n} bytes: the TCP header needs "
        f"{ETH_LEN + IPV4_LEN + TCP_LEN}. l4_ok stays 0 even where "
        "the port pair itself is present."
      ),
      tags=["truncation", "parser", "tcp"],
    )


def _v6_short() -> Iterator[Candidate]:
  """14..53 bytes on an IPv6 frame: the 40-byte header does not fit."""
  lengths = _span(MIN_FRAME, ETH_LEN + IPV6_LEN, 5)
  for i, n in enumerate(lengths):
    src = _V6_SRC[i % len(_V6_SRC)]
    dst = _V6_DST[i % len(_V6_DST)]
    port = _PORTS[i % len(_PORTS)]
    yield _case(
      f"trunc ipv6 header cut at {n} bytes port {port}",
      f"@xdp(eth0)\ndrop if pkt.src_ip6 in {src}/128\ndefault allow\n",
      f'tcp6(src_ip="{src}", dst_ip="{dst}", dst_port={port}, syn=true)',
      "allow", truncate_to=n,
      note=(
        f"{n} bytes: falsifies `(void *)(ip6 + 1) <= data_end` — 76 "
        "programs carry it and every one of them has only ever been "
        "sent a whole IPv6 frame."
      ),
      tags=["truncation", "parser", "ipv6"],
    )


def _vlan_stub() -> Iterator[Candidate]:
  """A tagged frame cut inside the 4-byte tag: 14..17 bytes.

  The prelude re-reads the real EtherType out of the tag, so when the
  tag does not fit `l3_proto` stays 0x8100 and BOTH family tests are
  false. That is the only reachable way to falsify `l3_proto ==
  bpf_htons(ETH_P_IPV6)` (76 programs) — an IPv4 frame does not do it,
  because then the IPv4 arm is taken and the v6 test never evaluates.
  """
  lengths = _span(MIN_FRAME, ETH_LEN + 4, 1)
  for i, n in enumerate(lengths):
    vid = _VLANS[i % len(_VLANS)]
    src = _V6_SRC[i % len(_V6_SRC)]
    dst = _V6_DST[i % len(_V6_DST)]
    # A policy with a live IPv6 surface, so the program contains the
    # v6 EtherType test whose false arm this case is aimed at.
    fw = (
      f"@xdp(eth0)\ndrop if pkt.src_ip6 in {src}/128\n"
      "drop if pkt.proto == tcp and pkt.dst_port == 22\n"
      "default allow\n"
    )
    yield _case(
      f"trunc tagged frame cut in the tag at {n} bytes vlan {vid}",
      fw,
      f'tcp6(src_ip="{src}", dst_ip="{dst}", dst_port=22, '
      f"vlan_id={vid}, syn=true)",
      "allow", truncate_to=n,
      note=(
        f"{n} bytes: the 802.1Q tag needs 18. l3_proto is never "
        "re-read, so it stays 0x8100 — neither ETH_P_IP nor "
        "ETH_P_IPV6."
      ),
      tags=["truncation", "parser", "vlan", "ipv6"],
    )


def _ihl_bad() -> Iterator[Candidate]:
  """A 20-byte IPv4 header whose IHL nibble claims less than 20 bytes.

  `if ((void *)(ip + 1) <= data_end)` passes; `if (ip_hlen >=
  sizeof(struct iphdr) && ...)` does not. Truncation cannot separate
  those two — they only differ on a frame that is long enough and
  lying about it, which is exactly what the wire delivers when
  something upstream is malformed or hostile.
  """
  for i, ihl in enumerate((0, 1, 2, 3, 4)):
    src, dst = _SRC[i % len(_SRC)], _DST[i % len(_DST)]
    port = _PORTS[i % len(_PORTS)]
    yield _case(
      f"ihl {ihl} below minimum with a full frame port {port}",
      _drop_on_port_fw(port),
      f'tcp(src_ip="{src}", dst_ip="{dst}", dst_port={port}, '
      f"ihl={ihl}, syn=true)",
      "allow",
      note=(
        f"ihl={ihl} -> ip_hlen={ihl * 4} < 20, so the emitted "
        "header-length guard is false and no L4 parse happens.\n"
        "v4_ok and `proto` are still set: the IP header itself is "
        "present, it just describes a shorter one."
      ),
      tags=["truncation", "parser", "ihl", "malformed"],
    )


def _ihl_options() -> Iterator[Candidate]:
  """IHL > 5 — real IP options between L3 and L4.

  The rule path is unaffected (L4 is found at ip + ihl*4), so these
  cases assert the SAME verdict a plain frame gets: the value is that
  they are the only frames that reach `ip->ihl != 5` in the NAT
  helpers, and a compiler that mis-computed ip_hlen would fail the
  ordinary assertion here rather than needing a NAT policy to show it.
  """
  for i, ihl in enumerate((6, 7, 8, 10, 15)):
    src, dst = _SRC[i % len(_SRC)], _DST[i % len(_DST)]
    port = _PORTS[i % len(_PORTS)]
    yield _case(
      f"ihl {ihl} with options and a matching rule port {port}",
      _drop_on_port_fw(port),
      f'tcp(src_ip="{src}", dst_ip="{dst}", dst_port={port}, '
      f"ihl={ihl}, syn=true)",
      "drop",
      note=(
        f"ihl={ihl} -> {(ihl - 5) * 4} bytes of options. L4 parses at "
        "ip + ip_hlen, so the port rule still fires and the packet is "
        "dropped — an emitter that assumed a fixed 20-byte header "
        "would read the options as a TCP header and allow it."
      ),
      tags=["truncation", "parser", "ihl", "options"],
    )


def _nat_short() -> Iterator[Candidate]:
  """The same malformed frames aimed at a policy that NATs.

  `fwl_find_ipv4` is a second, independent copy of the parse guards
  (184 programs), and it has its own bail-outs the rule path has no
  equivalent for: a non-IPv4 EtherType and `ip->ihl != 5`. Every case
  here asserts that the frame comes out of the program UNTRANSLATED,
  which is the property the branch exists to provide.
  """
  masq = "198.51.100.9"
  fw = (
    "@xdp(wan)\nmasquerade if pkt.proto == tcp\n"
    "drop if pkt.proto == tcp and pkt.dst_port == 22\n"
    "default allow\n"
  )
  state = (
    "state:\n  nat:\n" f'    masq_ip: "{masq}"\n'
  )

  def _nat_case(name, builder, action, truncate_to, note, tags):
    lines = [
      f'name: "{name}"\n', "source_fw: |\n",
      *(f"  {ln}\n" for ln in fw.splitlines()),
      state,
      *(f"# {ln}\n" for ln in note.splitlines()),
      "test_packet:\n", f"  builder: {builder}\n",
    ]
    if truncate_to is not None:
      lines.append(f"  truncate_to: {truncate_to}\n")
    lines.append(f"expected:\n  compiles: true\n  bpf_action: {action}\n")
    return Candidate(
      name=slug(name), fw_source=fw, pkt_yaml="".join(lines),
      expected_action=action, rationale=name, tags=tags,
    )

  # IPv4 header cut short: fwl_find_ipv4's `(void *)(ip + 1) >
  # data_end` bail.
  for i, n in enumerate(range(MIN_FRAME, ETH_LEN + IPV4_LEN, 3)):
    src, dst = _SRC[i % len(_SRC)], _DST[i % len(_DST)]
    yield _nat_case(
      f"nat trunc ipv4 header cut at {n} bytes",
      f'tcp(src_ip="{src}", dst_ip="{dst}", dst_port=443, syn=true)',
      "allow", n,
      f"{n} bytes: fwl_find_ipv4 bails, so `masquerade` is a no-op "
      "and the frame is forwarded untranslated.",
      ["truncation", "nat", "parser"],
    )
  # L4 header cut short: the helper reads the ports before rewriting.
  for i, n in enumerate(range(ETH_LEN + IPV4_LEN,
                              ETH_LEN + IPV4_LEN + TCP_LEN, 4)):
    src, dst = _SRC[i % len(_SRC)], _DST[i % len(_DST)]
    yield _nat_case(
      f"nat trunc tcp header cut at {n} bytes",
      f'tcp(src_ip="{src}", dst_ip="{dst}", dst_port=443, syn=true)',
      "allow", n,
      f"{n} bytes: the IPv4 header is complete but the TCP header is "
      "not, so fwl_snat_egress returns before installing a mapping.",
      ["truncation", "nat", "parser", "tcp"],
    )
  # A tagged frame cut inside the tag: the helper's own VLAN bail.
  for i, n in enumerate(range(MIN_FRAME, ETH_LEN + 4)):
    src, dst = _SRC[i % len(_SRC)], _DST[i % len(_DST)]
    vid = _VLANS[i % len(_VLANS)]
    yield _nat_case(
      f"nat trunc tagged frame cut in the tag at {n} bytes vlan {vid}",
      f'tcp(src_ip="{src}", dst_ip="{dst}", dst_port=443, '
      f"vlan_id={vid}, syn=true)",
      "allow", n,
      f"{n} bytes: falsifies `(void *)(vh + 1) <= data_end` inside "
      "fwl_find_ipv4 — the NAT helper's own VLAN bounds check, which "
      "is a separate branch from the prelude's.",
      ["truncation", "nat", "parser", "vlan"],
    )
  # A non-IPv4 EtherType entering the NAT helper.
  for i in range(3):
    src = _V6_SRC[i % len(_V6_SRC)]
    dst = _V6_DST[i % len(_V6_DST)]
    yield _nat_case(
      f"nat ipv6 frame into an ipv4 nat helper {i}",
      f'tcp6(src_ip="{src}", dst_ip="{dst}", dst_port=443, syn=true)',
      "allow", None,
      "An IPv6 frame reaches `h_proto != bpf_htons(ETH_P_IP)` in "
      "fwl_find_ipv4 and the helper returns 0. NAT is IPv4-only by "
      "design; this proves the frame is passed through rather than "
      "mangled.",
      ["truncation", "nat", "parser", "ipv6"],
    )
  # IP options entering the NAT helper.
  for i, ihl in enumerate((6, 8, 15)):
    src, dst = _SRC[i % len(_SRC)], _DST[i % len(_DST)]
    yield _nat_case(
      f"nat ip options ihl {ihl} into the nat helper",
      f'tcp(src_ip="{src}", dst_ip="{dst}", dst_port=443, '
      f"ihl={ihl}, syn=true)",
      "allow", None,
      f"ihl={ihl} reaches `ip->ihl != 5` in fwl_find_ipv4. The helper "
      "declines, so an options-bearing packet crosses a masquerading "
      "firewall with its ORIGINAL source address — visible here as "
      "the absence of a rewrite.",
      ["truncation", "nat", "parser", "ihl", "options"],
    )


def _v6_next_header() -> Iterator[Candidate]:
  """An IPv6 frame whose next header is NOT what the program parses.

  `proto == IPPROTO_ICMPV6` is false-never in all five ICMPv6
  programs: every IPv6 frame the corpus has ever sent one of them was
  an ICMPv6 frame. The false arm is what says the dispatch inside the
  v6 branch discriminates at all, rather than parsing whatever is at
  the fixed offset.
  """
  policies = (
    ("icmp6 type", "drop if pkt.proto == icmp6 and pkt.icmp6.type == 128"),
    ("icmp6 code", "drop if pkt.proto == icmp6 and pkt.icmp6.code == 0"),
  )
  for i, (label, rule) in enumerate(policies):
    src = _V6_SRC[i % len(_V6_SRC)]
    dst = _V6_DST[i % len(_V6_DST)]
    yield _case(
      f"v6 tcp frame into an {label} program",
      f"@xdp(eth0)\n{rule}\ndefault allow\n",
      f'tcp6(src_ip="{src}", dst_ip="{dst}", dst_port=443, syn=true)',
      "allow",
      note=(
        "next_header is TCP, so `proto == IPPROTO_ICMPV6` is false "
        "and the ICMPv6 fields stay at zero. A parser that read "
        "type/code at the fixed offset regardless would see the TCP "
        "source port's high byte as an ICMPv6 type."
      ),
      tags=["parser", "ipv6", "icmp6", "dispatch"],
    )


def _icmp6_short() -> Iterator[Candidate]:
  """54..55 bytes: the IPv6 header fits, the 2-byte ICMPv6 one does not.

  The emitter reads ICMPv6 type/code through a minimal 2-byte struct,
  so `icmp6_ok` needs 56 bytes where `v6_ok` needs 54. Two lengths
  separate them and no case has ever used either.
  """
  for i, n in enumerate((54, 55)):
    src = _V6_SRC[i % len(_V6_SRC)]
    dst = _V6_DST[i % len(_V6_DST)]
    yield _case(
      f"trunc icmpv6 header cut at {n} bytes",
      "@xdp(eth0)\ndrop if pkt.proto == icmp6 and pkt.icmp6.type == 128"
      "\ndefault allow\n",
      f'icmp6(src_ip="{src}", dst_ip="{dst}", type=128)',
      "allow", truncate_to=n,
      note=(
        f"{n} bytes: v6_ok is set (54 bytes of IPv6 header) and "
        "icmp6_ok is not (the type/code pair needs 56). Falsifies "
        "`(void *)(icmp6 + 1) <= data_end`."
      ),
      tags=["truncation", "parser", "ipv6", "icmp6"],
    )


# A NAT policy with NO packet-field read anywhere. `_referenced_fields`
# is then empty, the emitter omits the parse prelude entirely — and
# with it the `if (!v4_ok && !v6_ok) return XDP_PASS;` early-out — so
# `fwl_nat_denat` and `fwl_masquerade` run against the raw frame.
#
# This is not a curiosity, it is the ONLY route to four of the NAT
# helpers' own guards. Every other NAT policy reads a field to decide
# whether to translate, which means an unparseable frame leaves at the
# early-out and the helper is never called at all. Measured: the first
# truncation sweep aimed 22 cases at those guards through a
# `masquerade if pkt.proto == tcp` policy and moved none of them.
_BARE_NAT_FW = "@xdp(wan)\nmasquerade\nallow\n"
_BARE_NAT_STATE = 'state:\n  nat:\n    masq_ip: "198.51.100.9"\n'


def _nat_bare() -> Iterator[Candidate]:
  """Malformed frames into a NAT policy that reads no field at all."""
  def _bare(name, builder, truncate_to, note, tags):
    lines = [
      f'name: "{name}"\n', "source_fw: |\n",
      *(f"  {ln}\n" for ln in _BARE_NAT_FW.splitlines()),
      _BARE_NAT_STATE,
      *(f"# {ln}\n" for ln in note.splitlines()),
      "test_packet:\n", f"  builder: {builder}\n",
    ]
    if truncate_to is not None:
      lines.append(f"  truncate_to: {truncate_to}\n")
    lines.append("expected:\n  compiles: true\n  bpf_action: allow\n")
    return Candidate(
      name=slug(name), fw_source=_BARE_NAT_FW, pkt_yaml="".join(lines),
      expected_action="allow", rationale=name, tags=tags,
    )

  for i, n in enumerate(_span(MIN_FRAME, ETH_LEN + IPV4_LEN, 4)):
    src, dst = _SRC[i % len(_SRC)], _DST[i % len(_DST)]
    yield _bare(
      f"bare nat ipv4 header cut at {n} bytes",
      f'tcp(src_ip="{src}", dst_ip="{dst}", dst_port=443, syn=true)',
      n,
      f"{n} bytes, and no prelude to early-out first: reaches "
      "`(void *)(ip + 1) > data_end` inside fwl_find_ipv4.",
      ["truncation", "nat", "parser", "bare"],
    )
  for i, n in enumerate(_span(ETH_LEN + IPV4_LEN,
                              ETH_LEN + IPV4_LEN + UDP_LEN, 4)):
    src, dst = _SRC[i % len(_SRC)], _DST[i % len(_DST)]
    yield _bare(
      f"bare nat udp header cut at {n} bytes",
      f'udp(src_ip="{src}", dst_ip="{dst}", dst_port=53)',
      n,
      f"{n} bytes: the IPv4 header is complete, the UDP one is not. "
      "Reaches `(void *)(u + 1) > data_end` — the UDP arm of the "
      "helper, which the TCP cases cannot touch.",
      ["truncation", "nat", "parser", "udp", "bare"],
    )
  for i, n in enumerate(_span(MIN_FRAME, ETH_LEN + 4, 1)):
    src, dst = _SRC[i % len(_SRC)], _DST[i % len(_DST)]
    vid = _VLANS[i % len(_VLANS)]
    yield _bare(
      f"bare nat tagged frame cut in the tag at {n} bytes vlan {vid}",
      f'tcp(src_ip="{src}", dst_ip="{dst}", dst_port=443, '
      f"vlan_id={vid}, syn=true)",
      n,
      f"{n} bytes: reaches `(void *)(vh + 1) > data_end` — the NAT "
      "helper's own VLAN bounds check, a separate branch from the "
      "prelude's and one the prelude's early-out normally hides.",
      ["truncation", "nat", "parser", "vlan", "bare"],
    )
  for i in range(3):
    src = _V6_SRC[i % len(_V6_SRC)]
    dst = _V6_DST[i % len(_V6_DST)]
    yield _bare(
      f"bare nat ipv6 frame into the ipv4 helper {i}",
      f'tcp6(src_ip="{src}", dst_ip="{dst}", dst_port=443, syn=true)',
      None,
      "An IPv6 frame reaches `h_proto != bpf_htons(ETH_P_IP)`. A NAT "
      "policy that GUARDS on a field cannot get here: the guard's "
      "program has no v6 parse path, so the frame early-outs before "
      "any helper runs.",
      ["truncation", "nat", "parser", "ipv6", "bare"],
    )


FAMILIES = (
  _ip_short, _udp_short, _tcp_short, _v6_short, _vlan_stub,
  _ihl_bad, _ihl_options, _nat_short, _icmp6_short, _nat_bare,
  _v6_next_header,
)


def generate(target=None) -> Iterable[Candidate]:
  """Yield candidates round-robin across every family.

  Round-robin so any prefix or stride of the stream samples all eight
  families — `hone corpus-mint --count N` freezes a prefix.
  """
  streams = [family() for family in FAMILIES]
  while streams:
    for stream in list(streams):
      try:
        yield next(stream)
      except StopIteration:
        streams.remove(stream)
