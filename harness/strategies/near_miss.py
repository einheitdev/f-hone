"""near_miss — the packet that REACHES a rule and fails one conjunct.

`hone branch-coverage --operands` produced its first backlog and the
backlog has one shape:

    progs  arm    operand
      100  false  !((l4_ok && tcp_syn))
       27  false  src_ip6_hi == K
       10  false  dst_port <= K
        5  false  icmp6_type == K
        5  false  tcp_ack
        ...

Almost every never-taken outcome is a **false** arm. The corpus sends a
packet that MATCHES each rule — and, for the rules it does not intend
to match, one that fails at the FIRST conjunct (wrong proto, wrong
family) and never evaluates the rest. Nothing sends a packet that gets
all the way to the last conjunct and fails only there.

That distinction is the whole point of operand resolution. At `if`
resolution every one of these conditions reads "covered both ways",
because the enclosing rule both matched and did not match. It takes the
short-circuit view to say WHICH conjunct decided, and the answer is
that the interesting ones never decided anything: a range test was
never probed at its upper bound, a TCP-flag test was never sent a
segment with the flag clear that had got that far, and a 128-bit
address comparison was never given an address that agrees in one half
and differs in the other.

Why these are the defect-bearing packets
----------------------------------------
Every conjunct that has only ever been TRUE is a conjunct the corpus
would not notice the emitter dropping. `dst_port >= 5000 &&
dst_port <= 6000` with the upper bound deleted still passes every case
that only ever sends port 5500. The catalogue already contains the
IPv6 form of this — `ipv6_low_word_aliased`, which makes the low half
read the high half's word — and the 27 programs whose `src_ip6_hi`
comparison has never once been false are 27 programs that could not
see it.

The control arm, which is the load-bearing half
-----------------------------------------------
A near-miss case asserts that a rule did NOT match. A program that
matched nothing would satisfy every one of them, so on its own this
file would be a suite that cannot fail. **Every near-miss is therefore
emitted as a PAIR**: the same policy, and a packet differing only in
the field under test, which must produce the opposite action. The pair
is what distinguishes "the conjunct decided false" from "the rule was
never reached at all", and it is the same reasoning as `ethertype`'s
`_ip_control` family.

The polarity is fixed for the same reason: every policy here is
`drop if <cond>` over `default allow`, so a near-miss expects `allow`
and its match expects `drop`. A vacuous program fails half the file.

What is deliberately NOT here
-----------------------------
  * `K` false in `(v4_ok && 1)` — the literal `1` of a rule with a
    constant-true tail. Unreachable by construction, not by generation;
    a case for it cannot exist.
  * `rc == BPF_FIB_LKUP_RET_BLACKHOLE`/`_UNREACHABLE`/`_PROHIBIT`,
    both arms, 17 programs. Master's routing work calls
    `bpf_fib_lookup` and these are its error returns. Under
    `BPF_PROG_RUN` the lookup answers from the host's own FIB, so
    reaching them means installing blackhole/prohibit routes on the
    oracle host — a property of the MACHINE, not of the packet. It
    belongs to the wire oracle on the rig; generating a packet for it
    here would produce a case that passes for the wrong reason.
"""
from __future__ import annotations
from typing import Iterable, Iterator

from .common import Candidate, slug

# Every policy in this file is `drop if <cond>` over `default allow`,
# so the two arms of the conjunct under test map onto two different XDP
# actions and neither can be produced by a vacuous program.
_DEFAULT = "default allow\n"


def _policy(rule: str) -> str:
  """One `@xdp(eth0)` block: the rule under test, then default allow."""
  return f"@xdp(eth0)\n{rule}\n{_DEFAULT}"


def _tier2(guard: str, cond: str) -> str:
  """A Tier 2 function whose guard is an ENCLOSING `if`.

  Not a stylistic choice. A rule-level `pkt.icmp6.type in 133..137`
  needs its `pkt.proto == icmp6` guard in the same condition, and the
  emitter then threads the guard through the conjunction — so the
  operand text is `(icmp6_ok && ...)` and never the bare comparison.
  The two backlog rows written as bare operands
  (`icmp6_type >= K` under `(icmp6_ok && ...)`, and `!(tcp_ack)` under
  `((tcp_syn) && ((!(tcp_ack))))`) come from Tier 2 bodies, where the
  guard is a separate statement and the inner condition stands alone.
  Reproducing the construct means reproducing the shape that emits it.
  """
  return (
    "@xdp(eth0)\n"
    "def filter(pkt):\n"
    f"  if {guard}:\n"
    f"    if {cond}:\n"
    "      drop\n"
    "  allow\n"
  )


def _case(
  name: str, fw: str, builder: str, action: str, note: str,
  tags: list[str],
) -> Candidate:
  """Render one single-packet .pkt."""
  lines = [
    f'name: "{name}"\n',
    "source_fw: |\n",
    *(f"  {ln}\n" for ln in fw.splitlines()),
    *(f"# {ln}\n" for ln in note.splitlines()),
    "test_packet:\n",
    f"  builder: {builder}\n",
    "expected:\n  compiles: true\n",
    f"  bpf_action: {action}\n",
  ]
  return Candidate(
    name=slug(name), fw_source=fw, pkt_yaml="".join(lines),
    expected_action=action, rationale=name, tags=tags,
  )


def _pair(
  label: str, rule: str, operand: str, miss_builder: str,
  miss_why: str, hit_builder: str, tags: list[str],
  fw: str | None = None,
) -> Iterator[Candidate]:
  """The near-miss and its control, always together.

  `miss_builder` reaches the rule and fails on `operand`; `hit_builder`
  differs only in the field that operand reads and must match. They are
  yielded adjacently and `generate` preserves that order, so a prefix
  of the stream never keeps a near-miss whose control it dropped.

  `rule` is the single-rule form and is the usual case; `fw` overrides
  it with a whole program for the constructs that only a Tier 2 body
  emits, where the guard is a separate statement and the inner
  condition therefore stands alone.
  """
  fw = fw if fw is not None else _policy(rule)
  base = tags + ["near-miss", "operand-coverage"]
  yield _case(
    f"{label}: near miss, {operand} decides false",
    fw, miss_builder, "allow",
    note=(
      f"Reaches the rule and fails ONLY on `{operand}`. {miss_why}\n"
      "That arm had never been taken by any corpus case: the corpus "
      "sends packets that match this rule, and packets that fail at "
      "the first conjunct and never evaluate this one."
    ),
    tags=base + ["false-arm"],
  )
  yield _case(
    f"{label}: control, {operand} decides true",
    fw, hit_builder, "drop",
    note=(
      f"The control for the case above. Same policy, and the only "
      f"difference is the field `{operand}` reads — so it must produce "
      "the OPPOSITE action.\n"
      "Without this a program that matched nothing at all would "
      "satisfy the near-miss and the pair would be untestable."
    ),
    tags=base + ["control", "true-arm"],
  )


# --- TCP flags -------------------------------------------------------
#
# `(l4_ok && tcp_<flag>)` with the flag arm never false. Each near-miss
# is a real TCP segment with that one bit clear; a segment with NO
# flags at all would be a second difference (nothing on a wire carries
# an all-zero flags byte), so each carries a different flag instead.

_FLAG_MISS = {
  "ack": "syn=true",
  "fin": "ack=true",
  "psh": "ack=true",
  "urg": "ack=true",
  "ece": "ack=true",
  "cwr": "ack=true",
  "rst": "ack=true",
  "syn": "ack=true",
}


def _tcp_flag_clear() -> Iterator[Candidate]:
  """A TCP segment that reached the flag test with the flag CLEAR."""
  for flag, other in _FLAG_MISS.items():
    yield from _pair(
      f"tcp {flag}",
      f"drop if pkt.proto == tcp and pkt.tcp.{flag}",
      f"tcp_{flag}",
      f"tcp({other}, dst_port=80)",
      f"A TCP segment with {flag.upper()} clear (and "
      f"{other.split('=')[0].upper()} set, so it is a segment a wire "
      "actually carries). v4_ok, proto and l4_ok all decide true and "
      f"the rule falls to `{flag}`.",
      f"tcp({flag}=true, dst_port=80)",
      ["tcp-flags"],
    )


def _tcp_flag_negated() -> Iterator[Candidate]:
  """`not pkt.tcp.X`, whose false arm needs the flag SET.

  The largest single row in the backlog: `!((l4_ok && tcp_syn))` false,
  never taken across 100 programs. `not pkt.tcp.syn` is how every
  "established traffic only" rule is written, so the arm nothing has
  ever taken is the one a SYN takes — the packet the rule exists to
  treat differently.
  """
  yield from _pair(
    "not tcp syn",
    "drop if pkt.proto == tcp and not pkt.tcp.syn",
    "!((l4_ok && tcp_syn))",
    "tcp(syn=true, dst_port=80)",
    "A SYN segment. The negation decides false for the first time in "
    "100 programs that contain it — every one written as `established "
    "traffic only`, where a SYN is the packet the rule is about.",
    "tcp(ack=true, dst_port=80)",
    ["tcp-flags", "negation"],
  )
  yield from _pair(
    "syn without ack",
    "",
    "!(tcp_ack)",
    "tcp(syn=true, ack=true, dst_port=80)",
    "A SYN-ACK: the flag pair that separates a connection ATTEMPT "
    "from the reply to one. Treating it as an attempt makes every "
    "established conversation look new, which is the defect the "
    "`and not` in that rule exists to prevent.",
    "tcp(syn=true, dst_port=80)",
    ["tcp-flags", "negation", "tier2"],
    fw=_tier2("pkt.proto == tcp", "pkt.tcp.syn and not pkt.tcp.ack"),
  )


# --- port ranges -----------------------------------------------------


def _port_bounds() -> Iterator[Candidate]:
  """Range and ordered-comparison tests, probed AT their bounds.

  `dst_port >= 5000 && dst_port <= 6000` has never had its upper
  comparison decide false in any of the 10 programs that contain it.
  An emitter that dropped the upper bound — or wrote `<` for `<=` —
  passes every case that only ever sends 5500.
  """
  yield from _pair(
    "port range above",
    "drop if pkt.proto == tcp and pkt.dst_port in 5000..6000",
    "dst_port <= K",
    "tcp(dst_port=6001, syn=true)",
    "One port above the range. The lower comparison decides true and "
    "the upper one decides false — the first time it has decided "
    "anything but true.",
    "tcp(dst_port=6000, syn=true)",
    ["ports", "range"],
  )
  yield from _pair(
    "port range below",
    "drop if pkt.proto == tcp and pkt.dst_port in 5000..6000",
    "dst_port >= K",
    "tcp(dst_port=4999, syn=true)",
    "One port below the range, which short-circuits before the upper "
    "comparison is evaluated at all.",
    "tcp(dst_port=5000, syn=true)",
    ["ports", "range"],
  )
  yield from _pair(
    "port strictly above",
    "drop if pkt.proto == tcp and pkt.dst_port > 49152",
    "dst_port > K",
    "tcp(dst_port=49152, syn=true)",
    "Exactly the bound. `>` is strict, so this is the one port that "
    "distinguishes `>` from `>=` — and no case had ever sent it.",
    "tcp(dst_port=49153, syn=true)",
    ["ports", "boundary"],
  )
  yield from _pair(
    "port not in list",
    "drop if pkt.proto == tcp and not (pkt.dst_port == 22 "
    "or pkt.dst_port == 80)",
    "!(((l4_ok && (dst_port == K)) || (l4_ok && (dst_port == K))))",
    "tcp(dst_port=22, syn=true)",
    "A port that IS in the negated list, so the disjunction decides "
    "true and the negation false. Every case so far sent a port in "
    "neither.",
    "tcp(dst_port=443, syn=true)",
    ["ports", "negation"],
  )


def _udp_conjunction() -> Iterator[Candidate]:
  """The `if`-level row operand resolution explained.

  `((v4_ok||v6_ok) && proto==UDP) && (l4_ok && dst_port==K)` had its
  TRUE arm never taken across 14 programs, and at operand level every
  one of its conjuncts is covered in BOTH directions. So nothing is
  unreachable — the CONJUNCTION simply never held. This is the case
  that was owed: a UDP datagram on the port, and the two near-misses
  that fail on one conjunct each.
  """
  rule = "drop if pkt.proto == udp and pkt.dst_port == 53"
  fw = _policy(rule)
  tags = ["udp", "conjunction", "near-miss", "operand-coverage"]
  yield _case(
    "udp on another port fails only the port conjunct",
    fw, "udp(dst_port=54, src_port=51000)", "allow",
    note="Right family, right proto, wrong port: the last conjunct "
         "decides false and nothing before it does.",
    tags=tags + ["false-arm"],
  )
  # The control for BOTH near-misses in this family, and deliberately
  # between them: `generate` yields families in order and a prefix of
  # the stream must never end up holding a near-miss whose control it
  # dropped.
  yield _case(
    "udp on the matched port: the conjunction finally holds",
    fw, "udp(dst_port=53, src_port=51000)", "drop",
    note=(
      "The whole condition true. Operand coverage proved every "
      "conjunct of this shape already decided both ways in the 14 "
      "programs that contain it, so the never-taken TRUE arm was a "
      "missing CASE and not a missing capability — this is it."
    ),
    tags=tags + ["true-arm", "control"],
  )
  yield _case(
    "tcp on the matched port fails only the proto conjunct",
    fw, "tcp(dst_port=53, syn=true)", "allow",
    note="Right family, right port, wrong proto: the rule short-"
         "circuits at `proto` and never reads dst_port.",
    tags=tags + ["false-arm"],
  )


# --- IPv6 address halves ---------------------------------------------
#
# The second-largest row, and the one with a mutation already waiting
# for it. A 128-bit compare is emitted as two 64-bit compares threaded
# through `&&`; 27 programs have never had the HIGH half decide false,
# so an emitter that compared the low half twice would pass all of
# them. `selftest.CATALOGUE`'s `ipv6_low_word_aliased` is exactly that
# defect.

_V6_ONES = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
# Agrees with _V6_ONES in the low 64 bits, differs in the high 64.
_V6_LOW_ONLY = "2001:db8::ffff:ffff:ffff:ffff"
# Agrees in the high 64 bits, differs in the low 64.
_V6_HIGH_ONLY = "ffff:ffff:ffff:ffff::1"


def _ipv6_halves() -> Iterator[Candidate]:
  """Addresses that agree in one 64-bit half and differ in the other."""
  yield from _pair(
    "src ip6 high half",
    f"drop if pkt.src_ip6 == {_V6_ONES}",
    "src_ip6_hi == K",
    f'tcp6(src_ip="{_V6_LOW_ONLY}", dst_port=80)',
    "The LOW 64 bits are all ones and match; the high 64 do not. The "
    "high comparison decides false for the first time in the 27 "
    "programs that contain it — and a program that compared the low "
    "half twice would pass every one of them.",
    f'tcp6(src_ip="{_V6_ONES}", dst_port=80)',
    ["ipv6", "address"],
  )
  yield from _pair(
    "src ip6 low half",
    f"drop if pkt.src_ip6 == {_V6_ONES}",
    "src_ip6_lo == K",
    f'tcp6(src_ip="{_V6_HIGH_ONLY}", dst_port=80)',
    "The mirror image: the HIGH 64 bits match, so the first "
    "comparison decides true and the second is reached and decides "
    "false. Both directions are needed — either half alone is "
    "satisfied by an emitter that read the same word twice.",
    f'tcp6(src_ip="{_V6_ONES}", dst_port=80)',
    ["ipv6", "address"],
  )
  yield from _pair(
    "dst ip6 high half",
    "drop if pkt.dst_ip6 == ::1",
    "dst_ip6_hi == K",
    'tcp6(dst_ip="2001:db8::1", dst_port=80)',
    "The loopback address is all-zero in its high half and 1 in its "
    "low half, so an address whose low half is also 1 reaches the "
    "high comparison and fails there.",
    'tcp6(dst_ip="::1", dst_port=80)',
    ["ipv6", "address"],
  )
  yield from _pair(
    "dst ip6 low half",
    "drop if pkt.dst_ip6 == ::1",
    "dst_ip6_lo == K",
    'tcp6(dst_ip="::2", dst_port=80)',
    "High half zero and matching, low half 2 against the expected 1 "
    "— the smallest possible difference in the half that is read "
    "second.",
    'tcp6(dst_ip="::1", dst_port=80)',
    ["ipv6", "address"],
  )


def _tier2_local_ipv6() -> Iterator[Candidate]:
  """The same 64-bit split, on a Tier 2 LOCAL rather than a field.

  `addr = pkt.src_ip6` declares a `__u64 fwl_local_addr_hi/_lo` pair
  and the comparison against it is emitted as its own condition, with
  no packet-parse conjunct in front of it. One corpus case reaches it
  and sends the matching address, so both halves had only ever decided
  true — the local path had no negative case at all, in either half.
  """
  fw = (
    "@xdp(eth0)\n"
    "def firewall(pkt):\n"
    "  if pkt.src_ip6 in ::/0:\n"
    "    addr = pkt.src_ip6\n"
    "    if addr == 2001:db8::1:\n"
    "      drop\n"
    "  allow\n"
  )
  yield from _pair(
    "tier2 local ip6 high half",
    "",
    "fwl_local_addr_hi == K",
    'tcp6(src_ip="2001:db9::1", dst_port=80)',
    "Differs from the named address only in the high 64 bits, so the "
    "first comparison of the pair decides false where it had only "
    "ever decided true.",
    'tcp6(src_ip="2001:db8::1", dst_port=80)',
    ["ipv6", "tier2", "local"],
    fw=fw,
  )
  yield from _pair(
    "tier2 local ip6 low half",
    "",
    "fwl_local_addr_lo == K",
    'tcp6(src_ip="2001:db8::2", dst_port=80)',
    "The high half matches and the low half is one greater, which is "
    "the only packet that makes the SECOND comparison decide "
    "anything.",
    'tcp6(src_ip="2001:db8::1", dst_port=80)',
    ["ipv6", "tier2", "local"],
    fw=fw,
  )


# --- ICMPv6 and ICMP -------------------------------------------------


def _icmp6_fields() -> Iterator[Candidate]:
  """ICMPv6 type/code tests reached by the wrong type or code.

  Neighbour discovery is 133..137 and a v6 segment does not work
  without it, so the range test in that rule is the one every real
  policy carries — and its bounds had never been probed.
  """
  yield from _pair(
    "icmp6 type",
    "drop if pkt.proto == icmp6 and pkt.icmp6.type == 128",
    "icmp6_type == K",
    "icmp6(type=129, code=0)",
    "An echo REPLY where the rule names the echo request. proto and "
    "icmp6_ok both decide true and the type comparison is reached.",
    "icmp6(type=128, code=0)",
    ["icmpv6"],
  )
  yield from _pair(
    "icmp6 code",
    "drop if pkt.proto == icmp6 and pkt.icmp6.code == 0",
    "icmp6_code == K",
    "icmp6(type=1, code=4)",
    "Destination unreachable, code 4 (port unreachable) against a "
    "rule naming code 0. The code field is read second and had never "
    "decided false.",
    "icmp6(type=1, code=0)",
    ["icmpv6"],
  )
  yield from _pair(
    "icmp6 type range below",
    "",
    "icmp6_type >= K",
    "icmp6(type=132, code=0)",
    "One below the neighbour-discovery range. The lower bound decides "
    "false and the upper is never evaluated.",
    "icmp6(type=133, code=0)",
    ["icmpv6", "range", "tier2"],
    fw=_tier2("pkt.proto == icmp6", "pkt.icmp6.type in 133..137"),
  )
  yield from _pair(
    "icmp6 type range above",
    "",
    "icmp6_type <= K",
    "icmp6(type=138, code=0)",
    "One above the neighbour-discovery range: the only packet that "
    "makes the UPPER bound decide anything. Deleting `<= 137` from "
    "the emitted condition passes every other ICMPv6 case in the "
    "corpus.",
    "icmp6(type=137, code=0)",
    ["icmpv6", "range", "tier2"],
    fw=_tier2("pkt.proto == icmp6", "pkt.icmp6.type in 133..137"),
  )


def _icmp_fields() -> Iterator[Candidate]:
  """The IPv4 ICMP equivalents, including a negated type."""
  yield from _pair(
    "icmp code",
    "drop if pkt.proto == icmp and pkt.icmp.code == 0",
    "icmp_code == K",
    "icmp(type=3, code=4)",
    "Fragmentation-needed: type 3 code 4, the packet path-MTU "
    "discovery runs on. The rule names code 0, so the code "
    "comparison is reached and decides false.",
    "icmp(type=3, code=0)",
    ["icmp"],
  )
  yield from _pair(
    "icmp type negated",
    "drop if pkt.proto == icmp and pkt.icmp.type != 8",
    "icmp_type != K",
    "icmp(type=8, code=0)",
    "An echo request against `type != 8`. The inequality decides "
    "false for the first time — every case so far sent a type that "
    "made it true.",
    "icmp(type=0, code=0)",
    ["icmp"],
  )


# --- IPv4 addresses and protocol -------------------------------------


def _proto_negated() -> Iterator[Candidate]:
  """`proto != IPPROTO_TCP` reached by a TCP packet."""
  yield from _pair(
    "proto negated",
    "drop if pkt.proto != tcp",
    "proto != IPPROTO_TCP",
    "tcp(dst_port=80, syn=true)",
    "A TCP segment against `proto != tcp`. The family conjunct "
    "decides true and the inequality decides false — which is the "
    "only packet that tells `!=` from a constant.",
    "udp(dst_port=53, src_port=51000)",
    ["proto", "negation"],
  )


def _ipv4_addresses() -> Iterator[Candidate]:
  """A negated address, and the multicast test whose TRUE arm is new.

  `src_ip != K` is the one row in the backlog with BOTH arms never
  taken, so its program was never reached at all. `(dst_ip & K) == K`
  is the opposite: it is a `dst_ip in 224.0.0.0/4` test whose TRUE arm
  no case has taken, and multicast is not exotic on the network this
  box goes into — mDNS alone puts 224.0.0.251 on the wire constantly.
  """
  yield from _pair(
    "src ip negated",
    "drop if pkt.src_ip != 8.8.8.8",
    "src_ip != K",
    'tcp(src_ip="8.8.8.8", dst_port=80)',
    "The one address that makes the inequality false. Both arms of "
    "this operand were never taken, which means no case reached the "
    "rule at all.",
    'tcp(src_ip="1.1.1.1", dst_port=80)',
    ["ipv4", "address", "negation"],
  )
  yield from _pair(
    "dst ip multicast",
    "drop if pkt.dst_ip in 224.0.0.0/4",
    "(dst_ip & K) == K",
    'tcp(dst_ip="223.255.255.255", dst_port=80)',
    "One address below the multicast block — the boundary of the /4, "
    "where an emitter with the wrong mask width answers differently.",
    'tcp(dst_ip="224.0.0.251", dst_port=80)',
    ["ipv4", "address", "multicast"],
  )


# --- VLAN ------------------------------------------------------------


def _vlan_bounds() -> Iterator[Candidate]:
  """VLAN id ranges and priority tests, probed at their edges.

  A tagged frame is the normal case on a trunk port, and both bounds
  of a `vlan_id in 100..199` rule had never decided false.
  """
  yield from _pair(
    "vlan id range above",
    "drop if pkt.vlan_id in 100..199",
    "vlan_id <= K",
    "tcp(vlan_id=200, dst_port=80)",
    "One VLAN above the range. The upper bound decides false for the "
    "first time; deleting it from the emitted condition would drop "
    "every VLAN from 100 upward and no corpus case would notice.",
    "tcp(vlan_id=199, dst_port=80)",
    ["vlan", "range"],
  )
  yield from _pair(
    "vlan id range below",
    "drop if pkt.vlan_id in 100..199",
    "vlan_id >= K",
    "tcp(vlan_id=99, dst_port=80)",
    "One VLAN below the range, short-circuiting before the upper "
    "bound is read.",
    "tcp(vlan_id=100, dst_port=80)",
    ["vlan", "range"],
  )
  yield from _pair(
    "vlan priority equality",
    "drop if pkt.vlan_priority == 3",
    "vlan_priority == K",
    "tcp(vlan_id=10, vlan_priority=4, dst_port=80)",
    "A tagged frame whose PCP is one above the named value. The "
    "priority field is three bits at the top of the TCI and a shift "
    "off by one reads a different one — which is `vlan_priority_off_"
    "by_one_shift` in the mutation catalogue.",
    "tcp(vlan_id=10, vlan_priority=3, dst_port=80)",
    ["vlan", "priority"],
  )
  yield from _pair(
    "vlan priority threshold",
    "drop if pkt.vlan_priority >= 5",
    "vlan_priority >= K",
    "tcp(vlan_id=10, vlan_priority=4, dst_port=80)",
    "One below the threshold: the boundary that separates `>= 5` "
    "from `> 4` read off a three-bit field.",
    "tcp(vlan_id=10, vlan_priority=5, dst_port=80)",
    ["vlan", "priority"],
  )


FAMILIES = (
  _tcp_flag_clear, _tcp_flag_negated, _port_bounds, _udp_conjunction,
  _ipv6_halves, _tier2_local_ipv6, _icmp6_fields, _icmp_fields,
  _proto_negated,
  _ipv4_addresses, _vlan_bounds,
)


def generate(target=None) -> Iterable[Candidate]:
  """Yield every family in order, each near-miss next to its control.

  Deliberately NOT the round-robin the other strategies use. There a
  prefix of the stream should sample every family; here a near-miss
  without its control is a case that cannot fail, so keeping the two
  adjacent outranks sampling breadth under `corpus-mint --count`.
  `--stride` can still split a pair and this generator cannot see that
  it happened — mint this strategy whole.
  """
  for family in FAMILIES:
    yield from family()
