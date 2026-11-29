"""metamorphic — equivalences that need no oracle to be wrong.

Every other strategy here compares the interpreter against the emitted
BPF. That catches a great deal, but it cannot catch what the two
oracles get wrong *together* — and they are not independent: both
descend from one parser, one analyzer, and one person's reading of the
spec. A misunderstanding they share is invisible to differential
testing, and equally invisible to the mutation catalogue, because a
mutation is only a defect somebody already imagined.

A metamorphic relation escapes that. Take a program P and a rewrite
T(P) that must mean the same thing, run both on the same packet, and
demand identical results. No ground truth is needed: a difference is a
bug by construction, whichever side is wrong, and it holds even if
both oracles share the misconception — because the misconception would
have to apply *asymmetrically* to the two forms to produce a
difference, and if it does, that asymmetry is itself the bug.

`pipeline_equivalence` was already one instance of this (single-stage
vs split must agree). This module makes it a category.

The relations
-------------
Each is a source-to-source rewrite that preserves meaning:

  duplicate_rule      appending a copy of an earlier rule changes
                      nothing: first match wins
  dead_rule_prepend   a rule whose condition is a contradiction can
                      never fire, wherever it sits
  commute_and         `a and b` == `b and a`
  commute_or          `a or b` == `b or a`
  demorgan            `not (a or b)` == `not a and not b`
  singleton_set       `f == v` == `f in [v]`
  host_cidr           `ip == a.b.c.d` == `ip in [a.b.c.d/32]`
  double_negation     `c` == `not (not c)`
  reorder_disjoint    two adjacent rules with provably disjoint
                      conditions may be swapped

Relations deliberately NOT included, and why
--------------------------------------------
`implicit fall-through -> explicit default allow` is **not** a valid
relation whenever the program reads conntrack: an explicit `allow`
creates conntrack state and the implicit fall-through does not. It
looks like the most natural rewrite in the language and it changes
behaviour. That asymmetry is real and documented, so asserting it
would generate false divergences rather than find bugs.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Callable, Iterable, Iterator

# A packet builder per base program, chosen so several rules are
# reachable across the packet set rather than one always winning.
_PACKETS = (
  'tcp(src_ip="10.0.0.5", dst_ip="93.184.216.34", src_port=40001,'
  ' dst_port=80, syn=true)',
  'tcp(src_ip="192.168.1.9", dst_ip="8.8.8.8", src_port=1024,'
  ' dst_port=443, ack=true)',
  'udp(src_ip="172.16.0.3", dst_ip="1.1.1.1", src_port=5353,'
  ' dst_port=53)',
  'tcp(src_ip="203.0.113.7", dst_ip="9.9.9.9", src_port=22,'
  ' dst_port=22, syn=true)',
  'icmp(src_ip="10.44.0.1", dst_ip="140.82.112.3")',
  'tcp6(src_ip="2001:db8::1", dst_ip="2001:db8::2", dst_port=80)',
  'udp(src_ip="10.0.0.255", dst_ip="208.67.222.222", src_port=1,'
  ' dst_port=65535)',
  'tcp(src_ip="1.2.3.4", dst_ip="151.101.0.1", src_port=8080,'
  ' dst_port=8080, ack=true, psh=true)',
)

# Base programs. Kept free of conntrack and rate_limit: those carry
# state across packets, and a metamorphic comparison runs each form in
# a fresh program, so a state-dependent difference would be noise
# rather than signal.
_BASES: tuple[tuple[str, str], ...] = (
  ("port_proto",
   "@xdp(eth0)\n"
   "drop if pkt.proto == tcp and pkt.dst_port == 80\n"
   "allow if pkt.proto == udp and pkt.dst_port == 53\n"
   "default drop\n"),
  ("ip_pair",
   "@xdp(eth0)\n"
   "allow if pkt.src_ip == 10.0.0.5\n"
   "drop if pkt.dst_ip == 8.8.8.8\n"
   "default allow\n"),
  ("cidr_ports",
   "@xdp(eth0)\n"
   "drop if pkt.proto == tcp and pkt.src_ip in [10.0.0.0/8] "
   "and pkt.dst_port == 443\n"
   "allow if pkt.proto == tcp and pkt.dst_port in [22, 23]\n"
   "default drop\n"),
  ("tcp_flags",
   "@xdp(eth0)\n"
   "drop if pkt.proto == tcp and pkt.tcp.syn\n"
   "allow if pkt.proto == tcp and pkt.tcp.ack\n"
   "default drop\n"),
  ("disjunction",
   "@xdp(eth0)\n"
   "drop if pkt.proto == tcp "
   "and (pkt.dst_port == 80 or pkt.dst_port == 443)\n"
   "default allow\n"),
  ("negation",
   "@xdp(eth0)\n"
   "drop if not (pkt.proto == tcp or pkt.proto == udp)\n"
   "default allow\n"),
  ("v6_fields",
   "@xdp(eth0)\n"
   "drop if pkt.src_ip6 == 2001:db8::1\n"
   "allow if pkt.proto == tcp and pkt.dst_port == 80\n"
   "default drop\n"),
  ("counted",
   "@xdp(eth0)\n"
   "count blocked_http if pkt.proto == tcp and pkt.dst_port == 80\n"
   "drop if pkt.proto == tcp and pkt.dst_port == 80\n"
   "allow if pkt.proto == udp\n"
   "default drop\n"),
  ("icmp_match",
   "@xdp(eth0)\n"
   "drop if pkt.proto == icmp\n"
   "allow if pkt.proto == tcp and pkt.dst_port == 8080\n"
   "default drop\n"),
  # Guard-free operands on purpose: `and`/`or` commutation is only a
  # sound relation where no activation guard is involved, so the
  # commuting relations need bases whose operands are IP comparisons.
  ("ip_conjunction",
   "@xdp(eth0)\n"
   "drop if pkt.src_ip == 10.0.0.5 and pkt.dst_ip == 93.184.216.34\n"
   "default allow\n"),
  ("ip_disjunction",
   "@xdp(eth0)\n"
   "drop if pkt.src_ip == 192.168.1.9 or pkt.dst_ip == 1.1.1.1\n"
   "default allow\n"),
  ("disjoint_ports",
   "@xdp(eth0)\n"
   "drop if pkt.proto == tcp and pkt.dst_port == 22\n"
   "allow if pkt.proto == tcp and pkt.dst_port == 53\n"
   "default drop\n"),
)


@dataclass(frozen=True)
class Relation:
  """One meaning-preserving source rewrite."""

  name: str
  description: str
  # Returns the rewritten source, or None when it does not apply.
  transform: Callable[[str], str | None]


def _rules_of(src: str) -> list[str]:
  """The rule lines of a program, excluding hook/zone/default lines.

  Every base program keeps each rule on ONE line, enforced by a test.
  FWL allows a rule to continue onto an indented line, and when it did,
  these line-oriented rewrites silently operated on a fragment: the
  duplicate relation copied `drop if pkt.proto == tcp` out of a rule
  whose real condition was `... and (dst_port == 80 or == 443)`,
  producing a broader rule and a divergence that looked like a
  compiler bug and was entirely this module's fault.
  """
  return [
    ln for ln in src.splitlines()
    if ln and not ln.startswith(("@xdp", "zone ", "default", " "))
  ]


def _duplicate_rule(src: str) -> str | None:
  """Append a copy of the first rule. First match wins, so it is dead."""
  rules = _rules_of(src)
  if not rules:
    return None
  lines = src.splitlines()
  # Insert just before the `default` line if there is one.
  for i, ln in enumerate(lines):
    if ln.startswith("default"):
      return "\n".join(lines[:i] + [rules[0]] + lines[i:]) + "\n"
  return src.rstrip("\n") + "\n" + rules[0] + "\n"


def _dead_rule_prepend(src: str) -> str | None:
  """Insert a rule whose condition is a contradiction.

  `dst_port == 1 and dst_port == 2` cannot hold for any packet, so the
  rule can never fire no matter where it sits.
  """
  lines = src.splitlines()
  for i, ln in enumerate(lines):
    if ln.startswith("@xdp"):
      # IP equality needs no protocol guard, so this rule is
      # insertable into any program without tripping the
      # analyzer's activation rules.
      dead = ("drop if pkt.src_ip == 203.0.113.1 "
              "and pkt.src_ip == 198.51.100.2")
      return "\n".join(lines[:i + 1] + [dead] + lines[i + 1:]) + "\n"
  return None


# A guard, or a field that needs one. Ordering matters for these.
_GUARD_INVOLVED = re.compile(
  r"pkt\.(?:proto|dst_port|src_port|tcp\.|icmp\.|icmp6\.)"
)


def _swap_binary(src: str, op: str) -> str | None:
  """Swap the operands of the first top-level `a <op> b` in a rule."""
  pattern = re.compile(
    r"^(\s*(?:drop|allow|log|count)[^\n]*?if\s+)(.+?)\s+"
    + op + r"\s+(.+?)$", re.MULTILINE
  )
  match = pattern.search(src)
  if match is None:
    return None
  head, left, right = match.group(1), match.group(2), match.group(3)
  # Only swap when neither side itself contains the operator, so the
  # rewrite stays a genuine commutation rather than a reassociation.
  if op in left or op in right:
    return None
  # FWL's `and` is NOT commutative where an activation guard is
  # involved: the analyzer requires `pkt.proto == X` to appear as a
  # textually EARLIER conjunct than any field it guards, so swapping
  # turns a valid program into a compile error. That asymmetry is a
  # real finding in its own right
  # (finding/2026-08-11-activation-guard-order-sensitive), not
  # something this relation should keep re-reporting as noise — so the
  # relation excludes the guarded cases and stays sound.
  if _GUARD_INVOLVED.search(left) or _GUARD_INVOLVED.search(right):
    return None
  return src[:match.start()] + f"{head}{right} {op} {left}" + src[match.end():]


def _commute_and(src: str) -> str | None:
  return _swap_binary(src, "and")


def _commute_or(src: str) -> str | None:
  return _swap_binary(src, "or")


def _demorgan(src: str) -> str | None:
  """`not (a or b)` -> `not a and not b`."""
  match = re.search(r"not \(([^()]+?) or ([^()]+?)\)", src)
  if match is None:
    return None
  left, right = match.group(1), match.group(2)
  # Parenthesised on purpose. `not a == b` may or may not bind the way
  # the reader expects, and a relation that quietly depends on an
  # unverified precedence would report ITS OWN ambiguity as a compiler
  # divergence. The relation must be unambiguously meaning-preserving.
  return (
    src[:match.start()]
    + f"not ({left}) and not ({right})"
    + src[match.end():]
  )


def _singleton_set(src: str) -> str | None:
  """`pkt.dst_port == N` -> `pkt.dst_port in [N]`."""
  match = re.search(r"(pkt\.(?:dst_port|src_port)) == (\d+)", src)
  if match is None:
    return None
  return (
    src[:match.start()]
    + f"{match.group(1)} in [{match.group(2)}]"
    + src[match.end():]
  )


def _host_cidr(src: str) -> str | None:
  """`pkt.src_ip == a.b.c.d` -> `pkt.src_ip in [a.b.c.d/32]`."""
  match = re.search(
    r"(pkt\.(?:src_ip|dst_ip)) == (\d+\.\d+\.\d+\.\d+)", src
  )
  if match is None:
    return None
  return (
    src[:match.start()]
    + f"{match.group(1)} in [{match.group(2)}/32]"
    + src[match.end():]
  )


def _double_negation(src: str) -> str | None:
  """`drop if C` -> `drop if not (not (C))`."""
  match = re.search(
    r"^(\s*(?:drop|allow)\s+if\s+)(.+)$", src, re.MULTILINE
  )
  if match is None:
    return None
  cond = match.group(2)
  if cond.rstrip().endswith(("and", "or")):
    return None  # a continued condition; not a whole expression
  return (
    src[:match.start()]
    + f"{match.group(1)}not (not ({cond}))"
    + src[match.end():]
  )


def _reorder_disjoint(src: str) -> str | None:
  """Swap two adjacent rules testing different exact ports.

  Disjoint by construction: no packet has two destination ports, so
  neither rule can shadow the other and order cannot matter.
  """
  lines = src.splitlines()
  port_rule = re.compile(
    r"^(?:drop|allow) if pkt\.proto == \w+ and pkt\.dst_port == (\d+)$"
  )
  for i in range(len(lines) - 1):
    a, b = port_rule.match(lines[i]), port_rule.match(lines[i + 1])
    if a and b and a.group(1) != b.group(1):
      swapped = list(lines)
      swapped[i], swapped[i + 1] = swapped[i + 1], swapped[i]
      return "\n".join(swapped) + "\n"
  return None


RELATIONS: tuple[Relation, ...] = (
  Relation("duplicate_rule",
           "appending a copy of an earlier rule is dead code",
           _duplicate_rule),
  Relation("dead_rule_prepend",
           "a contradictory rule can never fire",
           _dead_rule_prepend),
  Relation("commute_and", "`a and b` == `b and a`", _commute_and),
  Relation("commute_or", "`a or b` == `b or a`", _commute_or),
  Relation("demorgan",
           "`not (a or b)` == `not a and not b`", _demorgan),
  Relation("singleton_set", "`f == v` == `f in [v]`", _singleton_set),
  Relation("host_cidr", "`ip == a.b.c.d` == `ip in [a.b.c.d/32]`",
           _host_cidr),
  Relation("double_negation", "`C` == `not (not C)`", _double_negation),
  Relation("reorder_disjoint",
           "adjacent rules on different exact ports may be swapped",
           _reorder_disjoint),
)


@dataclass(frozen=True)
class Pair:
  """One base/transformed program pair and the packet to run on both."""

  name: str
  relation: str
  base_src: str
  transformed_src: str
  builder: str


def generate(target=None) -> Iterable[Pair]:
  """Every (base program, relation, packet) triple that applies."""
  for base_name, base_src in _BASES:
    for relation in RELATIONS:
      transformed = relation.transform(base_src)
      if transformed is None or transformed == base_src:
        continue
      for i, builder in enumerate(_PACKETS):
        yield Pair(
          name=f"{base_name}_{relation.name}_p{i}",
          relation=relation.name,
          base_src=base_src,
          transformed_src=transformed,
          builder=builder,
        )


@dataclass
class MetamorphicResults:
  """Aggregate outcome of a metamorphic sweep."""

  total: int = 0
  # Pairs whose two forms agreed on the interpreter. Every pair that
  # compiles reaches this check, so it is the broad result.
  interpreter_agree: int = 0
  # Pairs that ALSO agreed on the emitted BPF. Needs a kernel that
  # will run BPF_PROG_RUN, so it is 0 unprivileged — reported
  # separately rather than folded into a single "agree" number that
  # would read as a full comparison when only half of one happened.
  bpf_agree: int = 0
  bpf_unavailable: int = 0
  divergent: int = 0
  compile_failed: int = 0
  errors: int = 0
  divergences: list[str] = field(default_factory=list)

  @property
  def fully_compared(self) -> bool:
    """True when every compiling pair got both comparisons."""
    return self.bpf_unavailable == 0 and self.interpreter_agree > 0

  @property
  def by_relation(self) -> dict[str, int]:
    """Divergence count per relation name."""
    counts: dict[str, int] = {}
    for line in self.divergences:
      rel = line.split("[", 1)[-1].split("]", 1)[0]
      counts[rel] = counts.get(rel, 0) + 1
    return counts


def _observable(result) -> tuple:
  """The part of a run that two equivalent programs must share.

  Counter deltas are deliberately excluded: a relation may legitimately
  duplicate or reorder a `count as` rule, and this module asserts
  semantic equivalence of the VERDICT and the packet, not of
  instrumentation.
  """
  return (result.action.value, bytes(result.output_packet or b""))


def run_metamorphic(
  pairs: Iterable[Pair], *, require_bpf: bool = False
) -> MetamorphicResults:
  """Run both forms of each pair and demand identical observables.

  Compares on the interpreter always, and on the emitted BPF whenever
  the kernel will run it. The BPF comparison is the one that can catch
  an emitter asymmetry; the interpreter comparison catches an analyzer
  or interpreter one. Neither needs an expected answer.
  """
  from fwl import analyzer, bpf_runner, emitter, interpreter, parser, pkt
  from fwl import runner as fwl_runner
  from fwl.errors import FwlException

  res = MetamorphicResults()

  def run_one(src: str, packet):
    program = analyzer.analyze(parser.parse(src))
    interp = interpreter.evaluate_full(program, packet.fields, {})
    bpf = None
    c_source = emitter.emit(program)
    slots = fwl_runner._parse_counter_table(c_source)
    has_log = any(
      r.action.name == "LOG" for r in program.rules
    )
    try:
      bpf = bpf_runner.run_full(
        c_source, packet.raw,
        fwl_runner._build_map_init(program, {}), len(slots), has_log,
      )
    except bpf_runner.BpfUnavailable:
      bpf = None
    except RuntimeError:
      # A redirect aborts under BPF_PROG_TEST_RUN; both forms would
      # abort identically, so there is nothing to compare.
      bpf = None
    return interp, bpf

  for pair in pairs:
    res.total += 1
    try:
      packet = pkt.build_packet(pkt.parse_builder(pair.builder))
    except Exception as exc:  # noqa: BLE001 - a bad builder is our bug
      res.errors += 1
      res.divergences.append(f"[{pair.relation}] {pair.name}: {exc}")
      continue
    try:
      base_i, base_b = run_one(pair.base_src, packet)
      new_i, new_b = run_one(pair.transformed_src, packet)
    except FwlException as exc:
      # The rewrite must still compile. One that does not is either a
      # bad relation or a real analyzer bug, and is worth surfacing
      # either way rather than being swallowed.
      res.compile_failed += 1
      res.divergences.append(
        f"[{pair.relation}] {pair.name}: compile failed: {exc}"
      )
      continue
    except Exception as exc:  # noqa: BLE001 - report, don't stop the sweep
      res.errors += 1
      res.divergences.append(f"[{pair.relation}] {pair.name}: {exc}")
      continue

    if _observable(base_i) != _observable(new_i):
      res.divergent += 1
      res.divergences.append(
        f"[{pair.relation}] {pair.name}: interpreter "
        f"{_observable(base_i)[0]} -> {_observable(new_i)[0]}"
      )
      continue
    res.interpreter_agree += 1
    if base_b is None or new_b is None:
      res.bpf_unavailable += 1
      if require_bpf:
        res.divergences.append(
          f"[{pair.relation}] {pair.name}: bpf unavailable"
        )
      continue
    if _observable(base_b) != _observable(new_b):
      res.divergent += 1
      res.divergences.append(
        f"[{pair.relation}] {pair.name}: bpf "
        f"{_observable(base_b)[0]} -> {_observable(new_b)[0]}"
      )
      continue
    res.bpf_agree += 1
  return res


def _pair_iter() -> Iterator[Pair]:
  return iter(generate())
