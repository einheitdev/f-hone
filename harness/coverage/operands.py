"""Operand-level coverage: which CONJUNCT never decided.

`branches.py` resolves at the `if` statement, so a rule whose
condition is

    (((v4_ok || v6_ok) && (proto == IPPROTO_TCP))
      && (l4_ok && (dst_port == 22)))

counts as ONE branch with two outcomes. Both are covered by any
corpus at all, and the instrument then reports the whole rule as
measured while saying nothing about which of its six operands has
ever been false. Everything reachable at `if` resolution is covered
and the delta has read 0 since; this is the increment that reopens it.

The two constraints that shaped `branches.py` still hold
-------------------------------------------------------
**The condition text is never modified.** The obvious form —
`if (FWL_BR(k, a) && FWL_BR(k+2, b))` — is unusable in BPF: the
verifier narrows a packet pointer only when the branch tests the
comparison DIRECTLY, so materialising `(void *)(eth + 1) <= data_end`
into a register destroys the narrowing and every program is rejected.
Nothing here rewrites a condition. The original `if` is left byte for
byte as the compiler emitted it.

**Counters stay in the global array** in `.data.fwlbrcov`, not a map.
A map read costs a lookup and a NULL test per site, and a few hundred
extra probes would multiply the verifier's state exploration.

How, then
---------
A PROBE BLOCK is inserted immediately before the `if`, and it mirrors
the condition's operator tree as nested `if`s:

    { if (a) { hit(a_T);
                 if (b) hit(b_T); else hit(b_F); }
      else hit(a_F); }
    if (a && b) { ...unchanged... }

Three properties follow from the nesting, and each one is the reason
a flatter design would be wrong:

1. **It measures SHORT-CIRCUIT coverage, not operand values.** `b` is
   probed only where the real condition would have evaluated it. A
   flat `if (a) ...; if (b) ...;` pair would report `b` covered on
   packets that never reached it — an over-report, and coverage that
   over-reports is worse than none.
2. **It is safe where a flat probe would be rejected.** In
   `st && now - st->ts < K` the second operand is only well-defined
   under the first. The nesting reproduces the guard, so the probe is
   as safe as the original.
3. **The root operand's counters must equal the `if`'s own.** They
   are the same predicate evaluated twice in the same scope, so any
   disagreement means the probe changed the program. That is a
   per-site control arm, and it is checked rather than assumed.

What is refused, loudly
-----------------------
An operand is probed only when evaluating it twice is provably
harmless. Anything with a function call, a statement expression, a
pointer dereference, a subscript, or `data_end` in it is NOT probed —
a call could have side effects, and a second `bpf_map_lookup_elem`
would both cost and, for a map with side effects, lie. Those operands
are counted and named as `unprobeable`, never silently dropped: an
operand nobody measured must not read as an operand nobody needs.

`else if` is NOT refused, and used to be. It was the largest refusal
reason in every sweep — 6,810 condition instances, the emitter's v6
dispatch, more than dereferences and calls together — on the ground
that there is no statement position between `else` and `if`. That had
stopped being true: `branches._arm` already rewrites `else if (c) S`
into `else {hit; if (c) S }` so the arm's own counter has somewhere to
live, and the probe goes after that counter. Only the ORDER of two
edits at one offset had to say so, and the per-site control (the
probe's root counters against the branch's own) is what proves it
landed in the arm rather than beside it.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from .branches import (
  COVERAGE_ARRAY, InstrumentError, _match_paren, _skip_literal,
  _skip_trivia, normalize,
)


@dataclass(frozen=True)
class OperandSite:
  """One node of one condition's `&&`/`||` tree."""

  # Slot base within the operand region. 2*index counts true,
  # 2*index+1 counts false.
  index: int
  # The operand text, verbatim, whitespace-collapsed.
  text: str
  # Depth in the operator tree; 0 is the whole condition.
  depth: int
  # The `if` this operand belongs to, as its whitespace-collapsed
  # condition — so a report can say which rule the conjunct is in.
  condition: str
  # 1-based line of the owning `if`.
  line: int

  @property
  def key(self) -> str:
    """Cross-program identity: the construct, literals normalised."""
    return normalize(self.text)

  @property
  def is_root(self) -> bool:
    """True for the node that is the whole condition.

    Its counters must match the enclosing `if`'s exactly; that is the
    instrument's per-site control.
    """
    return self.depth == 0


@dataclass(frozen=True)
class Unprobeable:
  """A condition this pass declined to decompose, and why.

  A separate type rather than an omission. An operand nobody measured
  must not read as an operand nobody needs — that is the green-wall
  shape, one level down.
  """

  condition: str
  line: int
  reason: str


# --- the operator tree ------------------------------------------------

@dataclass
class _Node:
  """A parsed condition: a leaf, or an `&&`/`||` over children."""

  text: str
  op: str = ""           # "&&", "||", or "" for a leaf
  kids: list = field(default_factory=list)


_WS = re.compile(r"\s+")


def _collapse(text: str) -> str:
  return _WS.sub(" ", text.strip())


def _split_top(text: str, op: str) -> list[str]:
  """Split on `op` at paren depth 0, honouring strings and comments."""
  parts: list[str] = []
  depth = 0
  start = 0
  i = 0
  n = len(text)
  while i < n:
    ch = text[i]
    if ch in "\"'":
      i = _skip_literal(text, i)
      continue
    if text.startswith("//", i) or text.startswith("/*", i):
      i = _skip_trivia(text, i)
      continue
    if ch in "([{":
      depth += 1
    elif ch in ")]}":
      depth -= 1
    elif depth == 0 and text.startswith(op, i):
      parts.append(text[start:i])
      i += 2
      start = i
      continue
    i += 1
  parts.append(text[start:])
  return parts


def _strip_parens(text: str) -> str:
  """Remove one redundant outer paren pair, if there is one."""
  text = text.strip()
  while (
    len(text) >= 2 and text[0] == "(" and text[-1] == ")"
    and _match_paren(text, 0) == len(text)
  ):
    text = text[1:-1].strip()
  return text


def parse_condition(text: str) -> _Node:
  """Build the `&&`/`||` tree for one condition.

  `&&` binds tighter than `||`, so the split order is `||` first. The
  emitter parenthesises heavily, which makes this reliable in
  practice, but the precedence is honoured rather than relied upon.
  """
  body = _strip_parens(text)
  for op in ("||", "&&"):
    parts = _split_top(body, op)
    if len(parts) > 1:
      return _Node(
        text=_collapse(body), op=op,
        kids=[parse_condition(p) for p in parts],
      )
  return _Node(text=_collapse(body))


# --- what may be probed twice ----------------------------------------

# A call, a statement expression, a dereference, a subscript, or a
# packet bound. Each is a reason a second evaluation is not free.
_CALL = re.compile(r"\b[A-Za-z_]\w*\s*\(")
_REFUSALS = (
  ("->", "dereferences a pointer"),
  ("{", "contains a statement expression"),
  ("[", "subscripts"),
  ("data_end", "tests a packet bound"),
  ("*", "dereferences or multiplies"),
)


def probeable(text: str) -> str:
  """"" when `text` may be evaluated a second time, else the reason.

  Deliberately conservative. The cost of refusing a safe operand is a
  reported gap; the cost of probing an unsafe one is a program that
  behaves differently from the one the compiler emitted, which is the
  failure this whole instrument exists to avoid.
  """
  for token, reason in _REFUSALS:
    if token in text:
      return reason
  if _CALL.search(text):
    return "calls a function, which may have side effects"
  return ""


def tree_probeable(node: _Node) -> str:
  """"" when every node of the tree may be probed, else the reason."""
  if not node.op:
    return probeable(node.text)
  for kid in node.kids:
    why = tree_probeable(kid)
    if why:
      return why
  return probeable(node.text)


# --- emitting the probe block ----------------------------------------

def _hit(slot: int) -> str:
  """One counter statement, in the operand region of the array."""
  return f"{COVERAGE_ARRAY}[{slot}]++;"


def _emit_node(
  node: _Node, sites: list, base: int, depth: int, condition: str,
  line: int, on_true: str, on_false: str,
) -> str:
  """Probe `node`, then run `on_true` or `on_false`.

  A continuation, not a nesting of independent probes, and the
  difference is the whole design. Each LEAF is tested exactly once,
  in short-circuit order: `&&` threads its tail into the head's true
  continuation, `||` into the false one. So an operand is counted
  only where the real condition would have evaluated it, which is
  what makes this short-circuit coverage. A flat probe per operand
  would report the tail of `l4_ok && dst_port == K` as covered on
  every packet that never had an L4 header.

  Only leaves get counters. The interior nodes' truth values are
  compositions of the leaves', and the ROOT's is recorded by the
  caller through `on_true`/`on_false` — which is the control: it has
  to equal the enclosing `if`'s own counters.
  """
  if not node.op:
    index = len(sites)
    sites.append(OperandSite(
      index=index, text=node.text, depth=depth,
      condition=condition, line=line,
    ))
    return (
      f"if ({node.text}) {{ {_hit(base + 2 * index)} {on_true} }} "
      f"else {{ {_hit(base + 2 * index + 1)} {on_false} }}"
    )
  head, *rest = node.kids
  # The remainder of an n-ary chain is a node of the same operator, so
  # `a && b && c` threads as `a && (b && c)`.
  if len(rest) == 1:
    tail_node = rest[0]
  else:
    tail_node = _Node(
      text=_collapse(f" {node.op} ".join(k.text for k in rest)),
      op=node.op, kids=rest,
    )
  tail = _emit_node(
    tail_node, sites, base, depth + 1, condition, line,
    on_true, on_false,
  )
  if node.op == "&&":
    return _emit_node(
      head, sites, base, depth + 1, condition, line, tail, on_false,
    )
  return _emit_node(
    head, sites, base, depth + 1, condition, line, on_true, tail,
  )


# Ceiling on one probe block's source size.
#
# The continuation is duplicated into both arms of an `||`, so a
# condition with several `||`s before its tail multiplies the text
# after them. Every condition the emitter produces today has at most
# one leading `||` group and lands around 400 bytes; the guard exists
# so a future one that would multiply is REFUSED and named rather
# than quietly handed to the verifier, where it would arrive as
# "program too large" on a case that used to load.
MAX_PROBE_BYTES = 8000


def probe_block(
  condition: str, base: int, line: int,
) -> tuple[str, list[OperandSite], Unprobeable | None]:
  """The probe statement for one condition, and the sites it counts.

  Returns ("", [], reason) when the condition is not decomposable or
  not safe to evaluate twice. A compound condition that is refused is
  REPORTED; a condition with no `&&`/`||` in it is not refused, it
  simply has nothing to say beyond what the `if` already counts.
  """
  collapsed = _collapse(condition)
  node = parse_condition(collapsed)
  if not node.op:
    return "", [], None
  why = tree_probeable(node)
  if why:
    return "", [], Unprobeable(
      condition=collapsed, line=line, reason=why
    )
  # Slot 0 of this condition is the ROOT: the whole predicate, whose
  # counters must equal the enclosing `if`'s. It is allocated first so
  # the continuation can reference its slots, and it is the control
  # arm — two evaluations of one predicate in one scope that disagree
  # mean the probe changed the program.
  sites: list[OperandSite] = [OperandSite(
    index=0, text=collapsed, depth=0, condition=collapsed, line=line,
  )]
  body = _emit_node(
    node, sites, base, 1, collapsed, line,
    on_true=_hit(base), on_false=_hit(base + 1),
  )
  if len(sites) < 2:
    raise InstrumentError(
      "operand probe produced no leaf sites for a compound condition"
    )
  if len(body) > MAX_PROBE_BYTES:
    return "", [], Unprobeable(
      condition=collapsed, line=line,
      reason=(
        f"probe would be {len(body)} bytes (limit {MAX_PROBE_BYTES}) "
        "— the `||` continuations multiply here"
      ),
    )
  return (
    "{ // hone operand-coverage probe; the `if` below is untouched\n"
    f"  {body}\n"
    "}\n"
  ), sites, None
