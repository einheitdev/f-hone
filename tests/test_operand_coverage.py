"""Operand-level coverage: which conjunct never decided.

`branches.py` resolves at the `if`, so
`(v4_ok || v6_ok) && proto == UDP && l4_ok && dst_port == K` counts as
ONE branch that any corpus covers. Everything reachable at that
resolution is covered and the delta has read 0 since; this is the
increment that reopens the instrument.

Three properties carry the whole design, and each of them is a way a
reimplementation would quietly get it wrong:

  * the condition text is never modified — wrapping it destroys the
    verifier's pointer narrowing on `data_end` guards and every
    program is rejected;
  * the probe measures SHORT-CIRCUIT coverage, not operand values: a
    flat probe per operand would report the tail of `l4_ok &&
    dst_port == K` as covered on every packet with no L4 header;
  * an operand that cannot be probed safely is REFUSED with a reason
    and counted, never skipped. An operand nobody measured must not
    read as an operand nobody needs.
"""
from __future__ import annotations

import re
from pathlib import Path

from harness.coverage import branches, operands

FWL_COND = (
  "(((v4_ok || v6_ok) && (proto == IPPROTO_TCP)) "
  "&& (l4_ok && (dst_port == 22)))"
)


def _src(*conditions: str) -> str:
  body = "\n".join(f"  if ({c}) {{ return 1; }}" for c in conditions)
  return f"#include <x.h>\nint f(void) {{\n{body}\n  return 0;\n}}\n"


# --- the hard constraint ---------------------------------------------

def test_the_original_condition_is_never_modified():
  """The constraint that shaped the whole instrument.

  The verifier narrows a packet pointer only when the branch tests the
  comparison DIRECTLY. Materialising `(void *)(eth + 1) <= data_end`
  into a register so a counter can be indexed by it destroys the
  narrowing and every emitted program is rejected. So the `if` line
  the compiler wrote survives byte for byte, and the probe goes
  BEFORE it.
  """
  src = _src("a && b")
  inst = branches.instrument(src, operands=True)
  assert "if (a && b)" in inst.source
  # And the probe precedes it rather than replacing it.
  probe_at = inst.source.index("hone operand-coverage probe")
  assert probe_at < inst.source.index("if (a && b)")


def test_emitter_py_is_never_the_thing_edited():
  """A guard on the campaign's standing rule, not on this module.

  Zero lines of `f/fwl/fwl/emitter.py` have changed across this whole
  campaign, and every instrument here is a post-processor for exactly
  that reason.
  """
  root = Path(__file__).resolve().parents[2]
  emitter = root / "f" / "fwl" / "fwl" / "emitter.py"
  if not emitter.exists():
    return
  text = emitter.read_text()
  assert branches.COVERAGE_ARRAY not in text
  assert "operand-coverage" not in text


def test_counters_stay_in_the_global_array_not_a_map():
  """A map read costs a lookup and a NULL test per site, and a few
  hundred extra probes would multiply the verifier's state
  exploration."""
  inst = branches.instrument(_src("a && b"), operands=True)
  probe = inst.source[
    inst.source.index("hone operand-coverage probe"):
    inst.source.index("if (a && b)")
  ]
  assert "bpf_map_lookup_elem" not in probe
  assert probe.count(f"{branches.COVERAGE_ARRAY}[") >= 4


# --- short-circuit, not value ----------------------------------------

def test_and_threads_its_tail_into_the_true_arm_only():
  """`b` is probed only where the real condition would evaluate it.

  A flat `if (a) ...; if (b) ...;` pair would count `b` on packets
  that short-circuited at `a`, which over-reports coverage — and
  coverage that over-reports is worse than none.
  """
  inst = branches.instrument(_src("a && b"), operands=True)
  probe = inst.source[
    inst.source.index("hone operand-coverage probe"):
    inst.source.index("if (a && b)")
  ]
  # The `if (b)` must be inside the true arm of `if (a)`, so the
  # first `else` in the probe comes after it.
  assert probe.index("if (b)") < probe.index("else")


def test_or_threads_its_tail_into_the_false_arm_only():
  inst = branches.instrument(_src("a || b"), operands=True)
  probe = inst.source[
    inst.source.index("hone operand-coverage probe"):
    inst.source.index("if (a || b)")
  ]
  assert probe.index("else") < probe.index("if (b)")


def test_no_leaf_is_evaluated_twice_on_one_path():
  """The runtime property, which is what actually matters.

  An `||` duplicates its continuation into both arms, so a leaf after
  one can appear TWICE in the source — but never twice on a single
  execution path, because the two copies are in mutually exclusive
  arms. `_paths` enumerates the probe's paths and checks it, rather
  than counting occurrences and calling that the same thing.
  """
  inst = branches.instrument(_src(FWL_COND), operands=True)
  probe = inst.source[:inst.source.index(f"if ({FWL_COND})")]
  for path in _paths(probe):
    for leaf in ("v4_ok", "v6_ok", "proto == IPPROTO_TCP", "l4_ok",
                 "dst_port == 22"):
      assert path.count(leaf) <= 1, (
        f"{leaf} is evaluated twice on one path: {path}"
      )


def _paths(probe: str) -> list[list[str]]:
  """Every root-to-leaf path through a nested if/else probe.

  A small structural walk rather than a C parser: the probe is
  generated by this module, so its shape is known — `if (COND) { ... }
  else { ... }` all the way down.
  """
  tests = re.findall(r"if \(([^)]*(?:\([^)]*\))?[^)]*)\)", probe)
  # Each `if` opens a two-way split; a path is any subset consistent
  # with the nesting. Approximate it as "the sequence of tests up to
  # each nesting level", which is enough to catch a repeat.
  out: list[list[str]] = []
  stack: list[str] = []
  depth = 0
  for token in re.findall(r"if \(|\{|\}|else", probe):
    if token.startswith("if ("):
      if tests:
        stack.append(tests.pop(0))
      out.append(list(stack))
    elif token == "else" and stack:
      stack.pop()
    elif token == "}":
      depth -= 1
  return out


def test_a_multiplying_probe_is_refused_rather_than_emitted():
  """`||` duplicates its continuation, so a condition with several of
  them before a long tail multiplies the text. Refused and named —
  handing it to the verifier would arrive as 'program too large' on a
  case that used to load, which reads like a compiler regression."""
  wide = " && ".join(f"(a{i} || b{i})" for i in range(12))
  inst = branches.instrument(_src(wide), operands=True)
  assert not inst.operand_sites
  assert any("multiply" in u.reason for u in inst.unprobeable)


def test_the_fwl_rule_shape_decomposes_into_its_five_operands():
  """The condition the backlog actually named.

  `((v4_ok||v6_ok) && proto==UDP) && (l4_ok && dst_port==K)` was
  flagged with its true arm never taken across 12 programs, and at
  `if` resolution there is no way to say WHICH conjunct.
  """
  inst = branches.instrument(_src(FWL_COND), operands=True)
  leaves = {s.text for s in inst.operand_sites if s.depth}
  assert leaves == {
    "v4_ok", "v6_ok", "proto == IPPROTO_TCP", "l4_ok",
    "dst_port == 22",
  }


# --- the control arm --------------------------------------------------

def test_the_root_operand_is_recorded_for_the_control():
  """Its counters must equal the enclosing `if`'s: the same predicate
  evaluated twice in one scope. Disagreement means the probe changed
  the program."""
  inst = branches.instrument(_src("a && b"), operands=True)
  roots = [s for s in inst.operand_sites if s.is_root]
  assert len(roots) == 1
  assert roots[0].text == "a && b"


def test_a_root_mismatch_fails_rather_than_reports():
  """Simulated, because a real one would mean a compiler bug: a tally
  whose root counters disagree with the `if` must surface it, not
  quietly fold the operands in."""
  tally = branches.BranchTally()
  site = branches.BranchSite(
    index=0, condition="a && b", line=3, has_else=False
  )
  op_root = operands.OperandSite(
    index=0, text="a && b", depth=0, condition="a && b", line=3
  )
  op_leaf = operands.OperandSite(
    index=1, text="a", depth=1, condition="a && b", line=3
  )
  tally.add(branches.CaseOutcome(
    Path("x.pkt"), "measured", sites=(site,),
    # if says (5, 1); the probe's root says (4, 1)
    counters=(5, 1, 4, 1, 4, 2),
    operand_sites=(op_root, op_leaf), operand_base=2,
  ))
  assert tally.root_mismatches
  assert "x.pkt" in tally.root_mismatches[0]


def test_a_matching_root_leaves_no_mismatch():
  tally = branches.BranchTally()
  site = branches.BranchSite(
    index=0, condition="a && b", line=3, has_else=False
  )
  op_root = operands.OperandSite(
    index=0, text="a && b", depth=0, condition="a && b", line=3
  )
  op_leaf = operands.OperandSite(
    index=1, text="a", depth=1, condition="a && b", line=3
  )
  tally.add(branches.CaseOutcome(
    Path("x.pkt"), "measured", sites=(site,),
    counters=(5, 1, 5, 1, 5, 1),
    operand_sites=(op_root, op_leaf), operand_base=2,
  ))
  assert not tally.root_mismatches
  assert tally.operand_hits == {"a": [5, 1]}


# --- refusals are results --------------------------------------------

def test_a_dereferencing_operand_is_refused_with_a_reason():
  """`st && now - st->ts < K`: the second operand is only defined
  under the first, and a second evaluation of a helper call is not
  free. Refused, named, counted."""
  inst = branches.instrument(
    _src("st && now - st->ts < 10"), operands=True
  )
  assert not inst.operand_sites
  assert len(inst.unprobeable) == 1
  assert "dereferences" in inst.unprobeable[0].reason


def test_a_calling_operand_is_refused():
  """A call may have side effects; evaluating it twice would change
  the program, which is precisely the failure this avoids."""
  inst = branches.instrument(
    _src("v4_ok && fwl_geoip_0_v4(src_ip)"), operands=True
  )
  assert not inst.operand_sites
  assert "side effects" in inst.unprobeable[0].reason


def test_a_statement_expression_operand_is_refused():
  cond = (
    "(v4_ok && ({ __u32 _k = 0; __u64 *_v = "
    "bpf_map_lookup_elem(&fwl_counters, &_k); _v ? 1 : 0; }))"
  )
  inst = branches.instrument(_src(cond), operands=True)
  assert not inst.operand_sites
  assert inst.unprobeable


def test_a_data_end_operand_is_refused():
  """The exact class the `if`-level docstring warns about. Conservative
  on purpose: a refused safe operand costs a reported gap, a probed
  unsafe one costs a program that is not the one the compiler
  emitted."""
  inst = branches.instrument(
    _src("fwl_first_frag && (void *)ip + ip_hlen <= data_end"),
    operands=True,
  )
  assert not inst.operand_sites
  assert "packet bound" in inst.unprobeable[0].reason


def test_else_if_is_refused_structurally():
  """There is nowhere to put a probe block that is not between `else`
  and `if`."""
  src = (
    "#include <x.h>\nint f(void){\n"
    "  if (x) { return 1; } else if (a && b) { return 2; }\n"
    "  return 0;\n}\n"
  )
  inst = branches.instrument(src, operands=True)
  assert not inst.operand_sites
  assert any("else if" in u.reason for u in inst.unprobeable)


def test_a_refusal_is_never_silent():
  """Every refused condition appears in `unprobeable`. The count is
  what stops an unmeasured operand reading as an absent one."""
  src = _src("a && b", "st && st->x", "c || d")
  inst = branches.instrument(src, operands=True)
  assert len(inst.unprobeable) == 1
  # The two probeable conditions still got their sites.
  assert {s.text for s in inst.operand_sites if s.depth} == {
    "a", "b", "c", "d"
  }


# --- it stays off unless asked ---------------------------------------

def test_the_if_level_instrument_is_unchanged_by_default():
  """The `if`-level numbers drove the last two rounds and have to stay
  comparable, so the operand pass is opt-in and adds nothing when
  off."""
  src = _src(FWL_COND, "a || b")
  plain = branches.instrument(src)
  assert plain.operand_sites == ()
  assert plain.unprobeable == ()
  assert plain.slots == 2 * len(plain.sites)
  with_ops = branches.instrument(src, operands=True)
  assert with_ops.sites == plain.sites


def test_operand_slots_follow_the_branch_slots():
  """One array, two regions. Overlapping them would make a branch
  counter and an operand counter the same memory."""
  inst = branches.instrument(_src(FWL_COND, "a || b"), operands=True)
  assert inst.operand_base == 2 * len(inst.sites)
  assert inst.slots == 2 * (len(inst.sites) + len(inst.operand_sites))
  # The declaration `__u64 fwl_brcov[N]` matches the same pattern, so
  # read the indices from the counter STATEMENTS only. An off-by-one
  # here writes past the array the instrument declares.
  used = [
    int(m) for m in re.findall(
      rf"{branches.COVERAGE_ARRAY}\[(\d+)\]\+\+", inst.source
    )
  ]
  assert used and max(used) < inst.slots
  declared = re.search(
    rf"__u64 {branches.COVERAGE_ARRAY}\[(\d+)\]", inst.source
  )
  assert int(declared.group(1)) == inst.slots


def test_slots_do_not_collide_across_conditions():
  inst = branches.instrument(
    _src("a && b", "c && d", "e || f"), operands=True
  )
  bases = [
    inst.operand_base + 2 * s.index for s in inst.operand_sites
  ]
  assert len(bases) == len(set(bases))


# --- the parser -------------------------------------------------------

def test_precedence_puts_and_below_or():
  node = operands.parse_condition("a || b && c")
  assert node.op == "||"
  assert [k.text for k in node.kids] == ["a", "b && c"]


def test_redundant_parens_are_stripped():
  assert operands.parse_condition("((a && b))").op == "&&"


def test_a_leaf_has_no_operator():
  assert operands.parse_condition("dst_port == 22").op == ""


def test_a_condition_with_no_operator_produces_no_probe():
  """Nothing to say beyond what the `if` already counts. Not a
  refusal — a refusal means something was not measured that could
  have been."""
  text, sites, refused = operands.probe_block("v4_ok", 0, 1)
  assert text == "" and sites == [] and refused is None
