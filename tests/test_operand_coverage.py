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
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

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


def _run_probe(condition: str, names: list[str]) -> list[dict]:
  """Compile the probe for real and run it over every assignment.

  Structural assertions about generated C are a description of the
  code; this executes it. For each of the 2^n assignments of the named
  operands it reports how many times each operand was EVALUATED, what
  the probe recorded, and what the condition itself evaluates to.

  Skipped, loudly, when clang is missing — a skip that names itself is
  not the silent kind this harness exists to eliminate.
  """
  clang = shutil.which("clang") or shutil.which("cc")
  if clang is None:
    pytest.skip("no C compiler: the probe's semantics went unproven")
  inst = branches.instrument(_src(condition), operands=True)
  probe = inst.source[
    inst.source.index("{ // hone operand-coverage probe"):
    inst.source.index(f"if ({condition})")
  ]
  sites = [s for s in inst.operand_sites]
  # Each operand becomes a function that records its own evaluation,
  # so "was it evaluated" is measured rather than inferred.
  decls = "".join(
    f"int v_{i}; int n_{i}; "
    f"static int f_{i}(void) {{ n_{i}++; return v_{i}; }}\n"
    for i, _ in enumerate(names)
  )
  body = probe
  for i, name in enumerate(names):
    body = re.sub(rf"\b{re.escape(name)}\b", f"f_{i}()", body)
  program = f"""
#include <stdio.h>
typedef unsigned long long __u64;
__u64 {branches.COVERAGE_ARRAY}[{inst.slots}];
{decls}
int main(void) {{
  for (int mask = 0; mask < {1 << len(names)}; mask++) {{
{"".join(f"    v_{i} = (mask >> {i}) & 1; n_{i} = 0;" for i in range(len(names)))}
    for (int s = 0; s < {inst.slots}; s++) {branches.COVERAGE_ARRAY}[s] = 0;
{body}
    printf("%d", mask);
{"".join(f'    printf(" %d", n_{i});' for i in range(len(names)))}
    for (int s = 0; s < {inst.slots}; s++)
      printf(" %llu", {branches.COVERAGE_ARRAY}[s]);
    printf("\\n");
  }}
  return 0;
}}
"""
  with tempfile.TemporaryDirectory() as tmp:
    src = Path(tmp) / "probe.c"
    src.write_text(program)
    binary = Path(tmp) / "probe"
    subprocess.run(
      [clang, "-O0", "-w", str(src), "-o", str(binary)], check=True,
      capture_output=True,
    )
    out = subprocess.run(
      [str(binary)], check=True, capture_output=True, text=True
    ).stdout
  rows = []
  for line in out.splitlines():
    parts = [int(x) for x in line.split()]
    mask = parts[0]
    evals = parts[1:1 + len(names)]
    counters = parts[1 + len(names):]
    rows.append({
      "values": {n: (mask >> i) & 1 for i, n in enumerate(names)},
      "evals": dict(zip(names, evals)),
      "counters": counters,
      "sites": sites,
      "base": inst.operand_base,
    })
  return rows


def test_no_operand_is_evaluated_twice_on_any_input():
  """Executed, not inspected.

  `||` duplicates its continuation into both arms, so an operand can
  appear TWICE in the source. It must never be EVALUATED twice, and
  the difference between those two statements is the whole reason to
  run the code rather than read it.
  """
  for row in _run_probe("(a || b) && (c || d)", ["a", "b", "c", "d"]):
    for name, n in row["evals"].items():
      assert n <= 1, (
        f"{name} evaluated {n} times for {row['values']}"
      )


def test_an_operand_is_counted_exactly_where_it_is_evaluated():
  """Short-circuit coverage, which is the point.

  A flat probe per operand would report the tail of
  `l4_ok && dst_port == K` as covered on every packet with no L4
  header. Here an operand's counters move if and only if the real
  condition would have evaluated it.
  """
  for row in _run_probe("a && b", ["a", "b"]):
    by_text = {s.text: s for s in row["sites"] if s.depth}
    for name, evals in row["evals"].items():
      site = by_text[name]
      slot = row["base"] + 2 * site.index
      moved = row["counters"][slot] + row["counters"][slot + 1]
      assert moved == evals, (
        f"{name}: counted {moved}, evaluated {evals}, for "
        f"{row['values']}"
      )


def test_the_root_counter_equals_the_condition_on_every_input():
  """The control arm, proven exhaustively rather than sampled.

  The root's counters have to be what the enclosing `if` would record.
  If they can ever differ, the sweep's per-site control is comparing
  two things that were never the same predicate.
  """
  for row in _run_probe(
    "(a || b) && (c || d)", ["a", "b", "c", "d"]
  ):
    root = [s for s in row["sites"] if s.is_root][0]
    slot = row["base"] + 2 * root.index
    got_true = row["counters"][slot]
    v = row["values"]
    want = int((v["a"] or v["b"]) and (v["c"] or v["d"]))
    assert got_true == want, (
      f"root recorded {got_true}, condition is {want}, for {v}"
    )
    assert row["counters"][slot + 1] == 1 - want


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


_ELSE_IF_SRC = (
  "#include <x.h>\nint f(void){\n"
  "  if (x) { return 1; } else if (a && b) { return 2; }\n"
  "  return 0;\n}\n"
)


def test_else_if_is_probed():
  """It used to be refused, and it was the biggest refusal there was.

  6,810 condition instances in the last sweep, every one of them the
  emitter's v6 dispatch — more than derefs and calls together. The
  refusal said there is no statement position between `else` and
  `if`, and that had stopped being true: this pass already braces an
  `else` arm to put its own counter there.
  """
  inst = branches.instrument(_ELSE_IF_SRC, operands=True)
  assert inst.operand_sites, "the else-if condition is not decomposed"
  assert not [
    u for u in inst.unprobeable if "else if" in u.reason
  ], "the structural refusal is still being reported"


def test_the_else_if_probe_is_inside_the_else_arm():
  """Where the probe lands, not merely that one was emitted.

  Spliced one edit earlier it would sit between `else` and `{`, which
  is not a statement position at all and does not compile. Spliced
  into the wrong arm it would compile and count the probe on inputs
  the `else` never ran — which is the failure that looks like data.
  """
  inst = branches.instrument(_ELSE_IF_SRC, operands=True)
  src = inst.source
  else_at = src.index("else")
  probe_at = src.index("{ // hone operand-coverage probe")
  brace_at = src.index("{", else_at)
  if_at = src.index("if (a && b)")
  assert else_at < brace_at < probe_at < if_at, (
    "the probe is not between the else arm's opening brace and the "
    f"`if` it measures:\n{src}"
  )


def _run_else_if() -> list[dict]:
  """Compile and run the instrumented else-if over every assignment.

  The same argument as `_run_probe`: a structural claim about
  generated C is a description of it, and this executes it. Here the
  WHOLE instrumented function is compiled rather than the probe
  fragment, because the property under test is the relationship
  between the probe and the branch it sits in.
  """
  clang = shutil.which("clang") or shutil.which("cc")
  if clang is None:
    pytest.skip("no C compiler: the else-if probe went unproven")
  inst = branches.instrument(_ELSE_IF_SRC, operands=True)
  names = ["x", "a", "b"]
  body = inst.source[inst.source.index("int f(void)"):]
  plain = _ELSE_IF_SRC[_ELSE_IF_SRC.index("int f(void)"):]
  for i, name in enumerate(names):
    body = re.sub(rf"\b{re.escape(name)}\b", f"f_{i}()", body)
    plain = re.sub(rf"\b{re.escape(name)}\b", f"f_{i}()", plain)
  plain = plain.replace("int f(void)", "int g(void)", 1)
  decls = "".join(
    f"int v_{i}; int n_{i}; "
    f"static int f_{i}(void) {{ n_{i}++; return v_{i}; }}\n"
    for i, _ in enumerate(names)
  )
  program = f"""
#include <stdio.h>
typedef unsigned long long __u64;
__u64 {branches.COVERAGE_ARRAY}[{inst.slots}];
{decls}
{body}
{plain}
int main(void) {{
  for (int mask = 0; mask < {1 << len(names)}; mask++) {{
{"".join(f"    v_{i} = (mask >> {i}) & 1;" for i in range(len(names)))}
    for (int s = 0; s < {inst.slots}; s++) {branches.COVERAGE_ARRAY}[s] = 0;
{"".join(f"    n_{i} = 0;" for i in range(len(names)))}
    int got = f();
{"".join(f"    int e_{i} = n_{i};" for i in range(len(names)))}
{"".join(f"    n_{i} = 0;" for i in range(len(names)))}
    int want = g();
    printf("%d %d %d", mask, got, want);
{"".join(f'    printf(" %d", e_{i});' for i in range(len(names)))}
    for (int s = 0; s < {inst.slots}; s++)
      printf(" %llu", {branches.COVERAGE_ARRAY}[s]);
    printf("\\n");
  }}
  return 0;
}}
"""
  with tempfile.TemporaryDirectory() as tmp:
    src = Path(tmp) / "elseif.c"
    src.write_text(program)
    binary = Path(tmp) / "elseif"
    subprocess.run(
      [clang, "-O0", "-w", str(src), "-o", str(binary)], check=True,
      capture_output=True,
    )
    out = subprocess.run(
      [str(binary)], check=True, capture_output=True, text=True
    ).stdout
  rows = []
  for line in out.splitlines():
    parts = [int(v) for v in line.split()]
    rows.append({
      "values": {n: (parts[0] >> i) & 1 for i, n in enumerate(names)},
      "got": parts[1],
      "want": parts[2],
      "evals": dict(zip(names, parts[3:3 + len(names)])),
      "counters": parts[3 + len(names):],
      "inst": inst,
    })
  return rows


def test_the_else_if_probe_does_not_change_what_the_function_returns():
  """The parity arm, in miniature and exhaustive.

  The corpus sweep runs every case uninstrumented as well and demands
  the same XDP action. This is that control over all 2^3 inputs of a
  three-operand else-if, where an instrument spliced into the wrong
  arm shows up as a different answer rather than as a different count.
  """
  for row in _run_else_if():
    assert row["got"] == row["want"], (
      f"instrumented f() returned {row['got']} and the original "
      f"returned {row['want']} for {row['values']}"
    )


def test_the_else_if_root_counter_equals_its_branch_counter():
  """The per-site control, on the arm that used to have no probe.

  The probe's root is the same predicate the `if` tests, evaluated in
  the same scope. If the two disagree the probe is running on inputs
  the branch does not — which is exactly what a probe hoisted OUT of
  the else arm would do, and it would look like coverage rather than
  like a bug.
  """
  rows = _run_else_if()
  inst = rows[0]["inst"]
  branch = [
    s for s in inst.sites if s.condition == "a && b"
  ]
  assert len(branch) == 1, "the else-if branch site went missing"
  bslot = 2 * branch[0].index
  root = [s for s in inst.operand_sites if s.depth == 0]
  assert len(root) == 1
  rslot = inst.operand_base + 2 * root[0].index
  for row in rows:
    for arm in (0, 1):
      assert row["counters"][bslot + arm] == \
        row["counters"][rslot + arm], (
          f"branch and probe disagree on arm {arm} for "
          f"{row['values']}: {row['counters']}"
        )


def test_the_else_if_probe_mirrors_the_branch_evaluation_for_evaluation():
  """`b` moves only where the real else-if would have read it.

  Both a probe outside the else arm and a flat one inside it would
  over-report here, and over-reporting coverage is worse than none:
  it retires a row of the backlog that nothing has actually tested.

  The whole function is compiled, so each operand is evaluated TWICE
  where it is reached — once by the probe and once by the untouched
  `if`. That is the instrument's design and the reason an operand
  with a call or a dereference in it is refused; asserting the exact
  factor of two is what says the probe short-circuits identically to
  the condition it mirrors, rather than merely often enough.
  """
  rows = _run_else_if()
  inst = rows[0]["inst"]
  leaves = {s.text: s for s in inst.operand_sites if s.depth}
  for row in rows:
    for name in ("a", "b"):
      slot = inst.operand_base + 2 * leaves[name].index
      moved = row["counters"][slot] + row["counters"][slot + 1]
      assert row["evals"][name] == 2 * moved, (
        f"{name}: counted {moved}, evaluated "
        f"{row['evals'][name]} (expected exactly twice the count), "
        f"for {row['values']}"
      )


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
