"""The soak's coverage step and its hunt-focus weighting.

Every other step in a cycle answers yes or no, so a weekend of green
cycles reads identically whether the corpus reached more of the emitted
program on Sunday than it did on Friday. The coverage step is the one
number that can move, which makes two things load-bearing: that the
delta is computed against the previous cycle, and that a sweep whose
control arm broke is reported as UNSOUND rather than as a measurement.
"""
from __future__ import annotations

import json
from pathlib import Path

from harness.soak import engine


class _Case:
  """Stand-in for a coverage.branches.CaseOutcome."""

  def __init__(self, name, status):
    self.path = Path(name)
    self.status = status


class _Tally:
  """Stand-in for a coverage.branches.BranchTally."""

  def __init__(
    self, uncovered, cases, measured, parity,
    operand_uncovered=5, operand_probed=64, refused=4665,
  ):
    self._uncovered = uncovered
    self._operand_uncovered = operand_uncovered
    self.cases = cases
    self.measured = measured
    self.parity_checked = parity
    self.operand_hits = {f"op{i}": [1, 1] for i in range(operand_probed)}
    self.unprobeable = {"dereferences a pointer": refused}

  def uncovered(self):
    return [("c", "true", "cond", 1)] * self._uncovered

  def uncovered_operands(self):
    return [("o", "false", "cond", 1)] * self._operand_uncovered


def _cfg(tmp_path: Path, **kw) -> engine.SoakConfig:
  cfg = engine.SoakConfig(
    kb=tmp_path / "kb", fwl_repo=tmp_path / "f", fwl_bin="fwl",
    state_dir=tmp_path / "state", **kw
  )
  (cfg.kb / "corpus").mkdir(parents=True)
  (cfg.fwl_repo / "fwl" / "tests" / "corpus").mkdir(parents=True)
  return cfg


def _patch_measure(monkeypatch, tally):
  """Swap the real sweep for a canned tally.

  Patching the attribute on the module itself, not sys.modules: the
  step does `from ..coverage import branches`, which resolves the
  attribute already bound on the package once anything has imported it
  for real — so a sys.modules substitution silently does nothing and
  the test runs the 8-minute sweep instead.
  """
  from harness.coverage import branches
  monkeypatch.setattr(
    branches, "measure_corpus", lambda roots, **kw: tally
  )
  return branches


def test_step_reports_the_uncovered_count(tmp_path, monkeypatch):
  cfg = _cfg(tmp_path)
  _patch_measure(monkeypatch, _Tally(
    93, [_Case("a", "measured")] * 900, 900, 900
  ))
  step = engine._step_branch_coverage(cfg, None)
  assert step.status == "ok"
  assert "93 branch outcome(s) never taken" in step.detail
  assert "900/900 cases measured" in step.detail


def test_second_cycle_reports_a_delta(tmp_path, monkeypatch):
  """A cycle that moves no branches is a signal in itself.

  The previous count is passed IN. It spans cycles, so it belongs to
  the driver — a step executed on another machine must not be the
  keeper of the history its own result is judged against.
  """
  cfg = _cfg(tmp_path)
  _patch_measure(monkeypatch, _Tally(
    80, [_Case("a", "measured")] * 900, 900, 900
  ))
  step = engine._step_branch_coverage(cfg, {"uncovered": 93})
  assert "delta -13 vs previous cycle" in step.detail


def test_an_unmoved_delta_says_so_explicitly(tmp_path, monkeypatch):
  cfg = _cfg(tmp_path)
  _patch_measure(monkeypatch, _Tally(
    93, [_Case("a", "measured")] * 900, 900, 900
  ))
  step = engine._step_branch_coverage(cfg, {"uncovered": 93})
  assert "no branch moved this cycle" in step.detail


def test_the_measured_count_travels_in_data(tmp_path, monkeypatch):
  """The number has to survive a JSON round trip to another machine.

  The delta the operator reads is prose; the driver needs the integer,
  and it needs it from a step that may have run over ssh.
  """
  cfg = _cfg(tmp_path)
  _patch_measure(monkeypatch, _Tally(
    74, [_Case("a", "measured")] * 900, 900, 900
  ))
  step = engine._step_branch_coverage(cfg, None)
  assert step.data["uncovered"] == 74
  again = engine.StepResult.from_dict(json.loads(json.dumps(step.to_dict())))
  assert again.data["uncovered"] == 74
  assert again.detail == step.detail


def test_broken_parity_fails_the_step(tmp_path, monkeypatch):
  """The control arm is what makes the number a measurement.

  Without it the coverage map is a confident description of a program
  that may not be the one the compiler emits, so a broken parity run
  must not be reported as coverage.
  """
  cfg = _cfg(tmp_path)
  cases = [_Case("a", "measured")] * 899 + [_Case("bad", "parity_broken")]
  _patch_measure(monkeypatch, _Tally(93, cases, 899, 899))
  step = engine._step_branch_coverage(cfg, None)
  assert step.status == "failed"
  assert "INSTRUMENT UNSOUND" in step.detail
  assert "bad" in step.detail


def test_measuring_without_a_control_run_fails(tmp_path, monkeypatch):
  cfg = _cfg(tmp_path)
  _patch_measure(monkeypatch, _Tally(
    93, [_Case("a", "measured")] * 900, 900, 400
  ))
  step = engine._step_branch_coverage(cfg, None)
  assert step.status == "failed"
  assert "without a control run" in step.detail


def test_missing_corpus_fails_rather_than_skips(tmp_path, monkeypatch):
  cfg = engine.SoakConfig(
    kb=tmp_path / "kb", fwl_repo=tmp_path / "f", fwl_bin="fwl",
    state_dir=tmp_path / "state",
  )
  step = engine._step_branch_coverage(cfg, None)
  assert step.status == "failed"
  assert "no corpus" in step.detail


def test_every_nth_cycle_schedule(tmp_path):
  """Scheduling is the driver's, so it costs no ssh round trip.

  The old placement made the VM decide whether the VM should run —
  which meant a skipped cycle still paid for a connection and a
  process, and the counter lived on the machine that gets reinstalled.
  """
  cfg = _cfg(tmp_path, coverage_every=3)
  due = [engine._coverage_due(cfg, n) for n in (1, 2, 3, 4, 6)]
  assert due == [False, False, True, False, True]


def test_disabled_is_never_due(tmp_path):
  cfg = _cfg(tmp_path, coverage_every=0)
  assert not any(engine._coverage_due(cfg, n) for n in range(1, 10))


class _Rng:
  """Deterministic stand-in for random.SystemRandom."""

  def __init__(self, value):
    self.value = value

  def random(self):
    return self.value

  def choice(self, seq):
    return seq[0]


def test_hunt_focus_weighting_favours_the_product(tmp_path):
  """The weighting is a measurement, not a preference.

  One `--focus daemon-wiring` hunt produced three confirmed findings
  for $3.16; ~3,400 compiler fuzz candidates over months produced
  none. A soak that never aims at the product spends its budget where
  the evidence says nothing is left.
  """
  cfg = _cfg(tmp_path, daemon_hunt_share=0.5)
  assert engine._pick_focus(cfg, _Rng(0.1)) == "daemon-wiring"
  assert engine._pick_focus(cfg, _Rng(0.9)) in engine._COMPILER_FOCI


def test_every_focus_names_a_prompt_that_exists(tmp_path):
  """An unknown focus raises inside the hunt, mid-cycle.

  `_load_focus_prompt` refuses a name with no prompt file — correctly
  — so a typo in this table would fail a soak step hours in, having
  already spent the budget getting there.
  """
  from harness.agents import pod
  for focus in engine._PRODUCT_FOCI + engine._COMPILER_FOCI:
    pod._load_focus_prompt(focus)


def test_a_share_of_zero_never_picks_the_product(tmp_path):
  cfg = _cfg(tmp_path, daemon_hunt_share=0.0)
  assert engine._pick_focus(cfg, _Rng(0.0)) in engine._COMPILER_FOCI


def test_the_operand_count_is_reported_with_its_denominator(
  tmp_path, monkeypatch
):
  """The number that can still move, and what it is out of.

  The `if`-level count saturated and has read the same value every
  cycle since; a line that cannot change carries no information. The
  operand count is the one that can, and it is meaningless without
  the operands probed and the condition instances refused beside it —
  a refusal that grows silently looks exactly like coverage.
  """
  cfg = _cfg(tmp_path)
  _patch_measure(monkeypatch, _Tally(
    79, [_Case("a", "measured")] * 900, 900, 900,
    operand_uncovered=7, operand_probed=64, refused=4665,
  ))
  step = engine._step_branch_coverage(cfg, None)
  assert step.status == "ok"
  assert "7 operand outcome(s) never taken of 128" in step.detail
  assert "64 operands probed" in step.detail
  assert "4665 condition instance(s) refused" in step.detail
  assert step.data["operand_uncovered"] == 7
  assert step.data["operand_probed"] == 64
  assert step.data["operand_refused"] == 4665


def test_the_operand_delta_is_separate_from_the_branch_delta(
  tmp_path, monkeypatch
):
  """Two numbers that saturate at different times need two deltas.

  Reporting one for both would let a moved operand hide behind an
  unmoved branch count, which is the shape the `if`-level number is
  already stuck in.
  """
  cfg = _cfg(tmp_path)
  _patch_measure(monkeypatch, _Tally(
    79, [_Case("a", "measured")] * 900, 900, 900, operand_uncovered=7,
  ))
  step = engine._step_branch_coverage(
    cfg, {"uncovered": 79, "operand_uncovered": 37}
  )
  assert "delta 0 — no branch moved this cycle" in step.detail
  assert "operand delta -30" in step.detail


def test_no_operand_delta_against_a_cycle_that_never_measured_one(
  tmp_path, monkeypatch
):
  """A state file written before this existed has no operand count.

  Reporting a delta against a number nobody measured would be worse
  than reporting none: the first cycle after the upgrade would print
  a large, meaningless improvement.
  """
  cfg = _cfg(tmp_path)
  _patch_measure(monkeypatch, _Tally(
    79, [_Case("a", "measured")] * 900, 900, 900, operand_uncovered=7,
  ))
  step = engine._step_branch_coverage(cfg, {"uncovered": 93})
  assert "operand delta" not in step.detail
  assert "delta -14 vs previous cycle" in step.detail
