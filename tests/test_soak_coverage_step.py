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

  def __init__(self, uncovered, cases, measured, parity):
    self._uncovered = uncovered
    self.cases = cases
    self.measured = measured
    self.parity_checked = parity

  def uncovered(self):
    return [("c", "true", "cond", 1)] * self._uncovered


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
  step = engine._step_branch_coverage(cfg)
  assert step.status == "ok"
  assert "93 branch outcome(s) never taken" in step.detail
  assert "900/900 cases measured" in step.detail


def test_second_cycle_reports_a_delta(tmp_path, monkeypatch):
  """A cycle that moves no branches is a signal in itself."""
  cfg = _cfg(tmp_path)
  _patch_measure(monkeypatch, _Tally(
    93, [_Case("a", "measured")] * 900, 900, 900
  ))
  engine._step_branch_coverage(cfg)
  _patch_measure(monkeypatch, _Tally(
    80, [_Case("a", "measured")] * 900, 900, 900
  ))
  step = engine._step_branch_coverage(cfg)
  assert "delta -13 vs previous cycle" in step.detail


def test_an_unmoved_delta_says_so_explicitly(tmp_path, monkeypatch):
  cfg = _cfg(tmp_path)
  tally = _Tally(93, [_Case("a", "measured")] * 900, 900, 900)
  _patch_measure(monkeypatch, tally)
  engine._step_branch_coverage(cfg)
  step = engine._step_branch_coverage(cfg)
  assert "no branch moved this cycle" in step.detail


def test_broken_parity_fails_the_step(tmp_path, monkeypatch):
  """The control arm is what makes the number a measurement.

  Without it the coverage map is a confident description of a program
  that may not be the one the compiler emits, so a broken parity run
  must not be reported as coverage.
  """
  cfg = _cfg(tmp_path)
  cases = [_Case("a", "measured")] * 899 + [_Case("bad", "parity_broken")]
  _patch_measure(monkeypatch, _Tally(93, cases, 899, 899))
  step = engine._step_branch_coverage(cfg)
  assert step.status == "failed"
  assert "INSTRUMENT UNSOUND" in step.detail
  assert "bad" in step.detail


def test_measuring_without_a_control_run_fails(tmp_path, monkeypatch):
  cfg = _cfg(tmp_path)
  _patch_measure(monkeypatch, _Tally(
    93, [_Case("a", "measured")] * 900, 900, 400
  ))
  step = engine._step_branch_coverage(cfg)
  assert step.status == "failed"
  assert "without a control run" in step.detail


def test_missing_corpus_fails_rather_than_skips(tmp_path, monkeypatch):
  cfg = engine.SoakConfig(
    kb=tmp_path / "kb", fwl_repo=tmp_path / "f", fwl_bin="fwl",
    state_dir=tmp_path / "state",
  )
  step = engine._step_branch_coverage(cfg)
  assert step.status == "failed"
  assert "no corpus" in step.detail


def test_every_nth_cycle_schedule(tmp_path, monkeypatch):
  cfg = _cfg(tmp_path, coverage_every=3)
  _patch_measure(monkeypatch, _Tally(
    93, [_Case("a", "measured")] * 10, 10, 10
  ))
  statuses = [
    engine._step_branch_coverage(cfg).status for _ in range(4)
  ]
  assert statuses == ["skipped", "skipped", "ok", "skipped"]


def test_disabled_is_a_declared_skip(tmp_path):
  cfg = _cfg(tmp_path, coverage_every=0)
  step = engine._step_branch_coverage(cfg)
  assert step.status == "skipped"
  assert "disabled" in step.detail


def test_the_count_persists_across_cycles(tmp_path, monkeypatch):
  cfg = _cfg(tmp_path)
  _patch_measure(monkeypatch, _Tally(
    42, [_Case("a", "measured")] * 10, 10, 10
  ))
  engine._step_branch_coverage(cfg)
  saved = json.loads(engine._coverage_file(cfg).read_text())
  assert saved == {"uncovered": 42}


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
