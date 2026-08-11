"""The soak's selftest step is the cycle's licence to report green.

Everything else in a cycle answers "is the compiler correct?" and
inherits its credibility from this step answering "could we tell?".
The step used to plant one mutation against a one-case smoke corpus,
which proved only that `fwl test` still starts.
"""
from __future__ import annotations

from pathlib import Path

from harness.selftest.engine import MutantResult, SelftestReport
from harness.selftest.mutations import Mutation
from harness.soak import engine


def _cfg(tmp_path: Path, **kw) -> engine.SoakConfig:
  return engine.SoakConfig(
    kb=tmp_path / "kb", fwl_repo=tmp_path / "f", fwl_bin="fwl", **kw
  )


def _mut(mid: str) -> Mutation:
  return Mutation(
    id=mid, description="d", target="emitter.py", find="a",
    replace="b", oracle="bpf",
  )


def _report(*results: MutantResult, green=True, cases=100):
  return SelftestReport(
    baseline_green=green, baseline_cases=cases, bpf_ran=cases,
    bpf_skipped=0, results=list(results),
  )


def test_selftest_corpora_defaults_to_both_roots(tmp_path):
  cfg = _cfg(tmp_path)
  compiler = cfg.fwl_repo / "fwl" / "tests" / "corpus"
  kb = cfg.kb / "corpus"
  compiler.mkdir(parents=True)
  kb.mkdir(parents=True)
  assert engine._selftest_corpora(cfg) == [compiler, kb]


def test_selftest_corpora_drops_roots_that_do_not_exist(tmp_path):
  cfg = _cfg(tmp_path)
  kb = cfg.kb / "corpus"
  kb.mkdir(parents=True)
  assert engine._selftest_corpora(cfg) == [kb]


def test_step_fails_loudly_when_no_corpus_exists(tmp_path):
  """A missing corpus must not read as a step that passed."""
  step = engine._step_selftest(_cfg(tmp_path))
  assert step.status == "failed"
  assert "unmeasured" in step.detail


def test_step_fails_when_a_planted_defect_survives(tmp_path, monkeypatch):
  cfg = _cfg(tmp_path)
  (cfg.kb / "corpus").mkdir(parents=True)
  monkeypatch.setattr(engine, "run_selftest", lambda *a, **k: _report(
    MutantResult(mutation=_mut("a"), status="detected"),
    MutantResult(mutation=_mut("b"), status="undetected"),
  ))
  step = engine._step_selftest(cfg)
  assert step.status == "failed"
  assert "b:undetected" in step.detail


def test_step_fails_when_the_corpus_cannot_see_a_mutation(
  tmp_path, monkeypatch
):
  """no_coverage is a failure too — it just names a different fix."""
  cfg = _cfg(tmp_path)
  (cfg.kb / "corpus").mkdir(parents=True)
  monkeypatch.setattr(engine, "run_selftest", lambda *a, **k: _report(
    MutantResult(mutation=_mut("a"), status="no_coverage"),
  ))
  step = engine._step_selftest(cfg)
  assert step.status == "failed"
  assert "a:no_coverage" in step.detail


def test_step_fails_on_a_red_baseline(tmp_path, monkeypatch):
  cfg = _cfg(tmp_path)
  (cfg.kb / "corpus").mkdir(parents=True)
  monkeypatch.setattr(
    engine, "run_selftest", lambda *a, **k: _report(green=False)
  )
  step = engine._step_selftest(cfg)
  assert step.status == "failed"
  assert "not green" in step.detail


def test_step_reports_the_detection_rate_when_all_detected(
  tmp_path, monkeypatch
):
  cfg = _cfg(tmp_path)
  (cfg.kb / "corpus").mkdir(parents=True)
  monkeypatch.setattr(engine, "run_selftest", lambda *a, **k: _report(
    MutantResult(mutation=_mut("a"), status="detected"),
    MutantResult(mutation=_mut("b"), status="detected"),
  ))
  step = engine._step_selftest(cfg)
  assert step.status == "ok"
  assert "detection 2/2" in step.detail
