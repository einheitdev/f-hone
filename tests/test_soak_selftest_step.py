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


# --- the whole-bundle step -------------------------------------------
# Its own step, because it is a different instrument. Every other step
# in a cycle runs `fwl test`, which loads one object at a time; this is
# the only one that can observe a defect in the artifact SET.

def _patch_bundle(monkeypatch, scenarios, mutants, raises=None):
  """Route the step's two library calls at scripted outcomes."""
  from harness.selftest import bundle as bundle_mod

  def scen(*a, **k):
    if raises:
      raise bundle_mod.BundleUnavailable(raises)
    return scenarios

  monkeypatch.setattr(bundle_mod, "run_scenarios", scen)
  monkeypatch.setattr(
    bundle_mod, "run_mutation",
    lambda *a, **k: mutants.pop(0) if mutants else None,
  )
  monkeypatch.setattr(
    bundle_mod, "BUNDLE_MUTATIONS", tuple(list(mutants))
  )


def _scenario(sid: str, **kw):
  from harness.selftest import bundle as bundle_mod
  base = dict(
    id=sid, description="d", policy="p", asserts="isolation",
    drive_zone="lan", drive_packet=b"x", expect_drive_action="pass",
  )
  base.update(kw)
  return bundle_mod.Scenario(**base)


def _bundle_result(sid: str, status: str, **kw):
  from harness.selftest import bundle as bundle_mod
  return bundle_mod.BundleResult(
    scenario=_scenario(sid, **kw), status=status
  )


def test_bundle_step_fails_when_it_cannot_run(tmp_path, monkeypatch):
  """A skip here would be a wall of green over an unexamined class."""
  _patch_bundle(monkeypatch, [], [], raises="no bpffs")
  step = engine._step_bundle(_cfg(tmp_path))
  assert step.status == "failed"
  assert "unmeasured" in step.detail


def test_bundle_step_ok_when_declared_failures_are_the_only_ones(
  tmp_path, monkeypatch
):
  from harness.selftest import bundle as bundle_mod
  mut = bundle_mod.BUNDLE_MUTATIONS[0]
  caught = bundle_mod.BundleMutantResult(
    mutation=mut, status="detected"
  )
  _patch_bundle(
    monkeypatch,
    [
      _bundle_result("shared", "isolated"),
      _bundle_result("open", "aliased", open_finding="f"),
    ],
    [caught],
  )
  monkeypatch.setattr(bundle_mod, "BUNDLE_MUTATIONS", (mut,))
  step = engine._step_bundle(_cfg(tmp_path))
  assert step.status == "ok"
  assert "1/2 scenario(s) passing" in step.detail
  assert "mutation detection 1/1" in step.detail
  assert "failing by declaration" in step.detail


def test_bundle_step_fails_when_a_live_scenario_breaks(
  tmp_path, monkeypatch
):
  from harness.selftest import bundle as bundle_mod
  mut = bundle_mod.BUNDLE_MUTATIONS[0]
  _patch_bundle(
    monkeypatch,
    [_bundle_result("live", "aliased")],
    [bundle_mod.BundleMutantResult(mutation=mut, status="detected")],
  )
  monkeypatch.setattr(bundle_mod, "BUNDLE_MUTATIONS", (mut,))
  step = engine._step_bundle(_cfg(tmp_path))
  assert step.status == "failed"
  assert "live" in step.detail


def test_bundle_step_fails_when_a_planted_defect_survives(
  tmp_path, monkeypatch
):
  from harness.selftest import bundle as bundle_mod
  mut = bundle_mod.BUNDLE_MUTATIONS[0]
  _patch_bundle(
    monkeypatch,
    [_bundle_result("live", "isolated")],
    [bundle_mod.BundleMutantResult(mutation=mut, status="undetected")],
  )
  monkeypatch.setattr(bundle_mod, "BUNDLE_MUTATIONS", (mut,))
  step = engine._step_bundle(_cfg(tmp_path))
  assert step.status == "failed"
  assert mut.id in step.detail
