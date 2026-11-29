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
  """A config whose state never escapes the test.

  `state_dir` is always set: an ABORTED cycle writes its record now
  (a weekend with no cycles and a weekend whose cycles all aborted
  must not look identical), so a config left on the default would
  write into `.state/soak` inside the working tree.
  """
  kw.setdefault("state_dir", tmp_path / "state")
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
    bundle_mod, "baseline_bundle_digests", lambda *a, **k: {}
  )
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
  assert "detection 1/1 representable" in step.detail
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


def test_bundle_step_reports_unrepresentable_without_failing(
  tmp_path, monkeypatch
):
  """A defect the build now rejects is a product improvement. It must
  neither fail the step nor vanish into the detection rate."""
  from harness.selftest import bundle as bundle_mod
  live, gone = bundle_mod.BUNDLE_MUTATIONS[0], bundle_mod.BUNDLE_MUTATIONS[0]
  _patch_bundle(
    monkeypatch,
    [_bundle_result("live", "isolated")],
    [
      bundle_mod.BundleMutantResult(mutation=live, status="detected"),
      bundle_mod.BundleMutantResult(
        mutation=gone, status="unrepresentable"
      ),
    ],
  )
  monkeypatch.setattr(bundle_mod, "BUNDLE_MUTATIONS", (live, gone))
  step = engine._step_bundle(_cfg(tmp_path))
  assert step.status == "ok"
  assert "detection 1/1 representable" in step.detail
  assert "1 unrepresentable" in step.detail


def test_bundle_step_fails_when_nothing_can_be_planted_any_more(
  tmp_path, monkeypatch
):
  """A run where everything is unrepresentable is not a passing run:
  the scenarios would print this same green against a broken
  compiler."""
  from harness.selftest import bundle as bundle_mod
  mut = bundle_mod.BUNDLE_MUTATIONS[0]
  _patch_bundle(
    monkeypatch,
    [_bundle_result("live", "isolated")],
    [bundle_mod.BundleMutantResult(
      mutation=mut, status="unrepresentable"
    )],
  )
  monkeypatch.setattr(bundle_mod, "BUNDLE_MUTATIONS", (mut,))
  step = engine._step_bundle(_cfg(tmp_path))
  assert step.status == "failed"
  assert "NO LIVE POSITIVE CONTROL" in step.detail


# --- the hunt's capability, checked before it is spent ----------------

def test_hunt_capability_names_a_missing_sdk(monkeypatch) -> None:
  import builtins
  real = builtins.__import__

  def fake(name, *a, **k):
    if name == "claude_agent_sdk":
      raise ImportError("no module named claude_agent_sdk")
    return real(name, *a, **k)

  monkeypatch.setattr(builtins, "__import__", fake)
  ok, why = engine.hunt_capability()
  assert not ok
  assert "claude_agent_sdk" in why
  assert "pip install" in why


def test_hunt_capability_names_a_missing_cli(monkeypatch) -> None:
  monkeypatch.setattr(engine.shutil, "which", lambda _: None)
  ok, why = engine.hunt_capability()
  assert not ok
  assert "npm install -g" in why


def test_hunt_capability_names_missing_credentials(
  monkeypatch, tmp_path
) -> None:
  """The failure mode that arrives as an undiagnostic ProcessError."""
  monkeypatch.setattr(engine.shutil, "which", lambda _: "/usr/bin/claude")
  monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
  monkeypatch.delenv("CLAUDE_CODE_OAUTH_TOKEN", raising=False)
  monkeypatch.setattr(
    engine.os.path, "expanduser", lambda _: str(tmp_path)
  )
  ok, why = engine.hunt_capability()
  assert not ok
  assert "no credential source" in why
  assert "daemon-wiring" in why


def test_hunt_capability_accepts_an_api_key(monkeypatch, tmp_path) -> None:
  monkeypatch.setattr(engine.shutil, "which", lambda _: "/usr/bin/claude")
  monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-test")
  monkeypatch.setattr(
    engine.os.path, "expanduser", lambda _: str(tmp_path)
  )
  ok, why = engine.hunt_capability()
  assert ok
  assert "ANTHROPIC_API_KEY" in why


def test_hunt_step_fails_with_a_diagnosis_not_a_traceback(
  tmp_path, monkeypatch
) -> None:
  """`did not run` must never reach a caller looking like a pass, and
  it must arrive with the fix attached."""
  monkeypatch.setattr(
    engine, "hunt_capability",
    lambda probe=False, claude_home=None: (False, "not logged in; fix: X")
  )
  step = engine._step_hunt(_cfg(tmp_path))
  assert step.status == "failed"
  assert "fix: X" in step.detail


def _hunt_step_with(tmp_path, monkeypatch, **result_fields):
  """Run `_step_hunt` against a canned HuntResult."""
  from harness.agents import pod
  monkeypatch.setattr(
    engine, "hunt_capability", lambda **k: (True, "hunt OK")
  )
  monkeypatch.setattr(engine, "_pick_focus", lambda cfg: None)
  result = pod.HuntResult(
    tool_calls={"mcp__kb__record_theory": result_fields.pop("calls", 0)},
    **result_fields,
  )

  async def fake_hunt(**kw):
    return result

  monkeypatch.setattr(pod, "hunt", fake_hunt)
  return engine._step_hunt(_cfg(tmp_path))


def test_a_hunt_that_recorded_a_theory_twice_is_not_a_failure(
  tmp_path, monkeypatch
) -> None:
  """Two calls, one document, nothing lost — and the step must pass.

  The prompt's workflow is record-open then record-outcome, so calls
  can never equal documents in a correct hunt. The previous test
  compared exactly those two and could not be satisfied by any run,
  which is a red line carrying no information — the same defect as a
  green one that means nothing.
  """
  step = _hunt_step_with(
    tmp_path, monkeypatch, calls=6, theory_writes_persisted=6,
    theory_docs_written=3,
  )
  assert step.status == "ok", step.detail
  assert "6/6 written" in step.detail
  assert "3 doc(s)" in step.detail


def test_a_hunt_that_lost_a_theory_fails_the_step(
  tmp_path, monkeypatch
) -> None:
  """A refusal the agent never retried is content the kb does not have."""
  step = _hunt_step_with(
    tmp_path, monkeypatch, calls=4, theory_writes_persisted=3,
    theory_docs_written=2,
    theory_losses=[("vlan-priority", "'surface' is a required property")],
  )
  assert step.status == "failed"
  assert "vlan-priority" in step.detail
  assert "required property" in step.detail, (
    "the reason is the whole diagnosis — a count says a write was "
    "lost, the reason says which mechanism ate it"
  )


def test_a_cycle_that_cannot_hunt_is_not_a_clean_cycle() -> None:
  report = engine.SoakReport(started="t")
  report.steps.append(engine.StepResult(name="preflight", status="ok"))
  report.steps.append(engine.StepResult(name="hunt", status="failed"))
  assert not report.ok


def test_run_cycle_streams_each_step_as_it_finishes(
  tmp_path, monkeypatch
) -> None:
  """A cycle measures 75-90 minutes. Batching the report until the end
  put `preflight` — known within seconds, and the line that decides
  whether anything else is evidence — an hour and a half out of reach."""
  cfg = _cfg(tmp_path, state_dir=tmp_path / "state")
  monkeypatch.setattr(
    engine, "preflight_oracles", lambda *a, **k: "bpf oracle OK"
  )
  monkeypatch.setattr(
    engine, "hunt_capability",
    lambda probe=False, claude_home=None: (True, "hunt OK"),
  )
  for name in (
    "_step_regress", "_step_selftest", "_step_bundle",
    "_step_hunt", "_step_tune",
  ):
    monkeypatch.setattr(
      engine, name,
      lambda cfg, _n=name: engine.StepResult(name=_n, status="ok"),
    )
  monkeypatch.setattr(
    engine, "_step_branch_coverage",
    lambda cfg, previous=None: engine.StepResult(
      name="_step_branch_coverage", status="ok"
    ),
  )
  monkeypatch.setattr(engine, "_steps_fuzz", lambda cfg: [])
  seen = []
  report = engine.run_cycle(cfg, on_step=seen.append)
  assert [s.name for s in seen] == [s.name for s in report.steps]
  assert seen[0].name == "preflight"


def test_a_failed_preflight_is_streamed_before_the_abort(
  tmp_path, monkeypatch
) -> None:
  cfg = _cfg(tmp_path)

  def boom(*a, **k):
    raise engine.OraclePreflightError("not root")

  monkeypatch.setattr(engine, "preflight_oracles", boom)
  seen = []
  report = engine.run_cycle(cfg, on_step=seen.append)
  assert report.aborted
  assert [s.name for s in seen] == ["preflight"]
  assert seen[0].status == "failed"


# --- regress honours the corpus's own KNOWN_RED declarations ---------

class _Case:
  def __init__(self, name, passed):
    self.pkt_file = name
    self.passed = passed


class _Verdict:
  def __init__(self, cases):
    self.cases = cases


def _regress_cfg(tmp_path, known_red: str, cases):
  cfg = _cfg(tmp_path)
  corpus = cfg.kb / "corpus"
  corpus.mkdir(parents=True)
  (corpus / "KNOWN_RED").write_text(known_red, encoding="utf-8")
  return cfg, _Verdict(cases)


def test_regress_does_not_go_red_for_declared_reproducers(
  tmp_path, monkeypatch
):
  """A step that is red every cycle for a known reason teaches the
  operator to skip it, and the first real regression hides behind the
  declared ones."""
  cfg, verdict = _regress_cfg(
    tmp_path, "# open finding\nopen_bug.pkt\n",
    [_Case("ok.pkt", True), _Case("open_bug.pkt", False)],
  )
  monkeypatch.setattr(engine, "run_corpus", lambda *a, **k: verdict)
  step = engine._step_regress(cfg)
  assert step.status == "ok"
  assert "1 red by declaration" in step.detail


def test_regress_still_fails_on_an_undeclared_failure(
  tmp_path, monkeypatch
):
  cfg, verdict = _regress_cfg(
    tmp_path, "open_bug.pkt\n",
    [_Case("open_bug.pkt", False), _Case("surprise.pkt", False)],
  )
  monkeypatch.setattr(engine, "run_corpus", lambda *a, **k: verdict)
  step = engine._step_regress(cfg)
  assert step.status == "failed"
  assert "UNEXPLAINED: surprise.pkt" in step.detail


def test_regress_fails_when_a_declared_case_starts_passing(
  tmp_path, monkeypatch
):
  """A cured bug whose entry stays behind excuses the next real
  failure of that case."""
  cfg, verdict = _regress_cfg(
    tmp_path, "cured.pkt\n", [_Case("cured.pkt", True)]
  )
  monkeypatch.setattr(engine, "run_corpus", lambda *a, **k: verdict)
  step = engine._step_regress(cfg)
  assert step.status == "failed"
  assert "STALE DECLARATION" in step.detail
  assert "agreeing wrongly" in step.detail


# --- the reproducer gate, wired into the hunt step -------------------

def _hunt_cfg(tmp_path, **kw):
  cfg = _cfg(tmp_path, **kw)
  (cfg.kb / "corpus" / "from_hunt").mkdir(parents=True)
  (cfg.kb / "findings").mkdir(parents=True)
  return cfg


class _FakeHuntResult:
  total_cost_usd = 0.0
  turns = 3
  context_items = 0
  theory_docs_written = 1
  theory_writes_persisted = 1
  theory_losses: list = []
  kb_calls = {"record_theory": 1}


def _run_hunt_step(cfg, monkeypatch, writes, verdicts, *, bpf_ran=True):
  """Drive `_step_hunt` with a hunt that writes `writes` and no agent."""
  import harness.reproducers as rp

  monkeypatch.setattr(
    engine, "hunt_capability", lambda **k: (True, "ok")
  )
  monkeypatch.setattr(engine, "_read_spend", lambda cfg: 0.0)
  monkeypatch.setattr(engine, "_write_spend", lambda cfg, v: None)
  monkeypatch.setattr(engine, "_pick_focus", lambda cfg: None)
  monkeypatch.setattr(
    engine, "resolve_claude_home", lambda h: None
  )

  def fake_run(coro):
    coro.close()
    for name, body in writes.items():
      (cfg.kb / "corpus" / "from_hunt" / name).write_text(
        body, encoding="utf-8"
      )
    return _FakeHuntResult()

  import asyncio
  monkeypatch.setattr(asyncio, "run", fake_run)
  monkeypatch.setattr(
    engine, "_gate_verifier",
    lambda cfg: (lambda files: (verdicts, "fake", bpf_ran)),
  )
  return engine._step_hunt(cfg), rp


class _GateCase:
  def __init__(self, passed, oracles):
    self.passed = passed
    self.oracles = oracles


def test_hunt_goes_red_and_declares_an_undeclared_reproducer(
  tmp_path, monkeypatch
):
  """The failure this whole gate exists for, in the step that must
  report it: a hunt writes a red case, leaves no KNOWN_RED entry, and
  the next cycle's selftest refuses its baseline. Declared here, one
  step before that can happen — and the step still goes red, because
  writing the entry buys the next cycle its measurement and nobody
  any silence."""
  cfg = _hunt_cfg(tmp_path)
  step, rp = _run_hunt_step(
    cfg, monkeypatch, {"new.pkt": "name: x\n"},
    {"new.pkt": _GateCase(False, {"interpreter": "fail"})},
  )
  assert step.status == "failed"
  assert "UNDECLARED RED" in step.detail
  assert rp.load_declarations(cfg.kb) == {"new.pkt": rp.UNATTRIBUTED}


def test_hunt_withdraws_a_declaration_for_a_case_that_passes(
  tmp_path, monkeypatch
):
  """The other half. A declaration that does not describe a failure
  excuses the next real failure of that case, so declaring cannot be
  used to make an inconvenient case go quiet."""
  cfg = _hunt_cfg(tmp_path)
  import harness.reproducers as rp
  (cfg.kb / "corpus" / "from_hunt" / "new.pkt").write_text(
    "name: x\n", encoding="utf-8"
  )
  rp.declare(cfg.kb, "new.pkt", "finding/x", "")
  step, rp = _run_hunt_step(
    cfg, monkeypatch, {"new.pkt": "name: x2\n"},
    {"new.pkt": _GateCase(True, {"interpreter": "pass", "bpf": "pass"})},
  )
  assert step.status == "failed"
  assert "WRONGLY DECLARED" in step.detail
  assert rp.load_declarations(cfg.kb) == {}


def test_hunt_stays_green_when_its_cases_are_declared(
  tmp_path, monkeypatch
):
  """A gate that fires on a correct hunt is noise, and noise is how a
  step stops being read."""
  cfg = _hunt_cfg(tmp_path)
  import harness.reproducers as rp
  (cfg.kb / "corpus" / "from_hunt" / "new.pkt").write_text(
    "name: x\n", encoding="utf-8"
  )
  rp.declare(cfg.kb, "new.pkt", "finding/x", "")
  step, _ = _run_hunt_step(
    cfg, monkeypatch, {"new.pkt": "name: x2\n"},
    {"new.pkt": _GateCase(False, {"interpreter": "fail"})},
  )
  assert step.status == "ok"
  assert "1 red_declared" in step.detail


def test_a_gate_that_cannot_verify_is_a_failure_not_a_pass(
  tmp_path, monkeypatch
):
  """`RemoteUnavailable` from the verifier means the cases were never
  run. Treating that as "nothing to declare" is the silent-skip
  defect this workspace was opened to remove."""
  cfg = _hunt_cfg(tmp_path)
  monkeypatch.setattr(
    engine, "hunt_capability", lambda **k: (True, "ok")
  )
  monkeypatch.setattr(engine, "_read_spend", lambda cfg: 0.0)
  monkeypatch.setattr(engine, "_write_spend", lambda cfg, v: None)
  monkeypatch.setattr(engine, "_pick_focus", lambda cfg: None)
  monkeypatch.setattr(engine, "resolve_claude_home", lambda h: None)

  def fake_run(coro):
    coro.close()
    (cfg.kb / "corpus" / "from_hunt" / "new.pkt").write_text(
      "name: x\n", encoding="utf-8"
    )
    return _FakeHuntResult()

  def boom(files):
    raise engine.RemoteUnavailable("the box went away")

  import asyncio
  monkeypatch.setattr(asyncio, "run", fake_run)
  monkeypatch.setattr(engine, "_gate_verifier", lambda cfg: boom)
  step = engine._step_hunt(cfg)
  assert step.status == "failed"
  assert "COULD NOT VERIFY" in step.detail


def test_the_gate_verifies_on_the_remote_when_there_is_one(tmp_path):
  """The workstation cannot run the BPF oracle at all, and a skipped
  oracle does not fail a case — so a local verdict there would call a
  bpf-only reproducer green and withdraw a correct declaration."""
  from harness.soak.remote import RemoteHost
  cfg = _cfg(tmp_path, remote=RemoteHost.parse("worker@10.0.0.1"))
  verifier = engine._gate_verifier(cfg)
  assert verifier.__module__.endswith("soak.remote")
  assert engine._gate_verifier(_cfg(tmp_path)).__module__.endswith(
    "reproducers"
  )


# --- the selftest step has to NAME what broke its baseline -----------

class _Rep:
  """The parts of a SelftestReport the step reads."""
  def __init__(self, **kw):
    self.baseline_green = kw.get("baseline_green", True)
    self.baseline_cases = kw.get("baseline_cases", 100)
    self.unexpected_red = tuple(kw.get("unexpected_red", ()))
    self.stale_known_red = tuple(kw.get("stale_known_red", ()))
    self.results = list(kw.get("results", []))
    self.detected = list(kw.get("detected", []))
    self.measurable = list(kw.get("measurable", []))


def _selftest_with(tmp_path, monkeypatch, rep):
  cfg = _cfg(tmp_path)
  corpus = cfg.fwl_repo / "fwl" / "tests" / "corpus"
  corpus.mkdir(parents=True)
  monkeypatch.setattr(engine, "run_selftest", lambda *a, **k: rep)
  return engine._step_selftest(cfg)


def test_a_broken_baseline_names_the_cases_that_broke_it(
  tmp_path, monkeypatch
):
  """The 2026-08-15 12:50 cycle printed `baseline corpus not green
  (1805 cases)` for ONE undeclared case and stopped there. The whole
  detection number was gone and nothing said which file did it — while
  the report had held the list the entire time."""
  step = _selftest_with(tmp_path, monkeypatch, _Rep(
    baseline_green=False, baseline_cases=1805,
    unexpected_red=("truncated_v4_ethertype_only.pkt",),
  ))
  assert step.status == "failed"
  assert "truncated_v4_ethertype_only.pkt" in step.detail
  assert "KNOWN_RED" in step.detail


def test_a_broken_baseline_says_how_many_it_did_not_list(
  tmp_path, monkeypatch
):
  """Truncating to four is fine; truncating silently is not."""
  step = _selftest_with(tmp_path, monkeypatch, _Rep(
    baseline_green=False,
    unexpected_red=tuple(f"c{i}.pkt" for i in range(9)),
  ))
  assert "(+5 more)" in step.detail


def test_a_stale_declaration_fails_the_selftest_step(
  tmp_path, monkeypatch
):
  """`regress` measures the knowledge-base corpus alone; this step
  baselines against BOTH roots, so a stale entry in
  `f/fwl/tests/corpus` was visible to neither."""
  step = _selftest_with(tmp_path, monkeypatch, _Rep(
    stale_known_red=("cured.pkt",), detected=[1], measurable=[1],
  ))
  assert step.status == "failed"
  assert "STALE DECLARATION" in step.detail
  assert "cured.pkt" in step.detail


def test_regress_counts_the_gates_unattributed_declarations(
  tmp_path, monkeypatch
):
  """An UNATTRIBUTED entry is the gate's IOU and has to stay visible.

  It goes red once, in the cycle that caused it. After that, without a
  count of its own, it would sit inside `K red by declaration` forever
  — indistinguishable from a reproducer somebody actually stands
  behind, which is exactly what it is not.
  """
  cfg, verdict = _regress_cfg(
    tmp_path,
    "real.pkt  # finding/x\norphan.pkt  # UNATTRIBUTED\n",
    [_Case("real.pkt", False), _Case("orphan.pkt", False)],
  )
  monkeypatch.setattr(engine, "run_corpus", lambda *a, **k: verdict)
  step = engine._step_regress(cfg)
  assert step.status == "ok"
  assert "2 red by declaration" in step.detail
  assert "1 UNATTRIBUTED: orphan.pkt" in step.detail


def test_regress_says_nothing_when_every_declaration_is_attributed(
  tmp_path, monkeypatch
):
  """A line that appears on every cycle regardless is a line nobody
  reads. This one appears only when there is something to clear."""
  cfg, verdict = _regress_cfg(
    tmp_path, "real.pkt  # finding/x\n", [_Case("real.pkt", False)]
  )
  monkeypatch.setattr(engine, "run_corpus", lambda *a, **k: verdict)
  step = engine._step_regress(cfg)
  assert step.status == "ok"
  assert "UNATTRIBUTED" not in step.detail


def test_the_hunt_is_the_last_measured_step_of_a_cycle():
  """The reproducer gate closes at the END of the hunt, and that is
  only SUFFICIENT because nothing measured runs after it.

  Everything the hunt writes into the corpus is read first by the NEXT
  cycle's `regress` and `selftest`, so a declaration written before
  the hunt step returns has cost nobody a measurement. Move the hunt
  ahead of `regress` — or add a measuring step after it — and the gate
  becomes a check that notices a cycle too late, which is the thing it
  was built instead of.

  So this pins the ORDER, not a behaviour: the premise of the design
  is a fact about `run_cycle`, and a refactor that breaks it would
  otherwise break it silently.
  """
  import inspect
  src = inspect.getsource(engine.run_cycle)
  hunt_at = src.index("_step_hunt(cfg)")
  remote_at = src.index("for name in REMOTE_STEPS")
  assert remote_at < hunt_at, (
    "the hunt must run after every step that BASELINES the corpus"
  )
  # `tune` may follow it — it only reads the knowledge base and
  # measures nothing about the compiler.
  after = src[hunt_at:]
  assert "_step_regress" not in after
  assert "_step_selftest" not in after
  assert "_dispatch" not in after
