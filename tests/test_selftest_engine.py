"""End-to-end behaviour of run_selftest with the corpus runs faked.

The compiler and the kernel are stubbed out; what is under test is the
bookkeeping, which is where the harness has historically lied: what
counts as a baseline, what counts as a catch, and what a survivor
means.
"""
from __future__ import annotations

from pathlib import Path

from harness.oracles.bpf_runner import CaseVerdict, CorpusVerdict
from harness.oracles.fwl_subprocess import FwlInvocation
from harness.selftest import engine
from harness.selftest.mutations import Mutation

_MUT = Mutation(
  id="flip", description="flip a branch", target="emitter.py",
  find="ALLOW", replace="DROP", oracle="bpf",
)


def _verdict(**status: bool) -> CorpusVerdict:
  cases = [
    CaseVerdict(
      pkt_file=f"{name}.pkt", friendly_name=name, passed=ok,
      oracles={"interpreter": "pass", "bpf": "pass" if ok else "fail"},
      details={},
    )
    for name, ok in status.items()
  ]
  return CorpusVerdict(
    cases=cases, total=len(cases),
    passed=sum(1 for c in cases if c.passed),
    invocation=FwlInvocation(argv=("fwl",), exit_code=0, stdout="",
                             stderr=""),
  )


def _fwl_src(tmp_path: Path) -> Path:
  pkg = tmp_path / "src" / "fwl"
  pkg.mkdir(parents=True)
  (pkg / "cli.py").write_text("# stub\n")
  (pkg / "emitter.py").write_text("action = ALLOW\n")
  return tmp_path / "src"


def _corpus(tmp_path: Path, known_red: str = "") -> Path:
  root = tmp_path / "corpus"
  root.mkdir()
  if known_red:
    (root / "KNOWN_RED").write_text(known_red, encoding="utf-8")
  return root


def test_detection_ignores_cases_that_were_already_red(
  tmp_path, monkeypatch
):
  """A case reproducing an open finding fails with or without the
  defect. Counting it would credit a catch the harness did not make."""
  runs = [
    _verdict(good=True, openbug=False),   # baseline
    _verdict(good=True, openbug=False),   # mutant: nothing new broke
    # An undetected result is re-run before it is believed, so the
    # confirmation needs a verdict too. It agrees, so the result stands.
    _verdict(good=True, openbug=False),
  ]
  monkeypatch.setattr(
    engine, "run_corpora", lambda *a, **k: runs.pop(0)
  )
  report = engine.run_selftest(
    _fwl_src(tmp_path),
    _corpus(tmp_path, known_red="openbug.pkt\n"),
    mutations=(_MUT,),
  )
  assert report.baseline_green, "a declared failure is not a red base"
  assert report.known_red_seen == ("openbug.pkt",)
  assert report.results[0].status == "undetected"
  assert report.results[0].failed_cases == 0


def test_a_newly_broken_case_is_a_catch(tmp_path, monkeypatch):
  runs = [
    _verdict(good=True, openbug=False),
    _verdict(good=False, openbug=False),
  ]
  monkeypatch.setattr(
    engine, "run_corpora", lambda *a, **k: runs.pop(0)
  )
  report = engine.run_selftest(
    _fwl_src(tmp_path),
    _corpus(tmp_path, known_red="openbug.pkt\n"),
    mutations=(_MUT,),
  )
  res = report.results[0]
  assert res.status == "detected"
  assert res.failed_cases == 1, "only the newly broken case counts"
  assert res.caught_by == ("bpf",)


def test_an_undeclared_failure_still_voids_the_baseline(
  tmp_path, monkeypatch
):
  monkeypatch.setattr(
    engine, "run_corpora",
    lambda *a, **k: _verdict(good=True, mystery=False),
  )
  report = engine.run_selftest(
    _fwl_src(tmp_path), _corpus(tmp_path), mutations=(_MUT,)
  )
  assert not report.baseline_green
  assert report.unexpected_red == ("mystery.pkt",)
  assert report.results == [], "no mutation runs against a red base"


def test_a_known_red_entry_that_passes_is_reported_stale(
  tmp_path, monkeypatch
):
  monkeypatch.setattr(
    engine, "run_corpora", lambda *a, **k: _verdict(good=True)
  )
  report = engine.run_selftest(
    _fwl_src(tmp_path), _corpus(tmp_path, known_red="good.pkt\n"),
    mutations=(),
  )
  assert report.stale_known_red == ("good.pkt",)
  assert not report.sound


def test_a_stale_anchor_is_not_applied_not_undetected(
  tmp_path, monkeypatch
):
  """The compiler moved; no defect was planted. That is not evidence
  of coverage and must never be scored as one."""
  monkeypatch.setattr(
    engine, "run_corpora", lambda *a, **k: _verdict(good=True)
  )
  moved = Mutation(
    id="moved", description="anchor no longer present",
    target="emitter.py", find="NO_SUCH_TEXT", replace="x",
    oracle="bpf",
  )
  report = engine.run_selftest(
    _fwl_src(tmp_path), _corpus(tmp_path), mutations=(moved,)
  )
  assert report.results[0].status == "not_applied"
  assert report.applied == []
  assert not report.sound


def test_an_undetected_result_is_confirmed_before_it_is_believed(
  tmp_path, monkeypatch
):
  """A full sweep produced a false UNDETECTED once, and the same
  mutation detected 30/587 cases when re-run minutes later. Taking the
  first answer sends someone hunting a coverage gap that isn't there.
  """
  runs = [
    _verdict(good=True),                 # baseline
    _verdict(good=True),                 # mutant: nothing broke
    _verdict(good=False),                # re-run: it did break
  ]
  monkeypatch.setattr(
    engine, "run_corpora", lambda *a, **k: runs.pop(0)
  )
  report = engine.run_selftest(
    _fwl_src(tmp_path), _corpus(tmp_path), mutations=(_MUT,)
  )
  res = report.results[0]
  assert res.status == "flaky", res.status
  assert "non-determinism" in res.detail
  assert not report.sound, "a flaky result must not pass the run"


def test_a_stable_undetected_stays_undetected(tmp_path, monkeypatch):
  """Confirmation must not turn a real gap into a flake."""
  runs = [_verdict(good=True), _verdict(good=True), _verdict(good=True)]
  monkeypatch.setattr(
    engine, "run_corpora", lambda *a, **k: runs.pop(0)
  )
  report = engine.run_selftest(
    _fwl_src(tmp_path), _corpus(tmp_path), mutations=(_MUT,)
  )
  assert report.results[0].status == "undetected"


def test_a_known_red_file_is_read_from_every_corpus_root(tmp_path):
  """The selftest baselines against BOTH roots, so both need a way to
  declare. Only the knowledge base's corpus ever had the file, and one
  undeclared case in either root costs the whole detection number."""
  from harness.selftest.engine import load_known_red

  a, b = tmp_path / "compiler", tmp_path / "kb"
  a.mkdir()
  b.mkdir()
  (a / "KNOWN_RED").write_text("# header\nfrom_a.pkt\n", encoding="utf-8")
  (b / "KNOWN_RED").write_text(
    "from_b.pkt  # finding/x\n", encoding="utf-8"
  )
  assert load_known_red([a, b]) == {"from_a.pkt", "from_b.pkt"}


def test_the_compilers_corpus_has_a_known_red_file():
  """It exists so a red case there CAN be declared, and it is empty so
  that nothing has been. A case in the compiler's own regression suite
  that fails is a regression, not evidence."""
  from harness.selftest.engine import load_known_red

  root = Path(__file__).resolve().parents[2] / "f/fwl/tests/corpus"
  if not root.is_dir():
    return
  assert (root / "KNOWN_RED").is_file()
  assert load_known_red([root]) == set()
