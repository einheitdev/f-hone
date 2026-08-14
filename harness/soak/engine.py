"""One soak cycle, in Python.

Replaces scripts/hone-soak.sh. The shell version shelled back out to
`hone` for every step, which meant its control flow lived in trap
handlers, awk arithmetic and exit-code plumbing that nobody could
debug. This calls the same library functions the CLI calls, so a
failing step raises where it failed.

Cycle order — the first step is the important one:

  0. preflight   refuse to run at all unless BOTH oracles work
  1. regress     the kb corpus
  2. selftest    plant every catalogued defect against both corpora;
                 prove the harness still fails on each
  2b. bundle     load every object of a multi-zone bundle at once
                 under one pin root; the only step that can see a
                 defect in the artifact SET rather than in a program
  2c. coverage   which branches of the emitted program the corpus
                 reached — the only step whose result is a NUMBER
                 THAT CAN MOVE. Everything else is pass/fail, so a
                 week of green cycles reads the same whether the
                 corpus grew or not.
  3. fuzz        boundary_probing, oracle_divergence,
                 pipeline_equivalence, checksum_verify,
                 conntrack_lifecycle, nat_lifecycle,
                 rate_limit_lifecycle, zone_dispatch, truncation,
                 rate_limit_exhaustion, nat_edges, metamorphic
  4. hunt        the agent — budget-gated, focus rotated
  5. tune        recompute strategy weights

Preflight exists because the failure it catches is invisible: a
skipped oracle does not fail a case, so an unprivileged soak reports
a wall of green while comparing one oracle against itself. Refusing
to start is the only honest response — a degraded differential test
is not degraded, it is meaningless.
"""
from __future__ import annotations

import json
import os
import random
import shutil
import tempfile
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from ..oracles.bpf_runner import run_corpus
from ..selftest import run_selftest

_PROBE_PKT = """name: oracle availability probe
source_fw: |
  @xdp(eth0)
  default allow
test_packet:
  builder: tcp(src_ip="10.0.0.1", dst_ip="10.0.0.2", dst_port=80)
expected:
  compiles: true
  bpf_action: allow
"""


@dataclass
class StepResult:
  """Outcome of one step in the cycle."""

  name: str
  status: str  # "ok" | "findings" | "failed" | "skipped"
  detail: str = ""
  seconds: float = 0.0
  findings: int = 0


@dataclass
class SoakConfig:
  """Everything one cycle needs to run."""

  kb: Path
  fwl_repo: Path
  fwl_bin: str
  target: Path | None = None
  model: str = "claude-opus-4-7"
  daily_budget_usd: float = 10.0
  hunt_turns: int = 200
  state_dir: Path = Path(".state/soak")
  # Corpus roots the selftest measures detection against. Empty means
  # "the compiler's corpus and the knowledge base's" — see
  # _selftest_corpora.
  selftest_corpora: list[Path] = field(default_factory=list)
  # Candidate counts per fuzz strategy.
  divergence_count: int = 1000
  pipeline_count: int = 400
  checksum_count: int = 300
  # Run the branch-coverage sweep every Nth cycle (0 disables it).
  # ~8 minutes for 1127 cases, so hourly is affordable; the option
  # exists so a short cycle can still be a short cycle.
  coverage_every: int = 1
  # Fraction of hunt cycles aimed at the product (the daemon, the CLI,
  # the contracts between them) rather than at the compiler. One
  # $3.16 `--focus daemon-wiring` hunt produced three confirmed
  # findings; ~3,400 compiler fuzz candidates over months produced
  # none. The weight follows the evidence.
  daemon_hunt_share: float = 0.5


@dataclass
class SoakReport:
  """Result of a whole cycle."""

  started: str
  steps: list[StepResult] = field(default_factory=list)
  aborted: str = ""

  @property
  def findings(self) -> int:
    """Total findings written across all steps."""
    return sum(s.findings for s in self.steps)

  @property
  def ok(self) -> bool:
    """True when the cycle ran to completion without a failed step."""
    return not self.aborted and all(
      s.status != "failed" for s in self.steps
    )


class OraclePreflightError(RuntimeError):
  """Raised when the BPF oracle cannot run — soaking would be a lie."""


def preflight_oracles(fwl_bin: str, timeout: float = 120.0) -> str:
  """Verify the BPF oracle actually executes. Raises if it does not.

  Compiles and runs one trivial always-allow program. The BPF oracle
  must report `pass`; `skip` means BPF_PROG_RUN was unavailable, and
  every differential result for the rest of the cycle would be a
  single oracle agreeing with itself.

  Returns:
    A short human-readable description of the working configuration.

  Raises:
    OraclePreflightError: with the diagnosis and the fix.
  """
  with tempfile.TemporaryDirectory(prefix="hone-preflight-") as tmp:
    probe = Path(tmp)
    (probe / "probe.pkt").write_text(_PROBE_PKT)
    verdict = run_corpus(fwl_bin, probe, timeout=timeout)

  bpf = {}
  for case in verdict.cases:
    bpf = case.oracles
    if case.oracles.get("bpf") == "pass":
      return f"bpf oracle OK (uid={os.geteuid()})"
  if not verdict.cases:
    # No cases parsed at all: the probe never ran, so this says
    # nothing about BPF. Fail loudly rather than blame privileges.
    raise OraclePreflightError(
      "oracle preflight produced no cases — the probe .pkt did not "
      f"parse against this fwl build. stdout: {verdict.raw[:300]}"
      if hasattr(verdict, "raw") else
      "oracle preflight produced no cases — the probe .pkt did not "
      "parse against this fwl build."
    )

  try:
    sysctl = Path(
      "/proc/sys/kernel/unprivileged_bpf_disabled"
    ).read_text().strip()
  except OSError:
    sysctl = "?"
  raise OraclePreflightError(
    f"BPF oracle unavailable (uid={os.geteuid()}, "
    f"unprivileged_bpf_disabled={sysctl}, oracles={bpf or 'none'}). "
    "A soak without the second oracle cannot find a single bug and "
    "will report perfect results doing it. Run as root."
  )


def hunt_capability() -> tuple[bool, str]:
  """Can the agentic hunt start on this host at all?

  Three things have to be true, and each one fails differently:

    1. `claude_agent_sdk` is importable;
    2. the `claude` CLI the SDK spawns is on PATH and runs;
    3. that CLI has a credential source.

  Without this the third failure arrives as
  `ProcessError: Command failed with exit code 1`, from inside the
  SDK's transport, ten to twenty minutes into a cycle. That is loud but
  it is not a diagnosis, and the operator reading it does not learn
  that the host is simply not logged in.

  It matters more than it looks. Half of soak cycles draw
  `--focus daemon-wiring`, and the daemon hunt is where the yield has
  been — one $3.16 run produced three confirmed findings against zero
  compiler bugs from ~3,400 fuzz candidates. A soak whose hunts cannot
  start has lost the most productive half of itself while every other
  step still prints green.

  Returns:
    (True, description) when the hunt can be attempted, else
    (False, a diagnosis naming what is missing and how to fix it).

  A negative answer is definitive: with no credential source at all the
  CLI cannot authenticate. A positive one is not — an expired token
  still looks like a token from here — so the hunt step remains the
  proof, and this only removes the class of failure that has no
  diagnosis attached.
  """
  try:
    import claude_agent_sdk  # noqa: F401
  except ImportError as exc:
    return False, (
      f"claude_agent_sdk is not importable ({exc}). The hunt cannot "
      "run at all. Fix: pip install -e '.[dev,fuzz]' into the venv "
      "this soak runs from."
    )
  cli = shutil.which("claude")
  if cli is None:
    return False, (
      "the `claude` CLI is not on PATH. claude_agent_sdk drives the "
      "hunt by spawning it, so the SDK alone is not enough. Fix: "
      "npm install -g @anthropic-ai/claude-code"
    )
  home = Path(os.path.expanduser("~"))
  sources = []
  if os.environ.get("ANTHROPIC_API_KEY"):
    sources.append("ANTHROPIC_API_KEY")
  if os.environ.get("CLAUDE_CODE_OAUTH_TOKEN"):
    sources.append("CLAUDE_CODE_OAUTH_TOKEN")
  if (home / ".claude" / ".credentials.json").exists():
    sources.append(f"{home}/.claude/.credentials.json")
  if not sources:
    return False, (
      f"the `claude` CLI at {cli} has no credential source for this "
      f"user (uid={os.geteuid()}, HOME={home}): no "
      "ANTHROPIC_API_KEY, no CLAUDE_CODE_OAUTH_TOKEN, and no "
      f"{home}/.claude/.credentials.json. Every hunt this cycle and "
      "every cycle after it will fail, and HALF of them are the "
      "daemon-wiring hunts that are this soak's highest-yield step. "
      "Fix: put ANTHROPIC_API_KEY in /etc/default/hone-soak (the "
      "unit reads it) or run `claude` once as this user to log in."
    )
  return True, f"hunt OK ({cli}, credentials via {sources[0]})"


def _entropy_seed() -> int:
  """A fresh 32-bit seed per run.

  The shell version derived the seed from the hour of day, which gave
  four seeds total: after four hours the soak regenerated identical
  programs forever, and every additional hour of running added
  nothing.
  """
  return random.SystemRandom().getrandbits(32)


def run_cycle(cfg: SoakConfig, on_step=None) -> SoakReport:
  """Run one full soak cycle. Aborts early if preflight fails.

  `on_step` is called with each StepResult as it completes. Pass it.
  A cycle measures 75-90 minutes and the whole report used to print at
  the end of it, so the two lines that decide whether the weekend means
  anything — `preflight`, which is known within seconds, and
  `selftest`, the cycle's licence to report green — were invisible for
  an hour and a half. The runbook tells the operator to read them
  before walking away; they have to exist by then.
  """
  started = datetime.now(timezone.utc).isoformat(timespec="seconds")
  report = SoakReport(started=started)

  def emit(step: StepResult) -> StepResult:
    """Record a step and stream it to the caller."""
    report.steps.append(step)
    if on_step is not None:
      on_step(step)
    return step

  try:
    detail = preflight_oracles(cfg.fwl_bin)
  except OraclePreflightError as exc:
    report.aborted = str(exc)
    emit(StepResult(name="preflight", status="failed", detail=str(exc)))
    return report
  # The hunt's capability is reported HERE, in the line the runbook
  # tells the operator to read, rather than only at the hunt step
  # 60-80 minutes later. It does not abort the cycle — the other nine
  # steps are real measurements without it — but a cycle that cannot
  # hunt is a degraded cycle and must say so before anyone walks away
  # from it.
  hunt_ok, hunt_detail = hunt_capability()
  if not hunt_ok:
    detail += f"; HUNT CANNOT RUN — {hunt_detail}"
  else:
    detail += f"; {hunt_detail}"
  emit(StepResult(name="preflight", status="ok", detail=detail))

  emit(_step_regress(cfg))
  emit(_step_selftest(cfg))
  emit(_step_bundle(cfg))
  emit(_step_branch_coverage(cfg))
  for step in _steps_fuzz(cfg):
    emit(step)
  emit(_step_hunt(cfg))
  emit(_step_tune(cfg))
  _record_cycle(cfg, report)
  return report


def _record_cycle(cfg: SoakConfig, report: SoakReport) -> None:
  """Append one structured record per cycle.

  The shell version left only free text in log files, so the daily
  digest had to grep for 'FAIL'. A JSONL record per cycle means the
  digest reads data instead of guessing at prose.
  """
  day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
  path = cfg.state_dir / day / "cycles.jsonl"
  path.parent.mkdir(parents=True, exist_ok=True)
  record = {
    "started": report.started,
    "aborted": report.aborted,
    "findings": report.findings,
    "steps": [
      {
        "name": s.name, "status": s.status,
        "seconds": round(s.seconds, 1), "detail": s.detail,
        "findings": s.findings,
      }
      for s in report.steps
    ],
  }
  with path.open("a", encoding="utf-8") as fh:
    fh.write(json.dumps(record) + "\n")


def _timed(name: str, fn) -> StepResult:
  """Run `fn`, capturing duration and turning exceptions into failure."""
  started = time.monotonic()
  try:
    result = fn()
  except Exception as exc:  # noqa: BLE001 - a soak step must not kill the cycle
    return StepResult(
      name=name, status="failed", detail=f"{type(exc).__name__}: {exc}",
      seconds=time.monotonic() - started,
    )
  result.seconds = time.monotonic() - started
  return result


def _step_regress(cfg: SoakConfig) -> StepResult:
  """Run the knowledge-base corpus, honouring its KNOWN_RED file.

  A knowledge-base corpus is not a passing test suite — it is the
  evidence store, and the reproducer for an open finding has to keep
  failing until the finding is fixed. This step used to count those as
  failures, so it went red EVERY cycle for a reason nobody needed to
  act on. A step that is permanently red carries no information: the
  operator learns to skip it, and the first real regression hides
  behind the declared ones. That is the same defect as a permanently
  green step, and it is harder to notice because it looks like rigour.

  So the declared cases are excluded from the verdict and reported by
  count, exactly as `run_selftest` does — and a declared case that
  STARTS PASSING fails the step as stale, because a cured bug whose
  entry stays behind excuses the next real failure of that case.
  """
  def go() -> StepResult:
    from ..selftest.engine import load_known_red

    corpus = cfg.kb / "corpus"
    if not corpus.exists():
      return StepResult(
        name="regress", status="skipped", detail=f"no corpus at {corpus}"
      )
    verdict = run_corpus(cfg.fwl_bin, corpus, timeout=1800.0)
    declared = load_known_red([corpus])
    ran = {c.pkt_file for c in verdict.cases}
    red = {c.pkt_file for c in verdict.cases if not c.passed}
    unexplained = sorted(red - declared)
    stale = sorted((declared & ran) - red)
    total = len(verdict.cases)
    detail = (
      f"{total - len(red)}/{total} passed; "
      f"{len(red & declared)} red by declaration"
    )
    if stale:
      return StepResult(
        name="regress", status="failed",
        detail=(
          f"{detail} — STALE DECLARATION: {', '.join(stale[:4])} now "
          "pass. Confirm the finding is really fixed (and not that two "
          "oracles began agreeing wrongly), then drop the KNOWN_RED "
          "entry; leaving it excuses the next real failure."
        ),
      )
    if unexplained:
      return StepResult(
        name="regress", status="failed",
        detail=f"{detail} — UNEXPLAINED: {', '.join(unexplained[:4])}",
      )
    return StepResult(name="regress", status="ok", detail=detail)
  return _timed("regress", go)


def _selftest_corpora(cfg: SoakConfig) -> list[Path]:
  """Corpus roots the selftest measures detection against.

  Both, always. The compiler's corpus and the knowledge base's cover
  different surfaces — NAT and the hunt's own cases live in one, the
  v0.4 language cases in the other — and measuring against either
  alone reports the other's gaps as the harness's blind spots.
  """
  if cfg.selftest_corpora:
    return [p for p in cfg.selftest_corpora if p.exists()]
  roots = [
    cfg.fwl_repo / "fwl" / "tests" / "corpus",
    cfg.kb / "corpus",
  ]
  return [p for p in roots if p.exists()]


def _step_selftest(cfg: SoakConfig) -> StepResult:
  """Plant every catalogued defect; confirm the harness still notices.

  This used to plant one mutation against the 1-case smoke corpus,
  which proved only that `fwl test` still runs. The cycle's whole
  claim to meaning rests on this step: if the harness cannot fail on
  a known defect, nothing else it reports today is evidence.
  """
  def go() -> StepResult:
    roots = _selftest_corpora(cfg)
    if not roots:
      return StepResult(
        name="selftest", status="failed",
        detail=(
          "no corpus found — detection is unmeasured, so treat this "
          "cycle's green steps as unproven"
        ),
      )
    rep = run_selftest(cfg.fwl_repo / "fwl", roots, timeout=1800.0)
    if not rep.baseline_green:
      return StepResult(
        name="selftest", status="failed",
        detail=(
          f"baseline corpus not green ({rep.baseline_cases} cases) — "
          "detection cannot be measured against it"
        ),
      )
    detail = (
      f"detection {len(rep.detected)}/{len(rep.measurable)} over "
      f"{rep.baseline_cases} cases"
    )
    problems = [r for r in rep.results if not r.as_expected]
    if not problems:
      return StepResult(name="selftest", status="ok", detail=detail)
    names = ", ".join(
      f"{r.mutation.id}:{r.status}" for r in problems[:4]
    )
    return StepResult(
      name="selftest", status="failed",
      detail=f"{detail} — PLANTED DEFECTS SURVIVED: {names}",
    )
  return _timed("selftest", go)


def _step_bundle(cfg: SoakConfig) -> StepResult:
  """Load whole multi-zone bundles; check what crosses zones.

  Its own step rather than part of the selftest because it is a
  different instrument with a different denominator. Every other step
  in this cycle runs `fwl test`, which loads ONE object at a time, so
  a defect that only exists when several objects of a bundle are
  resident together cannot arise in any of them — which is exactly
  how one survived 587 corpus cases and eight hunts.

  An environment that cannot run it fails the step. A soak that
  quietly skipped this would report a wall of green over a class of
  defect it never looked at, which is the defect this whole harness
  was built to stop.

  A mutation the compiler now refuses to BUILD is reported as
  `unrepresentable` and counted apart from both detected and
  undetected. It does not fail the step — the product got better — but
  it does not silently vanish either, and a cycle in which EVERY bundle
  mutation is unrepresentable fails: at that point the scenarios have
  no positive control and their green means nothing.
  """
  def go() -> StepResult:
    from ..selftest import bundle as bundle_mod
    from ..selftest.engine import make_shim

    package = cfg.fwl_repo / "fwl" / "fwl"
    with tempfile.TemporaryDirectory(prefix="hone-soak-bundle-") as tmp:
      shim = make_shim(Path(tmp), (cfg.fwl_repo / "fwl").resolve(),
                       "python3")
      try:
        results = bundle_mod.run_scenarios(str(shim))
        baseline = bundle_mod.baseline_bundle_digests(str(shim))
      except bundle_mod.BundleUnavailable as exc:
        return StepResult(
          name="bundle", status="failed",
          detail=(
            f"whole-bundle load could not run ({exc}) — defects in "
            "the artifact set went unmeasured this cycle"
          ),
        )
      # Its own loop, outside the try above, so one unbuildable mutant
      # cannot discard the scenario results that already ran. That is
      # exactly what used to happen, and a whole section of the cycle
      # reported nothing because of it.
      mutants = []
      for mut in bundle_mod.BUNDLE_MUTATIONS:
        try:
          mutants.append(bundle_mod.run_mutation(
            package, mut, baseline_digests=baseline
          ))
        except bundle_mod.BundleUnavailable as exc:
          mutants.append(bundle_mod.BundleMutantResult(
            mutation=mut, status="unavailable",
            detail=f"could not run this mutant: {exc}",
          ))
    measured = [r for r in results if not r.control]
    passing = [r for r in measured if r.passed]
    tally = bundle_mod.tally_mutants(mutants)
    detail = (
      f"{len(passing)}/{len(measured)} scenario(s) passing, "
      f"{tally.summary()}"
    )
    bad = [r.scenario.id for r in measured if not r.as_expected]
    bad += [m.mutation.id for m in mutants if not m.as_expected]
    if not tally.has_control:
      return StepResult(
        name="bundle", status="failed",
        detail=(
          f"{detail} — NO LIVE POSITIVE CONTROL: every bundle mutation "
          "is unrepresentable, so these scenarios would print this "
          "same green against a broken compiler"
        ),
      )
    if not bad:
      declared = [r for r in measured if r.scenario.open_finding]
      if declared:
        detail += (
          f"; {len(declared)} failing by declaration (open finding)"
        )
      return StepResult(name="bundle", status="ok", detail=detail)
    return StepResult(
      name="bundle", status="failed",
      detail=f"{detail} — UNEXPECTED: {', '.join(bad[:4])}",
    )
  return _timed("bundle", go)


def _coverage_file(cfg: SoakConfig) -> Path:
  """Where the last cycle's uncovered-branch count is kept."""
  return cfg.state_dir / "branch_coverage.json"


def _cycle_count_file(cfg: SoakConfig) -> Path:
  """How many cycles have run, for the every-Nth schedules."""
  return cfg.state_dir / "cycles.json"


def _bump_cycle_count(cfg: SoakConfig) -> int:
  """Increment and return the cycle counter."""
  path = _cycle_count_file(cfg)
  n = 0
  if path.exists():
    try:
      n = int(json.loads(path.read_text()).get("n", 0))
    except (ValueError, OSError):
      n = 0
  n += 1
  path.parent.mkdir(parents=True, exist_ok=True)
  path.write_text(json.dumps({"n": n}))
  return n


def _step_branch_coverage(cfg: SoakConfig) -> StepResult:
  """Report the coverage DELTA, not just another pass/fail.

  Every other step in this cycle answers yes or no, so a weekend of
  green cycles looks identical whether the corpus reached more of the
  program on Sunday than on Friday. This step is the one number that
  can move, and a cycle that moves it by zero is itself a signal: the
  generators saturated, and more hours of the same will buy more of
  the same.

  Two guards make the number mean something. Cases that could not be
  measured are counted and reported separately — a sweep that measured
  400 of 1200 cases would otherwise look like a corpus that covers
  less. And the parity arm (the same program also run uninstrumented,
  same XDP action required) has to hold: without it the map is a
  confident description of a program that may not be the one the
  compiler emits.
  """
  def go() -> StepResult:
    if cfg.coverage_every <= 0:
      return StepResult(
        name="coverage", status="skipped",
        detail="disabled (coverage_every=0)",
      )
    cycle = _bump_cycle_count(cfg)
    if cycle % cfg.coverage_every:
      return StepResult(
        name="coverage", status="skipped",
        detail=f"cycle {cycle}, runs every {cfg.coverage_every}",
      )
    roots = _selftest_corpora(cfg)
    if not roots:
      return StepResult(
        name="coverage", status="failed",
        detail="no corpus found — nothing to measure coverage of",
      )
    import sys as _sys
    src = str((cfg.fwl_repo / "fwl").resolve())
    if src not in _sys.path:
      _sys.path.insert(0, src)
    from ..coverage import branches

    tally = branches.measure_corpus(roots)
    uncovered = len(tally.uncovered())
    measured = tally.measured
    total = len(tally.cases)
    broken = [
      c for c in tally.cases
      if c.status in ("parity_broken", "instrument_failed")
    ]
    detail = (
      f"{uncovered} branch outcome(s) never taken; "
      f"{measured}/{total} cases measured; "
      f"parity {tally.parity_checked}/{measured}"
    )
    previous = _read_coverage(cfg)
    if previous is not None:
      delta = uncovered - previous
      detail += (
        f"; delta {delta:+d} vs previous cycle"
        if delta else "; delta 0 — no branch moved this cycle"
      )
    _write_coverage(cfg, uncovered)
    if broken:
      # Parity is the control arm. If it breaks, the coverage number
      # describes a program the compiler did not emit, and reporting
      # it as a measurement would be worse than reporting nothing.
      names = ", ".join(c.path.name for c in broken[:4])
      return StepResult(
        name="coverage", status="failed",
        detail=f"{detail} — INSTRUMENT UNSOUND on: {names}",
      )
    if tally.parity_checked != measured:
      return StepResult(
        name="coverage", status="failed",
        detail=(
          f"{detail} — {measured - tally.parity_checked} case(s) "
          "measured without a control run"
        ),
      )
    return StepResult(name="coverage", status="ok", detail=detail)
  return _timed("coverage", go)


def _read_coverage(cfg: SoakConfig) -> int | None:
  """The previous cycle's uncovered-outcome count, if any."""
  path = _coverage_file(cfg)
  if not path.exists():
    return None
  try:
    return int(json.loads(path.read_text())["uncovered"])
  except (ValueError, KeyError, OSError):
    return None


def _write_coverage(cfg: SoakConfig, uncovered: int) -> None:
  """Persist this cycle's uncovered-outcome count."""
  path = _coverage_file(cfg)
  path.parent.mkdir(parents=True, exist_ok=True)
  path.write_text(json.dumps({"uncovered": uncovered}))


def _steps_fuzz(cfg: SoakConfig) -> list[StepResult]:
  """Run each fuzz strategy with a fresh seed."""
  from ..strategies import (
    boundary_probing, checksum_verify, conntrack_lifecycle,
    metamorphic, nat_edges, nat_lifecycle, oracle_divergence,
    pipeline_equivalence, rate_limit_exhaustion,
    rate_limit_lifecycle, truncation, zone_dispatch,
  )
  from ..strategies.runner import run_strategy

  steps: list[StepResult] = []

  def run_gen(name: str, cands) -> StepResult:
    _, results = run_strategy(
      list(cands), fwl_bin=cfg.fwl_bin, kb_root=cfg.kb,
      strategy_name=name,
    )
    unavailable = results.oracle_unavailable
    detail = (
      f"agree={results.agree} divergent={results.divergent} "
      f"compile_failed={results.compile_failed} "
      f"oracle_unavailable={unavailable}"
    )
    if unavailable:
      detail += "  ! single-oracle cases: no differential test happened"
    return StepResult(
      name=f"fuzz:{name}",
      status="findings" if results.findings_written else "ok",
      detail=detail,
      findings=len(results.findings_written),
    )

  steps.append(_timed(
    "fuzz:boundary_probing",
    lambda: run_gen("boundary_probing", boundary_probing.generate()),
  ))
  steps.append(_timed(
    "fuzz:oracle_divergence",
    lambda: run_gen(
      "oracle_divergence",
      oracle_divergence.generate(
        count=cfg.divergence_count, seed=_entropy_seed()
      ),
    ),
  ))
  steps.append(_timed(
    "fuzz:checksum_verify",
    lambda: run_gen("checksum_verify", checksum_verify.generate()),
  ))
  steps.append(_timed(
    "fuzz:conntrack_lifecycle",
    lambda: run_gen(
      "conntrack_lifecycle", conntrack_lifecycle.generate()
    ),
  ))
  steps.append(_timed(
    "fuzz:nat_lifecycle",
    lambda: run_gen("nat_lifecycle", nat_lifecycle.generate()),
  ))
  steps.append(_timed(
    "fuzz:rate_limit_lifecycle",
    lambda: run_gen(
      "rate_limit_lifecycle", rate_limit_lifecycle.generate()
    ),
  ))
  steps.append(_timed(
    "fuzz:zone_dispatch",
    lambda: run_gen("zone_dispatch", zone_dispatch.generate()),
  ))
  # The branch-coverage-directed three. They are in the corpus as
  # frozen cases too; running them as strategies as well is what keeps
  # them growing with the compiler rather than aging into a fixed set.
  steps.append(_timed(
    "fuzz:truncation",
    lambda: run_gen("truncation", truncation.generate()),
  ))
  steps.append(_timed(
    "fuzz:rate_limit_exhaustion",
    lambda: run_gen(
      "rate_limit_exhaustion", rate_limit_exhaustion.generate()
    ),
  ))
  steps.append(_timed(
    "fuzz:nat_edges",
    lambda: run_gen("nat_edges", nat_edges.generate()),
  ))

  # Metamorphic relations need no oracle, so they get their own step:
  # a difference between two forms of one program is a bug by
  # construction, and it is the only technique here that can catch a
  # misconception the interpreter and emitter SHARE.
  def metamorphic_step() -> StepResult:
    mm = metamorphic.run_metamorphic(metamorphic.generate())
    detail = (
      f"interp_agree={mm.interpreter_agree} bpf_agree={mm.bpf_agree} "
      f"divergent={mm.divergent} compile_failed={mm.compile_failed}"
    )
    if mm.bpf_unavailable:
      detail += (
        f"  ! {mm.bpf_unavailable} compared on the interpreter only"
      )
    return StepResult(
      name="fuzz:metamorphic",
      status="findings" if mm.divergent else "ok",
      detail=detail,
      findings=mm.divergent,
    )
  steps.append(_timed("fuzz:metamorphic", metamorphic_step))

  # pipeline_equivalence compares two compilations of one program
  # (single vs. split), so it bypasses the oracle runner entirely.
  def pipeline() -> StepResult:
    cands = list(pipeline_equivalence.generate())
    eq = pipeline_equivalence.run_equivalence(cands, kb_root=cfg.kb)
    return StepResult(
      name="fuzz:pipeline_equivalence",
      status="findings" if eq.divergent else "ok",
      detail=(
        f"agree={eq.agree} divergent={eq.divergent} "
        f"skipped={eq.skipped} errors={eq.errors}"
      ),
      findings=eq.divergent,
    )
  steps.append(_timed("fuzz:pipeline_equivalence", pipeline))
  return steps


def _spend_file(cfg: SoakConfig) -> Path:
  """Path of today's spend tally."""
  day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
  return cfg.state_dir / day / "spend.json"


def _read_spend(cfg: SoakConfig) -> float:
  """Today's accumulated hunt spend in USD."""
  path = _spend_file(cfg)
  if not path.exists():
    return 0.0
  try:
    return float(json.loads(path.read_text()).get("usd", 0.0))
  except (ValueError, OSError):
    return 0.0


def _write_spend(cfg: SoakConfig, usd: float) -> None:
  """Persist today's accumulated hunt spend."""
  path = _spend_file(cfg)
  path.parent.mkdir(parents=True, exist_ok=True)
  path.write_text(json.dumps({"usd": round(usd, 4)}))


# Hunt foci, split by what they aim at. The compiler has been fuzzed
# for months by ~3,400 deterministic candidates and hunted eight times;
# the product around it — the daemon, the CLI, the contracts between
# them — had never been hunted at all until one `--focus daemon-wiring`
# run produced three confirmed findings for $3.16, including a
# redirect-destination defect that BOTH software oracles here are
# structurally blind to. The weighting is that measurement, not a
# preference.
_PRODUCT_FOCI = ("daemon-wiring",)
_COMPILER_FOCI = (
  None, "state-writes", "emitted-c-review", "nat-bypass",
  "conntrack-poisoning", "checksum-corruption",
)


def _pick_focus(cfg: SoakConfig, rng=None) -> str | None:
  """Choose this cycle's hunt focus.

  Random rather than round-robin: a soak that is interrupted and
  restarted resets any counter, and a fixed rotation would then keep
  replaying its first entries. `daemon_hunt_share` is the probability
  of a product-facing hunt.
  """
  rng = rng or random.SystemRandom()
  if rng.random() < cfg.daemon_hunt_share:
    return rng.choice(_PRODUCT_FOCI)
  return rng.choice(_COMPILER_FOCI)


def _step_hunt(cfg: SoakConfig) -> StepResult:
  """Run the agentic hunt, gated on the day's spend."""
  def go() -> StepResult:
    # Checked here as well as at preflight, because the answer names
    # the fix and the SDK's own failure does not: an unauthenticated
    # host raises `ProcessError: Command failed with exit code 1` from
    # inside the transport, which is loud, correctly counted as a
    # failure, and completely undiagnostic.
    can_hunt, why = hunt_capability()
    if not can_hunt:
      return StepResult(name="hunt", status="failed", detail=why)
    spent = _read_spend(cfg)
    if spent >= cfg.daily_budget_usd:
      return StepResult(
        name="hunt", status="skipped",
        detail=f"daily budget reached ({spent:.2f}/"
               f"{cfg.daily_budget_usd:.2f} USD)",
      )
    import asyncio
    from ..agents.pod import hunt as _hunt

    focus = _pick_focus(cfg)
    result = asyncio.run(_hunt(
      kb_root=cfg.kb,
      target=cfg.target,
      fwl_repo_root=cfg.fwl_repo,
      max_turns=cfg.hunt_turns,
      model=cfg.model,
      solr_url=None,
      focus=focus,
    ))
    _write_spend(cfg, spent + float(result.total_cost_usd))
    detail = (
      f"focus={focus or 'none'} turns={result.turns} "
      f"cost=${result.total_cost_usd:.4f} "
      f"prior_context={result.context_items}"
    )
    # A record_theory CALL is not a recorded theory: `write_theory`
    # compare-and-sets, so an invented base_hash gets a CONFLICT and
    # persists nothing. Counting calls made a hunt that wrote nothing
    # read exactly like one that wrote 18 documents.
    calls = result.kb_calls.get("record_theory")
    written = result.theory_docs_written
    if calls:
      detail += f" theories={written}/{calls} persisted"
      if written != calls:
        return StepResult(
          name="hunt", status="failed",
          detail=(
            f"{detail} — {calls - written} record_theory call(s) "
            "persisted nothing"
          ),
        )
    return StepResult(name="hunt", status="ok", detail=detail)
  return _timed("hunt", go)


def _step_tune(cfg: SoakConfig) -> StepResult:
  """Recompute strategy weights from accumulated runs."""
  def go() -> StepResult:
    import math

    from ..scheduling import recompute_weights
    reg = recompute_weights(cfg.kb, c=math.sqrt(2))
    if not reg.weights:
      return StepResult(
        name="tune", status="skipped", detail="no strategy runs yet"
      )
    top = sorted(
      reg.weights.items(), key=lambda kv: kv[1], reverse=True
    )[:3]
    summary = " ".join(f"{k}={v:.2f}" for k, v in top)
    return StepResult(name="tune", status="ok", detail=summary)
  return _timed("tune", go)
