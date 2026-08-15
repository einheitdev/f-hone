"""One soak cycle, in Python.

Replaces scripts/hone-soak.sh. The shell version shelled back out to
`hone` for every step, which meant its control flow lived in trap
handlers, awk arithmetic and exit-code plumbing that nobody could
debug. This calls the same library functions the CLI calls, so a
failing step raises where it failed.

Where the steps run
-------------------
A cycle needs two things that are not on one machine: root with a
working `BPF_PROG_RUN` (the VM), and a credential the `claude` CLI
accepts (the operator's workstation, where his subscription lives).
With `SoakConfig.remote` set, the driver runs on the host, the
privileged steps are executed over ssh, and the hunt runs locally —
the same topology `takt` uses, where the Claude process never runs on
a VM and the VM only ever executes commands. With `remote` unset
every step runs in-process, which is what the tests do and what a
single-machine run still does.

**The step functions are identical in both topologies.** Only the
process they execute in changes. That is deliberate: KNOWN_RED
handling, the bundle instrument's third verdict and every other thing
that makes a step honest has exactly one implementation, and moving
the work to another machine cannot quietly get a different one.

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
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from ..oracles.bpf_runner import run_corpus
from ..selftest import run_selftest
from .remote import RemoteHost, RemoteUnavailable
from . import remote as remote_mod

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
  # Machine-readable numbers the DRIVER needs, as opposed to the prose
  # an operator reads. Only the coverage step uses it today: the
  # uncovered-outcome count has to cross a machine boundary so the
  # host — the one place that sees every cycle — can compute the
  # delta. A step executed remotely writes no cycle state of its own.
  data: dict = field(default_factory=dict)

  def to_dict(self) -> dict:
    """Serialise for the JSONL record and for the ssh transport."""
    return {
      "name": self.name, "status": self.status, "detail": self.detail,
      "seconds": round(self.seconds, 1), "findings": self.findings,
      "data": self.data,
    }

  @classmethod
  def from_dict(cls, raw: dict) -> "StepResult":
    """Rebuild a step a remote host measured."""
    return cls(
      name=str(raw.get("name", "?")),
      status=str(raw.get("status", "failed")),
      detail=str(raw.get("detail", "")),
      seconds=float(raw.get("seconds", 0.0)),
      findings=int(raw.get("findings", 0)),
      data=dict(raw.get("data") or {}),
    )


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
  # Where the privileged steps run. None means "this machine", which
  # is what the tests and a single-box run do. Set, it names the VM
  # that has root and a working BPF_PROG_RUN; the hunt still runs
  # here, because the credential is here.
  remote: RemoteHost | None = None
  # Cadence the driver is scheduled at, in minutes. Recorded with
  # each cycle so the digest can tell "the host was asleep" from "the
  # soak was running and found nothing" — see `report.build_digest`.
  cadence_minutes: int = 90
  # HOME the `claude` CLI runs under, selecting which subscription's
  # credential store it reads. None means "inherit". See
  # `CLAUDE_HOME_ENV`: the operator's `claude1` is a shell alias that
  # sets HOME, and a systemd unit has no aliases.
  claude_home: str | None = None


@dataclass
class SoakReport:
  """Result of a whole cycle."""

  started: str
  steps: list[StepResult] = field(default_factory=list)
  aborted: str = ""
  # "local", or "host -> user@vm:/opt/f-hone". Recorded because a
  # number measured on another machine and a number measured here are
  # not interchangeable evidence, and the report should say which it
  # is without anyone having to remember how the box was configured.
  topology: str = "local"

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


# Which credential store the `claude` CLI reads, as a HOME.
#
# The operator keeps several subscriptions in isolated homes and
# selects between them with a shell alias (`~/.zshrc:92`):
#
#     alias claude1='HOME=$HOME/claude-work claude'
#     alias claude2='HOME=$HOME/claude-private claude'
#
# There is no `claude1` binary. It is the same
# `~/.local/bin/claude` pointed at a different `~/.claude/`, and the
# selection is INVISIBLE to anything that is not an interactive zsh —
# which a systemd user unit is not. So the harness cannot discover
# it; it has to be told, and the unit is what tells it.
#
# Getting this wrong is not a loud failure. All three stores contain
# a `.credentials.json`, so every file-existence check passes against
# every one of them; two of the three are two months expired. That is
# this round's own defect with a second account attached.
CLAUDE_HOME_ENV = "HONE_CLAUDE_HOME"


def resolve_claude_home(explicit: str | Path | None = None) -> str | None:
  """The HOME to run the `claude` CLI under, or None for inherited.

  None is the honest default: with nothing configured, the CLI reads
  whatever `$HOME` the process has, which is what it did before this
  existed. Guessing a sibling directory would pick an account by
  accident, and picking the wrong account is exactly the failure this
  function exists to make impossible.
  """
  if explicit:
    return str(explicit)
  value = os.environ.get(CLAUDE_HOME_ENV)
  return value or None


def _claude_env(claude_home: str | None) -> dict[str, str]:
  """Environment overrides for a `claude` subprocess."""
  return {"HOME": claude_home} if claude_home else {}


# What the CLI says when its stored OAuth token has aged out. Matched
# case-insensitively; the point is to name the fix, and the fix for an
# expired token is different from the fix for no token at all.
_EXPIRED_MARKERS = (
  "oauth access token has expired",
  "failed to authenticate",
  "not logged in",
  "invalid api key",
  "authentication_error",
)


def hunt_credential_probe(
  cli: str, timeout: float = 90.0, claude_home: str | None = None,
) -> tuple[bool, str]:
  """Ask the CLI whether its credential still WORKS, not just exists.

  A stored `~/.claude/.credentials.json` is an OAuth token on a
  refresh cycle. A file check says a token is present; it says nothing
  about whether the token is live, and an expired one looks identical
  from the filesystem. Measured on this workstation while building the
  split topology: `~/.claude/.credentials.json` existed, the static
  check said `hunt OK`, and `claude -p` answered `401 OAuth access
  token has expired`.

  That is the same defect as every other one this harness exists to
  find — a check that passes without proving anything — and it would
  have cost a whole weekend of hunts while the preflight line the
  runbook tells the operator to read said the hunt was fine.

  One round trip and a handful of output tokens, once per cycle,
  against a 40-50 minute cycle whose most productive step this gates.

  **It must probe the same HOME the hunt will run under.** A probe of
  a different account is a correct answer to a question nobody asked,
  and it is how this check first reported an expired token for a
  subscription the soak never uses.

  Returns:
    (True, description) when the CLI answered, else (False, what it
    said and what to do about it).
  """
  env = {**os.environ, **_claude_env(claude_home)}
  try:
    proc = subprocess.run(
      [cli, "-p", "reply with exactly: OK"],
      capture_output=True, text=True, timeout=timeout, env=env,
    )
  except subprocess.TimeoutExpired:
    return False, (
      f"`{cli} -p` did not answer within {timeout:.0f}s. Treated as "
      "unavailable: the hunt would spend its whole turn budget "
      "against the same wall."
    )
  except OSError as exc:
    return False, f"could not run `{cli}`: {exc}"
  blob = f"{proc.stdout}\n{proc.stderr}".lower()
  hit = next((m for m in _EXPIRED_MARKERS if m in blob), "")
  if hit or proc.returncode != 0:
    where = claude_home or os.environ.get("HOME", "?")
    return False, (
      f"the `claude` CLI answered `"
      f"{(proc.stdout or proc.stderr).strip()[:160]}` with "
      f"HOME={where}. The stored credential exists but does NOT "
      "work — an OAuth token on a refresh cycle looks identical from "
      "the filesystem whether it is live or expired. **Check WHICH "
      "account this is before re-authenticating.** The operator keeps "
      "one subscription per isolated HOME and selects between them "
      "with a shell alias (`~/.zshrc:92`, `claude1` = "
      "`HOME=$HOME/claude-work claude`); every one of those homes has "
      f"a `.credentials.json`, so a stale one at {where} says nothing "
      "about the others. Fix: point "
      f"{CLAUDE_HOME_ENV} at the right home, or re-authenticate that "
      f"account with `HOME={where} claude`."
    )
  return True, "credential answered"


def hunt_capability(
  probe: bool = False, claude_home: str | Path | None = None,
) -> tuple[bool, str]:
  """Can the agentic hunt start on this host at all?

  Called on the machine the hunt RUNS on, which since the topology
  split is the driver's host and not the oracle VM. That is the whole
  reason the split exists: root with a working `BPF_PROG_RUN` is on
  the VM, the credential the `claude` CLI accepts is on the operator's
  workstation, and the answer to "give the VM a credential" is that
  there is no API key to give. Copying `~/.claude/.credentials.json`
  across is not a fix either — it is an OAuth token on a refresh
  cycle, so it would go stale mid-weekend and the hunts would resume
  failing with a less obvious error than the one they fail with now.

  Four things have to be true, and each one fails differently:

    1. `claude_agent_sdk` is importable;
    2. the `claude` CLI the SDK spawns is on PATH and runs;
    3. it is pointed at the RIGHT credential store — see
       `CLAUDE_HOME_ENV`, because the operator selects between
       subscriptions with a HOME, and an interactive-shell alias is
       invisible to a systemd user unit;
    4. that store's credential still works.

  (3) is not hypothetical and (4) does not catch it. All three of
  this operator's homes hold a `.credentials.json`; two are two
  months expired. Probing the wrong one answers correctly and
  usefully about an account the soak never touches, and the
  diagnosis then sends someone to re-authenticate it.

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
  CLI cannot authenticate. A positive one is only as good as `probe`
  — an expired token is indistinguishable from a live one on the
  filesystem, and that is not hypothetical: measured on this
  workstation, a present `~/.claude/.credentials.json` reported `hunt
  OK` while `claude -p` answered `401 OAuth access token has expired`.
  Pass `probe=True` (the driver's preflight does) to make the positive
  answer mean something.

  Args:
    probe: also ask the CLI whether its credential still works. Costs
      one round trip; buys the difference between "a token file is
      there" and "the hunt will run".
    claude_home: HOME to resolve the credential store under, so the
      check and the hunt look at the SAME account. Defaults to
      `$HONE_CLAUDE_HOME`, then to the inherited HOME.
  """
  home_override = resolve_claude_home(claude_home)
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
  # The store the CLI will actually read, which is the one the hunt
  # will read, because both are given the same HOME.
  home = Path(home_override or os.path.expanduser("~"))
  sources = []
  if os.environ.get("ANTHROPIC_API_KEY"):
    sources.append("ANTHROPIC_API_KEY")
  if os.environ.get("CLAUDE_CODE_OAUTH_TOKEN"):
    sources.append("CLAUDE_CODE_OAUTH_TOKEN")
  if (home / ".claude" / ".credentials.json").exists():
    sources.append(f"{home}/.claude/.credentials.json")
  where = (
    f"HOME={home} (from {CLAUDE_HOME_ENV})" if home_override
    else f"HOME={home} (inherited)"
  )
  if not sources:
    return False, (
      f"the `claude` CLI at {cli} has no credential source under "
      f"{where}: no ANTHROPIC_API_KEY, no CLAUDE_CODE_OAUTH_TOKEN, "
      f"and no {home}/.claude/.credentials.json. Every hunt this "
      "cycle and every cycle after it will fail, and HALF of them "
      "are the daemon-wiring hunts that are this soak's "
      "highest-yield step. The hunt runs on the DRIVER's host, so "
      "this is the machine that needs the credential — not the "
      "oracle VM.\n"
      "Fix, and CHECK WHICH ACCOUNT FIRST: this operator keeps one "
      "subscription per isolated HOME, selected by a shell alias "
      "(`~/.zshrc:92`, `claude1` = `HOME=$HOME/claude-work claude`). "
      "That alias does not exist in a systemd unit, so the home has "
      f"to be named explicitly — set {CLAUDE_HOME_ENV} in "
      "~/.config/hone-soak.env or in the unit. Only if the right "
      "home genuinely has no credential is logging in the answer."
    )
  if probe:
    live, why = hunt_credential_probe(cli, claude_home=home_override)
    if not live:
      return False, (
        f"the credential at {sources[0]} does not work: {why}"
      )
    return True, f"hunt OK ({cli}, {where}, {sources[0]} answered)"
  return True, (
    f"hunt OK ({cli}, {where}, credentials via {sources[0]} — "
    "UNPROBED, file presence only)"
  )


def _step_preflight(cfg: SoakConfig) -> StepResult:
  """The oracle preflight, as a step so it can cross a machine border.

  Only the ORACLE half is here. Hunt capability is checked by the
  driver, on the machine the hunt runs on — which after the topology
  split is not this one when this one is the VM. Asking the VM whether
  it can hunt would answer a question nobody needs and miss the one
  that matters.
  """
  def go() -> StepResult:
    try:
      return StepResult(
        name="preflight", status="ok",
        detail=preflight_oracles(cfg.fwl_bin),
      )
    except OraclePreflightError as exc:
      return StepResult(
        name="preflight", status="failed", detail=str(exc)
      )
  return _timed("preflight", go)


def _entropy_seed() -> int:
  """A fresh 32-bit seed per run.

  The shell version derived the seed from the hour of day, which gave
  four seeds total: after four hours the soak regenerated identical
  programs forever, and every additional hour of running added
  nothing.
  """
  return random.SystemRandom().getrandbits(32)


# Steps that need root and a working BPF_PROG_RUN, in cycle order.
# Everything not in here runs where the driver runs: the hunt because
# that is where the credential is, `tune` because it only reads the
# knowledge base.
REMOTE_STEPS = ("regress", "selftest", "bundle", "coverage", "fuzz")


def local_steps(
  cfg: SoakConfig, name: str, prev_uncovered: dict | None = None,
) -> list[StepResult]:
  """Run one named step (or step group) in this process.

  The single implementation of every step, called both by a local
  cycle and — through `hone soak-step` — by a remote one.
  """
  if name == "preflight":
    return [_step_preflight(cfg)]
  if name == "regress":
    return [_step_regress(cfg)]
  if name == "selftest":
    return [_step_selftest(cfg)]
  if name == "bundle":
    return [_step_bundle(cfg)]
  if name == "coverage":
    return [_step_branch_coverage(cfg, prev_uncovered)]
  if name == "fuzz":
    return _steps_fuzz(cfg)
  raise KeyError(f"no such soak step: {name}")


STEP_NAMES = (
  "preflight", "regress", "selftest", "bundle", "coverage", "fuzz",
)


def _dispatch(
  cfg: SoakConfig, name: str, prev_uncovered: dict | None = None,
) -> list[StepResult]:
  """Run a step here, or on the remote when one is configured.

  Raises:
    RemoteUnavailable: propagated deliberately. A step that could not
      be dispatched is not a failed measurement, it is no measurement,
      and `run_cycle` aborts the whole cycle on it rather than filing
      a dozen unrelated-looking failures.
  """
  if cfg.remote is None:
    return local_steps(cfg, name, prev_uncovered)
  extra: list[str] = []
  if name == "coverage" and prev_uncovered is not None:
    extra = ["--prev-uncovered", str(prev_uncovered["uncovered"])]
    op_prev = prev_uncovered.get("operand_uncovered")
    if op_prev is not None and op_prev >= 0:
      extra += ["--prev-operand-uncovered", str(op_prev)]
  payload = remote_mod.run_step(cfg.remote, name, extra)
  steps = payload.get("steps")
  if not isinstance(steps, list) or not steps:
    raise RemoteUnavailable(
      f"step `{name}` on {cfg.remote.destination} answered with no "
      f"steps: {str(payload)[:300]}"
    )
  results = [StepResult.from_dict(s) for s in steps]
  _absorb_kb(cfg, payload.get("kb") or {}, results)
  return results


def _absorb_kb(
  cfg: SoakConfig, delta: dict, steps: list[StepResult]
) -> None:
  """Write a remote step's new knowledge-base files into ours.

  A finding written on the VM and never carried back is the one
  artifact a soak exists to produce, lost on exactly the cycles that
  found something. Any problem doing so is appended to the step's
  detail and turns it red — losing evidence is not a footnote.
  """
  if not delta.get("files") and not delta.get("overflow"):
    return
  written, problems = remote_mod.apply_kb_files(cfg.kb, delta)
  target = steps[-1]
  if written:
    target.detail += f"; {written} kb file(s) carried back"
  if problems:
    target.status = "failed"
    target.detail += (
      f"; KB TRANSFER INCOMPLETE: {'; '.join(problems[:3])}"
    )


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
  report = SoakReport(
    started=started,
    topology=(
      f"host -> {cfg.remote.describe()}" if cfg.remote else "local"
    ),
  )

  def emit(step: StepResult) -> StepResult:
    """Record a step and stream it to the caller."""
    report.steps.append(step)
    if on_step is not None:
      on_step(step)
    return step

  def abort(name: str, why: str) -> SoakReport:
    """End the cycle, saying plainly that nothing was measured."""
    report.aborted = why
    emit(StepResult(name=name, status="failed", detail=why))
    _record_cycle(cfg, report)
    return report

  # Reachability first, and it costs seconds. Without it an
  # unreachable box is discovered twenty minutes into a selftest, and
  # the operator reads a timeout instead of "the VM is down".
  if cfg.remote is not None:
    try:
      reach = remote_mod.probe(cfg.remote)
    except RemoteUnavailable as exc:
      return abort("preflight", f"REMOTE UNREACHABLE — {exc}")
  else:
    reach = "local (every step runs in this process)"

  try:
    pre = _dispatch(cfg, "preflight")[0]
  except RemoteUnavailable as exc:
    return abort("preflight", f"REMOTE UNREACHABLE — {exc}")
  if pre.status == "failed":
    return abort("preflight", pre.detail)
  detail = f"{reach}; {pre.detail}"

  # The hunt's capability is checked HERE, on the machine the hunt
  # actually runs on — which since the topology split is this one, not
  # the VM. It is reported in the line the runbook tells the operator
  # to read rather than only at the hunt step 60-80 minutes later. It
  # does not abort the cycle — the other steps are real measurements
  # without it — but a cycle that cannot hunt is a degraded cycle and
  # must say so before anyone walks away from it.
  hunt_ok, hunt_detail = hunt_capability(
    probe=True, claude_home=cfg.claude_home
  )
  if not hunt_ok:
    detail += f"; HUNT CANNOT RUN — {hunt_detail}"
  else:
    detail += f"; {hunt_detail}"
  pre.detail = detail
  emit(pre)

  # Cycle-spanning state lives on the DRIVER, always. A remote step
  # measures and returns a number; it never owns the history that
  # number is compared against, because the history has to survive the
  # VM being reinstalled and has to be the same history whichever box
  # the steps ran on.
  cycle = _bump_cycle_count(cfg)
  previous = _read_coverage(cfg)

  for name in REMOTE_STEPS:
    if name == "coverage" and not _coverage_due(cfg, cycle):
      emit(StepResult(
        name="coverage", status="skipped",
        detail=(
          "disabled (coverage_every=0)" if cfg.coverage_every <= 0
          else f"cycle {cycle}, runs every {cfg.coverage_every}"
        ),
      ))
      continue
    try:
      steps = _dispatch(cfg, name, previous)
    except RemoteUnavailable as exc:
      # Not "unreachable": the box answered the probe seconds ago, so
      # this is the step itself failing to produce a result — a broken
      # deployment, a killed session, a full disk. Naming it as a
      # network problem would send the operator to the wrong machine.
      return abort(name, f"REMOTE STEP PRODUCED NO RESULT — {exc}")
    for step in steps:
      if step.name == "coverage" and "uncovered" in step.data:
        _write_coverage(cfg, step.data)
      emit(step)

  emit(_step_hunt(cfg))
  emit(_step_tune(cfg))
  _record_cycle(cfg, report)
  return report


def _coverage_due(cfg: SoakConfig, cycle: int) -> bool:
  """Whether the every-Nth branch-coverage sweep runs this cycle."""
  if cfg.coverage_every <= 0:
    return False
  return cycle % cfg.coverage_every == 0


def _record_cycle(cfg: SoakConfig, report: SoakReport) -> None:
  """Append one structured record per cycle.

  The shell version left only free text in log files, so the daily
  digest had to grep for 'FAIL'. A JSONL record per cycle means the
  digest reads data instead of guessing at prose.

  `cadence_minutes` goes in because the digest cannot otherwise tell a
  quiet weekend from an absent one: with the driver on the host, a
  suspended or rebooted workstation produces no cycles at all, and a
  file with four records in it looks exactly like a soak that ran four
  times on purpose.
  """
  day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
  path = cfg.state_dir / day / "cycles.jsonl"
  path.parent.mkdir(parents=True, exist_ok=True)
  record = {
    "started": report.started,
    "finished": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    "aborted": report.aborted,
    "findings": report.findings,
    "topology": report.topology,
    "cadence_minutes": cfg.cadence_minutes,
    "steps": [s.to_dict() for s in report.steps],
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
    # UNATTRIBUTED entries are the gate's IOU, and they have to be
    # visible every cycle or they become the thing they were written to
    # avoid. The gate writes one when a hunt leaves a red case behind
    # and nothing in the knowledge base names it: the entry buys the
    # baseline back and asserts nothing about the case. It goes red
    # once, in the cycle that caused it — after which, without this
    # count, it would sit inside `K red by declaration` forever,
    # indistinguishable from a reproducer somebody actually stands
    # behind. A number that can grow is the whole point.
    from ..reproducers import UNATTRIBUTED, load_declarations
    orphans = sorted(
      name for name, finding in load_declarations(cfg.kb).items()
      if finding == UNATTRIBUTED and name in red
    )
    if orphans:
      detail += (
        f" ({len(orphans)} UNATTRIBUTED: {', '.join(orphans[:3])} — "
        "declared by the gate, explained by nobody. File the finding "
        "each reproduces or delete the case.)"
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
      # NAME them. The 2026-08-15 12:50 cycle printed only "baseline
      # corpus not green (1805 cases)" for a single undeclared case,
      # and the whole detection number was gone with no clue which
      # file did it. The report has held the list the entire time.
      names = ", ".join(rep.unexpected_red[:4])
      more = len(rep.unexpected_red) - 4
      if more > 0:
        names += f" (+{more} more)"
      return StepResult(
        name="selftest", status="failed",
        detail=(
          f"baseline corpus not green ({rep.baseline_cases} cases) — "
          "detection cannot be measured against it. UNDECLARED: "
          f"{names or '(none listed)'}. Every mutant inherits these, "
          "so a survivor and a catch are indistinguishable. Declare "
          "each in its corpus root's KNOWN_RED with the finding it "
          "reproduces, or delete a case whose expectation was wrong."
        ),
      )
    detail = (
      f"detection {len(rep.detected)}/{len(rep.measurable)} over "
      f"{rep.baseline_cases} cases"
    )
    # A declared case that STARTS PASSING is reported here as well as
    # by `regress`, and the difference matters: `regress` measures the
    # knowledge-base corpus alone, while this step baselines against
    # BOTH roots. A stale entry in `f/fwl/tests/corpus` was visible to
    # neither. A cured bug whose declaration stays behind excuses the
    # next real failure of that case, which is the whole reason the
    # staleness rule exists.
    if rep.stale_known_red:
      return StepResult(
        name="selftest", status="failed",
        detail=(
          f"{detail} — STALE DECLARATION: "
          f"{', '.join(rep.stale_known_red[:4])} now pass. Confirm "
          "the finding is really fixed (and not that two oracles "
          "began agreeing wrongly), then drop the entry."
        ),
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


def _step_branch_coverage(
  cfg: SoakConfig, previous: dict | None = None,
) -> StepResult:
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

  `previous` is passed IN rather than read from disk. The comparison
  spans cycles, so it belongs to the driver: with the privileged half
  of the cycle running on a VM, a delta computed from the VM's own
  state would silently restart at "no previous cycle" the first time
  the box was reinstalled, and would disagree with the host's history
  for as long as both existed. The measured number comes back in
  `data["uncovered"]` and the driver stores it.
  """
  def go() -> StepResult:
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

    # `operands=True` resolves INSIDE each condition, which is what
    # gives this step a number that can still move. The `if`-level
    # count has read the same value every cycle since the generators
    # saturated, and a line that cannot change carries no information
    # — the defect Round 11 named for `regress` and Round 13 found
    # again inside the instrument built to catch it. It costs one
    # BIGGER compile per case, not an extra one: measured 3m17s
    # against 1m36s on 1,805 cases, against a 27-minute cycle.
    tally = branches.measure_corpus(roots, operands=True)
    uncovered = len(tally.uncovered())
    op_uncovered = len(tally.uncovered_operands())
    op_probed = len(tally.operand_hits)
    refused = sum(tally.unprobeable.values())
    measured = tally.measured
    total = len(tally.cases)
    broken = [
      c for c in tally.cases
      if c.status in ("parity_broken", "instrument_failed")
    ]
    detail = (
      f"{uncovered} branch outcome(s) never taken; "
      f"{op_uncovered} operand outcome(s) never taken of "
      f"{2 * op_probed} ({op_probed} operands probed, "
      f"{refused} condition instance(s) refused); "
      f"{measured}/{total} cases measured; "
      f"parity {tally.parity_checked}/{measured}"
    )
    if previous is not None:
      delta = uncovered - previous.get("uncovered", uncovered)
      detail += (
        f"; delta {delta:+d} vs previous cycle"
        if delta else "; delta 0 — no branch moved this cycle"
      )
      op_prev = previous.get("operand_uncovered")
      if op_prev is not None:
        op_delta = op_uncovered - op_prev
        detail += (
          f"; operand delta {op_delta:+d}"
          if op_delta else "; operand delta 0"
        )
    data = {
      "uncovered": uncovered, "measured": measured, "cases": total,
      "operand_uncovered": op_uncovered, "operand_probed": op_probed,
      "operand_refused": refused,
    }
    if broken:
      # Parity is the control arm. If it breaks, the coverage number
      # describes a program the compiler did not emit, and reporting
      # it as a measurement would be worse than reporting nothing.
      names = ", ".join(c.path.name for c in broken[:4])
      return StepResult(
        name="coverage", status="failed", data=data,
        detail=f"{detail} — INSTRUMENT UNSOUND on: {names}",
      )
    if tally.parity_checked != measured:
      return StepResult(
        name="coverage", status="failed", data=data,
        detail=(
          f"{detail} — {measured - tally.parity_checked} case(s) "
          "measured without a control run"
        ),
      )
    return StepResult(
      name="coverage", status="ok", detail=detail, data=data
    )
  return _timed("coverage", go)


def _read_coverage(cfg: SoakConfig) -> dict | None:
  """The previous cycle's coverage counts, if any.

  A dict rather than the bare int it used to be: there are two numbers
  now and only one of them can still move. A file written by an older
  cycle has no `operand_uncovered` key and reports no operand delta,
  which is right — the alternative is a delta against a number that
  was never measured.
  """
  path = _coverage_file(cfg)
  if not path.exists():
    return None
  try:
    raw = json.loads(path.read_text())
    out = {"uncovered": int(raw["uncovered"])}
    if "operand_uncovered" in raw:
      out["operand_uncovered"] = int(raw["operand_uncovered"])
    return out
  except (ValueError, KeyError, OSError, TypeError):
    return None


def _write_coverage(cfg: SoakConfig, data: dict) -> None:
  """Persist this cycle's coverage counts."""
  path = _coverage_file(cfg)
  path.parent.mkdir(parents=True, exist_ok=True)
  path.write_text(json.dumps({
    "uncovered": int(data["uncovered"]),
    "operand_uncovered": int(data.get("operand_uncovered", -1)),
  }))


def _steps_fuzz(cfg: SoakConfig) -> list[StepResult]:
  """Run each fuzz strategy with a fresh seed."""
  from ..strategies import (
    boundary_probing, checksum_verify, conntrack_lifecycle,
    ethertype, metamorphic, nat_edges, nat_lifecycle,
    oracle_divergence, pipeline_equivalence, rate_limit_exhaustion,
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
  # The frames the deployment network actually carries. The branch it
  # exists to reach had never been taken in 1434 cases, and stray
  # non-IP traffic is the normal load on a flat L2 office LAN.
  steps.append(_timed(
    "fuzz:ethertype",
    lambda: run_gen("ethertype", ethertype.generate()),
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


def _gate_verifier(cfg: SoakConfig):
  """The verifier the reproducer gate should use for this cycle.

  Remote when there is one. The gate runs in the hunt's process, on
  the workstation, and the workstation cannot run the BPF oracle at
  all — so a case that asserts only what the compiled program does
  passes here and would be called green by a local verdict. That is
  not a smaller version of the right answer, it is the wrong one: it
  would withdraw a correct declaration.
  """
  if cfg.remote is not None:
    return remote_mod.remote_verifier(cfg.remote)
  from ..reproducers import local_verifier
  return local_verifier(cfg.fwl_bin)


def _gate_detail(recon) -> tuple[str, bool]:
  """Render a reconciliation for the hunt step; say if it is red.

  A gate that declared a case still fails the step. The declaration
  buys the NEXT cycle its measurement — it does not buy this hunt
  silence, and the whole point of writing the entry automatically is
  lost if doing so also makes the omission invisible.
  """
  from .. import reproducers as rp

  summary = recon.summary()
  if not summary:
    return "", False
  parts = [summary]
  problems = recon.problems
  for out in problems[:4]:
    if out.status == rp.RED_UNDECLARED:
      parts.append(
        f"UNDECLARED RED: {out.name} fails ({out.detail}) and the hunt "
        f"left no KNOWN_RED entry. Declared as {out.finding}"
        + (
          " — nothing in the knowledge base names this case, so it "
          "asserts a measurement and not a finding"
          if out.finding == rp.UNATTRIBUTED else ""
        )
      )
    elif out.status == rp.GREEN_DECLARED:
      parts.append(
        f"WRONGLY DECLARED: {out.name} was declared red and PASSES "
        f"({out.detail}). Declaration withdrawn"
      )
    else:
      parts.append(f"BROKEN CASE: {out.name} — {out.detail}")
  return "; ".join(parts), bool(problems)


def _step_hunt(cfg: SoakConfig) -> StepResult:
  """Run the agentic hunt, gated on the day's spend.

  The hunt is the last measured step of a cycle, and everything it
  writes into the knowledge-base corpus is read by the NEXT cycle's
  `regress` and `selftest`. That is why the reproducer gate closes
  here: a red case declared before this step returns has cost nobody a
  measurement, and the same case noticed a cycle later has cost the
  most expensive step in the soak its entire number.
  """
  def go() -> StepResult:
    # Checked here as well as at preflight, because the answer names
    # the fix and the SDK's own failure does not: an unauthenticated
    # host raises `ProcessError: Command failed with exit code 1` from
    # inside the transport, which is loud, correctly counted as a
    # failure, and completely undiagnostic.
    can_hunt, why = hunt_capability(claude_home=cfg.claude_home)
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
    from ..reproducers import Gate

    # Opened BEFORE the hunt and closed after it, so the gate is
    # answerable for exactly the cases this hunt wrote rather than for
    # every red case in the corpus. Re-litigating standing
    # declarations on every cycle is how a check becomes noise.
    gate = Gate(cfg.kb)
    focus = _pick_focus(cfg)
    result = asyncio.run(_hunt(
      kb_root=cfg.kb,
      target=cfg.target,
      fwl_repo_root=cfg.fwl_repo,
      max_turns=cfg.hunt_turns,
      model=cfg.model,
      solr_url=None,
      focus=focus,
      # The same HOME the preflight probed. Passing it explicitly
      # rather than mutating this process's environment: the driver
      # resolves the kb, the state dir and the ssh key from paths of
      # its own, and moving HOME under it to select a subscription
      # would be a very quiet way to change all of them.
      claude_home=resolve_claude_home(cfg.claude_home),
    ))
    _write_spend(cfg, spent + float(result.total_cost_usd))
    detail = (
      f"focus={focus or 'none'} turns={result.turns} "
      f"cost=${result.total_cost_usd:.4f} "
      f"prior_context={result.context_items}"
    )
    # The reproducer gate. It runs before any of the accounting below
    # can return early: a hunt that lost a theory AND left a red case
    # undeclared must not have the second one skipped because of the
    # first.
    gate_red = False
    try:
      recon = gate.close(_gate_verifier(cfg))
    except RemoteUnavailable as exc:
      gate_red = True
      detail += (
        f" — REPRODUCER GATE COULD NOT VERIFY: {exc} Anything this "
        "hunt wrote is undeclared and unchecked; the next cycle's "
        "selftest will refuse its baseline if one of them is red."
      )
    else:
      gate_line, gate_red = _gate_detail(recon)
      if gate_line:
        detail += f" — {gate_line}"
    # A record_theory CALL is not a recorded theory: a call refused by
    # the tool schema, or by a compare-and-set, persists nothing.
    # Counting calls made a hunt that wrote nothing read exactly like
    # one that wrote 18 documents.
    #
    # The comparison is writes against calls, NOT documents against
    # calls: the workflow records a theory open and then closes it, so
    # two calls legitimately touch one document and a documents-vs-calls
    # test can never come up equal. What fails the step is a refusal
    # the agent never retried — a theory it believes it recorded that
    # the knowledge base does not have.
    calls = result.kb_calls.get("record_theory")
    if calls:
      detail += (
        f" theories={result.theory_writes_persisted}/{calls} written"
        f" ({result.theory_docs_written} doc(s))"
      )
      if result.theory_losses:
        lost = "; ".join(
          f"{target}: {reason}" for target, reason in result.theory_losses
        )
        return StepResult(
          name="hunt", status="failed",
          detail=(
            f"{detail} — {len(result.theory_losses)} theory(ies) LOST, "
            f"refused and never retried: {lost}"
          ),
        )
    return StepResult(
      name="hunt", status="failed" if gate_red else "ok", detail=detail
    )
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
