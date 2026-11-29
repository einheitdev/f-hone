"""The split topology: driver on the host, oracles on the VM.

The soak needs root with a working `BPF_PROG_RUN` and a credential the
`claude` CLI accepts, and those are on different machines. The old
answer was to put a systemd timer inside the VM and demand a
credential there; there is no API key to give, and copying an OAuth
token to a VM goes stale mid-weekend.

So the driver runs on the workstation, the privileged steps run over
ssh, and the hunt runs where the credential already is — the topology
`takt` uses.

Everything here is about the seams that split creates, because seams
between steps are where the last two rounds of defects lived:

  * an unreachable host must ABORT, not print a dozen failures;
  * it must never read as a cycle that passed;
  * cycle-spanning state (the coverage delta, the every-Nth counter,
    the day's spend) belongs to the driver, not to the box that gets
    reinstalled;
  * a finding written on the VM has to reach the KB the hunt reads;
  * the hunt's capability is checked where the hunt runs.
"""
from __future__ import annotations

import json

import pytest

from pathlib import Path

from harness.soak import engine, remote


# --- the transport ----------------------------------------------------

def test_parse_accepts_user_and_bare_host():
  assert remote.RemoteHost.parse("worker@10.0.0.1").user == "worker"
  assert remote.RemoteHost.parse("worker@10.0.0.1").host == "10.0.0.1"
  assert remote.RemoteHost.parse("deb-02").user == "worker"
  assert remote.RemoteHost.parse("deb-02").host == "deb-02"


@pytest.mark.parametrize("spec", ["", "   ", "@host", "user@"])
def test_parse_refuses_a_malformed_spec(spec):
  with pytest.raises(ValueError):
    remote.RemoteHost.parse(spec)


def test_ssh_argv_is_batch_mode_and_bounded():
  """An ssh that prompts is an ssh that hangs a whole tick.

  BatchMode and ConnectTimeout are the difference between "the VM is
  down, reported in seconds" and a systemd unit sitting on a password
  prompt until TimeoutStartSec.
  """
  host = remote.RemoteHost(host="10.0.0.1", key="/k")
  argv = host.ssh_argv("id -u")
  assert argv[0] == "ssh"
  assert "BatchMode=yes" in argv
  assert any(a.startswith("ConnectTimeout=") for a in argv)
  assert argv[-2:] == ["worker@10.0.0.1", "id -u"]
  assert "-i" in argv and "/k" in argv


def test_wrap_carries_the_disk_backed_scratch():
  """A tmpfs that fills kills a corpus run mid-measurement, and a
  measurement that dies halfway reports a partial number that looks
  like a whole one. It has happened here once."""
  host = remote.RemoteHost(host="h", tmpdir="/var/tmp")
  wrapped = host.wrap(["hone", "soak-step", "regress"])
  assert "TMPDIR=/var/tmp" in wrapped
  assert "PYTHONUNBUFFERED=1" in wrapped
  assert wrapped.startswith("sudo -n ")


def test_wrap_without_sudo_omits_it():
  host = remote.RemoteHost(host="h", sudo=False)
  assert not host.wrap(["true"]).startswith("sudo")


def test_payload_is_found_among_noise():
  """The remote's stdout also carries sudo notices and locale
  warnings, so the payload is marked rather than positional."""
  out = (
    "bash: warning: setlocale failed\n"
    "regress   ok\n"
    f'{remote.PAYLOAD_MARKER} {{"steps": [{{"name": "regress"}}]}}\n'
    "goodbye\n"
  )
  assert remote.extract_payload(out) == {"steps": [{"name": "regress"}]}


def test_no_payload_is_none_not_an_empty_result():
  """Silence means the far side never answered. It must be
  distinguishable from a step that ran and reported failure, because
  one is 'no measurement' and the other is 'a bad measurement'."""
  assert remote.extract_payload("Permission denied (publickey).") is None
  assert remote.extract_payload("") is None


def test_a_truncated_payload_is_not_silently_half_read():
  out = f'{remote.PAYLOAD_MARKER} {{"steps": [{{"name":'
  assert remote.extract_payload(out) is None


# --- the driver -------------------------------------------------------

class _FakeRemote:
  """Stand-in for the ssh transport, recording what was asked of it."""

  def __init__(self, payloads, fail_on=None):
    self.payloads = payloads
    self.fail_on = fail_on or set()
    self.calls: list[tuple[str, list[str]]] = []
    self.probed = 0

  def probe(self, host):
    self.probed += 1
    if "probe" in self.fail_on:
      raise remote.RemoteUnavailable("deb-02 is down")
    return "remote ok"

  def run_step(self, host, step, extra=None):
    self.calls.append((step, list(extra or [])))
    if step in self.fail_on:
      raise remote.RemoteUnavailable(f"lost the box during {step}")
    return self.payloads[step]


def _ok(name, **data):
  return {"name": name, "status": "ok", "detail": "fine", "data": data}


def _payloads():
  return {
    "preflight": {"steps": [_ok("preflight")]},
    "regress": {"steps": [_ok("regress")]},
    "selftest": {"steps": [_ok("selftest")]},
    "bundle": {"steps": [_ok("bundle")]},
    "coverage": {"steps": [
      _ok("coverage", uncovered=74, operand_uncovered=7),
    ]},
    "fuzz": {"steps": [_ok("fuzz:truncation"), _ok("fuzz:nat_edges")]},
  }


def _cfg(tmp_path, **kw):
  kb = tmp_path / "kb"
  (kb / "corpus").mkdir(parents=True)
  fwl_repo = tmp_path / "f"
  (fwl_repo / "fwl" / "tests" / "corpus").mkdir(parents=True)
  return engine.SoakConfig(
    kb=kb, fwl_repo=fwl_repo, fwl_bin="fwl",
    state_dir=tmp_path / "state",
    remote=remote.RemoteHost(host="10.101.0.100"),
    **kw
  )


def _patch(monkeypatch, fake, *, hunt=(True, "hunt OK")):
  monkeypatch.setattr(engine.remote_mod, "probe", fake.probe)
  monkeypatch.setattr(engine.remote_mod, "run_step", fake.run_step)
  monkeypatch.setattr(
    engine, "hunt_capability", lambda probe=False, claude_home=None: hunt
  )
  monkeypatch.setattr(
    engine, "_step_hunt",
    lambda cfg: engine.StepResult(name="hunt", status="ok", detail="ran"),
  )
  monkeypatch.setattr(
    engine, "_step_tune",
    lambda cfg: engine.StepResult(name="tune", status="ok"),
  )


def test_a_split_cycle_runs_every_step(tmp_path, monkeypatch):
  fake = _FakeRemote(_payloads())
  _patch(monkeypatch, fake)
  report = engine.run_cycle(_cfg(tmp_path))
  assert report.ok
  assert fake.probed == 1
  assert [c[0] for c in fake.calls] == [
    "preflight", "regress", "selftest", "bundle", "coverage", "fuzz",
  ]
  names = [s.name for s in report.steps]
  assert names[-2:] == ["hunt", "tune"]
  assert "fuzz:nat_edges" in names


def test_the_topology_is_recorded_with_the_cycle(tmp_path, monkeypatch):
  """A number measured on another machine and one measured here are
  not interchangeable evidence. The record says which it is."""
  fake = _FakeRemote(_payloads())
  _patch(monkeypatch, fake)
  cfg = _cfg(tmp_path)
  report = engine.run_cycle(cfg)
  assert report.topology.startswith("host -> worker@10.101.0.100")
  day = sorted((cfg.state_dir).glob("*/cycles.jsonl"))
  rec = json.loads(day[0].read_text().splitlines()[-1])
  assert rec["topology"] == report.topology
  assert rec["cadence_minutes"] == cfg.cadence_minutes


def test_an_unreachable_host_aborts_rather_than_passing(
  tmp_path, monkeypatch
):
  """The whole point. A cycle that could not reach the box measured
  NOTHING, and must not read as a cycle that passed."""
  fake = _FakeRemote(_payloads(), fail_on={"probe"})
  _patch(monkeypatch, fake)
  report = engine.run_cycle(_cfg(tmp_path))
  assert not report.ok
  assert report.aborted
  assert "REMOTE UNREACHABLE" in report.aborted
  assert [s.name for s in report.steps] == ["preflight"]
  assert fake.calls == []


def test_losing_the_box_mid_cycle_aborts_at_that_step(
  tmp_path, monkeypatch
):
  """One abort, not a dozen unrelated-looking failures.

  Every remaining privileged step would fail for the same reason, and
  a report listing all of them buries the one fact that matters.
  """
  fake = _FakeRemote(_payloads(), fail_on={"selftest"})
  _patch(monkeypatch, fake)
  report = engine.run_cycle(_cfg(tmp_path))
  assert not report.ok
  # Not "unreachable": the probe answered seconds ago, so this is the
  # step failing to produce a result. Naming it as a network problem
  # would send the operator to the wrong machine.
  assert "REMOTE STEP PRODUCED NO RESULT" in report.aborted
  assert [s.name for s in report.steps] == [
    "preflight", "regress", "selftest",
  ]
  assert report.steps[-1].status == "failed"


def test_an_aborted_cycle_is_still_recorded(tmp_path, monkeypatch):
  """A weekend that produced no cycles and a weekend whose cycles all
  aborted look identical if the aborted ones are not written down."""
  fake = _FakeRemote(_payloads(), fail_on={"probe"})
  _patch(monkeypatch, fake)
  cfg = _cfg(tmp_path)
  engine.run_cycle(cfg)
  records = sorted(cfg.state_dir.glob("*/cycles.jsonl"))
  assert records, "an aborted cycle wrote no record at all"
  rec = json.loads(records[0].read_text().splitlines()[-1])
  assert rec["aborted"]


def test_a_failed_remote_preflight_aborts(tmp_path, monkeypatch):
  """The oracle preflight is the VM's answer, and it still aborts.

  A degraded differential test is not degraded, it is meaningless.
  """
  payloads = _payloads()
  payloads["preflight"] = {"steps": [{
    "name": "preflight", "status": "failed",
    "detail": "BPF oracle unavailable (uid=1000)",
  }]}
  fake = _FakeRemote(payloads)
  _patch(monkeypatch, fake)
  report = engine.run_cycle(_cfg(tmp_path))
  assert not report.ok
  assert "BPF oracle unavailable" in report.aborted


def test_hunt_capability_is_checked_on_the_driver(tmp_path, monkeypatch):
  """It moved with the hunt. Asking the VM whether it can hunt answers
  a question nobody needs and misses the one that matters."""
  fake = _FakeRemote(_payloads())
  _patch(monkeypatch, fake, hunt=(False, "no credential source here"))
  report = engine.run_cycle(_cfg(tmp_path))
  pre = report.steps[0]
  assert "HUNT CANNOT RUN" in pre.detail
  assert "no credential source here" in pre.detail
  # It degrades the cycle; it does not void the other measurements.
  assert pre.status == "ok"


def test_the_coverage_delta_is_kept_by_the_driver(tmp_path, monkeypatch):
  """The history has to survive the VM being reinstalled, and has to
  be the same history whichever box the steps ran on."""
  fake = _FakeRemote(_payloads())
  _patch(monkeypatch, fake)
  cfg = _cfg(tmp_path)
  engine.run_cycle(cfg)
  saved = json.loads(engine._coverage_file(cfg).read_text())
  assert saved == {"uncovered": 74, "operand_uncovered": 7}
  # Second cycle: the driver hands BOTH previous counts to the step.
  # Both, because they saturate at different times — one delta for
  # two numbers would let a moved operand hide behind an unmoved
  # branch count.
  engine.run_cycle(cfg)
  coverage_calls = [c for c in fake.calls if c[0] == "coverage"]
  assert coverage_calls[-1][1] == [
    "--prev-uncovered", "74", "--prev-operand-uncovered", "7",
  ]


def test_a_skipped_coverage_cycle_costs_no_round_trip(
  tmp_path, monkeypatch
):
  fake = _FakeRemote(_payloads())
  _patch(monkeypatch, fake)
  cfg = _cfg(tmp_path, coverage_every=3)
  report = engine.run_cycle(cfg)
  assert [c[0] for c in fake.calls].count("coverage") == 0
  step = [s for s in report.steps if s.name == "coverage"][0]
  assert step.status == "skipped"


# --- carrying the knowledge base back ---------------------------------

def test_new_kb_files_are_carried_back(tmp_path, monkeypatch):
  """A finding written on the VM is the one artifact a soak exists to
  produce. Left there it is lost at the next redeploy, silently, and
  only on the cycles that actually found something."""
  payloads = _payloads()
  payloads["fuzz"] = {
    "steps": [_ok("fuzz:truncation")],
    "kb": {"files": [
      {"path": "findings/2026-08-14-x.md", "text": "# found\n"}
    ], "skipped": [], "overflow": ""},
  }
  fake = _FakeRemote(payloads)
  _patch(monkeypatch, fake)
  cfg = _cfg(tmp_path)
  report = engine.run_cycle(cfg)
  assert (cfg.kb / "findings" / "2026-08-14-x.md").read_text() == "# found\n"
  step = [s for s in report.steps if s.name == "fuzz:truncation"][0]
  assert "1 kb file(s) carried back" in step.detail


def test_a_kb_collision_fails_the_step_rather_than_clobbering(
  tmp_path, monkeypatch
):
  """The remote created it as NEW, so a collision means the two
  knowledge bases have diverged. Overwriting destroys the evidence
  this transfer exists to preserve."""
  payloads = _payloads()
  payloads["fuzz"] = {
    "steps": [_ok("fuzz:truncation")],
    "kb": {"files": [
      {"path": "findings/dup.md", "text": "remote\n"}
    ], "skipped": [], "overflow": ""},
  }
  fake = _FakeRemote(payloads)
  _patch(monkeypatch, fake)
  cfg = _cfg(tmp_path)
  (cfg.kb / "findings").mkdir(parents=True)
  (cfg.kb / "findings" / "dup.md").write_text("local\n")
  report = engine.run_cycle(cfg)
  assert (cfg.kb / "findings" / "dup.md").read_text() == "local\n"
  step = [s for s in report.steps if s.name == "fuzz:truncation"][0]
  assert step.status == "failed"
  assert "KB TRANSFER INCOMPLETE" in step.detail
  assert not report.ok


def test_a_traversing_kb_path_is_refused(tmp_path):
  kb = tmp_path / "kb"
  kb.mkdir()
  written, problems = remote.apply_kb_files(kb, {"files": [
    {"path": "../escape.md", "text": "no"},
    {"path": "/etc/passwd", "text": "no"},
  ]})
  assert written == 0
  assert len(problems) == 2
  assert not (tmp_path / "escape.md").exists()


def test_collect_ignores_files_outside_the_writable_dirs(tmp_path):
  """The host's KB is not a mirror of the VM's, and must not become
  one by accident."""
  kb = tmp_path / "kb"
  (kb / "findings").mkdir(parents=True)
  before = remote.snapshot_kb(kb)
  (kb / "findings" / "new.md").write_text("x")
  (kb / "random.txt").write_text("y")
  delta = remote.collect_new_kb_files(kb, before)
  assert [f["path"] for f in delta["files"]] == ["findings/new.md"]
  assert delta["skipped"] == ["random.txt"]


def test_an_oversized_transfer_is_reported_not_truncated(tmp_path):
  kb = tmp_path / "kb"
  (kb / "findings").mkdir(parents=True)
  before = remote.snapshot_kb(kb)
  for i in range(remote.MAX_KB_FILES + 5):
    (kb / "findings" / f"f{i:04d}.md").write_text("x")
  delta = remote.collect_new_kb_files(kb, before)
  assert delta["overflow"]
  _, problems = remote.apply_kb_files(kb, delta)
  assert any("transport limit" in p for p in problems)


# --- the local topology still works -----------------------------------

def test_without_a_remote_every_step_runs_here(tmp_path, monkeypatch):
  """A single-box run is still a supported topology, and it is what
  the tests exercise. The step functions do not know the difference."""
  calls = []

  def fake_local(cfg, name, prev=None):
    calls.append(name)
    return [engine.StepResult(name=name, status="ok")]

  monkeypatch.setattr(engine, "local_steps", fake_local)
  monkeypatch.setattr(
    engine, "hunt_capability",
    lambda probe=False, claude_home=None: (True, "ok"),
  )
  monkeypatch.setattr(
    engine, "_step_hunt",
    lambda cfg: engine.StepResult(name="hunt", status="ok"),
  )
  monkeypatch.setattr(
    engine, "_step_tune",
    lambda cfg: engine.StepResult(name="tune", status="ok"),
  )
  cfg = _cfg(tmp_path)
  object.__setattr__(cfg, "remote", None)
  report = engine.run_cycle(cfg)
  assert report.topology == "local"
  assert calls[0] == "preflight"
  assert "fuzz" in calls


def test_local_steps_rejects_an_unknown_name(tmp_path):
  cfg = _cfg(tmp_path)
  with pytest.raises(KeyError):
    engine.local_steps(cfg, "not-a-step")


def test_every_remote_step_name_is_dispatchable(tmp_path):
  """`STEP_NAMES` is what the CLI accepts and `REMOTE_STEPS` is what
  the driver asks for. A name in one and not the other fails a tick
  hours in, on the far side, with a click usage error."""
  for name in engine.REMOTE_STEPS:
    assert name in engine.STEP_NAMES


# --- the credential, probed rather than assumed -----------------------

class _Proc:
  def __init__(self, stdout="", stderr="", returncode=0):
    self.stdout = stdout
    self.stderr = stderr
    self.returncode = returncode


def test_an_expired_token_is_caught_by_the_probe(monkeypatch):
  """MEASURED on this workstation while building the split topology.

  `~/.claude/.credentials.json` existed, the static check answered
  `hunt OK`, and `claude -p` answered `401 OAuth access token has
  expired`. A file check proves a token is present and nothing about
  whether it works — and this is the line the runbook tells the
  operator to read before walking away for a weekend.
  """
  monkeypatch.setattr(
    engine.subprocess, "run",
    lambda *a, **k: _Proc(
      stdout="Failed to authenticate. API Error: 401 OAuth access "
             "token has expired. Re-authenticate to continue."
    ),
  )
  ok, why = engine.hunt_credential_probe("claude")
  assert not ok
  assert "does NOT work" in why
  assert "HOME" in why, "the fix must mention which home was used"


def test_a_live_credential_passes_the_probe(monkeypatch):
  monkeypatch.setattr(
    engine.subprocess, "run", lambda *a, **k: _Proc(stdout="OK\n")
  )
  ok, _ = engine.hunt_credential_probe("claude")
  assert ok


def test_a_hanging_cli_is_unavailable_not_ok(monkeypatch):
  """The hunt would otherwise spend its whole turn budget against the
  same wall, once per cycle, all weekend."""
  import subprocess as sp

  def hang(*a, **k):
    raise sp.TimeoutExpired(cmd="claude", timeout=1)

  monkeypatch.setattr(engine.subprocess, "run", hang)
  ok, why = engine.hunt_credential_probe("claude", timeout=1)
  assert not ok
  assert "did not answer" in why


def test_the_unprobed_answer_says_so(monkeypatch, tmp_path):
  """A positive answer that was never checked must not read like one
  that was. Two green preflight lines meaning different things is the
  shape of every defect this harness exists to find."""
  monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-test")
  monkeypatch.setattr(engine.shutil, "which", lambda _n: "/usr/bin/claude")
  ok, why = engine.hunt_capability(probe=False)
  assert ok and "UNPROBED" in why


def test_the_driver_probes_at_preflight(tmp_path, monkeypatch):
  """The probe is worth one round trip per cycle only if the cycle
  actually makes it."""
  seen = {}

  def capability(probe=False, claude_home=None):
    seen["probe"] = probe
    return True, "hunt OK"

  fake = _FakeRemote(_payloads())
  monkeypatch.setattr(engine.remote_mod, "probe", fake.probe)
  monkeypatch.setattr(engine.remote_mod, "run_step", fake.run_step)
  monkeypatch.setattr(engine, "hunt_capability", capability)
  monkeypatch.setattr(
    engine, "_step_hunt",
    lambda cfg: engine.StepResult(name="hunt", status="ok"),
  )
  monkeypatch.setattr(
    engine, "_step_tune",
    lambda cfg: engine.StepResult(name="tune", status="ok"),
  )
  engine.run_cycle(_cfg(tmp_path))
  assert seen["probe"] is True


def test_kb_writable_covers_every_directory_the_writers_use():
  """An unlisted directory is silent in the direction that matters.

  A finding written into a directory this list does not name is
  reported as `skipped` and left on the VM — which is the loss this
  whole transfer exists to prevent, arriving as a one-word field
  nobody reads.
  """
  import inspect

  from harness.kb import theories
  from harness.knowledge import writer
  from harness.strategies import runner as strategy_runner

  sources = "\n".join(
    inspect.getsource(m)
    for m in (writer, theories, strategy_runner)
  )
  for name in ("findings", "misses", "patterns", "corpus", "theories"):
    assert f'"{name}"' in sources or f"'{name}'" in sources
    assert name in remote.KB_WRITABLE, (
      f"{name}/ is written by the harness but not carried back"
    )


def test_wrap_puts_the_venv_first_on_path():
  """`sudo` resets PATH to secure_path, which has no venv on it, and
  every step resolves `fwl` off PATH. Without this the far side fails
  with "fwl not found" while the binary sits next to the running
  `hone` — a diagnosis that points at the wrong machine entirely."""
  host = remote.RemoteHost(host="h")
  wrapped = host.wrap(["hone", "soak-step", "regress"])
  assert "PATH=/opt/f-hone/.venv/bin:" in wrapped
  assert "/usr/bin" in wrapped, "clang is needed by coverage and bundle"


# --- WHICH account, not just whether there is one --------------------

def test_the_probe_runs_under_the_configured_home(monkeypatch):
  """The whole correction. `claude1` is not a binary — it is
  `~/.local/bin/claude` with `HOME=$HOME/claude-work` (~/.zshrc:92),
  and the operator keeps one subscription per home.

  A probe of a different home is a correct answer about an account the
  soak never touches. That is how this check first reported an expired
  token: it read `~/.claude`, which has been stale since June, while
  the soak's account was live the whole time.
  """
  seen = {}

  def fake_run(argv, **kw):
    seen["env"] = kw.get("env") or {}
    return _Proc(stdout="OK\n")

  monkeypatch.setattr(engine.subprocess, "run", fake_run)
  engine.hunt_credential_probe("claude", claude_home="/h/claude-work")
  assert seen["env"]["HOME"] == "/h/claude-work"


def test_an_unset_home_inherits_rather_than_guessing(monkeypatch):
  """None is the honest default. Guessing a sibling directory would
  pick a subscription by accident, which is the failure this exists
  to prevent — not a milder version of it."""
  monkeypatch.delenv(engine.CLAUDE_HOME_ENV, raising=False)
  assert engine.resolve_claude_home() is None
  monkeypatch.setenv(engine.CLAUDE_HOME_ENV, "/h/claude-work")
  assert engine.resolve_claude_home() == "/h/claude-work"
  # An explicit argument beats the environment.
  assert engine.resolve_claude_home("/h/other") == "/h/other"


def test_capability_reads_the_store_under_that_home(monkeypatch, tmp_path):
  """The file check has to look where the CLI will look.

  Every one of the operator's homes holds a `.credentials.json`, so a
  check against the wrong one passes and says nothing.
  """
  work = tmp_path / "claude-work"
  (work / ".claude").mkdir(parents=True)
  (work / ".claude" / ".credentials.json").write_text("{}")
  monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
  monkeypatch.delenv("CLAUDE_CODE_OAUTH_TOKEN", raising=False)
  monkeypatch.setenv("HOME", str(tmp_path / "plain"))
  monkeypatch.setattr(engine.shutil, "which", lambda _n: "/bin/claude")
  ok, why = engine.hunt_capability(probe=False, claude_home=str(work))
  assert ok
  assert str(work) in why
  # And the plain home, which has no store, is correctly negative.
  ok2, why2 = engine.hunt_capability(probe=False)
  assert not ok2
  assert engine.CLAUDE_HOME_ENV in why2


def test_the_diagnosis_names_the_account_not_just_the_command(
  monkeypatch
):
  """A wrong instruction is worse than none: following it produces no
  change and looks like the fix failed. The old text said 'run
  `claude` once as this user', which would refresh the account the
  soak does not use."""
  monkeypatch.setattr(
    engine.subprocess, "run",
    lambda *a, **k: _Proc(stdout="401 OAuth access token has expired"),
  )
  _, why = engine.hunt_credential_probe("claude", claude_home="/h/w")
  assert "HOME=/h/w" in why
  assert "claude-work" in why, "the alias's mechanism is not named"
  assert engine.CLAUDE_HOME_ENV in why
  assert "WHICH account" in why


def test_the_hunt_is_given_the_same_home_the_probe_used(
  tmp_path, monkeypatch
):
  """Probing one account and hunting as another would reproduce the
  original defect with the two halves swapped."""
  seen = {}

  def fake_hunt(**kw):
    seen.update(kw)
    raise RuntimeError("stop here — the arguments are the assertion")

  monkeypatch.setenv(engine.CLAUDE_HOME_ENV, "/h/claude-work")
  monkeypatch.setattr(
    engine, "hunt_capability", lambda **k: (True, "hunt OK")
  )
  import harness.agents.pod as pod
  monkeypatch.setattr(pod, "hunt", fake_hunt)
  cfg = _cfg(tmp_path)
  object.__setattr__(cfg, "claude_home", "/h/claude-work")
  engine._step_hunt(cfg)
  assert seen.get("claude_home") == "/h/claude-work"


def test_pod_passes_home_through_options_not_os_environ():
  """`ClaudeAgentOptions.env` rather than mutating this process.

  The driver resolves the knowledge base, the state directory and an
  ssh key from its own HOME; moving it to select a subscription would
  be a very quiet way to move all of them.
  """
  import inspect

  from harness.agents import pod
  src = inspect.getsource(pod.hunt)
  assert 'env=({"HOME": str(claude_home)} if claude_home else {})' in src
  assert "os.environ[" not in src


def test_the_soak_never_commits_so_signing_never_arises():
  """`~/.zshrc:105-109` notes that unattended GPG-signed commits from a
  claude-work shell depend on gpg-agent's primed cache. It does not
  apply: no step in a cycle commits anything. The knowledge base is
  written as files and committed by a human.

  Pinned so a future step that starts committing has to confront the
  question rather than inherit an answer that was only ever true by
  accident.
  """
  import subprocess as sp
  root = Path(engine.__file__).resolve().parents[2]
  out = sp.run(
    ["grep", "-rn", "git commit", str(root / "harness")],
    capture_output=True, text=True,
  ).stdout
  assert not out.strip(), f"a soak step now commits: {out[:300]}"
