"""The systemd units the operator actually installs.

`deploy/systemd/` was fixed to run as root after the green-wall
finding; `deploy/staging/` — the copy SOAK_RUNBOOK.md tells the
operator to rsync and install — was not, and still carried
`User=worker` with `NoNewPrivileges=true` months later. That is the
exact configuration that produced a wall of green while testing
nothing, sitting in the directory the runbook points at.

Two files that must agree and silently did not is the same defect
class as an assertion the schema accepts and no oracle reads. Pin it.
"""
from __future__ import annotations

import re
from pathlib import Path

DEPLOY = Path(__file__).resolve().parents[1] / "deploy"
SYSTEMD = DEPLOY / "systemd"
STAGING = DEPLOY / "staging"
UNITS = ("hone-soak.service", "hone-soak.timer")


def test_staging_units_match_the_maintained_ones():
  for name in UNITS:
    assert (STAGING / name).read_text() == (SYSTEMD / name).read_text(), (
      f"{name} has drifted between deploy/systemd and deploy/staging; "
      "the runbook installs the staging copy"
    )


def test_the_soak_runs_as_root():
  """BPF_PROG_RUN is privileged here and a skipped oracle passes.

  The preflight aborts rather than lying, so a `worker` unit no
  longer produces fake green — it produces zero cycles, all weekend.
  """
  for name in UNITS:
    text = (STAGING / name).read_text()
    if "User=" not in text:
      continue
    assert "User=root" in text, f"{name} does not run as root"
    assert "NoNewPrivileges=false" in text, (
      f"{name} sets NoNewPrivileges, which blocks the privilege "
      "BPF_PROG_RUN needs"
    )


def test_the_tick_ceiling_exceeds_the_measured_cycle_time():
  """A ceiling below the cycle time is not a guard, it is a truncation.

  Measured on deb-02: selftest ~40m + coverage ~10m + fuzz ~13m +
  regress/bundle ~2m + hunt 10-20m.
  """
  text = (SYSTEMD / "hone-soak.service").read_text()
  match = re.search(r"TimeoutStartSec=(\d+)([mh])", text)
  assert match, "no TimeoutStartSec in the soak unit"
  minutes = int(match.group(1)) * (60 if match.group(2) == "h" else 1)
  assert minutes >= 120, (
    f"TimeoutStartSec is {minutes}m; one cycle measures 75-90m, so "
    "systemd would SIGTERM every tick before the hunt step ran"
  )


def test_the_cadence_is_not_shorter_than_a_cycle():
  text = (SYSTEMD / "hone-soak.timer").read_text()
  match = re.search(r"OnUnitActiveSec=(\d+)([mh])", text)
  assert match, "no OnUnitActiveSec in the soak timer"
  minutes = int(match.group(1)) * (60 if match.group(2) == "h" else 1)
  assert minutes >= 90, (
    f"cadence is {minutes}m against a 75-90m cycle: the timer fires "
    "while the previous tick still runs and systemd drops the "
    "trigger, so the stated cadence describes nothing"
  )


def test_the_runbook_does_not_install_deleted_scripts():
  """`hone-soak.sh` was deleted by the f-rig merge, deliberately.

  An operator following the runbook literally hit an `install` error
  on a file that has not existed for months.
  """
  text = (STAGING / "SOAK_RUNBOOK.md").read_text()
  for line in text.splitlines():
    stripped = line.strip()
    if stripped.startswith("#"):
      continue  # a note ABOUT the removal is what we want
    assert "install" not in stripped or "hone-soak.sh" not in stripped
    assert (
      "install" not in stripped
      or "hone-soak-summary.sh" not in stripped
    )
  assert not (STAGING / "hone-soak.sh").exists()


def test_the_unit_reads_the_env_file_the_preflight_names():
  """`hunt_capability` tells the operator to put ANTHROPIC_API_KEY in
  /etc/default/hone-soak. A diagnosis naming a fix that does not work
  is worse than no diagnosis, so the unit has to read that file."""
  from harness.soak.engine import hunt_capability  # noqa: F401
  import inspect

  from harness.soak import engine
  advice = inspect.getsource(engine.hunt_capability)
  assert "/etc/default/hone-soak" in advice
  for name in UNITS:
    text = (STAGING / name).read_text()
    if "ExecStart" not in text:
      continue
    assert "EnvironmentFile=-/etc/default/hone-soak" in text, (
      f"{name} does not read the env file the hunt preflight tells "
      "the operator to write"
    )


def test_scratch_is_disk_backed_and_writable():
  """A tmpfs that fills kills a corpus run mid-measurement, and a
  measurement that dies halfway reports a partial number that looks
  like a whole one. It has happened: 84,000 leaked compile dirs filled
  deb-02's 2G /tmp and a run died on ENOSPC."""
  text = (STAGING / "hone-soak.service").read_text()
  match = re.search(r"Environment=TMPDIR=(\S+)", text)
  assert match, "the soak unit sets no TMPDIR"
  scratch = match.group(1)
  assert scratch != "/tmp", (
    "TMPDIR points at /tmp, which PrivateTmp=true makes a tmpfs"
  )
  rw = re.search(r"ReadWritePaths=(.+)", text)
  assert rw and scratch in rw.group(1).split(), (
    f"{scratch} is not in ReadWritePaths, so ProtectSystem=strict "
    "makes it read-only and every compile fails"
  )


def test_the_soak_unit_is_unbuffered():
  """Streamed steps are pointless if they sit in a pipe buffer until
  the cycle ends, which is exactly what systemd's stdout is."""
  text = (STAGING / "hone-soak.service").read_text()
  assert "Environment=PYTHONUNBUFFERED=1" in text
