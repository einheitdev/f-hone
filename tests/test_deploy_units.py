"""The systemd units the operator actually installs.

There is one soak unit now and it lives on the operator's workstation.
The old pair inside the VM is gone: a timer on the VM ran every step
there, hunt included, which is precisely why it wanted a credential
there — and there is no API key to give it.

The properties pinned here are the ones that have actually been wrong
in this repo before:

  * a unit that does not run where the credential is (the VM units
    demanded one and could never have had a working one);
  * a tick ceiling below the measured cycle time, which is not a guard
    but a truncation — the old 20m ceiling would have SIGTERMed every
    tick before the hunt step ran, forever;
  * a cadence shorter than a cycle, so systemd drops the extra
    triggers and the stated cadence describes nothing;
  * a diagnosis naming a fix the unit does not implement;
  * a runbook that installs files which no longer exist.

Two files that must agree and silently did not is the same defect
class as an assertion the schema accepts and no oracle reads. The fix
that round was to pin them against each other; the fix this round is
that there is only one.
"""
from __future__ import annotations

import re
from pathlib import Path

DEPLOY = Path(__file__).resolve().parents[1] / "deploy"
HOST = DEPLOY / "host"
STAGING = DEPLOY / "staging"
SERVICE = HOST / "hone-soak.service"
TIMER = HOST / "hone-soak.timer"


def test_there_is_exactly_one_soak_unit_tree():
  """The VM copy is gone on purpose.

  While it existed, an operator following the runbook installed a
  timer that ran the hunt on a machine that cannot authenticate, and
  half of those hunts were the daemon-wiring ones that are this
  harness's highest-yield step.
  """
  assert SERVICE.exists() and TIMER.exists()
  strays = sorted(
    p for p in DEPLOY.rglob("hone-soak.*")
    if p.parent != HOST
  )
  assert not strays, (
    f"a second copy of the soak unit is back: {strays}. One topology, "
    "one unit — the previous pair drifted for months without saying so"
  )


def test_the_driver_does_not_run_as_root():
  """It is a user unit, and that is the topology, not hygiene.

  The hunt authenticates with the operator's subscription, which lives
  in this user's home. A root unit would be back to having no
  credential — the exact failure this split removes.
  """
  text = SERVICE.read_text()
  assert "User=root" not in text
  assert "%h" in text, (
    "the unit uses no %h specifier, so it is not a user unit and the "
    "credential the hunt needs is not in scope"
  )


def test_only_the_timer_can_be_enabled():
  """The service is `static` on purpose.

  With an `[Install]` section, `systemctl --user enable
  hone-soak.service` also runs a full cycle at every login — a
  40-minute cycle firing whenever the operator sits down, out of
  phase with the cadence the digest compares against and quietly
  inflating the day's hunt spend.
  """
  # Section headers only: the comment explaining the absence names
  # `[Install]` too, and matching that would defeat the check.
  service = [
    ln.strip() for ln in SERVICE.read_text().splitlines()
    if not ln.lstrip().startswith("#")
  ]
  assert "[Install]" not in service
  assert "[Install]" in TIMER.read_text()
  assert "WantedBy=timers.target" in TIMER.read_text()


def test_the_driver_reaches_the_oracles_over_ssh():
  """Without --remote the driver would run the oracle steps locally,
  where BPF_PROG_RUN is unprivileged and every oracle SKIPS — and a
  skip does not fail a case. That is the original green wall."""
  text = SERVICE.read_text()
  assert "--remote" in text
  assert "HONE_REMOTE=" in text


def test_the_cycle_cadence_is_recorded_for_the_digest():
  """A host outage writes nothing anywhere. The digest can only report
  a short weekend if it knows what a full one looks like."""
  assert "--cadence-minutes" in SERVICE.read_text()


def test_the_tick_ceiling_exceeds_the_measured_cycle_time():
  """A ceiling below the cycle time is not a guard, it is a truncation.

  Measured on deb-02 end to end: 27 minutes without a hunt, 40-50 with
  one. The old 20m ceiling SIGTERMed every tick before the hunt ran.
  """
  match = re.search(r"TimeoutStartSec=(\d+)([mh])", SERVICE.read_text())
  assert match, "no TimeoutStartSec in the soak unit"
  minutes = int(match.group(1)) * (60 if match.group(2) == "h" else 1)
  assert minutes >= 120, (
    f"TimeoutStartSec is {minutes}m against a 40-50m cycle"
  )


def test_the_cadence_is_not_shorter_than_a_cycle():
  match = re.search(r"OnUnitActiveSec=(\d+)([mh])", TIMER.read_text())
  assert match, "no OnUnitActiveSec in the soak timer"
  minutes = int(match.group(1)) * (60 if match.group(2) == "h" else 1)
  assert minutes >= 90, (
    f"cadence is {minutes}m against a 40-50m cycle plus headroom: the "
    "timer fires while the previous tick still runs and systemd drops "
    "the trigger, so the stated cadence describes nothing"
  )


def test_the_unit_and_the_service_agree_on_the_cadence():
  """`--cadence-minutes` is what the digest compares against. If it
  disagrees with the timer, every day reports phantom missed cycles or
  hides real ones — and nothing else would ever notice."""
  unit = re.search(
    r"HONE_CADENCE_MINUTES=(\d+)", SERVICE.read_text()
  )
  timer = re.search(r"OnUnitActiveSec=(\d+)([mh])", TIMER.read_text())
  assert unit and timer
  timer_minutes = int(timer.group(1)) * (
    60 if timer.group(2) == "h" else 1
  )
  assert int(unit.group(1)) == timer_minutes


def test_the_unit_reads_the_env_file_the_preflight_names():
  """`hunt_capability` tells the operator where to put a credential.
  A diagnosis naming a fix that does not work is worse than no
  diagnosis, so the unit has to read that file."""
  import inspect

  from harness.soak import engine
  advice = inspect.getsource(engine.hunt_capability)
  assert "~/.config/hone-soak.env" in advice
  assert "EnvironmentFile=-%h/.config/hone-soak.env" in SERVICE.read_text()


def test_the_advice_no_longer_points_at_the_vm_unit():
  """/etc/default/hone-soak was the VM unit's env file. That unit is
  gone, so an operator following the old advice would put a key on a
  machine that never runs the hunt."""
  import inspect

  from harness.soak import engine
  advice = inspect.getsource(engine.hunt_capability)
  assert "/etc/default/hone-soak" not in advice


def test_the_soak_unit_is_unbuffered():
  """Streamed steps are pointless if they sit in a pipe buffer until
  the cycle ends, which is exactly what systemd's stdout is."""
  assert "Environment=PYTHONUNBUFFERED=1" in SERVICE.read_text()


def test_the_remote_carries_disk_backed_scratch():
  """A full two-corpus selftest moves ~1GB of compile scratch, and a
  tmpfs that fills kills a corpus run mid-measurement — which reports
  a partial number that looks like a whole one. 84,000 leaked compile
  dirs filled deb-02's 2G /tmp once already.

  With the driver on the host this is no longer a unit setting: the
  transport sets TMPDIR on every remote command, so it cannot be lost
  by editing a unit file.
  """
  from harness.soak.remote import RemoteHost
  assert "TMPDIR=/var/tmp" in RemoteHost(host="h").wrap(["true"])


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


def test_the_runbook_does_not_install_the_deleted_vm_units():
  """Same defect, one round later: the units the runbook told the
  operator to install no longer exist."""
  text = (STAGING / "SOAK_RUNBOOK.md").read_text()
  for line in text.splitlines():
    stripped = line.strip()
    if stripped.startswith("#"):
      continue
    assert not (
      "install" in stripped
      and "hone-soak.service" in stripped
      and "/etc/systemd/system" in stripped
    ), f"the runbook still installs the removed VM unit: {stripped}"


def test_the_runbook_tells_the_operator_to_enable_linger():
  """A user timer stops with the login session. Without lingering the
  soak dies the moment the operator logs out, and — because a driver
  that never ran writes nothing — it dies silently."""
  text = (STAGING / "SOAK_RUNBOOK.md").read_text()
  assert "enable-linger" in text


def test_the_unit_names_which_subscription_the_hunt_uses():
  """`claude1` is a shell alias, and a systemd unit has no aliases.

  The operator keeps one subscription per isolated HOME
  (~/.zshrc:92). A unit that does not name one inherits %h — a third
  store whose token has been expired since June — and the hunt fails
  every tick with a diagnosis pointing at the wrong account.

  It cannot be checked by looking, either: all three homes contain a
  `.credentials.json`. Only a live request distinguishes them.
  """
  text = SERVICE.read_text()
  assert "HONE_CLAUDE_HOME=" in text
  assert "--claude-home" in text, (
    "the unit sets the variable but never passes it, so it does "
    "nothing at all"
  )


def test_the_unit_passes_every_variable_it_defines():
  """A variable defined and never passed is decoration that reads
  like configuration — and the operator edits it expecting an effect."""
  import re
  text = SERVICE.read_text()
  defined = set(re.findall(r"^Environment=(HONE_[A-Z_]+)=", text,
                           re.MULTILINE))
  exec_start = text[text.index("ExecStart="):]
  for name in defined:
    assert f"${name}" in exec_start, (
      f"{name} is defined in the unit but never reaches the command"
    )
