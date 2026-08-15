"""Running the privileged half of a cycle on another machine.

Why this exists
---------------
The soak needs two things that do not live on the same machine.

  * **root and a working `BPF_PROG_RUN`.** That is deb-02. Without it
    the BPF oracle skips, a skip does not fail a case, and the whole
    weekend reports a wall of green while comparing one oracle against
    itself.
  * **a credential the `claude` CLI accepts.** That is the operator's
    workstation, where his subscription is. There is no API key to
    hand out, and copying `~/.claude/.credentials.json` to a VM is not
    a fix — it is an OAuth token on a refresh cycle, so it would go
    stale mid-weekend and the hunts would resume failing with a less
    obvious error than the one they fail with now.

The old topology put a systemd timer INSIDE the VM and ran every step
there, which is precisely why it wanted a credential there. `takt`
already solved this: `takt/lib/agent_runner.py` runs agents as local
subprocesses on the workstation and reaches VMs by `ssh`. The Claude
process never runs on a VM; the VM only ever executes commands.

This module is that half. The driver runs on the host, the steps that
need root and BPF are executed over ssh, and the hunt runs where the
credential already is.

What a failure here must NOT look like
--------------------------------------
A cycle that could not reach deb-02 measured nothing. It must never
read as a cycle that passed, and it must not read as fifteen
independently broken steps either. `RemoteUnavailable` is a distinct
exception from a step that ran and returned `failed`, and the engine
aborts the cycle on it — the same treatment a failed oracle preflight
gets, for the same reason.

The distinction is made by the payload, not by an exit code. A remote
step that FAILED still prints its JSON and exits 0; only a step that
could not run at all prints none. So "no payload" is the unambiguous
signal that the far side never answered, and it survives ssh's own
255, a missing binary, a full disk and a killed session equally.
"""
from __future__ import annotations

import json
import shlex
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

# Printed by `hone soak-step` immediately before its one JSON line.
# A sentinel rather than "parse the last line" because the remote's
# stdout also carries sudo notices, locale warnings and whatever the
# step itself streamed.
PAYLOAD_MARKER = "HONE_STEP_JSON"


class RemoteUnavailable(RuntimeError):
  """The far side never answered — no measurement happened.

  Deliberately not a `StepResult(status="failed")`. A failed step is a
  measurement with a bad result; this is the absence of a measurement,
  and the two must not be summarised together.
  """


@dataclass(frozen=True)
class RemoteHost:
  """Where the privileged steps execute, and how to get there."""

  host: str
  user: str = "worker"
  # Identity file. None lets ssh use its own defaults; the takt VMs
  # want ~/.ssh/id_ed25519_targets.
  key: str | None = None
  # Staged repo roots ON THE REMOTE. They are a deployment of the same
  # commits the host has, not a second source of truth.
  hone: str = "/opt/f-hone"
  fwl_repo: str = "/opt/f"
  kb: str = "/opt/f-knowlege-base"
  hone_bin: str = "/opt/f-hone/.venv/bin/hone"
  # Disk-backed scratch. A full two-corpus selftest moves ~1GB of
  # compile scratch, and a tmpfs that fills kills a corpus run
  # mid-measurement — which reports a partial number that looks like a
  # whole one. That has happened here once already.
  tmpdir: str = "/var/tmp"
  # State the remote step writes for itself. The CYCLE's state stays
  # on the host; see `engine.run_cycle`.
  state_dir: str = "/var/log/f-hone/soak"
  sudo: bool = True
  connect_timeout: int = 15
  # Per-step ceiling. The selftest measured 1300s on deb-02 and the
  # whole cycle 27 minutes, so this is headroom rather than a target.
  step_timeout: float = 10800.0
  # Extra `-o` options, kept as a field so tests can construct a host
  # that never touches the real ssh config.
  ssh_options: tuple[str, ...] = field(
    default=("BatchMode=yes", "StrictHostKeyChecking=accept-new")
  )

  @classmethod
  def parse(cls, spec: str, **kwargs) -> "RemoteHost":
    """Build a host from a `[user@]hostname` string."""
    spec = spec.strip()
    if not spec:
      raise ValueError("empty remote spec")
    if "@" in spec:
      user, _, host = spec.partition("@")
      if not user or not host:
        raise ValueError(f"malformed remote spec: {spec!r}")
      return cls(host=host, user=user, **kwargs)
    return cls(host=spec, **kwargs)

  @property
  def destination(self) -> str:
    """`user@host`, as ssh wants it."""
    return f"{self.user}@{self.host}"

  def describe(self) -> str:
    """One line naming where the privileged half runs."""
    return f"{self.destination}:{self.hone}"

  def ssh_argv(self, command: str) -> list[str]:
    """The full argv for running `command` on the remote."""
    argv = ["ssh", "-o", f"ConnectTimeout={self.connect_timeout}"]
    for opt in self.ssh_options:
      argv += ["-o", opt]
    if self.key:
      argv += ["-i", str(self.key)]
    argv.append(self.destination)
    argv.append(command)
    return argv

  @property
  def bin_dir(self) -> str:
    """The venv's bin directory on the remote."""
    return self.hone_bin.rsplit("/", 1)[0] if "/" in self.hone_bin else "."

  def wrap(self, argv: list[str]) -> str:
    """Quote a command for the remote shell, with sudo and env.

    PATH is set explicitly and the venv comes first. `sudo` resets it
    to `secure_path`, which does not contain the venv, and the steps
    resolve `fwl` off PATH — so without this every remote step fails
    with "fwl not found" while the binary sits next to the `hone` that
    is running. /usr/bin stays on it because the coverage and bundle
    instruments shell out to clang.
    """
    env = [
      "env",
      f"PATH={self.bin_dir}:/usr/local/bin:/usr/bin:/bin",
      f"TMPDIR={self.tmpdir}",
      "PYTHONUNBUFFERED=1",
    ]
    prefix = ["sudo", "-n"] if self.sudo else []
    return " ".join(shlex.quote(a) for a in prefix + env + argv)


def _run(
  remote: RemoteHost, command: str, timeout: float,
  stdin_text: str | None = None,
):
  """Execute one ssh command, translating transport errors."""
  argv = remote.ssh_argv(command)
  try:
    return subprocess.run(
      argv, capture_output=True, text=True, timeout=timeout,
      input=stdin_text,
    )
  except subprocess.TimeoutExpired as exc:
    raise RemoteUnavailable(
      f"{remote.destination} did not answer within {timeout:.0f}s "
      f"running `{command[:120]}`. Nothing was measured."
    ) from exc
  except OSError as exc:
    raise RemoteUnavailable(
      f"could not spawn ssh to {remote.destination}: {exc}"
    ) from exc


def probe(remote: RemoteHost) -> str:
  """Confirm the remote answers, and that sudo gets us to uid 0.

  Runs in a couple of seconds and is the first thing a cycle does, so
  an unreachable or unprivileged box costs seconds rather than being
  discovered twenty minutes into a selftest.
  """
  command = remote.wrap(["id", "-u"])
  result = _run(remote, command, timeout=max(remote.connect_timeout * 2, 30))
  if result.returncode != 0:
    raise RemoteUnavailable(
      f"{remote.destination} refused `{command}` (rc={result.returncode}): "
      f"{(result.stderr or '').strip()[:300]}"
    )
  uid = (result.stdout or "").strip().splitlines()[-1:] or [""]
  if uid[0] != "0":
    raise RemoteUnavailable(
      f"{remote.destination} answered but sudo did not reach root "
      f"(uid={uid[0]!r}). BPF_PROG_RUN is privileged here and a "
      "skipped oracle does not fail a case, so a soak from this "
      "account would report a wall of green while testing nothing."
    )
  return f"remote {remote.describe()} reachable, sudo uid=0"


def extract_payload(stdout: str) -> dict | None:
  """The last `HONE_STEP_JSON {...}` line, decoded.

  Returns None when the remote produced no payload at all, which is
  the signal that the step never ran rather than that it failed.
  """
  payload = None
  for line in stdout.splitlines():
    line = line.strip()
    if not line.startswith(PAYLOAD_MARKER):
      continue
    body = line[len(PAYLOAD_MARKER):].strip()
    try:
      payload = json.loads(body)
    except ValueError:
      continue
  return payload


def step_argv(remote: RemoteHost, step: str, extra: list[str]) -> list[str]:
  """The `hone soak-step` invocation for one step."""
  return [
    remote.hone_bin, "soak-step", step,
    "--kb", remote.kb,
    "--fwl-repo", remote.fwl_repo,
    "--state-dir", remote.state_dir,
    *extra,
  ]


def run_step(
  remote: RemoteHost, step: str, extra: list[str] | None = None,
  timeout: float | None = None,
) -> dict:
  """Run one soak step on the remote and return its payload.

  Raises:
    RemoteUnavailable: the far side could not be reached, could not
      run `hone`, or produced no payload. Never used for a step that
      ran and reported a failure — that comes back inside the payload.
  """
  command = remote.wrap(step_argv(remote, step, list(extra or [])))
  result = _run(remote, command, timeout or remote.step_timeout)
  payload = extract_payload(result.stdout or "")
  if payload is None:
    tail = ((result.stderr or "") + (result.stdout or "")).strip()
    raise RemoteUnavailable(
      f"step `{step}` on {remote.destination} produced no result "
      f"(rc={result.returncode}). Nothing was measured. Last output: "
      f"{tail[-400:] or '(silence)'}"
    )
  return payload


def verify_cases_argv(remote: RemoteHost) -> list[str]:
  """The `hone verify-cases` invocation for the reproducer gate."""
  return [remote.hone_bin, "verify-cases"]


def remote_verifier(remote: RemoteHost, *, timeout: float = 1800.0):
  """A `reproducers.Gate` verifier that runs the cases on the remote.

  The gate runs in the hunt's process, on the workstation, where
  `unprivileged_bpf_disabled` is set and the BPF oracle cannot run —
  and a skipped oracle does not fail a case. So the cases go to the
  box the corpus is actually measured on and the verdict comes back
  from there, with the oracle status attached rather than assumed.

  Raises:
    RemoteUnavailable: the far side produced no payload. The gate must
      not fall back to a local verdict on this path: a weaker oracle
      answering in place of a stronger one, silently, is the defect
      class this harness exists to find.
  """
  def verify(files):
    if not files:
      return {}, "no cases to verify", False
    request = json.dumps({
      "files": [{"path": rel, "text": text} for rel, text in files]
    })
    command = remote.wrap(verify_cases_argv(remote))
    result = _run(remote, command, timeout, stdin_text=request)
    payload = extract_payload(result.stdout or "")
    if payload is None:
      tail = ((result.stderr or "") + (result.stdout or "")).strip()
      raise RemoteUnavailable(
        f"verify-cases on {remote.destination} produced no result "
        f"(rc={result.returncode}). The reproducers the hunt wrote are "
        f"UNVERIFIED. Last output: {tail[-400:] or '(silence)'}"
      )
    if payload.get("error"):
      raise RemoteUnavailable(
        f"verify-cases on {remote.destination} refused: "
        f"{payload['error']}"
      )
    verdicts = {
      str(c.get("pkt_file", "")): _RemoteCaseVerdict(
        pkt_file=str(c.get("pkt_file", "")),
        passed=bool(c.get("passed")),
        oracles=dict(c.get("oracles") or {}),
      )
      for c in payload.get("cases", [])
    }
    oracle = f"{remote.destination}: {payload.get('oracle', '?')}"
    return verdicts, oracle, bool(payload.get("bpf_ran"))
  return verify


@dataclass(frozen=True)
class _RemoteCaseVerdict:
  """The half of a `CaseVerdict` that crosses the wire."""
  pkt_file: str
  passed: bool
  oracles: dict


# --- carrying the knowledge base back ---------------------------------
#
# A remote fuzz step writes any finding it produces into the KB it can
# see, which is the VM's staged copy. The hunt reads the KB on the
# host. Left alone, the one artifact a soak exists to produce would be
# written to a machine nobody reads and lost at the next redeploy —
# silently, and only on the cycles that actually found something.
#
# So the remote reports what it created and the host writes it into
# the KB of record. Rare in practice (divergent has been 0 for
# months), which is exactly why it must not depend on anyone noticing.

# Ship-back ceilings. Exceeding either is reported, never truncated: a
# cycle that produced more evidence than the transport can carry is a
# remarkable event and must not be rounded down to a partial success.
MAX_KB_FILES = 200
MAX_KB_BYTES = 2_000_000

# Directories under the KB that a soak step legitimately creates files
# in — the exact set `knowledge/writer.py`, `strategies/runner.py` and
# `kb/theories.py` write to. Anything else the step touched is
# reported by name and NOT copied: the host's KB is the one of record
# and must not become a mirror of the VM's by accident.
#
# Getting this list wrong is silent in the direction that matters —
# an unlisted directory means findings written there are named and
# dropped rather than carried — so it is pinned by a test against the
# real KB layout.
KB_WRITABLE = (
  "findings", "misses", "patterns", "corpus", "theories", "meta",
)


def snapshot_kb(kb: Path) -> set[str]:
  """Every file currently under `kb`, as posix relative paths."""
  if not kb.exists():
    return set()
  out: set[str] = set()
  for path in kb.rglob("*"):
    if path.is_file() and ".git" not in path.parts:
      out.add(path.relative_to(kb).as_posix())
  return out


def collect_new_kb_files(kb: Path, before: set[str]) -> dict:
  """New files under `kb`, ready to be carried across the wire."""
  after = snapshot_kb(kb)
  created = sorted(after - before)
  wanted = [
    rel for rel in created
    if rel.split("/", 1)[0] in KB_WRITABLE
  ]
  skipped = [rel for rel in created if rel not in set(wanted)]
  files: list[dict] = []
  total = 0
  overflow = ""
  for rel in wanted:
    try:
      text = (kb / rel).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
      overflow = f"could not read {rel}: {exc}"
      break
    total += len(text)
    if len(files) >= MAX_KB_FILES or total > MAX_KB_BYTES:
      overflow = (
        f"{len(wanted)} new kb file(s), over the {MAX_KB_FILES}-file / "
        f"{MAX_KB_BYTES}-byte transport limit — {len(files)} carried, "
        "the rest are still on the remote and must be collected by hand"
      )
      break
    files.append({"path": rel, "text": text})
  return {
    "files": files, "skipped": skipped, "overflow": overflow,
    "declarations": _declarations(kb),
  }


def _declarations(kb: Path) -> dict:
  """The corpus's KNOWN_RED entries, as case -> finding.

  Carried alongside the new files because a remote step that promotes
  a divergent case into the corpus DECLARES it in the same breath, and
  the declaration lives in a file that already exists on the host.
  `apply_kb_files` refuses to overwrite an existing file — rightly,
  since a collision means the two knowledge bases diverged — so
  without this the .pkt would cross the wire and its declaration would
  not, and the host's corpus would gain exactly the undeclared red
  case the declaration was written to prevent.
  """
  from ..reproducers import load_declarations
  try:
    return load_declarations(kb)
  except OSError:
    return {}


def apply_kb_files(kb: Path, delta: dict) -> tuple[int, list[str]]:
  """Write files a remote step created into the KB of record.

  Returns (written, problems). An existing file is NEVER overwritten:
  the remote created it as new, so a collision means the two knowledge
  bases have diverged and quietly clobbering one side would destroy
  the evidence this whole transfer exists to preserve.
  """
  written = 0
  problems: list[str] = []
  if delta.get("overflow"):
    problems.append(str(delta["overflow"]))
  for entry in delta.get("files", []):
    rel = str(entry.get("path", ""))
    if not rel or rel.startswith("/") or ".." in rel.split("/"):
      problems.append(f"refused a suspicious kb path: {rel!r}")
      continue
    dest = kb / rel
    if dest.exists():
      problems.append(f"{rel} already exists here — not overwritten")
      continue
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(str(entry.get("text", "")), encoding="utf-8")
    written += 1
  problems += _apply_declarations(kb, delta)
  return written, problems


def _apply_declarations(kb: Path, delta: dict) -> list[str]:
  """Carry a remote step's KNOWN_RED entries for the cases it sent.

  Only for cases whose .pkt arrived in this same payload: the host's
  KNOWN_RED is the file of record and must not become a mirror of the
  VM's staged copy, and a declaration for a case that is not here
  reads as a stale entry to every later run.

  A declaration that could NOT be carried is a problem, not a
  footnote. The .pkt is already on disk by then, so the alternative is
  a corpus with a red case and no entry — which costs the next
  selftest its entire detection number.
  """
  from ..reproducers import declare, load_declarations
  declared = delta.get("declarations") or {}
  if not declared:
    return []
  arrived = {
    Path(str(e.get("path", ""))).name
    for e in delta.get("files", [])
    if str(e.get("path", "")).endswith(".pkt")
  }
  here = load_declarations(kb)
  problems: list[str] = []
  for name, finding in sorted(declared.items()):
    if name not in arrived or name in here:
      continue
    ok, message = declare(
      kb, name, str(finding or ""),
      "Declared on the oracle host and carried back with the case.",
    )
    if not ok:
      problems.append(
        f"could not carry the declaration for {name}: {message}"
      )
  return problems


def default_key() -> str | None:
  """The takt VM identity, when it exists.

  Kept here rather than in the unit file so a host without it falls
  back to ssh's own defaults instead of failing with `-i` pointing at
  nothing.
  """
  path = Path.home() / ".ssh" / "id_ed25519_targets"
  return str(path) if path.exists() else None
