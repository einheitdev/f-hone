"""Subprocess plumbing around the `fwl` CLI.

Every oracle that goes through the FWL compiler shells out via this
module so the rest of the harness has one place to set the binary
path, environment, and timeout.
"""
from __future__ import annotations
import os
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path


class FwlNotFound(RuntimeError):
  """Raised when the configured fwl binary isn't on the filesystem."""


@dataclass(frozen=True)
class FwlInvocation:
  """Captured stdout/stderr/exit of one `fwl` call."""
  argv: tuple[str, ...]
  exit_code: int
  stdout: str
  stderr: str

  @property
  def ok(self) -> bool:
    """True iff the process exited 0."""
    return self.exit_code == 0


def _sibling_fwl() -> str | None:
  """The `fwl` installed beside the interpreter running this code.

  `hone` and `fwl` are installed into the same virtualenv — the
  runbook's VM setup does exactly that, and so does every developer
  checkout — so the compiler next to the running `hone` is the one
  that belongs to this tree. PATH is not: it is whatever the operator
  installed years ago, in an order nobody chose deliberately.
  """
  candidate = Path(sys.executable).with_name("fwl")
  return str(candidate) if candidate.exists() else None


def resolve_fwl_bin(explicit: str | None = None) -> str:
  """Return the path to the fwl binary.

  Priority: explicit arg > `$HONE_FWL_BIN` > the `fwl` beside the
  running interpreter > `shutil.which('fwl')`.

  **The sibling lookup comes before PATH, and it is a correctness fix
  rather than a convenience.** On the workstation `shutil.which('fwl')`
  resolves to `~/.local/bin/fwl`, a build from April, and it does not
  fail — it ANSWERS. Measured 2026-08-15 over the same knowledge-base
  corpus, unprivileged, same command:

      ~/.local/bin/fwl      560/568, seven cases reporting
                            `interpreter fail -- step 1 ...: expected
                            XDP_PASS, got XDP_DROP`
      the workspace venv    567/568

  Those seven are the DNAT return-path reproducers, fixed weeks ago.
  Under the old compiler they fail with a plausible message and a
  plausible number, which is worse than a crash: nothing distinguishes
  it from a real regression, and `hone regress` on the host had been
  reporting it as one.

  The soak never saw this because its measuring steps run on the VM,
  where `RemoteHost.wrap` sets PATH to the venv explicitly. The
  topology was doing the work that this function should have been
  doing, and only for the steps that happen to be remote.
  """
  candidate = (
    explicit
    or os.environ.get("HONE_FWL_BIN")
    or _sibling_fwl()
    or shutil.which("fwl")
  )
  if not candidate:
    raise FwlNotFound(
      "fwl binary not found. Pass --fwl-bin, set HONE_FWL_BIN, or "
      "install fwl into the same environment as hone."
    )
  if not Path(candidate).exists():
    raise FwlNotFound(f"fwl binary not found at {candidate}")
  return candidate


def run_fwl(
  fwl_bin: str,
  *args: str,
  cwd: Path | None = None,
  timeout: float = 60.0,
) -> FwlInvocation:
  """Invoke `fwl <args>`, capturing stdout/stderr.

  Doesn't raise on non-zero exit — callers inspect `FwlInvocation.ok`
  and the exit code. Raises only on hard failures (binary missing,
  timeout exceeded).
  """
  argv = (fwl_bin, *args)
  proc = subprocess.run(
    argv,
    cwd=str(cwd) if cwd else None,
    capture_output=True,
    text=True,
    timeout=timeout,
  )
  return FwlInvocation(
    argv=argv,
    exit_code=proc.returncode,
    stdout=proc.stdout,
    stderr=proc.stderr,
  )
