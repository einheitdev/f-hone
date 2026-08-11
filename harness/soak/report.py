"""Daily soak digest, built from structured cycle records.

Replaces hone-soak-summary.sh, which grepped free text out of log
files for the string "FAIL" — a method that silently reports a
perfect day whenever the log format shifts. This reads the JSONL
records `run_cycle` writes and counts what actually happened.
"""
from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path


@dataclass
class Digest:
  """One day of soak activity."""

  day: str
  cycles: int = 0
  aborted: int = 0
  findings: int = 0
  failed_steps: list[str] = field(default_factory=list)
  spend_usd: float = 0.0
  new_kb_findings: int = 0

  @property
  def subject(self) -> str:
    """One-line summary suitable for an email subject."""
    head = (
      f"hone-soak {self.day}: {self.cycles} cycles, "
      f"{self.findings} findings, ${self.spend_usd:.2f}"
    )
    if self.aborted:
      head += f" — {self.aborted} ABORTED"
    return head

  def render(self) -> str:
    """Full plain-text digest."""
    lines = [
      f"hone-soak summary for {self.day} (UTC).",
      "",
      f"Cycles run:        {self.cycles}",
      f"Cycles aborted:    {self.aborted}",
      f"Findings written:  {self.findings}",
      f"New kb findings:   {self.new_kb_findings}",
      f"Hunt spend:        ${self.spend_usd:.2f}",
    ]
    if self.aborted:
      lines += [
        "",
        "ABORTED cycles mean the oracle preflight refused to run —",
        "almost always the unit lost root and the BPF oracle went",
        "unavailable. Nothing was tested while this was true.",
      ]
    if self.failed_steps:
      lines += ["", "Failed steps:"]
      lines += [f"  - {s}" for s in self.failed_steps]
    return "\n".join(lines)


def build_digest(
  state_dir: Path, kb: Path | None = None, day: str | None = None
) -> Digest:
  """Assemble the digest for `day` (default: yesterday, UTC)."""
  if day is None:
    day = (
      datetime.now(timezone.utc) - timedelta(days=1)
    ).strftime("%Y-%m-%d")
  digest = Digest(day=day)
  day_dir = state_dir / day

  cycles_path = day_dir / "cycles.jsonl"
  if cycles_path.exists():
    for line in cycles_path.read_text().splitlines():
      if not line.strip():
        continue
      try:
        rec = json.loads(line)
      except ValueError:
        continue
      digest.cycles += 1
      if rec.get("aborted"):
        digest.aborted += 1
      digest.findings += int(rec.get("findings", 0))
      for step in rec.get("steps", []):
        if step.get("status") == "failed":
          digest.failed_steps.append(
            f"{step.get('name')}: {step.get('detail', '')[:120]}"
          )

  spend_path = day_dir / "spend.json"
  if spend_path.exists():
    try:
      digest.spend_usd = float(
        json.loads(spend_path.read_text()).get("usd", 0.0)
      )
    except (ValueError, OSError):
      pass

  if kb is not None:
    findings_dir = kb / "findings"
    if findings_dir.exists():
      digest.new_kb_findings = len(
        list(findings_dir.glob(f"{day}-*.md"))
      )
  return digest


def mail_digest(
  digest: Digest, recipient: str, mail_cmd: str = "mail"
) -> bool:
  """Send the digest. Returns False when the mailer is unavailable."""
  try:
    subprocess.run(
      [mail_cmd, "-s", digest.subject, recipient],
      input=digest.render(), text=True, check=True,
    )
  except (OSError, subprocess.CalledProcessError):
    return False
  return True
