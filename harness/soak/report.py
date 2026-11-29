"""Daily soak digest, built from structured cycle records.

Replaces hone-soak-summary.sh, which grepped free text out of log
files for the string "FAIL" — a method that silently reports a
perfect day whenever the log format shifts. This reads the JSONL
records `run_cycle` writes and counts what actually happened.

The absent-cycle problem
------------------------
Since the driver moved to the operator's workstation, the soak depends
on that machine staying awake. A suspended laptop, a reboot, a network
drop — none of those write anything anywhere, so the day's record just
has fewer lines in it, and a file with four cycles in it reads exactly
like a soak that ran four times on purpose. Every step green, no
failures, and thirty hours of nothing.

So the digest counts the cycles that SHOULD have run, from the cadence
recorded with each cycle, and names the gaps. A short weekend is a
result the operator has to be told; it must not be something they have
to notice.
"""
from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path


# A gap wider than this many cadences is reported. One missed tick can
# be a cycle that overran; two in a row cannot, and is the signature of
# a driver that was not running.
GAP_CADENCES = 2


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
  # Cadence the driver claims to run at, taken from the cycle records.
  cadence_minutes: int = 0
  # Minutes of the day during which no cycle started, in runs longer
  # than GAP_CADENCES cadences. With the driver on the workstation
  # these are the hours the host was asleep, rebooting, or off the
  # network — and nothing else records them.
  gaps: list[tuple[str, str, int]] = field(default_factory=list)
  # Topologies seen. A day that switched mid-way says so rather than
  # averaging two different setups into one number.
  topologies: list[str] = field(default_factory=list)
  # Span the day's cycles are judged over: midnight to midnight for a
  # past day, midnight to now for today. Quoting a rate against the
  # whole day at 09:00 would report every morning as a failure.
  window_minutes: int = 0

  @property
  def expected_cycles(self) -> int:
    """Cycles the cadence implies for the measured window."""
    if self.cadence_minutes <= 0 or self.window_minutes <= 0:
      return 0
    return max(1, round(self.window_minutes / self.cadence_minutes))

  @property
  def missed_cycles(self) -> int:
    """How many ticks the day is short of its own cadence."""
    return max(0, self.expected_cycles - self.cycles)

  @property
  def subject(self) -> str:
    """One-line summary suitable for an email subject."""
    head = (
      f"hone-soak {self.day}: {self.cycles} cycles, "
      f"{self.findings} findings, ${self.spend_usd:.2f}"
    )
    if self.aborted:
      head += f" — {self.aborted} ABORTED"
    if self.missed_cycles:
      head += f" — {self.missed_cycles} MISSED"
    return head

  def render(self) -> str:
    """Full plain-text digest."""
    expected = (
      f" (of ~{self.expected_cycles} expected at "
      f"{self.cadence_minutes}m cadence)"
      if self.expected_cycles else ""
    )
    lines = [
      f"hone-soak summary for {self.day} (UTC).",
      "",
      f"Cycles run:        {self.cycles}{expected}",
      f"Cycles aborted:    {self.aborted}",
      f"Findings written:  {self.findings}",
      f"New kb findings:   {self.new_kb_findings}",
      f"Hunt spend:        ${self.spend_usd:.2f}",
    ]
    if self.topologies:
      lines.append(f"Topology:          {', '.join(self.topologies)}")
    if self.aborted:
      lines += [
        "",
        "ABORTED cycles mean the cycle never measured anything. Two",
        "causes: the oracle preflight refused (the box lost root, or",
        "BPF_PROG_RUN went unavailable), or the driver could not reach",
        "the oracle host at all. Nothing was tested while this was",
        "true — read the failed steps below for which it was.",
      ]
    if self.gaps:
      lines += [
        "",
        f"NO CYCLE STARTED during {len(self.gaps)} window(s):",
      ]
      lines += [
        f"  - {a} .. {b}  ({m} min)" for a, b, m in self.gaps
      ]
      lines += [
        "",
        "The driver runs on the workstation now, because that is where",
        "the `claude` credential is. A gap here is that machine being",
        "asleep, rebooting, or off the network — it writes no record",
        "of its own, so a short weekend would otherwise look like a",
        "quiet one. Check `systemctl --user list-timers hone-soak` and",
        "`loginctl show-user $USER -p Linger`.",
      ]
    if self.failed_steps:
      lines += ["", "Failed steps:"]
      lines += [f"  - {s}" for s in self.failed_steps]
    return "\n".join(lines)


def _parse_ts(raw) -> datetime | None:
  """A cycle's ISO timestamp, or None when it is unusable."""
  if not isinstance(raw, str) or not raw:
    return None
  try:
    stamp = datetime.fromisoformat(raw)
  except ValueError:
    return None
  if stamp.tzinfo is None:
    stamp = stamp.replace(tzinfo=timezone.utc)
  return stamp.astimezone(timezone.utc)


def find_gaps(
  starts: list[datetime], begin: datetime, end: datetime,
  cadence_minutes: int,
) -> list[tuple[str, str, int]]:
  """Windows in [begin, end] during which no cycle started.

  The edges count. A driver that died at 02:00 and a driver that never
  started before 22:00 both produce a day with a handful of cycles in
  it and no failure anywhere, and only the leading/trailing gaps say
  which — or that either happened at all.
  """
  if cadence_minutes <= 0 or end <= begin:
    return []
  threshold = timedelta(minutes=cadence_minutes * GAP_CADENCES)
  marks = [begin] + sorted(starts) + [end]
  gaps: list[tuple[str, str, int]] = []
  for earlier, later in zip(marks, marks[1:]):
    span = later - earlier
    if span > threshold:
      gaps.append((
        earlier.strftime("%H:%M"), later.strftime("%H:%M"),
        int(span.total_seconds() // 60),
      ))
  return gaps


def build_digest(
  state_dir: Path, kb: Path | None = None, day: str | None = None,
  now: datetime | None = None,
) -> Digest:
  """Assemble the digest for `day` (default: yesterday, UTC)."""
  now = now or datetime.now(timezone.utc)
  if day is None:
    day = (now - timedelta(days=1)).strftime("%Y-%m-%d")
  digest = Digest(day=day)
  day_dir = state_dir / day

  starts: list[datetime] = []
  cadences: list[int] = []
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
      stamp = _parse_ts(rec.get("started"))
      if stamp is not None:
        starts.append(stamp)
      cadence = int(rec.get("cadence_minutes", 0) or 0)
      if cadence > 0:
        cadences.append(cadence)
      topo = str(rec.get("topology", "") or "")
      if topo and topo not in digest.topologies:
        digest.topologies.append(topo)
      for step in rec.get("steps", []):
        if step.get("status") == "failed":
          digest.failed_steps.append(
            f"{step.get('name')}: {step.get('detail', '')[:120]}"
          )

  # The cadence comes from the records rather than from a flag, so the
  # digest describes the soak that ran and not the one the reader
  # assumed. Without any record there is nothing to compare against and
  # no gap is claimed — silence about a day with no data beats an
  # invented expectation.
  digest.cadence_minutes = max(cadences) if cadences else 0
  begin = datetime.fromisoformat(day).replace(tzinfo=timezone.utc)
  end = min(begin + timedelta(days=1), now)
  if end > begin and digest.cadence_minutes:
    digest.window_minutes = int((end - begin).total_seconds() // 60)
    digest.gaps = find_gaps(
      starts, begin, end, digest.cadence_minutes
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
