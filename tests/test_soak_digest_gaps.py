"""A short weekend must not read as a quiet one.

The driver runs on the operator's workstation now, because that is
where the `claude` credential is. That machine sleeps, reboots and
loses its network, and when it does the soak writes nothing at all —
so the day's record simply has fewer lines in it. Every step green, no
failures, and a file with four cycles in it that reads exactly like a
soak that ran four times on purpose.

The digest therefore counts the cycles the cadence implies and names
the windows during which none started. This is the only place a
host outage becomes visible.
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from harness.soak.report import build_digest, find_gaps

DAY = "2026-08-15"
NOON = datetime(2026, 8, 15, 12, 0, tzinfo=timezone.utc)
MIDNIGHT = datetime(2026, 8, 15, 0, 0, tzinfo=timezone.utc)
END = datetime(2026, 8, 16, 0, 0, tzinfo=timezone.utc)


def _write(state_dir: Path, records: list[dict]) -> None:
  path = state_dir / DAY / "cycles.jsonl"
  path.parent.mkdir(parents=True, exist_ok=True)
  path.write_text(
    "".join(json.dumps(r) + "\n" for r in records), encoding="utf-8"
  )


def _cycle(hour: int, minute: int = 0, **kw) -> dict:
  rec = {
    "started": datetime(
      2026, 8, 15, hour, minute, tzinfo=timezone.utc
    ).isoformat(timespec="seconds"),
    "aborted": "",
    "findings": 0,
    "topology": "host -> worker@10.101.0.100:/opt/f-hone",
    "cadence_minutes": 90,
    "steps": [],
  }
  rec.update(kw)
  return rec


def test_a_full_day_reports_no_gap(tmp_path):
  _write(tmp_path, [
    _cycle(h, m) for h, m in
    [(0, 0), (1, 30), (3, 0), (4, 30), (6, 0), (7, 30), (9, 0),
     (10, 30), (12, 0), (13, 30), (15, 0), (16, 30), (18, 0),
     (19, 30), (21, 0), (22, 30)]
  ])
  digest = build_digest(tmp_path, day=DAY, now=END)
  assert digest.cycles == 16
  assert digest.gaps == []
  assert digest.missed_cycles == 0


def test_a_sleeping_host_shows_up_as_a_gap(tmp_path):
  """The whole point of this file. Six cycles, all green, and
  nineteen hours during which the soak simply did not exist."""
  _write(tmp_path, [_cycle(h) for h in (0, 1, 2, 3, 4)])
  digest = build_digest(tmp_path, day=DAY, now=END)
  assert digest.cycles == 5
  assert digest.gaps, "a 20-hour hole was reported as a clean day"
  start, _, minutes = digest.gaps[0]
  assert start == "04:00"
  assert minutes >= 60 * 19
  assert digest.missed_cycles > 0
  assert "MISSED" in digest.subject
  assert "NO CYCLE STARTED" in digest.render()


def test_a_late_start_is_a_leading_gap(tmp_path):
  """A driver that was never enabled until the evening produces the
  same handful of green cycles as one that ran all day and stopped."""
  _write(tmp_path, [_cycle(h) for h in (21, 22, 23)])
  digest = build_digest(tmp_path, day=DAY, now=END)
  assert digest.gaps[0][0] == "00:00"


def test_one_overrunning_cycle_is_not_a_gap(tmp_path):
  """A single missed tick is a cycle that overran, not an outage.

  Reporting it would make the gap line permanently present, and a
  permanently-present warning is one the operator learns to skip.
  """
  _write(tmp_path, [_cycle(0), _cycle(2, 30), _cycle(4)])
  digest = build_digest(tmp_path, day=DAY, now=NOON + timedelta(hours=-7))
  assert digest.gaps == []


def test_today_is_judged_against_now_not_midnight(tmp_path):
  """Quoting a rate against the whole day at 09:00 would report every
  morning as a failure."""
  _write(tmp_path, [_cycle(h) for h in (0, 1, 2, 3)])
  digest = build_digest(tmp_path, day=DAY, now=datetime(
    2026, 8, 15, 4, 0, tzinfo=timezone.utc
  ))
  assert digest.gaps == []
  assert digest.window_minutes == 240


def test_no_records_claims_no_expectation(tmp_path):
  """With no cycle at all there is no cadence to compare against.

  Inventing one would print a scary number for a state_dir that is
  simply empty — a directory typo, not an outage.
  """
  digest = build_digest(tmp_path, day=DAY, now=END)
  assert digest.cycles == 0
  assert digest.gaps == []
  assert digest.expected_cycles == 0
  assert "MISSED" not in digest.subject


def test_the_topology_is_named_in_the_digest(tmp_path):
  _write(tmp_path, [_cycle(0)])
  digest = build_digest(tmp_path, day=DAY, now=END)
  assert digest.topologies == [
    "host -> worker@10.101.0.100:/opt/f-hone"
  ]
  assert "worker@10.101.0.100" in digest.render()


def test_an_aborted_cycle_still_counts_as_a_tick(tmp_path):
  """It ran and reported nothing measured; that is a different fact
  from the driver never having started, and both must be visible."""
  _write(tmp_path, [
    _cycle(0, aborted="REMOTE UNREACHABLE — deb-02 is down"),
    _cycle(1, 30),
  ])
  digest = build_digest(tmp_path, day=DAY, now=datetime(
    2026, 8, 15, 3, 0, tzinfo=timezone.utc
  ))
  assert digest.cycles == 2
  assert digest.aborted == 1
  assert "ABORTED" in digest.subject
  assert "could not reach" in digest.render()


def test_find_gaps_handles_an_empty_day(tmp_path):
  gaps = find_gaps([], MIDNIGHT, END, 90)
  assert len(gaps) == 1
  assert gaps[0] == ("00:00", "00:00", 24 * 60)


def test_find_gaps_needs_a_cadence():
  assert find_gaps([], MIDNIGHT, END, 0) == []


def test_a_malformed_timestamp_does_not_crash_the_digest(tmp_path):
  _write(tmp_path, [_cycle(0), _cycle(1, 30, started="not-a-date")])
  digest = build_digest(tmp_path, day=DAY, now=datetime(
    2026, 8, 15, 2, 0, tzinfo=timezone.utc
  ))
  assert digest.cycles == 2
