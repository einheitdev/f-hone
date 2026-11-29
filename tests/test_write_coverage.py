"""The write sweep must stay anchored to the emitter it describes.

Every row asserts something about the compiler — where a write
happens, what gates it, what reads it back. Those claims rot silently
as the emitter moves, and a rotted row is worse than no row: it reads
like verified analysis.
"""
from __future__ import annotations

import os
from pathlib import Path

import pytest

from harness.selftest import coverage, writes


def _emitter() -> Path | None:
  env = os.environ.get("HONE_FWL_SRC")
  candidates = [Path(env) / "fwl" / "emitter.py"] if env else []
  here = Path(__file__).resolve()
  candidates.append(here.parents[2] / "f" / "fwl" / "fwl" / "emitter.py")
  for cand in candidates:
    if cand.exists():
      return cand
  return None


def test_site_names_are_unique():
  names = [s.name for s in writes.WRITE_SITES]
  assert len(names) == len(set(names))


def test_observes_is_a_superset_of_uses():
  """Performing a write is necessary but never sufficient to see it."""
  for site in writes.WRITE_SITES:
    assert set(site.uses) <= set(site.observes), site.name


def test_every_feature_named_exists():
  """A typo would silently count zero and read as a coverage gap."""
  for site in writes.WRITE_SITES:
    for feature in set(site.uses) | set(site.observes):
      assert feature in coverage.FEATURES, f"{site.name}: {feature}"


def test_every_named_mutation_exists():
  from harness.selftest.mutations import by_id
  for site in writes.WRITE_SITES:
    for mid in site.mutations:
      assert by_id(mid) is not None, f"{site.name}: {mid}"


def test_dead_sites_have_no_mutations():
  """A mutation on a dead store is an equivalent program, and its
  'undetected' result says nothing. That mistake has been made once
  here already."""
  for site in writes.WRITE_SITES:
    if not site.read_back_by:
      assert not site.mutations, (
        f"{site.name} is declared dead but carries a mutation"
      )


@pytest.mark.parametrize(
  "site", [s for s in writes.WRITE_SITES if s.gates],
  ids=lambda s: s.name,
)
def test_declared_gates_still_exist_exactly_once(site):
  """A gate that moved or multiplied invalidates the row's reasoning.

  This is the check that would have flagged conntrack's second gate:
  the sweep called the site COVERED while a defect in one of its two
  guards was invisible to every corpus case.
  """
  emitter = _emitter()
  if emitter is None:
    pytest.skip("fwl emitter not found; set HONE_FWL_SRC")
  stale = writes.stale_gates(site, emitter.read_text(encoding="utf-8"))
  assert not stale, (
    f"{site.name}: gate(s) no longer appear exactly once — "
    f"{[g[:50] for g in stale]}"
  )


def test_multi_gated_sites_are_flagged():
  by_name = {s.name: s for s in writes.WRITE_SITES}
  verdict = writes.WriteVerdict(
    site=by_name["conntrack_entry"], using_cases=1, observing_cases=1
  )
  assert verdict.multi_gated, (
    "conntrack creation is gated per-rule and on the default action; "
    "losing that fact is how the drop-path defect stayed hidden"
  )
