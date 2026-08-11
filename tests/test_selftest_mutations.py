"""Properties the mutation catalogue must hold.

A mutation whose anchor no longer matches the compiler silently stops
planting its defect. The engine already refuses to score those as
"undetected", but that only helps someone reading the output — this
turns a stale anchor into a failing test instead, which is where it
belongs. The rate_limit anchor was ambiguous when first written and
this property caught it on the first run.
"""
from __future__ import annotations

import os
from pathlib import Path

import pytest

from harness.selftest.mutations import CATALOGUE, by_id


def _fwl_package() -> Path | None:
  """Locate the fwl package, or None when it isn't checked out."""
  env = os.environ.get("HONE_FWL_SRC")
  candidates = [Path(env) / "fwl"] if env else []
  here = Path(__file__).resolve()
  # Sibling checkout: <workspace>/f-hone/tests/ -> <workspace>/f/fwl/fwl
  candidates.append(here.parents[2] / "f" / "fwl" / "fwl")
  for cand in candidates:
    if (cand / "emitter.py").exists():
      return cand
  return None


def test_ids_are_unique() -> None:
  ids = [m.id for m in CATALOGUE]
  assert len(ids) == len(set(ids)), "duplicate mutation ids"


def test_by_id_round_trips() -> None:
  for mut in CATALOGUE:
    assert by_id(mut.id) is mut
  assert by_id("no-such-mutation") is None


def test_mutations_change_something() -> None:
  for mut in CATALOGUE:
    assert mut.find != mut.replace, f"{mut.id} is a no-op"


def test_oracle_field_is_known() -> None:
  for mut in CATALOGUE:
    assert mut.oracle in ("interpreter", "bpf", "either"), mut.id


@pytest.mark.parametrize("mut", CATALOGUE, ids=lambda m: m.id)
def test_anchor_is_unique_in_target(mut) -> None:
  """Each anchor must appear exactly once in the file it mutates.

  Zero occurrences means the compiler moved and the defect is never
  planted; more than one means the edit lands in an unintended place
  as well. Either way the mutation stops measuring what it claims.
  """
  package = _fwl_package()
  if package is None:
    pytest.skip("fwl package not found; set HONE_FWL_SRC")
  target = package / mut.target
  assert target.exists(), f"{mut.id}: missing target {mut.target}"
  hits = target.read_text().count(mut.find)
  assert hits == 1, (
    f"{mut.id}: anchor appears {hits}x in {mut.target} (need 1) — "
    "the compiler moved; update the mutation"
  )
