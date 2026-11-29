"""`hone selftest`'s whole-bundle section, and what makes it go red.

This section used to run `run_scenarios` and the mutant loop inside ONE
try block. An unbuildable mutant therefore aborted the whole section
and discarded scenario results that had already been computed, so a
defect the compiler now refuses to build took three healthy scenarios
down with it and the section reported nothing at all — the same
silence, one level up, that this harness exists to eliminate.

The tests here pin the two things that fixes: the scenarios survive a
mutant that cannot run, and a catalogue with no plantable member left
takes the section red even though every mutation in it is individually
as-expected.
"""
from __future__ import annotations

from pathlib import Path

from harness import cli
from harness.selftest import bundle as bundle_mod


def _scenario(sid: str, **kw):
  base = dict(
    id=sid, description="d", policy="p", asserts="isolation",
    drive_zone="lan", drive_packet=b"x", expect_drive_action="pass",
  )
  base.update(kw)
  return bundle_mod.Scenario(**base)


def _mutant(status: str):
  return bundle_mod.BundleMutantResult(
    mutation=bundle_mod.BUNDLE_MUTATIONS[0], status=status
  )


def _patch(monkeypatch, scenarios, mutants, *, raises=None):
  """Route the section's library calls at scripted outcomes."""
  monkeypatch.setattr(
    bundle_mod, "run_scenarios", lambda *a, **k: scenarios
  )
  monkeypatch.setattr(
    bundle_mod, "baseline_bundle_digests", lambda *a, **k: {}
  )
  monkeypatch.setattr(
    bundle_mod, "BUNDLE_MUTATIONS",
    tuple(m.mutation for m in mutants),
  )
  queue = list(mutants)

  def run_mutation(*a, **k):
    if raises:
      raise raises
    return queue.pop(0)

  monkeypatch.setattr(bundle_mod, "run_mutation", run_mutation)
  monkeypatch.setattr(
    cli, "make_shim", lambda *a, **k: Path("/nonexistent/fwl"),
    raising=False,
  )
  monkeypatch.setattr(
    "harness.selftest.engine.make_shim",
    lambda *a, **k: Path("/nonexistent/fwl"),
  )


def test_section_is_green_with_a_live_control_and_an_unrepresentable(
  monkeypatch, tmp_path
) -> None:
  _patch(
    monkeypatch,
    [bundle_mod.BundleResult(
      scenario=_scenario("live"), status="isolated"
    )],
    [_mutant("detected"), _mutant("unrepresentable")],
  )
  assert cli._selftest_bundle_section(tmp_path, "python3") is True


def test_section_goes_red_when_nothing_can_be_planted_any_more(
  monkeypatch, tmp_path
) -> None:
  """Every mutation is individually as-expected and the run still
  fails: with no plantable defect the scenarios would print this same
  green against a broken compiler."""
  _patch(
    monkeypatch,
    [bundle_mod.BundleResult(
      scenario=_scenario("live"), status="isolated"
    )],
    [_mutant("unrepresentable")],
  )
  assert cli._selftest_bundle_section(tmp_path, "python3") is False


def test_an_unrunnable_mutant_does_not_take_the_scenarios_down(
  monkeypatch, tmp_path, capsys
) -> None:
  """The defect this section was fixed for. The scenarios ran; they
  must be reported even when a mutant blows up afterwards."""
  _patch(
    monkeypatch,
    [bundle_mod.BundleResult(
      scenario=_scenario("live"), status="isolated"
    )],
    [_mutant("detected")],
    raises=bundle_mod.BundleUnavailable("libbpf vanished"),
  )
  ok = cli._selftest_bundle_section(tmp_path, "python3")
  out = capsys.readouterr().out
  assert ok is False
  assert "live" in out, "the scenario section was not rendered"
  assert "bundle scenarios 1/1" in out


def test_section_goes_red_when_a_planted_defect_survives(
  monkeypatch, tmp_path
) -> None:
  _patch(
    monkeypatch,
    [bundle_mod.BundleResult(
      scenario=_scenario("live"), status="isolated"
    )],
    [_mutant("undetected")],
  )
  assert cli._selftest_bundle_section(tmp_path, "python3") is False


def test_section_goes_red_on_a_stale_declaration(
  monkeypatch, tmp_path, capsys
) -> None:
  """A declared-open scenario that starts passing excuses the next
  real failure of that property."""
  _patch(
    monkeypatch,
    [bundle_mod.BundleResult(
      scenario=_scenario("declared", open_finding="f"), status="isolated"
    )],
    [_mutant("detected")],
  )
  ok = cli._selftest_bundle_section(tmp_path, "python3")
  assert ok is False
  assert "declared open now" in capsys.readouterr().out
