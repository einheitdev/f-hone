"""The relations must be sound before their results mean anything.

A metamorphic sweep reports a difference as a compiler bug by
construction, so an unsound relation launders its own defect into a
finding. Both failure modes below actually happened while building
this module:

- `commute_and` assumed `and` commutes. It does not, where an
  activation guard is involved — the analyzer requires the guard to be
  a textually earlier conjunct — so the rewrite turned valid programs
  into compile errors.
- `duplicate_rule` copied the first LINE of a multi-line rule rather
  than the rule, producing a broader rule and a genuine behaviour
  change that looked exactly like a compiler divergence.
"""
from __future__ import annotations

import pytest

from harness.strategies import metamorphic as mm

fwl_analyzer = pytest.importorskip("fwl.analyzer")
fwl_parser = pytest.importorskip("fwl.parser")
fwl_errors = pytest.importorskip("fwl.errors")


def _compiles(src: str) -> str | None:
  """None when `src` compiles, else the first line of the error."""
  try:
    fwl_analyzer.analyze(fwl_parser.parse(src))
    return None
  except fwl_errors.FwlException as exc:
    return exc.error.format().splitlines()[0]


@pytest.mark.parametrize(
  "name,src", mm._BASES, ids=[n for n, _ in mm._BASES]
)
def test_every_base_program_compiles(name, src):
  """A base that does not compile makes every pair from it useless."""
  assert _compiles(src) is None, f"{name}: {_compiles(src)}"


@pytest.mark.parametrize(
  "name,src", mm._BASES, ids=[n for n, _ in mm._BASES]
)
def test_base_rules_are_single_line(name, src):
  """Line-oriented rewrites operate on fragments otherwise."""
  continued = [ln for ln in src.splitlines() if ln.startswith(" ")]
  assert not continued, f"{name}: continuation line(s) {continued}"


@pytest.mark.parametrize(
  "relation", mm.RELATIONS, ids=[r.name for r in mm.RELATIONS]
)
def test_relation_applies_somewhere(relation):
  """A relation that never fires is dead weight pretending to be
  coverage."""
  applied = [
    name for name, src in mm._BASES
    if relation.transform(src) not in (None, src)
  ]
  assert applied, f"{relation.name} never applies to any base"


@pytest.mark.parametrize(
  "relation", mm.RELATIONS, ids=[r.name for r in mm.RELATIONS]
)
def test_transformed_programs_still_compile(relation):
  """A rewrite that breaks compilation is unsound OR an analyzer bug.

  Either way it must not sit silently in the sweep: the sweep would
  report it as `compile_failed` forever and nobody would look.
  """
  broken = []
  for name, src in mm._BASES:
    out = relation.transform(src)
    if out is None or out == src:
      continue
    err = _compiles(out)
    if err is not None:
      broken.append((name, err))
  assert not broken, f"{relation.name} produced non-compiling: {broken}"


def test_pairs_differ_from_their_base():
  """A pair whose two forms are identical proves nothing."""
  for pair in mm.generate():
    assert pair.base_src != pair.transformed_src, pair.name


def test_sweep_is_clean_on_the_interpreter():
  """The whole sweep, on the model. Any divergence here is either a
  real analyzer/interpreter bug or an unsound relation — both need a
  human, so this test is the tripwire."""
  res = mm.run_metamorphic(mm.generate())
  assert res.divergent == 0, res.divergences[:5]
  assert res.compile_failed == 0, res.divergences[:5]
  assert res.errors == 0, res.divergences[:5]
  assert res.interpreter_agree == res.total
