"""Property tests over every discovery strategy's output.

These guard the generators themselves, which had no tests at all. The
absence cost real coverage: all seven `rate_limit` boundary cases
carried an expectation the interpreter contradicts (the comment
reasoned that an empty bucket means the limit IS exceeded — it is
the opposite), so the one stateful built-in in the language could
only ever produce `runner_error` and contributed nothing. A single
property — "what the strategy claims matches what the model
computes" — catches that class immediately.

The suite deliberately imports fwl. A strategy whose candidates do
not compile, or whose stated expectations are wrong, is not testing
the compiler; it is testing nothing.
"""
from __future__ import annotations

import itertools

import pytest
import yaml

from harness.strategies import (
  boundary_probing,
  checksum_verify,
  cross_family_nat,
  oracle_divergence,
)

fwl_analyzer = pytest.importorskip("fwl.analyzer")
fwl_parser = pytest.importorskip("fwl.parser")
fwl_interp = pytest.importorskip("fwl.interpreter")
fwl_pkt = pytest.importorskip("fwl.pkt")

ACTION_TO_XDP = {"allow": "XDP_PASS", "drop": "XDP_DROP"}
SAMPLE = 300


def _candidates(module, limit=SAMPLE):
  gen = module.generate
  import inspect
  kwargs = {}
  params = inspect.signature(gen).parameters
  if "count" in params:
    kwargs["count"] = limit
  if "seed" in params:
    kwargs["seed"] = 11
  return list(itertools.islice(gen(**kwargs), limit))


STRATEGIES = [
  pytest.param(boundary_probing, id="boundary_probing"),
  pytest.param(oracle_divergence, id="oracle_divergence"),
  pytest.param(checksum_verify, id="checksum_verify"),
  pytest.param(cross_family_nat, id="cross_family_nat"),
]


@pytest.mark.parametrize("module", STRATEGIES)
def test_candidate_names_are_unique(module):
  """Names become filenames in the runner's batch directory.

  A collision silently overwrites the earlier case and the runner
  still counts both, so coverage quietly shrinks with no diagnostic.
  """
  names = [c.name for c in _candidates(module)]
  dupes = {n for n in names if names.count(n) > 1}
  assert not dupes, f"duplicate candidate names would be lost: {dupes}"


@pytest.mark.parametrize("module", STRATEGIES)
def test_candidates_compile(module):
  """A candidate that does not compile tests nothing downstream."""
  broken = []
  for cand in _candidates(module):
    if cand.expected_action is None:
      continue  # deliberately-rejected programs
    try:
      fwl_analyzer.analyze(fwl_parser.parse(cand.fw_source))
    except Exception as exc:
      broken.append((cand.name, str(exc).splitlines()[0]))
  assert not broken, f"candidates fail to compile: {broken[:5]}"


@pytest.mark.parametrize("module", STRATEGIES)
def test_expected_action_matches_the_model(module):
  """The strategy's claim must match what the interpreter computes.

  Not a tautology: the strategy asserts an expectation by reasoning
  about the language, and the interpreter computes one by evaluating
  it. Disagreement means the strategy is wrong about its own case
  and can only ever produce noise.
  """
  mismatched = []
  for cand in _candidates(module):
    if cand.expected_action not in ACTION_TO_XDP:
      continue
    doc = yaml.safe_load(cand.pkt_yaml)
    packet = (doc or {}).get("test_packet") or {}
    builder = packet.get("builder")
    if not builder or doc.get("state") or doc.get("sequence"):
      continue  # stateful cases need a seeded table
    try:
      program = fwl_analyzer.analyze(fwl_parser.parse(cand.fw_source))
      fields = fwl_pkt.build_packet(
        fwl_pkt.parse_builder(builder)
      ).fields
      got = fwl_interp.evaluate(program, fields, {})
    except Exception:
      continue  # compile failures are covered by the test above
    want = ACTION_TO_XDP[cand.expected_action]
    if got.value != want:
      mismatched.append((cand.name, cand.expected_action, got.value))
  assert not mismatched, (
    "strategy expectations contradict the interpreter: "
    f"{mismatched[:5]}"
  )


@pytest.mark.parametrize("module", STRATEGIES)
def test_strategy_produces_distinct_programs(module):
  """Guard against a generator that only varies the packet.

  A strategy emitting one program with N packets explores far less
  than its candidate count suggests, and the count is what gets
  reported.
  """
  cands = _candidates(module)
  if len(cands) < 10:
    pytest.skip("strategy is intentionally small")
  programs = {c.fw_source for c in cands}
  assert len(programs) > 1, (
    f"{module.__name__} generated {len(cands)} candidates but only "
    "one distinct program"
  )
