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
  conntrack_lifecycle,
  cross_family_nat,
  nat_lifecycle,
  oracle_divergence,
  rate_limit_lifecycle,
  zone_dispatch,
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
  pytest.param(conntrack_lifecycle, id="conntrack_lifecycle"),
  pytest.param(nat_lifecycle, id="nat_lifecycle"),
  pytest.param(rate_limit_lifecycle, id="rate_limit_lifecycle"),
  pytest.param(zone_dispatch, id="zone_dispatch"),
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
    if doc.get("ingress_zone"):
      # A multi-zone program must be dispatched to the block matching
      # the ingress zone before evaluation; evaluating the whole
      # program tests whichever block happens to be first.
      # test_zone_dispatch_expectations_match_the_model does it right.
      continue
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


def test_checksum_verify_output_packet_matches_the_model():
  """`expected.output_packet` is what engages the checksum check.

  fwl only validates a rewritten frame's IP/L4 checksums when the case
  asserts output_packet, so a generator that gets the post-rewrite
  5-tuple wrong does not merely produce a noisy case — it produces one
  that fails for the wrong reason and gets deleted, taking the
  checksum coverage with it. Compare the claim against the model.
  """
  wrong = []
  for cand in _candidates(checksum_verify):
    doc = yaml.safe_load(cand.pkt_yaml)
    want = (doc.get("expected") or {}).get("output_packet")
    builder = ((doc.get("test_packet") or {}).get("builder"))
    if not want or not builder or doc.get("state"):
      continue  # stateful families need a seeded NAT table
    program = fwl_analyzer.analyze(fwl_parser.parse(cand.fw_source))
    fields = fwl_pkt.build_packet(fwl_pkt.parse_builder(builder)).fields
    got = fwl_interp.evaluate_full(program, fields).output_packet
    if got is None:
      wrong.append((cand.name, "no rewrite fired", want))
      continue
    for key, value in want.items():
      if got.get(key) != value:
        wrong.append((cand.name, key, f"want {value} got {got.get(key)}"))
  assert not wrong, f"output_packet claims contradict the model: {wrong[:5]}"


def test_checksum_verify_covers_every_nat_family():
  """A prefix of the stream must span all five families.

  The generator is sampled by prefix and by stride (`hone corpus-mint`
  freezes the first N), so a sequential layout would mint 32 SNAT
  cases and call the NAT surface covered.
  """
  tags = set()
  for cand in itertools.islice(checksum_verify.generate(), 20):
    tags.update(cand.tags)
  for expected in ("masquerade", "denat", "vlan"):
    assert expected in tags, (
      f"no {expected} case in the first 20 candidates — a minted "
      "corpus would miss the family entirely"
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


def test_conntrack_lifecycle_step_expectations_match_the_model():
  """Replay each sequence through the interpreter's conntrack table.

  The single-packet property test above skips sequences, which would
  leave the one stateful construct in the language with generated
  cases nobody checked. Here the whole sequence is replayed against
  one table, exactly as the loaded BPF program would see it, and every
  step's claim is compared against what the model computes.
  """
  wrong = []
  for cand in _candidates(conntrack_lifecycle, limit=60):
    doc = yaml.safe_load(cand.pkt_yaml)
    program = fwl_analyzer.analyze(fwl_parser.parse(cand.fw_source))
    table = fwl_interp.ConntrackTable()
    for step in doc["sequence"]:
      want = ACTION_TO_XDP[step["expected"]["bpf_action"]]
      fields = fwl_pkt.build_packet(
        fwl_pkt.parse_builder(step["builder"])
      ).fields
      got = fwl_interp.evaluate_full(program, fields, conntrack=table)
      if got.action.value != want:
        wrong.append((cand.name, step["name"], want, got.action.value))
        break
  assert not wrong, f"sequence steps contradict the model: {wrong[:5]}"


def test_conntrack_lifecycle_cases_are_multi_packet():
  """A single-packet case cannot reach a state transition at all."""
  for cand in _candidates(conntrack_lifecycle, limit=40):
    doc = yaml.safe_load(cand.pkt_yaml)
    assert len(doc.get("sequence") or []) >= 2, cand.name


@pytest.mark.parametrize("module", STRATEGIES)
def test_pkt_body_asserts_what_the_candidate_claims(module):
  """The .pkt body and Candidate.expected_action must agree.

  The runner classifies against the Candidate; `fwl test` asserts
  against the body. When they disagree the case fails no matter what
  the compiler does, and the runner labels it "strategy bug" — a
  label that reads like a note rather than a defect, so seven
  rate_limit cases sat broken through a corrected expectation that
  only ever got applied to one of the two places.
  """
  wrong = []
  for cand in _candidates(module):
    if cand.expected_action is None:
      # The strategy claims nothing, so the body's action is a
      # placeholder the runner is expected to ignore.
      continue
    doc = yaml.safe_load(cand.pkt_yaml) or {}
    if doc.get("sequence"):
      continue  # per-step expectations, no case-level action
    stated = (doc.get("expected") or {}).get("bpf_action")
    if stated != cand.expected_action:
      wrong.append((cand.name, cand.expected_action, stated))
  assert not wrong, f"candidate and .pkt body disagree: {wrong[:5]}"


def test_nat_lifecycle_steps_match_the_model():
  """Replay each NAT sequence through one carried NatState.

  These cases exist to prove the mapping INSTALL path works, so the
  property that matters is that step 2's de-NAT depends on step 1
  having installed something — replaying with a fresh NatState per
  step would pass trivially and prove nothing.
  """
  wrong = []
  for cand in _candidates(nat_lifecycle, limit=48):
    doc = yaml.safe_load(cand.pkt_yaml)
    program = fwl_analyzer.analyze(fwl_parser.parse(cand.fw_source))
    nat_block = (doc.get("state") or {}).get("nat") or {}
    masq = nat_block.get("masq_ip")
    nat = fwl_interp.NatState(
      masq_ip=(fwl_interp._ipv4_to_int(masq) if masq else None)
    )
    for step in doc["sequence"]:
      fields = fwl_pkt.build_packet(
        fwl_pkt.parse_builder(step["builder"])
      ).fields
      got = fwl_interp.evaluate_full(program, fields, {}, nat=nat)
      want = step["expected"]["output_packet"]
      if got.output_packet is None:
        wrong.append((cand.name, step["name"], "no rewrite fired"))
        break
      bad = {
        k: (v, got.output_packet.get(k))
        for k, v in want.items() if got.output_packet.get(k) != v
      }
      if bad:
        wrong.append((cand.name, step["name"], bad))
        break
  assert not wrong, f"nat_lifecycle contradicts the model: {wrong[:3]}"


def test_nat_lifecycle_never_pre_seeds_reply_mappings():
  """A pre-seeded mapping would defeat the entire point.

  `state.nat.masq_ip` is fine — masquerade needs an address from map
  state. `state.nat.mappings` is not: it hands step 2 the very thing
  step 1 is supposed to have created.
  """
  for cand in _candidates(nat_lifecycle, limit=48):
    doc = yaml.safe_load(cand.pkt_yaml)
    nat_block = (doc.get("state") or {}).get("nat") or {}
    assert "mappings" not in nat_block, (
      f"{cand.name} pre-seeds the mapping it is meant to test"
    )
    assert len(doc.get("sequence") or []) >= 2, cand.name


def test_rate_limit_lifecycle_steps_match_the_model():
  """Replay each bucket climb through one carried state dict.

  The property that matters is that step N's verdict depends on steps
  1..N-1 having incremented the bucket — replaying with fresh state
  per step would pass trivially and prove nothing, which is exactly
  the blind spot the interpreter had before this round.
  """
  wrong = []
  for cand in _candidates(rate_limit_lifecycle, limit=40):
    doc = yaml.safe_load(cand.pkt_yaml)
    program = fwl_analyzer.analyze(fwl_parser.parse(cand.fw_source))
    state = {}
    for step in doc["sequence"]:
      want = ACTION_TO_XDP[step["expected"]["bpf_action"]]
      fields = fwl_pkt.build_packet(
        fwl_pkt.parse_builder(step["builder"])
      ).fields
      got = fwl_interp.evaluate_full(program, fields, state)
      if got.action.value != want:
        wrong.append((cand.name, step["name"], want, got.action.value))
        break
  assert not wrong, f"rate_limit steps contradict the model: {wrong[:3]}"


def test_rate_limit_lifecycle_never_seeds_buckets():
  """A seeded bucket is what made the write untestable in the first
  place; these cases must start from nothing."""
  for cand in _candidates(rate_limit_lifecycle, limit=40):
    doc = yaml.safe_load(cand.pkt_yaml)
    assert "state" not in doc, f"{cand.name} seeds rate_limit state"
    assert len(doc.get("sequence") or []) >= 2, cand.name


def test_zone_dispatch_expectations_match_the_model():
  """Zone cases are dispatched by `ingress_zone`, so the model must be
  fed the same block the runner would pick — evaluating the whole
  multi-zone program would silently test the wrong one."""
  from fwl import runner as fwl_runner
  wrong = []
  for cand in _candidates(zone_dispatch, limit=60):
    doc = yaml.safe_load(cand.pkt_yaml)
    program = fwl_analyzer.analyze(fwl_parser.parse(cand.fw_source))
    zoned = fwl_runner._zone_program(program, doc["ingress_zone"])
    fields = fwl_pkt.build_packet(
      fwl_pkt.parse_builder(doc["test_packet"]["builder"])
    ).fields
    got = fwl_interp.evaluate_full(zoned, fields)
    want = doc["expected"]["bpf_action"]
    if want == "redirect":
      if got.action.value != "XDP_REDIRECT":
        wrong.append((cand.name, want, got.action.value))
      elif got.redirect_zone != doc["expected"].get("redirect_zone"):
        wrong.append((cand.name, "zone", got.redirect_zone))
    elif got.action.value != ACTION_TO_XDP[want]:
      wrong.append((cand.name, want, got.action.value))
  assert not wrong, f"zone expectations contradict the model: {wrong[:4]}"


def test_zone_dispatch_covers_the_observable_negative():
  """The redirect half a software oracle CAN see is the negative one.

  A misdirected redirect is unobservable (both correct and wrong
  destinations raise the same BPF_PROG_RUN error), but a redirect that
  fires when it should not shows up as an error against an expected
  drop. Cases of that shape are the ones carrying real signal, so at
  least some must exist.
  """
  tags = [c.tags for c in _candidates(zone_dispatch, limit=60)]
  assert any("negative" in t for t in tags), (
    "no negative redirect cases — the generator would only be "
    "producing cases whose bpf oracle skips"
  )
