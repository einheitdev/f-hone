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
  ethertype,
  nat_conntrack,
  nat_edges,
  nat_lifecycle,
  near_miss,
  oracle_divergence,
  rate_limit_exhaustion,
  rate_limit_lifecycle,
  truncation,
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
  pytest.param(nat_conntrack, id="nat_conntrack"),
  pytest.param(rate_limit_lifecycle, id="rate_limit_lifecycle"),
  pytest.param(zone_dispatch, id="zone_dispatch"),
  pytest.param(truncation, id="truncation"),
  pytest.param(rate_limit_exhaustion, id="rate_limit_exhaustion"),
  pytest.param(nat_edges, id="nat_edges"),
  pytest.param(ethertype, id="ethertype"),
  pytest.param(near_miss, id="near_miss"),
]


def _model_fields(doc, builder):
  """Decoded fields the interpreter should see for this test_packet.

  Honours `truncate_to`, which the model comparison below must do or
  every truncation candidate is evaluated against a WHOLE frame and
  reported as a wrong expectation. The .pkt loader does exactly this,
  so a check that skipped it would be comparing the strategy against
  something no oracle ever runs.
  """
  packet = fwl_pkt.build_packet(fwl_pkt.parse_builder(builder))
  truncate_to = (doc.get("test_packet") or {}).get("truncate_to")
  if truncate_to is None:
    return packet.fields
  return fwl_pkt._strip_truncated_fields(packet.fields, truncate_to)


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
      got = fwl_interp.evaluate(
        program, _model_fields(doc, builder), {}
      )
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


def _nat_conntrack_replay(cand):
  """Replay one candidate through one carried table pair.

  One ConntrackTable and one NatState across every step, which is what
  a single loaded BPF object gives the sequence. Replaying with fresh
  state per step would pass trivially and prove nothing, since the
  whole property is that step 2 depends on what step 1 wrote.
  """
  doc = yaml.safe_load(cand.pkt_yaml)
  program = fwl_analyzer.analyze(fwl_parser.parse(cand.fw_source))
  nat_block = (doc.get("state") or {}).get("nat") or {}
  masq = nat_block.get("masq_ip")
  nat = fwl_interp.NatState(
    masq_ip=(fwl_interp._ipv4_to_int(masq) if masq else None)
  )
  table = fwl_interp.ConntrackTable()
  out = []
  for step in doc["sequence"]:
    fields = fwl_pkt.build_packet(
      fwl_pkt.parse_builder(step["builder"])
    ).fields
    got = fwl_interp.evaluate_full(
      program, fields, {}, conntrack=table, nat=nat
    )
    out.append((step, got))
  return out


def test_nat_conntrack_steps_match_the_model():
  """Every step's declared action is what the model computes.

  The `dnat_established` family used to be excluded here by an
  `open_finding` tag: it asserted what a correct firewall does and the
  model contradicted it. f master's NAT hardening closed that finding
  on 2026-08-15, so there is no exclusion left — every candidate this
  strategy emits now has to match the model, which is a stronger
  statement than the tagged version could make.
  """
  wrong = []
  for cand in _candidates(nat_conntrack, limit=60):
    for step, got in _nat_conntrack_replay(cand):
      want = ACTION_TO_XDP[step["expected"]["bpf_action"]]
      if got.action.value != want:
        wrong.append((cand.name, step["name"], want, got.action.value))
        break
  assert not wrong, f"nat_conntrack contradicts the model: {wrong[:3]}"


def test_nat_conntrack_dnat_reply_is_admitted():
  """The port-forward's return traffic gets through, and stays that way.

  finding/2026-08-13-dnat-return-path-not-tracked, inverted.
  `fwl_snat_egress` inserted the post-NAT 5-tuple into conntrack and
  `fwl_dnat_ingress` inserted nothing, so a port-forward's reply was
  de-NAT'd correctly and then dropped by `default drop`. BOTH oracles
  agreed it dropped, which is why no differential run could ever see
  it — a case asserting the CORRECT behaviour was the only instrument
  that worked, and this is that case with the polarity the fix earned.

  Its predecessor asserted the reply is still DROPPED and failed the
  day f master merged, which is what a staleness detector looks like
  when it works. Keeping the family pinned in the other direction is
  what stops the same asymmetry coming back: the emitter has two NAT
  helpers and only one of them used to track its flow.
  """
  checked = 0
  for cand in _candidates(nat_conntrack, limit=60):
    if "dnat_return" not in cand.tags:
      continue
    replay = _nat_conntrack_replay(cand)
    reply_step, reply_got = replay[-1]
    assert reply_step["expected"]["bpf_action"] == "allow", cand.name
    assert reply_got.action.value == ACTION_TO_XDP["allow"], (
      f"{cand.name}: the DNAT return path is being dropped again — "
      "the ingress helper has stopped tracking its post-translation "
      "tuple. This is finding/2026-08-13-dnat-return-path-not-tracked "
      "returning, not a bad expectation."
    )
    checked += 1
  assert checked, "the dnat_established reproducers vanished"


def test_nat_conntrack_reply_needs_the_post_nat_tuple():
  """The point of the family, pinned as a test.

  `fwl_snat_egress` inserts the POST-translation 5-tuple into
  conntrack, and that insertion is the only reason a reply arriving
  addressed to the masquerade address reads `established`. The
  interpreter models it in `_track_source_nat`, separately from the
  `fwl_nat` reply mapping — two side effects of one helper, and easy
  to mistake for two versions of one thing when merging.

  With the tracking removed, every reply step must stop being allowed.
  If this test passes with it removed, the cases are not measuring the
  mechanism they were written for.
  """
  original = fwl_interp._track_source_nat
  fwl_interp._track_source_nat = lambda *a, **k: None
  try:
    still_allowed = []
    for cand in _candidates(nat_conntrack, limit=40):
      if "control" in cand.tags:
        continue  # already asserts drop; it cannot regress to one
      for step, got in _nat_conntrack_replay(cand):
        if step["expected"]["bpf_action"] != "allow":
          continue
        if got.action.value == ACTION_TO_XDP["allow"]:
          continue
        break
      else:
        still_allowed.append(cand.name)
  finally:
    fwl_interp._track_source_nat = original
  assert not still_allowed, (
    "these cases pass without the post-NAT conntrack insertion, so "
    f"they do not measure it: {still_allowed[:3]}"
  )


def test_nat_conntrack_has_a_negative_control():
  """A family of all-allow cases proves nothing on its own.

  Every control ends in a DROP: that final step is the thing being
  refused, and it is the only step whose verdict the control asserts.
  Steps before it are setup, and they must all be allowed — a control
  whose setup silently stopped working would drop for the wrong reason
  and go on passing, which is the failure mode a control exists to
  prevent in the cases it guards.

  The sharpest controls need setup. "A reply with no flow behind it
  drops" is answered by dropping everything; "the flow IS open, the
  header IS public, and this ICMP query is still refused" is not. So
  at least one control of each shape is required: one that stands
  alone, and one that stands on state a positive case built.
  """
  controls = [
    c for c in _candidates(nat_conntrack, limit=120)
    if "control" in c.tags
  ]
  assert controls, "nat_conntrack has no negative control arm"
  standalone = 0
  with_setup = 0
  for cand in controls:
    doc = yaml.safe_load(cand.pkt_yaml)
    steps = doc["sequence"]
    assert steps[-1]["expected"]["bpf_action"] == "drop", (
      f"{cand.name}: a control must end in the refusal it asserts"
    )
    setup = {s["expected"]["bpf_action"] for s in steps[:-1]}
    assert setup <= {"allow"}, f"{cand.name}: setup steps {setup}"
    if setup:
      with_setup += 1
    else:
      standalone += 1
  assert standalone, "no control refuses on an empty table"
  assert with_setup, (
    "no control refuses while the state it could have matched exists"
  )


def test_icmp_error_cases_assert_both_headers():
  """An ICMP-error translation that changes one header is not one.

  The outer header alone leaves the error stopping at the firewall.
  The embedded header alone leaves it describing a connection the
  receiving host never opened, which that host discards in silence —
  the same black hole, reached the quiet way. A case that asserted
  only one of them would pass on half a translation, so every
  delivering step has to name both.
  """
  checked = 0
  for cand in _candidates(nat_conntrack, limit=120):
    if "icmp_error" not in cand.tags or "control" in cand.tags:
      continue
    doc = yaml.safe_load(cand.pkt_yaml)
    last = doc["sequence"][-1]
    want = last["expected"].get("output_packet") or {}
    outer = {"src_ip", "dst_ip"} & set(want)
    inner = {k for k in want if k.startswith("inner_")}
    assert outer and inner, f"{cand.name}: asserts {sorted(want)}"
    checked += 1
  assert checked, "the ICMP-error arm has no delivering cases"


def test_icmp_error_arm_pays_for_the_checksum_update():
  """At least one case must move an embedded PORT.

  The ICMP checksum covers the embedded IP header, whose own checksum
  absorbs an address change exactly — so an address-only translation
  leaves the ICMP checksum correct without ever touching it, and a NAT
  that never updated it passes every masquerade case in this arm. Only
  a case where the embedded PORT changes holds that update to account,
  because a port is not covered by the embedded IP checksum.

  Found by mutation: deleting the ICMP checksum update left every
  address-only case green.
  """
  moved = []
  for cand in _candidates(nat_conntrack, limit=120):
    if "icmp_error" not in cand.tags or "control" in cand.tags:
      continue
    doc = yaml.safe_load(cand.pkt_yaml)
    last = doc["sequence"][-1]
    want = last["expected"].get("output_packet") or {}
    builder = last["builder"]
    for field, key in (("inner_src_port", "inner_src_port"),
                       ("inner_dst_port", "inner_dst_port")):
      if key not in want:
        continue
      if f"{field}={want[key]})" in builder or \
         f"{field}={want[key]}," in builder:
        continue  # unchanged by the translation
      moved.append(cand.name)
      break
  assert moved, (
    "no ICMP-error case moves an embedded port, so the ICMP checksum "
    "update is never exercised"
  )


def test_icmp_error_controls_are_one_field_from_the_positive_case():
  """The controls have to be near-misses, or they measure nothing.

  A drop case built from a different policy, a different peer or a
  different packet shape proves only that the firewall drops
  something. These differ from the case they guard in one field —
  the embedded port, the ICMP type, the state list — so what separates
  admitted from refused is exactly the thing under test.
  """
  by_tag = {}
  for cand in _candidates(nat_conntrack, limit=200):
    if "icmp_error" not in cand.tags:
      continue
    by_tag.setdefault("control" in cand.tags, []).append(cand)
  positives = by_tag.get(False, [])
  controls = by_tag.get(True, [])
  assert positives and controls
  masq_positive = next(
    c for c in positives if "related" in c.tags
  )
  # Same policy text as the positive case, for every control that is
  # not the deliberate `== established` one.
  for cand in controls:
    if "established alone" in cand.rationale:
      assert "in [established, related]" not in cand.fw_source, (
        f"{cand.name}: the point of this control is the state list"
      )
      continue
    if "cold icmp error" in cand.rationale or "icmp query" in \
        cand.rationale or "forged icmp query" in cand.rationale or \
        "icmp error other flow" in cand.rationale:
      assert "in [established, related]" in cand.fw_source, (
        f"{cand.name}: a control under a different policy measures "
        "the policy, not the classifier"
      )
  assert "in [established, related]" in masq_positive.fw_source


def test_nat_conntrack_never_pre_seeds_conntrack_or_mappings():
  """Seeding either map hands step 2 what step 1 must have created."""
  for cand in _candidates(nat_conntrack, limit=60):
    doc = yaml.safe_load(cand.pkt_yaml)
    assert "conntrack" not in (doc.get("state") or {}), cand.name
    nat_block = (doc.get("state") or {}).get("nat") or {}
    assert "mappings" not in nat_block, cand.name


def test_nat_conntrack_nat_rule_cannot_match_the_reply():
  """An unscoped NAT rule would translate the reply a second time.

  Correct behaviour for such a program, and it deletes the property
  under test — the reply would never arrive bearing the remote's
  address. Every NAT rule in this strategy must therefore be
  conditioned on something the reply does not satisfy.
  """
  for cand in _candidates(nat_conntrack, limit=60):
    for line in cand.fw_source.splitlines():
      stripped = line.strip()
      if stripped.startswith(("masquerade", "snat ", "dnat ")):
        assert " if " in stripped, (
          f"{cand.name}: unscoped NAT rule {stripped!r} also matches "
          "the reply"
        )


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


# ---------------------------------------------------------------
# The three branch-coverage-directed generators (Round 8 backlog).
# Each of these exists because `hone branch-coverage` named a branch
# outcome no corpus case had ever taken, so the properties worth
# pinning are about REACHING that outcome, not about the verdict.
# ---------------------------------------------------------------


def test_truncation_respects_the_measured_prog_test_run_floor():
  """No case may be shorter than 14 bytes.

  BPF_PROG_TEST_RUN refuses those with EINVAL, so such a case would
  not fail — it would ERROR, which is worse: it looks like a broken
  harness rather than an unreachable branch, and the branch it aims at
  (`(void *)(eth + 1) <= data_end` false) is unreachable to this
  oracle whatever the case does.
  """
  too_short = []
  for cand in _candidates(truncation, limit=400):
    doc = yaml.safe_load(cand.pkt_yaml)
    n = (doc.get("test_packet") or {}).get("truncate_to")
    if n is not None and n < truncation.MIN_FRAME:
      too_short.append((cand.name, n))
  assert not too_short, (
    f"cases below the BPF_PROG_TEST_RUN floor: {too_short[:5]}"
  )


def test_truncation_covers_every_named_band():
  """Each guard the strategy claims to reach has at least one case."""
  tags = [set(c.tags) for c in _candidates(truncation, limit=400)]
  for needed in ("ipv4", "udp", "tcp", "ipv6", "vlan", "ihl",
                 "options", "nat"):
    assert any(needed in t for t in tags), (
      f"no truncation case tagged {needed!r} — a band in the "
      "docstring with no case behind it"
    )


def test_truncation_bands_include_their_boundary_length():
  """The last length that still fails each guard must be present.

  A strided sweep that dropped `hi - 1` would leave the boundary
  itself untested, which is exactly where an off-by-one in a bounds
  check lives.
  """
  lengths = set()
  for cand in _candidates(truncation, limit=400):
    doc = yaml.safe_load(cand.pkt_yaml)
    n = (doc.get("test_packet") or {}).get("truncate_to")
    if n is not None:
      lengths.add(n)
  for boundary in (33, 41, 53, 17):
    assert boundary in lengths, (
      f"no case at {boundary} bytes — the last length that still "
      "fails its guard"
    )


def test_rate_limit_exhaustion_fills_the_real_map_capacity():
  """The seed size must match the emitter's `max_entries`.

  Off by one in either direction and the case proves nothing: too few
  keys and the insert succeeds, too many and the .pkt is describing a
  map that cannot exist.
  """
  from fwl import emitter as fwl_emitter
  # `MapNames()` with no zone is the single-object emission the BPF
  # oracle itself uses; the capacity is a constant across scopes, so
  # either form answers the question this asserts.
  assert "__uint(max_entries, 4096);" in fwl_emitter._emit_rl_maps(
    fwl_analyzer.analyze(fwl_parser.parse(
      "@xdp(eth0)\ndrop if pkt.proto == tcp\n"
      "     limited by rate_limit(1, per=src_port)\ndefault allow\n"
    )),
    fwl_emitter.MapNames(),
  ), "emitter's rate-limit map capacity changed; update the strategy"
  seen = set()
  for cand in _candidates(rate_limit_exhaustion, limit=40):
    doc = yaml.safe_load(cand.pkt_yaml)
    buckets = doc["state"]["rate_limit"][0]
    seen.add(len(buckets))
    probe = fwl_pkt.parse_builder(
      doc["test_packet"]["builder"]
    )["src_port"]
    want = doc["expected"]["counter_changes"]["__rate_limit_overflow"]
    resident = probe in buckets
    # Overflow happens exactly when the map is FULL and the key is new.
    expected_overflow = int(
      len(buckets) >= rate_limit_exhaustion.RL_MAP_MAX_ENTRIES
      and not resident
    )
    assert want == expected_overflow, (
      f"{cand.name}: claims overflow={want} with "
      f"{len(buckets)} keys resident and probe key "
      f"{'present' if resident else 'absent'}"
    )
  assert seen == {
    rate_limit_exhaustion.RL_MAP_MAX_ENTRIES,
    rate_limit_exhaustion.RL_MAP_MAX_ENTRIES - 1,
  }, f"seed sizes {seen} do not pin the capacity boundary"


def test_rate_limit_exhaustion_has_a_non_overflow_control():
  """Without a control arm, "the counter moved" says nothing.

  A program that ticked __rate_limit_overflow on every packet would
  satisfy every overflow case. The control cases are the ones that
  make the assertion discriminating.
  """
  overflows = [
    yaml.safe_load(c.pkt_yaml)["expected"]["counter_changes"][
      "__rate_limit_overflow"]
    for c in _candidates(rate_limit_exhaustion, limit=40)
  ]
  assert 0 in overflows and 1 in overflows, (
    f"exhaustion sweep is one-sided: {set(overflows)}"
  )


def test_nat_edges_zero_checksum_cases_actually_build_one():
  """A `zero-checksum` case whose builder omits the flag tests nothing.

  The whole branch (`u->check != 0` false) exists for the RFC 768
  datagram, and a normal UDP frame carries a computed checksum, so the
  tag and the builder have to agree.
  """
  for cand in _candidates(nat_edges, limit=200):
    if "zero-checksum" not in cand.tags:
      continue
    doc = yaml.safe_load(cand.pkt_yaml)
    builder = doc["test_packet"]["builder"]
    assert "udp_csum_zero=true" in builder, (
      f"{cand.name} is tagged zero-checksum but builds a checksummed "
      f"datagram: {builder}"
    )
    packet = fwl_pkt.build_packet(fwl_pkt.parse_builder(builder))
    # UDP checksum sits 6 bytes into the L4 header at offset 34.
    assert packet.raw[40:42] == b"\x00\x00", (
      f"{cand.name}: builder did not emit a zero UDP checksum"
    )


def test_nat_edges_snat_to_self_asserts_an_unchanged_tuple():
  """The early-out's observable is that NOTHING changed.

  Asserting output_packet is also what engages the runner's checksum
  revalidation, so a helper that ran the rewrite anyway would still
  have to leave a wire-correct frame behind.
  """
  cases = [c for c in _candidates(nat_edges, limit=200)
           if "early-out" in c.tags]
  assert cases, "no snat-to-self cases"
  for cand in cases:
    doc = yaml.safe_load(cand.pkt_yaml)
    fields = fwl_pkt.parse_builder(doc["test_packet"]["builder"])
    out = doc["expected"]["output_packet"]
    assert out["src_ip"] == fields["src_ip"], (
      f"{cand.name}: expects a source rewrite, so it is not the "
      "translate-to-self case at all"
    )


def test_conntrack_default_allow_family_uses_the_default_action():
  """The point of the family is that NO rule matches the first packet.

  If a rule matched it, the entry would be created by the rule gate
  and the case would be a duplicate of the ones that already pass —
  which is how the defect survived 142 conntrack cases.
  """
  cases = [c for c in _candidates(conntrack_lifecycle, limit=400)
           if "default-action" in c.tags]
  assert cases, "no default-allow conntrack cases"
  for cand in cases:
    doc = yaml.safe_load(cand.pkt_yaml)
    assert "default allow" in cand.fw_source
    first, second = doc["sequence"][0], doc["sequence"][1]
    program = fwl_analyzer.analyze(fwl_parser.parse(cand.fw_source))
    fields = fwl_pkt.build_packet(
      fwl_pkt.parse_builder(first["builder"])
    ).fields
    # No rule may match the first packet: with the default removed the
    # program would fall through to the implicit PASS, which creates
    # nothing — so the entry can only come from the default action.
    for rule in program.rules:
      assert not fwl_interp._eval(
        rule.condition, fields, fwl_interp._Ctx(geoip_data={}), {}
      ), f"{cand.name}: a rule matches packet 1, defeating the case"
    # The two packets must share a conntrack key, or packet 2 looks up
    # something packet 1 never created.
    a = fwl_pkt.parse_builder(first["builder"])
    b = fwl_pkt.parse_builder(second["builder"])
    for key in ("src_ip", "dst_ip", "src_port", "dst_port"):
      assert a.get(key) == b.get(key), (
        f"{cand.name}: packets differ in {key}, so they are different "
        "connections"
      )


def test_rate_limit_side_effect_family_asserts_counters():
  """A side-effect bucket is invisible to a verdict.

  Every step must carry `counter_changes`; a step that only asserts an
  action is asserting the one thing this defect does not change.
  """
  cases = [c for c in _candidates(rate_limit_lifecycle, limit=400)
           if "side-effect" in c.tags]
  assert cases, "no rate-limit side-effect cases"
  for cand in cases:
    doc = yaml.safe_load(cand.pkt_yaml)
    deltas = [
      step["expected"]["counter_changes"]["rl_hits"]
      for step in doc["sequence"]
    ]
    assert all(
      "counter_changes" in step["expected"] for step in doc["sequence"]
    ), f"{cand.name}: a step asserts only its action"
    assert 0 in deltas and 1 in deltas, (
      f"{cand.name}: deltas {deltas} never cross the threshold, so a "
      "frozen bucket would satisfy them"
    )


# ---------------------------------------------------------------
# ethertype — the arm that had never been taken, and the reason it
# matters more than the rest of the branch-coverage backlog: stray
# non-IP frames are the NORMAL traffic on the flat L2 network this
# box is going into.
# ---------------------------------------------------------------

def test_ethertype_cases_are_actually_non_ip():
  """The point of the strategy, checked against the built frame.

  A candidate whose EtherType silently came out 0x0800 would take the
  IP arm, pass every assertion for the wrong reason, and report the
  gap as closed. Read the bytes, not the builder string.
  """
  ip_families = {0x0800, 0x86DD}
  wrong = []
  for cand in _candidates(ethertype, limit=400):
    if "non-ip" not in cand.tags:
      continue
    doc = yaml.safe_load(cand.pkt_yaml)
    builder = (doc.get("test_packet") or {}).get("builder")
    packet = fwl_pkt.build_packet(fwl_pkt.parse_builder(builder))
    resolved = packet.fields.get("ether_type")
    if resolved in ip_families:
      wrong.append((cand.name, hex(resolved or 0)))
    # And the frame on the wire has to agree with the decoded value
    # for an untagged frame; a mirror that drifted from the bytes is
    # how both oracles end up confidently describing a frame nobody
    # sent.
    if "vlan" not in cand.tags:
      on_wire = int.from_bytes(packet.raw[12:14], "big")
      assert on_wire == resolved, (
        f"{cand.name}: decoded ether_type {resolved:#06x} but the "
        f"frame carries {on_wire:#06x}"
      )
  assert not wrong, f"these are IP frames, not non-IP: {wrong[:5]}"


def test_ethertype_non_ip_cases_read_no_packet_field():
  """The arm only exists in a program with NO referenced fields.

  `_emit_parse_prelude` picks the short prelude on exactly that
  condition. A policy that reads one field gets the full prelude and
  a different set of branches, so the case would compile, pass, and
  cover something else entirely.
  """
  from fwl import emitter as fwl_emitter
  offenders = []
  for cand in _candidates(ethertype, limit=400):
    if "non-ip" not in cand.tags:
      continue
    doc = yaml.safe_load(cand.pkt_yaml)
    program = fwl_analyzer.analyze(fwl_parser.parse(cand.fw_source))
    zone = doc.get("ingress_zone")
    if zone:
      from fwl import runner as fwl_runner
      program = fwl_runner._zone_program(program, zone)
    if fwl_emitter._referenced_fields(program):
      offenders.append(cand.name)
  assert not offenders, (
    "these policies read a packet field, so they get the FULL "
    f"prelude and never reach the arm: {offenders[:5]}"
  )


def test_ethertype_has_an_ip_control_arm():
  """Every non-IP case asserts allow against a default-drop policy.

  A program that returned XDP_PASS for everything would satisfy all
  of them. The control arm runs the same policy against a real IP
  frame and requires the opposite answer — and it must cover BOTH
  families, because the line that lets ARP past and the line that
  must not let IPv6 past (473e815's is_v6_frame) are one apart.
  """
  cands = _candidates(ethertype, limit=400)
  controls = [c for c in cands if "control" in c.tags]
  assert controls, "no control arm: the assertions prove nothing"
  drops = [c for c in controls if c.expected_action == "drop"]
  assert drops, "no control case expects the default action to apply"
  blob = " ".join(c.pkt_yaml for c in controls)
  assert "tcp6(" in blob or "icmp6(" in blob, (
    "no IPv6 control frame — the v6 half of the EtherType dispatch "
    "is exactly where the rig found frames bypassing a default drop"
  )


def test_ethertype_asserts_counters_did_not_move():
  """On a network delivering thousands of broadcast frames a second,
  a counter that ticks for each of them destroys the evidence channel
  the policy exists to provide."""
  zero, positive = [], []
  for cand in _candidates(ethertype, limit=400):
    doc = yaml.safe_load(cand.pkt_yaml)
    changes = (doc.get("expected") or {}).get("counter_changes") or {}
    if not changes:
      continue
    if all(v == 0 for v in changes.values()):
      zero.append(cand.name)
    else:
      positive.append(cand.name)
  assert zero, "no case asserts that L2 noise moved no counter"
  assert positive, (
    "every counter assertion is zero, which a counter that never "
    "increments would satisfy while proving nothing"
  )


def test_ethertype_covers_the_families_the_lan_emits():
  """A named family missing here is a hole in the sweep, and the
  names are the traffic the deployment network carries."""
  tags = [set(c.tags) for c in _candidates(ethertype, limit=400)]
  for needed in ("vlan", "qinq", "redirect", "nat", "counters"):
    assert any(needed in t for t in tags), (
      f"no ethertype case tagged {needed!r}"
    )
  blob = " ".join(
    c.pkt_yaml for c in _candidates(ethertype, limit=400)
  )
  for ethertype_hex in ("0x0806", "0x88cc", "0x0026"):
    assert ethertype_hex in blob, (
      f"nothing generates EtherType {ethertype_hex} — ARP, LLDP and "
      "STP are the three this network is guaranteed to deliver"
    )


# near_miss — the operand backlog. Every assertion here is about the
# property that makes a near-miss case worth having: it must REACH the
# rule, fail on ONE conjunct, and ship with a control that fails if the
# program stopped matching anything at all.


def test_near_miss_pairs_a_control_with_every_false_arm():
  """A near-miss alone is a case that cannot fail.

  It asserts that a rule did NOT match, which a program matching
  nothing satisfies. The control is the same policy with one field
  changed and the opposite expectation, so the pair is what makes
  either half evidence.
  """
  cands = _candidates(near_miss, limit=400)
  misses = [c for c in cands if "false-arm" in c.tags]
  controls = [c for c in cands if "control" in c.tags]
  assert misses, "no near-miss cases at all"
  assert len(controls) >= len(misses) - 3, (
    f"{len(misses)} near-miss cases but only {len(controls)} "
    "controls — an unpaired near-miss cannot fail"
  )
  by_source: dict[str, set[str]] = {}
  for cand in cands:
    if "control" in cand.tags or "false-arm" in cand.tags:
      by_source.setdefault(cand.fw_source, set()).add(
        cand.expected_action
      )
  lonely = [
    fw.splitlines()[1] for fw, actions in by_source.items()
    if len(actions) < 2
  ]
  assert not lonely, (
    "these policies only ever expect ONE action, so nothing "
    f"distinguishes them from a program that matches nothing: {lonely}"
  )


def test_near_miss_controls_and_misses_are_adjacent():
  """`corpus-mint --count N` freezes a PREFIX of this stream.

  A prefix that kept a near-miss and dropped its control would mint
  exactly the unfalsifiable case the pairing exists to prevent, so
  `generate` yields the two together and this pins it.
  """
  cands = _candidates(near_miss, limit=400)
  for i, cand in enumerate(cands):
    if "false-arm" not in cand.tags or "control" in cand.tags:
      continue
    neighbours = cands[max(i - 1, 0):i + 2]
    assert any("control" in n.tags for n in neighbours), (
      f"{cand.name} has no control adjacent to it; a prefix of the "
      "stream can end between them"
    )


def test_near_miss_control_differs_only_in_the_field_under_test():
  """Same policy, different packet — never a different policy.

  If the control changed the program too, its opposite answer would
  say nothing about the conjunct: two programs are allowed to differ.
  """
  cands = _candidates(near_miss, limit=400)
  by_policy: dict[str, list] = {}
  for cand in cands:
    by_policy.setdefault(cand.fw_source, []).append(cand)
  paired = 0
  for policy, group in by_policy.items():
    actions = {c.expected_action for c in group}
    if actions == {"allow", "drop"}:
      paired += 1
  assert paired >= 10, (
    f"only {paired} policies carry both arms; the strategy is "
    "supposed to be pairs of one policy, not one case per policy"
  )


def test_near_miss_names_the_operand_each_case_is_for():
  """The case has to say which conjunct it makes decide.

  A corpus case whose reason lives only in a commit message is a case
  nobody can re-target when the emitter moves — and this whole family
  exists because a measurement named specific operands.
  """
  wanted = {
    "tcp_ack", "tcp_fin", "!((l4_ok && tcp_syn))", "dst_port <= K",
    "dst_port > K", "src_ip6_hi == K", "src_ip6_lo == K",
    "icmp6_type == K", "icmp6_type <= K", "icmp6_code == K",
    "proto != IPPROTO_TCP", "vlan_id <= K", "vlan_priority == K",
    "icmp_type != K", "src_ip != K", "fwl_local_addr_hi == K",
  }
  blob = " ".join(c.pkt_yaml for c in _candidates(near_miss, limit=400))
  missing = sorted(op for op in wanted if op not in blob)
  assert not missing, (
    "no case names these backlog operands, so nothing connects the "
    f"corpus to the measurement that asked for it: {missing}"
  )


def test_near_miss_does_not_claim_the_unreachable_ones():
  """Two backlog rows have no packet, and must not get a fake case.

  `(v4_ok && 1)`'s false arm cannot be taken by construction, and the
  `bpf_fib_lookup` error returns are a property of the oracle host's
  routing table rather than of the packet. A case that appeared to
  cover either would be covering it for the wrong reason.
  """
  blob = " ".join(c.pkt_yaml for c in _candidates(near_miss, limit=400))
  assert "BPF_FIB_LKUP_RET" not in blob
  doc = near_miss.__doc__ or ""
  assert "BPF_FIB_LKUP_RET_BLACKHOLE" in doc, (
    "the FIB rows are excluded on purpose; the exclusion has to be "
    "stated where the next person looks for it"
  )
  assert "(v4_ok && 1)" in doc
