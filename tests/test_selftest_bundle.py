"""Properties of the whole-bundle load check.

The check itself needs root and a bpffs, so these tests pin the parts
that decide what a run MEANS: the vacuity guards, the classification,
and the scenario set. Those are the parts that, if wrong, would let a
run print a pass while having observed nothing — the exact defect the
module exists to catch, one level up.
"""
from __future__ import annotations

import re
import struct

import pytest

from harness.selftest import bundle


class _FakeLib:
  """Stand-in for libbpf that returns scripted per-zone counters."""

  def __init__(self, counters: dict[int, dict[int, int]]) -> None:
    # obj handle -> {slot: value}
    self.counters = counters
    self.actions: list[str] = []

  def bpf_object__find_map_by_name(self, obj, name):
    if name == b"fwl_stages":
      return 0
    return obj

  def bpf_object__find_program_by_name(self, obj, name):
    return obj if name == b"fwl_prog" else 0

  def bpf_program__fd(self, prog):
    return prog

  def bpf_map__fd(self, bpf_map):
    return bpf_map

  def bpf_map__max_entries(self, bpf_map):
    return 4


def _patch_runtime(monkeypatch, lib, action_by_fd):
  """Route the module's kernel calls at the fake."""
  monkeypatch.setattr(
    bundle, "_read_counters",
    lambda _lib, obj, _slots, _zone="": lib.counters.get(obj, {}),
  )
  monkeypatch.setattr(
    bundle, "_entry_prog_fd", lambda _lib, obj: obj
  )
  monkeypatch.setattr(
    bundle, "_prog_test_run",
    lambda fd, _pkt: action_by_fd(fd),
  )


def _isolation_scenario(**kwargs) -> bundle.Scenario:
  base = dict(
    id="t", description="d", policy="p", asserts="isolation",
    drive_zone="lan", drive_packet=b"x", expect_drive_action="pass",
  )
  base.update(kwargs)
  return bundle.Scenario(**base)


def _result(scn, zones) -> bundle.BundleResult:
  res = bundle.BundleResult(scenario=scn, status="inconclusive")
  res.zones = [
    bundle.ZoneLoad(zone=z, loaded=True, counter_slots=4)
    for z in zones
  ]
  return res


# --- the vacuity guards ----------------------------------------------

def test_quiet_zone_zero_is_not_a_pass_when_nothing_was_counted(
  monkeypatch,
) -> None:
  """The whole point: 0 because nothing arrived is not isolation.

  Both zones read zero. Without the guard that reads as a clean pass,
  which is the green wall rebuilt at bundle scale.
  """
  scn = _isolation_scenario()
  lib = _FakeLib({1: {}, 2: {}})
  _patch_runtime(monkeypatch, lib, lambda fd: "pass")
  res = _result(scn, ["lan", "wan"])
  bundle._assert_isolation(lib, scn, {"lan": 1, "wan": 2}, res, "")
  assert res.status == "inconclusive"
  assert not res.passed
  assert "means 'no traffic'" in res.detail


def test_isolation_passes_only_when_the_drive_zone_counted(
  monkeypatch,
) -> None:
  scn = _isolation_scenario()
  lib = _FakeLib({1: {0: 3}, 2: {}})
  _patch_runtime(monkeypatch, lib, lambda fd: "pass")
  res = _result(scn, ["lan", "wan"])
  bundle._assert_isolation(lib, scn, {"lan": 1, "wan": 2}, res, "")
  assert res.status == "isolated"
  assert res.passed


def test_counters_moving_together_is_aliased_not_isolated(
  monkeypatch,
) -> None:
  """The silent half of the defect, which -EINVAL checks never see."""
  scn = _isolation_scenario()
  lib = _FakeLib({1: {0: 3}, 2: {0: 3}})
  _patch_runtime(monkeypatch, lib, lambda fd: "pass")
  res = _result(scn, ["lan", "wan"])
  bundle._assert_isolation(lib, scn, {"lan": 1, "wan": 2}, res, "")
  assert res.status == "aliased"
  assert not res.passed
  assert "wan=3" in res.detail


def test_wrong_drive_action_is_inconclusive_not_isolated(
  monkeypatch,
) -> None:
  """A packet that took another path tested nothing about isolation."""
  scn = _isolation_scenario()
  lib = _FakeLib({1: {}, 2: {}})
  _patch_runtime(monkeypatch, lib, lambda fd: "drop")
  res = _result(scn, ["lan", "wan"])
  bundle._assert_isolation(lib, scn, {"lan": 1, "wan": 2}, res, "")
  assert res.status == "inconclusive"


def test_a_zone_that_refused_to_load_is_load_failed(monkeypatch) -> None:
  scn = _isolation_scenario()
  lib = _FakeLib({})
  _patch_runtime(monkeypatch, lib, lambda fd: "pass")
  res = _result(scn, ["lan", "wan"])
  res.zones[1].loaded = False
  res.zones[1].errno = 22
  bundle._assert_isolation(lib, scn, {"lan": 1}, res, "")
  assert res.status == "load_failed"
  assert "wan (errno 22)" in res.detail


def test_sharing_probe_that_already_answers_is_inconclusive(
  monkeypatch,
) -> None:
  """A probe that passes before the drive proves nothing after it."""
  scn = bundle.Scenario(
    id="t", description="d", policy="p", asserts="sharing",
    drive_zone="lan", drive_packet=b"x", expect_drive_action="pass",
    probe_zone="wan", probe_packet=b"y", expect_probe_action="pass",
  )
  lib = _FakeLib({})
  _patch_runtime(monkeypatch, lib, lambda fd: "pass")
  res = _result(scn, ["lan", "wan"])
  bundle._assert_sharing(lib, scn, {"lan": 1, "wan": 2}, res, "")
  assert res.status == "inconclusive"
  assert "does not discriminate" in res.detail


def test_sharing_passes_only_when_the_answer_flips(monkeypatch) -> None:
  scn = bundle.Scenario(
    id="t", description="d", policy="p", asserts="sharing",
    drive_zone="lan", drive_packet=b"x", expect_drive_action="pass",
    probe_zone="wan", probe_packet=b"y", expect_probe_action="pass",
  )
  lib = _FakeLib({})
  seen = {"probe": 0}

  def action(fd):
    if fd == 2:
      seen["probe"] += 1
      return "drop" if seen["probe"] == 1 else "pass"
    return "pass"

  _patch_runtime(monkeypatch, lib, action)
  res = _result(scn, ["lan", "wan"])
  bundle._assert_sharing(lib, scn, {"lan": 1, "wan": 2}, res, "")
  assert res.status == "shared"
  assert res.pre_probe_action == "drop"
  assert res.post_probe_action == "pass"


def test_sharing_that_never_flips_is_not_shared(monkeypatch) -> None:
  scn = bundle.Scenario(
    id="t", description="d", policy="p", asserts="sharing",
    drive_zone="lan", drive_packet=b"x", expect_drive_action="pass",
    probe_zone="wan", probe_packet=b"y", expect_probe_action="pass",
  )
  lib = _FakeLib({})
  _patch_runtime(
    monkeypatch, lib, lambda fd: "drop" if fd == 2 else "pass"
  )
  res = _result(scn, ["lan", "wan"])
  bundle._assert_sharing(lib, scn, {"lan": 1, "wan": 2}, res, "")
  assert res.status == "not_shared"
  assert not res.passed


# --- declaration bookkeeping -----------------------------------------

def test_declared_open_failure_is_as_expected() -> None:
  scn = _isolation_scenario(open_finding="some-finding")
  res = bundle.BundleResult(scenario=scn, status="aliased")
  assert not res.passed
  assert res.as_expected
  assert not res.stale_declaration


def test_declared_open_scenario_that_passes_is_stale() -> None:
  scn = _isolation_scenario(open_finding="some-finding")
  res = bundle.BundleResult(scenario=scn, status="isolated")
  assert res.passed
  assert res.stale_declaration
  assert not res.as_expected


def test_inconclusive_is_never_as_expected() -> None:
  """An unproven assertion is not a result, declared or not."""
  for finding in ("", "some-finding"):
    scn = _isolation_scenario(open_finding=finding)
    res = bundle.BundleResult(scenario=scn, status="inconclusive")
    assert not res.as_expected


# --- the scenario set ------------------------------------------------

def test_scenario_ids_are_unique_and_resolvable() -> None:
  ids = [s.id for s in bundle.SCENARIOS]
  assert len(ids) == len(set(ids))
  for scn in bundle.SCENARIOS:
    assert bundle.by_id(scn.id) is scn
  assert bundle.by_id("nope") is None


def test_every_scenario_policy_declares_at_least_two_zones() -> None:
  """A single-zone policy cannot exhibit a bundle-wide collision."""
  for scn in bundle.SCENARIOS:
    blocks = re.findall(r"^@xdp\(", scn.policy, re.M)
    assert len(blocks) >= 2, scn.id


def test_isolation_scenarios_name_a_drive_zone_in_their_policy() -> None:
  for scn in bundle.SCENARIOS:
    assert f"@xdp({scn.drive_zone})" in scn.policy, scn.id
    if scn.asserts == "sharing":
      assert f"@xdp({scn.probe_zone})" in scn.policy, scn.id
      assert scn.probe_zone != scn.drive_zone, scn.id


def test_isolation_scenarios_count_in_every_zone() -> None:
  """Isolation is unobservable in a zone that has no counters.

  A zone without a `count` action emits no `fwl_counters` map at all,
  so a leak into it could never be seen and the scenario would report
  `isolated` for the wrong reason.
  """
  for scn in bundle.SCENARIOS:
    if scn.asserts != "isolation":
      continue
    for block in scn.policy.split("@xdp(")[1:]:
      assert "count " in block, f"{scn.id}: a zone has no counters"


def test_sharing_drive_zone_references_conntrack() -> None:
  """A zone that never mentions conntrack creates no entries.

  The emitter declares the map and emits the entry-creation snippet
  only for a zone whose body reads `conntrack(pkt)`. A drive zone
  without it allows the packet, writes nothing, and the probe then
  reports NOT SHARED against a bundle that had nothing to share —
  a scenario reporting its own defect as the compiler's. Cost one
  measured run on deb-02 to find; pinned here so it stays found.
  """
  for scn in bundle.SCENARIOS:
    if scn.asserts != "sharing":
      continue
    drive_block = scn.policy.split(f"@xdp({scn.drive_zone})")[1]
    drive_block = drive_block.split("@xdp(")[0]
    assert "conntrack(pkt)" in drive_block, scn.id


def test_the_equal_slot_scenario_really_has_equal_slot_counts() -> None:
  """The silent-aliasing case only arises when the counts match.

  If this policy drifted into unequal counts the scenario would
  quietly become a second copy of the load-failure case, and the
  behavioural half — the half that matters — would stop being tested.
  """
  scn = bundle.by_id("counters_private_equal_slots")
  counts = [
    len(re.findall(r"^count ", block, re.M))
    for block in scn.policy.split("@xdp(")[1:]
  ]
  assert len(counts) == 2
  assert counts[0] == counts[1], counts


def test_the_unequal_slot_scenario_really_has_unequal_counts() -> None:
  scn = bundle.by_id("counters_private_unequal_slots")
  counts = [
    len(re.findall(r"^count ", block, re.M))
    for block in scn.policy.split("@xdp(")[1:]
  ]
  assert len(counts) == 2
  assert counts[0] != counts[1], counts


# --- artifact handling -----------------------------------------------

def test_counter_table_parses_the_emitters_comment_block() -> None:
  src = (
    "struct {} fwl_counters SEC(\".maps\");\n"
    "// fwl_counter_table:\n"
    "//   0\tlan_web\n"
    "//   1\tlan_ssh\n"
    "\nint fwl_prog(void) { return 2; }\n"
  )
  assert bundle.counter_table(src) == {0: "lan_web", 1: "lan_ssh"}


def test_counter_table_is_empty_when_absent() -> None:
  assert bundle.counter_table("int fwl_prog(void);") == {}


def test_zone_private_rewrite_renames_only_private_maps() -> None:
  """The control arm must not touch genuinely shared maps.

  Renaming `conntrack` would make the control pass for the wrong
  reason — it would isolate the state that is SUPPOSED to be shared.
  """
  src = (
    "} fwl_counters SEC(\".maps\");\n"
    "} fwl_rl_map_0 SEC(\".maps\");\n"
    "} fwl_geoip_2 SEC(\".maps\");\n"
    "} fwl_log_sample SEC(\".maps\");\n"
    "} conntrack SEC(\".maps\");\n"
    "} fwl_nat SEC(\".maps\");\n"
    "} fwl_log_events SEC(\".maps\");\n"
  )
  out = bundle.zone_private_rewrite(src, "lan")
  assert "fwl_counters_lan" in out
  assert "fwl_rl_lan_0" in out
  assert "fwl_geoip_lan_2" in out
  assert "fwl_log_sample_lan" in out
  assert "} conntrack SEC" in out
  assert "} fwl_nat SEC" in out
  assert "} fwl_log_events SEC" in out


def test_zone_private_rewrite_is_idempotent_per_zone() -> None:
  once = bundle.zone_private_rewrite("&fwl_counters, ", "lan")
  assert "fwl_counters_lan" in once


# --- the bundle mutation catalogue -----------------------------------

def _fwl_package():
  """Locate the fwl package, or None when it isn't checked out."""
  import os
  from pathlib import Path
  env = os.environ.get("HONE_FWL_SRC")
  cands = [Path(env) / "fwl"] if env else []
  cands.append(Path(__file__).resolve().parents[2] / "f" / "fwl" / "fwl")
  for cand in cands:
    if (cand / "emitter.py").exists():
      return cand
  return None


def test_bundle_mutation_ids_are_unique_and_resolvable() -> None:
  ids = [m.id for m in bundle.BUNDLE_MUTATIONS]
  assert len(ids) == len(set(ids))
  for mut in bundle.BUNDLE_MUTATIONS:
    assert bundle.mutation_by_id(mut.id) is mut
  assert bundle.mutation_by_id("nope") is None


def test_bundle_mutations_are_not_in_the_corpus_catalogue() -> None:
  """Two instruments, two denominators; never one merged rate."""
  from harness.selftest.mutations import CATALOGUE
  corpus_ids = {m.id for m in CATALOGUE}
  for mut in bundle.BUNDLE_MUTATIONS:
    assert mut.id not in corpus_ids


@pytest.mark.parametrize(
  "mut", bundle.BUNDLE_MUTATIONS, ids=lambda m: m.id
)
def test_bundle_mutation_anchor_is_unique(mut) -> None:
  """A stale anchor plants nothing and would score whatever baseline
  scores — the exact confusion this harness exists to prevent."""
  pkg = _fwl_package()
  if pkg is None:
    pytest.skip("fwl package not checked out beside f-hone")
  body = (pkg / mut.target).read_text(encoding="utf-8")
  assert body.count(mut.find) == 1, mut.id
  assert mut.find != mut.replace


def test_classify_ignores_scenarios_declared_open() -> None:
  """A scenario that fails with and without the defect is no signal."""
  mut = bundle.BUNDLE_MUTATIONS[0]
  declared = _isolation_scenario(id="d", open_finding="f")
  res = bundle.classify_mutant(
    mut, [bundle.BundleResult(scenario=declared, status="aliased")]
  )
  assert res.status == "no_live_scenario"
  assert not res.as_expected


def test_classify_detects_a_live_scenario_going_red() -> None:
  mut = bundle.BUNDLE_MUTATIONS[0]
  live = _isolation_scenario(id="live")
  declared = _isolation_scenario(id="d", open_finding="f")
  res = bundle.classify_mutant(mut, [
    bundle.BundleResult(scenario=declared, status="aliased"),
    bundle.BundleResult(scenario=live, status="not_shared"),
  ])
  assert res.status == "detected"
  assert "live=not_shared" in res.detail


def test_classify_calls_a_surviving_mutation_undetected() -> None:
  mut = bundle.BUNDLE_MUTATIONS[0]
  live = _isolation_scenario(id="live")
  res = bundle.classify_mutant(
    mut, [bundle.BundleResult(scenario=live, status="isolated")]
  )
  assert res.status == "undetected"
  assert not res.as_expected


def test_classify_keeps_inconclusive_out_of_both_answers() -> None:
  mut = bundle.BUNDLE_MUTATIONS[0]
  live = _isolation_scenario(id="live")
  res = bundle.classify_mutant(
    mut, [bundle.BundleResult(scenario=live, status="inconclusive")]
  )
  assert res.status == "inconclusive"
  assert not res.as_expected


def test_classify_ignores_control_arms() -> None:
  """A control arm is a diagnostic; it must not carry the verdict."""
  mut = bundle.BUNDLE_MUTATIONS[0]
  live = _isolation_scenario(id="live")
  res = bundle.classify_mutant(mut, [
    bundle.BundleResult(scenario=live, status="isolated"),
    bundle.BundleResult(
      scenario=live, status="aliased", control=True
    ),
  ])
  assert res.status == "undetected"


# --- the third verdict: unrepresentable ------------------------------
# The defect became impossible to build. That is neither a catch nor a
# miss, and the tests below pin every way it could be mistaken for one.

def _rejected(scn, output="fwl.errors.FwlException: error: nope"):
  """A scenario arm the compiler refused to build."""
  return bundle.BundleResult(
    scenario=scn, status="build_rejected", build_output=output
  )


def test_a_refused_build_is_unrepresentable_not_undetected() -> None:
  mut = bundle.BUNDLE_MUTATIONS[0]
  live = _isolation_scenario(id="live")
  res = bundle.classify_mutant(mut, [_rejected(live)])
  assert res.status == "unrepresentable"
  assert res.as_expected
  assert "product improvement" in res.detail


def test_unrepresentable_is_not_folded_into_the_detection_rate() -> None:
  """Its own count and its own denominator, or the rate lies."""
  mut, other = bundle.BUNDLE_MUTATIONS[0], bundle.BUNDLE_MUTATIONS[0]
  tally = bundle.tally_mutants([
    bundle.BundleMutantResult(mutation=mut, status="unrepresentable"),
    bundle.BundleMutantResult(mutation=other, status="detected"),
  ])
  assert len(tally.detected) == 1
  assert len(tally.representable) == 1
  assert len(tally.unrepresentable) == 1
  assert "detection 1/1 representable" in tally.summary()
  assert "1 unrepresentable" in tally.summary()


def test_a_catalogue_of_only_unrepresentables_is_not_a_pass() -> None:
  """The scenarios would print the same green against a broken
  compiler, so the run has to go red even though every mutation is
  individually as-expected."""
  mut = bundle.BUNDLE_MUTATIONS[0]
  tally = bundle.tally_mutants([
    bundle.BundleMutantResult(mutation=mut, status="unrepresentable"),
  ])
  assert all(r.as_expected for r in tally.results)
  assert not tally.has_control
  assert not tally.sound


def test_one_unrepresentable_beside_a_live_control_is_sound() -> None:
  mut = bundle.BUNDLE_MUTATIONS[0]
  tally = bundle.tally_mutants([
    bundle.BundleMutantResult(mutation=mut, status="unrepresentable"),
    bundle.BundleMutantResult(mutation=mut, status="detected"),
  ])
  assert tally.has_control
  assert tally.sound


def test_a_miss_is_never_laundered_into_unrepresentable() -> None:
  """One bundle refused, another built a CHANGED artifact and passed.
  That is a gap in the scenarios and must read as one."""
  mut = bundle.BUNDLE_MUTATIONS[0]
  refused = _isolation_scenario(id="refused")
  watched = _isolation_scenario(id="watched")
  res = bundle.classify_mutant(
    mut,
    [
      _rejected(refused),
      bundle.BundleResult(
        scenario=watched, status="isolated", source_digest="changed"
      ),
    ],
    {"watched": "baseline"},
  )
  assert res.status == "undetected"
  assert not res.as_expected
  assert "could not be built" in res.detail


def test_an_inert_arm_does_not_make_a_refusal_look_like_a_miss() -> None:
  """The scenarios whose artifact the mutant did not change could not
  have observed it; only the refused one ever could."""
  mut = bundle.BUNDLE_MUTATIONS[0]
  refused = _isolation_scenario(id="refused")
  inert = _isolation_scenario(id="inert")
  res = bundle.classify_mutant(
    mut,
    [
      _rejected(refused),
      bundle.BundleResult(
        scenario=inert, status="isolated", source_digest="same"
      ),
    ],
    {"inert": "same"},
  )
  assert res.status == "unrepresentable"


def test_a_mutation_that_changes_nothing_anywhere_is_no_effect() -> None:
  mut = bundle.BUNDLE_MUTATIONS[0]
  inert = _isolation_scenario(id="inert")
  res = bundle.classify_mutant(
    mut,
    [bundle.BundleResult(
      scenario=inert, status="isolated", source_digest="same"
    )],
    {"inert": "same"},
  )
  assert res.status == "no_effect"
  assert not res.as_expected


def test_without_baseline_digests_nothing_is_called_inert() -> None:
  """A missing baseline must weaken the classification, never decide
  it: with no digest to compare against, a passing arm stays a miss."""
  mut = bundle.BUNDLE_MUTATIONS[0]
  live = _isolation_scenario(id="live")
  res = bundle.classify_mutant(mut, [
    bundle.BundleResult(
      scenario=live, status="isolated", source_digest="anything"
    )
  ])
  assert res.status == "undetected"


def test_a_broken_compiler_is_a_catalogue_bug_not_a_product_win() -> None:
  """A mutation that crashes the compiler must never read as the
  compiler having rejected the defect."""
  mut = bundle.BUNDLE_MUTATIONS[0]
  live = _isolation_scenario(id="live")
  res = bundle.classify_mutant(mut, [
    bundle.BundleResult(
      scenario=live, status="build_crashed",
      build_output="NameError: name 'kind' is not defined",
    )
  ])
  assert res.status == "mutant_broken"
  assert not res.as_expected


def test_is_compiler_refusal_separates_diagnostics_from_crashes(
) -> None:
  assert bundle.is_compiler_refusal(
    "Traceback...\nfwl.errors.FwlException: error: map 'x' is SHARED"
  )
  assert bundle.is_compiler_refusal("error: this file declares...")
  assert not bundle.is_compiler_refusal(
    "Traceback...\n  File 'e.py', line 3\nSyntaxError: invalid syntax"
  )
  assert not bundle.is_compiler_refusal("")


def test_a_refused_build_is_never_as_expected_even_when_declared(
) -> None:
  """A declaration predicts a FAILING assertion, not a missing one. A
  build error standing in for it would let the declaration outlive the
  scenario's ability to test anything."""
  declared = _isolation_scenario(id="d", open_finding="f")
  res = _rejected(declared)
  assert not res.passed
  assert not res.as_expected
  assert not res.stale_declaration


def test_build_refused_statuses_are_never_passes() -> None:
  for status in bundle.BUILD_REFUSED_STATUSES:
    assert status not in bundle.PASS_STATUSES


def test_sources_digest_is_order_independent_and_content_sensitive(
) -> None:
  a = bundle.sources_digest({"lan": "x", "wan": "y"})
  b = bundle.sources_digest({"wan": "y", "lan": "x"})
  c = bundle.sources_digest({"lan": "x", "wan": "z"})
  assert a == b
  assert a != c


def test_no_scenario_is_declared_open_any_more() -> None:
  """The two `counters_private_*` declarations came off when
  `_suffix_private_maps` landed and the scenarios started passing. A
  cured bug whose declaration stays behind excuses the next real
  failure of the same property; the guard is now the pin-name
  mutation, which has a live anchor precisely because the fix landed."""
  declared = [s.id for s in bundle.SCENARIOS if s.open_finding]
  assert declared == []


def test_the_catalogue_still_has_something_it_can_plant() -> None:
  """`_check_map_scopes` made the whole 'a SHARED map loses its pin'
  family unrepresentable. If the only remaining member ever goes the
  same way, this instrument stops measuring — and must say so before a
  weekend of green cycles is read as evidence."""
  assert len(bundle.BUNDLE_MUTATIONS) >= 2
  ids = {m.id for m in bundle.BUNDLE_MUTATIONS}
  assert "bundle_counters_pin_name_global" in ids


# --- the pin audit ---------------------------------------------------

def test_audit_flags_a_private_map_pinned_globally() -> None:
  pins = ["conntrack", "fwl_counters", "fwl_nat"]
  assert bundle.audit_pins(pins, ["lan", "wan"]) == ["fwl_counters"]


def test_audit_accepts_a_zone_suffixed_private_map() -> None:
  pins = ["conntrack", "fwl_counters_lan", "fwl_counters_wan"]
  assert bundle.audit_pins(pins, ["lan", "wan"]) == []


def test_audit_never_flags_genuinely_shared_state() -> None:
  """conntrack is SUPPOSED to be one map across the bundle."""
  pins = ["conntrack", "fwl_nat", "fwl_log_events"]
  assert bundle.audit_pins(pins, ["lan", "wan"]) == []


def test_audit_flags_a_bundle_wide_masquerade_address() -> None:
  """`fwl_nat_cfg` was in the shared list, and the shape agreed.

  Its declaration IS bundle-wide — one slot, one __u32, sized from a
  constant — so every zone declares it identically and no shape check
  has anything to object to. The CONTENTS are per zone: slot 0 holds
  the address of the zone THIS one redirects to, and `firstboot` gives
  every non-uplink zone its own `masquerade` + `redirect to <uplink>`.
  Under the bundle-global name it was one kernel map written once per
  masquerading zone, so the last zone loaded decided what every
  masquerading program in the bundle translated to — two inside zones
  behind two uplinks silently got one address.

  So a bare pin is flagged and a zone-qualified one is not, which is
  the same rule the counters have and for a reason the counters' rule
  did not cover.
  """
  assert bundle.audit_pins(["fwl_nat_cfg"], ["lan", "wan"]) == [
    "fwl_nat_cfg"
  ]
  assert bundle.audit_pins(
    ["fwl_nat_cfg_lan", "fwl_nat_cfg_wan"], ["lan", "wan"]) == []


def test_audit_covers_the_private_families_beyond_counters() -> None:
  """The finding asked for the other pinned maps to get the same
  question. A scenario set that only drives counters must not be able
  to report all-clear on a bundle whose rate-limit or geoip maps carry
  the identical collision."""
  pins = ["fwl_rl_map_0", "fwl_geoip_1", "fwl_log_sample"]
  assert bundle.audit_pins(pins, ["lan", "wan"]) == sorted(pins)


def test_audit_flags_a_pinned_devmap() -> None:
  """A devmap must not reach bpffs under ANY name.

  This check used to exempt them, on the reading that a devmap is named
  per DESTINATION zone and is therefore correctly shared. The contents
  are indeed bundle-wide; the map still cannot be shared through a pin.
  The kernel forces BPF_F_RDONLY_PROG in `dev_map_alloc` and libbpf's
  pin-reuse check compares that against the object's declared
  `map_flags` of 0, so the second zone object to declare a pinned
  `fwl_devmap_wan` fails to load with "parameter mismatch" — a gateway
  with two inside zones behind one uplink could not be loaded at all.
  The emitter stopped pinning them, so a devmap pin now means a stale
  pin from an older bundle or an emitter regression, and either is
  worth naming.
  """
  assert bundle.audit_pins(["fwl_devmap_wan"], ["lan", "wan"]) == [
    "fwl_devmap_wan"
  ]


# --- the packet builder ----------------------------------------------

def test_tcp_frame_is_a_well_formed_ipv4_tcp_frame() -> None:
  frame = bundle.tcp_frame(dst_port=80, syn=True)
  assert len(frame) == 54
  assert frame[12:14] == b"\x08\x00"
  assert frame[14] == 0x45
  assert frame[23] == 6  # IPPROTO_TCP
  assert struct.unpack("!H", frame[36:38])[0] == 80
  assert frame[47] & 0x02  # SYN


def test_tcp_frame_ip_checksum_is_valid() -> None:
  """A frame with a bad header checksum is a scenario that lies."""
  frame = bundle.tcp_frame()
  header = frame[14:34]
  assert bundle._ip_checksum(header) == 0


def test_tcp_frame_ack_only_has_no_syn() -> None:
  frame = bundle.tcp_frame(syn=False, ack=True)
  assert not frame[47] & 0x02
  assert frame[47] & 0x10


# --- the open-opts binding -------------------------------------------

def test_open_opts_places_pin_root_where_libbpf_expects_it() -> None:
  """`pin_root_path` is the field the whole module depends on.

  It must sit at offset 24 of `struct bpf_object_open_opts` (after
  sz, object_name, and a padded bool) and `sz` must cover it, or
  libbpf silently ignores the pin root and every object gets its own
  maps — which would make this check pass while testing nothing.
  """
  import ctypes
  assert bundle._OpenOpts.pin_root_path.offset == 24
  assert ctypes.sizeof(bundle._OpenOpts) >= 32


def test_pass_statuses_are_the_only_passing_ones() -> None:
  for status in ("aliased", "not_shared", "load_failed",
                 "inconclusive", "unavailable"):
    assert status not in bundle.PASS_STATUSES


def test_an_inert_arm_that_is_red_is_not_a_catch() -> None:
  """It would be red without the mutation too. Crediting it would be
  the same error as counting a KNOWN_RED case as a detection."""
  mut = bundle.BUNDLE_MUTATIONS[0]
  inert = _isolation_scenario(id="inert")
  res = bundle.classify_mutant(
    mut,
    [bundle.BundleResult(
      scenario=inert, status="aliased", source_digest="same"
    )],
    {"inert": "same"},
  )
  assert res.status == "no_effect"
  assert not res.as_expected
