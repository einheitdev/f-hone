"""Tests for corpus coverage probing and the no_coverage verdict.

The behaviour under test is the distinction that took months to
notice: "the corpus watched and missed" versus "the corpus never
looked". Both used to print UNDETECTED.
"""
from __future__ import annotations

from pathlib import Path

from harness.selftest import coverage
from harness.selftest.engine import MutantResult, SelftestReport
from harness.selftest.mutations import CATALOGUE, Mutation

_NAT_CASE = """\
name: "snat rewrite"
source_fw: |
  @xdp(lan)
  snat to 198.51.100.9 if pkt.proto == tcp
  allow
test_packet:
  builder: tcp(src_ip="10.0.0.5", dst_ip="8.8.8.8", dst_port=80)
expected:
  compiles: true
  bpf_action: allow
  output_packet:
    src_ip: "198.51.100.9"
"""

_PLAIN_CASE = """\
name: "drop tcp"
source_fw: |
  @xdp(eth0)
  drop if pkt.proto == tcp
  default allow
test_packet:
  builder: tcp(src_ip="1.2.3.4", dst_ip="5.6.7.8", dst_port=22)
expected:
  compiles: true
  bpf_action: drop
"""

_CT_SEQUENCE_CASE = """\
name: "conntrack over a sequence"
source_fw: |
  @xdp(eth0)
  allow if conntrack(pkt).state == established
  default drop
sequence:
  - name: first
    builder: tcp(src_ip="1.2.3.4", dst_ip="5.6.7.8", dst_port=80, syn=true)
    expected:
      bpf_action: drop
  - name: second
    builder: tcp6(src_ip="::1", dst_ip="::2", dst_port=80)
    expected:
      bpf_action: drop
      counter_changes:
        hits: 1
"""


def _corpus(tmp_path: Path, **cases: str) -> Path:
  root = tmp_path / "corpus"
  root.mkdir(parents=True, exist_ok=True)
  for name, body in cases.items():
    (root / f"{name}.pkt").write_text(body, encoding="utf-8")
  return root


def test_scan_counts_output_packet_only_where_asserted(tmp_path):
  root = _corpus(tmp_path, nat=_NAT_CASE, plain=_PLAIN_CASE)
  cov = coverage.scan(root)
  assert cov.cases == 2
  assert cov.count("output_packet") == 1
  assert cov.count("nat") == 1


def test_scan_finds_features_in_sequence_steps(tmp_path):
  """A feature exercised only by a later step still counts."""
  root = _corpus(tmp_path, seq=_CT_SEQUENCE_CASE)
  cov = coverage.scan(root)
  assert cov.count("conntrack") == 1
  assert cov.count("multi_packet") == 1
  assert cov.count("ipv6") == 1, "builder in step 2 must be seen"
  assert cov.count("counter_changes") == 1


def _rl_case(modifier: str) -> str:
  """A one-packet rate_limit case whose modifier is `modifier`."""
  return (
    'name: "rl"\n'
    "source_fw: |\n"
    "  @xdp(eth0)\n"
    f"  drop if pkt.proto == tcp limited by {modifier}\n"
    "  default allow\n"
    "test_packet:\n"
    '  builder: tcp(src_ip="1.2.3.4", dst_ip="5.6.7.8", dst_port=22)\n'
    "expected:\n"
    "  bpf_action: allow\n"
  )


def test_per_cpu_rate_limit_is_its_own_feature(tmp_path):
  """Exact is the default; only an explicit opt-out counts as per_cpu."""
  root = _corpus(
    tmp_path,
    default=_rl_case("rate_limit(2, per=src_ip)"),
    exact=_rl_case("rate_limit(2, per=src_ip, precision=exact)"),
    per_cpu=_rl_case("rate_limit(2, per=src_ip, precision = per_cpu)"),
  )
  cov = coverage.scan(root)
  assert cov.count("rate_limit") == 3
  assert cov.count("rate_limit_per_cpu") == 1


def test_scan_merges_multiple_roots(tmp_path):
  a = _corpus(tmp_path / "a", nat=_NAT_CASE)
  b = _corpus(tmp_path / "b", plain=_PLAIN_CASE)
  cov = coverage.scan([a, b])
  assert cov.cases == 2
  assert cov.count("output_packet") == 1


def test_scan_reports_unparsed_rather_than_ignoring(tmp_path):
  """A corpus the scanner cannot read has unknown coverage, not zero."""
  root = _corpus(tmp_path, good=_PLAIN_CASE)
  (root / "broken.pkt").write_text("name: [unclosed\n", encoding="utf-8")
  cov = coverage.scan(root)
  assert cov.cases == 1
  assert len(cov.unparsed) == 1
  assert "broken.pkt" in cov.unparsed[0]


def test_missing_lists_features_with_no_cases(tmp_path):
  root = _corpus(tmp_path, plain=_PLAIN_CASE)
  missing = coverage.scan(root).missing()
  assert "output_packet" in missing
  assert "conntrack" in missing


def test_every_mutation_requirement_has_a_probe():
  """A `requires` with no probe would silently mean "no coverage"."""
  for mut in CATALOGUE:
    if mut.requires:
      assert mut.requires in coverage.FEATURES, (
        f"{mut.id} requires '{mut.requires}' which no probe measures"
      )


def _result(status: str, requires: str = "", covering: int = -1):
  mut = Mutation(
    id=f"m_{status}", description="d", target="emitter.py",
    find="a", replace="b", oracle="bpf", requires=requires,
  )
  return MutantResult(
    mutation=mut, status=status, covering_cases=covering
  )


def test_no_coverage_is_excluded_from_the_rate_but_not_forgiven():
  """It must not be counted as a miss, and must not be counted a pass.

  Folding an uncovered mutation into the denominator would make
  *adding* a mutation for an unfuzzed surface lower a number that
  describes assertions. Treating it as expected would let a corpus
  gap read as a clean bill of health. Neither.
  """
  report = SelftestReport(
    baseline_green=True, baseline_cases=10, bpf_ran=10, bpf_skipped=0,
    results=[
      _result("detected"),
      _result("no_coverage", requires="output_packet", covering=0),
    ],
  )
  assert report.detection_rate == 1.0
  assert len(report.measurable) == 1
  assert len(report.uncovered) == 1
  assert not report.sound


def test_not_applied_still_fails_the_run():
  report = SelftestReport(
    baseline_green=True, baseline_cases=10, bpf_ran=10, bpf_skipped=0,
    results=[_result("detected"), _result("not_applied")],
  )
  assert not report.sound


def test_all_detected_is_sound():
  report = SelftestReport(
    baseline_green=True, baseline_cases=10, bpf_ran=10, bpf_skipped=0,
    results=[_result("detected"), _result("detected")],
  )
  assert report.sound
  assert report.detection_rate == 1.0


def test_load_known_red_reads_names_and_ignores_comments(tmp_path):
  root = _corpus(tmp_path, plain=_PLAIN_CASE)
  (root / "KNOWN_RED").write_text(
    "# reproduces finding/2026-06-28-arp-early-out\n"
    "corpus/from_hunt/v01_shaped_vs_v6_packet.pkt\n"
    "\n"
    "  other.pkt   # trailing comment\n",
    encoding="utf-8",
  )
  from harness.selftest.engine import load_known_red
  assert load_known_red([root]) == {
    "v01_shaped_vs_v6_packet.pkt", "other.pkt"
  }


def test_load_known_red_is_empty_without_the_file(tmp_path):
  from harness.selftest.engine import load_known_red
  assert load_known_red([_corpus(tmp_path, plain=_PLAIN_CASE)]) == set()


def test_stale_known_red_entry_makes_the_run_unsound():
  """A cured bug whose entry stays behind excuses the next failure."""
  report = SelftestReport(
    baseline_green=True, baseline_cases=10, bpf_ran=10, bpf_skipped=0,
    results=[_result("detected")],
    stale_known_red=("v01_shaped_vs_v6_packet.pkt",),
  )
  assert not report.sound
