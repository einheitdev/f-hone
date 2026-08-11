"""Structural checks over emitted C must catch real defects only.

Two earlier versions of this checker reported 287 violations on a
corpus that compiles and loads cleanly — every one a bug in the check,
not the compiler. A structural checker that cries wolf is worse than
none, because nobody reads the 56th violation. These tests pin the
cases that produced the false alarms.
"""
from __future__ import annotations

from harness.selftest import artifact

_SIMPLE = "@xdp(eth0)\ndrop if pkt.proto == tcp\ndefault allow\n"
_C = """
SEC("xdp")
int fwl_prog(struct xdp_md *ctx) {
  if (proto == 6) return XDP_DROP;
  return XDP_PASS;
}
"""


def test_a_clean_program_has_no_violations():
  assert artifact.check(_SIMPLE, _C).ok


def test_a_redirect_return_is_recognised():
  """`redirect` compiles to `return bpf_redirect_map(...)`, not to a
  bare XDP_ constant. Missing that produced 55 false violations."""
  policy = (
    "zone wan = [wan0]\nzone lan = [lan0]\n@xdp(lan)\n"
    "redirect to wan if pkt.proto == tcp\ndrop\n"
  )
  emitted = """
SEC("xdp")
int fwl_prog(struct xdp_md *ctx) {
  if (proto == 6) return bpf_redirect_map(&fwl_devmap_wan, 0, 0);
  return XDP_DROP;
}
"""
  assert artifact.check(policy, emitted).ok


def test_multi_zone_order_is_not_checked_and_says_so():
  """One object per @xdp block, so whole-file rules cannot be compared
  against one block's C. Skipped, and reported as skipped."""
  policy = (
    "zone a = [a0]\nzone b = [b0]\n"
    "@xdp(a)\ndrop\n@xdp(b)\nallow\n"
  )
  report = artifact.check(policy, _C)
  assert report.ok
  assert any("rule_order_preserved" in u for u in report.unchecked)


def test_a_vanished_rule_is_caught():
  """The defect this module exists for: a rule that never reaches the
  output is invisible to any behavioural test that does not send a
  packet matching exactly it."""
  emitted = 'SEC("xdp")\nint fwl_prog(struct xdp_md *ctx) { }\n'
  report = artifact.check(_SIMPLE, emitted)
  assert not report.ok
  assert any(v.invariant == "rules_reach_output" for v in report.violations)


def test_a_missing_entry_point_is_caught():
  report = artifact.check(_SIMPLE, "int other(void) { return XDP_PASS; }")
  assert any(v.invariant == "has_entry_point" for v in report.violations)


def test_out_of_order_rules_are_caught():
  """First-match-wins means order is semantics, not style."""
  policy = (
    "@xdp(eth0)\ndrop if pkt.proto == tcp\n"
    "allow if pkt.proto == udp\ndefault drop\n"
  )
  swapped = """
SEC("xdp")
int fwl_prog(struct xdp_md *ctx) {
  if (proto == 17) return XDP_PASS;
  if (proto == 6) return XDP_DROP;
  return XDP_DROP;
}
"""
  # XDP_PASS then XDP_DROP; the policy wants DROP then PASS.
  report = artifact.check(policy, swapped)
  assert any(
    v.invariant == "rule_order_preserved" for v in report.violations
  ), report.violations


def test_a_write_only_map_is_caught():
  """How the conntrack `.state` dead store would look from the
  artifact side, found directly rather than by reading the generator."""
  emitted = """
SEC("xdp")
int fwl_prog(struct xdp_md *ctx) {
  bpf_map_update_elem(&some_map, &k, &v, BPF_ANY);
  return XDP_PASS;
}
"""
  report = artifact.check(_SIMPLE, emitted)
  assert any(
    v.invariant == "map_writes_have_readers" for v in report.violations
  )
