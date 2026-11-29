"""How a fuzz result is classified decides whether it becomes a finding.

The bug this file pins down: a case where the interpreter passed and
the BPF oracle failed — the most common shape a real divergence takes,
because .pkt expectations are written against the interpreter's model —
was filed as RUNNER_ERROR with the text "only one oracle ran". Both had
run. The consequence was not cosmetic: RUNNER_ERROR writes no finding,
so a soak could hit a genuine compiler bug hundreds of times and record
nothing.
"""
from __future__ import annotations

from harness.oracles.bpf_runner import CaseVerdict
from harness.oracles.fwl_subprocess import FwlInvocation
from harness.strategies.common import Candidate, Verdict
from harness.strategies.runner import _classify

_INV = FwlInvocation(argv=("fwl",), exit_code=1, stdout="", stderr="")


def _cand(expected="allow"):
  return Candidate(
    name="c", fw_source="@xdp(eth0)\nallow\n", pkt_yaml="",
    expected_action=expected,
  )


def _case(passed, oracles, details=None):
  return CaseVerdict(
    pkt_file="c.pkt", friendly_name="c", passed=passed,
    oracles=oracles, details=details or {},
  )


def test_bpf_fails_while_interpreter_passes_is_a_divergence():
  probe = _classify(
    _cand(None),
    _case(False,
          {"interpreter": "pass", "bpf": "fail"},
          {"bpf": "step 1 (reply): expected XDP_PASS, got XDP_DROP"}),
    _INV,
  )
  assert probe.verdict == Verdict.ORACLE_DIVERGENCE
  assert probe.bpf_action == "XDP_DROP"
  assert probe.interpreter_action == "XDP_PASS", (
    "the passing oracle computed what the failing one was measured "
    "against; that is what to attribute to it"
  )


def test_interpreter_fails_while_bpf_passes_is_a_divergence():
  probe = _classify(
    _cand(None),
    _case(False,
          {"interpreter": "fail", "bpf": "pass"},
          {"interpreter": "expected XDP_DROP, got XDP_PASS"}),
    _INV,
  )
  assert probe.verdict == Verdict.ORACLE_DIVERGENCE
  assert probe.interpreter_action == "XDP_PASS"
  assert probe.bpf_action == "XDP_DROP"


def test_a_checksum_rejection_with_no_action_is_still_a_divergence():
  """The bpf oracle can reject a frame without computing an action —
  an invalid checksum after a NAT rewrite. The model said fine, the
  runtime said corrupt; that is a disagreement worth a finding."""
  probe = _classify(
    _cand(),
    _case(False,
          {"interpreter": "pass", "bpf": "fail"},
          {"bpf": "IP header checksum invalid after rewrite"}),
    _INV,
  )
  assert probe.verdict == Verdict.ORACLE_DIVERGENCE
  assert "checksum" in probe.detail


def test_a_skipped_oracle_is_still_not_a_divergence():
  """One oracle running alone concludes nothing, whichever way it went."""
  probe = _classify(
    _cand(),
    _case(False,
          {"interpreter": "fail", "bpf": "skip"},
          {"interpreter": "expected XDP_DROP, got XDP_PASS"}),
    _INV,
  )
  assert probe.verdict == Verdict.RUNNER_ERROR
  assert "only one oracle ran" in probe.detail


def test_both_oracles_agreeing_against_expected_is_a_strategy_bug():
  probe = _classify(
    _cand(),
    _case(False,
          {"interpreter": "fail", "bpf": "fail"},
          {"interpreter": "expected XDP_PASS, got XDP_DROP",
           "bpf": "expected XDP_PASS, got XDP_DROP"}),
    _INV,
  )
  assert probe.verdict == Verdict.RUNNER_ERROR
  assert "strategy bug" in probe.detail


def test_a_pass_with_bpf_skipped_is_not_agreement():
  probe = _classify(
    _cand(),
    _case(True, {"interpreter": "pass", "bpf": "skip"},
          {"bpf": "BPF_PROG_RUN unavailable"}),
    _INV,
  )
  assert probe.verdict == Verdict.ORACLE_UNAVAILABLE
  assert probe.bpf_action is None


def test_agreement_on_an_unclaimed_case_is_agreement_not_an_error():
  """oracle_divergence asks whether the oracles agree, not what the
  answer is. Its .pkt carries a placeholder action because `fwl test`
  requires one; both oracles rejecting the placeholder identically is
  the success case, and scoring it as an error buried half of every
  run in a bucket that reads like breakage."""
  probe = _classify(
    _cand(None),
    _case(False,
          {"interpreter": "fail", "bpf": "fail"},
          {"interpreter": "expected XDP_PASS, got XDP_DROP",
           "bpf": "expected XDP_PASS, got XDP_DROP"}),
    _INV,
  )
  assert probe.verdict == Verdict.AGREE
  assert probe.interpreter_action == probe.bpf_action == "XDP_DROP"
