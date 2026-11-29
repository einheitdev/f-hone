"""`hone regress` does not call a run green when an oracle skipped.

RELEASE_GAP_MAP.md III-A2: unprivileged, `hone regress` over f's corpus
printed 1291/1291 passed and exited 0 with the BPF oracle skipped on
every case -- the green-wall defect state-of-hone calls foundational,
reachable through the command named as the CI target.
"""

import io

from rich.console import Console

from harness.cli import regress_exit_code
from harness.oracles.bpf_runner import CaseVerdict, CorpusVerdict


def _case(name, passed, bpf):
  return CaseVerdict(
    pkt_file=f"{name}.pkt", friendly_name=name, passed=passed,
    oracles={"spec": "pass", "interp": "pass", "bpf": bpf}, details={})


def _verdict(cases):
  return CorpusVerdict(cases=cases, total=len(cases),
                       passed=sum(c.passed for c in cases),
                       invocation=None)


def _console():
  return Console(file=io.StringIO(), width=200)


def test_every_oracle_ran_is_green():
  v = _verdict([_case("a", True, "pass"), _case("b", True, "pass")])
  assert v.unverified == []
  assert regress_exit_code(v, False, _console()) == 0


def test_a_skipped_bpf_oracle_is_not_green():
  v = _verdict([_case("a", True, "skip"), _case("b", True, "pass")])
  assert [c.friendly_name for c in v.unverified] == ["a"]
  con = _console()
  assert regress_exit_code(v, False, con) == 2
  assert "unverified" in con.file.getvalue()
  assert "bpf" in con.file.getvalue()


def test_allow_skip_accepts_a_partial_run_but_still_says_so():
  v = _verdict([_case("a", True, "skip")])
  con = _console()
  assert regress_exit_code(v, True, con) == 0
  assert "unverified" in con.file.getvalue()


def test_a_failure_outranks_a_skip():
  v = _verdict([_case("a", False, "pass"), _case("b", True, "skip")])
  assert regress_exit_code(v, True, _console()) == 1
