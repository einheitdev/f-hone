"""Tests for the oracle wrappers — parsing, error paths."""
from __future__ import annotations
from pathlib import Path

import pytest

from harness.oracles import bpf_runner, fwl_subprocess, interpreter


_SAMPLE_FWL_TEST_OUTPUT = """\
PASS  always_allow.pkt  (always-allow program returns XDP_PASS)
      spec         pass
      interpreter  pass
      bpf          skip  [skip: BPF_PROG_RUN unavailable; clang ok]
PASS  drop_tcp.pkt  (drop tcp packet)
      spec         pass
      interpreter  pass
      bpf          pass
FAIL  bad_case.pkt  (bad expected.bpf_action)
      spec         pass
      interpreter  fail  -- expected XDP_DROP, got XDP_PASS
      bpf          skip  [skip: skipped because compile failed]

3/3 cases passed
"""


def test_run_corpus_parses_pass_skip_fail():
  inv = fwl_subprocess.FwlInvocation(
    argv=("fwl", "test", "x"),
    exit_code=0,
    stdout=_SAMPLE_FWL_TEST_OUTPUT,
    stderr="",
  )
  verdict = bpf_runner._parse_run_output(inv)
  assert verdict.total == 3
  assert verdict.passed == 3  # parser reads totals from final summary
  assert len(verdict.cases) == 3
  by_file = {c.pkt_file: c for c in verdict.cases}
  always = by_file["always_allow.pkt"]
  assert always.passed
  assert always.oracles == {
    "spec": "pass", "interpreter": "pass", "bpf": "skip",
  }
  assert "BPF_PROG_RUN unavailable" in always.details["bpf"]
  drop = by_file["drop_tcp.pkt"]
  assert drop.oracles["bpf"] == "pass"
  assert "bpf" not in drop.details
  bad = by_file["bad_case.pkt"]
  assert not bad.passed
  assert bad.oracles["interpreter"] == "fail"
  assert "expected XDP_DROP" in bad.details["interpreter"]


def test_run_corpus_handles_empty_output():
  inv = fwl_subprocess.FwlInvocation(
    argv=("fwl", "test", "x"), exit_code=2, stdout="", stderr="boom",
  )
  verdict = bpf_runner._parse_run_output(inv)
  assert verdict.cases == []
  assert verdict.total == 0
  assert not verdict.all_passed


_SAMPLE_INTERP_OUTPUT = "XDP_PASS (default: allow)\n"


def test_interpret_parses_action_and_label(monkeypatch):
  def fake_run_fwl(*args, **kwargs):
    return fwl_subprocess.FwlInvocation(
      argv=tuple(args), exit_code=0,
      stdout=_SAMPLE_INTERP_OUTPUT, stderr="",
    )
  monkeypatch.setattr(interpreter, "run_fwl", fake_run_fwl)
  res = interpreter.interpret(
    "fwl", Path("a.fw"), Path("a.pkt"),
  )
  assert res.action == "XDP_PASS"
  assert res.rule_label == "default: allow"


def test_interpret_returns_none_action_on_compile_failure(monkeypatch):
  def fake_run_fwl(*args, **kwargs):
    return fwl_subprocess.FwlInvocation(
      argv=tuple(args), exit_code=1,
      stdout="", stderr="error: pkt.dst_port requires guard",
    )
  monkeypatch.setattr(interpreter, "run_fwl", fake_run_fwl)
  res = interpreter.interpret(
    "fwl", Path("a.fw"), Path("a.pkt"),
  )
  assert res.action is None
  assert "guard" in res.invocation.stderr


def test_resolve_fwl_bin_explicit_arg(tmp_path):
  fake = tmp_path / "fwl"
  fake.write_text("#!/bin/sh\necho ok")
  fake.chmod(0o755)
  assert fwl_subprocess.resolve_fwl_bin(str(fake)) == str(fake)


def test_resolve_fwl_bin_missing_path(tmp_path):
  with pytest.raises(fwl_subprocess.FwlNotFound):
    fwl_subprocess.resolve_fwl_bin(str(tmp_path / "nope"))


_SECOND_CORPUS_OUTPUT = """\
PASS  nat_snat.pkt  (snat rewrite keeps checksums valid)
      spec         pass
      interpreter  pass
      bpf          pass

1/1 cases passed
"""


def test_run_corpora_merges_roots(monkeypatch, tmp_path):
  """Two corpus roots must total, not replace each other.

  The compiler's corpus and the knowledge base's live in separate
  repos and cover disjoint surfaces; a selftest measuring only one
  reports the other's blind spots as its own.
  """
  outputs = [_SAMPLE_FWL_TEST_OUTPUT, _SECOND_CORPUS_OUTPUT]

  def fake_run_fwl(binary, *args, **kwargs):
    return fwl_subprocess.FwlInvocation(
      argv=(binary,) + args, exit_code=0,
      stdout=outputs.pop(0), stderr="",
    )
  monkeypatch.setattr(bpf_runner, "run_fwl", fake_run_fwl)
  a, b = tmp_path / "a", tmp_path / "b"
  verdict = bpf_runner.run_corpora("fwl", [a, b])
  assert verdict.total == 4
  assert verdict.passed == 4
  assert {c.pkt_file for c in verdict.cases} >= {
    "always_allow.pkt", "nat_snat.pkt"
  }


def test_run_corpora_rejects_an_empty_root_list():
  """An empty list would otherwise return a vacuously green verdict."""
  with pytest.raises(ValueError):
    bpf_runner.run_corpora("fwl", [])


# --- which `fwl` answers ---------------------------------------------

def test_the_fwl_beside_the_interpreter_wins_over_path(monkeypatch, tmp_path):
  """PATH is not a statement about which compiler belongs to this tree.

  On the workstation `shutil.which('fwl')` resolves to a build from
  April, and it does not fail — it ANSWERS. Same corpus, same command,
  unprivileged: 560/568 through the old binary and 567/568 through the
  venv's, the seven differences being DNAT reproducers fixed weeks ago
  and failing with a plausible message. A wrong answer that looks like
  a measurement is worse than a crash.
  """
  from harness.oracles import fwl_subprocess as fs

  venv_bin = tmp_path / "venv" / "bin"
  venv_bin.mkdir(parents=True)
  (venv_bin / "python3").write_text("")
  (venv_bin / "fwl").write_text("")
  stale = tmp_path / "stale" / "fwl"
  stale.parent.mkdir()
  stale.write_text("")
  monkeypatch.setattr(fs.sys, "executable", str(venv_bin / "python3"))
  monkeypatch.setattr(fs.shutil, "which", lambda name: str(stale))
  monkeypatch.delenv("HONE_FWL_BIN", raising=False)
  assert fs.resolve_fwl_bin() == str(venv_bin / "fwl")


def test_path_is_still_the_fallback(monkeypatch, tmp_path):
  """An `fwl` that is genuinely only on PATH is still found — the
  sibling rule is a preference, not a new requirement."""
  from harness.oracles import fwl_subprocess as fs

  lonely = tmp_path / "bin" / "python3"
  lonely.parent.mkdir(parents=True)
  lonely.write_text("")
  on_path = tmp_path / "elsewhere" / "fwl"
  on_path.parent.mkdir()
  on_path.write_text("")
  monkeypatch.setattr(fs.sys, "executable", str(lonely))
  monkeypatch.setattr(fs.shutil, "which", lambda name: str(on_path))
  monkeypatch.delenv("HONE_FWL_BIN", raising=False)
  assert fs.resolve_fwl_bin() == str(on_path)


def test_an_explicit_binary_still_outranks_everything(monkeypatch, tmp_path):
  from harness.oracles import fwl_subprocess as fs

  chosen = tmp_path / "chosen"
  chosen.write_text("")
  monkeypatch.setenv("HONE_FWL_BIN", "/nonexistent/fwl")
  assert fs.resolve_fwl_bin(str(chosen)) == str(chosen)
