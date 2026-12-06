"""`hone index`, `hone kb search` and the flags Solr left behind."""
from __future__ import annotations

import sys

import pytest
from click.testing import CliRunner

from harness.cli import main

from .kb_fakes import sample_kb


@pytest.fixture
def kb(tmp_path):
  return sample_kb(tmp_path / "kb")


def _run(*args):
  return CliRunner().invoke(main, [str(a) for a in args])


def test_no_command_mentions_solr_any_more():
  for command in ("hunt", "index"):
    out = _run(command, "--help").output.lower()
    assert "solr" not in out, command


def test_hunt_rejects_the_removed_flag(kb):
  """Nothing in this repository passes it; a silent accept would hide
  a script that still thinks it is talking to Solr."""
  result = _run("hunt", "--kb", kb, "--solr-url", "http://x")
  assert result.exit_code == 2
  assert "No such option" in result.output


def test_index_builds_then_reports_no_change(kb, tmp_path):
  pytest.importorskip("muninn_db")
  where = tmp_path / "idx"
  first = _run("index", "--kb", kb, "--index-dir", where, "--no-embeddings")
  assert first.exit_code == 0, first.output
  assert "indexed: 5 documents  added=5" in first.output
  assert "muninn-bm25" in first.output and str(where) in first.output
  again = _run("index", "--kb", kb, "--index-dir", where, "--no-embeddings")
  assert "added=0  updated=0  removed=0" in again.output
  full = _run(
    "index", "--kb", kb, "--index-dir", where, "--no-embeddings", "--full",
  )
  assert "added=5" in full.output


def test_index_without_muninn_fails_and_says_what_to_install(
  kb, monkeypatch
):
  monkeypatch.setitem(sys.modules, "muninn_db", None)
  result = _run("index", "--kb", kb)
  assert result.exit_code == 1
  assert "was not built" in result.output
  assert "[semantic]" in result.output


@pytest.mark.parametrize("backend", ["bm25", "muninn"])
def test_kb_search_names_the_backend_that_answered(kb, tmp_path, backend):
  if backend == "muninn":
    pytest.importorskip("muninn_db")
  result = _run(
    "kb", "search", "vlan", "tagged", "--kb", kb, "--backend", backend,
    "--index-dir", tmp_path / "idx",
  )
  assert result.exit_code == 0, result.output
  assert "finding/vlan" in result.output
  assert ("muninn-bm25" if backend == "muninn" else "bm25") in result.output


def test_kb_clusters_explains_itself_without_embeddings(kb, tmp_path):
  result = _run(
    "kb", "clusters", "--kb", kb, "--index-dir", tmp_path / "idx",
  )
  assert result.exit_code == 0, result.output
  assert "no measurement" in result.output
  assert "no embeddings" in result.output.replace("\n", " ")
