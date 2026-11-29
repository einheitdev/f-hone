"""The kb MCP server must actually build.

This file exists because it did not — twice over. On claude-code-sdk
0.0.25, `create_sdk_mcp_server` is written against the mcp 1.x
low-level API that mcp 2.0.0 removed, and pyproject pinned nothing, so
a fresh install resolved to mcp 2.x and `hone hunt` died with an
AttributeError before its first turn. Fixing the pin only got it as far
as the next failure: that SDK's in-process MCP server could not connect
to a current Claude Code CLI either. The entire kb/theory memory
feature was non-functional, with no test anywhere that would notice.

Every test here runs in-process in milliseconds. There is no excuse for
the capability that carries the agent's memory to be less covered than
the code that formats its output.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from harness.kb import server as kb_server
from harness.kb.theories import STATUSES


def _build(tmp_path: Path):
  for sub in ("findings", "misses", "patterns", "theories"):
    (tmp_path / sub).mkdir(parents=True, exist_ok=True)
  return kb_server.build_server(tmp_path)


def test_server_builds_against_the_installed_sdk(tmp_path):
  """The failure this catches is an install-time incompatibility, so
  the assertion is deliberately just "it constructs"."""
  assert _build(tmp_path) is not None


def test_tool_names_are_namespaced_the_way_claude_code_expects():
  """Unqualified names are silently never callable — the SDK docstring
  shows the wrong form and copying it yields a toolless agent."""
  names = kb_server.tool_names()
  assert names == [
    "mcp__kb__search", "mcp__kb__read", "mcp__kb__theories",
    "mcp__kb__record_theory", "mcp__kb__declare_red",
  ]
  for name in names:
    assert name.startswith(f"mcp__{kb_server.SERVER_NAME}__")


def test_record_theory_then_find_it_without_rebuilding(tmp_path):
  """A theory written mid-hunt must be findable in the same hunt.

  The index is a snapshot taken at hunt start; if writing did not also
  update it, the agent could not re-read its own hypothesis, which is
  the whole mechanism by which a hunt continues its own work.
  """
  from harness.kb.index import KnowledgeIndex
  from harness.kb.theories import TheoryDraft, write_theory

  for sub in ("findings", "misses", "patterns", "theories"):
    (tmp_path / sub).mkdir(parents=True, exist_ok=True)
  index = KnowledgeIndex.load(tmp_path)
  assert index.by_kind("theory") == []

  path, _ = write_theory(tmp_path, TheoryDraft(
    title="conntrack reverse tuple", hypothesis="h", surface="conntrack",
    status="open",
  ))
  from harness.kb.index import _parse
  parsed = _parse(path, "theory")
  assert parsed is not None
  index.docs = index.docs + [parsed]
  assert [d.doc_id for d in index.by_kind("theory", status="open")] == [
    parsed.doc_id
  ]


@pytest.mark.parametrize("status", STATUSES)
def test_every_declared_status_is_writable(tmp_path, status):
  """`refuted` is a result, not a deletion — if the writer rejected it
  the loop would quietly lose the outcome that saves the next hunt."""
  from harness.kb.theories import TheoryDraft, write_theory
  path, _ = write_theory(tmp_path, TheoryDraft(
    title=f"t {status}", hypothesis="h", status=status,
  ))
  assert f"status: {status}" in path.read_text(encoding="utf-8")


def test_write_theory_reports_create_then_update(tmp_path):
  """The caller must be able to tell a new theory from an overwrite."""
  from harness.kb.theories import TheoryDraft, write_theory
  draft = TheoryDraft(title="vlan tag drift", hypothesis="h")
  first_path, first_new = write_theory(tmp_path, draft)
  assert first_new is True
  second_path, second_new = write_theory(tmp_path, draft)
  assert second_path == first_path
  assert second_new is False, (
    "re-minting the same title overwrites the earlier theory; the "
    "caller has to be told so it can warn instead of losing the work"
  )


def test_record_theory_warns_when_it_clobbers(tmp_path):
  """A minted id that collides must say the old contents are gone.

  This is the silent-loss case: the agent believes it recorded two
  hypotheses, the kb holds one, and the response text for both calls
  used to be identical.
  """
  from harness.kb.server import apply_record_theory

  def call(**kw):
    return apply_record_theory(tmp_path, kw)["content"][0]["text"]

  args = {"title": "same title", "hypothesis": "first idea"}
  assert call(**args).startswith("Created")

  clobber = call(**{**args, "hypothesis": "a different idea"})
  assert "OVERWROTE" in clobber, clobber

  stem = list((tmp_path / "theories").glob("*.md"))[0].stem
  update = call(**{**args, "doc_id": f"theory/{stem}", "status": "refuted"})
  assert update.startswith("Updated"), update


def test_record_theory_rejects_a_bad_status(tmp_path):
  from harness.kb.server import apply_record_theory
  out = apply_record_theory(
    tmp_path, {"title": "t", "hypothesis": "h", "status": "maybe"}
  )["content"][0]["text"]
  assert "status must be one of" in out
  assert not (tmp_path / "theories").exists()


def test_record_theory_requires_title_and_hypothesis(tmp_path):
  from harness.kb.server import apply_record_theory
  out = apply_record_theory(tmp_path, {"title": "t"})["content"][0]["text"]
  assert "required" in out


def test_theory_title_comes_from_its_heading(tmp_path):
  """Theories carry no `title:` in frontmatter — the title is the body
  heading. Falling back to the filename made `hone kb theories` print
  the doc_id twice and no summary, so an agent deciding whether to
  continue a theory learned nothing without a read call apiece.
  """
  from harness.kb.index import KnowledgeIndex
  from harness.kb.theories import TheoryDraft, write_theory

  for sub in ("findings", "misses", "patterns", "theories"):
    (tmp_path / sub).mkdir(parents=True, exist_ok=True)
  write_theory(tmp_path, TheoryDraft(
    title="conntrack entry survives a drop", hypothesis="h",
  ))
  doc = KnowledgeIndex.load(tmp_path).by_kind("theory")[0]
  assert doc.title == "conntrack entry survives a drop"
  assert doc.title != doc.doc_id


def test_frontmatter_title_still_wins(tmp_path):
  (tmp_path / "findings").mkdir(parents=True)
  (tmp_path / "findings" / "f.md").write_text(
    "---\nid: finding/x\ntitle: from frontmatter\n---\n# from heading\n",
    encoding="utf-8",
  )
  from harness.kb.index import KnowledgeIndex
  doc = KnowledgeIndex.load(tmp_path).by_kind("finding")[0]
  assert doc.title == "from frontmatter"
