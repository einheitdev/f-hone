"""Properties of the knowledge-base index and theory lifecycle.

The index is what the hunt agent searches mid-investigation, so a silent
regression here degrades every future hunt without failing anything —
exactly the class of fault this harness exists to catch.
"""
from __future__ import annotations

from datetime import date

import pytest

from harness.kb import KnowledgeIndex, TheoryDraft, write_theory
from harness.kb.index import Doc, _parse


def _write(root, kind_dir, name, frontmatter, body):
  d = root / kind_dir
  d.mkdir(parents=True, exist_ok=True)
  fm = "\n".join(f"{k}: {v}" for k, v in frontmatter.items())
  (d / name).write_text(f"---\n{fm}\n---\n{body}\n", encoding="utf-8")


@pytest.fixture
def kb(tmp_path):
  _write(
    tmp_path, "findings", "a.md",
    {"id": "finding/a", "status": "fixed", "pattern_tags": "[conntrack]"},
    "Conntrack state machine drops the reply packet.",
  )
  _write(
    tmp_path, "findings", "b.md",
    {"id": "finding/b", "status": "open"},
    "VLAN tagged frames bypass the port match entirely.",
  )
  _write(
    tmp_path, "misses", "c.md",
    {"id": "miss/c", "status": "closed"},
    "Expected a drop; the interpreter was right and the test was wrong.",
  )
  return tmp_path


def test_indexes_each_kind(kb) -> None:
  index = KnowledgeIndex.load(kb)
  kinds = {d.kind for d in index.docs}
  assert kinds == {"finding", "miss"}
  assert len(index.docs) == 3


def test_search_ranks_the_relevant_document_first(kb) -> None:
  index = KnowledgeIndex.load(kb)
  hits = index.search("vlan tagged frames")
  assert hits, "expected a match"
  assert hits[0].doc.doc_id == "finding/b"


def test_search_matches_frontmatter_tags(kb) -> None:
  """A tag-only mention must be findable — tags carry the taxonomy."""
  index = KnowledgeIndex.load(kb)
  hits = index.search("conntrack")
  assert [h.doc.doc_id for h in hits][:1] == ["finding/a"]


def test_filters_narrow_results(kb) -> None:
  index = KnowledgeIndex.load(kb)
  assert all(
    h.doc.kind == "miss" for h in index.search("drop", kind="miss")
  )
  assert all(
    h.doc.status == "open" for h in index.search("vlan", status="open")
  )


def test_empty_query_returns_nothing(kb) -> None:
  assert KnowledgeIndex.load(kb).search("   ") == []


def test_unmatched_query_returns_nothing(kb) -> None:
  assert KnowledgeIndex.load(kb).search("kubernetes helm chart") == []


def test_get_by_id_and_by_stem(kb) -> None:
  index = KnowledgeIndex.load(kb)
  assert index.get("finding/a") is not None
  assert index.get("a") is not None
  assert index.get("nope") is None


def test_document_without_frontmatter_is_still_indexed(tmp_path) -> None:
  """READMEs and scratch notes must not break the index mid-hunt."""
  d = tmp_path / "patterns"
  d.mkdir(parents=True)
  (d / "notes.md").write_text("plain text about masquerade", encoding="utf-8")
  index = KnowledgeIndex.load(tmp_path)
  assert [h.doc.doc_id for h in index.search("masquerade")] == ["notes"]


def test_malformed_frontmatter_does_not_raise(tmp_path) -> None:
  d = tmp_path / "findings"
  d.mkdir(parents=True)
  (d / "bad.md").write_text(
    "---\n: : not: valid: yaml:\n---\nbody about vlan\n", encoding="utf-8"
  )
  index = KnowledgeIndex.load(tmp_path)
  assert len(index.docs) == 1
  assert index.search("vlan")


def test_theory_round_trips_and_is_searchable(tmp_path) -> None:
  path, _ = write_theory(
    tmp_path,
    TheoryDraft(
      title="Split pipeline drops VLAN tag",
      hypothesis="Stage two loses the tag.",
      surface="pipeline",
    ),
    today=date(2026, 8, 11),
  )
  assert path.exists()
  doc = _parse(path, "theory")
  assert isinstance(doc, Doc)
  assert doc.status == "open"
  hits = KnowledgeIndex.load(tmp_path).search("vlan tag", kind="theory")
  assert hits and hits[0].doc.status == "open"


def test_theory_update_preserves_created_date(tmp_path) -> None:
  """`created` is how the next hunt sees how long a theory has been open."""
  first, _ = write_theory(
    tmp_path,
    TheoryDraft(title="T", hypothesis="H"),
    today=date(2026, 8, 1),
  )
  doc_id = f"theory/{first.stem}"
  second, _ = write_theory(
    tmp_path,
    TheoryDraft(title="T", hypothesis="H", status="refuted", outcome="No."),
    doc_id=doc_id, today=date(2026, 8, 11),
  )
  assert first == second
  text = second.read_text()
  assert "created: 2026-08-01" in text
  assert "updated: 2026-08-11" in text
  assert "status: refuted" in text


def test_theory_rejects_unknown_status(tmp_path) -> None:
  with pytest.raises(ValueError, match="status"):
    write_theory(
      tmp_path, TheoryDraft(title="T", hypothesis="H", status="maybe")
    )
