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


# --- structured frontmatter, and documents added mid-hunt -------------

def test_frontmatter_is_kept_as_structure(tmp_path) -> None:
  """What a backend filters on, parsed once, tolerant of both shapes."""
  d = tmp_path / "findings"
  d.mkdir(parents=True)
  (d / "2026-05-01-x.md").write_text(
    "---\nid: finding/x\nseverity: high\nlayer: [emitter, runner]\n"
    "protocol: tcp\nbuiltins: [rate_limit, count]\n"
    "pattern_tags: [a, b]\ncreated: 2026-05-01\n"
    "source_file: corpus/x.pkt\n---\n# x\n\n## Summary\n\nFirst\nline.\n\n"
    "Second paragraph.\n\n## Fix\n\nNo.\n",
    encoding="utf-8",
  )
  doc = KnowledgeIndex.load(tmp_path).docs[0]
  assert doc.severity == "high"
  assert doc.layers == ("emitter", "runner")
  assert doc.protocols == ("tcp",)
  assert doc.builtins == ("rate_limit", "count")
  assert doc.pattern_tags == ("a", "b")
  assert doc.source_file == "corpus/x.pkt"
  assert doc.summary == "First line."
  # 2026-05-01T00:00:00Z
  assert doc.created == 1777593600
  assert len(doc.content_hash) == 64


@pytest.mark.parametrize("created,name,expected", [
  ("'2026-05-01'", "x.md", 1777593600),
  ("2026-05-01T10:00:00", "x.md", 1777629600),
  ("", "2026-05-01-dated-by-name.md", 1777593600),
  ("soon", "x.md", 0),
  ("2026-13-45", "x.md", 0),
])
def test_created_survives_what_agents_write(
  tmp_path, created, name, expected
) -> None:
  d = tmp_path / "findings"
  d.mkdir(parents=True)
  (d / name).write_text(
    f"---\nid: finding/x\ncreated: {created}\n---\nbody\n", encoding="utf-8"
  )
  assert KnowledgeIndex.load(tmp_path).docs[0].created == expected


def test_the_content_hash_follows_the_file(kb) -> None:
  before = {d.doc_id: d.content_hash for d in KnowledgeIndex.load(kb).docs}
  path = kb / "findings" / "b.md"
  path.write_text(path.read_text() + "\nMore.\n", encoding="utf-8")
  after = {d.doc_id: d.content_hash for d in KnowledgeIndex.load(kb).docs}
  assert after["finding/a"] == before["finding/a"]
  assert after["finding/b"] != before["finding/b"]


def test_an_added_document_is_found_by_a_word_only_it_contains(kb) -> None:
  """Frequencies taken once at load scored such a word as absent
  everywhere, so a theory recorded mid-hunt could not be found by the
  very term that made it distinctive."""
  index = KnowledgeIndex.load(kb)
  assert index.search("qinq") == []
  path, _ = write_theory(
    kb, TheoryDraft(title="QinQ double tag", hypothesis="Outer tag lost."),
    today=date(2026, 8, 11),
  )
  index.add(_parse(path, "theory"))
  assert [h.doc.kind for h in index.search("qinq")] == ["theory"]
  # Replacing, not appending: one document per file.
  index.add(_parse(path, "theory"))
  assert len(index.by_kind("theory")) == 1


def test_search_takes_several_kinds_and_excluded_statuses(kb) -> None:
  index = KnowledgeIndex.load(kb)
  query = "drop packet frames"
  assert {h.doc.kind for h in index.search(query, kinds=("miss",))} == {
    "miss"
  }
  assert "finding/a" not in [
    h.doc.doc_id for h in index.search(query, exclude_status=("fixed",))
  ]


def test_the_floor_keeps_no_vectors(kb) -> None:
  assert KnowledgeIndex.load(kb).vectors() == []
