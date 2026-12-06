"""The muninn-backed knowledge index, against the BM25 one as oracle.

Three things have to hold for this backend to be worth having, and
each is a way it could silently make every hunt worse:

  * it finds what the pure-Python index finds (the oracle tests);
  * it stays in step with the markdown without being told to;
  * it never takes a hunt down: locked, missing, damaged, it degrades
    to the in-memory index and says so once.

These run against the real engine in a temporary directory. They are
skipped where muninn is not installed, which is exactly the
configuration the fallback tests in test_kb_factory.py cover.
"""
from __future__ import annotations

import multiprocessing as mp
from pathlib import Path

import pytest

from harness.kb import muninn_index
from harness.kb.index import KnowledgeIndex, scan_docs
from harness.kb.muninn_index import MuninnIndex, collection_name

from .kb_fakes import FakeEmbedder, sample_kb, write_doc

muninn_db = pytest.importorskip("muninn_db")


@pytest.fixture(autouse=True)
def _short_waits(monkeypatch):
  """A locked index should fail a test in milliseconds, not seconds."""
  monkeypatch.setattr(muninn_index, "_READ_WAIT", 0.05)
  monkeypatch.setattr(muninn_index, "_WRITE_WAIT", 0.05)


@pytest.fixture
def kb(tmp_path):
  return sample_kb(tmp_path / "kb")


def _open(kb: Path, where: Path, embedder=None, log=None) -> MuninnIndex:
  index = MuninnIndex(scan_docs(kb), kb, where, embedder, log=log)
  index.sync()
  return index


def _ids(hits) -> list[str]:
  return [h.doc.doc_id for h in hits]


# --- the oracle ------------------------------------------------------

@pytest.mark.parametrize("query", [
  "vlan tagged frames",
  "rate_limit bucket",
  "geoip country",
  "conntrack reply packet",
  "token bucket arithmetic",
])
def test_the_top_hit_agrees_with_the_bm25_oracle(kb, tmp_path, query):
  """Same documents, same query: the two rankings must overlap.

  Not equality — muninn stems and splits `rate_limit`, the oracle
  does neither — but the oracle's best document has to be among
  muninn's top three and the other way round.
  """
  oracle = KnowledgeIndex.load(kb)
  index = _open(kb, tmp_path / "idx")
  assert index.backend == "muninn-bm25"
  want, got = _ids(oracle.search(query)), _ids(index.search(query))
  assert want and got
  assert want[0] in got[:3]
  assert got[0] in want[:3]


def test_filters_agree_with_the_oracle(kb, tmp_path):
  oracle = KnowledgeIndex.load(kb)
  index = _open(kb, tmp_path / "idx")
  for kwargs in (
    {"kind": "miss"}, {"status": "open"}, {"kinds": ("finding", "miss")},
    {"exclude_status": ("duplicate",)},
    {"kind": "finding", "status": "fixed"},
  ):
    query = "tcp frames bucket country packet"
    assert set(_ids(index.search(query, **kwargs))) == set(
      _ids(oracle.search(query, **kwargs))
    ), kwargs


def test_tag_only_mentions_are_findable(kb, tmp_path):
  """`parse-offset` appears in one document's frontmatter and nowhere
  in any body; the oracle finds it, so must this."""
  index = _open(kb, tmp_path / "idx")
  assert _ids(index.search("parse offset"))[:1] == ["finding/vlan"]


def test_empty_and_unmatched_queries_return_nothing(kb, tmp_path):
  index = _open(kb, tmp_path / "idx")
  assert index.search("   ") == []
  assert index.search("kubernetes helm chart") == []


def test_stemming_finds_what_the_oracle_cannot(kb, tmp_path):
  """The reason to have an analyzer at all."""
  query = "overflowing floods"
  assert KnowledgeIndex.load(kb).search(query) == []
  index = _open(kb, tmp_path / "idx")
  assert _ids(index.search(query))[0] == "finding/rl"


# --- hybrid search ---------------------------------------------------

def test_a_paraphrase_is_found_by_its_meaning(kb, tmp_path):
  """No word in common with the document, and still the first hit."""
  query = "tally wraparound"
  assert KnowledgeIndex.load(kb).search(query) == []
  index = _open(kb, tmp_path / "idx", FakeEmbedder())
  assert index.backend == "muninn-hybrid" and index.semantic
  assert _ids(index.search(query))[0] == "finding/rl"


def test_a_far_away_vector_is_not_a_result(kb, tmp_path):
  """A vector search always has k nearest neighbours. Without the
  similarity floor a query about nothing returns ten "results"."""
  index = _open(kb, tmp_path / "idx", FakeEmbedder())
  assert index.search("kubernetes helm chart") == []


def test_hybrid_still_honours_filters(kb, tmp_path):
  index = _open(kb, tmp_path / "idx", FakeEmbedder())
  assert _ids(index.search("tally wraparound", kind="pattern")) == [
    "pattern/bucket"
  ]


def test_a_failing_query_embedding_falls_back_to_keywords(kb, tmp_path):
  class Flaky(FakeEmbedder):
    def embed_query(self, text):
      raise RuntimeError("onnx went away")

  lines: list[str] = []
  index = _open(kb, tmp_path / "idx", Flaky(), log=lines.append)
  assert _ids(index.search("vlan tagged"))[0] == "finding/vlan"
  assert len(lines) == 1 and "query embedding" in lines[0]


def test_text_and_vector_collections_coexist(kb, tmp_path):
  """A process without the model must not need the other's vectors."""
  where = tmp_path / "idx"
  _open(kb, where, FakeEmbedder())
  plain = _open(kb, where)
  assert plain.last_sync.added == 5
  with muninn_db.Database.open(str(where), read_only=True) as db:
    assert sorted(db.list_collections()) == sorted(
      [collection_name(None), collection_name(FakeEmbedder())]
    )


def test_collection_names_fit_muninn_and_differ_by_model():
  class Long(FakeEmbedder):
    name = "some-org/" + "a-very-long-model-name" * 6 + "@0123456789ab"

  names = {
    collection_name(None), collection_name(FakeEmbedder()),
    collection_name(Long()),
  }
  assert len(names) == 3
  assert all(len(n) <= 64 for n in names)
  assert all(n.startswith("kb_v") for n in names)


# --- staying in step -------------------------------------------------

def test_an_unchanged_kb_is_not_written_again(kb, tmp_path):
  embedder = FakeEmbedder()
  first = _open(kb, tmp_path / "idx", embedder)
  assert first.last_sync.added == 5 and first.last_sync.embedded == 5
  again = _open(kb, tmp_path / "idx", embedder)
  assert again.last_sync.changed == 0
  # Nothing was embedded a second time: that is the point of hashing.
  assert embedder.calls == [5]


def test_sync_follows_edits_additions_and_removals(kb, tmp_path):
  where = tmp_path / "idx"
  embedder = FakeEmbedder()
  _open(kb, where, embedder)
  write_doc(kb, "findings", "2026-06-01-vlan.md", {
    "id": "finding/vlan", "status": "fixed",
  }, "QinQ double tagged frames bypass the match.")
  write_doc(kb, "findings", "2026-07-01-new.md", {
    "id": "finding/new", "status": "open",
  }, "ICMP redirect accepted from an off-link router.")
  (kb / "misses" / "2026-05-15-ct.md").unlink()

  index = _open(kb, where, embedder)
  stats = index.last_sync
  assert (stats.added, stats.updated, stats.removed) == (1, 1, 1)
  assert embedder.calls == [5, 2]
  assert _ids(index.search("qinq"))[0] == "finding/vlan"
  assert _ids(index.search("redirect router"))[0] == "finding/new"
  assert index.search("conntrack reply") == []
  # The status filter sees the new frontmatter, not the old.
  assert _ids(index.search("frames", status="open")) == []


def test_a_full_rebuild_reindexes_everything(kb, tmp_path):
  where = tmp_path / "idx"
  _open(kb, where)
  index = MuninnIndex(scan_docs(kb), kb, where)
  stats = index.sync(full=True)
  assert stats.added == 5 and stats.removed == 0
  assert _ids(index.search("vlan"))[0] == "finding/vlan"


def test_collections_of_an_older_schema_are_dropped(kb, tmp_path):
  where = tmp_path / "idx"
  with muninn_db.Database.open(str(where)) as db:
    db.create_collection("kb_v0_text", {"text_fields": ["body"]})
    db.create_collection("someone_elses", {"text_fields": ["body"]})
  _open(kb, where)
  with muninn_db.Database.open(str(where), read_only=True) as db:
    names = db.list_collections()
  assert "kb_v0_text" not in names
  assert "someone_elses" in names


def test_a_document_added_mid_hunt_is_findable_and_persists(kb, tmp_path):
  where = tmp_path / "idx"
  index = _open(kb, where, FakeEmbedder())
  path = write_doc(kb, "theories", "t1.md", {
    "id": "theory/t1", "status": "open",
  }, "# Fragment reassembly skips the L4 check")
  from harness.kb.index import _parse
  index.add(_parse(path, "theory"))
  assert _ids(index.search("fragment reassembly", kind="theory")) == [
    "theory/t1"
  ]
  assert [d.doc_id for d in index.by_kind("theory")] == ["theory/t1"]
  # And the next process finds it already indexed.
  assert _open(kb, where, FakeEmbedder()).last_sync.changed == 0


def test_two_files_claiming_one_id_are_both_indexed(kb, tmp_path):
  """Keyed by path: a duplicated frontmatter id must not lose a file."""
  write_doc(kb, "findings", "copy.md", {"id": "finding/vlan"},
            "A second file about jumbo frames.")
  index = _open(kb, tmp_path / "idx")
  assert index.last_sync.total == 6
  assert [h.doc.path.name for h in index.search("jumbo")] == ["copy.md"]


# --- newest first, and the vectors -----------------------------------

def test_relevant_matches_the_oracle_newest_first(kb, tmp_path):
  oracle = KnowledgeIndex.load(kb)
  index = _open(kb, tmp_path / "idx")
  for kwargs in (
    {}, {"protocols": ["tcp"]}, {"protocols": ["tcp", "udp"]},
    {"builtins": ["rate_limit"]}, {"protocols": ["udp"], "limit": 1},
    {"protocols": ["sctp"]},
  ):
    want = [d.doc_id for d in oracle.relevant(**kwargs)]
    assert [d.doc_id for d in index.relevant(**kwargs)] == want, kwargs
  assert [d.doc_id for d in index.relevant(protocols=["tcp"])] == [
    "finding/vlan", "miss/ct", "finding/rl",
  ]


def test_stored_vectors_can_be_read_back(kb, tmp_path):
  embedder = FakeEmbedder()
  index = _open(kb, tmp_path / "idx", embedder)
  pairs = index.vectors(kinds=("finding",))
  assert sorted(d.doc_id for d, _ in pairs) == [
    "finding/geo", "finding/rl", "finding/vlan",
  ]
  assert all(len(vec) == embedder.dim for _, vec in pairs)
  # 2026-05-15 as epoch seconds: only the June finding is newer.
  recent = index.vectors(kinds=("finding",), since=1778803200)
  assert [d.doc_id for d, _ in recent] == ["finding/vlan"]
  assert _open(kb, tmp_path / "idx").vectors() == []


# --- never fatal -----------------------------------------------------

def test_a_locked_index_degrades_to_bm25_and_says_so_once(kb, tmp_path):
  where = tmp_path / "idx"
  lines: list[str] = []
  with muninn_db.Database.open(str(where)):
    index = _open(kb, where, log=lines.append)
    assert index.last_sync is None
    assert index.backend == "bm25"
    assert _ids(index.search("vlan tagged frames"))[0] == "finding/vlan"
    assert [d.doc_id for d in index.relevant(protocols=["udp"])] == [
      "pattern/bucket", "finding/rl",
    ]
  assert len(lines) == 1
  assert "DatabaseLockedError" in lines[0] and "BM25" in lines[0]


def test_a_search_during_someone_elses_write_is_still_answered(
  kb, tmp_path
):
  """Built and in step, then a writer shows up mid-hunt."""
  where = tmp_path / "idx"
  lines: list[str] = []
  index = _open(kb, where, log=lines.append)
  with muninn_db.Database.open(str(where)):
    assert _ids(index.search("vlan tagged frames"))[0] == "finding/vlan"
    assert index.relevant(protocols=["udp"])
  assert len(lines) == 1 and "answered from memory" in lines[0]
  # The writer left; muninn answers again, stemming and all.
  assert _ids(index.search("overflowing floods"))[0] == "finding/rl"


def test_readers_do_not_block_each_other(kb, tmp_path):
  where = tmp_path / "idx"
  index = _open(kb, where)
  with muninn_db.Database.open(str(where), read_only=True):
    assert _ids(index.search("overflowing floods"))[0] == "finding/rl"
    assert index.backend == "muninn-bm25"


def test_a_failed_add_keeps_the_document_findable(kb, tmp_path):
  where = tmp_path / "idx"
  lines: list[str] = []
  index = _open(kb, where, log=lines.append)
  path = write_doc(kb, "theories", "t1.md", {"id": "theory/t1"},
                   "# Fragment reassembly skips the L4 check")
  from harness.kb.index import _parse
  with muninn_db.Database.open(str(where), read_only=True):
    index.add(_parse(path, "theory"))
  assert index.backend == "bm25"
  assert _ids(index.search("fragment reassembly")) == ["theory/t1"]
  assert len(lines) == 1


def test_a_directory_that_is_not_a_database_degrades(kb, tmp_path):
  where = tmp_path / "idx"
  where.write_text("not a directory")
  lines: list[str] = []
  index = _open(kb, where, log=lines.append)
  assert index.backend == "bm25"
  assert _ids(index.search("vlan"))[0] == "finding/vlan"
  assert len(lines) == 1


def test_an_in_step_index_works_from_a_read_only_directory(kb, tmp_path):
  where = tmp_path / "idx"
  _open(kb, where)
  for path in [where, *where.rglob("*")]:
    path.chmod(0o555 if path.is_dir() else 0o444)
  try:
    index = _open(kb, where)
    assert index.backend == "muninn-bm25"
    assert _ids(index.search("overflowing floods"))[0] == "finding/rl"
  finally:
    for path in [where, *where.rglob("*")]:
      path.chmod(0o755 if path.is_dir() else 0o644)


def _worker(kb: str, where: str, out) -> None:
  """One hone process: open the index, search it, report."""
  from harness.kb.factory import open_index
  lines: list[str] = []
  index = open_index(
    Path(kb), backend="muninn", index_dir=Path(where), log=lines.append,
  )
  hits = [index.search("overflowing floods") for _ in range(50)]
  out.put((
    index.backend, all(h and h[0].doc.doc_id == "finding/rl" for h in hits),
    [ln for ln in lines if "keyword ranking only" not in ln],
  ))


def test_several_processes_share_one_index_directory(kb, tmp_path):
  """A hunt, a soak cycle and a `hone kb search` at the same moment.

  All start on an EMPTY directory, so they race to build it: each one
  needs the write lock once and read locks after. None may fall back.
  """
  ctx = mp.get_context("spawn")
  out = ctx.Queue()
  procs = [
    ctx.Process(target=_worker, args=(str(kb), str(tmp_path / "idx"), out))
    for _ in range(4)
  ]
  for p in procs:
    p.start()
  results = [out.get(timeout=60) for _ in procs]
  for p in procs:
    p.join(30)
  assert all(p.exitcode == 0 for p in procs)
  assert results == [("muninn-bm25", True, [])] * 4


def test_writes_are_flushed_so_the_next_open_is_cheap(kb, tmp_path):
  """muninn replays its log on every open and this index opens once
  per search: an unflushed kb cost 18 ms a query on the real corpus.
  Pin that nothing is left in the log, and that segments get merged."""
  where = tmp_path / "idx"
  index = _open(kb, where)

  def stats() -> dict:
    with muninn_db.Database.open(str(where), read_only=True) as db:
      return db.collection(index.collection).stats()

  assert stats()["memtable_docs"] == 0
  for n in range(muninn_index._MAX_SEGMENTS + 3):
    write_doc(kb, "findings", f"2026-08-{n + 1:02d}-n.md",
              {"id": f"finding/n{n}"}, f"Edge case number {n}.")
    index = _open(kb, where)
    assert index.last_sync.added == 1
  after = stats()
  assert after["memtable_docs"] == 0
  assert after["live_docs"] == 5 + muninn_index._MAX_SEGMENTS + 3
  assert len(after["segments"]) <= muninn_index._MAX_SEGMENTS
