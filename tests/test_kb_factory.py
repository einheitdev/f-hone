"""Which index a hunt gets, and what it is told when it gets the floor.

`open_index` is the one place that decides between muninn and the
in-memory BM25 index. Its contract is that it never raises for a
reason to do with the index and never falls back silently.
"""
from __future__ import annotations

import sys

import pytest

from harness.kb import embed
from harness.kb.factory import default_index_dir, open_index
from harness.kb.index import KnowledgeIndex

from .kb_fakes import FakeEmbedder, sample_kb


@pytest.fixture
def kb(tmp_path):
  return sample_kb(tmp_path / "kb")


def _first(index, query="vlan tagged frames"):
  return index.search(query)[0].doc.doc_id


def test_bm25_can_be_asked_for_by_argument_or_environment(
  kb, monkeypatch
):
  assert type(open_index(kb, backend="bm25")) is KnowledgeIndex
  monkeypatch.setenv("HONE_KB_BACKEND", "bm25")
  index = open_index(kb)
  assert type(index) is KnowledgeIndex
  assert index.backend == "bm25" and not index.semantic
  # The argument beats the environment.
  pytest.importorskip("muninn_db")
  assert open_index(kb, backend="muninn").backend == "muninn-bm25"


def test_without_muninn_it_is_bm25_with_one_line_saying_why(
  kb, monkeypatch
):
  # None in sys.modules makes `import muninn_db` raise ImportError.
  monkeypatch.setitem(sys.modules, "muninn_db", None)
  lines: list[str] = []
  index = open_index(kb, log=lines.append)
  assert type(index) is KnowledgeIndex
  assert _first(index) == "finding/vlan"
  assert len(lines) == 1
  assert "muninn is not installed" in lines[0] and "BM25" in lines[0]


def test_an_explicit_muninn_request_still_never_raises(kb, monkeypatch):
  monkeypatch.setitem(sys.modules, "muninn_db", None)
  index = open_index(kb, backend="muninn", log=lambda _m: None)
  assert index.backend == "bm25"


def test_an_unknown_backend_is_reported_and_ignored(kb):
  lines: list[str] = []
  index = open_index(kb, backend="solr", log=lines.append)
  assert any("unknown backend 'solr'" in ln for ln in lines)
  assert _first(index) == "finding/vlan"


def test_an_unusable_index_directory_is_bm25_with_one_line(kb, tmp_path):
  pytest.importorskip("muninn_db")
  blocker = tmp_path / "file"
  blocker.write_text("in the way")
  lines: list[str] = []
  index = open_index(kb, index_dir=blocker / "idx", log=lines.append)
  assert type(index) is KnowledgeIndex
  assert _first(index) == "finding/vlan"
  assert len(lines) == 1 and "not usable" in lines[0]


def test_the_default_is_muninn_in_the_state_directory(kb, tmp_path):
  pytest.importorskip("muninn_db")
  lines: list[str] = []
  index = open_index(kb, log=lines.append)
  assert index.backend == "muninn-bm25"
  assert index.last_sync.added == 5
  assert index.index_dir == default_index_dir(kb)
  # Outside the knowledge-base repository, always.
  assert kb.resolve() not in index.index_dir.resolve().parents
  assert not list(kb.rglob("LOCK"))
  # conftest switches embeddings off; that is said, once.
  assert lines == [
    "keyword ranking only: embeddings are switched off "
    "(HONE_KB_EMBEDDINGS)"
  ]


def test_each_knowledge_base_gets_its_own_directory(tmp_path, monkeypatch):
  one, two = tmp_path / "a" / "kb", tmp_path / "b" / "kb"
  assert default_index_dir(one) != default_index_dir(two)
  assert default_index_dir(one).name.startswith("kb-")
  monkeypatch.setenv("HONE_KB_INDEX_DIR", str(tmp_path / "x"))
  assert default_index_dir(one) == tmp_path / "x"


def test_an_injected_embedder_gives_hybrid_search(kb, tmp_path):
  pytest.importorskip("muninn_db")
  index = open_index(
    kb, index_dir=tmp_path / "idx", embedder=FakeEmbedder(),
  )
  assert index.backend == "muninn-hybrid"
  assert _first(index, "tally wraparound") == "finding/rl"


def test_embeddings_can_be_declined_per_call(kb, tmp_path, monkeypatch):
  pytest.importorskip("muninn_db")
  monkeypatch.setattr(
    "harness.kb.factory.load_embedder",
    lambda **_kw: pytest.fail("the model must not be loaded"),
  )
  index = open_index(kb, index_dir=tmp_path / "idx", embeddings=False)
  assert index.backend == "muninn-bm25"


# --- the embedding model is optional, three ways ---------------------

def test_embeddings_switched_off(monkeypatch):
  monkeypatch.setenv("HONE_KB_EMBEDDINGS", "off")
  embedder, why = embed.load_embedder()
  assert embedder is None and "switched off" in why


def test_fastembed_not_installed(monkeypatch):
  monkeypatch.setenv("HONE_KB_EMBEDDINGS", "on")
  monkeypatch.setitem(sys.modules, "fastembed", None)
  embedder, why = embed.load_embedder()
  assert embedder is None
  assert "not installed" in why and "[semantic]" in why


class _Hub:
  """Stand-in for `huggingface_hub`, recording how it was asked."""

  def __init__(self, result):
    self.result = result
    self.calls: list[dict] = []

  def snapshot_download(self, repo, **kwargs):
    self.calls.append({"repo": repo, **kwargs})
    if isinstance(self.result, Exception):
      raise self.result
    return self.result


def _fake_extra(monkeypatch, hub, text_embedding=None):
  module = type(sys)("fastembed")
  module.TextEmbedding = text_embedding
  monkeypatch.setenv("HONE_KB_EMBEDDINGS", "on")
  monkeypatch.setitem(sys.modules, "fastembed", module)
  monkeypatch.setitem(sys.modules, "huggingface_hub", hub)


def test_a_model_that_was_never_fetched_is_not_fetched_by_a_hunt(
  monkeypatch, tmp_path
):
  hub = _Hub(FileNotFoundError("no snapshot"))
  _fake_extra(monkeypatch, hub)
  embedder, why = embed.load_embedder(cache=tmp_path)
  assert embedder is None and "hone index" in why
  # Pinned, and offline: a hunt never reaches for the network.
  assert hub.calls == [{
    "repo": embed.MODEL_REPO, "revision": embed.MODEL_REVISION,
    "cache_dir": str(tmp_path), "local_files_only": True,
  }]


def test_hone_index_may_fetch_and_a_failed_fetch_is_not_fatal(
  monkeypatch, tmp_path
):
  hub = _Hub(ConnectionError("no route to host\nlong traceback"))
  _fake_extra(monkeypatch, hub)
  embedder, why = embed.load_embedder(download=True, cache=tmp_path)
  assert embedder is None
  assert "could not fetch" in why and "no route to host" in why
  assert "\n" not in why
  # The cache is asked first; only then the network.
  assert [c["local_files_only"] for c in hub.calls] == [True, False]


def test_a_cached_model_costs_hone_index_no_network(monkeypatch, tmp_path):
  hub = _Hub(str(tmp_path / "snap"))
  _fake_extra(monkeypatch, hub, lambda *_a, **_k: object())
  embedder, why = embed.load_embedder(download=True, cache=tmp_path)
  assert embedder is not None and why == ""
  assert [c["local_files_only"] for c in hub.calls] == [True]


def test_a_model_that_will_not_load_is_not_fatal(monkeypatch, tmp_path):
  def broken(*_args, **_kwargs):
    raise RuntimeError("bad onnx file")

  _fake_extra(monkeypatch, _Hub(str(tmp_path)), broken)
  embedder, why = embed.load_embedder(cache=tmp_path)
  assert embedder is None and "bad onnx file" in why


def test_the_model_is_loaded_from_the_pinned_snapshot(
  monkeypatch, tmp_path
):
  seen: dict = {}

  class Model:
    def __init__(self, name, **kwargs):
      seen.update(name=name, **kwargs)

    def embed(self, texts, batch_size):
      return [[1.0, 2.0] for _ in texts]

    def query_embed(self, text):
      return iter([[3.0, 4.0]])

  _fake_extra(monkeypatch, _Hub(str(tmp_path / "snap")), Model)
  embedder, why = embed.load_embedder(cache=tmp_path)
  assert why == ""
  assert seen == {
    "name": embed.MODEL_NAME,
    "specific_model_path": str(tmp_path / "snap"),
  }
  assert embedder.dim == 384
  assert embed.MODEL_REVISION[:12] in embedder.name
  assert embedder.embed(["a", "b"]) == [[1.0, 2.0], [1.0, 2.0]]
  assert embedder.embed_query("q") == [3.0, 4.0]


def test_the_cache_directory_is_configurable(monkeypatch, tmp_path):
  monkeypatch.setenv("HONE_EMBED_CACHE", str(tmp_path / "models"))
  assert embed.cache_dir() == tmp_path / "models"
  monkeypatch.delenv("HONE_EMBED_CACHE")
  monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
  assert embed.cache_dir() == tmp_path / "cache" / "hone" / "embeddings"
