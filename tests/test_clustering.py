"""Loop 6: is the hunt circling one spot?

`analyse` is arithmetic and is pinned exactly. `detect_cluster` is
pinned on the two things that would make it lie: answering without
embeddings, and ignoring its time window.
"""
from __future__ import annotations

import math

import pytest

from harness.clustering import ClusterReport, analyse, detect_cluster
from harness.kb.index import KnowledgeIndex

from .kb_fakes import FakeEmbedder, sample_kb


def _spread(n: int) -> list[tuple[str, list[float]]]:
  """n mutually orthogonal vectors: as spread out as it gets."""
  return [
    (f"f{i}", [1.0 if j == i else 0.0 for j in range(n)])
    for i in range(n)
  ]


def _tight(n: int, dim: int = 3) -> list[tuple[str, list[float]]]:
  """n vectors a hair apart."""
  pad = [0.0] * (dim - 2)
  return [(f"f{i}", [1.0, 0.01 * i] + pad) for i in range(n)]


def test_a_tight_set_is_a_local_optimum():
  report = analyse(_tight(10), threshold=0.25)
  assert report.count == 10 and not report.skipped
  assert report.mean_distance < 0.01
  assert report.local_optimum


def test_a_spread_set_is_not():
  report = analyse(_spread(10), threshold=0.25)
  # Orthogonal unit vectors: cos to the centroid is 1/sqrt(n).
  assert report.mean_distance == pytest.approx(1 - 1 / math.sqrt(10))
  assert not report.local_optimum


def test_length_does_not_matter_only_direction():
  items = [(i, [k * x for x in v]) for k, (i, v) in enumerate(_tight(10), 1)]
  assert analyse(items).mean_distance == pytest.approx(
    analyse(_tight(10)).mean_distance
  )


def test_dominant_and_outliers_are_named():
  items = _tight(9) + [("odd", [0.0, 0.0, 1.0])]
  report = analyse(items, top=2)
  assert report.outliers[0] == "odd"
  assert "odd" not in report.dominant
  assert len(report.dominant) == 2 and len(report.outliers) == 2


def test_the_dominant_pattern_is_counted_from_tags():
  tags = {f"f{i}": ("bucket-math",) for i in range(10)}
  tags["f0"] = ("bucket-math", "spec-drift")
  report = analyse(_tight(10), top=3, tags=tags)
  assert report.dominant_tags[0] == ("bucket-math", 3)


def test_too_few_findings_is_no_measurement():
  report = analyse(_tight(3))
  assert report.skipped == "3 findings with embeddings; 10 needed"
  assert not report.local_optimum
  assert analyse([], min_findings=0).skipped


def test_zero_vectors_do_not_divide_by_zero():
  items = [("z", [0.0, 0.0, 0.0])] + _tight(9)
  assert isinstance(analyse(items), ClusterReport)


def test_an_index_without_embeddings_says_so(tmp_path):
  index = KnowledgeIndex.load(sample_kb(tmp_path))
  report = detect_cluster(index)
  assert report.count == 0
  assert "no embeddings" in report.skipped and "[semantic]" in report.skipped


def test_the_window_selects_findings_by_creation_date(tmp_path):
  pytest.importorskip("muninn_db")
  from harness.kb.factory import open_index
  kb = sample_kb(tmp_path / "kb")
  index = open_index(
    kb, index_dir=tmp_path / "idx", embedder=FakeEmbedder(),
  )
  # 2026-06-10 UTC. The three findings date from April, May and June.
  now = 1781049600
  everything = detect_cluster(index, window_days=None, min_findings=2)
  assert everything.count == 3 and not everything.skipped
  assert set(everything.dominant) == {
    "finding/rl", "finding/vlan", "finding/geo",
  }
  assert detect_cluster(
    index, window_days=60, now=now, min_findings=2,
  ).count == 2
  recent = detect_cluster(index, window_days=30, now=now, min_findings=2)
  assert recent.skipped == "1 findings with embeddings; 2 needed"


def test_a_window_is_judged_against_the_whole_knowledge_base(tmp_path):
  """The threshold is a share of the kb's own spread, not a constant
  that happens to suit one embedding model."""
  from harness.clustering import RATIO
  from harness.kb.index import Doc

  def doc(name: str, created: int) -> Doc:
    return Doc(
      path=tmp_path / f"{name}.md", kind="finding", doc_id=name,
      title=name, status="open", tags=(), body="", created=created,
    )

  class Index:
    semantic = True

    def __init__(self, recent):
      old = [(doc(i, 0), v) for i, v in _spread(10)]
      self._pairs = old + [(doc(f"r{i}", 1_000_000), v) for i, v in recent]

    def vectors(self, *, kinds, since=0):
      return self._pairs

  circling = detect_cluster(
    Index(_tight(10, 10)), window_days=1, now=1_000_000 + 3600,
  )
  assert circling.count == 10
  assert circling.baseline > 0.3
  assert circling.threshold == pytest.approx(RATIO * circling.baseline)
  assert circling.local_optimum

  roaming = detect_cluster(
    Index([(f"s{i}", v) for i, v in _spread(10)]),
    window_days=1, now=1_000_000 + 3600,
  )
  assert not roaming.local_optimum

  # All time: a measurement, and no verdict to hang on it.
  whole = detect_cluster(Index(_tight(10, 10)), window_days=None)
  assert whole.count == 20 and not whole.local_optimum
  # An explicit threshold is taken as given.
  assert detect_cluster(
    Index(_tight(10, 10)), window_days=None, threshold=0.9,
  ).local_optimum
