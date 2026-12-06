"""Loop 6 — is the hunt circling one spot? Embedding cluster detection.

Per HONE_SELF_IMPROVEMENT.md loop 6: take the embeddings of recent
findings, compute their centroid, and look at how far the findings
are from it on average. When that distance drops below a threshold
the harness keeps finding the same kind of bug: it is in a local
optimum, and the next round should be steered somewhere else.

The embeddings are the ones the knowledge index already stores (one
384-dimension vector per document, see `kb/embed.py` and
`kb/muninn_index.py`); nothing is embedded here. Without the muninn
index or without the embedding model there are no vectors, and
`detect_cluster` says so instead of guessing.

What is implemented: the measurement. `analyse` is pure arithmetic on
vectors and is what the tests pin; `detect_cluster` feeds it from the
index; `hone kb clusters` prints the result.

The threshold is relative, not a number picked in advance. Sentence
embeddings sit in a narrow cone: with the pinned model, two unrelated
texts are still about 0.5 apart at most, and all 70 findings of
2026-12 average 0.133 from their centroid. An absolute cut-off would
be a guess about one model. So a window of recent findings is judged
against the knowledge base it belongs to: it is "one cluster" when its
mean distance is under `RATIO` times the mean distance of ALL
findings.

What is NOT implemented, deliberately: acting on it. The design's
"forced exploration round" is a hunt whose prompt names the dominant
cluster to avoid and the least-explored surfaces to go to. Wiring that
means a step in `soak/engine.py` that reads this report before
`_pick_focus`, a prompt in `agents/prompts/`, and a `RATIO` that has
been watched across a few weeks of real hunts. On 2026-12-06 there is
nothing to watch: no finding is younger than 30 days, so the window is
empty and the report says so. A step that redirects the hunt on the
say-so of an untuned ratio would be steering by noise.
"""
from __future__ import annotations

import dataclasses
import math
import time
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field

# A window is one cluster when its mean distance to its centroid is
# below this share of the same figure for all findings. A starting
# point; see the module docstring.
RATIO = 0.75

# The threshold `analyse` uses when it is given none: for callers
# with vectors of their own and no baseline to compare with.
DEFAULT_THRESHOLD = 0.25

# Fewer findings than this say nothing about the hunt's direction.
# The design asks for 50 across the whole kb before trusting it; a
# window can be judged on fewer, but not on a handful.
MIN_FINDINGS = 10


@dataclass(frozen=True)
class ClusterReport:
  """How tightly a set of findings sits around its centroid."""

  count: int
  # Why there is no measurement ("" when there is one).
  skipped: str = ""
  mean_distance: float = 0.0
  threshold: float = DEFAULT_THRESHOLD
  # Ids nearest the centroid: what the hunt keeps finding.
  dominant: tuple[str, ...] = ()
  # Ids farthest from it: the directions least explored.
  outliers: tuple[str, ...] = ()
  # Most common pattern tags among the dominant ids, with counts.
  dominant_tags: tuple[tuple[str, int], ...] = field(default=())
  # Mean distance over ALL findings, when the threshold came from it.
  baseline: float = 0.0

  @property
  def local_optimum(self) -> bool:
    """True when the findings are closer together than the threshold."""
    return not self.skipped and self.mean_distance < self.threshold


def _unit(vector: Sequence[float]) -> list[float]:
  """`vector` scaled to length 1 (unchanged when it is all zeros)."""
  norm = math.sqrt(sum(x * x for x in vector))
  return [x / norm for x in vector] if norm else list(vector)


def analyse(
  items: Sequence[tuple[str, Sequence[float]]], *,
  threshold: float = DEFAULT_THRESHOLD, top: int = 5,
  min_findings: int = MIN_FINDINGS,
  tags: dict[str, Sequence[str]] | None = None,
) -> ClusterReport:
  """Measure how concentrated a set of embeddings is.

  Args:
    items: `(id, vector)` pairs; vectors of one common length.
    threshold: Mean cosine distance below which it is one cluster.
    top: How many dominant ids and outliers to name.
    min_findings: Below this many items no measurement is made.
    tags: Optional id -> pattern tags, to name the dominant pattern.

  Returns:
    A report; `skipped` is set when there were too few items.
  """
  if len(items) < max(min_findings, 2):
    return ClusterReport(
      count=len(items), threshold=threshold,
      skipped=(
        f"{len(items)} findings with embeddings; "
        f"{max(min_findings, 2)} needed"
      ),
    )
  units = [(doc_id, _unit(vec)) for doc_id, vec in items]
  dim = len(units[0][1])
  centroid = _unit([
    sum(vec[i] for _, vec in units) / len(units) for i in range(dim)
  ])
  # Cosine distance to the centroid; both sides are unit vectors.
  distances = sorted(
    (1.0 - sum(a * b for a, b in zip(vec, centroid)), doc_id)
    for doc_id, vec in units
  )
  dominant = tuple(doc_id for _, doc_id in distances[:top])
  counts: Counter[str] = Counter()
  for doc_id in dominant:
    counts.update((tags or {}).get(doc_id, ()))
  return ClusterReport(
    count=len(units),
    mean_distance=sum(d for d, _ in distances) / len(distances),
    threshold=threshold,
    dominant=dominant,
    outliers=tuple(doc_id for _, doc_id in reversed(distances[-top:])),
    dominant_tags=tuple(counts.most_common(3)),
  )


def detect_cluster(
  index, *, window_days: int | None = 30, now: float | None = None,
  threshold: float | None = None, top: int = 5,
  min_findings: int = MIN_FINDINGS,
) -> ClusterReport:
  """Check whether recent findings have collapsed into one cluster.

  Args:
    index: A knowledge index (`kb.open_index`). Only one that stores
      embeddings can answer; any other yields a skipped report.
    window_days: Look at findings created in the last this many days;
      None looks at all of them, which measures but cannot judge
      (there is nothing to compare everything with).
    now: Epoch seconds to count the window back from (default: now).
    threshold: Mean distance below which the window is one cluster.
      Default: `RATIO` times the mean distance of all findings.
    top: See `analyse`.
    min_findings: See `analyse`.

  Returns:
    The cluster report for the window.
  """
  everything = index.vectors(kinds=("finding",))
  if not everything and not getattr(index, "semantic", False):
    return ClusterReport(
      count=0,
      skipped=(
        "the knowledge index holds no embeddings (it needs the muninn "
        "backend and the embedding model: `pip install '.[semantic]'`, "
        "then `hone index`)"
      ),
    )
  pairs = everything
  if window_days is not None:
    since = (time.time() if now is None else now) - window_days * 86400
    pairs = [(doc, vec) for doc, vec in everything if doc.created >= since]

  def measure(chosen, limit: float) -> ClusterReport:
    return analyse(
      [(doc.doc_id, vec) for doc, vec in chosen],
      threshold=limit, top=top, min_findings=min_findings,
      tags={doc.doc_id: doc.pattern_tags for doc, _ in chosen},
    )

  if threshold is not None:
    return measure(pairs, threshold)
  # 0.0 can never be undercut: without a baseline there is no verdict.
  whole = measure(everything, 0.0)
  if window_days is None or whole.skipped:
    return whole if window_days is None else measure(pairs, 0.0)
  report = measure(pairs, RATIO * whole.mean_distance)
  return dataclasses.replace(report, baseline=whole.mean_distance)
