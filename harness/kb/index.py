"""Searchable index over the knowledge base.

The kb holds seventy-odd findings, plus misses, patterns and theories — an
agent that cannot search it re-derives what it already knows. Retrieval
existed before this, but only as a one-shot Solr query stuffed into the
prompt before the hunt began: the agent could not follow a thread, refine a
query, or look something up it thought of halfway through.

This is a plain in-process index instead. No service to run, no Solr to be
down, so search is always available and the agent can call it mid-hunt as
many times as it likes. Solr remains useful at larger corpus sizes; this is
the floor that always works.

Ranking is BM25 over whitespace-tokenised terms, which is unglamorous and
entirely adequate for a few hundred short markdown documents.
"""
from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

import yaml

_FRONTMATTER = re.compile(
  r"\A---\s*\n(?P<yaml>.*?)\n---\s*\n(?P<body>.*)\Z", re.DOTALL
)
_TOKEN = re.compile(r"[a-z0-9_]+")

# Directory name -> document kind. Anything else under the kb is ignored.
_KINDS = {
  "findings": "finding",
  "misses": "miss",
  "patterns": "pattern",
  "theories": "theory",
  "triage": "triage",
}

# BM25 constants: term-frequency saturation and length normalisation.
_K1 = 1.5
_B = 0.75


def _tokenise(text: str) -> list[str]:
  """Lowercase word/underscore tokens."""
  return _TOKEN.findall(text.lower())


@dataclass(frozen=True)
class Doc:
  """One indexed knowledge-base document."""

  path: Path
  kind: str
  doc_id: str
  title: str
  status: str
  tags: tuple[str, ...]
  body: str
  terms: tuple[str, ...] = field(repr=False, default=())

  @property
  def rel_path(self) -> str:
    """Path as written in the kb, for citing back to the agent."""
    return str(self.path)

  def excerpt(self, limit: int = 400) -> str:
    """First non-empty lines of the body, for search results."""
    lines = [ln.strip() for ln in self.body.splitlines() if ln.strip()]
    out = " ".join(lines)
    return out[:limit] + ("…" if len(out) > limit else "")


@dataclass(frozen=True)
class Hit:
  """A scored search result."""

  doc: Doc
  score: float


def _heading(body: str) -> str:
  """The document's first markdown `# ` heading, or "".

  Theory documents carry no `title:` in their frontmatter — the title
  is the heading in the body. Without this the title fell back to the
  filename, which for a theory equals its doc_id, so `hone kb
  theories` printed the same id twice and no summary. An agent listing
  open theories to decide whether to continue one therefore learned
  nothing without a `read` call per theory, which is exactly the
  friction that makes it write a fresh theory instead.
  """
  for line in body.splitlines():
    if line.startswith("# "):
      return line[2:].strip()
  return ""


def _parse(path: Path, kind: str) -> Doc | None:
  """Parse one markdown file. Returns None if it isn't a kb document.

  Files without frontmatter are skipped rather than raising: the kb holds
  READMEs and scratch notes alongside real documents, and a malformed file
  should not take the whole index down mid-hunt.
  """
  try:
    text = path.read_text(encoding="utf-8")
  except OSError:
    return None
  match = _FRONTMATTER.match(text)
  if match:
    try:
      fm = yaml.safe_load(match.group("yaml")) or {}
    except yaml.YAMLError:
      fm = {}
    body = match.group("body")
  else:
    fm, body = {}, text
  if not isinstance(fm, dict):
    fm, body = {}, text

  tags: list[str] = []
  for key in ("pattern_tags", "tags", "protocol", "builtins"):
    value = fm.get(key)
    if isinstance(value, str):
      tags.append(value)
    elif isinstance(value, list):
      tags.extend(str(v) for v in value)

  doc_id = str(fm.get("id") or path.stem)
  title = str(
    fm.get("title") or fm.get("summary") or _heading(body) or path.stem
  )
  status = str(fm.get("status") or "")

  # Frontmatter values are searchable too — a query for "conntrack" should
  # match a document that only names it in its tags.
  haystack = " ".join([doc_id, title, status, " ".join(tags), body])
  return Doc(
    path=path, kind=kind, doc_id=doc_id, title=title, status=status,
    tags=tuple(tags), body=body, terms=tuple(_tokenise(haystack)),
  )


class KnowledgeIndex:
  """BM25 index over the knowledge base, built on demand."""

  def __init__(self, docs: list[Doc]) -> None:
    self.docs = docs
    self._df: Counter[str] = Counter()
    for doc in docs:
      self._df.update(set(doc.terms))
    lengths = [len(d.terms) for d in docs]
    self._avg_len = (sum(lengths) / len(lengths)) if lengths else 0.0

  @classmethod
  def load(cls, kb_root: Path) -> KnowledgeIndex:
    """Walk the kb and index every markdown document under a known kind."""
    docs: list[Doc] = []
    for dirname, kind in _KINDS.items():
      root = kb_root / dirname
      if not root.exists():
        continue
      for path in sorted(root.rglob("*.md")):
        doc = _parse(path, kind)
        if doc is not None:
          docs.append(doc)
    return cls(docs)

  def _idf(self, term: str) -> float:
    """Inverse document frequency, floored at zero."""
    n = len(self.docs)
    df = self._df.get(term, 0)
    if df == 0:
      return 0.0
    return max(0.0, math.log(1.0 + (n - df + 0.5) / (df + 0.5)))

  def search(
    self, query: str, *, limit: int = 10, kind: str | None = None,
    status: str | None = None,
  ) -> list[Hit]:
    """Rank documents against `query`.

    Args:
      query: Free-text search terms.
      limit: Maximum hits to return.
      kind: Restrict to one document kind (finding/miss/pattern/theory).
      status: Restrict to one frontmatter status (e.g. open, fixed).

    Returns:
      Hits sorted by descending score; empty when nothing matches.
    """
    terms = _tokenise(query)
    if not terms:
      return []
    hits: list[Hit] = []
    for doc in self.docs:
      if kind and doc.kind != kind:
        continue
      if status and doc.status != status:
        continue
      counts = Counter(doc.terms)
      length = len(doc.terms) or 1
      score = 0.0
      for term in terms:
        tf = counts.get(term, 0)
        if not tf:
          continue
        denom = tf + _K1 * (
          1 - _B + _B * length / (self._avg_len or float(length))
        )
        score += self._idf(term) * (tf * (_K1 + 1)) / denom
      if score > 0:
        hits.append(Hit(doc=doc, score=score))
    hits.sort(key=lambda h: h.score, reverse=True)
    return hits[:limit]

  def get(self, doc_id: str) -> Doc | None:
    """Look up one document by id, or by filename stem as a fallback."""
    for doc in self.docs:
      if doc.doc_id == doc_id:
        return doc
    for doc in self.docs:
      if doc.path.stem == doc_id or doc.rel_path == doc_id:
        return doc
    return None

  def by_kind(self, kind: str, *, status: str | None = None) -> list[Doc]:
    """All documents of one kind, newest filename first."""
    out = [
      d for d in self.docs
      if d.kind == kind and (status is None or d.status == status)
    ]
    out.sort(key=lambda d: d.path.name, reverse=True)
    return out
