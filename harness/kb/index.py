"""Searchable index over the knowledge base.

The kb holds seventy-odd findings, plus misses, patterns and theories — an
agent that cannot search it re-derives what it already knows. Retrieval
existed before this, but only as a one-shot Solr query stuffed into the
prompt before the hunt began: the agent could not follow a thread, refine a
query, or look something up it thought of halfway through.

This is a plain in-process index instead. No service to run, no Solr to be
down, so search is always available and the agent can call it mid-hunt as
many times as it likes. Solr is gone; this is the floor that always works,
and `muninn_index.MuninnIndex` is the same interface on an embedded
engine with stemming and vectors, used when it is installed (see
`factory.open_index`).

Ranking is BM25 over whitespace-tokenised terms, which is unglamorous and
entirely adequate for a few hundred short markdown documents.
"""
from __future__ import annotations

import hashlib
import math
import re
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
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

# Kinds the hunt is briefed on before it starts. Theories and triage
# notes are reachable through the tools; these three are what the Solr
# index held and what the prompt has always carried.
PRIOR_KINDS = ("finding", "miss", "pattern")

# Statuses that mean "triaged out": not shown as prior knowledge.
EXCLUDED_STATUSES = ("false-positive", "duplicate")

# The body section that summarises each kind, in the order tried.
_SUMMARY_SECTIONS = ("Summary", "Hypothesis", "Description")

_DATE_PREFIX = re.compile(r"(\d{4})-(\d{2})-(\d{2})")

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
  # Structured frontmatter, kept apart from `tags` so a backend can
  # filter on it. `created` is epoch seconds (UTC midnight of the
  # frontmatter date) and 0 when the document carries no date.
  summary: str = ""
  severity: str = ""
  layers: tuple[str, ...] = ()
  protocols: tuple[str, ...] = ()
  builtins: tuple[str, ...] = ()
  pattern_tags: tuple[str, ...] = ()
  created: int = 0
  source_file: str = ""
  content_hash: str = field(repr=False, default="")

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


def _section(body: str, name: str) -> str:
  """First paragraph under the `## <name>` heading, on one line."""
  lines: list[str] = []
  inside = False
  for line in body.splitlines():
    if line.startswith("## "):
      if inside:
        break
      inside = line[3:].strip().lower() == name.lower()
      continue
    if not inside:
      continue
    if not line.strip():
      if lines:
        break
      continue
    lines.append(line.strip())
  return " ".join(lines)


def _strings(value) -> tuple[str, ...]:
  """A frontmatter value as a tuple of strings: scalar, list or absent."""
  if value is None or value == "":
    return ()
  if isinstance(value, (list, tuple)):
    return tuple(str(v) for v in value if v is not None and v != "")
  return (str(value),)


def _epoch(value, fallback: str = "") -> int:
  """Epoch seconds for a frontmatter date, or 0 when there is none.

  PyYAML hands back a `date` for `created: 2026-05-01` and a string
  for a quoted one; agents have written both. `fallback` is the
  filename, whose `YYYY-MM-DD-` prefix dates a document that forgot.
  """
  if isinstance(value, datetime):
    stamp = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    return int(stamp.timestamp())
  if isinstance(value, date):
    return int(datetime(
      value.year, value.month, value.day, tzinfo=timezone.utc
    ).timestamp())
  for text in (str(value or ""), fallback):
    match = _DATE_PREFIX.search(text)
    if not match:
      continue
    try:
      year, month, day = (int(g) for g in match.groups())
      return int(datetime(year, month, day, tzinfo=timezone.utc).timestamp())
    except ValueError:
      continue
  return 0


def _parse(path: Path, kind: str) -> Doc | None:
  """Parse one markdown file. Returns None if it isn't a kb document.

  Files without frontmatter are skipped rather than raising: the kb holds
  READMEs and scratch notes alongside real documents, and a malformed file
  should not take the whole index down mid-hunt.
  """
  try:
    raw = path.read_bytes()
  except OSError:
    return None
  text = raw.decode("utf-8", errors="replace")
  match = _FRONTMATTER.match(text)
  if match:
    try:
      fm = yaml.safe_load(match.group("yaml")) or {}
    except (yaml.YAMLError, ValueError):
      # ValueError is not a slip: PyYAML resolves `created: 2026-13-45`
      # as a timestamp and lets `datetime.date` raise it, uncaught and
      # not as a YAMLError. One impossible date in one file took the
      # whole index down.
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
  summary = str(fm.get("summary") or "") or next(
    (s for s in (_section(body, n) for n in _SUMMARY_SECTIONS) if s), ""
  )
  return Doc(
    path=path, kind=kind, doc_id=doc_id, title=title, status=status,
    tags=tuple(tags), body=body, terms=tuple(_tokenise(haystack)),
    summary=summary,
    severity=str(fm.get("severity") or ""),
    layers=_strings(fm.get("layer")),
    protocols=_strings(fm.get("protocol")),
    builtins=_strings(fm.get("builtins")),
    pattern_tags=_strings(fm.get("pattern_tags")),
    created=_epoch(fm.get("created"), path.name),
    source_file=str(fm.get("source_file") or ""),
    content_hash=hashlib.sha256(raw).hexdigest(),
  )


def haystack(doc: Doc) -> str:
  """Everything searchable about a document, as one text.

  The same text `terms` is tokenised from. A backend that scores each
  text field on its own indexes this as the body, so a query whose
  words are split between the title, the tags and the body still
  scores as one match.
  """
  return " ".join(
    [doc.doc_id, doc.title, doc.status, " ".join(doc.tags), doc.body]
  )


def by_recency(docs: Iterable[Doc]) -> list[Doc]:
  """Newest first: by `created`, then by filename, which is dated too."""
  return sorted(
    docs, key=lambda d: (d.created, d.path.name), reverse=True
  )


def scan_docs(kb_root: Path) -> list[Doc]:
  """Parse every markdown document under a known kind directory."""
  docs: list[Doc] = []
  for dirname, kind in _KINDS.items():
    root = kb_root / dirname
    if not root.exists():
      continue
    for path in sorted(root.rglob("*.md")):
      doc = _parse(path, kind)
      if doc is not None:
        docs.append(doc)
  return docs


def matches(
  doc: Doc, protocols: Iterable[str], builtins: Iterable[str],
  kinds: Iterable[str], exclude_status: Iterable[str],
) -> bool:
  """Whether `doc` passes the structured filter of `relevant`."""
  return (
    doc.kind in tuple(kinds)
    and doc.status not in tuple(exclude_status)
    and all(p in doc.protocols for p in protocols)
    and all(b in doc.builtins for b in builtins)
  )


class KnowledgeIndex:
  """BM25 index over the knowledge base, built on demand."""

  # What ranks the results; shown by `hone kb search` and in the logs.
  backend = "bm25"
  # True when a query is also matched by meaning, not only by its words.
  semantic = False

  def __init__(self, docs: list[Doc], root: Path | None = None) -> None:
    self.docs = docs
    self.root = root

  @classmethod
  def load(cls, kb_root: Path) -> KnowledgeIndex:
    """Walk the kb and index every markdown document under a known kind."""
    return cls(scan_docs(kb_root), kb_root)

  def add(self, doc: Doc) -> None:
    """Add one document, replacing any earlier revision of the same file.

    How a theory recorded mid-hunt becomes findable in the same hunt
    without rebuilding the index.
    """
    self.docs = [d for d in self.docs if d.path != doc.path] + [doc]

  def _stats(self) -> tuple[Counter[str], float]:
    """Document frequencies and mean length for the current documents.

    Recomputed whenever `docs` is replaced rather than once at
    construction: documents are added mid-hunt, and frequencies taken
    at hunt start scored a term that only a new theory contains as if
    no document held it, so the theory could not be found by it.
    """
    cached = getattr(self, "_stats_cache", None)
    if cached is not None and cached[0] is self.docs:
      return cached[1], cached[2]
    df: Counter[str] = Counter()
    for doc in self.docs:
      df.update(set(doc.terms))
    lengths = [len(d.terms) for d in self.docs]
    avg = (sum(lengths) / len(lengths)) if lengths else 0.0
    self._stats_cache = (self.docs, df, avg)
    return df, avg

  def _idf(self, term: str, df_all: Counter[str]) -> float:
    """Inverse document frequency, floored at zero."""
    n = len(self.docs)
    df = df_all.get(term, 0)
    if df == 0:
      return 0.0
    return max(0.0, math.log(1.0 + (n - df + 0.5) / (df + 0.5)))

  def search(
    self, query: str, *, limit: int = 10, kind: str | None = None,
    status: str | None = None, kinds: Iterable[str] | None = None,
    exclude_status: Iterable[str] = (),
  ) -> list[Hit]:
    """Rank documents against `query`.

    Args:
      query: Free-text search terms.
      limit: Maximum hits to return.
      kind: Restrict to one document kind (finding/miss/pattern/theory).
      status: Restrict to one frontmatter status (e.g. open, fixed).
      kinds: Restrict to any of several kinds.
      exclude_status: Leave out documents with any of these statuses.

    Returns:
      Hits sorted by descending score; empty when nothing matches.
    """
    kinds = None if kinds is None else tuple(kinds)
    exclude_status = tuple(exclude_status)
    terms = _tokenise(query)
    if not terms:
      return []
    df_all, avg_len = self._stats()
    hits: list[Hit] = []
    for doc in self.docs:
      if kind and doc.kind != kind:
        continue
      if status and doc.status != status:
        continue
      if kinds is not None and doc.kind not in kinds:
        continue
      if doc.status in exclude_status:
        continue
      counts = Counter(doc.terms)
      length = len(doc.terms) or 1
      score = 0.0
      for term in terms:
        tf = counts.get(term, 0)
        if not tf:
          continue
        denom = tf + _K1 * (
          1 - _B + _B * length / (avg_len or float(length))
        )
        score += self._idf(term, df_all) * (tf * (_K1 + 1)) / denom
      if score > 0:
        hits.append(Hit(doc=doc, score=score))
    hits.sort(key=lambda h: h.score, reverse=True)
    return hits[:limit]

  def relevant(
    self, *, protocols: Iterable[str] = (), builtins: Iterable[str] = (),
    kinds: Iterable[str] = PRIOR_KINDS,
    exclude_status: Iterable[str] = EXCLUDED_STATUSES, limit: int = 20,
  ) -> list[Doc]:
    """Documents about a target's surface, newest first.

    What the Solr query gave the hunt prompt: every document that
    names ALL the given protocols and ALL the given builtins, minus
    the triaged-out ones, by creation date. With no protocols and no
    builtins it is simply the newest documents.

    Args:
      protocols: Protocols the target mentions; each must be listed.
      builtins: Built-ins the target calls; each must be listed.
      kinds: Document kinds to consider.
      exclude_status: Statuses to leave out.
      limit: Maximum documents to return.

    Returns:
      Matching documents, newest first.
    """
    return by_recency(
      d for d in self.docs
      if matches(d, protocols, builtins, kinds, exclude_status)
    )[:limit]

  def vectors(
    self, *, kinds: Iterable[str] = ("finding",), since: int = 0,
  ) -> list[tuple[Doc, list[float]]]:
    """Stored embeddings, for clustering. This index keeps none."""
    del kinds, since
    return []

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
