"""Prior knowledge for the hunt prompt, from the knowledge index.

Before a hunt starts it is told what is already known about its
target. That used to be one Solr query: documents listing the target's
protocols and built-ins, newest first. Solr is gone and the same list
now comes from the knowledge index (`KnowledgeIndex.relevant`), so a
hunt gets it without a service having to be up, which in practice it
never was.

The index can do one thing the Solr query could not: rank by what the
target is ABOUT. So the list now opens with the few documents closest
to a text built from the target (its comments, protocols, built-ins
and fields, or the hunt's focus), found by hybrid search when
embeddings are available and by keywords otherwise. A finding whose
frontmatter forgot `protocol: [tcp]` but whose text describes this
very rule shape is no longer invisible to the hunt.

The total stays at `rows`, as before: the closest documents first,
then the newest for the surface, without repeats.
"""
from __future__ import annotations

import re
from pathlib import Path

from ..agents.features import TargetFeatures, extract
from .index import EXCLUDED_STATUSES, PRIOR_KINDS, Doc, KnowledgeIndex

# How many of the rows go to the documents closest to the target.
CLOSEST = 5

# Words of the target's own text that go into the query. The whole
# program would drown the few words that say what it is for.
_MAX_QUERY_WORDS = 60

_COMMENT = re.compile(r"#\s*(.+)$", re.MULTILINE)
_WORD = re.compile(r"[A-Za-z][A-Za-z0-9_.]+")


def target_query(
  source: str, feats: TargetFeatures, *, name: str = "",
  focus: str | None = None,
) -> str:
  """A search text describing a hunt target.

  Args:
    source: The .fw program text ("" when the hunt has no target).
    feats: Surface features extracted from it.
    name: The target's file stem, which usually names its purpose.
    focus: The hunt's `--focus`, e.g. `nat-bypass`.

  Returns:
    Words to search the knowledge base with; "" when there is nothing
    to go on.
  """
  words: list[str] = []
  if focus:
    words += re.split(r"[-_\s]+", focus)
  if name:
    words += re.split(r"[-_\s.]+", name)
  words += sorted(feats.protocols) + sorted(feats.builtins)
  words += sorted(feats.fields)
  for comment in _COMMENT.findall(source):
    words += _WORD.findall(comment)
  seen: set[str] = set()
  out: list[str] = []
  for word in words:
    key = word.lower()
    if key and key not in seen:
      seen.add(key)
      out.append(word)
  return " ".join(out[:_MAX_QUERY_WORDS])


def _item(doc: Doc, why: str) -> dict:
  """One document in the shape the prompt renderer reads."""
  return {
    "id": doc.doc_id,
    "type": doc.kind,
    "summary": doc.summary or doc.title,
    "severity": doc.severity,
    "pattern_tags": list(doc.pattern_tags),
    "why": why,
  }


def prior_items(
  index: KnowledgeIndex, target: Path | None = None, *,
  focus: str | None = None, rows: int = 20, closest: int = CLOSEST,
) -> list[dict]:
  """What the knowledge base already holds about a hunt's target.

  Args:
    index: The knowledge index.
    target: The .fw file under test. A directory or None means the
      hunt picks its own targets; then only `focus` can select.
    focus: The hunt's focus name, used as search text.
    rows: Maximum items to return.
    closest: How many of them may come from the text search.

  Returns:
    Dicts with id, type, summary, severity, pattern_tags and `why`
    ("closest" or "surface"), closest first. Empty when the hunt has
    neither a target file nor a focus.
  """
  source, name = "", ""
  if target is not None and target.is_file():
    source = target.read_text(encoding="utf-8", errors="replace")
    name = target.stem
  elif not focus:
    return []
  feats = extract(source)
  items: list[dict] = []
  seen: set[Path] = set()
  query = target_query(source, feats, name=name, focus=focus)
  if query and closest > 0:
    for hit in index.search(
      query, limit=min(closest, rows), kinds=PRIOR_KINDS,
      exclude_status=EXCLUDED_STATUSES,
    ):
      seen.add(hit.doc.path)
      items.append(_item(hit.doc, "closest"))
  if source:
    # Ask for enough to still fill the rows after dropping repeats.
    for doc in index.relevant(
      protocols=sorted(feats.protocols), builtins=sorted(feats.builtins),
      limit=rows + len(seen),
    ):
      if len(items) >= rows:
        break
      if doc.path not in seen:
        seen.add(doc.path)
        items.append(_item(doc, "surface"))
  return items[:rows]
