"""The knowledge index on muninn, an embedded search engine.

`KnowledgeIndex` ranks with a few lines of Python BM25 and that stays
the floor. This is the same interface on muninn
(https://github.com/KRuskowski/muninn): an embedded vector database
and full-text engine that runs inside this process and keeps its data
in a directory. What it adds:

  * stemming and stop words, so "overflowing buckets" finds "bucket
    overflow";
  * hybrid search: when an embedding model is available (`embed.py`)
    every document carries a vector, and a query is ranked by its
    words and by its meaning at once;
  * the vectors persist, so a document is embedded once, when it
    changes, and `clustering` can read them back.

The markdown files remain the source of truth. The index directory is
derived data, lives outside the knowledge-base repository, and can be
deleted at any time: `sync` rebuilds it.

How the index is kept in step
  `sync` compares a content hash per document with what the
  collection holds, then upserts the changed ones and deletes the
  removed ones in one atomic write. An unchanged knowledge base costs
  one read-only scan and no write at all.

How several hone processes share it
  muninn allows one writer OR any number of readers per directory,
  never both. So nothing here keeps the database open: every search
  opens it read-only, asks, and closes (about 0.1 ms), and a write
  holds it for the few milliseconds the write takes, with the
  embedding done beforehand. Each open waits a bounded time for the
  other side. A hunt, a soak cycle and a `hone kb search` can then
  run together without one of them finding the index "already open".

What happens when it does not work
  Nothing raises out of this class. A locked directory, a damaged
  file, a full disk: each is one logged line and the query is
  answered by the in-memory BM25 this class inherits. A failed WRITE
  switches the instance to BM25 for good, because from then on the
  collection is missing something the documents in memory have.

What muninn does not do, and what is done here instead
  * No sort by a field: matches are sorted in Python (`by_recency`).
  * No date type: `created` is epoch seconds in an integer field.
  * No delete by filter: `sync` scans for ids and deletes those.
  * A schema is fixed at creation, and a collection with a vector
    field requires a vector on every document. So the collection
    name carries a schema version and the embedding model, a
    collection without vectors exists beside the one with, and
    collections of an older schema version are dropped on a write.
  * A document scores its best text field, not the sum of them. The
    `body` field therefore holds the whole searchable text (id,
    title, tags and body), as the BM25 haystack does.
"""
from __future__ import annotations

import re
import time
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .embed import Embedder
from .index import (
  EXCLUDED_STATUSES, PRIOR_KINDS, Doc, Hit, KnowledgeIndex, by_recency,
  haystack,
)

# Bump when `_schema` or `_document` changes shape: the old collection
# is then left behind and a new one is built from the markdown.
SCHEMA_VERSION = 1
_PREFIX = "kb_v"

# A hit the query's words did not match is kept only when its vector
# is at least this close (cosine). Without a floor a vector search
# returns its k nearest documents however far away they are, and a
# query about nothing in the kb would come back with ten "results".
# Measured on the real kb with bge-small-en-v1.5: queries about
# nothing in it peaked at 0.50 to 0.59, the finding a paraphrase was
# aimed at scored 0.66 to 0.73. The margin is thin, as it is for any
# small sentence model; a hit the words also matched is never cut.
MIN_SIMILARITY = 0.6

# A match in the title outweighs the same words in the body.
_BOOST = {"title": 2.0}

# Segments a collection may have before they are merged into one.
_MAX_SEGMENTS = 4

# Seconds to wait for another process: a reader waits for a writer's
# few milliseconds; a writer may wait for a reader's whole scan.
_READ_WAIT = 2.0
_WRITE_WAIT = 10.0


@dataclass(frozen=True)
class SyncStats:
  """What one `sync` did."""

  collection: str
  total: int
  added: int
  updated: int
  removed: int
  embedded: int
  seconds: float

  @property
  def changed(self) -> int:
    """Documents written or deleted."""
    return self.added + self.updated + self.removed


def collection_name(embedder: Embedder | None) -> str:
  """The collection for this schema version and embedding model."""
  if embedder is None:
    return f"{_PREFIX}{SCHEMA_VERSION}_text"
  slug = re.sub(r"[^a-z0-9]+", "_", embedder.name.lower()).strip("_")
  # muninn allows 64 characters; keep the version and the dimension.
  head = f"{_PREFIX}{SCHEMA_VERSION}_"
  tail = f"_{embedder.dim}"
  return head + slug[:64 - len(head) - len(tail)] + tail


def _schema(embedder: Embedder | None) -> dict[str, Any]:
  """The collection schema, with a vector field when there is a model."""
  schema: dict[str, Any] = {
    "text_fields": ["title", "summary", "body"],
    "analyzer": "english",
    "filterable": {
      "type": "keyword",
      "severity": "keyword",
      "layer": "keyword",
      "status": "keyword",
      "protocol": "keyword",
      "builtins": "keyword",
      "pattern_tags": "keyword",
      "created": "integer",
      "source_file": "keyword",
    },
  }
  if embedder is not None:
    # Exact search: at a few thousand documents a full comparison is
    # microseconds, and an approximate index would only add a way for
    # two runs to disagree.
    schema["vector"] = {
      "dim": embedder.dim, "metric": "cosine", "index": "flat",
    }
  return schema


def embedding_text(doc: Doc) -> str:
  """The text a document's vector is computed from."""
  return "\n".join(p for p in (doc.title, doc.summary, doc.body) if p)


def _filter(clauses: list[dict[str, Any]]) -> dict[str, Any] | None:
  """Combine filter clauses; None when there are none."""
  if not clauses:
    return None
  return clauses[0] if len(clauses) == 1 else {"and": clauses}


def _clauses(
  kinds: Iterable[str] | None, exclude_status: Iterable[str],
) -> list[dict[str, Any]]:
  """Filter clauses for a set of kinds and a set of unwanted statuses."""
  out: list[dict[str, Any]] = []
  if kinds is not None:
    out.append({"in": {"type": list(kinds)}})
  excluded = list(exclude_status)
  if excluded:
    out.append({"not": {"in": {"status": excluded}}})
  return out


class MuninnIndex(KnowledgeIndex):
  """`KnowledgeIndex` ranked by muninn, with BM25 underneath."""

  def __init__(
    self, docs: list[Doc], root: Path, index_dir: Path,
    embedder: Embedder | None = None, *,
    log: Callable[[str], None] | None = None, engine: Any = None,
  ) -> None:
    """Bind the documents to an index directory. Call `sync` next.

    Args:
      docs: The parsed knowledge base.
      root: Knowledge-base root; document keys are relative to it.
      index_dir: Directory muninn keeps its files in.
      embedder: Embedding model, or None for keyword ranking only.
      log: Receives one line per problem. Defaults to discarding.
      engine: The `muninn_db` module. Injected by tests.
    """
    super().__init__(docs, root)
    if engine is None:
      import muninn_db as engine  # noqa: PLC0415 - optional dependency
    self._engine = engine
    self._dir = Path(index_dir)
    self._embedder = embedder
    self._log = log or (lambda _msg: None)
    self._name = collection_name(embedder)
    self._degraded = ""
    self._warned = False
    self.last_sync: SyncStats | None = None

  # --- description ---------------------------------------------------

  @property
  def backend(self) -> str:
    """What ranks a search right now."""
    if self._degraded:
      return "bm25"
    return "muninn-hybrid" if self._embedder else "muninn-bm25"

  @property
  def semantic(self) -> bool:
    """Whether a query is matched by meaning as well as by words."""
    return self._embedder is not None and not self._degraded

  @property
  def collection(self) -> str:
    """Name of the muninn collection in use."""
    return self._name

  @property
  def index_dir(self) -> Path:
    """Directory holding the muninn database."""
    return self._dir

  # --- plumbing ------------------------------------------------------

  def _key(self, doc: Doc) -> str:
    """A document's id in the collection: its path inside the kb.

    Not the frontmatter `id`: two files can claim the same one, and a
    collection keyed by it would silently keep only the last.
    """
    try:
      return doc.path.relative_to(self.root).as_posix()
    except ValueError:
      return doc.path.as_posix()

  def _by_key(self) -> dict[str, Doc]:
    """Collection id -> document, for the current `docs`."""
    cached = getattr(self, "_key_cache", None)
    if cached is None or cached[0] is not self.docs:
      cached = (self.docs, {self._key(d): d for d in self.docs})
      self._key_cache = cached
    return cached[1]

  @contextmanager
  def _reading(self) -> Iterator[Any]:
    """The collection, opened read-only for one operation."""
    db = self._engine.Database.open(
      str(self._dir), read_only=True, lock_timeout=_READ_WAIT,
    )
    try:
      yield db.collection(self._name)
    finally:
      db.close()

  @contextmanager
  def _writing(self) -> Iterator[Any]:
    """The database, opened for writing for one operation."""
    db = self._engine.Database.open(
      str(self._dir), lock_timeout=_WRITE_WAIT,
    )
    try:
      yield db
    finally:
      db.close()

  def _degrade(self, why: str, exc: BaseException) -> None:
    """Switch to in-memory BM25 for the rest of this process."""
    self._degraded = why
    self._log(
      f"muninn index unusable ({why}: {type(exc).__name__}: "
      f"{_first_line(exc)}); searching in memory with BM25"
    )

  def _stumble(self, what: str, exc: BaseException) -> None:
    """Report a failed read once; that one call falls back to BM25."""
    if not self._warned:
      self._warned = True
      self._log(
        f"muninn {what} failed ({type(exc).__name__}: "
        f"{_first_line(exc)}); answered from memory with BM25"
      )

  def _document(self, doc: Doc, vector: list[float] | None) -> dict:
    """One document in the shape muninn stores."""
    payload: dict[str, Any] = {
      "type": doc.kind,
      "doc_id": doc.doc_id,
      "content_hash": doc.content_hash,
      "created": doc.created,
    }
    # Left out when empty, so `exists` means what it says and a filter
    # on an unset field does not match the empty string.
    for name, value in (
      ("severity", doc.severity), ("status", doc.status),
      ("source_file", doc.source_file), ("layer", list(doc.layers)),
      ("protocol", list(doc.protocols)), ("builtins", list(doc.builtins)),
      ("pattern_tags", list(doc.pattern_tags)),
    ):
      if value:
        payload[name] = value
    out: dict[str, Any] = {
      "id": self._key(doc),
      "text": {
        "title": doc.title, "summary": doc.summary, "body": haystack(doc),
      },
      "payload": payload,
    }
    if vector is not None:
      out["vector"] = vector
    return out

  def _vectors_for(self, docs: list[Doc]) -> list[list[float] | None]:
    """Embed documents, or a None each when there is no model."""
    if self._embedder is None or not docs:
      return [None] * len(docs)
    return list(self._embedder.embed([embedding_text(d) for d in docs]))

  def _stored_hashes(self) -> dict[str, str]:
    """Collection id -> content hash, for what the collection holds.

    Empty when there is no database or no such collection yet; a
    locked or damaged database raises.
    """
    eng = self._engine
    try:
      with self._reading() as coll:
        return {
          str(d["id"]): str((d.get("payload") or {}).get("content_hash"))
          for d in coll.scan()
        }
    except eng.DatabaseLockedError:
      raise
    except (eng.NotFoundError, eng.StorageError):
      return {}

  # --- building ------------------------------------------------------

  def sync(self, *, full: bool = False) -> SyncStats | None:
    """Bring the collection in step with the documents in memory.

    Args:
      full: Drop the collection and index every document again.

    Returns:
      What changed, or None when the index could not be used (the
      reason has been logged and searches use BM25).
    """
    started = time.monotonic()
    wanted = self._by_key()
    try:
      stored = {} if full else self._stored_hashes()
      changed = [
        doc for key, doc in wanted.items()
        if stored.get(key) != doc.content_hash
      ]
      removed = [key for key in stored if key not in wanted]
      added = sum(1 for d in changed if self._key(d) not in stored)
      embedded = 0
      if full or changed or removed:
        # Embed BEFORE taking the write lock: the model needs seconds
        # for a whole kb, the write itself milliseconds, and readers
        # in other processes wait for exactly as long as it is held.
        vectors = self._vectors_for(changed)
        embedded = sum(1 for v in vectors if v is not None)
        upserts = [
          self._document(d, v) for d, v in zip(changed, vectors)
        ]
        self._dir.mkdir(parents=True, exist_ok=True)
        with self._writing() as db:
          self._drop_stale(db, full)
          coll = db.get_or_create_collection(
            self._name, _schema(self._embedder)
          )
          coll.write(upserts=upserts, deletes=removed)
          _settle(coll)
    except Exception as exc:  # noqa: BLE001 - the index is never fatal
      self._degrade("sync", exc)
      return None
    self.last_sync = SyncStats(
      collection=self._name, total=len(wanted), added=added,
      updated=len(changed) - added, removed=len(removed),
      embedded=embedded, seconds=time.monotonic() - started,
    )
    return self.last_sync

  def _drop_stale(self, db: Any, full: bool) -> None:
    """Drop collections of older schema versions (and ours, if full)."""
    current = f"{_PREFIX}{SCHEMA_VERSION}_"
    for name in db.list_collections():
      stale = name.startswith(_PREFIX) and not name.startswith(current)
      if stale or (full and name == self._name):
        db.drop_collection(name)

  def add(self, doc: Doc) -> None:
    """Add or replace one document, in memory and in the collection."""
    super().add(doc)
    if self._degraded:
      return
    try:
      vector = self._vectors_for([doc])[0]
      with self._writing() as db:
        coll = db.collection(self._name)
        coll.upsert([self._document(doc, vector)])
        _settle(coll)
    except Exception as exc:  # noqa: BLE001 - the index is never fatal
      # The document is in memory but not in the collection, so from
      # here on only the in-memory ranking can find it.
      self._degrade("add", exc)

  # --- asking --------------------------------------------------------

  def search(
    self, query: str, *, limit: int = 10, kind: str | None = None,
    status: str | None = None, kinds: Iterable[str] | None = None,
    exclude_status: Iterable[str] = (),
  ) -> list[Hit]:
    """Rank documents against `query`; see `KnowledgeIndex.search`."""
    kinds = None if kinds is None else tuple(kinds)
    exclude_status = tuple(exclude_status)

    def fallback() -> list[Hit]:
      return KnowledgeIndex.search(
        self, query, limit=limit, kind=kind, status=status, kinds=kinds,
        exclude_status=exclude_status,
      )

    if self._degraded:
      return fallback()
    if not query.strip() or limit < 1:
      return []
    clauses = _clauses(kinds, exclude_status)
    if kind:
      clauses.append({"eq": {"type": kind}})
    if status:
      clauses.append({"eq": {"status": status}})
    vector = self._query_vector(query)
    try:
      with self._reading() as coll:
        found = coll.search(
          vector, text=query, k=limit, filter=_filter(clauses),
          boost=_BOOST,
        )
    except Exception as exc:  # noqa: BLE001 - the index is never fatal
      self._stumble("search", exc)
      return fallback()
    known = self._by_key()
    hits: list[Hit] = []
    for hit in found:
      doc = known.get(str(hit.id))
      # Unknown: another process indexed a document written after this
      # one loaded the kb. It will be there on the next start.
      if doc is None:
        continue
      near = hit.vector_score is not None and (
        hit.vector_score >= MIN_SIMILARITY
      )
      if hit.text_score is None and not near:
        continue
      hits.append(Hit(doc=doc, score=float(hit.score)))
    return hits

  def _query_vector(self, query: str) -> list[float] | None:
    """The query's vector, or None to rank by words alone."""
    if self._embedder is None:
      return None
    try:
      return self._embedder.embed_query(query)
    except Exception as exc:  # noqa: BLE001 - keywords still work
      self._stumble("query embedding", exc)
      return None

  def relevant(
    self, *, protocols: Iterable[str] = (), builtins: Iterable[str] = (),
    kinds: Iterable[str] = PRIOR_KINDS,
    exclude_status: Iterable[str] = EXCLUDED_STATUSES, limit: int = 20,
  ) -> list[Doc]:
    """Documents about a target's surface, newest first.

    The filter runs in muninn; the order does not, because muninn
    cannot sort by a field. All matches are fetched and sorted here.
    """
    protocols, builtins = tuple(protocols), tuple(builtins)
    kinds, exclude_status = tuple(kinds), tuple(exclude_status)

    def fallback() -> list[Doc]:
      return KnowledgeIndex.relevant(
        self, protocols=protocols, builtins=builtins, kinds=kinds,
        exclude_status=exclude_status, limit=limit,
      )

    if self._degraded:
      return fallback()
    clauses = _clauses(kinds, exclude_status)
    clauses += [{"eq": {"protocol": p}} for p in protocols]
    clauses += [{"eq": {"builtins": b}} for b in builtins]
    try:
      with self._reading() as coll:
        keys = [str(d["id"]) for d in coll.scan(_filter(clauses))]
    except Exception as exc:  # noqa: BLE001 - the index is never fatal
      self._stumble("scan", exc)
      return fallback()
    known = self._by_key()
    return by_recency(known[k] for k in keys if k in known)[:limit]

  def vectors(
    self, *, kinds: Iterable[str] = ("finding",), since: int = 0,
  ) -> list[tuple[Doc, list[float]]]:
    """Stored embedding of every document of `kinds` created since.

    Args:
      kinds: Document kinds to read.
      since: Epoch seconds; only documents created at or after it.

    Returns:
      `(document, vector)` pairs; empty without an embedding model or
      when the index cannot be read.
    """
    if not self.semantic:
      return []
    clauses: list[dict[str, Any]] = [{"in": {"type": list(kinds)}}]
    if since > 0:
      clauses.append({"range": {"created": {"gte": int(since)}}})
    try:
      with self._reading() as coll:
        rows = [
          (str(d["id"]), [float(x) for x in d["vector"]])
          for d in coll.scan(_filter(clauses))
        ]
    except Exception as exc:  # noqa: BLE001 - the index is never fatal
      self._stumble("scan", exc)
      return []
    known = self._by_key()
    return [(known[k], vec) for k, vec in rows if k in known]


def _settle(coll: Any) -> None:
  """Move what was just written out of the log, into a segment.

  Not for durability: the write was durable when it returned. For the
  NEXT open. muninn replays a collection's log on every open, and a
  kb that was only ever written sits entirely in the log: measured on
  the real kb (86 documents), each read-only open took 18 ms until
  the collection was flushed and 0.2 ms after. This class opens once
  per search, so that is the whole latency. Closing does not flush,
  and the background flush never gets its turn in a process that
  closes within milliseconds, so it is done here by hand.

  Every flush adds a segment; a few incremental syncs later they are
  merged, which also drops the deleted documents for good.
  """
  coll.flush()
  if len(coll.stats().get("segments", ())) > _MAX_SEGMENTS:
    coll.compact()


def _first_line(exc: BaseException) -> str:
  """The first line of an exception's message, shortened."""
  text = str(exc).strip().splitlines()
  return (text[0] if text else "")[:200]
