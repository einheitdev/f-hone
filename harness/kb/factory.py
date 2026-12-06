"""Choose and open the knowledge index for a knowledge base.

One function, `open_index`, used by everything that searches the kb:
the hunt, the MCP tools, `hone kb search` and `hone index`. It returns
the muninn-backed index when that can work and the in-memory BM25
index when it cannot, and says in one line why it chose the second. It
never raises for a reason that has to do with the index.

Configuration, weakest first: the default, the environment, the
argument.

  HONE_KB_BACKEND     auto (default) | muninn | bm25
  HONE_KB_INDEX_DIR   directory for the muninn files; by default
                      $XDG_STATE_HOME/hone/kb-index/<kb name>-<hash>
                      (~/.local/state/...), one per knowledge base
  HONE_KB_EMBEDDINGS  off to rank by keywords only
  HONE_EMBED_CACHE    where the embedding model is cached

The index directory is deliberately outside the knowledge-base
repository: it is derived data, it is rebuilt from the markdown, and a
hunt must not leave binary files in the repository its findings are
committed to.
"""
from __future__ import annotations

import hashlib
import os
import sys
from collections.abc import Callable
from pathlib import Path

from .embed import Embedder, load_embedder
from .index import KnowledgeIndex, scan_docs

BACKENDS = ("auto", "muninn", "bm25")


def _stderr(message: str) -> None:
  """Default log: one prefixed line on stderr."""
  print(f"[kb] {message}", file=sys.stderr)


def default_index_dir(kb_root: Path) -> Path:
  """Where the muninn index for `kb_root` lives unless told otherwise.

  Keyed by the knowledge base's resolved path, so two knowledge bases
  (the real one and a test copy, say) never share a collection.
  """
  override = os.environ.get("HONE_KB_INDEX_DIR")
  if override:
    return Path(override)
  state = os.environ.get("XDG_STATE_HOME") or str(
    Path.home() / ".local" / "state"
  )
  resolved = kb_root.resolve()
  digest = hashlib.sha256(str(resolved).encode("utf-8")).hexdigest()[:10]
  return Path(state) / "hone" / "kb-index" / f"{resolved.name}-{digest}"


def open_index(
  kb_root: Path, *, backend: str | None = None,
  index_dir: Path | None = None, full: bool = False,
  download: bool = False, embedder: Embedder | None = None,
  embeddings: bool = True, log: Callable[[str], None] | None = None,
) -> KnowledgeIndex:
  """Load the knowledge base and return the best index available.

  Args:
    kb_root: Knowledge-base root directory.
    backend: auto, muninn or bm25. Defaults to $HONE_KB_BACKEND, then
      auto. `muninn` and `auto` differ only in intent: both fall back
      to BM25 when muninn cannot be used, because a hunt is never
      failed over its index.
    index_dir: Directory for the muninn files. Defaults to
      `default_index_dir(kb_root)`.
    full: Rebuild the muninn collection from scratch.
    download: Allow fetching the embedding model (see `embed.py`).
    embedder: An embedding model to use instead of loading one.
    embeddings: False ranks by keywords only, whatever is installed.
    log: Receives one line per decision worth knowing. Defaults to
      stderr.

  Returns:
    A `MuninnIndex` that has been synchronised with the markdown, or a
    plain `KnowledgeIndex`.
  """
  log = log or _stderr
  docs = scan_docs(kb_root)
  choice = (
    backend or os.environ.get("HONE_KB_BACKEND") or "auto"
  ).strip().lower()
  if choice not in BACKENDS:
    log(f"unknown backend {choice!r}; using auto")
    choice = "auto"
  if choice == "bm25":
    return KnowledgeIndex(docs, kb_root)
  try:
    from .muninn_index import MuninnIndex
    import muninn_db  # noqa: F401 - probing for the optional extra
  except Exception as exc:  # noqa: BLE001 - any import failure means "no"
    log(
      f"muninn is not installed ({type(exc).__name__}); in-memory BM25 "
      "it is. `pip install '.[index]'` adds it"
    )
    return KnowledgeIndex(docs, kb_root)
  where = Path(index_dir) if index_dir else default_index_dir(kb_root)
  try:
    # Existence is all that is asked here. A directory that cannot be
    # written but holds an index in step with the kb is still usable:
    # muninn reads it without changing a byte.
    where.mkdir(parents=True, exist_ok=True)
  except OSError as exc:
    log(
      f"index directory {where} is not usable "
      f"({type(exc).__name__}: {exc}); in-memory BM25 it is"
    )
    return KnowledgeIndex(docs, kb_root)
  if embedder is None and embeddings:
    embedder, why = load_embedder(download=download)
    if embedder is None:
      log(f"keyword ranking only: {why}")
  index = MuninnIndex(docs, kb_root, where, embedder, log=log)
  index.sync(full=full)
  return index
