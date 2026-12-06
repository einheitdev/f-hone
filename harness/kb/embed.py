"""Local text embeddings for the knowledge index. Optional.

A hunt agent rarely phrases a bug the way the finding that already
describes it did: "counter wraps" against "bucket overflow". Keyword
ranking cannot bridge that; a small sentence-embedding model can. The
model runs on this machine through `fastembed` (ONNX, CPU): no API
call, and no document or query leaves the host.

Everything here is best-effort by contract. `load_embedder` never
raises: a missing package, a model that was never downloaded, a
corrupt cache are each one sentence of explanation and a `None`, and
the index ranks by keywords alone. A hunt must not fail because a
model is missing.

The model is pinned by name AND by revision. Vectors from two
revisions are not comparable, so the pin is part of the collection
name (`MuninnIndex`): changing either constant builds a new
collection instead of mixing vectors.

Network is touched only when a caller passes `download=True`, which
`hone index` does and a hunt never does. A hunt on a host that has not
run `hone index` therefore says so in one line and carries on, rather
than stalling its first turn on a download.
"""
from __future__ import annotations

import os
from collections.abc import Sequence
from pathlib import Path
from typing import Protocol

# fastembed's name for the model, the repository its ONNX export is
# fetched from, and the exact commit of that repository.
MODEL_NAME = "BAAI/bge-small-en-v1.5"
MODEL_REPO = "Qdrant/bge-small-en-v1.5-onnx-Q"
MODEL_REVISION = "aa8f8b060edb00e03bfdd08813a2949946c8ba55"
MODEL_DIM = 384

# Characters of each document handed to the model. It reads 512 tokens
# at most, so anything past roughly this is cut off inside it anyway.
_MAX_CHARS = 4000


class Embedder(Protocol):
  """Turns text into fixed-length vectors."""

  name: str
  dim: int

  def embed(self, texts: Sequence[str]) -> list[list[float]]:
    """Vectors for documents, one per text, in order."""

  def embed_query(self, text: str) -> list[float]:
    """The vector for one search query."""


def cache_dir() -> Path:
  """Where the model is kept: `$HONE_EMBED_CACHE` or the user's cache."""
  override = os.environ.get("HONE_EMBED_CACHE")
  if override:
    return Path(override)
  base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
  return Path(base) / "hone" / "embeddings"


class FastEmbedEmbedder:
  """`fastembed` running the pinned model from a local snapshot."""

  name = f"{MODEL_NAME}@{MODEL_REVISION[:12]}"
  dim = MODEL_DIM

  def __init__(self, snapshot: Path) -> None:
    from fastembed import TextEmbedding
    # `specific_model_path` makes fastembed load exactly this
    # directory. Left to itself it resolves whatever revision the hub
    # currently calls `main`, which is the opposite of a pin.
    self._model = TextEmbedding(
      MODEL_NAME, specific_model_path=str(snapshot)
    )

  def embed(self, texts: Sequence[str]) -> list[list[float]]:
    """Vectors for documents, one per text, in order."""
    clipped = [t[:_MAX_CHARS] for t in texts]
    return [
      [float(x) for x in vec]
      for vec in self._model.embed(clipped, batch_size=16)
    ]

  def embed_query(self, text: str) -> list[float]:
    """The vector for one search query."""
    vec = next(iter(self._model.query_embed(text[:_MAX_CHARS])))
    return [float(x) for x in vec]


def load_embedder(
  *, download: bool = False, cache: Path | None = None,
) -> tuple[Embedder | None, str]:
  """Load the pinned embedding model, or explain why there is none.

  Args:
    download: Fetch the model if it is not cached. Only `hone index`
      passes True; a hunt never reaches for the network.
    cache: Model cache directory. Defaults to `cache_dir()`.

  Returns:
    `(embedder, "")`, or `(None, reason)` with a one-line reason.
  """
  if os.environ.get("HONE_KB_EMBEDDINGS", "").strip().lower() in (
    "0", "off", "no", "false",
  ):
    return None, "embeddings are switched off (HONE_KB_EMBEDDINGS)"
  try:
    import fastembed  # noqa: F401 - probing for the optional extra
    from huggingface_hub import snapshot_download
  except Exception as exc:  # noqa: BLE001 - any import failure means "no"
    return None, (
      f"fastembed is not installed ({type(exc).__name__}); "
      "`pip install '.[semantic]'` adds it"
    )
  where = cache or cache_dir()
  snapshot = None
  # The cache first, always: a model that is already there must not
  # cost `hone index` a round trip to the hub, or need the hub at all.
  for offline in (True, False) if download else (True,):
    try:
      snapshot = snapshot_download(
        MODEL_REPO, revision=MODEL_REVISION, cache_dir=str(where),
        local_files_only=offline,
      )
      break
    except Exception as exc:  # noqa: BLE001 - never fail a hunt on a model
      if not offline:
        return None, (
          f"could not fetch {MODEL_NAME} ({type(exc).__name__}: "
          f"{_first_line(exc)})"
        )
  if snapshot is None:
    return None, (
      f"{MODEL_NAME} is not in {where}; `hone index` fetches it once"
    )
  try:
    return FastEmbedEmbedder(Path(snapshot)), ""
  except Exception as exc:  # noqa: BLE001 - a broken cache is not fatal
    return None, (
      f"could not load {MODEL_NAME} from {snapshot} "
      f"({type(exc).__name__}: {_first_line(exc)})"
    )


def _first_line(exc: BaseException) -> str:
  """The first line of an exception's message, shortened."""
  text = str(exc).strip().splitlines()
  return (text[0] if text else "")[:160]
