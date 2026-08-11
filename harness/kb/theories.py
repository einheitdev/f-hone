"""Theory documents — the unit of work that survives a hunt.

A finding records a bug that was proven. A miss records an expectation that
was wrong. Neither captures the far more common state: *a hypothesis someone
is partway through testing*. Without somewhere to put that, every hunt starts
from nothing, re-derives the same three ideas, and abandons them at the same
depth — which is why running longer produced no more than running once.

A theory is that missing state. It is written before the test, updated with
what the test showed, and closed as confirmed or refuted. The next hunt reads
the open ones and continues them instead of starting over.

Status is deliberately three-valued: a refuted theory is a *result*, not a
deletion — it stops the next hunt from spending its budget re-testing an idea
that has already been ruled out.
"""
from __future__ import annotations

import contextlib
import fcntl
import hashlib
import os
import re
import tempfile
from dataclasses import dataclass
from datetime import date
from pathlib import Path

STATUSES = ("open", "confirmed", "refuted")

_SLUG_STRIP = re.compile(r"[^a-z0-9]+")

_TEMPLATE = """---
id: {doc_id}
type: theory
status: {status}
surface: {surface}
created: {created}
updated: {updated}
tests: {tests}
evidence: {evidence}
---
# {title}

## Hypothesis

{hypothesis}

## Why it is plausible

{rationale}

## How to falsify it

{falsification}

## Outcome

{outcome}
"""


@dataclass(frozen=True)
class TheoryDraft:
  """Fields needed to write or update a theory."""

  title: str
  hypothesis: str
  surface: str = "unknown"
  rationale: str = "(not stated)"
  falsification: str = "(not stated)"
  outcome: str = "(open — not yet tested)"
  status: str = "open"
  tests: tuple[str, ...] = ()
  evidence: tuple[str, ...] = ()


class TheoryConflict(RuntimeError):
  """Raised when a theory changed under a compare-and-set write."""


def content_hash(text: str) -> str:
  """Stable digest of a theory document's bytes."""
  return hashlib.sha256(text.encode("utf-8")).hexdigest()


@contextlib.contextmanager
def _locked(path: Path):
  """Hold an exclusive advisory lock for one read-modify-write.

  `write_theory` reads the document (to preserve `created`) and then
  rewrites it. With two hunts running concurrently against one kb —
  the whole point of parallel hunts — those two steps interleave and
  one update is silently lost. The lock lives beside the document so
  it works across processes, not just threads.
  """
  path.parent.mkdir(parents=True, exist_ok=True)
  lock_path = path.with_suffix(path.suffix + ".lock")
  fh = open(lock_path, "w", encoding="utf-8")
  try:
    fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
    yield
  finally:
    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
    fh.close()


def _atomic_write(path: Path, text: str) -> None:
  """Replace `path` with `text` in one step.

  `Path.write_text` truncates and then writes, so a concurrent reader
  can observe an empty or half-written theory. Writing a sibling temp
  file and renaming it makes readers see either the old document or
  the new one and never a torn one.
  """
  fd, tmp = tempfile.mkstemp(
    dir=str(path.parent), prefix=path.name, suffix=".tmp"
  )
  try:
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
      fh.write(text)
      fh.flush()
      os.fsync(fh.fileno())
    os.replace(tmp, path)
  except BaseException:
    with contextlib.suppress(OSError):
      os.unlink(tmp)
    raise


def slugify(text: str, *, limit: int = 60) -> str:
  """Filesystem-safe slug from a title."""
  slug = _SLUG_STRIP.sub("-", text.lower()).strip("-")
  return slug[:limit] or "theory"


def theory_path(kb_root: Path, doc_id: str) -> Path:
  """Path of a theory file given its id."""
  stem = doc_id.split("/", 1)[-1]
  return kb_root / "theories" / f"{stem}.md"


def write_theory(
  kb_root: Path, draft: TheoryDraft, *, doc_id: str | None = None,
  today: date | None = None, expected_hash: str | None = None,
) -> tuple[Path, bool]:
  """Create or overwrite a theory document.

  Returns:
    (path, created) — `created` is False when an existing document at
    that path was overwritten. The caller needs this: a hunt that mints
    a new theory whose slug collides with an existing one silently
    destroys the earlier one, and neither the agent nor the operator
    can tell from a response that says only "Recorded". Distinguishing
    the two is what makes an accidental clobber visible.

  Args:
    kb_root: Knowledge-base root.
    draft: Theory content.
    doc_id: Existing theory id to update; a new one is minted when omitted.
    today: Injected date, for deterministic tests.

    expected_hash: When given, the write only proceeds if the document
      on disk still hashes to this — a compare-and-set. Two hunts
      updating one theory would otherwise silently lose one update,
      and neither would be told.

  Raises:
    ValueError: If `draft.status` is not one of STATUSES.
    TheoryConflict: If `expected_hash` no longer matches on disk.
  """
  if draft.status not in STATUSES:
    raise ValueError(
      f"status {draft.status!r} not one of {', '.join(STATUSES)}"
    )
  stamp = (today or date.today()).isoformat()
  if doc_id is None:
    doc_id = f"theory/{stamp}-{slugify(draft.title)}"

  path = theory_path(kb_root, doc_id)
  path.parent.mkdir(parents=True, exist_ok=True)

  with _locked(path):
    is_new = not path.exists()
    existing = ""
    if not is_new:
      existing = path.read_text(encoding="utf-8")
    if expected_hash is not None and content_hash(existing) != expected_hash:
      raise TheoryConflict(
        f"{doc_id} changed since it was read — refusing to overwrite. "
        "Re-read it and reapply your update."
      )

    # Preserve the original creation date when updating an existing
    # theory: `created` tells the next reader how long it has been open.
    created = stamp
    for line in existing.splitlines():
      if line.startswith("created:"):
        created = line.split(":", 1)[1].strip() or stamp
        break

    _atomic_write(path, _TEMPLATE.format(
      doc_id=doc_id,
      status=draft.status,
      surface=draft.surface,
      created=created,
      updated=stamp,
      tests="[" + ", ".join(draft.tests) + "]",
      evidence="[" + ", ".join(draft.evidence) + "]",
      title=draft.title,
      hypothesis=draft.hypothesis,
      rationale=draft.rationale,
      falsification=draft.falsification,
      outcome=draft.outcome,
    ))
  return path, is_new
