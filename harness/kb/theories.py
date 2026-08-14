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


_SECTION = re.compile(r"^## (.+)$", re.MULTILINE)

_SECTION_FIELDS = {
  "Hypothesis": "hypothesis",
  "Why it is plausible": "rationale",
  "How to falsify it": "falsification",
  "Outcome": "outcome",
}


def load_theory(kb_root: Path, doc_id: str) -> TheoryDraft | None:
  """Read a theory back into a draft, or None if it is not there.

  Exists so an UPDATE can inherit what it does not restate. A theory
  is mostly reasoning — why the idea is plausible, how it would be
  falsified — and a second call carrying only the outcome used to
  overwrite all of it with "(not stated)". The write persisted, the
  count was clean, and the content was gone: the same loss as a
  refused write, wearing a success message.
  """
  try:
    text = theory_path(kb_root, doc_id).read_text(encoding="utf-8")
  except OSError:
    return None
  fields: dict[str, object] = {}
  body = text
  if text.startswith("---\n"):
    end = text.find("\n---\n", 4)
    if end != -1:
      body = text[end + 5:]
      for line in text[4:end].splitlines():
        key, _, value = line.partition(":")
        key, value = key.strip(), value.strip()
        if key in ("status", "surface") and value:
          fields[key] = value
        elif key in ("tests", "evidence"):
          items = value.strip("[]").split(",")
          fields[key] = tuple(p.strip() for p in items if p.strip())
  heading = re.search(r"^# (.+)$", body, re.MULTILINE)
  fields["title"] = heading.group(1).strip() if heading else doc_id
  marks = list(_SECTION.finditer(body))
  for i, mark in enumerate(marks):
    name = mark.group(1).strip()
    if name not in _SECTION_FIELDS:
      continue
    stop = marks[i + 1].start() if i + 1 < len(marks) else len(body)
    fields[_SECTION_FIELDS[name]] = body[mark.end():stop].strip()
  fields.setdefault("hypothesis", "")
  return TheoryDraft(**fields)  # type: ignore[arg-type]


class TheoryConflict(RuntimeError):
  """Raised when a theory changed under a compare-and-set write.

  Carries the document it was about and the digest it actually has, so
  the caller can answer with a base_hash that works instead of sending
  the agent away to compute one. Both are read inside the lock that
  refused the write, which is the only place they are certainly the
  values the refusal was based on.
  """

  def __init__(
    self, message: str, *, doc_id: str = "", current: str = ""
  ) -> None:
    super().__init__(message)
    self.doc_id = doc_id
    self.current = current


# A base_hash the caller clearly does not have. The tool schema used to
# demand `base_hash` on EVERY call, including the first, so an agent
# creating a theory had to invent something and wrote "n/a" — which then
# failed the compare-and-set and lost the write. The schema is fixed, but
# a model that fills every field it is shown is not a bug worth losing a
# theory over, so these are read as "no expectation" rather than as an
# expectation that can never hold.
_ABSENT_HASHES = frozenset({
  "", "-", "n/a", "na", "none", "null", "unknown", "new", "nil",
})

_HEX = re.compile(r"^[0-9a-f]+$")

# Shortest prefix accepted as a base_hash. 16 hex digits is 64 bits;
# a collision inside one knowledge base is not a real hazard, and the
# alternative — exact equality against a 64-char digest the caller was
# only ever SHOWN 16 characters of — refuses every honest update.
_MIN_HASH_PREFIX = 16


def content_hash(text: str) -> str:
  """Stable digest of a theory document's bytes."""
  return hashlib.sha256(text.encode("utf-8")).hexdigest()


def normalize_expected_hash(raw: str | None) -> str | None:
  """Read a caller-supplied base_hash, or None if it states nothing.

  Returns None for a missing value and for the placeholder strings a
  model reaches for when a schema forces it to fill a field it has no
  value for. Anything else is passed through lowercased and stripped.
  """
  if raw is None:
    return None
  value = str(raw).strip().lower()
  if value in _ABSENT_HASHES:
    return None
  return value


def hash_matches(actual: str, expected: str) -> bool:
  """Whether a caller's base_hash identifies the document on disk.

  A PREFIX counts. `record_theory` reports `base_hash=<first 16 hex>`
  in its response and the agent, quite reasonably, passes back what it
  was given; comparing that for equality against the full digest made
  every second write on a theory a CONFLICT — a compare-and-set
  refusing a write that conflicted with nobody. The responses now
  carry the full digest, and a prefix of one is still honoured
  because the truncated form was advertised for months.
  """
  if actual == expected:
    return True
  if len(expected) < _MIN_HASH_PREFIX or not _HEX.match(expected):
    return False
  return actual.startswith(expected)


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
      and neither would be told. A prefix of the digest is accepted
      (see `hash_matches`), placeholder values are read as "not
      given" (see `normalize_expected_hash`), and it is ignored when
      the document does not exist: there is nothing there to lose, so
      refusing would drop the write to protect nobody.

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

  expected_hash = normalize_expected_hash(expected_hash)
  with _locked(path):
    is_new = not path.exists()
    existing = ""
    if not is_new:
      existing = path.read_text(encoding="utf-8")
    # A compare-and-set against a document that is not there guards
    # nothing: no update can be lost, because there is no update on
    # disk. Refusing here is how a hunt lost a theory it had never
    # managed to create in the first place.
    if (
      expected_hash is not None and not is_new
      and not hash_matches(content_hash(existing), expected_hash)
    ):
      raise TheoryConflict(
        f"{doc_id} changed since it was read — refusing to overwrite. "
        "Re-read it and reapply your update.",
        doc_id=doc_id, current=content_hash(existing),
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


_DATE_PREFIX = re.compile(r"^\d{4}-\d{2}-\d{2}-")


def target_key(doc_id: str | None, title: str | None) -> str:
  """Which theory a `record_theory` call was aiming at.

  Two calls hit the same theory when they name the same doc_id, or —
  before one exists — when their titles mint the same slug. Used to
  decide whether a refused call was later retried successfully or
  whether its content is simply gone.

  The minted date prefix is stripped, so the call that was refused
  before the document existed (which could only name a title) and the
  one that created it (which reports `theory/<date>-<slug>`) land on
  the same key. Without that, every refusal that the agent then fixed
  would be reported as a lost theory.
  """
  if doc_id:
    stem = str(doc_id).strip().split("/", 1)[-1]
    return _DATE_PREFIX.sub("", stem)
  if title:
    return slugify(str(title))
  return ""


@dataclass(frozen=True)
class TheoryWriteRecord:
  """One `record_theory` call and what it left on disk."""

  target: str
  persisted: bool
  detail: str


class TheoryLedger:
  """What every `record_theory` call in one hunt actually persisted.

  A call count is not evidence that anything was written down, and the
  first instrument built for that compared calls against the number of
  DISTINCT documents on disk — which the documented workflow (record
  open, then record the outcome) guarantees will differ even when
  nothing was lost. This counts calls against calls: every call either
  persisted a revision, or was refused and is named.

  A refusal the agent retried successfully is not a loss. `unresolved`
  is the number that matters: refused calls with no later successful
  write to the same theory. That is content the hunt believes it
  recorded and the knowledge base does not have.
  """

  def __init__(self) -> None:
    self.records: list[TheoryWriteRecord] = []
    self._written: dict[str, str] = {}

  def note_persist(self, target: str, digest: str) -> None:
    """Record a write verified present on disk."""
    target = target_key(target, None)
    self.records.append(TheoryWriteRecord(target, True, "persisted"))
    if target:
      self._written[target] = digest

  def note_refusal(self, target: str, detail: str) -> None:
    """Record a call that persisted nothing, and why."""
    self.records.append(
      TheoryWriteRecord(target_key(target, None), False, detail)
    )

  def wrote(self, target: str) -> str | None:
    """Digest this hunt last wrote for `target`, if any.

    Lets a conflict be attributed: if the document on disk is exactly
    what this hunt wrote a moment ago, the "other writer" is itself,
    and re-reading and retrying loses nobody's update.
    """
    return self._written.get(target_key(target, None))

  @property
  def calls(self) -> int:
    """Calls that reached the writer."""
    return len(self.records)

  @property
  def persisted(self) -> int:
    """Calls that left a revision on disk."""
    return sum(1 for r in self.records if r.persisted)

  def unresolved(self) -> list[TheoryWriteRecord]:
    """Refusals never followed by a successful write of that theory."""
    out = []
    for i, rec in enumerate(self.records):
      if rec.persisted:
        continue
      later = any(
        r.persisted and r.target == rec.target and rec.target
        for r in self.records[i + 1:]
      )
      if not later:
        out.append(rec)
    return out
