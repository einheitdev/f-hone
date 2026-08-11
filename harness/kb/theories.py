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

import re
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
  today: date | None = None,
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

  Raises:
    ValueError: If `draft.status` is not one of STATUSES.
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
  is_new = not path.exists()

  # Preserve the original creation date when updating an existing theory:
  # `created` is what tells the next reader how long this has been open.
  created = stamp
  if path.exists():
    for line in path.read_text(encoding="utf-8").splitlines():
      if line.startswith("created:"):
        created = line.split(":", 1)[1].strip() or stamp
        break

  path.write_text(
    _TEMPLATE.format(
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
    ),
    encoding="utf-8",
  )
  return path, is_new
