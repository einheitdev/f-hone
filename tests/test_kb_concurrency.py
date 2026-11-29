"""Two hunts sharing one knowledge base must not clobber each other.

Parallel hunts are the point of this: they share a kb, and
`record_theory` does a read-modify-write on a file. Before this, two
writers could interleave (one update silently lost) and a reader could
observe a half-written document. Neither failure announces itself,
which is the class this whole harness exists to eliminate — so the
guarantees are tested by racing real processes rather than asserted.
"""
from __future__ import annotations

import multiprocessing as mp
from pathlib import Path

import pytest

from harness.kb.theories import (
  TheoryConflict, TheoryDraft, content_hash, theory_path, write_theory,
)

_WRITERS = 6
_ROUNDS = 30
# Large enough that a truncate-then-write is not atomic in
# practice. With a few hundred bytes the whole write lands in
# one scheduler slice and the race never shows — a test that
# passes with the fix removed proves nothing, so this payload
# was sized until the unfixed version reliably failed.
_PAYLOAD = "x" * 600_000


def _hammer(kb_root: str, worker: int) -> None:
  """Write the same theory many times from one process."""
  for i in range(_ROUNDS):
    write_theory(
      Path(kb_root),
      TheoryDraft(
        title="contended theory",
        hypothesis=f"worker {worker} round {i} " + _PAYLOAD,
        status="open",
      ),
    )


def _read_hammer(kb_root: str, path: str, out) -> None:
  """Read the same theory many times, reporting any torn read."""
  torn = 0
  for _ in range(_ROUNDS * 40):
    try:
      text = Path(path).read_text(encoding="utf-8")
    except FileNotFoundError:
      continue
    # Every complete document has frontmatter and a body heading. An
    # EMPTY read counts too, and is in fact the common torn state:
    # truncate-then-write leaves the file empty for the window between
    # the two. Skipping empty reads (as this first did) hides exactly
    # the failure being tested.
    if not (text.startswith("---\n") and "\n# " in text):
      torn += 1
  out.put(torn)


def test_concurrent_writers_never_leave_a_torn_document(tmp_path):
  """Racing writers plus racing readers: no reader sees a partial file."""
  (tmp_path / "theories").mkdir(parents=True)
  seed_path, _ = write_theory(
    tmp_path, TheoryDraft(title="contended theory", hypothesis="seed")
  )

  ctx = mp.get_context("spawn")
  out = ctx.Queue()
  procs = [
    ctx.Process(target=_hammer, args=(str(tmp_path), w))
    for w in range(_WRITERS)
  ]
  reader = ctx.Process(
    target=_read_hammer, args=(str(tmp_path), str(seed_path), out)
  )
  reader.start()
  for p in procs:
    p.start()
  for p in procs:
    p.join(60)
  reader.join(60)

  assert all(p.exitcode == 0 for p in procs), (
    [p.exitcode for p in procs]
  )
  assert reader.exitcode == 0
  assert out.get(timeout=10) == 0, "a reader observed a torn document"

  final = seed_path.read_text(encoding="utf-8")
  assert final.startswith("---\n")
  assert "\n# contended theory" in final
  # Exactly one document, not one per writer.
  assert len(list((tmp_path / "theories").glob("*.md"))) == 1


def test_compare_and_set_refuses_a_lost_update(tmp_path):
  """The read-modify-write hazard, made visible instead of silent."""
  path, _ = write_theory(
    tmp_path, TheoryDraft(title="shared", hypothesis="original")
  )
  doc_id = f"theory/{path.stem}"
  seen = content_hash(path.read_text(encoding="utf-8"))

  # Another hunt updates it first.
  write_theory(
    tmp_path, TheoryDraft(title="shared", hypothesis="theirs"),
    doc_id=doc_id,
  )

  # Ours, based on the stale read, must be refused rather than land.
  with pytest.raises(TheoryConflict):
    write_theory(
      tmp_path, TheoryDraft(title="shared", hypothesis="mine"),
      doc_id=doc_id, expected_hash=seen,
    )
  assert "theirs" in path.read_text(encoding="utf-8")


def test_compare_and_set_succeeds_on_a_fresh_read(tmp_path):
  path, _ = write_theory(
    tmp_path, TheoryDraft(title="shared", hypothesis="original")
  )
  doc_id = f"theory/{path.stem}"
  fresh = content_hash(path.read_text(encoding="utf-8"))
  write_theory(
    tmp_path, TheoryDraft(title="shared", hypothesis="updated"),
    doc_id=doc_id, expected_hash=fresh,
  )
  assert "updated" in path.read_text(encoding="utf-8")


def test_creating_a_new_theory_needs_no_prior_hash(tmp_path):
  path, is_new = write_theory(
    tmp_path, TheoryDraft(title="brand new", hypothesis="h"),
    expected_hash=content_hash(""),
  )
  assert is_new
  assert theory_path(tmp_path, f"theory/{path.stem}") == path


def test_record_theory_reports_a_conflict_instead_of_clobbering(tmp_path):
  """The MCP surface must expose the same guarantee, not just the
  library — the agent is the concurrent writer."""
  from harness.kb.server import apply_record_theory
  from harness.kb.theories import content_hash

  def call(**kw):
    return apply_record_theory(tmp_path, kw)["content"][0]["text"]

  created = call(title="shared idea", hypothesis="first")
  assert created.startswith("Created"), created
  path = list((tmp_path / "theories").glob("*.md"))[0]
  doc_id = f"theory/{path.stem}"
  stale = content_hash(path.read_text(encoding="utf-8"))

  # A second hunt lands its update first.
  call(title="shared idea", hypothesis="theirs", doc_id=doc_id)

  out = call(
    title="shared idea", hypothesis="mine", doc_id=doc_id,
    base_hash=stale,
  )
  assert out.startswith("CONFLICT"), out
  assert "theirs" in path.read_text(encoding="utf-8")
