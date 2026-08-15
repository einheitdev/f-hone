"""Every `record_theory` call must leave something behind.

The theory loop is the only reason hunts compound, and it was losing
most of its writes. Measured on the 2026-08-14 22:33 cycle: 19 calls,
3 documents. The transcript says exactly where they went, and neither
cause was concurrency:

  10  rejected by the MCP layer before the tool ran — `'surface' is a
      required property`. The SDK builds a `{name: type}` tool schema
      into one where EVERY parameter is required, so an omitted
      optional field was a validation error. Eight consecutive calls
      died guessing which field was missing.
   4  compare-and-set CONFLICT, none of them a real conflict: two on a
      document that did not exist yet (the schema forced a `base_hash`
      on a CREATE, so the agent sent "n/a"), and two on a base_hash
      the tool itself had advertised — truncated to 16 characters in
      the response and compared for equality against the full 64.
   5  persisted, across 3 documents.

So the counting was wrong too. `theory_docs_written` vs calls cannot
come up equal even in a perfect hunt: the workflow records a theory
open and then closes it — two calls, one document. These tests pin the
writes-vs-calls form instead, and the ledger's `unresolved`: a refusal
the agent retried is not a loss, and one it did not is.
"""
from __future__ import annotations

import asyncio
import re

import pytest

from harness.kb.server import apply_record_theory, build_server
from harness.kb.theories import TheoryLedger, content_hash, theory_path

_BASE_HASH = re.compile(r"base_hash=([0-9a-f]+)")


def _kb(tmp_path):
  for sub in ("findings", "misses", "patterns", "theories"):
    (tmp_path / sub).mkdir(parents=True, exist_ok=True)
  return tmp_path


def _registered_schemas(kb_root):
  """The input schemas the MCP server actually publishes."""
  import mcp.types as mcp_types
  server = build_server(kb_root)["instance"]

  async def go():
    handler = server.request_handlers[mcp_types.ListToolsRequest]
    res = await handler(mcp_types.ListToolsRequest(method="tools/list"))
    return {t.name: t.inputSchema for t in res.root.tools}

  return asyncio.run(go())


def test_the_transport_refuses_nothing_the_tool_can_answer(tmp_path):
  """The schema the model sees must match what the tool actually needs.

  This is the majority of the loss and it is invisible from inside the
  tool: the rejection happens in the MCP layer, so `apply_record_theory`
  never runs and nothing it could report would have shown it.

  `required` is empty rather than [title, hypothesis] because the
  requirement is CONDITIONAL — an update needs neither — and a schema
  cannot say that. A missing title on a new theory is refused by the
  tool, which can name the theory, count the refusal and tell the
  agent what to do; the transport can do none of those. Measured: the
  23:40 hunt lost a call to `'title' is a required property` on an
  update whose title was already on disk.
  """
  schemas = _registered_schemas(_kb(tmp_path))
  schema = schemas["record_theory"]
  assert schema["required"] == [], (
    "a record_theory call is rejected before the tool runs, so the "
    "refusal cannot be attributed, counted, or explained"
  )
  # The optional ones must still be OFFERED — a schema that fixes the
  # rejection by dropping the fields would lose the content instead.
  for name in (
    "surface", "rationale", "falsification", "outcome", "status",
    "doc_id", "tests", "evidence", "base_hash",
  ):
    assert name in schema["properties"], name


def test_no_kb_tool_demands_an_optional_argument(tmp_path):
  """The same schema trap applies to every tool on this server."""
  schemas = _registered_schemas(_kb(tmp_path))
  assert schemas["search"]["required"] == ["query"]
  assert schemas["read"]["required"] == ["doc_id"]
  assert schemas["theories"]["required"] == []
  # `declare_red` genuinely needs both: a declaration without a case
  # names nothing, and one without a finding is the UNATTRIBUTED
  # entry the gate writes when it has to guess. `why` is optional.
  assert schemas["declare_red"]["required"] == ["case", "finding"]
  assert "why" in schemas["declare_red"]["properties"]


def _call(kb_root, ledger, **kw):
  return apply_record_theory(
    kb_root, kw, ledger=ledger
  )["content"][0]["text"]


def test_every_call_in_one_session_persists(tmp_path):
  """One agent, several theories, the workflow as the prompt states it.

  Before the fix this loses four of the seven calls: the two CREATEs
  carrying a placeholder base_hash, and the two updates that pass back
  the truncated base_hash the tool advertised.
  """
  kb_root = _kb(tmp_path)
  ledger = TheoryLedger()

  # 1. Open a theory. No doc_id yet, and — as the old schema forced —
  #    a placeholder in base_hash.
  first = _call(
    kb_root, ledger, title="conntrack reverse tuple",
    hypothesis="the reverse tuple is never installed",
    surface="conntrack", base_hash="n/a",
  )
  assert first.startswith("Created"), first
  doc_id = first.split()[1]
  advertised = _BASE_HASH.search(first).group(1)

  # 2. Close it, passing back exactly what the tool handed over.
  second = _call(
    kb_root, ledger, title="conntrack reverse tuple",
    hypothesis="the reverse tuple is never installed",
    surface="conntrack", doc_id=doc_id, status="refuted",
    outcome="both oracles agree", base_hash=advertised,
  )
  assert second.startswith("Updated"), second

  # 3. Amend it while still holding the ORIGINAL hash — the agent
  #    racing itself, which is the only writer in a single-hunt cycle.
  third = _call(
    kb_root, ledger, title="conntrack reverse tuple",
    hypothesis="the reverse tuple is never installed",
    surface="conntrack", doc_id=doc_id, status="refuted",
    outcome="both oracles agree; 12 cases", base_hash=advertised,
  )
  assert third.startswith("Updated"), third
  assert "re-applied" in third, (
    "a stale base_hash from the same hunt must be retried, and the "
    "agent must be told that is what happened"
  )

  # 4. A second theory, this time with an id the agent chose itself.
  fourth = _call(
    kb_root, ledger, title="vlan priority shift",
    hypothesis="priority is shifted one bit", surface="vlan",
    doc_id="2026-08-14-vlan-priority-shift", base_hash="n/a",
  )
  assert fourth.startswith("Created"), fourth
  fifth = _call(
    kb_root, ledger, title="vlan priority shift",
    hypothesis="priority is shifted one bit", surface="vlan",
    doc_id="2026-08-14-vlan-priority-shift", status="confirmed",
    outcome="reproduced", base_hash=_BASE_HASH.search(fourth).group(1),
  )
  assert fifth.startswith("Updated"), fifth

  assert ledger.calls == 5
  assert ledger.persisted == 5, [r.detail for r in ledger.records]
  assert ledger.unresolved() == []
  # Two documents from five calls: that is the workflow working, not
  # three lost writes.
  assert len(list((kb_root / "theories").glob("*.md"))) == 2
  latest = theory_path(kb_root, doc_id).read_text(encoding="utf-8")
  assert "12 cases" in latest
  assert "status: refuted" in latest


def test_a_refusal_before_the_document_exists_resolves_on_the_create(
  tmp_path
):
  """The refused call could only name a title; the create reports an id.

  These are the same theory and must key the same way, or every
  refusal the agent went on to fix reads as a lost theory and the
  step goes red on a hunt that lost nothing. That is the exact shape
  of the counter this fix replaces.
  """
  kb_root = _kb(tmp_path)
  ledger = TheoryLedger()
  ledger.note_refusal("", "")  # unnamed, and therefore never resolved
  _call(kb_root, ledger, title="conntrack drop path", hypothesis="bad")
  assert [r.target for r in ledger.unresolved()] == [""]

  ledger = TheoryLedger()
  ledger.note_refusal("conntrack-drop-path", "'surface' is required")
  out = _call(
    kb_root, ledger, title="conntrack drop path", hypothesis="h",
  )
  assert out.startswith(("Created", "OVERWROTE")), out
  assert ledger.unresolved() == [], [r.target for r in ledger.records]


def test_an_update_keeps_what_it_does_not_restate(tmp_path):
  """A write that persists and loses the content is still a loss.

  The theory IS the reasoning. An update carrying only the outcome
  used to replace the rationale and the falsification plan with
  "(not stated)" and report `Updated` — measured on a real hunt, and
  indistinguishable from a healthy write in every count there is.
  """
  kb_root = _kb(tmp_path)
  ledger = TheoryLedger()
  created = _call(
    kb_root, ledger, title="v6 ports honour both families",
    hypothesis="v6 TCP:80 reaches rule 5", surface="v6-activation",
    rationale="the docstring claims both families",
    falsification="send a v6 frame to 80 and read the action",
    tests="corpus/a.pkt",
  )
  doc_id = created.split()[1]

  out = _call(
    kb_root, ledger, doc_id=doc_id, status="refuted",
    outcome="all three probes hit their allow rule",
  )
  assert out.startswith("Updated"), out
  text = theory_path(kb_root, doc_id).read_text(encoding="utf-8")
  assert "the docstring claims both families" in text
  assert "send a v6 frame to 80" in text
  assert "corpus/a.pkt" in text
  assert "surface: v6-activation" in text
  assert "# v6 ports honour both families" in text
  assert "all three probes" in text
  assert "status: refuted" in text
  assert "(not stated)" not in text
  assert ledger.persisted == 2


def test_a_new_theory_still_needs_a_title_and_says_so(tmp_path):
  """The conditional half of the same rule, refused where it can be
  attributed and counted rather than in the transport."""
  ledger = TheoryLedger()
  out = _call(
    _kb(tmp_path), ledger, hypothesis="something", surface="nat",
  )
  assert "required for a NEW theory" in out, out
  assert ledger.persisted == 0
  assert len(ledger.unresolved()) == 1


def test_a_placeholder_base_hash_on_a_missing_document_creates_it(tmp_path):
  """A compare-and-set against nothing guards nothing."""
  kb_root = _kb(tmp_path)
  out = _call(
    kb_root, TheoryLedger(), title="fresh idea", hypothesis="h",
    doc_id="2026-08-14-fresh-idea", base_hash="deadbeefdeadbeefdead",
  )
  assert out.startswith("Created"), out
  assert theory_path(kb_root, "2026-08-14-fresh-idea").exists()


def test_a_foreign_writer_is_still_refused(tmp_path):
  """The concurrency guarantee must survive the fix.

  The retry above is safe only because the document on disk is the one
  THIS hunt wrote. When it is somebody else's, the write is refused,
  their content survives, and the refusal is recorded as a loss.
  """
  kb_root = _kb(tmp_path)
  mine = TheoryLedger()
  created = _call(
    kb_root, mine, title="shared idea", hypothesis="first",
  )
  doc_id = created.split()[1]
  stale = _BASE_HASH.search(created).group(1)

  # Another hunt, another ledger, lands its update first.
  theirs = TheoryLedger()
  _call(
    kb_root, theirs, title="shared idea", hypothesis="theirs",
    doc_id=doc_id,
  )

  out = _call(
    kb_root, mine, title="shared idea", hypothesis="mine",
    doc_id=doc_id, base_hash=stale,
  )
  assert out.startswith("CONFLICT"), out
  assert "theirs" in theory_path(kb_root, doc_id).read_text(encoding="utf-8")
  # And the refusal is not silent: it is a loss until it is retried.
  assert [r.persisted for r in mine.records] == [True, False]
  assert len(mine.unresolved()) == 1
  # The response must carry a base_hash that actually works, so the
  # retry costs one call rather than a shell-out to sha256sum.
  offered = _BASE_HASH.search(out).group(1)
  assert offered == content_hash(
    theory_path(kb_root, doc_id).read_text(encoding="utf-8")
  )
  retried = _call(
    kb_root, mine, title="shared idea",
    hypothesis="mine, merged with theirs", doc_id=doc_id,
    base_hash=offered,
  )
  assert retried.startswith("Updated"), retried
  assert mine.unresolved() == [], "a retried refusal is not a loss"


def test_a_conflict_without_a_doc_id_still_names_a_working_hash(tmp_path):
  """The refusal must name the document it refused, not guess at it.

  With no doc_id the id is minted from the title, so the refusing
  writer is the only party that knows which file it was — and a
  conflict message that cannot say what to pass next time sends the
  agent back to a shell to compute one.
  """
  kb_root = _kb(tmp_path)
  mine = TheoryLedger()
  created = _call(kb_root, mine, title="same title", hypothesis="first")
  doc_id, stale = created.split()[1], _BASE_HASH.search(created).group(1)
  _call(
    kb_root, TheoryLedger(), title="same title", hypothesis="theirs",
    doc_id=doc_id,
  )

  out = _call(
    kb_root, mine, title="same title", hypothesis="mine", base_hash=stale,
  )
  assert out.startswith("CONFLICT"), out
  assert "document is gone" not in out
  assert _BASE_HASH.search(out).group(1) == content_hash(
    theory_path(kb_root, doc_id).read_text(encoding="utf-8")
  )


def test_a_full_hash_is_advertised(tmp_path):
  """What the tool hands out must be what the tool accepts back."""
  kb_root = _kb(tmp_path)
  out = _call(kb_root, TheoryLedger(), title="t", hypothesis="h")
  digest = _BASE_HASH.search(out).group(1)
  assert len(digest) == 64, (
    "a truncated digest compared for equality against the full one "
    "refuses every honest update"
  )
  assert digest == content_hash(
    theory_path(kb_root, out.split()[1]).read_text(encoding="utf-8")
  )


@pytest.mark.parametrize("status,expect", [
  ("open", True), ("maybe", False),
])
def test_a_rejected_status_is_recorded_as_a_loss(tmp_path, status, expect):
  ledger = TheoryLedger()
  _call(_kb(tmp_path), ledger, title="t", hypothesis="h", status=status)
  assert ledger.persisted == (1 if expect else 0)
  assert bool(ledger.unresolved()) is not expect


def test_a_schema_rejected_call_is_attributed_to_its_theory():
  """The refusal the ledger cannot see, made visible by the pod.

  A call rejected by the MCP layer never reaches the kb, so the only
  record of it is the error tool result in the stream. It must count
  as a loss — unless the agent retried it, which is exactly what
  happened to eight of the ten in the measured hunt.
  """
  from claude_agent_sdk import (
    AssistantMessage, ToolResultBlock, ToolUseBlock, UserMessage,
  )
  from harness.agents.pod import HuntResult, absorb_message

  result, ledger, pending = HuntResult(), TheoryLedger(), {}
  name = "mcp__kb__record_theory"

  def call(tool_id, args, error):
    absorb_message(AssistantMessage(
      content=[ToolUseBlock(id=tool_id, name=name, input=args)],
      model="test",
    ), result, ledger, pending)
    absorb_message(UserMessage(content=[ToolResultBlock(
      tool_use_id=tool_id,
      content=[{"type": "text", "text": (
        "Input validation error: 'surface' is a required property"
        if error else "Created theory/x"
      )}],
      is_error=error or None,
    )]), result, ledger, pending)

  args = {"title": "t", "doc_id": "theory/2026-08-14-a"}
  call("t1", args, True)
  call("t2", args, True)
  assert result.tool_calls[name] == 2
  assert len(ledger.unresolved()) == 2
  assert "required property" in ledger.unresolved()[0].detail

  # The agent gets it right on the third attempt: same theory, so the
  # first two are no longer lost.
  ledger.note_persist("2026-08-14-a", "d" * 64)
  assert ledger.unresolved() == []

  # A different theory that never landed stays lost.
  call("t3", {"title": "another idea"}, True)
  assert [r.target for r in ledger.unresolved()] == ["another-idea"]
