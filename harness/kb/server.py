"""In-process MCP server exposing the knowledge base to the hunt agent.

Before this, prior knowledge reached the agent one way: a query fired
once, before the hunt started, its results pasted into the system prompt. The
agent could not search again. If a hypothesis formed on turn 40 needed to
know whether it had been tried before, there was no way to ask.

These tools make the kb interactive. The agent searches when it has a
question, reads the document it found, lists what is still open, and records
its own theories as it goes — so the next hunt inherits the reasoning rather
than the conclusions alone.

Runs in-process (no subprocess, no IPC): tools close over a KnowledgeIndex
opened at hunt start (`factory.open_index`: muninn when it is installed,
in-memory BM25 otherwise; the tools do not know which). Tool names reach
the model namespaced by the server key the hunt registers this under —
see `pod.py` for the allowed_tools wiring.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

from claude_agent_sdk import create_sdk_mcp_server, tool

from .factory import open_index
from .index import KnowledgeIndex
from .theories import (
  STATUSES, TheoryConflict, TheoryDraft, TheoryLedger, content_hash,
  hash_matches, load_theory, normalize_expected_hash, target_key,
  write_theory,
)

SERVER_NAME = "kb"


def _schema(
  properties: dict[str, dict[str, Any]], required: list[str]
) -> dict[str, Any]:
  """A JSON Schema for a tool's arguments, with a real `required` list.

  The SDK accepts either a `{name: type}` mapping or a full JSON
  Schema, and the mapping form is a trap: `create_sdk_mcp_server`
  builds it into `{"required": list(properties.keys())}` — EVERY
  parameter mandatory, including the ones the tool's own description
  calls optional. `record_theory` has eleven, so a model that omitted
  one — `surface`, say — was refused by the MCP layer before the tool
  ran at all. Measured on the 2026-08-14 22:33 hunt: 10 of 19
  `record_theory` calls died there, all of them 'X is a required
  property', and the harness counted them as calls that persisted
  nothing.

  So the schemas here are written out longhand. `required` is the
  short list it was always meant to be, and the descriptions are the
  ones the model reads when deciding what to send.
  """
  return {
    "type": "object", "properties": properties, "required": required,
  }


def _text(body: str) -> dict[str, Any]:
  """Wrap a string in the MCP tool-result envelope."""
  return {"content": [{"type": "text", "text": body}]}


_SEARCH_KEYWORD = (
  "Search the knowledge base (findings, misses, patterns, theories) by "
  "keyword. "
)
_SEARCH_SEMANTIC = (
  "Search the knowledge base (findings, misses, patterns, theories) by "
  "keyword or by meaning: name the identifiers you care about, or "
  "describe the behaviour in plain words — a document that says the "
  "same thing differently is still found. "
)


def build_server(
  kb_root: Path, *, ledger: TheoryLedger | None = None,
  index: KnowledgeIndex | None = None,
):
  """Create the kb MCP server bound to one knowledge base.

  Args:
    kb_root: Knowledge-base root directory.
    ledger: Optional per-hunt record of what each `record_theory` call
      persisted. The hunt passes one so it can report writes against
      calls instead of documents against calls, and so a conflict
      caused by this hunt's own earlier write can be told apart from
      one caused by another hunt.
    index: The knowledge index to serve. The hunt passes the one it
      briefed the agent from; without one it is opened here.

  Returns:
    An McpSdkServerConfig ready to pass in `ClaudeAgentOptions.mcp_servers`.
  """
  # Built once per hunt: the index is a few hundred short documents, and a
  # stable snapshot keeps results consistent across a single investigation.
  # Theories the agent writes mid-hunt are added to the live index below
  # so it can immediately find what it just recorded.
  if index is None:
    index = open_index(kb_root)

  @tool(
    "search",
    (_SEARCH_SEMANTIC if index.semantic else _SEARCH_KEYWORD)
    + "Use this BEFORE forming a hypothesis to check whether it has "
    "already been investigated, and whenever you want prior work on a "
    "surface. Optional kind: finding|miss|pattern|theory. Optional status: "
    "e.g. open, fixed, confirmed, refuted.",
    _schema({
      "query": {"type": "string", "description": "Search terms."},
      "kind": {
        "type": "string",
        "description": "finding|miss|pattern|theory. Optional.",
      },
      "status": {
        "type": "string",
        "description": "Filter by status, e.g. open. Optional.",
      },
      "limit": {
        "type": "integer", "description": "Max hits (default 10)."
      },
    }, ["query"]),
  )
  async def search(args: dict[str, Any]) -> dict[str, Any]:
    hits = index.search(
      str(args.get("query", "")),
      limit=int(args.get("limit") or 10),
      kind=(args.get("kind") or None),
      status=(args.get("status") or None),
    )
    if not hits:
      return _text("No matching documents.")
    lines = []
    for hit in hits:
      doc = hit.doc
      lines.append(
        f"[{doc.kind}] {doc.doc_id}"
        f"{' (' + doc.status + ')' if doc.status else ''}\n"
        f"  path: {doc.rel_path}\n"
        f"  {doc.excerpt(300)}"
      )
    return _text("\n\n".join(lines))

  @tool(
    "read",
    "Read one knowledge-base document in full, by its id (as returned by "
    "kb search) or its filename stem.",
    _schema({
      "doc_id": {
        "type": "string",
        "description": "Document id or filename stem.",
      },
    }, ["doc_id"]),
  )
  async def read(args: dict[str, Any]) -> dict[str, Any]:
    doc = index.get(str(args.get("doc_id", "")))
    if doc is None:
      return _text(
        f"No document {args.get('doc_id')!r}. Use search to find one."
      )
    return _text(f"# {doc.doc_id}\npath: {doc.rel_path}\n\n{doc.body}")

  @tool(
    "theories",
    "List recorded theories, newest first. Pass status=open to see "
    "hypotheses a previous hunt left unfinished — continuing one of those "
    "is usually more valuable than inventing a fresh hypothesis. "
    "status=refuted shows ideas already ruled out; do not re-test them.",
    _schema({
      "status": {
        "type": "string",
        "description": "open|confirmed|refuted. Optional; all if unset.",
      },
      "limit": {
        "type": "integer", "description": "Max theories (default 20)."
      },
    }, []),
  )
  async def theories(args: dict[str, Any]) -> dict[str, Any]:
    status = args.get("status") or None
    limit = int(args.get("limit") or 20)
    docs = index.by_kind("theory", status=status)[:limit]
    if not docs:
      return _text(
        f"No theories recorded{' with status ' + status if status else ''}."
      )
    return _text("\n\n".join(
      f"{d.doc_id} [{d.status or 'unknown'}]\n  {d.title}\n  {d.excerpt(200)}"
      for d in docs
    ))

  @tool(
    "record_theory",
    "Record a hypothesis, or update one you have been testing. Write the "
    "theory BEFORE testing it (status=open), then call again with the same "
    "doc_id and status=confirmed or refuted once you have evidence. A "
    "refuted theory is a real result — it stops the next hunt wasting its "
    "budget on the same idea. A new theory needs title and hypothesis; an "
    "update needs only doc_id plus the fields that change, and carries "
    "everything else over.",
    _schema({
      "title": {
        "type": "string",
        "description": (
          "One-line name for the hypothesis. Required for a NEW "
          "theory; carried over when you pass a doc_id."
        ),
      },
      "hypothesis": {
        "type": "string",
        "description": (
          "The claim, in one or two sentences. Required for a NEW "
          "theory; carried over when you pass a doc_id."
        ),
      },
      "surface": {
        "type": "string",
        "description": "Area under test, e.g. conntrack, nat, vlan.",
      },
      "rationale": {
        "type": "string", "description": "Why it is plausible."
      },
      "falsification": {
        "type": "string", "description": "How you intend to falsify it."
      },
      "outcome": {
        "type": "string",
        "description": "What the test showed. Leave unset while open.",
      },
      "status": {
        "type": "string", "enum": list(STATUSES),
        "description": "open (default), confirmed or refuted.",
      },
      "doc_id": {
        "type": "string",
        "description": (
          "Existing theory to update, as returned by a previous call. "
          "Omit to mint a new one."
        ),
      },
      "tests": {
        "type": "string", "description": "Comma-separated case paths."
      },
      "evidence": {
        "type": "string", "description": "Comma-separated evidence refs."
      },
      "base_hash": {
        "type": "string",
        "description": (
          "The base_hash a previous call returned for this doc_id. "
          "Optional: it only asks to be told if somebody else changed "
          "the theory in the meantime. Omit it if you do not have one."
        ),
      },
    }, []),
  )
  async def record_theory(args: dict[str, Any]) -> dict[str, Any]:
    return apply_record_theory(kb_root, args, index=index, ledger=ledger)

  @tool(
    "declare_red",
    "Declare a corpus case that FAILS ON PURPOSE, naming the finding "
    "it reproduces. Call this in the same breath as writing the .pkt "
    "— a reproducer for an open finding is evidence and must keep "
    "failing, but an UNDECLARED failure makes the whole corpus "
    "unusable as a baseline, and the selftest then refuses to measure "
    "detection at all. One undeclared case costs the entire cycle its "
    "detection number. This does not make the case pass and does not "
    "hide it: every case written during this hunt is re-run at the "
    "end on the host with both oracles, and a declaration for a case "
    "that PASSES is withdrawn and reported.",
    _schema({
      "case": {
        "type": "string",
        "description": "The .pkt filename (or its path under the kb).",
      },
      "finding": {
        "type": "string",
        "description": (
          "The finding it reproduces, as `finding/<id>`. Write the "
          "finding first if there is not one yet — a red case nobody "
          "has written up is as likely to be a wrong expectation as a "
          "real bug."
        ),
      },
      "why": {
        "type": "string",
        "description": (
          "What makes this entry stale: the change that would make "
          "the case start passing."
        ),
      },
    }, ["case", "finding"]),
  )
  async def declare_red(args: dict[str, Any]) -> dict[str, Any]:
    from ..reproducers import declare
    _, message = declare(
      kb_root,
      str(args.get("case", "")),
      str(args.get("finding", "")),
      str(args.get("why", "")),
    )
    return _text(message)

  return create_sdk_mcp_server(
    name=SERVER_NAME,
    version="1.0.0",
    tools=[search, read, theories, record_theory, declare_red],
  )


def tool_names(server_key: str = SERVER_NAME) -> list[str]:
  """Fully-qualified tool names for `ClaudeAgentOptions.allowed_tools`.

  Claude Code namespaces MCP tools as `mcp__<server key>__<tool>`, where the
  server key is the dict key under `mcp_servers` — not the server's own
  `name`. Keep the two identical (both `SERVER_NAME`) so this holds.
  """
  return [
    f"mcp__{server_key}__{name}"
    for name in (
      "search", "read", "theories", "record_theory", "declare_red",
    )
  ]


def apply_record_theory(
  kb_root: Path, args: dict[str, Any], *, index=None,
  ledger: TheoryLedger | None = None,
) -> dict[str, Any]:
  """Validate and persist one theory; return the MCP tool result.

  Split out of the tool closure so it can be tested directly. Reaching
  into a built MCP server to find the registered coroutine means the
  test breaks whenever the SDK reorganises its internals — and this
  logic (which response the agent gets back) is exactly the part that
  needs to stay covered.
  """
  target = target_key(args.get("doc_id"), args.get("title"))

  def refuse(body: str) -> dict[str, Any]:
    """Answer the agent AND record that nothing was persisted."""
    if ledger is not None:
      ledger.note_refusal(target, body.split("\n", 1)[0][:160])
    return _text(body)

  requested_id = args.get("doc_id") or None
  # An update inherits what it does not restate. A theory is mostly
  # reasoning, and a second call carrying only the outcome used to
  # replace the rationale and the falsification plan with
  # "(not stated)" — a write that persisted, counted clean, and lost
  # the content anyway. Measured on the 2026-08-14 23:40 hunt.
  prior = load_theory(kb_root, requested_id) if requested_id else None

  def field(key: str, fallback: str) -> str:
    given = str(args.get(key) or "").strip()
    if given:
      return given
    return getattr(prior, key) if prior is not None else fallback

  status = field("status", "open")
  if status not in STATUSES:
    return refuse(
      f"status must be one of {', '.join(STATUSES)} (got {status!r})"
    )
  title = field("title", "")
  hypothesis = field("hypothesis", "")
  if not title or not hypothesis:
    return refuse(
      "Both title and hypothesis are required for a NEW theory. "
      "To update one, pass its doc_id and only the fields that "
      "change — everything else is carried over."
    )

  def _csv(key: str) -> tuple[str, ...]:
    raw = str(args.get(key) or "").strip()
    if not raw:
      return getattr(prior, key) if prior is not None else ()
    return tuple(p.strip() for p in raw.split(",") if p.strip())

  draft = TheoryDraft(
    title=title,
    hypothesis=hypothesis,
    surface=field("surface", "unknown"),
    rationale=field("rationale", "(not stated)"),
    falsification=field("falsification", "(not stated)"),
    outcome=field("outcome", "(open — not yet tested)"),
    status=status,
    tests=_csv("tests"),
    evidence=_csv("evidence"),
  )
  expected = normalize_expected_hash(args.get("base_hash"))
  note = ""
  try:
    path, is_new = write_theory(
      kb_root, draft, doc_id=requested_id, expected_hash=expected,
    )
  except TheoryConflict as exc:
    # A conflict with WHOM? Within one hunt the agent is the only
    # writer, so the usual answer is "with its own previous write" —
    # it is holding a base_hash from two updates ago. Refusing that
    # protects nobody and drops the write, which is how a hunt loses
    # the outcome of a theory it had already opened. Re-read, confirm
    # the document on disk is exactly what this hunt last wrote, and
    # retry. If it is anything else, another writer is real and the
    # refusal stands.
    current = exc.current or None
    conflicted_id = exc.doc_id or requested_id or ""
    mine = (
      ledger.wrote(target_key(conflicted_id, title))
      if ledger is not None else None
    )
    if current is not None and mine is not None and hash_matches(
      current, mine
    ):
      try:
        path, is_new = write_theory(
          kb_root, draft, doc_id=conflicted_id or requested_id,
          expected_hash=current,
        )
      except (TheoryConflict, OSError, ValueError) as retry_exc:
        return refuse(f"CONFLICT: {retry_exc}")
      note = (
        " (your base_hash was stale — it named an earlier revision "
        "this same hunt wrote, so the update was re-applied to the "
        "current document rather than dropped)"
      )
    else:
      return refuse(
        f"CONFLICT: {exc} The document on disk is not the revision "
        "your base_hash names, and it was not written by this hunt. "
        "Read it again, merge your finding into what is there now, "
        "and record it with base_hash="
        f"{current or '(document is gone)'}. Nothing was written."
      )
  except (OSError, ValueError) as exc:
    return refuse(f"Could not write theory: {exc}")

  # Make it findable immediately, without rebuilding the whole index.
  if index is not None:
    from .index import _parse  # noqa: PLC0415 - local, not a public export
    fresh = _parse(path, "theory")
    if fresh is not None:
      index.add(fresh)

  doc_id = f"theory/{path.stem}"
  # Read the document BACK and hash what is on disk. The digest handed
  # to the agent is then a fact about the filesystem, and the ledger's
  # "persisted" count is too — not a claim by the code that just tried
  # to write.
  digest = content_hash(path.read_text(encoding="utf-8"))
  if ledger is not None:
    ledger.note_persist(target_key(doc_id, title), digest)
  if is_new:
    return _text(
      f"Created {doc_id} (status={status}, base_hash={digest}){note}. "
      "Pass this doc_id to record_theory again when you have "
      "evidence, so the outcome lands on this theory instead of "
      "creating a second one."
    )
  if requested_id:
    return _text(
      f"Updated {doc_id} (status={status}, base_hash={digest}){note}."
    )
  # No doc_id given, yet a document was already there: the minted id
  # collided with an existing theory and its contents have just been
  # replaced. Silence here is how a hunt loses work it thinks it saved.
  return _text(
    f"OVERWROTE the existing theory {doc_id} (status={status}). No "
    "doc_id was given, so the id was minted from the title and it "
    "matched a theory that already existed. If you meant to record a "
    "DIFFERENT hypothesis, re-record it under a distinct title — the "
    "previous contents of this document are gone."
  )
