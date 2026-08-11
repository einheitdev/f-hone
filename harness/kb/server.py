"""In-process MCP server exposing the knowledge base to the hunt agent.

Before this, prior knowledge reached the agent one way: a Solr query fired
once, before the hunt started, its results pasted into the system prompt. The
agent could not search again. If a hypothesis formed on turn 40 needed to
know whether it had been tried before, there was no way to ask.

These tools make the kb interactive. The agent searches when it has a
question, reads the document it found, lists what is still open, and records
its own theories as it goes — so the next hunt inherits the reasoning rather
than the conclusions alone.

Runs in-process (no subprocess, no IPC): tools close over a KnowledgeIndex
built at hunt start. Tool names reach the model namespaced by the server key
the hunt registers this under — see `pod.py` for the allowed_tools wiring.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

from claude_agent_sdk import create_sdk_mcp_server, tool

from .index import KnowledgeIndex
from .theories import (
  STATUSES, TheoryConflict, TheoryDraft, content_hash, write_theory,
)

SERVER_NAME = "kb"


def _text(body: str) -> dict[str, Any]:
  """Wrap a string in the MCP tool-result envelope."""
  return {"content": [{"type": "text", "text": body}]}


def build_server(kb_root: Path):
  """Create the kb MCP server bound to one knowledge base.

  Args:
    kb_root: Knowledge-base root directory.

  Returns:
    An McpSdkServerConfig ready to pass in `ClaudeAgentOptions.mcp_servers`.
  """
  # Built once per hunt: the index is a few hundred short documents, and a
  # stable snapshot keeps results consistent across a single investigation.
  # Theories the agent writes mid-hunt are appended to the live index below
  # so it can immediately find what it just recorded.
  index = KnowledgeIndex.load(kb_root)

  @tool(
    "search",
    "Search the knowledge base (findings, misses, patterns, theories) by "
    "keyword. Use this BEFORE forming a hypothesis to check whether it has "
    "already been investigated, and whenever you want prior work on a "
    "surface. Optional kind: finding|miss|pattern|theory. Optional status: "
    "e.g. open, fixed, confirmed, refuted.",
    {"query": str, "kind": str, "status": str, "limit": int},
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
    {"doc_id": str},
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
    {"status": str, "limit": int},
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
    "budget on the same idea.",
    {
      "title": str, "hypothesis": str, "surface": str, "rationale": str,
      "falsification": str, "outcome": str, "status": str, "doc_id": str,
      "tests": str, "evidence": str, "base_hash": str,
    },
  )
  async def record_theory(args: dict[str, Any]) -> dict[str, Any]:
    return apply_record_theory(kb_root, args, index=index)

  return create_sdk_mcp_server(
    name=SERVER_NAME,
    version="1.0.0",
    tools=[search, read, theories, record_theory],
  )


def tool_names(server_key: str = SERVER_NAME) -> list[str]:
  """Fully-qualified tool names for `ClaudeAgentOptions.allowed_tools`.

  Claude Code namespaces MCP tools as `mcp__<server key>__<tool>`, where the
  server key is the dict key under `mcp_servers` — not the server's own
  `name`. Keep the two identical (both `SERVER_NAME`) so this holds.
  """
  return [
    f"mcp__{server_key}__{name}"
    for name in ("search", "read", "theories", "record_theory")
  ]


def apply_record_theory(
  kb_root: Path, args: dict[str, Any], *, index=None
) -> dict[str, Any]:
  """Validate and persist one theory; return the MCP tool result.

  Split out of the tool closure so it can be tested directly. Reaching
  into a built MCP server to find the registered coroutine means the
  test breaks whenever the SDK reorganises its internals — and this
  logic (which response the agent gets back) is exactly the part that
  needs to stay covered.
  """
  status = str(args.get("status") or "open")
  if status not in STATUSES:
    return _text(
      f"status must be one of {', '.join(STATUSES)} (got {status!r})"
    )
  title = str(args.get("title") or "").strip()
  hypothesis = str(args.get("hypothesis") or "").strip()
  if not title or not hypothesis:
    return _text("Both title and hypothesis are required.")

  def _csv(key: str) -> tuple[str, ...]:
    raw = str(args.get(key) or "").strip()
    return tuple(p.strip() for p in raw.split(",") if p.strip())

  draft = TheoryDraft(
    title=title,
    hypothesis=hypothesis,
    surface=str(args.get("surface") or "unknown"),
    rationale=str(args.get("rationale") or "(not stated)"),
    falsification=str(args.get("falsification") or "(not stated)"),
    outcome=str(args.get("outcome") or "(open — not yet tested)"),
    status=status,
    tests=_csv("tests"),
    evidence=_csv("evidence"),
  )
  requested_id = args.get("doc_id") or None
  try:
    path, is_new = write_theory(
      kb_root, draft, doc_id=requested_id,
      expected_hash=(args.get("base_hash") or None),
    )
  except TheoryConflict as exc:
    return _text(
      f"CONFLICT: {exc} Another hunt updated this theory while you "
      "were working. Read it again, merge your finding into what is "
      "there now, and record it with the new base_hash."
    )
  except (OSError, ValueError) as exc:
    return _text(f"Could not write theory: {exc}")

  # Make it findable immediately, without rebuilding the whole index.
  if index is not None:
    from .index import _parse  # noqa: PLC0415 - local, not a public export
    fresh = _parse(path, "theory")
    if fresh is not None:
      index.docs = [d for d in index.docs if d.path != path] + [fresh]

  doc_id = f"theory/{path.stem}"
  digest = content_hash(path.read_text(encoding="utf-8"))
  if is_new:
    return _text(
      f"Created {doc_id} (status={status}, base_hash={digest[:16]}). "
      "Pass this doc_id to record_theory again when you have "
      "evidence, so the outcome lands on this theory instead of "
      "creating a second one."
    )
  if requested_id:
    return _text(
      f"Updated {doc_id} (status={status}, base_hash={digest[:16]})."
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
