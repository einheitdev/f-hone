"""Agent pod — claude-agent-sdk driven bug hunt.

Adapted from fwl-test-agent's --explore mode. Each pod is one
multi-turn Claude session with Read/Bash/Write tools enabled, given
a target .fw file (or directory) and a knowledge-base root, and told
to find bugs using the hypothesis -> test -> classify loop from
F_SECURITY_HARNESS.md.

The pod writes findings/misses/corpus directly to the kb (via Bash:
`hone` is on PATH, but the agent typically just writes markdown
files directly using the format spec in HONE_REPO_DESIGN.md).

Auth piggybacks on the user's Claude Code subscription — no API
key, no separate billing.

On the SDK
----------
This runs on `claude-agent-sdk`, the maintained successor to
`claude-code-sdk`. The old package is frozen at 0.0.25 and its
in-process MCP server no longer connects to a current Claude Code
CLI — the hunt died at startup with "Failed to connect SDK MCP
server: AbortError", taking the entire kb/theory memory with it. It
also left `mcp` unpinned, so a fresh install resolved to mcp 2.x,
whose low-level API dropped the `Server.list_tools()` the old SDK
calls. `claude-agent-sdk` fixes both: it constrains `mcp<2` itself,
and its MCP transport speaks the current CLI's protocol.

The rename is mechanical — the old `ClaudeCodeOptions` is this SDK's
`ClaudeAgentOptions`; `query`, `tool`, and `create_sdk_mcp_server`
keep their signatures. The old message-parser monkeypatch is gone
with it: it existed to swallow unknown stream events, and this SDK
models `StreamEvent` and `RateLimitEvent` as first-class message
types, so there is nothing left to swallow.
"""
from __future__ import annotations
import time
from dataclasses import dataclass, field
from pathlib import Path


try:
  from claude_agent_sdk import (
    AssistantMessage,
    ClaudeAgentOptions,
    ResultMessage,
    TextBlock,
    ToolResultBlock,
    UserMessage,
    query,
  )
except ImportError as exc:
  raise ImportError(
    "claude-agent-sdk not installed. Run: pip install claude-agent-sdk"
  ) from exc


_DEFAULT_MODEL = "claude-opus-4-7"


_HUNT_SYSTEM_PROMPT = """You are a security agent hunting for bugs
in FWL programs and the FWL compiler. You have full Read/Bash/Write
access from the working directory.

Your goal each round: find programs and packets where the FWL
implementation does the wrong thing, where "wrong" means:

A. The interpreter and the BPF runtime disagree on the action for
   the same packet (compiler bug — most common).
B. The analyzer accepts a program the spec says is invalid, or
   rejects one the spec says is valid (analyzer bug).
C. The runtime semantics differ from what the rule's natural-language
   intent would suggest (user-rule bug — for finding bugs in user
   programs, not just the compiler).

The specs are at:
  ../f/docs/FWL_V04_SPEC.md     Language semantics (authoritative, current)
  ../f/docs/PKT_V02_SPEC.md     Test case format
  (FWL_V01/V02 and PKT_V01 are superseded — read them only for history.)

The v0.4 surface is where the bugs plausibly are: conntrack, VLAN,
IPv6, NAT (masquerade/SNAT/DNAT), zones and `redirect`, multi-def, and
the automatic pipeline splitter. Earlier constructs have been fuzzed
hard for months; the newest ones have not.

The implementation is at ../f/fwl/fwl/. Read it. Look for thin
abstractions, recent fixes, places where parser/analyzer/interpreter/
emitter make independent decisions that could drift.

BUT THE COMPILER IS ONE COMPONENT OF A PRODUCT, and it is the only one
this harness has ever examined. Read ../f-hone/docs/F_SYSTEM_PRIMER.md
before choosing where to hunt. It covers the daemon (fd), the CLI, the
API, the contracts between daemon and compiler, what the C++ test
suite does NOT cover, and what past bugs actually looked like. The
short version: the Phase-2 soak found all three of its bugs in the
daemon's hard-coded contracts, hardware validation found seven more of
which six were invisible to software-only testing, and four of those
ten were "a component that exists, is unit tested, and is never called
by anything". None of that is reachable by a .pkt case, and none of it
has ever been looked at from here.

Two tools give you views the packet oracles cannot:
  hone emit <policy.fw> --side-by-side --fwl-src ../f/fwl
      the C the compiler actually generates, for reading against the
      policy and the spec
  hone artifact-check --corpus <dir> --fwl-src ../f/fwl
      structural invariants over that C

You have knowledge-base tools:

  mcp__kb__search <query>          prior findings/misses/patterns/theories
  mcp__kb__read <doc_id>           read one document in full
  mcp__kb__theories status=open    hypotheses a previous hunt left open
  mcp__kb__record_theory ...       write a hypothesis down; update its outcome
  mcp__kb__declare_red ...         declare a .pkt that fails ON PURPOSE

Start every hunt this way:
1. `mcp__kb__theories status=open`. If an open theory fits the target,
   CONTINUE IT rather than inventing a new one — a half-tested hypothesis
   with reasoning attached is worth more than a fresh guess.
2. `mcp__kb__theories status=refuted` before committing to an idea of your
   own. Re-testing a ruled-out theory is the biggest waste of a hunt.
3. `mcp__kb__search` the surface you are about to probe. If a finding
   already describes the behavior, you are on known ground — move on.

Workflow per hypothesis:
1. Form a hypothesis. State it in one sentence.
2. `mcp__kb__record_theory` it with status=open, including how you intend
   to falsify it. Do this BEFORE step 3. Keep the doc_id it returns.
3. Write a candidate .pkt to <kb>/corpus/from_hunt/<descriptive>.pkt.
4. Test it (see HOW TO RUN FWL below).
5. `mcp__kb__record_theory` again with the same doc_id and
   status=confirmed or status=refuted, with the evidence.
6. Inspect:
   - PASS = no bug visible. Try another hypothesis.
   - interpreter fail / bpf fail with same actual value = expected
     was wrong; this is a miss, not a bug.
   - interpreter and bpf disagree = REAL BUG.
7. Document every real bug as a finding under <kb>/findings/, every
   solid miss under <kb>/misses/. Use the format from
   ../f-hone/docs/HONE_REPO_DESIGN.md (YAML frontmatter + markdown
   body).
8. Promote real-bug .pkt cases to <kb>/corpus/from_hunt/<date>/ so
   the next regression run picks them up.
9. If the case FAILS on purpose — a reproducer for a finding that is
   still open — call `mcp__kb__declare_red` with its filename and the
   finding id, in the same breath as writing it.

WHY STEP 9 IS NOT PAPERWORK. The knowledge-base corpus is an evidence
store, not a passing suite, so a reproducer for an open finding has to
keep failing; deleting it to get a green run would delete the
evidence. But a baseline with UNEXPLAINED failures cannot measure
anything — every planted-defect mutant inherits the failure, so a
survivor and a catch become indistinguishable, and `hone selftest`
therefore refuses to measure detection at all against a corpus that is
not green. One undeclared red case costs the entire detection number
for the cycle: the most expensive measurement in the harness reports
nothing, for a reason that has nothing to do with what it measures.
This has happened twice.

Declaring is not a way to make a failure go away, and you cannot use
it as one. Every .pkt written or changed during this session is re-run
when the hunt ends, on the host where BOTH oracles work, and:
  - a red case you did not declare is declared for you, and the hunt
    step goes RED naming it — and if no finding in the knowledge base
    names the case, the entry says UNATTRIBUTED, which is a worse
    result for you than declaring it yourself;
  - a case you DID declare that turns out to pass has its declaration
    withdrawn and the hunt step goes red for that too.
So declare the ones that genuinely fail, file the finding they belong
to, and delete a .pkt whose expectation was simply wrong rather than
leaving it behind as a "reproducer" for nothing.

HOW TO RUN FWL. There is no `fwl` on PATH and no virtualenv inside the
compiler checkout. From the FWL package directory, invoke the CLI
through its `main()` — `python3 -m fwl.cli` has no __main__ guard and
exits silently with no output, which looks exactly like a passing run:

  cd ../f/fwl && PYTHONPATH=. python3 -c "from fwl.cli import main; main()" \\
      test <path-to-.pkt-or-directory>

Verify that prints per-case output before you trust any result from it.

Stopping criteria:
- 3+ real bugs found, OR
- 30+ iterations with no new finding, OR
- diminishing-returns judgment.

When you stop, summarize what surfaces you covered and what classes
of bugs you ruled out. Even null findings have value — they tell us
the corpus already covers that area.

Be deliberate. Don't shotgun cases — each one should test a specific
hypothesis you can articulate. The bug HAS to be in the
implementation or the spec, not in your hypothesis.

A NOTE ON WHAT COUNTS AS EVIDENCE. The bpf oracle SKIPS silently when
BPF_PROG_RUN is unavailable (not root, or kernel.unprivileged_bpf_disabled
set), and a skipped oracle does not fail a case — so `fwl test` can print
"N/N cases passed" while only ONE oracle actually ran. A pass line is not
proof of agreement. Check the per-oracle status lines: if bpf says `skip`,
you have no differential signal at all for that case, and you should say
so rather than reporting the surface as clean.

Begin by reading recent git log of ../f, the four implementation
modules (parser/analyzer/interpreter/emitter), and — via `kb search` /
`kb theories` — the prior work on your target, to avoid re-discovering known
bugs."""


@dataclass
class HuntResult:
  """Aggregate outcome of one `hone hunt` invocation."""
  total_cost_usd: float = 0.0
  turns: int = 0
  context_items: int = 0
  # Tool name -> call count. The kb entries are the only quantitative
  # evidence that the memory loop was actually used; a hunt that never
  # calls `record_theory` leaves nothing for the next hunt to continue,
  # and that fact should show up in the summary rather than in a
  # transcript nobody re-reads.
  tool_calls: dict[str, int] = field(default_factory=dict)
  # True when the run ended by exhausting its turn budget.
  hit_turn_limit: bool = False
  # Theory DOCUMENTS created or modified on disk during the run. Not
  # the same number as the `record_theory` call count, and the
  # difference is the point: a call that returns CONFLICT, or is
  # rejected for a bad status, still counts as a call. The first
  # daemon hunt made 18 calls and left 3 documents, and the summary
  # said 18. A tool-call count is not evidence that anything was
  # written down.
  theory_docs_written: int = 0
  # Calls that left a REVISION on disk, verified by reading the file
  # back. This is the number to compare against the call count:
  # documents-vs-calls cannot be equal even in a perfect hunt, because
  # the workflow records a theory open and then closes it — two calls,
  # one document. A red line that a correct hunt can never clear is
  # the same defect as a green one that means nothing.
  theory_writes_persisted: int = 0
  # Refused calls with no later successful write of the same theory:
  # content the agent believes it recorded and the kb does not have.
  # Each entry is (theory, reason). A refusal the agent noticed and
  # retried is not a loss and is not listed here.
  theory_losses: list[tuple[str, str]] = field(default_factory=list)

  @property
  def kb_calls(self) -> dict[str, int]:
    """Just the knowledge-base tool calls, unprefixed."""
    return {
      name.split("__")[-1]: n
      for name, n in self.tool_calls.items()
      if name.startswith("mcp__kb__")
    }


def _format_context(prior_items: list[dict]) -> str:
  """Render prior findings/misses/patterns as agent context.

  The items come from the knowledge index (`kb.context.prior_items`):
  first the documents closest to the target by text, then the newest
  ones for its protocols and built-ins. Format keeps each item compact
  — id, type, summary, severity, pattern_tags. Body is omitted; the
  agent can read the document through the kb tools if it wants more.
  """
  if not prior_items:
    return (
      "No prior findings/misses in the knowledge base for the target's "
      "feature surface yet. You're hunting fresh ground.\n"
    )
  lines = [
    "Prior findings/misses/patterns relevant to this target. Use as "
    "context — don't re-test hypotheses already in the misses list, "
    "and look for recurrences of patterns already documented. Items "
    "marked `closest` were ranked by similarity to the target; the "
    "rest share its protocols/built-ins, newest first:\n"
  ]
  for item in prior_items:
    item_id = item.get("id", "?")
    item_type = item.get("type", "?")
    summary = (item.get("summary", "") or "").strip().split("\n", 1)[0]
    severity = item.get("severity", "")
    tags = item.get("pattern_tags", []) or []
    line = f"- [{item_type}] {item_id}"
    if item.get("why") == "closest":
      line += "  (closest)"
    if severity:
      line += f"  severity={severity}"
    if tags:
      line += f"  patterns={','.join(tags)}"
    if summary:
      line += f"\n    {summary[:200]}"
    lines.append(line)
  return "\n".join(lines) + "\n"


def _oracle_availability_note() -> str:
  """Tell the agent, up front, whether it can get a second oracle here.

  The base prompt teaches the agent to distrust a `skip`, but that only
  helps once it has already spent turns chasing a divergence it was
  never able to observe. Unprivileged, EVERY bpf result on this host is
  a skip — so the honest thing is to say so before the hunt starts and
  point it at the classes of bug that are still falsifiable.
  """
  import os
  try:
    sysctl = Path(
      "/proc/sys/kernel/unprivileged_bpf_disabled"
    ).read_text().strip()
  except OSError:
    sysctl = "0"
  if os.geteuid() == 0 or sysctl == "0":
    return (
      "\n\nORACLE STATUS: both oracles are available on this host — "
      "BPF_PROG_RUN can run, so interpreter-vs-bpf divergence is "
      "observable and is your highest-value bug class."
    )
  return (
    "\n\nORACLE STATUS: the BPF oracle CANNOT run on this host "
    f"(uid={os.geteuid()}, unprivileged_bpf_disabled={sysctl}). Every "
    "`fwl test` you run will report bpf `skip`. You therefore cannot "
    "observe interpreter-vs-bpf divergence at all in this session — do "
    "not spend the budget hunting for it, and do not report a surface "
    "as clean on the strength of a single-oracle pass. What IS "
    "falsifiable here: analyzer bugs (accepts what the spec forbids, "
    "or rejects what it allows), spec contradictions, interpreter "
    "behavior that disagrees with the spec's stated semantics, and "
    "emitted-C inspection via `fwl compile`. Record theories about "
    "divergence for a privileged run to settle later."
  )


def _load_focus_prompt(focus: str | None) -> str:
  """Return the named hunt-focus prompt block, or "" when none.

  Focus prompts live in `harness/agents/prompts/<focus>.md` (e.g.
  `nat-bypass`, `conntrack-poisoning`, `checksum-corruption`); they
  narrow a hunt onto one bug class by appending targeted guidance to the
  base system prompt."""
  if not focus:
    return ""
  path = Path(__file__).parent / "prompts" / f"{focus}.md"
  if not path.exists():
    raise FileNotFoundError(
      f"unknown hunt focus '{focus}' (no {path.name} in prompts/)"
    )
  return (
    "# SCOPE OF THIS HUNT\n\nThis hunt is scoped to one bug class.\n"
    "Work inside it: your theories and test cases should be about\n"
    "this, and if you find yourself drifting to another surface, say\n"
    "so explicitly and come back. Everything after this section is\n"
    "general method, not a competing set of targets.\n\n"
    + path.read_text(encoding="utf-8")
    + "\n\n---\n\n"
  )


_RECORDING_RULE = """\
# THE ONE RULE THAT IS NOT OPTIONAL

Every hypothesis you test must be written down with
`mcp__kb__record_theory` BEFORE you test it, and updated with its
outcome after. Not a summary at the end — a call to the tool, before
the first command you run against that idea, and another when you know
the answer.

This is the entire mechanism by which hunts compound. A hunt that tests
six ideas and records none of them leaves the next hunt exactly where
this one started, and the six ideas get re-derived from scratch
forever. Recording a REFUTED theory is worth as much as a confirmed
one: it is what stops the next hunt spending its budget on ground you
already cleared. If you finish with no theories recorded, the hunt
failed at its primary job no matter what else you found.

---

"""


def build_system_prompt(focus: str | None, prior_items: list[dict]) -> str:
  """Assemble the hunt's system prompt.

  Split out of `hunt()` so the assembly is testable without launching
  an agent — in particular that a `--focus` actually reaches the model.
  A focus that silently failed to apply would be indistinguishable
  from one the model ignored, and the two need very different fixes.

  The focus goes FIRST, ahead of the general instructions. Appended at
  the end it read as an afterthought sandwiched between the workflow
  and the prior-knowledge dump; leading with it makes it the scope of
  the hunt rather than a hint about it.
  """
  focus_block = _load_focus_prompt(focus)
  # Recording rule first, scope second, method third. Ordering is not
  # cosmetic here: when the focus block was hoisted to the top it
  # pushed this rule 44% of the way into the prompt, and the very next
  # hunt recorded zero theories after four consecutive hunts that had
  # recorded some. Both need to be near the top, and of the two this
  # is the one whose absence silently costs the next hunt its
  # inheritance.
  return (
    _RECORDING_RULE
    + focus_block
    + _HUNT_SYSTEM_PROMPT
    + _oracle_availability_note()
    + "\n\n## Prior Knowledge\n\n"
    + _format_context(prior_items)
  )


async def hunt(
  kb_root: Path,
  target: Path | None = None,
  model: str = _DEFAULT_MODEL,
  max_turns: int = 80,
  fwl_repo_root: Path | None = None,
  context_rows: int = 20,
  focus: str | None = None,
  claude_home: str | None = None,
  kb_backend: str | None = None,
  index_dir: Path | None = None,
) -> HuntResult:
  """Run one hunt session, streaming Claude's turns to stdout.

  `claude_home` sets HOME for the CLI subprocess the SDK spawns,
    which is what selects the credential store and therefore the
    subscription. The operator keeps one per isolated home and picks
    between them with a shell alias (`~/.zshrc:92`, `claude1` =
    `HOME=$HOME/claude-work claude`) — invisible to a systemd unit,
    so it has to be passed. None inherits, which is the old
    behaviour. Set via `ClaudeAgentOptions.env` rather than by
    mutating `os.environ`: the caller resolves the knowledge base,
    the state directory and an ssh key from its own HOME, and moving
    it to select a subscription would quietly move all of them.

  `kb_root` is where findings/misses/corpus get written.
  `target` is a .fw file (or directory of them) to focus on; if
    None, the agent picks targets from the FWL repo's examples.
  `fwl_repo_root` lets the agent discover the FWL source layout
    (defaults to ../f relative to kb_root).
  `context_rows` caps the prior findings/misses/patterns injected
    into the system prompt. They come from the knowledge index, keyed
    on the target's text, protocols and built-ins (or on the focus
    when there is no target file).
  `kb_backend` and `index_dir` choose the knowledge index; see
    `kb.factory.open_index`. None takes the environment's choice.
  """
  kb_root = kb_root.resolve()
  cwd = (
    fwl_repo_root.resolve() if fwl_repo_root
    else (kb_root.parent / "f").resolve()
  )

  # Materialize the from_hunt subdirs so the agent doesn't trip on
  # mkdir-of-already-exists or write to the wrong place.
  (kb_root / "corpus" / "from_hunt").mkdir(parents=True, exist_ok=True)
  (kb_root / "findings").mkdir(parents=True, exist_ok=True)
  (kb_root / "misses").mkdir(parents=True, exist_ok=True)

  # One knowledge index for the whole hunt: it briefs the agent now
  # and answers its kb tools later, so both see the same snapshot.
  # Opening it never raises on account of the index itself — without
  # muninn, or with its directory locked or unwritable, it is the
  # in-memory BM25 index and says so in one line.
  from ..kb.context import prior_items as _prior_items
  from ..kb.factory import open_index
  index = open_index(kb_root, backend=kb_backend, index_dir=index_dir)
  print(
    f"[hunt] knowledge index: {index.backend}, {len(index.docs)} documents"
  )

  # Prior knowledge keyed on the target's surface. Agents that see "we
  # already tried X and it was safe" don't waste turns re-proposing X.
  prior_items: list[dict] = []
  try:
    prior_items = _prior_items(
      index, target, focus=focus, rows=context_rows,
    )
  except Exception as exc:  # noqa: BLE001 — the briefing is best-effort
    print(f"[warn] prior-knowledge lookup failed, hunting blind: {exc}")

  full_system = build_system_prompt(focus, prior_items)

  # Capture the claude CLI's own stderr to a sibling log so the next
  # mid-stream subprocess crash produces a real diagnostic instead of
  # the SDK's hardcoded "Check stderr output for details" placeholder.
  stderr_log_path = (
    kb_root / "meta" / f"hunt-stderr-{int(time.time())}.log"
  )
  stderr_log_path.parent.mkdir(parents=True, exist_ok=True)
  stderr_log = open(stderr_log_path, "w", encoding="utf-8")

  # In-process MCP server over the knowledge base. The briefing above is
  # one question asked before the hunt; with only that, the agent could
  # not ask a second one. These tools let it search, read,
  # and record theories at any point in the investigation, which is what
  # makes successive hunts compound instead of restarting.
  from ..kb.server import SERVER_NAME, build_server, tool_names
  from ..kb.theories import TheoryLedger

  # Per-hunt record of what each record_theory call persisted. It also
  # lets the writer tell a conflict caused by this hunt's own earlier
  # write (retry it) from one caused by another hunt (refuse it).
  ledger = TheoryLedger()
  kb_server = build_server(kb_root, ledger=ledger, index=index)
  options = ClaudeAgentOptions(
    system_prompt=full_system,
    model=model,
    max_turns=max_turns,
    cwd=str(cwd),
    permission_mode="bypassPermissions",
    # Selects the subscription. `ClaudeAgentOptions.env` is merged
    # over the inherited environment and wins, so an empty dict is
    # exactly "inherit".
    env=({"HOME": str(claude_home)} if claude_home else {}),
    # The server key here must match SERVER_NAME: Claude Code namespaces
    # MCP tools as mcp__<key>__<tool>, and tool_names() builds that form.
    mcp_servers={SERVER_NAME: kb_server},
    allowed_tools=(
      ["Read", "Bash", "Write", "Edit", "Grep", "Glob"] + tool_names()
    ),
    settings='{"sandbox":{"enabled":false}}',
    extra_args={"debug-to-stderr": None},
    # `debug_stderr` is deprecated in claude-agent-sdk and no longer read
    # by the transport — the CLI's debug stream goes to this callback
    # instead. Left as a file handle, the redirection silently stopped
    # working: ~600 lines of CLI debug flooded the operator's terminal
    # and buried the hunt's own output.
    stderr=stderr_log.write,
  )

  if target is None:
    user_prompt = (
      f"Hunt for bugs in the FWL v0.4 compiler. Knowledge base: "
      f"{kb_root}. Working dir: {cwd}. Budget: {max_turns} turns. "
      f"Begin."
    )
  else:
    user_prompt = (
      f"Hunt for bugs in this FWL program: {target.resolve()}. "
      f"Knowledge base: {kb_root}. Working dir: {cwd}. "
      f"Budget: {max_turns} turns. Begin."
    )

  result = HuntResult(context_items=len(prior_items))
  before = _theory_fingerprints(kb_root)
  # record_theory calls the MCP layer rejected before the tool ran.
  # Its schema validation happens outside this process's kb code, so
  # the ledger never sees these — and they were the majority of the
  # loss: a `{name: type}` tool schema marks EVERY parameter required,
  # so an omitted `surface` was answered with a validation error and
  # counted as a call that wrote nothing. Attribute them to the theory
  # they named, so a rejection the agent retried is not read as a
  # loss.
  pending: dict[str, str] = {}
  print(f"[hunt] claude CLI stderr -> {stderr_log_path}")
  try:
    async for msg in query(prompt=user_prompt, options=options):
      absorb_message(msg, result, ledger, pending)
  except Exception as exc:  # noqa: BLE001 — see below
    # Exhausting the turn budget is how a budgeted hunt is SUPPOSED to
    # end, but the SDK surfaces it as an exception. Left unhandled it
    # propagated out of `hone hunt` as a traceback: the cost and turn
    # count were thrown away, the summary never printed, and the soak's
    # hunt step recorded `failed` for a hunt that had worked fine and
    # never wrote the day's spend. Any other exception still propagates.
    if "maximum number of turns" not in str(exc):
      raise
    result.hit_turn_limit = True
    print(
      f"\n[hunt] turn budget reached ({max_turns}) — this is a normal "
      "end to a budgeted hunt, not a failure."
    )
  finally:
    stderr_log.flush()
    stderr_log.close()
    # If the file is empty, drop it so the meta dir doesn't accumulate
    # empty turds for clean runs.
    try:
      if stderr_log_path.stat().st_size == 0:
        stderr_log_path.unlink()
    except OSError:
      pass

  after = _theory_fingerprints(kb_root)
  result.theory_docs_written = sum(
    1 for name, stamp in after.items() if before.get(name) != stamp
  )
  result.theory_writes_persisted = ledger.persisted
  result.theory_losses = [
    (rec.target or "(unnamed)", rec.detail) for rec in ledger.unresolved()
  ]
  # The fingerprint sweep is the control on the ledger, and it stays
  # that way round deliberately: the ledger is code counting its own
  # writes, the fingerprints are the filesystem. If the ledger claims
  # writes that left no document, believe the disk and say so.
  if result.theory_writes_persisted and not result.theory_docs_written:
    result.theory_losses.append((
      "(all)",
      f"the writer reported {result.theory_writes_persisted} persisted "
      "write(s) but no theory document on disk changed",
    ))
  return result


def absorb_message(msg, result: HuntResult, ledger, pending: dict) -> None:
  """Fold one SDK message into the running hunt result.

  Split out of the stream loop so the accounting can be tested without
  launching an agent. The part worth testing is the refusal path: a
  `record_theory` call the MCP layer rejects never reaches the kb
  code, so the only place it is visible is here, as an error tool
  result. That is precisely the failure that went unattributed — 10 of
  19 calls in one hunt — and a test that needs a real Claude session
  to exercise it is a test nobody runs.

  Args:
    msg: One message from the SDK stream.
    result: Accumulator to update in place.
    ledger: `TheoryLedger` recording what each record_theory call did.
    pending: tool_use_id -> theory, for calls awaiting their result.
  """
  from ..kb.server import SERVER_NAME
  from ..kb.theories import target_key

  if isinstance(msg, UserMessage):
    for block in (msg.content if isinstance(msg.content, list) else []):
      if not isinstance(block, ToolResultBlock):
        continue
      target = pending.pop(block.tool_use_id, None)
      if target is None or not block.is_error:
        continue
      ledger.note_refusal(target, _result_text(block.content))
    return
  if isinstance(msg, AssistantMessage):
    result.turns += 1
    for block in msg.content:
      if isinstance(block, TextBlock):
        text = block.text.strip()
        if text:
          preview = text if len(text) < 800 else text[:800] + "..."
          print(f"\n[turn {result.turns}]\n{preview}\n")
        continue
      # Tool calls, not just prose. A hunt that works silently —
      # 29 Bash calls and no commentary — printed NOTHING under the
      # text-only version, so an operator watching a live run could
      # not tell it apart from a hang. The kb tool calls are also
      # the only visible evidence that the memory loop is engaged.
      name = getattr(block, "name", None)
      if name:
        result.tool_calls[name] = result.tool_calls.get(name, 0) + 1
        print(f"[turn {result.turns}] -> {name}")
      if name == f"mcp__{SERVER_NAME}__record_theory":
        args = getattr(block, "input", None) or {}
        pending[getattr(block, "id", "")] = target_key(
          args.get("doc_id"), args.get("title")
        )
    return
  if isinstance(msg, ResultMessage) and msg.total_cost_usd is not None:
    result.total_cost_usd = msg.total_cost_usd


def _result_text(content) -> str:
  """One line out of an MCP tool result, for the refusal ledger."""
  if isinstance(content, list):
    content = " ".join(
      str(part.get("text", "")) for part in content if isinstance(part, dict)
    )
  return str(content or "refused").strip().split("\n", 1)[0][:160]


def _theory_fingerprints(kb_root: Path) -> dict[str, tuple]:
  """(size, mtime) of every theory document, keyed by filename.

  Used to count what a hunt actually persisted. Comparing this before
  and after is the only way to tell a recorded theory from a
  record_theory call that failed — the agent is told about the
  failure, but nothing else was.
  """
  out: dict[str, tuple] = {}
  for path in (kb_root / "theories").glob("*.md"):
    try:
      st = path.stat()
    except OSError:
      continue
    out[path.name] = (st.st_size, st.st_mtime_ns)
  return out
