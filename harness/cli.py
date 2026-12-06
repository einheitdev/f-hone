"""`hone` command-line interface.

Subcommands per docs/HONE_REPO_DESIGN.md:

  hone regress   Run a .pkt corpus against fwl, report verdict (working)
  hone fuzz      Deterministic discovery strategies (deferred)
  hone hunt      LLM agent with a searchable knowledge base (working)
  hone index     Build or rebuild the knowledge index (working)
  hone report    Summary of findings/coverage/cost (deferred)
  hone abstract  Pattern abstraction pass (deferred)
  hone critique  Self-critique pass on a completed round (deferred)

The deferred subcommands are exposed but exit with a clear "not yet
implemented" message and a pointer to the design doc, so the CLI
surface is stable while implementation lands.
"""
from __future__ import annotations
import asyncio
import json
import os
import sys
from pathlib import Path

import click
from rich.console import Console
from rich.markup import escape

from . import __version__
from .oracles.bpf_runner import run_corpus
from .oracles.fwl_subprocess import FwlNotFound, resolve_fwl_bin
from .kb import BACKENDS, STATUSES, KnowledgeIndex, open_index
from .reporting.console import format_corpus_results
from .selftest import CATALOGUE, by_id, run_selftest
from .selftest import coverage as selftest_coverage
from .selftest import artifact as selftest_artifact
from .selftest import writes as selftest_writes
from .selftest.engine import KNOWN_RED_FILE
from .soak import SoakConfig, run_cycle
from .soak import remote as remote_soak
from .soak import engine as remote_soak_engine
from .soak.engine import STEP_NAMES, local_steps
from .soak.engine import StepResult as SoakStepResult
from .soak.remote import RemoteHost
from .soak.report import build_digest, mail_digest
from .strategies import (
  boundary_probing, conntrack_lifecycle, ethertype, metamorphic,
  nat_conntrack, nat_edges, nat_lifecycle, near_miss, oracle_divergence,
  checksum_verify, cross_family_nat, pipeline_equivalence,
  rate_limit_exhaustion, rate_limit_lifecycle, truncation,
  zone_dispatch,
)
from .strategies.runner import run_strategy

_STRATEGIES = {
  "boundary_probing": boundary_probing.generate,
  "oracle_divergence": oracle_divergence.generate,
  # Phase 5 NAT: verify checksums after every rewrite, and that the
  # IPv4-only NAT path treats v4/v6 frames consistently.
  "checksum_verify": checksum_verify.generate,
  "cross_family_nat": cross_family_nat.generate,
  # v0.4 § 4.3: multi-packet sequences over one loaded program, the
  # only way to reach the conntrack state machine's transitions.
  "conntrack_lifecycle": conntrack_lifecycle.generate,
  # Phase 5 NAT: the mapping INSTALL path, only observable
  # across two packets in one loaded program.
  "nat_lifecycle": nat_lifecycle.generate,
  # NAT *composed with* conntrack. 201 NAT cases and 117 conntrack
  # cases across both roots, intersection empty — which is why the
  # composition was broken on the rig (l11_04) while the corpus stayed
  # green. Covers the post-NAT tuple insertion that fixed it.
  "nat_conntrack": nat_conntrack.generate,
  # The rate_limit bucket UPDATE, which no seeded
  # single-packet case can reach.
  "rate_limit_lifecycle": rate_limit_lifecycle.generate,
  # v0.4 zones. Fuzzes dispatch and the redirect DECISION; the
  # redirect destination is structurally unobservable here.
  "zone_dispatch": zone_dispatch.generate,
  # Meaning-preserving rewrites compared against each other.
  # Needs no oracle: a difference is a bug by construction.
  "metamorphic": metamorphic.generate,
  # v0.4 § 6.6: run each program single-stage AND split, require
  # byte-identical results. Executed via a dedicated in-process path
  # (see the fuzz command) rather than the standard oracle runner.
  "pipeline_equivalence": pipeline_equivalence.generate,
  # Branch-coverage-directed (Round 8). Each of these three exists
  # because `hone branch-coverage` named an outcome 1127 corpus cases
  # had never taken — they are the first generators in this harness
  # written against a measurement instead of a hunch.
  "truncation": truncation.generate,
  "rate_limit_exhaustion": rate_limit_exhaustion.generate,
  "nat_edges": nat_edges.generate,
  # The frames a flat L2 office network actually delivers. Branch
  # coverage found `fwl_l3p != ETH_P_IP && fwl_l3p != ETH_P_IPV6`
  # never taken across 90 programs — unreachable by the TEST language
  # rather than by the program, because every builder emitted IP.
  "ethertype": ethertype.generate,
  # The OPERAND-level backlog, which is the same instrument one
  # resolution finer: 37 of 63 probed operand outcomes had never been
  # taken and almost every one was a `false` arm. A packet that
  # REACHES a rule and fails on exactly one conjunct — a range at its
  # upper bound, a TCP flag clear, a 128-bit address agreeing in one
  # half. Every near-miss ships with the control that makes it
  # falsifiable.
  "near_miss": near_miss.generate,
}


_console = Console()


def _not_yet(name: str) -> None:
  """Stub for deferred subcommands — exit 2 with a pointer."""
  _console.print(
    f"[yellow]hone {name}[/yellow] is not yet implemented. "
    f"See docs/HONE_REPO_DESIGN.md for the design and the Status "
    f"table in README.md for what's wired up today."
  )
  sys.exit(2)


_BACKEND_HELP = (
  "Knowledge index: `muninn` (embedded engine; hybrid search when the "
  "embedding model is installed), `bm25` (in memory, pure Python) or "
  "`auto` (muninn if importable, else bm25). Defaults to "
  "$HONE_KB_BACKEND, then auto."
)
_INDEX_DIR_HELP = (
  "Directory for the muninn index. Defaults to $HONE_KB_INDEX_DIR, "
  "then ~/.local/state/hone/kb-index/<kb>-<hash>. Derived data: safe "
  "to delete, rebuilt from the markdown."
)

@click.group()
@click.version_option(__version__, prog_name="hone")
def main() -> None:
  """hone — adversarial security harness for FWL programs."""


@main.command()
@click.option(
  "--corpus", type=click.Path(exists=True, path_type=Path),
  required=True,
  help="Directory of .pkt cases to run (recursive).",
)
@click.option(
  "--fwl-bin", default=None,
  help=(
    "Path to the fwl binary. Defaults to $HONE_FWL_BIN or `fwl` "
    "on PATH."
  ),
)
@click.option(
  "--timeout", type=float, default=600.0,
  help="Wall-clock seconds before killing the run (default: 600).",
)
@click.option(
  "--allow-skip", is_flag=True, default=False,
  help="Exit 0 even when an oracle was skipped (e.g. BPF without root). "
       "Without it a skipped oracle fails the run.",
)
def regress(corpus: Path, fwl_bin: str | None, timeout: float,
            allow_skip: bool) -> None:
  """Run the regression corpus against fwl. CI / pre-merge target.

  Shells out to `fwl test <corpus>` and prints a per-case verdict.
  Exits 1 if any case fails, and 2 if every case passed but some
  oracle was skipped -- a skipped oracle is not a pass, so an
  unprivileged run is not green unless --allow-skip says so.
  """
  try:
    bin_path = resolve_fwl_bin(fwl_bin)
  except FwlNotFound as exc:
    _console.print(f"[red]{exc}[/red]")
    sys.exit(1)
  verdict = run_corpus(bin_path, corpus, timeout=timeout)
  format_corpus_results(verdict, _console)
  sys.exit(regress_exit_code(verdict, allow_skip, _console))


def regress_exit_code(verdict, allow_skip: bool, console) -> int:
  """The exit status `hone regress` owes its caller for `verdict`."""
  if not verdict.all_passed:
    return 1
  unverified = verdict.unverified
  if not unverified:
    return 0
  skipped = sorted({name for c in unverified
                    for name, st in c.oracles.items() if st == "skip"})
  console.print(
    f"[yellow]{len(unverified)}/{verdict.total} case(s) passed with "
    f"an oracle skipped ({', '.join(skipped)}): they are unverified, "
    f"not green.[/yellow] Run as root for BPF_PROG_RUN, or pass "
    f"--allow-skip to accept a partial run.")
  return 0 if allow_skip else 2


@main.command()
@click.option(
  "--strategy", "-s",
  type=click.Choice(list(_STRATEGIES.keys()) + ["all"]),
  default="boundary_probing",
  help="Which strategy to run.",
)
@click.option(
  "--kb", type=click.Path(path_type=Path), required=True,
  help="Knowledge base root — findings + corpus get written here.",
)
@click.option(
  "--fwl-bin", default=None,
  help="Path to the fwl binary (defaults to PATH).",
)
@click.option(
  "--count", type=int, default=200,
  help="Number of cases to generate (oracle_divergence only).",
)
@click.option(
  "--seed", type=int, default=0,
  help="RNG seed for stochastic strategies (oracle_divergence).",
)
@click.option(
  "--wire", "wire_host", default=None,
  help=("Also replay agreed cases on a hardware bench (e.g. "
        "--wire f-rig) and flag anything the real datapath does "
        "differently. The two software oracles share one model of "
        "a packet, so they can agree and both be wrong; the wire "
        "cannot. Costs ~2s per distinct program."),
)
def fuzz(
  strategy: str, kb: Path, fwl_bin: str | None,
  count: int, seed: int, wire_host: str | None,
) -> None:
  """Deterministic discovery — no LLM, no API cost.

  Generates candidate (program, packet) pairs, runs them through both
  oracles, and writes findings + corpus entries to the knowledge base
  whenever the oracles disagree.

  With --wire, every case the oracles agreed on is additionally
  replayed on real hardware. That is where the v0.4 firewall
  bypasses were found: both software oracles agreed, and both were
  wrong, because neither can represent a fragment or an EtherType
  the parser skips.
  """
  try:
    bin_path = resolve_fwl_bin(fwl_bin)
  except FwlNotFound as exc:
    _console.print(f"[red]{exc}[/red]")
    sys.exit(1)
  if not kb.exists():
    _console.print(f"[red]knowledge base not found: {kb}[/red]")
    sys.exit(1)

  strategies = (
    list(_STRATEGIES.items()) if strategy == "all"
    else [(strategy, _STRATEGIES[strategy])]
  )

  total_findings = 0
  for name, gen in strategies:
    _console.print(f"\n[bold]running strategy[/bold] [cyan]{name}[/cyan]")
    if name == "oracle_divergence":
      cands = list(gen(count=count, seed=seed))
    else:
      cands = list(gen())
    _console.print(f"  generated {len(cands)} candidates")

    # v0.4 § 6.6: pipeline_equivalence compares two compilations of one
    # program (single vs split), so it can't use the oracle runner.
    if name == "metamorphic":
      mm = metamorphic.run_metamorphic(cands)
      _console.print(
        f"  interpreter agreed: [green]{mm.interpreter_agree}[/green]\n"
        f"  bpf agreed:         [green]{mm.bpf_agree}[/green]\n"
        f"  divergent:          [red bold]{mm.divergent}[/red bold]\n"
        f"  compile_failed:     {mm.compile_failed}\n"
        f"  errors:             {mm.errors}"
      )
      if mm.bpf_unavailable:
        _console.print(
          f"  [yellow]{mm.bpf_unavailable} pair(s) compared on the "
          "interpreter only[/yellow] — BPF_PROG_RUN unavailable, so "
          "an emitter-side asymmetry could not be seen. Run as root."
        )
      for d in mm.divergences[:20]:
        _console.print(f"  [red]> divergence[/red] {d}")
      total_findings += mm.divergent
      continue

    if name == "pipeline_equivalence":
      eq = pipeline_equivalence.run_equivalence(cands, kb_root=kb)
      _console.print(
        f"  agreed:           [green]{eq.agree}[/green]\n"
        f"  divergent:        [red bold]{eq.divergent}[/red bold]\n"
        f"  skipped(no CAP):  {eq.skipped}\n"
        f"  errors:           {eq.errors}"
      )
      for d in eq.divergences[:20]:
        _console.print(f"  [red]> divergence[/red] {d}")
      total_findings += eq.divergent
      continue

    probes, results = run_strategy(
      cands,
      fwl_bin=bin_path,
      kb_root=kb,
      strategy_name=name,
      wire_host=wire_host,
    )

    _console.print(
      f"  agreed:           [green]{results.agree}[/green]\n"
      f"  divergent:        [red bold]{results.divergent}[/red bold]\n"
      f"  compile_failed:   {results.compile_failed}\n"
      f"  runner_error:     {results.runner_error}\n"
      f"  oracle_unavail.:  {results.oracle_unavailable}"
    )
    if results.oracle_unavailable:
      pct = 100.0 * results.oracle_unavailable / max(results.total, 1)
      _console.print(
        f"  [yellow bold]! {results.oracle_unavailable} case(s) "
        f"({pct:.0f}%) ran with only ONE oracle[/yellow bold] — "
        "differential testing did not happen for them. The bpf "
        "oracle skips silently without root or with "
        "unprivileged_bpf_disabled set; check "
        "/proc/sys/kernel/unprivileged_bpf_disabled and run as root."
      )
    total_findings += len(results.findings_written)
    for path in results.findings_written:
      _console.print(f"  [red]> finding[/red] {path}")

  _console.print(
    f"\n[bold]total findings written:[/bold] "
    f"[red bold]{total_findings}[/red bold]"
  )
  if total_findings:
    sys.exit(1)


@main.command()
@click.option(
  "--kb", type=click.Path(path_type=Path), required=True,
  help="Knowledge base root — findings + corpus get written here.",
)
@click.option(
  "--target", type=click.Path(exists=True, path_type=Path), default=None,
  help="A .fw file (or directory) to focus the hunt on.",
)
@click.option(
  "--fwl-repo", type=click.Path(exists=True, path_type=Path),
  default=None,
  help="Root of the FWL repo (defaults to <kb>/../f).",
)
@click.option(
  "--max-turns", type=int, default=80,
  help="Turn budget for the agent's loop (default: 80).",
)
@click.option(
  "--model", default="claude-opus-4-7",
  help="Claude model to use for the agent.",
)
@click.option(
  "--kb-backend", type=click.Choice(list(BACKENDS)), default=None,
  help=_BACKEND_HELP,
)
@click.option(
  "--index-dir", type=click.Path(path_type=Path), default=None,
  help=_INDEX_DIR_HELP,
)
@click.option(
  "--focus", default=None,
  help=(
    "Narrow the hunt onto one bug class via a named prompt in "
    "agents/prompts/ (e.g. nat-bypass, conntrack-poisoning, "
    "checksum-corruption)."
  ),
)
@click.option(
  "--claude-home", default=None,
  help="HOME for the `claude` CLI, which selects WHICH subscription's "
       "credential store it reads. Defaults to $HONE_CLAUDE_HOME, "
       "then to the inherited HOME. The operator's `claude1` is a "
       "shell alias that sets this (~/.zshrc:92); an alias does not "
       "exist in a systemd unit, so it has to be named.",
)
@click.option(
  "--verify-on", default=None, metavar="[user@]host",
  help="Where the reproducer gate re-runs the cases this hunt writes. "
       "The workstation cannot execute BPF_PROG_RUN, and a skipped "
       "oracle does not fail a case — so without this a reproducer "
       "that asserts only what the COMPILED program does passes here, "
       "is reported `unverified`, and reaches the next cycle "
       "undeclared. Name the oracle host and the gate gets the same "
       "verdict the corpus is measured against.",
)
def hunt(
  kb: Path, target: Path | None, fwl_repo: Path | None,
  max_turns: int, model: str, kb_backend: str | None,
  index_dir: Path | None, focus: str | None,
  claude_home: str | None, verify_on: str | None,
) -> None:
  """Agentic bug hunt — Claude reads source, hypothesizes, tests, iterates.

  Spawns a multi-turn Claude session with Read/Bash/Write tools
  enabled, pointing at the knowledge base and the FWL source. The
  agent writes any findings/misses/corpus entries directly to the kb
  in markdown form. Auth is your Claude Code subscription — no API
  key, no separate billing.
  """
  if not kb.exists():
    _console.print(f"[red]knowledge base not found: {kb}[/red]")
    sys.exit(1)

  # Lazy import — claude-code-sdk requires the `claude` CLI to be on
  # PATH and we don't want to error at module load if it isn't.
  from .agents.pod import hunt as _hunt
  from .reproducers import Gate, local_verifier

  # The reproducer gate, opened before the session and closed after
  # it. A hunt run by hand writes reproducers exactly as a soak's hunt
  # does, and an undeclared red case from either costs the next
  # measurement the same amount.
  gate = Gate(kb)
  home = remote_soak_engine.resolve_claude_home(claude_home)
  _console.print(
    f"[bold]hone hunt[/bold]  kb={kb}  target={target or '(any)'}  "
    f"max_turns={max_turns}  "
    f"claude_home={home or '(inherited)'}"
  )
  result = asyncio.run(_hunt(
    kb_root=kb,
    target=target,
    fwl_repo_root=fwl_repo,
    max_turns=max_turns,
    model=model,
    focus=focus,
    claude_home=home,
    kb_backend=kb_backend,
    index_dir=index_dir,
  ))
  _console.print(
    f"\n[bold]hunt complete[/bold]  turns={result.turns}  "
    f"cost=${result.total_cost_usd:.4f}  "
    f"prior_context={result.context_items}"
    + ("  (turn budget reached)" if result.hit_turn_limit else "")
  )
  # Whether the memory loop actually engaged is the one thing a hunt
  # cannot be trusted to self-report: the first real run called the
  # read tools and never once called record_theory, and nothing in the
  # output said so. Count it here instead of hoping someone re-reads a
  # 700-line transcript.
  kb = result.kb_calls
  if kb:
    _console.print(
      "  kb tools: "
      + ", ".join(f"{name}={n}" for name, n in sorted(kb.items()))
    )
  # A record_theory CALL is not a recorded theory. A call that is
  # refused — a compare-and-set conflict, an id that does not exist,
  # a bad status, a tool schema that demands a field the agent left
  # out — is answered to the agent and counted here like any other.
  # The first daemon-wiring hunt made 18 calls and left 3 documents on
  # disk, and this line said 18. Count the writes, and name the ones
  # that were refused and never retried.
  calls = kb.get("record_theory", 0)
  docs = result.theory_docs_written
  if calls:
    _console.print(
      f"  theory writes: {result.theory_writes_persisted} persisted by "
      f"{calls} record_theory call(s), across {docs} document(s)"
    )
  for target, reason in result.theory_losses:
    _console.print(
      f"  [red bold]LOST[/red bold] {target}: {reason} — refused and "
      "never retried, so this theory is not in the knowledge base."
    )
  if not calls:
    _console.print(
      "  [red]no theory recorded[/red] — this hunt leaves the next one "
      "exactly where it started. The memory loop did not close."
    )
  try:
    if verify_on:
      verifier = remote_soak.remote_verifier(
        RemoteHost.parse(verify_on, key=remote_soak.default_key())
      )
    else:
      verifier = local_verifier(resolve_fwl_bin(None))
    _report_gate(gate.close(verifier))
  except (FwlNotFound, remote_soak.RemoteUnavailable) as exc:
    _console.print(
      f"  [red bold]REPRODUCER GATE DID NOT RUN[/red bold] — {exc} "
      "Anything this hunt wrote is unverified and undeclared, and the "
      "next run against this corpus inherits it."
    )


def _report_gate(recon) -> None:
  """Print what the reproducer gate saw and wrote."""
  from . import reproducers as rp

  summary = recon.summary()
  if not summary:
    return
  _console.print(f"  {summary}")
  if recon.degraded:
    _console.print(
      f"  [yellow]gate DEGRADED[/yellow] — {recon.oracle}. A case that "
      "passes here has been seen by ONE oracle, so it is reported as "
      "unverified rather than green and no declaration is withdrawn."
    )
  for action in recon.actions:
    _console.print(f"  [yellow]gate:[/yellow] {action}")
  for out in recon.problems:
    label = {
      rp.RED_UNDECLARED: "UNDECLARED RED",
      rp.GREEN_DECLARED: "WRONGLY DECLARED",
      rp.NOT_RUN: "BROKEN CASE",
    }.get(out.status, out.status.upper())
    _console.print(
      f"  [red bold]{label}[/red bold] {out.name} — {out.detail}"
    )


@main.command()
@click.option(
  "--kb", type=click.Path(exists=True, path_type=Path), required=True,
  help="Knowledge base root to index.",
)
@click.option(
  "--index-dir", type=click.Path(path_type=Path), default=None,
  help=_INDEX_DIR_HELP,
)
@click.option(
  "--full", is_flag=True,
  help="Drop the collection and index every document again "
       "(otherwise only what changed).",
)
@click.option(
  "--no-embeddings", is_flag=True,
  help="Keyword ranking only: do not load or fetch the embedding model.",
)
def index(
  kb: Path, index_dir: Path | None, full: bool, no_embeddings: bool,
) -> None:
  """Build or update the knowledge index (muninn) from the markdown.

  Walks <kb>/{findings,misses,patterns,theories,triage}/*.md and
  brings the muninn collection in step: changed documents (by content
  hash) are written again, removed ones deleted. Running it is never
  required — every hunt and every `hone kb search` does the same
  incremental step when it starts — but this is the one command that
  may FETCH the embedding model (once, about 65 MB, cached), and
  `--full` is how to rebuild from nothing.

  Exits 1 when muninn is not installed or the index could not be
  written; searches still work then, in memory.
  """
  from .kb.factory import default_index_dir

  where = index_dir or default_index_dir(kb)
  idx = open_index(
    kb, backend="muninn", index_dir=where, full=full,
    download=True, embeddings=not no_embeddings,
    log=lambda msg: _console.print(f"[yellow]{escape(msg)}[/yellow]"),
  )
  stats = getattr(idx, "last_sync", None)
  if stats is None:
    _console.print(
      "[red]the muninn index was not built[/red] — searches use the "
      "in-memory BM25 index. `pip install '.\\[semantic]'` installs "
      "muninn and the embedding model runtime."
    )
    sys.exit(1)
  _console.print(
    f"indexed: {stats.total} documents  added={stats.added}  "
    f"updated={stats.updated}  removed={stats.removed}  "
    f"embedded={stats.embedded}  in {stats.seconds:.2f}s\n"
    f"backend: {idx.backend}  collection: {stats.collection}\n"
    f"index:   {where}"
  )


@main.command()
@click.option(
  "--kb", type=click.Path(exists=True, path_type=Path), required=True,
  help="Knowledge base root to summarize.",
)
@click.option(
  "--since", default=None,
  help=(
    "Only count entities created on/after this ISO date "
    "(yyyy-mm-dd). Default: all time."
  ),
)
@click.option(
  "--format", "fmt",
  type=click.Choice(["console", "json"]), default="console",
  help="Output format.",
)
def report(kb: Path, since: str | None, fmt: str) -> None:
  """Summarize findings/misses/patterns by status, severity, layer."""
  from .reporting.stats import build_report, render_console, render_json
  from datetime import date

  cutoff = date.fromisoformat(since) if since else None
  stats = build_report(kb, cutoff=cutoff)
  if fmt == "json":
    print(render_json(stats))
  else:
    render_console(stats, _console)


@main.command()
@click.option(
  "--kb", type=click.Path(exists=True, path_type=Path), required=True,
  help="Knowledge base root.",
)
@click.option(
  "--min-findings", type=int, default=5,
  help="Skip the pass when fewer than N findings exist (default: 5).",
)
@click.option(
  "--max-turns", type=int, default=30,
  help="Turn budget for the agent (default: 30).",
)
@click.option(
  "--model", default="claude-opus-4-7",
  help="Claude model to use.",
)
def abstract(
  kb: Path, min_findings: int, max_turns: int, model: str,
) -> None:
  """Cluster findings into patterns. Drafts go to <kb>/patterns/.

  Reads every finding under <kb>/findings/, asks Claude to group
  them by root-cause shape, and writes one pattern document per
  cluster of 2+ findings. Per F_SECURITY_HARNESS.md the pattern
  abstraction is what turns "a fuzzer that found 50 bugs" into
  "a security methodology that understands 10 classes of bugs."
  """
  from .agents.abstractor import abstract_patterns
  result = asyncio.run(abstract_patterns(
    kb_root=kb, model=model, max_turns=max_turns,
    min_findings=min_findings,
  ))
  _console.print(
    f"\n[bold]abstract complete[/bold]  turns={result.turns}  "
    f"cost=${result.total_cost_usd:.4f}  "
    f"patterns_written={len(result.patterns_written)}"
  )
  for p in result.patterns_written:
    _console.print(f"  [green]> pattern[/green] {p}")


@main.command()
@click.option(
  "--kb", type=click.Path(exists=True, path_type=Path), required=True,
  help="Knowledge base root.",
)
@click.option(
  "--max-turns", type=int, default=30,
  help="Turn budget for the agent (default: 30).",
)
@click.option(
  "--model", default="claude-opus-4-7",
  help="Claude model to use.",
)
def critique(kb: Path, max_turns: int, model: str) -> None:
  """Self-critique pass — what's working, what to tune.

  Reads recent findings + misses, asks Claude to evaluate the
  harness's own performance: which strategies pay off, which
  hypotheses keep missing, where coverage gaps remain. Writes the
  meta-knowledge to <kb>/meta/<date>-critique.md.
  """
  from .agents.critic import self_critique
  result = asyncio.run(self_critique(
    kb_root=kb, model=model, max_turns=max_turns,
  ))
  _console.print(
    f"\n[bold]critique complete[/bold]  turns={result.turns}  "
    f"cost=${result.total_cost_usd:.4f}"
  )
  if result.report_path:
    _console.print(f"  [cyan]> report[/cyan] {result.report_path}")


@main.command()
@click.option(
  "--kb", type=click.Path(exists=True, path_type=Path), required=True,
  help="Knowledge base root.",
)
@click.option(
  "--finding", "finding_id", required=True,
  help="Finding id to mutate (e.g. 2026-04-25-rate-limit-...).",
)
@click.option(
  "--fwl-bin", default=None,
  help="Path to the fwl binary (defaults to PATH).",
)
def mutate(kb: Path, finding_id: str, fwl_bin: str | None) -> None:
  """Loop 3 — Mutate a confirmed finding's PoC for related bugs.

  Runs deterministic mutations (port shifts, proto swap, src_ip
  bump, TCP flag toggles, rate_limit threshold ±1) against the .fw
  + .pkt embedded in a finding. Each mutant runs through both
  oracles; oracle disagreements become related findings, agreed
  mutants are promoted to <kb>/corpus/from_mutation/.
  """
  from .mutation import mutate_finding
  try:
    bin_path = resolve_fwl_bin(fwl_bin)
  except FwlNotFound as exc:
    _console.print(f"[red]{exc}[/red]")
    sys.exit(1)
  result = mutate_finding(finding_id, kb, fwl_bin=bin_path)
  _console.print(
    f"\n[bold]mutate[/bold]  finding={finding_id}  "
    f"mutants={result.total}\n"
    f"  agreed:         {result.agree}\n"
    f"  divergent:      [red bold]{result.divergent}[/red bold]\n"
    f"  compile_failed: {result.compile_failed}\n"
    f"  runner_error:   {result.runner_error}"
  )
  for p in result.findings_written:
    _console.print(f"  [red]> finding[/red] {p}")
  if result.divergent:
    sys.exit(1)


@main.command()
@click.option(
  "--kb", type=click.Path(exists=True, path_type=Path), required=True,
  help="Knowledge base root.",
)
@click.option(
  "--finding", "finding_id", required=True,
  help="Finding id whose PoC packet to replay.",
)
@click.option(
  "--targets", type=click.Path(exists=True, path_type=Path),
  required=True,
  help="Directory of .fw programs to consider as transfer targets.",
)
@click.option(
  "--threshold", type=float, default=0.5,
  help="Minimum jaccard score for a candidate to be in scope.",
)
@click.option(
  "--fwl-bin", default=None,
  help="Path to the fwl binary (defaults to PATH).",
)
def transfer(
  kb: Path, finding_id: str, targets: Path,
  threshold: float, fwl_bin: str | None,
) -> None:
  """Loop 4 — Replay a finding against every .fw with overlapping constructs.

  For each .fw under --targets whose construct signature overlaps
  the parent finding's (jaccard >= --threshold), the parent's PoC
  packet is run through both oracles. Oracle divergences become
  related findings; the .pkt is promoted to <kb>/corpus/from_transfer/.
  """
  from .transfer import transfer_finding
  try:
    bin_path = resolve_fwl_bin(fwl_bin)
  except FwlNotFound as exc:
    _console.print(f"[red]{exc}[/red]")
    sys.exit(1)
  result = transfer_finding(
    finding_id, kb, targets, fwl_bin=bin_path, threshold=threshold,
  )
  _console.print(
    f"\n[bold]transfer[/bold]  finding={finding_id}  "
    f"candidates={result.total_candidates}  "
    f"matched={result.matched}  "
    f"skipped(low score)={result.skipped_low_score}\n"
    f"  divergent: [red bold]{result.divergent}[/red bold]   "
    f"agreed: {result.agreed}"
  )
  for p in result.findings_written:
    _console.print(f"  [red]> finding[/red] {p}")
  if result.divergent:
    sys.exit(1)


@main.command()
@click.option(
  "--kb", type=click.Path(exists=True, path_type=Path), required=True,
  help="Knowledge base root.",
)
@click.option(
  "--c", "ucb_c", type=float, default=None,
  help="UCB1 exploration constant (default sqrt(2)).",
)
def tune(kb: Path, ucb_c: float | None) -> None:
  """Loop 5 — Recompute strategy weights from accumulated runs.

  Reads <kb>/meta/strategy_runs.jsonl, runs UCB1 over per-strategy
  hits/runs, writes new weights to <kb>/meta/strategy_weights.json
  (5% floor per strategy so nothing starves), and appends an entry
  to <kb>/meta/strategy_history.jsonl for auditability.
  """
  from .scheduling import recompute_weights
  import math
  reg = recompute_weights(kb, c=ucb_c if ucb_c is not None else math.sqrt(2))
  if not reg.weights:
    _console.print(
      "[yellow]No strategy runs recorded yet — nothing to tune.[/yellow]"
    )
    return
  _console.print(
    f"\n[bold]tune[/bold]  last_tuned={reg.last_tuned}\n"
  )
  for name in sorted(reg.weights, key=reg.weights.get, reverse=True):
    s = reg.stats.get(name)
    runs = s.runs if s else 0
    hits = s.hits if s else 0
    _console.print(
      f"  {name:<24} weight={reg.weights[name]:.3f}  "
      f"hits/runs={hits}/{runs}"
    )


@main.command()
@click.option(
  "--kb", type=click.Path(exists=True, path_type=Path), required=True,
  help="Knowledge base root.",
)
@click.option(
  "--from", "pool", default=None,
  help="Comma-separated subset to draw from (default: all known).",
)
@click.option(
  "--seed", type=int, default=None,
  help="RNG seed for deterministic draws.",
)
def schedule(kb: Path, pool: str | None, seed: int | None) -> None:
  """Loop 5 — Draw the next strategy proportional to current weights."""
  import random
  from .scheduling import draw_weighted
  rng = random.Random(seed) if seed is not None else None
  pool_list = [s.strip() for s in pool.split(",")] if pool else None
  pick = draw_weighted(kb, strategies=pool_list, rng=rng)
  if pick is None:
    _console.print(
      "[yellow]No strategies registered yet. Record a run first via "
      "the strategies pipeline (or call scheduling.record_run).[/yellow]"
    )
    sys.exit(2)
  print(pick)


@main.command("diff-impact")
@click.option(
  "--repo", type=click.Path(exists=True, path_type=Path), required=True,
  help="Path to the FWL repo (where git diff runs).",
)
@click.option(
  "--base", required=True,
  help="Base ref (e.g. main, HEAD~10) for the diff.",
)
@click.option(
  "--head", default="HEAD",
  help="Head ref for the diff (default: HEAD).",
)
@click.option(
  "--map", "construct_map", type=click.Path(path_type=Path), default=None,
  help="Path to compiler_construct_map.yaml (default: bundled).",
)
def diff_impact_cmd(
  repo: Path, base: str, head: str, construct_map: Path | None,
) -> None:
  """Loop 7 — Map a compiler diff to impacted FWL constructs.

  Suggested follow-up: bias the next `hone schedule` toward
  strategies that exercise the impacted constructs (current scheduler
  doesn't know about constructs yet — printed for manual use).
  """
  from .diff_sensitivity import diff_impact
  imp = diff_impact(repo, base, head, construct_map_path=construct_map)
  _console.print(
    f"\n[bold]diff-impact[/bold]  {imp.base_ref}..{imp.head_ref}\n"
    f"  changed files: {len(imp.changed_files)}\n"
    f"  impacted constructs: "
    f"[cyan]{', '.join(sorted(imp.impacted_constructs)) or '(none)'}[/cyan]"
  )
  if imp.unmapped_files:
    _console.print(
      "  [yellow]unmapped files (consider updating construct map):"
      "[/yellow]"
    )
    for f in imp.unmapped_files[:10]:
      _console.print(f"    - {f}")


@main.command()
@click.option(
  "--kb", type=click.Path(exists=True, path_type=Path), required=True,
  help="Knowledge base root.",
)
@click.option(
  "--window", type=int, default=100,
  help="How many recent disagreements to consider (default: 100).",
)
@click.option(
  "--threshold", type=float, default=0.8,
  help="Same-direction ratio that triggers a bias flag (default 0.8).",
)
def calibrate(kb: Path, window: int, threshold: float) -> None:
  """Loop 8 — Report on systematic oracle disagreement bias."""
  from .calibration import build_report
  r = build_report(kb, window=window, bias_threshold=threshold)
  _console.print(
    f"\n[bold]calibrate[/bold]  window={window}  "
    f"threshold={threshold}\n  total events: {r.total}"
  )
  for direction, n in sorted(r.by_direction.items()):
    _console.print(f"  {direction:<24} {n}")
  if r.flagged_bias:
    _console.print(
      f"\n[red bold]>> systematic bias detected[/red bold]: "
      f"{r.flagged_bias} ({r.ratio:.0%} of directional disagreements)"
    )
  elif r.total >= 5:
    _console.print(
      "\n[green]No systematic bias detected.[/green]"
    )


@main.group("kb")
def kb_group() -> None:
  """Search the knowledge base — the same index the hunt agent uses."""


@kb_group.command("search")
@click.argument("query", nargs=-1, required=True)
@click.option(
  "--kb", type=click.Path(exists=True, path_type=Path),
  default=Path("../f-knowlege-base"), show_default=True,
)
@click.option(
  "--kind", default=None,
  type=click.Choice(["finding", "miss", "pattern", "theory", "triage"]),
)
@click.option("--status", default=None, help="Frontmatter status filter.")
@click.option("--limit", default=10, show_default=True)
@click.option(
  "--backend", type=click.Choice(list(BACKENDS)), default=None,
  help=_BACKEND_HELP,
)
@click.option(
  "--index-dir", type=click.Path(path_type=Path), default=None,
  help=_INDEX_DIR_HELP,
)
def kb_search(
  query: tuple[str, ...], kb: Path, kind: str | None,
  status: str | None, limit: int, backend: str | None,
  index_dir: Path | None,
) -> None:
  """Rank knowledge-base documents against QUERY.

  Scores are comparable within one result list only: BM25 scores for
  the keyword backends, a rank-fusion score for hybrid search.
  """
  index = open_index(kb, backend=backend, index_dir=index_dir)
  hits = index.search(" ".join(query), limit=limit, kind=kind, status=status)
  if not hits:
    _console.print(
      f"[yellow]no matching documents[/yellow] ({index.backend})"
    )
    return
  _console.print(f"[dim]{index.backend}[/dim]")
  for hit in hits:
    doc = hit.doc
    tag = f" [{doc.status}]" if doc.status else ""
    _console.print(
      f"[bold]{hit.score:6.3f}[/bold] [cyan]{doc.kind}[/cyan]{tag} "
      f"{doc.doc_id}\n      {doc.rel_path}\n      {doc.excerpt(240)}\n"
    )


@kb_group.command("clusters")
@click.option(
  "--kb", type=click.Path(exists=True, path_type=Path),
  default=Path("../f-knowlege-base"), show_default=True,
)
@click.option(
  "--days", type=int, default=30, show_default=True,
  help="Findings created in the last N days; 0 looks at all of them.",
)
@click.option(
  "--threshold", type=float, default=None,
  help="Mean cosine distance below which the findings are one cluster. "
       "Default: 0.75 of the mean distance of all findings.",
)
@click.option(
  "--index-dir", type=click.Path(path_type=Path), default=None,
  help=_INDEX_DIR_HELP,
)
def kb_clusters(
  kb: Path, days: int, threshold: float | None, index_dir: Path | None,
) -> None:
  """Are recent findings all the same kind? (loop 6, measurement only)

  Reads the embeddings the knowledge index stores and reports how
  close the findings sit to their centroid. Needs the muninn index
  and the embedding model; says so when they are missing.
  """
  from .clustering import detect_cluster

  index = open_index(kb, index_dir=index_dir)
  report = detect_cluster(
    index, window_days=days or None, threshold=threshold,
  )
  window = f"last {days} days" if days else "all time"
  if report.skipped:
    _console.print(
      f"[yellow]no measurement[/yellow] ({window}): "
      f"{escape(report.skipped)}"
    )
    return
  if report.local_optimum:
    verdict = "[red bold]one cluster[/red bold] — the hunt is circling"
  elif report.threshold > 0:
    verdict = "[green]spread out[/green]"
  else:
    verdict = "no verdict: nothing to compare with"
  basis = (
    f"threshold {report.threshold:.3f}"
    + (f", all findings {report.baseline:.3f}" if report.baseline else "")
  )
  _console.print(
    f"{report.count} findings ({window}): mean distance to centroid "
    f"{report.mean_distance:.3f} ({basis}) — {verdict}"
  )
  if report.dominant_tags:
    _console.print("dominant tags: " + ", ".join(
      f"{tag} ({n})" for tag, n in report.dominant_tags
    ))
  _console.print("nearest the centroid:")
  for doc_id in report.dominant:
    _console.print(f"  {doc_id}")
  _console.print("farthest from it:")
  for doc_id in report.outliers:
    _console.print(f"  {doc_id}")


@kb_group.command("theories")
@click.option(
  "--kb", type=click.Path(exists=True, path_type=Path),
  default=Path("../f-knowlege-base"), show_default=True,
)
@click.option(
  "--status", default=None, type=click.Choice(list(STATUSES)),
  help="open = unfinished work the next hunt can continue.",
)
def kb_theories(kb: Path, status: str | None) -> None:
  """List recorded theories, newest first."""
  index = KnowledgeIndex.load(kb)
  docs = index.by_kind("theory", status=status)
  if not docs:
    _console.print(
      "[yellow]no theories recorded yet[/yellow] — they appear once a hunt "
      "runs with the kb tools."
    )
    return
  for doc in docs:
    colour = {
      "open": "yellow", "confirmed": "red bold", "refuted": "green",
    }.get(doc.status, "white")
    _console.print(
      f"[{colour}]{doc.status or 'unknown':<10}[/{colour}] {doc.doc_id}\n"
      f"           {doc.title}"
    )


@main.command()
@click.option(
  "--kb", type=click.Path(exists=True, path_type=Path),
  default=Path("../f-knowlege-base"), show_default=True,
  help="Knowledge-base root.",
)
@click.option(
  "--fwl-repo", type=click.Path(exists=True, path_type=Path),
  default=Path("../f"), show_default=True, help="FWL repo root.",
)
@click.option(
  "--target", type=click.Path(path_type=Path), default=None,
  help="Program the agent hunts against.",
)
@click.option("--fwl-bin", default=None, help="Path to the fwl binary.")
@click.option(
  "--model", default="claude-opus-4-7", show_default=True,
  help="Model for the hunt step.",
)
@click.option(
  "--hunt-turns", default=200, show_default=True,
  help="Turn budget for the agent. The hunt is the only step that "
       "can be genuinely novel; turns are its limiting reagent.",
)
@click.option(
  "--budget-usd", default=10.0, show_default=True,
  help="Soft cap on hunt spend per UTC day.",
)
@click.option(
  "--state-dir", type=click.Path(path_type=Path),
  default=Path(".state/soak"), show_default=True,
  help="Where per-day spend tallies live.",
)
@click.option(
  "--coverage-every", default=1, show_default=True,
  help="Run the branch-coverage sweep every Nth cycle (0 = never). "
       "It is the only step whose result is a number that can move, "
       "so a run without it reports pass/fail and no progress.",
)
@click.option(
  "--daemon-hunt-share", default=0.5, show_default=True,
  help="Probability that a cycle's hunt is aimed at the product "
       "(--focus daemon-wiring) rather than at the compiler.",
)
@click.option(
  "--remote", default=None,
  help="[user@]host that has root and a working BPF_PROG_RUN. With "
       "it, the privileged steps run there over ssh and the hunt runs "
       "HERE, where the credential is. Without it every step runs in "
       "this process, which needs root here.",
)
@click.option(
  "--remote-key", default=None,
  help="ssh identity for --remote (default: ~/.ssh/id_ed25519_targets "
       "when it exists).",
)
@click.option(
  "--remote-hone", default="/opt/f-hone", show_default=True,
  help="Staged f-hone root on the remote.",
)
@click.option(
  "--remote-fwl-repo", default="/opt/f", show_default=True,
  help="Staged f repo on the remote.",
)
@click.option(
  "--remote-kb", default="/opt/f-knowlege-base", show_default=True,
  help="Staged knowledge base on the remote.",
)
@click.option(
  "--cadence-minutes", default=90, show_default=True,
  help="How often the driver is scheduled. Recorded with each cycle "
       "so the digest can tell a quiet weekend from an absent one.",
)
@click.option(
  "--claude-home", default=None,
  help="HOME for the `claude` CLI, which selects WHICH subscription's "
       "credential store it reads. Defaults to $HONE_CLAUDE_HOME, "
       "then to the inherited HOME. The operator's `claude1` is a "
       "shell alias that sets this (~/.zshrc:92); an alias does not "
       "exist in a systemd unit, so it has to be named.",
)
def soak(
  kb: Path, fwl_repo: Path, target: Path | None, fwl_bin: str | None,
  model: str, hunt_turns: int, budget_usd: float, state_dir: Path,
  coverage_every: int, daemon_hunt_share: float, remote: str | None,
  remote_key: str | None, remote_hone: str, remote_fwl_repo: str,
  remote_kb: str, cadence_minutes: int, claude_home: str | None,
) -> None:
  """One soak cycle: preflight, regress, selftest, fuzz, hunt, tune.

  Intended to be driven by a systemd timer. Refuses to run unless the
  BPF oracle actually executes — an unprivileged soak compares one
  oracle against itself and reports a wall of green, which is worse
  than not running at all.

  With `--remote` the oracle steps execute on that host and the hunt
  executes here. That split exists because the two requirements do not
  coexist: root with a working BPF_PROG_RUN is on the VM, and the
  credential the `claude` CLI accepts is on the workstation.
  """
  try:
    bin_path = resolve_fwl_bin(fwl_bin)
  except FwlNotFound as exc:
    if remote is None:
      _console.print(f"[red]{exc}[/red]")
      sys.exit(1)
    # With a remote, `fwl` is only needed on the far side. Saying so
    # beats refusing to start on a host that never runs an oracle.
    bin_path = "fwl"

  host = None
  if remote is not None:
    host = RemoteHost.parse(
      remote,
      key=remote_key or remote_soak.default_key(),
      hone=remote_hone, fwl_repo=remote_fwl_repo, kb=remote_kb,
      hone_bin=f"{remote_hone.rstrip('/')}/.venv/bin/hone",
    )

  cfg = SoakConfig(
    kb=kb, fwl_repo=fwl_repo, fwl_bin=bin_path, target=target,
    model=model, daily_budget_usd=budget_usd, hunt_turns=hunt_turns,
    state_dir=state_dir, coverage_every=coverage_every,
    daemon_hunt_share=daemon_hunt_share, remote=host,
    cadence_minutes=cadence_minutes,
    claude_home=remote_soak_engine.resolve_claude_home(claude_home),
  )
  where = host.describe() if host else f"local uid={os.geteuid()}"
  _console.print(
    f"[bold]hone soak[/bold]  kb={kb}  fwl={fwl_repo}  oracles={where}"
  )

  def show(step) -> None:
    """Print one step the moment it finishes.

    Streamed rather than batched at the end: a cycle measures 75-90
    minutes, and `preflight` — the line that decides whether anything
    else this weekend is evidence — is known within seconds. The
    runbook tells the operator to read it before walking away, so it
    has to reach the journal before then.
    """
    colour = {
      "ok": "green", "findings": "red bold",
      "failed": "red bold", "skipped": "yellow",
    }.get(step.status, "white")
    _console.print(
      f"[{colour}]{step.status:<9}[/{colour}] {step.name:<28} "
      f"{step.seconds:6.1f}s  {step.detail}"
    )

  report = run_cycle(cfg, on_step=show)

  if report.aborted:
    _console.print(f"\n[red bold]soak aborted[/red bold]: {report.aborted}")
    sys.exit(78)  # EX_CONFIG
  _console.print(
    f"\n[bold]cycle complete[/bold]  findings={report.findings}"
  )
  if not report.ok:
    sys.exit(1)


@main.command("soak-step")
@click.argument("step", type=click.Choice(list(STEP_NAMES)))
@click.option(
  "--kb", type=click.Path(exists=True, path_type=Path),
  default=Path("../f-knowlege-base"), show_default=True,
  help="Knowledge-base root.",
)
@click.option(
  "--fwl-repo", type=click.Path(exists=True, path_type=Path),
  default=Path("../f"), show_default=True, help="FWL repo root.",
)
@click.option("--fwl-bin", default=None, help="Path to the fwl binary.")
@click.option(
  "--state-dir", type=click.Path(path_type=Path),
  default=Path(".state/soak"), show_default=True,
  help="Scratch state for this step. Cycle-spanning state belongs to "
       "the driver, not here.",
)
@click.option(
  "--prev-uncovered", type=int, default=None,
  help="The driver's previous never-taken count, so the coverage step "
       "can report the delta the operator reads.",
)
@click.option(
  "--prev-operand-uncovered", type=int, default=None,
  help="The driver's previous never-taken OPERAND count. Separate "
       "from --prev-uncovered because the two saturate at different "
       "times and a delta against a number nobody measured is worse "
       "than no delta.",
)
def soak_step(
  step: str, kb: Path, fwl_repo: Path, fwl_bin: str | None,
  state_dir: Path, prev_uncovered: int | None,
  prev_operand_uncovered: int | None,
) -> None:
  """Run ONE soak step and print its result as JSON.

  This is the far end of `hone soak --remote`. The driver runs on the
  operator's workstation, where the `claude` credential is; the steps
  that need root and a working BPF_PROG_RUN run here, where those are.

  The contract with the driver is the payload, not the exit code. A
  step that ran and FAILED still prints its JSON and exits 0 — that is
  a measurement with a bad result and the driver reports it as one.
  Only a step that could not run at all prints nothing, and the driver
  treats silence as "the far side never answered" and aborts the
  cycle. Do not "helpfully" exit non-zero on a failed step: it would
  make a real red result indistinguishable from an unreachable host.
  """
  try:
    bin_path = resolve_fwl_bin(fwl_bin)
  except FwlNotFound as exc:
    payload = {
      "steps": [{
        "name": step, "status": "failed",
        "detail": f"fwl not found on the oracle host: {exc}",
      }],
      "kb": {},
    }
    click.echo(f"{remote_soak.PAYLOAD_MARKER} {json.dumps(payload)}")
    return

  cfg = SoakConfig(
    kb=kb, fwl_repo=fwl_repo, fwl_bin=bin_path, state_dir=state_dir,
  )
  before = remote_soak.snapshot_kb(kb)
  try:
    previous = None
    if prev_uncovered is not None:
      previous = {"uncovered": prev_uncovered}
      if prev_operand_uncovered is not None:
        previous["operand_uncovered"] = prev_operand_uncovered
    results = local_steps(cfg, step, previous)
  except Exception as exc:  # noqa: BLE001 - a crash is still a result
    results = [SoakStepResult(
      name=step, status="failed",
      detail=f"{type(exc).__name__}: {exc}",
    )]
  payload = {
    "steps": [r.to_dict() for r in results],
    "kb": remote_soak.collect_new_kb_files(kb, before),
  }
  click.echo(f"{remote_soak.PAYLOAD_MARKER} {json.dumps(payload)}")


@main.command("verify-cases")
@click.option("--fwl-bin", default=None, help="Path to the fwl binary.")
@click.option(
  "--timeout", type=float, default=900.0, show_default=True,
  help="Ceiling for the whole verification run.",
)
def verify_cases(fwl_bin: str | None, timeout: float) -> None:
  """Run .pkt cases handed in on stdin; print the verdict as JSON.

  The far end of the reproducer gate. The gate runs where the hunt
  runs — the workstation — and the workstation cannot run the BPF
  oracle at all, so a case that only asserts something about the
  compiled program PASSES there. A gate that believed that would
  withdraw a correct declaration and hand the next cycle exactly the
  red baseline it exists to prevent.

  So the cases are shipped here, to the box with root and a working
  BPF_PROG_RUN, and the answer comes back with the oracle status
  attached. Same contract as `soak-step`: the payload is the result,
  and a case that FAILS is a measurement, not an error.

  Input on stdin is `{"files": [{"path": ..., "text": ...}]}`.
  """
  from . import reproducers

  raw = sys.stdin.read()
  try:
    request = json.loads(raw or "{}")
  except ValueError as exc:
    click.echo(
      f"{remote_soak.PAYLOAD_MARKER} "
      + json.dumps({"error": f"unreadable request: {exc}"})
    )
    return
  files = [
    (str(f.get("path", "")), str(f.get("text", "")))
    for f in request.get("files", [])
    if f.get("path")
  ]
  try:
    bin_path = resolve_fwl_bin(fwl_bin)
  except FwlNotFound as exc:
    click.echo(
      f"{remote_soak.PAYLOAD_MARKER} "
      + json.dumps({"error": f"fwl not found: {exc}"})
    )
    return
  verify = reproducers.local_verifier(bin_path, timeout=timeout)
  try:
    verdicts, oracle, bpf_ran = verify(files)
  except Exception as exc:  # noqa: BLE001 - the driver needs a payload
    click.echo(
      f"{remote_soak.PAYLOAD_MARKER} "
      + json.dumps({"error": f"{type(exc).__name__}: {exc}"})
    )
    return
  payload = {
    "oracle": oracle,
    "bpf_ran": bool(bpf_ran),
    "cases": [
      {
        "pkt_file": name,
        "passed": bool(v.passed),
        "oracles": dict(v.oracles),
      }
      for name, v in verdicts.items()
    ],
  }
  click.echo(f"{remote_soak.PAYLOAD_MARKER} {json.dumps(payload)}")


@main.command("soak-report")
@click.option(
  "--state-dir", type=click.Path(path_type=Path),
  default=Path(".state/soak"), show_default=True,
  help="Soak state root.",
)
@click.option(
  "--kb", type=click.Path(path_type=Path),
  default=Path("../f-knowlege-base"), show_default=True,
  help="Knowledge base, for the new-findings count.",
)
@click.option(
  "--day", default=None, help="UTC date YYYY-MM-DD (default: yesterday)."
)
@click.option(
  "--mail-to", default=None,
  help="Recipient. Without it the digest just prints.",
)
def soak_report(
  state_dir: Path, kb: Path, day: str | None, mail_to: str | None
) -> None:
  """Print (or mail) the daily soak digest."""
  digest = build_digest(state_dir, kb=kb, day=day)
  _console.print(f"[bold]{digest.subject}[/bold]\n")
  _console.print(digest.render())
  if mail_to and not mail_digest(digest, mail_to):
    _console.print(
      "\n[yellow]mailer unavailable — digest printed only[/yellow]"
    )


@main.command()
@click.option(
  "--fwl-src", type=click.Path(exists=True, path_type=Path),
  required=True,
  help="Directory CONTAINING the fwl/ package (e.g. <f-repo>/fwl).",
)
@click.option(
  "--corpus", type=click.Path(exists=True, path_type=Path),
  required=True, multiple=True,
  help="Corpus directory to run against each mutant. Repeatable — "
       "pass every corpus the harness claims to be covered by, or "
       "the ones you leave out report their gaps as this one's.",
)
@click.option(
  "--only", "only", default=None,
  help="Run a single mutation by id instead of the whole catalogue.",
)
@click.option(
  "--python", "python_bin", default="python3", show_default=True,
  help="Interpreter the mutant shim invokes.",
)
@click.option(
  "--timeout", default=900.0, show_default=True,
  help="Per-corpus-run timeout in seconds.",
)
@click.option(
  "--no-bundle", is_flag=True,
  help="Skip the whole-bundle load section. It is the only part of "
       "this command that can observe a defect in the artifact SET.",
)
def selftest(
  fwl_src: Path, corpus: tuple[Path, ...], only: str | None,
  python_bin: str, timeout: float, no_bundle: bool,
) -> None:
  """Plant known defects in the compiler; prove the harness sees them.

  Every other hone command asks "is the compiler correct?". This one
  asks "can this harness tell?" — it introduces real bugs one at a
  time and reports which ones the corpus catches, and by which
  oracle. A green run here is what makes a green run anywhere else
  worth believing.

  Two sections, two instruments, two denominators — deliberately never
  added together. The corpus section runs `fwl test`, which loads ONE
  object at a time. The whole-bundle section loads EVERY object of a
  multi-zone bundle under one bpffs pin root, which is the only way to
  observe a defect that is a property of the artifact set rather than
  of any single program.

  The bundle section reports THREE verdicts per mutation, not two.
  `unrepresentable` means the compiler now refuses to BUILD that
  planted defect — a product improvement that obsoletes a positive
  control. It is counted apart from detected and undetected and
  excluded from the detection denominator, and a catalogue in which
  nothing can still be planted fails the run: those scenarios would
  print the same green against a working compiler and a broken one.

  Exits non-zero if any mutation went undetected, if a mutation could
  not be applied, if the baseline corpus was not green, if a bundle
  scenario did not do what it declares, or if the bundle catalogue has
  no plantable defect left.
  """
  chosen = CATALOGUE
  if only:
    mut = by_id(only)
    if mut is None:
      ids = ", ".join(m.id for m in CATALOGUE)
      _console.print(f"[red]unknown mutation '{only}'[/red] — {ids}")
      sys.exit(2)
    chosen = (mut,)

  _console.print(
    f"[bold]selftest[/bold]  {len(chosen)} mutation(s)  "
    f"corpus={', '.join(str(c) for c in corpus)}"
  )
  try:
    report = run_selftest(
      fwl_src, list(corpus), mutations=chosen,
      python=python_bin, timeout=timeout,
    )
  except FileNotFoundError as exc:
    _console.print(f"[red]{exc}[/red]")
    sys.exit(2)

  if not report.baseline_green:
    _console.print(
      f"[red bold]baseline is not green[/red bold] "
      f"({report.baseline_cases} cases) — fix the corpus before "
      "measuring detection; every mutant would 'fail' for reasons "
      "that predate the mutation.\n"
      f"  {len(report.unexpected_red)} unexplained failure(s):"
    )
    for name in report.unexpected_red[:20]:
      _console.print(f"    {name}")
    _console.print(
      "  If one of these reproduces a known open finding, list it in "
      f"a {KNOWN_RED_FILE} file in its corpus root — naming it keeps "
      "it out of the baseline without hiding it."
    )
    sys.exit(1)

  if report.known_red_seen:
    _console.print(
      f"[yellow]note[/yellow]: {len(report.known_red_seen)} case(s) "
      "fail at baseline by declaration (open findings) and are "
      "excluded from detection counts: "
      f"{', '.join(report.known_red_seen[:6])}"
    )
  if report.stale_known_red:
    _console.print(
      f"[red]{len(report.stale_known_red)} {KNOWN_RED_FILE} entr(ies) "
      "now pass[/red] — remove them, or the next real failure of "
      f"those cases is excused: {', '.join(report.stale_known_red)}"
    )

  # An unavailable BPF oracle silently caps what is detectable. Say so
  # up front, loudly, with the fix — a low detection rate below is a
  # consequence of this, not a property of the compiler.
  if not report.bpf_available:
    _console.print(
      "\n[red bold]>> BPF oracle never ran[/red bold] — "
      f"{report.bpf_skipped}/{report.baseline_cases} cases skipped "
      "it. Only interpreter-visible defects can be caught. Run as "
      "root (BPF_PROG_RUN needs privilege when "
      "kernel.unprivileged_bpf_disabled is set)."
    )
  elif report.bpf_skipped:
    _console.print(
      f"[yellow]note[/yellow]: BPF oracle ran on {report.bpf_ran} "
      f"cases, skipped {report.bpf_skipped}."
    )

  # Cases no oracle can observe are not passes. They are reported
  # every run, whether or not a mutation happens to depend on them,
  # because the number only ever grows quietly.
  if report.bpf_unobservable:
    _console.print(
      f"[yellow]>> {report.bpf_unobservable} case(s) have no "
      "behavioral oracle[/yellow] — the program loaded and the "
      "verifier accepted it, but BPF_PROG_RUN cannot observe where "
      "a redirect went. Root does not fix this; only the wire oracle "
      "(f-rig bench) can."
    )

  _console.print("")
  for res in report.results:
    if res.status == "detected":
      tag = "[green]DETECTED[/green]"
    elif res.status == "undetected":
      tag = "[red]UNDETECTED[/red]"
    elif res.status == "flaky":
      tag = "[red bold]FLAKY[/red bold]"
    elif res.status == "no_coverage":
      tag = "[magenta]NO COVERAGE[/magenta]"
    else:
      tag = "[yellow]NOT APPLIED[/yellow]"
    _console.print(f"{tag}  {res.mutation.id}  ({res.seconds:.0f}s)")
    _console.print(f"          {res.mutation.description}")
    if res.status == "detected":
      _console.print(
        f"          {res.failed_cases}/{res.total_cases} cases failed"
        f"  caught by: {', '.join(res.caught_by) or 'unknown'}"
      )
    elif res.status == "undetected" and res.covering_cases > 0:
      _console.print(
        f"          {res.covering_cases} case(s) exercise "
        f"'{res.mutation.requires}' and none noticed — the "
        "assertions, not the coverage, are the gap"
      )
    if res.detail:
      _console.print(f"          {res.detail}")

  measurable = len(report.measurable)
  _console.print(
    f"\n[bold]detection rate {len(report.detected)}/{measurable}"
    f"[/bold]  ({report.detection_rate:.0%})"
    f"  over {report.baseline_cases} corpus cases"
  )
  if report.uncovered:
    ids = ", ".join(r.mutation.id for r in report.uncovered)
    _console.print(
      f"[magenta]{len(report.uncovered)} mutation(s) excluded from "
      f"that rate — the corpus cannot see them at all[/magenta]: {ids}"
    )

  bundle_ok = True if no_bundle else _selftest_bundle_section(
    fwl_src, python_bin
  )
  if no_bundle:
    _console.print(
      "\n[yellow]whole-bundle section skipped[/yellow] — nothing in "
      "this run observed a multi-zone bundle load, so nothing here is "
      "evidence about defects in the artifact set."
    )

  if report.sound and bundle_ok:
    _console.print(
      "[green]The harness fails when it should. Green runs mean "
      "something.[/green]"
    )
    return
  if report.sound:
    sys.exit(1)
  # Two different failures, two different fixes. Saying "the harness
  # is blind" when the real problem is "this corpus has no such case"
  # sends the reader to the wrong file.
  if len(report.uncovered) == len(
    [r for r in report.results if not r.as_expected]
  ):
    _console.print(
      "[magenta bold]This corpus cannot exercise every defect in the "
      "catalogue.[/magenta bold] Nothing here is evidence about the "
      "listed surfaces — add cases, or run against a corpus that has "
      "them, before reading this as coverage."
    )
    sys.exit(1)
  _console.print(
    "[red bold]This harness cannot see defects it should see.[/red bold]"
    " Treat any green run as unproven until this passes."
  )
  sys.exit(1)


def _selftest_bundle_section(fwl_src: Path, python_bin: str) -> bool:
  """Run the whole-bundle load section; True when it behaved.

  Reported apart from the corpus numbers on purpose. The two sections
  measure different things with different instruments, and one rate
  spanning both would describe neither: no corpus case is a multi-zone
  bundle load, and no bundle scenario is a packet verdict.
  """
  import tempfile as _tempfile

  from .selftest import bundle as bundle_mod
  from .selftest.engine import make_shim

  _console.print(
    "\n[bold]whole-bundle load[/bold] — every zone object of a bundle "
    "resident at once under one bpffs pin root, which is what `fd` "
    "does and what no single-object oracle can reproduce"
  )
  package = (fwl_src / "fwl").resolve()
  with _tempfile.TemporaryDirectory(prefix="hone-bundle-shim-") as tmp:
    shim = make_shim(Path(tmp), fwl_src.resolve(), python_bin)
    try:
      results = bundle_mod.run_scenarios(str(shim))
      baseline = bundle_mod.baseline_bundle_digests(str(shim))
    except bundle_mod.BundleUnavailable as exc:
      _console.print(
        f"\n[red bold]>> whole-bundle section could not run[/red "
        f"bold] — {exc}\nThis is NOT a skip anything may inherit: a "
        "defect in the artifact set went unmeasured in this run. It "
        "needs root, clang and a bpffs."
      )
      return False
    # Deliberately its own try. An unbuildable mutant used to abort
    # the whole section from inside the block above, discarding the
    # scenario results that had already been computed and reporting
    # NOTHING — which is the same silence this harness exists to
    # eliminate, one level up. A mutant that cannot run is now one
    # mutant's verdict, never the section's.
    mutants = []
    for mut in bundle_mod.BUNDLE_MUTATIONS:
      try:
        mutants.append(bundle_mod.run_mutation(
          package, mut, python_bin, baseline_digests=baseline
        ))
      except bundle_mod.BundleUnavailable as exc:
        mutants.append(bundle_mod.BundleMutantResult(
          mutation=mut, status="unavailable",
          detail=(
            f"the environment stopped being able to run the check "
            f"partway through the sweep: {exc}"
          ),
        ))

  _render_bundle_results(results)
  measured = [r for r in results if not r.control]
  stale = [r for r in measured if r.stale_declaration]
  if stale:
    _console.print(
      f"[red]{len(stale)} bundle scenario(s) declared open now "
      "PASS[/red] — drop the declaration, or the next regression of "
      "that property is excused: "
      + ", ".join(r.scenario.id for r in stale)
    )
  tally = bundle_mod.tally_mutants(mutants)
  _render_bundle_mutants(mutants, tally)
  declared = [r for r in measured if r.scenario.open_finding]
  if declared:
    _console.print(
      f"[yellow]{len(declared)} bundle scenario(s) fail by "
      "declaration[/yellow] — they reproduce an open finding whose "
      "fix is not on this branch. They are reported every run and "
      "are excluded from the mutation signal, never hidden: "
      + ", ".join(r.scenario.id for r in declared)
    )
  return all(r.as_expected for r in measured) and tally.sound


# How each bundle mutation verdict prints. `unrepresentable` is
# deliberately its own colour: green would read as a catch it is not,
# and red would read as a harness failure it is not either.
_MUTANT_TAGS = {
  "detected": "[green]DETECTED[/green]",
  "unrepresentable": "[cyan]UNREPRESENTABLE[/cyan]",
  "undetected": "[red]UNDETECTED[/red]",
  "no_effect": "[red]NO EFFECT[/red]",
  "not_applied": "[yellow]NOT APPLIED[/yellow]",
  "mutant_broken": "[red bold]MUTANT BROKEN[/red bold]",
  "inconclusive": "[red bold]INCONCLUSIVE[/red bold]",
}


def _render_bundle_mutants(mutants, tally) -> None:
  """Print each bundle mutation's verdict and the tally beneath it."""
  for res in mutants:
    tag = _MUTANT_TAGS.get(res.status, f"[red]{res.status.upper()}[/red]")
    _console.print(f"{tag}  {res.mutation.id}")
    if res.detail:
      _console.print(f"          {res.detail}", markup=False)
  _console.print(f"[bold]bundle mutation {tally.summary()}[/bold]")
  if tally.unrepresentable:
    _console.print(
      f"[cyan]{len(tally.unrepresentable)} mutation(s) are excluded "
      "from that denominator[/cyan] — the build REJECTS the defect, so "
      "it can no longer be planted. That is a product improvement, not "
      "a catch and not a miss; it is reported so a control that has "
      "stopped measuring cannot pass for one that still does: "
      + ", ".join(r.mutation.id for r in tally.unrepresentable)
    )
  if not tally.has_control:
    _console.print(
      "[red bold]>> the bundle catalogue has NO live positive "
      "control[/red bold] — every mutation in it is unrepresentable, "
      "so these scenarios would print the same green against a working "
      "compiler and a broken one. A run where everything is "
      "unrepresentable is not a passing run. Add a mutation the "
      "current compiler will still build."
    )


@main.command("corpus-coverage")
@click.option(
  "--corpus", type=click.Path(exists=True, path_type=Path),
  required=True, multiple=True,
  help="Corpus directory to profile. Repeatable.",
)
def corpus_coverage(corpus: tuple[Path, ...]) -> None:
  """What a corpus is able to observe, before any oracle runs.

  Answers the question that makes an undetected mutation readable:
  does the corpus exercise this construct at all? Needs no privilege
  and no compiler, so it is the cheap check to run before spending
  half an hour of BPF runs discovering the corpus was never looking.
  """
  cov = selftest_coverage.scan(list(corpus))
  _console.print(
    f"\n[bold]corpus coverage[/bold]  {cov.cases} case(s) across "
    f"{len(corpus)} root(s)\n"
  )
  for name, (label, _) in selftest_coverage.FEATURES.items():
    n = cov.count(name)
    colour = "green" if n else "red bold"
    _console.print(f"  [{colour}]{n:>5}[/{colour}]  {name:<16} {label}")
  needed = {m.requires for m in CATALOGUE if m.requires}
  blind = sorted(f for f in needed if not cov.count(f))
  if blind:
    _console.print(
      f"\n[red bold]{len(blind)} feature(s) the mutation catalogue "
      f"depends on have zero cases[/red bold]: {', '.join(blind)}"
    )
  if cov.unparsed:
    _console.print(
      f"\n[yellow]{len(cov.unparsed)} .pkt file(s) did not parse[/yellow]"
      " — their coverage is unknown, not zero:"
    )
    for path in cov.unparsed[:10]:
      _console.print(f"    {path}")


@main.command("emit")
@click.argument(
  "source", type=click.Path(exists=True, path_type=Path)
)
@click.option(
  "--fwl-src", type=click.Path(exists=True, path_type=Path),
  default=Path("../f/fwl"), show_default=True,
  help="Directory CONTAINING the fwl/ package.",
)
@click.option(
  "--side-by-side", is_flag=True,
  help="Print the policy first, then its emitted C.",
)
def emit(source: Path, fwl_src: Path, side_by_side: bool) -> None:
  """Print the C the compiler generates for a .fw policy.

  Every analysis hone has performed until now reasoned about the
  generator — `emitter.py`, the Python that writes the C. It has never
  looked at the C itself, nor at the object it compiles to. That is a
  whole surface at zero coverage, and it is the only view of the
  compiler that does not pass through the interpreter at any point:
  the interpreter and the emitter share the AST, the analyzer and one
  reading of the spec, so a misunderstanding they share is invisible
  to any comparison between them. The emitted artifact is downstream
  of the emitter alone.

  The intended use is a code review: read the policy, read the C, and
  answer whether this C implements what this policy says. The
  reference is the policy text and the FWL spec — NOT the
  interpreter. Reaching for the interpreter to settle a question here
  throws away the independence that makes the exercise worth doing.
  """
  import sys as _sys
  _sys.path.insert(0, str(fwl_src.resolve()))
  from fwl import analyzer, emitter, parser
  from fwl.errors import FwlException

  policy = source.read_text(encoding="utf-8")
  try:
    program = analyzer.analyze(parser.parse(policy))
  except FwlException as exc:
    _console.print(f"[red]{exc.error.format()}[/red]")
    sys.exit(2)

  if side_by_side:
    _console.print("[bold]=== policy[/bold]")
    print(policy)
    _console.print("[bold]=== emitted C[/bold]")
  print(emitter.emit(program))


@main.command("artifact-check")
@click.option(
  "--corpus", type=click.Path(exists=True, path_type=Path),
  required=True, multiple=True,
  help="Corpus directory whose policies to compile and check.",
)
@click.option(
  "--fwl-src", type=click.Path(exists=True, path_type=Path),
  default=Path("../f/fwl"), show_default=True,
  help="Directory CONTAINING the fwl/ package.",
)
@click.option("--limit", default=0, help="Stop after N policies (0=all).")
def artifact_check(
  corpus: tuple[Path, ...], fwl_src: Path, limit: int
) -> None:
  """Check structural invariants of the C the compiler emits.

  Reads the artifact rather than the generator. It is the only view in
  hone that does not pass through the interpreter, so it can see
  things a shared-lineage comparison cannot — most directly, a rule
  that vanishes during emission, which no behavioural test catches
  unless it happens to send a packet matching exactly that rule.

  A green result is evidence about STRUCTURE and nothing more. It does
  not say the emitted program means what the policy says; that
  question belongs to a reading review (`hone emit`) and to the
  corpus.
  """
  import sys as _sys
  import yaml as _yaml
  _sys.path.insert(0, str(fwl_src.resolve()))
  from fwl import analyzer, emitter, parser
  from fwl.errors import FwlException

  paths = []
  for root in corpus:
    paths.extend(sorted(root.rglob("*.pkt")))
  if limit:
    paths = paths[:limit]

  checked = skipped = unchecked = 0
  violations: list[tuple[str, str, str]] = []
  for path in paths:
    try:
      doc = _yaml.safe_load(path.read_text(encoding="utf-8"))
    except _yaml.YAMLError:
      skipped += 1
      continue
    policy = (doc or {}).get("source_fw")
    if not isinstance(policy, str):
      skipped += 1
      continue
    try:
      program = analyzer.analyze(parser.parse(policy))
      emitted = emitter.emit(program)
    except FwlException:
      # Negative compile tests belong in the corpus; they are not
      # artifacts to check.
      skipped += 1
      continue
    checked += 1
    report = selftest_artifact.check(policy, emitted)
    unchecked += len(report.unchecked)
    for v in report.violations:
      violations.append((path.name, v.invariant, v.detail))

  _console.print(
    f"\n[bold]artifact check[/bold]  {checked} policy/ies compiled, "
    f"{skipped} skipped (no policy, or a negative compile case)\n"
  )
  if unchecked:
    _console.print(
      f"[yellow]{unchecked} invariant(s) not evaluated[/yellow] — "
      "counted apart from the ones that held, because a skipped check "
      "is not a passing check.\n"
    )
  if not violations:
    _console.print(
      "[green]Every structural invariant holds.[/green] That is "
      "evidence about structure — it does NOT say the emitted "
      "programs mean what their policies say."
    )
    return
  by_invariant: dict[str, int] = {}
  for _, inv, _detail in violations:
    by_invariant[inv] = by_invariant.get(inv, 0) + 1
  _console.print(
    f"[red bold]{len(violations)} violation(s)[/red bold] across "
    f"{len(by_invariant)} invariant(s):"
  )
  for inv, n in sorted(by_invariant.items(), key=lambda kv: -kv[1]):
    _console.print(f"  [red]{n:>5}[/red]  {inv}")
  _console.print("")
  for name, inv, detail in violations[:15]:
    _console.print(f"  {name}\n      [{inv}] {detail}")
  sys.exit(1)


@main.command("write-coverage")
@click.option(
  "--corpus", type=click.Path(exists=True, path_type=Path),
  required=True, multiple=True,
  help="Corpus directory to sweep. Repeatable.",
)
@click.option(
  "--fwl-src", type=click.Path(exists=True, path_type=Path), default=None,
  help="Directory CONTAINING the fwl/ package. Given it, the sweep "
       "also checks each site's declared gates still exist.",
)
def write_coverage(corpus: tuple[Path, ...], fwl_src: Path | None) -> None:
  """Which state the program WRITES, and whether any case sees it.

  Two survivors in a row came from one blind spot — the corpus tests
  what a construct reads and not what it writes — found by intuition
  both times. This is that hypothesis made systematic: every piece of
  state the emitted program mutates, and whether a case exists that
  spans the write and the read of it.

  UNOBSERVED rows are where to plant the next mutation, and it should
  survive. DEAD rows are where NOT to: nothing reads that state back,
  so a mutation there is an equivalent program and an undetected
  result says nothing about the corpus.
  """
  emitter_src = ""
  if fwl_src is not None:
    emitter = fwl_src / "fwl" / "emitter.py"
    if emitter.exists():
      emitter_src = emitter.read_text(encoding="utf-8")
  rows = selftest_writes.sweep(list(corpus), emitter_src or None)
  cov = selftest_coverage.scan(list(corpus))
  _console.print(
    f"\n[bold]write coverage[/bold]  {cov.cases} case(s) across "
    f"{len(corpus)} root(s)\n"
  )
  colours = {
    "COVERED": "green", "UNOBSERVED": "red bold", "DEAD": "yellow",
  }
  for row in rows:
    colour = colours[row.verdict]
    _console.print(
      f"  [{colour}]{row.verdict:<11}[/{colour}] {row.site.name:<30} "
      f"uses={row.using_cases:<4} observes={row.observing_cases}"
    )
    _console.print(f"      writes: {row.site.writes}")
    if row.site.read_back_by:
      _console.print(f"      read by: {row.site.read_back_by}")
    else:
      _console.print(
        "      [yellow]nothing reads this back[/yellow] — a mutation "
        "here would be an equivalent program, not a defect"
      )
    if row.site.mutations:
      _console.print(
        f"      mutations: {', '.join(row.site.mutations)}"
      )
    if row.multi_gated:
      _console.print(
        f"      [yellow]{len(row.site.gates)} gates guard this "
        "write[/yellow] — COVERED means some case reaches it down "
        "SOME path, not every path. Check for a case per gate."
      )
    for gate in row.stale_gates:
      _console.print(
        f"      [red]stale gate[/red]: {gate[:60]!r} no longer "
        "appears exactly once in the emitter — this row's reasoning "
        "about which paths reach the write is out of date"
      )
    _console.print("")

  gaps = [r for r in rows if r.verdict == "UNOBSERVED"]
  if gaps:
    _console.print(
      f"[red bold]{len(gaps)} write(s) nothing observes[/red bold] — "
      "each is a place a planted defect should survive:"
    )
    for row in gaps:
      have = "has a mutation" if row.site.mutations else "NO MUTATION YET"
      _console.print(f"    {row.site.name}  ({have})")
  else:
    _console.print(
      "[green]Every write with a reader is spanned by some case."
      "[/green]"
    )
  dead = [r for r in rows if r.verdict == "DEAD"]
  if dead:
    _console.print(
      f"\n[yellow]{len(dead)} dead write(s)[/yellow] — do not plant "
      f"mutations here: {', '.join(r.site.name for r in dead)}"
    )


@main.command("corpus-mint")
@click.option(
  "--strategy", required=True,
  type=click.Choice(sorted(_STRATEGIES)),
  help="Generator whose candidates become corpus cases.",
)
@click.option(
  "--out", type=click.Path(path_type=Path), required=True,
  help="Directory to write .pkt files into (created if absent).",
)
@click.option(
  "--count", default=32, show_default=True,
  help="How many candidates to keep.",
)
@click.option(
  "--stride", default=1, show_default=True,
  help="Take every Nth candidate, so a keep of 32 spans the whole "
       "sweep instead of clustering at its start.",
)
@click.option("--prefix", default="", help="Filename prefix.")
@click.option(
  "--family", default=None,
  help="Mint ONE family of the strategy (its function name without "
       "the leading underscore) instead of the round-robin over all "
       "of them. Use it to add a new family to an existing corpus "
       "directory without re-minting what is already there.",
)
def corpus_mint(
  strategy: str, out: Path, count: int, stride: int, prefix: str,
  family: str | None,
) -> None:
  """Freeze fuzz-strategy candidates into a permanent corpus.

  A strategy run is ephemeral: it proves something today and leaves
  nothing behind that a future regression run can trip over. Minting
  turns a slice of one into .pkt files that live in a corpus forever,
  which is how a fuzzed surface becomes a covered one.

  The minted cases are checked for LOADABILITY here and nothing more —
  run `fwl test` on the output directory before committing it, and
  drop anything that fails: a corpus case asserting the wrong thing is
  worse than none.
  """
  gen = _resolve_generator(strategy, family)
  out.mkdir(parents=True, exist_ok=True)
  written = 0
  paths: list[Path] = []
  for i, cand in enumerate(gen()):
    if i % max(stride, 1):
      continue
    if written >= count:
      break
    path = out / f"{prefix}{cand.name}.pkt"
    path.write_text(cand.pkt_yaml, encoding="utf-8")
    paths.append(path)
    written += 1
  unloadable = _unloadable_cases(paths)
  _console.print(
    f"minted [bold]{written}[/bold] case(s) from {strategy} into {out}"
  )
  if unloadable:
    # A generator that emits a file the loader rejects has produced
    # nothing at all, and `fwl test` on the directory ABORTS on the
    # first one rather than reporting it as a failed case — so without
    # this check a broken generator looks like a mint that worked.
    _console.print(
      f"[bold red]{len(unloadable)} minted case(s) do not load[/bold red]"
      " — the generator is broken, not the corpus:"
    )
    for path, why in unloadable[:10]:
      _console.print(f"  {path.name}: {why}")
    raise SystemExit(1)
  _console.print(
    "[yellow]verify before committing[/yellow]: fwl test "
    f"{out}"
  )


def _resolve_generator(strategy: str, family: str | None):
  """The zero-arg candidate generator for a strategy, or one family.

  Raises rather than falling back to the whole strategy when the name
  does not match: silently minting 400 cases where 20 were asked for
  is the kind of surprise that ends up committed.
  """
  if family is None:
    return _STRATEGIES[strategy]
  module = sys.modules[_STRATEGIES[strategy].__module__]
  families = getattr(module, "FAMILIES", ())
  by_name = {fn.__name__.lstrip("_"): fn for fn in families}
  if family not in by_name:
    raise SystemExit(
      f"strategy {strategy!r} has no family {family!r}; "
      f"available: {', '.join(sorted(by_name)) or '(none declared)'}"
    )
  return by_name[family]


def _unloadable_cases(paths) -> list:
  """Which of `paths` the .pkt loader refuses, and why.

  Loading is not verification — that is what `fwl test` is for — but
  it is the one check that costs nothing and catches the whole class
  of generator bugs that produce syntactically dead files.
  """
  try:
    from fwl import pkt as fwl_pkt
  except ImportError:
    return []
  bad = []
  for path in paths:
    try:
      fwl_pkt.load(path)
    except Exception as exc:  # noqa: BLE001 — report every refusal
      bad.append((path, f"{type(exc).__name__}: {exc}"))
  return bad


@main.command("bundle-check")
@click.option(
  "--fwl-src", type=click.Path(exists=True, path_type=Path),
  default=Path("../f/fwl"), show_default=True,
  help="Directory CONTAINING the fwl/ package.",
)
@click.option(
  "--only", default=None,
  help="Run a single scenario by id instead of all of them.",
)
@click.option(
  "--python", "python_bin", default="python3", show_default=True,
  help="Interpreter the fwl shim invokes.",
)
@click.option(
  "--no-control", is_flag=True,
  help="Skip the harness-side control arm (not recommended: without "
       "it an always-red check and a discriminating one look alike).",
)
@click.option(
  "--mutate", "mutate", default=None,
  help="Plant a bundle mutation ('all' or an id) in a copy of the "
       "compiler and report whether the scenarios catch it.",
)
@click.option(
  "--corpus", type=click.Path(exists=True, path_type=Path),
  multiple=True,
  help="With --mutate: also run the corpus against the same mutant, "
       "so 'invisible to one instrument, visible to the other' is a "
       "measurement rather than an argument. Repeatable.",
)
def bundle_check(
  fwl_src: Path, only: str | None, python_bin: str, no_control: bool,
  mutate: str | None, corpus: tuple[Path, ...],
) -> None:
  """Load a whole multi-zone bundle at once and check zone isolation.

  Every other behavioural oracle here loads ONE object at a time,
  because that is what BPF_PROG_RUN does. A defect that only exists
  when several objects of a bundle are resident together therefore
  cannot arise, and hone is blind to it by construction — 587 corpus
  cases and eight hunts passed while one was live.

  This loads every zone object of a bundle under ONE bpffs pin root,
  the way `fd` does, drives traffic into one zone and asks the
  behavioural question: did another zone's private counters move? The
  load half (does every object still load?) is reported too, but it is
  the weaker half: the equal-slot-count bundle loads fine and
  cross-wires silently, which is the dangerous case.

  Exits non-zero when a scenario's outcome is not what it declares.
  """
  import tempfile as _tempfile

  from .selftest import bundle as bundle_mod
  from .selftest.engine import make_shim

  chosen = bundle_mod.SCENARIOS
  if only:
    scn = bundle_mod.by_id(only)
    if scn is None:
      ids = ", ".join(s.id for s in bundle_mod.SCENARIOS)
      _console.print(f"[red]unknown scenario '{only}'[/red] — {ids}")
      sys.exit(2)
    chosen = (scn,)

  if os.geteuid() != 0:
    _console.print(
      "[red bold]>> not root[/red bold] — loading BPF objects and "
      "creating pins under /sys/fs/bpf (mode 700) both need "
      "privilege. This command will report `unavailable`, which is "
      "NOT a pass. Run it as root on the measurement host."
    )

  _console.print(
    f"[bold]bundle-check[/bold]  {len(chosen)} scenario(s)  "
    f"fwl-src={fwl_src}"
  )

  if mutate:
    if mutate == "all":
      muts = bundle_mod.BUNDLE_MUTATIONS
    else:
      one = bundle_mod.mutation_by_id(mutate)
      if one is None:
        ids = ", ".join(m.id for m in bundle_mod.BUNDLE_MUTATIONS)
        _console.print(f"[red]unknown mutation '{mutate}'[/red] — {ids}")
        sys.exit(2)
      muts = (one,)
    _run_bundle_mutations(
      bundle_mod, fwl_src, muts, chosen, python_bin, list(corpus)
    )
    return

  with _tempfile.TemporaryDirectory(prefix="hone-bundle-shim-") as tmp:
    shim = make_shim(Path(tmp), fwl_src.resolve(), python_bin)
    try:
      results = bundle_mod.run_scenarios(
        str(shim), chosen, with_control=not no_control
      )
    except bundle_mod.BundleUnavailable as exc:
      _console.print(
        f"\n[red bold]UNAVAILABLE[/red bold] — {exc}\n"
        "This is not a pass and not a skip that anything may inherit: "
        "the check did not run at all."
      )
      sys.exit(2)

  _render_bundle_results(results)
  measured = [r for r in results if not r.control]
  bad = [r for r in measured if not r.as_expected]
  stale = [r for r in measured if r.stale_declaration]
  if stale:
    _console.print(
      f"[red]{len(stale)} scenario(s) declared open now PASS[/red] — "
      "drop the `open_finding` declaration, or the next real "
      "regression of that property is excused: "
      + ", ".join(r.scenario.id for r in stale)
    )
    sys.exit(1)
  if bad:
    sys.exit(1)


def _corpus_verdict_for(
  fwl_src: Path, corpus: list[Path], mut, python_bin: str
) -> str:
  """Run the corpus against one mutant; return its status line.

  The point of running it here is negative evidence: a bundle defect
  that the whole corpus still passes is the measurement behind the
  claim that a single-object oracle structurally cannot see it. Left
  as an argument it is just an assertion.
  """
  try:
    rep = run_selftest(
      fwl_src, corpus, mutations=(mut,), python=python_bin
    )
  except FileNotFoundError as exc:
    return f"corpus run failed: {exc}"
  if not rep.baseline_green:
    return (
      f"corpus baseline is not green ({rep.baseline_cases} cases, "
      f"{len(rep.unexpected_red)} unexplained) — no corpus verdict"
    )
  if not rep.results:
    return "corpus produced no result"
  res = rep.results[0]
  return (
    f"corpus: {res.status.upper()} "
    f"({res.failed_cases}/{rep.baseline_cases} cases failed)"
  )


def _run_bundle_mutations(
  bundle_mod, fwl_src: Path, muts, scenarios, python_bin: str,
  corpus: list[Path] | None = None,
) -> None:
  """Plant each bundle mutation and report whether it was caught."""
  package = (fwl_src / "fwl").resolve()
  if not (package / "cli.py").exists():
    _console.print(
      f"[red]no fwl package at {package}[/red] — --fwl-src must name "
      "the directory that CONTAINS the fwl/ package"
    )
    sys.exit(2)
  live = [s for s in scenarios if not s.open_finding]
  _console.print(
    f"planting {len(muts)} bundle mutation(s); {len(live)} of "
    f"{len(scenarios)} scenario(s) are live (the rest are declared "
    "open and fail with or without a defect, so they carry no signal)"
  )
  import tempfile as _tempfile

  from .selftest.engine import make_shim

  with _tempfile.TemporaryDirectory(prefix="hone-bundle-base-") as tmp:
    shim = make_shim(Path(tmp), fwl_src.resolve(), python_bin)
    try:
      baseline = bundle_mod.baseline_bundle_digests(str(shim), scenarios)
    except bundle_mod.BundleUnavailable as exc:
      _console.print(f"\n[red bold]UNAVAILABLE[/red bold] — {exc}")
      sys.exit(2)
  outcomes = []
  for mut in muts:
    try:
      res = bundle_mod.run_mutation(
        package, mut, python_bin, scenarios=scenarios,
        baseline_digests=baseline,
      )
    except bundle_mod.BundleUnavailable as exc:
      _console.print(f"\n[red bold]UNAVAILABLE[/red bold] — {exc}")
      sys.exit(2)
    outcomes.append(res)
    tag = _MUTANT_TAGS.get(
      res.status, f"[yellow]{res.status.upper()}[/yellow]"
    )
    _console.print(f"\n{tag}  {mut.id}")
    _console.print(f"          {mut.description}")
    if res.detail:
      _console.print(f"          {res.detail}", markup=False)
    for arm in res.results:
      _console.print(
        f"            {arm.scenario.id}: {arm.status}", markup=False
      )
    if corpus:
      line = _corpus_verdict_for(fwl_src, corpus, mut, python_bin)
      colour = "red" if "UNDETECTED" in line else "yellow"
      _console.print(f"          [{colour}]{line}[/{colour}]")
      if "UNDETECTED" in line:
        _console.print(
          "          not an assertion gap and not a case gap: `fwl "
          "test` compiles every policy single-object, so the "
          "bundle-only emission the mutation changes is never "
          "produced there at all. A whole emission mode of the "
          "compiler is unreachable from the corpus, which is what "
          "this section covers — measured here rather than argued."
        )
  tally = bundle_mod.tally_mutants(outcomes)
  _console.print(f"\n[bold]bundle mutation {tally.summary()}[/bold]")
  _console.print(f"over {len(live)} live scenario(s)")
  if tally.unrepresentable:
    _console.print(
      f"[cyan]{len(tally.unrepresentable)} excluded from that "
      "denominator[/cyan] — the build rejects the defect, so it can no "
      "longer be planted: "
      + ", ".join(r.mutation.id for r in tally.unrepresentable)
    )
  if not tally.has_control:
    _console.print(
      "[red bold]>> no live positive control left in this "
      "selection[/red bold] — everything planted here is "
      "unrepresentable, so a green scenario set proves nothing."
    )
  if not tally.sound:
    sys.exit(1)


def _render_bundle_results(results) -> None:
  """Print one line group per bundle scenario arm."""
  _console.print("")
  for res in results:
    tag = {
      "isolated": "[green]ISOLATED[/green]",
      "shared": "[green]SHARED[/green]",
      "aliased": "[red]ALIASED[/red]",
      "not_shared": "[red]NOT SHARED[/red]",
      "load_failed": "[red]LOAD FAILED[/red]",
      "inconclusive": "[red bold]INCONCLUSIVE[/red bold]",
      # A scenario whose bundle the compiler would not emit asserted
      # nothing. Never a pass, and never as-expected even under an
      # `open_finding` declaration — a build error must not be able to
      # stand in for the failure a declaration predicts.
      "build_rejected": "[red]BUILD REJECTED[/red]",
      "build_crashed": "[red bold]BUILD CRASHED[/red bold]",
    }.get(res.status, f"[yellow]{res.status.upper()}[/yellow]")
    arm = " [dim](harness control arm)[/dim]" if res.control else ""
    _console.print(f"{tag}  {res.scenario.id}{arm}")
    _console.print(f"          {res.scenario.description}")
    loads = ", ".join(
      f"{z.zone}={'loaded' if z.loaded else 'REFUSED'}"
      for z in res.zones
    )
    _console.print(f"          zone objects: {loads}")
    if res.counters:
      counts = "  ".join(
        f"{zone}:{sum(slots.values())}"
        for zone, slots in sorted(res.counters.items())
      )
      _console.print(f"          counters after drive: {counts}")
    if res.pins:
      _console.print(
        f"          pinned under the shared root: "
        f"{', '.join(res.pins)}", markup=False
      )
    if res.global_private_pins:
      # Structural, and not the verdict — but a scenario set that
      # only drives counters must not be able to report all-clear on
      # a bundle whose rate-limit or geoip maps carry the same
      # collision. This is the audit the finding asked for.
      _console.print(
        "          [yellow]map(s) pinned that should not be[/yellow]: "
        + ", ".join(res.global_private_pins)
        + " — a zone-private map under a bundle-global name (the "
        "counters defect class), or a map that must never be pinned "
        "at all (a devmap, which libbpf cannot reuse from a pin), "
        "whether or not a scenario drives traffic through them"
      )
    if res.detail:
      # markup off: details quote libbpf and carry map ids, and a
      # console that swallows `[...]` as a style tag would silently
      # drop exactly the evidence the line exists to deliver.
      _console.print(f"          {res.detail}", markup=False)
    if res.scenario.open_finding and not res.control:
      _console.print(
        f"          [yellow]declared open[/yellow]: reproduces "
        f"finding/{res.scenario.open_finding} — the fix is in the "
        "emitter and is not on this branch, so this failure is "
        "expected and is reported, not hidden."
      )
  measured = [r for r in results if not r.control]
  passed = [r for r in measured if r.passed]
  _console.print(
    f"\n[bold]bundle scenarios {len(passed)}/{len(measured)} "
    f"passing[/bold]"
  )
  controls = [r for r in results if r.control]
  if controls:
    ok = [r for r in controls if r.passed]
    _console.print(
      f"[dim]control arms {len(ok)}/{len(controls)} passing — the "
      "same scenarios with the harness renaming the zone-private "
      "maps in the emitted artifact. A control that also fails means "
      "the check is red for some other reason and proves nothing "
      "about pin names.[/dim]"
    )


@main.command("branch-coverage")
@click.option(
  "--corpus", type=click.Path(exists=True, path_type=Path),
  required=True, multiple=True,
  help="Corpus directory to drive through the instrumented programs. "
       "Repeatable — pass every root, or the ones you leave out "
       "report their gaps as this one's.",
)
@click.option(
  "--fwl-src", type=click.Path(exists=True, path_type=Path),
  default=Path("../f/fwl"), show_default=True,
  help="Directory CONTAINING the fwl/ package.",
)
@click.option("--limit", default=0, help="Stop after N cases (0=all).")
@click.option(
  "--no-parity", is_flag=True,
  help="Skip the uninstrumented control run. Halves the compile cost "
       "and removes the only evidence that the instrument did not "
       "change the program it measures.",
)
@click.option(
  "--show", default=40, show_default=True,
  help="How many uncovered branches to print (0 = all).",
)
@click.option(
  "--operands", is_flag=True,
  help="Also resolve INSIDE each condition: which `&&`/`||` operand "
       "never decided. The `if`-level view has saturated — everything "
       "reachable there is covered — and a rule's conjunction counts "
       "as one branch without this.",
)
def branch_coverage(
  corpus: tuple[Path, ...], fwl_src: Path, limit: int, no_parity: bool,
  show: int, operands: bool,
) -> None:
  """Which branches of the EMITTED program has the corpus never taken?

  Generation in hone is blind: ~3,400 fuzz candidates have produced
  zero compiler bugs and nothing says which part of the program a
  candidate reached, so more hours buys more of the same. This is the
  feedback. It takes the C the emitter produced, inserts a counter per
  branch outcome in a hone-side post-processor, compiles that variant,
  runs the corpus through BPF_PROG_RUN and reads the counters back.

  `emitter.py` is not touched. The instrument consumes emitter output
  the way `bundle-check`'s control arm does; fix the instrument, never
  the thing measured.

  Needs root: BPF_PROG_RUN is unavailable to an unprivileged user on
  these hosts, and an unprivileged run measures nothing.

  Each corpus case compiles its own program, so slot k of one program
  has nothing to do with slot k of another. Branches are therefore
  merged across programs by their condition with the literals
  normalised out — `dst_port == 80` and `dst_port == 443` are one
  construct. That under-reports: a branch listed as uncovered is
  uncovered for EVERY instance of it in the whole corpus.
  """
  import sys as _sys
  _sys.path.insert(0, str(fwl_src.resolve()))
  from .coverage import branches

  if os.geteuid() != 0:
    _console.print(
      "[red bold]>> not root[/red bold] — BPF_PROG_RUN needs "
      "privilege here, so every case will report load_failed and the "
      "coverage map will be empty. That is not 'nothing is covered'; "
      "it is 'nothing was measured'. Run as root."
    )

  roots = list(corpus)
  _console.print(
    f"[bold]branch-coverage[/bold]  corpus="
    f"{', '.join(str(r) for r in roots)}"
  )
  total = [0]

  def _progress(outcome) -> None:
    total[0] += 1
    if total[0] % 100 == 0:
      _console.print(f"[dim]  {total[0]} cases...[/dim]")
    if outcome.status in ("parity_broken", "instrument_failed"):
      _console.print(
        f"[red bold]{outcome.status}[/red bold] {outcome.path.name}: "
        f"{outcome.detail}", markup=False,
      )

  tally = branches.measure_corpus(
    roots, limit=limit, verify_parity=not no_parity,
    operands=operands, progress=_progress,
  )
  _report_branch_coverage(tally, show)
  if operands:
    _report_operand_coverage(tally, show)
  # A sweep that measured nothing must not exit 0: an empty coverage
  # map and a fully covered one print similarly small.
  sys.exit(0 if tally.measured else 2)


def _report_operand_coverage(tally, show: int) -> None:
  """Print the operand-level view: which conjunct never decided."""
  _console.print(
    "\n[bold]operand level[/bold] — inside each condition, in "
    "short-circuit order"
  )
  if tally.root_mismatches:
    # The per-site control. Two evaluations of one predicate in one
    # scope that disagree mean the probe changed the program, and a
    # coverage map of a program the compiler did not emit is worse
    # than no map at all.
    _console.print(
      f"[red bold]INSTRUMENT UNSOUND[/red bold]: "
      f"{len(tally.root_mismatches)} condition(s) where the probe's "
      "own root counters disagree with the `if` they sit in"
    )
    for line in tally.root_mismatches[:5]:
      _console.print(f"    {line}", markup=False)
    return
  measured_ops = len(tally.operand_hits)
  if not measured_ops:
    _console.print(
      "  no compound condition was probed. Either the corpus has no "
      "multi-operand rule or every one was refused — see below."
    )
  if tally.unprobeable:
    # Named and counted, never dropped. An operand nobody measured
    # must not read as an operand nobody needs.
    total = sum(tally.unprobeable.values())
    _console.print(
      f"  [yellow]{total}[/yellow] condition instance(s) NOT probed, "
      "by reason:"
    )
    for reason, n in sorted(
      tally.unprobeable.items(), key=lambda kv: -kv[1]
    ):
      _console.print(f"    {n:>7}  {reason}")
  rows = tally.uncovered_operands()
  _console.print(
    f"  {measured_ops} distinct operand(s) probed; "
    f"[bold]{len(rows)}[/bold] outcome(s) never taken"
  )
  if not rows:
    return
  _console.print(
    "\n  [bold]progs  arm    operand[/bold]  (the conjunct, and the "
    "condition it sits in)"
  )
  for key, arm, condition, programs in (
    rows if not show else rows[:show]
  ):
    _console.print(
      f"  {programs:>6}  {arm:<5}  {key}", markup=False
    )
    _console.print(f"          in: {condition[:150]}", markup=False)
  if show and len(rows) > show:
    _console.print(f"  [dim]... {len(rows) - show} more[/dim]")


def _report_branch_coverage(tally, show: int) -> None:
  """Print the sweep: what ran, what did not, and what never fired."""
  counts = tally.counts()
  cases = len(tally.cases)
  _console.print(
    f"\n[bold]{tally.measured}/{cases}[/bold] case(s) measured "
    "— instrumented, loaded and run"
  )
  for status in branches_statuses():
    if status == "measured":
      continue
    n = counts.get(status, 0)
    if not n:
      continue
    colour = "yellow" if status == "expects_compile_failure" else "red"
    _console.print(f"  [{colour}]{n:>5}[/{colour}]  {status}")
    # Name the cases, not just the count. "43 did not run" with no
    # example is the shape of a skip nobody ever investigates.
    examples = [c for c in tally.cases if c.status == status][:3]
    for case in examples:
      detail = f" — {case.detail}" if case.detail else ""
      _console.print(
        f"         {case.path.name}{detail[:160]}", markup=False
      )
  if not tally.measured:
    _console.print(
      "\n[red bold]nothing was measured[/red bold] — every case "
      "failed before its counters could be read. An empty coverage "
      "map is not a coverage result."
    )
    return

  # The control arm. Without it the map is a confident description of
  # a program that may not be the one the compiler emits.
  if tally.parity_checked == tally.measured and tally.measured:
    _console.print(
      f"[green]parity: all {tally.parity_checked} measured case(s) "
      "also ran UNINSTRUMENTED and returned the same XDP action[/green]"
      " — the instrument did not change the program it measures."
    )
  else:
    _console.print(
      f"[red bold]parity: only {tally.parity_checked} of "
      f"{tally.measured} measured case(s) were compared against an "
      "uninstrumented run[/red bold] — the rest are unverified."
    )

  hit = tally.site_outcomes_hit
  outcomes = tally.site_outcomes
  pct = 100.0 * hit / outcomes if outcomes else 0.0
  _console.print(
    f"\nper-program branch outcomes: [bold]{hit}/{outcomes}[/bold] "
    f"({pct:.1f}%) taken at least once, summed over every measured "
    "program. Most corpus cases run ONE packet through their own "
    "program, so this number is low by construction; the merged view "
    "below is the one that says something about the corpus."
  )

  rows = tally.uncovered()
  merged = len(tally.hits)
  covered = merged * 2 - len(rows)
  _console.print(
    f"\n[bold]merged branch constructs[/bold]: {merged}, i.e. "
    f"{merged * 2} outcomes. {covered} taken by some case, "
    f"[red bold]{len(rows)} never taken by any of "
    f"{tally.measured}[/red bold]."
  )
  # A branch that appears in ONE program is usually a rule condition
  # of that program's own policy, and a corpus case that sends one
  # packet leaves the other arm untaken by construction. The rows
  # worth acting on are the constructs many programs share: those are
  # emitter infrastructure, and an arm no program ever took there is a
  # gap in the corpus rather than an artifact of one packet.
  shared = [r for r in rows if r[3] >= 10]
  _console.print(
    f"  of which [bold]{len(shared)}[/bold] are in 10+ programs — "
    "emitter infrastructure, and the actionable part of this list. "
    "The rest are single-policy rule conditions, where one packet per "
    "program leaves the other arm untaken by construction."
  )
  shown = rows if show <= 0 else rows[:show]
  for key, outcome, example, programs in shown:
    _console.print(
      f"  [red]{outcome:<5}[/red] never  ({programs:>4} programs)  "
      f"{key}", markup=False,
    )
  if len(shown) < len(rows):
    _console.print(f"  [dim]... {len(rows) - len(shown)} more[/dim]")
  _console.print(
    "\n[dim]Resolution limit, stated rather than assumed: `if` "
    "statements only. Ternaries and the short-circuit operands of a "
    "single `&&`/`||` condition are NOT instrumented, so a rule whose "
    "condition is a conjunction counts as one branch, not one per "
    "conjunct.[/dim]"
  )


def branches_statuses() -> tuple[str, ...]:
  """Status names in report order (imported lazily by the command)."""
  from .coverage import branches
  return branches.STATUSES


if __name__ == "__main__":
  main()
