"""The gate between a hunt writing a reproducer and the next cycle.

Twice a hunt has written a red `.pkt` into the knowledge base and left
no `KNOWN_RED` entry beside it. The cost is not one red line. The
selftest refuses to measure detection against a baseline that is not
green — correctly, since every planted-defect mutant inherits the
failure and a survivor becomes indistinguishable from a catch — so
ONE undeclared case costs the whole detection number for a cycle. The
most expensive step in the soak reports nothing, for a reason that has
nothing to do with what it measures.

A check that merely NOTICES the omission does not fix that: by the
time it notices, the cycle is already gone. So this runs at the end of
the hunt, in the same process that produced the case, before the next
cycle's `regress` or `selftest` can ever see it — the hunt is the last
measured step of a cycle, which is what makes closing the loop here
sufficient rather than merely earlier.

What it must NOT become
-----------------------
A reproducer that fails is EVIDENCE. Declaring it must not turn into a
way to make an inconvenient failure disappear, so the gate is built so
both mistakes stay loud:

  * an undeclared red case is declared AND the step goes red, naming
    it and saying whether anything in the knowledge base attributes
    it. A declaration the gate wrote is marked as such and, when
    nothing names the case, marked UNATTRIBUTED — it buys the next
    cycle its measurement, it does not buy anyone silence.
  * a case declared red that PASSES has its declaration withdrawn and
    the step goes red too. This is the same rule the corpus engine
    already applies to a stale entry (a declared case that starts
    passing), one step earlier: at the moment the declaration is
    written rather than a cycle later.
  * nothing here ever deletes or moves a `.pkt`. The gate edits
    `KNOWN_RED` and nothing else.

Why the verdict has to come from where the oracle is
----------------------------------------------------
The hunt runs on the workstation, where `unprivileged_bpf_disabled=2`
and the BPF oracle cannot run at all. A skipped oracle does not fail a
case, so on that host a case whose only assertion is about the
compiled program passes — and a gate that called that GREEN would
withdraw a correct declaration and hand the next cycle exactly the
failure it exists to prevent.

So a passing case is only GREEN when the second oracle actually RAN.
When it skipped, the case is `unverified`: a verdict the gate declines
to draw, reported as its own outcome and never folded into a pass.
`Reconciliation.degraded` says so once for the whole run rather than
once per case, because a caveat repeated on every line is a caveat
nobody reads.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterable, Sequence

CORPUS_DIR = "corpus"
KNOWN_RED_FILE = "KNOWN_RED"
CASE_SUFFIX = ".pkt"
FINDINGS_DIR = "findings"

# The one outcome each case gets. Kept as constants because the soak
# step, the CLI and the tests all name them.
RED_DECLARED = "red_declared"
RED_UNDECLARED = "red_undeclared"
GREEN = "green"
GREEN_DECLARED = "green_declared"
UNVERIFIED = "unverified"
NOT_RUN = "not_run"

# Written into KNOWN_RED beside a case the gate had to declare itself.
UNATTRIBUTED = "UNATTRIBUTED"

# The oracles `fwl test` reports per case. A verdict carrying none of
# them is not a verdict about the program.
ORACLE_NAMES = ("spec", "interpreter", "bpf")

_MARKER = "declared by the reproducer gate"


@dataclass(frozen=True)
class CaseOutcome:
  """One case the hunt wrote, and what the gate made of it."""

  name: str
  rel_path: str
  status: str
  # The finding this case reproduces, when one could be named:
  # `finding/<id>` from an existing declaration or from a document in
  # the knowledge base that names the file. UNATTRIBUTED when the gate
  # had to declare a red case nothing accounts for.
  finding: str | None = None
  detail: str = ""

  @property
  def is_problem(self) -> bool:
    """Outcomes that must turn the step that ran the gate red."""
    return self.status in (RED_UNDECLARED, GREEN_DECLARED, NOT_RUN)


@dataclass
class Reconciliation:
  """What the gate saw, and what it wrote."""

  outcomes: list[CaseOutcome] = field(default_factory=list)
  # Lines describing every edit made to KNOWN_RED, in order. Empty
  # when the gate had nothing to correct, which is the normal case.
  actions: list[str] = field(default_factory=list)
  # True when the verifying run could not use the second oracle, so
  # `green` was not available as a verdict and no declaration was
  # withdrawn. Stated once per run.
  degraded: bool = False
  oracle: str = ""

  def by_status(self, status: str) -> list[CaseOutcome]:
    """Every outcome with `status`, in the order they were seen."""
    return [o for o in self.outcomes if o.status == status]

  @property
  def problems(self) -> list[CaseOutcome]:
    """Outcomes that must turn the calling step red."""
    return [o for o in self.outcomes if o.is_problem]

  @property
  def ok(self) -> bool:
    """True when nothing the gate saw needs anyone's attention."""
    return not self.problems

  def summary(self) -> str:
    """One line for a step detail; "" when there was nothing to do."""
    if not self.outcomes:
      return ""
    counts: dict[str, int] = {}
    for out in self.outcomes:
      counts[out.status] = counts.get(out.status, 0) + 1
    order = (
      GREEN, RED_DECLARED, RED_UNDECLARED, GREEN_DECLARED,
      UNVERIFIED, NOT_RUN,
    )
    parts = [f"{counts[s]} {s}" for s in order if s in counts]
    line = f"reproducers {len(self.outcomes)}: " + ", ".join(parts)
    if self.degraded:
      line += f" (gate DEGRADED — {self.oracle})"
    return line


def snapshot(kb_root: Path) -> dict[str, tuple[int, int]]:
  """(size, mtime_ns) of every corpus case, keyed by path under `kb`.

  Taken before and after a hunt. The difference is the set of cases
  that hunt is answerable for — which is not the same as "everything
  red in the corpus", and deliberately so: a gate that took
  responsibility for the whole corpus would re-litigate every standing
  declaration on every run.
  """
  out: dict[str, tuple[int, int]] = {}
  corpus = kb_root / CORPUS_DIR
  if not corpus.is_dir():
    return out
  for path in corpus.rglob("*" + CASE_SUFFIX):
    if not path.is_file() or ".git" in path.parts:
      continue
    try:
      st = path.stat()
    except OSError:
      continue
    out[path.relative_to(kb_root).as_posix()] = (st.st_size, st.st_mtime_ns)
  return out


def changed_cases(
  before: dict[str, tuple[int, int]], after: dict[str, tuple[int, int]]
) -> list[str]:
  """Cases created or rewritten between two snapshots, sorted."""
  return sorted(
    rel for rel, stamp in after.items() if before.get(rel) != stamp
  )


def parse_known_red(text: str) -> dict[str, str | None]:
  """Declared case name -> the finding named on its line, if any.

  The file has always been "one .pkt filename per line, `#` starts a
  comment", with the finding named in the prose above the entry. That
  still parses: an entry with no inline attribution reads as None,
  which is exactly what it is — a declaration whose reason is written
  for a human and cannot be checked by anything.
  """
  out: dict[str, str | None] = {}
  for line in text.splitlines():
    entry, _, comment = line.partition("#")
    entry = entry.strip()
    if not entry:
      continue
    match = re.search(r"(finding/[\w./-]+|" + UNATTRIBUTED + ")", comment)
    out[Path(entry).name] = match.group(1) if match else None
  return out


def load_declarations(kb_root: Path) -> dict[str, str | None]:
  """Read the corpus's KNOWN_RED file, or {} when it has none."""
  path = known_red_path(kb_root)
  if not path.is_file():
    return {}
  return parse_known_red(path.read_text(encoding="utf-8"))


def known_red_path(kb_root: Path) -> Path:
  """Where the corpus's declarations live."""
  return kb_root / CORPUS_DIR / KNOWN_RED_FILE


def attribution(kb_root: Path, case_name: str) -> str | None:
  """`finding/<id>` for the finding that names this case, if one does.

  A hunt that files a finding and writes its reproducer has already
  said what the case is for; the connection is in the finding's own
  body. Reading it here is what lets the gate declare an undeclared
  case with a reason instead of a shrug — and the absence of one is
  itself information, because a red case nobody has written up is as
  likely to be a wrong expectation as a real bug.
  """
  findings = kb_root / FINDINGS_DIR
  if not findings.is_dir():
    return None
  for path in sorted(findings.rglob("*.md")):
    try:
      body = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
      continue
    if case_name in body:
      return f"finding/{path.stem}"
  return None


def classify(
  cases: Sequence[str],
  verdicts: dict[str, "object"],
  declared: dict[str, str | None],
) -> list[CaseOutcome]:
  """Decide what each written case is, given how it ran.

  Args:
    cases: Paths, relative to the kb root, of the cases the hunt wrote.
    verdicts: Case filename -> a `CaseVerdict`-shaped object with
      `.passed` and `.oracles`. Missing means the case never ran.
    declared: Output of `parse_known_red` for the corpus.

  Returns:
    One `CaseOutcome` per case, in the order given.
  """
  out: list[CaseOutcome] = []
  for rel in cases:
    name = Path(rel).name
    is_declared = name in declared
    verdict = verdicts.get(name)
    if verdict is None:
      out.append(CaseOutcome(
        name=name, rel_path=rel, status=NOT_RUN,
        finding=declared.get(name),
        detail=(
          "the case never ran — `fwl test` produced no verdict for it, "
          "so it is neither evidence nor a passing test. A .pkt that "
          "does not load is a broken case, not a finding."
        ),
      ))
      continue
    passed = bool(getattr(verdict, "passed", False))
    oracles = dict(getattr(verdict, "oracles", {}) or {})
    if not passed:
      if not any(k in oracles for k in ORACLE_NAMES):
        # It failed before any oracle answered — the case did not
        # load, or the toolchain running it is not the one the corpus
        # is written against. Found by running the gate with a stale
        # `fwl` on PATH, which reported `loader error` on every modern
        # case: a gate that read that as red would have declared the
        # whole corpus. A failure no oracle produced is not evidence.
        out.append(CaseOutcome(
          name=name, rel_path=rel, status=NOT_RUN,
          finding=declared.get(name),
          detail=(
            "failed with no oracle verdict at all "
            f"({_oracle_line(oracles) or 'no oracle lines'}) — the "
            "case did not load, or the `fwl` that ran it is not the "
            "one this corpus is written against. Nothing is declared "
            "on a failure no oracle produced."
          ),
        ))
        continue
      out.append(CaseOutcome(
        name=name, rel_path=rel,
        status=RED_DECLARED if is_declared else RED_UNDECLARED,
        finding=declared.get(name),
        detail=_oracle_line(oracles),
      ))
      continue
    # It passed. Whether that is a verdict at all depends on how many
    # oracles ran: a `skip` does not fail a case, so a pass with the
    # second oracle skipped says nothing about the machine the corpus
    # is actually measured on.
    if oracles.get("bpf") != "pass":
      out.append(CaseOutcome(
        name=name, rel_path=rel, status=UNVERIFIED,
        finding=declared.get(name),
        detail=(
          "passed with the BPF oracle "
          f"{oracles.get('bpf', 'absent')} — one oracle is not a "
          "verdict, so the gate draws none"
        ),
      ))
      continue
    out.append(CaseOutcome(
      name=name, rel_path=rel,
      status=GREEN_DECLARED if is_declared else GREEN,
      finding=declared.get(name),
      detail=_oracle_line(oracles),
    ))
  return out


def _oracle_line(oracles: dict) -> str:
  """`interpreter=pass bpf=fail`, for a case detail."""
  return " ".join(f"{k}={v}" for k, v in sorted(oracles.items()))


def resolve(
  kb_root: Path,
  outcomes: Iterable[CaseOutcome],
  *,
  now: datetime | None = None,
) -> tuple[list[CaseOutcome], list[str]]:
  """Write the declarations the outcomes call for.

  Declares every `red_undeclared` case, attributing it to a finding
  that names it when there is one; withdraws the declaration of every
  `green_declared` case. Returns the outcomes with attributions filled
  in, and one line per edit.

  The edits are made, and the caller still goes red. That split is the
  whole design: the corpus becomes measurable again immediately, and
  the omission stays loud instead of being absorbed.
  """
  outcomes = list(outcomes)
  path = known_red_path(kb_root)
  stamp = (now or datetime.now(timezone.utc)).strftime("%Y-%m-%d %H:%MZ")
  actions: list[str] = []
  additions: list[tuple[CaseOutcome, str]] = []
  withdrawals: list[CaseOutcome] = []
  resolved: list[CaseOutcome] = []
  for out in outcomes:
    if out.status == RED_UNDECLARED:
      finding = attribution(kb_root, out.name) or UNATTRIBUTED
      out = CaseOutcome(
        name=out.name, rel_path=out.rel_path, status=out.status,
        finding=finding, detail=out.detail,
      )
      additions.append((out, finding))
    elif out.status == GREEN_DECLARED:
      withdrawals.append(out)
    resolved.append(out)
  if additions:
    path.parent.mkdir(parents=True, exist_ok=True)
    body = path.read_text(encoding="utf-8") if path.is_file() else ""
    if body and not body.endswith("\n"):
      body += "\n"
    for out, finding in additions:
      body += _declaration_block(out, finding, stamp)
      actions.append(
        f"declared {out.name} against {finding} — it fails and nothing "
        "declared it, so the next baseline would have been unusable"
      )
    path.write_text(body, encoding="utf-8")
  if withdrawals:
    body = path.read_text(encoding="utf-8") if path.is_file() else ""
    for out in withdrawals:
      body = _withdraw(body, out.name, stamp)
      actions.append(
        f"withdrew the declaration of {out.name} — it PASSES, and a "
        "declaration that does not describe a failure excuses the "
        "next real one"
      )
    path.write_text(body, encoding="utf-8")
  return resolved, actions


def _declaration_block(
  out: CaseOutcome, finding: str, stamp: str
) -> str:
  """The KNOWN_RED text for a case the gate had to declare itself."""
  head = (
    f"\n# --- {_MARKER}, {stamp} ---\n"
    f"# {out.name} failed at the gate and the hunt that wrote it left\n"
    "# no declaration. Declared here so the baseline can be measured\n"
    "# at all — an undeclared red case costs the whole detection\n"
    "# number, because every mutant inherits it.\n"
    f"# How it ran: {out.detail}\n"
  )
  if finding == UNATTRIBUTED:
    head += (
      "#\n"
      "# NOTHING IN THIS KNOWLEDGE BASE NAMES THIS CASE. That is not\n"
      "# a formality: a red case with no write-up is as likely to be a\n"
      "# wrong expectation (a miss) as a real bug, and this entry\n"
      "# asserts neither. It buys the next cycle its measurement and\n"
      "# nothing else. Either file the finding it reproduces and put\n"
      "# the id on the line below, or delete the case.\n"
    )
  else:
    head += (
      f"#\n# Attributed to {finding}, which names this case.\n"
      "# It stays red until that finding is fixed; if it starts\n"
      "# passing, this entry is stale and the corpus engine says so.\n"
    )
  return head + f"{out.name}  # {finding}\n"


def _withdraw(body: str, name: str, stamp: str) -> str:
  """Comment out `name`'s entry, leaving why on the record."""
  lines = body.splitlines()
  kept: list[str] = []
  for line in lines:
    entry, _, _ = line.partition("#")
    if entry.strip() and Path(entry.strip()).name == name:
      kept.append(
        f"# WITHDRAWN by the reproducer gate, {stamp}: this case "
        "PASSES."
      )
      kept.append(
        "# It was declared red and both oracles say otherwise. A "
        "declaration"
      )
      kept.append(
        "# that does not describe a failure excuses the next real one."
      )
      kept.append(f"# {line.rstrip()}")
      continue
    kept.append(line)
  return "\n".join(kept) + "\n"


def find_case(kb_root: Path, case: str) -> Path | None:
  """Locate a corpus case by name or by path relative to the kb."""
  name = Path(case.strip()).name
  if not name:
    return None
  if not name.endswith(CASE_SUFFIX):
    name += CASE_SUFFIX
  corpus = kb_root / CORPUS_DIR
  if not corpus.is_dir():
    return None
  for path in sorted(corpus.rglob(name)):
    if path.is_file():
      return path
  return None


def declare(
  kb_root: Path, case: str, finding: str, why: str,
  *, now: datetime | None = None,
) -> tuple[bool, str]:
  """Declare one case red, by hand, at the moment it is written.

  This is the affordance the gate is the backstop for: a hunt that
  writes a reproducer for a finding it has just filed can say so here,
  in the same breath, and the entry carries the attribution the gate
  can only infer.

  It deliberately does NOT check that the case fails. The hunt runs
  where the BPF oracle cannot, so a declaration checked here would be
  checked by the weaker of the two oracles; the gate re-verifies
  everything this hunt wrote at the end of the run, on the box the
  corpus is measured on, and withdraws any declaration that turns out
  to describe a passing case.

  Returns:
    (wrote, message). `wrote` is False when there was nothing to do or
    the request could not be honoured; the message is what the agent
    should read either way.
  """
  path = find_case(kb_root, case)
  if path is None:
    return False, (
      f"No case named {case!r} under {kb_root / CORPUS_DIR}. Write the "
      ".pkt first, then declare it — a declaration for a file that "
      "does not exist reads as a stale entry to every later run."
    )
  name = path.name
  declared = load_declarations(kb_root)
  if name in declared:
    return False, (
      f"{name} is already declared"
      + (f" ({declared[name]})" if declared[name] else "")
      + ". Nothing written."
    )
  finding = (finding or "").strip() or UNATTRIBUTED
  why = (why or "").strip()
  stamp = (now or datetime.now(timezone.utc)).strftime("%Y-%m-%d %H:%MZ")
  target = known_red_path(kb_root)
  target.parent.mkdir(parents=True, exist_ok=True)
  body = target.read_text(encoding="utf-8") if target.is_file() else ""
  if body and not body.endswith("\n"):
    body += "\n"
  block = (
    f"\n# --- declared by the hunt, {stamp} ---\n"
    f"# {name} reproduces {finding} and fails until it is fixed.\n"
  )
  for line in (why or "(no reason given)").splitlines():
    block += f"# {line.strip()}\n"
  block += (
    "# If it starts passing, the finding is fixed and this entry is\n"
    "# stale — the corpus engine reports that as a failure rather\n"
    "# than quietly forgiving it.\n"
    f"{name}  # {finding}\n"
  )
  target.write_text(body + block, encoding="utf-8")
  return True, (
    f"Declared {name} red against {finding}. The reproducer gate "
    "re-runs every case this hunt wrote at the end of the session, on "
    "the host with both oracles: if this one PASSES there, the "
    "declaration is withdrawn and the hunt step goes red. Declaring a "
    "case is not a way to make it stop failing."
  )


def stage(files: Sequence[tuple[str, str]], target: Path) -> None:
  """Write (rel_path, text) pairs into a flat scratch directory.

  Flat on purpose: `fwl test` takes one directory and a case is
  self-contained (it carries its own `source_fw`), so the corpus
  layout carries no meaning here. Names collide only if two cases
  share a filename, which `KNOWN_RED` cannot tell apart either.
  """
  target.mkdir(parents=True, exist_ok=True)
  for rel, text in files:
    (target / Path(rel).name).write_text(text, encoding="utf-8")


def verdicts_by_name(verdict) -> dict:
  """Index a `CorpusVerdict`'s cases by .pkt filename."""
  return {case.pkt_file: case for case in verdict.cases}


def bpf_status(verdict) -> tuple[bool, str]:
  """Whether the BPF oracle ran, and one line saying so.

  A gate that cannot run the second oracle is not a gate that found
  nothing; it is a gate whose only verdict is "red or unverified". The
  difference has to be visible in the line it prints, because it
  decides whether a withdrawal was possible at all.
  """
  ran = sum(
    1 for c in verdict.cases if c.oracles.get("bpf") in ("pass", "fail")
  )
  total = len(verdict.cases)
  if ran:
    return True, f"bpf oracle ran on {ran}/{total} case(s)"
  return False, (
    f"bpf oracle ran on 0/{total} case(s) — it skips when "
    "BPF_PROG_RUN is unavailable, and a skip does not fail a case, so "
    "no case here can be called green and no declaration is withdrawn"
  )


def local_verifier(fwl_bin: str, *, timeout: float = 600.0):
  """A `Gate.close` verifier that runs the cases in this process's host.

  Honest but weak wherever the BPF oracle cannot run — which is the
  workstation the hunt runs on, so the soak passes a remote verifier
  instead.
  """
  import tempfile

  def verify(files):
    if not files:
      return {}, "no cases to verify", False
    from .oracles.bpf_runner import run_corpus
    with tempfile.TemporaryDirectory(prefix="hone-gate-") as tmp:
      staged = Path(tmp)
      stage(files, staged)
      verdict = run_corpus(fwl_bin, staged, timeout=timeout)
    ran, line = bpf_status(verdict)
    return verdicts_by_name(verdict), f"local: {line}", ran
  return verify


class Gate:
  """Bracket a hunt: snapshot the corpus, then reconcile what it wrote.

  Usage is two calls around the hunt, because the hunt is an agent
  session and not a function this module can wrap:

      gate = Gate(kb_root)
      ...run the hunt...
      recon = gate.close(verify)

  `verify` takes the case files (as (rel_path, text) pairs) and
  returns (verdicts, oracle_description, bpf_ran). It is a parameter
  rather than a call into the oracles because WHERE it runs decides
  what the gate may conclude — on the workstation the BPF oracle
  cannot run at all, and the honest gate there is a degraded one that
  says so.
  """

  def __init__(self, kb_root: Path) -> None:
    self.kb_root = Path(kb_root)
    self.before = snapshot(self.kb_root)

  def written(self) -> list[str]:
    """Cases created or rewritten since construction."""
    return changed_cases(self.before, snapshot(self.kb_root))

  def close(
    self,
    verify: Callable[[list[tuple[str, str]]], tuple[dict, str, bool]],
    *,
    now: datetime | None = None,
  ) -> Reconciliation:
    """Verify what was written, declare what needs declaring."""
    cases = self.written()
    if not cases:
      return Reconciliation(oracle="no cases written")
    payload: list[tuple[str, str]] = []
    unreadable: list[CaseOutcome] = []
    for rel in cases:
      try:
        payload.append(
          (rel, (self.kb_root / rel).read_text(encoding="utf-8"))
        )
      except (OSError, UnicodeDecodeError) as exc:
        unreadable.append(CaseOutcome(
          name=Path(rel).name, rel_path=rel, status=NOT_RUN,
          detail=f"could not be read back: {exc}",
        ))
    verdicts, oracle, bpf_ran = verify(payload)
    outcomes = classify(
      [rel for rel, _ in payload], verdicts, load_declarations(self.kb_root)
    ) + unreadable
    outcomes, actions = resolve(self.kb_root, outcomes, now=now)
    return Reconciliation(
      outcomes=outcomes, actions=actions,
      degraded=not bpf_ran, oracle=oracle,
    )
