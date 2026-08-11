"""Structural properties of the C the compiler emits.

Everything else in hone reasons about the *generator* — `emitter.py`,
the Python that writes the C — or about behaviour, by sending packets
through two oracles that share an AST, an analyzer, and one reading of
the spec. This module reads the artifact instead.

Why the artifact specifically: it is downstream of the emitter alone.
Nothing about it passes through the interpreter, so it is the only
view here that does not inherit the shared lineage. And some defects
are far more obvious in the output than in the generator — a rule that
silently vanishes during emission is invisible to every behavioural
test that does not happen to send a packet matching exactly that rule,
and glaring in a structural check.

A check that was tried and REMOVED, because the reason matters: "every
packet dereference is preceded by a bounds check". The verifier already
enforces that, far more reliably than a line-window heuristic can, and
every corpus program loads — so the check could only ever produce false
positives, and it produced 232 of them. A structural invariant whose
ground truth is enforced better elsewhere does not belong here.

**These are properties of structure, not proofs of behaviour.** An
invariant that holds says the shape is right; it says nothing about
whether the shape means what the policy says. Do not let a green
result here read as a correct compiler — that would be a new way to
manufacture the same false confidence this harness exists to destroy.
The behavioural question belongs to a reading review (`hone emit`) and
to the corpus.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field


@dataclass
class Violation:
  """One structural property that does not hold."""

  invariant: str
  detail: str


@dataclass
class ArtifactReport:
  """Result of checking one emitted program."""

  rules_in_source: int = 0
  rules_in_output: int = 0
  violations: list[Violation] = field(default_factory=list)
  # Invariants deliberately not evaluated for this policy. Counted and
  # reported separately: an invariant that was skipped is not an
  # invariant that held, and collapsing the two is the exact failure
  # this harness exists to prevent.
  unchecked: list[str] = field(default_factory=list)

  @property
  def ok(self) -> bool:
    """True when every checked invariant holds."""
    return not self.violations


# A terminal or non-terminal rule line in FWL source.
_RULE = re.compile(
  r"^\s*(?:drop|allow|log|count|redirect|snat|dnat|masquerade)\b"
)
# Terminal returns in the emitted C, in order. A `redirect` compiles
# to `return bpf_redirect_map(...)` rather than a bare XDP_ constant,
# which an earlier version of this check missed — and it reported 55
# false violations on the corpus as a result. A structural checker
# that cries wolf is worse than no checker: nobody reads the 56th.
_RETURN = re.compile(
  r"return\s+(?:(XDP_[A-Z]+)|(bpf_redirect_map)\s*\()"
)
# libbpf map operations.
_MAP_UPDATE = re.compile(r"bpf_map_update_elem\(\s*&(\w+)")
_MAP_LOOKUP = re.compile(r"bpf_map_lookup_elem\(\s*&(\w+)")


def _source_rules(policy: str) -> list[str]:
  """Rule lines in the policy, excluding declarations and default."""
  out = []
  for line in policy.splitlines():
    stripped = line.strip()
    if not stripped or stripped.startswith(("#", "//")):
      continue
    if stripped.startswith(("@xdp", "zone ", "def ", "default")):
      continue
    if _RULE.match(line):
      out.append(stripped)
  return out


def check(policy: str, emitted_c: str) -> ArtifactReport:
  """Check structural invariants of `emitted_c` against `policy`.

  Deliberately conservative: every invariant here is one whose
  violation is unambiguous. A check that needs judgement belongs in a
  reading review, not in an automated pass that people will run and
  trust.
  """
  report = ArtifactReport()
  rules = _source_rules(policy)
  report.rules_in_source = len(rules)

  # --- every rule reaches the output -------------------------------
  # A rule that vanishes in emission is invisible to any behavioural
  # test that does not send a packet matching exactly it.
  returns = [
    "XDP_REDIRECT" if redirect else action
    for action, redirect in _RETURN.findall(emitted_c)
  ]
  report.rules_in_output = len(returns)
  terminal = [
    r for r in rules if r.startswith(("drop", "allow", "redirect"))
  ]
  if terminal and not returns:
    report.violations.append(Violation(
      "rules_reach_output",
      f"{len(terminal)} terminal rule(s) in the policy and no "
      "`return XDP_*` in the emitted C",
    ))

  # --- every map write has a reader --------------------------------
  # A written-but-never-read field is a dead store: mutating it
  # produces an equivalent program, so it is untestable by
  # construction. That is how the conntrack value's `.state` byte was
  # found, by reading the generator; on the artifact it is direct.
  written = set(_MAP_UPDATE.findall(emitted_c))
  read = set(_MAP_LOOKUP.findall(emitted_c))
  for name in sorted(written - read):
    # Counters and the log ring are read by the harness/daemon, not by
    # the program, so their absence here is expected.
    if name in ("counters", "fwl_log_events", "fwl_scratch"):
      continue
    report.violations.append(Violation(
      "map_writes_have_readers",
      f"map `{name}` is written by the program and never read by it "
      "— if nothing outside reads it either, it is a dead store",
    ))

  # --- the program has an entry point ------------------------------
  if "SEC(\"xdp\")" not in emitted_c:
    report.violations.append(Violation(
      "has_entry_point", "no `SEC(\"xdp\")` section in the emitted C"
    ))
  if not re.search(r"int\s+fwl_(?:prog|stage_0)\s*\(", emitted_c):
    report.violations.append(Violation(
      "has_entry_point",
      "no `fwl_prog` or `fwl_stage_0` entry function — the daemon "
      "resolves one of these by name and would fail to load",
    ))

  # --- rule order is preserved -------------------------------------
  # FWL is first-match-wins, so the order of terminal returns in the
  # output must follow the order of terminal rules in the source.
  #
  # Single-zone policies only. A multi-zone policy compiles to one
  # object per `@xdp` block, so comparing every rule in the file
  # against one block's C is not a check, it is a category error — and
  # it produced 30 false violations before this guard. Scoping a check
  # to where it is sound beats guessing at the rest.
  if policy.count("@xdp") > 1:
    report.unchecked.append(
      "rule_order_preserved: multi-zone policy, needs per-zone C"
    )
    return report
  want = [
    "XDP_DROP" if r.startswith("drop")
    else "XDP_REDIRECT" if r.startswith("redirect")
    else "XDP_PASS"
    for r in terminal
  ]
  got = [r for r in returns if r in ("XDP_DROP", "XDP_PASS",
                                     "XDP_REDIRECT")]
  # The emitted program appends the default action and may emit
  # early-outs, so `want` must appear as a subsequence of `got`.
  if want and not _is_subsequence(want, got):
    report.violations.append(Violation(
      "rule_order_preserved",
      f"terminal actions {want} do not appear in that order in the "
      f"emitted returns {got[:12]}",
    ))
  return report


def _is_subsequence(needle: list[str], haystack: list[str]) -> bool:
  """True when `needle` appears in `haystack` in order, not adjacent."""
  it = iter(haystack)
  return all(item in it for item in needle)
