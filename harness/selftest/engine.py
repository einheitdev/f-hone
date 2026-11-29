"""Run planted-defect mutations and measure whether hone notices.

The question this answers is the one no green run can: when a bug IS
present, does the harness go red, and which oracle catches it?

Method
------
1. Baseline the corpus against an unmutated compiler. If baseline is
   not green the whole exercise is void — detection is only meaningful
   against a clean starting point.
2. For each mutation: copy the compiler to a scratch tree, apply the
   edit, run the same corpus against the mutant, and classify.

Four outcomes, deliberately distinct:

  detected      at least one case failed — the harness saw the defect
  flaky         two runs of the same mutation disagreed; the result is
                not trustworthy in either direction
  undetected    every case still passed AND the corpus does exercise
                the relevant construct — a real blind spot in the
                assertions
  no_coverage   every case still passed and the corpus contains ZERO
                cases exercising the construct, so no assertion could
                have seen it; the missing feature is named
  not_applied   the anchor was missing or ambiguous, so no defect was
                ever introduced; reported separately so a stale
                anchor can never masquerade as a clean bill of health

`no_coverage` exists because the first version of this module could
not tell "the corpus watched and missed" from "the corpus never
looked". Both printed UNDETECTED, and the two checksum mutations spent
months looking like assertion gaps in a NAT corpus that did not exist:
`fwl/tests/corpus` held 323 cases and not one NAT rewrite. It is not a
softer verdict — a no_coverage result still fails the run — it is a
verdict that names the fix.

The report also records BPF oracle availability. Mutations that only
change emitted BPF are invisible to the interpreter, so running this
without the BPF oracle produces a low detection rate *by
construction* — which is the point: it puts a number on what an
unavailable oracle costs.
"""
from __future__ import annotations

import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Sequence

from ..oracles.bpf_runner import CorpusVerdict, run_corpora
from . import coverage
from .mutations import CATALOGUE, Mutation

_SHIM = """#!/bin/sh
# Route `fwl ...` at the mutated compiler tree. PYTHONPATH is
# prepended so the mutant wins over any installed copy, and any
# inherited PYTHONPATH is preserved so third-party deps still
# resolve (notably when running as root, where the invoking user's
# site-packages are not on the default path).
PYTHONPATH="{mutant}${{PYTHONPATH:+:$PYTHONPATH}}"
export PYTHONPATH
exec {python} -c 'from fwl.cli import main; main()' "$@"
"""


@dataclass
class MutantResult:
  """Outcome of running the corpus against one planted defect."""

  mutation: Mutation
  status: str
  failed_cases: int = 0
  total_cases: int = 0
  caught_by: tuple[str, ...] = ()
  seconds: float = 0.0
  detail: str = ""
  # Corpus cases exercising the construct this defect lives in, when
  # the mutation declares a `requires`. -1 means "not applicable".
  covering_cases: int = -1

  @property
  def as_expected(self) -> bool:
    """True when the outcome matches the mutation's expectation."""
    if self.status in ("not_applied", "no_coverage", "flaky"):
      return False
    detected = self.status == "detected"
    return detected == self.mutation.expect_detected


@dataclass
class SelftestReport:
  """Aggregate verdict over the whole catalogue."""

  baseline_green: bool
  baseline_cases: int
  bpf_ran: int
  bpf_skipped: int
  results: list[MutantResult] = field(default_factory=list)
  # Cases already failing before any mutation. Split into the ones a
  # KNOWN_RED file accounts for and the ones nobody has: the second
  # list is what makes a corpus unusable as a baseline.
  known_red_seen: tuple[str, ...] = ()
  unexpected_red: tuple[str, ...] = ()
  # KNOWN_RED entries that passed. A cured bug whose entry stays
  # behind quietly excuses the next real failure of that case.
  stale_known_red: tuple[str, ...] = ()
  coverage: coverage.CorpusCoverage = field(
    default_factory=coverage.CorpusCoverage
  )
  # Cases whose BPF oracle skipped because BPF_PROG_RUN structurally
  # cannot observe the behavior (today: `redirect`, where the devmap
  # is unpopulated in a test-run context). Distinct from a privilege
  # skip: root does not fix these, only a wire oracle does.
  bpf_unobservable: int = 0

  @property
  def bpf_available(self) -> bool:
    """True when the BPF oracle executed for at least one case."""
    return self.bpf_ran > 0

  @property
  def applied(self) -> list[MutantResult]:
    """Results where a defect was actually introduced."""
    return [r for r in self.results if r.status != "not_applied"]

  @property
  def measurable(self) -> list[MutantResult]:
    """Applied mutations the corpus could actually have observed."""
    return [r for r in self.applied if r.status != "no_coverage"]

  @property
  def detected(self) -> list[MutantResult]:
    """Results where the harness went red."""
    return [r for r in self.results if r.status == "detected"]

  @property
  def uncovered(self) -> list[MutantResult]:
    """Results the corpus had no case capable of observing."""
    return [r for r in self.results if r.status == "no_coverage"]

  @property
  def detection_rate(self) -> float:
    """Fraction of measurable mutations that were caught.

    Uncovered mutations are excluded from the denominator and reported
    on their own: folding them in would let a missing corpus feature
    read as an assertion failure, and worse, adding a mutation for an
    unfuzzed surface would *lower* a number meant to describe the
    corpus's assertions. They are not forgiven — `sound` still fails.
    """
    measurable = self.measurable
    if not measurable:
      return 0.0
    return len(self.detected) / len(measurable)

  @property
  def sound(self) -> bool:
    """True when every mutation behaved as expected on a green base."""
    return (
      self.baseline_green
      and not self.stale_known_red
      and bool(self.results)
      and all(r.as_expected for r in self.results)
    )


def _oracles_that_failed(
  verdict: CorpusVerdict, exclude: set[str] | None = None
) -> tuple[str, ...]:
  """Names of oracles reporting fail/error on any case."""
  names: set[str] = set()
  skip = exclude or set()
  for case in verdict.cases:
    if case.passed or case.pkt_file in skip:
      continue
    for oracle, status in case.oracles.items():
      if status in ("fail", "error"):
        names.add(oracle)
  return tuple(sorted(names))


def _bpf_tally(verdict: CorpusVerdict) -> tuple[int, int]:
  """Count cases where the BPF oracle ran vs. was skipped."""
  ran = sum(1 for c in verdict.cases if c.oracles.get("bpf") == "pass")
  skipped = sum(
    1 for c in verdict.cases if c.oracles.get("bpf") == "skip"
  )
  return ran, skipped


# fwl's BPF oracle skips a `redirect` case with this reason: the
# verifier accepted bpf_redirect_map but BPF_PROG_TEST_RUN has no
# populated devmap, so nothing observes where the packet went. Running
# as root does not change that — only a wire oracle does — so these
# are counted apart from privilege skips.
_UNOBSERVABLE_MARKERS = ("redirect program loaded", "bpf_redirect_map")


def _unobservable_tally(verdict: CorpusVerdict) -> int:
  """Count cases the BPF oracle structurally cannot observe."""
  n = 0
  for case in verdict.cases:
    if case.oracles.get("bpf") != "skip":
      continue
    detail = case.details.get("bpf", "")
    if any(marker in detail for marker in _UNOBSERVABLE_MARKERS):
      n += 1
  return n


def make_shim(root: Path, mutant: Path, python: str) -> Path:
  """Write an executable `fwl` shim bound to the mutant tree.

  Lives in its own bin/ dir: the shim is named `fwl` and the package
  it points at is also `fwl`, so they cannot share a parent.
  """
  bin_dir = root / "bin"
  bin_dir.mkdir(exist_ok=True)
  shim = bin_dir / "fwl"
  shim.write_text(_SHIM.format(mutant=mutant, python=python))
  shim.chmod(0o755)
  return shim


def apply_mutation(package_dir: Path, mut: Mutation) -> str | None:
  """Apply one mutation in place. Returns an error string on refusal."""
  target = package_dir / mut.target
  if not target.exists():
    return f"target {mut.target} not found"
  body = target.read_text()
  hits = body.count(mut.find)
  if hits != 1:
    return (
      f"anchor appears {hits}x in {mut.target} (need exactly 1) — "
      "the compiler moved; update the mutation"
    )
  target.write_text(body.replace(mut.find, mut.replace))
  return None


KNOWN_RED_FILE = "KNOWN_RED"


def load_known_red(roots: Sequence[Path]) -> set[str]:
  """Read the KNOWN_RED file, if any, from each corpus root.

  A knowledge-base corpus deliberately contains cases that fail: they
  are the reproducers for open findings, and deleting them to get a
  green run would delete the evidence. But a baseline with unexplained
  failures cannot measure anything, so each such case must be named
  here, one .pkt filename per line (`#` comments allowed), next to the
  finding it belongs to. Naming is the point — an unlisted failure
  stays an error, and a listed case that starts passing is reported as
  stale rather than quietly forgiven.
  """
  names: set[str] = set()
  for root in roots:
    path = root / KNOWN_RED_FILE
    if not path.is_file():
      continue
    for line in path.read_text(encoding="utf-8").splitlines():
      entry = line.split("#", 1)[0].strip()
      if entry:
        names.add(Path(entry).name)
  return names


def _failing_names(verdict: CorpusVerdict) -> set[str]:
  """Filenames of every case that did not pass."""
  return {c.pkt_file for c in verdict.cases if not c.passed}


def run_selftest(
  fwl_src: Path,
  corpus: Path | Sequence[Path],
  *,
  mutations: tuple[Mutation, ...] = CATALOGUE,
  python: str = "python3",
  timeout: float = 900.0,
  known_red: set[str] | None = None,
) -> SelftestReport:
  """Baseline the corpus, then run every mutation against it.

  Args:
    fwl_src: Directory containing the importable `fwl` package.
    corpus: Corpus directory (or several) passed to `fwl test`. More
      than one root is the normal case: the compiler's own corpus and
      the knowledge base's live in separate repos and cover disjoint
      surfaces, and measuring detection against only one of them
      reports the other one's blind spots as the harness's.
    mutations: Catalogue subset to run.
    python: Interpreter used by the shim.
    timeout: Per-corpus-run timeout in seconds.
    known_red: .pkt filenames expected to fail at baseline because
      they reproduce an open finding. None reads them from each
      root's KNOWN_RED file.

  Returns:
    A SelftestReport with per-mutation outcomes and the baseline.
  """
  package_dir = fwl_src / "fwl"
  if not (package_dir / "cli.py").exists():
    raise FileNotFoundError(
      f"no fwl package at {package_dir} — pass --fwl-src pointing at "
      "the directory that CONTAINS the fwl/ package"
    )
  roots = [corpus] if isinstance(corpus, Path) else list(corpus)
  if not roots:
    raise FileNotFoundError("no corpus root given")

  with tempfile.TemporaryDirectory(prefix="hone-selftest-") as tmp:
    base_root = Path(tmp) / "baseline"
    base_root.mkdir()
    shutil.copytree(package_dir, base_root / "fwl")
    base_shim = make_shim(base_root, base_root, python)
    base_verdict = run_corpora(str(base_shim), roots, timeout=timeout)

  bpf_ran, bpf_skipped = _bpf_tally(base_verdict)
  cov = coverage.scan(roots)
  expected_red = (
    load_known_red(roots) if known_red is None else set(known_red)
  )
  baseline_red = _failing_names(base_verdict)
  ran_names = {c.pkt_file for c in base_verdict.cases}
  report = SelftestReport(
    baseline_cases=len(base_verdict.cases),
    bpf_ran=bpf_ran,
    bpf_skipped=bpf_skipped,
    coverage=cov,
    bpf_unobservable=_unobservable_tally(base_verdict),
    known_red_seen=tuple(sorted(baseline_red & expected_red)),
    unexpected_red=tuple(sorted(baseline_red - expected_red)),
    stale_known_red=tuple(sorted(
      (expected_red & ran_names) - baseline_red
    )),
    # Green means "nothing fails that nobody accounted for". A corpus
    # that reproduces open findings is still a usable baseline; a
    # corpus with unexplained failures is not, because every mutant
    # would inherit them.
    baseline_green=(
      bool(base_verdict.cases) and not (baseline_red - expected_red)
    ),
  )
  if not report.baseline_green:
    # Detection against a red baseline is meaningless: every mutant
    # would "fail" for reasons that predate the mutation.
    return report

  for mut in mutations:
    result = _run_one(
      mut, package_dir, roots, python, timeout, cov, baseline_red
    )
    if result.status == "undetected":
      # Confirm before believing it. A full sweep runs every mutation
      # against the whole corpus back to back, and that has produced a
      # false UNDETECTED: `conntrack_reverse_lookup_dropped` reported
      # undetected in one batch and detected (30/587 cases) when run
      # alone minutes later. A false UNDETECTED sends someone hunting a
      # coverage gap that does not exist; a result that flips between
      # runs is worth neither answer, so it is reported as its own
      # status rather than silently taking the first one.
      confirm = _run_one(
        mut, package_dir, roots, python, timeout, cov, baseline_red
      )
      if confirm.status == "detected":
        confirm.status = "flaky"
        confirm.detail = (
          "UNDETECTED on the first run and DETECTED "
          f"({confirm.failed_cases}/{confirm.total_cases} cases) on an "
          "immediate re-run. Neither answer is trustworthy — this is "
          "harness non-determinism, not a coverage measurement."
        )
        result = confirm
    report.results.append(result)
  return report


def _run_one(
  mut: Mutation,
  package_dir: Path,
  roots: list[Path],
  python: str,
  timeout: float,
  cov: coverage.CorpusCoverage,
  baseline_red: set[str],
) -> MutantResult:
  """Copy, mutate, run, classify — one planted defect."""
  started = time.monotonic()
  covering = cov.count(mut.requires) if mut.requires else -1
  with tempfile.TemporaryDirectory(prefix=f"hone-mut-{mut.id}-") as tmp:
    root = Path(tmp)
    mutant_pkg = root / "fwl"
    shutil.copytree(package_dir, mutant_pkg)

    refusal = apply_mutation(mutant_pkg, mut)
    if refusal:
      return MutantResult(
        mutation=mut, status="not_applied", detail=refusal,
        seconds=time.monotonic() - started, covering_cases=covering,
      )

    shim = make_shim(root, root, python)
    try:
      verdict = run_corpora(str(shim), roots, timeout=timeout)
    except subprocess.TimeoutExpired:
      # A mutant that hangs the compiler is a detected defect: the
      # harness noticed something is wrong, just not politely.
      return MutantResult(
        mutation=mut, status="detected",
        detail="corpus run timed out against the mutant",
        seconds=time.monotonic() - started, covering_cases=covering,
      )

  # The mutant is always RUN, even when coverage says nothing can see
  # it. A coverage probe is a heuristic; letting it skip the run would
  # make a wrong probe silently exempt a mutation, which is the same
  # class of defect this whole module exists to prevent. Detection
  # despite zero coverage is reported as a broken probe, loudly.
  # Detection is what the mutation BROKE, not what was already
  # broken: a case reproducing an open finding fails identically with
  # and without the defect, and counting it would credit the harness
  # with a catch it did not make.
  failed = [
    c for c in verdict.cases
    if not c.passed and c.pkt_file not in baseline_red
  ]
  result = MutantResult(
    mutation=mut,
    status="detected" if failed else "undetected",
    failed_cases=len(failed),
    total_cases=len(verdict.cases),
    caught_by=_oracles_that_failed(verdict, exclude=baseline_red),
    seconds=time.monotonic() - started,
    detail="" if failed else "every case still passed",
    covering_cases=covering,
  )
  if covering == 0:
    label = coverage.FEATURES.get(mut.requires, (mut.requires,))[0]
    if failed:
      result.detail = (
        f"detected, but the coverage probe '{mut.requires}' counted 0 "
        "cases — the probe is wrong; fix it before trusting any "
        "no_coverage verdict"
      )
    else:
      result.status = "no_coverage"
      result.detail = (
        f"no corpus case {label} — 0 of {cov.cases} cases could have "
        f"observed this defect. This is a corpus gap, not an "
        f"assertion gap: add cases exercising '{mut.requires}'."
      )
  return result
