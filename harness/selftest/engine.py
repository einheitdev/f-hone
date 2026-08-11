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

Three outcomes, deliberately distinct:

  detected      at least one case failed — the harness saw the defect
  undetected    every case still passed — a real blind spot
  not_applied   the anchor was missing or ambiguous, so no defect was
                ever introduced; reported separately so a stale
                anchor can never masquerade as a clean bill of health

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

from ..oracles.bpf_runner import CorpusVerdict, run_corpus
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

  @property
  def as_expected(self) -> bool:
    """True when the outcome matches the mutation's expectation."""
    if self.status == "not_applied":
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

  @property
  def bpf_available(self) -> bool:
    """True when the BPF oracle executed for at least one case."""
    return self.bpf_ran > 0

  @property
  def applied(self) -> list[MutantResult]:
    """Results where a defect was actually introduced."""
    return [r for r in self.results if r.status != "not_applied"]

  @property
  def detected(self) -> list[MutantResult]:
    """Results where the harness went red."""
    return [r for r in self.results if r.status == "detected"]

  @property
  def detection_rate(self) -> float:
    """Fraction of applied mutations that were caught."""
    applied = self.applied
    if not applied:
      return 0.0
    return len(self.detected) / len(applied)

  @property
  def sound(self) -> bool:
    """True when every mutation behaved as expected on a green base."""
    return (
      self.baseline_green
      and bool(self.results)
      and all(r.as_expected for r in self.results)
    )


def _oracles_that_failed(verdict: CorpusVerdict) -> tuple[str, ...]:
  """Names of oracles reporting fail/error on any case."""
  names: set[str] = set()
  for case in verdict.cases:
    if case.passed:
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


def _make_shim(root: Path, mutant: Path, python: str) -> Path:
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


def _apply(package_dir: Path, mut: Mutation) -> str | None:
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


def run_selftest(
  fwl_src: Path,
  corpus: Path,
  *,
  mutations: tuple[Mutation, ...] = CATALOGUE,
  python: str = "python3",
  timeout: float = 900.0,
) -> SelftestReport:
  """Baseline the corpus, then run every mutation against it.

  Args:
    fwl_src: Directory containing the importable `fwl` package.
    corpus: Corpus directory passed to `fwl test`.
    mutations: Catalogue subset to run.
    python: Interpreter used by the shim.
    timeout: Per-corpus-run timeout in seconds.

  Returns:
    A SelftestReport with per-mutation outcomes and the baseline.
  """
  package_dir = fwl_src / "fwl"
  if not (package_dir / "cli.py").exists():
    raise FileNotFoundError(
      f"no fwl package at {package_dir} — pass --fwl-src pointing at "
      "the directory that CONTAINS the fwl/ package"
    )

  with tempfile.TemporaryDirectory(prefix="hone-selftest-") as tmp:
    base_root = Path(tmp) / "baseline"
    base_root.mkdir()
    shutil.copytree(package_dir, base_root / "fwl")
    base_shim = _make_shim(base_root, base_root, python)
    base_verdict = run_corpus(str(base_shim), corpus, timeout=timeout)

  bpf_ran, bpf_skipped = _bpf_tally(base_verdict)
  report = SelftestReport(
    baseline_green=base_verdict.all_passed,
    baseline_cases=len(base_verdict.cases),
    bpf_ran=bpf_ran,
    bpf_skipped=bpf_skipped,
  )
  if not report.baseline_green:
    # Detection against a red baseline is meaningless: every mutant
    # would "fail" for reasons that predate the mutation.
    return report

  for mut in mutations:
    report.results.append(
      _run_one(mut, package_dir, corpus, python, timeout)
    )
  return report


def _run_one(
  mut: Mutation,
  package_dir: Path,
  corpus: Path,
  python: str,
  timeout: float,
) -> MutantResult:
  """Copy, mutate, run, classify — one planted defect."""
  started = time.monotonic()
  with tempfile.TemporaryDirectory(prefix=f"hone-mut-{mut.id}-") as tmp:
    root = Path(tmp)
    mutant_pkg = root / "fwl"
    shutil.copytree(package_dir, mutant_pkg)

    refusal = _apply(mutant_pkg, mut)
    if refusal:
      return MutantResult(
        mutation=mut, status="not_applied", detail=refusal,
        seconds=time.monotonic() - started,
      )

    shim = _make_shim(root, root, python)
    try:
      verdict = run_corpus(str(shim), corpus, timeout=timeout)
    except subprocess.TimeoutExpired:
      # A mutant that hangs the compiler is a detected defect: the
      # harness noticed something is wrong, just not politely.
      return MutantResult(
        mutation=mut, status="detected",
        detail="corpus run timed out against the mutant",
        seconds=time.monotonic() - started,
      )

  failed = [c for c in verdict.cases if not c.passed]
  status = "detected" if failed else "undetected"
  return MutantResult(
    mutation=mut,
    status=status,
    failed_cases=len(failed),
    total_cases=len(verdict.cases),
    caught_by=_oracles_that_failed(verdict),
    seconds=time.monotonic() - started,
    detail="" if failed else "every case still passed",
  )
