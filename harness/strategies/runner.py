"""Strategy runner: Candidate -> Probe -> Finding/corpus IO.

Takes an iterable of Candidates (from any strategy), writes each to a
temp pair of (.fw + .pkt) files, runs both oracles, compares the
results to expected, and either:

  - Records a Probe.AGREE if all oracles match expected (or each
    other when expected is None).
  - Records a Probe.ORACLE_DIVERGENCE and writes a Finding +
    corpus entry to the kb.
  - Records a Probe.COMPILE_FAILED if the program didn't even
    compile (sometimes intentional, sometimes a strategy bug).
  - Records a Probe.RUNNER_ERROR for surprises.

The runner is dumb on purpose — strategies decide what's interesting
to test; the runner just executes and classifies.
"""
from __future__ import annotations
import re
import shutil
import tempfile
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Iterable

from ..knowledge.types import Finding, Layer, Severity
from ..knowledge.writer import write_finding
from ..oracles.bpf_runner import CaseVerdict, run_corpus
from ..oracles.fwl_subprocess import FwlInvocation
from .common import Candidate, Probe, Verdict


@dataclass
class StrategyResults:
  """Aggregate outcome of running a batch of Candidates."""
  total: int = 0
  agree: int = 0
  divergent: int = 0
  compile_failed: int = 0
  runner_error: int = 0
  # Cases where only one oracle ran (typically bpf skipped for
  # lack of privilege). NOT agreement — see Verdict docs.
  oracle_unavailable: int = 0
  findings_written: list[Path] = None  # type: ignore[assignment]

  def __post_init__(self):
    if self.findings_written is None:
      self.findings_written = []


def run_strategy(
  candidates: Iterable[Candidate],
  *,
  fwl_bin: str,
  kb_root: Path,
  strategy_name: str,
  layer: Layer = Layer.COMPILER,
  wire_host: str | None = None,
) -> tuple[list[Probe], StrategyResults]:
  """Execute every Candidate, classify, write findings to kb_root.

  With `wire_host` set, every candidate the software oracles
  agreed on is additionally replayed on that hardware bench. The
  two software oracles share a model of what a packet is, so they
  can agree and both be wrong; the wire is the only oracle that
  cannot. Agreement is checked in that direction deliberately —
  a case the oracles already dispute is reported as an oracle
  divergence and needs no second opinion."""
  probes: list[Probe] = []
  results = StrategyResults()

  cands = list(candidates)
  if not cands:
    return probes, results
  results.total = len(cands)

  with tempfile.TemporaryDirectory(prefix="hone-fuzz-") as tmp:
    tmpdir = Path(tmp)
    # Materialize each candidate as a .pkt file. The .fw source is
    # already inlined in the YAML body, so the runner only needs the
    # .pkt files.
    name_to_cand: dict[str, Candidate] = {}
    for cand in cands:
      pkt_path = tmpdir / f"{cand.name}.pkt"
      pkt_path.write_text(cand.pkt_yaml, encoding="utf-8")
      name_to_cand[pkt_path.name] = cand

    # One `fwl test` invocation drains the whole batch — much faster
    # than per-case subprocess startup.
    verdict = run_corpus(fwl_bin, tmpdir, timeout=600.0)

    for case in verdict.cases:
      cand = name_to_cand.get(case.pkt_file)
      if cand is None:
        continue
      probe = _classify(cand, case, verdict.invocation)
      probes.append(probe)
      if probe.verdict == Verdict.AGREE:
        results.agree += 1
      elif probe.verdict == Verdict.ORACLE_UNAVAILABLE:
        # Not agreement: only one oracle ran. Counted separately
        # so a run cannot look green while proving nothing.
        results.oracle_unavailable += 1
      elif probe.verdict == Verdict.ORACLE_DIVERGENCE:
        results.divergent += 1
        finding_path = _write_divergence_finding(
          probe, kb_root, strategy_name, layer
        )
        results.findings_written.append(finding_path)
        # Loop 8 — log direction of disagreement so calibrate can
        # detect systematic oracle bias.
        try:
          from ..calibration import record_disagreement
          record_disagreement(
            kb_root,
            test_id=cand.name,
            interpreter_action=probe.interpreter_action,
            bpf_action=probe.bpf_action,
            context={"strategy": strategy_name},
          )
        except Exception:
          pass
        _promote_to_corpus(pkt_path=tmpdir / case.pkt_file,
                           kb_root=kb_root, finding_id=cand.name)
      elif probe.verdict == Verdict.COMPILE_FAILED:
        results.compile_failed += 1
      else:
        results.runner_error += 1

    if wire_host:
      _check_against_wire(
        probes, results, kb_root, strategy_name, layer, wire_host
      )

  return probes, results


def _check_against_wire(
  probes: list[Probe],
  results: StrategyResults,
  kb_root: Path,
  strategy_name: str,
  layer: Layer,
  wire_host: str,
) -> None:
  """Replay the agreed candidates on hardware and flag mismatches."""
  from ..oracles import wire as wire_oracle

  if not wire_oracle.available(wire_host):
    # The bench is shared and may be busy or powered down. A
    # missing wire oracle must not fail a strategy run that the
    # software oracles completed perfectly well.
    return

  batch: list[tuple[str, str, str]] = []
  by_name: dict[str, Probe] = {}
  for probe in probes:
    if probe.verdict not in (
      Verdict.AGREE, Verdict.ORACLE_UNAVAILABLE
    ):
      continue
    expected = probe.candidate.expected_action
    if expected not in ('allow', 'drop'):
      # redirect and compile-failure candidates have no simple
      # pass/drop signature on a single port.
      continue
    builder = wire_oracle.builder_of(probe.candidate.pkt_yaml)
    if not builder:
      continue
    batch.append(
      (probe.candidate.name, probe.candidate.fw_source, builder)
    )
    by_name[probe.candidate.name] = probe

  if not batch:
    return

  for name, res in wire_oracle.run_batch(batch, host=wire_host).items():
    probe = by_name.get(name)
    if probe is None or res.action is None:
      # Unobservable is not a finding — see the note in wire.py.
      continue
    probe.wire_action = res.action
    # Baseline must be something an oracle COMPUTED. When both
    # skipped there is no model to contradict, so the hardware
    # result is recorded without a verdict rather than compared
    # against the strategy's own assertion.
    model = probe.bpf_action or probe.interpreter_action
    if model and res.action != model:
      if probe.verdict == Verdict.AGREE:
        results.agree -= 1
      else:
        results.oracle_unavailable -= 1
      probe.verdict = Verdict.WIRE_DIVERGENCE
      results.divergent += 1
      finding = _write_divergence_finding(
        probe, kb_root, strategy_name, layer
      )
      results.findings_written.append(finding)


_DETAIL_GOT = re.compile(r"got\s+(?P<got>XDP_[A-Z]+)")
_DETAIL_WANT = re.compile(r"expected\s+(?P<want>XDP_[A-Z]+)")


def _extract_actual(detail: str) -> str | None:
  """Pull the 'got XDP_X' value out of an oracle's failure message."""
  if not detail:
    return None
  m = _DETAIL_GOT.search(detail)
  return m.group("got") if m else None


def _extract_expected(detail: str) -> str | None:
  """Pull the 'expected XDP_X' value out of a failure message.

  What the failing oracle was measured against is what the *other*
  oracle computed, which is the only honest thing to attribute to an
  oracle that merely reported `pass`.
  """
  if not detail:
    return None
  m = _DETAIL_WANT.search(detail)
  return m.group("want") if m else None


def _ran(status: str | None) -> bool:
  """True when an oracle produced a result rather than skipping."""
  return status in ("pass", "fail", "error")


def _classify(
  cand: Candidate,
  case: CaseVerdict,
  inv: FwlInvocation,
) -> Probe:
  """Map fwl test's per-case verdict to a Probe.

  The interesting distinction: when both interpreter and bpf actually
  ran and *agreed with each other* but neither matched the .pkt's
  expected action, that's NOT a compiler bug — it's a strategy bug
  (wrong expected value) or a spec/strategy drift. Real compiler
  bugs only show up when the two oracles disagree with each other.
  """
  interp_status = case.oracles.get("interpreter")
  bpf_status = case.oracles.get("bpf")
  interp_got = _extract_actual(case.details.get("interpreter", ""))
  bpf_got = _extract_actual(case.details.get("bpf", ""))

  # All oracles passed (or the only failures were skips).
  if case.passed:
    # Report only what an oracle actually computed. A passing oracle
    # did compare its own result against `expected` and matched, so
    # attributing that value to it is sound. A SKIPPED oracle
    # computed nothing — claiming the expected value for it invents
    # an agreement that never happened, and any downstream
    # comparison (notably the hardware check) would then be measured
    # against the strategy's own assertion rather than a computation.
    interp_ok = case.oracles.get("interpreter") == "pass"
    bpf_ok = case.oracles.get("bpf") == "pass"
    return Probe(
      candidate=cand,
      verdict=(Verdict.AGREE if bpf_ok else Verdict.ORACLE_UNAVAILABLE),
      interpreter_action=cand.expected_action if interp_ok else None,
      bpf_action=cand.expected_action if bpf_ok else None,
      detail=("" if bpf_ok else
              f"bpf oracle {case.oracles.get('bpf', 'missing')}: "
              f"{case.details.get('bpf', '')[:160]}"),
    )

  # Compile failure: distinct from oracle disagreement so the runner
  # can flag a strategy-generated program that doesn't even compile
  # without mistaking it for a finding.
  if (
    interp_status in ("error", "fail")
    and "compile" in case.details.get("interpreter", "").lower()
  ):
    return Probe(
      candidate=cand,
      verdict=Verdict.COMPILE_FAILED,
      interpreter_action=None,
      bpf_action=None,
      detail=case.details.get("interpreter", ""),
    )

  # Both oracles ran and both reported "got X" — the real test:
  # do they agree with EACH OTHER?
  if interp_got and bpf_got:
    if interp_got == bpf_got:
      if cand.expected_action is None:
        # The strategy declined to claim an answer — the .pkt carries
        # a placeholder purely because `fwl test` needs one, and the
        # question asked is "do the two oracles agree?". They did.
        # Scoring this as an error made oracle_divergence, the
        # largest generator in the soak, report half of every run as
        # broken while it was in fact working: 154 of 300 candidates,
        # measured on deb-02 as root.
        return Probe(
          candidate=cand,
          verdict=Verdict.AGREE,
          interpreter_action=interp_got,
          bpf_action=bpf_got,
          detail=(
            "no expectation claimed; both oracles computed "
            f"{interp_got}"
          ),
        )
      # Oracles agreed; the strategy's expected was wrong. Bad test,
      # not a compiler bug.
      return Probe(
        candidate=cand,
        verdict=Verdict.RUNNER_ERROR,
        interpreter_action=interp_got,
        bpf_action=bpf_got,
        detail=(
          f"strategy expected {cand.expected_action} but both oracles "
          f"returned {interp_got} — strategy bug, not compiler bug"
        ),
      )
    # Oracles disagreed with each other — real compiler bug.
    return Probe(
      candidate=cand,
      verdict=Verdict.ORACLE_DIVERGENCE,
      interpreter_action=interp_got,
      bpf_action=bpf_got,
      detail=(
        f"interpreter={interp_got} bpf={bpf_got} "
        f"expected={cand.expected_action}"
      ),
    )

  # Both oracles ran and exactly one rejected the case. That IS a
  # disagreement: the passing oracle computed the asserted value and
  # the failing one computed something else, or found the frame
  # corrupt. This shape used to be filed as RUNNER_ERROR with the text
  # "only one oracle ran", which was both wrong and expensive — it is
  # the COMMON shape (a .pkt written against the interpreter's model
  # fails only on the bpf side), so real divergences were being
  # counted as harness noise and no finding was ever written for them.
  if (
    _ran(interp_status) and _ran(bpf_status)
    and (interp_status == "pass") != (bpf_status == "pass")
  ):
    failed_oracle = "bpf" if bpf_status != "pass" else "interpreter"
    detail_text = case.details.get(failed_oracle, "")
    computed = _extract_expected(detail_text) or cand.expected_action
    if failed_oracle == "bpf":
      interp_action, bpf_action = computed, bpf_got
    else:
      interp_action, bpf_action = interp_got, computed
    return Probe(
      candidate=cand,
      verdict=Verdict.ORACLE_DIVERGENCE,
      interpreter_action=interp_action,
      bpf_action=bpf_action,
      detail=(
        f"{failed_oracle} rejected a case the other oracle passed: "
        f"{detail_text[:200]}"
      ),
    )

  # One oracle failed/erred and the other skipped — partial signal.
  # We can't conclude divergence without seeing both. Surface it so
  # someone can rerun with the missing oracle available.
  if (
    interp_status in ("fail", "error")
    or bpf_status in ("fail", "error")
  ):
    return Probe(
      candidate=cand,
      verdict=Verdict.RUNNER_ERROR,
      interpreter_action=interp_got,
      bpf_action=bpf_got,
      detail=(
        f"only one oracle ran; cannot conclude divergence "
        f"(interpreter={interp_status}, bpf={bpf_status})"
      ),
    )

  return Probe(
    candidate=cand,
    verdict=Verdict.RUNNER_ERROR,
    interpreter_action=interp_status,
    bpf_action=bpf_status,
    detail=f"unclassified: {case.oracles}",
  )


def _write_divergence_finding(
  probe: Probe,
  kb_root: Path,
  strategy_name: str,
  layer: Layer,
) -> Path:
  """Materialize one divergence as a Finding in the kb."""
  cand = probe.candidate
  today = date.today()
  finding_id = f"{today.isoformat()}-{cand.name}"
  body_md = f"""## Root Cause
Found by `hone fuzz {strategy_name}`. Two oracles disagreed when run
through `fwl test`. The interpreter and the compiled BPF should
produce the same XDP action for any well-formed packet; they did not.

## Strategy Rationale
{cand.rationale}

## Test Source
```
{cand.fw_source}
```

## Test Packet
{cand.pkt_yaml}

## Oracle Outcome
- interpreter status: {probe.interpreter_action}
- bpf status: {probe.bpf_action}
- detail: {probe.detail}

## Next Steps
- Reproduce: `fwl test corpus/{finding_id}.pkt`
- Inspect the emitted BPF C: `fwl compile <fw_source>`
- Compare against the interpreter: `fwl interpret`
- Decide: compiler bug (most likely) vs interpreter bug vs spec gap.
"""
  finding = Finding(
    id=finding_id,
    summary=cand.rationale or "oracle divergence",
    body=body_md,
    pattern_tags=cand.tags,
    severity=Severity.MEDIUM,
    layer=layer,
    pkt_path=f"corpus/{finding_id}.pkt",
    created=today,
  )
  return write_finding(finding, kb_root)


def _promote_to_corpus(
  pkt_path: Path, kb_root: Path, finding_id: str
) -> Path:
  """Copy a divergent .pkt into <kb>/corpus/ and DECLARE it red.

  A case is promoted here because the two oracles disagreed about it,
  which means it fails against at least one of them — so this function
  adds a red case to the baseline corpus every time it runs. Left
  undeclared, the next cycle's `selftest` refuses to measure detection
  against that baseline at all (correctly: every planted-defect mutant
  inherits the failure), and one automatic promotion costs the whole
  detection number.

  The declaration is written HERE rather than checked later because
  this is the one writer that already knows the answer: the finding
  exists, its id is in hand, and the reason the case is red is the
  reason it was promoted. That is the shape the reproducer gate has to
  infer for a hunt and does not have to infer here.

  It does not make the failure quiet. `regress` still reports the case
  as `red by declaration` every cycle, the finding is open, and the
  moment the divergence is fixed the case starts passing and the
  declaration is reported STALE.
  """
  from ..reproducers import declare
  today = date.today()
  dest_dir = kb_root / "corpus" / "from_fuzz" / today.isoformat()
  dest_dir.mkdir(parents=True, exist_ok=True)
  dest = dest_dir / f"{today.isoformat()}-{finding_id}.pkt"
  shutil.copy(pkt_path, dest)
  declare(
    kb_root, dest.name, f"finding/{finding_id}",
    "Promoted by the fuzz runner because the interpreter and the BPF "
    "oracle disagreed about it. Stale the moment they agree.",
  )
  return dest
