"""Which state the compiled program WRITES, and whether anything sees it.

Two survivors in a row came from the same blind spot, found by
intuition both times:

  nat_reply_mapping_not_installed   SNAT records no reply mapping
  conntrack_entry_created_on_drop   a dropped packet opens an entry

Neither is exotic. Both are instances of one pattern — **the corpus
tests what a construct READS and not what it WRITES** — and once
that is the hypothesis, the survivors are predictable rather than
lucky. This module makes the sweep systematic: enumerate every piece
of state the emitted program mutates, and for each ask the same
question.

A write needs two separate things to be testable, and the distinction
matters because they fail differently:

1. **Something must read it back.** A field the program writes and
   never reads is dead: mutating it produces a semantically identical
   program, so an "undetected" result there says nothing about the
   corpus. That is a bug in the mutation catalogue, not a coverage
   gap — and this sweep exists partly because the catalogue had one
   (`conntrack_created_as_invalid`, since removed: the emitted lookup
   sets ESTABLISHED on key *presence* and never reads the stored
   `.state` byte).

2. **Some corpus case must span the write and the read.** For map
   state that means a multi-packet `sequence:` — one packet writes,
   a later one reads. For state the harness reads out of the run
   instead (counters, log events, the rewritten frame), it means the
   matching assertion is present.

`hone write-coverage` prints the table. Verdicts:

  COVERED     cases exist that span write -> read
  UNOBSERVED  something reads it, but no case spans the two: plant a
              mutation here and expect it to survive
  DEAD        nothing reads it back; do not write a mutation for it

What COVERED does NOT mean, measured
------------------------------------
**COVERED is about the SITE, not about every path to it, and not
about whether the code ever ran.** Two independent demonstrations,
both from Round 8, and both cost a survivor:

1. `rate_limit_bucket` reported COVERED with observes=1 while `hone
   branch-coverage` showed that `upd_rc == -E2BIG` and the
   `__rate_limit_overflow` increment inside it had **never executed
   in any of the 249 corpus programs that contain them**. The two
   instruments disagreed and branch coverage was right: a case that
   reaches the write's enclosing code satisfies this sweep whether or
   not the specific arm under it ever ran. This sweep sees sites;
   only branch coverage sees execution.

2. A write reached through several guards needs a case per GUARD.
   `_emit_ct_create`'s output is planted at four of them and only one
   had a mutation; COVERED only ever claimed that SOME path reaches
   the site. The `GATES` declarations below exist for exactly that,
   and a test pins them.

So: read a COVERED verdict as "this write is not structurally
unobservable". It is a floor, not a certificate. When a mutation
survives against a COVERED site, suspect the gate first and the
execution second — do not conclude the sweep is wrong.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

from . import coverage


@dataclass(frozen=True)
class WriteSite:
  """One piece of state the emitted program mutates."""

  name: str
  # What is written, in the emitted program's terms.
  writes: str
  # Where the emitter writes it, as a reader's landmark.
  written_at: str
  # What reads it back — either later program code, or the harness
  # assertion that reads it out of the run. Empty means nothing does,
  # which makes the write dead and any mutation of it inert.
  read_back_by: str
  # Coverage features a case needs to perform the write at all.
  uses: tuple[str, ...]
  # Features a case needs to OBSERVE it. Always a superset of `uses`:
  # performing the write is necessary but not sufficient.
  observes: tuple[str, ...]
  # Catalogue mutations that plant a defect at this site.
  mutations: tuple[str, ...] = ()
  # Source fragments in the emitter that GATE this write — the guards
  # deciding whether it happens. A construct guarded in more than one
  # place needs a corpus case per path, and this is the field that
  # makes that checkable instead of remembered: conntrack creation is
  # gated per-rule AND on the default action, and a defect in the
  # first was invisible to every case that dropped via the second,
  # while the sweep happily reported the site COVERED throughout.
  gates: tuple[str, ...] = ()


# The Tier-1 rate_limit emitters branch on `precision=`, and each
# branch splices in its bucket count and then compares. A splice line
# plus the comparison names exactly one of the four branches; the
# comparison alone, or the body alone, appears once per precision.
_RL_EXACT_COUNT = '    {_rl_exact_count(rl_map, ovf, "    ")}\n'
_RL_PER_CPU_COUNT = '    {_rl_per_cpu_count(rl_map, ovf, "    ")}\n'
_RL_THEN = "    if (cur >= {mod.threshold}) {{\n      "

# Derived by walking every map write, ring-buffer submit, atomic add and
# packet-field assignment the emitter can produce. Keep it exhaustive:
# a write missing from this table is a write nobody is asking the
# question about.
WRITE_SITES: tuple[WriteSite, ...] = (
  WriteSite(
    name="conntrack_entry",
    writes="a forward 5-tuple key in the `conntrack` map, on an "
           "explicit allow of a NEW IPv4 flow",
    written_at="emitter.py `_emit_ct_create`",
    read_back_by="the forward/reverse lookup in the prelude of a "
                 "later packet",
    uses=("conntrack",),
    observes=("conntrack", "multi_packet"),
    mutations=(
      "conntrack_entry_created_on_drop",
      "conntrack_default_allow_creates_nothing",
      "conntrack_tier2_allow_creates_nothing",
    ),
    # FOUR guards, not two. A mutation now exists for the first three;
    # the fourth (the rate-limit gate's own allow return) does not.
    # Planting one per gate found a survivor at the second: 142 cases
    # exercise conntrack and none of them notices that an explicit
    # `default allow` opens no entry, while this row read COVERED
    # throughout — for the second time. Since f 665582e the fourth is
    # emitted twice, once per rate_limit `precision=` branch, so it is
    # declared twice below.
    gates=(
      'create = ct_create if rule.action == ast.Action.ALLOW else ""',
      'create = ct_create if zp.default.action == ast.Action.ALLOW'
      ' else ""',
      'return f"{indent}{ctx.ct_create}return XDP_PASS;\\n"',
      _RL_EXACT_COUNT + _RL_THEN + "{ct_create}return {ret};",
      _RL_PER_CPU_COUNT + _RL_THEN + "{ct_create}return {ret};",
    ),
  ),
  WriteSite(
    name="conntrack_state_byte",
    writes="`.state = 1` inside the conntrack value struct",
    written_at="emitter.py `_emit_ct_create`",
    # Deliberately empty — this is the documented dead write.
    read_back_by="",
    uses=("conntrack",),
    observes=("conntrack", "multi_packet"),
  ),
  WriteSite(
    name="nat_egress_reply_mapping",
    writes="the reply mapping for an egress SNAT/masquerade, in "
           "`fwl_nat`",
    written_at="emitter.py `fwl_snat_egress`",
    read_back_by="`fwl_nat_denat` on the return packet",
    uses=("nat",),
    observes=("nat", "multi_packet", "output_packet"),
    mutations=("nat_reply_mapping_not_installed",),
  ),
  WriteSite(
    name="nat_ingress_reply_mapping",
    writes="the reply mapping for an ingress DNAT, in `fwl_nat`",
    written_at="emitter.py `fwl_dnat_ingress`",
    read_back_by="`fwl_nat_denat` on the backend's reply",
    uses=("nat",),
    observes=("nat", "multi_packet", "output_packet"),
    mutations=("nat_ingress_mapping_not_installed",),
  ),
  # Since f 665582e a bucket is counted by one template per precision,
  # and every rate_limit emitter splices in the template its rule's
  # `precision=` names: the returning gate, the side effect and the
  # Tier-2 helper. So the write is one site per PRECISION, reached
  # through three emitters each. The gates below are those splices;
  # the side-effect one is the path that was once observed by nothing
  # (260 cases used rate_limit and none caught its bucket frozen), and
  # `rate_limit_side_effect_fires_late` is the mutation that still asks
  # about it now that a frozen bucket is caught through the gate.
  WriteSite(
    name="rate_limit_bucket",
    writes="the per-key count and timestamp of a `precision=exact` "
           "bucket (the default), a shared hash under bpf_spin_lock",
    written_at="emitter.py `RL_EXACT_TEMPLATE`, via `_rl_exact_count`",
    read_back_by="the same gate's lookup on a later packet",
    uses=("rate_limit",),
    observes=("rate_limit", "multi_packet"),
    mutations=("rate_limit_exact_bucket_frozen",),
    gates=(
      _RL_EXACT_COUNT + _RL_THEN + "{ct_create}return {ret};",
      _RL_EXACT_COUNT + _RL_THEN + "{side_effect}",
      '{_rl_exact_count(rl_map, ovf, "  ")}',
    ),
  ),
  WriteSite(
    name="rate_limit_bucket_per_cpu",
    writes="the per-key count and timestamp of a `precision=per_cpu` "
           "bucket, this CPU's copy in a per-CPU hash",
    written_at="emitter.py `RL_PER_CPU_TEMPLATE`, via "
               "`_rl_per_cpu_count`",
    read_back_by="the same gate's lookup on a later packet on the same "
                 "CPU",
    uses=("rate_limit_per_cpu",),
    observes=("rate_limit_per_cpu", "multi_packet"),
    mutations=("rate_limit_per_cpu_bucket_frozen",),
    gates=(
      _RL_PER_CPU_COUNT + _RL_THEN + "{ct_create}return {ret};",
      _RL_PER_CPU_COUNT + _RL_THEN + "{side_effect}",
      '{_rl_per_cpu_count(rl_map, ovf, "  ")}',
    ),
  ),
  WriteSite(
    name="packet_rewrite",
    writes="IP addresses, L4 ports and both checksums of the frame",
    written_at="emitter.py `fwl_snat_egress` / `fwl_dnat_ingress` / "
               "`fwl_nat_denat`",
    read_back_by="the harness, via `expected.output_packet` (which "
                 "also triggers checksum validation)",
    uses=("nat",),
    observes=("nat", "output_packet"),
    mutations=("ip_csum_unfolded", "nat_csum_delta_inverted"),
  ),
  WriteSite(
    name="counter_slot",
    writes="an atomic increment of a named counter slot",
    written_at="emitter.py, `__sync_fetch_and_add(cnt, 1)`",
    read_back_by="the harness, via `expected.counter_changes`",
    uses=("counter_changes",),
    observes=("counter_changes",),
  ),
  WriteSite(
    name="rate_limit_overflow_counter",
    writes="an increment of the reserved `__rate_limit_overflow` slot",
    written_at="emitter.py `_emit_rate_limit_overflow`",
    read_back_by="the harness, via `expected.counter_changes`",
    uses=("rate_limit",),
    observes=("rate_limit", "counter_changes"),
  ),
  WriteSite(
    name="log_event",
    writes="a log record submitted to the `fwl_log_events` ringbuf",
    written_at="emitter.py, `bpf_ringbuf_submit`",
    read_back_by="the harness, via `expected.log_events`",
    uses=("log_events",),
    observes=("log_events",),
    mutations=("log_event_flags_swapped",),
  ),
  WriteSite(
    name="pipeline_scratch",
    writes="the per-CPU scratch struct packed by the parse stage",
    written_at="emitter.py `_emit_scratch_pack`",
    read_back_by="`_emit_scratch_unpack` in each later stage",
    uses=("pipeline_split",),
    observes=("pipeline_split",),
    mutations=("pipeline_stage_skipped",),
  ),
)


@dataclass
class WriteVerdict:
  """One row of the sweep."""

  site: WriteSite
  using_cases: int
  observing_cases: int
  # Gates declared for this site that are no longer in the emitter,
  # or that now match more than once. Either means the guard structure
  # moved and the corpus reasoning behind this row needs rechecking.
  stale_gates: tuple[str, ...] = ()

  @property
  def verdict(self) -> str:
    """COVERED, UNOBSERVED, or DEAD."""
    if not self.site.read_back_by:
      return "DEAD"
    return "COVERED" if self.observing_cases else "UNOBSERVED"

  @property
  def actionable(self) -> bool:
    """True when this site should have a mutation and does not."""
    return self.verdict == "UNOBSERVED" and not self.site.mutations

  @property
  def multi_gated(self) -> bool:
    """True when more than one guard decides whether the write runs.

    COVERED on a multi-gated site is a weaker claim than it looks: it
    says some case reaches the write down SOME path, not every path.
    """
    return len(self.site.gates) > 1


def stale_gates(site: WriteSite, emitter_src: str) -> tuple[str, ...]:
  """Declared gates that no longer appear exactly once in the emitter.

  A gate that moved or multiplied invalidates this row's reasoning
  about which corpus paths reach the write, so it is reported rather
  than assumed still true.
  """
  return tuple(
    gate for gate in site.gates if emitter_src.count(gate) != 1
  )


def sweep(
  roots: Sequence[Path] | Path, emitter_src: str | None = None
) -> list[WriteVerdict]:
  """Classify every write site against the corpus at `roots`.

  Pass the emitter's source to also check that each site's declared
  gates are still present and still singular.
  """
  cov = coverage.scan(roots)
  return [
    WriteVerdict(
      site=site,
      using_cases=cov.count_all(site.uses),
      observing_cases=cov.count_all(site.observes),
      stale_gates=(
        stale_gates(site, emitter_src) if emitter_src else ()
      ),
    )
    for site in WRITE_SITES
  ]
