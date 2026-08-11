"""Catalogue of planted defects used to prove hone can see a bug.

Each mutation is a single, surgical edit to the FWL compiler that
introduces a *real* defect — the kind a careless patch could land.
The selftest applies one at a time, runs the corpus, and asks the
only question that matters: did anything go red?

A harness that cannot fail on these has no business reporting green
on anything else.

Choosing mutations
------------------
Anchors are exact substrings and must appear EXACTLY ONCE in the
target file. The engine refuses to run a mutation whose anchor is
missing or ambiguous, and reports that as `not_applied` — never as
"undetected". A silent no-op mutation would manufacture the very
false confidence this module exists to destroy.

`oracle` records which oracle is expected to catch the defect. It is
documentation, not enforcement: the engine reports which oracle
actually fired, and a mismatch is itself a finding. Mutations marked
`bpf` are invisible to the interpreter — they are the ones that go
undetected when the BPF oracle is skipped, which is exactly how this
harness quantifies the cost of an unavailable oracle.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Mutation:
  """One planted defect in the compiler."""

  id: str
  description: str
  # Path of the file to mutate, relative to the fwl package root.
  target: str
  # Exact substring to replace; must be unique within the target.
  find: str
  replace: str
  # Oracle expected to notice: "interpreter", "bpf", or "either".
  oracle: str
  # False for defects the current corpus is not expected to cover;
  # they still run, and an undetected result is a coverage gap
  # rather than a harness failure.
  expect_detected: bool = True


CATALOGUE: tuple[Mutation, ...] = (
  Mutation(
    id="action_swap",
    description="`allow` emits XDP_DROP — every allow rule inverted",
    target="emitter.py",
    find='ast.Action.ALLOW: "XDP_PASS",',
    replace='ast.Action.ALLOW: "XDP_DROP",',
    oracle="bpf",
  ),
  Mutation(
    id="rate_limit_off_by_one",
    description="rate_limit fires one packet late (>= becomes >)",
    target="emitter.py",
    # Two gates share the `cur >= threshold` test; the returning one
    # is the actual drop decision, so anchor on its body.
    find="if (cur >= {mod.threshold}) {{\n      {ct_create}return {ret};",
    replace="if (cur > {mod.threshold}) {{\n      {ct_create}return {ret};",
    oracle="bpf",
  ),
  Mutation(
    id="ip_csum_unfolded",
    description="IP checksum written without complement — every "
                "NAT-rewritten packet carries a corrupt header",
    target="emitter.py",
    find="ip->check = ~fwl_csum_fold(sum);",
    replace="ip->check = fwl_csum_fold(sum);",
    oracle="bpf",
  ),
  Mutation(
    id="nat_csum_delta_inverted",
    description="L4 checksum delta applied only when the address did "
                "NOT change — SNAT leaves a stale checksum",
    target="emitter.py",
    find="if (old_saddr == new_saddr) return;",
    replace="if (old_saddr != new_saddr) return;",
    oracle="bpf",
  ),
)


def by_id(mutation_id: str) -> Mutation | None:
  """Look up one mutation by id."""
  for mut in CATALOGUE:
    if mut.id == mutation_id:
      return mut
  return None
