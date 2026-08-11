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
  # Corpus feature a case must exercise to have any chance of seeing
  # this defect — a key of selftest.coverage.FEATURES. When the corpus
  # contains zero such cases the result is reported as `no_coverage`,
  # naming the missing feature, instead of the far more flattering
  # "undetected". Empty means "any case could see it".
  requires: str = ""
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
    requires="rate_limit",
  ),
  Mutation(
    id="ip_csum_unfolded",
    description="IP checksum written without complement — every "
                "NAT-rewritten packet carries a corrupt header",
    target="emitter.py",
    find="ip->check = ~fwl_csum_fold(sum);",
    replace="ip->check = fwl_csum_fold(sum);",
    oracle="bpf",
    requires="output_packet",
  ),
  Mutation(
    id="nat_csum_delta_inverted",
    description="L4 checksum delta applied only when the address did "
                "NOT change — SNAT leaves a stale checksum",
    target="emitter.py",
    find="if (old_saddr == new_saddr) return;",
    replace="if (old_saddr != new_saddr) return;",
    oracle="bpf",
    requires="output_packet",
  ),
  # --- v0.4 surfaces -------------------------------------------------
  # Everything above predates v0.4. The mutations below plant defects
  # in the constructs the language gained since — conntrack, VLAN,
  # zones/redirect, IPv6, the pipeline splitter, and the interpreter's
  # own NAT model — so the corpus is measured against the surface it
  # actually has to defend rather than the one it had a year ago.
  Mutation(
    id="conntrack_reverse_lookup_dropped",
    description="conntrack probes only the forward 5-tuple — reply "
                "traffic classifies as NEW instead of established",
    target="emitter.py",
    find="if (!_ct_v) _ct_v = bpf_map_lookup_elem(&conntrack, &_ct_r);",
    replace="if (0) _ct_v = bpf_map_lookup_elem(&conntrack, &_ct_r);",
    oracle="bpf",
    requires="conntrack",
  ),
  Mutation(
    id="conntrack_invalid_inverted",
    description="the INVALID classification fires on SYN instead of "
                "on a SYN-less TCP miss",
    target="emitter.py",
    find="} else if (proto == IPPROTO_TCP && !tcp_syn) {",
    replace="} else if (proto == IPPROTO_TCP && tcp_syn) {",
    oracle="bpf",
    requires="conntrack",
  ),
  Mutation(
    id="vlan_id_byte_order",
    description="pkt.vlan_id read without ntohs — the tag is matched "
                "byte-swapped",
    target="emitter.py",
    find='"        vlan_id = bpf_ntohs(vh->tci) & 0x0FFF;"',
    replace='"        vlan_id = (vh->tci) & 0x0FFF;"',
    oracle="bpf",
    requires="vlan",
  ),
  Mutation(
    id="zone_redirect_to_pass",
    description="`redirect to <zone>` emits XDP_PASS instead of "
                "bpf_redirect_map — the packet never leaves the zone",
    target="emitter.py",
    find='return f"bpf_redirect_map(&fwl_devmap_{zone}, 0, 0)"',
    replace='return "XDP_PASS"',
    oracle="bpf",
    requires="zone_redirect",
  ),
  Mutation(
    id="ipv6_low_word_aliased",
    description="src_ip6 low half reads word 2 twice — two distinct "
                "IPv6 addresses compare equal",
    target="emitter.py",
    find='"bpf_ntohl(ip6->saddr.s6_addr32[3]);"',
    replace='"bpf_ntohl(ip6->saddr.s6_addr32[2]);"',
    oracle="bpf",
    requires="ipv6",
  ),
  Mutation(
    id="pipeline_stage_skipped",
    description="a split pipeline tail-calls stage n+2 — one whole "
                "stage of rules is never evaluated",
    target="emitter.py",
    find="f\"  bpf_tail_call(ctx, &fwl_stages, {stage.index + 1});\\n\"",
    replace="f\"  bpf_tail_call(ctx, &fwl_stages, {stage.index + 2});\\n\"",
    oracle="bpf",
    requires="pipeline_split",
  ),
  Mutation(
    id="interpreter_dnat_keeps_port",
    description="the interpreter's DNAT rewrites the address but not "
                "the port — the two oracles model NAT differently",
    target="interpreter.py",
    find='    if nat_port is not None:\n      work["dst_port"] = nat_port',
    replace='    if nat_port is None:\n      work["dst_port"] = nat_port',
    oracle="interpreter",
    requires="output_packet",
  ),
)


def by_id(mutation_id: str) -> Mutation | None:
  """Look up one mutation by id."""
  for mut in CATALOGUE:
    if mut.id == mutation_id:
      return mut
  return None
