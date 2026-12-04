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


# The line that splices a precision=exact bucket count into a Tier-1
# rate_limit emitter. Both emitters (the returning gate and the side
# effect) branch on `precision=` and each branch calls its count, so
# this line plus the comparison and body after it names exactly one of
# their four branches.
_RL_EXACT_COUNT = '    {_rl_exact_count(rl_map, ovf, "    ")}\n'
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
    description="a rate_limit gate on the default precision=exact "
                "fires one packet late (>= becomes >)",
    target="emitter.py",
    # Four Tier-1 sites share the `cur >= threshold` test: the
    # returning gate and the side effect, each with an exact and a
    # per_cpu branch. The returning gate is the drop decision, and
    # exact is the precision a policy gets unless it opts out, so
    # anchor on that branch through the count call before it.
    find=_RL_EXACT_COUNT
    + "    if (cur >= {mod.threshold}) {{\n      {ct_create}return {ret};",
    replace=_RL_EXACT_COUNT
    + "    if (cur > {mod.threshold}) {{\n      {ct_create}return {ret};",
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
    find="if (old_saddr == new_saddr) return 0;",
    replace="if (old_saddr != new_saddr) return 0;",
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
    # Re-anchored 2026-11-29: the reverse probe became a block that also
    # records the direction (`_ct_rev = 1`), so the one-liner no longer
    # exists. Skipping the block skips both, which is the same defect.
    find="        if (!_ct_v) {\n"
         "          _ct_v = bpf_map_lookup_elem(&conntrack, &_ct_r);",
    replace="        if (0) {\n"
            "          _ct_v = bpf_map_lookup_elem(&conntrack, &_ct_r);",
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
    description="`redirect to <zone>` emits XDP_PASS instead of the "
                "zone's forward — the packet never leaves the zone",
    target="emitter.py",
    # Re-anchored 2026-08-15: master's routing work moved the call into
    # a per-zone `fwl_redirect_<zone>` helper (it consults the FIB and
    # falls back to bridging), so the action expression is now the
    # helper call rather than the raw map redirect.
    find='return f"fwl_redirect_{zone}(ctx)"',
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
    find="f\"  bpf_tail_call(ctx, &{stages_map}, {stage.index + 1});\\n\"",
    replace="f\"  bpf_tail_call(ctx, &{stages_map}, {stage.index + 2});\\n\"",
    oracle="bpf",
    requires="pipeline_split",
  ),
  # --- aimed at where the corpus is believed thin -------------------
  # 11/11 is a ceiling artifact when the same person writes both the
  # mutations and the cases that catch them. These are chosen the other
  # way round: pick the places the coverage profile says are thinnest,
  # and plant a defect there whether or not anything can see it. A
  # survivor is the useful outcome — it names a real gap. Do NOT
  # silence one with expect_detected=False.
  Mutation(
    id="rate_limit_key_collapsed",
    description="every flow shares one rate_limit bucket — `per=` is "
                "ignored, so one noisy source throttles everyone",
    target="emitter.py",
    # The two rate_limit emitters share their opening lines verbatim,
    # so the emitted-C anchor is ambiguous. The bucket-key mapping they
    # both read from is unique, and mutating it collapses the key for
    # both paths at once — the same defect, planted one level up.
    find='  "src_ip": "src_ip",\n  "dst_ip": "dst_ip",',
    replace='  "src_ip": "0",\n  "dst_ip": "0",',
    oracle="bpf",
    requires="rate_limit",
  ),
  Mutation(
    id="nat_reply_mapping_not_installed",
    description="SNAT never installs the reply mapping — return "
                "traffic is not de-NATed and the connection is one-way",
    target="emitter.py",
    # Re-anchored 2026-08-15: master's NAT hardening moved the install
    # behind `fwl_nat_claim`, which allocates a port as well as writing
    # the mapping. Skipping the call plants ONLY the missing write —
    # `got` keeps the port the unmutated fast path would have claimed,
    # so the emitted packet is translated identically and the single
    # difference is that return traffic has nothing to de-NAT against.
    find="  if (fwl_nat_claim(&rk, &rv, has_ports, &got) != 0) "
         "return -1;",
    replace="  (void)rv; got = rk.dst_port;",
    oracle="bpf",
    requires="nat",
  ),
  Mutation(
    id="geoip_membership_inverted",
    description="geoip lookup returns true when the prefix is ABSENT "
                "— every country match is inverted",
    target="emitter.py",
    # The v4 and v6 helpers end identically, and since named tables
    # (`fwl_tbl_<id>_v4`) the v4 key initialiser is emitted twice as
    # well. Re-anchored 2026-11-29 through the geoip helper's own name.
    find="""int fwl_geoip_{call.call_index}_v4(__u32 ip) {{
  struct {trie}_key key = {{
    .prefixlen = 32,
    .ip = bpf_htonl(ip),
  }};
  return bpf_map_lookup_elem(&{trie}, &key) != 0;""",
    replace="""int fwl_geoip_{call.call_index}_v4(__u32 ip) {{
  struct {trie}_key key = {{
    .prefixlen = 32,
    .ip = bpf_htonl(ip),
  }};
  return bpf_map_lookup_elem(&{trie}, &key) == 0;""",
    oracle="bpf",
    requires="geoip",
  ),
  Mutation(
    id="log_event_flags_swapped",
    description="logged SYN/ACK flags are transposed — every log line "
                "misreports the direction of the handshake",
    target="emitter.py",
    find="ev->flags = (tcp_syn ? 0x01 : 0) | (tcp_ack ? 0x02 : 0);",
    replace="ev->flags = (tcp_ack ? 0x01 : 0) | (tcp_syn ? 0x02 : 0);",
    oracle="bpf",
    requires="log_events",
  ),
  Mutation(
    id="icmp_code_reads_type",
    description="pkt.icmp.code returns the ICMP type — the two fields "
                "are indistinguishable",
    target="emitter.py",
    find='icmp_reads.append("              icmp_code = icmp->code;")',
    replace='icmp_reads.append("              icmp_code = icmp->type;")',
    oracle="bpf",
    requires="icmp",
  ),
  # --- round three: aimed past the cases just added ------------------
  # Closing the SNAT-install gap put the catalogue back at 16/16, which
  # means it stopped measuring again. These are aimed at what the new
  # corpus still does not reach.
  Mutation(
    id="conntrack_entry_created_on_drop",
    description="a DROPPED packet still opens a conntrack entry — a "
                "rejected connection whitelists its own follow-ups",
    target="emitter.py",
    find="    create = ct_create if rule.action == ast.Action.ALLOW else \"\"",
    replace="    create = ct_create",
    oracle="bpf",
    requires="conntrack",
  ),
  Mutation(
    id="nat_ingress_mapping_not_installed",
    description="DNAT never installs its reply mapping — the backend's "
                "replies leave with the internal address exposed",
    target="emitter.py",
    # Re-anchored 2026-08-15, same move as the SNAT side. The ingress
    # helper never reallocates (may_realloc is 0), so the unmutated
    # claim's only possible success keeps `rk.dst_port` — dropping the
    # call leaves the forward translation and the new conntrack insert
    # untouched and removes exactly the reply mapping.
    find="  if (fwl_nat_claim(&rk, &rv, 0, &got) != 0) return -1;",
    replace="  (void)rv; got = rk.dst_port;",
    oracle="bpf",
    requires="nat",
  ),
  # Round 14's positive control for the near-miss corpus, and the
  # reason that corpus exists. `in lo..hi` is emitted as two
  # comparisons threaded through `&&`, and operand coverage found the
  # UPPER one had never decided false in any program: every corpus
  # case sent a value inside the range or one below it. A compiler
  # that emitted only the lower bound would therefore have passed the
  # entire corpus — 5000..6000 with the ceiling deleted still matches
  # every case that only ever sends 5500.
  #
  # One anchor covers ports, VLAN ids and ICMP types: `_emit_port_in`
  # is the only range emitter in the file.
  Mutation(
    id="range_upper_bound_dropped",
    description="`in lo..hi` emits only the lower bound — every value "
                "above the range matches too",
    target="emitter.py",
    find='return f"({c_field} >= {operand.lo} && '
         '{c_field} <= {operand.hi})"',
    replace='return f"({c_field} >= {operand.lo})"',
    oracle="bpf",
    requires="range_match",
  ),
  Mutation(
    id="vlan_priority_off_by_one_shift",
    description="pkt.vlan_priority shifts by 12 instead of 13 — the "
                "PCP field is read one bit low",
    target="emitter.py",
    find='"        vlan_priority = (bpf_ntohs(vh->tci) >> 13) & 0x7;"',
    replace='"        vlan_priority = (bpf_ntohs(vh->tci) >> 12) & 0x7;"',
    oracle="bpf",
    requires="vlan",
  ),
  # Predicted by `hone write-coverage`, not by intuition: the sweep
  # reported rate_limit_bucket as the only write with a reader that no
  # case spans (18 cases use rate_limit, 0 span write -> read). Every
  # rate_limit case pre-seeds `state.rate_limit` and reads the seed
  # back on a single packet, so the bucket UPDATE has never been
  # exercised.
  #
  # Since f 665582e the bucket is counted by one template per
  # precision -- RL_EXACT_TEMPLATE (a shared hash under bpf_spin_lock,
  # the default) and RL_PER_CPU_TEMPLATE (`precision=per_cpu`) -- and
  # every rate_limit emitter splices one of them in: the returning
  # gate, the side effect and the Tier-2 helper alike. So the write is
  # one site per PRECISION now, not one per emitter, and freezing a
  # template freezes every emitter that uses it. `st->count = cur + 1;`
  # appears once in each template; the line after it tells them apart.
  Mutation(
    id="rate_limit_exact_bucket_frozen",
    description="a precision=exact bucket is written back unchanged "
                "under its lock, so a flow never accumulates and the "
                "limit never trips",
    target="emitter.py",
    find=(
      "{i}  st->count = cur + 1;\n"
      "{i}  bpf_spin_unlock(&st->lock);"
    ),
    replace=(
      "{i}  st->count = cur;\n"
      "{i}  bpf_spin_unlock(&st->lock);"
    ),
    oracle="bpf",
    requires="rate_limit",
  ),
  Mutation(
    id="rate_limit_per_cpu_bucket_frozen",
    description="a precision=per_cpu bucket already present on this CPU "
                "is written back unchanged, so the count sticks at the "
                "insert's 1 and `rate_limit(N)` for N >= 2 never trips",
    target="emitter.py",
    find=(
      "{i}  st->count = cur + 1;\n"
      "{i}}} else {{"
    ),
    replace=(
      "{i}  st->count = cur;\n"
      "{i}}} else {{"
    ),
    oracle="bpf",
    requires="rate_limit_per_cpu",
  ),
  # Zones were the last v0.4 surface with no generator. This is the
  # control on the cases zone_dispatch mints: `pkt.zone ==` folds at
  # compile time (v0.4 6.4), so inverting the fold makes every zone
  # comparison answer backwards. If the new cases discriminate at all,
  # this is caught; if they were only exercising the verifier, it is
  # not.
  Mutation(
    id="zone_compare_fold_inverted",
    description="`pkt.zone == <name>` folds to its negation — every "
                "zone comparison answers backwards",
    target="emitter.py",
    find='    return "1" if zone_name == node.zones[0] else "0"',
    replace='    return "0" if zone_name == node.zones[0] else "1"',
    oracle="bpf",
    requires="zone_compare",
  ),
  # --- round four: a case per GATE, not a case per site --------------
  # 21/21 over both roots means the catalogue stopped measuring again,
  # and `hone write-coverage` reports every site COVERED or DEAD — so
  # writes are no longer the productive lens. The one that is: a write
  # reached through SEVERAL guards needs a case per guard, and COVERED
  # only ever claimed that SOME path reaches it. `conntrack_entry`
  # already proved this once — its per-rule gate was defective while
  # every case dropped through the default-action gate, and the sweep
  # said COVERED throughout.
  #
  # `_emit_ct_create`'s output is planted at FOUR guards:
  #   1. per-rule allow                    (conntrack_entry_created_on_drop)
  #   2. the default action                (below)
  #   3. a Tier-2 helper's `allow`         (below)
  #   4. a rate-limit gate's return        (still unmutated)
  # Two and three have never had a mutation. Neither is exotic: both
  # are the ordinary way a policy accepts a packet.
  Mutation(
    id="conntrack_default_allow_creates_nothing",
    description="`default allow` accepts the packet but opens no "
                "conntrack entry — a flow admitted by the default is "
                "never tracked, so its reply is NEW",
    target="emitter.py",
    find='create = ct_create if zp.default.action == ast.Action.ALLOW'
         ' else ""',
    replace='create = ""',
    oracle="bpf",
    requires="conntrack",
  ),
  Mutation(
    id="conntrack_tier2_allow_creates_nothing",
    description="an `allow` inside a Tier-2 def/chain body opens no "
                "conntrack entry — the same packet tracked or not "
                "depending on which tier expressed the rule",
    target="emitter.py",
    find='return f"{indent}{ctx.ct_create}return XDP_PASS;\\n"',
    replace='return f"{indent}return XDP_PASS;\\n"',
    oracle="bpf",
    requires="multidef",
  ),
  # rate_limit is emitted by TWO functions: `_emit_rate_limit_gate`
  # (the rule RETURNS when the rate is exceeded) and
  # `_emit_rate_limit_side_effect` (a count/log fires instead, and the
  # rule keeps going). The corpus reaches the two through different
  # policies, and the side effect was once observed by nothing: 260
  # cases used rate_limit and none caught its bucket frozen.
  #
  # The bucket write is shared now (the two `_bucket_frozen` mutations
  # above freeze it for both emitters at once, so a returning gate
  # alone catches them), which leaves the side-effect path observable
  # only through what is still its own: the comparison that decides
  # whether the gated effect fires. Planting the defect there keeps
  # the original question -- does anything watch the side effect? --
  # honest. Exact branch, as for `rate_limit_off_by_one`.
  Mutation(
    id="rate_limit_side_effect_fires_late",
    description="a rate-limited SIDE EFFECT (count/log) on the default "
                "precision=exact fires one packet late (>= becomes >), "
                "while the returning gate stays correct",
    target="emitter.py",
    find=_RL_EXACT_COUNT
    + "    if (cur >= {mod.threshold}) {{\n      {side_effect}",
    replace=_RL_EXACT_COUNT
    + "    if (cur > {mod.threshold}) {{\n      {side_effect}",
    oracle="bpf",
    requires="rate_limit",
  ),
  # geoip and the IPv6 field reads are each emitted twice — once per
  # address family, once per direction. The catalogue holds the v4
  # membership test and the SOURCE address; these are the other halves.
  Mutation(
    id="geoip_v6_membership_inverted",
    description="the IPv6 geoip lookup returns true when the prefix is "
                "ABSENT — every v6 country match is inverted while the "
                "v4 one stays correct",
    target="emitter.py",
    # Re-anchored 2026-11-29 through the helper's name: named tables
    # emit a v6 lookup with the same byte-by-byte tail.
    find="""int fwl_geoip_{call.call_index}_v6(
    __u64 hi, __u64 lo) {{
  struct {trie}_key key = {{ .prefixlen = 128 }};
  key.ip[0]  = (hi >> 56) & 0xff; key.ip[1]  = (hi >> 48) & 0xff;
  key.ip[2]  = (hi >> 40) & 0xff; key.ip[3]  = (hi >> 32) & 0xff;
  key.ip[4]  = (hi >> 24) & 0xff; key.ip[5]  = (hi >> 16) & 0xff;
  key.ip[6]  = (hi >>  8) & 0xff; key.ip[7]  = (hi      ) & 0xff;
  key.ip[8]  = (lo >> 56) & 0xff; key.ip[9]  = (lo >> 48) & 0xff;
  key.ip[10] = (lo >> 40) & 0xff; key.ip[11] = (lo >> 32) & 0xff;
  key.ip[12] = (lo >> 24) & 0xff; key.ip[13] = (lo >> 16) & 0xff;
  key.ip[14] = (lo >>  8) & 0xff; key.ip[15] = (lo      ) & 0xff;
  return bpf_map_lookup_elem(&{trie}, &key) != 0;""",
    replace="""int fwl_geoip_{call.call_index}_v6(
    __u64 hi, __u64 lo) {{
  struct {trie}_key key = {{ .prefixlen = 128 }};
  key.ip[0]  = (hi >> 56) & 0xff; key.ip[1]  = (hi >> 48) & 0xff;
  key.ip[2]  = (hi >> 40) & 0xff; key.ip[3]  = (hi >> 32) & 0xff;
  key.ip[4]  = (hi >> 24) & 0xff; key.ip[5]  = (hi >> 16) & 0xff;
  key.ip[6]  = (hi >>  8) & 0xff; key.ip[7]  = (hi      ) & 0xff;
  key.ip[8]  = (lo >> 56) & 0xff; key.ip[9]  = (lo >> 48) & 0xff;
  key.ip[10] = (lo >> 40) & 0xff; key.ip[11] = (lo >> 32) & 0xff;
  key.ip[12] = (lo >> 24) & 0xff; key.ip[13] = (lo >> 16) & 0xff;
  key.ip[14] = (lo >>  8) & 0xff; key.ip[15] = (lo      ) & 0xff;
  return bpf_map_lookup_elem(&{trie}, &key) == 0;""",
    oracle="bpf",
    requires="geoip",
  ),
  Mutation(
    id="ipv6_dst_low_word_aliased",
    description="dst_ip6 low half reads word 2 twice — two distinct "
                "IPv6 destinations compare equal (the src_ip6 sibling "
                "of ipv6_low_word_aliased)",
    target="emitter.py",
    find='"bpf_ntohl(ip6->daddr.s6_addr32[3]);"',
    replace='"bpf_ntohl(ip6->daddr.s6_addr32[2]);"',
    oracle="bpf",
    requires="ipv6",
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
