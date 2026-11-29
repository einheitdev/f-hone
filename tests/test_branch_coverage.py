"""Properties of the emitted-C branch instrumenter.

The instrument is a source-to-source pass over generated C. Two things
have to hold or the coverage map it produces is fiction:

  1. it deletes nothing — the emitted program is still in there, and
     every condition is byte-identical, which is what keeps the BPF
     verifier's pointer narrowing intact;
  2. it counts BOTH arms of every `if`, including the ones the
     compiler wrote without an `else`.

Everything below is one of those two, or a refusal to guess.
"""
from __future__ import annotations

import pytest

from harness.coverage import branches


def _sites(src: str):
  """Instrument `src` and return (instrumented, sites)."""
  inst = branches.instrument(src)
  return inst.source, inst.sites


PRELUDE = "#include <linux/bpf.h>\n"


def _is_subsequence(needle: str, haystack: str) -> bool:
  """True when every char of `needle` appears in order in `haystack`."""
  it = iter(haystack)
  return all(ch in it for ch in needle)


def test_deletes_nothing():
  src = PRELUDE + "int f(void) { if (a) { g(); } else { h(); } return 0; }\n"
  out, _ = _sites(src)
  assert _is_subsequence(src, out)


def test_condition_text_is_untouched():
  # The reason this matters is specific to BPF: the verifier narrows a
  # packet pointer only when the branch tests the comparison directly.
  src = PRELUDE + (
    "int f(void) { if ((void *)(eth + 1) <= data_end) { g(); } }\n")
  out, _ = _sites(src)
  assert "if ((void *)(eth + 1) <= data_end)" in out


def test_both_arms_counted_when_else_exists():
  src = PRELUDE + "int f(void) { if (a) { g(); } else { h(); } }\n"
  out, sites = _sites(src)
  assert len(sites) == 1
  assert sites[0].has_else
  assert "fwl_brcov[0]++" in out
  assert "fwl_brcov[1]++" in out


def test_else_is_synthesised_when_absent():
  src = PRELUDE + "int f(void) { if (a) { g(); } return 0; }\n"
  out, sites = _sites(src)
  assert not sites[0].has_else
  assert "else { fwl_brcov[1]++; }" in out


def test_braceless_body_gets_braces():
  src = PRELUDE + "int f(void) { if (a) g(); return 0; }\n"
  out, _ = _sites(src)
  assert "if (a) { fwl_brcov[0]++; g(); } else { fwl_brcov[1]++; }" in out


def test_else_if_chain_nests_correctly():
  src = (
    PRELUDE
    + "int f(void) { if (a) { g(); } else if (b) { h(); } return 0; }\n"
  )
  out, sites = _sites(src)
  assert len(sites) == 2
  # The outer else must close before the inner if's synthesised else,
  # or the synthesised `else` would re-bind to the outer `if`.
  assert out.index("fwl_brcov[1]++") < out.index("fwl_brcov[2]++")
  # The compiler's `else` plus one synthesised for the inner `if`.
  assert out.count("else") == 2
  assert out.rstrip().endswith(
    "else { fwl_brcov[1]++; if (b) { fwl_brcov[2]++; h(); } "
    "else { fwl_brcov[3]++; } } return 0; }"
  )


def test_nested_ifs_are_all_found():
  src = (
    PRELUDE
    + "int f(void) { if (a) { if (b) { g(); } } return 0; }\n"
  )
  _, sites = _sites(src)
  assert [s.condition for s in sites] == ["a", "b"]


def test_slots_are_two_per_site():
  src = PRELUDE + "int f(void) { if (a) { g(); } if (b) { h(); } }\n"
  inst = branches.instrument(src)
  assert inst.slots == 4


def test_if_inside_a_string_literal_is_not_a_branch():
  src = PRELUDE + 'const char *s = "if (a) { }";\nint f(void) { return 0; }\n'
  _, sites = _sites(src)
  assert sites == ()


def test_if_inside_a_comment_is_not_a_branch():
  src = PRELUDE + "// if (a) { }\nint f(void) { return 0; }\n"
  _, sites = _sites(src)
  assert sites == ()


def test_identifier_ending_in_if_is_not_a_branch():
  src = PRELUDE + "int f(void) { motif(); return 0; }\n"
  _, sites = _sites(src)
  assert sites == ()


@pytest.mark.parametrize("keyword", branches._UNSUPPORTED)
def test_unmodelled_construct_refuses_loudly(keyword):
  # A pass that silently skipped what it cannot parse would report the
  # un-instrumented part as "no branches", which reads as covered.
  src = PRELUDE + "int f(void) { if (a) %s (b) { g(); } }\n" % keyword
  with pytest.raises(branches.InstrumentError):
    branches.instrument(src)


def test_missing_include_refuses_rather_than_guessing():
  with pytest.raises(branches.InstrumentError):
    branches.instrument("int f(void) { if (a) { g(); } }\n")


def test_declaration_follows_the_includes():
  # `__u64` does not exist until the emitted includes have been read.
  src = PRELUDE + "int f(void) { if (a) { g(); } }\n"
  out, _ = _sites(src)
  assert out.index("#include") < out.index("__u64 fwl_brcov")


def test_normalize_merges_literals_and_emitter_indices():
  assert (
    branches.normalize("dst_port == 80")
    == branches.normalize("dst_port == 443")
  )
  assert (
    branches.normalize("st && now - st->ts < 1000000000ULL")
    != branches.normalize("dst_port == 80")
  )
  assert "fwl_rl_map_i" in branches.normalize(
    "bpf_map_lookup_elem(&fwl_rl_map_7, &k)"
  )


def test_key_ignores_line_and_index():
  a = branches.BranchSite(0, "dst_port == 80", 12, False)
  b = branches.BranchSite(9, "dst_port == 8080", 99, True)
  assert a.key == b.key


# --- the tally -------------------------------------------------------

def _outcome(sites, counters, status="measured"):
  return branches.CaseOutcome(
    path=__import__("pathlib").Path("x.pkt"), status=status,
    sites=sites, counters=counters,
  )


def test_tally_reports_the_arm_nobody_took():
  site = branches.BranchSite(0, "ct_state == 3", 5, False)
  tally = branches.BranchTally()
  tally.add(_outcome((site,), (0, 4)))
  rows = tally.uncovered()
  assert [(r[0], r[1]) for r in rows] == [("ct_state == K", "true")]


def test_tally_merges_the_same_construct_across_programs():
  a = branches.BranchSite(0, "dst_port == 80", 5, False)
  b = branches.BranchSite(0, "dst_port == 443", 5, False)
  tally = branches.BranchTally()
  tally.add(_outcome((a,), (1, 0)))
  tally.add(_outcome((b,), (0, 1)))
  # One took it true, the other false: as a construct it is covered.
  assert tally.uncovered() == []
  assert tally.programs["dst_port == K"] == 2


def test_tally_counts_unmeasured_cases_separately():
  tally = branches.BranchTally()
  tally.add(_outcome((), (), status="load_failed"))
  tally.add(_outcome((), (), status="measured"))
  counts = tally.counts()
  assert counts["load_failed"] == 1
  assert tally.measured == 1
  # Every status is present in the report even at zero, so a reader
  # cannot mistake "not printed" for "did not happen".
  assert set(branches.STATUSES) <= set(counts)


def test_site_outcome_totals_track_raw_coverage():
  site = branches.BranchSite(0, "a", 1, False)
  tally = branches.BranchTally()
  tally.add(_outcome((site,), (3, 0)))
  assert tally.site_outcomes == 2
  assert tally.site_outcomes_hit == 1


# --- against the real compiler ---------------------------------------
# The pass above is exercised on hand-written C so its edge cases are
# readable. This section runs it over what `emitter.py` actually
# produces for every v0.4 surface: the instrumenter's job is to be
# correct on THAT, and the emitter moves.

fwl_analyzer = pytest.importorskip("fwl.analyzer")
fwl_parser = pytest.importorskip("fwl.parser")
fwl_emitter = pytest.importorskip("fwl.emitter")

V04_SURFACES = {
  "plain": "@xdp(eth0)\nallow if pkt.proto == tcp\ndefault drop\n",
  "conntrack": (
    "@xdp(eth0)\n"
    "drop if conntrack(pkt).state == invalid\n"
    "allow if conntrack(pkt).state == established\n"
    "default allow\n"
  ),
  "rate_limit": (
    "@xdp(eth0)\n"
    "count hits if pkt.proto == udp\n"
    "     limited by rate_limit(5, per=src_ip)\n"
    "drop if pkt.proto == tcp and pkt.dst_port == 22\n"
    "     limited by rate_limit(3, per=src_ip)\n"
    "default allow\n"
  ),
  "nat": (
    "@xdp(eth0)\n"
    "masquerade if pkt.proto == tcp\n"
    "default drop\n"
  ),
  "ipv6": (
    "@xdp(eth0)\n"
    "allow if pkt.dst_ip6 == 2001:db8::1\n"
    "default drop\n"
  ),
  "vlan": (
    "@xdp(eth0)\nallow if pkt.vlan_id == 42\ndefault drop\n"
  ),
  "log_count": (
    "@xdp(eth0)\n"
    "count web if pkt.proto == tcp and pkt.dst_port == 80\n"
    "log if pkt.proto == tcp and pkt.dst_port == 22\n"
    "default allow\n"
  ),
  "icmp": (
    "@xdp(eth0)\n"
    "allow if pkt.proto == icmp and pkt.icmp.type == 8\n"
    "default drop\n"
  ),
  "multidef": (
    "def gate(pkt):\n"
    "  if pkt.proto == tcp and pkt.dst_port == 22:\n"
    "    drop\n"
    "  if pkt.src_ip == 10.0.0.9:\n"
    "    allow\n"
    "\n"
    "@xdp(eth0)\n"
    "def m(pkt):\n"
    "  gate(pkt)\n"
    "  drop\n"
  ),
}


@pytest.mark.parametrize("name", sorted(V04_SURFACES))
def test_real_emitter_output_instruments(name):
  program = fwl_analyzer.analyze(fwl_parser.parse(V04_SURFACES[name]))
  c_source = fwl_emitter.emit(program)
  inst = branches.instrument(c_source)
  assert inst.sites, f"{name}: emitted C has no branch at all"
  assert _is_subsequence(c_source, inst.source)
  # One site per `if` the emitter wrote, and no site invented.
  assert len(inst.sites) == _count_if_keywords(c_source)
  for site in inst.sites:
    assert site.condition in _collapsed(c_source)


def _collapsed(text: str) -> str:
  import re as _re
  return _re.sub(r"\s+", " ", text)


def _count_if_keywords(src: str) -> int:
  """Count `if` keywords in code, skipping literals and comments."""
  n, i, total = len(src), 0, 0
  while i < n:
    ch = src[i]
    if ch in "\"'":
      i = branches._skip_literal(src, i)
      continue
    if src.startswith("//", i) or src.startswith("/*", i):
      i = branches._skip_trivia(src, i)
      continue
    if ch == "#" and branches._at_line_start(src, i):
      i = branches._skip_trivia(src, i)
      continue
    if branches._is_keyword_at(src, i, "if"):
      total += 1
      i += 2
      continue
    i += 1
  return total
