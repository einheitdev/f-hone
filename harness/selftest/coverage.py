"""What a corpus is *able* to observe, independent of what it asserts.

A planted defect can survive a corpus for two very different reasons:

  1. the corpus exercises the defective code and fails to notice — a
     real blind spot in the assertions;
  2. the corpus never exercises that code at all — a blind spot in the
     *coverage*, where "undetected" says nothing about the assertions.

Reported identically, those two are indistinguishable, and the second
one masquerades as the first. That is exactly what happened to the two
checksum mutations: `fwl/tests/corpus` contains 323 cases and not one
NAT rewrite, so `ip_csum_unfolded` could not have been seen by any
assertion, however good. The number said "blind spot"; the truth was
"never ran".

This module scans the .pkt files a selftest is about to run and counts,
per observable feature, how many cases could possibly see a defect in
it. `run_selftest` pairs that against each mutation's `requires` field
so a zero-coverage mutation is reported as `no_coverage` — with the
missing feature named — instead of `undetected`.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable, Sequence

import yaml

# One probe per observable feature: given the parsed .pkt document and
# its raw text, does this case exercise the feature? Probes are
# deliberately generous — a false positive costs a wasted mutation run,
# a false negative hides a coverage hole.
Probe = Callable[[dict, str], bool]


def _expected(doc: dict) -> dict:
  """The case's `expected` mapping, or {} when absent/malformed."""
  exp = doc.get("expected")
  return exp if isinstance(exp, dict) else {}


def _source(doc: dict) -> str:
  """The case's FWL source text, lowercased, or "" when absent."""
  src = doc.get("source_fw")
  return src.lower() if isinstance(src, str) else ""


def _builders(doc: dict) -> str:
  """Every packet-builder expression in the case, lowercased.

  Covers the single `test_packet` form and the multi-step `sequence`
  form, so a feature exercised only by a later step still counts.
  """
  parts: list[str] = []
  tp = doc.get("test_packet")
  if isinstance(tp, dict) and isinstance(tp.get("builder"), str):
    parts.append(tp["builder"])
  seq = doc.get("sequence")
  if isinstance(seq, list):
    for step in seq:
      if isinstance(step, dict) and isinstance(step.get("builder"), str):
        parts.append(step["builder"])
  return " ".join(parts).lower()


def _expected_everywhere(doc: dict) -> list[dict]:
  """`expected` mappings from the top level and every sequence step."""
  out = [_expected(doc)]
  seq = doc.get("sequence")
  if isinstance(seq, list):
    for step in seq:
      if isinstance(step, dict) and isinstance(step.get("expected"), dict):
        out.append(step["expected"])
  return out


def _has_expected_key(doc: dict, key: str) -> bool:
  """True when any expected block in the case asserts `key`."""
  return any(exp.get(key) for exp in _expected_everywhere(doc))


# Feature name -> (what it means, probe). The names are referenced by
# `Mutation.requires`; adding a mutation that needs a new feature means
# adding its probe here, which keeps the coverage story honest by
# construction.
FEATURES: dict[str, tuple[str, Probe]] = {
  "output_packet": (
    "asserts post-rewrite header fields (engages the checksum check)",
    lambda doc, raw: _has_expected_key(doc, "output_packet"),
  ),
  "nat": (
    "compiles a NAT rewrite (snat / dnat / masquerade)",
    lambda doc, raw: any(
      kw in _source(doc) for kw in ("snat ", "dnat ", "masquerade")
    ),
  ),
  "nat_state": (
    "pre-seeds NAT state (masq_ip or reply mappings)",
    lambda doc, raw: isinstance(doc.get("state"), dict)
    and bool(doc["state"].get("nat")),
  ),
  "rate_limit": (
    "exercises a rate_limit gate",
    lambda doc, raw: "rate_limit" in _source(doc),
  ),
  # `precision=exact` is the default, so `rate_limit` above stands for
  # the exact bucket; the per-CPU one is a separate template and map
  # type that only an explicit opt-out compiles.
  "rate_limit_per_cpu": (
    "exercises a `precision=per_cpu` rate_limit bucket",
    lambda doc, raw: "precision=per_cpu" in _source(doc).replace(" ", ""),
  ),
  "conntrack": (
    "queries conntrack state",
    lambda doc, raw: "conntrack(" in _source(doc),
  ),
  "vlan": (
    "carries an 802.1Q tag or matches pkt.vlan",
    lambda doc, raw: "vlan" in _source(doc) or "vlan" in _builders(doc),
  ),
  "zone_compare": (
    "compares pkt.zone against a zone name",
    lambda doc, raw: "pkt.zone" in _source(doc),
  ),
  "zone_redirect": (
    "compiles a `redirect to <zone>`",
    lambda doc, raw: "redirect to" in _source(doc),
  ),
  "ipv6": (
    "sends an IPv6 packet or matches an IPv6 field",
    lambda doc, raw: (
      "ip6" in _source(doc)
      or any(b in _builders(doc) for b in ("tcp6(", "udp6(", "icmp6("))
    ),
  ),
  "pipeline_split": (
    "declares a `chain`, so the splitter can produce stages",
    lambda doc, raw: "chain " in _source(doc),
  ),
  "counter_changes": (
    "asserts counter deltas",
    lambda doc, raw: _has_expected_key(doc, "counter_changes"),
  ),
  "log_events": (
    "asserts emitted log events",
    lambda doc, raw: _has_expected_key(doc, "log_events"),
  ),
  "geoip": (
    "calls geoip() and seeds a country prefix table",
    lambda doc, raw: "geoip" in _source(doc),
  ),
  "icmp": (
    "sends ICMP or matches pkt.icmp fields",
    lambda doc, raw: (
      "icmp" in _source(doc)
      or any(b in _builders(doc) for b in ("icmp(", "icmp6("))
    ),
  ),
  "multidef": (
    "declares a Tier-2 `def`/`chain` body, so actions are emitted "
    "through _emit_tier2_stmt rather than through _emit_rule",
    lambda doc, raw: any(
      kw in _source(doc) for kw in ("def ", "chain ")
    ),
  ),
  "range_match": (
    "matches a field against an `in lo..hi` range, whose upper bound "
    "only a packet ABOVE the range can decide",
    lambda doc, raw: ".." in _source(doc),
  ),
  "multi_packet": (
    "runs more than one packet through one loaded program",
    lambda doc, raw: isinstance(doc.get("sequence"), list)
    and len(doc["sequence"]) > 1,
  ),
}


@dataclass
class CorpusCoverage:
  """How many corpus cases can observe each feature."""

  cases: int = 0
  unparsed: list[str] = field(default_factory=list)
  counts: dict[str, int] = field(default_factory=dict)
  # One frozenset of feature names per parsed case. Kept so callers can
  # ask conjunction questions — "how many cases exercise conntrack AND
  # span more than one packet?" — which is the shape every
  # write-observability question takes: a write is only visible to a
  # case that both performs it and has somewhere to see it.
  case_features: list[frozenset] = field(default_factory=list)

  def count(self, feature: str) -> int:
    """Cases exercising `feature` (0 for an unknown feature name)."""
    return self.counts.get(feature, 0)

  def count_all(self, features) -> int:
    """Cases exercising EVERY named feature at once."""
    wanted = frozenset(features)
    if not wanted:
      return self.cases
    return sum(1 for got in self.case_features if wanted <= got)

  def missing(self) -> list[str]:
    """Features no case in the corpus exercises."""
    return sorted(f for f in FEATURES if not self.counts.get(f))


def scan(roots: Sequence[Path] | Path) -> CorpusCoverage:
  """Count feature coverage over every .pkt under `roots`.

  A .pkt that does not parse is recorded in `unparsed` rather than
  ignored: a corpus this scanner cannot read is a corpus whose
  coverage claims are unverified, and the caller is told so.
  """
  if isinstance(roots, Path):
    roots = [roots]
  cov = CorpusCoverage(counts={name: 0 for name in FEATURES})
  for path in _pkt_files(roots):
    raw = path.read_text(encoding="utf-8", errors="replace")
    try:
      doc = yaml.safe_load(raw)
    except yaml.YAMLError:
      cov.unparsed.append(str(path))
      continue
    if not isinstance(doc, dict):
      cov.unparsed.append(str(path))
      continue
    cov.cases += 1
    present = set()
    for name, (_, probe) in FEATURES.items():
      try:
        hit = bool(probe(doc, raw))
      except Exception:  # noqa: BLE001 - a bad probe must not hide a case
        hit = False
      if hit:
        cov.counts[name] += 1
        present.add(name)
    cov.case_features.append(frozenset(present))
  return cov


def _pkt_files(roots: Iterable[Path]) -> list[Path]:
  """Every .pkt under the given roots, de-duplicated and sorted."""
  seen: dict[Path, None] = {}
  for root in roots:
    if root.is_file():
      seen[root.resolve()] = None
      continue
    for path in sorted(root.rglob("*.pkt")):
      seen[path.resolve()] = None
  return list(seen)
