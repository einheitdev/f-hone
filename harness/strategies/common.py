"""Shared types + helpers for discovery strategies.

Every strategy produces (program, packet, expected) triples. The
runner executes them through the oracles and classifies the outcome.
The strategy itself stays oblivious to the runner — it just yields
candidates.
"""
from __future__ import annotations
import enum
from dataclasses import dataclass, field


class Verdict(str, enum.Enum):
  """Classification of one (program, packet) probe."""
  AGREE = "agree"
  ORACLE_DIVERGENCE = "oracle_divergence"
  # The software oracles agreed with each other but the hardware
  # datapath did something else. This is the class the f-rig bench
  # found twice in v0.4 (fragment payloads parsed as L4 headers;
  # IPv6 bypassing the default action) — invisible to both
  # software oracles because they share one model of a packet.
  WIRE_DIVERGENCE = "wire_divergence"
  # Exactly one oracle ran, so nothing was differentially tested.
  # Distinct from AGREE: two oracles concurring is evidence, one
  # oracle running alone is not. The BPF oracle skips silently
  # off-root (unprivileged_bpf_disabled), which made whole runs
  # report 100% agreement while executing a single oracle.
  ORACLE_UNAVAILABLE = "oracle_unavailable"
  COMPILE_FAILED = "compile_failed"
  RUNNER_ERROR = "runner_error"


@dataclass
class Candidate:
  """One (program, packet, expected) triple a strategy proposes."""
  name: str                    # slug for filenames + finding ids
  fw_source: str               # full .fw program text
  pkt_yaml: str                # full .pkt YAML body
  expected_action: str | None  # "allow" | "drop" | None (compile-failure)
  rationale: str = ""          # one-line description of what this tests
  tags: list[str] = field(default_factory=list)


@dataclass
class Probe:
  """Result of running one Candidate through the oracles."""
  candidate: Candidate
  verdict: Verdict
  interpreter_action: str | None
  bpf_action: str | None
  detail: str = ""
  # What real hardware did, when a wire oracle was consulted.
  # None means "not checked" or "could not be observed" — never
  # assume a drop from the absence of an arrival.
  wire_action: str | None = None


def slug(text: str, limit: int = 80) -> str:
  """Filesystem-safe slug (lowercase, snake_case, length-capped)."""
  import re
  s = re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_")
  return s[:limit]


# Stub for type hints — the actual Strategy protocol is just any
# callable that returns an Iterable[Candidate] given a target.
StrategyFn = "callable[[Path], Iterable[Candidate]]"
