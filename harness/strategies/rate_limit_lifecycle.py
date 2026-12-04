"""rate_limit_lifecycle — fuzz the bucket UPDATE, not the seeded read.

`hone write-coverage` reported `rate_limit_bucket` as the one write
with a reader that no corpus case spans: 18 cases exercise rate_limit
and none of them observes the bucket being written. Every one
pre-seeds `state.rate_limit` and reads it back on a single packet, so
the count/timestamp update has never been exercised at all.

Settling that took an oracle fix first. The interpreter modelled the
gate as a pure lookup and never incremented, so it was structurally
incapable of noticing a defect across packets — proven as root on
deb-02 with a two-packet `rate_limit(1)` sequence, where the emitted
program dropped the second packet and the interpreter passed it.
Minting these cases before that fix would have produced 'divergences'
that were the harness's fault, which is the fake-green failure this
whole harness exists to prevent.

Each case is a sequence of identical packets with NO seeded state. The
bucket can only climb if the program writes it. Semantics mirrored
from the emitter: the gate compares the count BEFORE this packet, so
with `rate_limit(T)` the first T packets pass and the (T+1)th is the
first to fire.

Three families:

  climb        N identical packets across the threshold
  per_key      two sources sharing one rule get independent buckets
  per_dst      the same, keyed on the destination instead
"""
from __future__ import annotations
from typing import Iterable, Iterator

from .common import Candidate, slug

_SOURCES = ["1.2.3.4", "10.0.0.7", "192.168.5.9", "172.16.3.1",
            "203.0.113.8", "8.8.4.4"]
_DESTS = ["9.9.9.9", "93.184.216.34", "1.1.1.1", "140.82.112.3",
          "151.101.0.1", "208.67.222.222"]
_THRESHOLDS = [1, 2, 3, 5]
_PORTS = [80, 443, 22, 8080, 53, 12345]


def _sequence(name, fw, steps, tags) -> Candidate:
  body = [
    f'name: "{name}"\n',
    "source_fw: |\n",
    *(f"  {ln}\n" for ln in fw.splitlines()),
    "sequence:\n",
  ]
  for label, builder, action in steps:
    body.append(f'  - name: "{label}"\n')
    body.append(f"    builder: {builder}\n")
    body.append(f"    expected: {{ bpf_action: {action} }}\n")
  return Candidate(
    name=slug(name), fw_source=fw, pkt_yaml="".join(body),
    expected_action=None, rationale=name, tags=tags,
  )


def _gate_fw(per: str, threshold: int) -> str:
  """A rule that drops once the rate has been exceeded."""
  return (
    f"@xdp(eth0)\ndrop if pkt.proto == tcp\n"
    f"     limited by rate_limit({threshold}, per={per})\n"
    f"default allow\n"
  )


def _climb() -> Iterator[Candidate]:
  """N identical packets walking a bucket across its threshold.

  The gate compares the count before the current packet, so exactly
  the first `threshold` packets pass. A program that never writes the
  bucket passes all of them; one that writes it twice per packet drops
  early. Both are visible here and invisible to a seeded single-packet
  case.
  """
  for i, src in enumerate(_SOURCES):
    for threshold in _THRESHOLDS:
      dst = _DESTS[i % len(_DESTS)]
      port = _PORTS[(i + threshold) % len(_PORTS)]
      builder = (f'tcp(src_ip="{src}", dst_ip="{dst}", '
                 f'dst_port={port}, syn=true)')
      steps = [
        (f"packet {n + 1} — bucket at {n}, under the limit",
         builder, "allow")
        for n in range(threshold)
      ]
      steps.append((
        f"packet {threshold + 1} — bucket at {threshold}, limit "
        "reached", builder, "drop",
      ))
      yield _sequence(
        f"rl climb {src} per src_ip threshold {threshold} port {port}",
        _gate_fw("src_ip", threshold), steps,
        ["rate-limit", "lifecycle", "write"],
      )


def _per_key_independence() -> Iterator[Candidate]:
  """Two sources under one rule must not share a bucket.

  A defect that collapses the bucket key routes every flow into one
  counter, so one source's traffic throttles another's. That is
  invisible to any case with a single source — which is all of them.
  """
  for i, src in enumerate(_SOURCES):
    other = _SOURCES[(i + 1) % len(_SOURCES)]
    if other == src:
      continue
    dst = _DESTS[i % len(_DESTS)]
    port = _PORTS[i % len(_PORTS)]
    mine = (f'tcp(src_ip="{src}", dst_ip="{dst}", '
            f'dst_port={port}, syn=true)')
    theirs = (f'tcp(src_ip="{other}", dst_ip="{dst}", '
              f'dst_port={port}, syn=true)')
    yield _sequence(
      f"rl per key independence {src} vs {other} port {port}",
      _gate_fw("src_ip", 1),
      [
        ("first source, first packet — allowed", mine, "allow"),
        ("first source again — its own bucket is full", mine, "drop"),
        ("second source — a different bucket, still empty",
         theirs, "allow"),
      ],
      ["rate-limit", "lifecycle", "write", "per-key"],
    )


def _per_dst() -> Iterator[Candidate]:
  """The same climb keyed on the destination rather than the source."""
  for i, dst in enumerate(_DESTS):
    src = _SOURCES[(i + 2) % len(_SOURCES)]
    port = _PORTS[(i + 3) % len(_PORTS)]
    builder = (f'tcp(src_ip="{src}", dst_ip="{dst}", '
               f'dst_port={port}, syn=true)')
    yield _sequence(
      f"rl climb per dst_ip {dst} from {src} port {port}",
      _gate_fw("dst_ip", 2),
      [
        ("packet 1 — bucket at 0", builder, "allow"),
        ("packet 2 — bucket at 1", builder, "allow"),
        ("packet 3 — bucket at 2, limit reached", builder, "drop"),
      ],
      ["rate-limit", "lifecycle", "write", "per-dst"],
    )


def _side_effect_steps(name, fw, builder, counter, steps, tags):
  """A sequence whose steps assert `counter_changes`, not just actions.

  Separate from `_sequence` because the side-effect emitter's bucket is
  invisible to a verdict: the rule keeps going either way, and only the
  counter moves. That assertion was accepted by the .pkt schema and
  read by NEITHER sequence oracle until this round, so a case of this
  shape used to verify the action and silently nothing else.
  """
  body = [
    f'name: "{name}"\n',
    "source_fw: |\n",
    *(f"  {ln}\n" for ln in fw.splitlines()),
    "sequence:\n",
  ]
  for label, action, delta in steps:
    body.append(f'  - name: "{label}"\n')
    body.append(f"    builder: {builder}\n")
    body.append(f"    expected:\n      bpf_action: {action}\n")
    body.append("      counter_changes:\n")
    body.append(f"        {counter}: {delta}\n")
  return Candidate(
    name=slug(name), fw_source=fw, pkt_yaml="".join(body),
    expected_action=None, rationale=name, tags=tags,
  )


def _side_effect_climb() -> Iterator[Candidate]:
  """A `count` GATED by a rate limit: the bucket climbs or it does not.

  `_emit_rate_limit_side_effect` and `_emit_rate_limit_gate` are
  different emitters, and the corpus reaches them through different
  policies: a rate-limited `drop` returns, a rate-limited `count`
  keeps going. 260 corpus cases once used rate_limit and none observed
  the side-effect emitter's bucket. Both now count through one
  template per precision, so a frozen bucket is caught through the
  gate too; what stays the side effect's own is the comparison that
  fires it (`hone selftest` mutation
  `rate_limit_side_effect_fires_late`), and only a counter can see it.

  With `rate_limit(T)` the effect fires from the (T+1)-th matching
  packet on, because the gate compares the count BEFORE this packet.
  A frozen bucket leaves every count at zero forever — same verdict on
  every packet, so the counter is the only thing that can say so.
  """
  counter = "rl_hits"
  for i, src in enumerate(_SOURCES):
    for threshold in _THRESHOLDS:
      dst = _DESTS[i % len(_DESTS)]
      port = _PORTS[(i + threshold + 1) % len(_PORTS)]
      fw = (
        f"@xdp(eth0)\ncount {counter} if pkt.proto == tcp "
        f"limited by rate_limit({threshold}, per=src_ip)\n"
        "default allow\n"
      )
      builder = (f'tcp(src_ip="{src}", dst_ip="{dst}", '
                 f"dst_port={port}, syn=true)")
      steps = [
        (f"packet {n + 1} — bucket at {n}, under the limit, no count",
         "allow", 0)
        for n in range(threshold)
      ]
      steps.append((
        f"packet {threshold + 1} — bucket at {threshold}, the gated "
        "count fires", "allow", 1,
      ))
      steps.append((
        f"packet {threshold + 2} — still over, it fires again",
        "allow", 1,
      ))
      yield _side_effect_steps(
        f"rl side effect count {src} threshold {threshold} port {port}",
        fw, builder, counter, steps,
        ["rate-limit", "lifecycle", "write", "side-effect"],
      )


FAMILIES = (_climb, _per_key_independence, _per_dst, _side_effect_climb)


def generate(target=None) -> Iterable[Candidate]:
  """Yield candidates round-robin across every family."""
  streams = [family() for family in FAMILIES]
  while streams:
    for stream in list(streams):
      try:
        yield next(stream)
      except StopIteration:
        streams.remove(stream)
