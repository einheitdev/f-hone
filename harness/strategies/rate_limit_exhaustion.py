"""rate_limit_exhaustion — fill the bucket map, then send one more.

`hone branch-coverage` found that `upd_rc == -7` (-E2BIG) and the
`if (ovf)` inside it have **never executed** in any of the 249 corpus
programs that contain them. `__rate_limit_overflow` has therefore never
been incremented by anything.

That matters twice over. First it is the only counter the product
exposes for "rate limiting has stopped working" — an operator watching
it is watching a number that no test has ever moved. Second, the two
instruments in this harness disagree about it: `hone write-coverage`
reports that site COVERED (observes=1) while branch coverage says the
code never ran. Branch coverage is right, and this module is the proof:
before it, nothing reached the site at all.

Why a seeded map and not 4097 packets
-------------------------------------
The emitter declares each bucket map as `BPF_MAP_TYPE_PERCPU_HASH` with
`max_entries = 4096`, preallocated. Exhaustion needs 4096 *distinct
keys resident*, not 4096 packets. `state.rate_limit` already seeds that
map key by key, so one seeded case plus one packet with a fresh key
reaches the branch — where a 4097-step `sequence:` would take minutes
per case and hide the property in the runtime.

Keys are `per=src_port`, so a bucket key is a plain integer in both
oracles and the .pkt stays readable; the src_ip variants would need
4096 dotted quads spelled out.

What is asserted
----------------
`counter_changes: {__rate_limit_overflow: 1}`. The action is
deliberately NOT the discriminator: on overflow the emitted program
reads `cur = 0` (the lookup missed) and the gate does not fire, so the
verdict is identical to an under-limit packet. The counter is the only
observable, which is precisely why this path could rot unnoticed.

Three things had to be fixed before a case here could pass, and each
of them was an oracle defect, not a compiler one:

  * `pkt._declared_counter_names` rejected `__rate_limit_overflow`
    because no `count` rule spells it — the reserved slot was
    unassertable from a .pkt at all;
  * the interpreter modelled the bucket map as an unbounded dict, so
    it could not represent a full one;
  * neither sequence oracle read `expected.counter_changes`, so the
    assertion was a silent no-op on any multi-packet case.

Minting these before those fixes would have produced "divergences"
that were the harness's fault. That is the third time in this campaign
a survivor turned out to be oracle-side.
"""
from __future__ import annotations
from typing import Iterable, Iterator

from .common import Candidate, slug

# emitter._emit_rl_maps: `__uint(max_entries, 4096)`.
RL_MAP_MAX_ENTRIES = 4096
# Bucket keys to seed. Ports 1..4096 fill the map exactly; the probe
# packet then arrives on a port outside that range.
_SEED_PORTS = range(1, RL_MAP_MAX_ENTRIES + 1)
_PROBE_PORTS = [9000, 9001, 40000, 65535, 12345]
_THRESHOLDS = [1, 2, 5]
_SRC = ["10.0.0.7", "192.168.1.50", "172.16.3.1"]
_DST = ["93.184.216.34", "8.8.8.8", "1.1.1.1"]


def _seed_block(rule_idx: int, count: int, per_line: int = 16) -> str:
  """`state.rate_limit` seeding `count` distinct bucket keys.

  Flow-style mapping wrapped at `per_line` entries so the file is
  reviewable in a diff rather than one 40 KB line.
  """
  items = [f"{port}: 0" for port in list(_SEED_PORTS)[:count]]
  rows = [
    ", ".join(items[i:i + per_line])
    for i in range(0, len(items), per_line)
  ]
  body = ",\n      ".join(rows)
  return (
    "state:\n  rate_limit:\n"
    f"    {rule_idx}: {{\n      {body}\n    }}\n"
  )


def _full_map_no_overflow() -> Iterator[Candidate]:
  """A key ALREADY in the full map still updates: no overflow.

  The control arm. Without it, a case that reported overflow=1 could
  be satisfied by a program that ticked the counter on every packet,
  and "the branch executed" would say nothing about when.
  """
  for i, threshold in enumerate(_THRESHOLDS):
    src, dst = _SRC[i % len(_SRC)], _DST[i % len(_DST)]
    # Port 1 is seeded, so the update is an overwrite, not an insert.
    yield _case(
      f"rl map full but key resident threshold {threshold} no overflow",
      threshold, src, dst, sport=1, overflow=0,
      seed_count=RL_MAP_MAX_ENTRIES,
      note=(
        "The map holds 4096 keys and this packet's key is one of them, "
        "so bpf_map_update_elem OVERWRITES rather than inserting and "
        "returns 0. __rate_limit_overflow must not move.\n"
        "This is the control for the overflow cases: same map, same "
        "fullness, different key."
      ),
      tags=["rate-limit", "overflow", "control"],
    )


def _full_map_overflow() -> Iterator[Candidate]:
  """A NEW key against a full map: -E2BIG, and the counter ticks."""
  for i, sport in enumerate(_PROBE_PORTS):
    threshold = _THRESHOLDS[i % len(_THRESHOLDS)]
    src, dst = _SRC[i % len(_SRC)], _DST[i % len(_DST)]
    yield _case(
      f"rl bucket key space exhausted sport {sport} threshold "
      f"{threshold}",
      threshold, src, dst, sport=sport, overflow=1,
      seed_count=RL_MAP_MAX_ENTRIES,
      note=(
        f"4096 keys resident, this packet's key ({sport}) is not one "
        "of them. bpf_map_update_elem returns -E2BIG, the emitted "
        "program ticks __rate_limit_overflow, and `cur` stays 0 — so "
        "the gate does NOT fire and the verdict is indistinguishable "
        "from an under-limit packet.\n"
        "The counter is the whole observable. That is the point: rate "
        "limiting silently stops working for every key past capacity, "
        "and this counter is the only thing that says so."
      ),
      tags=["rate-limit", "overflow"],
    )


def _nearly_full_map() -> Iterator[Candidate]:
  """One slot free: the insert succeeds and nothing overflows.

  The boundary. 4095 seeded keys accept a new one; 4096 do not. A case
  at 4096 alone cannot tell "the map is full" from "the map is large".
  """
  for i, sport in enumerate(_PROBE_PORTS[:3]):
    threshold = _THRESHOLDS[i % len(_THRESHOLDS)]
    src, dst = _SRC[i % len(_SRC)], _DST[i % len(_DST)]
    yield _case(
      f"rl map one slot short of full sport {sport}",
      threshold, src, dst, sport=sport, overflow=0,
      seed_count=RL_MAP_MAX_ENTRIES - 1,
      note=(
        "4095 keys resident: the insert fits, upd_rc is 0, and "
        "__rate_limit_overflow stays put. Paired with the 4096 case "
        "this pins the boundary rather than the direction."
      ),
      tags=["rate-limit", "overflow", "boundary"],
    )


def _case(
  name, threshold, src, dst, sport, overflow, seed_count, note, tags
) -> Candidate:
  """Render one single-packet .pkt with a pre-filled bucket map."""
  fw = (
    "@xdp(eth0)\ndrop if pkt.proto == tcp\n"
    f"     limited by rate_limit({threshold}, per=src_port)\n"
    "default allow\n"
  )
  builder = (
    f'tcp(src_ip="{src}", dst_ip="{dst}", src_port={sport}, '
    "dst_port=80, syn=true)"
  )
  body = (
    f'name: "{name}"\n'
    "source_fw: |\n"
    + "".join(f"  {ln}\n" for ln in fw.splitlines())
    + "".join(f"# {ln}\n" for ln in note.splitlines())
    + _seed_block(0, seed_count)
    + f"test_packet:\n  builder: {builder}\n"
    "expected:\n  compiles: true\n  bpf_action: allow\n"
    "  counter_changes:\n"
    f"    __rate_limit_overflow: {overflow}\n"
  )
  return Candidate(
    name=slug(name), fw_source=fw, pkt_yaml=body,
    expected_action="allow", rationale=name, tags=tags,
  )


FAMILIES = (_full_map_overflow, _full_map_no_overflow, _nearly_full_map)


def generate(target=None) -> Iterable[Candidate]:
  """Yield candidates round-robin across every family."""
  streams = [family() for family in FAMILIES]
  while streams:
    for stream in list(streams):
      try:
        yield next(stream)
      except StopIteration:
        streams.remove(stream)
