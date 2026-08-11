"""Wire oracle: run a candidate on real hardware and report what the
NIC actually did with the packet.

Why this exists
---------------
hone's discovery strategies compare the interpreter against the BPF
runtime, on the stated assumption that "the two oracles [are]
independent" (see oracle_divergence). In practice they are not
independent in the way that matters: both encode the same model of
what a packet is. The f-rig hardware bench found two firewall
bypasses in v0.4 that neither oracle could see, because both agreed
with each other and both were wrong:

  * a non-first IP fragment's payload was parsed as a TCP header, so
    crafted fragments walked through `default drop`;
  * IPv6 frames took a non-IP early-out and bypassed the default
    action entirely, so a deny-all policy forwarded all IPv6.

Neither is expressible as a `.pkt` case (the builder cannot emit a
fragment) and neither produces oracle disagreement. Only a real NIC
on a real switch disagreed.

So this adds a third, genuinely independent oracle: deploy the
program on the rig, put the packet on the wire, and observe whether
it survived the datapath. A disagreement between the model and the
wire is exactly the class of bug the software oracles cannot reach.

Cost and batching
-----------------
Each distinct program costs one policy swap on the rig (~2 s via the
watcher's atomic replace — a daemon restart would cost ~45 s waiting
for the link to come back). Candidates are therefore shipped as one
batch and grouped by program on the far side, so a strategy run
costs roughly (#distinct programs x 2 s), not (#candidates x 2 s).

The rig is a single shared piece of hardware: only one batch may be
in flight at a time. Callers that parallelise strategies must
serialise their wire calls.
"""
from __future__ import annotations

import json
import shlex
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

import yaml

# Where the replay harness lives on the rig (rsync'd from f/fwl).
RIG_REPLAY = "/opt/fwl/tests/system/hw/corpus_replay.py"
DEFAULT_HOST = "f-rig"


@dataclass
class WireResult:
  """What the hardware did with one candidate's packet."""
  name: str
  action: str | None       # "allow" | "drop" | None when unusable
  detail: str = ""         # why it is None, when it is


def builder_of(pkt_yaml: str) -> str | None:
  """Pull the packet builder expression out of a .pkt body.

  Returns None for cases the wire cannot replay: multi-packet
  sequences (the rig sends one frame at a time) and cases with no
  single test_packet.
  """
  try:
    doc = yaml.safe_load(pkt_yaml)
  except Exception:
    return None
  if not isinstance(doc, dict):
    return None
  if doc.get("sequence"):
    return None
  packet = doc.get("test_packet") or {}
  builder = packet.get("builder")
  return builder if isinstance(builder, str) else None


def available(host: str = DEFAULT_HOST) -> bool:
  """True when the rig is reachable and carries the replay harness.

  Callers should degrade gracefully rather than fail a strategy run
  when the bench is busy or powered down — the software oracles
  still have value on their own.
  """
  probe = subprocess.run(
    ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", host,
     f"test -r {shlex.quote(RIG_REPLAY)}"],
    capture_output=True,
  )
  return probe.returncode == 0


def run_batch(
  items: list[tuple[str, str, str]],
  host: str = DEFAULT_HOST,
  timeout: float = 3600.0,
) -> dict[str, WireResult]:
  """Replay (name, fw_source, builder) triples on the rig.

  Returns a result per name. Names whose packet never crossed a
  verified-live wire come back with action=None rather than a
  guessed "drop": on a shared bench, "nothing arrived" and "the
  policy dropped it" must not be conflated, or every wire hiccup
  becomes a false finding.
  """
  if not items:
    return {}

  # The replay tool consumes [path, fw, builder, expected] and reports
  # what it observed; expected is irrelevant here, so feed a sentinel
  # and read the observation back.
  payload = [[name, fw, builder, "allow"] for name, fw, builder in items]
  results: dict[str, WireResult] = {}

  with tempfile.TemporaryDirectory() as tmp:
    local_in = Path(tmp) / "batch.json"
    local_in.write_text(json.dumps(payload))
    remote_in = "/tmp/hone_wire_batch.json"
    remote_out = "/tmp/hone_wire_report.json"

    cp = subprocess.run(
      ["scp", "-q", str(local_in), f"{host}:{remote_in}"],
      capture_output=True, text=True,
    )
    if cp.returncode != 0:
      return {
        name: WireResult(name, None, f"scp failed: {cp.stderr.strip()}")
        for name, _, _ in items
      }

    run = subprocess.run(
      ["ssh", "-o", "BatchMode=yes", host,
       f"cd /opt/fwl && python3 {shlex.quote(RIG_REPLAY)} "
       f"{shlex.quote(remote_in)} --out {shlex.quote(remote_out)}"],
      capture_output=True, text=True, timeout=timeout,
    )

    fetch = subprocess.run(
      ["ssh", "-o", "BatchMode=yes", host, f"cat {shlex.quote(remote_out)}"],
      capture_output=True, text=True,
    )
    if fetch.returncode != 0:
      detail = (run.stderr or run.stdout or "no report").strip()[:200]
      return {
        name: WireResult(name, None, f"replay produced no report: {detail}")
        for name, _, _ in items
      }
    try:
      report = json.loads(fetch.stdout)
    except json.JSONDecodeError as exc:
      return {
        name: WireResult(name, None, f"unparseable report: {exc}")
        for name, _, _ in items
      }

  for row in report:
    name = row.get("case", "")
    verdict = row.get("verdict")
    if verdict in ("wire-dead", "deploy-failed", "build-failed"):
      results[name] = WireResult(name, None, str(verdict))
    else:
      results[name] = WireResult(name, row.get("observed"))

  # Anything the rig never reported on is unknown, not a drop.
  for name, _, _ in items:
    results.setdefault(name, WireResult(name, None, "no result returned"))
  return results
