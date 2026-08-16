"""Load every object of a multi-zone bundle at once, under one pin root.

Every other behavioural oracle in hone loads ONE object at a time —
that is what `BPF_PROG_RUN` does. A defect that only exists when
several objects of the same bundle are resident *together* therefore
cannot arise, and 587 corpus cases and eight hunts all passed while one
was live. The defect is a property of the artifact SET, not of any
single program.

The instance that motivated this module: `fwl_counters` is private to
a zone — its `max_entries` comes from that zone's own counter
allocation, and slot k means a different counter in every zone — but
it is emitted with `LIBBPF_PIN_BY_NAME` under a bundle-global name.
`fd` opens all zones under one bpffs pin root, so:

  - zones with DIFFERENT counter counts: the second object cannot
    reuse the pin, libbpf reports "couldn't reuse pinned map ...
    parameter mismatch" and the load fails with -EINVAL. The bundle is
    dead.
  - zones with EQUAL counter counts: both resolve onto ONE kernel map
    and silently cross-wire. Traffic into zone A's port increments
    zone B's counter. No error, no symptom, wrong data.

The second is the dangerous one, and a check that only watches for
-EINVAL passes it happily. So the load half and the behavioural half
are both required and are not interchangeable.

Vacuity
-------
"zone B reads 0" is evidence only when zone A read non-zero. A run
whose packet never reached a counting rule reports `inconclusive`,
never `isolated`: a zero that means "no packets arrived" and a zero
that means "correctly isolated" must not print the same way. The same
rule governs the sharing scenario, which probes the quiet zone BEFORE
driving the other one and demands the answer FLIP — an assertion that
would pass on a permanently-allowing program is not an assertion.

This module never modifies the compiler. It drives `fwl compile
--bundle` through whatever `fwl` binary it is handed (the selftest
hands it a shim bound to a mutant tree), reads the artifacts, and does
its own loading via libbpf so that the instrument does not share code
with the thing it measures.
"""
from __future__ import annotations

import ctypes
import os
import re
import shutil
import struct
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from .mutations import Mutation

# Verdicts. `isolated`/`shared` are the two passes; everything else
# fails, and each names a different fix.
PASS_STATUSES = ("isolated", "shared")

# Debian/Ubuntu multiarch puts asm/* under a triplet path that
# `clang -target bpf` does not search by default.
_ARCH_INCLUDE_PATHS = (
  Path("/usr/include/x86_64-linux-gnu"),
  Path("/usr/include/aarch64-linux-gnu"),
)

_XDP_ACTION = {1: "drop", 2: "pass", 3: "tx", 4: "redirect"}

_BPF_PROG_TEST_RUN = 10
_NR_BPF = 321  # x86_64
_NR_BPF_AARCH64 = 280


class BundleUnavailable(RuntimeError):
  """This environment cannot run a bundle check at all.

  Raised for a missing clang, a missing libbpf, no bpffs, or no
  privilege to load BPF. It is deliberately an exception rather than a
  verdict: an environment that cannot run the check must never produce
  something a caller can mistake for a pass.
  """


@dataclass(frozen=True)
class Scenario:
  """One multi-zone bundle and the cross-zone property it asserts.

  `asserts` selects the question:

    isolation — drive traffic into `drive_zone`, then demand every
      other zone's private counters are still zero. Guarded by
      requiring the drive zone's own counters to have moved.
    sharing — probe `probe_zone` BEFORE and AFTER driving traffic
      into `drive_zone`, and demand the answer flips. Guarded by
      requiring the pre-probe to differ from the expected post-probe:
      a probe that already answers the expected way proves nothing.

  `open_finding`, when set, declares that this scenario is EXPECTED to
  fail against the compiler as it currently stands because it
  reproduces that open finding. It keeps the failure out of the
  pass/fail gate without hiding it — and a declared scenario that
  starts passing is reported as stale, exactly like a KNOWN_RED corpus
  entry, so a cured defect cannot quietly excuse the next one.
  """

  id: str
  description: str
  policy: str
  asserts: str
  drive_zone: str
  drive_packet: bytes
  expect_drive_action: str
  probe_zone: str = ""
  probe_packet: bytes = b""
  expect_probe_action: str = ""
  open_finding: str = ""


@dataclass
class ZoneLoad:
  """What happened when one zone's object was loaded."""

  zone: str
  loaded: bool
  errno: int = 0
  message: str = ""
  counter_slots: int = 0
  counter_names: dict[int, str] = field(default_factory=dict)
  map_id: int | None = None


@dataclass
class BundleResult:
  """Verdict for one scenario against one compiler."""

  scenario: Scenario
  status: str
  zones: list[ZoneLoad] = field(default_factory=list)
  # zone -> {slot: value} read after the drive packet.
  counters: dict[str, dict[int, int]] = field(default_factory=dict)
  drive_action: str = ""
  pre_probe_action: str = ""
  post_probe_action: str = ""
  detail: str = ""
  # Every map the bundle actually pinned under the shared root, and
  # the subset of those that look zone-private but carry no zone
  # suffix. Reported, never folded into the verdict.
  pins: tuple[str, ...] = ()
  global_private_pins: tuple[str, ...] = ()
  # True when this arm is hone's own control (artifacts rewritten
  # zone-private by the harness), not the compiler's own output.
  control: bool = False

  @property
  def passed(self) -> bool:
    """True when the asserted cross-zone property held."""
    return self.status in PASS_STATUSES

  @property
  def as_expected(self) -> bool:
    """True when the outcome matches what the scenario declares.

    A scenario with `open_finding` set is expected to fail; a
    scenario without one is expected to pass. `inconclusive` is never
    as-expected — an unproven assertion is not a result.
    """
    if self.status == "inconclusive":
      return False
    if self.scenario.open_finding:
      return not self.passed
    return self.passed

  @property
  def stale_declaration(self) -> bool:
    """True when a declared-open scenario has started passing."""
    return bool(self.scenario.open_finding) and self.passed


# --- packet construction ---------------------------------------------
# Built here rather than through fwl.pkt on purpose: the instrument
# must not share a packet model with the compiler it measures, or a
# defect in that model is invisible to both.

def _ip_checksum(header: bytes) -> int:
  """One's-complement checksum over a 16-bit-aligned header."""
  total = 0
  for i in range(0, len(header), 2):
    total += (header[i] << 8) | header[i + 1]
  while total >> 16:
    total = (total & 0xFFFF) + (total >> 16)
  return (~total) & 0xFFFF


def tcp_frame(
  src_ip: str = "10.0.0.5",
  dst_ip: str = "10.0.0.9",
  src_port: int = 40000,
  dst_port: int = 80,
  syn: bool = True,
  ack: bool = False,
) -> bytes:
  """Build an Ethernet/IPv4/TCP frame with no payload."""
  eth = (
    b"\x02\x00\x00\x00\x00\x02" b"\x02\x00\x00\x00\x00\x01"
    + struct.pack("!H", 0x0800)
  )
  src = bytes(int(o) for o in src_ip.split("."))
  dst = bytes(int(o) for o in dst_ip.split("."))
  ip_no_csum = (
    struct.pack("!BBHHHBBH", 0x45, 0, 40, 0x1234, 0, 64, 6, 0)
    + src + dst
  )
  csum = _ip_checksum(ip_no_csum)
  ip = ip_no_csum[:10] + struct.pack("!H", csum) + ip_no_csum[12:]
  flags = (0x02 if syn else 0) | (0x10 if ack else 0)
  tcp = struct.pack(
    "!HHIIBBHHH", src_port, dst_port, 1, 0, 0x50, flags, 8192, 0, 0
  )
  return eth + ip + tcp


# --- the scenarios ---------------------------------------------------

_ISOLATION_EQUAL = """\
zone lan = [eth0]
zone wan = [eth1]

@xdp(lan)
count lan_web if pkt.proto == tcp and pkt.dst_port == 80
allow if pkt.proto == tcp and pkt.dst_port == 80
default drop

@xdp(wan)
count wan_web if pkt.proto == tcp and pkt.dst_port == 80
allow if pkt.proto == tcp and pkt.dst_port == 80
default drop
"""

_ISOLATION_UNEQUAL = """\
zone lan = [eth0]
zone wan = [eth1]

@xdp(lan)
count lan_web if pkt.proto == tcp and pkt.dst_port == 80
allow if pkt.proto == tcp and pkt.dst_port == 80
default drop

@xdp(wan)
count wan_web if pkt.proto == tcp and pkt.dst_port == 80
count wan_ssh if pkt.proto == tcp and pkt.dst_port == 22
count wan_dns if pkt.proto == udp and pkt.dst_port == 53
allow
default drop
"""

# The drive zone must REFERENCE conntrack, not merely allow traffic:
# the emitter only declares the map and emits the entry-creation
# snippet for a zone whose body mentions `conntrack(pkt)`. A drive
# zone without that line allows the packet, creates nothing, and the
# probe below then reports "not shared" against a bundle that never
# had anything to share — a scenario that would have been reporting a
# defect that was entirely its own.
_SHARING = """\
zone lan = [eth0]
zone wan = [eth1]

@xdp(lan)
drop if conntrack(pkt).state == invalid
allow if pkt.proto == tcp and pkt.tcp.syn
default drop

@xdp(wan)
allow if conntrack(pkt).state == established
default drop
"""

SCENARIOS: tuple[Scenario, ...] = (
  Scenario(
    id="counters_private_equal_slots",
    description=(
      "two zones with EQUAL counter counts: traffic counted in one "
      "zone must not appear in the other's counters"
    ),
    policy=_ISOLATION_EQUAL,
    asserts="isolation",
    drive_zone="lan",
    drive_packet=tcp_frame(dst_port=80),
    expect_drive_action="pass",
    # The load succeeds here — equal max_entries reuse the pin
    # cleanly — and the damage is silent, which is why the assertion
    # has to be behavioural.
    open_finding="2026-08-11-multizone-counter-map-pin-collision",
  ),
  Scenario(
    id="counters_private_unequal_slots",
    description=(
      "two zones with DIFFERENT counter counts: every zone of the "
      "bundle must still load under one shared pin root"
    ),
    policy=_ISOLATION_UNEQUAL,
    asserts="isolation",
    drive_zone="lan",
    drive_packet=tcp_frame(dst_port=80),
    expect_drive_action="pass",
    open_finding="2026-08-11-multizone-counter-map-pin-collision",
  ),
  Scenario(
    id="conntrack_shared_across_zones",
    description=(
      "conntrack IS cross-zone state (v0.4 6.2): a flow opened on one "
      "zone must read ESTABLISHED on another"
    ),
    policy=_SHARING,
    asserts="sharing",
    drive_zone="lan",
    drive_packet=tcp_frame(dst_port=80, syn=True),
    expect_drive_action="pass",
    probe_zone="wan",
    probe_packet=tcp_frame(dst_port=80, syn=False, ack=True),
    expect_probe_action="pass",
  ),
)


def by_id(scenario_id: str) -> Scenario | None:
  """Look up one scenario by id."""
  for scn in SCENARIOS:
    if scn.id == scenario_id:
      return scn
  return None


# --- planted defects only a whole-bundle load can see ----------------
# Kept apart from selftest.CATALOGUE on purpose. These are measured by
# a different instrument against a different denominator, and folding
# them into the corpus detection rate would produce a number that
# describes neither: the corpus contains no multi-zone bundle load and
# never will, because `fwl test` runs one object at a time.
#
# NOTE ON THE MUTATION THIS CATALOGUE DOES *NOT* CONTAIN.
# The obvious member — "strip the per-zone suffix off a zone-private
# map's pinned name" — has no anchor on this branch, because the
# suffixing does not exist here. `_suffix_private_maps` is the FIX,
# and it lives on `f-rig`; the compiler in this workspace still emits
# `fwl_counters`, `fwl_rl_map_N`, `fwl_geoip_N` and `fwl_log_sample`
# under bundle-global names. Writing the mutation anyway would mean
# inventing an anchor, and planting a defect that is already present
# is not a positive control — it is a no-op that would score whatever
# the baseline scores.
#
# The two `counters_private_*` scenarios above therefore run against
# the REAL defect rather than a planted copy of it, and are declared
# `open_finding`. When the emitter fix lands on this branch, delete
# those declarations (the run will report them stale until you do) and
# add the suffix-stripping mutation here: at that point it will have
# an anchor and will be a genuine control.
BUNDLE_MUTATIONS: tuple[Mutation, ...] = (
  Mutation(
    id="bundle_conntrack_pin_dropped",
    description=(
      "the shared conntrack map loses LIBBPF_PIN_BY_NAME — every "
      "zone gets its own table, so an established flow is NEW again "
      "the moment it changes zone"
    ),
    target="emitter.py",
    # v0.4 6.2 names conntrack as THE cross-zone state. No corpus
    # case can see this, and for a stronger reason than "no case
    # asserts it": `fwl test` compiles single-object, where
    # `pinned_shared` is False and `_maybe_pin` is already a no-op,
    # so the mutated expression's value is never emitted. It is an
    # equivalent program under that emission mode and a real defect
    # under the bundle one — which is exactly the gap being named.
    # The condition gained `or nat_active` when source NAT started
    # tracking its flow: a program that uses NAT but never reads
    # conntrack(pkt).state still needs the map declared, because
    # `fwl_snat_egress` writes to it. Only the pinning is dropped
    # here — the condition is carried through unchanged, so the
    # mutation stays a pin defect and does not quietly become a
    # missing-map one.
    find=(
      "conntrack_decl = (\n"
      "    _maybe_pin(_CONNTRACK_DECL, pinned_shared)\n"
      '    if (uses_ct or nat_active) else ""\n'
      "  )"
    ),
    replace=(
      "conntrack_decl = (\n"
      "    _CONNTRACK_DECL\n"
      '    if (uses_ct or nat_active) else ""\n'
      "  )"
    ),
    oracle="bpf",
  ),
)


def mutation_by_id(mutation_id: str) -> Mutation | None:
  """Look up one bundle mutation by id."""
  for mut in BUNDLE_MUTATIONS:
    if mut.id == mutation_id:
      return mut
  return None


@dataclass
class BundleMutantResult:
  """Did the bundle oracle notice a planted cross-zone defect?"""

  mutation: Mutation
  status: str
  results: list[BundleResult] = field(default_factory=list)
  detail: str = ""

  @property
  def as_expected(self) -> bool:
    """True when the planted defect was caught."""
    return self.status == "detected"


# --- libbpf plumbing -------------------------------------------------

class _OpenOpts(ctypes.Structure):
  """The prefix of `struct bpf_object_open_opts` we set.

  libbpf validates the struct by its `sz` field and reads a member
  only when `sz` covers it, so declaring the prefix through
  `pin_root_path` and setting `sz` to this struct's size is both
  forward- and backward-compatible. `pin_root_path` is the whole
  point: it is what makes every object of the bundle resolve its
  `LIBBPF_PIN_BY_NAME` maps against ONE bpffs directory, which is what
  `fd` does and what no single-object oracle can reproduce.
  """

  _fields_ = [
    ("sz", ctypes.c_size_t),
    ("object_name", ctypes.c_char_p),
    ("relaxed_maps", ctypes.c_bool),
    ("pin_root_path", ctypes.c_char_p),
  ]


def _open_libbpf():
  """Load libbpf and bind the entry points this module calls."""
  try:
    lib = ctypes.CDLL("libbpf.so.1", use_errno=True)
  except OSError as exc:
    raise BundleUnavailable(f"cannot load libbpf.so.1: {exc}") from exc
  lib.bpf_object__open_file.restype = ctypes.c_void_p
  lib.bpf_object__open_file.argtypes = [
    ctypes.c_char_p, ctypes.POINTER(_OpenOpts)
  ]
  lib.bpf_object__load.restype = ctypes.c_int
  lib.bpf_object__load.argtypes = [ctypes.c_void_p]
  lib.bpf_object__close.restype = None
  lib.bpf_object__close.argtypes = [ctypes.c_void_p]
  lib.bpf_object__find_program_by_name.restype = ctypes.c_void_p
  lib.bpf_object__find_program_by_name.argtypes = [
    ctypes.c_void_p, ctypes.c_char_p
  ]
  lib.bpf_program__fd.restype = ctypes.c_int
  lib.bpf_program__fd.argtypes = [ctypes.c_void_p]
  lib.bpf_object__find_map_by_name.restype = ctypes.c_void_p
  lib.bpf_object__find_map_by_name.argtypes = [
    ctypes.c_void_p, ctypes.c_char_p
  ]
  lib.bpf_map__fd.restype = ctypes.c_int
  lib.bpf_map__fd.argtypes = [ctypes.c_void_p]
  lib.bpf_map__max_entries.restype = ctypes.c_uint32
  lib.bpf_map__max_entries.argtypes = [ctypes.c_void_p]
  lib.bpf_map_lookup_elem.restype = ctypes.c_int
  lib.bpf_map_lookup_elem.argtypes = [
    ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p
  ]
  lib.bpf_map_update_elem.restype = ctypes.c_int
  lib.bpf_map_update_elem.argtypes = [
    ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint64
  ]
  return lib


def _map_id(lib, map_fd: int) -> int | None:
  """Kernel map id behind an fd, or None if libbpf can't tell us.

  Supporting evidence only. Two zone handles resolving to the same id
  is the mechanism; the counters moving together is the harm, and the
  harm is what the verdict is taken from.
  """
  fn = getattr(lib, "bpf_map_get_info_by_fd", None)
  if fn is None:
    fn = getattr(lib, "bpf_obj_get_info_by_fd", None)
  if fn is None:
    return None
  fn.restype = ctypes.c_int
  fn.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p]
  buf = (ctypes.c_ubyte * 256)()
  size = ctypes.c_uint32(ctypes.sizeof(buf))
  if fn(map_fd, buf, ctypes.byref(size)) != 0:
    return None
  # struct bpf_map_info: __u32 type; __u32 id; ...
  return struct.unpack_from("<I", bytes(buf), 4)[0]


def _num_possible_cpus() -> int:
  """nr_cpus_possible — the sizing key for a per-CPU map value."""
  try:
    text = Path(
      "/sys/devices/system/cpu/possible"
    ).read_text(encoding="utf-8").strip()
  except OSError:
    return 1
  count = 0
  for part in text.split(","):
    if "-" in part:
      lo, hi = part.split("-")
      count += int(hi) - int(lo) + 1
    else:
      count += 1
  return max(count, 1)


class _BpfAttrTestRun(ctypes.Structure):
  """The test_run arm of `union bpf_attr`, padded to the union size."""

  _fields_ = [
    ("prog_fd", ctypes.c_uint32),
    ("retval", ctypes.c_uint32),
    ("data_size_in", ctypes.c_uint32),
    ("data_size_out", ctypes.c_uint32),
    ("data_in", ctypes.c_uint64),
    ("data_out", ctypes.c_uint64),
    ("repeat", ctypes.c_uint32),
    ("duration", ctypes.c_uint32),
    ("ctx_size_in", ctypes.c_uint32),
    ("ctx_size_out", ctypes.c_uint32),
    ("ctx_in", ctypes.c_uint64),
    ("ctx_out", ctypes.c_uint64),
    ("flags", ctypes.c_uint32),
    ("cpu", ctypes.c_uint32),
    ("batch_size", ctypes.c_uint32),
    ("_pad", ctypes.c_uint8 * 64),
  ]


def _prog_test_run(prog_fd: int, packet: bytes) -> str:
  """BPF_PROG_TEST_RUN one frame; return the XDP action name."""
  libc = ctypes.CDLL("libc.so.6", use_errno=True)
  libc.syscall.restype = ctypes.c_long
  data_in = (ctypes.c_ubyte * len(packet)).from_buffer_copy(packet)
  data_out = (ctypes.c_ubyte * max(len(packet) + 256, 1500))()
  attr = _BpfAttrTestRun(
    prog_fd=prog_fd,
    data_size_in=len(packet),
    data_size_out=len(data_out),
    data_in=ctypes.addressof(data_in),
    data_out=ctypes.addressof(data_out),
    repeat=1,
  )
  nr = _NR_BPF_AARCH64 if os.uname().machine == "aarch64" else _NR_BPF
  rc = libc.syscall(
    nr, _BPF_PROG_TEST_RUN, ctypes.byref(attr), ctypes.sizeof(attr)
  )
  if rc < 0:
    err = ctypes.get_errno()
    raise OSError(err, f"BPF_PROG_TEST_RUN failed: errno={err}")
  action = _XDP_ACTION.get(attr.retval)
  if action is None:
    raise RuntimeError(f"unexpected XDP retval {attr.retval}")
  return action


def _entry_prog_fd(lib, obj) -> int:
  """fd of the program to run, wiring a split pipeline if present."""
  stages = lib.bpf_object__find_map_by_name(obj, b"fwl_stages")
  if not stages:
    prog = lib.bpf_object__find_program_by_name(obj, b"fwl_prog")
    if not prog:
      raise RuntimeError("no 'fwl_prog' in object")
    return lib.bpf_program__fd(prog)
  arr_fd = lib.bpf_map__fd(stages)
  entry = None
  i = 0
  while True:
    prog = lib.bpf_object__find_program_by_name(
      obj, f"fwl_stage_{i}".encode("utf-8")
    )
    if not prog:
      break
    fd = lib.bpf_program__fd(prog)
    if i == 0:
      entry = fd
    key = (ctypes.c_ubyte * 4).from_buffer_copy(struct.pack("<I", i))
    val = (ctypes.c_ubyte * 4).from_buffer_copy(struct.pack("<i", fd))
    if lib.bpf_map_update_elem(arr_fd, key, val, 0) != 0:
      raise OSError(ctypes.get_errno(), f"prog_array update at {i}")
    i += 1
  if entry is None:
    raise RuntimeError("split object has no 'fwl_stage_0'")
  return entry


def _find_counter_map(lib, obj, zone: str):
  """The zone's counter map under either naming scheme.

  The measured arm reads `fwl_counters`; the control arm renamed it to
  `fwl_counters_<zone>`. Looking for only the first would make every
  control run report zero counters — i.e. `inconclusive` — and a
  control that can never pass proves nothing.
  """
  for name in (b"fwl_counters", f"fwl_counters_{zone}".encode("utf-8")):
    bpf_map = lib.bpf_object__find_map_by_name(obj, name)
    if bpf_map:
      return bpf_map
  return None


def _read_counters(lib, obj, slots: int, zone: str = "") -> dict[int, int]:
  """Sum every CPU of each counter slot. {} when the map is absent."""
  bpf_map = _find_counter_map(lib, obj, zone)
  if not bpf_map:
    return {}
  fd = lib.bpf_map__fd(bpf_map)
  ncpu = _num_possible_cpus()
  out: dict[int, int] = {}
  for slot in range(slots):
    key = ctypes.c_uint32(slot)
    buf = (ctypes.c_ubyte * (8 * ncpu))()
    if lib.bpf_map_lookup_elem(fd, ctypes.byref(key), buf) != 0:
      continue
    raw = bytes(buf)
    out[slot] = sum(
      struct.unpack_from("<Q", raw, cpu * 8)[0] for cpu in range(ncpu)
    )
  return out


# --- artifact handling -----------------------------------------------

_COUNTER_TABLE_RE = re.compile(r"^//\s+(\d+)\t(\S+)\s*$")


def counter_table(c_source: str) -> dict[int, str]:
  """Parse the emitter's `// fwl_counter_table:` comment block."""
  table: dict[int, str] = {}
  seen = False
  for line in c_source.splitlines():
    if line.startswith("// fwl_counter_table:"):
      seen = True
      continue
    if not seen:
      continue
    match = _COUNTER_TABLE_RE.match(line)
    if not match:
      break
    table[int(match.group(1))] = match.group(2)
  return table


def zone_private_rewrite(c_source: str, zone: str) -> str:
  """Rename the zone-private maps in ONE emitted artifact.

  This is hone's CONTROL arm and nothing else. It never runs against
  the measured artifact and it never touches the compiler: it takes
  the C the emitter produced, gives the per-zone maps per-zone pin
  names, and re-compiles, so the check can be shown to answer
  differently when the names differ. Without that arm an always-red
  check and a discriminating one are indistinguishable, which is the
  same mistake as an always-green one.
  """
  src = re.sub(r"\bfwl_counters\b", f"fwl_counters_{zone}", c_source)
  src = re.sub(r"\bfwl_rl_map_(\d+)\b", rf"fwl_rl_{zone}_\1", src)
  src = re.sub(r"\bfwl_geoip_(\d+)", rf"fwl_geoip_{zone}_\1", src)
  return re.sub(
    r"\bfwl_log_sample\b", f"fwl_log_sample_{zone}", src
  )


def _clang_compile(c_path: Path, obj_path: Path) -> None:
  """clang -target bpf one artifact, raising on failure."""
  if shutil.which("clang") is None:
    raise BundleUnavailable("clang not found on PATH")
  cmd = [
    "clang", "-O2", "-g", "-target", "bpf",
    "-c", str(c_path), "-o", str(obj_path),
  ]
  for path in _ARCH_INCLUDE_PATHS:
    if path.exists():
      cmd.extend(["-I", str(path)])
  subprocess.run(cmd, check=True, capture_output=True)


def emit_bundle(
  fwl_bin: str, policy: str, out_dir: Path, timeout: float = 120.0
) -> list[str]:
  """Compile `policy` into `out_dir` as a bundle; return zone names.

  Raises BundleUnavailable when the compiler refuses the policy — a
  bundle check that silently measures nothing is the failure mode this
  whole module exists to prevent, so it is an exception, not a verdict.
  """
  out_dir.mkdir(parents=True, exist_ok=True)
  src = out_dir / "policy.fw"
  src.write_text(policy, encoding="utf-8")
  proc = subprocess.run(
    [fwl_bin, "compile", str(src), "--bundle", str(out_dir)],
    capture_output=True, text=True, timeout=timeout,
  )
  if proc.returncode != 0:
    raise BundleUnavailable(
      f"`fwl compile --bundle` failed (rc={proc.returncode}): "
      f"{(proc.stderr or proc.stdout).strip()[:400]}"
    )
  zones = sorted(
    p.name[: -len(".bpf.c")] for p in out_dir.glob("*.bpf.c")
  )
  if len(zones) < 2:
    raise BundleUnavailable(
      f"expected a multi-zone bundle, got {len(zones)} zone source(s) "
      f"in {out_dir} — the scenario policy is not multi-zone"
    )
  return zones


# --- the check -------------------------------------------------------

def _pin_root() -> Path:
  """Make a private bpffs directory for this run's pins.

  A leftover pin from an earlier run would be reused by the next one
  and quietly change its answer, so the directory is unique per run
  and removed afterwards.
  """
  bpffs = Path("/sys/fs/bpf")
  if not bpffs.is_dir():
    raise BundleUnavailable("no bpffs mounted at /sys/fs/bpf")
  root = bpffs / f"hone-bundle-{os.getpid()}-{os.urandom(4).hex()}"
  try:
    root.mkdir()
  except OSError as exc:
    raise BundleUnavailable(
      f"cannot create a pin root under {bpffs}: {exc} — bpffs is "
      "mode 700 and BPF_PROG_RUN needs privilege; run as root"
    ) from exc
  return root


# Map families whose CONTENTS are zone-local: their max_entries and
# the meaning of their slots both come from one zone's own analysis.
# A pin of one of these under a bundle-global name is the defect class
# this module exists for — whether or not a scenario happens to drive
# traffic through it. The finding that motivated the module says
# plainly that the other pinned maps deserve the same audit as
# fwl_counters, so the audit runs every time rather than waiting for
# someone to write a scenario per map.
#
# `fwl_nat_cfg` is here for a different reason and is worth stating,
# because it was in the SHARED list below on grounds that read as
# obvious: its shape is genuinely bundle-wide (one slot, one __u32,
# sized from a constant), so every zone declares it identically and
# nothing complains. What the shape does not say is that the CONTENTS
# are per zone — slot 0 holds the address of the zone THIS one
# redirects to, and `deploy/firstboot` gives every non-uplink zone its
# own `masquerade` + `redirect to <uplink>`. Under the bundle-global
# name it was one kernel map written once per masquerading zone, so the
# last zone loaded decided what every masquerading program translated
# to. A bare `fwl_nat_cfg` pin therefore means either a bundle compiled
# before the split, or an emitter that has stopped qualifying the name.
_PRIVATE_MAP_PREFIXES = (
  "fwl_counters", "fwl_rl_map_", "fwl_geoip_", "fwl_log_sample",
  "fwl_nat_cfg",
)
# Genuinely cross-zone state (v0.4 6.2). A bundle-global pin here is
# correct and is what makes conntrack work across zones at all.
_SHARED_MAP_NAMES = (
  "conntrack", "fwl_nat", "fwl_log_events",
  # Bundle-wide tallies. Both count events of ONE bundle-wide thing —
  # the NAT table, and the box's own routing table — so a per-zone copy
  # would report whichever zone happened to act rather than what the
  # box does.
  "fwl_nat_stats", "fwl_route_stats",
  # The next hops the datapath could not address a forward to, which
  # `fd` drains and asks the kernel to resolve. Bundle-wide by the same
  # argument as the tally beside it and by one more of its own: the
  # neighbour table is the HOST's, two zones behind one uplink want the
  # same gateway, and the daemon reads ONE queue. A per-zone copy would
  # make what fd sees depend on which object it opened.
  "fwl_neigh_wanted",
)
# Maps that must reach bpffs under NO name at all. A devmap used to be
# exempted here as "named per DESTINATION zone and correctly shared",
# which was a reasonable reading and is now known to be impossible: the
# kernel forces BPF_F_RDONLY_PROG inside `dev_map_alloc`, libbpf's
# pin-reuse check compares that against the object's declared
# `map_flags` of 0, and the SECOND zone object to declare a pinned
# `fwl_devmap_<dest>` fails to load — which is every gateway with two
# inside zones behind one uplink. So the emitter stopped pinning them,
# and a devmap pin appearing under the shared root now means one of two
# things worth naming: a stale pin left by a bundle compiled before
# that change, or an emitter that has started pinning them again.
_NEVER_PINNED_PREFIXES = ("fwl_devmap_",)


def audit_pins(pins: list[str], zones: list[str]) -> list[str]:
  """Pins that should not be there under a bundle-global name.

  Two families: a zone-private map carrying no zone suffix (the
  original defect class — fwl_counters, and then the rate-limit and
  geoip maps the finding asked to be given the same question), and a
  map that must never be pinned at all whatever its name.

  Structural, and deliberately kept out of the verdict — the verdict
  stays behavioural. This exists so a scenario set that only drives
  counters cannot report all-clear on a bundle whose other maps carry
  the same collision.
  """
  bad: list[str] = []
  for name in sorted(pins):
    if name.startswith(_NEVER_PINNED_PREFIXES):
      bad.append(name)
      continue
    if name in _SHARED_MAP_NAMES:
      continue
    if not name.startswith(_PRIVATE_MAP_PREFIXES):
      continue
    if any(name.endswith(f"_{zone}") for zone in zones):
      continue
    bad.append(name)
  return bad


def _drop_pins(root: Path) -> None:
  """Remove every pin this run created, then the directory."""
  try:
    for entry in root.iterdir():
      try:
        entry.unlink()
      except OSError:
        pass
    root.rmdir()
  except OSError:
    pass


class _CapturedStderr:
  """Collect libbpf's diagnostics, which it writes to fd 2.

  libbpf names the cause precisely ("couldn't reuse pinned map
  ...: parameter mismatch"), and that string is the difference between
  a report someone can act on and "the load returned -22".
  """

  def __init__(self) -> None:
    self._tmp = tempfile.TemporaryFile(mode="w+b")
    self._saved = os.dup(2)
    os.dup2(self._tmp.fileno(), 2)

  def finish(self) -> str:
    """Restore fd 2 and return what libbpf wrote."""
    os.dup2(self._saved, 2)
    os.close(self._saved)
    self._tmp.seek(0)
    text = self._tmp.read().decode("utf-8", "replace")
    self._tmp.close()
    return text


def check_scenario(
  fwl_bin: str,
  scenario: Scenario,
  *,
  control: bool = False,
  timeout: float = 120.0,
) -> BundleResult:
  """Run one scenario end to end and classify the outcome.

  With `control=True` the emitted artifacts are rewritten zone-private
  by the harness before compiling — the negative control that shows
  the check discriminates rather than always failing. The measured
  verdict is never taken from a control arm.

  Raises BundleUnavailable when the environment cannot run the check.
  """
  with tempfile.TemporaryDirectory(prefix="hone-bundle-") as tmp:
    work = Path(tmp)
    zones = emit_bundle(fwl_bin, scenario.policy, work, timeout)
    objects: dict[str, Path] = {}
    sources: dict[str, str] = {}
    for zone in zones:
      c_src = (work / f"{zone}.bpf.c").read_text(encoding="utf-8")
      sources[zone] = c_src
      if control:
        c_path = work / f"{zone}.control.bpf.c"
        c_path.write_text(
          zone_private_rewrite(c_src, zone), encoding="utf-8"
        )
        obj = work / f"{zone}.control.bpf.o"
        _clang_compile(c_path, obj)
      else:
        obj = work / f"{zone}.bpf.o"
        if not obj.exists():
          _clang_compile(work / f"{zone}.bpf.c", obj)
      objects[zone] = obj
    return _load_and_assert(scenario, zones, objects, sources, control)


def _load_and_assert(
  scenario: Scenario,
  zones: list[str],
  objects: dict[str, Path],
  sources: dict[str, str],
  control: bool,
) -> BundleResult:
  """Load every object under one pin root, then assert the property."""
  lib = _open_libbpf()
  result = BundleResult(scenario=scenario, status="inconclusive",
                        control=control)
  root = _pin_root()
  opened: dict[str, int] = {}
  keepalive: list[_OpenOpts] = []
  cap = _CapturedStderr()
  try:
    for zone in zones:
      opts = _OpenOpts()
      opts.sz = ctypes.sizeof(_OpenOpts)
      opts.pin_root_path = str(root).encode("utf-8")
      keepalive.append(opts)
      obj = lib.bpf_object__open_file(
        str(objects[zone]).encode("utf-8"), ctypes.byref(opts)
      )
      load = ZoneLoad(zone=zone, loaded=False)
      load.counter_names = counter_table(sources[zone])
      if not obj:
        load.errno = ctypes.get_errno()
        load.message = "bpf_object__open_file returned NULL"
        result.zones.append(load)
        continue
      rc = lib.bpf_object__load(obj)
      if rc != 0:
        load.errno = ctypes.get_errno()
        load.message = f"bpf_object__load rc={rc}"
        lib.bpf_object__close(obj)
        result.zones.append(load)
        continue
      opened[zone] = obj
      load.loaded = True
      cmap = _find_counter_map(lib, obj, zone)
      if cmap:
        load.counter_slots = int(lib.bpf_map__max_entries(cmap))
        load.map_id = _map_id(lib, lib.bpf_map__fd(cmap))
      result.zones.append(load)

    libbpf_log = cap.finish()
    cap = None
    try:
      pins = sorted(p.name for p in root.iterdir())
    except OSError:
      pins = []
    result.pins = tuple(pins)
    result.global_private_pins = tuple(audit_pins(pins, zones))
    if scenario.asserts == "sharing":
      _assert_sharing(lib, scenario, opened, result, libbpf_log)
    else:
      _assert_isolation(lib, scenario, opened, result, libbpf_log)
    return result
  finally:
    if cap is not None:
      cap.finish()
    for obj in opened.values():
      lib.bpf_object__close(obj)
    _drop_pins(root)


def _load_failure_detail(result: BundleResult, log: str) -> str:
  """Describe which zones refused to load, with libbpf's reason."""
  dead = [z for z in result.zones if not z.loaded]
  names = ", ".join(f"{z.zone} (errno {z.errno})" for z in dead)
  reason = ""
  for line in log.splitlines():
    if "couldn't reuse pinned map" in line or "parameter mismatch" in line:
      reason = line.strip()
      break
  slots = ", ".join(
    f"{z.zone}={z.counter_slots or len(z.counter_names)}"
    for z in result.zones
  )
  return (
    f"{len(dead)}/{len(result.zones)} zone object(s) refused to load "
    f"under one shared pin root: {names}. Counter slots per zone: "
    f"{slots}. {reason or 'libbpf gave no reason on stderr.'} "
    "A bundle that cannot load is a firewall that does not start."
  )


def _assert_isolation(
  lib, scenario: Scenario, opened: dict, result: BundleResult, log: str
) -> None:
  """Drive one zone; demand the others' private counters stay zero."""
  if len(opened) != len(result.zones):
    result.status = "load_failed"
    result.detail = _load_failure_detail(result, log)
    return
  drive = scenario.drive_zone
  if drive not in opened:
    result.status = "inconclusive"
    result.detail = f"drive zone '{drive}' is not in the bundle"
    return
  result.drive_action = _prog_test_run(
    _entry_prog_fd(lib, opened[drive]), scenario.drive_packet
  )
  slots = {z.zone: max(z.counter_slots, 1) for z in result.zones}
  for zone, obj in opened.items():
    result.counters[zone] = _read_counters(
      lib, obj, slots[zone], zone
    )

  # Vacuity guard, and the whole reason this is not just `== 0`. If
  # the drive zone did not count, the quiet zones' zeroes mean "no
  # packets arrived", not "correctly isolated", and reporting that as
  # a pass would rebuild the green wall at a smaller scale.
  drove = sum(result.counters.get(drive, {}).values())
  if result.drive_action != scenario.expect_drive_action:
    result.status = "inconclusive"
    result.detail = (
      f"zone '{drive}' returned XDP {result.drive_action}, expected "
      f"{scenario.expect_drive_action} — the packet did not take the "
      "path the scenario assumes, so nothing about isolation was "
      "tested. Fix the scenario packet before reading this run."
    )
    return
  if drove == 0:
    result.status = "inconclusive"
    result.detail = (
      f"zone '{drive}' counted 0 packets, so every other zone's zero "
      "means 'no traffic', not 'isolated'. This is NOT a pass: the "
      "assertion never had anything to observe."
    )
    return

  leaked = {
    zone: total for zone, counts in result.counters.items()
    if zone != drive and (total := sum(counts.values())) > 0
  }
  # Supporting evidence, not the verdict: two zone handles resolving
  # to the same kernel map id is the mechanism, the counters moving
  # together is the harm. Rendered without square brackets — the
  # console applies markup to detail strings and would eat them.
  ids = ", ".join(
    f"{z.zone}=id {z.map_id}" for z in result.zones
    if z.map_id is not None
  )
  ids = f" kernel fwl_counters map: {ids}." if ids else ""
  if leaked:
    where = ", ".join(f"{z}={n}" for z, n in sorted(leaked.items()))
    result.status = "aliased"
    result.detail = (
      f"zone '{drive}' counted {drove} packet(s) and the counters of "
      f"{len(leaked)} other zone(s) moved with it: {where}. The zones "
      "share one kernel map, so slot k means one counter in one zone "
      f"and a different counter in the other.{ids} No load error, no "
      "symptom, wrong data — this is the silent half of the defect "
      "and only a whole-bundle load can see it."
    )
    return
  result.status = "isolated"
  result.detail = (
    f"zone '{drive}' counted {drove} packet(s); every other zone read "
    f"0 across all slots.{ids}"
  )


def _assert_sharing(
  lib, scenario: Scenario, opened: dict, result: BundleResult, log: str
) -> None:
  """Probe a quiet zone, drive another, demand the answer flips."""
  if len(opened) != len(result.zones):
    result.status = "load_failed"
    result.detail = _load_failure_detail(result, log)
    return
  drive, probe = scenario.drive_zone, scenario.probe_zone
  if drive not in opened or probe not in opened:
    result.status = "inconclusive"
    result.detail = "drive or probe zone is not in the bundle"
    return
  probe_fd = _entry_prog_fd(lib, opened[probe])
  result.pre_probe_action = _prog_test_run(
    probe_fd, scenario.probe_packet
  )
  # Vacuity guard. If the probe already answers the way the shared
  # state is supposed to make it answer, the post-probe proves
  # nothing — the program would pass this scenario while sharing
  # nothing at all.
  if result.pre_probe_action == scenario.expect_probe_action:
    result.status = "inconclusive"
    result.detail = (
      f"zone '{probe}' already returned "
      f"{result.pre_probe_action} BEFORE any traffic reached "
      f"'{drive}', so the post-state proves nothing. The probe packet "
      "does not discriminate; fix the scenario."
    )
    return
  result.drive_action = _prog_test_run(
    _entry_prog_fd(lib, opened[drive]), scenario.drive_packet
  )
  if result.drive_action != scenario.expect_drive_action:
    result.status = "inconclusive"
    result.detail = (
      f"zone '{drive}' returned XDP {result.drive_action}, expected "
      f"{scenario.expect_drive_action} — no cross-zone state was "
      "created, so the probe below tests nothing."
    )
    return
  result.post_probe_action = _prog_test_run(
    probe_fd, scenario.probe_packet
  )
  if result.post_probe_action == scenario.expect_probe_action:
    result.status = "shared"
    result.detail = (
      f"zone '{probe}' answered {result.pre_probe_action} before and "
      f"{result.post_probe_action} after a flow was opened on "
      f"'{drive}' — the conntrack map is one kernel map across the "
      "bundle, as v0.4 6.2 promises."
    )
    return
  result.status = "not_shared"
  result.detail = (
    f"zone '{probe}' answered {result.post_probe_action} even after "
    f"'{drive}' opened the flow (expected "
    f"{scenario.expect_probe_action}). Cross-zone state is NOT shared: "
    "each zone has its own conntrack map, so an established connection "
    "is NEW the moment it changes zone."
  )


def run_scenarios(
  fwl_bin: str,
  scenarios: tuple[Scenario, ...] = SCENARIOS,
  *,
  with_control: bool = True,
  timeout: float = 120.0,
) -> list[BundleResult]:
  """Run every scenario, plus its control arm when asked.

  Control arms are returned alongside the measured arms with
  `control=True` set. They are diagnostics: `as_expected` on a control
  is not part of any gate.
  """
  out: list[BundleResult] = []
  for scn in scenarios:
    out.append(check_scenario(fwl_bin, scn, timeout=timeout))
    if with_control and scn.asserts == "isolation":
      out.append(
        check_scenario(fwl_bin, scn, control=True, timeout=timeout)
      )
  return out


def classify_mutant(
  mutation: Mutation, results: list[BundleResult]
) -> BundleMutantResult:
  """Decide whether the bundle oracle noticed a planted defect.

  Only scenarios that are supposed to pass can carry the signal: a
  scenario already declared open fails with and without the mutation,
  so counting it would credit the oracle with a catch it did not make
  — the same rule the corpus engine applies to KNOWN_RED cases.

  `inconclusive` is reported on its own rather than folded into
  either answer. A mutant that breaks a scenario's preconditions has
  changed something, but the asserted property was never evaluated,
  and calling that a detection would let a broken scenario look like
  a working oracle.
  """
  measured = [r for r in results if not r.control]
  live = [r for r in measured if not r.scenario.open_finding]
  if not live:
    return BundleMutantResult(
      mutation=mutation, status="no_live_scenario", results=results,
      detail=(
        "every scenario in this run is declared open, so none of them "
        "could have gone from green to red. Nothing was measured."
      ),
    )
  caught = [r for r in live if r.status not in PASS_STATUSES
            and r.status != "inconclusive"]
  murky = [r for r in live if r.status == "inconclusive"]
  if caught:
    names = ", ".join(f"{r.scenario.id}={r.status}" for r in caught)
    return BundleMutantResult(
      mutation=mutation, status="detected", results=results,
      detail=f"{len(caught)}/{len(live)} live scenario(s) went red: "
             f"{names}",
    )
  if murky:
    names = ", ".join(r.scenario.id for r in murky)
    return BundleMutantResult(
      mutation=mutation, status="inconclusive", results=results,
      detail=(
        f"{len(murky)} live scenario(s) stopped asserting anything "
        f"under this mutant ({names}). Something changed, but not the "
        "property the scenario exists to check — fix the scenario "
        "before reading this as either answer."
      ),
    )
  return BundleMutantResult(
    mutation=mutation, status="undetected", results=results,
    detail=(
      f"all {len(live)} live scenario(s) still passed. The bundle "
      "oracle cannot see this defect; that is a gap in the scenarios, "
      "and it is a result, not a pass."
    ),
  )


def run_mutation(
  package_dir: Path,
  mutation: Mutation,
  python: str = "python3",
  *,
  scenarios: tuple[Scenario, ...] = SCENARIOS,
  timeout: float = 120.0,
) -> BundleMutantResult:
  """Plant one defect in a copy of the compiler and re-run the bundle.

  `package_dir` is the importable `fwl` package directory; it is
  copied, never edited. The compiler under measurement is never
  modified in place.
  """
  # Imported here: engine imports the oracles package, and bundle.py
  # is deliberately importable without it (a bundle check needs
  # libbpf, not a corpus runner).
  from .engine import apply_mutation, make_shim

  with tempfile.TemporaryDirectory(prefix="hone-bundle-mut-") as tmp:
    root = Path(tmp)
    mutant = root / "fwl"
    shutil.copytree(package_dir, mutant)
    refusal = apply_mutation(mutant, mutation)
    if refusal:
      return BundleMutantResult(
        mutation=mutation, status="not_applied", detail=refusal
      )
    shim = make_shim(root, root, python)
    results = run_scenarios(
      str(shim), scenarios, with_control=False, timeout=timeout
    )
  return classify_mutant(mutation, results)
