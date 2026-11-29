"""Branch coverage of the C the compiler actually emits.

Every generator in hone is blind. ~3,400 fuzz candidates have produced
zero compiler bugs and there is no feedback saying which parts of the
program a candidate reached, so another thousand candidates buys more
of the same. This module is the feedback: it takes the emitted C,
inserts a counter per branch outcome, compiles that instrumented
variant, runs the corpus through `BPF_PROG_RUN`, and reads the
counters back. The output is the list of branches 1127 corpus cases
have never once taken — which is a generation backlog rather than an
opinion.

Shape, and it matters
---------------------
The instrumentation is a POST-PROCESSOR. It consumes `emitter.py`'s
output; it does not modify `emitter.py`, and no line of the compiler
has changed across this campaign. Fix the instrument, never the thing
measured. The same rule already governs `bundle.zone_private_rewrite`.

Why statements and not conditions
---------------------------------
The obvious instrumentation — wrap the condition, `if (FWL_BR(k,
cond))` — cannot be used here, and the reason is specific to BPF. The
verifier narrows a packet pointer's bounds only when the branch tests
the comparison DIRECTLY. Materialising `(void *)(eth + 1) <= data_end`
into a register so a counter can be indexed by it destroys that
narrowing, and every emitted program would be rejected as an invalid
packet access. So the condition text is never touched: a counter
statement is inserted at the top of each arm instead, and an `else {
... }` is synthesised for an `if` that has none. Control flow and
verifier semantics are then bit-for-bit what the compiler emitted.

Storage is a global array in its own `.data.fwlbrcov` section rather
than a BPF map, for the same class of reason: a map read costs a
lookup and a NULL test per site, and a few hundred extra branches
would multiply the verifier's state exploration. A global is one
store against a known-size region — no branch, no lookup.

What this does NOT measure
--------------------------
`if` statements only. Ternaries (`?:`) and the short-circuit operands
of `&&` / `||` inside one condition are NOT instrumented, so a rule
whose condition is a conjunction is reported as one branch, not as one
per conjunct. That is a real limit on resolution and is reported with
the numbers rather than left for the reader to assume otherwise.
"""
from __future__ import annotations

import ctypes
import re
import string
import struct
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Sequence

from ..selftest import bundle

# The instrument declares its counters here. A section of its own (not
# `.bss`) so the array is at offset 0 of exactly one map and the
# read-back needs no ELF symbol lookup.
COVERAGE_SECTION = ".data.fwlbrcov"
COVERAGE_ARRAY = "fwl_brcov"

_ID_CHARS = frozenset(string.ascii_letters + string.digits + "_")


class InstrumentError(RuntimeError):
  """The instrumenter met C it does not claim to handle.

  Deliberately an exception. A source-to-source pass that silently
  skips what it does not understand would report the un-instrumented
  parts as "no branches here", which reads exactly like "covered" —
  the green-wall shape this harness exists to prevent.
  """


@dataclass(frozen=True)
class BranchSite:
  """One `if` in the emitted C, and the two outcomes it can take."""

  # Slot base. Counter 2*index counts the true arm, 2*index+1 the false
  # arm (including a synthesised empty else).
  index: int
  # The condition as emitted, whitespace-collapsed.
  condition: str
  # 1-based line of the `if` keyword in the emitted C.
  line: int
  # True when the false arm is an `else` the compiler wrote, rather
  # than one this module synthesised to make the outcome countable.
  has_else: bool

  @property
  def key(self) -> str:
    """Cross-program identity for this branch.

    Every corpus case compiles its OWN program, so slot 7 of one
    program has nothing to do with slot 7 of another. What is stable
    across programs is the emitter construct that produced the
    condition, and normalising the literals out of the condition text
    is a good proxy for it: `dst_port == 80` and `dst_port == 443`
    are the same construct exercised with different data.

    This under-reports rather than over-reports: two distinct
    constructs never merge, but two instances of one construct do, so
    a branch this module calls uncovered is uncovered for every
    instance of it in the whole corpus.
    """
    return normalize(self.condition)


@dataclass(frozen=True)
class Instrumented:
  """An emitted program rewritten to count its own branch outcomes."""

  source: str
  sites: tuple[BranchSite, ...]
  # Operand-level sites, when `instrument(..., operands=True)`. Their
  # slots follow the branch slots in the same global array — see
  # `operand_base`. Empty by default, so the `if`-level instrument is
  # bit-for-bit what it was.
  operand_sites: tuple = ()
  # Conditions the operand pass declined to decompose, with reasons.
  # Reported, never dropped: an operand nobody measured must not read
  # as an operand nobody needs.
  unprobeable: tuple = ()

  @property
  def operand_base(self) -> int:
    """First slot of the operand region."""
    return 2 * len(self.sites)

  @property
  def slots(self) -> int:
    """Length of the counter array."""
    return 2 * (len(self.sites) + len(self.operand_sites))


# --- normalisation ---------------------------------------------------

_HEX = re.compile(r"\b0x[0-9A-Fa-f]+[uUlL]*\b")
_DEC = re.compile(r"\b\d+[uUlL]*\b")
# Emitter-assigned indices: rate-limit map per rule, geoip per call
# site, pipeline stage per stage. The construct is the same one; only
# the policy's shape picks the number.
_INDEXED = re.compile(
  r"\b(fwl_rl_map|fwl_geoip|fwl_stage|fwl_devmap)_[A-Za-z0-9_]+\b"
)
_WS = re.compile(r"\s+")


def normalize(condition: str) -> str:
  """Collapse a condition to its construct, dropping policy data."""
  text = _WS.sub(" ", condition.strip())
  text = _INDEXED.sub(r"\1_i", text)
  text = _HEX.sub("K", text)
  text = _DEC.sub("K", text)
  return text


# --- the source-to-source pass ---------------------------------------

def _skip_trivia(src: str, i: int) -> int:
  """Advance past whitespace, comments and preprocessor lines."""
  n = len(src)
  while i < n:
    ch = src[i]
    if ch in " \t\r\n":
      i += 1
    elif src.startswith("//", i):
      end = src.find("\n", i)
      i = n if end < 0 else end + 1
    elif src.startswith("/*", i):
      end = src.find("*/", i + 2)
      if end < 0:
        raise InstrumentError("unterminated /* comment")
      i = end + 2
    elif ch == "#" and _at_line_start(src, i):
      i = _end_of_directive(src, i)
    else:
      return i
  return i


def _at_line_start(src: str, i: int) -> bool:
  """True when only blanks precede `i` on its line."""
  j = i - 1
  while j >= 0 and src[j] in " \t":
    j -= 1
  return j < 0 or src[j] == "\n"


def _end_of_directive(src: str, i: int) -> int:
  """Index just past a preprocessor line, honouring continuations."""
  n = len(src)
  while i < n:
    end = src.find("\n", i)
    if end < 0:
      return n
    if end > 0 and src[end - 1] == "\\":
      i = end + 1
      continue
    return end + 1
  return n


def _skip_literal(src: str, i: int) -> int:
  """Index just past the string or char literal starting at `i`."""
  quote = src[i]
  n = len(src)
  j = i + 1
  while j < n:
    if src[j] == "\\":
      j += 2
      continue
    if src[j] == quote:
      return j + 1
    j += 1
  raise InstrumentError("unterminated string or char literal")


def _match_paren(src: str, i: int) -> int:
  """Index just past the `)` matching the `(` at `i`."""
  depth = 0
  n = len(src)
  while i < n:
    ch = src[i]
    if ch in "\"'":
      i = _skip_literal(src, i)
      continue
    if src.startswith("//", i) or src.startswith("/*", i):
      i = _skip_trivia(src, i)
      continue
    if ch == "(":
      depth += 1
    elif ch == ")":
      depth -= 1
      if depth == 0:
        return i + 1
    i += 1
  raise InstrumentError("unbalanced parentheses in a condition")


def _match_brace(src: str, i: int) -> int:
  """Index just past the `}` matching the `{` at `i`."""
  depth = 0
  n = len(src)
  while i < n:
    ch = src[i]
    if ch in "\"'":
      i = _skip_literal(src, i)
      continue
    if src.startswith("//", i) or src.startswith("/*", i):
      i = _skip_trivia(src, i)
      continue
    if ch == "{":
      depth += 1
    elif ch == "}":
      depth -= 1
      if depth == 0:
        return i + 1
    i += 1
  raise InstrumentError("unbalanced braces in a block")


def _word_at(src: str, i: int) -> str:
  """The identifier starting at `i`, or "" when there is none."""
  n = len(src)
  j = i
  while j < n and src[j] in _ID_CHARS:
    j += 1
  return src[i:j]


def _is_keyword_at(src: str, i: int, word: str) -> bool:
  """True when `word` appears at `i` as a whole identifier."""
  if not src.startswith(word, i):
    return False
  if i > 0 and src[i - 1] in _ID_CHARS:
    return False
  after = i + len(word)
  return after >= len(src) or src[after] not in _ID_CHARS


# Constructs whose bodies this pass would have to understand to find
# where a statement ends. The emitter produces none of them today; if
# one appears, refusing loudly is the only honest answer.
_UNSUPPORTED = ("for", "while", "do", "switch")


def _stmt_end(src: str, i: int) -> int:
  """Index just past the statement starting at `i`."""
  i = _skip_trivia(src, i)
  if i >= len(src):
    raise InstrumentError("statement expected, found end of source")
  if src[i] == "{":
    return _match_brace(src, i)
  if src[i] == ";":
    return i + 1
  for word in _UNSUPPORTED:
    if _is_keyword_at(src, i, word):
      raise InstrumentError(
        f"`{word}` is not handled by the branch instrumenter; the "
        "emitter has grown a construct this pass does not model"
      )
  if _is_keyword_at(src, i, "if"):
    cond = _skip_trivia(src, i + 2)
    if src[cond] != "(":
      raise InstrumentError("`if` without a parenthesised condition")
    end = _stmt_end(src, _match_paren(src, cond))
    after = _skip_trivia(src, end)
    if _is_keyword_at(src, after, "else"):
      return _stmt_end(src, after + 4)
    return end
  return _simple_stmt_end(src, i)


def _simple_stmt_end(src: str, i: int) -> int:
  """Index just past a non-compound statement (ends at its `;`)."""
  depth = 0
  n = len(src)
  while i < n:
    ch = src[i]
    if ch in "\"'":
      i = _skip_literal(src, i)
      continue
    if src.startswith("//", i) or src.startswith("/*", i):
      i = _skip_trivia(src, i)
      continue
    if ch in "([{":
      depth += 1
    elif ch in ")]}":
      depth -= 1
    elif ch == ";" and depth == 0:
      return i + 1
    i += 1
  raise InstrumentError("statement without a terminating `;`")


@dataclass
class _Edit:
  """One insertion into the original source."""

  offset: int
  text: str
  # Closing insertions at one offset must nest inner-before-outer;
  # opening ones outer-before-inner. `seq` is the discovery order and
  # the sort below uses it in opposite directions for the two kinds.
  seq: int
  closing: bool


def _hit(slot: int) -> str:
  """The counter statement for one branch outcome."""
  return f" {COVERAGE_ARRAY}[{slot}]++;"


def instrument(c_source: str, operands: bool = False) -> Instrumented:
  """Rewrite emitted C so every `if` records which arm it took.

  Args:
    c_source: the C `emitter.emit()` produced, unmodified.
    operands: also insert an operand-level probe before each compound
      condition. Off by default, so the `if`-level instrument that
      drove the last two rounds is bit-for-bit what it was and its
      numbers stay comparable.

  Returns:
    The instrumented source and the site table describing what each
    counter slot means.

  Raises:
    InstrumentError: the source contains C this pass does not model.
      Never a silent partial instrumentation.
  """
  sites: list[BranchSite] = []
  edits: list[_Edit] = []
  probes: list[tuple[int, str]] = []
  op_sites: list = []
  unprobeable: list = []
  i, n = 0, len(c_source)
  while i < n:
    ch = c_source[i]
    if ch in "\"'":
      i = _skip_literal(c_source, i)
      continue
    if (
      c_source.startswith("//", i)
      or c_source.startswith("/*", i)
      or (ch == "#" and _at_line_start(c_source, i))
    ):
      i = _skip_trivia(c_source, i)
      continue
    if ch not in _ID_CHARS:
      i += 1
      continue
    word = _word_at(c_source, i)
    if word != "if" or (i > 0 and c_source[i - 1] in _ID_CHARS):
      i += len(word)
      continue
    at = i
    i = _instrument_if(c_source, i, sites, edits)
    if operands:
      probes.append((at, sites[-1]))
  # The operand region starts after every branch slot, so its base is
  # only known once the whole file has been scanned. Two passes rather
  # than a placeholder substitution: the slot arithmetic then happens
  # once, in integers, where it can be read.
  if operands:
    _emit_operand_probes(
      c_source, probes, 2 * len(sites), edits, op_sites, unprobeable
    )
  return Instrumented(
    source=_apply(c_source, edits, len(sites) + len(op_sites)),
    sites=tuple(sites),
    operand_sites=tuple(op_sites),
    unprobeable=tuple(unprobeable),
  )


# `else` immediately before this `if`, as a WORD.
#
# `.endswith("else")` would also match an identifier called
# `otherwise_else`, and this decision changes where a statement is
# spliced — so it is a token test.
_ELSE_BEFORE = re.compile(r"(?:^|[^A-Za-z0-9_$])else\s*$")

# Sort key that puts an `else if`'s probe AFTER the brace the enclosing
# arm's counter opened, instead of before it.
#
# `_apply` orders non-closing edits at one offset by ascending `seq`,
# and the ordinary probe uses -2 so it lands first. For an `else if`
# there is a second edit at the identical offset: `_arm` has already
# rewritten `else if (c) S` into `else {hit; if (c) S }`, because the
# arm did not start with `{`. That synthesised brace is what creates
# the statement position this pass used to say did not exist — the
# probe has to go after `hit;` and before the `if`, which is what a
# seq larger than every `if`'s gives it. Anything else would splice
# the probe between `else` and `{`, where it is not a statement at
# all.
_ELSE_IF_PROBE_SEQ = 1 << 30


def _is_else_if(src: str, at: int) -> bool:
  """True when the `if` at `at` is the body of an `else`."""
  return _ELSE_BEFORE.search(src[:at]) is not None


def _emit_operand_probes(
  src: str, probes: list, base: int, edits: list, op_sites: list,
  unprobeable: list,
) -> None:
  """Insert one probe block before each decomposable `if`.

  `else if` used to be refused here, and it was the largest single
  refusal reason in every sweep — 6,810 condition instances, all of
  them the emitter's v6 dispatch. The refusal was structural and the
  structure was already gone: this pass braces an `else` arm that does
  not start with `{` in order to put its counter there, so by the time
  the probe is spliced the position between `else {` and `if` exists.
  Only the ORDER of two edits at one offset had to say so.
  """
  from . import operands as operands_mod

  for at, site in probes:
    text, sites, refused = operands_mod.probe_block(
      site.condition, base + 2 * len(op_sites), site.line
    )
    if refused is not None:
      unprobeable.append(refused)
      continue
    if not text:
      continue  # no `&&`/`||`: the `if` counters say it all already
    offset = len(op_sites)
    for one in sites:
      op_sites.append(operands_mod.OperandSite(
        index=offset + one.index, text=one.text, depth=one.depth,
        condition=one.condition, line=one.line,
      ))
    edits.append(_Edit(
      offset=at, text=text,
      seq=_ELSE_IF_PROBE_SEQ if _is_else_if(src, at) else -2,
      closing=False,
    ))


def _instrument_if(
  src: str, at: int, sites: list[BranchSite], edits: list[_Edit]
) -> int:
  """Record the edits for one `if`; return where to resume scanning."""
  cond_open = _skip_trivia(src, at + 2)
  if cond_open >= len(src) or src[cond_open] != "(":
    raise InstrumentError("`if` without a parenthesised condition")
  cond_close = _match_paren(src, cond_open)
  condition = src[cond_open + 1:cond_close - 1]

  then_start = _skip_trivia(src, cond_close)
  then_end = _stmt_end(src, then_start)
  after = _skip_trivia(src, then_end)
  has_else = _is_keyword_at(src, after, "else")

  index = len(sites)
  seq = len(edits)
  _arm(src, then_start, then_end, 2 * index, seq, edits)
  if has_else:
    else_start = _skip_trivia(src, after + 4)
    else_end = _stmt_end(src, else_start)
    _arm(src, else_start, else_end, 2 * index + 1, seq, edits)
  else:
    edits.append(_Edit(
      offset=then_end,
      text=f" else {{{_hit(2 * index + 1)} }}",
      seq=seq, closing=True,
    ))
  sites.append(BranchSite(
    index=index,
    condition=_WS.sub(" ", condition.strip()),
    line=src.count("\n", 0, at) + 1,
    has_else=has_else,
  ))
  # Resume after the condition, not after the body: nested `if`s
  # inside either arm are found by the same top-level scan.
  return cond_close


def _arm(
  src: str, start: int, end: int, slot: int, seq: int,
  edits: list[_Edit],
) -> None:
  """Insert a counter at the top of one arm, adding braces if needed."""
  if src[start] == "{":
    edits.append(
      _Edit(offset=start + 1, text=_hit(slot), seq=seq, closing=False)
    )
    return
  edits.append(
    _Edit(offset=start, text="{" + _hit(slot) + " ", seq=seq,
          closing=False)
  )
  edits.append(_Edit(offset=end, text=" }", seq=seq, closing=True))


def _apply(src: str, edits: list[_Edit], n_sites: int) -> str:
  """Splice every edit into `src` and declare the counter array."""
  ordered = sorted(
    edits + [_Edit(_after_includes(src), _declaration(n_sites), -1,
                   False)],
    key=lambda e: (e.offset, 1 if e.closing else 0,
                   -e.seq if e.closing else e.seq),
  )
  out: list[str] = []
  prev = 0
  for edit in ordered:
    out.append(src[prev:edit.offset])
    out.append(edit.text)
    prev = edit.offset
  out.append(src[prev:])
  return "".join(out)


_INCLUDE = re.compile(r"^\s*#\s*include\b.*$", re.MULTILINE)


def _after_includes(src: str) -> int:
  """Offset just past the last `#include` line.

  The array is `__u64`, which only exists after the emitted includes,
  so the declaration cannot simply be prepended.
  """
  last = None
  for match in _INCLUDE.finditer(src):
    last = match
  if last is None:
    raise InstrumentError(
      "emitted C has no #include — the instrumenter has nowhere to "
      "declare its counters and will not guess"
    )
  return min(last.end() + 1, len(src))


def _declaration(n_sites: int) -> str:
  """The counter array, declared after the emitted includes."""
  return (
    "\n// hone branch-coverage instrumentation. Inserted by\n"
    "// harness/coverage/branches.py into a COPY of the emitted C;\n"
    "// the compiler is not modified and never sees this.\n"
    f"__u64 {COVERAGE_ARRAY}[{max(2 * n_sites, 1)}]\n"
    f'  __attribute__((section("{COVERAGE_SECTION}"), used)) = {{0}};\n'
  )


# --- running an instrumented program ---------------------------------

@dataclass
class RunOutcome:
  """What one instrumented program did, and where it went."""

  # XDP action name, or "" when the run could not be classified.
  action: str
  # Counter array as read back, one entry per slot.
  counters: tuple[int, ...]


def _bind_extra(lib) -> None:
  """Bind the libbpf entry points bundle's plumbing does not."""
  lib.bpf_map__value_size.restype = ctypes.c_uint32
  lib.bpf_map__value_size.argtypes = [ctypes.c_void_p]


def _populate(lib, obj, name: str, entries: dict[bytes, bytes]) -> None:
  """Seed one named map before the run, as the corpus case asks."""
  bpf_map = lib.bpf_object__find_map_by_name(obj, name.encode("utf-8"))
  if not bpf_map:
    raise RuntimeError(f"map '{name}' not in the instrumented object")
  fd = lib.bpf_map__fd(bpf_map)
  for key, value in entries.items():
    key_buf = (ctypes.c_ubyte * len(key)).from_buffer_copy(key)
    val_buf = (ctypes.c_ubyte * len(value)).from_buffer_copy(value)
    if lib.bpf_map_update_elem(fd, key_buf, val_buf, 0) != 0:
      raise OSError(ctypes.get_errno(), f"seeding '{name}' failed")


def _read_counters(lib, obj, slots: int) -> tuple[int, ...]:
  """Read the coverage array back out of the loaded object."""
  bpf_map = lib.bpf_object__find_map_by_name(
    obj, COVERAGE_SECTION.encode("utf-8")
  )
  if not bpf_map:
    raise RuntimeError(
      f"no '{COVERAGE_SECTION}' map in the loaded object — the "
      "instrumentation did not survive compilation, so a zero here "
      "would mean 'not measured', not 'not covered'"
    )
  fd = lib.bpf_map__fd(bpf_map)
  size = int(lib.bpf_map__value_size(bpf_map))
  key = ctypes.c_uint32(0)
  buf = (ctypes.c_ubyte * size)()
  if lib.bpf_map_lookup_elem(fd, ctypes.byref(key), buf) != 0:
    raise OSError(ctypes.get_errno(), "coverage array read failed")
  raw = bytes(buf)
  return tuple(
    struct.unpack_from("<Q", raw, i * 8)[0]
    for i in range(min(slots, size // 8))
  )


def run_program(
  c_source: str,
  packets: Sequence[bytes],
  map_init: dict[str, dict[bytes, bytes]],
  slots: int,
  work: Path,
  name: str = "prog",
) -> RunOutcome:
  """Compile, load and run one program; return its action and counters.

  Every packet is run against ONE loaded object, so map state carries
  across a multi-packet corpus sequence exactly as `fwl test` runs it.
  The action returned is the LAST packet's.
  """
  c_path = work / f"{name}.bpf.c"
  obj_path = work / f"{name}.bpf.o"
  c_path.write_text(c_source, encoding="utf-8")
  bundle._clang_compile(c_path, obj_path)  # noqa: SLF001

  lib = bundle._open_libbpf()  # noqa: SLF001
  _bind_extra(lib)
  obj = lib.bpf_object__open_file(str(obj_path).encode("utf-8"), None)
  if not obj:
    raise OSError(ctypes.get_errno(), "bpf_object__open_file failed")
  try:
    if lib.bpf_object__load(obj) != 0:
      raise OSError(ctypes.get_errno(), "bpf_object__load failed")
    for map_name, entries in map_init.items():
      _populate(lib, obj, map_name, entries)
    prog_fd = bundle._entry_prog_fd(lib, obj)  # noqa: SLF001
    action = ""
    for packet in packets:
      action = bundle._prog_test_run(prog_fd, packet)  # noqa: SLF001
    counters = (
      _read_counters(lib, obj, slots) if slots else ()
    )
    return RunOutcome(action=action, counters=counters)
  finally:
    lib.bpf_object__close(obj)


# --- corpus sweep ----------------------------------------------------

# Every case ends in exactly one of these. None of them is a silent
# skip: a case that could not be measured is counted and named, so the
# denominator of the coverage claim is always visible.
STATUSES = (
  "measured",
  "expects_compile_failure",
  "analyze_failed",
  "instrument_failed",
  "clang_failed",
  "load_failed",
  "run_failed",
  "parity_broken",
)


@dataclass
class CaseOutcome:
  """One corpus case's contribution to the sweep."""

  path: Path
  status: str
  detail: str = ""
  sites: tuple[BranchSite, ...] = ()
  counters: tuple[int, ...] = ()
  # Operand-level sites and where their region starts in `counters`.
  operand_sites: tuple = ()
  operand_base: int = 0
  # Conditions the operand pass declined to decompose, with reasons.
  unprobeable: tuple = ()
  # True when the SAME program was also run uninstrumented and both
  # returned the same XDP action. This is the instrument's control
  # arm: without it a coverage map is a confident description of a
  # program that may not be the one the compiler emits.
  parity_checked: bool = False


@dataclass
class BranchTally:
  """Per-construct coverage, aggregated over the whole corpus."""

  # normalized condition -> [true hits, false hits]
  hits: dict[str, list[int]] = field(default_factory=dict)
  # normalized condition -> an example of the raw condition text
  example: dict[str, str] = field(default_factory=dict)
  # normalized condition -> number of programs containing it
  programs: dict[str, int] = field(default_factory=dict)
  cases: list[CaseOutcome] = field(default_factory=list)
  # Raw site-outcome totals across every measured program, before any
  # cross-program merging.
  site_outcomes: int = 0
  site_outcomes_hit: int = 0
  # Measured cases whose instrumented and uninstrumented runs agreed.
  parity_checked: int = 0
  # --- operand level, populated only when the sweep asked for it ---
  # normalized operand -> [true hits, false hits]
  operand_hits: dict = field(default_factory=dict)
  operand_example: dict = field(default_factory=dict)
  operand_programs: dict = field(default_factory=dict)
  # normalized operand -> an example of the condition it sits in, so
  # the backlog says which rule the conjunct belongs to.
  operand_condition: dict = field(default_factory=dict)
  # reason -> how many conditions were refused for it.
  unprobeable: dict = field(default_factory=dict)
  # Root operands whose counters disagreed with the enclosing `if`'s.
  # The per-site control arm: two evaluations of one predicate in one
  # scope that differ mean the probe changed the program.
  root_mismatches: list = field(default_factory=list)

  def add(self, outcome: CaseOutcome) -> None:
    """Fold one measured case into the tally."""
    self.cases.append(outcome)
    if outcome.status != "measured":
      return
    self.parity_checked += outcome.parity_checked
    self._add_operands(outcome)
    seen: set[str] = set()
    for site in outcome.sites:
      key = site.key
      row = self.hits.setdefault(key, [0, 0])
      self.example.setdefault(key, site.condition)
      if key not in seen:
        seen.add(key)
        self.programs[key] = self.programs.get(key, 0) + 1
      true_hits = outcome.counters[2 * site.index]
      false_hits = outcome.counters[2 * site.index + 1]
      row[0] += true_hits
      row[1] += false_hits
      self.site_outcomes += 2
      self.site_outcomes_hit += bool(true_hits) + bool(false_hits)

  def _add_operands(self, outcome: CaseOutcome) -> None:
    """Fold one case's operand probes into the tally.

    The ROOT of each condition is not folded into the backlog — the
    `if` already counts that predicate. It is used as a control
    instead: root counters that disagree with the enclosing `if`'s
    mean the probe changed the program, and a coverage map of a
    program the compiler did not emit is worse than none.
    """
    for reason in outcome.unprobeable:
      self.unprobeable[reason] = self.unprobeable.get(reason, 0) + 1
    if not outcome.operand_sites:
      return
    by_line = {s.line: s for s in outcome.sites}
    seen: set[str] = set()
    for site in outcome.operand_sites:
      slot = outcome.operand_base + 2 * site.index
      if slot + 1 >= len(outcome.counters):
        continue
      true_hits = outcome.counters[slot]
      false_hits = outcome.counters[slot + 1]
      if site.depth == 0:
        owner = by_line.get(site.line)
        if owner is not None:
          want = (
            outcome.counters[2 * owner.index],
            outcome.counters[2 * owner.index + 1],
          )
          if (true_hits, false_hits) != want:
            self.root_mismatches.append(
              f"{outcome.path.name}:{site.line} probe "
              f"{(true_hits, false_hits)} vs if {want}"
            )
        continue
      key = site.key
      row = self.operand_hits.setdefault(key, [0, 0])
      self.operand_example.setdefault(key, site.text)
      self.operand_condition.setdefault(key, site.condition)
      if key not in seen:
        seen.add(key)
        self.operand_programs[key] = (
          self.operand_programs.get(key, 0) + 1
        )
      row[0] += true_hits
      row[1] += false_hits

  def uncovered_operands(self) -> list[tuple[str, str, str, int]]:
    """Operands with an outcome no corpus case ever produced.

    Returns (normalized operand, missing outcome, the condition it
    sits in, programs), sorted by how many programs contain it.
    """
    rows: list[tuple[str, str, str, int]] = []
    for key, (true_hits, false_hits) in self.operand_hits.items():
      missing = []
      if not true_hits:
        missing.append("true")
      if not false_hits:
        missing.append("false")
      for outcome in missing:
        rows.append((
          key, outcome, self.operand_condition.get(key, ""),
          self.operand_programs.get(key, 0),
        ))
    rows.sort(key=lambda r: (-r[3], r[0], r[1]))
    return rows

  @property
  def measured(self) -> int:
    """Cases whose program was instrumented, loaded and run."""
    return sum(1 for c in self.cases if c.status == "measured")

  def counts(self) -> dict[str, int]:
    """Case count per status, including the zeroes."""
    out = {status: 0 for status in STATUSES}
    for case in self.cases:
      out[case.status] = out.get(case.status, 0) + 1
    return out

  def uncovered(self) -> list[tuple[str, str, str, int]]:
    """Constructs with an outcome no corpus case ever produced.

    Returns (normalized condition, missing outcome, example, programs)
    sorted by how many programs contain the construct — the ones at
    the top are in the most programs and still never went that way.
    """
    rows: list[tuple[str, str, str, int]] = []
    for key, (true_hits, false_hits) in self.hits.items():
      missing = []
      if not true_hits:
        missing.append("true")
      if not false_hits:
        missing.append("false")
      for outcome in missing:
        rows.append(
          (key, outcome, self.example[key], self.programs[key])
        )
    rows.sort(key=lambda r: (-r[3], r[0], r[1]))
    return rows


def measure_corpus(
  roots: Sequence[Path],
  *,
  limit: int = 0,
  verify_parity: bool = True,
  operands: bool = False,
  progress=None,
) -> BranchTally:
  """Run every corpus case through an instrumented build of its policy.

  `fwl` must already be importable — the caller puts `--fwl-src` on
  `sys.path`, exactly as `hone emit` does.

  Args:
    roots: corpus directories to sweep.
    limit: stop after this many cases (0 = all).
    verify_parity: also run the UNINSTRUMENTED program and require the
      same XDP action. Without it, an instrument that changed the
      program's behaviour would produce a confident, wrong coverage
      map. Costs a second compile per case.
    progress: optional callable invoked with each CaseOutcome.

  Returns:
    The tally. Cases that could not be measured are in it too, under
    their own status, so no rate is ever quoted without its
    denominator.
  """
  from fwl import analyzer, emitter, parser, pkt, runner
  from fwl.errors import FwlException

  tally = BranchTally()
  for path in _pkt_files(roots):
    if limit and len(tally.cases) >= limit:
      break
    outcome = _measure_one(
      path, analyzer, emitter, parser, pkt, runner, FwlException,
      verify_parity, operands,
    )
    tally.add(outcome)
    if progress:
      progress(outcome)
  return tally


def _measure_one(
  path: Path, analyzer, emitter, parser, pkt, runner, FwlException,
  verify_parity: bool, operands: bool = False,
) -> CaseOutcome:
  """Instrument, load and run one corpus case's policy."""
  try:
    case = pkt.load(path)
  except Exception as exc:  # noqa: BLE001 - a bad case is a result
    return CaseOutcome(path, "analyze_failed", f"pkt load: {exc}")
  if not case.expected.get("compiles", True):
    return CaseOutcome(path, "expects_compile_failure")
  try:
    program = analyzer.analyze(parser.parse(case.source_fw))
    program = runner._zone_program(program, case.ingress_zone)  # noqa: SLF001
  except FwlException as exc:
    return CaseOutcome(path, "analyze_failed", str(exc))
  except Exception as exc:  # noqa: BLE001
    return CaseOutcome(path, "analyze_failed", repr(exc))

  c_source = emitter.emit(program)
  try:
    inst = instrument(c_source, operands=operands)
  except InstrumentError as exc:
    return CaseOutcome(path, "instrument_failed", str(exc))

  map_init, _, _ = runner._bpf_map_init(program, case, c_source)  # noqa: SLF001
  packets = (
    [step.packet.raw for step in case.sequence]
    if case.sequence else [case.packet.raw]
  )
  with tempfile.TemporaryDirectory(prefix="hone-brcov-") as tmp:
    work = Path(tmp)
    try:
      got = run_program(
        inst.source, packets, dict(map_init), inst.slots, work,
        "instrumented",
      )
    except subprocess.CalledProcessError as exc:
      err = (exc.stderr or b"").decode("utf-8", "replace")
      return CaseOutcome(
        path, "clang_failed", err.strip()[:400]
      )
    except OSError as exc:
      return CaseOutcome(path, "load_failed", str(exc))
    except (RuntimeError, bundle.BundleUnavailable) as exc:
      return CaseOutcome(path, "run_failed", str(exc))

    if verify_parity:
      try:
        base = run_program(
          c_source, packets, dict(map_init), 0, work, "baseline"
        )
      except (subprocess.CalledProcessError, OSError, RuntimeError,
              bundle.BundleUnavailable) as exc:
        # The clean program failing where the instrumented one ran is
        # itself worth naming, not swallowing.
        return CaseOutcome(
          path, "parity_broken", f"uninstrumented run failed: {exc}"
        )
      if base.action != got.action:
        return CaseOutcome(
          path, "parity_broken",
          f"instrumented program returned XDP {got.action} where the "
          f"emitted one returned {base.action} — the instrument "
          "changed the program, so its coverage map describes a "
          "different program than the compiler emits",
        )
  return CaseOutcome(
    path, "measured", sites=inst.sites, counters=got.counters,
    parity_checked=verify_parity,
    operand_sites=inst.operand_sites,
    operand_base=inst.operand_base,
    unprobeable=tuple(u.reason for u in inst.unprobeable),
  )


def _pkt_files(roots: Sequence[Path]) -> list[Path]:
  """Every .pkt under the given roots, de-duplicated and sorted."""
  seen: dict[Path, None] = {}
  for root in roots:
    if root.is_file():
      seen[root.resolve()] = None
      continue
    for path in sorted(root.rglob("*.pkt")):
      seen[path.resolve()] = None
  return list(seen)
