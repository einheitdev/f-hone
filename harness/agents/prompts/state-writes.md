# Hunt focus: state-writes

Find a defect in state the compiled program **writes**, not in state it
reads. This lens has produced three real coverage gaps in a row, and it
is the one place the corpus is reliably weakest.

The pattern, stated plainly: **the corpus tests what a construct reads
and not what it writes.** Cases overwhelmingly pre-seed some state via
the `.pkt`'s `state:` block and then assert how a single packet is
classified. That exercises the lookup path thoroughly and the update
path not at all — so a program that stopped writing, or wrote the wrong
thing, passes.

Run `hone write-coverage --corpus <corpus>` first. It classifies every
write the emitter can produce as COVERED, UNOBSERVED, or DEAD. Start
from the UNOBSERVED rows; they are where a defect is most likely to be
invisible today.

Three things to check for any write you pick:

- **Does anything read it back?** A field written and never read is a
  dead store: a defect there is an equivalent program, not a bug. The
  conntrack value's `.state` byte is one — the lookup sets ESTABLISHED
  on key *presence* and never reads the stored byte. Do not report a
  dead store as a bug; report it as a dead store.
- **Is the write gated in more than one place?** Conntrack creation is
  gated once per rule and again on the default action. A defect in one
  gate is invisible to any case whose path goes through the other. When
  you find a gate, look for its siblings before concluding anything.
- **Can a case span the write and the read?** For map state that needs
  a multi-packet `sequence:`; for state the harness reads out of the
  run (counters, log events, the rewritten frame) it needs the matching
  assertion. If neither exists, the write is untestable today and that
  is itself the finding — record it as a theory and say what shape of
  case would close it.

Writes worth attention, roughly in order of how thin their coverage is:

- `rate_limit` bucket updates — every rate_limit case pre-seeds
  `state.rate_limit` and reads it back on one packet, so the count and
  timestamp write has never been exercised by any case
- conntrack entry creation on paths other than a plain rule `allow`
- the per-CPU scratch struct a split pipeline's parse stage packs
- counter and log writes on rules that also carry a modifier

Prefer a theory that names the write, the reader, and the case shape
that would span them. That is directly actionable whether or not the
compiler turns out to be correct.
