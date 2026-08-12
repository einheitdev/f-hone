# Hunt focus: daemon-wiring

Do not hunt the compiler this round. Hunt `f` — the daemon, the CLI
and the contracts between them and the compiler. Read
`../f-hone/docs/F_SYSTEM_PRIMER.md` first and treat its section 7 as
the map.

The reason is arithmetic, not taste. Every finding this harness has
produced from the packet path in the last campaign was `layer: corpus`
or `layer: hone`. The findings that mattered came from somewhere else:
the Phase-2 soak found three bugs and all three were in the daemon's
hard-coded contracts, and hardware validation found seven of which six
were invisible to software-only testing. Four of those ten were the
same shape — **a component that exists, is unit tested, and is never
called by anything.**

There is no oracle here and you should not go looking for one. A
`.pkt` case cannot reach `HandleRequest`. **Reading two sides of a
contract and showing they disagree IS the evidence**, and a finding
that cites both files with line numbers is complete. Do not weaken a
structural finding by trying to force it through a packet test.

Where to look, in order of how unexamined the ground is:

1. **Wiring — who calls this?** For each component in the primer's §2,
   grep for its callers. `WatcherInit` existed, was unit tested, and
   `fd` never called it; the `watch:` block in `fd.yaml` was dead
   config for months. That bug class is found by `grep -rn "Name("
   src/ cmd/` and reading the answer, not by running anything.
2. **The daemon/compiler contracts in §3.** Compile a real multi-zone
   policy with `python3 -m fwl.cli compile ... --bundle <dir>`, then
   read what the daemon expects of those artifacts in
   `src/bpf_loader.cc` and `src/reload.cc`. Map names, program entry
   names, the `"fwl_devmap_" + dest_zone` concatenation, the manifest
   keys, the byte order of ports vs addresses. Nothing validates that
   the two sides agree — so compare them yourself, key by key, on real
   emitter output rather than on what either side's comments claim.
3. **`HandleRequest` dispatch.** Every command path is untested and
   `Cmd::kReloadProg` is already suspected to have no case. Enumerate
   the `Cmd` values the CLI can send (`adapters/cli/src/transport.cc`,
   where the enum is re-declared by value rather than included) against
   the cases the daemon handles, and report any that do not match.
4. **Cold boot and reload.** `EngineInit`'s multi-zone branch skips the
   entire single-program path; `ApplyConfig` silently skips failed map
   updates, so `inserted` can be less than `rule_count` with no error.
5. **The slow path.** `DefaultHandler` is `bool allow = true;`. That is
   a live stub by the ANTI_STUB definition; establish what depends on
   it before deciding whether it is a finding or a known gap.

Two rules specific to this focus:

- **Verify before reporting.** The primer's "known drift worth probing"
  list is a set of starting points from a survey, not conclusions. Open
  the file, read the current code, and either confirm it with line
  numbers or record the theory as refuted. A repeated claim is worth
  nothing; a checked one is worth a finding.
- **Say what a test would look like.** Most of this surface has no test
  because nobody has written one, not because it cannot be tested. A
  finding here is much more valuable when it names the smallest test
  that would have caught it — that is what turns it into work.
