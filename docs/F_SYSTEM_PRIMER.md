# What `f` is, and where its untested edges are

A primer for a hunt. Everything hone has examined so far is the FWL
compiler — roughly 3,400 fuzz candidates, 587 corpus cases and eight
hunts, all pointed at `f/fwl/`. The compiler is one component of a
product, and the rest of it has never been examined by this harness at
all.

That matters for a specific reason. **The Phase-2 soak found three
bugs, and all three were in the daemon's hard-coded contracts** — the
integration boundary between the compiler and the thing that loads its
output. A later hardware-validation campaign found seven more, and
recorded that **six of the seven were invisible to software-only
testing**. Per-packet oracles cannot see them. Neither can any amount
of `.pkt` corpus.

Read this before deciding where to hunt.

---

## 1. The product

`f` is an eBPF/XDP firewall intended to become a **pfSense-class
appliance**, operated entirely through a CLI and web UI, on an
Allwinner A733 SoM with a KSZ9477S 5-port GbE carrier. Everything
runs in XDP: there is no nftables or TC fallback.

Five binaries are built from this repo:

| Binary | Source | What it is |
|---|---|---|
| `fd` | `cmd/fd.cc` | the daemon: loads BPF, owns the maps, serves control requests |
| `fctl` | `cmd/fctl.cc` | a minimal raw-ZMQ control client (`status`, `stop` only) |
| `f-api` | `cmd/f_api.cc` | the older REST/HTMX dashboard |
| `einheit-f` | `cmd/einheit_f.cc` + `adapters/cli/` | the real operator CLI |
| `einheit-f-ui` | `cmd/einheit_f_ui.cc` + `adapters/ui/` | the newer web UI |

The compiler (`fwl/`) is a sixth thing, invoked as a subprocess.

## 2. The daemon, component by component

All paths relative to the `f` repo.

**Engine** — `include/f/engine.h`, `src/engine.cc`. Holds an atomic
state, a ZMQ REP socket, BPF handles, three components (`RuleTable`,
`IfaceMgr`, `ConntrackMgr`), the current config, a slow-path thread
and a watcher.

- `EngineInit` (`src/engine.cc:252`) decides the cold-boot shape,
  loads BPF, pins maps, chmods them 0644 so CLI/UI can read them,
  attaches XDP, binds the socket.
- `EngineRun` (`:394`) is a 100 ms `zmq::poll` loop dispatching to
  `HandleRequest`, calling conntrack GC each iteration.
- `ApplyConfig` (`:482`) is the A/B table swap.

**Cold-boot bundle load.** `EngineInit` checks
`IsMultiZoneBundle()` (`src/bpf_loader.cc:501`) and branches: a
multi-zone bundle goes to `LoadZoneBundle`, and the entire
single-program path is skipped.

**Zone wiring** — `LoadZoneBundle` (`src/bpf_loader.cc:372`) parses
`manifest.json`, opens each `<zone>.bpf.o` with a shared
`pin_root_path` so `LIBBPF_PIN_BY_NAME` maps (notably `conntrack`)
resolve to one kernel map across zones, walks `fwl_stage_0..N` into
the `fwl_stages` prog_array for split pipelines, populates
`fwl_devmap_<dest>`, and attaches. **Missing interfaces are warned and
skipped, not treated as fatal.**

**Reload** — `src/reload.cc`. `ReloadFromSource` (`:324`) mints a UTC
version id, runs the compiler, applies the bundle, and flips a
`current` symlink atomically via rename. `SwapXdpEverywhere` (`:151`)
does per-interface `XDP_FLAGS_REPLACE` with rollback of already-flipped
interfaces on first failure.

**A/B table swap** — `ApplyConfig` flushes the standby map, inserts
each rule, then flips `active_table`. Note two things: **map-update
failures are silently skipped** (so `inserted` can be less than
`rule_count`), and the "atomic flip" is a whole-struct
`bpf_map_update_elem` of `FwConfig`, not a byte store.

**Conntrack GC** — `src/components.cc:170`. Two-pass collect-then-delete
over the map, rate-limited to `gc_interval_s` (default 30).

**Slow path** — `src/slow_path.cc`. A ring-buffer consumer thread. Its
`DefaultHandler` (`:93`) currently **allows everything**: `bool allow =
true;`, with the DNS/HTTP branches only logging. By the ANTI_STUB
definition this is a live stub.

## 3. Where the daemon and compiler must agree

These are hard-coded on both sides. They are the surface the Phase-2
soak's three bugs lived in.

1. **Struct ABI** — `include/f/types.h`, compiled by both clang-BPF and
   C++23, with explicit padding. Guarded by size/offset assertions in
   `tests/test_types.cc`. This is the one contract that is properly
   defended.
2. **Map names** — the literals `rules_a`, `rules_b`, `cidr_a`,
   `cidr_b`, `conntrack`, `counters`, `config`, `events` appear in
   three separate lists (`LoadProgram`, `PinMaps`, `OpenPinnedMaps`).
   `OpenPinnedMaps` omits `events`, so `f-api` never opens the ring
   buffer.
3. **Program entry names** — `fwl_prog`, legacy `fw_prog`, and
   `fwl_stage_<N>` + the `fwl_stages` prog_array.
4. **Devmap naming** — `"fwl_devmap_" + dest_zone`, built by string
   concatenation in `src/bpf_loader.cc:470` to match an emitter-side
   convention. **Nothing validates the two agree.**
5. **Bundle manifest schema** — written by `fwl/fwl/cli.py`, read by
   three functions in the daemon.
6. **Byte order** — the BPF program stores network-order addresses but
   host-order ports into `RuleKey`. The JSON path copies integers
   straight through with no conversion. This convention is documented
   nowhere.

### Known drift worth probing

These came out of a survey of the current tree and are starting points,
not conclusions — verify before reporting any as a bug.

- The compiler writes `"version": "0.4"` (a *schema* version) into the
  manifest; `ApplyBundle` copies it into `ReloadResult.version`, which
  `include/f/reload.h:35` documents as a timestamp like
  `"20260414T200000Z"`. So the daemon may report every bundle as
  version "0.4".
- **The compiler appears never to emit `rules.json`, `main.bpf.o`, or
  `has_program`.** If so, `ApplyBundle`'s entire single-program branch
  is unreachable for a real v0.4 bundle and is exercised only by
  hand-written test fixtures.
- `Cmd::kReloadProg` (=4) is sent by the CLI (`adapters/cli/src/
  transport.cc:541`, and by `HandleCommit`) but **`HandleRequest` has
  no case for it** — it would hit `default: unknown command`.
- The wire protocol is described two ways: `include/f/protocol.h`
  defines length-prefixed flat structs, but every live path uses
  `[1 byte Cmd][UTF-8 JSON]` over ZMQ. The `Cmd` enum is re-declared by
  value in `transport.cc:32` rather than included, so the two copies
  can diverge silently.
- `kGetCounters`/`kClearCounters` iterate 256 entries; the `counters`
  map declares 10000.
- The legacy BPF program passes a *match-tier* index as the counter
  index, while `kGetRules` pairs counters with rules by iteration
  order. These do not agree.

## 4. What the daemon's tests cover — and what they do not

Roughly 101 gtest cases across 11 files. **The two shell scripts in
`tests/system/` are not registered with CTest**, so nothing runs them
automatically.

Covered: struct ABI, the wire-protocol serialisers, the config-file
grammar, watcher mechanics, conntrack GC *guard conditions*, the BPF
object path resolver, `ApplyBundle` failure modes, a real
compile-and-load integration test, `BPF_PROG_RUN` against the legacy
program, HTML fragments, CLI adapter metadata.

**Not covered at all** — this is the hunting ground:

- `LoadZoneBundle` / `DetachZoneBundle` / `ResolveZoneEntryProgram` —
  zero tests. The header claims a netns system test covers them; that
  script lives in the *compiler's* tree, not the daemon's, and the
  planning doc says plainly that `LoadZoneBundle()` is
  "syntax-verified only".
  `hone bundle-check` covers the *compiler's* half of this contract —
  it performs the same shared-pin-root open on the emitted objects and
  asserts what must and must not be shared across zones — but it does
  not execute a line of `bpf_loader.cc`. A green bundle-check says the
  artifacts are loadable together; it says nothing about the daemon
  code that loads them.
- `EngineInit` / `EngineRun` / `EngineStop` — no test builds an engine
  and runs the control loop.
- `HandleRequest` — **every ZMQ command dispatch path is untested**,
  including the JSON `kApplyConfig` decode. This is exactly where the
  `kReloadProg` gap hides.
- `ApplyConfig` — no direct test; the XDP tests write maps by hand.
- `src/api.cc` — no route is exercised by any test.
- `src/slow_path.cc` — the ring-buffer consumer and its allow-everything
  handler are entirely unverified.
- `adapters/cli/src/transport.cc` — 983 lines doing ZMQ, map reads,
  file I/O and subprocess work, with no tests.
- `ReplaceXdp` / `SwapXdpEverywhere` / `LoadProgramFromPath` — the
  zero-drop hot-swap primitive itself.
- Conntrack *eviction* against a populated map; counter aggregation
  across CPUs; anything multi-packet or stateful in the daemon.

## 5. What past bugs actually looked like

Worth internalising, because they rhyme.

**From the Phase-2 soak — all three in daemon hard-coded contracts.**
The integration boundary, not the packet path.

**From hardware validation — seven, six invisible in software:**

1. Non-IP frames reached unconditional actions: a program with no field
   references skipped the parse prelude *including the non-IP early
   out*, so a `redirect` re-emitted the switch's own BPDUs. veth pairs
   generate no BPDUs, so no netns test could produce it.
2. Multi-zone bundles could not load at all — per-zone private maps
   pinned under one bundle-global name. Equal-sized zones "would have
   been worse: silent cross-wiring of slot meanings."
3. "Hot" reload was an outage — detach-then-attach left a policy-off
   window plus a multi-second PHY reset. veths don't reset, so it was
   invisible in netns.
4. The file watcher was never started. `WatcherInit`/`ReloadFromSource`
   existed and were unit-tested; `fd` never called them, and the
   `watch:` block in `fd.yaml` was dead config.
5. geoip had no production data path — the emitter declared the LPM
   tries and nothing populated them outside the test runner, so every
   `geoip()` rule silently matched nothing.
6. masquerade had no source address — nothing wrote `fwl_nat_cfg`.
7. The `bpf(2)` syscall number was hardcoded to the x86_64 value.

Note the shape of 4, 5 and 6: **a component that exists, is unit
tested, and is never wired up.** Nothing in a per-packet test can see
that. Grepping for "who calls this?" can.

Two hardware facts that no software test reproduces: igb only
initialises XDP TX queues when the *target* interface has a program
attached, so a redirect into a program-less zone is silently dropped;
and the i350 strips 802.1Q in hardware before XDP, so `pkt.vlan_id`
can never match without `ethtool -K rxvlan off`.

## 6. The standard this project holds itself to

From `ANTI_STUB.md`: **"if you can describe a test that passes with
`return XDP_PASS`, the test doesn't prove anything."** Define done as
behaviour a stub cannot produce.

From `TESTING_STRATEGY.md`: four layers — unit, three-oracle corpus,
hone adversarial, system tests — and "if a cell in this matrix is
empty, the feature is not done. No exceptions." It names **L4 system
testing as the biggest gap**, and specs ~30 scenarios (`test_hot_reload`,
`test_cold_boot`, `test_non_ip`, `test_zone_redirect`, …) that do not
exist.

## 7. Where to hunt

Ranked by how unexamined the ground is:

1. **Wiring.** For each component, ask who calls it. Four of the ten
   known historical bugs were "exists, tested, never called". This is
   a grep-and-read exercise and it has the best track record of
   anything on this list.
2. **The daemon/compiler contracts in §3.** Read what the compiler
   emits and what the daemon expects, and compare them directly. The
   manifest keys, the map names, the devmap naming convention, the byte
   order. Nothing validates any of these agree.
3. **`HandleRequest` dispatch.** Untested, and one command is already
   suspected missing.
4. **Reload under load, and cold boot.** Both are named in the testing
   strategy as required scenarios and neither has a test.
5. **The slow path.** It allows everything today.

A note on evidence. Most of this surface has no oracle — you cannot
run a `.pkt` case against `HandleRequest`. Reading two sides of a
contract and showing they disagree **is** evidence, and a citation of
both files is a complete finding. Do not weaken a real structural
finding by trying to force it into a packet test.
