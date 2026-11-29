# hone

Adversarial AI security harness for FWL programs. Runs continuously against
the FWL compiler and the firewall rules it produces, looking for bugs in
three layers: user rule programs, the compiler itself, and built-ins.

Sister project to [`fwl`](https://github.com/KRuskowski/fwl) (the compiler)
and [`f-knowledge-base`](https://github.com/KRuskowski/f-knowledge-base)
(the findings/corpus/patterns repo). See `docs/HONE_REPO_DESIGN.md` and
`docs/F_SECURITY_HARNESS.md` for the full design.

## Status

| Subsystem | Status |
|---|---|
| Knowledge writer/reader (markdown + YAML frontmatter) | working |
| Oracle wrappers (subprocess to `fwl`) | working |
| `hone regress` (run a corpus, report) | working |
| `hone fuzz` (deterministic strategies) | working — 6 strategies |
| `hone selftest` (planted defects; can the harness fail?) | working |
| `hone corpus-coverage` / `corpus-mint` | working |
| `hone soak` / `soak-report` (one cycle, systemd-driven) | working |
| `hone hunt` + `hone kb` (agent with a searchable memory) | working |
| Solr index + indexing pipeline | superseded by `harness/kb` |
| Docker compose for the stack | not implemented |

**Read this before believing a green run.** The BPF oracle needs
`BPF_PROG_RUN`, which needs root wherever
`kernel.unprivileged_bpf_disabled` is set — and a skipped oracle does
not fail a case. Unprivileged, `fwl test` prints "N/N cases passed"
while a single oracle agrees with itself. `hone soak` refuses to start
in that state; `hone selftest` reports it in red; the fuzz runner
counts such cases as `oracle_unavailable`, never as agreement. Run
anything that claims to be evidence as root.

`hone selftest` is the command that makes the rest worth reading: it
plants known defects in the compiler one at a time and reports which
ones the corpus catches. If it cannot fail, nothing else here is
evidence.

## Install

```sh
python3 -m venv .venv
.venv/bin/pip install -e '.[dev,fuzz]'
.venv/bin/pip install -e ../f/fwl   # so the generator tests can run
```

Requires `fwl` (the compiler) installed and on PATH. By default `hone`
looks for `fwl` in `$PATH`; override with `--fwl-bin`.

## Quick start

```sh
# What can this corpus even observe? Instant, no privilege needed.
hone corpus-coverage --corpus ../f/fwl/tests/corpus

# Can the harness fail? (root: the BPF oracle must actually run)
sudo hone selftest --fwl-src ../f/fwl \
  --corpus ../f/fwl/tests/corpus --corpus ../f-knowlege-base/corpus

hone regress --corpus ../f/fwl/tests/corpus/
hone --help
```

## Layout

```
hone/
  harness/                  Python package
    cli.py                  Click entry points
    controller/             Daemon, scheduler, dispatcher (deferred)
    agents/                 Agent pod loop, prompts (deferred)
    oracles/                Subprocess wrappers around `fwl`
    strategies/             Discovery strategies + the runner
    selftest/               Planted defects, and what a corpus can see
    soak/                   One soak cycle + the daily digest
    kb/                     In-process knowledge index, served over MCP
    retrieval/              Solr client + indexer (superseded by kb/)
    knowledge/              Finding/Miss/Pattern dataclasses + markdown IO
    reporting/              Console + GitHub issue reporters
  config/                   harness.yaml + Solr schema
  docker/                   Dockerfiles + compose (deferred)
  tests/                    Unit + fixtures
  scripts/                  Setup / reindex helpers
```

## Relationship to `fwl-test-agent`

`fwl-test-agent` (in the FWL repo) generates test cases for the FWL
compiler's own development corpus. It's a developer tool: stateless,
runs when you're working on the language.

`hone` is the long-running production harness. It tests user rule
programs *and* the compiler, accumulates institutional knowledge in a
git-backed knowledge base, and produces a regression corpus that grows
monotonically over time. The `.pkt` format and the oracle mechanism are
shared; everything else is different.

## Authentication

Like `fwl-test-agent`, `hone` uses [`claude-code-sdk`](https://pypi.org/project/claude-code-sdk/)
so LLM calls are authenticated through your existing Claude Code session
(subscription) rather than an API key.
