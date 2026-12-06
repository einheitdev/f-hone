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
| Knowledge index on muninn (`hone index`, hybrid search) | working, optional |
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
.venv/bin/pip install -e '.[dev,fuzz,semantic]'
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
    kb/                     Knowledge index (muninn or BM25), served over MCP
    clustering/             Are recent findings all one kind? (loop 6)
    knowledge/              Finding/Miss/Pattern dataclasses + markdown IO
    reporting/              Console + GitHub issue reporters
  config/                   harness.yaml
  tests/                    Unit + fixtures
```

## The knowledge index

The knowledge base is markdown in its own repository. What makes it searchable is an index, and there are two: the hunt, its `kb` tools and `hone kb search` all get one from `harness/kb/factory.py:open_index` and do not know which.

- **In-memory BM25** (`harness/kb/index.py`). Pure Python, no dependency, built from the markdown at every start. It always works, and it is what you get without the extras below.
- **[muninn](https://github.com/KRuskowski/muninn)** (`harness/kb/muninn_index.py`). An embedded search engine: it runs inside the hone process and keeps its files in a directory; there is no server. It adds stemming, filters on the frontmatter, and, with the embedding model, hybrid search: a query is ranked by its words and by its meaning at once, so "packets slip past the default drop rule" finds the finding that calls it "ARP early-out overrides default drop".

Solr is gone. There is no container to run and no schema to set up.

```sh
pip install -e '.[index]'      # muninn only: keyword ranking with stemming
pip install -e '.[semantic]'   # muninn + fastembed: hybrid search
hone index --kb ../f-knowlege-base          # build or update; fetches the model once
hone index --kb ../f-knowlege-base --full   # rebuild from nothing
hone kb search --kb ../f-knowlege-base ipv6 bypasses default drop
```

`hone index` is never required. Every hunt and every `hone kb search` brings the index in step when it starts: documents whose content hash changed are written again, removed ones deleted, and an unchanged knowledge base costs one read-only scan (about 10 ms for 86 documents). `hone index` exists for two things: `--full`, and fetching the embedding model, which is the only time hone touches the network for this. The model is `BAAI/bge-small-en-v1.5` (384 dimensions, ONNX on the CPU, about 65 MB), pinned by revision in `harness/kb/embed.py`. Documents and queries are embedded on this machine and never leave it.

Where things live, and how to change it:

| Variable | Meaning | Default |
|---|---|---|
| `HONE_KB_BACKEND` | `auto`, `muninn` or `bm25` (also `--kb-backend` on `hone hunt`, `--backend` on `hone kb search`) | `auto` |
| `HONE_KB_INDEX_DIR` | directory of the muninn index (also `--index-dir`) | `~/.local/state/hone/kb-index/<kb>-<hash>` |
| `HONE_KB_EMBEDDINGS` | `off` ranks by keywords only | on when the model is there |
| `HONE_EMBED_CACHE` | where the embedding model is cached | `~/.cache/hone/embeddings` |

The index directory is derived data and is deliberately outside the knowledge-base repository. Delete it whenever you like.

Nothing about the index can fail a hunt. Each of these is one line on stderr and the hunt carries on:

| Situation | What searches |
|---|---|
| muninn not installed | in-memory BM25 |
| index directory unusable, locked past the wait, or damaged | in-memory BM25 |
| `fastembed` not installed, or the model never fetched | muninn, keywords only |
| the query cannot be embedded | muninn, keywords only, for that query |

Several hone processes (a hunt, a soak cycle, a `hone kb search`) share one index directory. muninn allows one writer or any number of readers, so hone never keeps it open: each search opens it read-only and closes it again (0.2 ms), and a write holds it for milliseconds.

`hone kb clusters` reads the stored vectors and reports whether recent findings are all the same kind (loop 6 of `docs/HONE_SELF_IMPROVEMENT.md`). It measures; nothing acts on it yet, see `harness/clustering/__init__.py`.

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
