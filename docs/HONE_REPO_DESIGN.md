# hone — Adversarial Security Harness

## Repository Design

This document specifies the repo layout, components, and startup path for `hone`, the adversarial AI security harness for FWL programs. See `F_SECURITY_HARNESS.md` for the full vision; this document is the implementation plan.

## Three Repos

```
github.com/KRuskowski/fwl               # the compiler (exists)
github.com/KRuskowski/hone          # this repo — the harness tooling
github.com/KRuskowski/f-knowledge-base   # findings, misses, patterns, corpus
```

**fwl** is the compiler. The harness calls it via subprocess (`fwl compile`, `fwl interpret`) and imports its packet builder for BPF_PROG_RUN. The harness does not modify the compiler; it exercises it.

**hone** is the tooling: controller, agent pods, the knowledge index, discovery strategies. Python. Depends on `fwl` being installed.

**f-knowledge-base** is a data repo. Markdown findings, `.pkt` corpus files, pattern docs. No code. Version-controlled, diffable, publishable. The harness reads from it (via the knowledge index) and writes to it (new findings, new corpus entries). The public-facing security website renders from this repo.

Keeping the knowledge base separate means:
- Operators can fork it for their own deployments without forking the harness code
- The knowledge base has its own access control (you might want outside contributors for pattern review)
- The harness can be pointed at any knowledge base directory — local clone, remote, or empty for first run
- Git history of the knowledge base is pure data; no code churn mixed in

## hone Repo Layout

```
hone/
├── README.md
├── pyproject.toml                      # packaging, deps
├── Makefile                            # convenience targets
│
├── harness/
│   ├── __init__.py
│   ├── cli.py                          # entry points: hone fuzz|hunt|index|report
│   │
│   ├── controller/
│   │   ├── __init__.py
│   │   ├── scheduler.py                # round scheduling, budget tracking
│   │   ├── dispatcher.py               # pod lifecycle management
│   │   └── watcher.py                  # git hook / inotify on .fw files
│   │
│   ├── agents/
│   │   ├── __init__.py
│   │   ├── pod.py                      # agent pod: hypothesis → test → execute → classify
│   │   ├── hypothesis.py               # LLM prompt construction for hypothesis generation
│   │   ├── packet_craft.py             # hypothesis → .pkt file via LLM + scapy
│   │   ├── classifier.py              # oracle results → finding | miss classification
│   │   └── prompts/
│   │       ├── hypothesis_system.txt   # system prompt for hypothesis generation
│   │       ├── packet_craft_system.txt # system prompt for packet crafting
│   │       ├── pattern_abstraction.txt # system prompt for periodic pattern extraction
│   │       └── self_critique.txt       # system prompt for meta-review
│   │
│   ├── oracles/
│   │   ├── __init__.py
│   │   ├── interpreter.py             # calls fwl interpret, parses output
│   │   ├── bpf_runner.py              # calls fwl's BPF_PROG_RUN harness
│   │   └── spec_checker.py            # protocol spec validation (RFC-based)
│   │
│   ├── strategies/
│   │   ├── __init__.py
│   │   ├── oracle_divergence.py       # strategy 1: random packets, compare oracles
│   │   ├── boundary_probing.py        # strategy 2: deterministic boundary testing
│   │   ├── hypothesis_driven.py       # strategy 3: LLM hypothesis generation
│   │   ├── differential_spec.py       # strategy 4: compare against reference parsers
│   │   ├── stateful_chains.py         # strategy 5: multi-packet attack sequences
│   │   └── regression.py              # strategy 6: run corpus, no discovery
│   │
│   ├── kb/
│   │   ├── __init__.py
│   │   ├── index.py                   # in-memory BM25 index: the floor that always works
│   │   ├── muninn_index.py            # the same interface on muninn (embedded engine, vectors)
│   │   ├── embed.py                   # local embedding model (fastembed), optional
│   │   ├── factory.py                 # open_index(): muninn if it can, BM25 if not
│   │   ├── context.py                 # prior knowledge for the hunt prompt
│   │   └── server.py                  # MCP tools the hunt agent calls
│   │
│   ├── knowledge/
│   │   ├── __init__.py
│   │   ├── finding.py                 # Finding dataclass, markdown serialization
│   │   ├── miss.py                    # Miss dataclass, markdown serialization
│   │   ├── pattern.py                 # Pattern dataclass, markdown serialization
│   │   ├── writer.py                  # write finding/miss/pattern to knowledge base dir
│   │   └── reader.py                  # read + parse from knowledge base dir
│   │
│   └── reporting/
│       ├── __init__.py
│       ├── console.py                 # terminal output for findings
│       ├── github_issues.py           # auto-open issues for confirmed bugs
│       └── stats.py                   # cost tracking, bugs-per-month, coverage
│
├── docker/
│   ├── Dockerfile.harness             # harness + deps (no BPF — for controller + agents)
│   ├── Dockerfile.bpf                 # BPF execution env (ubuntu + clang + CAP_BPF)
│   └── docker-compose.yml             # harness + bpf runner (never built; the index needs no service)
│
├── config/
│   └── harness.yaml                   # default configuration
│
├── tests/
│   ├── test_classifier.py
│   ├── test_indexer.py
│   ├── test_hypothesis.py
│   ├── test_pod_loop.py
│   └── fixtures/
│       ├── sample_finding.md
│       ├── sample_miss.md
│       └── sample_fw/
│           └── simple_firewall.fw
│
└── scripts/
    ├── reindex_knowledge_base.sh      # full reindex (now: `hone index --full`)
    └── install_hooks.sh               # install git hooks in knowledge base repo
```

## f-knowledge-base Repo Layout

```
f-knowledge-base/
├── README.md
├── findings/
│   └── (empty initially — harness populates)
├── misses/
│   └── (empty initially)
├── patterns/
│   └── (empty initially)
├── corpus/
│   └── (seeded from fwl's existing 62-case corpus)
├── triage/
│   ├── fixed/
│   ├── false-positive/
│   ├── wontfix/
│   └── duplicate/
├── stats/
│   └── (harness writes summary stats here)
├── meta/
│   └── (agent self-critique output, scheduler tuning)
└── hooks/
    └── post-commit                    # optional: `hone index` (every hunt syncs anyway)
```

## Dependencies

```toml
# pyproject.toml [project.dependencies]
[project]
name = "hone"
requires-python = ">=3.11"

dependencies = [
  "anthropic",               # Claude API for agent pods
  "pyyaml",                  # .pkt and config parsing
  "scapy",                   # packet construction for hypothesis testing
  # optional extras, see pyproject.toml:
  #   index    = muninn-vectordb   (embedded search engine)
  #   semantic = index + fastembed (local embedding model)
  "rich",                    # terminal output
  "click",                   # CLI framework
  "watchdog",                # filesystem watching for .fw changes
  "gitpython",               # knowledge base git operations
]

[project.optional-dependencies]
dev = [
  "pytest",
  "pytest-cov",
]
```

The harness assumes `fwl` is installed and on PATH (the FWL compiler from the `fwl` repo). It calls `fwl compile`, `fwl interpret`, and `fwl test` as subprocesses.

For BPF_PROG_RUN execution, the harness needs either:
- A local machine with CAP_BPF (the dev VM you already have running)
- A remote BPF execution service (SSH to the VM, run there)
- The Docker BPF container with `--privileged`

## Configuration

```yaml
# config/harness.yaml

# Knowledge base location
knowledge_base:
  path: ../f-knowledge-base            # local clone
  auto_commit: true                     # commit findings/misses automatically
  auto_push: false                      # don't push to remote without review

# FWL compiler
fwl:
  binary: fwl                           # on PATH
  # or: binary: /home/karl/fwl/.venv/bin/fwl

# BPF execution
bpf:
  mode: local                           # local | ssh | docker
  # For ssh mode:
  # ssh_host: worker@192.168.122.47
  # ssh_key: ~/.ssh/id_ed25519_targets
  # For docker mode:
  # image: hone-bpf:latest

# Knowledge index (as built: environment variables, not this file)
#   HONE_KB_BACKEND     auto | muninn | bm25
#   HONE_KB_INDEX_DIR   default ~/.local/state/hone/kb-index/<kb>-<hash>
#   HONE_KB_EMBEDDINGS  off = keyword ranking only
#   HONE_EMBED_CACHE    default ~/.cache/hone/embeddings
# Embedding model: BAAI/bge-small-en-v1.5 (384 dimensions), pinned by
# revision in harness/kb/embed.py, run locally through fastembed.

# Agent configuration
agents:
  model: claude-sonnet-4-20250514
  max_tokens: 4096
  pods: 4                              # parallel agent pods
  budget_per_round: 50                  # max API calls per pod per round
  round_timeout: 300                    # seconds per round

# Discovery strategy weights (sum to 100)
strategies:
  oracle_divergence: 15
  boundary_probing: 25
  hypothesis_driven: 30
  differential_spec: 10
  stateful_chains: 15
  regression: 5                         # always runs, weight is for discovery time allocation

# Budget
budget:
  daily_api_limit: 500                  # max Claude API calls per day
  daily_cost_limit: 50.00               # USD, estimated from token usage
  alert_threshold: 0.8                  # warn at 80% of daily limit

# Targets — .fw files to test
targets:
  - path: ../fwl/examples/*.fw          # glob
  - path: ../fwl/tests/corpus/*.fw      # compiler's own test programs
  # Future: customer rule repos
```

## CLI Interface

```bash
# Install
pip install -e .

# Commands
hone fuzz [--strategy boundary_probing] [--target path.fw] [--rounds 10]
  # Deterministic fuzzing — no LLM, no API cost
  # Boundary probing, oracle divergence with random packets, regression

hone hunt [--pods 4] [--budget 50] [--target path.fw]
  # LLM-assisted discovery — hypothesis generation, context retrieval, full loop
  # This is the expensive one

hone regress [--corpus path/to/corpus/]
  # Run the full regression corpus — no discovery, just verification
  # CI target

hone index --kb ../f-knowledge-base [--full] [--index-dir DIR] [--no-embeddings]
  # Build or update the knowledge index (muninn)
  # --full: drop the collection and rebuild from scratch
  # Default: incremental, only files whose content hash changed

hone report [--format console|json|markdown] [--since 7d]
  # Summary of findings, coverage, cost
  # Reads from the knowledge base

hone abstract [--min-findings 5]
  # Run the pattern abstraction pass
  # Reads all findings, proposes pattern documents, writes drafts to knowledge base

hone critique [--round-id X]
  # Run the self-critique pass on a completed round
  # Writes meta-knowledge to knowledge base
```

## The Agent Pod Loop (Detail)

This is the core of `hone hunt`. Each pod runs this loop:

```python
class AgentPod:
  def run_round(self, target_fw: Path, budget: int):
    # 1. Load target
    source = target_fw.read_text()
    compiled_c = self.fwl_compile(target_fw)  # .bpf.c output

    # 2. Retrieve context from the knowledge index
    features = self.extract_features(source)  # protocols, builtins, patterns
    context = self.index.relevant(
      protocols=features.protocols,
      builtins=features.builtins,
      exclude_status=["false-positive", "duplicate"],
      limit=20,
    )

    # 3. Generate hypotheses
    for i in range(budget):
      hypothesis = self.llm_generate_hypothesis(
        source=source,
        compiled_c=compiled_c,
        context=context,
        past_hypotheses=self.round_hypotheses,  # avoid repeats within round
      )

      if hypothesis.is_duplicate(context.past_misses):
        self.record_skip(hypothesis, reason="already_tested")
        continue

      # 4. Craft test packet from hypothesis
      pkt_file = self.llm_craft_packet(hypothesis)

      # 5. Execute against oracles
      interp_result = self.oracle_interpret(target_fw, pkt_file)
      bpf_result = self.oracle_bpf(target_fw, pkt_file)

      # 6. Classify
      if interp_result != bpf_result:
        # Oracle divergence — compiler bug
        finding = self.create_finding(
          hypothesis, pkt_file, interp_result, bpf_result,
          classification="compiler_bug",
        )
        self.kb.write_finding(finding)
        self.kb.write_corpus(pkt_file)

      elif interp_result != hypothesis.expected:
        # Both oracles agree, but disagree with hypothesis
        miss = self.create_miss(hypothesis, interp_result)
        self.kb.write_miss(miss)

      elif interp_result == hypothesis.expected:
        # Hypothesis confirmed — but what does "confirmed" mean?
        # If hypothesis.expected was "bug behavior", this IS a bug
        if hypothesis.expects_bug:
          finding = self.create_finding(
            hypothesis, pkt_file, interp_result, bpf_result,
            classification=hypothesis.bug_class,
          )
          self.kb.write_finding(finding)
          self.kb.write_corpus(pkt_file)
        else:
          # Hypothesis was "this should work correctly" and it does
          # Not interesting — skip
          pass

      self.round_hypotheses.append(hypothesis)
```

## The Knowledge Index

The first design put a search server here: a container, a core, a managed schema. It was built, it was never running when a hunt needed it, and it has been removed. The index is now in-process, in two layers (`harness/kb/`):

1. **In-memory BM25** over the parsed markdown. No dependency, rebuilt at every start. This is the floor.
2. **[muninn](https://github.com/KRuskowski/muninn)**, an embedded vector database and full-text engine, when its package is installed. No server: a directory of files, by default `~/.local/state/hone/kb-index/<kb>-<hash>`, outside the knowledge-base repository.

One muninn collection holds the knowledge base:

| Field | Kind | Notes |
|---|---|---|
| id | string | the document's path inside the kb (unique; the frontmatter `id` need not be) |
| `title`, `summary`, `body` | text, `english` analyzer | `body` is the whole searchable text: muninn scores a document's best field, not the sum |
| `type` | keyword | finding, miss, pattern, theory, triage |
| `severity`, `layer`, `status`, `source_file` | keyword | |
| `protocol`, `builtins`, `pattern_tags` | keyword, list-valued | a list matches when any element matches |
| `created` | integer | epoch seconds; muninn has no date type |
| vector | 384 × float32, cosine, exact | only in the collection built with the embedding model |
| `doc_id`, `content_hash` | payload, not filterable | the frontmatter id; the hash that makes indexing incremental |

A muninn schema is fixed when the collection is created, and a collection with a vector field requires a vector on every document. So the collection name carries a schema version and the embedding model (`kb_v1_baai_bge_small_en_v1_5_<revision>_384`), and a text-only collection (`kb_v1_text`) exists beside it for processes that have no model. Changing the schema means bumping `SCHEMA_VERSION` in `harness/kb/muninn_index.py`; the old collections are dropped at the next write and the new one is built from the markdown.

Dimension 384 is `BAAI/bge-small-en-v1.5`, run locally through `fastembed` (ONNX, CPU) and pinned by revision.

## Indexing Pipeline

```
knowledge base git repo
     │
     │  every hunt, every `hone kb search`, or `hone index`
     │
     ▼
  Parse every .md file, hash its bytes
     │
     ├─ Compare hashes with the collection (one read-only scan)
     ├─ Nothing changed? Done, nothing is written.
     ├─ Embed the changed documents: title + summary + body
     │
     ▼
  One atomic muninn write, then a flush
     │
     ├─ upsert changed documents by id
     └─ delete documents whose file is gone
```

There is no hook to install and nothing to keep running: whoever opens the index brings it in step first. The markdown is the source of truth; the index directory can be deleted at any time.

Front-matter format in knowledge base markdown files:

```markdown
---
id: finding/2026-04-18-wg-truncate
type: finding
protocol: [wg, udp]
builtins: [wg_valid_size]
severity: medium
layer: builtin
pattern_tags: [claimed-vs-actual-length]
status: fixed
source_file: examples/wg_relay.fw
created: 2026-04-18
---

# 2026-04-18-wg-truncate

## Summary
wg_valid_size accepts type-1 packets of 148 bytes even when...
```

The front-matter is YAML between `---` markers (standard Jekyll/Hugo convention). The indexer parses it, extracts the fields, computes the embedding from the title, the summary section and the body, and writes the document to the muninn collection.

## Startup Path

### Week 1: Infrastructure

- Create both repos (`hone`, `f-knowledge-base`)
- Set up pyproject.toml with dependencies
- `hone index` command: parse knowledge base markdown → knowledge index
- Seed `f-knowledge-base/corpus/` from fwl's existing 62 test cases
- Verify: index round-trips (write markdown → index → query → get it back)

### Week 2: Deterministic Fuzzing

- `hone fuzz` with strategy: boundary_probing
- Oracle wrappers: call `fwl interpret` and parse output
- Oracle wrappers: call BPF_PROG_RUN on the VM via SSH
- Finding/miss writers: create markdown, commit to knowledge base
- Run against fwl's example programs
- Goal: find at least one real boundary issue (there will be one)

### Week 3: Regression Runner

- `hone regress` runs the full corpus
- Exits non-zero if any test fails
- Wire into CI (GitHub Actions or local pre-push hook)
- Fast enough to run on every commit (should be seconds for 62 cases)

### Week 4: LLM Agent Pod

- `hone hunt` with one pod
- Hypothesis generation prompt with context from the knowledge index
- Packet craft prompt → `.pkt` file
- Oracle execution → classification → finding or miss
- End-to-end: one hypothesis, tested, classified, written to knowledge base
- Budget tracking: count API calls, estimate cost

### Week 5+: Scale and Harden

- Multi-pod parallel execution
- Strategy rotation (scheduler picks strategy based on weights)
- Pattern abstraction pass (`hone abstract`)
- Self-critique pass (`hone critique`)
- GitHub issue auto-creation for confirmed findings
- Cost reporting (`hone report`)

## Relationship to fwl_test_agent.py

`fwl_test_agent.py` (the tool you just built) generates test cases for the FWL compiler's own test suite during language development. It's a developer tool that lives in the `fwl` repo.

`hone` tests programs written in FWL — user firewalls, G-generated rules, fleet policies. It finds bugs in the programs, in the compiler, and in built-ins. It's an infrastructure service that runs continuously.

They share:
- The `.pkt` file format
- The oracle mechanism (interpreter + BPF_PROG_RUN)
- The Claude API for test generation

They differ in:
- Scope: `fwl_test_agent` tests the language; `hone` tests everything
- Lifecycle: `fwl_test_agent` runs when you're developing; `hone` runs 24/7
- Knowledge: `fwl_test_agent` is stateless; `hone` accumulates institutional knowledge in the knowledge base
- Human in the loop: `fwl_test_agent` generates tests you review; `hone` triages autonomously and escalates findings

The corpus generated by `fwl_test_agent` can be seeded into `f-knowledge-base/corpus/` as the initial regression baseline. The harness benefits from those tests; they become the floor.

## Cost Estimate (Phase 1-2)

| Component | Monthly cost | Notes |
|---|---|---|
| Knowledge index (muninn) | $0 | In-process, a directory of files |
| Embedding model | $0 | Local model, CPU inference |
| Claude API (fuzz) | $0 | Deterministic strategies, no LLM |
| Claude API (hunt) | $50-150 | 4 pods × ~100 calls/day × $0.01-0.03/call |
| BPF VM | $0 | Already running (fwl-test VM) |
| Knowledge base hosting | $0 | GitHub repo |
| Total | $50-150/month | |

Phase 1 (deterministic fuzzing) costs nothing beyond compute time. Phase 2 (LLM-assisted) adds the API cost. The knowledge base starts paying back in Phase 2 by reducing duplicate hypotheses.
