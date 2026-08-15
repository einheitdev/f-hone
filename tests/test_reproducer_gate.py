"""The gate that closes the reproducer-without-declaration loop.

Two failures have to stay loud and neither may be traded for the
other: an UNDECLARED red case (which costs the next cycle its whole
detection number) and a DECLARED case that passes (which excuses the
next real failure of that case). Most of what follows is about the
second one — it is what stops the first fix from becoming a way to
make inconvenient failures disappear.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import pytest

from harness import reproducers as rp


@dataclass(frozen=True)
class FakeVerdict:
  """The two fields the gate reads off a `CaseVerdict`."""
  passed: bool
  oracles: dict


def _green(**extra):
  return FakeVerdict(True, {"interpreter": "pass", "bpf": "pass", **extra})


def _red(**extra):
  return FakeVerdict(False, {"interpreter": "fail", "bpf": "fail", **extra})


def _unverified():
  """Passed, but the second oracle never ran — the workstation case."""
  return FakeVerdict(True, {"interpreter": "pass", "bpf": "skip"})


@pytest.fixture()
def kb(tmp_path: Path) -> Path:
  (tmp_path / "corpus" / "from_hunt").mkdir(parents=True)
  (tmp_path / "findings").mkdir()
  return tmp_path


def _write_case(kb: Path, name: str, body: str = "name: x\n") -> Path:
  path = kb / "corpus" / "from_hunt" / name
  path.write_text(body, encoding="utf-8")
  return path


# --- parsing the declarations -----------------------------------------

def test_known_red_entries_parse_with_and_without_attribution():
  """The historical format still reads; the new one carries a finding.

  Every entry written before the gate existed names its finding in the
  prose ABOVE the line, which nothing can check. Those must keep
  parsing as declarations — just as declarations whose reason is not
  machine-readable, which is what they are.
  """
  text = (
    "# a comment\n"
    "old_style.pkt\n"
    "new_style.pkt  # finding/2026-08-15-something\n"
    "gate_written.pkt  # UNATTRIBUTED\n"
    "\n"
  )
  assert rp.parse_known_red(text) == {
    "old_style.pkt": None,
    "new_style.pkt": "finding/2026-08-15-something",
    "gate_written.pkt": rp.UNATTRIBUTED,
  }


def test_a_commented_out_entry_is_not_a_declaration():
  """Withdrawal has to actually withdraw."""
  assert rp.parse_known_red("# was_declared.pkt  # finding/x\n") == {}


# --- classification ----------------------------------------------------

def test_a_red_case_with_no_declaration_is_the_defect():
  outcomes = rp.classify(
    ["corpus/from_hunt/a.pkt"], {"a.pkt": _red()}, {}
  )
  assert [o.status for o in outcomes] == [rp.RED_UNDECLARED]


def test_a_red_case_that_is_declared_is_fine():
  outcomes = rp.classify(
    ["corpus/from_hunt/a.pkt"], {"a.pkt": _red()},
    {"a.pkt": "finding/x"},
  )
  assert [o.status for o in outcomes] == [rp.RED_DECLARED]
  assert not outcomes[0].is_problem


def test_a_declared_case_that_passes_is_the_other_defect():
  """The mirror of the first, and it must not be quietly tolerated.

  A declaration that does not describe a failure excuses the next real
  failure of that case. The corpus engine already reports this a cycle
  later as a stale entry; the gate reports it at the moment the
  declaration is written.
  """
  outcomes = rp.classify(
    ["corpus/from_hunt/a.pkt"], {"a.pkt": _green()},
    {"a.pkt": "finding/x"},
  )
  assert [o.status for o in outcomes] == [rp.GREEN_DECLARED]
  assert outcomes[0].is_problem


def test_a_pass_with_the_bpf_oracle_skipped_is_not_green():
  """One oracle is not a verdict.

  This is the whole reason the gate ships its cases to the box with
  root: `truncated_v4_ethertype_only.pkt` asserts `bpf_action: drop`,
  and a corpus run that cannot execute BPF_PROG_RUN reports the BPF
  oracle as `skip` — which does not fail a case. A gate that read a
  skip as a pass would withdraw a correct declaration.
  """
  outcomes = rp.classify(
    ["corpus/from_hunt/a.pkt"], {"a.pkt": _unverified()},
    {"a.pkt": "finding/x"},
  )
  assert [o.status for o in outcomes] == [rp.UNVERIFIED]
  assert not outcomes[0].is_problem


def test_a_failure_no_oracle_produced_is_not_a_red_case(kb: Path):
  """A verdict with no oracle in it is not a verdict about the program.

  Found by running the gate for real: `resolve_fwl_bin` picked a
  months-old `fwl` off PATH, which answers every modern case with
  `loader error -- unrecognized builder expression`. Every case
  "failed". A gate that read that as red would have declared the
  entire corpus against a toolchain problem — the exact move this
  module exists to make impossible.
  """
  _write_case(kb, "a.pkt")
  outcomes = rp.classify(
    ["corpus/from_hunt/a.pkt"],
    {"a.pkt": FakeVerdict(False, {"loader": "error"})},
    {},
  )
  assert [o.status for o in outcomes] == [rp.NOT_RUN]
  _, actions = rp.resolve(kb, outcomes)
  assert actions == []
  assert rp.load_declarations(kb) == {}


def test_a_case_that_never_ran_is_reported_as_broken_not_as_green():
  """A .pkt that does not load is neither evidence nor a passing test."""
  outcomes = rp.classify(["corpus/from_hunt/a.pkt"], {}, {})
  assert [o.status for o in outcomes] == [rp.NOT_RUN]
  assert outcomes[0].is_problem


# --- resolving ---------------------------------------------------------

def test_resolve_declares_an_undeclared_red_case(kb: Path):
  _write_case(kb, "a.pkt")
  outcomes = rp.classify(
    ["corpus/from_hunt/a.pkt"], {"a.pkt": _red()}, {}
  )
  resolved, actions = rp.resolve(kb, outcomes)
  assert len(actions) == 1
  assert rp.load_declarations(kb) == {"a.pkt": rp.UNATTRIBUTED}
  assert resolved[0].finding == rp.UNATTRIBUTED
  # And the entry says, in the file, that it asserts nothing.
  body = rp.known_red_path(kb).read_text(encoding="utf-8")
  assert "NOTHING IN THIS KNOWLEDGE BASE NAMES THIS CASE" in body


def test_resolve_attributes_to_a_finding_that_names_the_case(kb: Path):
  """A hunt that filed the finding has already said what the case is for."""
  _write_case(kb, "a.pkt")
  (kb / "findings" / "2026-08-15-thing.md").write_text(
    "---\nid: thing\n---\nReproduced by a.pkt in the hunt corpus.\n",
    encoding="utf-8",
  )
  outcomes = rp.classify(
    ["corpus/from_hunt/a.pkt"], {"a.pkt": _red()}, {}
  )
  resolved, _ = rp.resolve(kb, outcomes)
  assert resolved[0].finding == "finding/2026-08-15-thing"
  assert rp.load_declarations(kb) == {
    "a.pkt": "finding/2026-08-15-thing"
  }


def test_resolve_withdraws_a_declaration_for_a_passing_case(kb: Path):
  _write_case(kb, "a.pkt")
  rp.known_red_path(kb).write_text(
    "# prose about the finding\na.pkt  # finding/x\n", encoding="utf-8"
  )
  outcomes = rp.classify(
    ["corpus/from_hunt/a.pkt"], {"a.pkt": _green()},
    {"a.pkt": "finding/x"},
  )
  _, actions = rp.resolve(kb, outcomes)
  assert len(actions) == 1
  assert rp.load_declarations(kb) == {}
  body = rp.known_red_path(kb).read_text(encoding="utf-8")
  # Withdrawn, not deleted: the line stays on the record, commented,
  # with the reason beside it.
  assert "WITHDRAWN by the reproducer gate" in body
  assert "a.pkt  # finding/x" in body


def test_resolve_never_touches_the_case_file(kb: Path):
  """The gate edits KNOWN_RED and nothing else.

  A reproducer that fails is evidence. Deleting or moving one to get a
  green baseline would delete the evidence, which is the failure this
  whole file is written to avoid making easier.
  """
  path = _write_case(kb, "a.pkt", "name: keep me\n")
  outcomes = rp.classify(
    ["corpus/from_hunt/a.pkt"], {"a.pkt": _red()}, {}
  )
  rp.resolve(kb, outcomes)
  assert path.read_text(encoding="utf-8") == "name: keep me\n"


def test_an_unverified_case_is_never_declared_or_withdrawn(kb: Path):
  """The gate refuses to act on a verdict it does not have.

  Declaring an unproven case manufactures evidence; withdrawing on a
  single-oracle pass destroys it. Both are worse than saying so.
  """
  _write_case(kb, "a.pkt")
  rp.known_red_path(kb).write_text("a.pkt  # finding/x\n", encoding="utf-8")
  outcomes = rp.classify(
    ["corpus/from_hunt/a.pkt"], {"a.pkt": _unverified()},
    {"a.pkt": "finding/x"},
  )
  _, actions = rp.resolve(kb, outcomes)
  assert actions == []
  assert rp.load_declarations(kb) == {"a.pkt": "finding/x"}


# --- the gate end to end -----------------------------------------------

def _verifier(verdicts: dict, *, bpf_ran: bool = True):
  def verify(files):
    return verdicts, "fake oracle", bpf_ran
  return verify


def test_the_gate_only_answers_for_what_this_hunt_wrote(kb: Path):
  """A standing declaration is not re-litigated every cycle."""
  _write_case(kb, "old.pkt")
  gate = rp.Gate(kb)
  _write_case(kb, "new.pkt")
  recon = gate.close(_verifier({"new.pkt": _green(), "old.pkt": _red()}))
  assert [o.name for o in recon.outcomes] == ["new.pkt"]
  assert recon.ok


def test_the_gate_declares_and_still_goes_red(kb: Path):
  """Declaring buys the next cycle its measurement, not this hunt silence."""
  gate = rp.Gate(kb)
  _write_case(kb, "new.pkt")
  recon = gate.close(_verifier({"new.pkt": _red()}))
  assert not recon.ok
  assert [o.status for o in recon.problems] == [rp.RED_UNDECLARED]
  assert rp.load_declarations(kb) == {"new.pkt": rp.UNATTRIBUTED}


def test_a_rewritten_case_counts_as_written(kb: Path):
  """Editing a green case into a red one is the same omission."""
  path = _write_case(kb, "a.pkt", "name: v1\n")
  gate = rp.Gate(kb)
  path.write_text("name: v2, now failing\n", encoding="utf-8")
  recon = gate.close(_verifier({"a.pkt": _red()}))
  assert [o.status for o in recon.outcomes] == [rp.RED_UNDECLARED]


def test_a_degraded_gate_says_so_once_and_withdraws_nothing(kb: Path):
  """Without the second oracle the gate has one verdict, not two."""
  rp.known_red_path(kb).write_text("a.pkt  # finding/x\n", encoding="utf-8")
  gate = rp.Gate(kb)
  _write_case(kb, "a.pkt")
  recon = gate.close(
    _verifier({"a.pkt": _unverified()}, bpf_ran=False)
  )
  assert recon.degraded
  assert "DEGRADED" in recon.summary()
  assert rp.load_declarations(kb) == {"a.pkt": "finding/x"}


def test_a_hunt_that_wrote_nothing_produces_no_summary(kb: Path):
  """No cases written is not a result anyone needs to read."""
  gate = rp.Gate(kb)
  recon = gate.close(_verifier({}))
  assert recon.summary() == ""
  assert recon.ok


# --- the declare tool --------------------------------------------------

def test_declare_writes_an_attributed_entry(kb: Path):
  _write_case(kb, "a.pkt")
  wrote, message = rp.declare(kb, "a.pkt", "finding/x", "until y lands")
  assert wrote
  assert rp.load_declarations(kb) == {"a.pkt": "finding/x"}
  assert "until y lands" in rp.known_red_path(kb).read_text("utf-8")
  # The tool's own answer has to say that declaring is not hiding,
  # because the agent reads this and nothing else.
  assert "withdrawn" in message


def test_declare_refuses_a_case_that_does_not_exist(kb: Path):
  wrote, message = rp.declare(kb, "ghost.pkt", "finding/x", "")
  assert not wrote
  assert "does not exist" in message
  assert rp.load_declarations(kb) == {}


def test_declare_is_idempotent(kb: Path):
  _write_case(kb, "a.pkt")
  rp.declare(kb, "a.pkt", "finding/x", "")
  wrote, message = rp.declare(kb, "a.pkt", "finding/y", "")
  assert not wrote
  assert "already declared" in message
  assert rp.load_declarations(kb) == {"a.pkt": "finding/x"}


def test_a_declared_case_that_passes_is_still_caught(kb: Path):
  """The affordance cannot be used to pre-empt the gate.

  A hunt could otherwise declare everything it writes and never go
  red. It goes red anyway: the gate re-runs the case and withdraws a
  declaration that does not describe a failure.
  """
  gate = rp.Gate(kb)
  _write_case(kb, "a.pkt")
  rp.declare(kb, "a.pkt", "finding/x", "")
  recon = gate.close(_verifier({"a.pkt": _green()}))
  assert [o.status for o in recon.problems] == [rp.GREEN_DECLARED]
  assert rp.load_declarations(kb) == {}


# --- the other automatic writer: fuzz promotion -----------------------

def test_a_promoted_divergence_declares_itself(kb: Path, tmp_path: Path):
  """The fuzz runner promotes a case BECAUSE the oracles disagreed.

  So it adds a red case to the baseline every time it runs, and the
  next selftest would refuse that baseline. This writer is the one
  that never has to guess: the finding exists, its id is in hand, and
  the reason the case is red is the reason it was promoted.
  """
  from harness.strategies.runner import _promote_to_corpus

  src = tmp_path / "cand.pkt"
  src.write_text("name: diverged\n", encoding="utf-8")
  dest = _promote_to_corpus(
    pkt_path=src, kb_root=kb, finding_id="2026-08-15-thing"
  )
  assert dest.exists()
  assert rp.load_declarations(kb) == {
    dest.name: "finding/2026-08-15-thing"
  }


def test_a_carried_back_case_brings_its_declaration(kb: Path):
  """A remote step's declaration lives in a file that already exists
  here, and `apply_kb_files` refuses to overwrite an existing file —
  rightly. Without carrying the entries separately the .pkt would
  cross the wire and its declaration would not, which is the
  undeclared red case the declaration existed to prevent."""
  from harness.soak.remote import apply_kb_files

  delta = {
    "files": [
      {"path": "corpus/from_fuzz/2026-08-15/x.pkt", "text": "name: x\n"}
    ],
    "declarations": {"x.pkt": "finding/y"},
  }
  written, problems = apply_kb_files(kb, delta)
  assert written == 1
  assert problems == []
  assert rp.load_declarations(kb) == {"x.pkt": "finding/y"}


def test_a_declaration_for_a_case_that_did_not_arrive_is_not_carried(
  kb: Path
):
  """The host's KNOWN_RED is the file of record, not a mirror of the
  VM's. An entry for a case that is not here reads as a stale
  declaration to every later run."""
  from harness.soak.remote import apply_kb_files

  written, problems = apply_kb_files(kb, {
    "files": [],
    "declarations": {"somebody_elses.pkt": "finding/y"},
  })
  assert written == 0
  assert problems == []
  assert rp.load_declarations(kb) == {}


def test_carrying_a_declaration_does_not_duplicate_an_existing_one(
  kb: Path
):
  """The host's entry wins. A remote step's copy of KNOWN_RED is a
  deployment of this file, not a second source of truth, so a case
  already declared here keeps the reason someone wrote for it."""
  from harness.soak.remote import apply_kb_files

  _write_case(kb, "x.pkt")
  rp.declare(kb, "x.pkt", "finding/original", "the reason as written")
  apply_kb_files(kb, {
    "files": [
      {"path": "corpus/from_fuzz/2026-08-15/x.pkt", "text": "name: x\n"}
    ],
    "declarations": {"x.pkt": "finding/other"},
  })
  assert rp.load_declarations(kb) == {"x.pkt": "finding/original"}
  body = rp.known_red_path(kb).read_text(encoding="utf-8")
  assert body.count("x.pkt  #") == 1
