"""The hunt's system prompt must actually contain what it claims to.

`--focus` was reported as "does not steer the surface" on the strength
of one hunt drifting off-topic. That conclusion was wrong twice over:
the prompt did reach the model, and the focus it named
(`conntrack-poisoning`) is itself written almost entirely about NAT
mapping poisoning — so the "drift" was the focus working as written.

A knob that silently does nothing and a knob whose content is wrong
need opposite fixes, and nothing distinguished them. These tests pin
the mechanical half so only the content question is ever left open.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from harness.agents import pod

_PROMPT_DIR = Path(pod.__file__).parent / "prompts"
_FOCUSES = sorted(p.stem for p in _PROMPT_DIR.glob("*.md"))


def test_there_is_at_least_one_focus():
  assert _FOCUSES, "no focus prompts on disk"


@pytest.mark.parametrize("focus", _FOCUSES)
def test_focus_text_reaches_the_system_prompt(focus):
  """Every line of the focus file must be in the assembled prompt."""
  body = (_PROMPT_DIR / f"{focus}.md").read_text(encoding="utf-8")
  prompt = pod.build_system_prompt(focus, [])
  missing = [
    line for line in body.splitlines()
    if line.strip() and line not in prompt
  ]
  assert not missing, f"{focus}: {len(missing)} line(s) dropped"


@pytest.mark.parametrize("focus", _FOCUSES)
def test_focus_leads_the_prompt(focus):
  """Scope first, general method after.

  Appended at the end the focus sat between the workflow and the
  prior-knowledge dump, reading as an afterthought.
  """
  prompt = pod.build_system_prompt(focus, [])
  assert prompt.startswith("# THE ONE RULE THAT IS NOT OPTIONAL")
  assert prompt.index("SCOPE OF THIS HUNT") < prompt.index("Workflow")


def test_recording_rule_leads_every_prompt():
  """It slipped to 44% in when the focus block was hoisted, and the
  next hunt recorded zero theories."""
  for focus in [None, *_FOCUSES]:
    prompt = pod.build_system_prompt(focus, [])
    assert prompt.startswith("# THE ONE RULE THAT IS NOT OPTIONAL"), focus
    assert prompt.index("record_theory") < len(prompt) // 5, (
      f"{focus}: recording rule buried"
    )


def test_no_focus_still_builds_a_usable_prompt():
  prompt = pod.build_system_prompt(None, [])
  assert "SCOPE OF THIS HUNT" not in prompt
  assert "Prior Knowledge" in prompt
  assert "ORACLE STATUS" in prompt


def test_unknown_focus_fails_loudly():
  """Silently hunting unfocused would look like a focused hunt that
  found nothing."""
  with pytest.raises(FileNotFoundError):
    pod.build_system_prompt("no-such-focus", [])


def test_oracle_status_is_always_stated():
  prompt = pod.build_system_prompt(None, [])
  assert "ORACLE STATUS" in prompt


# --- what a hunt actually persisted ----------------------------------
# `record_theory` returns a refusal to the agent on a conflict, an
# unknown id or a bad status, and the hunt summary counted those calls
# exactly like successful ones. The first daemon-wiring hunt made 18
# calls and left 3 documents; the summary said 18.

def test_fingerprints_notice_a_new_theory(tmp_path):
  theories = tmp_path / "theories"
  theories.mkdir()
  before = pod._theory_fingerprints(tmp_path)
  (theories / "t.md").write_text("x", encoding="utf-8")
  after = pod._theory_fingerprints(tmp_path)
  assert before == {}
  assert set(after) == {"t.md"}


def test_fingerprints_notice_a_changed_theory(tmp_path):
  theories = tmp_path / "theories"
  theories.mkdir()
  doc = theories / "t.md"
  doc.write_text("x", encoding="utf-8")
  before = pod._theory_fingerprints(tmp_path)
  doc.write_text("xy", encoding="utf-8")
  after = pod._theory_fingerprints(tmp_path)
  assert before["t.md"] != after["t.md"]


def test_fingerprints_ignore_lock_files(tmp_path):
  # A refused write leaves its .lock behind and no document. Counting
  # locks would make a failed write look like a successful one.
  theories = tmp_path / "theories"
  theories.mkdir()
  (theories / "t.md.lock").write_text("", encoding="utf-8")
  assert pod._theory_fingerprints(tmp_path) == {}


def test_fingerprints_survive_a_missing_theories_dir(tmp_path):
  assert pod._theory_fingerprints(tmp_path) == {}


def test_the_prompt_tells_the_agent_to_declare_a_red_reproducer():
  """The tool exists; the agent has to be told what it is for.

  A hunt that writes a reproducer and no declaration costs the next
  cycle its entire detection number, and it has happened twice. The
  gate makes it recoverable; this line is what makes it avoidable.
  """
  prompt = pod.build_system_prompt(None, [])
  assert "mcp__kb__declare_red" in prompt
  # And it must say why, not just what — an instruction with no cost
  # attached is the first thing an agent under budget pressure drops.
  assert "detection number" in prompt


def test_the_prompt_says_declaring_is_not_a_way_to_hide_a_failure():
  """Otherwise the fix for one defect installs another: a hunt that
  declares everything it writes never goes red and never files a
  finding."""
  prompt = pod.build_system_prompt(None, [])
  assert "withdrawn" in prompt
  assert "UNATTRIBUTED" in prompt
