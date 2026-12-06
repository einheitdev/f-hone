"""What a hunt is told before it starts.

This replaced a Solr query. The property that must survive the
replacement: every document Solr would have returned for a target
(lists all its protocols and built-ins, not triaged out, newest first)
still reaches the prompt. What is new sits in front of that list.
"""
from __future__ import annotations

import pytest

from harness.agents import pod
from harness.agents.features import extract
from harness.kb.context import prior_items, target_query
from harness.kb.index import KnowledgeIndex

from .kb_fakes import sample_kb, write_doc

_TARGET = """\
# SSH brute force protection: saturating token bucket
@xdp(eth0)
allow if pkt.proto == tcp and pkt.dst_port == 22 and rate_limit(5, 60)
default drop
"""


@pytest.fixture
def kb(tmp_path):
  return sample_kb(tmp_path / "kb")


@pytest.fixture
def target(tmp_path):
  path = tmp_path / "ssh_guard.fw"
  path.write_text(_TARGET, encoding="utf-8")
  return path


def _ids(items, why=None):
  return [i["id"] for i in items if why is None or i["why"] == why]


def test_the_query_is_built_from_what_the_target_says(target):
  query = target_query(
    _TARGET, extract(_TARGET), name=target.stem, focus="nat-bypass",
  )
  words = query.split()
  assert words[:2] == ["nat", "bypass"]
  for expected in ("ssh", "guard", "tcp", "rate_limit", "pkt.dst_port",
                   "saturating", "bucket"):
    assert expected in words, expected
  assert len(words) == len({w.lower() for w in words})


def test_the_query_is_bounded():
  source = "# " + " ".join(f"word{i}" for i in range(500))
  assert len(target_query(source, extract(source)).split()) == 60


def test_everything_the_solr_query_returned_still_arrives(kb, target):
  """tcp + rate_limit, minus duplicates, newest first."""
  index = KnowledgeIndex.load(kb)
  items = prior_items(index, target, closest=0)
  assert _ids(items) == ["finding/rl"]
  assert items[0] == {
    "id": "finding/rl", "type": "finding", "severity": "high",
    "pattern_tags": ["bucket-math"], "why": "surface",
    "summary": (
      "The rate_limit bucket overflow lets a flood through after the "
      "counter wraps."
    ),
  }


def test_the_surface_list_is_newest_first_and_skips_triaged_out(
  kb, tmp_path
):
  plain = tmp_path / "plain.fw"
  plain.write_text("allow if pkt.proto == tcp\n", encoding="utf-8")
  items = prior_items(KnowledgeIndex.load(kb), plain, closest=0)
  # finding/geo is tcp too, but its status is `duplicate`.
  assert _ids(items) == ["finding/vlan", "miss/ct", "finding/rl"]


def test_the_closest_documents_lead_and_are_not_repeated(kb, target):
  items = prior_items(KnowledgeIndex.load(kb), target)
  closest = _ids(items, "closest")
  # The pattern says "token bucket that saturates": no tcp in its
  # frontmatter, so the surface filter alone would never show it.
  assert "pattern/bucket" in closest
  assert "finding/geo" not in _ids(items)
  assert len(_ids(items)) == len(set(_ids(items)))
  assert [i["why"] for i in items] == sorted(
    (i["why"] for i in items), key=("closest", "surface").index
  )


def test_rows_caps_the_total(kb, target):
  for n in range(3):
    write_doc(kb, "findings", f"2026-07-0{n + 1}-x.md", {
      "id": f"finding/x{n}", "protocol": "[tcp]",
      "builtins": "[rate_limit]",
    }, "Token bucket refill arithmetic.")
  items = prior_items(KnowledgeIndex.load(kb), target, rows=3, closest=2)
  assert len(items) == 3
  assert len(_ids(items, "closest")) == 2


def test_a_focus_alone_selects_by_text(kb):
  items = prior_items(KnowledgeIndex.load(kb), None, focus="vlan-tagged")
  assert _ids(items) == ["finding/vlan"]
  assert items[0]["why"] == "closest"


def test_no_target_and_no_focus_is_no_briefing(kb, tmp_path):
  index = KnowledgeIndex.load(kb)
  assert prior_items(index, None) == []
  assert prior_items(index, tmp_path) == []


def test_the_same_briefing_comes_from_muninn(kb, target, tmp_path):
  pytest.importorskip("muninn_db")
  from harness.kb.factory import open_index
  index = open_index(kb, backend="muninn", index_dir=tmp_path / "idx")
  assert index.backend == "muninn-bm25"
  want = prior_items(KnowledgeIndex.load(kb), target, closest=0)
  assert prior_items(index, target, closest=0) == want
  assert "pattern/bucket" in _ids(prior_items(index, target), "closest")


def test_the_prompt_marks_which_items_were_ranked_by_similarity(
  kb, target
):
  text = pod._format_context(prior_items(KnowledgeIndex.load(kb), target))
  assert "- [pattern] pattern/bucket  (closest)" in text
  assert "- [finding] finding/rl" in text
  assert "severity=high" in text and "patterns=bucket-math" in text
  system = pod.build_system_prompt(None, [])
  assert "hunting fresh ground" in system
