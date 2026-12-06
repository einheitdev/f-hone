"""Shared test setup.

The knowledge index keeps its muninn files under the user's state
directory and may load an embedding model from the user's cache. A
test run must touch neither: every test gets a state directory of its
own, and embeddings stay off unless a test injects an embedder.
"""
from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _isolated_knowledge_index(tmp_path_factory, monkeypatch):
  """Point the knowledge index at a throwaway directory."""
  state = tmp_path_factory.mktemp("hone-state")
  monkeypatch.setenv("XDG_STATE_HOME", str(state))
  monkeypatch.delenv("HONE_KB_INDEX_DIR", raising=False)
  monkeypatch.delenv("HONE_KB_BACKEND", raising=False)
  monkeypatch.setenv("HONE_KB_EMBEDDINGS", "off")
