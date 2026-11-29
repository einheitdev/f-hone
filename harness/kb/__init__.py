"""Searchable knowledge base — index, theories, and the MCP surface."""
from .index import Doc, Hit, KnowledgeIndex
from .theories import STATUSES, TheoryDraft, theory_path, write_theory

__all__ = [
  "STATUSES",
  "Doc",
  "Hit",
  "KnowledgeIndex",
  "TheoryDraft",
  "theory_path",
  "write_theory",
]
