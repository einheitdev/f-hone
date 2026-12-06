"""Searchable knowledge base — index, theories, and the MCP surface."""
from .factory import BACKENDS, default_index_dir, open_index
from .index import Doc, Hit, KnowledgeIndex
from .theories import STATUSES, TheoryDraft, theory_path, write_theory

__all__ = [
  "BACKENDS",
  "STATUSES",
  "Doc",
  "Hit",
  "KnowledgeIndex",
  "TheoryDraft",
  "default_index_dir",
  "open_index",
  "theory_path",
  "write_theory",
]
