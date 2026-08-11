"""Planted-defect selftest — proves the harness can fail."""
from .engine import MutantResult, SelftestReport, run_selftest
from .mutations import CATALOGUE, Mutation, by_id

__all__ = [
  "CATALOGUE",
  "MutantResult",
  "Mutation",
  "SelftestReport",
  "by_id",
  "run_selftest",
]
