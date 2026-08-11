"""Planted-defect selftest — proves the harness can fail."""
from . import coverage
from .coverage import FEATURES, CorpusCoverage
from .engine import MutantResult, SelftestReport, run_selftest
from .mutations import CATALOGUE, Mutation, by_id

__all__ = [
  "CATALOGUE",
  "FEATURES",
  "CorpusCoverage",
  "MutantResult",
  "Mutation",
  "SelftestReport",
  "by_id",
  "coverage",
  "run_selftest",
]
