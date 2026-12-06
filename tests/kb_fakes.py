"""Test doubles and fixtures-as-functions for the knowledge index tests."""
from __future__ import annotations

import hashlib
import re
from pathlib import Path

# Words that mean the same thing share a dimension. This is the whole
# "model": enough to make a query find a document it shares no word
# with, which is the one property of embeddings the index relies on.
_CONCEPTS = (
  ("overflow", "wraps", "wraparound", "saturates"),
  ("counter", "bucket", "tally"),
  ("vlan", "tagged", "dot1q"),
  ("conntrack", "stateful", "tracking"),
  ("geoip", "country", "geolocation"),
)
_DIM = 16


class FakeEmbedder:
  """A deterministic embedder: synonyms collide, other words hash."""

  name = "fake/concepts@test"
  dim = _DIM

  def __init__(self) -> None:
    self.calls: list[int] = []

  def _vector(self, text: str) -> list[float]:
    vec = [0.0] * _DIM
    for word in re.findall(r"[a-z0-9]+", text.lower()):
      for slot, group in enumerate(_CONCEPTS):
        if word in group:
          vec[slot] += 1.0
          break
      else:
        digest = hashlib.sha256(word.encode()).digest()
        # Weak, so only shared concepts make two texts similar.
        vec[len(_CONCEPTS) + digest[0] % (_DIM - len(_CONCEPTS))] += 0.05
    return vec

  def embed(self, texts):
    """Vectors for documents."""
    self.calls.append(len(texts))
    return [self._vector(t) for t in texts]

  def embed_query(self, text):
    """Vector for a query."""
    return self._vector(text)


def write_doc(
  root: Path, kind_dir: str, name: str, frontmatter: dict, body: str,
) -> Path:
  """Write one knowledge-base document and return its path."""
  directory = root / kind_dir
  directory.mkdir(parents=True, exist_ok=True)
  fm = "\n".join(f"{k}: {v}" for k, v in frontmatter.items())
  path = directory / name
  path.write_text(f"---\n{fm}\n---\n{body}\n", encoding="utf-8")
  return path


def sample_kb(root: Path) -> Path:
  """A small knowledge base with every field the index filters on."""
  write_doc(root, "findings", "2026-05-01-rl.md", {
    "id": "finding/rl", "status": "fixed", "severity": "high",
    "layer": "emitter", "protocol": "[tcp, udp]",
    "builtins": "[rate_limit]", "pattern_tags": "[bucket-math]",
    "created": "2026-05-01",
  }, "# rl\n\n## Summary\n\nThe rate_limit bucket overflow lets a "
     "flood through after the counter wraps.\n\n## Details\n\nMore.")
  write_doc(root, "findings", "2026-06-01-vlan.md", {
    "id": "finding/vlan", "status": "open", "severity": "medium",
    "layer": "[emitter, interpreter]", "protocol": "[tcp]",
    "builtins": "[]", "pattern_tags": "[parse-offset]",
    "created": "2026-06-01",
  }, "# vlan\n\n## Summary\n\nVLAN tagged frames bypass the port "
     "match entirely.\n")
  write_doc(root, "findings", "2026-04-01-geo.md", {
    "id": "finding/geo", "status": "duplicate", "severity": "low",
    "layer": "spec", "protocol": "[tcp]", "builtins": "[geoip]",
    "created": "2026-04-01",
  }, "# geo\n\n## Summary\n\nThe geoip lookup returns the wrong "
     "country for mapped addresses.\n")
  write_doc(root, "misses", "2026-05-15-ct.md", {
    "id": "miss/ct", "status": "ruled-out", "protocol": "[tcp]",
    "builtins": "[]", "created": "2026-05-15",
  }, "# ct\n\n## Hypothesis\n\nConntrack drops the reply packet of an "
     "established flow.\n")
  write_doc(root, "patterns", "bucket.md", {
    "id": "pattern/bucket", "status": "confirmed",
    "protocol": "[udp]", "builtins": "[rate_limit]",
    "created": "2026-05-20",
  }, "# bucket\n\n## Description\n\nArithmetic on a token bucket "
     "that saturates instead of refilling.\n")
  return root
