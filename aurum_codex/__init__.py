"""AURUM Master Codex utilities.

This package provides helpers for generating structured engineering responses
that align with the AURUM Master Codex operating rules.
"""

from .assistant import AurumResponseGenerator, load_codex_prompt

__all__ = ["AurumResponseGenerator", "load_codex_prompt"]
