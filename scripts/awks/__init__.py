"""AWKS — AI Will Keep It Safe.

Judgement lives in the model, not in code. This package only does the
mechanical work that would waste tokens if the model did it by hand:

  * inventory       — what exists, and what changed since last time
  * command_guard   — a reminder when a command matches a known-dangerous pattern
  * config          — the single config.json
  * rules           — loaders for data/guard-rules.json, denylist.json, allowlist.json
"""
from .util import VERSION

__all__ = ["VERSION"]
