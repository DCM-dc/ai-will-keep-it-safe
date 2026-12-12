"""AWKS — AI Will Keep It Safe.

A dependency-free (stdlib only) safety engine for AI agents:
  * scanner        — signature scan of files (hidden instructions, exfil, ads, ...)
  * skill_auditor  — verdict for a skill/plugin before installing it
  * command_guard  — ALLOW / ASK / DENY for a shell command before running it
  * fingerprint    — what kind of (AI-written) repository this is
  * baseline       — incremental state so repeat checks stay cheap
"""
from .util import VERSION

__all__ = ["VERSION"]
