"""Severity rubric.

The SIEM has no CRITICAL level, so CRITICAL is encoded as SIEM "High" plus a
"[CRITICAL]" title prefix. Two hard rules live here:

1. Only deterministic rules may raise CRITICAL. The hourly AI review is capped
   at HIGH, whatever the model says.
2. The AI review may only ADD incidents. It can never lower, change or close
   an existing one.
"""
from __future__ import annotations

from .model import Incident

LEVELS = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]          # ascending
CRITICAL_PREFIX = "[CRITICAL] "
_SIEM = {"CRITICAL": "High", "HIGH": "High", "MEDIUM": "Medium", "LOW": "Low"}


def rank(level: str) -> int:
    return LEVELS.index(level)


def to_siem(level: str, title: str) -> tuple[str, str]:
    """Return (siem_severity, title) for a rubric level."""
    if level not in _SIEM:
        raise ValueError(f"unknown level {level!r}")
    title = title.removeprefix(CRITICAL_PREFIX)
    if level == "CRITICAL":
        title = CRITICAL_PREFIX + title
    return _SIEM[level], title


def level_of(inc: Incident) -> str:
    """Recover the rubric level from what the SIEM stores."""
    if inc.severity == "High":
        return "CRITICAL" if inc.title.startswith(CRITICAL_PREFIX) else "HIGH"
    return {"Medium": "MEDIUM", "Low": "LOW"}.get(inc.severity, "LOW")


def cap_for_source(level: str, source: str) -> str:
    """AI-review findings never exceed HIGH."""
    if source == "ai_review" and rank(level) > rank("HIGH"):
        return "HIGH"
    return level


class AIReviewViolation(Exception):
    """Raised when the AI review tries to do anything but add an incident."""


def apply_ai_review(existing: dict, proposal: dict) -> Incident | None:
    """Accept an AI-review proposal only if it ADDS a new incident.

    `existing` maps incident id -> Incident. A proposal is a dict with
    action ("add" | anything else), id, title, level, rule, identity.
    """
    if proposal.get("action") != "add":
        raise AIReviewViolation(f"AI review may only add incidents, not {proposal.get('action')!r}")
    if proposal["id"] in existing:
        raise AIReviewViolation("AI review may not modify an existing incident")
    level = cap_for_source(proposal["level"], "ai_review")
    sev, title = to_siem(level, proposal["title"])
    return Incident(id=proposal["id"], title=title, severity=sev,
                    rule=proposal.get("rule", "ai_review"),
                    identity=proposal.get("identity", ""), source="ai_review",
                    tags=["ai-review"])
