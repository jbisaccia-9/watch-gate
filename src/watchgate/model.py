"""Plain data types shared by every module.

An Event is one row of *metadata* (who did what, when, how much). There is no
field for prompts, replies, message bodies or file contents, on purpose: the
monitor cannot leak what it never stores.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, Optional

# Event kinds the detections understand. Each maps to a real log family in the
# reference stack (sign-in logs, directory audit, activity log, AI threat
# alerts, agent audit, Graph activity, workspace liveness).
EVENT_KINDS = {
    "signin_failure",     # AI identity failed to sign in
    "ca_blocked",         # blocked by a conditional-access policy
    "directory_change",   # consent / permission / credential / owner change
    "resource_change",    # write or delete on a cloud resource
    "threat_alert",       # jailbreak / prompt-injection alert on an AI account
    "token_issued",       # identity got a token for a service (audience)
    "agent_tool_added",   # a low-code agent gained a tool or connector
    "graph_read",         # hourly roll-up of Graph calls by an identity
    "place_read",         # a read of a listed sensitive place (by drive id)
    "table_heartbeat",    # last row seen in a monitored table
    "ingestion",          # workspace ingestion as % of the daily cap
}


@dataclass(frozen=True)
class Event:
    time: datetime
    kind: str
    identity: str                 # object id (GUID) of the acting identity
    identity_name: str = ""       # display name: UNTRUSTED, anyone can set it
    fields: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.kind not in EVENT_KINDS:
            raise ValueError(f"unknown event kind: {self.kind}")


@dataclass
class Incident:
    id: str                       # deterministic GUID (see ids.py)
    title: str                    # "[CRITICAL] ..." prefix marks CRITICAL
    severity: str                 # SIEM severity: High / Medium / Low
    rule: str                     # detection that raised it
    identity: str                 # object id it is about
    identity_name: str = ""       # untrusted display name
    created: Optional[datetime] = None
    evidence: Dict[str, Any] = field(default_factory=dict)  # counts/times only
    source: str = "rule"          # "rule" (deterministic) or "ai_review"
    status: str = "New"           # New / Active / Closed
    tags: list = field(default_factory=list)
