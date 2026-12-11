"""Deterministic incident ids: what makes scheduled checks idempotent.

A scheduled check may run twice over overlapping windows (retries, lookback
overlap). Hashing (signal, identity, place, day) into a fixed GUID means the
second run computes the SAME id, does a GET, finds it, and stops: one incident
per signal per identity per place per day, however often the job runs.
"""
from __future__ import annotations

import hashlib
import uuid
from datetime import date

from .model import Incident


def incident_id(signal: str, identity: str, place: str = "", day: date | None = None) -> str:
    # sha256 -> first 16 bytes -> GUID text. uuid.UUID(bytes=...) just formats
    # the bytes as 8-4-4-4-12 hex; it is a stable name, not a random id.
    key = "|".join([signal, identity.lower(), place, day.isoformat() if day else ""])
    return str(uuid.UUID(bytes=hashlib.sha256(key.encode()).digest()[:16]))


class IncidentStore:
    """In-memory stand-in for the SIEM incidents API (GET / PUT by id)."""

    def __init__(self) -> None:
        self._by_id: dict[str, Incident] = {}
        self.puts = 0

    def get(self, inc_id: str) -> Incident | None:     # 404 -> None
        return self._by_id.get(inc_id)

    def put(self, inc: Incident) -> None:
        self.puts += 1
        self._by_id[inc.id] = inc

    def all(self) -> list[Incident]:
        return list(self._by_id.values())

    def raise_once(self, inc: Incident) -> bool:
        """GET first; PUT only on 404. Returns True if a new incident was created."""
        if self.get(inc.id) is not None:
            return False
        self.put(inc)
        return True
