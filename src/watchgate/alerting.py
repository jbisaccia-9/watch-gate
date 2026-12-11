"""Alert routing: dedupe, acknowledgement, and CRITICAL repeats.

- CRITICAL: card + email at once, then repeat every 15 min until acknowledged
  (capped, so a forgotten alert does not page forever).
- HIGH: card + email once.
- MEDIUM -> daily summary; LOW -> weekly summary.
- Any incident id seen in the last 60 min is not sent again (dedupe).
- Every owner always gets email; owners the chat bot can't reach get the
  fallback card instead of the bot card.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Dict, List, Set

from .model import Incident
from .severity import level_of

DEDUPE = timedelta(minutes=60)
REPEAT = timedelta(minutes=15)
MAX_REPEATS = 8


@dataclass
class Delivery:
    time: datetime
    incident_id: str
    level: str
    channel: str      # bot_card | fallback_card | email
    owner: str
    repeat: int = 0


@dataclass
class Router:
    owners: List[str]
    bot_reachable: Set[str]
    log: List[Delivery] = field(default_factory=list)
    daily: List[Incident] = field(default_factory=list)
    weekly: List[Incident] = field(default_factory=list)
    _last_sent: Dict[str, datetime] = field(default_factory=dict)
    _acked: Set[str] = field(default_factory=set)
    _pending_critical: Dict[str, tuple] = field(default_factory=dict)  # id -> (incident, repeats)

    def _send(self, inc: Incident, now: datetime, repeat: int = 0) -> None:
        lvl = level_of(inc)
        for o in self.owners:
            card = "bot_card" if o in self.bot_reachable else "fallback_card"
            self.log.append(Delivery(now, inc.id, lvl, card, o, repeat))
            self.log.append(Delivery(now, inc.id, lvl, "email", o, repeat))
        self._last_sent[inc.id] = now

    def on_incident(self, inc: Incident, now: datetime) -> None:
        lvl = level_of(inc)
        if lvl in ("MEDIUM", "LOW"):
            queue = self.daily if lvl == "MEDIUM" else self.weekly
            if all(q.id != inc.id for q in queue):      # summaries dedupe by id too
                queue.append(inc)
            return
        last = self._last_sent.get(inc.id)
        if last is not None and now - last < DEDUPE:
            return
        self._send(inc, now)
        if lvl == "CRITICAL" and inc.id not in self._acked:
            self._pending_critical[inc.id] = (inc, 0)

    def acknowledge(self, inc_id: str) -> None:
        self._acked.add(inc_id)
        self._pending_critical.pop(inc_id, None)

    def tick(self, now: datetime) -> None:
        """Called by the repeat timer: re-send un-acked CRITICALs every 15 min."""
        for inc_id, (inc, n) in list(self._pending_critical.items()):
            if now - self._last_sent[inc_id] >= REPEAT:
                if n >= MAX_REPEATS:
                    self._pending_critical.pop(inc_id); continue
                self._send(inc, now, n + 1)
                self._pending_critical[inc_id] = (inc, n + 1)
