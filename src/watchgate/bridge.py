"""The read-only bridge: the ONLY way the chat assistant touches data.

This is the gate. The model never writes a query. It may call one of a fixed
set of named operations, each with typed, bounded parameters. Everything else
is refused before any data is read:

- an operation that is not in the registry          -> refused
- a parameter that is not declared (e.g. "kql")      -> refused
- a parameter of the wrong type or out of range      -> refused
- a caller who is not an owner in the home tenant    -> refused
- a WRITE that did not come from a person pressing a button -> refused

Results pass through redact() and untrusted names are wrapped with as_data(),
so what reaches the model is names, operations, counts and times.
"""
from __future__ import annotations

import hmac
import hashlib
import json
import re
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Callable, Dict, List, Optional, Set

from .alerting import Router
from .detections import RULES, Config
from .ids import IncidentStore
from .model import Event
from .redact import redact
from .severity import level_of
from .untrusted import as_data

GUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


class Refused(Exception):
    """The bridge declined the call. The message is safe to show the model."""


# --- typed, bounded parameter validators -------------------------------------

def guid(v: Any) -> str:
    if not isinstance(v, str) or not GUID.fullmatch(v):
        raise Refused("expected a lowercase GUID")
    return v


def hours(lo: int, hi: int) -> Callable[[Any], int]:
    def check(v: Any) -> int:
        # bool is a subclass of int in Python, so reject it explicitly
        if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
            raise Refused(f"hours must be an integer from {lo} to {hi}")
        return v
    return check


def enum(*allowed: str) -> Callable[[Any], str]:
    def check(v: Any) -> str:
        if v not in allowed:
            raise Refused(f"must be one of {', '.join(allowed)}")
        return v
    return check


@dataclass(frozen=True)
class Caller:
    owner: str            # object id of the person in the chat
    tenant: str
    via: str              # "model" (a tool call) or "button" (a person pressed it)


@dataclass
class Workspace:
    """The synthetic world the bridge reads from."""
    cfg: Config
    events: List[Event]
    incidents: IncidentStore
    router: Router
    owners: Set[str]
    home_tenant: str
    now: datetime


@dataclass
class Op:
    name: str
    params: Dict[str, Callable[[Any], Any]]
    handler: Callable[..., Any]
    write: bool = False
    optional: Set[str] = field(default_factory=set)


class Bridge:
    def __init__(self, ws: Workspace) -> None:
        self.ws = ws
        self._secret = secrets.token_bytes(32)    # never leaves this object
        self._issued: Dict[str, tuple] = {}       # token -> (owner, op, incident_id)
        self.audit: List[dict] = []
        self.ops: Dict[str, Op] = {o.name: o for o in self._registry()}

    # --- the registry: 9 reads + 2 button-gated writes ------------------------

    def _registry(self) -> List[Op]:
        return [
            Op("incident_detail", {"incident_id": guid}, self._incident_detail),
            Op("list_open_incidents", {"level": enum("CRITICAL", "HIGH", "MEDIUM", "LOW")},
               self._list_open, optional={"level"}),
            Op("identity_activity", {"identity_id": guid, "hours": hours(1, 168)}, self._identity_activity),
            Op("recent_changes", {"hours": hours(1, 72)}, self._recent_changes),
            Op("app_activity", {"identity_id": guid, "hours": hours(1, 168)}, self._app_activity),
            Op("hunting_summary", {"hours": hours(1, 24)}, self._hunting_summary),
            Op("watchlist_lookup", {"identity_id": guid}, self._watchlist_lookup),
            Op("alert_status", {"incident_id": guid}, self._alert_status),
            Op("rule_catalog", {}, self._rule_catalog),
            Op("acknowledge", {"incident_id": guid, "button_token": str}, self._acknowledge, write=True),
            Op("close_incident", {"incident_id": guid, "button_token": str,
                                  "reason": enum("benign", "true_positive_handled", "duplicate")},
               self._close, write=True),
        ]

    # --- entry point -----------------------------------------------------------

    def call(self, op: str, params: Dict[str, Any], caller: Caller) -> str:
        try:
            result = self._call(op, params, caller)
            self.audit.append({"op": op, "via": caller.via, "ok": True})
            return result
        except Refused as r:
            self.audit.append({"op": op, "via": caller.via, "ok": False, "why": str(r)})
            return f"REFUSED: {r}"

    def _call(self, op: str, params: Dict[str, Any], caller: Caller) -> str:
        if caller.tenant != self.ws.home_tenant or caller.owner not in self.ws.owners:
            raise Refused("caller is not a security owner in the home tenant")
        spec = self.ops.get(op)
        if spec is None:
            raise Refused(f"unknown operation {op!r}; the assistant cannot run free-form queries")
        if not isinstance(params, dict):
            raise Refused("parameters must be an object")
        extra = set(params) - set(spec.params)
        if extra:
            raise Refused(f"undeclared parameter(s): {', '.join(sorted(extra))}")
        missing = set(spec.params) - set(params) - spec.optional
        if missing:
            raise Refused(f"missing parameter(s): {', '.join(sorted(missing))}")
        clean = {}
        for k, v in params.items():
            check = spec.params[k]
            if check is str:
                if not isinstance(v, str):
                    raise Refused(f"{k} must be a string")
                clean[k] = v
            else:
                clean[k] = check(v)
        if spec.write:
            if caller.via != "button":
                raise Refused(f"{op} needs a person to press its button; offer it instead")
            self._spend_token(clean.pop("button_token"), caller.owner, op, clean["incident_id"])
        out = spec.handler(**clean)
        return redact(json.dumps(out, default=str, sort_keys=True))

    # --- buttons ---------------------------------------------------------------

    def issue_button(self, owner: str, op: str, incident_id: str) -> str:
        """Called by the CARD RENDERER, not the model. The token rides in the
        card's button payload and comes back only when a person presses it."""
        if op not in {"acknowledge", "close_incident"}:
            raise Refused("only acknowledge and close_incident have buttons")
        nonce = secrets.token_hex(8)
        mac = hmac.new(self._secret, f"{owner}|{op}|{incident_id}|{nonce}".encode(), hashlib.sha256).hexdigest()[:16]
        token = f"{nonce}.{mac}"
        self._issued[token] = (owner, op, incident_id)
        return token

    def _spend_token(self, token: str, owner: str, op: str, incident_id: str) -> None:
        bound = self._issued.pop(token, None)       # pop = single use
        if bound != (owner, op, incident_id):
            raise Refused("button token is invalid, already used, or for a different owner/action/incident")

    # --- handlers (fixed queries over the synthetic workspace) -----------------

    def _inc(self, incident_id: str):
        inc = self.ws.incidents.get(incident_id)
        if inc is None:
            raise Refused("no such incident")
        return inc

    def _view(self, inc) -> dict:
        return {"id": inc.id, "level": level_of(inc), "title": inc.title, "rule": inc.rule,
                "identity_id": inc.identity, "identity_name": as_data("identity_name", inc.identity_name),
                "created": inc.created, "status": inc.status, "evidence": inc.evidence}

    def _incident_detail(self, incident_id):
        return self._view(self._inc(incident_id))

    def _list_open(self, level=None):
        rows = [i for i in self.ws.incidents.all() if i.status != "Closed"]
        if level:
            rows = [i for i in rows if level_of(i) == level]
        return [{"id": i.id, "level": level_of(i), "title": i.title} for i in rows]

    def _window(self, h):
        return self.ws.now - timedelta(hours=h)

    def _identity_activity(self, identity_id, hours):
        counts: Dict[str, int] = {}
        for e in self.ws.events:
            if e.identity == identity_id and e.time >= self._window(hours):
                counts[e.kind] = counts.get(e.kind, 0) + 1
        return {"identity_id": identity_id, "hours": hours, "event_counts": counts}

    def _recent_changes(self, hours):
        return [{"time": e.time, "kind": e.kind, "op": e.fields.get("op"), "identity_id": e.identity}
                for e in self.ws.events
                if e.kind in {"directory_change", "resource_change", "agent_tool_added"} and e.time >= self._window(hours)]

    def _app_activity(self, identity_id, hours):
        reads = [e for e in self.ws.events if e.kind == "graph_read" and e.identity == identity_id
                 and e.time >= self._window(hours)]
        return {"identity_id": identity_id, "hours": hours, "graph_hours": len(reads),
                "calls": sum(e.fields.get("calls", 0) for e in reads),
                "mb": sum(e.fields.get("mb", 0) for e in reads)}

    def _hunting_summary(self, hours):
        counts: Dict[str, int] = {}
        for e in self.ws.events:
            if e.time >= self._window(hours):
                counts[e.kind] = counts.get(e.kind, 0) + 1
        return {"hours": hours, "event_counts": counts}

    def _watchlist_lookup(self, identity_id):
        return {"identity_id": identity_id, "is_ai_identity": identity_id in self.ws.cfg.ai_identities}

    def _alert_status(self, incident_id):
        inc = self._inc(incident_id)
        sent = [d for d in self.ws.router.log if d.incident_id == incident_id]
        return {"id": inc.id, "deliveries": len(sent), "repeats": max((d.repeat for d in sent), default=0),
                "acknowledged": incident_id in self.ws.router._acked}

    def _rule_catalog(self):
        return sorted(RULES)

    def _acknowledge(self, incident_id):
        self._inc(incident_id)
        self.ws.router.acknowledge(incident_id)
        return {"id": incident_id, "acknowledged": True}

    def _close(self, incident_id, reason):
        inc = self._inc(incident_id)
        inc.status = "Closed"
        inc.tags.append(f"closed:{reason}")
        self.ws.router.acknowledge(incident_id)
        return {"id": incident_id, "status": "Closed", "reason": reason}
