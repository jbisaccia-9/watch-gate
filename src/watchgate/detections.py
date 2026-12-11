"""The detection catalog, as plain Python over synthetic events.

Each rule mirrors a KQL file in kql/ (the version you would deploy to the
SIEM). The Python versions exist so the logic is unit-tested and the demo
runs offline; the KQL versions are what a real workspace would schedule.

Every rule returns Incidents with deterministic ids, so re-running a rule over
the same data never creates duplicates (see ids.py).
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Callable, Dict, Iterable, List, Set

from . import driveid
from .ids import incident_id
from .model import Event, Incident
from .severity import to_siem
from .untrusted import looks_like_instructions


@dataclass
class Config:
    ai_identities: Set[str]                       # the watchlist (object ids)
    monitor_resource_group: str                   # the monitor's own RG
    # site prefix (driveid.site_prefix) -> (label, approved reader object ids)
    sensitive_places: Dict[str, tuple] = field(default_factory=dict)
    failure_threshold: int = 5                    # sign-in failures per hour
    bulk_floor: Dict[str, float] = field(default_factory=lambda: {"calls": 500, "mb": 50, "refused": 25})
    bulk_multiple: float = 3.0
    correlation_window: timedelta = timedelta(hours=1)
    quiet_after: timedelta = timedelta(hours=6)
    cap_warn_pct: float = 80.0


def _incident(level: str, rule: str, title: str, ev: Event, place: str = "",
              evidence: dict | None = None) -> Incident:
    sev, full_title = to_siem(level, title)
    return Incident(
        id=incident_id(rule, ev.identity, place, ev.time.date()),
        title=full_title, severity=sev, rule=rule, identity=ev.identity,
        identity_name=ev.identity_name, created=ev.time,
        evidence=evidence or {}, tags=["watch-gate", rule],
    )


def _ai(cfg: Config, events: Iterable[Event], kind: str) -> List[Event]:
    return [e for e in events if e.kind == kind and e.identity in cfg.ai_identities]


# --- Identity ---------------------------------------------------------------

def repeated_signin_failures(events, cfg):
    by_id = defaultdict(list)
    for e in _ai(cfg, events, "signin_failure"):
        by_id[e.identity].append(e)
    out = []
    for evs in by_id.values():
        evs.sort(key=lambda e: e.time)
        # sliding one-hour window: two-pointer walk over sorted times
        lo = 0
        for hi, e in enumerate(evs):
            while e.time - evs[lo].time > timedelta(hours=1):
                lo += 1
            if hi - lo + 1 >= cfg.failure_threshold:
                out.append(_incident("HIGH", "signin_failures", "Repeated sign-in failures by an AI identity",
                                     e, evidence={"failures_in_hour": hi - lo + 1}))
                break
    return out


def conditional_access_block(events, cfg):
    return [_incident("MEDIUM", "ca_blocked", "AI identity blocked by conditional access", e)
            for e in _ai(cfg, events, "ca_blocked")]


def privilege_change(events, cfg):
    out = []
    for e in events:
        target = e.fields.get("target", e.identity)
        if e.kind == "directory_change" and target in cfg.ai_identities and \
                e.fields.get("op") in {"consent", "permission", "credential", "owner"}:
            out.append(_incident("HIGH", "privilege_change",
                                 f"{e.fields['op'].title()} change on an AI identity", e,
                                 place=e.fields["op"], evidence={"op": e.fields["op"]}))
    return out


# --- New data paths ---------------------------------------------------------

def new_agent_tool(events, cfg):
    return [_incident("HIGH", "new_agent_tool", "Agent gained a new tool or connector", e,
                      place=e.fields.get("tool", ""), evidence={"tool": e.fields.get("tool", "")})
            for e in events if e.kind == "agent_tool_added"]


# --- AI threats -------------------------------------------------------------

def threat_alerts(events, cfg):
    out = []
    for e in _ai(cfg, events, "threat_alert"):
        blocked = bool(e.fields.get("blocked"))
        out.append(_incident("MEDIUM" if blocked else "HIGH", "threat_alert",
                             f"AI threat alert ({e.fields.get('type', 'unknown')}, "
                             f"{'blocked' if blocked else 'NOT blocked'})", e,
                             place="blocked" if blocked else "unblocked",
                             evidence={"type": e.fields.get("type"), "blocked": blocked}))
    return out


def threat_then_action(events, cfg):
    """CRITICAL: an UNBLOCKED threat, then the same identity acts within the window.

    'Acts' = a directory change, a resource change, or a token for a service
    other than the model's own. Joined on the caller's object id.
    """
    threats = [e for e in _ai(cfg, events, "threat_alert") if not e.fields.get("blocked")]
    actions = [e for e in events if e.kind in {"directory_change", "resource_change", "token_issued"}]
    out = []
    for t in threats:
        for a in actions:
            if a.identity != t.identity or not (t.time <= a.time <= t.time + cfg.correlation_window):
                continue
            if a.kind == "token_issued" and a.fields.get("audience") == t.fields.get("model_audience"):
                continue      # tokens for the model itself are expected
            out.append(_incident("CRITICAL", "threat_then_action",
                                 "Prompt injection followed by an action from the same identity", a,
                                 evidence={"minutes_after_alert": int((a.time - t.time).total_seconds() // 60),
                                           "action": a.kind}))
            break
    return out


# --- Sensitive data ---------------------------------------------------------

def bulk_reads(events, cfg):
    """Per-identity baseline: latest hour > floor AND > multiple x busiest prior hour."""
    by_id = defaultdict(list)
    for e in _ai(cfg, events, "graph_read"):
        by_id[e.identity].append(e)
    out = []
    for evs in by_id.values():
        evs.sort(key=lambda e: e.time)
        latest, prior = evs[-1], evs[:-1]
        hits = {}
        for metric, floor in cfg.bulk_floor.items():
            now = latest.fields.get(metric, 0)
            busiest = max((p.fields.get(metric, 0) for p in prior), default=0)
            if now > floor and now > cfg.bulk_multiple * busiest:
                hits[metric] = {"this_hour": now, "busiest_prior_hour": busiest}
        if hits:
            out.append(_incident("HIGH", "bulk_reads", "Bulk Graph reads above the identity's own baseline",
                                 latest, evidence=hits))
    return out


def sensitive_place_read(events, cfg):
    """CRITICAL: a listed place read by anyone but its approved reader.

    Matches on drive-id prefix; the evidence carries the place LABEL only,
    never the path or file name.
    """
    out = []
    for e in events:
        if e.kind != "place_read":
            continue
        for prefix, (label, approved) in cfg.sensitive_places.items():
            if driveid.in_site(e.fields.get("drive_id", ""), prefix) and e.identity not in approved:
                out.append(_incident("CRITICAL", "sensitive_place_read",
                                     f"Sensitive place read by an unapproved identity ({label})", e,
                                     place=label, evidence={"place": label}))
    return out


# --- Tampering --------------------------------------------------------------

_TAMPER_OPS = {"diagnosticSettings/delete", "diagnosticSettings/write", "dataExports/delete",
               "pricings/write", "workspace/delete", "analyticsRules/delete", "automationRules/delete"}


def tampering(events, cfg):
    return [_incident("HIGH", "tampering", "Change to the monitor's own resources", e,
                      place=e.fields.get("op", ""), evidence={"op": e.fields.get("op")})
            for e in events if e.kind == "resource_change" and
            (e.fields.get("resource_group") == cfg.monitor_resource_group or e.fields.get("op") in _TAMPER_OPS)]


# --- Liveness ---------------------------------------------------------------

def liveness(events, cfg, now: datetime | None = None):
    out = []
    beats = [e for e in events if e.kind == "table_heartbeat"]
    now = now or max((e.time for e in events), default=datetime.min)
    for e in beats:
        if now - e.time > cfg.quiet_after:
            out.append(_incident("LOW", "table_quiet", f"Monitored table went quiet ({e.fields.get('table')})",
                                 e, place=e.fields.get("table", ""),
                                 evidence={"hours_quiet": round((now - e.time).total_seconds() / 3600, 1)}))
    for e in events:
        if e.kind == "ingestion" and e.fields.get("pct_of_cap", 0) >= cfg.cap_warn_pct:
            out.append(_incident("HIGH", "ingestion_cap", "Ingestion nearing the daily cap", e,
                                 evidence={"pct_of_cap": e.fields["pct_of_cap"]}))
    return out


# --- Hygiene: names that try to instruct the assistant ------------------------

def instruction_like_names(events, cfg):
    seen, out = set(), []
    for e in events:
        if e.identity not in seen and looks_like_instructions(e.identity_name):
            seen.add(e.identity)
            out.append(_incident("MEDIUM", "instruction_like_name",
                                 "Identity or agent name contains instruction-like text", e,
                                 evidence={"name_length": len(e.identity_name)}))
    return out


RULES: Dict[str, Callable] = {
    "signin_failures": repeated_signin_failures,
    "ca_blocked": conditional_access_block,
    "privilege_change": privilege_change,
    "new_agent_tool": new_agent_tool,
    "threat_alert": threat_alerts,
    "threat_then_action": threat_then_action,
    "bulk_reads": bulk_reads,
    "sensitive_place_read": sensitive_place_read,
    "tampering": tampering,
    "liveness": liveness,
    "instruction_like_name": instruction_like_names,
}


def run_all(events: List[Event], cfg: Config) -> List[Incident]:
    out: List[Incident] = []
    for rule in RULES.values():
        out.extend(rule(events, cfg))
    return out
