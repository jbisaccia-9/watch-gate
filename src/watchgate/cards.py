"""The alert card: an Adaptive Card, the JSON format chat clients render.

This is the payload the bot would post for a CRITICAL or HIGH incident. Two
details matter for the gate:

- The buttons are Action.Submit with a `data` payload holding a single-use
  button token. The token lives ONLY in this payload; the model never sees it.
  When a person presses the button, the chat client sends the payload back and
  the bot calls the bridge with via="button".
- Every untrusted value (the identity's display name) is shown as plain text,
  never as markdown, so a name can't render as a link or fake a heading.
"""
from __future__ import annotations

from typing import Any, Dict

from .bridge import Bridge
from .model import Incident
from .severity import level_of

_COLOR = {"CRITICAL": "attention", "HIGH": "warning", "MEDIUM": "accent", "LOW": "default"}


def alert_card(inc: Incident, bridge: Bridge, owner: str, repeat: int = 0) -> Dict[str, Any]:
    lvl = level_of(inc)
    facts = [{"title": "Rule", "value": inc.rule},
             {"title": "Identity", "value": inc.identity},
             {"title": "When", "value": f"{inc.created:%Y-%m-%d %H:%M} UTC" if inc.created else "unknown"}]
    facts += [{"title": k.replace("_", " "), "value": str(v)} for k, v in sorted(inc.evidence.items())]
    title = inc.title.replace("[CRITICAL] ", "")
    body = [
        {"type": "TextBlock", "text": lvl + (f"  ·  reminder {repeat}" if repeat else ""),
         "weight": "Bolder", "color": _COLOR[lvl], "size": "Small"},
        {"type": "TextBlock", "text": title, "weight": "Bolder", "size": "Medium", "wrap": True},
        {"type": "TextBlock", "text": inc.identity_name or "(no display name)", "wrap": True,
         "isSubtle": True, "size": "Small"},            # plain text: never markdown
        {"type": "FactSet", "facts": facts},
    ]
    actions = []
    if lvl in ("CRITICAL", "HIGH"):
        for op, label in (("acknowledge", "Acknowledge"), ("close_incident", "Close")):
            actions.append({"type": "Action.Submit", "title": label,
                            "data": {"op": op, "incident_id": inc.id,
                                     "button_token": bridge.issue_button(owner, op, inc.id)}})
    actions.append({"type": "Action.Submit", "title": "Ask the assistant",
                    "data": {"op": "chat", "incident_id": inc.id}})
    return {"type": "AdaptiveCard", "version": "1.5",
            "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
            "body": body, "actions": actions}
