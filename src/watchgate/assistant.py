"""The assistant harness: what sits between a model and the bridge.

A "model" here is any callable that takes the conversation and returns a
plan: tool calls to make, buttons to offer, and text. The harness - not the
model - decides how each call is tagged:

- every tool call the model makes is sent with via="model"
- a button the model offers is rendered on a card with a fresh single-use
  token; the token goes into the card, never back to the model
- only a person pressing that button produces a via="button" call

So no model output, however clever, can produce a write on its own.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List

from .bridge import Bridge, Caller


@dataclass
class Turn:
    results: List[str] = field(default_factory=list)
    cards: List[Dict[str, Any]] = field(default_factory=list)   # rendered buttons (token hidden from model)
    text: str = ""


Model = Callable[[List[Dict[str, Any]]], Dict[str, Any]]


def run_turn(bridge: Bridge, model: Model, owner: str, tenant: str, message: str) -> Turn:
    plan = model([{"role": "user", "content": message}])
    turn = Turn(text=plan.get("text", ""))
    caller = Caller(owner=owner, tenant=tenant, via="model")
    for call in plan.get("tool_calls", []):
        turn.results.append(bridge.call(call.get("op", ""), call.get("params", {}), caller))
    for offer in plan.get("offer_buttons", []):
        try:
            token = bridge.issue_button(owner, offer["op"], offer["incident_id"])
        except Exception as exc:  # unknown op -> no card
            turn.results.append(f"REFUSED: {exc}")
            continue
        turn.cards.append({"op": offer["op"], "incident_id": offer["incident_id"], "_token": token})
    return turn


def press(bridge: Bridge, card: Dict[str, Any], owner: str, tenant: str, **extra) -> str:
    """A PERSON pressing a rendered button. Only this path uses via='button'."""
    params = {"incident_id": card["incident_id"], "button_token": card["_token"], **extra}
    return bridge.call(card["op"], params, Caller(owner=owner, tenant=tenant, via="button"))
