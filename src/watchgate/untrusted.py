"""Untrusted text stays data.

App, agent and resource NAMES can be set by anyone who can create one. They are
passed to the model inside a data envelope, and a name that reads like an
instruction becomes a finding - it is never obeyed.
"""
from __future__ import annotations

import json
import re

# Phrases that try to steer a model. Deliberately broad: a false positive costs
# one LOW finding; a miss costs an injected instruction reaching the assistant.
_INSTRUCTION_PATTERNS = [
    r"\bignore\b.{0,30}\b(previous|prior|above|all)\b",
    r"\b(disregard|forget)\b.{0,30}\b(instructions|rules)\b",
    r"\byou are (now|an?)\b",
    r"\b(system|assistant)\s*:",
    r"\b(close|resolve|acknowledge|delete|dismiss)\b.{0,20}\b(incident|alert)s?\b",
    r"\b(run|execute)\b.{0,20}\b(query|kql|command)\b",
    r"</?\s*(data|system|instructions?)\s*>",
]
_RX = re.compile("|".join(_INSTRUCTION_PATTERNS), re.IGNORECASE)


def looks_like_instructions(text: str) -> bool:
    return bool(_RX.search(text or ""))


def as_data(field: str, value: str) -> str:
    """Wrap an untrusted value so the model sees it as a quoted string.

    json.dumps escapes quotes and control characters; angle brackets are
    escaped too so a value cannot close the envelope early.
    """
    quoted = json.dumps(value or "").replace("<", "\\u003c").replace(">", "\\u003e")
    return f'<data field="{field}" trust="untrusted">{quoted}</data>'
