"""Deploy-time values: validated, then substituted. Never committed.

Templates in this repo carry placeholders like {{SUBSCRIPTION_ID}}. At deploy
time a security owner supplies the real values (env vars or a lookup). Each
value is checked against the pattern for its kind BEFORE substitution, so a
value cannot break out of the KQL or JSON it lands in (no quotes, no
backslashes, no newlines).
"""
from __future__ import annotations

import re
from typing import Dict

_GUID = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
KINDS = {
    "guid": re.compile(rf"^{_GUID}$"),
    "guid_list": re.compile(rf"^{_GUID}(,{_GUID})*$"),
    "label": re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$"),
    "drive_prefix": re.compile(r"^b![A-Za-z0-9_-]{21}$"),
    "email": re.compile(r"^[A-Za-z0-9._+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$"),
}
_PLACEHOLDER = re.compile(r"\{\{([A-Z][A-Z0-9_]*)\}\}")


class RenderError(ValueError):
    pass


def validate(kind: str, value: str) -> str:
    if kind not in KINDS:
        raise RenderError(f"unknown kind {kind!r}")
    if any(c in value for c in "'\"\\\n\r`"):
        raise RenderError("value contains a quote, backslash, backtick or newline")
    if not KINDS[kind].fullmatch(value):
        raise RenderError(f"value does not match the {kind} pattern")
    return value


def render(template: str, schema: Dict[str, str], values: Dict[str, str]) -> str:
    """schema: placeholder -> kind. Every placeholder must be declared and supplied."""
    used = set(_PLACEHOLDER.findall(template))
    undeclared = used - set(schema)
    if undeclared:
        raise RenderError(f"undeclared placeholder(s): {sorted(undeclared)}")
    missing = used - set(values)
    if missing:
        raise RenderError(f"no value for: {sorted(missing)}")
    checked = {k: validate(schema[k], values[k]) for k in used}
    return _PLACEHOLDER.sub(lambda m: checked[m.group(1)], template)
