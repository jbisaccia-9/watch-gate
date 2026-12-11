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
    "number": re.compile(r"^[0-9]{1,6}(\.[0-9]{1,3})?$"),
    "base64": re.compile(r"^[A-Za-z0-9+/_-]{4,8192}={0,2}$"),
}

# Every placeholder used in kql/ and the kind its value must match.
KQL_PLACEHOLDERS = {
    "MONITOR_RESOURCE_GROUP": "label",
    "DAILY_CAP_GB": "number",
    "AI_IDENTITIES_B64": "base64",
    "SENSITIVE_DRIVE_PREFIX": "drive_prefix",
    "SENSITIVE_PLACE_LABEL": "label",
    "APPROVED_READER_IDS": "guid_list",
    "APPROVED_COPILOT_PLUGINS_B64": "base64",
    "APPROVED_COPILOT_AGENTS_B64": "base64",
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


def render_kql_file(path: str, env: Dict[str, str]) -> str:
    """Render one kql/ file from environment variables (used by sandbox_backtest.sh)."""
    with open(path) as fh:
        return render(fh.read(), KQL_PLACEHOLDERS, env)


# --- backtest-only: widen short time filters ------------------------------------------
# Real logs can take 5-15 minutes to arrive, so a query that looks back 10 minutes can
# miss activity that did happen. For a backtest run only, raise every
# `TimeGenerated > ago(N)` / `Timestamp > ago(N)` filter shorter than `lookback` to
# `lookback`. Other ago() uses (bin(ago(1h), 1h), thresholds like LastRow < ago(6h))
# keep their meaning, and deployed queries are never widened.
_WINDOW = re.compile(r"\b(TimeGenerated|Timestamp) > ago\((\d+)([mhd])\)")
_UNIT_MIN = {"m": 1, "h": 60, "d": 1440}


def _minutes(n: str, unit: str) -> int:
    return int(n) * _UNIT_MIN[unit]


def widen_windows(text: str, lookback: str) -> str:
    m = re.fullmatch(r"(\d+)([mhd])", lookback)
    if not m:
        raise ValueError(f"lookback must look like 30m, 3h or 2d, got {lookback!r}")
    floor = _minutes(*m.groups())
    return _WINDOW.sub(
        lambda w: w.group(0) if _minutes(w.group(2), w.group(3)) >= floor
        else f"{w.group(1)} > ago({lookback})", text)
