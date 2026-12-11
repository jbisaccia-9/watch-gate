"""Output filter: the assistant may show names, operations, counts and times.

Never IP addresses, URLs, file names or email addresses. Applied to every
bridge result before the model sees it - belt and braces on top of the fixed
queries, which already avoid selecting those columns.
"""
from __future__ import annotations

import re

_RULES = [
    (re.compile(r"\bhttps?://\S+", re.I), "[url]"),
    (re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b"), "[email]"),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), "[ip]"),
    (re.compile(r"\b(?:[0-9a-f]{1,4}:){3,7}[0-9a-f]{1,4}\b", re.I), "[ip]"),
    (re.compile(r"\b[\w-]+\.(?:docx?|xlsx?|pptx?|pdf|csv|txt|json|zip)\b", re.I), "[file]"),
]


def redact(text: str) -> str:
    for rx, repl in _RULES:
        text = rx.sub(repl, text)
    return text
