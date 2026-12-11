"""SharePoint-style drive ids, and why one prefix covers a whole site.

A drive (document library) id looks like  b!<base64url>  where the base64url
payload is three GUIDs back to back - site, web, list - each in .NET's
little-endian byte order (Python: uuid.bytes_le). Base64 turns every 3 bytes
into 4 characters, so the first 21 characters encode 126 bits, all of which
fall inside the 16-byte SITE guid. Every library in a site therefore shares
those 21 characters: match on the prefix and one rule covers the whole site.
"""
from __future__ import annotations

import base64
import uuid

PREFIX_CHARS = 21


def encode(site: str, web: str, lst: str) -> str:
    raw = b"".join(uuid.UUID(g).bytes_le for g in (site, web, lst))
    return "b!" + base64.urlsafe_b64encode(raw).decode().rstrip("=")


def decode(drive_id: str) -> tuple[str, str, str]:
    if not drive_id.startswith("b!"):
        raise ValueError("not a drive id")
    body = drive_id[2:]
    raw = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))   # restore padding
    if len(raw) != 48:
        raise ValueError("drive id payload must be 48 bytes (3 GUIDs)")
    return tuple(str(uuid.UUID(bytes_le=raw[i:i + 16])) for i in (0, 16, 32))  # type: ignore[return-value]


def site_prefix(site: str) -> str:
    """The 'b!' + 21-char prefix shared by every library in `site`."""
    raw = uuid.UUID(site).bytes_le
    return "b!" + base64.urlsafe_b64encode(raw).decode()[:PREFIX_CHARS]


def in_site(drive_id: str, prefix: str) -> bool:
    return drive_id.startswith(prefix)
