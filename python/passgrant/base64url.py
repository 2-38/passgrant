"""URL-safe Base64 without padding (RFC 4648 Section 5)."""

from __future__ import annotations

import base64
import re

_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]*$")


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    if not isinstance(text, str) or not _B64URL_RE.match(text):
        raise ValueError("Invalid base64url string")
    rem = len(text) % 4
    if rem == 1:
        raise ValueError("Invalid base64url length")
    padded = text + ("=" * ((4 - rem) % 4))
    return base64.urlsafe_b64decode(padded.encode("ascii"))
