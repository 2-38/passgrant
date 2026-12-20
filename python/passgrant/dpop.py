"""RFC 9449-style DPoP proof creation & verification in pure Python stdlib."""

from __future__ import annotations

import json
import time
from typing import Any, Dict, Optional, Tuple
from urllib.parse import urlsplit, urlunsplit

from .base64url import b64url_decode, b64url_encode
from .crypto import DOMAIN_DPOP_V1, AgentKeyPair, compute_body_hash, random_id
from .jcs import canonicalize_json


def normalize_htu(raw_url: str) -> str:
    parts = urlsplit(raw_url)
    # Strip fragment; preserve scheme, netloc, path, query
    path = parts.path or "/"
    return urlunsplit((parts.scheme.lower(), parts.netloc, path, parts.query, ""))


def dpop_signing_input(payload: Dict[str, Any]) -> bytes:
    return f"{DOMAIN_DPOP_V1}{canonicalize_json(payload)}".encode("utf-8")


def create_dpop_proof(
    key_pair: AgentKeyPair,
    method: str,
    url: str,
    body: bytes | str | None = None,
    iat: Optional[int] = None,
    jti: Optional[str] = None,
) -> Tuple[str, Dict[str, Any]]:
    payload: Dict[str, Any] = {
        "htm": method.upper(),
        "htu": normalize_htu(url),
        "iat": int(time.time()) if iat is None else iat,
        "jti": jti or random_id("jti", 16),
        "bodyHash": compute_body_hash(body),
    }
    canonical = canonicalize_json(payload)
    signing_bytes = f"{DOMAIN_DPOP_V1}{canonical}".encode("utf-8")
    sig = key_pair.sign(signing_bytes)
    proof = f"{b64url_encode(canonical.encode('utf-8'))}.{b64url_encode(sig)}"
    return proof, payload


def verify_dpop_proof_signature(
    proof: str,
    public_jwk: Dict[str, Any],
) -> Tuple[bool, Optional[Dict[str, Any]]]:
    parts = proof.strip().split(".")
    if len(parts) != 2 or not parts[0] or not parts[1]:
        return False, None
    try:
        payload = json.loads(b64url_decode(parts[0]).decode("utf-8"))
        sig = b64url_decode(parts[1])
    except Exception:
        return False, None
    ok = AgentKeyPair.verify_with_jwk(public_jwk, sig, dpop_signing_input(payload))
    return ok, payload
