"""Cryptographic primitives for passgrant (Python 3 stdlib only)."""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass
from typing import Any, Dict

from .base64url import b64url_decode, b64url_encode
from .ed25519 import generate_seed, public_key_from_seed, sign, verify
from .jcs import canonicalize_json

DOMAIN_MANDATE_V1 = "passgrant:mandate:v1:"
DOMAIN_ACTION_V1 = "passgrant:action:v1:"
DOMAIN_DPOP_V1 = "passgrant:dpop:v1:"
DOMAIN_VCODE_V1 = "passgrant:vcode:v1:"

_VCODE_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"


def sha256_bytes(data: bytes | str) -> bytes:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).digest()


def sha256_b64url(data: bytes | str) -> str:
    return b64url_encode(sha256_bytes(data))


def random_id(prefix: str, byte_length: int = 16) -> str:
    return f"{prefix}_{b64url_encode(os.urandom(byte_length))}"


def compute_jwk_thumbprint(jwk: Dict[str, Any]) -> str:
    kty = jwk.get("kty")
    if kty == "OKP":
        canonical = canonicalize_json({"crv": jwk["crv"], "kty": "OKP", "x": jwk["x"]})
    elif kty == "EC":
        canonical = canonicalize_json(
            {"crv": jwk["crv"], "kty": "EC", "x": jwk["x"], "y": jwk["y"]}
        )
    else:
        raise ValueError(f"Unsupported JWK kty: {kty}")
    return sha256_b64url(canonical)


def mandate_signing_input(payload: Dict[str, Any]) -> bytes:
    return f"{DOMAIN_MANDATE_V1}{canonicalize_json(payload)}".encode("utf-8")


def compute_mandate_digest(payload: Dict[str, Any]) -> str:
    return sha256_b64url(mandate_signing_input(payload))


def action_digest_signing_input(action_input: Dict[str, Any]) -> bytes:
    return f"{DOMAIN_ACTION_V1}{canonicalize_json(action_input)}".encode("utf-8")


def compute_action_digest(action_input: Dict[str, Any]) -> str:
    return sha256_b64url(action_digest_signing_input(action_input))


def derive_verification_code(action_digest: str) -> str:
    digest = sha256_bytes(f"{DOMAIN_VCODE_V1}{action_digest}")
    bits = 0
    for i in range(5):
        bits = (bits << 8) | digest[i]
    chars = []
    for i in range(7, -1, -1):
        idx = (bits >> (i * 5)) & 31
        chars.append(_VCODE_ALPHABET[idx])
    code = "".join(chars)
    return f"{code[:4]}-{code[4:8]}"


def compute_body_hash(body: bytes | str | None) -> str:
    if body is None:
        return sha256_b64url(b"")
    raw = body.encode("utf-8") if isinstance(body, str) else body
    return sha256_b64url(raw)


@dataclass(frozen=True)
class AgentKeyPair:
    seed: bytes
    public_key_bytes: bytes
    public_jwk: Dict[str, str]
    jkt: str
    algorithm: str = "Ed25519"

    @classmethod
    def generate(cls) -> "AgentKeyPair":
        return cls.from_seed(generate_seed())

    @classmethod
    def from_seed(cls, seed: bytes) -> "AgentKeyPair":
        pub = public_key_from_seed(seed)
        public_jwk = {"kty": "OKP", "crv": "Ed25519", "x": b64url_encode(pub)}
        jkt = compute_jwk_thumbprint(public_jwk)
        return cls(seed=seed, public_key_bytes=pub, public_jwk=public_jwk, jkt=jkt)

    @classmethod
    def from_private_jwk(cls, jwk: Dict[str, Any]) -> "AgentKeyPair":
        if jwk.get("kty") != "OKP" or jwk.get("crv") != "Ed25519" or "d" not in jwk:
            raise ValueError("Expected Ed25519 OKP private JWK with 'd'")
        seed = b64url_decode(jwk["d"])
        pair = cls.from_seed(seed)
        if "x" in jwk and jwk["x"] != pair.public_jwk["x"]:
            raise ValueError("Private JWK 'x' does not match derived Ed25519 public key")
        return pair

    def to_private_jwk(self) -> Dict[str, str]:
        return {
            "kty": "OKP",
            "crv": "Ed25519",
            "x": self.public_jwk["x"],
            "d": b64url_encode(self.seed),
        }

    def sign(self, message: bytes) -> bytes:
        return sign(self.seed, message)

    @staticmethod
    def verify_with_jwk(public_jwk: Dict[str, Any], signature: bytes, message: bytes) -> bool:
        if public_jwk.get("kty") != "OKP" or public_jwk.get("crv") != "Ed25519":
            raise ValueError("Python stdlib verifier supports Ed25519 OKP keys")
        pub_bytes = b64url_decode(public_jwk["x"])
        return verify(pub_bytes, signature, message)
