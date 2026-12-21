"""Offline Sub-Mandate monotonic attenuation and mandate chain helpers."""

from __future__ import annotations

import json
import math
import time
from typing import Any, Dict, List, Optional

from .base64url import b64url_decode, b64url_encode
from .crypto import AgentKeyPair, compute_jwk_thumbprint, mandate_signing_input, random_id
from .jcs import canonicalize_json


class PassgrantError(Exception):
    def __init__(self, code: str, message: str, status: int = 403):
        super().__init__(message)
        self.code = code
        self.status = status


def _unique_sorted(items: List[str]) -> List[str]:
    return sorted(set(items))


def _is_finite_number(value: Any) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    try:
        return math.isfinite(value)
    except OverflowError:
        return False


def assert_constraints_attenuated(parent: Dict[str, Any], child: Dict[str, Any]) -> None:
    if "maxAmount" in child and child["maxAmount"] is not None:
        val = child["maxAmount"]
        if not _is_finite_number(val) or val < 0:
            raise PassgrantError(
                "constraint_escalation",
                "Sub-Mandate maxAmount must be finite and non-negative",
            )

    if "maxAmount" in parent and parent["maxAmount"] is not None:
        parent_val = parent["maxAmount"]
        val = child.get("maxAmount")
        if (
            not _is_finite_number(parent_val)
            or parent_val < 0
            or not _is_finite_number(val)
            or val > parent_val
            or val < 0
        ):
            raise PassgrantError("constraint_escalation", "Sub-Mandate maxAmount exceeds parent limit")

    if "currency" in parent and parent["currency"] is not None:
        if child.get("currency") != parent["currency"]:
            raise PassgrantError("constraint_escalation", "Sub-Mandate currency cannot differ from parent")

    if "maxRequests" in child and child["maxRequests"] is not None:
        val = child["maxRequests"]
        if not isinstance(val, int) or isinstance(val, bool) or val < 0:
            raise PassgrantError(
                "constraint_escalation",
                "Sub-Mandate maxRequests must be a non-negative integer",
            )

    if "maxRequests" in parent and parent["maxRequests"] is not None:
        parent_val = parent["maxRequests"]
        val = child.get("maxRequests")
        if (
            not isinstance(parent_val, int)
            or isinstance(parent_val, bool)
            or parent_val < 0
            or not isinstance(val, int)
            or isinstance(val, bool)
            or val > parent_val
            or val < 0
        ):
            raise PassgrantError("constraint_escalation", "Sub-Mandate maxRequests exceeds parent limit")

    if "allowedHosts" in parent and parent["allowedHosts"] is not None:
        child_hosts = child.get("allowedHosts")
        if not isinstance(child_hosts, list) or not set(child_hosts).issubset(set(parent["allowedHosts"])):
            raise PassgrantError("constraint_escalation", "Sub-Mandate allowedHosts exceeds parent")

    if "allowedMethods" in parent and parent["allowedMethods"] is not None:
        child_methods = child.get("allowedMethods")
        parent_set = {m.upper() for m in parent["allowedMethods"]}
        if not isinstance(child_methods, list) or not {m.upper() for m in child_methods}.issubset(parent_set):
            raise PassgrantError("constraint_escalation", "Sub-Mandate allowedMethods exceeds parent")

    if "allowedPaths" in parent and parent["allowedPaths"] is not None:
        child_paths = child.get("allowedPaths")
        if not isinstance(child_paths, list):
            raise PassgrantError("constraint_escalation", "Sub-Mandate must preserve allowedPaths")
        for cp in child_paths:
            covered = any(
                cp == p or (p.endswith("/") and cp.startswith(p)) or cp.startswith(f"{p}/")
                for p in parent["allowedPaths"]
            )
            if not covered:
                raise PassgrantError("constraint_escalation", f"Path '{cp}' not covered by parent allowedPaths")

    known = {"maxAmount", "currency", "maxRequests", "allowedHosts", "allowedMethods", "allowedPaths"}
    for key, val in parent.items():
        if key in known or val is None:
            continue
        if key not in child or canonicalize_json(child[key]) != canonicalize_json(val):
            raise PassgrantError("constraint_escalation", f"Custom constraint '{key}' cannot be relaxed")


def assert_monotonic_attenuation(
    parent: Dict[str, Any],
    child: Dict[str, Any],
    root_max_depth: int,
) -> None:
    if child.get("v") != 1:
        raise PassgrantError("invalid_version", "Mandate version must be 1")
    if child.get("rootMandateId") != parent.get("rootMandateId"):
        raise PassgrantError("root_mandate_mismatch", "Sub-Mandate rootMandateId mismatch")
    if child.get("parentMandateId") != parent.get("mandateId"):
        raise PassgrantError("parent_mandate_mismatch", "Sub-Mandate parentMandateId mismatch")
    if child.get("subject") != parent.get("subject"):
        raise PassgrantError("subject_mismatch", "Sub-Mandate subject mismatch")
    if child.get("rpId") != parent.get("rpId"):
        raise PassgrantError("rpid_mismatch", "Sub-Mandate rpId mismatch")
    if child.get("depth") != parent.get("depth", 0) + 1:
        raise PassgrantError("invalid_depth", "Sub-Mandate depth must equal parent.depth + 1")
    if child["depth"] > root_max_depth or child["depth"] > parent["maxDepth"]:
        raise PassgrantError("max_depth_exceeded", "Sub-Mandate exceeds allowed maxDepth")
    if child["maxDepth"] > parent["maxDepth"] or child["maxDepth"] < 0:
        raise PassgrantError("max_depth_escalation", "Sub-Mandate cannot increase maxDepth")
    if child["issuedAt"] < parent["issuedAt"]:
        raise PassgrantError("issued_at_before_parent", "Sub-Mandate issuedAt precedes parent")
    if child["expiresAt"] <= child["issuedAt"]:
        raise PassgrantError("invalid_expiry", "Sub-Mandate expiresAt must be > issuedAt")
    if child["expiresAt"] > parent["expiresAt"]:
        raise PassgrantError("expiry_escalation", "Sub-Mandate cannot extend parent expiresAt")

    if not set(child["scopes"]).issubset(set(parent["scopes"])):
        raise PassgrantError("scope_escalation", "Sub-Mandate scopes must be subset of parent scopes")
    if not set(child["stepUpScopes"]).issubset(set(parent["stepUpScopes"])):
        raise PassgrantError("step_up_scope_escalation", "Sub-Mandate stepUpScopes must be subset of parent")

    assert_constraints_attenuated(parent.get("constraints", {}), child.get("constraints", {}))


def issue_sub_mandate(
    parent_envelope: Dict[str, Any],
    parent_key_pair: AgentKeyPair,
    child_public_jwk: Dict[str, str],
    scopes: List[str],
    expires_at: int,
    step_up_scopes: Optional[List[str]] = None,
    constraints: Optional[Dict[str, Any]] = None,
    max_depth: Optional[int] = None,
    mandate_id: Optional[str] = None,
    issued_at: Optional[int] = None,
) -> Dict[str, Any]:
    parent_payload = parent_envelope["payload"]
    child_jkt = compute_jwk_thumbprint(child_public_jwk)
    now = int(time.time()) if issued_at is None else issued_at

    payload: Dict[str, Any] = {
        "v": 1,
        "mandateId": mandate_id or random_id("sub"),
        "rootMandateId": parent_payload["rootMandateId"],
        "parentMandateId": parent_payload["mandateId"],
        "depth": parent_payload["depth"] + 1,
        "subject": parent_payload["subject"],
        "rpId": parent_payload["rpId"],
        "agentJkt": child_jkt,
        "scopes": _unique_sorted(scopes),
        "stepUpScopes": _unique_sorted(step_up_scopes or []),
        "constraints": dict(parent_payload.get("constraints", {})) if constraints is None else constraints,
        "maxDepth": parent_payload["maxDepth"] if max_depth is None else max_depth,
        "issuedAt": now,
        "expiresAt": expires_at,
    }

    assert_monotonic_attenuation(parent_payload, payload, parent_payload["maxDepth"])

    sig = parent_key_pair.sign(mandate_signing_input(payload))
    return {
        "payload": payload,
        "agentPublicKey": child_public_jwk,
        "proof": {
            "type": "agent",
            "alg": "Ed25519",
            "signature": b64url_encode(sig),
        },
    }


def encode_mandate_chain_header(chain: List[Dict[str, Any]]) -> str:
    raw = json.dumps(chain, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return b64url_encode(raw)


def decode_mandate_chain_header(header_value: str) -> List[Dict[str, Any]]:
    raw = b64url_decode(header_value.strip())
    parsed = json.loads(raw.decode("utf-8"))
    if not isinstance(parsed, list) or len(parsed) == 0:
        raise PassgrantError("invalid_mandate_header", "Mandate chain must be a non-empty list", 401)
    return parsed
