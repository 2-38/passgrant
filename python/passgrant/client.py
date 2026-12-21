"""Zero-dependency HTTP agent client with automatic HTTP 428 Step-Up polling & retry."""

from __future__ import annotations

import ipaddress
import json
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional

from .crypto import AgentKeyPair, random_id
from .dpop import create_dpop_proof
from .mandate import PassgrantError, encode_mandate_chain_header, issue_sub_mandate


@dataclass
class AgentResponse:
    status: int
    headers: Dict[str, str]
    body: bytes

    def json(self) -> Any:
        return json.loads(self.body.decode("utf-8"))

    def text(self) -> str:
        return self.body.decode("utf-8")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _http_origin(url: str) -> tuple[str, str, int] | None:
    if not isinstance(url, str) or any(c.isspace() or ord(c) < 32 or c == "\\" for c in url):
        return None
    try:
        parts = urlsplit(url)
        host = parts.hostname
        if parts.scheme not in ("http", "https") or not host or "@" in parts.netloc or "%" in host:
            return None
        if ":" in host:
            host = ipaddress.IPv6Address(host).compressed
        port = parts.port
        return parts.scheme, host, port if port is not None else (443 if parts.scheme == "https" else 80)
    except ValueError:
        return None


def _request_headers(headers: dict[str, str] | None, idempotency_key: str | None) -> dict[str, str]:
    result = {name.lower(): value for name, value in (headers or {}).items()}
    if idempotency_key is None:
        idempotency_key = result.get("idempotency-key")
    result["idempotency-key"] = (
        random_id("idk", 16) if idempotency_key is None else idempotency_key.strip(" \t")
    )
    return result


def _approval_poll_url(url: str, response: AgentResponse, idempotency_key: str, info: dict[str, Any]) -> str:
    echoes = [
        value.strip(" \t") for name, value in response.headers.items() if name.lower() == "idempotency-key"
    ]
    if echoes and echoes != [idempotency_key]:
        raise PassgrantError("idempotency_key_mismatch", "HTTP 428 changed the Idempotency-Key", 428)
    poll_url = info.get("pollUrl")
    origin = _http_origin(url)
    if not origin or _http_origin(poll_url) != origin:
        raise PassgrantError("approval_status_origin", "Approval status URL must use the original HTTP(S) origin", 428)
    return poll_url


def _response_headers(headers) -> dict[str, str]:
    result = {name.lower(): value for name, value in headers.items()}
    echoes = headers.get_all("Idempotency-Key", [])
    if len(echoes) > 1:
        result["idempotency-key"] = ", ".join(echoes)
    return result


def _approval_expiry(info: dict[str, Any]) -> float | None:
    if "expiresAt" not in info:
        return None
    expiry = info["expiresAt"]
    if type(expiry) not in (int, float) or not 0 <= expiry <= 2**53 - 1:
        raise PassgrantError("invalid_approval_expiry", "Invalid approval expiry", 428)
    return expiry


def _approval_proof(data: dict[str, Any]) -> str | None:
    status = data.get("status")
    if status == "rejected":
        raise PassgrantError("approval_rejected", "Human approver rejected the action", 403)
    if status == "expired":
        raise PassgrantError("approval_expired", "Approval request expired", 410)
    if status == "approved":
        proof = data.get("approvalProof")
        if not isinstance(proof, str) or not proof.strip():
            raise PassgrantError("invalid_approval_proof", "Invalid approval proof", 502)
        return proof
    return None


class _ApprovalDeadline:
    def __init__(self, timeout: float, expires_at: float | None):
        self.end = time.monotonic() + timeout
        self.expiry = expires_at

    def remaining(self) -> float:
        remaining = self.end - time.monotonic()
        expiry = self.expiry - time.time() if self.expiry is not None else float("inf")
        if expiry <= 0 and expiry <= remaining:
            raise PassgrantError("approval_expired", "Approval request expired", 410)
        if remaining <= 0:
            raise PassgrantError("approval_timeout", "Timed out waiting for human approval", 408)
        return min(remaining, expiry)


class _AgentBase:
    def __init__(
        self,
        key_pair: AgentKeyPair,
        chain: List[Dict[str, Any]],
        timeout_seconds: float = 30.0,
    ) -> None:
        self.key_pair = key_pair
        self.chain = chain
        self.timeout_seconds = timeout_seconds
        self._opener = urllib.request.build_opener(_NoRedirect())

    @staticmethod
    def create_key_pair() -> AgentKeyPair:
        return AgentKeyPair.generate()

    def delegate_sub_mandate(
        self,
        child_public_jwk: Dict[str, str],
        scopes: List[str],
        expires_at: int,
        step_up_scopes: Optional[List[str]] = None,
        constraints: Optional[Dict[str, Any]] = None,
        max_depth: Optional[int] = None,
        mandate_id: Optional[str] = None,
        issued_at: Optional[int] = None,
    ) -> Dict[str, Any]:
        leaf = self.chain[-1]
        sub_mandate = issue_sub_mandate(
            parent_envelope=leaf,
            parent_key_pair=self.key_pair,
            child_public_jwk=child_public_jwk,
            scopes=scopes,
            expires_at=expires_at,
            step_up_scopes=step_up_scopes,
            constraints=constraints,
            max_depth=max_depth,
            mandate_id=mandate_id,
            issued_at=issued_at,
        )
        return {
            "subMandate": sub_mandate,
            "childChain": [*self.chain, sub_mandate],
        }

    def _prepare(
        self,
        url: str,
        method: str = "GET",
        body: bytes | str | None = None,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> urllib.request.Request:
        upper_method = method.upper()
        body_bytes = body.encode("utf-8") if isinstance(body, str) else body
        proof, _ = create_dpop_proof(self.key_pair, upper_method, url, body_bytes)

        headers = {name.lower(): value for name, value in (extra_headers or {}).items()}
        headers["x-passgrant-mandate"] = encode_mandate_chain_header(self.chain)
        headers["dpop"] = proof

        return urllib.request.Request(
            url,
            data=body_bytes if upper_method not in ("GET", "HEAD") else None,
            headers=headers,
            method=upper_method,
        )

    def _send(self, req: urllib.request.Request) -> AgentResponse:
        try:
            with self._opener.open(req, timeout=self.timeout_seconds) as resp:
                return AgentResponse(
                    status=resp.status,
                    headers=_response_headers(resp.headers),
                    body=resp.read(),
                )
        except urllib.error.HTTPError as err:
            try:
                body_out = err.read()
                headers_out = _response_headers(err.headers)
                status_out = err.code
            finally:
                err.close()
            return AgentResponse(
                status=status_out,
                headers=headers_out,
                body=body_out,
            )

    def _send_approved(self, req: urllib.request.Request, deadline: _ApprovalDeadline) -> AgentResponse:
        deadline.remaining()
        return self._send(req)


class PassgrantAgentClient(_AgentBase):
    def send_signed_request(
        self,
        url: str,
        method: str = "GET",
        body: bytes | str | None = None,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> AgentResponse:
        return self._send(self._prepare(url, method, body, extra_headers))

    def request(
        self,
        url: str,
        method: str = "GET",
        body: bytes | str | None = None,
        headers: Optional[Dict[str, str]] = None,
        idempotency_key: Optional[str] = None,
        auto_wait_for_approval: bool = True,
        approval_timeout_seconds: float = 300.0,
        on_approval_required: Optional[Callable[[Dict[str, Any]], None]] = None,
    ) -> AgentResponse:
        req_headers = _request_headers(headers, idempotency_key)

        first = self.send_signed_request(url, method, body, req_headers)
        if first.status != 428 or not auto_wait_for_approval:
            return first

        info = first.json()
        if info.get("error") != "approval_required":
            raise PassgrantError("unexpected_428", "Unexpected HTTP 428 response", 428)

        poll_url = _approval_poll_url(url, first, req_headers["idempotency-key"], info)
        retry_after_sec = max(0.05, info.get("retryAfterMs", 2000) / 1000.0)
        deadline = _ApprovalDeadline(approval_timeout_seconds, _approval_expiry(info))
        if on_approval_required is not None:
            deadline.remaining()
            on_approval_required(info)

        while True:
            deadline.remaining()
            poll_resp = self.send_signed_request(poll_url, "GET")
            deadline.remaining()
            if poll_resp.status != 200:
                raise PassgrantError(
                    "approval_poll_failed",
                    f"Approval poll failed ({poll_resp.status}): {poll_resp.text()}",
                    poll_resp.status,
                )
            approval_proof = _approval_proof(poll_resp.json())
            if approval_proof is not None:
                break
            time.sleep(min(retry_after_sec, deadline.remaining()))

        deadline.remaining()
        retry_headers = {**req_headers, "approval-proof": approval_proof}
        req = self._prepare(url, method, body, retry_headers)
        return self._send_approved(req, deadline)
