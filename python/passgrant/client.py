"""Zero-dependency HTTP agent client with automatic HTTP 428 Step-Up polling & retry."""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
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

        headers: Dict[str, str] = dict(extra_headers or {})
        headers["X-Passgrant-Mandate"] = encode_mandate_chain_header(self.chain)
        headers["DPoP"] = proof

        return urllib.request.Request(
            url,
            data=body_bytes if upper_method not in ("GET", "HEAD") else None,
            headers=headers,
            method=upper_method,
        )

    def _send(self, req: urllib.request.Request) -> AgentResponse:
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
                return AgentResponse(
                    status=resp.status,
                    headers={k.lower(): v for k, v in resp.headers.items()},
                    body=resp.read(),
                )
        except urllib.error.HTTPError as err:
            try:
                body_out = err.read()
                headers_out = {k.lower(): v for k, v in err.headers.items()}
                status_out = err.code
            finally:
                err.close()
            return AgentResponse(
                status=status_out,
                headers=headers_out,
                body=body_out,
            )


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
        idk = idempotency_key or random_id("idk", 16)
        req_headers = dict(headers or {})
        req_headers["Idempotency-Key"] = idk

        first = self.send_signed_request(url, method, body, req_headers)
        if first.status != 428 or not auto_wait_for_approval:
            return first

        info = first.json()
        if info.get("error") != "approval_required":
            raise PassgrantError("unexpected_428", "Unexpected HTTP 428 response", 428)

        effective_idk = first.headers.get("idempotency-key", idk)
        if on_approval_required is not None:
            on_approval_required(info)

        poll_url = info["pollUrl"]
        retry_after_sec = max(0.05, info.get("retryAfterMs", 2000) / 1000.0)
        deadline = time.monotonic() + approval_timeout_seconds

        approval_proof: Optional[str] = None
        while time.monotonic() < deadline:
            poll_resp = self.send_signed_request(poll_url, "GET")
            if poll_resp.status != 200:
                raise PassgrantError(
                    "approval_poll_failed",
                    f"Approval poll failed ({poll_resp.status}): {poll_resp.text()}",
                    poll_resp.status,
                )
            data = poll_resp.json()
            status = data.get("status")
            if status == "approved" and data.get("approvalProof"):
                approval_proof = data["approvalProof"]
                break
            if status == "rejected":
                raise PassgrantError("approval_rejected", "Human approver rejected the action", 403)
            if status == "expired":
                raise PassgrantError("approval_expired", "Approval request expired", 410)
            remaining = deadline - time.monotonic()
            if remaining > 0:
                time.sleep(min(retry_after_sec, remaining))

        if approval_proof is None:
            raise PassgrantError("approval_timeout", "Timed out waiting for human approval", 408)

        retry_headers = dict(headers or {})
        retry_headers["Idempotency-Key"] = effective_idk
        retry_headers["Approval-Proof"] = approval_proof
        return self.send_signed_request(url, method, body, retry_headers)
