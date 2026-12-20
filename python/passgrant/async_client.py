"""Cancellable HTTP 428 polling with standard-library asyncio and urllib."""

from __future__ import annotations

import asyncio
import inspect
import time
from typing import Any, Awaitable, Callable, TypeVar

from .client import AgentResponse, _AgentBase
from .crypto import random_id
from .mandate import PassgrantError

_T = TypeVar("_T")


class _Deadline:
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

    async def run(self, start: Callable[[], Awaitable[_T]]) -> _T:
        # Bound only one operation. No background task owns the next poll or replay.
        timeout = self.remaining()
        task = asyncio.ensure_future(start())
        try:
            done, _ = await asyncio.wait([task], timeout=timeout)
            if not done:
                self.remaining()
                raise PassgrantError("approval_timeout", "Timed out waiting for human approval", 408)
            result = task.result()
            self.remaining()
            return result
        finally:
            if not task.done():
                task.cancel()
            elif not task.cancelled():
                task.exception()  # Retrieve errors even if cancellation won the race.


class AsyncPassgrantAgentClient(_AgentBase):
    """Cancel the task awaiting request() to stop polling and prevent later replay."""

    async def send_signed_request(
        self,
        url: str,
        method: str = "GET",
        body: bytes | str | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> AgentResponse:
        req = await asyncio.to_thread(self._prepare, url, method, body, extra_headers)
        return await asyncio.to_thread(self._send, req)

    async def request(
        self,
        url: str,
        method: str = "GET",
        body: bytes | str | None = None,
        headers: dict[str, str] | None = None,
        idempotency_key: str | None = None,
        auto_wait_for_approval: bool = True,
        approval_timeout_seconds: float = 300.0,
        on_approval_required: Callable[[dict[str, Any]], None | Awaitable[None]] | None = None,
    ) -> AgentResponse:
        req_headers = dict(headers or {})
        req_headers["Idempotency-Key"] = idempotency_key or random_id("idk", 16)
        first = await self.send_signed_request(url, method, body, req_headers)
        if first.status != 428 or not auto_wait_for_approval:
            return first

        info = first.json()
        if info.get("error") != "approval_required":
            raise PassgrantError("unexpected_428", "Unexpected HTTP 428 response", 428)
        deadline = _Deadline(approval_timeout_seconds, info.get("expiresAt"))
        poll_url = info["pollUrl"]
        interval = max(0.05, info.get("retryAfterMs", 2000) / 1000.0)

        if on_approval_required is not None:
            async def notify() -> None:
                notification = on_approval_required(info)
                if inspect.isawaitable(notification):
                    await notification

            await deadline.run(notify)

        while True:
            req = await deadline.run(lambda: asyncio.to_thread(self._prepare, poll_url))
            poll = await deadline.run(lambda: asyncio.to_thread(self._send, req))
            if poll.status != 200:
                raise PassgrantError(
                    "approval_poll_failed", f"Approval poll failed ({poll.status})", poll.status
                )
            data = poll.json()
            status = data.get("status")
            if status == "approved" and data.get("approvalProof"):
                break
            if status == "rejected":
                raise PassgrantError("approval_rejected", "Human approver rejected the action", 403)
            if status == "expired":
                raise PassgrantError("approval_expired", "Approval request expired", 410)
            await asyncio.sleep(min(interval, deadline.remaining()))

        await asyncio.sleep(0)  # Deliver cancellation queued with the approval.
        deadline.remaining()
        retry_headers = {
            **req_headers,
            "Idempotency-Key": first.headers.get("idempotency-key", req_headers["Idempotency-Key"]),
            "Approval-Proof": data["approvalProof"],
        }
        return await self.send_signed_request(url, method, body, retry_headers)
