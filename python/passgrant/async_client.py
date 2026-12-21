"""Cancellable HTTP 428 polling with standard-library asyncio and urllib."""

from __future__ import annotations

import asyncio
import inspect
from typing import Any, Awaitable, Callable, TypeVar

from .client import (
    AgentResponse,
    _AgentBase,
    _ApprovalDeadline,
    _approval_expiry,
    _approval_poll_url,
    _approval_proof,
    _request_headers,
)
from .mandate import PassgrantError

_T = TypeVar("_T")


class _Deadline(_ApprovalDeadline):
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
        req_headers = _request_headers(headers, idempotency_key)
        first = await self.send_signed_request(url, method, body, req_headers)
        if first.status != 428 or not auto_wait_for_approval:
            return first

        info = first.json()
        if info.get("error") != "approval_required":
            raise PassgrantError("unexpected_428", "Unexpected HTTP 428 response", 428)
        poll_url = _approval_poll_url(url, first, req_headers["idempotency-key"], info)
        deadline = _Deadline(approval_timeout_seconds, _approval_expiry(info))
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
            approval_proof = _approval_proof(poll.json())
            if approval_proof is not None:
                break
            await asyncio.sleep(min(interval, deadline.remaining()))

        await asyncio.sleep(0)  # Deliver cancellation queued with the approval.
        retry_headers = {**req_headers, "approval-proof": approval_proof}
        req = await deadline.run(lambda: asyncio.to_thread(self._prepare, url, method, body, retry_headers))
        return await asyncio.to_thread(self._send_approved, req, deadline)
