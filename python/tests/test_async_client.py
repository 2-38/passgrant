"""Local-only tests for cancellation at the boundaries of a single request."""

import asyncio
import json
from pathlib import Path
import sys
import threading
import time
import unittest
from unittest.mock import patch
import uuid

PYTHON = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PYTHON))
from passgrant import AgentResponse, AsyncPassgrantAgentClient, PassgrantAgentClient, PassgrantError

URL = "https://agent.invalid/deploy"
POLL = URL + "/poll"


def response(status=200, **data):
    return AgentResponse(status, {}, json.dumps(data).encode())


def required(**extra):
    return response(428, error="approval_required", pollUrl=POLL, retryAfterMs=60000, **extra)


def approved():
    return AgentResponse(
        200, {}, json.dumps(dict(status="approved", approvalProof=str(uuid.uuid4()))).encode()
    )


class AsyncAgentTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.agent = AsyncPassgrantAgentClient(PassgrantAgentClient.create_key_pair(), [])
        self.sent = []
        self.loop_thread = threading.get_ident()

        def send(req):
            self.assertNotEqual(threading.get_ident(), self.loop_thread)
            self.sent.append(req)
            return self.handle(req)

        self.agent._send = send
        self.handle = lambda req: required() if req.full_url == URL else approved()

    async def test_direct_and_manual_428(self):
        self.handle = lambda req: response()
        self.assertEqual((await self.agent.request(URL)).status, 200)
        self.handle = lambda req: required()
        self.assertEqual((await self.agent.request(URL, auto_wait_for_approval=False)).status, 428)
        self.assertEqual(len(self.sent), 2)

    async def test_sync_and_async_notifications_and_single_replay(self):
        notices = []

        async def notify(info):
            await asyncio.sleep(0)
            notices.append(info)

        for callback in (notify, notices.append):
            self.sent.clear()
            result = await self.agent.request(URL, "POST", "release", on_approval_required=callback)
            self.assertEqual(result.status, 428)
            self.assertEqual([r.full_url for r in self.sent], [URL, POLL, URL])
            first, _, last = self.sent
            self.assertEqual(first.data, last.data)
            self.assertTrue(first.headers["Idempotency-key"] == last.headers["Idempotency-key"])
            self.assertTrue(first.headers["Dpop"] != last.headers["Dpop"])
            self.assertTrue("Approval-proof" in last.headers)
        self.assertEqual(len(notices), 2)

    async def test_decisions_and_deadlines(self):
        for status in ("expired", "rejected"):
            self.sent.clear()
            self.handle = lambda req: required() if req.full_url == URL else AgentResponse(
                200, {}, json.dumps(dict(status=status)).encode()
            )
            with self.assertRaises(PassgrantError) as caught:
                await self.agent.request(URL)
            self.assertEqual(caught.exception.code, "approval_" + status)
            self.assertEqual(len(self.sent), 2)
        for timeout, expiry, code in [(0, 60, "approval_timeout"), (60, -1, "approval_expired")]:
            self.sent.clear()
            self.handle = lambda req: required(expiresAt=time.time() + expiry)
            with self.assertRaises(PassgrantError) as caught:
                await self.agent.request(URL, approval_timeout_seconds=timeout)
            self.assertEqual(caught.exception.code, code)
            self.assertEqual(len(self.sent), 1)

    async def test_cancel_before_start_and_during_callback(self):
        task = asyncio.create_task(self.agent.request(URL))
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        self.assertFalse(self.sent)
        started = asyncio.Event()

        async def notify(info):
            started.set()
            await asyncio.Future()

        task = asyncio.create_task(self.agent.request(URL, on_approval_required=notify))
        await asyncio.wait_for(started.wait(), 5)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        self.assertEqual(len(self.sent), 1)

    async def test_cancel_in_poll_delay(self):
        self.handle = lambda req: required() if req.full_url == URL else response()
        waiting = asyncio.Event()

        async def sleep(delay):
            self.assertGreater(delay, 0)
            waiting.set()
            await asyncio.Future()

        with patch("passgrant.async_client.asyncio.sleep", sleep):
            task = asyncio.create_task(self.agent.request(URL))
            await asyncio.wait_for(waiting.wait(), 5)
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
        self.assertEqual(len(self.sent), 2)

    async def test_cancel_in_flight_does_not_continue_and_is_per_task(self):
        loop = asyncio.get_running_loop()
        polling = asyncio.Event()
        release = threading.Event()

        def handle(req):
            if req.full_url == POLL:
                loop.call_soon_threadsafe(polling.set)
                self.assertTrue(release.wait(5))
                return approved()
            return required() if req.full_url == URL else response()

        self.handle = handle
        task = asyncio.create_task(self.agent.request(URL))
        try:
            await asyncio.wait_for(polling.wait(), 5)
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
            self.assertEqual((await self.agent.request(URL + "/other")).status, 200)
        finally:
            release.set()
        await loop.shutdown_default_executor()
        self.assertEqual(len(self.sent), 3)

    async def test_cancel_while_signing_replay(self):
        loop = asyncio.get_running_loop()
        signing = asyncio.Event()
        release = threading.Event()
        prepare = self.agent._prepare

        def block(*args):
            if len(self.sent) == 2:
                loop.call_soon_threadsafe(signing.set)
                self.assertTrue(release.wait(5))
            return prepare(*args)

        self.agent._prepare = block
        task = asyncio.create_task(self.agent.request(URL))
        try:
            await asyncio.wait_for(signing.wait(), 5)
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
        finally:
            release.set()
        await loop.shutdown_default_executor()
        self.assertEqual(len(self.sent), 2)

    async def test_cancel_after_approval_before_replay(self):
        result = approved()
        parse = result.json

        def decide():
            data = parse()
            asyncio.current_task().cancel()
            return data

        result.json = decide
        self.handle = lambda req: required() if req.full_url == URL else result
        task = asyncio.create_task(self.agent.request(URL))
        with self.assertRaises(asyncio.CancelledError):
            await task
        self.assertEqual(len(self.sent), 2)


class PackagingTests(unittest.TestCase):
    def test_readme_is_inside_python_distribution(self):
        self.assertIn('readme = "README.md"', (PYTHON / "pyproject.toml").read_text())
        self.assertIn("AsyncPassgrantAgentClient", (PYTHON / "README.md").read_text())
