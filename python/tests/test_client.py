"""Unit tests for Python PassgrantAgentClient, attenuation guards, 428 auto-poll, and CLI."""

from __future__ import annotations

import asyncio
import json
import subprocess
import sys
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT_DIR = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT_DIR / "python"))

from passgrant import (
    AgentKeyPair,
    AgentResponse,
    AsyncPassgrantAgentClient,
    PassgrantAgentClient,
    PassgrantError,
    decode_mandate_chain_header,
    verify_dpop_proof_signature,
)


class TestPythonClient(unittest.TestCase):
    def _sample_root_envelope(self, root_key: AgentKeyPair) -> dict:
        now = int(time.time())
        return {
            "payload": {
                "v": 1,
                "mandateId": "mnd_root_py",
                "rootMandateId": "mnd_root_py",
                "depth": 0,
                "subject": "sub_alice",
                "rpId": "localhost",
                "agentJkt": root_key.jkt,
                "scopes": ["items:read", "items:list"],
                "stepUpScopes": ["items:delete"],
                "constraints": {
                    "maxAmount": 1000,
                    "currency": "JPY",
                    "allowedPaths": ["/api/v1/"],
                },
                "maxDepth": 2,
                "issuedAt": now - 10,
                "expiresAt": now + 3600,
            },
            "agentPublicKey": root_key.public_jwk,
            "proof": {"type": "webauthn", "assertion": {}},
        }

    def test_sub_mandate_attenuation_rejects_escalations(self) -> None:
        root_key = AgentKeyPair.generate()
        child_key = AgentKeyPair.generate()
        root_env = self._sample_root_envelope(root_key)
        client = PassgrantAgentClient(root_key, [root_env])
        now = int(time.time())

        # Valid attenuation succeeds
        res = client.delegate_sub_mandate(
            child_public_jwk=child_key.public_jwk,
            scopes=["items:read"],
            step_up_scopes=["items:delete"],
            constraints={"maxAmount": 500, "currency": "JPY", "allowedPaths": ["/api/v1/items"]},
            expires_at=now + 600,
        )
        self.assertEqual(len(res["childChain"]), 2)

        # Scope escalation must fail
        with self.assertRaises(PassgrantError):
            client.delegate_sub_mandate(
                child_public_jwk=child_key.public_jwk,
                scopes=["items:read", "admin:write"],
                expires_at=now + 600,
            )

        # Expiry extension must fail
        with self.assertRaises(PassgrantError):
            client.delegate_sub_mandate(
                child_public_jwk=child_key.public_jwk,
                scopes=["items:read"],
                expires_at=now + 99999,
            )

        # maxAmount escalation must fail
        with self.assertRaises(PassgrantError):
            client.delegate_sub_mandate(
                child_public_jwk=child_key.public_jwk,
                scopes=["items:read"],
                constraints={"maxAmount": 5000, "currency": "JPY", "allowedPaths": ["/api/v1/"]},
                expires_at=now + 600,
            )

    def test_428_auto_poll_and_approval_proof_retry(self) -> None:
        agent_key = AgentKeyPair.generate()
        root_env = self._sample_root_envelope(agent_key)
        state = {"poll_count": 0, "received_proof": None, "received_idk": None}

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                _body = self.rfile.read(length)
                dpop = self.headers.get("DPoP", "")
                ok, _ = verify_dpop_proof_signature(dpop, agent_key.public_jwk)
                assert ok
                chain = decode_mandate_chain_header(self.headers.get("X-Passgrant-Mandate", ""))
                assert len(chain) == 1

                proof_hdr = self.headers.get("Approval-Proof")
                idk_hdr = self.headers.get("Idempotency-Key")
                if not proof_hdr:
                    self.send_response(428)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Idempotency-Key", idk_hdr or "idk_srv")
                    self.end_headers()
                    host, port = self.server.server_address
                    payload = {
                        "error": "approval_required",
                        "approvalId": "apr_py_1",
                        "approvalUrl": f"http://{host}:{port}/approve/apr_py_1",
                        "verificationCode": "ABCD-2345",
                        "actionDigest": "digest_1",
                        "summary": {"title": "Delete item"},
                        "expiresAt": int(time.time()) + 60,
                        "pollUrl": f"http://{host}:{port}/approvals/apr_py_1/status",
                        "retryAfterMs": 50,
                    }
                    self.wfile.write(json.dumps(payload).encode("utf-8"))
                    return

                state["received_proof"] = proof_hdr
                state["received_idk"] = idk_hdr
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"ok": True, "deleted": True}).encode("utf-8"))

            def do_GET(self) -> None:
                state["poll_count"] += 1
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                if state["poll_count"] < 2:
                    self.wfile.write(json.dumps({"status": "pending"}).encode("utf-8"))
                else:
                    self.wfile.write(
                        json.dumps({"status": "approved", "approvalProof": "apf_one_time_token"}).encode(
                            "utf-8"
                        )
                    )

        server = HTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            client = PassgrantAgentClient(agent_key, [root_env])
            seen_428 = []
            resp = client.request(
                url=f"http://127.0.0.1:{port}/api/v1/items/99",
                method="POST",
                body='{"confirm":true}',
                headers={"Content-Type": "application/json"},
                idempotency_key="idk_fixed_99",
                on_approval_required=lambda info: seen_428.append(info["verificationCode"]),
            )
            self.assertEqual(resp.status, 200)
            self.assertEqual(resp.json(), {"ok": True, "deleted": True})
            self.assertEqual(seen_428, ["ABCD-2345"])
            self.assertEqual(state["poll_count"], 2)
            self.assertEqual(state["received_proof"], "apf_one_time_token")
            self.assertEqual(state["received_idk"], "idk_fixed_99")
        finally:
            server.shutdown()
            server.server_close()

    def test_cli_keygen(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-m", "passgrant", "keygen"],
            cwd=str(ROOT_DIR / "python"),
            capture_output=True,
            text=True,
            check=True,
        )
        data = json.loads(proc.stdout)
        self.assertIn("jkt", data)
        self.assertEqual(data["publicJwk"]["crv"], "Ed25519")

    def test_sync_and_async_replay_policy(self) -> None:
        url = "https://agent.invalid/deploy"
        poll_url = "HTTPS://AGENT.INVALID:443/status"
        key = AgentKeyPair.generate()

        for cls in (PassgrantAgentClient, AsyncPassgrantAgentClient):
            client = cls(key, [])

            def request(**options):
                result = client.request(url, **options)
                return asyncio.run(result) if asyncio.iscoroutine(result) else result

            for status_url, echo, code in [
                (poll_url, None, None),
                (poll_url, " original\t", None),
                (poll_url, "different", "idempotency_key_mismatch"),
                ("https://other.invalid/status", None, "approval_status_origin"),
                ("http://agent.invalid/status", None, "approval_status_origin"),
                ("https://agent.invalid:444/status", None, "approval_status_origin"),
                ("https://user@agent.invalid/status", None, "approval_status_origin"),
                ("https://@agent.invalid/status", None, "approval_status_origin"),
                ("file:///status", None, "approval_status_origin"),
                ("/status", None, "approval_status_origin"),
            ]:
                with self.subTest(client=cls.__name__, status_url=status_url, echo=echo):
                    sent = []
                    headers = {"iDeMpOtEnCy-KeY": "original", "X-Job": "deploy"}

                    def send(req):
                        sent.append(req)
                        if len(sent) == 1:
                            payload = {
                                "error": "approval_required", "pollUrl": status_url,
                                "approvalUrl": "https://human.invalid/approve",
                            }
                            echoed = {} if echo is None else {"IdEmPoTeNcY-kEy": echo}
                            return AgentResponse(428, echoed, json.dumps(payload).encode())
                        if len(sent) == 2:
                            return AgentResponse(200, {}, b'{"status":"approved","approvalProof":"fixture"}')
                        return AgentResponse(200, {}, b"")

                    notices = []

                    def notify(info):
                        notices.append(info["approvalUrl"])
                        info["pollUrl"] = "https://mutated.invalid/status"
                        headers.update({"iDeMpOtEnCy-KeY": "changed", "X-Job": "changed"})

                    client._send = send
                    options = dict(method="POST", body=b"job", headers=headers, on_approval_required=notify)
                    if code:
                        with self.assertRaises(PassgrantError) as caught:
                            request(**options)
                        self.assertEqual(caught.exception.code, code)
                        self.assertEqual(len(sent), 1)
                        self.assertEqual(notices, [])
                        sent.clear()
                        self.assertEqual(request(auto_wait_for_approval=False, **options).status, 428)
                        self.assertEqual(len(sent), 1)
                    else:
                        self.assertEqual(request(**options).status, 200)
                        self.assertEqual(notices, ["https://human.invalid/approve"])
                        self.assertEqual([req.full_url for req in sent], [url, poll_url, url])
                        first, _, replay = sent
                        self.assertEqual((replay.method, replay.data), (first.method, first.data))
                        self.assertEqual(replay.headers["Idempotency-key"], "original")
                        self.assertEqual(replay.headers["X-job"], "deploy")
                        self.assertEqual(replay.headers["Approval-proof"], "fixture")
                        self.assertNotEqual(replay.headers["Dpop"], first.headers["Dpop"])

    def test_sync_drops_approval_received_after_deadline(self) -> None:
        url = "https://agent.invalid/deploy"
        client = PassgrantAgentClient(AgentKeyPair.generate(), [])
        for expiry, code in [(None, "approval_timeout"), (105, "approval_expired"), (99, "approval_expired")]:
            with self.subTest(expiry=expiry):
                clock = 100
                sent = []

                def send(req):
                    nonlocal clock
                    sent.append(req.full_url)
                    if len(sent) == 1:
                        payload = {"error": "approval_required", "pollUrl": url + "/status"}
                        if expiry is not None:
                            payload["expiresAt"] = expiry
                        return AgentResponse(428, {}, json.dumps(payload).encode())
                    clock += 6 if expiry else 11
                    return AgentResponse(200, {}, b'{"status":"approved","approvalProof":"late"}')

                client._send = send
                with patch("passgrant.client.time.monotonic", side_effect=lambda: clock), \
                        patch("passgrant.client.time.time", side_effect=lambda: clock):
                    with self.assertRaises(PassgrantError) as caught:
                        client.request(url, approval_timeout_seconds=10)
                self.assertEqual(caught.exception.code, code)
                self.assertEqual(sent, [url] if expiry == 99 else [url, url + "/status"])

    def test_sync_and_async_reject_invalid_expiries_and_proofs(self) -> None:
        url = "https://agent.invalid/deploy"
        key = AgentKeyPair.generate()
        for cls in (PassgrantAgentClient, AsyncPassgrantAgentClient):
            client = cls(key, [])
            required = {"error": "approval_required", "pollUrl": url + "/status"}
            for expires_at in (None, "123", True, -1, float("nan"), 2**53):
                with self.subTest(client=cls.__name__, expires_at=expires_at):
                    expected = AgentResponse(428, {}, json.dumps({**required, "expiresAt": expires_at}).encode())
                    with patch.object(client, "_send", return_value=expected) as send:
                        with self.assertRaises(PassgrantError) as caught:
                            result = client.request(url)
                            if asyncio.iscoroutine(result):
                                asyncio.run(result)
                        self.assertEqual(caught.exception.code, "invalid_approval_expiry")
                        self.assertEqual(send.call_count, 1)
            for proof in (None, "", " ", 17, {}):
                with self.subTest(client=cls.__name__, proof=proof):
                    first = AgentResponse(428, {}, json.dumps(required).encode())
                    poll = AgentResponse(200, {}, json.dumps({"status": "approved", "approvalProof": proof}).encode())
                    with patch.object(client, "_send", side_effect=[first, poll]) as send:
                        with self.assertRaises(PassgrantError) as caught:
                            result = client.request(url)
                            if asyncio.iscoroutine(result):
                                asyncio.run(result)
                        self.assertEqual(caught.exception.code, "invalid_approval_proof")
                        self.assertEqual(send.call_count, 2)

    def test_sync_and_async_check_deadline_at_replay_dispatch(self) -> None:
        url = "https://agent.invalid/deploy"
        key = AgentKeyPair.generate()
        to_thread = asyncio.to_thread
        for cls in (PassgrantAgentClient, AsyncPassgrantAgentClient):
            phases = ["signing", "in_flight"]
            if cls is AsyncPassgrantAgentClient:
                phases.append("transport_queue")
            for phase in phases:
                for with_expiry in (False, True):
                    with self.subTest(client=cls.__name__, phase=phase, with_expiry=with_expiry):
                        clock = 100
                        client = cls(key, [])
                        prepare = client._prepare
                        sent = []
                        approvals = {"error": "approval_required", "pollUrl": url + "/status"}
                        if with_expiry:
                            approvals["expiresAt"] = 105

                        def advance_clock():
                            nonlocal clock
                            clock += 6 if with_expiry else 11

                        def prepare_request(*args):
                            req = prepare(*args)
                            if phase == "signing" and req.has_header("Approval-proof"):
                                advance_clock()
                            return req

                        def send(req):
                            sent.append(req.full_url)
                            if len(sent) == 1:
                                return AgentResponse(428, {}, json.dumps(approvals).encode())
                            if len(sent) == 2:
                                return AgentResponse(200, {}, b'{"status":"approved","approvalProof":"fixture"}')
                            if phase == "in_flight":
                                advance_clock()
                            return AgentResponse(200, {}, b"deployed")

                        async def queued_transport(fn, *args):
                            if phase == "transport_queue" and fn == client._send_approved:
                                def dispatch():
                                    advance_clock()
                                    return fn(*args)

                                return await to_thread(dispatch)
                            return await to_thread(fn, *args)

                        client._prepare = prepare_request
                        client._send = send
                        fake_time = SimpleNamespace(monotonic=lambda: clock, time=lambda: clock)

                        def request():
                            result = client.request(url, approval_timeout_seconds=10)
                            return asyncio.run(result) if asyncio.iscoroutine(result) else result

                        with patch("passgrant.client.time", fake_time), patch("asyncio.to_thread", queued_transport):
                            if phase == "in_flight":
                                self.assertEqual(request().text(), "deployed")
                                self.assertEqual(sent, [url, url + "/status", url])
                            else:
                                with self.assertRaises(PassgrantError) as caught:
                                    request()
                                self.assertEqual(
                                    caught.exception.code, "approval_expired" if with_expiry else "approval_timeout",
                                )
                                self.assertEqual(sent, [url, url + "/status"])

    def test_sync_and_async_replay_over_loopback_and_stop_at_redirects(self) -> None:
        paths = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_GET(self):
                paths.append(self.path)
                if self.path == "/deploy" and self.headers.get("Approval-Proof") == "fixture":
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b"deployed")
                elif self.path == "/status":
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b'{"status":"approved","approvalProof":"fixture"}')
                elif self.path in ("/deploy", "/wait"):
                    self.send_response(428)
                    self.end_headers()
                    self.wfile.write(json.dumps({
                        "error": "approval_required",
                        "pollUrl": base + ("/status" if self.path == "/deploy" else "/poll"),
                    }).encode())
                elif self.path == "/target":
                    self.send_response(200)
                    self.end_headers()
                else:
                    self.send_response(307)
                    self.send_header("Location", base + "/target")
                    self.end_headers()

        with HTTPServer(("127.0.0.1", 0), Handler) as server:
            base = f"http://127.0.0.1:{server.server_port}"
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                key = AgentKeyPair.generate()
                for cls in (PassgrantAgentClient, AsyncPassgrantAgentClient):
                    with self.subTest(client=cls.__name__):
                        client = cls(key, [])

                        def request(path):
                            result = client.request(base + path)
                            return asyncio.run(result) if asyncio.iscoroutine(result) else result

                        paths.clear()
                        self.assertEqual(request("/deploy").text(), "deployed")
                        self.assertEqual(request("/redirect").status, 307)
                        with self.assertRaises(PassgrantError) as caught:
                            request("/wait")
                        self.assertEqual(caught.exception.code, "approval_poll_failed")
                        self.assertEqual(paths, ["/deploy", "/status", "/deploy", "/redirect", "/wait", "/poll"])
            finally:
                server.shutdown()
                thread.join()


if __name__ == "__main__":
    unittest.main()
