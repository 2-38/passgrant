"""Unit tests for Python PassgrantAgentClient, attenuation guards, 428 auto-poll, and CLI."""

from __future__ import annotations

import json
import subprocess
import sys
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT_DIR / "python"))

from passgrant import (
    AgentKeyPair,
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


if __name__ == "__main__":
    unittest.main()
