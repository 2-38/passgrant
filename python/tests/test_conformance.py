"""Verifies conformance/vectors.json 100% and runs Node TS <-> Python mutual signature interop."""

from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT_DIR / "python"))

from passgrant import (
    AgentKeyPair,
    PassgrantError,
    assert_constraints_attenuated,
    b64url_decode,
    b64url_encode,
    canonicalize_json,
    compute_action_digest,
    compute_body_hash,
    compute_jwk_thumbprint,
    compute_mandate_digest,
    create_dpop_proof,
    derive_verification_code,
    issue_sub_mandate,
    mandate_signing_input,
    public_key_from_seed,
    sign,
    verify,
    verify_dpop_proof_signature,
)


class TestConformanceVectors(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        vectors_path = ROOT_DIR / "conformance" / "vectors.json"
        cls.vectors = json.loads(vectors_path.read_text("utf-8"))

    def test_jcs_vectors(self) -> None:
        for case in self.vectors["jcs"]:
            with self.subTest(case=case["name"]):
                self.assertEqual(canonicalize_json(case["input"]), case["canonical"])

    def test_jwk_thumbprints(self) -> None:
        for case in self.vectors["jwkThumbprints"]:
            with self.subTest(case=case["name"]):
                self.assertEqual(compute_jwk_thumbprint(case["jwk"]), case["jkt"])

    def test_ed25519_vector(self) -> None:
        vec = self.vectors["ed25519"]
        seed = bytes.fromhex(vec["seedHex"])
        pub = bytes.fromhex(vec["publicKeyHex"])
        self.assertEqual(public_key_from_seed(seed), pub)
        sig = sign(seed, vec["message"].encode("utf-8"))
        self.assertEqual(b64url_encode(sig), vec["signatureBase64Url"])
        self.assertTrue(verify(pub, sig, vec["message"].encode("utf-8")))

    def test_root_mandate_digest(self) -> None:
        vec = self.vectors["rootMandate"]
        self.assertEqual(canonicalize_json(vec["payload"]), vec["canonicalJson"])
        self.assertEqual(mandate_signing_input(vec["payload"]).decode("utf-8"), vec["signingInputUtf8"])
        self.assertEqual(compute_mandate_digest(vec["payload"]), vec["digest"])

    def test_sub_mandate_attenuation_and_signature(self) -> None:
        vec = self.vectors["subMandate"]
        parent_key = AgentKeyPair.from_private_jwk(vec["parentPrivateJwk"])
        root_payload = self.vectors["rootMandate"]["payload"]
        parent_env = {
            "payload": root_payload,
            "agentPublicKey": vec["parentPublicJwk"],
            "proof": {"type": "webauthn", "assertion": {}},
        }
        sub = issue_sub_mandate(
            parent_envelope=parent_env,
            parent_key_pair=parent_key,
            child_public_jwk=vec["childPublicJwk"],
            mandate_id=vec["payload"]["mandateId"],
            scopes=vec["payload"]["scopes"],
            step_up_scopes=vec["payload"]["stepUpScopes"],
            constraints=vec["payload"]["constraints"],
            max_depth=vec["payload"]["maxDepth"],
            issued_at=vec["payload"]["issuedAt"],
            expires_at=vec["payload"]["expiresAt"],
        )
        self.assertEqual(sub["payload"], vec["payload"])
        self.assertEqual(compute_mandate_digest(sub["payload"]), vec["digest"])
        self.assertEqual(sub["proof"]["signature"], vec["signatureBase64Url"])
        self.assertTrue(
            AgentKeyPair.verify_with_jwk(
                vec["parentPublicJwk"],
                b64url_decode(vec["signatureBase64Url"]),
                mandate_signing_input(vec["payload"]),
            )
        )

    def test_dpop_proof_vector(self) -> None:
        vec = self.vectors["dpop"]
        signer = AgentKeyPair.from_private_jwk(vec["signerPrivateJwk"])
        self.assertEqual(compute_body_hash(vec["body"]), vec["bodyHash"])
        proof, payload = create_dpop_proof(
            key_pair=signer,
            method=vec["method"],
            url=vec["url"],
            body=vec["body"],
            iat=vec["payload"]["iat"],
            jti=vec["payload"]["jti"],
        )
        self.assertEqual(payload, vec["payload"])
        self.assertEqual(proof, vec["proof"])
        ok, decoded = verify_dpop_proof_signature(proof, vec["signerPublicJwk"])
        self.assertTrue(ok)
        self.assertEqual(decoded, vec["payload"])

    def test_action_digest_and_verification_code(self) -> None:
        vec = self.vectors["action"]
        digest = compute_action_digest(vec["input"])
        self.assertEqual(digest, vec["actionDigest"])
        self.assertEqual(derive_verification_code(digest), vec["verificationCode"])

    def test_cross_language_python_to_node_and_node_to_python(self) -> None:
        # Python generates fresh Ed25519 key + DPoP proof -> Node TS verifies it AND returns a TS-signed proof -> Python verifies TS proof
        py_pair = AgentKeyPair.generate()
        py_proof, py_payload = create_dpop_proof(
            key_pair=py_pair,
            method="POST",
            url="https://interop.example/api/v1/transfer",
            body='{"amount":1000}',
        )

        node_script = """
        import { verifyDpopProof, generateAgentKeyPair, createDpopProof, MemoryStore, computeBodyHash } from './packages/core/dist/index.js';
        const input = JSON.parse(process.argv[1]);
        const store = new MemoryStore();
        const verified = await verifyDpopProof({
          proof: input.proof,
          expectedMethod: 'POST',
          expectedUrl: 'https://interop.example/api/v1/transfer',
          expectedBodyHash: await computeBodyHash('{"amount":1000}'),
          publicJwk: input.publicJwk,
          agentJkt: input.jkt,
          jtiStore: store,
        });
        const tsPair = await generateAgentKeyPair('Ed25519');
        const tsProof = await createDpopProof({
          keyPair: tsPair,
          method: 'DELETE',
          url: 'https://interop.example/api/v1/resource/42',
          body: '',
        });
        console.log(JSON.stringify({
          verifiedJti: verified.jti,
          tsPublicJwk: tsPair.publicJwk,
          tsJkt: tsPair.jkt,
          tsProof: tsProof.proof,
        }));
        """
        proc = subprocess.run(
            [
                "node",
                "--input-type=module",
                "-e",
                node_script,
                json.dumps({"proof": py_proof, "publicJwk": py_pair.public_jwk, "jkt": py_pair.jkt}),
            ],
            cwd=str(ROOT_DIR),
            capture_output=True,
            text=True,
            check=True,
        )
        out = json.loads(proc.stdout)
        self.assertEqual(out["verifiedJti"], py_payload["jti"])
        self.assertEqual(compute_jwk_thumbprint(out["tsPublicJwk"]), out["tsJkt"])

        ok, ts_decoded = verify_dpop_proof_signature(out["tsProof"], out["tsPublicJwk"])
        self.assertTrue(ok)
        self.assertIsNotNone(ts_decoded)
        self.assertEqual(ts_decoded["htm"], "DELETE")

    def test_constraints_attenuation_rejects_nan_inf_and_negative_values(self) -> None:
        # Reject NaN / Inf / oversized-int / negative maxAmount both with and without parent maxAmount
        for parent in ({}, {"maxAmount": 100}):
            for bad in (float("nan"), float("inf"), float("-inf"), 10**309, -1, True):
                with self.assertRaises(PassgrantError) as ctx:
                    assert_constraints_attenuated(parent, {"maxAmount": bad})
                self.assertEqual(ctx.exception.code, "constraint_escalation")

        # Reject malformed non-finite parent maxAmount fail-closed as well
        for bad_parent in (float("nan"), 10**309, -1):
            with self.assertRaises(PassgrantError) as ctx:
                assert_constraints_attenuated({"maxAmount": bad_parent}, {"maxAmount": 10})
            self.assertEqual(ctx.exception.code, "constraint_escalation")

        # Reject negative / float (including integer-valued float like 3.0) / bool maxRequests
        # even when parent omits maxRequests, matching normative Rust Option<u64>
        for parent in ({}, {"maxRequests": 10}):
            for bad in (-1, 1.5, 3.0, True):
                with self.assertRaises(PassgrantError) as ctx:
                    assert_constraints_attenuated(parent, {"maxRequests": bad})
                self.assertEqual(ctx.exception.code, "constraint_escalation")

        # Reject malformed parent maxRequests fail-closed
        for bad_parent in (-1, 3.0, True):
            with self.assertRaises(PassgrantError) as ctx:
                assert_constraints_attenuated({"maxRequests": bad_parent}, {"maxRequests": 1})
            self.assertEqual(ctx.exception.code, "constraint_escalation")

        # Explicit None (JSON null) is treated as unset when parent omits the limit,
        # and rejected when parent defines a limit
        assert_constraints_attenuated({}, {"maxAmount": None, "maxRequests": None})
        with self.assertRaises(PassgrantError) as ctx:
            assert_constraints_attenuated({"maxAmount": 100}, {"maxAmount": None})
        self.assertEqual(ctx.exception.code, "constraint_escalation")
        with self.assertRaises(PassgrantError) as ctx:
            assert_constraints_attenuated({"maxRequests": 10}, {"maxRequests": None})
        self.assertEqual(ctx.exception.code, "constraint_escalation")


if __name__ == "__main__":
    unittest.main()
