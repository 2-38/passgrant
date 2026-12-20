package com.passgrant.sdk

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class AndroidAdaptersTest {
    @Test
    fun fetchesOnlyMatchingPendingPushWithoutAuthentication() = runSuspendTest {
        val fields = CanonicalJson.parse(java.io.File("../push-example.json").readText())
            .asObject().fields.mapValues { it.value.asString() }
        val full = FcmPayloadParser.parse(fields)
        assertFailsWith<PassgrantError.InvalidPushPayload> {
            FcmPayloadParser.parse(fields + ("expiresAt" to "1766200300.5"))
        }
        val minimal = FcmPayloadParser.parse(mapOf("passgrant_v" to "1", "approvalId" to full.approvalId))
        val expiry = requireNotNull(full.expiresAt)
        val valid = buildApprovalJson().replace("apr_kmp_001", full.approvalId)
        var body = valid
        val requests = mutableListOf<HttpRequest>()
        val authenticator = RecordingPasskeyAuthenticator()
        val client = PassgrantApproverClient(
            "https://passgrant.example",
            object : HttpTransport {
                override suspend fun send(request: HttpRequest): HttpResponse {
                    requests.add(request)
                    return HttpResponse(200, body)
                }
            },
            authenticator
        )
        for (push in listOf(minimal, full)) {
            val record = client.fetchApprovalFromPush(push) { expiry - 1 }
            assertEquals(full.approvalId, record.approvalId)
        }
        val mismatches = listOf(
            full.copy(rpId = "PASSGRANT.example"),
            minimal.copy(verificationCode = "2222-2222"),
            minimal.copy(actionDigest = "AAAA"),
            full.copy(expiresAt = expiry + 1)
        )
        for (push in mismatches) {
            assertFailsWith<PassgrantError> { client.fetchApprovalFromPush(push) { expiry - 1 } }
        }
        assertFailsWith<PassgrantError> { client.fetchApprovalFromPush(minimal) { expiry } }
        assertFailsWith<PassgrantError> {
            client.fetchApprovalFromPush(minimal.copy(approvalId = "..")) { expiry - 1 }
        }
        val invalidRecords = listOf(
            buildApprovalJson(),
            valid.replace("pending", "approved"),
            valid.replace("false", "true"),
            valid.replace("required", "preferred")
        )
        for (invalid in invalidRecords) {
            body = invalid
            assertFailsWith<PassgrantError> { client.fetchApprovalFromPush(minimal) { expiry - 1 } }
        }
        assertEquals(3 + mismatches.size + invalidRecords.size, requests.size)
        for (request in requests) {
            assertEquals("GET", request.method)
            assertEquals("https://passgrant.example/approvals/apr_demo_001", request.url)
        }
        assertEquals(0, authenticator.requests.size)
    }

    @Test
    fun buildsCredentialManagerRequestJsonAndParsesResponse() = runSuspendTest {
        val challenge = "6zwa09V0IY9GjSVM8jJU_VhMXoYIaPNuTGAuxha1PQk"
        val requestJson = CredentialManagerRequestBuilder.buildRequestJson(
            PasskeyRequest(
                rpId = "passgrant.example",
                challenge = challenge,
                userVerification = "required",
                allowCredentials = listOf(AllowedCredential(id = "Y3JlZF9hbmRyb2lkXzAwMQ")),
                timeoutMs = 300000
            )
        )
        val parsedReq = CanonicalJson.parse(requestJson).asObject().fields
        assertEquals(challenge, parsedReq.requireString("challenge"))
        assertEquals("passgrant.example", parsedReq.requireString("rpId"))
        assertEquals("required", parsedReq.requireString("userVerification"))
        assertEquals(300000L, parsedReq.requireLong("timeout"))

        // Rejects UV downgrade
        assertFailsWith<PassgrantError.UserVerificationRequired> {
            CredentialManagerRequestBuilder.buildRequestJson(
                PasskeyRequest(
                    rpId = "passgrant.example",
                    challenge = challenge,
                    userVerification = "discouraged"
                )
            )
        }

        // Round-trip through CredentialManagerPasskeyAuthenticator
        val authenticator = CredentialManagerPasskeyAuthenticator { reqJson ->
            val req = CanonicalJson.parse(reqJson).asObject().fields
            val ch = req.requireString("challenge")
            val clientData = Base64Url.encode(
                """{"type":"webauthn.get","challenge":"$ch","origin":"android:apk-key-hash:demo"}""".encodeToByteArray()
            )
            """
            {
              "id": "Y3JlZF9hbmRyb2lkXzAwMQ",
              "rawId": "Y3JlZF9hbmRyb2lkXzAwMQ",
              "type": "public-key",
              "response": {
                "clientDataJSON": "$clientData",
                "authenticatorData": "${Base64Url.encode(ByteArray(37) { 0x05 })}",
                "signature": "${Base64Url.encode(ByteArray(64) { 0x33 })}",
                "userHandle": "${Base64Url.encode("sub_opaque_alice_01".encodeToByteArray())}"
              }
            }
            """.trimIndent()
        }

        val assertion = authenticator.assert(
            PasskeyRequest(
                rpId = "passgrant.example",
                challenge = challenge,
                userVerification = "required",
                allowCredentials = listOf(AllowedCredential(id = "Y3JlZF9hbmRyb2lkXzAwMQ"))
            )
        )
        assertEquals("Y3JlZF9hbmRyb2lkXzAwMQ", assertion.credentialId)
        assertEquals(Base64Url.encode("sub_opaque_alice_01".encodeToByteArray()), assertion.userHandle)
    }

    @Test
    fun parsesValidFcmPayloadAndRejectsUnsafeOnes() {
        val valid = FcmPayloadParser.parse(
            mapOf(
                "passgrant_v" to "1",
                "approvalId" to "apr_fcm_001",
                "approvalUrl" to "https://approve.passgrant.example/approve/apr_fcm_001",
                "rpId" to "passgrant.example",
                "verificationCode" to "KHPP-59FT",
                "actionDigest" to "6zwa09V0IY9GjSVM8jJU_VhMXoYIaPNuTGAuxha1PQk",
                "title" to "Deploy release v2.4.0 to production",
                "expiresAt" to "1766200300"
            )
        )
        assertEquals(1, valid.version)
        assertEquals("apr_fcm_001", valid.approvalId)
        assertEquals("passgrant.example", valid.rpId)
        assertEquals("KHPP-59FT", valid.verificationCode)
        assertEquals("6zwa09V0IY9GjSVM8jJU_VhMXoYIaPNuTGAuxha1PQk", valid.actionDigest)
        assertEquals(1766200300L, valid.expiresAt)

        // Rejects secret key in push payload
        assertFailsWith<PassgrantError.InvalidPushPayload> {
            FcmPayloadParser.parse(
                mapOf(
                    "passgrant_v" to "1",
                    "approvalId" to "apr_fcm_001",
                    "approvalProof" to "apf_forbidden"
                )
            )
        }

        // Rejects non-HTTPS approvalUrl
        assertFailsWith<PassgrantError.InvalidPushPayload> {
            FcmPayloadParser.parse(
                mapOf(
                    "passgrant_v" to "1",
                    "approvalId" to "apr_fcm_001",
                    "approvalUrl" to "http://evil.example/approve/apr_fcm_001"
                )
            )
        }

        // Rejects verificationCode mismatch against actionDigest
        assertFailsWith<PassgrantError.VerificationCodeMismatch> {
            FcmPayloadParser.parse(
                mapOf(
                    "passgrant_v" to "1",
                    "approvalId" to "apr_fcm_001",
                    "verificationCode" to "2222-2222",
                    "actionDigest" to "6zwa09V0IY9GjSVM8jJU_VhMXoYIaPNuTGAuxha1PQk"
                )
            )
        }

        // Rejects unsupported version
        assertFailsWith<PassgrantError.InvalidPushPayload> {
            FcmPayloadParser.parse(
                mapOf(
                    "passgrant_v" to "2",
                    "approvalId" to "apr_fcm_001"
                )
            )
        }
    }
}
