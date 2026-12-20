package com.passgrant.sdk

import kotlin.coroutines.Continuation
import kotlin.coroutines.EmptyCoroutineContext
import kotlin.coroutines.startCoroutine
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

internal fun runSuspendTest(block: suspend () -> Unit) {
    var outcome: Result<Unit>? = null
    block.startCoroutine(object : Continuation<Unit> {
        override val context = EmptyCoroutineContext
        override fun resumeWith(result: Result<Unit>) {
            outcome = result
        }
    })
    requireNotNull(outcome) { "Suspend test did not complete synchronously" }.getOrThrow()
}

internal class RecordingPasskeyAuthenticator : PasskeyAuthenticator {
    val requests = mutableListOf<PasskeyRequest>()

    override suspend fun assert(request: PasskeyRequest): WebAuthnAssertionPayload {
        requests.add(request)
        val clientData = """{"type":"webauthn.get","challenge":"${request.challenge}","origin":"https://${request.rpId}"}"""
        return WebAuthnAssertionPayload(
            credentialId = "cred_kmp_001",
            clientDataJSON = Base64Url.encode(clientData.encodeToByteArray()),
            authenticatorData = Base64Url.encode(ByteArray(37) { 0x05 }),
            signature = Base64Url.encode(ByteArray(64) { 0x42 }),
            userHandle = Base64Url.encode("sub_opaque_alice_01".encodeToByteArray())
        )
    }
}

internal fun buildApprovalJson(
    actionDigest: String = "6zwa09V0IY9GjSVM8jJU_VhMXoYIaPNuTGAuxha1PQk",
    verificationCode: String = "KHPP-59FT",
    challenge: String = actionDigest,
    userVerification: String = "required",
    revokeChallenge: String = PassgrantDigest.computeRevokeChallenge("mnd_root_001")
): String = """
{
  "approvalId": "apr_kmp_001",
  "rootMandateId": "mnd_root_001",
  "mandateId": "sub_child_001",
  "rootMandateRevoked": false,
  "revokeChallenge": "$revokeChallenge",
  "agentName": "nightly-release-bot",
  "agentJkt": "FtIu-VbGrfe_KB6CH7GNwODB72MNxj_ml11dEvO-7kk",
  "verificationCode": "$verificationCode",
  "actionDigest": "$actionDigest",
  "method": "POST",
  "path": "/api/v1/deployments?dryRun=0",
  "scope": "deployments:prod",
  "summary": {
    "title": "Deploy release v2.4.0 to production",
    "agentName": "nightly-release-bot",
    "resource": "prod-cluster-tokyo",
    "risk": "high",
    "fields": [{ "label": "Release", "value": "v2.4.0" }]
  },
  "status": "pending",
  "createdAt": 1766200000,
  "expiresAt": 1766200300,
  "webauthn": {
    "rpId": "passgrant.example",
    "challenge": "$challenge",
    "userVerification": "$userVerification",
    "timeout": 300000,
    "allowCredentials": [{ "type": "public-key", "id": "cred_kmp_001" }]
  }
}
""".trimIndent()

class PassgrantCommonTests {
    @Test
    fun base64UrlRoundTripAndValidation() {
        val samples = listOf(
            ByteArray(0),
            byteArrayOf(0x00),
            byteArrayOf(0xFB.toByte(), 0xFF.toByte(), 0xFE.toByte(), 0x01, 0x02),
            "passgrant:action:v1:hello".encodeToByteArray()
        )
        for (sample in samples) {
            val encoded = Base64Url.encode(sample)
            assertTrue('+' !in encoded && '/' !in encoded && '=' !in encoded)
            assertContentEquals(sample, Base64Url.decode(encoded))
        }
        assertFailsWith<PassgrantError.InvalidBase64Url> { Base64Url.decode("abc+def") }
        assertFailsWith<PassgrantError.InvalidBase64Url> { Base64Url.decode("abc=") }
        assertFailsWith<PassgrantError.InvalidBase64Url> { Base64Url.decode("a") }
    }

    @Test
    fun sha256KnownVectors() {
        val emptyHex = Sha256.digest(ByteArray(0)).joinToString("") {
            (it.toInt() and 0xFF).toString(16).padStart(2, '0')
        }
        assertEquals("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", emptyHex)

        val abcHex = Sha256.digest("abc".encodeToByteArray()).joinToString("") {
            (it.toInt() and 0xFF).toString(16).padStart(2, '0')
        }
        assertEquals("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", abcHex)
    }

    @Test
    fun approveRejectAndKillSwitchRoundTrip() = runSuspendTest {
        val passkey = RecordingPasskeyAuthenticator()
        val approvalJson = buildApprovalJson()
        val seenRequests = mutableListOf<HttpRequest>()

        val transport = object : HttpTransport {
            override suspend fun send(request: HttpRequest): HttpResponse {
                seenRequests.add(request)
                return when {
                    request.method == "GET" && request.url.endsWith("/approvals/apr_kmp_001") ->
                        HttpResponse(200, approvalJson)
                    request.method == "POST" && request.url.endsWith("/approvals/apr_kmp_001/decide") -> {
                        val body = CanonicalJson.parse(requireNotNull(request.body)).asObject().fields
                        val decision = body.requireString("decision")
                        val status = if (decision == "approve") "approved" else "rejected"
                        HttpResponse(
                            200,
                            """{"approvalId":"apr_kmp_001","status":"$status","decidedAt":1766200150}"""
                        )
                    }
                    request.method == "POST" && request.url.endsWith("/mandates/mnd_root_001/revoke") -> {
                        val body = CanonicalJson.parse(requireNotNull(request.body)).asObject().fields
                        val reason = body.requireString("reason")
                        HttpResponse(
                            200,
                            """{"mandateId":"mnd_root_001","revoked":true,"revokedAt":1766200200,"reason":"$reason"}"""
                        )
                    }
                    else -> HttpResponse(404, """{"error":"not_found","message":"Not found"}""")
                }
            }
        }

        val client = PassgrantApproverClient(
            baseUrl = "https://passgrant.example",
            httpTransport = transport,
            passkeyAuthenticator = passkey
        )

        val record = client.fetchApproval(
            approvalId = "apr_kmp_001",
            expectedActionDigest = "6zwa09V0IY9GjSVM8jJU_VhMXoYIaPNuTGAuxha1PQk"
        )
        assertEquals("KHPP-59FT", record.verificationCode)
        assertEquals(ApprovalStatus.PENDING, record.status)

        val approveRes = client.approve(record)
        assertEquals(ApprovalStatus.APPROVED, approveRes.status)
        assertEquals(record.actionDigest, passkey.requests[0].challenge)
        assertEquals("required", passkey.requests[0].userVerification)

        val rejectRes = client.reject(record)
        assertEquals(ApprovalStatus.REJECTED, rejectRes.status)

        val revokeRes = client.revokeRootMandate(
            rootMandateId = record.rootMandateId,
            rpId = record.webauthn.rpId,
            allowCredentials = record.webauthn.allowCredentials,
            reason = "kill_switch_kmp_test"
        )
        assertTrue(revokeRes.revoked)
        assertEquals("mnd_root_001", revokeRes.mandateId)
        assertEquals(
            PassgrantDigest.computeRevokeChallenge("mnd_root_001"),
            passkey.requests[2].challenge
        )
        assertEquals("required", passkey.requests[2].userVerification)
    }

    @Test
    fun rejectsTamperedActionDigestChallengeUvAndVerificationCode() = runSuspendTest {
        fun clientWithBody(json: String): PassgrantApproverClient =
            PassgrantApproverClient(
                baseUrl = "https://passgrant.example",
                httpTransport = object : HttpTransport {
                    override suspend fun send(request: HttpRequest) = HttpResponse(200, json)
                }
            )

        // 1. expectedActionDigest mismatch
        assertFailsWith<PassgrantError.ActionDigestMismatch> {
            clientWithBody(buildApprovalJson()).fetchApproval(
                approvalId = "apr_kmp_001",
                expectedActionDigest = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
            )
        }

        // 2. challenge != actionDigest
        assertFailsWith<PassgrantError.ChallengeMismatch> {
            clientWithBody(buildApprovalJson(challenge = "tampered_challenge")).fetchApproval("apr_kmp_001")
        }

        // 3. UV downgrade
        assertFailsWith<PassgrantError.UserVerificationRequired> {
            clientWithBody(buildApprovalJson(userVerification = "preferred")).fetchApproval("apr_kmp_001")
        }

        // 4. verificationCode mismatch
        assertFailsWith<PassgrantError.VerificationCodeMismatch> {
            clientWithBody(buildApprovalJson(verificationCode = "2222-2222")).fetchApproval("apr_kmp_001")
        }

        // 5. revokeChallenge mismatch
        assertFailsWith<PassgrantError.RevokeChallengeMismatch> {
            clientWithBody(buildApprovalJson(revokeChallenge = "tampered_revoke")).fetchApproval("apr_kmp_001")
        }
    }

    @Test
    fun mapsHttpErrors() = runSuspendTest {
        val client = PassgrantApproverClient(
            baseUrl = "https://passgrant.example",
            httpTransport = object : HttpTransport {
                override suspend fun send(request: HttpRequest) =
                    HttpResponse(404, """{"error":"approval_not_found","message":"Approval request not found"}""")
            }
        )
        val err = assertFailsWith<PassgrantError.HttpError> {
            client.fetchApproval("apr_missing")
        }
        assertEquals(404, err.statusCode)
        assertEquals("approval_not_found", err.code)
        assertEquals("Approval request not found", err.serverMessage)
    }
}
