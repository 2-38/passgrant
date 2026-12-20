package com.passgrant.sdk

import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class PassgrantConformanceVectorsTest {
    private fun loadVectors(): JsonValue.Obj {
        val candidates = listOfNotNull(
            System.getenv("PASSGRANT_VECTORS_PATH")?.let(::File),
            File("../../conformance/vectors.json"),
            File("conformance/vectors.json")
        )
        val file = candidates.firstOrNull { it.isFile }
            ?: error("conformance/vectors.json not found in ${candidates.map { it.absolutePath }}")
        return CanonicalJson.parse(file.readText(Charsets.UTF_8)).asObject()
    }

    @Test
    fun conformsToAllPassgrantVectors() {
        val root = loadVectors().fields

        // 1. JCS vectors
        val jcsCases = root.getValue("jcs").asArray().items
        assertEquals(3, jcsCases.size)
        for (entry in jcsCases) {
            val obj = entry.asObject().fields
            val input = obj.getValue("input")
            val expected = obj.requireString("canonical")
            assertEquals(expected, CanonicalJson.canonicalize(input))
        }

        // 2. Root mandate digest
        val rootMandate = root.getValue("rootMandate").asObject().fields
        val mandatePayload = rootMandate.getValue("payload")
        assertEquals(rootMandate.requireString("canonicalJson"), CanonicalJson.canonicalize(mandatePayload))
        assertEquals(rootMandate.requireString("digest"), PassgrantDigest.computeMandateDigest(mandatePayload))

        // 3. DPoP bodyHash
        val dpop = root.getValue("dpop").asObject().fields
        assertEquals(
            dpop.requireString("bodyHash"),
            PassgrantDigest.computeBodyHash(dpop.requireString("body").encodeToByteArray())
        )

        // 4. Action digest & verification code
        val action = root.getValue("action").asObject().fields
        val actionInputVal = action.getValue("input")
        val expectedDigest = action.requireString("actionDigest")
        val expectedCode = action.requireString("verificationCode")

        assertEquals(expectedDigest, PassgrantDigest.computeActionDigest(actionInputVal))

        val typedInput = ActionDigestInput.fromJsonValue(actionInputVal)
        val actualDigest = PassgrantDigest.computeActionDigest(typedInput)
        assertEquals(expectedDigest, actualDigest)
        assertEquals(expectedCode, PassgrantDigest.deriveVerificationCode(actualDigest))

        PassgrantDigest.verifyActionDigest(typedInput, expectedDigest)

        val tampered = "A" + expectedDigest.drop(1)
        assertFailsWith<PassgrantError.ActionDigestMismatch> {
            PassgrantDigest.verifyActionDigest(typedInput, tampered)
        }
    }
}
