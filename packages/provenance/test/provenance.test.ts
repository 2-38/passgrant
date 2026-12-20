import { describe, expect, it, vi } from "vitest";
import {
  IN_TOTO_STATEMENT_V1_TYPE,
  ProvenanceMismatchError,
  SLSA_PROVENANCE_V1_PREDICATE_TYPE,
  computeManifestDigest,
  createSignedAttestationBundle,
  derToP1363,
  dssePreAuthEncoding,
  generateProvenanceSigningKeyPair,
  generateReleaseManifest,
  p1363ToDer,
  sha256Hex,
  signReleaseManifest,
  verifyGitHubAttestationBundle,
  verifySignedLiveDeploymentProvenance,
  verifySignedReleaseManifest,
  type InTotoStatement,
  type ManifestSignatureAlgorithm,
} from "../src/index.js";

async function makeSampleManifest() {
  return generateReleaseManifest({
    repository: "kandotrun/passgrant",
    commitSha: "0123456789abcdef0123456789abcdef01234567",
    tag: "v0.1.0",
    builtAt: "2026-12-21T00:00:00Z",
    files: [
      {
        path: "/assets/approver.js",
        content: "console.log('passgrant-signed-ts');",
        contentType: "application/javascript",
      },
      {
        path: "/index.html",
        content: "<!doctype html><html><body>passgrant</body></html>",
        contentType: "text/html",
      },
    ],
  });
}

describe("@passgrant/provenance cryptographic signatures & Sigstore DSSE attestations", () => {
  for (const algorithm of ["Ed25519", "ES256"] as ManifestSignatureAlgorithm[]) {
    it(`signs and verifies ReleaseBuildManifest offline with ${algorithm} and fails closed on attacks`, async () => {
      const signingKey = await generateProvenanceSigningKeyPair(algorithm);
      const rogueKey = await generateProvenanceSigningKeyPair(algorithm);
      const manifest = await makeSampleManifest();
      const expectedDigest = await computeManifestDigest(manifest);

      const signed = await signReleaseManifest({
        manifest,
        algorithm,
        privateKey: signingKey.privateKey,
        publicKeyJwk: signingKey.publicKeyJwk,
      });

      const pinnedKeys = [{ publicKeyJwk: signingKey.publicKeyJwk }];

      // 1. Clean offline verification passes
      const verified = await verifySignedReleaseManifest({
        signed,
        pinnedKeys,
        expectedRepository: "kandotrun/passgrant",
        expectedTag: "v0.1.0",
        expectedCommitSha: "0123456789abcdef0123456789abcdef01234567",
      });
      expect(verified.ok).toBe(true);
      expect(verified.manifestDigest).toBe(expectedDigest);
      expect(verified.verifiedKeyId).toBe(signingKey.keyId);
      expect(verified.alg).toBe(algorithm);

      // 2. Empty pinnedKeys -> Fail-Closed
      await expect(
        verifySignedReleaseManifest({ signed, pinnedKeys: [] }),
      ).rejects.toMatchObject({ name: "ProvenanceMismatchError", code: "empty_pinned_keys" });

      // 3. Unknown signing key -> Fail-Closed
      await expect(
        verifySignedReleaseManifest({
          signed,
          pinnedKeys: [{ publicKeyJwk: rogueKey.publicKeyJwk }],
        }),
      ).rejects.toMatchObject({ name: "ProvenanceMismatchError", code: "unknown_signing_key" });

      // 4. Repository mismatch -> Fail-Closed
      await expect(
        verifySignedReleaseManifest({
          signed,
          pinnedKeys,
          expectedRepository: "attacker/passgrant",
        }),
      ).rejects.toMatchObject({ name: "ProvenanceMismatchError", code: "repository_mismatch" });

      // 5. Tag mismatch -> Fail-Closed
      await expect(
        verifySignedReleaseManifest({
          signed,
          pinnedKeys,
          expectedTag: "v9.9.9",
        }),
      ).rejects.toMatchObject({ name: "ProvenanceMismatchError", code: "tag_mismatch" });

      // 6. 1-byte tamper in manifest asset hash -> Fail-Closed
      const tamperedManifest = structuredClone(signed);
      const origHash = tamperedManifest.manifest.assets[0]!.sha256;
      tamperedManifest.manifest.assets[0]!.sha256 =
        (origHash.startsWith("a") ? "b" : "a") + origHash.slice(1);
      await expect(
        verifySignedReleaseManifest({ signed: tamperedManifest, pinnedKeys }),
      ).rejects.toMatchObject({ name: "ProvenanceMismatchError", code: "invalid_manifest_signature" });

      // 7. 1-char tamper in signature -> Fail-Closed
      const tamperedSig = structuredClone(signed);
      const firstChar = tamperedSig.signature.signature[0]!;
      tamperedSig.signature.signature = (firstChar === "A" ? "B" : "A") + tamperedSig.signature.signature.slice(1);
      await expect(
        verifySignedReleaseManifest({ signed: tamperedSig, pinnedKeys }),
      ).rejects.toMatchObject({ name: "ProvenanceMismatchError", code: "invalid_manifest_signature" });

      // 8. Algorithm downgrade/mismatch -> Fail-Closed
      const wrongAlg = structuredClone(signed);
      wrongAlg.signature.alg = algorithm === "Ed25519" ? "ES256" : "Ed25519";
      await expect(
        verifySignedReleaseManifest({ signed: wrongAlg, pinnedKeys }),
      ).rejects.toMatchObject({ name: "ProvenanceMismatchError", code: "algorithm_mismatch" });
    });
  }

  it("passes 64-byte ES256 inputs to Web Crypto as P1363 even when they start with 0x30", async () => {
    const { privateKey, publicKeyJwk } = await generateProvenanceSigningKeyPair("ES256");
    const signed = await signReleaseManifest({
      manifest: await makeSampleManifest(),
      algorithm: "ES256",
      privateKey,
      publicKeyJwk,
    });
    const pinnedKeys = [{ publicKeyJwk }];

    // Two 29-byte INTEGERs give a DER sequence that is also exactly 64 bytes.
    const padded = new Uint8Array(64).fill(1);
    padded.fill(0, 0, 3);
    padded.fill(0, 32, 35);
    const der = p1363ToDer(padded);
    expect(der.length).toBe(64);
    const raw = new Uint8Array(64).fill(0x30);

    // Observe the actual verifier. Neither synthetic input signs this manifest.
    const verify = vi.spyOn(crypto.subtle, "verify");
    try {
      for (const input of [raw, der]) {
        verify.mockClear();
        signed.signature.signature = Buffer.from(input).toString("base64url");
        await expect(verifySignedReleaseManifest({ signed, pinnedKeys })).rejects.toMatchObject({
          code: "invalid_manifest_signature",
        });
        const candidates = verify.mock.calls.map((call) => Buffer.from(call[2] as ArrayBuffer));
        expect(candidates.length).toBe(input === raw ? 1 : 2);
        expect(candidates[0]!.equals(input)).toBe(true);
        if (input === der) expect(candidates[1]!.equals(padded)).toBe(true);
      }
    } finally {
      verify.mockRestore();
    }
  });

  it("verifies combined signed manifest + live HTTPS deployment and fails closed on 1-byte tamper", async () => {
    const signingKey = await generateProvenanceSigningKeyPair("Ed25519");
    const assets: Record<string, { body: string; contentType: string }> = {
      "/assets/approver.js": { body: "console.log('passgrant-signed-ts');", contentType: "application/javascript" },
      "/index.html": { body: "<!doctype html><html><body>passgrant</body></html>", contentType: "text/html" },
    };
    const manifest = await makeSampleManifest();
    const signedManifest = await signReleaseManifest({
      manifest,
      algorithm: "Ed25519",
      privateKey: signingKey.privateKey,
      publicKeyJwk: signingKey.publicKeyJwk,
    });

    const mockFetch = async (input: RequestInfo | URL): Promise<Response> => {
      const url = new URL(String(input));
      const item = assets[url.pathname];
      if (!item) return new Response("Not Found", { status: 404 });
      return new Response(item.body, { status: 200, headers: { "Content-Type": item.contentType } });
    };

    const ok = await verifySignedLiveDeploymentProvenance({
      liveOrigin: "https://approve.passgrant.example",
      signedManifest,
      pinnedKeys: [{ publicKeyJwk: signingKey.publicKeyJwk }],
      expectedRepository: "kandotrun/passgrant",
      fetch: mockFetch,
    });
    expect(ok.ok).toBe(true);
    expect(ok.checkedCount).toBe(2);
    expect(ok.verifiedKeyId).toBe(signingKey.keyId);

    // 1-byte live asset tamper fails closed
    assets["/assets/approver.js"] = {
      body: "console.log('passgrant-signed-tX');",
      contentType: "application/javascript",
    };
    await expect(
      verifySignedLiveDeploymentProvenance({
        liveOrigin: "https://approve.passgrant.example",
        signedManifest,
        pinnedKeys: [{ publicKeyJwk: signingKey.publicKeyJwk }],
        expectedRepository: "kandotrun/passgrant",
        fetch: mockFetch,
      }),
    ).rejects.toMatchObject({ name: "ProvenanceMismatchError", code: "sha256_mismatch" });
  });

  it("verifies GitHub Artifact Attestation / Sigstore DSSE bundles (Ed25519 + ES256 DER) and fails closed on attacks", async () => {
    const manifest = await makeSampleManifest();
    const manifestSha256 = await sha256Hex(JSON.stringify(manifest));

    const statement: InTotoStatement = {
      _type: IN_TOTO_STATEMENT_V1_TYPE,
      subject: [
        {
          name: "passgrant-manifest.json",
          digest: { sha256: manifestSha256 },
        },
      ],
      predicateType: SLSA_PROVENANCE_V1_PREDICATE_TYPE,
      predicate: {
        buildDefinition: {
          buildType: "https://actions.github.io/buildtypes/workflow/v1",
          externalParameters: {
            workflow: {
              repository: "https://github.com/kandotrun/passgrant",
              ref: "refs/tags/v0.1.0",
              path: ".github/workflows/release.yml",
            },
          },
        },
        runDetails: {
          builder: {
            id: "https://github.com/actions/runner/github-hosted",
          },
        },
      },
    };

    // Check DSSE PAE format matches spec byte-for-byte
    const pae = dssePreAuthEncoding("application/vnd.in-toto+json", new TextEncoder().encode("{}"));
    expect(new TextDecoder().decode(pae)).toBe("DSSEv1 28 application/vnd.in-toto+json 2 {}");

    // 1. Ed25519 DSSE bundle
    const edKey = await generateProvenanceSigningKeyPair("Ed25519");
    const edBundle = await createSignedAttestationBundle({
      statement,
      algorithm: "Ed25519",
      privateKey: edKey.privateKey,
      keyId: edKey.keyId,
    });
    const edPinned = [{ publicKeyJwk: edKey.publicKeyJwk }];

    const okEd = await verifyGitHubAttestationBundle({
      bundle: edBundle,
      pinnedKeys: edPinned,
      expectedSubjectSha256: manifestSha256,
      expectedSubjectName: "passgrant-manifest.json",
      expectedRepository: "kandotrun/passgrant",
      expectedWorkflowPath: ".github/workflows/release.yml",
      expectedWorkflowRef: "refs/tags/v0.1.0",
      expectedBuilderId: "https://github.com/actions/runner/github-hosted",
    });
    expect(okEd.ok).toBe(true);
    expect(okEd.repository).toBe("kandotrun/passgrant");
    expect(okEd.verifiedKeyId).toBe(edKey.keyId);

    // 2. ES256 with ASN.1 DER signature (Sigstore Cosign format)
    const esKey = await generateProvenanceSigningKeyPair("ES256");
    const esBundle = await createSignedAttestationBundle({
      statement,
      algorithm: "ES256",
      privateKey: esKey.privateKey,
      keyId: "cosign-p256-key",
      derEncodeEs256: true,
    });
    const esPinned = [{ keyId: "cosign-p256-key", publicKeyJwk: esKey.publicKeyJwk }];
    const okEs = await verifyGitHubAttestationBundle({
      bundle: esBundle,
      pinnedKeys: esPinned,
      expectedSubjectSha256: manifestSha256,
      expectedSubjectName: "passgrant-manifest.json",
      expectedRepository: "kandotrun/passgrant",
      expectedWorkflowPath: ".github/workflows/release.yml",
    });
    expect(okEs.ok).toBe(true);
    expect(okEs.verifiedKeyId).toBe("cosign-p256-key");

    // 3. Subject 1-byte SHA-256 mismatch -> Fail-Closed
    const badSha = (manifestSha256.startsWith("0") ? "1" : "0") + manifestSha256.slice(1);
    await expect(
      verifyGitHubAttestationBundle({
        bundle: edBundle,
        pinnedKeys: edPinned,
        expectedSubjectSha256: badSha,
        expectedRepository: "kandotrun/passgrant",
      }),
    ).rejects.toMatchObject({ name: "ProvenanceMismatchError", code: "subject_digest_mismatch" });

    // 4. Repository mismatch -> Fail-Closed
    await expect(
      verifyGitHubAttestationBundle({
        bundle: edBundle,
        pinnedKeys: edPinned,
        expectedSubjectSha256: manifestSha256,
        expectedRepository: "evil/passgrant",
      }),
    ).rejects.toMatchObject({ name: "ProvenanceMismatchError", code: "repository_mismatch" });

    // 5. Workflow path mismatch -> Fail-Closed
    await expect(
      verifyGitHubAttestationBundle({
        bundle: edBundle,
        pinnedKeys: edPinned,
        expectedSubjectSha256: manifestSha256,
        expectedRepository: "kandotrun/passgrant",
        expectedWorkflowPath: ".github/workflows/untrusted.yml",
      }),
    ).rejects.toMatchObject({ name: "ProvenanceMismatchError", code: "workflow_mismatch" });

    // 6. PredicateType mismatch -> Fail-Closed
    await expect(
      verifyGitHubAttestationBundle({
        bundle: edBundle,
        pinnedKeys: edPinned,
        expectedSubjectSha256: manifestSha256,
        expectedPredicateType: "https://slsa.dev/provenance/v0.2",
        expectedRepository: "kandotrun/passgrant",
      }),
    ).rejects.toMatchObject({ name: "ProvenanceMismatchError", code: "predicate_type_mismatch" });

    // 7. Unknown signing key -> Fail-Closed
    const rogueKey = await generateProvenanceSigningKeyPair("Ed25519");
    await expect(
      verifyGitHubAttestationBundle({
        bundle: edBundle,
        pinnedKeys: [{ publicKeyJwk: rogueKey.publicKeyJwk }],
        expectedSubjectSha256: manifestSha256,
        expectedRepository: "kandotrun/passgrant",
      }),
    ).rejects.toMatchObject({ name: "ProvenanceMismatchError", code: "unknown_signing_key" });

    // 8. 1-byte tampered DSSE payload -> Fail-Closed
    const tamperedBundle = structuredClone(edBundle);
    const decoded = Buffer.from(tamperedBundle.dsseEnvelope.payload, "base64");
    decoded[5] = decoded[5]! ^ 0x01;
    tamperedBundle.dsseEnvelope.payload = decoded.toString("base64");
    await expect(
      verifyGitHubAttestationBundle({
        bundle: tamperedBundle,
        pinnedKeys: edPinned,
        expectedSubjectSha256: manifestSha256,
        expectedRepository: "kandotrun/passgrant",
      }),
    ).rejects.toMatchObject({ name: "ProvenanceMismatchError", code: "invalid_attestation_signature" });

    // 9. DER round-trip & strict rejection of malformed DER
    const sampleP1363 = new Uint8Array(64);
    sampleP1363.fill(0x81);
    const der = p1363ToDer(sampleP1363);
    expect(derToP1363(der)).toEqual(sampleP1363);
    expect(() => derToP1363(new Uint8Array([0x30, 0x06, 0x02, 0x01, 0x80, 0x02, 0x01, 0x01]))).toThrow(
      ProvenanceMismatchError,
    );

    // 10. Cross-language byte-exact manifest digest matches Rust passgrant-core
    const crossManifest = await generateReleaseManifest({
      repository: "kandotrun/passgrant",
      commitSha: "0123456789abcdef0123456789abcdef01234567",
      tag: "v0.1.0",
      builtAt: "2026-12-21T00:00:00Z",
      files: [
        {
          path: "/assets/approver.js",
          content: "console.log('passgrant-signed');",
          contentType: "application/javascript",
        },
        {
          path: "/index.html",
          content: "<!doctype html><html><body>passgrant</body></html>",
          contentType: "text/html",
        },
      ],
    });
    expect(await computeManifestDigest(crossManifest)).toBe(
      "16598c1049c7887bd37d5b18ddca45f2f16e8a0c4ea8fe68863493af17394844",
    );
  });
});
