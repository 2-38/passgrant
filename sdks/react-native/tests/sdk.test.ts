import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  base64UrlDecode,
  base64UrlEncode,
  canonicalizeJson,
  computeActionDigest,
  computeBodyHash,
  computeMandateDigest,
  computeRevokeChallenge,
  createNativeModuleDriver,
  createReactNativePasskeyDriver,
  decideApproval,
  deriveVerificationCode,
  fetchApproval,
  parsePushPayload,
  PassgrantApproverClient,
  PassgrantError,
  revokeRootMandate,
  verifyActionDigest,
  type ActionDigestInput,
  type ApprovalRecord,
  type FetchLike,
  type PasskeyDriver,
  type PasskeyRequest,
} from "../src/index.js";

function loadVectors() {
  const vectorsPath =
    process.env.PASSGRANT_VECTORS_PATH ??
    resolve(import.meta.dirname, "../../../conformance/vectors.json");
  return JSON.parse(readFileSync(vectorsPath, "utf8")) as {
    jcs: Array<{ name: string; input: unknown; canonical: string }>;
    rootMandate: { payload: unknown; canonicalJson: string; digest: string };
    dpop: { body: string; bodyHash: string };
    action: { input: ActionDigestInput; actionDigest: string; verificationCode: string };
  };
}

function makeApprovalRecord(overrides: Partial<ApprovalRecord> = {}): ApprovalRecord {
  const actionDigest = overrides.actionDigest ?? "6zwa09V0IY9GjSVM8jJU_VhMXoYIaPNuTGAuxha1PQk";
  const rootMandateId = overrides.rootMandateId ?? "mnd_root_001";
  return {
    approvalId: "apr_rn_001",
    rootMandateId,
    mandateId: "sub_child_001",
    rootMandateRevoked: false,
    revokeChallenge: computeRevokeChallenge(rootMandateId),
    agentName: "nightly-release-bot",
    agentJkt: "FtIu-VbGrfe_KB6CH7GNwODB72MNxj_ml11dEvO-7kk",
    verificationCode: deriveVerificationCode(actionDigest),
    actionDigest,
    method: "POST",
    path: "/api/v1/deployments?dryRun=0",
    scope: "deployments:prod",
    summary: {
      title: "Deploy release v2.4.0 to production",
      agentName: "nightly-release-bot",
      resource: "prod-cluster-tokyo",
      risk: "high",
      fields: [{ label: "Release", value: "v2.4.0" }],
    },
    status: "pending",
    createdAt: 1766200000,
    expiresAt: 1766200300,
    webauthn: {
      rpId: "passgrant.example",
      challenge: actionDigest,
      userVerification: "required",
      timeout: 300000,
      allowCredentials: [{ type: "public-key", id: "Y3JlZF9ybl8wMDE" }],
    },
    ...overrides,
  };
}

function makeMockDriver(): { driver: PasskeyDriver; requests: PasskeyRequest[] } {
  const requests: PasskeyRequest[] = [];
  const driver: PasskeyDriver = {
    async assert(request) {
      requests.push(request);
      const clientData = JSON.stringify({
        type: "webauthn.get",
        challenge: request.challenge,
        origin: `https://${request.rpId}`,
      });
      return {
        credentialId: "Y3JlZF9ybl8wMDE",
        clientDataJSON: base64UrlEncode(new TextEncoder().encode(clientData)),
        authenticatorData: base64UrlEncode(new Uint8Array(37).fill(5)),
        signature: base64UrlEncode(new Uint8Array(64).fill(0xab)),
        userHandle: base64UrlEncode(new TextEncoder().encode("sub_opaque_alice_01")),
      };
    },
  };
  return { driver, requests };
}

describe("Passgrant conformance/vectors.json", () => {
  it("matches JCS, rootMandate digest, bodyHash, actionDigest, and verificationCode", () => {
    const vectors = loadVectors();

    expect(vectors.jcs.length).toBe(3);
    for (const vec of vectors.jcs) {
      expect(canonicalizeJson(vec.input)).toBe(vec.canonical);
    }

    expect(canonicalizeJson(vectors.rootMandate.payload)).toBe(vectors.rootMandate.canonicalJson);
    expect(computeMandateDigest(vectors.rootMandate.payload)).toBe(vectors.rootMandate.digest);
    expect(computeBodyHash(vectors.dpop.body)).toBe(vectors.dpop.bodyHash);

    const actionDigest = computeActionDigest(vectors.action.input);
    expect(actionDigest).toBe(vectors.action.actionDigest);
    expect(deriveVerificationCode(actionDigest)).toBe(vectors.action.verificationCode);

    expect(() => verifyActionDigest(vectors.action.input, vectors.action.actionDigest)).not.toThrow();
    expect(() =>
      verifyActionDigest(vectors.action.input, `A${vectors.action.actionDigest.slice(1)}`),
    ).toThrow(PassgrantError);
  });

  it("enforces strict unpadded Base64URL encoding and decoding", () => {
    const samples = [
      new Uint8Array([]),
      new Uint8Array([0x00]),
      new Uint8Array([0xfb, 0xff, 0xfe, 0x01, 0x02]),
      new TextEncoder().encode("passgrant:action:v1:hello"),
    ];
    for (const sample of samples) {
      const encoded = base64UrlEncode(sample);
      expect(encoded).not.toMatch(/[+/=]/);
      expect(base64UrlDecode(encoded)).toEqual(sample);
    }
    expect(() => base64UrlDecode("abc+def")).toThrow(PassgrantError);
    expect(() => base64UrlDecode("abc=")).toThrow(PassgrantError);
    expect(() => base64UrlDecode("a")).toThrow(PassgrantError);
  });
});

describe("parsePushPayload (APNs / FCM / Expo)", () => {
  it("parses APNs, FCM, and Expo notification payloads", () => {
    const apns = parsePushPayload({
      aps: {
        alert: {
          title: "Passgrant Approval Required",
          body: "[KHPP-59FT] Deploy release v2.4.0 to production",
        },
        "interruption-level": "time-sensitive",
      },
      passgrant: {
        v: 1,
        approvalId: "apr_apns_001",
        approvalUrl: "https://approve.passgrant.example/approve/apr_apns_001",
        rpId: "passgrant.example",
        verificationCode: "KHPP-59FT",
        actionDigest: "6zwa09V0IY9GjSVM8jJU_VhMXoYIaPNuTGAuxha1PQk",
        expiresAt: 1766200300,
      },
    });
    expect(apns.provider).toBe("apns");
    expect(apns.approvalId).toBe("apr_apns_001");
    expect(apns.rpId).toBe("passgrant.example");
    expect(apns.verificationCode).toBe("KHPP-59FT");
    expect(apns.actionDigest).toBe("6zwa09V0IY9GjSVM8jJU_VhMXoYIaPNuTGAuxha1PQk");
    expect(apns.title).toBe("Passgrant Approval Required");

    const fcm = parsePushPayload({
      data: {
        passgrant_v: "1",
        approvalId: "apr_fcm_001",
        approvalUrl: "https://approve.passgrant.example/approve/apr_fcm_001",
        verificationCode: "KHPP-59FT",
        title: "Deploy v2.4.0",
        expiresAt: "1766200300",
      },
    });
    expect(fcm.provider).toBe("fcm");
    expect(fcm.approvalId).toBe("apr_fcm_001");
    expect(fcm.expiresAt).toBe(1766200300);

    const expo = parsePushPayload({
      request: {
        content: {
          title: "Passgrant Step-Up",
          body: "Confirm release",
          data: {
            passgrant_v: "1",
            approvalId: "apr_expo_001",
            rpId: "passgrant.example",
            verificationCode: "KHPP-59FT",
            actionDigest: "6zwa09V0IY9GjSVM8jJU_VhMXoYIaPNuTGAuxha1PQk",
          },
        },
      },
    });
    expect(expo.provider).toBe("expo");
    expect(expo.approvalId).toBe("apr_expo_001");
    expect(expo.title).toBe("Passgrant Step-Up");
  });

  it("rejects forbidden secret keys, insecure URLs, and verificationCode mismatches", () => {
    expect(() =>
      parsePushPayload({
        passgrant: { v: 1, approvalId: "apr_1", approvalProof: "apf_leak" },
      }),
    ).toThrow(PassgrantError);

    expect(() =>
      parsePushPayload({
        data: { passgrant_v: "1", approvalId: "apr_1", approvalUrl: "http://evil.example/apr_1" },
      }),
    ).toThrow(PassgrantError);

    expect(() =>
      parsePushPayload({
        passgrant: {
          v: 1,
          approvalId: "apr_1",
          verificationCode: "2222-2222",
          actionDigest: "6zwa09V0IY9GjSVM8jJU_VhMXoYIaPNuTGAuxha1PQk",
        },
      }),
    ).toThrow(/verificationCode mismatch/);
  });
});

describe("Passkey drivers", () => {
  it("wraps react-native-passkey and normalizes standard base64 responses", async () => {
    let capturedUv: string | undefined;
    const driver = createReactNativePasskeyDriver({
      isSupported: () => true,
      async get(req) {
        capturedUv = req.userVerification;
        return {
          id: "Y3JlZF9ybl8wMDE==",
          response: {
            clientDataJSON: "eyJ0eXBlIjoid2ViYXV0aG4uZ2V0In0=",
            authenticatorData: "BQUFBQ==",
            signature: "qrvM3Q==",
            userHandle: "YWxpY2U=",
          },
        };
      },
    });

    const assertion = await driver.assert({
      rpId: "passgrant.example",
      challenge: "6zwa09V0IY9GjSVM8jJU_VhMXoYIaPNuTGAuxha1PQk",
      userVerification: "required",
      allowCredentials: [{ type: "public-key", id: "Y3JlZF9ybl8wMDE" }],
    });
    expect(capturedUv).toBe("required");
    expect(assertion.credentialId).toBe("Y3JlZF9ybl8wMDE");
    expect(assertion.clientDataJSON).toBe("eyJ0eXBlIjoid2ViYXV0aG4uZ2V0In0");
    expect(assertion.userHandle).toBe("YWxpY2U");
  });

  it("wraps native PassgrantKit / passgrant-kmp TurboModule bridge", async () => {
    let seenIds: string[] = [];
    const driver = createNativeModuleDriver({
      async assertPasskey(req) {
        seenIds = req.allowCredentialIds;
        return {
          credentialId: "Y3JlZF9uYXRpdmU",
          clientDataJSON: "eyJ0eXBlIjoid2ViYXV0aG4uZ2V0In0",
          authenticatorData: "BQUFBQ",
          signature: "qrvM3Q",
        };
      },
    });

    const assertion = await driver.assert({
      rpId: "passgrant.example",
      challenge: "6zwa09V0IY9GjSVM8jJU_VhMXoYIaPNuTGAuxha1PQk",
      userVerification: "required",
      allowCredentials: [{ type: "public-key", id: "Y3JlZF9uYXRpdmU" }],
    });
    expect(seenIds).toEqual(["Y3JlZF9uYXRpdmU"]);
    expect(assertion.credentialId).toBe("Y3JlZF9uYXRpdmU");
  });
});

describe("PassgrantApproverClient and tamper rejections", () => {
  it("completes fetch, approve, reject, and O(1) Kill Switch round-trip", async () => {
    const validRecord = makeApprovalRecord();
    const { driver, requests } = makeMockDriver();

    const mockFetch: FetchLike = async (url, init) => {
      const method = init?.method ?? "GET";
      if (method === "GET" && url.endsWith("/approvals/apr_rn_001")) {
        return new Response(JSON.stringify(validRecord), { status: 200 });
      }
      if (method === "POST" && url.endsWith("/approvals/apr_rn_001/decide")) {
        const body = JSON.parse(String(init?.body)) as { decision: string };
        return new Response(
          JSON.stringify({
            approvalId: "apr_rn_001",
            status: body.decision === "approve" ? "approved" : "rejected",
            decidedAt: 1766200150,
          }),
          { status: 200 },
        );
      }
      if (method === "POST" && url.endsWith("/mandates/mnd_root_001/revoke")) {
        const body = JSON.parse(String(init?.body)) as { reason: string };
        return new Response(
          JSON.stringify({
            mandateId: "mnd_root_001",
            revoked: true,
            revokedAt: 1766200200,
            reason: body.reason,
          }),
          { status: 200 },
        );
      }
      return new Response(JSON.stringify({ error: "not_found", message: "Not found" }), { status: 404 });
    };

    const client = new PassgrantApproverClient({
      baseUrl: "https://passgrant.example",
      passkeyDriver: driver,
      fetch: mockFetch,
    });

    const record = await client.fetchApproval("apr_rn_001", {
      expectedActionDigest: validRecord.actionDigest,
    });
    expect(record.verificationCode).toBe("KHPP-59FT");

    const approved = await client.approve(record);
    expect(approved.status).toBe("approved");
    expect(requests[0]?.challenge).toBe(record.actionDigest);
    expect(requests[0]?.userVerification).toBe("required");

    const rejected = await client.reject(record);
    expect(rejected.status).toBe("rejected");

    const revoked = await client.revokeRootMandate(record.rootMandateId, {
      rpId: record.webauthn.rpId,
      allowCredentials: record.webauthn.allowCredentials,
      reason: "kill_switch_rn_test",
    });
    expect(revoked.revoked).toBe(true);
    expect(requests[2]?.challenge).toBe(computeRevokeChallenge("mnd_root_001"));

    // Functional convenience helpers
    const fetchedHelper = await fetchApproval("https://passgrant.example", "apr_rn_001", {
      fetch: mockFetch,
    });
    expect(fetchedHelper.approvalId).toBe("apr_rn_001");

    const decidedHelper = await decideApproval("https://passgrant.example", "apr_rn_001", "approve", {
      passkeyDriver: driver,
      fetch: mockFetch,
    });
    expect(decidedHelper.status).toBe("approved");

    const revokedHelper = await revokeRootMandate("https://passgrant.example", "mnd_root_001", {
      passkeyDriver: driver,
      fetch: mockFetch,
    });
    expect(revokedHelper.revoked).toBe(true);
  });

  it("rejects actionDigest mismatch, challenge mismatch, UV downgrade, and bad verificationCode", async () => {
    const clientFor = (record: ApprovalRecord) =>
      new PassgrantApproverClient({
        baseUrl: "https://passgrant.example",
        fetch: async () => new Response(JSON.stringify(record), { status: 200 }),
      });

    await expect(
      clientFor(makeApprovalRecord()).fetchApproval("apr_rn_001", {
        expectedActionDigest: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      }),
    ).rejects.toMatchObject({ code: "action_digest_mismatch" });

    await expect(
      clientFor(
        makeApprovalRecord({
          webauthn: {
            rpId: "passgrant.example",
            challenge: "tampered_challenge",
            userVerification: "required",
          },
        }),
      ).fetchApproval("apr_rn_001"),
    ).rejects.toMatchObject({ code: "challenge_mismatch" });

    await expect(
      clientFor(
        makeApprovalRecord({
          webauthn: {
            rpId: "passgrant.example",
            challenge: "6zwa09V0IY9GjSVM8jJU_VhMXoYIaPNuTGAuxha1PQk",
            userVerification: "preferred",
          },
        }),
      ).fetchApproval("apr_rn_001"),
    ).rejects.toMatchObject({ code: "user_verification_required" });

    await expect(
      clientFor(makeApprovalRecord({ verificationCode: "2222-2222" })).fetchApproval("apr_rn_001"),
    ).rejects.toMatchObject({ code: "verification_code_mismatch" });

    await expect(
      clientFor(makeApprovalRecord({ revokeChallenge: "tampered_revoke" })).fetchApproval("apr_rn_001"),
    ).rejects.toMatchObject({ code: "revoke_challenge_mismatch" });
  });
});

describe("fetchApprovalFromPush", () => {
  const fields = JSON.parse(readFileSync(resolve(import.meta.dirname, "../../push-example.json"), "utf8"));
  const full = parsePushPayload({ passgrant: fields });
  const minimal = parsePushPayload({ data: { passgrant_v: "1", approvalId: full.approvalId } });
  const record = makeApprovalRecord({ approvalId: full.approvalId });
  const now = () => record.expiresAt - 1;

  it("rejects malformed hints instead of dropping or truncating them", () => {
    for (const patch of [{ expiresAt: 1.5 }, { expiresAt: true }, { rpId: "" }, { actionDigest: 42 }]) {
      expect(() => parsePushPayload({ data: { ...fields, ...patch } })).toThrow(PassgrantError);
    }
  });

  it("uses only the configured API, with one GET and no passkey request per lookup", async () => {
    const { driver, requests } = makeMockDriver();
    let calls = 0;
    let body = record;
    const client = new PassgrantApproverClient({
      baseUrl: "https://passgrant.example/api/",
      passkeyDriver: driver,
      fetch: async (url, init) => {
        calls++;
        expect(url).toBe("https://passgrant.example/api/approvals/apr_demo_001");
        expect(init?.method).toBe("GET");
        expect(init?.redirect).toBe("error");
        return Response.json(body);
      },
    });
    for (const push of [minimal, full, parsePushPayload({ content: { data: fields } })]) {
      await expect(client.fetchApprovalFromPush(push, now)).resolves.toEqual(record);
    }
    for (const patch of [
      { rpId: "PASSGRANT.example" },
      { verificationCode: "2222-2222" },
      { actionDigest: "AAAA" },
      { expiresAt: record.expiresAt + 1 },
    ]) {
      await expect(client.fetchApprovalFromPush({ ...minimal, ...patch }, now)).rejects.toThrow(PassgrantError);
    }
    await expect(client.fetchApprovalFromPush(minimal, () => record.expiresAt)).rejects.toThrow(PassgrantError);
    await expect(client.fetchApprovalFromPush({ ...minimal, approvalId: ".." }, now)).rejects.toThrow(PassgrantError);
    expect(calls).toBe(8);
    for (body of [
      makeApprovalRecord(),
      makeApprovalRecord({ ...record, status: "approved" }),
      { ...record, rootMandateRevoked: true },
      { ...record, webauthn: { ...record.webauthn, challenge: "AAAA" } },
      { ...record, expiresAt: NaN },
    ]) {
      await expect(client.fetchApprovalFromPush(minimal, now)).rejects.toThrow(PassgrantError);
    }
    expect(calls).toBe(13);
    expect(requests).toHaveLength(0);
  });
});
