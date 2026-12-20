import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  computeRevokeChallenge,
  parsePushPayload,
  PassgrantApproverClient,
} from "@passgrant/react-native";

const fields = JSON.parse(readFileSync(new URL("../push-example.json", import.meta.url)));
const push = parsePushPayload({ data: fields });
const rootMandateId = "demo";
let calls = 0;
const client = new PassgrantApproverClient({
  baseUrl: "https://api.example",
  fetch: async (url, init) => {
    calls++;
    assert.equal(url, "https://api.example/approvals/apr_demo_001");
    assert.equal(init.method, "GET");
    return Response.json({
      approvalId: fields.approvalId,
      actionDigest: fields.actionDigest,
      verificationCode: fields.verificationCode,
      rootMandateId,
      mandateId: rootMandateId,
      rootMandateRevoked: false,
      revokeChallenge: computeRevokeChallenge(rootMandateId),
      agentName: "Demo",
      agentJkt: "demo",
      method: "POST",
      path: "/deploy",
      scope: "deploy",
      summary: { title: "Deploy demo" },
      status: "pending",
      createdAt: 1766200000,
      expiresAt: 1766200300,
      webauthn: {
        challenge: fields.actionDigest,
        rpId: fields.rpId,
        userVerification: "required",
        allowCredentials: [],
        timeout: 30000,
      },
    });
  },
});

const record = await client.fetchApprovalFromPush(push, () => 1766200299);
assert.equal(record.summary.title, "Deploy demo");
assert.equal(calls, 1);
console.log("Ready for review. No action taken.");
