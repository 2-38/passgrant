import { beforeEach, describe, expect, it, vi } from "vitest";

// Minimal deterministic React hook runtime for Node unit tests (zero extra test deps).
const stateStore: unknown[] = [];
const refStore: Array<{ current: unknown }> = [];
const effectQueue: Array<() => void> = [];
let stateIdx = 0;
let refIdx = 0;

function resetHookIndices() {
  stateIdx = 0;
  refIdx = 0;
}

function clearHookStore() {
  stateStore.length = 0;
  refStore.length = 0;
  effectQueue.length = 0;
  resetHookIndices();
}

vi.mock("react", () => ({
  useState<T>(initial: T) {
    const idx = stateIdx++;
    if (!(idx in stateStore)) {
      stateStore[idx] = initial;
    }
    const setState = (next: T | ((prev: T) => T)) => {
      stateStore[idx] =
        typeof next === "function" ? (next as (prev: T) => T)(stateStore[idx] as T) : next;
    };
    return [stateStore[idx] as T, setState] as const;
  },
  useRef<T>(initial: T) {
    const idx = refIdx++;
    if (!(idx in refStore)) {
      refStore[idx] = { current: initial };
    }
    return refStore[idx] as { current: T };
  },
  useCallback<T extends (...args: never[]) => unknown>(fn: T) {
    return fn;
  },
  useEffect(effect: () => void) {
    effectQueue.push(effect);
  },
}));

import {
  base64UrlEncode,
  computeRevokeChallenge,
  deriveVerificationCode,
  PassgrantApproverClient,
  usePassgrantApproval,
  type ApprovalRecord,
  type FetchLike,
} from "../src/index.js";

function makeRecord(): ApprovalRecord {
  const actionDigest = "6zwa09V0IY9GjSVM8jJU_VhMXoYIaPNuTGAuxha1PQk";
  return {
    approvalId: "apr_hook_001",
    rootMandateId: "mnd_root_001",
    mandateId: "sub_child_001",
    rootMandateRevoked: false,
    revokeChallenge: computeRevokeChallenge("mnd_root_001"),
    agentName: "nightly-release-bot",
    agentJkt: "FtIu-VbGrfe_KB6CH7GNwODB72MNxj_ml11dEvO-7kk",
    verificationCode: deriveVerificationCode(actionDigest),
    actionDigest,
    method: "POST",
    path: "/api/v1/deployments?dryRun=0",
    scope: "deployments:prod",
    summary: { title: "Deploy v2.4.0", risk: "high" },
    status: "pending",
    createdAt: 1766200000,
    expiresAt: 1766200300,
    webauthn: {
      rpId: "passgrant.example",
      challenge: actionDigest,
      userVerification: "required",
      allowCredentials: [{ type: "public-key", id: "Y3JlZF9ob29r" }],
    },
  };
}

describe("usePassgrantApproval React hook", () => {
  beforeEach(() => {
    clearHookStore();
  });

  it("loads record, validates verification code, approves, rejects, and revokes", async () => {
    const record = makeRecord();
    const mockFetch: FetchLike = async (url, init) => {
      if (url.endsWith("/approvals/apr_hook_001")) {
        return new Response(JSON.stringify(record), { status: 200 });
      }
      if (url.endsWith("/decide")) {
        const body = JSON.parse(String(init?.body)) as { decision: string };
        return new Response(
          JSON.stringify({
            approvalId: "apr_hook_001",
            status: body.decision === "approve" ? "approved" : "rejected",
            decidedAt: 1766200150,
          }),
          { status: 200 },
        );
      }
      if (url.endsWith("/revoke")) {
        return new Response(
          JSON.stringify({
            mandateId: "mnd_root_001",
            revoked: true,
            revokedAt: 1766200200,
            reason: "kill_switch_from_react_native",
          }),
          { status: 200 },
        );
      }
      return new Response("{}", { status: 404 });
    };

    const client = new PassgrantApproverClient({
      baseUrl: "https://passgrant.example",
      fetch: mockFetch,
      passkeyDriver: {
        async assert(req) {
          return {
            credentialId: "Y3JlZF9ob29r",
            clientDataJSON: base64UrlEncode(
              new TextEncoder().encode(JSON.stringify({ challenge: req.challenge })),
            ),
            authenticatorData: base64UrlEncode(new Uint8Array(37).fill(5)),
            signature: base64UrlEncode(new Uint8Array(64).fill(7)),
          };
        },
      },
    });

    const renderHook = () => {
      resetHookIndices();
      return usePassgrantApproval({ client, approvalId: "apr_hook_001", autoLoad: false });
    };

    let hook = renderHook();
    expect(hook.status).toBe("idle");

    await hook.reload();
    hook = renderHook();
    expect(hook.status).toBe("ready");
    expect(hook.record?.verificationCode).toBe("KHPP-59FT");

    expect(hook.confirmVerificationCode("0000-0000")).toBe(false);
    expect(hook.confirmVerificationCode("khpp-59ft")).toBe(true);
    hook = renderHook();
    expect(hook.verificationCodeConfirmed).toBe(true);

    const approved = await hook.approve();
    hook = renderHook();
    expect(approved.status).toBe("approved");
    expect(hook.status).toBe("approved");

    const rejected = await hook.reject();
    hook = renderHook();
    expect(rejected.status).toBe("rejected");
    expect(hook.status).toBe("rejected");

    const revoked = await hook.revokeRootMandate();
    hook = renderHook();
    expect(revoked.revoked).toBe(true);
    expect(hook.status).toBe("revoked");
  });
});
