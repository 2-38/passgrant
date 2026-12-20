import { strict as assert } from "node:assert";
import { once } from "node:events";
import { createServer } from "node:http";
import { MemoryStore, PassgrantAgentClient, PassgrantServer } from "@passgrant/core";
import { handlePassgrantNodeProtocol, verifyPassgrantNode } from "@passgrant/adapters/node";
import {
  type ApprovalRecord, parsePushPayload, PassgrantApproverClient,
} from "../../sdks/react-native/dist/index.js";
import { issueTestRootMandate, signWebAuthnAssertion } from "../../packages/adapters/tests/helpers.ts";

async function run(scenario: "approve" | "reject" | "abort") {
  const http = createServer();
  const deadline = AbortSignal.timeout(10_000);
  const controller = new AbortController();
  const store = new MemoryStore();
  let executions = 0;
  let signatures = 0;

  try {
    http.listen(0, "127.0.0.1");
    await once(http, "listening", { signal: deadline });
    const address = http.address();
    assert(address && typeof address !== "string");
    const origin = `http://127.0.0.1:${address.port}`;
    const rpId = "127.0.0.1";
    const server = new PassgrantServer({ store, rpId, expectedOrigins: [origin], baseUrl: origin });
    const { agentKeyPair, chain, passkey } = await issueTestRootMandate({ store, rpId, origin });

    http.on("request", async (req, res) => {
      try {
        if (await handlePassgrantNodeProtocol(req, res, { server, origin })) return;
        if (req.method !== "POST" || req.url !== "/deploy") {
          res.writeHead(404).end();
          return;
        }
        const context = await verifyPassgrantNode(req, res, {
          server, origin, requiredScope: "deployments:prod",
          summarize: () => ({ title: "Deploy demo" }),
        });
        if (!context) return;
        executions++; // The entire simulated deployment.
        res.writeHead(204).end();
      } catch {
        res.destroy();
      }
    });

    const approver = new PassgrantApproverClient({
      baseUrl: origin,
      fetch: (url, init) => fetch(url, { ...init, signal: deadline, redirect: "error" }),
      passkeyDriver: {
        assert({ challenge }) {
          signatures++;
          return signWebAuthnAssertion({ passkey, rpId, origin, challenge });
        },
      },
    });

    const agent = new PassgrantAgentClient({
      keyPair: agentKeyPair, chain,
      async fetch(input, init) {
        assert(typeof input === "string" && new URL(input).origin === origin);
        const response = await fetch(input, { ...init, redirect: "error" });
        // Cancel on the first pending poll, independent of machine speed.
        if (scenario === "abort" && init?.method === "GET") {
          assert.equal((await response.clone().json()).status, "pending");
          controller.abort();
        }
        return response;
      },
    });

    let displayed: ApprovalRecord | undefined;
    const request = agent.fetch(origin + "/deploy", {
      method: "POST",
      signal: AbortSignal.any([deadline, controller.signal]),
      async onApprovalRequired({ approvalId, actionDigest, verificationCode, expiresAt }) {
        const push = parsePushPayload({
          data: { passgrant_v: "1", approvalId, actionDigest, verificationCode, expiresAt: String(expiresAt) },
        });
        displayed = await approver.fetchApprovalFromPush(push);
        assert.equal(displayed.summary.title, "Deploy demo");
        assert.equal(signatures, 0);
        assert.equal(executions, 0);
        console.log(`${scenario} | HTTP 428 | opened notification | signatures=0 executions=0`);

        // Simulated button tap. The abort case defers this until the agent has stopped.
        if (scenario === "abort") return;
        const result = await approver.decide(displayed, scenario);
        assert.equal(result.status, scenario === "approve" ? "approved" : "rejected");
      },
    });

    if (scenario === "abort") {
      await assert.rejects(request, { name: "AbortError" });
      assert(controller.signal.aborted && displayed);
      assert.equal((await approver.approve(displayed)).status, "approved");
    } else if (scenario === "reject") {
      await assert.rejects(request, { code: "approval_rejected" });
    } else {
      assert.equal((await request).status, 204);
    }
    assert.equal(signatures, 1);
    assert.equal(executions, scenario === "approve" ? 1 : 0);
    const status = scenario === "abort" ? "agent stopped, then approved" :
      scenario === "approve" ? "approved, HTTP 204" : "rejected";
    console.log(`${scenario} | ${status} | signatures=${signatures} executions=${executions}`);
  } finally {
    controller.abort();
    await new Promise<void>((resolve) => {
      http.close(() => resolve());
      http.closeAllConnections();
    });
  }
}

for (const scenario of ["approve", "reject", "abort"] as const) {
  try {
    await run(scenario);
  } catch {
    // SDK errors can contain response bodies. Keep the CLI output data-free.
    console.error(`SDK demo failed during ${scenario}`);
    process.exitCode = 1;
    break;
  }
}
