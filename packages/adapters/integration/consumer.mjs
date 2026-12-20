import assert from "node:assert/strict";
import { once } from "node:events";
import { test } from "node:test";
import { PassgrantAgentClient } from "@passgrant/core";
import { issueTestRootMandate, signWebAuthnAssertion } from "./helpers.js";
import { origin, route, server } from "./common.js";

const rpId = new URL(origin).hostname;
const headers = { "Content-Type": "application/json" };
const path = "/api/deploy?branch=a%2Fb&tag=1&tag=2";

for (const framework of ["node", "express", "fastify"]) {
  test(framework, { timeout: 15000 }, async (t) => {
    const { app } = await import(`./${framework}.js`);
    const fastify = framework === "fastify";
    if (fastify) await app.listen({ port: 0, host: "127.0.0.1" });
    const http = fastify ? app.server : app.listen(0, "127.0.0.1");
    if (!fastify) await once(http, "listening");
    t.after(() => {
      http.closeAllConnections();
      return fastify ? app.close() : http.close();
    });
    const local = "http://127.0.0.1:" + http.address().port;
    const transport = (url, init) => {
      assert.ok(url.startsWith(origin + "/"));
      return fetch(local + url.slice(origin.length), { ...init, redirect: "error" });
    };
    async function agent(scopes, stepUpScopes = []) {
      const { passkey, agentKeyPair, chain, subject } = await issueTestRootMandate({
        store: server.store, rpId, origin, scopes, stepUpScopes,
      });
      const client = new PassgrantAgentClient({ chain, keyPair: agentKeyPair, fetch: transport });
      return { client, passkey, subject };
    }

    if (framework === "express") {
      const express = (await import("express")).default;
      const { passgrantExpress } = await import("@passgrant/adapters/express");
      app.post("/parsed", express.json(), passgrantExpress(route), () => assert.fail());
    }
    const publicResponse = await fetch(local + "/public", {
      method: "POST", headers, body: '{"message":"public"}',
    });
    assert.equal(await publicResponse.text(), "public");
    const url = origin + path;
    const post = { method: "POST", headers, body: ' { "tag": "東京" }\n' };
    if (framework === "express") {
      assert.equal((await transport(origin + "/parsed", post)).status, 400);
    }
    assert.equal((await transport(url, post)).status, 401);
    const denied = await agent(["read"]);
    assert.equal((await denied.client.fetch(url, post)).status, 403);
    const direct = await agent(["deploy"]);
    for (const body of [post.body, Uint8Array.of(0, 255, 128, 42)]) {
      const type = typeof body === "string" ? "application/json" : "application/octet-stream";
      const response = await direct.client.fetch(url, {
        method: "POST", headers: { "Content-Type": type }, body,
      });
      assert.equal(response.status, 200);
      assert.deepEqual(await response.json(), { subject: direct.subject, bytes: [...Buffer.from(body)] });
    }
    const large = new Uint8Array(route.maxBodyBytes + 1);
    assert.equal((await transport(url, { ...post, body: large })).status, 413);

    const { client, passkey, subject } = await agent(["read"], ["deploy"]);
    const pending = await client.fetch(url, { ...post, autoWaitForApproval: false });
    assert.equal(pending.status, 428);
    assert.equal(pending.headers.get("cache-control"), "no-store");
    assert.ok(pending.headers.has("retry-after"));
    const key = pending.headers.get("idempotency-key");
    assert.ok(key);
    const info = await pending.json();
    assert.ok(info.pollUrl.startsWith(origin + "/auth/approvals/"));
    const poll = async () => {
      const response = await client.fetch(info.pollUrl);
      assert.equal(response.status, 200);
      return response.json();
    };
    assert.ok((await poll()).status === "pending");
    const events = async () => {
      const response = await client.fetch(info.eventsUrl);
      assert.equal(response.status, 200);
      assert.ok(response.headers.get("content-type").startsWith("text/event-stream"));
      const reader = response.body.pipeThrough(new TextDecoderStream()).getReader();
      assert.ok((await reader.read()).value.includes('"pending"'));
      return reader;
    };
    let disconnected;
    const aborted = new Promise((resolve) => { disconnected = resolve; });
    const authenticate = server.authenticateRequest.bind(server);
    server.authenticateRequest = (request, ...args) => {
      if (request.url === info.eventsUrl) {
        request.signal.addEventListener("abort", disconnected, { once: true });
      }
      return authenticate(request, ...args);
    };
    const cancelled = await events();
    server.authenticateRequest = authenticate;
    await cancelled.cancel();
    await aborted;
    const reader = await events();
    const assertion = await signWebAuthnAssertion({ passkey, rpId, origin, challenge: info.actionDigest });
    const decision = await transport(origin + "/auth/approvals/" + info.approvalId + "/decide", {
      method: "POST", headers, body: JSON.stringify({ decision: "approve", assertion }),
    });
    assert.equal(decision.status, 200);
    assert.ok((await reader.read()).value.includes('"approved"'));
    assert.ok((await reader.read()).done);
    const approved = await poll();
    assert.ok(approved.status === "approved" && approved.approvalProof);
    const retry = () => client.fetch(url, {
      ...post, idempotencyKey: key, autoWaitForApproval: false,
      headers: { ...headers, "Approval-Proof": approved.approvalProof },
    });
    const response = await retry();
    assert.equal(response.status, 200);
    assert.deepEqual(await response.json(), { subject, bytes: [...Buffer.from(post.body)] });
    assert.ok(!(await retry()).ok);
  });
}
