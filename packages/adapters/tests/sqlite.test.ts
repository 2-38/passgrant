import { DatabaseSync } from "node:sqlite";
import {
  PassgrantAgentClient,
  PassgrantServer,
  jsonResponse,
  sha256Base64Url,
} from "@passgrant/core";
import { describe, expect, it } from "vitest";
import {
  type LibsqlClientLike,
  type SqlValue,
  SqlitePassgrantStore,
  fromLibsql,
  fromNodeSqlite,
} from "../src/sqlite/index.js";
import { issueTestRootMandate, signWebAuthnAssertion } from "./helpers.js";

const RP_ID = "sqlite.example.com";
const ORIGIN = "https://sqlite.example.com";
const BASE_URL = "https://sqlite.example.com";

describe("@passgrant/adapters/sqlite — SqlitePassgrantStore (real node:sqlite)", () => {
  it("runs directly on Node 22 built-in node:sqlite DatabaseSync", async () => {
    const db = new DatabaseSync(":memory:");
    let now = Math.floor(Date.now() / 1000);
    const store = new SqlitePassgrantStore(db, { now: () => now });
    await store.initSchema();

    const server = new PassgrantServer({
      rpId: RP_ID,
      expectedOrigins: [ORIGIN],
      baseUrl: BASE_URL,
      store,
      retryAfterMs: 10,
      now: () => now,
    });

    const { passkey, agentKeyPair, chain, rootMandate } = await issueTestRootMandate({
      store,
      rpId: RP_ID,
      origin: ORIGIN,
      scopes: ["notes:read"],
      stepUpScopes: ["notes:delete"],
      now,
    });

    const deleteHandler = server.protect(
      {
        scope: "notes:delete",
        buildSummary: () => ({ title: "Delete note #42", risk: "medium" }),
      },
      async (_req, ctx) => jsonResponse({ deleted: true, approvalId: ctx.approvalId }),
    );

    const mockFetch: typeof fetch = async (input, init) => {
      const req = input instanceof Request ? input : new Request(String(input), init);
      const proto = await server.handleProtocolRequest(req);
      if (proto) return proto;
      if (new URL(req.url).pathname === "/api/notes/42") return deleteHandler(req);
      return jsonResponse({ error: "not_found" }, 404);
    };

    const client = new PassgrantAgentClient({ keyPair: agentKeyPair, chain, fetch: mockFetch });

    // Step-Up flow with WebAuthn approval
    const res = await client.fetch(`${BASE_URL}/api/notes/42`, {
      method: "DELETE",
      onApprovalRequired: async (info) => {
        const assertion = await signWebAuthnAssertion({
          passkey,
          rpId: RP_ID,
          origin: ORIGIN,
          challenge: info.actionDigest,
        });
        const decideRes = await mockFetch(`${BASE_URL}/approvals/${info.approvalId}/decide`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ decision: "approve", assertion }),
        });
        expect(decideRes.status).toBe(200);
      },
    });
    expect(res.status).toBe(200);
    expect((await res.json()) as { deleted: boolean }).toMatchObject({ deleted: true });

    // Verify listApprovalsBySubject returns the approved record
    const approvals = await store.listApprovalsBySubject(rootMandate.payload.subject, RP_ID);
    expect(approvals).toHaveLength(1);
    expect(approvals[0]?.status).toBe("approved");

    // Verify O(1) revocation
    await store.revoke(rootMandate.payload.mandateId, now, "manual_kill");
    expect(await store.isRevoked(rootMandate.payload.mandateId)).toBe(true);
    const afterKill = await client.fetch(`${BASE_URL}/api/notes/42`, {
      method: "DELETE",
      autoWaitForApproval: false,
    });
    expect(afterKill.status).toBe(401);
  });

  it("supports asynchronous libsql-compatible drivers and atomic concurrent single-use proof consumption", async () => {
    const raw = new DatabaseSync(":memory:");
    const libsqlMock: LibsqlClientLike = {
      async execute({ sql, args = [] }: { sql: string; args?: readonly SqlValue[] }) {
        await Promise.resolve();
        const trimmed = sql.trim().toUpperCase();
        if (trimmed.startsWith("SELECT") || trimmed.includes("RETURNING")) {
          const rows = raw
            .prepare(sql)
            .all(...args)
            .map((r) => ({ ...(r as Record<string, unknown>) }));
          return { rows, rowsAffected: rows.length };
        }
        const res = raw.prepare(sql).run(...args);
        return { rows: [], rowsAffected: Number(res.changes ?? 0) };
      },
    };

    const store = new SqlitePassgrantStore(fromLibsql(libsqlMock));
    await store.initSchema();

    const now = 1_700_000_000;
    const proofHash = await sha256Base64Url("apf_sqlite_race_token");
    await store.saveApprovalProof({
      proofHash,
      approvalId: "apr_sqlite_race",
      actionDigest: "dig_sqlite",
      agentJkt: "jkt_sqlite",
      idempotencyKey: "idk_sqlite",
      expiresAt: now + 60,
    });

    const attempts = await Promise.all(
      Array.from({ length: 20 }, () =>
        store.consumeApprovalProof({
          proofHash,
          actionDigest: "dig_sqlite",
          agentJkt: "jkt_sqlite",
          idempotencyKey: "idk_sqlite",
          now: now + 2,
        }),
      ),
    );
    expect(attempts.filter((a) => a !== null)).toHaveLength(1);

    // Also test pruneExpired and SQL injection safety on async driver
    await store.consumeJti("jti_expired", now - 10, now - 100);
    await store.consumeJti("'; DELETE FROM passgrant_jti_replay; --", now + 100, now);
    const pruned = await store.pruneExpired(now);
    expect(pruned.prunedJtis).toBe(1);
    expect(await store.consumeJti("'; DELETE FROM passgrant_jti_replay; --", now + 100, now + 1)).toBe(
      false,
    );
  });

  it("supports explicit fromNodeSqlite helper and rejects mismatched proof bindings", async () => {
    const db = new DatabaseSync(":memory:");
    const store = new SqlitePassgrantStore(fromNodeSqlite(db));
    await store.initSchema();

    const now = 1_700_000_000;
    await store.saveApprovalProof({
      proofHash: "ph_bound",
      approvalId: "apr_bound",
      actionDigest: "dig_expected",
      agentJkt: "jkt_expected",
      idempotencyKey: "idk_expected",
      expiresAt: now + 60,
    });

    // Wrong digest, wrong agentJkt, wrong idempotencyKey, expired now -> all null and MUST NOT consume
    expect(
      await store.consumeApprovalProof({
        proofHash: "ph_bound",
        actionDigest: "dig_wrong",
        agentJkt: "jkt_expected",
        idempotencyKey: "idk_expected",
        now,
      }),
    ).toBeNull();
    expect(
      await store.consumeApprovalProof({
        proofHash: "ph_bound",
        actionDigest: "dig_expected",
        agentJkt: "jkt_wrong",
        idempotencyKey: "idk_expected",
        now,
      }),
    ).toBeNull();
    expect(
      await store.consumeApprovalProof({
        proofHash: "ph_bound",
        actionDigest: "dig_expected",
        agentJkt: "jkt_expected",
        idempotencyKey: "idk_wrong",
        now,
      }),
    ).toBeNull();
    expect(
      await store.consumeApprovalProof({
        proofHash: "ph_bound",
        actionDigest: "dig_expected",
        agentJkt: "jkt_expected",
        idempotencyKey: "idk_expected",
        now: now + 60,
      }),
    ).toBeNull();

    // Exact valid match still succeeds once
    const valid = await store.consumeApprovalProof({
      proofHash: "ph_bound",
      actionDigest: "dig_expected",
      agentJkt: "jkt_expected",
      idempotencyKey: "idk_expected",
      now: now + 5,
    });
    expect(valid?.approvalId).toBe("apr_bound");
    expect(valid?.consumedAt).toBe(now + 5);

    // Second valid attempt fails (already consumed)
    expect(
      await store.consumeApprovalProof({
        proofHash: "ph_bound",
        actionDigest: "dig_expected",
        agentJkt: "jkt_expected",
        idempotencyKey: "idk_expected",
        now: now + 6,
      }),
    ).toBeNull();
  });
});
