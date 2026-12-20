import {
  PassgrantAgentClient,
  PassgrantServer,
  jsonResponse,
  sha256Base64Url,
} from "@passgrant/core";
import { describe, expect, it } from "vitest";
import {
  PASSGRANT_POSTGRES_SCHEMA,
  PASSGRANT_POSTGRES_STATEMENTS,
  type PostgresJsLike,
  PostgresPassgrantStore,
  fromPostgresJs,
} from "../src/postgres/index.js";
import {
  createMockPostgresHarness,
  issueTestRootMandate,
  signWebAuthnAssertion,
} from "./helpers.js";

const RP_ID = "pg.example.com";
const ORIGIN = "https://pg.example.com";
const BASE_URL = "https://pg.example.com";

describe("@passgrant/adapters/postgres — PostgresPassgrantStore", () => {
  it("exports PostgreSQL DDL using TIMESTAMPTZ and JSONB across all tables", () => {
    expect(PASSGRANT_POSTGRES_STATEMENTS.length).toBeGreaterThanOrEqual(14);
    expect(PASSGRANT_POSTGRES_SCHEMA).toContain("TIMESTAMPTZ NOT NULL");
    expect(PASSGRANT_POSTGRES_SCHEMA).toContain("public_key_jwk JSONB NOT NULL");
    expect(PASSGRANT_POSTGRES_SCHEMA).toContain("summary_json JSONB NOT NULL");
    expect(PASSGRANT_POSTGRES_SCHEMA).toContain("envelope_json JSONB NOT NULL");
    expect(PASSGRANT_POSTGRES_SCHEMA).toContain("passgrant_approval_proofs");
    expect(PASSGRANT_POSTGRES_SCHEMA).toContain("passgrant_jti_replay");
    expect(PASSGRANT_POSTGRES_SCHEMA).toContain("passgrant_revocations");
  });

  it("uses exclusively $1..$n parameterized queries and executes full Step-Up + Kill Switch lifecycle", async () => {
    const { client, recorded } = createMockPostgresHarness();
    let now = Math.floor(Date.now() / 1000);
    const store = new PostgresPassgrantStore(client, { now: () => now });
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
      scopes: ["billing:read"],
      stepUpScopes: ["billing:refund"],
      now,
    });

    const refundHandler = server.protect(
      {
        scope: "billing:refund",
        buildSummary: () => ({ title: "Refund $49.00", amount: "$49.00", risk: "high" }),
      },
      async (_req, ctx) => jsonResponse({ refunded: true, approvalId: ctx.approvalId }),
    );

    const mockFetch: typeof fetch = async (input, init) => {
      const req = input instanceof Request ? input : new Request(String(input), init);
      const proto = await server.handleProtocolRequest(req);
      if (proto) return proto;
      if (new URL(req.url).pathname === "/api/refund") return refundHandler(req);
      return jsonResponse({ error: "not_found" }, 404);
    };

    const agentClient = new PassgrantAgentClient({ keyPair: agentKeyPair, chain, fetch: mockFetch });
    const res = await agentClient.fetch(`${BASE_URL}/api/refund`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ orderId: "ord_99" }),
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
    expect(await res.json()).toMatchObject({ refunded: true });

    // Verify all DML queries strictly use PostgreSQL $1..$n syntax (never `?`)
    const dmlQueries = recorded.filter(
      (q) => !q.text.trim().startsWith("CREATE TABLE") && !q.text.trim().startsWith("CREATE INDEX"),
    );
    expect(dmlQueries.length).toBeGreaterThan(5);
    for (const q of dmlQueries) {
      expect(q.text).not.toContain("?");
      expect(q.text).toMatch(/\$\d+/);
    }

    // Verify atomic UPDATE ... RETURNING SQL was executed for proof consumption
    const consumeQuery = dmlQueries.find((q) =>
      q.text.includes("UPDATE passgrant_approval_proofs") && q.text.includes("RETURNING"),
    );
    expect(consumeQuery).toBeDefined();
    expect(consumeQuery?.text).toContain("consumed_at IS NULL");
    expect(consumeQuery?.text).toContain("to_timestamp($1)");

    // Verify O(1) revocation
    await store.revoke(rootMandate.payload.mandateId, now, "pg_kill");
    expect(await store.isRevoked(rootMandate.payload.mandateId)).toBe(true);
    expect((await store.getRevocation(rootMandate.payload.mandateId))?.reason).toBe("pg_kill");
  });

  it("enforces atomic single-use Approval-Proof and JTI replay under concurrent load and resists SQL injection", async () => {
    const { client, recorded } = createMockPostgresHarness();
    const store = new PostgresPassgrantStore(client);
    await store.initSchema();

    const now = 1_700_000_000;
    const proofHash = await sha256Base64Url("apf_pg_concurrent_token");
    await store.saveApprovalProof({
      proofHash,
      approvalId: "apr_pg_race",
      actionDigest: "dig_pg",
      agentJkt: "jkt_pg",
      idempotencyKey: "idk_pg",
      expiresAt: now + 90,
    });

    const race = await Promise.all(
      Array.from({ length: 20 }, () =>
        store.consumeApprovalProof({
          proofHash,
          actionDigest: "dig_pg",
          agentJkt: "jkt_pg",
          idempotencyKey: "idk_pg",
          now: now + 3,
        }),
      ),
    );
    expect(race.filter((r) => r !== null)).toHaveLength(1);

    // Concurrent JTI replay
    const jtiRace = await Promise.all(
      Array.from({ length: 15 }, () => store.consumeJti("jkt:pg_jti", now + 60, now)),
    );
    expect(jtiRace.filter(Boolean)).toHaveLength(1);

    // SQL injection payload never interpolated into query text
    const sqli = "abc' OR 1=1; DROP TABLE passgrant_revocations; --";
    await store.revoke(sqli, now, sqli);
    const revokeQuery = recorded[recorded.length - 1]!;
    expect(revokeQuery.text).not.toContain("DROP TABLE");
    expect(revokeQuery.values).toContain(sqli);
    expect(await store.isRevoked(sqli)).toBe(true);
    expect(await store.isRevoked("other")).toBe(false);

    // Prune expired
    await store.consumeJti("jti_pg_old", now - 5, now - 60);
    const pruned = await store.pruneExpired(now);
    expect(pruned.prunedJtis).toBe(1);
  });

  it("supports postgres.js via fromPostgresJs()", async () => {
    const { client } = createMockPostgresHarness();
    const pgJsMock: PostgresJsLike = {
      async unsafe<T extends readonly Record<string, unknown>[] = Record<string, unknown>[]>(
        query: string,
        parameters?: readonly unknown[],
      ) {
        const res = await client.query(query, parameters);
        const arr = res.rows as unknown as T & { count?: number };
        arr.count = res.rowCount ?? res.rows.length;
        return arr;
      },
    };

    const store = new PostgresPassgrantStore(fromPostgresJs(pgJsMock));
    await store.initSchema();
    await store.revoke("mnd_pgjs_1", 1_700_000_000, "from_pgjs");
    expect(await store.isRevoked("mnd_pgjs_1")).toBe(true);
    expect((await store.getRevocation("mnd_pgjs_1"))?.reason).toBe("from_pgjs");
  });
});
