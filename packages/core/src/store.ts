import type {
  ApprovalProofRecord,
  ApprovalRecord,
  MandateEnvelope,
  PassgrantStore,
  PushSubscriptionRecord,
  RootMandateEnvelope,
  StoredCredential,
} from "./types.js";

/**
 * In-memory PassgrantStore for instant local development, demos, and unit tests.
 * Uses atomic synchronous Map operations for single-use Approval-Proof and JTI replay checks.
 */
export class MemoryStore implements PassgrantStore {
  private readonly credentials = new Map<string, StoredCredential>();
  private readonly mandates = new Map<string, MandateEnvelope>();
  private readonly revocations = new Map<string, { mandateId: string; revokedAt: number; reason?: string }>();
  private readonly approvals = new Map<string, ApprovalRecord>();
  private readonly proofs = new Map<string, ApprovalProofRecord>();
  private readonly jtis = new Map<string, number>();
  private readonly pushSubs = new Map<string, PushSubscriptionRecord>();

  async getCredential(credentialId: string): Promise<StoredCredential | null> {
    const c = this.credentials.get(credentialId);
    return c ? { ...c, publicKeyJwk: { ...c.publicKeyJwk } } : null;
  }

  async listCredentialsBySubject(subject: string, rpId: string): Promise<StoredCredential[]> {
    const out: StoredCredential[] = [];
    for (const c of this.credentials.values()) {
      if (c.subject === subject && c.rpId === rpId) {
        out.push({ ...c, publicKeyJwk: { ...c.publicKeyJwk } });
      }
    }
    return out;
  }

  async saveCredential(credential: StoredCredential): Promise<void> {
    this.credentials.set(credential.credentialId, {
      ...credential,
      publicKeyJwk: { ...credential.publicKeyJwk },
    });
  }

  async updateCredentialSignCount(credentialId: string, signCount: number, lastUsedAt: number): Promise<void> {
    const existing = this.credentials.get(credentialId);
    if (existing) {
      existing.signCount = signCount;
      existing.lastUsedAt = lastUsedAt;
    }
  }

  async saveMandate(envelope: MandateEnvelope): Promise<void> {
    this.mandates.set(envelope.payload.mandateId, structuredClone(envelope));
  }

  async getMandate(mandateId: string): Promise<MandateEnvelope | null> {
    const found = this.mandates.get(mandateId);
    return found ? structuredClone(found) : null;
  }

  async listRootMandatesBySubject(subject: string, rpId: string): Promise<RootMandateEnvelope[]> {
    const out: RootMandateEnvelope[] = [];
    for (const m of this.mandates.values()) {
      if (m.payload.depth === 0 && m.payload.subject === subject && m.payload.rpId === rpId) {
        out.push(structuredClone(m) as RootMandateEnvelope);
      }
    }
    return out;
  }

  async revoke(mandateId: string, revokedAt: number, reason?: string): Promise<void> {
    this.revocations.set(mandateId, { mandateId, revokedAt, reason });
  }

  async isRevoked(mandateId: string): Promise<boolean> {
    return this.revocations.has(mandateId);
  }

  async getRevocation(
    mandateId: string,
  ): Promise<{ mandateId: string; revokedAt: number; reason?: string } | null> {
    const r = this.revocations.get(mandateId);
    return r ? { ...r } : null;
  }

  async createApproval(record: ApprovalRecord): Promise<void> {
    this.approvals.set(record.approvalId, structuredClone(record));
  }

  async getApproval(approvalId: string): Promise<ApprovalRecord | null> {
    const found = this.approvals.get(approvalId);
    return found ? structuredClone(found) : null;
  }

  async listApprovalsBySubject(subject: string, rpId: string): Promise<ApprovalRecord[]> {
    const out: ApprovalRecord[] = [];
    for (const a of this.approvals.values()) {
      if (a.subject === subject && a.rpId === rpId) {
        out.push(structuredClone(a));
      }
    }
    return out.sort((a, b) => b.createdAt - a.createdAt);
  }

  async updateApproval(record: ApprovalRecord): Promise<void> {
    this.approvals.set(record.approvalId, structuredClone(record));
  }

  async saveApprovalProof(record: ApprovalProofRecord): Promise<void> {
    this.proofs.set(record.proofHash, { ...record });
  }

  async consumeApprovalProof(params: {
    proofHash: string;
    actionDigest: string;
    agentJkt: string;
    idempotencyKey: string;
    now: number;
  }): Promise<ApprovalProofRecord | null> {
    const record = this.proofs.get(params.proofHash);
    if (!record) return null;
    if (record.consumedAt !== undefined) return null;
    if (record.expiresAt <= params.now) return null;
    if (record.actionDigest !== params.actionDigest) return null;
    if (record.agentJkt !== params.agentJkt) return null;
    if (record.idempotencyKey !== params.idempotencyKey) return null;
    record.consumedAt = params.now;
    return { ...record };
  }

  async consumeJti(jtiKey: string, expiresAt: number, now: number): Promise<boolean> {
    // Lazy prune expired entries when map grows
    if (this.jtis.size > 1000) {
      for (const [k, exp] of this.jtis.entries()) {
        if (exp <= now) this.jtis.delete(k);
      }
    }
    const existingExp = this.jtis.get(jtiKey);
    if (existingExp !== undefined && existingExp > now) {
      return false;
    }
    this.jtis.set(jtiKey, expiresAt);
    return true;
  }

  async savePushSubscription(sub: PushSubscriptionRecord): Promise<void> {
    this.pushSubs.set(sub.endpoint, structuredClone(sub));
  }

  async listPushSubscriptions(subject: string, rpId: string): Promise<PushSubscriptionRecord[]> {
    const out: PushSubscriptionRecord[] = [];
    for (const s of this.pushSubs.values()) {
      if (s.subject === subject && s.rpId === rpId) {
        out.push(structuredClone(s));
      }
    }
    return out;
  }

  async deletePushSubscription(endpoint: string): Promise<void> {
    this.pushSubs.delete(endpoint);
  }
}
