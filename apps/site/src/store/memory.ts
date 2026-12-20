import type {
  ApprovalProofRecord,
  ApprovalRecord,
  DemoChallengeRecord,
  MandateEnvelope,
  PushSubscriptionRecord,
  SiteStore,
  StoredCredential,
} from "../protocol/types.js";

export class MemorySiteStore implements SiteStore {
  private readonly challenges = new Map<string, DemoChallengeRecord>();
  private readonly credentials = new Map<string, StoredCredential>();
  private readonly mandates = new Map<string, MandateEnvelope>();
  private readonly revocations = new Map<
    string,
    { mandateId: string; revokedAt: number; reason?: string; expiresAt: number }
  >();
  private readonly approvals = new Map<string, ApprovalRecord>();
  private readonly proofs = new Map<string, ApprovalProofRecord>();
  private readonly jtis = new Map<string, number>();
  private readonly pushSubs = new Map<string, PushSubscriptionRecord>();

  async saveChallenge(record: DemoChallengeRecord): Promise<void> {
    this.challenges.set(record.challenge, { ...record });
  }

  async consumeChallenge(
    challenge: string,
    kind: "register" | "login",
    now: number,
  ): Promise<DemoChallengeRecord | null> {
    const rec = this.challenges.get(challenge);
    if (!rec) return null;
    this.challenges.delete(challenge);
    if (rec.kind !== kind || rec.expiresAt <= now) return null;
    return { ...rec };
  }

  async getCredential(credentialId: string): Promise<StoredCredential | null> {
    const c = this.credentials.get(credentialId);
    if (!c) return null;
    return { ...c, publicKeyJwk: { ...c.publicKeyJwk } };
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
    const c = this.credentials.get(credentialId);
    if (c) {
      c.signCount = signCount;
      c.lastUsedAt = lastUsedAt;
    }
  }

  async saveMandate(envelope: MandateEnvelope): Promise<void> {
    this.mandates.set(envelope.payload.mandateId, structuredClone(envelope));
  }

  async getMandate(mandateId: string): Promise<MandateEnvelope | null> {
    const m = this.mandates.get(mandateId);
    return m ? structuredClone(m) : null;
  }

  async revoke(mandateId: string, revokedAt: number, reason?: string, expiresAt?: number): Promise<void> {
    this.revocations.set(mandateId, {
      mandateId,
      revokedAt,
      reason,
      expiresAt: expiresAt ?? revokedAt + 7200,
    });
  }

  async isRevoked(mandateId: string): Promise<boolean> {
    return this.revocations.has(mandateId);
  }

  async getRevocation(
    mandateId: string,
  ): Promise<{ mandateId: string; revokedAt: number; reason?: string } | null> {
    const r = this.revocations.get(mandateId);
    return r ? { mandateId: r.mandateId, revokedAt: r.revokedAt, reason: r.reason } : null;
  }

  async createApproval(record: ApprovalRecord): Promise<void> {
    this.approvals.set(record.approvalId, structuredClone(record));
  }

  async getApproval(approvalId: string): Promise<ApprovalRecord | null> {
    const a = this.approvals.get(approvalId);
    return a ? structuredClone(a) : null;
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
    const rec = this.proofs.get(params.proofHash);
    if (!rec) return null;
    if (rec.consumedAt !== undefined) return null;
    if (rec.expiresAt <= params.now) return null;
    if (rec.actionDigest !== params.actionDigest) return null;
    if (rec.agentJkt !== params.agentJkt) return null;
    if (rec.idempotencyKey !== params.idempotencyKey) return null;
    rec.consumedAt = params.now;
    return { ...rec };
  }

  async consumeJti(jtiKey: string, expiresAt: number, now: number): Promise<boolean> {
    const existing = this.jtis.get(jtiKey);
    if (existing !== undefined && existing > now) return false;
    this.jtis.set(jtiKey, expiresAt);
    return true;
  }

  async savePushSubscription(sub: PushSubscriptionRecord): Promise<void> {
    this.pushSubs.set(sub.endpoint, structuredClone(sub));
  }

  async listPushSubscriptions(subject: string, rpId: string): Promise<PushSubscriptionRecord[]> {
    const out: PushSubscriptionRecord[] = [];
    for (const s of this.pushSubs.values()) {
      if (s.subject === subject && s.rpId === rpId) out.push(structuredClone(s));
    }
    return out;
  }

  async deletePushSubscription(endpoint: string): Promise<void> {
    this.pushSubs.delete(endpoint);
  }

  async pruneExpired(now: number): Promise<number> {
    let removed = 0;
    for (const [k, v] of this.challenges) {
      if (v.expiresAt <= now) {
        this.challenges.delete(k);
        removed++;
      }
    }
    for (const [k, v] of this.credentials) {
      if (v.expiresAt <= now) {
        this.credentials.delete(k);
        removed++;
      }
    }
    for (const [k, v] of this.mandates) {
      if (v.payload.expiresAt <= now) {
        this.mandates.delete(k);
        removed++;
      }
    }
    for (const [k, v] of this.revocations) {
      if (v.expiresAt <= now) {
        this.revocations.delete(k);
        removed++;
      }
    }
    for (const [k, v] of this.approvals) {
      if (v.expiresAt <= now) {
        this.approvals.delete(k);
        removed++;
      }
    }
    for (const [k, v] of this.proofs) {
      if (v.expiresAt <= now) {
        this.proofs.delete(k);
        removed++;
      }
    }
    for (const [k, exp] of this.jtis) {
      if (exp <= now) {
        this.jtis.delete(k);
        removed++;
      }
    }
    for (const [k, v] of this.pushSubs) {
      if (v.expiresAt <= now) {
        this.pushSubs.delete(k);
        removed++;
      }
    }
    return removed;
  }
}
