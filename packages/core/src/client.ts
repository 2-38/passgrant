import { utf8ToBytes } from "./base64url.js";
import { generateAgentKeyPair, randomId } from "./crypto.js";
import { createDpopProof } from "./dpop.js";
import { encodeMandateChainHeader, issueSubMandate } from "./mandate.js";
import {
  type AgentKeyAlgorithm,
  type AgentKeyPair,
  type ApprovalRequiredPayload,
  type MandateChain,
  type MandateConstraints,
  PassgrantError,
  type PublicJwk,
  type SubMandateEnvelope,
} from "./types.js";

export interface AgentFetchOptions {
  method?: string;
  headers?: Record<string, string>;
  body?: string | Uint8Array;
  idempotencyKey?: string;
  /** If true (default), automatically waits on HTTP 428 and retries with Approval-Proof. */
  autoWaitForApproval?: boolean;
  /** Transport for waiting on Step-Up approval: "poll" (default) or "sse". */
  waitMode?: "poll" | "sse";
  /** Override timeout in ms when waiting for human approval. */
  approvalTimeoutMs?: number;
  /** Called immediately when HTTP 428 is received so the caller can display verificationCode / URL. */
  onApprovalRequired?: (info: ApprovalRequiredPayload) => void | Promise<void>;
}

export class PassgrantAgentClient {
  readonly keyPair: AgentKeyPair;
  readonly chain: MandateChain;
  private readonly fetchImpl: typeof fetch;

  constructor(params: {
    keyPair: AgentKeyPair;
    chain: MandateChain;
    fetch?: typeof fetch;
  }) {
    this.keyPair = params.keyPair;
    this.chain = params.chain;
    this.fetchImpl = params.fetch ?? globalThis.fetch.bind(globalThis);
  }

  static async createKeyPair(algorithm: AgentKeyAlgorithm = "Ed25519"): Promise<AgentKeyPair> {
    return generateAgentKeyPair(algorithm);
  }

  /**
   * Offline Sub-Mandate delegation to a child agent with narrower authority.
   */
  async delegateSubMandate(params: {
    childPublicKey: PublicJwk;
    scopes: string[];
    stepUpScopes?: string[];
    constraints?: MandateConstraints;
    maxDepth?: number;
    expiresAt: number;
    mandateId?: string;
    issuedAt?: number;
  }): Promise<{ subMandate: SubMandateEnvelope; childChain: MandateChain }> {
    const leaf = this.chain[this.chain.length - 1]!;
    const subMandate = await issueSubMandate({
      parent: leaf,
      parentKeyPair: this.keyPair,
      childAgentPublicKey: params.childPublicKey,
      mandateId: params.mandateId,
      scopes: params.scopes,
      stepUpScopes: params.stepUpScopes,
      constraints: params.constraints,
      maxDepth: params.maxDepth,
      issuedAt: params.issuedAt,
      expiresAt: params.expiresAt,
    });
    const childChain: MandateChain = [...this.chain, subMandate];
    return { subMandate, childChain };
  }

  /**
   * Sends a Mandate + DPoP authenticated request.
   * When HTTP 428 Precondition Required is returned and `autoWaitForApproval` is true,
   * waits via polling or SSE and automatically replays the exact request with
   * `Approval-Proof` + `Idempotency-Key`.
   */
  async fetch(url: string, options: AgentFetchOptions = {}): Promise<Response> {
    const method = (options.method ?? "GET").toUpperCase();
    const bodyBytes =
      options.body === undefined
        ? undefined
        : typeof options.body === "string"
          ? utf8ToBytes(options.body)
          : options.body;
    const idempotencyKey = options.idempotencyKey ?? randomId("idk", 16);

    const firstResponse = await this.sendSignedRequest(url, method, bodyBytes, {
      ...(options.headers ?? {}),
      "Idempotency-Key": idempotencyKey,
    });

    if (firstResponse.status !== 428 || options.autoWaitForApproval === false) {
      return firstResponse;
    }

    const approvalInfo = (await firstResponse.json()) as ApprovalRequiredPayload;
    if (approvalInfo.error !== "approval_required") {
      throw new PassgrantError("unexpected_428", "Unexpected HTTP 428 response body", 428);
    }
    const effectiveIdempotencyKey = firstResponse.headers.get("Idempotency-Key") ?? idempotencyKey;

    if (options.onApprovalRequired) {
      await options.onApprovalRequired(approvalInfo);
    }

    const approvalProof =
      options.waitMode === "sse" && approvalInfo.eventsUrl
        ? await this.waitViaSse(approvalInfo.eventsUrl, options.approvalTimeoutMs)
        : await this.waitViaPolling(
            approvalInfo.pollUrl,
            approvalInfo.retryAfterMs,
            options.approvalTimeoutMs,
          );

    return this.sendSignedRequest(url, method, bodyBytes, {
      ...(options.headers ?? {}),
      "Idempotency-Key": effectiveIdempotencyKey,
      "Approval-Proof": approvalProof,
    });
  }

  async sendSignedRequest(
    url: string,
    method: string,
    bodyBytes?: Uint8Array,
    extraHeaders: Record<string, string> = {},
  ): Promise<Response> {
    const { proof } = await createDpopProof({
      keyPair: this.keyPair,
      method,
      url,
      body: bodyBytes,
    });

    const headers = new Headers(extraHeaders);
    headers.set("X-Passgrant-Mandate", encodeMandateChainHeader(this.chain));
    headers.set("DPoP", proof);

    const init: RequestInit = {
      method,
      headers,
    };
    if (bodyBytes && method !== "GET" && method !== "HEAD") {
      init.body = new Uint8Array(bodyBytes);
    }

    return this.fetchImpl(url, init);
  }

  private async waitViaPolling(
    pollUrl: string,
    retryAfterMs: number,
    timeoutMs = 300_000,
  ): Promise<string> {
    const deadline = Date.now() + timeoutMs;
    const interval = Math.max(50, retryAfterMs);

    while (Date.now() < deadline) {
      const resp = await this.sendSignedRequest(pollUrl, "GET");
      if (!resp.ok) {
        const text = await resp.text();
        throw new PassgrantError("approval_poll_failed", `Approval poll failed (${resp.status}): ${text}`, resp.status);
      }
      const data = (await resp.json()) as {
        status: string;
        approvalProof?: string;
      };
      if (data.status === "approved" && data.approvalProof) {
        return data.approvalProof;
      }
      if (data.status === "rejected") {
        throw new PassgrantError("approval_rejected", "Human approver rejected the action", 403);
      }
      if (data.status === "expired") {
        throw new PassgrantError("approval_expired", "Approval request expired", 410);
      }
      await sleep(Math.min(interval, Math.max(10, deadline - Date.now())));
    }
    throw new PassgrantError("approval_timeout", "Timed out waiting for human approval", 408);
  }

  private async waitViaSse(eventsUrl: string, timeoutMs = 300_000): Promise<string> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const { proof } = await createDpopProof({
        keyPair: this.keyPair,
        method: "GET",
        url: eventsUrl,
      });
      const resp = await this.fetchImpl(eventsUrl, {
        method: "GET",
        headers: {
          "X-Passgrant-Mandate": encodeMandateChainHeader(this.chain),
          DPoP: proof,
          Accept: "text/event-stream",
        },
        signal: controller.signal,
      });
      if (!resp.ok || !resp.body) {
        throw new PassgrantError("approval_sse_failed", `Approval SSE failed (${resp.status})`, resp.status);
      }

      const reader = resp.body.getReader();
      const decoder = new TextDecoder();
      let buffer = "";

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        const events = buffer.split("\n\n");
        buffer = events.pop() ?? "";
        for (const rawEvent of events) {
          const dataLine = rawEvent
            .split("\n")
            .find((line) => line.startsWith("data:"));
          if (!dataLine) continue;
          const payload = JSON.parse(dataLine.slice(5).trim()) as {
            status: string;
            approvalProof?: string;
          };
          if (payload.status === "approved" && payload.approvalProof) {
            return payload.approvalProof;
          }
          if (payload.status === "rejected") {
            throw new PassgrantError("approval_rejected", "Human approver rejected the action", 403);
          }
          if (payload.status === "expired") {
            throw new PassgrantError("approval_expired", "Approval request expired", 410);
          }
        }
      }
      throw new PassgrantError("approval_stream_closed", "SSE stream closed before decision", 410);
    } finally {
      clearTimeout(timer);
    }
  }
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}
