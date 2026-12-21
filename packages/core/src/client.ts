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
  signal?: AbortSignal;
  /** Optional overall deadline through receipt of the final response headers. */
  timeoutMs?: number;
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
    const scope = new RequestScope(options.signal, options.timeoutMs);
    try {
      scope.check();
      const method = (options.method ?? "GET").toUpperCase();
      const body = typeof options.body === "string" ? utf8ToBytes(options.body)
        : options.body && new Uint8Array(options.body);
      const headers = new Headers();
      for (const [name, value] of Object.entries(options.headers ?? {})) headers.set(name, value);
      headers.set("Idempotency-Key", options.idempotencyKey ?? headers.get("Idempotency-Key") ?? randomId("idk", 16));
      const idempotencyKey = headers.get("Idempotency-Key")!;
      const first = await scope.run(() => this.sendSignedRequest(
        url, method, body, Object.fromEntries(headers), scope.signal,
      ));
      if (first.status !== 428 || options.autoWaitForApproval === false) return first;

      scope.startApproval(options.approvalTimeoutMs ?? 300_000);
      const info: ApprovalRequiredPayload = await scope.run(() => first.json());
      if (info.error !== "approval_required") {
        throw new PassgrantError("unexpected_428", "Unexpected HTTP 428 response body", 428);
      }
      const echoedKey = first.headers.get("Idempotency-Key");
      if (echoedKey !== null && echoedKey !== idempotencyKey) {
        throw new PassgrantError("idempotency_key_mismatch", "HTTP 428 changed the Idempotency-Key", 428);
      }
      const { pollUrl, retryAfterMs, eventsUrl, expiresAt } = info;
      const useSse = options.waitMode === "sse" && Boolean(eventsUrl);
      const statusUrl = useSse ? eventsUrl! : pollUrl;
      const origin = signedHttpOrigin(url);
      if (!origin || signedHttpOrigin(statusUrl) !== origin) {
        throw new PassgrantError("approval_status_origin", "Approval status URL must use the original HTTP(S) origin", 428);
      }
      if ("expiresAt" in info) {
        if (!Number.isFinite(expiresAt) || expiresAt < 0 || expiresAt > Number.MAX_SAFE_INTEGER) {
          throw new PassgrantError("invalid_approval_expiry", "Invalid approval expiry", 428);
        }
        scope.setExpiry(expiresAt);
      }
      const notify = options.onApprovalRequired;
      if (notify) await scope.run(() => notify(info));

      const proof = useSse
        ? await this.waitViaSse(statusUrl, scope)
        : await this.waitViaPolling(statusUrl, retryAfterMs, scope);
      headers.set("Approval-Proof", proof);
      return await scope.run(async () => {
        const init = await this.prepareSignedRequest(url, method, body, headers, scope.signal);
        scope.finishApproval();
        return this.fetchImpl(url, init);
      });
    } finally {
      scope.dispose();
    }
  }

  async sendSignedRequest(
    url: string,
    method: string,
    bodyBytes?: Uint8Array,
    extraHeaders: Record<string, string> = {},
    signal?: AbortSignal,
  ): Promise<Response> {
    const init = await this.prepareSignedRequest(url, method, bodyBytes, extraHeaders, signal);
    signal?.throwIfAborted();
    return this.fetchImpl(url, init);
  }

  private async prepareSignedRequest(
    url: string,
    method: string,
    bodyBytes: Uint8Array | undefined,
    extraHeaders: HeadersInit,
    signal?: AbortSignal,
  ): Promise<RequestInit> {
    signal?.throwIfAborted();
    const { proof } = await createDpopProof({ keyPair: this.keyPair, method, url, body: bodyBytes });
    const headers = new Headers(extraHeaders);
    headers.set("X-Passgrant-Mandate", encodeMandateChainHeader(this.chain));
    headers.set("DPoP", proof);
    const init: RequestInit = { method, headers, signal, redirect: "manual" };
    if (bodyBytes && method !== "GET" && method !== "HEAD") {
      init.body = new Uint8Array(bodyBytes);
    }
    return init;
  }

  private async waitViaPolling(url: string, retryAfterMs: number, scope: RequestScope): Promise<string> {
    while (true) {
      const resp = await scope.run(() => this.sendSignedRequest(url, "GET", undefined, {}, scope.signal));
      if (!resp.ok) {
        const text = await scope.run(() => resp.text());
        throw new PassgrantError("approval_poll_failed", `Approval poll failed (${resp.status}): ${text}`, resp.status);
      }
      const proof = decision(await scope.run(() => resp.json()));
      if (proof) return proof;
      let timer: ReturnType<typeof setTimeout> | undefined;
      try {
        await scope.run(() => new Promise<void>((resolve) => {
          timer = setTimeout(resolve, Math.max(50, retryAfterMs));
        }));
      } finally {
        clearTimeout(timer);
      }
    }
  }

  private async waitViaSse(url: string, scope: RequestScope): Promise<string> {
    const resp = await scope.run(() => this.sendSignedRequest(
      url, "GET", undefined, { Accept: "text/event-stream" }, scope.signal,
    ));
    if (!resp.ok || !resp.body) {
      void resp.body?.cancel().catch(() => {});
      throw new PassgrantError("approval_sse_failed", `Approval SSE failed (${resp.status})`, resp.status);
    }
    const reader = resp.body.getReader();
    try {
      const decoder = new TextDecoder();
      let buffer = "";
      while (true) {
        const { done, value } = await scope.run(() => reader.read());
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        const events = buffer.split(/\r?\n\r?\n/);
        buffer = events.pop() ?? "";
        for (const event of events) {
          const line = event.split("\n").find((line) => line.startsWith("data:"));
          if (!line) continue;
          const proof = decision(JSON.parse(line.slice(5)));
          if (proof) return proof;
        }
      }
      throw new PassgrantError("approval_stream_closed", "SSE stream closed before decision", 410);
    } finally {
      void reader.cancel().catch(() => {});
      reader.releaseLock();
    }
  }
}

function signedHttpOrigin(raw: string): string | undefined {
  if (typeof raw !== "string" || /[\s\\\x00-\x1f\x7f]/.test(raw) || !/^https?:\/\/[^/?#@]+(?:[/?#]|$)/i.test(raw)) {
    return;
  }
  try {
    return new URL(raw).origin;
  } catch {
    return;
  }
}

function decision(data: { status: string; approvalProof?: unknown }): string | undefined {
  if (data.status === "rejected") {
    throw new PassgrantError("approval_rejected", "Human approver rejected the action", 403);
  }
  if (data.status === "expired") {
    throw new PassgrantError("approval_expired", "Approval request expired", 410);
  }
  if (data.status === "approved") {
    if (typeof data.approvalProof !== "string" || !data.approvalProof.trim()) {
      throw new PassgrantError("invalid_approval_proof", "Invalid approval proof", 502);
    }
    return data.approvalProof;
  }
}

/** Only one deadline timer and one active operation per fetch. */
class RequestScope {
  private readonly controller = new AbortController();
  readonly signal = this.controller.signal;
  private readonly deadline: number;
  private approval = Infinity;
  private expiry = Infinity;
  private timer?: ReturnType<typeof setTimeout>;
  private readonly abort = () => this.controller.abort(this.parent?.reason);

  constructor(private readonly parent?: AbortSignal, timeout?: number) {
    parent?.throwIfAborted();
    this.deadline = timeout === undefined ? Infinity : Date.now() + timeout;
    parent?.addEventListener("abort", this.abort, { once: true });
    this.schedule();
  }

  startApproval(ms: number) {
    this.approval = Date.now() + ms;
    this.schedule();
  }

  setExpiry(seconds: number) {
    this.expiry = seconds * 1000;
    this.schedule();
  }

  finishApproval() {
    this.check();
    this.approval = this.expiry = Infinity;
    this.schedule();
  }

  private schedule() {
    clearTimeout(this.timer);
    const end = Math.min(this.deadline, this.approval, this.expiry);
    if (end === Infinity || this.signal.aborted) return;
    const remaining = end - Date.now();
    if (remaining > 0) {
      this.timer = setTimeout(() => this.schedule(), Math.min(remaining, 2 ** 31 - 1));
    } else {
      this.controller.abort(end === this.expiry
        ? new PassgrantError("approval_expired", "Approval request expired", 410)
        : end === this.approval
          ? new PassgrantError("approval_timeout", "Timed out waiting for human approval", 408)
          : new PassgrantError("request_timeout", "Request timed out", 408));
    }
  }

  check() {
    if (Date.now() >= Math.min(this.deadline, this.approval, this.expiry)) this.schedule();
    this.signal.throwIfAborted();
  }

  // A callback, custom fetch or stream may ignore the signal.
  async run<T>(start: () => T | Promise<T>): Promise<T> {
    this.check();
    let stop!: () => void;
    const aborted = new Promise<never>((_, reject) => {
      stop = () => reject(this.signal.reason);
      this.signal.addEventListener("abort", stop, { once: true });
    });
    try {
      return await Promise.race([aborted, Promise.resolve().then(() => {
        this.check();
        return start();
      })]);
    } finally {
      this.signal.removeEventListener("abort", stop);
      this.check();
    }
  }

  dispose() {
    clearTimeout(this.timer);
    this.parent?.removeEventListener("abort", this.abort);
  }
}
