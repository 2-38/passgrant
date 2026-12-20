import { afterEach, expect, it, vi } from "vitest";
import { PassgrantAgentClient, type MandateChain } from "@passgrant/core";

const url = "https://agent.invalid/deploy";
const pollUrl = url + "/poll";
const eventsUrl = url + "/events";
const keyPair = await PassgrantAgentClient.createKeyPair();
const client = (fetch: typeof globalThis.fetch) =>
  new PassgrantAgentClient({ keyPair, chain: [{}] as unknown as MandateChain, fetch });
const required = () => Response.json({
  error: "approval_required", pollUrl, eventsUrl, retryAfterMs: 500,
}, { status: 428 });
const approved = () => ({ status: "approved", approvalProof: crypto.randomUUID() });

function barrier() {
  let open!: () => void;
  const ready = new Promise<void>((resolve) => { open = resolve; });
  return { open, ready };
}

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

it("skips signing when cancelled and stops before dispatch if signing is interrupted", async () => {
  const send = vi.fn(async () => new Response());
  const sign = vi.spyOn(crypto.subtle, "sign");
  await expect(client(send).fetch(url, { signal: AbortSignal.abort() })).rejects.toMatchObject({ name: "AbortError" });
  expect(sign.mock.calls.length).toBe(0);
  const controller = new AbortController();
  const started = barrier();
  // Abort in the signing call before the proof is returned.
  sign.mockImplementationOnce(async () => {
    controller.abort();
    started.open();
    return new ArrayBuffer(64);
  });
  const result = client(send).fetch(url, { signal: controller.signal });
  await started.ready;
  await expect(result).rejects.toMatchObject({ name: "AbortError" });
  expect(send.mock.calls.length).toBe(0);
});

it.each(["first", "callback", "poll", "approved", "replay"])("stops at %s", async (phase) => {
  const controller = new AbortController();
  const reached = barrier();
  const release = barrier();
  const calls: string[] = [];
  const agent = client(async (input, init) => {
    const step = input === pollUrl ? "poll" : calls.length ? "replay" : "first";
    calls.push(step);
    if (phase === step) {
      reached.open();
      await release.ready;
      expect(init?.signal?.aborted).toBe(true);
    }
    if (step === "first") return required();
    if (step === "poll") {
      const resp = Response.json(approved());
      if (phase === "approved") {
        resp.json = async () => {
          controller.abort();
          reached.open();
          return approved();
        };
      }
      return resp;
    }
    return new Response();
  });
  const result = agent.fetch(url, {
    signal: controller.signal,
    onApprovalRequired: async () => {
      if (phase === "callback") {
        reached.open();
        await release.ready;
      }
    },
  });
  await reached.ready;
  controller.abort();
  await expect(result).rejects.toMatchObject({ name: "AbortError" });
  release.open();
  await new Promise((resolve) => setImmediate(resolve));
  expect(calls.length).toBe(phase === "replay" ? 3 : ["poll", "approved"].includes(phase) ? 2 : 1);
});

it("clears the poll delay and detaches the external listener", async () => {
  vi.useFakeTimers();
  const controller = new AbortController();
  const remove = vi.spyOn(controller.signal, "removeEventListener");
  const pending = barrier();
  let count = 0;
  const result = client(async () => {
    if (++count === 1) return required();
    pending.open();
    return Response.json({ status: "pending" });
  }).fetch(url, { signal: controller.signal });
  await pending.ready;
  await vi.advanceTimersByTimeAsync(0);
  expect(vi.getTimerCount()).toBe(2);
  controller.abort();
  await expect(result).rejects.toMatchObject({ name: "AbortError" });
  expect(vi.getTimerCount()).toBe(0);
  expect(remove.mock.calls.length).toBe(1);
  expect(count).toBe(2);
});

it.each(["abort", "timeout"])("releases a blocked SSE reader on %s", async (mode) => {
  vi.useFakeTimers();
  const controller = new AbortController();
  const reading = barrier();
  const cancel = vi.fn();
  const stream = new ReadableStream<Uint8Array>({ pull: reading.open, cancel }, { highWaterMark: 0 });
  const result = client(async (input) => input === url ? required() : new Response(stream))
    .fetch(url, { signal: controller.signal, waitMode: "sse", approvalTimeoutMs: 100 });
  const check = expect(result).rejects.toMatchObject(mode === "abort"
    ? { name: "AbortError" } : { code: "approval_timeout" });
  await reading.ready;
  if (mode === "abort") controller.abort();
  else await vi.advanceTimersByTimeAsync(100);
  await check;
  expect(cancel.mock.calls.length).toBe(1);
  expect(stream.locked).toBe(false);
  expect(vi.getTimerCount()).toBe(0);
});

it.each(["poll", "sse"] as const)("replays exactly once after %s with fresh proof", async (waitMode) => {
  const body = new Uint8Array([1, 2]);
  const calls: Request[] = [];
  const agent = client(async (input, init) => {
    calls.push(new Request(input, init));
    if (input === pollUrl) return Response.json(approved());
    if (input === eventsUrl) return new Response(`data: ${JSON.stringify(approved())}\r\n\r\n`);
    return required();
  });
  const result = await agent.fetch(url, { method: "POST", body, waitMode, onApprovalRequired() { body.fill(0); } });
  expect(result.status).toBe(428);
  expect(calls.length).toBe(3);
  const [first, , last] = calls as [Request, Request, Request];
  expect(await last.arrayBuffer()).toEqual(await first.arrayBuffer());
  expect(last.headers.has("Approval-Proof")).toBe(true);
  expect(first.headers.get("Idempotency-Key") === last.headers.get("Idempotency-Key")).toBe(true);
  expect(first.headers.get("DPoP") !== last.headers.get("DPoP")).toBe(true);
});

it.each(["rejected", "expired"])("distinguishes %s", async (status) => {
  let count = 0;
  const agent = client(async () => ++count === 1 ? required() : Response.json({ status }));
  await expect(agent.fetch(url)).rejects.toMatchObject({ code: "approval_" + status });
  expect(count).toBe(2);
});

it("bounds even a transport that ignores the signal", async () => {
  vi.useFakeTimers();
  const agent = client(() => new Promise<Response>(() => {}));
  const result = agent.fetch(url, { timeoutMs: 10 });
  const check = expect(result).rejects.toMatchObject({ code: "request_timeout" });
  await vi.advanceTimersByTimeAsync(10);
  await check;
  expect(vi.getTimerCount()).toBe(0);
});

it.each(["callback", "poll"])("times out a blocked %s without replay", async (phase) => {
  vi.useFakeTimers();
  const entered = barrier();
  const release = barrier();
  let count = 0;
  const result = client(async () => {
    if (++count === 1) return required();
    entered.open();
    await release.ready;
    return Response.json(approved());
  }).fetch(url, {
    approvalTimeoutMs: 100,
    async onApprovalRequired() {
      if (phase === "callback") {
        entered.open();
        await release.ready;
      }
    },
  });
  const check = expect(result).rejects.toMatchObject({ code: "approval_timeout" });
  await entered.ready;
  await vi.advanceTimersByTimeAsync(100);
  await check;
  release.open();
  await vi.advanceTimersByTimeAsync(0);
  expect(count).toBe(phase === "callback" ? 1 : 2);
  expect(vi.getTimerCount()).toBe(0);
});
