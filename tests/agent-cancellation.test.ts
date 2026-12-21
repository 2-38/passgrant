import { afterEach, expect, it, vi } from "vitest";
import { createServer } from "node:http";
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
  const headers = { "iDeMpOtEnCy-KeY": "original", "X-Job": "deploy" };
  const calls: Request[] = [];
  const agent = client(async (input, init) => {
    calls.push(new Request(input, init));
    if (input === pollUrl) return Response.json(approved());
    if (input === eventsUrl) return new Response(`data: ${JSON.stringify(approved())}\r\n\r\n`);
    if (calls.length > 1) return new Response("deployed");
    return Response.json({
      ...await required().json(), approvalUrl: "https://human.invalid/approve",
    }, { status: 428, headers: waitMode === "poll" ? { "idEMPOTENCY-key": "original" } : {} });
  });
  const result = await agent.fetch(url, { method: "POST", body, headers, waitMode, onApprovalRequired(info) {
    body.fill(0);
    headers["iDeMpOtEnCy-KeY"] = "changed";
    headers["X-Job"] = "changed";
    info.pollUrl = info.eventsUrl = "https://elsewhere.invalid";
  } });
  expect(result.status).toBe(200);
  expect(calls.length).toBe(3);
  const [first, status, last] = calls as [Request, Request, Request];
  expect(status.url).toBe(waitMode === "poll" ? pollUrl : eventsUrl);
  expect(calls.map((request) => request.redirect)).toEqual(["manual", "manual", "manual"]);
  expect(last.method).toBe(first.method);
  expect(await last.arrayBuffer()).toEqual(await first.arrayBuffer());
  expect(last.headers.has("Approval-Proof")).toBe(true);
  expect(first.headers.get("Idempotency-Key")).toBe("original");
  expect(last.headers.get("Idempotency-Key")).toBe("original");
  expect(last.headers.get("X-Job")).toBe("deploy");
  expect(first.headers.get("DPoP") !== last.headers.get("DPoP")).toBe(true);
});

it.each([
  ["poll", "https://other.invalid/status"],
  ["sse", "https://agent.invalid:444/events"],
  ["poll", "http://agent.invalid/status"],
  ["sse", "https://name@agent.invalid/events"],
  ["poll", "https://@agent.invalid/status"],
  ["sse", "file:///events"],
  ["poll", "/status"],
] as const)("rejects %s at %s before notification or follow-up", async (waitMode, statusUrl) => {
  const send = vi.fn(async () => Response.json({
    error: "approval_required", pollUrl: statusUrl, eventsUrl: statusUrl,
  }, { status: 428 }));
  const notify = vi.fn();
  await expect(client(send).fetch(url, { waitMode, onApprovalRequired: notify }))
    .rejects.toMatchObject({ code: "approval_status_origin" });
  expect(send).toHaveBeenCalledTimes(1);
  expect(notify).not.toHaveBeenCalled();
});

it("rejects a different echo and leaves manual 428 handling to the caller", async () => {
  const send = vi.fn(async () => Response.json(await required().json(), {
    status: 428, headers: { "iDEMPOTENCY-Key": "different" },
  }));
  const agent = client(send);
  const options = { headers: { "idempotency-key": "from-header" }, idempotencyKey: "original" };
  await expect(agent.fetch(url, options)).rejects.toMatchObject({ code: "idempotency_key_mismatch" });
  expect(send).toHaveBeenCalledTimes(1);
  expect((await agent.fetch(url, { ...options, autoWaitForApproval: false })).status).toBe(428);
  expect(send).toHaveBeenCalledTimes(2);
});

it("accepts a normalized same origin", async () => {
  const safePoll = "HTTPS://AGENT.INVALID:443/status";
  const send = vi.fn(async (input: RequestInfo | URL) => input === safePoll
    ? Response.json(approved())
    : Response.json({ error: "approval_required", pollUrl: safePoll }, { status: 428 }));
  await client(send).fetch(url);
  expect(send.mock.calls.map(([input]) => input)).toEqual([url, safePoll, url]);
});

it.each([null, "123", true, -1, Number.MAX_SAFE_INTEGER + 1])(
  "rejects invalid expiry %j before polling", async (expiresAt) => {
    const send = vi.fn(async () => Response.json({
      ...await required().json(), expiresAt,
    }, { status: 428 }));
    await expect(client(send).fetch(url)).rejects.toMatchObject({ code: "invalid_approval_expiry" });
    expect(send).toHaveBeenCalledTimes(1);
  },
);

it.each(["poll", "sse"] as const)("rejects malformed approval proofs received via %s", async (waitMode) => {
  for (const approvalProof of [undefined, "", " ", 17, {}]) {
    const payload = { status: "approved", approvalProof };
    const send = vi.fn(async (input) => {
      if (input === pollUrl) return Response.json(payload);
      if (input === eventsUrl) return new Response(`data: ${JSON.stringify(payload)}\n\n`);
      return required();
    });
    await expect(client(send).fetch(url, { waitMode })).rejects.toMatchObject({ code: "invalid_approval_proof" });
    expect(send).toHaveBeenCalledTimes(2);
  }
});

it("replays over loopback HTTP and stops at redirects before reaching their target", async () => {
  const paths: string[] = [];
  let base: string;
  const server = createServer((req, res) => {
    paths.push(req.url!);
    if (req.url === "/deploy" && req.headers["approval-proof"] === "fixture") {
      res.writeHead(200).end("deployed");
    } else if (req.url === "/status") {
      res.writeHead(200, { "Content-Type": "application/json" }).end(JSON.stringify({
        status: "approved", approvalProof: "fixture",
      }));
    } else if (req.url === "/wait" || req.url === "/deploy") {
      res.writeHead(428, { "Content-Type": "application/json" }).end(JSON.stringify({
        error: "approval_required", pollUrl: base + (req.url === "/deploy" ? "/status" : "/poll"),
      }));
    } else if (req.url === "/target") {
      res.writeHead(200).end();
    } else {
      res.writeHead(307, { Location: base + "/target" }).end();
    }
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("Expected loopback address");
  base = `http://127.0.0.1:${address.port}`;
  try {
    const agent = client(globalThis.fetch);
    expect(await (await agent.fetch(base + "/deploy")).text()).toBe("deployed");
    expect((await agent.fetch(base + "/redirect", { method: "POST", body: "job" })).status).toBe(307);
    await expect(agent.fetch(base + "/wait")).rejects.toMatchObject({ code: "approval_poll_failed" });
    expect(paths).toEqual(["/deploy", "/status", "/deploy", "/redirect", "/wait", "/poll"]);
  } finally {
    server.closeAllConnections();
    await new Promise<void>((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
  }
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

it.each(["approval_timeout", "approval_expired"])("rechecks %s when replay signing finishes", async (code) => {
  vi.useFakeTimers();
  const start = Date.now();
  let signatures = 0;
  vi.spyOn(crypto.subtle, "sign").mockImplementation(async () => {
    if (++signatures === 3) vi.setSystemTime(start + 200);
    return new ArrayBuffer(64);
  });
  const send = vi.fn(async (input) => input === pollUrl ? Response.json(approved()) : Response.json({
    ...await required().json(), expiresAt: (start + (code === "approval_expired" ? 100 : 1000)) / 1000,
  }, { status: 428 }));
  const approvalTimeoutMs = code === "approval_timeout" ? 100 : 1000;
  await expect(client(send).fetch(url, { approvalTimeoutMs })).rejects.toMatchObject({ code });
  expect(signatures).toBe(3);
  expect(send).toHaveBeenCalledTimes(2);
});

it.each(["approval", "overall"])("keeps only the overall deadline once replay starts (%s)", async (deadline) => {
  vi.useFakeTimers();
  const dispatched = barrier();
  const finish = barrier();
  let calls = 0;
  const agent = client(async () => {
    if (++calls === 1) return required();
    if (calls === 2) return Response.json(approved());
    dispatched.open();
    await finish.ready;
    return new Response("deployed");
  });
  const result = agent.fetch(url, {
    approvalTimeoutMs: 100, timeoutMs: deadline === "overall" ? 200 : 1000,
  });
  const check = deadline === "overall"
    ? expect(result).rejects.toMatchObject({ code: "request_timeout" })
    : expect(result.then((response) => response.text())).resolves.toBe("deployed");
  await dispatched.ready;
  await vi.advanceTimersByTimeAsync(250);
  finish.open();
  await check;
  expect(calls).toBe(3);
});
