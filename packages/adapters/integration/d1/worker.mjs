import { createWorkersPassgrantHandler } from "@passgrant/adapters/workers";

export const origin = "https://passgrant-d1.test";
export const rpId = new URL(origin).hostname;

const handler = createWorkersPassgrantHandler({
  d1: (env) => env.DB,
  baseUrl: origin,
  rpId,
  expectedOrigins: [origin],
  retryAfterMs: 50,
  routes: [
    {
      method: "POST",
      path: "/apply",
      requiredScope: "fixture:apply",
      summarize: () => ({ title: "Apply fixture change" }),
      handler: async (request, ctx) =>
        Response.json({ approvalId: ctx.approvalId, action: await request.json() }),
    },
  ],
});

export default handler;
