import { join } from "node:path";
import { PassgrantAgentClient, type RootMandateEnvelope, generateAgentKeyPair } from "@passgrant/core";
import { expect, test } from "@playwright/test";
import { startNodeReferenceServer } from "../../examples/reference-server/dist/server.js";

async function enableVirtualPasskey(page: import("@playwright/test").Page) {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      transport: "internal",
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
  return { cdp, authenticatorId };
}

test.describe("Passgrant Approver PWA real-browser WebAuthn E2E", () => {
  test("real passkey registration -> Root & Sub-Mandate -> Step-Up approval -> resume -> Kill Switch + responsive/CSP/i18n/theme checks", async ({
    page,
  }, testInfo) => {
    const srv = await startNodeReferenceServer(0, "localhost");
    const consoleErrors: string[] = [];
    const pageErrors: string[] = [];
    const cspViolations: string[] = [];

    page.on("console", (msg) => {
      if (msg.type() === "error") consoleErrors.push(msg.text());
    });
    page.on("pageerror", (err) => pageErrors.push(err.message));

    await page.addInitScript(() => {
      (window as unknown as { __cspViolations: string[] }).__cspViolations = [];
      document.addEventListener("securitypolicyviolation", (e) => {
        (window as unknown as { __cspViolations: string[] }).__cspViolations.push(
          `${e.violatedDirective}:${e.blockedURI}`,
        );
      });
    });

    try {
      await enableVirtualPasskey(page);

      // 1. Load home page and verify strict CSP header
      const homeResp = await page.goto(srv.url, { waitUntil: "networkidle" });
      expect(homeResp?.status()).toBe(200);
      const cspHeader = homeResp?.headers()["content-security-policy"] ?? "";
      expect(cspHeader).toContain("script-src 'self'");
      expect(cspHeader).toContain("style-src 'self'");
      expect(cspHeader).toContain("require-trusted-types-for 'script'");

      // 2. Register real Passkey via navigator.credentials.create() in browser
      const regResult = await page.evaluate(async () => {
        function b64uEnc(buf: ArrayBuffer): string {
          const bytes = new Uint8Array(buf);
          let bin = "";
          for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]!);
          return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
        }
        function b64uDec(str: string): Uint8Array {
          const pad = str.length % 4 === 2 ? "==" : str.length % 4 === 3 ? "=" : "";
          const bin = atob((str + pad).replace(/-/g, "+").replace(/_/g, "/"));
          const out = new Uint8Array(bin.length);
          for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
          return out;
        }

        const optResp = await fetch("/demo/register/options", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ subject: "sub_e2e_user", displayName: "E2E Approver" }),
        });
        const opts = await optResp.json();
        const cred = (await navigator.credentials.create({
          publicKey: {
            challenge: b64uDec(opts.challenge) as BufferSource,
            rp: opts.rp,
            user: {
              id: b64uDec(opts.user.id) as BufferSource,
              name: opts.user.name,
              displayName: opts.user.displayName,
            },
            pubKeyCredParams: opts.pubKeyCredParams,
            authenticatorSelection: opts.authenticatorSelection,
            timeout: opts.timeout,
            attestation: opts.attestation,
          },
        })) as PublicKeyCredential;
        const attResp = cred.response as AuthenticatorAttestationResponse;

        const verifyResp = await fetch("/demo/register/verify", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            challenge: opts.challenge,
            registration: {
              credentialId: b64uEnc(cred.rawId),
              clientDataJSON: b64uEnc(attResp.clientDataJSON),
              attestationObject: b64uEnc(attResp.attestationObject),
            },
          }),
        });
        return { ok: verifyResp.ok, data: await verifyResp.json() };
      });
      expect(regResult.ok).toBe(true);
      expect(regResult.data.credentialId).toBeTruthy();

      // 3. Issue Root Mandate signed by real browser Passkey via navigator.credentials.get()
      const rootAgentKey = await generateAgentKeyPair("Ed25519");
      const rootEnvelope = await page.evaluate(
        async ({ agentPublicKey }) => {
          function b64uEnc(buf: ArrayBuffer): string {
            const bytes = new Uint8Array(buf);
            let bin = "";
            for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]!);
            return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
          }
          function b64uDec(str: string): Uint8Array {
            const pad = str.length % 4 === 2 ? "==" : str.length % 4 === 3 ? "=" : "";
            const bin = atob((str + pad).replace(/-/g, "+").replace(/_/g, "/"));
            const out = new Uint8Array(bin.length);
            for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
            return out;
          }

          const prepResp = await fetch("/demo/mandates/prepare", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              subject: "sub_e2e_user",
              agentPublicKey,
              scopes: ["repo:read"],
              stepUpScopes: ["deployments:prod"],
              constraints: { maxAmount: 50000, currency: "JPY", allowedPaths: ["/api/v1/"] },
              maxDepth: 2,
              ttlSeconds: 3600,
            }),
          });
          const prep = await prepResp.json();
          const cred = (await navigator.credentials.get({
            publicKey: {
              challenge: b64uDec(prep.webauthn.challenge) as BufferSource,
              rpId: prep.webauthn.rpId,
              userVerification: "required",
              allowCredentials: prep.webauthn.allowCredentials.map((c: { id: string }) => ({
                type: "public-key",
                id: b64uDec(c.id),
              })),
            },
          })) as PublicKeyCredential;
          const resp = cred.response as AuthenticatorAssertionResponse;

          const issueResp = await fetch("/demo/mandates/issue", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              payload: prep.payload,
              agentPublicKey,
              assertion: {
                credentialId: b64uEnc(cred.rawId),
                clientDataJSON: b64uEnc(resp.clientDataJSON),
                authenticatorData: b64uEnc(resp.authenticatorData),
                signature: b64uEnc(resp.signature),
              },
            }),
          });
          const issued = await issueResp.json();
          if (!issueResp.ok) throw new Error(JSON.stringify(issued));
          return issued.envelope as RootMandateEnvelope;
        },
        { agentPublicKey: rootAgentKey.publicJwk },
      );

      // 4. Offline Sub-Mandate attenuation (Root Agent -> Sub-Agent)
      const rootClient = new PassgrantAgentClient({ keyPair: rootAgentKey, chain: [rootEnvelope] });
      const subAgentKey = await generateAgentKeyPair("Ed25519");
      const now = Math.floor(Date.now() / 1000);
      const { childChain } = await rootClient.delegateSubMandate({
        childPublicKey: subAgentKey.publicJwk,
        scopes: ["repo:read"],
        stepUpScopes: ["deployments:prod"],
        constraints: { maxAmount: 10000, currency: "JPY", allowedPaths: ["/api/v1/status", "/api/v1/deployments"] },
        expiresAt: now + 900,
      });
      const subClient = new PassgrantAgentClient({ keyPair: subAgentKey, chain: childChain });

      // Normal scoped call works immediately
      const statusBefore = await subClient.fetch(`${srv.url}/api/v1/status`);
      expect(statusBefore.status).toBe(200);

      // 5. Start Step-Up protected request in background; capture approvalUrl & verificationCode
      let approvalUrl = "";
      let verificationCode = "";
      let resolveApprovalReady!: () => void;
      const approvalReady = new Promise<void>((r) => {
        resolveApprovalReady = r;
      });

      const deployPromise = subClient.fetch(`${srv.url}/api/v1/deployments`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          release: "v2.6.0-rc1",
          environment: "production",
          agentName: "Nightly Release Sub-Agent",
          amount: 4800,
          currency: "JPY",
        }),
        waitMode: "sse",
        onApprovalRequired: (info) => {
          approvalUrl = info.approvalUrl;
          verificationCode = info.verificationCode;
          resolveApprovalReady();
        },
      });

      await approvalReady;
      expect(approvalUrl).toContain("/approve/");

      // 6. Open Approver PWA and verify matrix: 375px & 1280px x JA/EN x Light/Dark
      await page.setViewportSize({ width: 1280, height: 800 });
      await page.goto(`${approvalUrl}?lang=ja&theme=light`, { waitUntil: "networkidle" });
      await expect(page.locator("#vcode-value")).toHaveText(verificationCode);
      await expect(page.locator("#action-title")).toContainText("v2.6.0-rc1");

      const screenshotDir = process.env.PASSGRANT_SCREENSHOT_DIR;
      const screenshotPath = (filename: string) =>
        screenshotDir ? join(screenshotDir, filename) : testInfo.outputPath(filename);
      // Capture 1280px desktop screenshot (JA Light)
      await page.screenshot({ path: screenshotPath("passgrant-approver-1280.png"), fullPage: true });

      const matrix: Array<{ width: number; height: number; lang: "ja" | "en"; theme: "light" | "dark" }> = [
        { width: 1280, height: 800, lang: "ja", theme: "light" },
        { width: 1280, height: 800, lang: "en", theme: "light" },
        { width: 1280, height: 800, lang: "ja", theme: "dark" },
        { width: 1280, height: 800, lang: "en", theme: "dark" },
        { width: 375, height: 812, lang: "ja", theme: "light" },
        { width: 375, height: 812, lang: "en", theme: "light" },
        { width: 375, height: 812, lang: "ja", theme: "dark" },
        { width: 375, height: 812, lang: "en", theme: "dark" },
      ];

      for (const cfg of matrix) {
        await page.setViewportSize({ width: cfg.width, height: cfg.height });
        await page.locator(cfg.lang === "ja" ? "#lang-ja" : "#lang-en").click();
        const currentTheme = await page.evaluate(() => document.documentElement.dataset.theme);
        if (currentTheme !== cfg.theme) {
          await page.locator("#theme-toggle").click();
        }
        await expect(page.locator("html")).toHaveAttribute("lang", cfg.lang);
        await expect(page.locator("html")).toHaveAttribute("data-theme", cfg.theme);

        const overflow = await page.evaluate(
          () => document.documentElement.scrollWidth - window.innerWidth,
        );
        expect(overflow, `overflow at ${cfg.width}px ${cfg.lang} ${cfg.theme}`).toBeLessThanOrEqual(0);

        if (cfg.width === 375 && cfg.lang === "ja" && cfg.theme === "light") {
          await page.waitForTimeout(250);
          await page.screenshot({ path: screenshotPath("passgrant-approver-375.png"), fullPage: true });
        }
      }

      // 7. Click "Approve with Passkey" in real browser -> agent resumes & finishes 200 OK
      await page.setViewportSize({ width: 1280, height: 800 });
      await page.locator("#lang-ja").click();
      await page.locator("#approve-btn").click();
      await expect(page.locator("#status-chip")).toHaveText("承認済み");
      await expect(page.locator("#banner-alert")).toBeVisible();

      const deployResp = await deployPromise;
      expect(deployResp.status).toBe(200);
      const deployJson = (await deployResp.json()) as { deployed: boolean; release: string };
      expect(deployJson.deployed).toBe(true);
      expect(deployJson.release).toBe("v2.6.0-rc1");

      // 8. Click O(1) Root Kill Switch -> confirm in <dialog> -> Sub-Mandate immediately fails 401
      await page.locator("#kill-open-btn").click();
      await expect(page.locator("#kill-dialog")).toBeVisible();
      await page.locator("#kill-confirm-btn").click();
      await expect(page.locator("#status-chip")).toHaveText("失効済み");

      const statusAfterKill = await subClient.fetch(`${srv.url}/api/v1/status`);
      expect(statusAfterKill.status).toBe(401);

      // 9. Assert zero console errors, zero page errors, zero CSP violations
      const recordedCsp = await page.evaluate(
        () => (window as unknown as { __cspViolations: string[] }).__cspViolations,
      );
      cspViolations.push(...recordedCsp);
      expect(consoleErrors).toEqual([]);
      expect(pageErrors).toEqual([]);
      expect(cspViolations).toEqual([]);
    } finally {
      await srv.close();
    }
  });
});
