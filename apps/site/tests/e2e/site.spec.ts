import { join } from "node:path";
import { expect, test } from "@playwright/test";
import { startLocalSiteServer } from "../local-server.js";

async function enableVirtualPasskey(page: import("@playwright/test").Page) {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      transport: "internal",
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
  return cdp;
}

test.describe("passgrant.2-38.com Live Sandbox Real-Browser WebAuthn E2E", () => {
  test("Steps 1-4 full passkey flow, Approver PWA view, responsive 375/1280 x JA/EN x Light/Dark, zero CSP/console errors", async ({
    page,
  }, testInfo) => {
    const srv = await startLocalSiteServer(0);
    const consoleErrors: string[] = [];
    const pageErrors: string[] = [];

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

      // 1. Load home page at 1280px JA Light & verify strict CSP + Cache-Control headers
      await page.setViewportSize({ width: 1280, height: 800 });
      const resp = await page.goto(`${srv.url}/?lang=ja&theme=light`, { waitUntil: "networkidle" });
      expect(resp?.status()).toBe(200);
      expect(resp?.headers()["content-security-policy"]).toContain("script-src 'self'");
      expect(resp?.headers()["content-security-policy"]).toContain("require-trusted-types-for 'script'");
      expect(resp?.headers()["cache-control"]).toBe("no-store, no-transform");

      // Step 1: Create Demo Passkey (real navigator.credentials.create)
      await page.locator("#btn-register-passkey").click();
      await expect(page.locator("#step1-receipt")).toBeVisible();
      await expect(page.locator("#val-subject")).toContainText("demo_sub_");
      await expect(page.locator("#btn-issue-root")).toBeEnabled();

      // Step 2: Issue Root Mandate (UV=1) -> Offline Attenuate Sub-Mandate -> 200 read & 403 write
      await page.locator("#btn-issue-root").click();
      await expect(page.locator("#step2-receipt")).toBeVisible();
      await expect(page.locator("#btn-attenuate-sub")).toBeEnabled();

      await page.locator("#btn-attenuate-sub").click();
      await expect(page.locator("#step2-proofs")).toContainText("HTTP 200");
      await expect(page.locator("#step2-proofs")).toContainText("HTTP 403");
      await expect(page.locator("#btn-trigger-deploy")).toBeEnabled();

      // Step 3: Trigger POST /api/demo/deploy -> HTTP 428 -> Approve with Passkey -> 200 -> Replay 403 & Tamper 403
      await page.locator("#btn-trigger-deploy").click();
      await expect(page.locator("#step3-pending-box")).toBeVisible();
      const vcode = (await page.locator("#val-vcode").textContent()) ?? "";
      expect(vcode).toMatch(/^[2-9A-HJ-NP-Z]{4}-[2-9A-HJ-NP-Z]{4}$/);
      const approvalUrl = await page.locator("#val-approval-url").inputValue();
      expect(approvalUrl).toContain("/approve/");

      await page.locator("#btn-approve-stepup").click();
      await expect(page.locator("#step3-proofs")).toContainText("HTTP 200");
      await expect(page.locator("#step3-attack-row")).toBeVisible();

      await page.locator("#btn-test-replay").click();
      await expect(page.locator("#step3-proofs")).toContainText("HTTP 403");

      await page.locator("#btn-test-tamper").click();
      await expect(page.locator("#step3-proofs")).toContainText("v9.9.9-EVIL");

      // Step 4: 1-Tap O(1) Root Kill Switch via <dialog> -> Both Root & Sub blocked 401
      await page.locator("#btn-open-kill").click();
      await expect(page.locator("#kill-dialog")).toBeVisible();
      await page.locator("#btn-confirm-kill").click();
      await expect(page.locator("#step4-proofs")).toContainText("HTTP 401");
      await expect(page.locator("#step4-proofs")).toContainText("mandate_revoked");

      // Capture 1280px desktop screenshot from top of page (JA Light with Steps 1-4 completed!)
      const screenshotDir = process.env.PASSGRANT_SCREENSHOT_DIR;
      const screenshotPath = (filename: string) =>
        screenshotDir ? join(screenshotDir, filename) : testInfo.outputPath(filename);
      await page.evaluate(() => window.scrollTo(0, 0));
      await page.waitForTimeout(150);
      await page.screenshot({ path: screenshotPath("passgrant-site-1280.png"), fullPage: true });

      // Test snippet tabs switch cleanly
      await page.locator("#tab-ts").click();
      await expect(page.locator("#panel-ts")).toBeVisible();
      await page.locator("#tab-native").click();
      await expect(page.locator("#panel-native")).toBeVisible();
      await page.locator("#tab-rust").click();

      // Responsive x JA/EN x Light/Dark overflow matrix (0px horizontal overflow required)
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
        const curTheme = await page.evaluate(() => document.documentElement.dataset.theme);
        if (curTheme !== cfg.theme) {
          await page.locator("#theme-toggle").click();
        }
        await expect(page.locator("html")).toHaveAttribute("lang", cfg.lang);
        await expect(page.locator("html")).toHaveAttribute("data-theme", cfg.theme);
        const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
        expect(overflow, `horizontal overflow at ${cfg.width}px ${cfg.lang} ${cfg.theme}`).toBeLessThanOrEqual(0);

        if (cfg.width === 375 && cfg.lang === "ja" && cfg.theme === "light") {
          await page.evaluate(() => window.scrollTo(0, 0));
          await page.waitForTimeout(200);
          await page.screenshot({ path: screenshotPath("passgrant-site-375.png"), fullPage: true });
        }
      }

      // Open standalone Approver PWA view (/approve/:id) at 375px & verify 0 overflow
      await page.setViewportSize({ width: 375, height: 812 });
      await page.goto(`${approvalUrl}?lang=ja&theme=light`, { waitUntil: "networkidle" });
      await expect(page.locator("#approver-view")).toBeVisible();
      await expect(page.locator("#approver-vcode")).toHaveText(vcode);
      const approverOverflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
      expect(approverOverflow).toBeLessThanOrEqual(0);

      // Zero unexpected console errors (only Chromium's automatic resource-status logs for the 6 intentional 401/403/428 protocol demos),
      // zero page errors, zero CSP violations
      const unexpectedConsoleErrors = consoleErrors.filter(
        (msg) => !/^Failed to load resource: the server responded with a status of (401|403|428)\b/.test(msg),
      );
      const cspViolations = await page.evaluate(
        () => (window as unknown as { __cspViolations: string[] }).__cspViolations,
      );
      expect(unexpectedConsoleErrors).toEqual([]);
      expect(pageErrors).toEqual([]);
      expect(cspViolations).toEqual([]);
    } finally {
      await srv.close();
    }
  });
});

test.describe("Mobile layout", () => {
  test.use({ isMobile: true, hasTouch: true });

  test("card headers, controls and expanded content fit the requested width", async ({ page }) => {
    const srv = await startLocalSiteServer(0);
    try {
      for (const width of [320, 360, 375, 390, 430, 768]) {
        await page.setViewportSize({ width, height: 812 });
        for (const lang of ["ja", "en"]) {
          await page.goto(`${srv.url}/?lang=${lang}&theme=${lang === "ja" ? "light" : "dark"}`);
          const context = `${width}px ${lang}`;
          // Mobile engines may expand innerWidth to fit overflowing content.
          const layout = await page.evaluate(() => {
            const root = document.documentElement;
            const clipped = [...document.querySelectorAll<HTMLElement>(
              ".pg-header-actions, .kan-card-head, .kan-btn, .pg-step-pill-label, .pg-tab-btn, .pg-footer-links",
            )].filter((el) => el.scrollWidth > el.clientWidth).map((el) => el.id || el.className);
            const wrapped = [...document.querySelectorAll<HTMLElement>(".pg-step-card .kan-status-chip")]
              .filter((chip) => chip.clientHeight >= 2 * parseFloat(getComputedStyle(chip).lineHeight))
              .map((chip) => chip.id);
            return { viewport: root.clientWidth, page: root.scrollWidth, clipped, wrapped };
          });
          expect(layout, context).toEqual({ viewport: width, page: width, clipped: [], wrapped: [] });

          await page.locator("#tab-mcp").tap();
          const copy = page.locator("#panel-mcp button");
          await expect(copy).toBeVisible();
          expect(await copy.evaluate((el) => el.getBoundingClientRect().right), context).toBeLessThanOrEqual(width);
          if (width <= 430) {
            const rows = await page.locator(".pg-tab-btn").evaluateAll((tabs) =>
              tabs.map((tab) => tab.getBoundingClientRect().top),
            );
            expect(new Set(rows.slice(0, 3)).size, context).toBe(1);
            expect(rows[3], context).toBe(rows[4]);
            expect(rows[3], context).toBeGreaterThan(rows[0]!);
          }
          const code = page.locator("#panel-mcp pre");
          await code.evaluate((el) => {
            el.scrollLeft = el.scrollWidth;
          });
          expect(await code.evaluate((el) => el.scrollLeft), context).toBeGreaterThan(0);

          await page.locator("#wire-trace-details summary").tap();
          await page.evaluate(() => {
            document.getElementById("sandbox-alert")!.hidden = false;
            document.getElementById("sandbox-alert-body")!.textContent = "x".repeat(200);
          });
          expect(await page.evaluate(() => document.documentElement.scrollWidth), context).toBe(width);
        }
      }
    } finally {
      await srv.close();
    }
  });
});
