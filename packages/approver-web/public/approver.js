/* passgrant Approver PWA client — Zero dependencies, Strict CSP & Trusted Types safe */
(function () {
  "use strict";

  const STRINGS = {
    ja: {
      pageTitle: "エージェント実行承認",
      pageSubtitle: "操作内容と確認コードを確認し、パスキーで承認または拒否してください。",
      homePageTitle: "Passgrant 承認ハブ",
      homePageSubtitle: "Passkey を起点とする AI エージェント委任・Step-Up 承認 PWA です。",
      summaryHeading: "要求された操作",
      vcodeLabel: "確認コード",
      vcodeHint: "エージェント画面に表示されたコードと一致するか確認してください。",
      digestLabel: "Action Digest (WYSIWYS)",
      approveBtn: "パスキーで承認",
      rejectBtn: "拒否する",
      workingBtn: "パスキーを確認中...",
      killTitle: "緊急停止（Root Mandate 失効）",
      killDescription:
        "この Root Mandate を失効すると、オフライン発行されたすべてのサブエージェント委任も即座に無効になります。",
      killOpenBtn: "Root Mandate を即時失効",
      killRevokedBtn: "失効済み",
      killDialogTitle: "Root Mandate を失効しますか？",
      killDialogBody:
        "パスキーで確認すると、この Root Mandate と配下のすべての Sub-Mandate が即時無効化されます。この操作は取り消せません。",
      killCancel: "キャンセル",
      killConfirm: "パスキーで即時失効",
      homeHeading: "Passgrant 承認クライアント",
      homeDescription:
        "AI エージェントが Step-Up 承認（HTTP 428）を要求すると、専用の承認 URL（/approve/:id）が開きます。",
      manualIdLabel: "承認 ID を直接開く",
      manualOpenBtn: "開く",
      themeToDark: "ダーク",
      themeToLight: "ライト",
      statusPending: "承認待ち",
      statusApproved: "承認済み",
      statusRejected: "拒否済み",
      statusExpired: "期限切れ",
      statusRevoked: "失効済み",
      statusIdle: "待機中",
      expiresPrefix: "有効期限: ",
      riskHigh: "高リスク",
      riskMedium: "中リスク",
      riskLow: "低リスク",
      kvAgent: "エージェント",
      kvMethod: "リクエスト",
      kvScope: "スコープ",
      kvResource: "対象リソース",
      kvAmount: "金額",
      kvAgentJkt: "エージェント鍵 (JKT)",
      approvedBannerTitle: "承認しました",
      approvedBannerMsg: "ワンタイム承認プルーフを発行しました。エージェントが操作を再開します。",
      rejectedBannerTitle: "拒否しました",
      rejectedBannerMsg: "この操作は拒否され、承認プルーフは発行されていません。",
      expiredBannerTitle: "有効期限が切れました",
      expiredBannerMsg: "この承認リクエストは期限切れです。エージェントから再度要求してください。",
      revokedBannerTitle: "Root Mandate を即時失効しました",
      revokedBannerMsg: "ルートエージェントと配下のすべてのサブエージェントが無効化されました。",
      errorTitle: "エラーが発生しました",
      notFoundMsg: "指定された承認リクエストが見つかりませんでした。",
      webauthnMissing: "このブラウザは WebAuthn / Passkey に対応していません。",
      footerMandate: "Root Mandate",
    },
    en: {
      pageTitle: "Agent Step-Up Approval",
      pageSubtitle: "Verify the action summary and code, then approve or reject with your passkey.",
      homePageTitle: "Passgrant Approval Hub",
      homePageSubtitle: "Passkey-anchored AI agent delegation and asynchronous step-up approval PWA.",
      summaryHeading: "Requested Action",
      vcodeLabel: "Verification Code",
      vcodeHint: "Confirm this code matches what your agent or terminal displays.",
      digestLabel: "Action Digest (WYSIWYS)",
      approveBtn: "Approve with Passkey",
      rejectBtn: "Reject",
      workingBtn: "Verifying passkey...",
      killTitle: "Emergency Kill Switch (Revoke Root Mandate)",
      killDescription:
        "Revoking this Root Mandate immediately invalidates the root agent and every offline-issued Sub-Mandate in O(1).",
      killOpenBtn: "Revoke Root Mandate Now",
      killRevokedBtn: "Revoked",
      killDialogTitle: "Revoke Root Mandate?",
      killDialogBody:
        "Confirm with your passkey to revoke this Root Mandate and all descendant Sub-Mandates immediately. This cannot be undone.",
      killCancel: "Cancel",
      killConfirm: "Revoke with Passkey",
      homeHeading: "Passgrant Approver",
      homeDescription:
        "When an AI agent receives HTTP 428 Step-Up Approval Required, open its approval URL (/approve/:id) here.",
      manualIdLabel: "Open an Approval ID directly",
      manualOpenBtn: "Open",
      themeToDark: "Dark",
      themeToLight: "Light",
      statusPending: "Pending Approval",
      statusApproved: "Approved",
      statusRejected: "Rejected",
      statusExpired: "Expired",
      statusRevoked: "Revoked",
      statusIdle: "Ready",
      expiresPrefix: "Expires: ",
      riskHigh: "High Risk",
      riskMedium: "Medium Risk",
      riskLow: "Low Risk",
      kvAgent: "Agent",
      kvMethod: "Request",
      kvScope: "Scope",
      kvResource: "Resource",
      kvAmount: "Amount",
      kvAgentJkt: "Agent Key (JKT)",
      approvedBannerTitle: "Approved",
      approvedBannerMsg: "A one-time Approval-Proof has been issued and the agent can now resume.",
      rejectedBannerTitle: "Rejected",
      rejectedBannerMsg: "The request was rejected and no Approval-Proof was issued.",
      expiredBannerTitle: "Expired",
      expiredBannerMsg: "This approval request has expired. Ask the agent to submit a new request.",
      revokedBannerTitle: "Root Mandate Revoked",
      revokedBannerMsg: "The root agent and all offline Sub-Mandates have been invalidated immediately.",
      errorTitle: "Action Failed",
      notFoundMsg: "Approval request not found.",
      webauthnMissing: "WebAuthn / Passkey is not available in this browser.",
      footerMandate: "Root Mandate",
    },
  };

  let currentLang = detectInitialLang();
  let currentTheme = detectInitialTheme();
  let currentApproval = null;
  let busy = false;

  const $ = (id) => document.getElementById(id);

  function detectInitialLang() {
    const params = new URLSearchParams(window.location.search);
    const q = params.get("lang");
    if (q === "ja" || q === "en") return q;
    const saved = safeStorageGet("passgrant_lang");
    if (saved === "ja" || saved === "en") return saved;
    return navigator.language && navigator.language.toLowerCase().startsWith("en") ? "en" : "ja";
  }

  function detectInitialTheme() {
    const params = new URLSearchParams(window.location.search);
    const q = params.get("theme");
    if (q === "light" || q === "dark") return q;
    const saved = safeStorageGet("passgrant_theme");
    if (saved === "light" || saved === "dark") return saved;
    return window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  }

  function safeStorageGet(key) {
    try {
      return window.localStorage.getItem(key);
    } catch {
      return null;
    }
  }

  function safeStorageSet(key, value) {
    try {
      window.localStorage.setItem(key, value);
    } catch {
      // ignore storage errors
    }
  }

  function t(key) {
    return STRINGS[currentLang][key] || STRINGS.en[key] || key;
  }

  function base64UrlEncode(buffer) {
    const bytes = new Uint8Array(buffer);
    let binary = "";
    for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function base64UrlDecode(str) {
    const pad = str.length % 4 === 2 ? "==" : str.length % 4 === 3 ? "=" : "";
    const b64 = (str + pad).replace(/-/g, "+").replace(/_/g, "/");
    const binary = atob(b64);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
    return out;
  }

  function applyTheme(theme) {
    currentTheme = theme;
    document.documentElement.dataset.theme = theme;
    safeStorageSet("passgrant_theme", theme);
    const btn = $("theme-toggle");
    if (btn) btn.textContent = theme === "dark" ? t("themeToLight") : t("themeToDark");
  }

  function applyLang(lang) {
    currentLang = lang;
    document.documentElement.lang = lang;
    safeStorageSet("passgrant_lang", lang);
    $("lang-ja").setAttribute("aria-pressed", String(lang === "ja"));
    $("lang-en").setAttribute("aria-pressed", String(lang === "en"));
    applyTheme(currentTheme);
    renderStaticText();
    if (currentApproval) renderApproval(currentApproval);
  }

  function renderStaticText() {
    const isApprovalRoute = Boolean(extractApprovalId());
    $("page-title").textContent = isApprovalRoute ? t("pageTitle") : t("homePageTitle");
    $("page-subtitle").textContent = isApprovalRoute ? t("pageSubtitle") : t("homePageSubtitle");
    $("summary-heading").textContent = t("summaryHeading");
    $("vcode-label").textContent = t("vcodeLabel");
    $("vcode-hint").textContent = t("vcodeHint");
    $("digest-label").textContent = t("digestLabel");
    $("approve-btn-text").textContent = busy ? t("workingBtn") : t("approveBtn");
    $("reject-btn-text").textContent = t("rejectBtn");
    $("kill-title").textContent = t("killTitle");
    $("kill-description").textContent = t("killDescription");
    $("kill-dialog-title").textContent = t("killDialogTitle");
    $("kill-dialog-body").textContent = t("killDialogBody");
    $("kill-cancel-btn").textContent = t("killCancel");
    $("kill-confirm-btn").textContent = t("killConfirm");
    $("home-heading").textContent = t("homeHeading");
    $("home-description").textContent = t("homeDescription");
    $("manual-id-label").textContent = t("manualIdLabel");
    $("manual-open-btn").textContent = t("manualOpenBtn");
    $("footer-mandate-label").textContent = t("footerMandate");
  }

  function setBanner(kind, title, message) {
    const el = $("banner-alert");
    el.className = "kan-alert kan-alert-" + kind;
    $("banner-title").textContent = title;
    $("banner-message").textContent = message;
    el.hidden = false;
  }

  function clearBanner() {
    $("banner-alert").hidden = true;
  }

  function extractApprovalId() {
    const match = /^\/approve\/([^/]+)\/?$/.exec(window.location.pathname);
    return match ? decodeURIComponent(match[1]) : null;
  }

  function formatTimestamp(epochSec) {
    try {
      return new Date(epochSec * 1000).toLocaleTimeString(currentLang === "ja" ? "ja-JP" : "en-US", {
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
      });
    } catch {
      return String(epochSec);
    }
  }

  function renderKvRow(label, value, mono) {
    const row = document.createElement("div");
    row.className = "pg-kv-row";
    const dt = document.createElement("dt");
    dt.className = "pg-kv-key";
    dt.textContent = label;
    const dd = document.createElement("dd");
    dd.className = mono ? "pg-kv-val pg-mono" : "pg-kv-val";
    dd.textContent = value;
    row.appendChild(dt);
    row.appendChild(dd);
    return row;
  }

  function renderApproval(data) {
    currentApproval = data;
    $("home-card").hidden = true;
    $("approval-card").hidden = false;
    $("kill-switch-card").hidden = false;

    const statusChip = $("status-chip");
    const expiresBadge = $("expires-badge");
    const isRevoked = Boolean(data.rootMandateRevoked);

    if (isRevoked) {
      statusChip.textContent = t("statusRevoked");
      statusChip.dataset.state = "error";
    } else if (data.status === "approved") {
      statusChip.textContent = t("statusApproved");
      statusChip.dataset.state = "ready";
    } else if (data.status === "rejected") {
      statusChip.textContent = t("statusRejected");
      statusChip.dataset.state = "error";
    } else if (data.status === "expired") {
      statusChip.textContent = t("statusExpired");
      statusChip.dataset.state = "warning";
    } else {
      statusChip.textContent = t("statusPending");
      statusChip.dataset.state = "active";
    }

    expiresBadge.textContent = t("expiresPrefix") + formatTimestamp(data.expiresAt);
    expiresBadge.hidden = false;

    $("vcode-value").textContent = data.verificationCode || "---- ----";
    $("action-title").textContent = (data.summary && data.summary.title) || (data.method + " " + data.path);

    const descEl = $("action-description");
    if (data.summary && data.summary.description) {
      descEl.textContent = data.summary.description;
      descEl.hidden = false;
    } else {
      descEl.hidden = true;
    }

    const riskBadge = $("risk-badge");
    const risk = data.summary && data.summary.risk;
    if (risk === "high" || risk === "medium" || risk === "low") {
      riskBadge.hidden = false;
      riskBadge.className = "kan-badge pg-risk-" + risk;
      riskBadge.textContent =
        risk === "high" ? t("riskHigh") : risk === "medium" ? t("riskMedium") : t("riskLow");
    } else {
      riskBadge.hidden = true;
    }

    const kvList = $("action-kv-list");
    const rows = [
      renderKvRow(t("kvAgent"), data.agentName || "AI Agent", false),
      renderKvRow(t("kvMethod"), data.method + " " + data.path, true),
      renderKvRow(t("kvScope"), data.scope, true),
    ];
    if (data.summary && data.summary.resource) {
      rows.push(renderKvRow(t("kvResource"), String(data.summary.resource), false));
    }
    if (data.summary && data.summary.amount) {
      rows.push(renderKvRow(t("kvAmount"), String(data.summary.amount), false));
    }
    if (data.summary && Array.isArray(data.summary.fields)) {
      for (const f of data.summary.fields) {
        if (f && typeof f.label === "string" && typeof f.value === "string") {
          rows.push(renderKvRow(f.label, f.value, false));
        }
      }
    }
    rows.push(renderKvRow(t("kvAgentJkt"), data.agentJkt, true));
    kvList.replaceChildren(...rows);

    const digest = data.actionDigest || "";
    $("digest-short").textContent = digest.length > 16 ? digest.slice(0, 8) + "…" + digest.slice(-8) : digest;
    $("digest-full").textContent = digest;
    $("footer-mandate-id").textContent = data.rootMandateId || "";

    const canDecide = data.status === "pending" && !isRevoked && !busy;
    $("approve-btn").disabled = !canDecide;
    $("reject-btn").disabled = !canDecide;
    $("approve-btn-text").textContent = busy ? t("workingBtn") : t("approveBtn");

    const killBtn = $("kill-open-btn");
    killBtn.disabled = isRevoked || busy;
    killBtn.textContent = isRevoked ? t("killRevokedBtn") : t("killOpenBtn");

    if (isRevoked) {
      setBanner("danger", t("revokedBannerTitle"), t("revokedBannerMsg"));
    } else if (data.status === "approved") {
      setBanner("success", t("approvedBannerTitle"), t("approvedBannerMsg"));
    } else if (data.status === "rejected") {
      setBanner("warning", t("rejectedBannerTitle"), t("rejectedBannerMsg"));
    } else if (data.status === "expired") {
      setBanner("warning", t("expiredBannerTitle"), t("expiredBannerMsg"));
    }
  }

  async function requestPasskeyAssertion(webauthnOpts, challengeOverride) {
    if (!window.PublicKeyCredential || !navigator.credentials || !navigator.credentials.get) {
      throw new Error(t("webauthnMissing"));
    }
    const challengeStr = challengeOverride || webauthnOpts.challenge;
    const allowCredentials = (webauthnOpts.allowCredentials || []).map((c) => ({
      type: "public-key",
      id: base64UrlDecode(c.id),
    }));
    const cred = await navigator.credentials.get({
      publicKey: {
        challenge: base64UrlDecode(challengeStr),
        rpId: webauthnOpts.rpId,
        userVerification: "required",
        timeout: webauthnOpts.timeout || 60000,
        allowCredentials,
      },
    });
    if (!cred || !cred.response) {
      throw new Error("Empty WebAuthn assertion");
    }
    const resp = cred.response;
    return {
      credentialId: base64UrlEncode(cred.rawId),
      clientDataJSON: base64UrlEncode(resp.clientDataJSON),
      authenticatorData: base64UrlEncode(resp.authenticatorData),
      signature: base64UrlEncode(resp.signature),
      userHandle: resp.userHandle ? base64UrlEncode(resp.userHandle) : undefined,
    };
  }

  async function submitDecision(decision) {
    if (!currentApproval || busy) return;
    busy = true;
    clearBanner();
    renderApproval(currentApproval);
    try {
      const assertion = await requestPasskeyAssertion(currentApproval.webauthn);
      const res = await fetch("/approvals/" + encodeURIComponent(currentApproval.approvalId) + "/decide", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ decision, assertion }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.message || data.error || ("HTTP " + res.status));
      }
      await loadApproval(currentApproval.approvalId);
    } catch (err) {
      setBanner("danger", t("errorTitle"), err instanceof Error ? err.message : String(err));
    } finally {
      busy = false;
      if (currentApproval) renderApproval(currentApproval);
    }
  }

  async function submitKillSwitch() {
    if (!currentApproval || busy) return;
    const dialog = $("kill-dialog");
    if (dialog.open) dialog.close();
    busy = true;
    clearBanner();
    renderApproval(currentApproval);
    try {
      const assertion = await requestPasskeyAssertion(
        currentApproval.webauthn,
        currentApproval.revokeChallenge,
      );
      const res = await fetch(
        "/mandates/" + encodeURIComponent(currentApproval.rootMandateId) + "/revoke",
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            assertion,
            reason: "kill_switch_from_approver_pwa",
          }),
        },
      );
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.message || data.error || ("HTTP " + res.status));
      }
      await loadApproval(currentApproval.approvalId);
    } catch (err) {
      setBanner("danger", t("errorTitle"), err instanceof Error ? err.message : String(err));
    } finally {
      busy = false;
      if (currentApproval) renderApproval(currentApproval);
    }
  }

  async function loadApproval(approvalId) {
    const res = await fetch("/approvals/" + encodeURIComponent(approvalId), {
      headers: { Accept: "application/json" },
    });
    if (!res.ok) {
      $("approval-card").hidden = true;
      $("kill-switch-card").hidden = true;
      $("home-card").hidden = false;
      setBanner("danger", t("errorTitle"), t("notFoundMsg"));
      return;
    }
    const data = await res.json();
    renderApproval(data);
  }

  function registerServiceWorker() {
    if (!("serviceWorker" in navigator)) return;
    let swUrl = "/sw.js";
    if (window.trustedTypes && typeof window.trustedTypes.createPolicy === "function") {
      try {
        const policy = window.trustedTypes.createPolicy("passgrant-sw", {
          createScriptURL: (input) => {
            if (input !== "/sw.js") throw new TypeError("Blocked untrusted SW URL");
            return input;
          },
        });
        swUrl = policy.createScriptURL("/sw.js");
      } catch {
        return;
      }
    }
    navigator.serviceWorker.register(swUrl).catch(() => {
      // Non-fatal in non-HTTPS dev contexts
    });
  }

  function init() {
    $("lang-ja").addEventListener("click", () => applyLang("ja"));
    $("lang-en").addEventListener("click", () => applyLang("en"));
    $("theme-toggle").addEventListener("click", () =>
      applyTheme(currentTheme === "dark" ? "light" : "dark"),
    );

    $("approve-btn").addEventListener("click", () => submitDecision("approve"));
    $("reject-btn").addEventListener("click", () => submitDecision("reject"));

    const killDialog = $("kill-dialog");
    $("kill-open-btn").addEventListener("click", () => {
      if (typeof killDialog.showModal === "function") killDialog.showModal();
    });
    $("kill-cancel-btn").addEventListener("click", () => killDialog.close());
    $("kill-confirm-btn").addEventListener("click", () => submitKillSwitch());

    $("manual-open-btn").addEventListener("click", () => {
      const id = $("manual-approval-id").value.trim();
      if (id) window.location.assign("/approve/" + encodeURIComponent(id));
    });

    applyTheme(currentTheme);
    applyLang(currentLang);
    registerServiceWorker();

    const approvalId = extractApprovalId();
    if (approvalId) {
      loadApproval(approvalId).catch((err) => {
        setBanner("danger", t("errorTitle"), err instanceof Error ? err.message : String(err));
      });
    } else {
      $("status-chip").textContent = t("statusIdle");
      $("status-chip").dataset.state = "ready";
      $("home-card").hidden = false;
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
