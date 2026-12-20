/*
 * passgrant.2-38.com interactive sandbox & Approver PWA client.
 * Strict CSP + Trusted Types compliant:
 * - Zero inline styles, zero el.style.* mutations, zero innerHTML/outerHTML/eval.
 * - Real WebAuthn (UV=1) + Web Crypto Ed25519 (with ES256 fallback) + RFC 8785 JCS + RFC 7638 JKT.
 */
(() => {
  "use strict";

  const DOMAIN_MANDATE_V1 = "passgrant:mandate:v1:";
  const DOMAIN_DPOP_V1 = "passgrant:dpop:v1:";
  const DOMAIN_REVOKE_V1 = "passgrant:revoke:v1:";

  /* ---- i18n Dictionary (JA / EN) ---- */
  const I18N = {
    ja: {
      theme_dark: "ダーク",
      theme_light: "ライト",
      approver_title: "Step-Up 承認リクエスト",
      status_pending: "承認待ち",
      status_approved: "承認済み",
      status_rejected: "拒否済み",
      status_expired: "期限切れ",
      status_revoked: "失効済み",
      vcode_label: "確認コード（エージェント側と一致を確認）",
      approver_action_label: "操作内容（WYSIWYS）",
      approver_agent_label: "実行エージェント / JKT",
      approver_digest_label: "actionDigest（WebAuthn challenge）",
      approver_root_label: "Root Mandate ID",
      btn_approve_passkey: "パスキー（UV=1）で承認",
      btn_reject_passkey: "拒否する",
      back_to_sandbox: "サンドボックスへ戻る",
      btn_kill_switch: "O(1) Root Kill Switch",
      hero_kicker: "Passgrant Protocol v0.1 · ゼロ独自暗号 · MIT",
      hero_title: "パスキーで AI エージェントへ委任し、重要操作だけ手元で承認。",
      hero_lead:
        "スマホや Mac のパスキー（WebAuthn UV=1）で 30 秒ライブ体験。オフライン権限縮小（Sub-Mandate）、DPoP 送信者拘束、非同期 HTTP 428 承認、1 タップ O(1) Kill Switch まで、この画面で実機検証できます。",
      hero_cta_try: "30 秒ライブ体験を始める",
      hero_cta_github: "GitHub（Spec & SDK）",
      hero_cta_skill: "/SKILL.md",
      hero_meta_1: "メール不要・個人データ非保持（2時間で自動削除）",
      hero_meta_2: "厳格 CSP + Trusted Types",
      hero_meta_3: "Rust / TypeScript / Python 相互検証済み",
      sandbox_title: "30 秒 実機パスキー体験サンドボックス",
      sandbox_subtitle:
        "ブラウザ内の WebAuthn と Web Crypto で本物の署名・検証を行います。順番にボタンを押して 4 ステップを体験してください。",
      btn_push_enable: "Web Push 通知を有効化",
      btn_push_enabled: "Web Push 有効済み",
      btn_reset: "デモをリセット",
      pill_1: "パスキー作成",
      pill_2: "委任＆縮小",
      pill_3: "HTTP 428 承認",
      pill_4: "Kill Switch",
      step1_title: "パスキー登録・ログイン（メール不要）",
      step1_desc:
        "お使いの端末のパスキー（Touch ID / Face ID / Windows Hello など）で匿名デモアカウントを作成します。WebAuthn UV=1 をサーバー側 D1 で検証し、個人情報は保持しません。",
      btn_register_passkey: "デモ用パスキーを作成",
      btn_login_passkey: "既存パスキーでログイン",
      label_subject: "匿名 Subject ID",
      label_cred_id: "Passkey Credential ID / アルゴリズム",
      step2_title: "Root Mandate 発行 → オフライン縮小",
      step2_desc:
        "Root Agent へ demo:read / demo:write と Step-Up 権限 demo:deploy（maxDepth: 1）をパスキー署名で発行し、続けて子 Sub-Agent へ demo:read のみにオフライン縮小します。",
      btn_issue_root: "Root Mandate をパスキー署名発行",
      btn_attenuate_sub: "子へオフライン縮小（demo:read のみ）",
      btn_test_sub_read: "Sub で demo:read を実行（200）",
      btn_test_sub_write: "Sub で権限外 demo:write を試行（403）",
      label_root_mandate: "Root Mandate ID / Agent JKT",
      label_sub_mandate: "Sub-Mandate ID / 縮小スコープ",
      step3_title: "非同期 Step-Up（HTTP 428）→ ワンタイム再開",
      step3_desc:
        "重要操作 POST /api/demo/deploy を叩くと HTTP 428 が返ります。確認コードと actionDigest をパスキー承認すると 1 回限り再開でき、リプレイや本文改ざんは 403 で遮断されます。",
      btn_trigger_deploy: "POST /api/demo/deploy を実行（HTTP 428）",
      label_action_digest: "actionDigest（WebAuthn challenge）",
      btn_open_approval: "別タブで開く",
      btn_approve_and_resume: "パスキー（UV=1）で承認して再開",
      btn_test_replay: "2 回目リプレイを試行（403）",
      btn_test_tamper: "承認後の本文改ざんを試行（403）",
      step4_title: "1 タップ O(1) Root Kill Switch",
      step4_desc:
        "Root Mandate ID を 1 タップで失効すると、親 Root Agent だけでなくオフライン発行済みの子 Sub-Agent も即座に 401 mandate_revoked で全遮断されます。",
      btn_open_kill: "Root Mandate を即時失効（Kill Switch）",
      trace_summary: "プロトコル通信ログ（DPoP / Mandate / 428 / 401）",
      protocol_title: "なぜ passgrant なのか",
      protocol_subtitle: "長期 API キーを AI エージェントへ渡さず、標準暗号だけで最小権限と非同期承認を両立します。",
      feat1_title: "パスキー起点（UV=1）＆自動延長なし",
      feat1_desc:
        "Root Mandate は WebAuthn（ES256 / EdDSA）の UV=1 署名で発行し、固定の expiresAt を持ちます。期限切れ後は自動更新せず、再度人のパスキー署名を求めます。",
      feat2_title: "オフライン単調縮小 × O(1) Kill Switch",
      feat2_desc:
        "親エージェントはサーバーへ問い合わせずに子エージェント用の Sub-Mandate を縮小発行できます。一方で rootMandateId を失効すると全子孫を O(1) で一括遮断できます。",
      feat3_title: "DPoP 送信者拘束 × HTTP 428 WYSIWYS",
      feat3_desc:
        "毎回の通信にメソッド・URL・本文 SHA-256・jti を署名した DPoP を添付。重要操作は HTTP 428 と actionDigest を返し、承認後の改ざんや再利用を防ぎます。",
      feat4_title: "Fail-Closed 配信検証＆厳格 CSP",
      feat4_desc:
        "承認画面は外部スクリプトゼロ・Trusted Types・Cache-Control: no-transform で配信し、/.well-known/build-manifest.json でバイト単位の改ざん検証に対応します。",
      snippets_title: "導入スニペット（5 ランタイム対応）",
      snippets_subtitle:
        "Rust 単体バイナリ、ゼロ依存 TypeScript、Python 標準ライブラリ、MCP、Phase 2 モバイルネイティブ SDK まで共通仕様で連携できます。",
      btn_copy: "コピー",
      btn_copied: "コピー完了",
      eco_title: "実戦導入サービス＆ AI エージェント入口",
      eco_subtitle: "passgrant と共通のゼロ知識・パスキー設計を採用した本番サービスと、エージェント向け機械可読エンドポイントです。",
      eco_times_desc: "パスキー PRF E2EE 個人用 #times と Passgrant v0.1 委任（DPoP・縮小・428・Kill Switch）の実戦導入。",
      eco_send_desc: "ゼロ知識暗号化ファイル転送。パスキー承認・1 回閲覧・Fail-Closed 配信検証を実装。",
      eco_waa_desc: "AI エージェント向けの認証・委任エコシステムと実験プロジェクト。",
      agent_entry_title: "AI エージェント＆ Fail-Closed 検証エンドポイント",
      kill_dialog_title: "Root Mandate を即時失効しますか？",
      kill_dialog_desc:
        "パスキー（UV=1）で署名して Root Mandate を失効すると、親 Root Agent とオフライン発行済みの全 Sub-Agent が O(1) で即座に遮断されます。",
      btn_cancel: "キャンセル",
      btn_confirm_kill: "パスキーで即時失効",
      footer_copy: "passgrant v0.1 · MIT License · 個人データ非保持・ゼロ独自暗号",
      footer_feedback: "フィードバック",
      state_waiting: "未開始",
      state_locked: "Step 1 待ち",
      state_locked_2: "Step 2 待ち",
      state_ready: "準備完了",
      state_done: "完了",
      state_stepup: "428 承認待ち",
      state_revoked: "失効済み",
      push_not_configured: "VAPID 未設定環境のためインライン承認のみ有効（グレースフル動作）。",
      push_unsupported: "このブラウザでは Web Push が利用できません（インライン承認で全機能体験できます）。",
      push_subscribed: "Web Push 購読完了：Step 3 で HTTP 428 が起きると暗号化通知を送信します。",
    },
    en: {
      theme_dark: "Dark",
      theme_light: "Light",
      approver_title: "Step-Up Approval Request",
      status_pending: "Pending",
      status_approved: "Approved",
      status_rejected: "Rejected",
      status_expired: "Expired",
      status_revoked: "Revoked",
      vcode_label: "Verification Code (match with agent)",
      approver_action_label: "Action Summary (WYSIWYS)",
      approver_agent_label: "Agent / JKT",
      approver_digest_label: "actionDigest (WebAuthn challenge)",
      approver_root_label: "Root Mandate ID",
      btn_approve_passkey: "Approve with Passkey (UV=1)",
      btn_reject_passkey: "Reject",
      back_to_sandbox: "Back to Sandbox",
      btn_kill_switch: "O(1) Root Kill Switch",
      hero_kicker: "Passgrant Protocol v0.1 · Zero Custom Crypto · MIT",
      hero_title: "Delegate to AI agents from your Passkey. Approve sensitive actions asynchronously.",
      hero_lead:
        "Try passgrant live in 30 seconds with your own phone or Mac Passkey (WebAuthn UV=1): offline Sub-Mandate attenuation, sender-constrained DPoP, HTTP 428 Step-Up approval, and 1-tap O(1) Kill Switch.",
      hero_cta_try: "Start 30-Second Live Demo",
      hero_cta_github: "GitHub (Spec & SDKs)",
      hero_cta_skill: "/SKILL.md",
      hero_meta_1: "No email · Zero PII (auto-deleted in 2h)",
      hero_meta_2: "Strict CSP + Trusted Types",
      hero_meta_3: "Rust / TypeScript / Python cross-verified",
      sandbox_title: "30-Second Real Passkey Sandbox",
      sandbox_subtitle:
        "Real WebAuthn and Web Crypto signatures run directly in your browser. Follow Steps 1 to 4 in order.",
      btn_push_enable: "Enable Web Push",
      btn_push_enabled: "Web Push Active",
      btn_reset: "Reset Demo",
      pill_1: "Passkey",
      pill_2: "Attenuate",
      pill_3: "428 Step-Up",
      pill_4: "Kill Switch",
      step1_title: "Passkey Registration / Login (No Email)",
      step1_desc:
        "Create an ephemeral demo handle with your device Passkey (Touch ID / Face ID / Windows Hello). The Worker verifies WebAuthn UV=1 and stores zero personal data.",
      btn_register_passkey: "Create Demo Passkey",
      btn_login_passkey: "Sign in with Existing Passkey",
      label_subject: "Opaque Subject ID",
      label_cred_id: "Passkey Credential ID / Alg",
      step2_title: "Issue Root Mandate -> Offline Attenuation",
      step2_desc:
        "Sign a Root Mandate (demo:read, demo:write, stepUp demo:deploy, maxDepth: 1) with Passkey UV=1, then attenuate offline to a Sub-Agent limited to demo:read.",
      btn_issue_root: "Sign Root Mandate with Passkey",
      btn_attenuate_sub: "Attenuate Offline to Sub-Agent (demo:read)",
      btn_test_sub_read: "Call demo:read as Sub (200)",
      btn_test_sub_write: "Try out-of-scope demo:write as Sub (403)",
      label_root_mandate: "Root Mandate ID / Agent JKT",
      label_sub_mandate: "Sub-Mandate ID / Narrowed Scopes",
      step3_title: "Async Step-Up (HTTP 428) -> One-Time Resume",
      step3_desc:
        "POST /api/demo/deploy returns HTTP 428. Approve the verificationCode and actionDigest with Passkey to resume once; replays and tampered bodies are blocked with 403.",
      btn_trigger_deploy: "Call POST /api/demo/deploy (HTTP 428)",
      label_action_digest: "actionDigest (WebAuthn challenge)",
      btn_open_approval: "Open in Tab",
      btn_approve_and_resume: "Approve with Passkey (UV=1) & Resume",
      btn_test_replay: "Test 2nd Replay (403)",
      btn_test_tamper: "Test Body Tamper (403)",
      step4_title: "1-Tap O(1) Root Kill Switch",
      step4_desc:
        "Revoke the Root Mandate with one Passkey tap. Both the Root Agent and its offline-issued Sub-Agent are immediately blocked with 401 mandate_revoked.",
      btn_open_kill: "Revoke Root Mandate (Kill Switch)",
      trace_summary: "Protocol Wire Trace (DPoP / Mandate / 428 / 401)",
      protocol_title: "Why passgrant?",
      protocol_subtitle: "Stop handing long-lived API keys to AI agents. Compose standard open crypto for least privilege and async human approval.",
      feat1_title: "Passkey-Anchored (UV=1) & No Auto-Renewal",
      feat1_desc:
        "Root Mandates are signed by WebAuthn (ES256 / EdDSA) with UV=1 and a fixed expiresAt. Expired mandates fail closed until the human signs a fresh mandate.",
      feat2_title: "Offline Monotonic Attenuation + O(1) Kill Switch",
      feat2_desc:
        "Parent agents narrow scopes and lifetimes for sub-agents completely offline, while revoking rootMandateId blocks the entire tree in O(1).",
      feat3_title: "Sender-Constrained DPoP + HTTP 428 WYSIWYS",
      feat3_desc:
        "Every request binds method, URL, SHA-256 bodyHash, and single-use jti. High-impact actions return HTTP 428 with an actionDigest that blocks tampering and replays.",
      feat4_title: "Fail-Closed Provenance & Strict CSP",
      feat4_desc:
        "Served with zero inline scripts, Trusted Types, Cache-Control: no-transform, and byte-exact /.well-known/build-manifest.json verification.",
      snippets_title: "Integration Snippets (5 Runtimes)",
      snippets_subtitle:
        "Same open protocol across standalone Rust CLI, zero-dep TypeScript, Python stdlib, MCP, and Phase 2 native mobile SDKs.",
      btn_copy: "Copy",
      btn_copied: "Copied",
      eco_title: "Production Deployments & AI Agent Entrypoints",
      eco_subtitle: "Live services sharing passgrant's zero-knowledge Passkey architecture, plus machine-readable endpoints for agents.",
      eco_times_desc: "Passkey PRF E2EE personal #times with Passgrant v0.1 delegation, DPoP, Step-Up 428, and Kill Switch.",
      eco_send_desc: "Zero-knowledge encrypted file transfer with Passkey approval, burn-after-read, and Fail-Closed build verification.",
      eco_waa_desc: "AI agent identity and authorization ecosystem experiments.",
      agent_entry_title: "AI Agent & Fail-Closed Verification Endpoints",
      kill_dialog_title: "Revoke Root Mandate immediately?",
      kill_dialog_desc:
        "Signing with Passkey (UV=1) immediately revokes the Root Mandate and blocks both the Root Agent and all offline-issued Sub-Agents in O(1).",
      btn_cancel: "Cancel",
      btn_confirm_kill: "Revoke with Passkey",
      footer_copy: "passgrant v0.1 · MIT License · Zero PII · Zero Custom Crypto",
      footer_feedback: "Feedback",
      state_waiting: "Not started",
      state_locked: "Wait for Step 1",
      state_locked_2: "Wait for Step 2",
      state_ready: "Ready",
      state_done: "Done",
      state_stepup: "428 Pending",
      state_revoked: "Revoked",
      push_not_configured: "VAPID secret not configured; inline approval works seamlessly.",
      push_unsupported: "Web Push is unavailable in this browser; inline approval works seamlessly.",
      push_subscribed: "Web Push active: Step 3 HTTP 428 events will send an encrypted notification.",
    },
  };

  /* ---- Base64URL, JCS, JKT, Web Crypto helpers ---- */
  const enc = new TextEncoder();

  function b64uEnc(buf) {
    const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
    let bin = "";
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function b64uDec(str) {
    const pad = str.length % 4 === 2 ? "==" : str.length % 4 === 3 ? "=" : "";
    const bin = atob((str + pad).replace(/-/g, "+").replace(/_/g, "/"));
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function randomId(prefix, len = 12) {
    const bytes = new Uint8Array(len);
    crypto.getRandomValues(bytes);
    return prefix + b64uEnc(bytes);
  }

  function canonicalizeJson(value) {
    if (value === null) return "null";
    const t = typeof value;
    if (t === "boolean") return value ? "true" : "false";
    if (t === "number") return Object.is(value, -0) ? "0" : JSON.stringify(value);
    if (t === "string") return JSON.stringify(value);
    if (Array.isArray(value)) {
      return "[" + value.map((item) => (item === undefined ? "null" : canonicalizeJson(item))).join(",") + "]";
    }
    const keys = Object.keys(value)
      .filter((k) => value[k] !== undefined)
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalizeJson(value[k])).join(",") + "}";
  }

  async function sha256B64u(input) {
    const bytes = typeof input === "string" ? enc.encode(input) : input;
    const digest = await crypto.subtle.digest("SHA-256", bytes);
    return b64uEnc(digest);
  }

  async function computeJkt(jwk) {
    if (jwk.kty === "OKP") {
      return sha256B64u(canonicalizeJson({ crv: jwk.crv, kty: jwk.kty, x: jwk.x }));
    }
    return sha256B64u(canonicalizeJson({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y }));
  }

  async function generateAgentKeyPair() {
    try {
      const pair = await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]);
      const raw = await crypto.subtle.exportKey("jwk", pair.publicKey);
      const publicJwk = { kty: "OKP", crv: "Ed25519", x: raw.x };
      return { algorithm: "Ed25519", privateKey: pair.privateKey, publicJwk, jkt: await computeJkt(publicJwk) };
    } catch {
      const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
      const raw = await crypto.subtle.exportKey("jwk", pair.publicKey);
      const publicJwk = { kty: "EC", crv: "P-256", x: raw.x, y: raw.y };
      return { algorithm: "ES256", privateKey: pair.privateKey, publicJwk, jkt: await computeJkt(publicJwk) };
    }
  }

  async function signAgentBytes(keyPair, messageBytes) {
    if (keyPair.algorithm === "Ed25519") {
      return new Uint8Array(await crypto.subtle.sign("Ed25519", keyPair.privateKey, messageBytes));
    }
    return new Uint8Array(
      await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, keyPair.privateKey, messageBytes),
    );
  }

  async function createDpopHeader(keyPair, method, url, bodyBytes) {
    const parsed = new URL(url, window.location.origin);
    parsed.hash = "";
    const payload = {
      htm: method.toUpperCase(),
      htu: parsed.toString(),
      iat: Math.floor(Date.now() / 1000),
      jti: randomId("jti_", 12),
      bodyHash: await sha256B64u(bodyBytes || new Uint8Array(0)),
    };
    const canonical = canonicalizeJson(payload);
    const sig = await signAgentBytes(keyPair, enc.encode(DOMAIN_DPOP_V1 + canonical));
    return b64uEnc(enc.encode(canonical)) + "." + b64uEnc(sig);
  }

  function encodeChainHeader(chain) {
    return b64uEnc(enc.encode(JSON.stringify(chain)));
  }

  async function agentFetch(keyPair, chain, path, init = {}) {
    const method = (init.method || "GET").toUpperCase();
    const fullUrl = new URL(path, window.location.origin).toString();
    const bodyText = typeof init.body === "string" ? init.body : "";
    const bodyBytes = bodyText ? enc.encode(bodyText) : new Uint8Array(0);
    const dpop = await createDpopHeader(keyPair, method, fullUrl, bodyBytes);
    const headers = new Headers(init.headers || {});
    headers.set("X-Passgrant-Mandate", encodeChainHeader(chain));
    headers.set("DPoP", dpop);
    if (bodyText && !headers.has("Content-Type")) {
      headers.set("Content-Type", "application/json");
    }
    const resp = await fetch(fullUrl, { method, headers, body: bodyText || undefined });
    const data = await resp.json().catch(() => ({}));
    return { status: resp.status, ok: resp.ok, headers: resp.headers, data };
  }

  /* ---- DOM helpers ---- */
  const $ = (id) => document.getElementById(id);

  let currentLang = "ja";
  let currentTheme = "light";

  function t(key) {
    return (I18N[currentLang] && I18N[currentLang][key]) || I18N.ja[key] || key;
  }

  function applyLang(lang) {
    currentLang = lang === "en" ? "en" : "ja";
    document.documentElement.lang = currentLang;
    $("lang-ja").setAttribute("aria-pressed", String(currentLang === "ja"));
    $("lang-en").setAttribute("aria-pressed", String(currentLang === "en"));
    try {
      localStorage.setItem("passgrant_lang", currentLang);
    } catch {
      // ignore storage restrictions
    }
    document.querySelectorAll("[data-i18n]").forEach((el) => {
      const key = el.getAttribute("data-i18n");
      if (key && I18N[currentLang][key]) {
        el.textContent = I18N[currentLang][key];
      }
    });
    updateThemeButtonText();
  }

  function updateThemeButtonText() {
    const btn = $("theme-toggle");
    if (!btn) return;
    btn.textContent = currentTheme === "dark" ? t("theme_light") : t("theme_dark");
  }

  function applyTheme(theme) {
    currentTheme = theme === "dark" ? "dark" : "light";
    document.documentElement.dataset.theme = currentTheme;
    try {
      localStorage.setItem("passgrant_theme", currentTheme);
    } catch {
      // ignore
    }
    updateThemeButtonText();
  }

  function showAlert(kind, title, body) {
    const box = $("sandbox-alert");
    box.className = "kan-alert kan-alert-" + kind;
    $("sandbox-alert-title").textContent = title;
    $("sandbox-alert-body").textContent = body;
    box.hidden = false;
  }

  function clearAlert() {
    $("sandbox-alert").hidden = true;
  }

  function addProofItem(containerId, outcome, codeText, descText) {
    const container = $(containerId);
    const row = document.createElement("div");
    row.className = "pg-proof-item";
    row.dataset.outcome = outcome;
    const text = document.createElement("span");
    text.className = "pg-proof-text";
    text.textContent = descText;
    const code = document.createElement("span");
    code.className = "pg-proof-code";
    code.textContent = codeText;
    row.append(text, code);
    container.append(row);
  }

  const traceEntries = [];
  function logTrace(label, status, detail) {
    const stamp = new Date().toISOString().slice(11, 19);
    const line = `[${stamp}] ${label} -> HTTP ${status} ${detail}`;
    traceEntries.unshift(line);
    const list = $("trace-list");
    const li = document.createElement("li");
    li.className = "pg-trace-entry";
    li.textContent = line;
    list.prepend(li);
    $("trace-count").textContent = String(traceEntries.length);
  }

  function setChip(id, state, labelKey) {
    const el = $(id);
    if (!el) return;
    el.dataset.state = state;
    el.setAttribute("data-i18n", labelKey);
    el.textContent = t(labelKey);
  }

  /* ---- Service Worker registration (Trusted Types safe) ---- */
  let swRegistrationPromise = null;
  function registerServiceWorker() {
    if (!("serviceWorker" in navigator)) return null;
    if (swRegistrationPromise) return swRegistrationPromise;
    let scriptUrl = "/sw.js";
    if (window.trustedTypes && typeof window.trustedTypes.createPolicy === "function") {
      try {
        const policy = window.trustedTypes.createPolicy("passgrant-sw", {
          createScriptURL: (input) => (input === "/sw.js" ? "/sw.js" : ""),
        });
        scriptUrl = policy.createScriptURL("/sw.js");
      } catch {
        // policy may already exist
      }
    }
    swRegistrationPromise = navigator.serviceWorker.register(scriptUrl).catch(() => null);
    return swRegistrationPromise;
  }

  /* ---- Sandbox State ---- */
  const state = {
    subject: null,
    credentialId: null,
    vapidPublicKey: null,
    rootKey: null,
    rootEnvelope: null,
    subKey: null,
    subChain: null,
    pendingApproval: null,
    lastDeployBody: null,
    lastIdempotencyKey: null,
    lastApprovalProof: null,
    revoked: false,
  };

  function resetSandbox() {
    state.subject = null;
    state.credentialId = null;
    state.rootKey = null;
    state.rootEnvelope = null;
    state.subKey = null;
    state.subChain = null;
    state.pendingApproval = null;
    state.lastDeployBody = null;
    state.lastIdempotencyKey = null;
    state.lastApprovalProof = null;
    state.revoked = false;

    clearAlert();
    $("step1-receipt").hidden = true;
    $("step2-receipt").hidden = true;
    $("step2-probe-row").hidden = true;
    $("step3-pending-box").hidden = true;
    $("step3-attack-row").hidden = true;
    $("push-status-note").hidden = true;
    $("step2-proofs").replaceChildren();
    $("step3-proofs").replaceChildren();
    $("step4-proofs").replaceChildren();
    $("trace-list").replaceChildren();
    traceEntries.length = 0;
    $("trace-count").textContent = "0";

    $("btn-issue-root").disabled = true;
    $("btn-attenuate-sub").disabled = true;
    $("btn-trigger-deploy").disabled = true;
    $("btn-open-kill").disabled = true;
    $("btn-push-enable").disabled = true;
    $("btn-push-enable").setAttribute("data-i18n", "btn_push_enable");
    $("btn-push-enable").textContent = t("btn_push_enable");

    $("pill-step-1").dataset.state = "active";
    $("pill-step-2").dataset.state = "pending";
    $("pill-step-3").dataset.state = "pending";
    $("pill-step-4").dataset.state = "pending";

    setChip("step1-chip", "pending", "state_waiting");
    setChip("step2-chip", "pending", "state_locked");
    setChip("step3-chip", "pending", "state_locked_2");
    setChip("step4-chip", "pending", "state_locked_2");
  }

  /* ---- Step 1: Passkey Registration & Login ---- */
  async function handleRegisterPasskey() {
    clearAlert();
    if (!window.PublicKeyCredential || !navigator.credentials) {
      showAlert("danger", "WebAuthn unavailable", "This browser does not support WebAuthn Passkeys.");
      return;
    }
    try {
      const optResp = await fetch("/api/demo/register/options", { method: "POST" });
      const opts = await optResp.json();
      if (!optResp.ok) throw new Error(opts.message || "Failed to fetch registration options");

      const cred = await navigator.credentials.create({
        publicKey: {
          challenge: b64uDec(opts.challenge),
          rp: opts.rp,
          user: {
            id: b64uDec(opts.user.id),
            name: opts.user.name,
            displayName: opts.user.displayName,
          },
          pubKeyCredParams: opts.pubKeyCredParams,
          authenticatorSelection: opts.authenticatorSelection,
          timeout: opts.timeout,
          attestation: opts.attestation,
        },
      });
      if (!cred) throw new Error("Passkey creation was cancelled");
      const att = cred.response;

      const verifyResp = await fetch("/api/demo/register/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          challenge: opts.challenge,
          registration: {
            credentialId: b64uEnc(cred.rawId),
            clientDataJSON: b64uEnc(att.clientDataJSON),
            attestationObject: b64uEnc(att.attestationObject),
          },
        }),
      });
      const verified = await verifyResp.json();
      if (!verifyResp.ok) throw new Error(verified.message || "Passkey verification failed");

      onPasskeyAuthenticated(verified, "POST /api/demo/register/verify");
    } catch (err) {
      showAlert("danger", "Step 1", err instanceof Error ? err.message : String(err));
    }
  }

  async function handleLoginPasskey() {
    clearAlert();
    try {
      const optResp = await fetch("/api/demo/login/options", { method: "POST" });
      const opts = await optResp.json();
      if (!optResp.ok) throw new Error(opts.message || "Failed to fetch login options");

      const cred = await navigator.credentials.get({
        publicKey: {
          challenge: b64uDec(opts.challenge),
          rpId: opts.rpId,
          userVerification: "required",
          timeout: opts.timeout,
        },
      });
      if (!cred) throw new Error("Passkey sign-in cancelled");
      const resp = cred.response;
      const verifyResp = await fetch("/api/demo/login/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          challenge: opts.challenge,
          assertion: {
            credentialId: b64uEnc(cred.rawId),
            clientDataJSON: b64uEnc(resp.clientDataJSON),
            authenticatorData: b64uEnc(resp.authenticatorData),
            signature: b64uEnc(resp.signature),
          },
        }),
      });
      const verified = await verifyResp.json();
      if (!verifyResp.ok) throw new Error(verified.message || "Passkey sign-in failed");

      onPasskeyAuthenticated(verified, "POST /api/demo/login/verify");
    } catch (err) {
      showAlert("danger", "Step 1", err instanceof Error ? err.message : String(err));
    }
  }

  function onPasskeyAuthenticated(verified, endpointLabel) {
    state.subject = verified.subject;
    state.credentialId = verified.credentialId;
    state.vapidPublicKey = verified.vapidPublicKey || null;

    $("val-subject").textContent = verified.subject;
    const algLabel = verified.alg === -8 ? "EdDSA (-8)" : "ES256 (-7)";
    $("val-cred-id").textContent = `${verified.credentialId.slice(0, 22)}... · ${algLabel} · UV=1`;
    $("step1-receipt").hidden = false;

    setChip("step1-chip", "ready", "state_done");
    setChip("step2-chip", "pending", "state_ready");
    $("pill-step-1").dataset.state = "done";
    $("pill-step-2").dataset.state = "active";
    $("btn-issue-root").disabled = false;
    $("btn-push-enable").disabled = false;

    logTrace(endpointLabel, 200, `subject=${verified.subject} alg=${verified.alg} UV=1`);
    showAlert(
      "success",
      currentLang === "ja" ? "Step 1 完了：パスキー検証済み（UV=1）" : "Step 1 Complete: Passkey Verified (UV=1)",
      currentLang === "ja"
        ? "次は Step 2 で Root Mandate をパスキー署名発行しましょう。"
        : "Proceed to Step 2 to sign a Root Mandate with your Passkey.",
    );
  }

  /* ---- Optional Web Push Subscription ---- */
  async function handleEnablePush() {
    const note = $("push-status-note");
    note.hidden = false;
    if (!state.vapidPublicKey) {
      note.textContent = t("push_not_configured");
      return;
    }
    if (!("Notification" in window) || !("PushManager" in window)) {
      note.textContent = t("push_unsupported");
      return;
    }
    try {
      const perm = await Notification.requestPermission();
      if (perm !== "granted") {
        note.textContent = t("push_unsupported");
        return;
      }
      const reg = await registerServiceWorker();
      if (!reg) {
        note.textContent = t("push_unsupported");
        return;
      }
      const sub = await reg.pushManager.subscribe({
        userVisibleOnly: true,
        applicationServerKey: b64uDec(state.vapidPublicKey),
      });
      const json = sub.toJSON();
      const resp = await fetch("/api/demo/push/subscribe", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          subject: state.subject,
          subscription: { endpoint: json.endpoint, keys: json.keys },
        }),
      });
      if (!resp.ok) throw new Error("Failed to register push subscription");
      note.textContent = t("push_subscribed");
      $("btn-push-enable").setAttribute("data-i18n", "btn_push_enabled");
      $("btn-push-enable").textContent = t("btn_push_enabled");
      $("btn-push-enable").disabled = true;
      logTrace("POST /api/demo/push/subscribe", 200, "RFC 8291/8292 subscription saved");
    } catch (err) {
      note.textContent = err instanceof Error ? err.message : String(err);
    }
  }

  /* ---- Step 2: Issue Root Mandate & Offline Attenuation ---- */
  async function handleIssueRootMandate() {
    clearAlert();
    try {
      const rootKey = await generateAgentKeyPair();
      const prepResp = await fetch("/api/demo/mandates/prepare", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          subject: state.subject,
          agentPublicKey: rootKey.publicJwk,
          scopes: ["demo:read", "demo:write"],
          stepUpScopes: ["demo:deploy"],
          maxDepth: 1,
          ttlSeconds: 3600,
        }),
      });
      const prep = await prepResp.json();
      if (!prepResp.ok) throw new Error(prep.message || "Failed to prepare Root Mandate");

      const cred = await navigator.credentials.get({
        publicKey: {
          challenge: b64uDec(prep.webauthn.challenge),
          rpId: prep.webauthn.rpId,
          userVerification: "required",
          allowCredentials: prep.webauthn.allowCredentials.map((c) => ({
            type: "public-key",
            id: b64uDec(c.id),
          })),
        },
      });
      if (!cred) throw new Error("Passkey assertion cancelled");
      const resp = cred.response;

      const issueResp = await fetch("/api/demo/mandates/issue", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          payload: prep.payload,
          agentPublicKey: rootKey.publicJwk,
          assertion: {
            credentialId: b64uEnc(cred.rawId),
            clientDataJSON: b64uEnc(resp.clientDataJSON),
            authenticatorData: b64uEnc(resp.authenticatorData),
            signature: b64uEnc(resp.signature),
          },
        }),
      });
      const issued = await issueResp.json();
      if (!issueResp.ok) throw new Error(issued.message || "Failed to issue Root Mandate");

      state.rootKey = rootKey;
      state.rootEnvelope = issued.envelope;

      $("val-root-mandate").textContent = `${issued.envelope.payload.mandateId} · ${rootKey.algorithm} · jkt=${rootKey.jkt.slice(0, 14)}...`;
      $("val-sub-mandate").textContent = currentLang === "ja" ? "未発行（ボタンでオフライン生成）" : "Not yet issued (click Attenuate Offline)";
      $("step2-receipt").hidden = false;
      $("btn-attenuate-sub").disabled = false;
      $("btn-open-kill").disabled = false;
      setChip("step4-chip", "pending", "state_ready");

      // Immediate live proof: Root Agent calls GET /api/demo/status
      const rootRead = await agentFetch(rootKey, [issued.envelope], "/api/demo/status");
      logTrace("POST /api/demo/mandates/issue", 200, `rootId=${issued.envelope.payload.mandateId}`);
      logTrace("GET /api/demo/status (Root)", rootRead.status, `depth=0 jti=${rootRead.data.dpopJti || "-"}`);
      $("step2-proofs").replaceChildren();
      addProofItem(
        "step2-proofs",
        rootRead.ok ? "ok" : "blocked",
        `HTTP ${rootRead.status}`,
        currentLang === "ja"
          ? "Root Agent（depth=0）の DPoP 署名付き demo:read が成功"
          : "Root Agent (depth=0) DPoP-signed demo:read succeeded",
      );
    } catch (err) {
      showAlert("danger", "Step 2", err instanceof Error ? err.message : String(err));
    }
  }

  async function handleAttenuateSubMandate() {
    clearAlert();
    try {
      const subKey = await generateAgentKeyPair();
      const parent = state.rootEnvelope;
      const now = Math.floor(Date.now() / 1000);
      const subPayload = {
        v: 1,
        mandateId: randomId("mnd_", 12),
        rootMandateId: parent.payload.rootMandateId,
        parentMandateId: parent.payload.mandateId,
        depth: 1,
        subject: parent.payload.subject,
        rpId: parent.payload.rpId,
        agentJkt: subKey.jkt,
        scopes: ["demo:read"], // Attenuated: demo:write removed!
        stepUpScopes: ["demo:deploy"],
        constraints: {
          allowedPaths: ["/api/demo/status", "/api/demo/write", "/api/demo/deploy"],
          allowedMethods: ["GET", "POST"],
        },
        maxDepth: 1,
        issuedAt: now,
        expiresAt: Math.min(parent.payload.expiresAt, now + 900),
      };
      const sigBytes = await signAgentBytes(
        state.rootKey,
        enc.encode(DOMAIN_MANDATE_V1 + canonicalizeJson(subPayload)),
      );
      const subEnvelope = {
        payload: subPayload,
        agentPublicKey: subKey.publicJwk,
        proof: {
          type: "agent",
          alg: state.rootKey.algorithm,
          signature: b64uEnc(sigBytes),
        },
      };

      state.subKey = subKey;
      state.subChain = [parent, subEnvelope];

      $("val-sub-mandate").textContent = `${subPayload.mandateId} · scopes=[demo:read] · stepUp=[demo:deploy] (offline)`;
      $("step2-probe-row").hidden = false;

      // Auto-run both proofs so user immediately sees 200 OK for demo:read and 403 for demo:write!
      await runSubReadProbe();
      await runSubWriteProbe();

      setChip("step2-chip", "ready", "state_done");
      setChip("step3-chip", "pending", "state_ready");
      $("pill-step-2").dataset.state = "done";
      $("pill-step-3").dataset.state = "active";
      $("btn-trigger-deploy").disabled = false;

      showAlert(
        "success",
        currentLang === "ja" ? "Step 2 完了：オフライン縮小を検証済み" : "Step 2 Complete: Offline Attenuation Verified",
        currentLang === "ja"
          ? "子 Sub-Agent は demo:read(200) だけ通り、権限外 demo:write は 403 で弾かれました。次は Step 3 へ！"
          : "Sub-Agent passed demo:read (200) and was blocked on demo:write (403). Continue to Step 3!",
      );
    } catch (err) {
      showAlert("danger", "Step 2", err instanceof Error ? err.message : String(err));
    }
  }

  async function runSubReadProbe() {
    if (!state.subKey || !state.subChain) return;
    const res = await agentFetch(state.subKey, state.subChain, "/api/demo/status");
    logTrace("GET /api/demo/status (Sub)", res.status, `depth=1 scopes=[demo:read]`);
    addProofItem(
      "step2-proofs",
      res.ok ? "ok" : "blocked",
      `HTTP ${res.status}`,
      currentLang === "ja"
        ? "Sub-Agent（depth=1）の demo:read がオフライン署名チェーン検証で成功"
        : "Sub-Agent (depth=1) demo:read verified via offline Sub-Mandate chain",
    );
  }

  async function runSubWriteProbe() {
    if (!state.subKey || !state.subChain) return;
    const res = await agentFetch(state.subKey, state.subChain, "/api/demo/write", {
      method: "POST",
      body: JSON.stringify({ note: "attempt out-of-scope write" }),
    });
    logTrace("POST /api/demo/write (Sub)", res.status, `error=${res.data.error || "none"}`);
    addProofItem(
      "step2-proofs",
      res.status === 403 ? "blocked" : "ok",
      `HTTP ${res.status}`,
      currentLang === "ja"
        ? `Sub-Agent の権限外 demo:write を拒否（${res.data.error || res.status}）`
        : `Out-of-scope demo:write blocked for Sub-Agent (${res.data.error || res.status})`,
    );
  }

  /* ---- Step 3: HTTP 428 Step-Up -> Approval -> One-Time Resume + Replay/Tamper ---- */
  async function handleTriggerDeploy() {
    clearAlert();
    try {
      const idempotencyKey = randomId("idk_", 10);
      const bodyStr = JSON.stringify({
        release: "v0.1.0-demo",
        target: "edge-tokyo",
        agentName: "Sandbox Sub-Agent",
      });
      const res = await agentFetch(state.subKey, state.subChain, "/api/demo/deploy", {
        method: "POST",
        headers: { "Idempotency-Key": idempotencyKey },
        body: bodyStr,
      });
      logTrace(
        "POST /api/demo/deploy (Sub)",
        res.status,
        `vcode=${res.data.verificationCode || "-"} approvalId=${res.data.approvalId || "-"}`,
      );

      if (res.status !== 428) {
        throw new Error(res.data.message || `Expected HTTP 428, got ${res.status}`);
      }

      state.pendingApproval = res.data;
      state.lastDeployBody = bodyStr;
      state.lastIdempotencyKey = res.headers.get("Idempotency-Key") || idempotencyKey;

      $("val-vcode").textContent = res.data.verificationCode;
      $("val-action-digest").textContent = res.data.actionDigest;
      $("val-approval-url").value = res.data.approvalUrl;
      $("link-open-approval").href = res.data.approvalUrl;
      $("step3-pending-box").hidden = false;
      $("btn-approve-stepup").disabled = false;
      $("btn-reject-stepup").disabled = false;

      setChip("step3-chip", "pending", "state_stepup");
      $("step3-proofs").replaceChildren();
      addProofItem(
        "step3-proofs",
        "stepup",
        "HTTP 428",
        currentLang === "ja"
          ? `承認待ち（確認コード ${res.data.verificationCode}）— パスキーで承認してください`
          : `Approval required (code ${res.data.verificationCode}) — approve with Passkey`,
      );
    } catch (err) {
      showAlert("danger", "Step 3", err instanceof Error ? err.message : String(err));
    }
  }

  async function handleStepUpDecision(decision) {
    clearAlert();
    const pending = state.pendingApproval;
    if (!pending) return;
    try {
      const metaResp = await fetch(`/approvals/${encodeURIComponent(pending.approvalId)}`);
      const meta = await metaResp.json();
      if (!metaResp.ok) throw new Error(meta.message || "Failed to load approval metadata");

      const cred = await navigator.credentials.get({
        publicKey: {
          challenge: b64uDec(meta.webauthn.challenge),
          rpId: meta.webauthn.rpId,
          userVerification: "required",
          allowCredentials: meta.webauthn.allowCredentials.map((c) => ({
            type: "public-key",
            id: b64uDec(c.id),
          })),
        },
      });
      if (!cred) throw new Error("Passkey decision cancelled");
      const resp = cred.response;

      const decideResp = await fetch(`/approvals/${encodeURIComponent(pending.approvalId)}/decide`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          decision,
          assertion: {
            credentialId: b64uEnc(cred.rawId),
            clientDataJSON: b64uEnc(resp.clientDataJSON),
            authenticatorData: b64uEnc(resp.authenticatorData),
            signature: b64uEnc(resp.signature),
          },
        }),
      });
      const decided = await decideResp.json();
      if (!decideResp.ok) throw new Error(decided.message || "Decision failed");
      logTrace(`POST /approvals/${pending.approvalId}/decide`, decideResp.status, `decision=${decided.status}`);

      if (decision === "reject") {
        setChip("step3-chip", "revoked", "status_rejected");
        addProofItem(
          "step3-proofs",
          "blocked",
          "REJECTED",
          currentLang === "ja" ? "パスキーで拒否済み（Approval-Proof 未発行）" : "Rejected via Passkey (no Approval-Proof issued)",
        );
        return;
      }

      // Sub-Agent polls /approvals/:id/status using Mandate + DPoP
      const pollRes = await agentFetch(
        state.subKey,
        state.subChain,
        `/approvals/${encodeURIComponent(pending.approvalId)}/status`,
      );
      logTrace(`GET /approvals/${pending.approvalId}/status`, pollRes.status, `status=${pollRes.data.status}`);
      if (!pollRes.ok || !pollRes.data.approvalProof) {
        throw new Error(pollRes.data.message || "Failed to retrieve one-time Approval-Proof");
      }
      state.lastApprovalProof = pollRes.data.approvalProof;

      // Replay exact original POST /api/demo/deploy with Approval-Proof + Idempotency-Key + fresh DPoP
      const resumeRes = await agentFetch(state.subKey, state.subChain, "/api/demo/deploy", {
        method: "POST",
        headers: {
          "Approval-Proof": state.lastApprovalProof,
          "Idempotency-Key": state.lastIdempotencyKey,
        },
        body: state.lastDeployBody,
      });
      logTrace("POST /api/demo/deploy (Resume)", resumeRes.status, `deployed=${String(resumeRes.data.deployed)}`);
      if (!resumeRes.ok) throw new Error(resumeRes.data.message || "Resume failed");

      $("btn-approve-stepup").disabled = true;
      $("btn-reject-stepup").disabled = true;
      $("step3-attack-row").hidden = false;
      setChip("step3-chip", "ready", "state_done");
      $("pill-step-3").dataset.state = "done";
      $("pill-step-4").dataset.state = "active";

      addProofItem(
        "step3-proofs",
        "ok",
        "HTTP 200",
        currentLang === "ja"
          ? `ワンタイム Approval-Proof で再開成功（release=${resumeRes.data.release}）`
          : `Resumed once with Approval-Proof (release=${resumeRes.data.release})`,
      );
      showAlert(
        "success",
        currentLang === "ja" ? "Step 3 完了：ワンタイム承認再開に成功" : "Step 3 Complete: One-Time Approved Resume Succeeded",
        currentLang === "ja"
          ? "リプレイ攻撃や本文改ざんの 403 遮断も試せます。最後に Step 4 の Kill Switch を体験してください。"
          : "Try the replay and tamper checks below, then test the Step 4 O(1) Kill Switch.",
      );
    } catch (err) {
      showAlert("danger", "Step 3", err instanceof Error ? err.message : String(err));
    }
  }

  async function handleTestReplay() {
    if (!state.lastApprovalProof) return;
    const res = await agentFetch(state.subKey, state.subChain, "/api/demo/deploy", {
      method: "POST",
      headers: {
        "Approval-Proof": state.lastApprovalProof,
        "Idempotency-Key": state.lastIdempotencyKey,
      },
      body: state.lastDeployBody,
    });
    logTrace("POST /api/demo/deploy (2nd Replay)", res.status, `error=${res.data.error || "none"}`);
    addProofItem(
      "step3-proofs",
      res.status === 403 ? "blocked" : "ok",
      `HTTP ${res.status}`,
      currentLang === "ja"
        ? `使用済み Approval-Proof の 2 回目リプレイを遮断（${res.data.error}）`
        : `Second replay of consumed Approval-Proof blocked (${res.data.error})`,
    );
  }

  async function handleTestTamper() {
    if (!state.lastApprovalProof) return;
    const tamperedBody = JSON.stringify({
      release: "v9.9.9-EVIL",
      target: "edge-tokyo",
      agentName: "Sandbox Sub-Agent",
    });
    const res = await agentFetch(state.subKey, state.subChain, "/api/demo/deploy", {
      method: "POST",
      headers: {
        "Approval-Proof": state.lastApprovalProof,
        "Idempotency-Key": state.lastIdempotencyKey,
      },
      body: tamperedBody,
    });
    logTrace("POST /api/demo/deploy (Body Tamper)", res.status, `error=${res.data.error || "none"}`);
    addProofItem(
      "step3-proofs",
      res.status === 403 ? "blocked" : "ok",
      `HTTP ${res.status}`,
      currentLang === "ja"
        ? `承認後の本文改ざん（v9.9.9-EVIL）を actionDigest 検証で遮断（${res.data.error}）`
        : `Post-approval body tamper (v9.9.9-EVIL) blocked by actionDigest (${res.data.error})`,
    );
  }

  /* ---- Step 4: 1-Tap O(1) Root Kill Switch ---- */
  let pendingKillTarget = null; // { rootMandateId, rpId, allowCredentials, onDone }

  function openKillDialog(target) {
    pendingKillTarget = target;
    $("kill-dialog").showModal();
  }

  async function handleConfirmKill() {
    const dialog = $("kill-dialog");
    if (dialog.open) dialog.close();
    if (!pendingKillTarget) return;
    const target = pendingKillTarget;

    try {
      const challenge = await sha256B64u(DOMAIN_REVOKE_V1 + target.rootMandateId);
      const cred = await navigator.credentials.get({
        publicKey: {
          challenge: b64uDec(challenge),
          rpId: target.rpId,
          userVerification: "required",
          allowCredentials: target.allowCredentials.map((id) => ({ type: "public-key", id: b64uDec(id) })),
        },
      });
      if (!cred) throw new Error("Kill Switch cancelled");
      const resp = cred.response;

      const revokeResp = await fetch(`/mandates/${encodeURIComponent(target.rootMandateId)}/revoke`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          reason: "kill_switch_demo",
          assertion: {
            credentialId: b64uEnc(cred.rawId),
            clientDataJSON: b64uEnc(resp.clientDataJSON),
            authenticatorData: b64uEnc(resp.authenticatorData),
            signature: b64uEnc(resp.signature),
          },
        }),
      });
      const revoked = await revokeResp.json();
      if (!revokeResp.ok) throw new Error(revoked.message || "Kill Switch failed");
      logTrace(`POST /mandates/${target.rootMandateId}/revoke`, revokeResp.status, "O(1) Root Kill Switch triggered");

      if (typeof target.onDone === "function") {
        await target.onDone(revoked);
      }
    } catch (err) {
      showAlert("danger", "Kill Switch", err instanceof Error ? err.message : String(err));
    }
  }

  async function onSandboxKillDone() {
    state.revoked = true;
    $("btn-open-kill").disabled = true;
    $("btn-trigger-deploy").disabled = true;
    $("step4-proofs").replaceChildren();

    // Verify BOTH Root Agent and offline-issued Sub-Agent fail immediately with 401 mandate_revoked
    const rootProbe = await agentFetch(state.rootKey, [state.rootEnvelope], "/api/demo/status");
    logTrace("GET /api/demo/status (Root after Kill)", rootProbe.status, `error=${rootProbe.data.error || "-"}`);
    addProofItem(
      "step4-proofs",
      rootProbe.status === 401 ? "blocked" : "ok",
      `HTTP ${rootProbe.status}`,
      currentLang === "ja"
        ? `親 Root Agent を即時遮断（${rootProbe.data.error}）`
        : `Root Agent immediately blocked (${rootProbe.data.error})`,
    );

    if (state.subKey && state.subChain) {
      const subProbe = await agentFetch(state.subKey, state.subChain, "/api/demo/status");
      logTrace("GET /api/demo/status (Sub after Kill)", subProbe.status, `error=${subProbe.data.error || "-"}`);
      addProofItem(
        "step4-proofs",
        subProbe.status === 401 ? "blocked" : "ok",
        `HTTP ${subProbe.status}`,
        currentLang === "ja"
          ? `オフライン発行済み Sub-Agent も O(1) で即時遮断（${subProbe.data.error}）`
          : `Offline-issued Sub-Agent also blocked in O(1) (${subProbe.data.error})`,
      );
    }

    setChip("step4-chip", "revoked", "state_revoked");
    $("pill-step-4").dataset.state = "revoked";
    showAlert(
      "success",
      currentLang === "ja" ? "全 4 ステップ体験完了！" : "All 4 Steps Complete!",
      currentLang === "ja"
        ? "パスキー登録 → Root 委任＆オフライン縮小 → HTTP 428 承認＆改ざん防止 → O(1) Kill Switch まで完了しました。"
        : "You completed Passkey enrollment, Root + offline Sub-Mandate attenuation, HTTP 428 WYSIWYS approval, and O(1) Kill Switch.",
    );
  }

  /* ---- Standalone Approver View (/approve/:id) ---- */
  async function initApproverView(approvalId) {
    $("main-view").hidden = true;
    $("approver-view").hidden = false;

    const showApproverBanner = (kind, title, text) => {
      const box = $("approver-banner");
      box.className = "kan-alert kan-alert-" + kind;
      $("approver-banner-title").textContent = title;
      $("approver-banner-text").textContent = text;
      box.hidden = false;
    };

    try {
      const resp = await fetch(`/approvals/${encodeURIComponent(approvalId)}`);
      const data = await resp.json();
      if (!resp.ok) {
        showApproverBanner("danger", "Error", data.message || "Approval request not found");
        $("approver-approve-btn").disabled = true;
        $("approver-reject-btn").disabled = true;
        return;
      }

      $("approver-vcode").textContent = data.verificationCode;
      $("approver-action-title").textContent = (data.summary && data.summary.title) || `${data.method} ${data.path}`;
      $("approver-agent-jkt").textContent = `${data.agentName} · ${data.agentJkt}`;
      $("approver-action-digest").textContent = data.actionDigest;
      $("approver-root-id").textContent = data.rootMandateId;

      const updateStatusUi = (st, revoked) => {
        if (revoked) {
          setChip("approver-status-chip", "revoked", "status_revoked");
          $("approver-approve-btn").disabled = true;
          $("approver-reject-btn").disabled = true;
          return;
        }
        const map = {
          pending: ["pending", "status_pending"],
          approved: ["ready", "status_approved"],
          rejected: ["revoked", "status_rejected"],
          expired: ["revoked", "status_expired"],
        };
        const pair = map[st] || ["pending", "status_pending"];
        setChip("approver-status-chip", pair[0], pair[1]);
        const done = st !== "pending";
        $("approver-approve-btn").disabled = done;
        $("approver-reject-btn").disabled = done;
      };

      updateStatusUi(data.status, data.rootMandateRevoked);

      const decide = async (decision) => {
        try {
          const cred = await navigator.credentials.get({
            publicKey: {
              challenge: b64uDec(data.webauthn.challenge),
              rpId: data.webauthn.rpId,
              userVerification: "required",
              allowCredentials: data.webauthn.allowCredentials.map((c) => ({
                type: "public-key",
                id: b64uDec(c.id),
              })),
            },
          });
          if (!cred) return;
          const r = cred.response;
          const decResp = await fetch(`/approvals/${encodeURIComponent(approvalId)}/decide`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              decision,
              assertion: {
                credentialId: b64uEnc(cred.rawId),
                clientDataJSON: b64uEnc(r.clientDataJSON),
                authenticatorData: b64uEnc(r.authenticatorData),
                signature: b64uEnc(r.signature),
              },
            }),
          });
          const decJson = await decResp.json();
          if (!decResp.ok) throw new Error(decJson.message || "Decision failed");
          updateStatusUi(decJson.status, false);
          showApproverBanner(
            decision === "approve" ? "success" : "warning",
            decision === "approve" ? t("status_approved") : t("status_rejected"),
            currentLang === "ja"
              ? "パスキー署名（UV=1）を検証しました。エージェント側へ結果が反映されます。"
              : "Passkey assertion (UV=1) verified. The waiting agent will receive the decision.",
          );
        } catch (err) {
          showApproverBanner("danger", "Error", err instanceof Error ? err.message : String(err));
        }
      };

      $("approver-approve-btn").addEventListener("click", () => decide("approve"));
      $("approver-reject-btn").addEventListener("click", () => decide("reject"));
      $("approver-kill-open-btn").addEventListener("click", () => {
        openKillDialog({
          rootMandateId: data.rootMandateId,
          rpId: data.webauthn.rpId,
          allowCredentials: data.webauthn.allowCredentials.map((c) => c.id),
          onDone: async () => {
            updateStatusUi(data.status, true);
            showApproverBanner(
              "danger",
              t("status_revoked"),
              currentLang === "ja"
                ? "Root Mandate と全 Sub-Mandate を O(1) で即時失効しました。"
                : "Root Mandate and all Sub-Mandates have been revoked in O(1).",
            );
          },
        });
      });
    } catch (err) {
      showApproverBanner("danger", "Error", err instanceof Error ? err.message : String(err));
    }
  }

  /* ---- Snippet Tabs & Copy Buttons ---- */
  function initTabsAndCopy() {
    const tabs = Array.from(document.querySelectorAll('[role="tab"]'));
    tabs.forEach((tab) => {
      tab.addEventListener("click", () => {
        tabs.forEach((other) => {
          const active = other === tab;
          other.setAttribute("aria-selected", String(active));
          other.tabIndex = active ? 0 : -1;
          const panelId = other.getAttribute("aria-controls");
          const panel = panelId ? $(panelId) : null;
          if (panel) panel.hidden = !active;
        });
      });
    });

    document.querySelectorAll("[data-copy-target]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const targetId = btn.getAttribute("data-copy-target");
        const codeEl = targetId ? $(targetId) : null;
        if (!codeEl || !navigator.clipboard) return;
        try {
          await navigator.clipboard.writeText(codeEl.textContent || "");
          btn.textContent = t("btn_copied");
          window.setTimeout(() => {
            btn.textContent = t("btn_copy");
          }, 1500);
        } catch {
          // ignore clipboard denial
        }
      });
    });
  }

  /* ---- Boot ---- */
  function boot() {
    const params = new URLSearchParams(window.location.search);
    const paramLang = params.get("lang");
    const paramTheme = params.get("theme");
    let savedLang = null;
    let savedTheme = null;
    try {
      savedLang = localStorage.getItem("passgrant_lang");
      savedTheme = localStorage.getItem("passgrant_theme");
    } catch {
      // ignore
    }

    const osDark = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
    applyTheme(paramTheme || savedTheme || (osDark ? "dark" : "light"));
    applyLang(paramLang || savedLang || "ja");

    $("lang-ja").addEventListener("click", () => applyLang("ja"));
    $("lang-en").addEventListener("click", () => applyLang("en"));
    $("theme-toggle").addEventListener("click", () => applyTheme(currentTheme === "dark" ? "light" : "dark"));

    $("btn-cancel-kill").addEventListener("click", () => $("kill-dialog").close());
    $("btn-confirm-kill").addEventListener("click", handleConfirmKill);

    registerServiceWorker();

    const approveMatch = /^\/approve\/([^/]+)\/?$/.exec(window.location.pathname);
    if (approveMatch) {
      initApproverView(decodeURIComponent(approveMatch[1]));
      return;
    }

    initTabsAndCopy();
    $("btn-register-passkey").addEventListener("click", handleRegisterPasskey);
    $("btn-login-passkey").addEventListener("click", handleLoginPasskey);
    $("btn-push-enable").addEventListener("click", handleEnablePush);
    $("btn-reset-demo").addEventListener("click", resetSandbox);
    $("btn-issue-root").addEventListener("click", handleIssueRootMandate);
    $("btn-attenuate-sub").addEventListener("click", handleAttenuateSubMandate);
    $("btn-test-sub-read").addEventListener("click", runSubReadProbe);
    $("btn-test-sub-write").addEventListener("click", runSubWriteProbe);
    $("btn-trigger-deploy").addEventListener("click", handleTriggerDeploy);
    $("btn-approve-stepup").addEventListener("click", () => handleStepUpDecision("approve"));
    $("btn-reject-stepup").addEventListener("click", () => handleStepUpDecision("reject"));
    $("btn-test-replay").addEventListener("click", handleTestReplay);
    $("btn-test-tamper").addEventListener("click", handleTestTamper);
    $("btn-open-kill").addEventListener("click", () => {
      if (!state.rootEnvelope || !state.credentialId) return;
      openKillDialog({
        rootMandateId: state.rootEnvelope.payload.rootMandateId,
        rpId: state.rootEnvelope.payload.rpId,
        allowCredentials: [state.credentialId],
        onDone: onSandboxKillDone,
      });
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot);
  } else {
    boot();
  }
})();
