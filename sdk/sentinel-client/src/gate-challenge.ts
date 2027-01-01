export const FIREWALL_PASS_COOKIE = "sentinel_fw_pass";

export interface EmbeddedChallengeResult {
  ok: boolean;
  status: number;
  challenge?: {
    challengeId: string;
    challengeType: "POW" | "LOGIC" | "TIMING";
    difficulty: number;
    salt: string;
    promptText: string;
    altPromptText: string;
    minSolveMs: number;
    attemptsRemaining: number;
    expiresAt: string;
    timingCode?: string;
  };
  error?: string;
  message?: string;
}

export interface EmbeddedChallengeVerifyResult {
  passed: boolean;
  status: number;
  passToken?: string;
  expiresInSec?: number;
  attemptsRemaining?: number;
  retryAfterSeconds?: number;
  error?: string;
  message?: string;
}

export function sanitizeReturnUrl(raw: string | null | undefined): string | null {
  if (!raw || typeof raw !== "string") return null;
  const clean = raw.trim();
  if (!clean || clean.length > 1024) return null;
  if (clean.startsWith("/") && !clean.startsWith("//")) {
    return clean;
  }
  try {
    const parsed = new URL(clean);
    if (parsed.protocol === "http:" || parsed.protocol === "https:") {
      return parsed.toString();
    }
  } catch {
    return null;
  }
  return null;
}

export function parseCookiesHeader(cookieHeader: string | null | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!cookieHeader || typeof cookieHeader !== "string") return out;
  for (const part of cookieHeader.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (!key) continue;
    try {
      out[key] = decodeURIComponent(val);
    } catch {
      out[key] = val;
    }
  }
  return out;
}

export function extractPassTokenFromInputs(params: {
  querySearch?: string;
  xSentinelPassHeader?: string | null;
  cookieHeader?: string | null;
  cookieDirectValue?: string | null;
}): { token: string | null; source: "query" | "header" | "cookie" | null } {
  if (params.querySearch) {
    try {
      const qs = new URLSearchParams(
        params.querySearch.startsWith("?") ? params.querySearch.slice(1) : params.querySearch
      );
      const fromQuery = qs.get("fw_pass");
      if (fromQuery && fromQuery.trim()) {
        return { token: fromQuery.trim().slice(0, 1024), source: "query" };
      }
    } catch {
      // Ignore malformed query string
    }
  }

  if (params.xSentinelPassHeader && params.xSentinelPassHeader.trim()) {
    return { token: params.xSentinelPassHeader.trim().slice(0, 1024), source: "header" };
  }

  if (params.cookieDirectValue && params.cookieDirectValue.trim()) {
    return { token: params.cookieDirectValue.trim().slice(0, 1024), source: "cookie" };
  }

  if (params.cookieHeader) {
    const parsed = parseCookiesHeader(params.cookieHeader);
    const fromCookie = parsed[FIREWALL_PASS_COOKIE];
    if (fromCookie && fromCookie.trim()) {
      return { token: fromCookie.trim().slice(0, 1024), source: "cookie" };
    }
  }

  return { token: null, source: null };
}

export function buildChallengeRedirectUrl(params: {
  sentinelUrl: string;
  challengeUrl?: string | null;
  challengeToken?: string | null;
  returnUrl?: string | null;
}): string | null {
  const base = params.sentinelUrl.replace(/\/+$/, "");
  if (!base) return null;

  let target: URL;
  if (params.challengeUrl) {
    target = params.challengeUrl.startsWith("http")
      ? new URL(params.challengeUrl)
      : new URL(`${base}${params.challengeUrl.startsWith("/") ? "" : "/"}${params.challengeUrl}`);
  } else if (params.challengeToken) {
    target = new URL(`${base}/fw/challenge`);
    target.searchParams.set("c", params.challengeToken);
  } else {
    return null;
  }

  const safeNext = sanitizeReturnUrl(params.returnUrl);
  if (safeNext) {
    target.searchParams.set("next", safeNext);
  }
  return target.toString();
}

export function stripPassTokenFromUrl(rawUrl: string): string {
  try {
    const isRel = rawUrl.startsWith("/");
    const parsed = new URL(rawUrl, isRel ? "https://placeholder.local" : undefined);
    parsed.searchParams.delete("fw_pass");
    return isRel ? `${parsed.pathname}${parsed.search}${parsed.hash}` : parsed.toString();
  } catch {
    return rawUrl;
  }
}

export function buildPassCookieHeader(
  passToken: string,
  options: { secure?: boolean; maxAgeSec?: number } = {}
): string {
  const maxAge = Math.max(60, Math.min(3600, Math.round(options.maxAgeSec ?? 900)));
  const securePart = options.secure ? "; Secure" : "";
  return `${FIREWALL_PASS_COOKIE}=${encodeURIComponent(passToken)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAge}${securePart}`;
}

/**
 * Server-side Web Crypto HMAC verification for pass tokens when the monitored backend holds
 * a shared Sentinel signing secret (optional fast path; otherwise gate() verifies via Sentinel).
 */
export async function verifyPassTokenOffline(params: {
  passToken: string;
  secret: string | Uint8Array;
  ip: string;
  ua: string;
  organisationId?: string;
  nowMs?: number;
}): Promise<{ valid: boolean; reason?: string; challengeId?: string; organisationId?: string }> {
  const { passToken, secret, ip, ua, organisationId, nowMs = Date.now() } = params;
  if (!passToken || !secret || typeof crypto === "undefined" || !crypto.subtle) {
    return { valid: false, reason: "UNSUPPORTED_OR_EMPTY" };
  }

  const parts = passToken.trim().split(".");
  if (parts.length !== 2 || !parts[0] || !parts[1]) {
    return { valid: false, reason: "INVALID_TOKEN" };
  }
  const [bodyB64, sigB64] = parts;

  try {
    const enc = new TextEncoder();
    const keyBytes = typeof secret === "string" ? enc.encode(secret) : new Uint8Array(secret);
    const key = await crypto.subtle.importKey(
      "raw",
      keyBytes,
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"]
    );
    const macBuf = await crypto.subtle.sign("HMAC", key, enc.encode(`sentinel-fw-v1:${bodyB64}`));
    const expectedBytes = new Uint8Array(macBuf);
    const actualPad = sigB64.replace(/-/g, "+").replace(/_/g, "/");
    const padded = actualPad + "=".repeat((4 - (actualPad.length % 4)) % 4);
    const actualBin = atob(padded);
    if (expectedBytes.length !== actualBin.length) {
      return { valid: false, reason: "INVALID_SIGNATURE" };
    }
    let diff = 0;
    for (let i = 0; i < expectedBytes.length; i++) {
      diff |= expectedBytes[i] ^ actualBin.charCodeAt(i);
    }
    if (diff !== 0) {
      return { valid: false, reason: "INVALID_SIGNATURE" };
    }

    const bodyPad = bodyB64.replace(/-/g, "+").replace(/_/g, "/");
    const bodyJson = atob(bodyPad + "=".repeat((4 - (bodyPad.length % 4)) % 4));
    const parsed = JSON.parse(bodyJson) as {
      p?: string;
      cid?: string;
      orgId?: string;
      b?: string;
      exp?: number;
    };

    if (
      !parsed ||
      parsed.p !== "fw_pass" ||
      typeof parsed.cid !== "string" ||
      typeof parsed.orgId !== "string" ||
      typeof parsed.b !== "string" ||
      typeof parsed.exp !== "number"
    ) {
      return { valid: false, reason: "INVALID_PAYLOAD" };
    }
    if (nowMs >= parsed.exp) {
      return { valid: false, reason: "EXPIRED" };
    }
    if (organisationId && parsed.orgId !== organisationId) {
      return { valid: false, reason: "TENANT_MISMATCH" };
    }

    const sha256Hex = async (s: string) => {
      const d = await crypto.subtle.digest("SHA-256", enc.encode(s));
      return Array.from(new Uint8Array(d))
        .map((b) => b.toString(16).padStart(2, "0"))
        .join("");
    };
    const uaHash = await sha256Hex((ua || "").trim().slice(0, 512));
    const expectedBinding = await sha256Hex(`${(ip || "127.0.0.1").trim()}:${uaHash}`);
    if (parsed.b !== expectedBinding) {
      return { valid: false, reason: "BINDING_MISMATCH" };
    }

    return { valid: true, challengeId: parsed.cid, organisationId: parsed.orgId };
  } catch {
    return { valid: false, reason: "VERIFICATION_ERROR" };
  }
}

/**
 * Embedded handler proxy helper: fetches a public challenge specification from Sentinel Desk
 * forwarding only the visitor's IP and User-Agent so client binding matches seamlessly.
 */
export async function handleEmbeddedChallengeGet(params: {
  sentinelUrl: string;
  challengeToken: string;
  ip: string;
  userAgent: string;
  timeoutMs?: number;
}): Promise<EmbeddedChallengeResult> {
  const base = params.sentinelUrl.replace(/\/+$/, "");
  if (!base || !params.challengeToken) {
    return { ok: false, status: 400, error: "MISSING_TOKEN", message: "Missing challenge token." };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), params.timeoutMs ?? 2000);
  try {
    const res = await fetch(
      `${base}/api/firewall/challenge?c=${encodeURIComponent(params.challengeToken)}`,
      {
        method: "GET",
        headers: {
          "x-forwarded-for": params.ip || "127.0.0.1",
          "user-agent": params.userAgent || "",
        },
        signal: controller.signal,
      }
    );
    clearTimeout(timer);
    const data = (await res.json().catch(() => ({}))) as EmbeddedChallengeResult & {
      success?: boolean;
    };
    return {
      ok: Boolean(res.ok && data.success),
      status: res.status,
      challenge: data.challenge,
      error: data.error,
      message: data.message,
    };
  } catch {
    clearTimeout(timer);
    return { ok: false, status: 503, error: "UPSTREAM_UNREACHABLE", message: "Challenge service unavailable." };
  }
}

/**
 * Embedded handler proxy helper: forwards a visitor's puzzle submission to Sentinel Desk
 * with visitor IP + User-Agent and returns the verified passToken.
 */
export async function handleEmbeddedChallengeVerify(params: {
  sentinelUrl: string;
  challengeToken: string;
  solution: string;
  useAccessibleAlt?: boolean;
  ip: string;
  userAgent: string;
  timeoutMs?: number;
}): Promise<EmbeddedChallengeVerifyResult> {
  const base = params.sentinelUrl.replace(/\/+$/, "");
  if (!base || !params.challengeToken) {
    return { passed: false, status: 400, error: "MISSING_TOKEN", message: "Missing challenge token." };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), params.timeoutMs ?? 2500);
  try {
    const res = await fetch(`${base}/api/firewall/challenge/verify`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-forwarded-for": params.ip || "127.0.0.1",
        "user-agent": params.userAgent || "",
      },
      body: JSON.stringify({
        challengeToken: params.challengeToken,
        solution: params.solution,
        useAccessibleAlt: Boolean(params.useAccessibleAlt),
      }),
      signal: controller.signal,
    });
    clearTimeout(timer);
    const data = (await res.json().catch(() => ({}))) as EmbeddedChallengeVerifyResult;
    return {
      passed: Boolean(res.ok && data.passed),
      status: res.status,
      passToken: data.passToken,
      expiresInSec: data.expiresInSec,
      attemptsRemaining: data.attemptsRemaining,
      retryAfterSeconds: data.retryAfterSeconds,
      error: data.error,
      message: data.message,
    };
  } catch {
    clearTimeout(timer);
    return {
      passed: false,
      status: 503,
      error: "UPSTREAM_UNREACHABLE",
      message: "Verification service unavailable.",
    };
  }
}

function escapeJsJson(value: unknown): string {
  return JSON.stringify(value)
    .replace(/</g, "\\u003c")
    .replace(/>/g, "\\u003e")
    .replace(/&/g, "\\u0026");
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

/**
 * Self-contained HTML page for embedded challenge mode (hosted on the monitored app domain
 * under e.g. /__sentinel/challenge so the visitor never leaves the site).
 */
export function renderEmbeddedChallengeHtml(params: {
  challengeToken: string;
  fetchEndpoint: string;
  verifyEndpoint: string;
  returnUrl?: string | null;
  title?: string;
}): string {
  const safeNext = sanitizeReturnUrl(params.returnUrl) || "/";
  const safeTitle = escapeHtml(params.title || "Security Verification");
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>${safeTitle}</title>
  <style>
    body{font-family:system-ui,-apple-system,sans-serif;background:#0f172a;color:#e2e8f0;margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:16px}
    .card{max-width:420px;width:100%;background:#1e293b;border:1px solid #334155;border-radius:14px;padding:24px;box-sizing:border-box}
    h1{font-size:18px;margin:0 0 6px}
    p{font-size:13px;color:#94a3b8;margin:0 0 16px}
    input{width:100%;padding:10px;border-radius:8px;border:1px solid #475569;background:#0f172a;color:#f8fafc;box-sizing:border-box;margin-bottom:12px}
    button{width:100%;padding:10px 14px;border:0;border-radius:8px;background:#4f46e5;color:#fff;font-weight:600;cursor:pointer}
    button.alt{background:transparent;color:#818cf8;font-size:12px;margin-top:8px}
    .err{background:#450a0a;border:1px solid #991b1b;color:#fecaca;padding:10px;border-radius:8px;font-size:13px;margin-bottom:12px;display:none}
  </style>
</head>
<body>
  <main class="card">
    <h1>${safeTitle}</h1>
    <p id="status">Loading automated traffic check...</p>
    <div id="err" class="err" role="alert"></div>
    <form id="form" style="display:none">
      <label id="prompt" for="ans" style="display:block;font-size:13px;margin-bottom:8px"></label>
      <input id="ans" type="text" autocomplete="off" placeholder="Enter answer..." />
      <button id="submitBtn" type="submit">Continue</button>
    </form>
    <button id="altBtn" class="alt" type="button" style="display:none">Switch to accessible text / audio check</button>
    <button id="audioBtn" class="alt" type="button" style="display:none">Read check aloud</button>
  </main>
  <script>
    (function(){
      var TOKEN = ${escapeJsJson(params.challengeToken)};
      var FETCH_URL = ${escapeJsJson(params.fetchEndpoint)};
      var VERIFY_URL = ${escapeJsJson(params.verifyEndpoint)};
      var NEXT_URL = ${escapeJsJson(safeNext)};
      var chal = null, useAlt = false;
      var statusEl = document.getElementById("status");
      var errEl = document.getElementById("err");
      var formEl = document.getElementById("form");
      var promptEl = document.getElementById("prompt");
      var ansEl = document.getElementById("ans");
      var altBtn = document.getElementById("altBtn");
      var audioBtn = document.getElementById("audioBtn");

      function showErr(m){ errEl.textContent = m; errEl.style.display = "block"; }
      function clearErr(){ errEl.style.display = "none"; }

      async function verify(answer, altFlag){
        clearErr();
        var r = await fetch(VERIFY_URL, {
          method: "POST",
          headers: {"Content-Type":"application/json"},
          body: JSON.stringify({ challengeToken: TOKEN, solution: answer, useAccessibleAlt: altFlag })
        });
        var d = await r.json().catch(function(){return {};});
        if (!r.ok || !d.passed){ showErr(d.message || "Verification failed"); return; }
        statusEl.textContent = "Verified. Redirecting...";
        var dest = new URL(NEXT_URL, window.location.origin);
        dest.searchParams.set("fw_pass", d.passToken);
        window.location.assign(dest.pathname + dest.search + dest.hash);
      }

      async function solvePow(salt, diff){
        var enc = new TextEncoder(), target = "0".repeat(diff);
        for (var n = 0; n < 2000000; n++){
          var buf = await crypto.subtle.digest("SHA-256", enc.encode(salt + ":" + n));
          var bytes = new Uint8Array(buf), hex = "";
          for (var i = 0; i < Math.ceil(diff / 2); i++){ hex += bytes[i].toString(16).padStart(2, "0"); }
          if (hex.startsWith(target)) return String(n);
          if (n % 250 === 0) await new Promise(function(r){ setTimeout(r, 0); });
        }
        return null;
      }

      fetch(FETCH_URL + "?format=json&c=" + encodeURIComponent(TOKEN))
        .then(function(r){ return r.json(); })
        .then(async function(d){
          if (!d || !d.ok || !d.challenge){ showErr((d && d.message) || "Invalid or expired challenge"); return; }
          chal = d.challenge;
          altBtn.style.display = "block";
          audioBtn.style.display = "block";
          if (chal.challengeType === "POW"){
            statusEl.textContent = "Completing browser verification check...";
            var t0 = Date.now();
            var nonce = await solvePow(chal.salt, chal.difficulty);
            var wait = Math.max(0, (chal.minSolveMs || 250) - (Date.now() - t0) + 50);
            setTimeout(function(){ if (!useAlt && nonce) verify(nonce, false); }, wait);
          } else if (chal.challengeType === "TIMING"){
            statusEl.textContent = "Please confirm you are human:";
            formEl.style.display = "block";
            ansEl.style.display = "none";
            promptEl.textContent = chal.promptText;
            var btn = document.getElementById("submitBtn");
            btn.disabled = true;
            setTimeout(function(){ btn.disabled = false; }, (chal.minSolveMs || 350) + 80);
            formEl.onsubmit = function(e){ e.preventDefault(); verify(useAlt ? ansEl.value : (chal.timingCode || ""), useAlt); };
          } else {
            statusEl.textContent = "Please answer to continue:";
            formEl.style.display = "block";
            promptEl.textContent = chal.promptText;
            formEl.onsubmit = function(e){ e.preventDefault(); verify(ansEl.value, useAlt); };
          }
        }).catch(function(){ showErr("Unable to reach verification check"); });

      altBtn.onclick = function(){
        if (!chal) return;
        useAlt = !useAlt;
        formEl.style.display = "block";
        ansEl.style.display = "block";
        promptEl.textContent = useAlt ? chal.altPromptText : chal.promptText;
        formEl.onsubmit = function(e){ e.preventDefault(); verify(ansEl.value, useAlt); };
      };
      audioBtn.onclick = function(){
        if (!chal || !("speechSynthesis" in window)) return;
        window.speechSynthesis.cancel();
        window.speechSynthesis.speak(new SpeechSynthesisUtterance(useAlt ? chal.altPromptText : chal.promptText));
      };
    })();
  </script>
</body>
</html>`;
}
