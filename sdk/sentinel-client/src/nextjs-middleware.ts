import {
  buildChallengeRedirectUrl,
  buildPassCookieHeader,
  handleEmbeddedChallengeGet,
  handleEmbeddedChallengeVerify,
  renderEmbeddedChallengeHtml,
  stripPassTokenFromUrl,
  GateDecision,
  SentinelClient,
  SentinelClientConfig,
} from "./index";

const WATCHED_STATUSES = new Set([401, 403, 404, 429, 500]);
const SENSITIVE_PATHS = [
  "/.env",
  "/.git",
  "/wp-admin",
  "/phpmyadmin",
  "/admin-backup",
  "/server-status",
];

export interface MiddlewareRequestLike {
  nextUrl: { pathname: string; search: string };
  method: string;
  headers: { get(name: string): string | null };
  ip?: string;
}

export interface MiddlewareResponseLike {
  status: number;
}

/**
 * Next.js middleware helper that fails open and reports 401/403/404/429/500
 * responses and sensitive-path probes to Sentinel Desk.
 */
export function createSentinelMiddleware(config?: SentinelClientConfig) {
  const client = new SentinelClient(config);

  return async function reportMiddlewareResponse(
    req: MiddlewareRequestLike,
    res: MiddlewareResponseLike
  ): Promise<void> {
    try {
      const path = req.nextUrl.pathname;
      const lower = path.toLowerCase();
      const isSensitive = SENSITIVE_PATHS.some(
        (p) => lower === p || lower.startsWith(`${p}/`)
      );

      if (!WATCHED_STATUSES.has(res.status) && !isSensitive) {
        return;
      }

      const ip =
        req.ip ||
        req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ||
        "127.0.0.1";

      await client.sendEvent({
        type: isSensitive || res.status === 404 || res.status === 403 ? "http.scan.probe" : "http.error.response",
        outcome: res.status === 401 || res.status === 403 || res.status === 429 ? "BLOCKED" : "ALLOWED",
        ip,
        userAgent: req.headers.get("user-agent") || undefined,
        path: `${path}${req.nextUrl.search || ""}`,
        method: req.method,
        statusCode: res.status,
      });
    } catch {
      // Fail-open: middleware must never crash the host application
    }
  };
}

/**
 * Next.js middleware guard helper that checks Sentinel Desk GET /api/blocklist
 * with short-TTL caching and fail-open behavior.
 */
export function createNextBlocklistGuard(config?: SentinelClientConfig) {
  const client = new SentinelClient(config);

  return async function isRequestBlocked(req: MiddlewareRequestLike): Promise<boolean> {
    try {
      const ip =
        req.ip ||
        req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ||
        "";
      if (!ip) return false;
      const blocked = await client.isBlocked(ip);
      if (blocked) {
        void client.sendEvent({
          type: "http.blocklist.enforced",
          outcome: "BLOCKED",
          ip,
          userAgent: req.headers.get("user-agent") || undefined,
          path: `${req.nextUrl.pathname}${req.nextUrl.search || ""}`,
          method: req.method,
          statusCode: 403,
        });
      }
      return blocked;
    } catch {
      return false;
    }
  };
}

export interface NextFirewallGateConfig extends SentinelClientConfig {
  challengeMode?: "redirect" | "embedded";
  embeddedChallengePath?: string;
  includeDecoy?: boolean;
  secureCookies?: boolean;
  publicOrigin?: string;
}

export interface NextGateRequestLike extends MiddlewareRequestLike {
  url?: string;
  cookies?: { get(name: string): { value: string } | undefined };
  json?: () => Promise<unknown>;
}

export interface NextGateOutcome {
  handled: boolean;
  decision: GateDecision | null;
  status: number;
  headers: Record<string, string>;
  body: string | null;
  redirectLocation?: string;
  setCookieHeader?: string;
}

/**
 * Full Adaptive Firewall gate helper for Next.js middleware.
 * Calls POST /api/firewall/decide (1s timeout, 30-60s cached, fail-open),
 * handles redirect or embedded challenges, tarpitting, drop-fast/blocks, decoys,
 * and sets HttpOnly pass cookies when visitors return with ?fw_pass=.
 */
export function createNextFirewallGate(config: NextFirewallGateConfig = {}) {
  const client = new SentinelClient(config);
  const sentinelUrl = (config.sentinelUrl || process.env.SENTINEL_URL || "").replace(/\/+$/, "");
  const challengeMode = config.challengeMode ?? "redirect";
  const embeddedPath = config.embeddedChallengePath || "/__sentinel/challenge";
  const verifySubPath = `${embeddedPath.replace(/\/+$/, "")}/verify`;
  const secureCookies = config.secureCookies ?? process.env.NODE_ENV === "production";

  return async function evaluateNextFirewallGate(req: NextGateRequestLike): Promise<NextGateOutcome> {
    try {
      const ip =
        req.ip ||
        req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ||
        "127.0.0.1";
      const ua = req.headers.get("user-agent") || "";
      const pathname = req.nextUrl.pathname;

      // Embedded challenge handler endpoints on monitored app origin (avoids cross-origin CORS)
      if (challengeMode === "embedded" && pathname === embeddedPath && req.method === "GET") {
        const qs = new URLSearchParams(req.nextUrl.search || "");
        const chalToken = qs.get("c") || "";
        const format = qs.get("format") || "html";
        if (format === "json") {
          const chalSpec = await handleEmbeddedChallengeGet({
            sentinelUrl,
            challengeToken: chalToken,
            ip,
            userAgent: ua,
            timeoutMs: config.challengeTimeoutMs,
          });
          return {
            handled: true,
            decision: null,
            status: chalSpec.status,
            headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
            body: JSON.stringify(chalSpec),
          };
        }
        const html = renderEmbeddedChallengeHtml({
          challengeToken: chalToken,
          fetchEndpoint: embeddedPath,
          verifyEndpoint: verifySubPath,
          returnUrl: qs.get("next") || "/",
        });
        return {
          handled: true,
          decision: null,
          status: 200,
          headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" },
          body: html,
        };
      }

      if (challengeMode === "embedded" && pathname === verifySubPath && req.method === "POST") {
        const payload = ((await req.json?.().catch(() => ({}))) || {}) as {
          challengeToken?: string;
          solution?: string;
          useAccessibleAlt?: boolean;
        };
        const verified = await handleEmbeddedChallengeVerify({
          sentinelUrl,
          challengeToken: payload.challengeToken || "",
          solution: payload.solution || "",
          useAccessibleAlt: payload.useAccessibleAlt,
          ip,
          userAgent: ua,
          timeoutMs: config.challengeTimeoutMs,
        });
        return {
          handled: true,
          decision: null,
          status: verified.status,
          headers: {
            "Content-Type": "application/json",
            "Cache-Control": "no-store",
            ...(verified.passed && verified.passToken
              ? { "Set-Cookie": buildPassCookieHeader(verified.passToken, { secure: secureCookies, maxAgeSec: verified.expiresInSec }) }
              : {}),
          },
          body: JSON.stringify(verified),
        };
      }

      const fullPath = `${pathname}${req.nextUrl.search || ""}`;
      const returnUrl = config.publicOrigin
        ? `${config.publicOrigin.replace(/\/+$/, "")}${stripPassTokenFromUrl(fullPath)}`
        : req.url
        ? stripPassTokenFromUrl(req.url)
        : stripPassTokenFromUrl(fullPath);

      const decision = await client.gate(
        {
          ip,
          ua,
          nextUrl: req.nextUrl,
          url: req.url,
          method: req.method,
          headers: req.headers,
          cookies: req.cookies,
          includeDecoy: config.includeDecoy,
        },
        { returnUrl }
      );

      // Visitor returning from /fw/challenge?fw_pass=... -> store HttpOnly cookie & clean query URL
      const returningWithPassQuery =
        decision.action === "allow" && decision.passVerified && decision.passTokenSource === "query";
      const passTokenVal = returningWithPassQuery
        ? new URLSearchParams(req.nextUrl.search || "").get("fw_pass")
        : null;
      const setCookieHeader =
        passTokenVal
          ? buildPassCookieHeader(passTokenVal, { secure: secureCookies })
          : undefined;

      if (decision.rawAction === "decoy" && decision.decoyPayload) {
        return {
          handled: true,
          decision,
          status: decision.decoyPayload.status || 200,
          headers: {
            ...decision.decoyPayload.headers,
            ...(setCookieHeader ? { "Set-Cookie": setCookieHeader } : {}),
          },
          body: decision.decoyPayload.body,
          setCookieHeader,
        };
      }

      if (decision.action === "allow") {
        return {
          handled: false,
          decision,
          status: 200,
          headers: setCookieHeader ? { "Set-Cookie": setCookieHeader } : {},
          body: null,
          setCookieHeader,
        };
      }

      if (decision.action === "challenge") {
        if (challengeMode === "embedded" && decision.challengeToken) {
          const qs = new URLSearchParams({
            c: decision.challengeToken,
            next: stripPassTokenFromUrl(fullPath),
          });
          const location = `${embeddedPath}?${qs.toString()}`;
          return {
            handled: true,
            decision,
            status: 302,
            headers: { Location: location, "Cache-Control": "no-store" },
            body: null,
            redirectLocation: location,
          };
        }

        const redirectLocation =
          decision.redirectUrl ||
          buildChallengeRedirectUrl({
            sentinelUrl,
            challengeUrl: decision.challengeUrl,
            challengeToken: decision.challengeToken,
            returnUrl,
          }) ||
          `${sentinelUrl}/fw/challenge`;

        return {
          handled: true,
          decision,
          status: 302,
          headers: { Location: redirectLocation, "Cache-Control": "no-store" },
          body: null,
          redirectLocation,
        };
      }

      if (decision.action === "tarpit") {
        const delay = Math.min(3000, Math.max(1000, decision.tarpitDelayMs ?? 1500));
        await new Promise((r) => setTimeout(r, delay));
        const retrySec = Math.max(1, decision.retryAfter ?? Math.ceil(delay / 1000));
        return {
          handled: true,
          decision,
          status: 429,
          headers: {
            "Content-Type": "application/json",
            "Retry-After": String(retrySec),
            "Cache-Control": "no-store",
          },
          body: JSON.stringify({ error: "Too many requests; retry later." }),
        };
      }

      // action === "block" (covers BLOCK_TEMP, BLOCK_PERM_RECOMMENDED, drop_fast, rate_limit)
      const status = decision.rawAction === "rate_limit" ? 429 : 403;
      const isDropFast = decision.rawAction === "drop_fast";
      return {
        handled: true,
        decision,
        status,
        headers: {
          "Cache-Control": "no-store",
          ...(decision.retryAfter ? { "Retry-After": String(decision.retryAfter) } : {}),
          ...(isDropFast ? {} : { "Content-Type": "application/json" }),
        },
        body: isDropFast ? null : JSON.stringify({ error: "Access restricted by security policy." }),
      };
    } catch {
      return {
        handled: false,
        decision: null,
        status: 200,
        headers: {},
        body: null,
      };
    }
  };
}
