import {
  buildChallengeRedirectUrl,
  buildPassCookieHeader,
  extractPassTokenFromInputs,
  handleEmbeddedChallengeGet,
  handleEmbeddedChallengeVerify,
  renderEmbeddedChallengeHtml,
  stripPassTokenFromUrl,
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

export interface ExpressRequestLike {
  ip?: string;
  method: string;
  originalUrl?: string;
  url?: string;
  headers: Record<string, string | string[] | undefined>;
  socket?: { remoteAddress?: string };
}

export interface ExpressResponseLike {
  statusCode: number;
  status(code: number): ExpressResponseLike;
  json(body: unknown): void;
  on?(event: string, listener: () => void): void;
}

export type ExpressNextFn = (err?: unknown) => void;

function readHeader(
  headers: Record<string, string | string[] | undefined>,
  name: string
): string | undefined {
  const val = headers[name.toLowerCase()];
  if (Array.isArray(val)) return val[0];
  return val;
}

function extractClientIp(req: ExpressRequestLike): string {
  const xff = readHeader(req.headers, "x-forwarded-for");
  if (xff) return xff.split(",")[0].trim();
  return req.ip || req.socket?.remoteAddress || "127.0.0.1";
}

/**
 * Express middleware that:
 * 1) Enforces Sentinel Desk's cached blocklist (fail-open, 1.5s timeout).
 * 2) Asynchronously reports 401/403/404/429/500 & sensitive path probes.
 */
export function createExpressMiddleware(config?: SentinelClientConfig) {
  const client = new SentinelClient(config);

  return async function sentinelExpressMiddleware(
    req: ExpressRequestLike,
    res: ExpressResponseLike,
    next: ExpressNextFn
  ): Promise<void> {
    const ip = extractClientIp(req);
    const fullPath = req.originalUrl || req.url || "/";
    const lowerPath = fullPath.split("?")[0].toLowerCase();
    const userAgent = readHeader(req.headers, "user-agent");

    try {
      const blocked = await client.isBlocked(ip);
      if (blocked) {
        void client.sendEvent({
          type: "http.blocklist.enforced",
          outcome: "BLOCKED",
          ip,
          userAgent,
          path: fullPath,
          method: req.method,
          statusCode: 403,
        });
        res.status(403).json({ error: "Access denied by Sentinel Desk security policy." });
        return;
      }
    } catch {
      // Fail open on any SDK/network error
    }

    if (typeof res.on === "function") {
      res.on("finish", () => {
        const isSensitive = SENSITIVE_PATHS.some(
          (p) => lowerPath === p || lowerPath.startsWith(`${p}/`)
        );
        if (!WATCHED_STATUSES.has(res.statusCode) && !isSensitive) {
          return;
        }
        void client.sendEvent({
          type:
            isSensitive || res.statusCode === 404 || res.statusCode === 403
              ? "http.scan.probe"
              : "http.error.response",
          outcome:
            res.statusCode === 401 || res.statusCode === 403 || res.statusCode === 429
              ? "BLOCKED"
              : "ALLOWED",
          ip,
          userAgent,
          path: fullPath,
          method: req.method,
          statusCode: res.statusCode,
        });
      });
    }

    next();
  };
}

export interface ExpressGateRequestLike extends ExpressRequestLike {
  path?: string;
  protocol?: string;
  body?: unknown;
  query?: Record<string, string | string[] | undefined>;
}

export interface ExpressGateResponseLike extends ExpressResponseLike {
  setHeader?(name: string, value: string): void;
  redirect?(statusOrUrl: number | string, url?: string): void;
  send?(body?: unknown): void;
  end?(chunk?: string): void;
}

export interface ExpressFirewallGateConfig extends SentinelClientConfig {
  challengeMode?: "redirect" | "embedded";
  embeddedChallengePath?: string;
  includeDecoy?: boolean;
  secureCookies?: boolean;
  publicOrigin?: string;
}

/**
 * Full Adaptive Firewall gate middleware for Express/Node backends.
 * - Calls /api/firewall/decide with a 1s timeout, caches decisions 30-60s, and fails open.
 * - Redirects visitors to Sentinel /fw/challenge or serves an embedded handler at /__sentinel/challenge.
 * - Verifies pass tokens (?fw_pass, x-sentinel-pass, or sentinel_fw_pass cookie) and executes tarpit/block/decoy.
 */
export function createExpressFirewallGate(config: ExpressFirewallGateConfig = {}) {
  const client = new SentinelClient(config);
  const sentinelUrl = (config.sentinelUrl || process.env.SENTINEL_URL || "").replace(/\/+$/, "");
  const challengeMode = config.challengeMode ?? "redirect";
  const embeddedPath = config.embeddedChallengePath || "/__sentinel/challenge";
  const verifySubPath = `${embeddedPath.replace(/\/+$/, "")}/verify`;
  const secureCookies = config.secureCookies ?? process.env.NODE_ENV === "production";

  function sendTextOrEnd(res: ExpressGateResponseLike, status: number, body: string | null) {
    res.status(status);
    if (body === null) {
      if (typeof res.end === "function") res.end();
      else res.json({});
      return;
    }
    if (typeof res.send === "function") {
      res.send(body);
    } else {
      res.json({ html: body });
    }
  }

  return async function sentinelExpressFirewallGate(
    req: ExpressGateRequestLike,
    res: ExpressGateResponseLike,
    next: ExpressNextFn
  ): Promise<void> {
    const ip = extractClientIp(req);
    const fullPath = req.originalUrl || req.url || req.path || "/";
    const qIdx = fullPath.indexOf("?");
    const pathname = qIdx >= 0 ? fullPath.slice(0, qIdx) : fullPath;
    const querySearch = qIdx >= 0 ? fullPath.slice(qIdx) : "";
    const userAgent = readHeader(req.headers, "user-agent") || "";

    try {
      // Embedded challenge endpoints on Express server
      if (challengeMode === "embedded" && pathname === embeddedPath && req.method === "GET") {
        const qs = new URLSearchParams(querySearch.startsWith("?") ? querySearch.slice(1) : querySearch);
        const chalToken = qs.get("c") || "";
        const format = qs.get("format") || "html";
        if (format === "json") {
          const spec = await handleEmbeddedChallengeGet({
            sentinelUrl,
            challengeToken: chalToken,
            ip,
            userAgent,
            timeoutMs: config.challengeTimeoutMs,
          });
          res.setHeader?.("Cache-Control", "no-store");
          res.status(spec.status).json(spec);
          return;
        }
        res.setHeader?.("Content-Type", "text/html; charset=utf-8");
        res.setHeader?.("Cache-Control", "no-store");
        sendTextOrEnd(
          res,
          200,
          renderEmbeddedChallengeHtml({
            challengeToken: chalToken,
            fetchEndpoint: embeddedPath,
            verifyEndpoint: verifySubPath,
            returnUrl: qs.get("next") || "/",
          })
        );
        return;
      }

      if (challengeMode === "embedded" && pathname === verifySubPath && req.method === "POST") {
        const bodyObj = (req.body && typeof req.body === "object" ? req.body : {}) as {
          challengeToken?: string;
          solution?: string;
          useAccessibleAlt?: boolean;
        };
        const verified = await handleEmbeddedChallengeVerify({
          sentinelUrl,
          challengeToken: bodyObj.challengeToken || "",
          solution: bodyObj.solution || "",
          useAccessibleAlt: bodyObj.useAccessibleAlt,
          ip,
          userAgent,
          timeoutMs: config.challengeTimeoutMs,
        });
        res.setHeader?.("Cache-Control", "no-store");
        if (verified.passed && verified.passToken) {
          res.setHeader?.(
            "Set-Cookie",
            buildPassCookieHeader(verified.passToken, {
              secure: secureCookies,
              maxAgeSec: verified.expiresInSec,
            })
          );
        }
        res.status(verified.status).json(verified);
        return;
      }

      const hostHeader = readHeader(req.headers, "host");
      const proto = req.protocol || (secureCookies ? "https" : "http");
      const computedOrigin =
        config.publicOrigin?.replace(/\/+$/, "") ||
        (hostHeader ? `${proto}://${hostHeader}` : "");
      const returnUrl = computedOrigin
        ? `${computedOrigin}${stripPassTokenFromUrl(fullPath)}`
        : stripPassTokenFromUrl(fullPath);

      const decision = await client.gate(
        {
          ip,
          ua: userAgent,
          url: fullPath,
          method: req.method,
          headers: req.headers,
          socket: req.socket,
          includeDecoy: config.includeDecoy,
        },
        { returnUrl }
      );

      if (decision.action === "allow") {
        // Persist query pass token into HttpOnly cookie cleanly if visitor returned with ?fw_pass=
        if (decision.passVerified && decision.passTokenSource === "query") {
          const pass = extractPassTokenFromInputs({ querySearch });
          if (pass.token) {
            res.setHeader?.("Set-Cookie", buildPassCookieHeader(pass.token, { secure: secureCookies }));
          }
        }
        if (decision.rawAction === "decoy" && decision.decoyPayload) {
          for (const [hk, hv] of Object.entries(decision.decoyPayload.headers || {})) {
            res.setHeader?.(hk, hv);
          }
          sendTextOrEnd(res, decision.decoyPayload.status || 200, decision.decoyPayload.body);
          return;
        }
        next();
        return;
      }

      if (decision.action === "challenge") {
        const location =
          challengeMode === "embedded" && decision.challengeToken
            ? `${embeddedPath}?${new URLSearchParams({
                c: decision.challengeToken,
                next: stripPassTokenFromUrl(fullPath),
              }).toString()}`
            : decision.redirectUrl ||
              buildChallengeRedirectUrl({
                sentinelUrl,
                challengeUrl: decision.challengeUrl,
                challengeToken: decision.challengeToken,
                returnUrl,
              }) ||
              `${sentinelUrl}/fw/challenge`;

        res.setHeader?.("Cache-Control", "no-store");
        if (typeof res.redirect === "function") {
          res.redirect(302, location);
        } else {
          res.setHeader?.("Location", location);
          sendTextOrEnd(res, 302, null);
        }
        return;
      }

      if (decision.action === "tarpit") {
        const delay = Math.min(3000, Math.max(1000, decision.tarpitDelayMs ?? 1500));
        await new Promise((r) => setTimeout(r, delay));
        const retrySec = Math.max(1, decision.retryAfter ?? Math.ceil(delay / 1000));
        res.setHeader?.("Cache-Control", "no-store");
        res.setHeader?.("Retry-After", String(retrySec));
        res.status(429).json({ error: "Too many requests; retry later." });
        return;
      }

      // action === "block"
      const status = decision.rawAction === "rate_limit" ? 429 : 403;
      res.setHeader?.("Cache-Control", "no-store");
      if (decision.retryAfter) {
        res.setHeader?.("Retry-After", String(decision.retryAfter));
      }
      if (decision.rawAction === "drop_fast") {
        sendTextOrEnd(res, status, null);
      } else {
        res.status(status).json({ error: "Access restricted by security policy." });
      }
    } catch {
      // Fail open on unexpected error
      next();
    }
  };
}
