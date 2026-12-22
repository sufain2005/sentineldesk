import { SentinelClient, SentinelClientConfig } from "./index";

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
