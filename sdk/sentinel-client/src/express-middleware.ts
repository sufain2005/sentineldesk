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
