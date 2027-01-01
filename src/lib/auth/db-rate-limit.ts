import { NextRequest } from "next/server";
import { prisma, isDatabaseConnected } from "@/lib/prisma";
import { inMemoryStateStore } from "@/lib/storage/state-store";

export function extractClientIp(req: NextRequest): string {
  const fwd = req.headers.get("x-forwarded-for");
  if (fwd) {
    const first = fwd.split(",")[0]?.trim();
    if (first) return first.slice(0, 45);
  }
  const realIp = req.headers.get("x-real-ip")?.trim();
  if (realIp) return realIp.slice(0, 45);
  return "127.0.0.1";
}

/**
 * Serverless-safe rate limiter backed by PostgreSQL RateLimitBucket when DB is connected,
 * with in-memory sliding-window fallback for local development.
 */
export async function consumeRateLimitBucket(params: {
  key: string;
  limit: number;
  windowMs: number;
  units?: number;
}): Promise<{
  allowed: boolean;
  limit: number;
  remaining: number;
  resetSeconds: number;
}> {
  const { key, limit, windowMs, units = 1 } = params;
  const now = new Date();
  const nowMs = now.getTime();
  const dbConnected = await isDatabaseConnected();

  if (dbConnected) {
    const expiresAt = new Date(nowMs + windowMs);
    const runUpsert = () =>
      prisma.$queryRaw<Array<{ count: number; expiresAt: Date }>>`
        INSERT INTO "RateLimitBucket" ("key", "count", "windowStart", "expiresAt")
        VALUES (${key}, ${units}, ${now}, ${expiresAt})
        ON CONFLICT ("key") DO UPDATE SET
          "count" = CASE
            WHEN "RateLimitBucket"."expiresAt" <= ${now} THEN ${units}
            ELSE "RateLimitBucket"."count" + ${units}
          END,
          "windowStart" = CASE
            WHEN "RateLimitBucket"."expiresAt" <= ${now} THEN ${now}
            ELSE "RateLimitBucket"."windowStart"
          END,
          "expiresAt" = CASE
            WHEN "RateLimitBucket"."expiresAt" <= ${now} THEN ${expiresAt}
            ELSE "RateLimitBucket"."expiresAt"
          END
        RETURNING "count", "expiresAt"
      `;

    let rows: Array<{ count: number; expiresAt: Date }>;
    try {
      rows = await runUpsert();
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (
        msg.includes("closed the connection") ||
        msg.includes("10054") ||
        msg.includes("ConnectionReset") ||
        msg.includes("P1017") ||
        msg.includes("ECONNRESET")
      ) {
        rows = await runUpsert();
      } else {
        throw err;
      }
    }

    const row = rows[0];
    const nextCount = Number(row?.count ?? units);
    const rowExpiry = row?.expiresAt ? new Date(row.expiresAt) : expiresAt;
    const resetSeconds = Math.max(
      1,
      Math.ceil((rowExpiry.getTime() - nowMs) / 1000)
    );

    return {
      allowed: nextCount <= limit,
      limit,
      remaining: Math.max(0, limit - nextCount),
      resetSeconds,
    };
  }

  // Local in-memory fallback
  let lastCount = 0;
  let resetSeconds = Math.max(1, Math.ceil(windowMs / 1000));
  for (let i = 0; i < units; i++) {
    const res = await inMemoryStateStore.recordWindowHit(key, windowMs, nowMs);
    lastCount = res.count;
    resetSeconds = res.resetSeconds;
  }

  return {
    allowed: lastCount <= limit,
    limit,
    remaining: Math.max(0, limit - lastCount),
    resetSeconds,
  };
}

/**
 * Per-IP rate limiter for /api/auth/* routes.
 */
export async function enforceAuthIpRateLimit(
  req: NextRequest,
  scope: string,
  limit = 20,
  windowMs = 15 * 60 * 1000
): Promise<{ allowed: boolean; retryAfterSeconds: number }> {
  const ip = extractClientIp(req);
  const res = await consumeRateLimitBucket({
    key: `auth:${scope}:ip:${ip}`,
    limit,
    windowMs,
  });
  return {
    allowed: res.allowed,
    retryAfterSeconds: res.resetSeconds,
  };
}
