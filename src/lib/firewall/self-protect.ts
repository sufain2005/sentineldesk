import { NextRequest, NextResponse } from "next/server";
import { consumeRateLimitBucket, extractClientIp } from "@/lib/auth/db-rate-limit";
import { isPrivateOrLoopbackIp } from "@/lib/ip/intelligence";
import { prisma, isDatabaseConnected, runWithTenant } from "@/lib/prisma";
import { decideFirewallRequest, listClientReputations } from "./engine";
import { buildDropFastResponse, executeTarpitWithGuards } from "./mitigation";
import { getFirewallPolicy } from "./policy";

const SENTINEL_SELF_ORG_ID = process.env.SENTINEL_SELF_PROTECT_ORG_ID || "org_acme_corp";

// Lightweight per-process hot cache for invalid-auth lockouts (DB-backed via RateLimitBucket too)
const globalForSelfProtect = globalThis as unknown as {
  memoryInvalidAuthLocks: Map<string, number> | undefined;
};

const memoryInvalidAuthLocks =
  globalForSelfProtect.memoryInvalidAuthLocks ?? new Map<string, number>();

if (process.env.NODE_ENV !== "production") {
  globalForSelfProtect.memoryInvalidAuthLocks = memoryInvalidAuthLocks;
}

export async function readBoundedJsonBody(
  req: NextRequest,
  maxBytes: number
): Promise<
  | { ok: true; data: Record<string, unknown> }
  | { ok: false; response: NextResponse }
> {
  const contentLength = req.headers.get("content-length");
  if (contentLength && Number(contentLength) > maxBytes) {
    return {
      ok: false,
      response: NextResponse.json(
        { error: "PAYLOAD_TOO_LARGE", message: `Payload exceeds ${maxBytes} bytes.` },
        { status: 413 }
      ),
    };
  }

  let rawText = "";
  try {
    const reader = req.body?.getReader();
    if (reader) {
      const chunks: Uint8Array[] = [];
      let total = 0;
      while (true) {
        const chunk = await reader.read();
        if (chunk.done) break;
        total += chunk.value.byteLength;
        if (total > maxBytes) {
          await reader.cancel();
          return {
            ok: false,
            response: NextResponse.json(
              { error: "PAYLOAD_TOO_LARGE", message: `Payload exceeds ${maxBytes} bytes.` },
              { status: 413 }
            ),
          };
        }
        chunks.push(chunk.value);
      }
      rawText = Buffer.concat(chunks).toString("utf8");
    } else {
      rawText = await req.text();
      if (Buffer.byteLength(rawText, "utf8") > maxBytes) {
        return {
          ok: false,
          response: NextResponse.json(
            { error: "PAYLOAD_TOO_LARGE", message: `Payload exceeds ${maxBytes} bytes.` },
            { status: 413 }
          ),
        };
      }
    }
  } catch {
    return {
      ok: false,
      response: NextResponse.json({ error: "INVALID_BODY", message: "Unable to read request body." }, { status: 400 }),
    };
  }

  try {
    const parsed = JSON.parse(rawText);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return {
        ok: false,
        response: NextResponse.json({ error: "INVALID_JSON", message: "JSON object required." }, { status: 400 }),
      };
    }
    return { ok: true, data: parsed as Record<string, unknown> };
  } catch {
    return {
      ok: false,
      response: NextResponse.json({ error: "INVALID_JSON", message: "Malformed JSON payload." }, { status: 400 }),
    };
  }
}

/**
 * Checks if caller IP is currently throttled from prior invalid credential bursts,
 * BEFORE performing expensive token hashes or database credential scans.
 */
export async function checkInvalidAuthCooldown(
  req: NextRequest,
  scope: string,
  maxInvalidPerMin = 15
): Promise<NextResponse | null> {
  const callerIp = extractClientIp(req);
  const lockKey = `fw:self:badauth:${scope}:${callerIp}`;
  const now = Date.now();

  const memExp = memoryInvalidAuthLocks.get(lockKey);
  if (memExp && memExp > now) {
    return buildDropFastResponse(429, Math.max(1, Math.ceil((memExp - now) / 1000)));
  }
  if (memExp && memExp <= now) {
    memoryInvalidAuthLocks.delete(lockKey);
  }

  const dbConnected = await isDatabaseConnected().catch(() => false);
  if (dbConnected) {
    const bucket = await prisma.rateLimitBucket
      .findUnique({ where: { key: lockKey } })
      .catch(() => null);
    if (bucket && bucket.expiresAt.getTime() > now && bucket.count > maxInvalidPerMin) {
      return buildDropFastResponse(
        429,
        Math.max(1, Math.ceil((bucket.expiresAt.getTime() - now) / 1000))
      );
    }
  }

  return null;
}

/**
 * Records an unauthorized/invalid credential attempt and returns 429 fast when threshold exceeded.
 */
export async function recordInvalidAuthAttempt(
  req: NextRequest,
  scope: string,
  maxInvalidPerMin = 15
): Promise<NextResponse | null> {
  const callerIp = extractClientIp(req);
  const lockKey = `fw:self:badauth:${scope}:${callerIp}`;
  const res = await consumeRateLimitBucket({
    key: lockKey,
    limit: maxInvalidPerMin,
    windowMs: 60_000,
  }).catch(() => ({ allowed: true, resetSeconds: 60 }));

  if (!res.allowed) {
    memoryInvalidAuthLocks.set(lockKey, Date.now() + res.resetSeconds * 1000);
    return buildDropFastResponse(429, res.resetSeconds);
  }
  return null;
}

/**
 * Cheap pre-auth per-IP flood protection protecting DB queries on public endpoints.
 */
export async function guardPreAuthIpRateLimit(
  req: NextRequest,
  scope: string,
  limitPerMin = 300
): Promise<NextResponse | null> {
  const callerIp = extractClientIp(req);
  const ua = req.headers.get("user-agent") || "";
  if (ua.length > 1024 || req.nextUrl.pathname.length > 512) {
    return new NextResponse(null, { status: 400, headers: { "Cache-Control": "no-store" } });
  }

  const lockKey = `fw:self:badauth:${scope}:${callerIp}`;
  const now = Date.now();
  const memExp = memoryInvalidAuthLocks.get(lockKey);
  if (memExp && memExp > now) {
    return buildDropFastResponse(429, Math.max(1, Math.ceil((memExp - now) / 1000)));
  }

  const res = await consumeRateLimitBucket({
    key: `fw:self:ip:${scope}:${callerIp}`,
    limit: limitPerMin,
    windowMs: 60_000,
  }).catch(() => ({ allowed: true, resetSeconds: 60 }));

  if (!res.allowed) {
    return buildDropFastResponse(429, res.resetSeconds);
  }

  return await checkInvalidAuthCooldown(req, scope);
}

/**
 * Cheap read-only check for already-blocked IPs or active floods (no extra score increment or decision write).
 * Used on challenge, ingestion, and telemetry endpoints so attackers cannot amplify DB writes.
 */
export async function checkPreAuthDropFastOnly(
  req: NextRequest,
  organisationId: string = SENTINEL_SELF_ORG_ID
): Promise<NextResponse | null> {
  try {
    const callerIp = extractClientIp(req);
    if (isPrivateOrLoopbackIp(callerIp)) {
      return null;
    }

    const dbConnected = await isDatabaseConnected().catch(() => false);
    const nowMs = Date.now();
    if (!dbConnected) {
      const policy = await getFirewallPolicy(organisationId);
      if (policy.killSwitchEnabled || policy.mode !== "ENFORCE") {
        return null;
      }
      const memReps = await listClientReputations(organisationId, 500);
      const rep = memReps.find((r) => r.ipAddress.toLowerCase() === callerIp.toLowerCase());
      const blockedMs = rep?.blockedUntil ? new Date(rep.blockedUntil).getTime() : 0;
      if (rep && (blockedMs > nowMs || rep.permanentBlockStatus === "APPROVED")) {
        const retrySec =
          blockedMs > nowMs
            ? Math.max(1, Math.ceil((blockedMs - nowMs) / 1000))
            : Math.max(60, Math.round(policy.maxBlockDurationHours * 3600));
        return buildDropFastResponse(403, retrySec);
      }
      return null;
    }

    const rep = await runWithTenant(organisationId, () =>
      prisma.clientReputation.findUnique({
        where: {
          organisationId_ipAddress_fingerprint: {
            organisationId,
            ipAddress: callerIp,
            fingerprint: "ip",
          },
        },
        select: { blockedUntil: true, permanentBlockStatus: true },
      })
    ).catch(() => null);

    const blockedMs = rep?.blockedUntil ? rep.blockedUntil.getTime() : 0;
    if (rep && (blockedMs > nowMs || rep.permanentBlockStatus === "APPROVED")) {
      const policy = await getFirewallPolicy(organisationId);
      if (policy.killSwitchEnabled || policy.mode !== "ENFORCE") {
        return null;
      }
      const retrySec =
        blockedMs > nowMs
          ? Math.max(1, Math.ceil((blockedMs - nowMs) / 1000))
          : Math.max(60, Math.round(policy.maxBlockDurationHours * 3600));
      return buildDropFastResponse(403, retrySec);
    }

    return null;
  } catch {
    return null;
  }
}

/**
 * Applies Sentinel Desk's Adaptive Firewall engine to protect Sentinel's own public endpoints.
 * - Private/loopback IPs always bypass adaptive blocks.
 * - Zero passwords, cookies, session secrets, or request bodies are ever passed or persisted.
 * - Fails open cleanly on internal store unavailability while rate limits remain strict.
 */
export async function protectSentinelPublicEndpoint(
  req: NextRequest,
  options: {
    organisationId?: string;
    allowChallengeResponse?: boolean;
    outcomeHint?: "SUCCESS" | "FAILED";
    skipAdaptiveEval?: boolean;
  } = {}
): Promise<NextResponse | null> {
  try {
    const callerIp = extractClientIp(req);
    if (isPrivateOrLoopbackIp(callerIp)) {
      return null;
    }

    if (options.skipAdaptiveEval) {
      return null;
    }

    const orgId = options.organisationId || SENTINEL_SELF_ORG_ID;
    const ua = (req.headers.get("user-agent") || "").slice(0, 512);
    const path = `${req.nextUrl.pathname}${req.nextUrl.search || ""}`.slice(0, 512);
    const passToken =
      req.headers.get("x-sentinel-pass")?.trim() ||
      req.cookies.get("sentinel_fw_pass")?.value?.trim() ||
      undefined;

    const decision = await decideFirewallRequest({
      organisationId: orgId,
      ip: callerIp,
      ua,
      path,
      method: req.method,
      headersSubset: {
        ...(req.headers.get("accept") ? { accept: req.headers.get("accept")!.slice(0, 128) } : {}),
        ...(req.headers.get("accept-language")
          ? { acceptLanguage: req.headers.get("accept-language")!.slice(0, 64) }
          : {}),
        ...(req.headers.get("content-type")
          ? { contentType: req.headers.get("content-type")!.slice(0, 64) }
          : {}),
        ...(req.headers.get("sec-fetch-site")
          ? { secFetchSite: req.headers.get("sec-fetch-site")!.slice(0, 32) }
          : {}),
      },
      challengeToken: passToken,
      outcomeHint: options.outcomeHint,
    });

    if (decision.action === "drop_fast" || decision.action === "block") {
      return buildDropFastResponse(403, decision.retryAfter);
    }

    if (decision.action === "rate_limit") {
      return buildDropFastResponse(429, decision.retryAfter ?? 60);
    }

    if (decision.action === "tarpit") {
      const policy = await getFirewallPolicy(orgId);
      const res = await executeTarpitWithGuards({
        organisationId: orgId,
        ip: callerIp,
        score: decision._internal.scoreAfter,
        policy,
        isAllowlisted: false,
        isPrivate: false,
        passedChallenge: decision.recommendedAction === "ALLOW",
      });
      return buildDropFastResponse(429, res.retryAfterSec ?? 2);
    }

    if (decision.action === "challenge" && options.allowChallengeResponse) {
      return NextResponse.json(
        {
          error: "CHALLENGE_REQUIRED",
          message: "Automated verification challenge required before proceeding.",
          challengeId: decision.challengeId,
          challengeToken: decision.challengeToken,
          challengeUrl: decision.challengeUrl,
        },
        { status: 403, headers: { "Cache-Control": "no-store" } }
      );
    }

    return null;
  } catch {
    return null;
  }
}

export function resetSelfProtectForTesting(): void {
  memoryInvalidAuthLocks.clear();
}
