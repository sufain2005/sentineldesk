import net from "net";
import { NextRequest, NextResponse } from "next/server";
import { verifyIngestionToken } from "@/lib/ingestion/credentials";
import { consumeRateLimitBucket, extractClientIp } from "@/lib/auth/db-rate-limit";
import { isPrivateOrLoopbackIp, listIpEntries } from "@/lib/ip/intelligence";
import { getFirewallPolicy } from "@/lib/firewall/policy";
import { verifyFirewallPassToken } from "@/lib/firewall/challenges";
import { decideFirewallRequest } from "@/lib/firewall/engine";
import { buildDropFastResponse, executeTarpitWithGuards } from "@/lib/firewall/mitigation";

export const dynamic = "force-dynamic";

const MAX_TARPIT_BODY_BYTES = 8 * 1024;

/**
 * POST /api/firewall/tarpit
 * Executes bounded, jittered (1-3s) serverless-safe tarpit delays strictly for already-flagged
 * clients in ENFORCE mode, subject to per-tenant budget and global concurrency caps.
 * Never delays real, allowlisted, private, kill-switched, monitor-mode, or passed-challenge traffic.
 * Falls back immediately to fast 429 when any concurrency cap or budget is reached.
 */
export async function POST(req: NextRequest) {
  try {
    const { guardPreAuthIpRateLimit, recordInvalidAuthAttempt, checkPreAuthDropFastOnly } =
      await import("@/lib/firewall/self-protect");
    const preAuthGuard = await guardPreAuthIpRateLimit(req, "fw_tarpit", 120);
    if (preAuthGuard) return preAuthGuard;

    const authHeader = req.headers.get("authorization");
    if (!authHeader || !authHeader.startsWith("Bearer ")) {
      return NextResponse.json(
        { error: "MISSING_BEARER_TOKEN", message: "Authorization: Bearer snt_ingest_... required." },
        { status: 401 }
      );
    }

    const token = authHeader.substring(7).trim();
    if (!token || token.length > 256) {
      const cooldownRes = await recordInvalidAuthAttempt(req, "fw_tarpit", 25);
      if (cooldownRes) return cooldownRes;
      return NextResponse.json(
        { error: "INVALID_INGESTION_CREDENTIAL", message: "Invalid, expired, or revoked ingestion key." },
        { status: 401 }
      );
    }

    const source = await verifyIngestionToken(token).catch(() => null);
    if (!source) {
      const cooldownRes = await recordInvalidAuthAttempt(req, "fw_tarpit", 25);
      if (cooldownRes) return cooldownRes;
      return NextResponse.json(
        { error: "INVALID_INGESTION_CREDENTIAL", message: "Invalid, expired, or revoked ingestion key." },
        { status: 401 }
      );
    }

    const dropRes = await checkPreAuthDropFastOnly(req, source.organisationId);
    if (dropRes) return dropRes;

    const callerIp = extractClientIp(req);
    const rateCheck = await consumeRateLimitBucket({
      key: `fw:tarpit:route:${source.organisationId}:${callerIp}`,
      limit: 300,
      windowMs: 60_000,
    });
    if (!rateCheck.allowed) {
      return buildDropFastResponse(429, rateCheck.resetSeconds);
    }

    const rawText = await req.text();
    if (Buffer.byteLength(rawText, "utf8") > MAX_TARPIT_BODY_BYTES) {
      return NextResponse.json({ error: "PAYLOAD_TOO_LARGE" }, { status: 413 });
    }

    let body: Record<string, unknown>;
    try {
      const parsed = JSON.parse(rawText);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        return NextResponse.json({ error: "INVALID_JSON" }, { status: 400 });
      }
      body = parsed as Record<string, unknown>;
    } catch {
      return NextResponse.json({ error: "INVALID_JSON" }, { status: 400 });
    }

    const ip = typeof body.ip === "string" ? body.ip.trim() : "";
    if (!ip || net.isIP(ip) === 0) {
      return NextResponse.json({ error: "VALIDATION_ERROR", message: "Valid 'ip' required." }, { status: 400 });
    }

    const ua = typeof body.ua === "string" ? body.ua.slice(0, 512) : "";
    const path = typeof body.path === "string" ? body.path.slice(0, 512) : "/";
    const method = (typeof body.method === "string" ? body.method : "GET").toUpperCase().slice(0, 12);
    const challengeToken = typeof body.challengeToken === "string" ? body.challengeToken.slice(0, 1024) : "";
    const challengeTokenStatus =
      body.challengeTokenStatus === "PASSED" || body.challengeTokenStatus === "FAILED"
        ? body.challengeTokenStatus
        : "NONE";
    const dropFastRaw = body.dropFastRaw === true;

    const isPrivate = isPrivateOrLoopbackIp(ip);
    const [policy, ipEntries] = await Promise.all([
      getFirewallPolicy(source.organisationId),
      listIpEntries(source.organisationId),
    ]);
    const isAllowlisted = ipEntries.some(
      (e) => e.listType === "ALLOWLIST" && e.ipAddress.toLowerCase() === ip.toLowerCase()
    );
    const passCheck = challengeToken
      ? verifyFirewallPassToken({ token: challengeToken, organisationId: source.organisationId, ip, ua })
      : { valid: false };
    const passedChallenge = challengeTokenStatus === "PASSED" || passCheck.valid;

    // Never delay real, private, allowlisted, kill-switched, monitor-mode, or passed-challenge traffic
    if (
      isPrivate ||
      isAllowlisted ||
      passedChallenge ||
      policy.killSwitchEnabled ||
      policy.mode !== "ENFORCE"
    ) {
      return NextResponse.json(
        {
          success: true,
          applied: false,
          fallbackTo429: false,
          delayMs: 0,
          action: "allow",
          reason: "SAFEGUARD_BYPASS",
        },
        { status: 200 }
      );
    }

    // Check current reputation / decision without penalizing score twice if score override isn't desired:
    // Re-use decideFirewallRequest with clean path/UA only to check current flagged score/status
    const decision = await decideFirewallRequest({
      organisationId: source.organisationId,
      eventSourceId: source.id,
      sourceName: source.name,
      ip,
      ua,
      path,
      method,
      challengeTokenStatus: passedChallenge ? "PASSED" : challengeTokenStatus,
      challengeToken: challengeToken || undefined,
    });

    if (decision.action === "drop_fast" || decision.action === "block") {
      return dropFastRaw
        ? buildDropFastResponse(403, decision.retryAfter)
        : NextResponse.json(
            {
              success: false,
              applied: false,
              fallbackTo429: false,
              delayMs: 0,
              action: decision.action,
              reason: "DROP_FAST",
            },
            { status: 403 }
          );
    }

    const result = await executeTarpitWithGuards({
      organisationId: source.organisationId,
      ip,
      score: decision._internal.scoreAfter,
      policy,
      isAllowlisted,
      isPrivate,
      passedChallenge,
    });

    if (!result.applied && !result.fallbackTo429) {
      return NextResponse.json(
        {
          success: true,
          applied: false,
          fallbackTo429: false,
          delayMs: 0,
          action: decision.action,
          reason: result.reason,
        },
        { status: 200 }
      );
    }

    if (result.fallbackTo429 && dropFastRaw) {
      return buildDropFastResponse(429, result.retryAfterSec);
    }

    return NextResponse.json(
      {
        success: true,
        applied: result.applied,
        fallbackTo429: result.fallbackTo429,
        delayMs: result.delayMs,
        action: result.fallbackTo429 ? "rate_limit" : "tarpit",
        reason: result.reason,
      },
      {
        status: 429,
        headers: {
          "Cache-Control": "no-store",
          ...(result.retryAfterSec ? { "Retry-After": String(result.retryAfterSec) } : {}),
        },
      }
    );
  } catch (error) {
    console.error("Firewall tarpit route error:", error);
    return NextResponse.json({ error: "INTERNAL_ERROR" }, { status: 500 });
  }
}
