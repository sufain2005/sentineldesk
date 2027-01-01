import net from "net";
import { NextRequest, NextResponse } from "next/server";
import { verifyIngestionToken } from "@/lib/ingestion/credentials";
import { consumeRateLimitBucket, extractClientIp } from "@/lib/auth/db-rate-limit";
import { decideFirewallRequest } from "@/lib/firewall/engine";
import { detectCanaryTokenPresentation } from "@/lib/firewall/decoys";
import { buildDropFastResponse } from "@/lib/firewall/mitigation";

export const dynamic = "force-dynamic";

const MAX_DECIDE_PAYLOAD_BYTES = 16 * 1024; // 16 KB cap
const ALLOWED_METHODS = new Set(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]);

/**
 * POST /api/firewall/decide
 * Fast adaptive firewall gate endpoint authenticated with an EventSource ingestion Bearer token.
 * Evaluates tenant-scoped reputation & threat signals, returns coarse non-evasion decision,
 * and schedules asynchronous decision + audit history persistence.
 */
export async function POST(req: NextRequest) {
  try {
    // 1. Ingestion Bearer authentication (with pre-auth IP rate guard & invalid-auth cooldown)
    const { guardPreAuthIpRateLimit, recordInvalidAuthAttempt } = await import(
      "@/lib/firewall/self-protect"
    );
    const preAuthGuard = await guardPreAuthIpRateLimit(req, "fw_decide", 300);
    if (preAuthGuard) return preAuthGuard;

    const authHeader = req.headers.get("authorization");
    if (!authHeader || !authHeader.startsWith("Bearer ")) {
      return NextResponse.json(
        { error: "MISSING_BEARER_TOKEN", message: "Authorization: Bearer snt_ingest_... required." },
        { status: 401 }
      );
    }

    const token = authHeader.substring(7).trim();
    const callerIp = extractClientIp(req);
    if (!token || token.length > 256) {
      const cooldownRes = await recordInvalidAuthAttempt(req, "fw_decide", 15);
      if (cooldownRes) return cooldownRes;
      return NextResponse.json(
        { error: "INVALID_INGESTION_CREDENTIAL", message: "Invalid, expired, or revoked ingestion key." },
        { status: 401 }
      );
    }

    let source;
    try {
      source = await verifyIngestionToken(token);
    } catch {
      return NextResponse.json(
        { error: "SERVICE_UNAVAILABLE", message: "Backend temporarily busy; retry shortly." },
        { status: 503 }
      );
    }

    if (!source) {
      if (token.startsWith("snt_canary_") || token.startsWith("snt_honey_")) {
        await detectCanaryTokenPresentation({
          rawToken: token,
          sourceIp: callerIp,
          path: "/api/firewall/decide",
        }).catch(() => {});
      }
      const cooldownRes = await recordInvalidAuthAttempt(req, "fw_decide", 15);
      if (cooldownRes) return cooldownRes;
      return NextResponse.json(
        { error: "INVALID_INGESTION_CREDENTIAL", message: "Invalid, expired, or revoked ingestion key." },
        { status: 401 }
      );
    }

    // 2. Strict per-key and per-caller-IP rate limits
    let keyBucket;
    let ipBucket;
    try {
      keyBucket = await consumeRateLimitBucket({
        key: `fw:decide:key:${source.organisationId}:${source.id}`,
        limit: 1200,
        windowMs: 60 * 1000,
      });
      if (!keyBucket.allowed) {
        return NextResponse.json(
          {
            error: "FIREWALL_DECIDE_QUOTA_EXCEEDED",
            message: "Firewall decision endpoint quota exceeded.",
            retryAfterSeconds: keyBucket.resetSeconds,
          },
          { status: 429, headers: { "Retry-After": String(keyBucket.resetSeconds) } }
        );
      }

      ipBucket = await consumeRateLimitBucket({
        key: `fw:decide:ip:${callerIp}`,
        limit: 600,
        windowMs: 60 * 1000,
      });
      if (!ipBucket.allowed) {
        return NextResponse.json(
          {
            error: "FIREWALL_DECIDE_IP_RATE_LIMIT",
            message: "Too many firewall decision requests from caller IP.",
            retryAfterSeconds: ipBucket.resetSeconds,
          },
          { status: 429, headers: { "Retry-After": String(ipBucket.resetSeconds) } }
        );
      }
    } catch {
      return NextResponse.json(
        { error: "SERVICE_UNAVAILABLE", message: "Rate limiter unavailable; retry shortly." },
        { status: 503 }
      );
    }

    // 3. Enforce strict payload size cap (16 KB) & never store raw request body
    const contentLengthHeader = req.headers.get("content-length");
    if (contentLengthHeader && Number(contentLengthHeader) > MAX_DECIDE_PAYLOAD_BYTES) {
      return NextResponse.json(
        { error: "PAYLOAD_TOO_LARGE", message: "Firewall decide payload exceeds 16 KB limit." },
        { status: 413 }
      );
    }

    let rawText = "";
    try {
      const reader = req.body?.getReader();
      const chunks: Uint8Array[] = [];
      let bytes = 0;
      if (reader) {
        while (true) {
          const chunk = await reader.read();
          if (chunk.done) break;
          bytes += chunk.value.byteLength;
          if (bytes > MAX_DECIDE_PAYLOAD_BYTES) {
            await reader.cancel();
            return NextResponse.json(
              { error: "PAYLOAD_TOO_LARGE", message: "Firewall decide payload exceeds 16 KB limit." },
              { status: 413 }
            );
          }
          chunks.push(chunk.value);
        }
        rawText = Buffer.concat(chunks).toString("utf8");
      } else {
        rawText = await req.text();
        if (Buffer.byteLength(rawText, "utf8") > MAX_DECIDE_PAYLOAD_BYTES) {
          return NextResponse.json(
            { error: "PAYLOAD_TOO_LARGE", message: "Firewall decide payload exceeds 16 KB limit." },
            { status: 413 }
          );
        }
      }
    } catch {
      return NextResponse.json({ error: "INVALID_BODY", message: "Unable to read JSON body." }, { status: 400 });
    }

    let body: Record<string, unknown>;
    try {
      const parsed = JSON.parse(rawText);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        return NextResponse.json({ error: "INVALID_JSON", message: "JSON object required." }, { status: 400 });
      }
      body = parsed as Record<string, unknown>;
    } catch {
      return NextResponse.json({ error: "INVALID_JSON", message: "Malformed JSON body." }, { status: 400 });
    }

    // 4. Strict field allowlisting & validation (ignore client orgId, tokens, cookies, bodies)
    const rawIp = typeof body.ip === "string" ? body.ip.trim() : "";
    if (!rawIp || net.isIP(rawIp) === 0) {
      return NextResponse.json(
        { error: "VALIDATION_ERROR", message: "Valid IPv4 or IPv6 'ip' is required." },
        { status: 400 }
      );
    }

    const rawPath = typeof body.path === "string" ? body.path : "/";
    if (rawPath.length > 512) {
      return NextResponse.json(
        { error: "VALIDATION_ERROR", message: "'path' must be <= 512 characters." },
        { status: 400 }
      );
    }

    const rawMethod = (typeof body.method === "string" ? body.method : "GET").toUpperCase().trim();
    if (!ALLOWED_METHODS.has(rawMethod)) {
      return NextResponse.json(
        { error: "VALIDATION_ERROR", message: "Unsupported HTTP 'method'." },
        { status: 400 }
      );
    }

    const ua = typeof body.ua === "string" ? body.ua.slice(0, 512) : "";

    let headersSubset:
      | {
          accept?: string;
          acceptLanguage?: string;
          contentType?: string;
          secFetchSite?: string;
          refererHost?: string;
        }
      | undefined;

    if (body.headersSubset && typeof body.headersSubset === "object" && !Array.isArray(body.headersSubset)) {
      const hs = body.headersSubset as Record<string, unknown>;
      headersSubset = {
        ...(typeof hs.accept === "string" ? { accept: hs.accept.slice(0, 128) } : {}),
        ...(typeof hs.acceptLanguage === "string"
          ? { acceptLanguage: hs.acceptLanguage.slice(0, 64) }
          : {}),
        ...(typeof hs.contentType === "string" ? { contentType: hs.contentType.slice(0, 64) } : {}),
        ...(typeof hs.secFetchSite === "string"
          ? { secFetchSite: hs.secFetchSite.slice(0, 32) }
          : {}),
        ...(typeof hs.refererHost === "string"
          ? { refererHost: hs.refererHost.slice(0, 128) }
          : {}),
      };
    }

    const challengeTokenStatus =
      body.challengeTokenStatus === "PASSED" || body.challengeTokenStatus === "FAILED"
        ? body.challengeTokenStatus
        : "NONE";

    const challengeToken =
      typeof body.challengeToken === "string" ? body.challengeToken.slice(0, 1024) : undefined;

    const outcomeHint =
      body.outcomeHint === "SUCCESS" || body.outcomeHint === "FAILED"
        ? body.outcomeHint
        : undefined;

    const account = typeof body.account === "string" ? body.account.slice(0, 128) : undefined;
    const canaryToken =
      typeof body.canaryToken === "string" ? body.canaryToken.slice(0, 256) : undefined;
    const includeDecoy = body.includeDecoy === true;
    const dropFastRaw = body.dropFastRaw === true;

    // 5. Evaluate fast adaptive firewall decision
    const result = await decideFirewallRequest({
      organisationId: source.organisationId,
      eventSourceId: source.id,
      sourceName: source.name,
      ip: rawIp,
      ua,
      path: rawPath,
      method: rawMethod,
      headersSubset,
      challengeTokenStatus,
      challengeToken,
      outcomeHint,
      account,
      canaryToken,
      includeDecoy,
    });

    if (
      dropFastRaw &&
      (result.action === "drop_fast" || result.action === "block" || result.action === "rate_limit")
    ) {
      return buildDropFastResponse(result.action === "rate_limit" ? 429 : 403, result.retryAfter);
    }

    // Return attacker-safe decision payload (detailed reasons stay strictly internal for SOC UI)
    return NextResponse.json(
      {
        success: true,
        action: result.action,
        mode: result.mode,
        reasonCodes: result.reasonCodes,
        retryAfter: result.retryAfter,
        challengeId: result.challengeId,
        challengeToken: result.challengeToken ?? null,
        challengeUrl: result.challengeUrl ?? null,
        tarpitDelayMs: result.tarpitDelayMs ?? null,
        decoyPayload: result.decoyPayload ?? null,
        decisionId: result.decisionId,
      },
      { status: 200 }
    );
  } catch (error) {
    console.error("Firewall decide API error:", error);
    return NextResponse.json(
      { error: "INTERNAL_ERROR", message: "Unable to evaluate firewall policy." },
      { status: 500 }
    );
  }
}
