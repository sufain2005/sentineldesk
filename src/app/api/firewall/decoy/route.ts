import net from "net";
import { NextRequest, NextResponse } from "next/server";
import { verifyIngestionToken } from "@/lib/ingestion/credentials";
import { consumeRateLimitBucket, extractClientIp } from "@/lib/auth/db-rate-limit";
import { generateDecoyResponse, isDecoyEligiblePath } from "@/lib/firewall/decoys";

export const dynamic = "force-dynamic";

async function handleDecoyRequest(req: NextRequest, requestedPath: string, sourceIp: string, format: string) {
  const { guardPreAuthIpRateLimit, recordInvalidAuthAttempt, checkPreAuthDropFastOnly } =
    await import("@/lib/firewall/self-protect");
  const preAuthGuard = await guardPreAuthIpRateLimit(req, "fw_decoy", 120);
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
    const cooldownRes = await recordInvalidAuthAttempt(req, "fw_decoy", 25);
    if (cooldownRes) return cooldownRes;
    return NextResponse.json(
      { error: "INVALID_INGESTION_CREDENTIAL", message: "Invalid, expired, or revoked ingestion key." },
      { status: 401 }
    );
  }

  const source = await verifyIngestionToken(token).catch(() => null);
  if (!source) {
    const cooldownRes = await recordInvalidAuthAttempt(req, "fw_decoy", 25);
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
    key: `fw:decoy:${source.organisationId}:${callerIp}`,
    limit: 240,
    windowMs: 60_000,
  });
  if (!rateCheck.allowed) {
    return NextResponse.json(
      { error: "RATE_LIMIT_EXCEEDED", retryAfterSeconds: rateCheck.resetSeconds },
      { status: 429, headers: { "Retry-After": String(rateCheck.resetSeconds) } }
    );
  }

  if (!isDecoyEligiblePath(requestedPath)) {
    return NextResponse.json(
      { error: "NOT_DECOY_ELIGIBLE", message: "Requested path is not a recon/scanner decoy path." },
      { status: 404 }
    );
  }

  const validIp = net.isIP(sourceIp) !== 0 ? sourceIp : callerIp;
  const decoy = await generateDecoyResponse({
    organisationId: source.organisationId,
    path: requestedPath,
    sourceIp: validIp,
  });

  if (format === "json") {
    return NextResponse.json(
      {
        success: true,
        status: decoy.status,
        contentType: decoy.contentType,
        headers: decoy.headers,
        body: decoy.body,
        canaryKeyPrefix: decoy.canaryKeyPrefix,
      },
      { status: 200, headers: { "Cache-Control": "no-store" } }
    );
  }

  return new NextResponse(decoy.body, {
    status: decoy.status,
    headers: decoy.headers,
  });
}

/**
 * GET /api/firewall/decoy?path=/.env&ip=198.51.100.10&format=raw|json
 * Serves inert non-executable decoy content containing hashed unique CANARY credentials.
 */
export async function GET(req: NextRequest) {
  try {
    const requestedPath = (req.nextUrl.searchParams.get("path") || "").slice(0, 512);
    const sourceIp = (req.nextUrl.searchParams.get("ip") || extractClientIp(req)).trim();
    const format = (req.nextUrl.searchParams.get("format") || "raw").toLowerCase();
    return await handleDecoyRequest(req, requestedPath, sourceIp, format);
  } catch (error) {
    console.error("Firewall decoy GET error:", error);
    return NextResponse.json({ error: "INTERNAL_ERROR" }, { status: 500 });
  }
}

/**
 * POST /api/firewall/decoy
 */
export async function POST(req: NextRequest) {
  try {
    const body = (await req.json().catch(() => ({}))) as Record<string, unknown>;
    const requestedPath = typeof body.path === "string" ? body.path.slice(0, 512) : "";
    const sourceIp = typeof body.ip === "string" ? body.ip.trim() : extractClientIp(req);
    const format = typeof body.format === "string" ? body.format.toLowerCase() : "json";
    return await handleDecoyRequest(req, requestedPath, sourceIp, format);
  } catch (error) {
    console.error("Firewall decoy POST error:", error);
    return NextResponse.json({ error: "INTERNAL_ERROR" }, { status: 500 });
  }
}
