import { NextRequest, NextResponse } from "next/server";
import { consumeRateLimitBucket, extractClientIp } from "@/lib/auth/db-rate-limit";
import { getPublicChallengeForVisitor } from "@/lib/firewall/challenges";

export const dynamic = "force-dynamic";

/**
 * GET /api/firewall/challenge?c=<challengeToken>
 * Public endpoint for challenged visitors to fetch their non-personal puzzle specification.
 * Rate-limited per IP and verified via HMAC token bound to IP+UA hash.
 */
export async function GET(req: NextRequest) {
  try {
    const clientIp = extractClientIp(req);
    const { checkPreAuthDropFastOnly } = await import("@/lib/firewall/self-protect");
    const [rate, dropRes] = await Promise.all([
      consumeRateLimitBucket({
        key: `fw:chal:get:${clientIp}`,
        limit: 30,
        windowMs: 60 * 1000,
      }),
      checkPreAuthDropFastOnly(req),
    ]);
    if (dropRes) return dropRes;
    if (!rate.allowed) {
      return NextResponse.json(
        {
          error: "CHALLENGE_RATE_LIMITED",
          message: "Too many challenge fetches. Retry shortly.",
          retryAfterSeconds: rate.resetSeconds,
        },
        { status: 429, headers: { "Retry-After": String(rate.resetSeconds) } }
      );
    }

    const token =
      req.nextUrl.searchParams.get("c") ||
      req.headers.get("x-sentinel-challenge") ||
      "";
    const ua = req.headers.get("user-agent") || "";

    const result = await getPublicChallengeForVisitor({
      token,
      ip: clientIp,
      ua,
    });

    if (!result.ok) {
      return NextResponse.json(
        { error: result.code, message: result.message },
        { status: result.status }
      );
    }

    return NextResponse.json({
      success: true,
      challenge: result.challenge,
    });
  } catch {
    return NextResponse.json(
      { error: "CHALLENGE_LOAD_ERROR", message: "Unable to load verification challenge." },
      { status: 500 }
    );
  }
}
