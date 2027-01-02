import { NextRequest, NextResponse } from "next/server";
import { consumeRateLimitBucket, extractClientIp } from "@/lib/auth/db-rate-limit";
import {
  FIREWALL_PASS_COOKIE_NAME,
  verifyFirewallChallengeSubmission,
} from "@/lib/firewall/challenges";
import { decideFirewallRequest } from "@/lib/firewall/engine";

export const dynamic = "force-dynamic";

const MAX_VERIFY_BODY_BYTES = 4 * 1024; // 4 KB strict limit

/**
 * POST /api/firewall/challenge/verify
 * Verifies a visitor's puzzle solution server-side (single-use, constant-time, binding check,
 * min human timing). On success, reduces IP score and sets a short-lived signed pass token
 * (both JSON for cookieless URL/header transport and HttpOnly Secure SameSite cookie).
 */
export async function POST(req: NextRequest) {
  try {
    const clientIp = extractClientIp(req);
    const { checkPreAuthDropFastOnly } = await import("@/lib/firewall/self-protect");
    const [rate, dropRes] = await Promise.all([
      consumeRateLimitBucket({
        key: `fw:chal:verify:${clientIp}`,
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
          message: "Too many challenge verification requests. Wait before retrying.",
          retryAfterSeconds: rate.resetSeconds,
        },
        { status: 429, headers: { "Retry-After": String(rate.resetSeconds) } }
      );
    }

    const contentLength = req.headers.get("content-length");
    if (contentLength && Number(contentLength) > MAX_VERIFY_BODY_BYTES) {
      return NextResponse.json({ error: "PAYLOAD_TOO_LARGE" }, { status: 413 });
    }

    const rawText = await req.text();
    if (Buffer.byteLength(rawText, "utf8") > MAX_VERIFY_BODY_BYTES) {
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

    const challengeToken =
      typeof body.challengeToken === "string"
        ? body.challengeToken.slice(0, 1024)
        : req.headers.get("x-sentinel-challenge") || "";
    const solution = typeof body.solution === "string" ? body.solution : String(body.solution ?? "");
    const useAccessibleAlt = Boolean(body.useAccessibleAlt);
    const ua = req.headers.get("user-agent") || "";

    const result = await verifyFirewallChallengeSubmission({
      token: challengeToken,
      solution,
      useAccessibleAlt,
      ip: clientIp,
      ua,
    });

    if (!result.passed) {
      if (result.organisationId) {
        await decideFirewallRequest({
          organisationId: result.organisationId,
          ip: clientIp,
          ua,
          path: "/fw/challenge",
          method: "POST",
          challengeTokenStatus: "FAILED",
        }).catch(() => {});
      }

      return NextResponse.json(
        {
          success: false,
          error: result.code,
          message: result.message,
          attemptsRemaining: result.attemptsRemaining ?? 0,
          ...(result.retryAfterSec ? { retryAfterSeconds: result.retryAfterSec } : {}),
        },
        {
          status: result.status,
          ...(result.retryAfterSec
            ? { headers: { "Retry-After": String(result.retryAfterSec) } }
            : {}),
        }
      );
    }

    // Challenge passed: reduce client score via adaptive engine
    await decideFirewallRequest({
      organisationId: result.organisationId,
      ip: clientIp,
      ua,
      path: "/fw/challenge",
      method: "POST",
      challengeTokenStatus: "PASSED",
    }).catch(() => {});

    const res = NextResponse.json(
      {
        success: true,
        passed: true,
        passToken: result.passToken,
        expiresInSec: result.expiresInSec,
      },
      { status: 200 }
    );

    res.cookies.set(FIREWALL_PASS_COOKIE_NAME, result.passToken, {
      httpOnly: true,
      secure: process.env.NODE_ENV === "production",
      sameSite: "lax",
      path: "/",
      maxAge: result.expiresInSec,
    });

    return res;
  } catch {
    return NextResponse.json(
      { error: "CHALLENGE_VERIFY_ERROR", message: "Unable to verify challenge." },
      { status: 500 }
    );
  }
}
