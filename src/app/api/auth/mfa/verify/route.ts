import { checkLoginRateLimit, recordFailedLogin } from "@/lib/auth/rate-limit";
import { enforceAuthIpRateLimit } from "@/lib/auth/db-rate-limit";
import { NextRequest, NextResponse } from "next/server";
import crypto from "crypto";
import { jwtVerify } from "jose";
import { verifyTotpCode } from "@/lib/auth/mfa";
import { createSessionToken, getSessionCookieOptions, SessionPayload } from "@/lib/auth/session";
import { verifyCsrfProtection } from "@/lib/auth/csrf";
import { prisma, isDatabaseConnected } from "@/lib/prisma";
import { Role } from "@prisma/client";

import { signingKey } from "@/lib/auth/secret";
import {
  guardPreAuthIpRateLimit,
  protectSentinelPublicEndpoint,
  readBoundedJsonBody,
} from "@/lib/firewall/self-protect";

const usedChallenges = new Set<string>();

export async function POST(req: NextRequest) {
  try {
    const csrf = verifyCsrfProtection(req);
    if (!csrf.valid) {
      return NextResponse.json({ error: csrf.reason }, { status: 403 });
    }

    const preIpGuard = await guardPreAuthIpRateLimit(req, "auth_mfa", 25);
    if (preIpGuard) return preIpGuard;

    const ipRate = await enforceAuthIpRateLimit(req, "mfa", 15, 15 * 60 * 1000);
    if (!ipRate.allowed) {
      return NextResponse.json({ error: "Too many MFA verification attempts." }, { status: 429 });
    }

    const fwGuard = await protectSentinelPublicEndpoint(req, { allowChallengeResponse: false });
    if (fwGuard) return fwGuard;

    const bounded = await readBoundedJsonBody(req, 8 * 1024);
    if (!bounded.ok) return bounded.response;
    const tempToken = typeof bounded.data.tempToken === "string" ? bounded.data.tempToken : "";
    const code = typeof bounded.data.code === "string" ? bounded.data.code : "";

    if (!tempToken || !code) {
      return NextResponse.json(
        { error: "Temporary token and 6-digit MFA code are required." },
        { status: 400 }
      );
    }

    // Verify the temporary MFA-pending token
    let payload;
    try {
      const verified = await jwtVerify(tempToken, signingKey());
      payload = verified.payload as Record<string, unknown>;
    } catch {
      return NextResponse.json(
        { error: "EXPIRED_TOKEN", message: "MFA challenge expired. Please log in again." },
        { status: 401 }
      );
    }

    if (payload.stage !== "mfa_pending") {
      return NextResponse.json({ error: "Invalid token stage." }, { status: 400 });
    }

    const userId = payload.userId as string;
    let secret = process.env.NODE_ENV !== "production" && userId === "usr_admin_morgan" ? "JBSWY3DPEHPK3PXP" : ""; // Default base32 demo secret

    const challengeId = "mfa:" + crypto.createHash("sha256").update(tempToken).digest("hex");
    if (!checkLoginRateLimit(challengeId).allowed) return NextResponse.json({error:"Too many attempts"}, {status:429});
    recordFailedLogin(challengeId);
    const dbConnected = await isDatabaseConnected();
    if (dbConnected) {
      const prefix = challengeId + ":attempt:";
      const [attempts, user] = await Promise.all([
        prisma.sessionRevocation.count({ where: { sessionId: { startsWith: prefix } } }),
        prisma.user.findUnique({ where: { id: userId } }),
      ]);
      if (attempts >= 5) return NextResponse.json({error:"Too many attempts"}, {status:429});
      try { await prisma.sessionRevocation.create({data:{sessionId:prefix + attempts, userId, expiresAt:new Date(Number(payload.exp) * 1000)}}); }
      catch { return NextResponse.json({error:"Concurrent verification; retry"}, {status:429}); }
      const effectiveSecret =
        user?.mfaSecret ||
        (process.env.NODE_ENV !== "production" && userId === "usr_admin_morgan"
          ? "JBSWY3DPEHPK3PXP"
          : "");
      if (!effectiveSecret) return NextResponse.json({error:"MFA enrollment required"}, {status:403});
      secret = effectiveSecret;
    }

    // Validate TOTP code
    const isCodeValid = Boolean(secret) && verifyTotpCode(secret, code);
    if (!isCodeValid) {
      await protectSentinelPublicEndpoint(req, { outcomeHint: "FAILED" }).catch(() => {});
      return NextResponse.json(
        { error: "INVALID_MFA_CODE", message: "Incorrect 6-digit MFA code. Please check your authenticator app." },
        { status: 401 }
      );
    }

    // Unique insert consumes this challenge across application instances.
    if (dbConnected) {
      try { await prisma.sessionRevocation.create({data:{sessionId:challengeId, userId, expiresAt:new Date(Number(payload.exp) * 1000)}}); }
      catch { return NextResponse.json({error:"Challenge already used"}, {status:401}); }
    } else {
      if (usedChallenges.has(challengeId)) return NextResponse.json({error:"Challenge already used"}, {status:401});
      usedChallenges.add(challengeId);
    }
    // Issue elevated administrator session
    const sessionId = crypto.randomUUID();
    const sessionPayload: SessionPayload = {
      userId,
      email: payload.email as string,
      name: payload.name as string,
      organisationId: payload.organisationId as string,
      organisationName: payload.organisationName as string,
      organisationSlug: payload.organisationSlug as string,
      role: payload.role as Role,
      sessionId,
      isMfaVerified: true,
      sudoUntil: Math.floor(Date.now() / 1000) + 300, // Grant initial 5 minutes of sudo mode upon MFA
    };

    const token = await createSessionToken(sessionPayload);
    const res = NextResponse.json({
      success: true,
      message: "MFA verified successfully. Administrator session issued.",
      session: sessionPayload,
    });

    const cookieOpts = getSessionCookieOptions();
    res.cookies.set(cookieOpts.name, token, cookieOpts);

    return res;
  } catch (error) {
    console.error("MFA verify error:", error);
    return NextResponse.json({ error: "Internal Server Error" }, { status: 500 });
  }
}
