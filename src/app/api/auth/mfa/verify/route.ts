import { NextRequest, NextResponse } from "next/server";
import crypto from "crypto";
import { jwtVerify } from "jose";
import { verifyTotpCode } from "@/lib/auth/mfa";
import { createSessionToken, getSessionCookieOptions, SessionPayload } from "@/lib/auth/session";
import { verifyCsrfProtection } from "@/lib/auth/csrf";
import { prisma, isDatabaseConnected } from "@/lib/prisma";
import { Role } from "@prisma/client";

const RAW_SECRET =
  process.env.NEXTAUTH_SECRET ||
  process.env.AUTH_SECRET ||
  "sentineldesk-production-grade-hmac-sha256-signing-secret-2026";
const SECRET_KEY = new TextEncoder().encode(RAW_SECRET);

export async function POST(req: NextRequest) {
  try {
    const csrf = verifyCsrfProtection(req);
    if (!csrf.valid) {
      return NextResponse.json({ error: csrf.reason }, { status: 403 });
    }

    const body = await req.json();
    const { tempToken, code } = body;

    if (!tempToken || !code) {
      return NextResponse.json(
        { error: "Temporary token and 6-digit MFA code are required." },
        { status: 400 }
      );
    }

    // Verify the temporary MFA-pending token
    let payload;
    try {
      const verified = await jwtVerify(tempToken, SECRET_KEY);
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
    let secret = "JBSWY3DPEHPK3PXP"; // Default base32 demo secret

    const dbConnected = await isDatabaseConnected();
    if (dbConnected) {
      const user = await prisma.user.findUnique({
        where: { id: userId },
      });
      if (user?.mfaSecret) {
        secret = user.mfaSecret;
      }
    }

    // Validate TOTP code
    const isCodeValid = verifyTotpCode(secret, code);
    if (!isCodeValid) {
      return NextResponse.json(
        { error: "INVALID_MFA_CODE", message: "Incorrect 6-digit MFA code. Please check your authenticator app." },
        { status: 401 }
      );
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
