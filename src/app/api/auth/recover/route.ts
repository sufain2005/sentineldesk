import { sendEmail } from "@/lib/notifications/email";
import { checkLoginRateLimit, recordFailedLogin } from "@/lib/auth/rate-limit";
import { NextRequest, NextResponse } from "next/server";
import { createPasswordResetToken } from "@/lib/auth/recovery";
import { prisma, isDatabaseConnected } from "@/lib/prisma";
import { verifyCsrfProtection } from "@/lib/auth/csrf";
import { enforceAuthIpRateLimit } from "@/lib/auth/db-rate-limit";
import { safePublicError } from "@/lib/env";
import {
  guardPreAuthIpRateLimit,
  protectSentinelPublicEndpoint,
  readBoundedJsonBody,
} from "@/lib/firewall/self-protect";

export async function POST(req: NextRequest) {
  try {
    const csrf = verifyCsrfProtection(req);
    if (!csrf.valid) {
      return NextResponse.json({ error: csrf.reason }, { status: 403 });
    }

    const preIpGuard = await guardPreAuthIpRateLimit(req, "auth_recover", 15);
    if (preIpGuard) return preIpGuard;

    const ipRate = await enforceAuthIpRateLimit(req, "recover", 10, 15 * 60 * 1000);
    if (!ipRate.allowed) {
      return NextResponse.json({ error: "Too many recovery requests." }, { status: 429 });
    }

    const fwGuard = await protectSentinelPublicEndpoint(req, { allowChallengeResponse: true });
    if (fwGuard) return fwGuard;

    const bounded = await readBoundedJsonBody(req, 8 * 1024);
    if (!bounded.ok) return bounded.response;
    const email = bounded.data.email;

    if (!email) {
      return NextResponse.json({ error: "Email is required." }, { status: 400 });
    }

    if (typeof email !== "string") return NextResponse.json({error:"Invalid email"}, {status:400});
    const cleanEmail = email.toLowerCase().trim();
    if (!process.env.EMAIL_GATEWAY_URL || !process.env.EMAIL_GATEWAY_TOKEN) return NextResponse.json({error:"Recovery email is unavailable"}, {status:503});
    if (!checkLoginRateLimit("recover:" + cleanEmail).allowed) return NextResponse.json({error:"Too many requests"}, {status:429});
    recordFailedLogin("recover:" + cleanEmail);
    const dbConnected = await isDatabaseConnected();
    if (!dbConnected) return NextResponse.json({error:"Recovery requires a database"}, {status:503});
    const user = await prisma.user.findUnique({where:{email:cleanEmail}});
    if (user) {
      const token = await createPasswordResetToken(user.id);
      await sendEmail(user.email, "Sentinel Desk password recovery", `Your single-use recovery token (expires in 15 minutes): ${token}`);
    }

    // Never return raw reset tokens in the HTTP response; deliver out-of-band (SMTP/email).
    return NextResponse.json({
      success: true,
      message: "If the email is registered, a single-use password recovery token has been issued (15-minute expiry).",
    });
  } catch (error) {
    console.error("Account recovery error:", error);
    return NextResponse.json({ error: safePublicError(error, "Internal Server Error") }, { status: 500 });
  }
}
