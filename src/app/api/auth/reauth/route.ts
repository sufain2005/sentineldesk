import { NextRequest, NextResponse } from "next/server";

export const dynamic = "force-dynamic";
import { requireSession } from "@/lib/auth/permissions";
import { verifyPassword } from "@/lib/auth/password";
import { getSessionCookieOptions } from "@/lib/auth/session";
import { issueSudoSessionToken } from "@/lib/auth/reauth";
import { verifyCsrfProtection } from "@/lib/auth/csrf";
import { enforceAuthIpRateLimit } from "@/lib/auth/db-rate-limit";
import { prisma, isDatabaseConnected } from "@/lib/prisma";

export async function POST(req: NextRequest) {
  try {
    const csrf = verifyCsrfProtection(req);
    if (!csrf.valid) {
      return NextResponse.json({ error: csrf.reason }, { status: 403 });
    }

    const ipRate = await enforceAuthIpRateLimit(req, "reauth", 15, 15 * 60 * 1000);
    if (!ipRate.allowed) {
      return NextResponse.json({ error: "Too many reauthentication attempts." }, { status: 429 });
    }

    const session = await requireSession(req);
    const body = await req.json();
    const { password } = body;

    if (!password) {
      return NextResponse.json(
        { error: "Password confirmation is required for sensitive operations." },
        { status: 400 }
      );
    }

    const dbConnected = await isDatabaseConnected();
    let isPasswordValid = false;

    if (dbConnected) {
      const user = await prisma.user.findUnique({
        where: { id: session.userId },
      });
      if (user?.passwordHash) {
        isPasswordValid = await verifyPassword(password, user.passwordHash);
      } else if (process.env.NODE_ENV !== "production") {
        if (
          (session.email === "morgan.admin@sentineldesk.internal" && password === "SentinelAdmin2026!") ||
          (session.email === "alex.chen@sentineldesk.internal" && password === "SentinelAnalyst2026!") ||
          (session.email === "taylor.reed@cybershield.logistics" && password === "CyberShield2026!")
        ) {
          isPasswordValid = true;
        }
      }
    } else if (process.env.NODE_ENV !== "production") {
      // In-memory demo password verification (development only)
      if (
        (session.email === "morgan.admin@sentineldesk.internal" && password === "SentinelAdmin2026!") ||
        (session.email === "alex.chen@sentineldesk.internal" && password === "SentinelAnalyst2026!") ||
        (session.email === "taylor.reed@cybershield.logistics" && password === "CyberShield2026!")
      ) {
        isPasswordValid = true;
      }
    }

    if (!isPasswordValid) {
      return NextResponse.json(
        { error: "INVALID_PASSWORD", message: "Password verification failed." },
        { status: 401 }
      );
    }

    // Issue updated token with sudo privileges granted for 5 minutes
    const elevatedToken = await issueSudoSessionToken(session);
    const res = NextResponse.json({
      success: true,
      message: "Identity confirmed. Sudo privileges granted for 5 minutes.",
      sudoUntil: Math.floor(Date.now() / 1000) + 300,
    });

    const cookieOpts = getSessionCookieOptions();
    res.cookies.set(cookieOpts.name, elevatedToken, cookieOpts);

    return res;
  } catch (error) {
    console.error("Reauth error:", error);
    return NextResponse.json({ error: "Reauthentication failed." }, { status: 500 });
  }
}
