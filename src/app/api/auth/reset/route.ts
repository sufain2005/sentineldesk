import { NextRequest, NextResponse } from "next/server";
import { completePasswordReset } from "@/lib/auth/recovery";
import { validatePasswordStrength } from "@/lib/auth/password";
import { verifyCsrfProtection } from "@/lib/auth/csrf";
import { enforceAuthIpRateLimit } from "@/lib/auth/db-rate-limit";
import { safePublicError } from "@/lib/env";

export async function POST(req: NextRequest) {
  try {
    const csrf = verifyCsrfProtection(req);
    if (!csrf.valid) {
      return NextResponse.json({ error: csrf.reason }, { status: 403 });
    }

    const ipRate = await enforceAuthIpRateLimit(req, "reset", 10, 15 * 60 * 1000);
    if (!ipRate.allowed) {
      return NextResponse.json({ error: "Too many password reset attempts." }, { status: 429 });
    }

    const body = await req.json();
    const { token, newPassword } = body;

    if (!token || !newPassword) {
      return NextResponse.json(
        { error: "Token and new password are required." },
        { status: 400 }
      );
    }

    // Enforce password strength
    const strength = validatePasswordStrength(newPassword);
    if (!strength.isValid) {
      return NextResponse.json(
        { error: "WEAK_PASSWORD", details: strength.errors },
        { status: 400 }
      );
    }

    const result = await completePasswordReset(token, newPassword);
    if (!result.success) {
      return NextResponse.json({ error: result.message }, { status: 400 });
    }

    return NextResponse.json({
      success: true,
      message: result.message,
    });
  } catch (error) {
    console.error("Password reset error:", error);
    return NextResponse.json({ error: safePublicError(error, "Internal Server Error") }, { status: 500 });
  }
}
