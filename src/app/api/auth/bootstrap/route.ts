import { NextRequest, NextResponse } from "next/server";
import crypto from "crypto";
import { SignJWT, jwtVerify } from "jose";
import { Role } from "@prisma/client";
import { prisma, isDatabaseConnected } from "@/lib/prisma";
import { verifyCsrfProtection } from "@/lib/auth/csrf";
import { hashPassword, validatePasswordStrength } from "@/lib/auth/password";
import { generateBase32Secret, verifyTotpCode } from "@/lib/auth/mfa";
import { createSessionToken, getSessionCookieOptions, SessionPayload } from "@/lib/auth/session";
import { enforceAuthIpRateLimit } from "@/lib/auth/db-rate-limit";
import { verifyBootstrapToken, safePublicError } from "@/lib/env";
import { signingKey } from "@/lib/auth/secret";
import { recordAuditEvent } from "@/lib/audit/tamper-evident";
import {
  hasExistingAdmin,
  markMemoryBootstrapped,
  memoryBootstrapPending,
} from "@/lib/auth/bootstrap";

export const dynamic = "force-dynamic";

export async function GET() {
  const adminExists = await hasExistingAdmin();
  const tokenConfigured = Boolean(
    process.env.FIRST_ADMIN_BOOTSTRAP_TOKEN &&
      process.env.FIRST_ADMIN_BOOTSTRAP_TOKEN.trim().length >= 16
  );
  return NextResponse.json({
    needsBootstrap: !adminExists && tokenConfigured,
    adminExists,
  });
}

/**
 * POST /api/auth/bootstrap
 * One-time First-Admin Bootstrap Flow (A3):
 * Step 1 (action: "start"): Verifies FIRST_ADMIN_BOOTSTRAP_TOKEN, validates password strength,
 *   creates initial Organisation + Admin (or pending record) with forced MFA secret, returns enrollment challenge.
 * Step 2 (action: "confirm_mfa"): Verifies 6-digit TOTP code proving MFA app enrollment before enabling
 *   the Admin account and issuing the first Admin session.
 */
export async function POST(req: NextRequest) {
  try {
    const csrf = verifyCsrfProtection(req);
    if (!csrf.valid) {
      return NextResponse.json({ error: csrf.reason }, { status: 403 });
    }

    const ipRate = await enforceAuthIpRateLimit(req, "bootstrap", 10, 15 * 60 * 1000);
    if (!ipRate.allowed) {
      return NextResponse.json({ error: "Too many bootstrap attempts." }, { status: 429 });
    }

    if (await hasExistingAdmin()) {
      return NextResponse.json(
        { error: "BOOTSTRAP_ALREADY_COMPLETED", message: "An administrator account already exists." },
        { status: 409 }
      );
    }

    const body = await req.json();
    const action = body.action || "start";

    if (action === "start") {
      const { bootstrapToken, email, name, password, organisationName } = body as {
        bootstrapToken?: string;
        email?: string;
        name?: string;
        password?: string;
        organisationName?: string;
      };

      if (!verifyBootstrapToken(bootstrapToken)) {
        return NextResponse.json(
          { error: "INVALID_BOOTSTRAP_TOKEN", message: "Invalid or missing bootstrap token." },
          { status: 401 }
        );
      }

      if (!email || !name || !password || !organisationName) {
        return NextResponse.json(
          { error: "MISSING_FIELDS", message: "email, name, password, and organisationName are required." },
          { status: 400 }
        );
      }

      const strength = validatePasswordStrength(password);
      if (!strength.isValid) {
        return NextResponse.json(
          { error: "WEAK_PASSWORD", details: strength.errors },
          { status: 400 }
        );
      }

      const cleanEmail = email.toLowerCase().trim();
      const cleanOrgName = organisationName.trim();
      const cleanOrgSlug =
        cleanOrgName
          .toLowerCase()
          .replace(/[^a-z0-9]+/g, "-")
          .replace(/(^-|-$)/g, "") || "primary-org";
      const passwordHash = await hashPassword(password);
      const mfaSecret = generateBase32Secret(20);
      const dbConnected = await isDatabaseConnected();

      let userId: string;
      let organisationId: string;

      if (dbConnected) {
        const result = await prisma.$transaction(
          async (tx) => {
            const existing = await tx.$queryRaw<Array<{ exists: boolean }>>`SELECT sentinel_has_any_admin() AS "exists"`;
            if (existing[0]?.exists) {
              throw new Error("ADMIN_EXISTS");
            }

            const org = await tx.organisation.upsert({
              where: { slug: cleanOrgSlug },
              update: {},
              create: { name: cleanOrgName, slug: cleanOrgSlug },
            });

            await tx.$executeRaw`SELECT set_config('app.current_organisation_id', ${org.id}, true)`;

            const user = await tx.user.create({
              data: {
                email: cleanEmail,
                name: name.trim(),
                passwordHash,
                mfaEnabled: false, // Locked until MFA enrollment verification passes
                mfaSecret,
              },
            });

            await tx.membership.create({
              data: {
                userId: user.id,
                organisationId: org.id,
                role: Role.ADMIN,
              },
            });

            return { userId: user.id, organisationId: org.id };
          },
          { timeout: 20000, maxWait: 15000 }
        );

        userId = result.userId;
        organisationId = result.organisationId;
      } else {
        userId = `usr_boot_${Date.now()}`;
        organisationId = `org_boot_${cleanOrgSlug}`;
        memoryBootstrapPending.set(userId, {
          userId,
          email: cleanEmail,
          name: name.trim(),
          organisationId,
          organisationName: cleanOrgName,
          organisationSlug: cleanOrgSlug,
          mfaSecret,
        });
      }

      const enrollmentToken = await new SignJWT({
        userId,
        email: cleanEmail,
        name: name.trim(),
        organisationId,
        organisationName: cleanOrgName,
        organisationSlug: cleanOrgSlug,
        stage: "bootstrap_mfa_enroll",
      })
        .setProtectedHeader({ alg: "HS256" })
        .setJti(crypto.randomUUID())
        .setExpirationTime("10m")
        .sign(signingKey());

      const otpauthUrl = `otpauth://totp/SentinelDesk:${encodeURIComponent(cleanEmail)}?secret=${mfaSecret}&issuer=SentinelDesk`;

      return NextResponse.json({
        success: true,
        mfaEnrollmentRequired: true,
        enrollmentToken,
        mfaSecret,
        otpauthUrl,
        message: "Scan the secret in your authenticator app and confirm with a 6-digit code to activate the Admin account.",
      });
    }

    if (action === "confirm_mfa") {
      const { enrollmentToken, code } = body as { enrollmentToken?: string; code?: string };
      if (!enrollmentToken || !code) {
        return NextResponse.json(
          { error: "enrollmentToken and 6-digit code are required." },
          { status: 400 }
        );
      }

      let payload: Record<string, unknown>;
      try {
        const verified = await jwtVerify(enrollmentToken, signingKey());
        payload = verified.payload as Record<string, unknown>;
      } catch {
        return NextResponse.json({ error: "Enrollment token expired or invalid." }, { status: 401 });
      }

      if (payload.stage !== "bootstrap_mfa_enroll") {
        return NextResponse.json({ error: "Invalid enrollment token stage." }, { status: 400 });
      }

      const userId = payload.userId as string;
      const organisationId = payload.organisationId as string;
      const dbConnected = await isDatabaseConnected();
      let mfaSecret = "";

      if (dbConnected) {
        const user = await prisma.user.findUnique({ where: { id: userId } });
        mfaSecret = user?.mfaSecret || "";
      } else {
        mfaSecret = memoryBootstrapPending.get(userId)?.mfaSecret || "";
      }

      if (!mfaSecret || !verifyTotpCode(mfaSecret, code)) {
        return NextResponse.json(
          { error: "INVALID_MFA_CODE", message: "Invalid 6-digit MFA code. Enrollment incomplete." },
          { status: 401 }
        );
      }

      if (dbConnected) {
        await prisma.user.update({
          where: { id: userId },
          data: { mfaEnabled: true },
        });
      } else {
        markMemoryBootstrapped();
        memoryBootstrapPending.delete(userId);
      }

      await recordAuditEvent({
        organisationId,
        userId,
        userName: payload.name as string,
        action: "ORGANISATION_INITIALIZED",
        targetType: "USER",
        targetId: userId,
        details: { bootstrapCompleted: true, mfaEnrolled: true },
      });

      const sessionPayload: SessionPayload = {
        userId,
        email: payload.email as string,
        name: payload.name as string,
        organisationId,
        organisationName: payload.organisationName as string,
        organisationSlug: payload.organisationSlug as string,
        role: Role.ADMIN,
        sessionId: crypto.randomUUID(),
        isMfaVerified: true,
        sudoUntil: Math.floor(Date.now() / 1000) + 300,
      };

      const token = await createSessionToken(sessionPayload);
      const res = NextResponse.json({
        success: true,
        message: "First Administrator bootstrapped with mandatory MFA.",
        session: sessionPayload,
      });

      const cookieOpts = getSessionCookieOptions();
      res.cookies.set(cookieOpts.name, token, cookieOpts);
      return res;
    }

    return NextResponse.json({ error: "Unsupported bootstrap action." }, { status: 400 });
  } catch (error) {
    if ((error as Error).message === "ADMIN_EXISTS") {
      return NextResponse.json(
        { error: "BOOTSTRAP_ALREADY_COMPLETED", message: "An administrator account already exists." },
        { status: 409 }
      );
    }
    return NextResponse.json(
      { error: safePublicError(error, "Bootstrap failed.") },
      { status: 500 }
    );
  }
}
