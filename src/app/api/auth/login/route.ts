import { NextRequest, NextResponse } from "next/server";
import crypto from "crypto";
import { checkLoginRateLimit, recordFailedLogin, resetLoginRateLimit } from "@/lib/auth/rate-limit";
import { consumeRateLimitBucket, extractClientIp } from "@/lib/auth/db-rate-limit";
import { safePublicError, constantTimeEqualStrings } from "@/lib/env";
import { verifyPassword, hashPassword } from "@/lib/auth/password";
import { createSessionToken, getSessionCookieOptions, SessionPayload } from "@/lib/auth/session";
import { verifyCsrfProtection } from "@/lib/auth/csrf";
import { prisma, isDatabaseConnected } from "@/lib/prisma";
import { Role } from "@prisma/client";
import { SignJWT } from "jose";

import { signingKey } from "@/lib/auth/secret";
import {
  guardPreAuthIpRateLimit,
  protectSentinelPublicEndpoint,
  readBoundedJsonBody,
} from "@/lib/firewall/self-protect";

// Initial demo accounts with precomputed hashes for development / fallback
const DEMO_ACCOUNTS = [
  {
    id: "usr_admin_morgan",
    email: "morgan.admin@sentineldesk.internal",
    name: "Morgan Vance",
    passwordPlain: "SentinelAdmin2026!",
    role: Role.ADMIN,
    organisationId: "org_acme_corp",
    organisationName: "Acme Corp (FinTech)",
    organisationSlug: "acme-corp",
    mfaEnabled: true,
    mfaSecret: "JBSWY3DPEHPK3PXP",
  },
  {
    id: "usr_analyst_alex",
    email: "alex.chen@sentineldesk.internal",
    name: "Alex Chen",
    passwordPlain: "SentinelAnalyst2026!",
    role: Role.ANALYST,
    organisationId: "org_acme_corp",
    organisationName: "Acme Corp (FinTech)",
    organisationSlug: "acme-corp",
    mfaEnabled: false,
    mfaSecret: null,
  },
  {
    id: "usr_analyst_taylor",
    email: "taylor.reed@cybershield.logistics",
    name: "Taylor Reed",
    passwordPlain: "CyberShield2026!",
    role: Role.ANALYST,
    organisationId: "org_cybershield",
    organisationName: "CyberShield Logistics",
    organisationSlug: "cybershield",
    mfaEnabled: false,
    mfaSecret: null,
  },
];

export async function POST(req: NextRequest) {
  try {
    // 1. CSRF Defense Check & Cheap Early Bounded Body/IP Guard
    const csrf = verifyCsrfProtection(req);
    if (!csrf.valid) {
      return NextResponse.json({ error: csrf.reason }, { status: 403 });
    }

    const preIpGuard = await guardPreAuthIpRateLimit(req, "auth_login", 30);
    if (preIpGuard) return preIpGuard;

    const fwGuard = await protectSentinelPublicEndpoint(req, { allowChallengeResponse: true });
    if (fwGuard) return fwGuard;

    const bounded = await readBoundedJsonBody(req, 16 * 1024);
    if (!bounded.ok) return bounded.response;
    const body = bounded.data as { email?: unknown; password?: unknown };
    const email = typeof body.email === "string" ? body.email : "";
    const password = typeof body.password === "string" ? body.password : "";

    if (!email || !password) {
      return NextResponse.json(
        { error: "Email and password are required." },
        { status: 400 }
      );
    }

    // 2. Check Login Rate Limiting (5 attempts / 15 mins per email & IP via DB-backed bucket)
    const clientIp = extractClientIp(req);
    const ipLimit = await consumeRateLimitBucket({
      key: `login:ip:${clientIp}`,
      limit: 20,
      windowMs: 15 * 60 * 1000,
    });
    if (!ipLimit.allowed) {
      return NextResponse.json(
        {
          error: "TOO_MANY_FAILED_ATTEMPTS",
          message: "Too many login attempts from this IP. Please try again later.",
          retryAfterSeconds: ipLimit.resetSeconds,
        },
        { status: 429 }
      );
    }

    const rateCheck = checkLoginRateLimit(email);
    if (!rateCheck.allowed) {
      return NextResponse.json(
        {
          error: "TOO_MANY_FAILED_ATTEMPTS",
          message: `Account temporarily locked due to repeated failed logins. Please try again in ${rateCheck.retryAfterSeconds} seconds.`,
          retryAfterSeconds: rateCheck.retryAfterSeconds,
        },
        { status: 429 }
      );
    }

    const dbConnected = await isDatabaseConnected();

    // 3. User Authentication Evaluation
    if (dbConnected) {
      const user = await prisma.user.findUnique({
        where: { email: email.toLowerCase().trim() },
      });

      if (!user) {
        const rate = recordFailedLogin(email);
        await protectSentinelPublicEndpoint(req, { outcomeHint: "FAILED" }).catch(() => {});
        return NextResponse.json(
          {
            error: "INVALID_CREDENTIALS",
            message: "Invalid email or password.",
            remainingAttempts: rate.remainingAttempts,
          },
          { status: 401 }
        );
      }

      let isPasswordValid = false;
      if (user.passwordHash) {
        isPasswordValid = await verifyPassword(password, user.passwordHash);
      } else if (process.env.NODE_ENV !== "production") {
        // Development-only demo account fallback when DB row has no passwordHash set
        const demo = DEMO_ACCOUNTS.find(
          (a) => a.email.toLowerCase() === email.toLowerCase().trim()
        );
        if (demo && constantTimeEqualStrings(demo.passwordPlain, password)) {
          isPasswordValid = true;
        }
      }

      if (!isPasswordValid) {
        const rate = recordFailedLogin(email);
        await protectSentinelPublicEndpoint(req, { outcomeHint: "FAILED" }).catch(() => {});
        return NextResponse.json(
          {
            error: "INVALID_CREDENTIALS",
            message: "Invalid email or password.",
            remainingAttempts: rate.remainingAttempts,
          },
          { status: 401 }
        );
      }

      resetLoginRateLimit(email);

      const memberships = await prisma.$queryRaw<
        Array<{
          organisationId: string;
          organisationName: string;
          organisationSlug: string;
          role: string;
        }>
      >`SELECT * FROM sentinel_list_memberships_for_user(${user.id})`;

      const primaryMembership = memberships[0];
      if (!primaryMembership) {
        return NextResponse.json(
          { error: "User is not assigned to any customer organisation." },
          { status: 403 }
        );
      }

      const role = primaryMembership.role as Role;
      const requiresMfa = user.mfaEnabled || role === Role.ADMIN;

      // Handle MFA step for Administrator
      if (requiresMfa) {
        const tempToken = await new SignJWT({
          userId: user.id,
          email: user.email,
          name: user.name,
          organisationId: primaryMembership.organisationId,
          organisationName: primaryMembership.organisationName,
          organisationSlug: primaryMembership.organisationSlug,
          role,
          stage: "mfa_pending",
        })
          .setProtectedHeader({ alg: "HS256" })
          .setJti(crypto.randomUUID())
          .setExpirationTime("5m")
          .sign(signingKey());

        return NextResponse.json({
          mfaRequired: true,
          tempToken,
          email: user.email,
          message: "Multi-Factor Authentication (MFA) required for Administrator account.",
        });
      }

      // Issue full session for Analyst
      const sessionId = crypto.randomUUID();
      const sessionPayload: SessionPayload = {
        userId: user.id,
        email: user.email,
        name: user.name,
        organisationId: primaryMembership.organisationId,
        organisationName: primaryMembership.organisationName,
        organisationSlug: primaryMembership.organisationSlug,
        role,
        sessionId,
        isMfaVerified: false,
      };

      const token = await createSessionToken(sessionPayload);
      const res = NextResponse.json({
        success: true,
        session: sessionPayload,
      });

      const cookieOpts = getSessionCookieOptions();
      res.cookies.set(cookieOpts.name, token, cookieOpts);

      return res;
    }

    // 4. In-Memory Demo Account Fallback (DISABLED in production)
    if (process.env.NODE_ENV === "production") {
      recordFailedLogin(email);
      return NextResponse.json(
        {
          error: "INVALID_CREDENTIALS",
          message: "Invalid email or password.",
        },
        { status: 401 }
      );
    }

    const demo = DEMO_ACCOUNTS.find(
      (a) => a.email.toLowerCase() === email.toLowerCase().trim()
    );

    if (!demo || demo.passwordPlain !== password) {
      const rate = recordFailedLogin(email);
      await protectSentinelPublicEndpoint(req, { outcomeHint: "FAILED" }).catch(() => {});
      return NextResponse.json(
        {
          error: "INVALID_CREDENTIALS",
          message: "Invalid email or password.",
          remainingAttempts: rate.remainingAttempts,
        },
        { status: 401 }
      );
    }

    resetLoginRateLimit(email);

    // If Admin, enforce MFA requirement
    if (demo.mfaEnabled || demo.role === Role.ADMIN) {
      const tempToken = await new SignJWT({
        userId: demo.id,
        email: demo.email,
        name: demo.name,
        organisationId: demo.organisationId,
        organisationName: demo.organisationName,
        organisationSlug: demo.organisationSlug,
        role: demo.role,
        stage: "mfa_pending",
      })
        .setProtectedHeader({ alg: "HS256" })
        .setJti(crypto.randomUUID())
          .setExpirationTime("5m")
        .sign(signingKey());

      return NextResponse.json({
        mfaRequired: true,
        tempToken,
        email: demo.email,
        message: "Multi-Factor Authentication (MFA) required for Administrator account.",
      });
    }

    // Issue full session
    const sessionId = crypto.randomUUID();
    const sessionPayload: SessionPayload = {
      userId: demo.id,
      email: demo.email,
      name: demo.name,
      organisationId: demo.organisationId,
      organisationName: demo.organisationName,
      organisationSlug: demo.organisationSlug,
      role: demo.role,
      sessionId,
      isMfaVerified: false,
    };

    const token = await createSessionToken(sessionPayload);
    const res = NextResponse.json({
      success: true,
      session: sessionPayload,
    });

    const cookieOpts = getSessionCookieOptions();
    res.cookies.set(cookieOpts.name, token, cookieOpts);

    return res;
  } catch (error) {
    console.error("Login endpoint error:", error);
    return NextResponse.json({ error: safePublicError(error, "Internal Server Error") }, { status: 500 });
  }
}
