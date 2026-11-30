import { SignJWT, jwtVerify } from "jose";
import { cookies } from "next/headers";
import { prisma, isDatabaseConnected } from "@/lib/prisma";
import { Role } from "@prisma/client";

export const SESSION_COOKIE_NAME = "sentinel_session";
export const SESSION_MAX_AGE_SECONDS = 60 * 60 * 2; // 2 hours
export const SUDO_MAX_AGE_SECONDS = 60 * 5; // 5 minutes for sensitive action reauthentication

import { signingKey } from "@/lib/auth/secret";

export interface SessionPayload {
  userId: string;
  email: string;
  name: string;
  organisationId: string;
  organisationName: string;
  organisationSlug: string;
  role: Role;
  sessionId: string;
  isMfaVerified: boolean;
  sudoUntil?: number; // Epoch timestamp (seconds) until re-auth is valid
}

// In-memory revocation cache for instant lookup / offline mode
const memoryRevocations = new Set<string>();

/**
 * Creates and cryptographically signs a session JWT using jose (HS256).
 */
export async function createSessionToken(payload: SessionPayload): Promise<string> {
  return new SignJWT({ ...payload })
    .setProtectedHeader({ alg: "HS256" })
    .setIssuedAt()
    .setExpirationTime(`${SESSION_MAX_AGE_SECONDS}s`)
    .sign(signingKey());
}

/**
 * Verifies a session JWT and checks against the revocation list.
 */
export async function verifySessionToken(token: string): Promise<SessionPayload | null> {
  try {
    const { payload } = await jwtVerify(token, signingKey(), {
      algorithms: ["HS256"],
    });

    const raw = payload as Record<string, unknown>;
    if (raw.stage === "mfa_pending" || typeof raw.sessionId !== "string" || !raw.sessionId) {
      return null;
    }

    if (typeof raw.userId !== "string" || typeof raw.organisationId !== "string" || !["ADMIN", "ANALYST"].includes(String(raw.role)) || typeof raw.exp !== "number") return null;
    const session = payload as unknown as SessionPayload;

    // Check if session ID has been revoked
    if (session.sessionId) {
      if (memoryRevocations.has(session.sessionId)) {
        return null;
      }

      const dbConnected = await isDatabaseConnected();
      if (dbConnected) {
        const revoked = await prisma.sessionRevocation.findUnique({
          where: { sessionId: session.sessionId },
        });
        if (revoked) {
          memoryRevocations.add(session.sessionId);
          return null;
        }
      }
    }

    return session;
  } catch {
    return null;
  }
}

/**
 * Revokes a session so it cannot be used again even before its JWT expiry.
 */
export async function revokeSession(sessionId: string, userId: string): Promise<void> {
  memoryRevocations.add(sessionId);

  const dbConnected = await isDatabaseConnected();
  if (dbConnected) {
    try {
      await prisma.sessionRevocation.create({
        data: {
          sessionId,
          userId,
          expiresAt: new Date(Date.now() + SESSION_MAX_AGE_SECONDS * 1000),
        },
      });
    } catch {
      // Ignore unique violation if already revoked
    }
  }
}

/**
 * Retrieves the current session from incoming request cookies.
 */
export async function getServerSession(): Promise<SessionPayload | null> {
  const cookieStore = cookies();
  const token = cookieStore.get(SESSION_COOKIE_NAME)?.value;
  if (!token) return null;
  return verifySessionToken(token);
}

/**
 * Cookie options configured for maximum transport security.
 */
export function getSessionCookieOptions() {
  const isProd = process.env.NODE_ENV === "production";
  return {
    name: SESSION_COOKIE_NAME,
    httpOnly: true, // Shields cookie from XSS scripts
    secure: isProd, // Requires HTTPS in production
    sameSite: "strict" as const, // Prevents CSRF cross-origin leakage
    path: "/",
    maxAge: SESSION_MAX_AGE_SECONDS,
  };
}
