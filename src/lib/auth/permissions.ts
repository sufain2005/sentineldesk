import { NextRequest } from "next/server";
import { Role } from "@prisma/client";
import { SessionPayload, SESSION_COOKIE_NAME, verifySessionToken } from "./session";
import { isSudoActive } from "./reauth";

export class UnauthorizedError extends Error {
  constructor(message = "Unauthorized: Authentication required.") {
    super(message);
    this.name = "UnauthorizedError";
  }
}

export class ForbiddenError extends Error {
  constructor(message = "Forbidden: Insufficient privileges.") {
    super(message);
    this.name = "ForbiddenError";
  }
}

/**
 * Extracts and verifies the session token from NextRequest cookies.
 */
export async function getSessionFromRequest(req: NextRequest): Promise<SessionPayload | null> {
  const token = req.cookies.get(SESSION_COOKIE_NAME)?.value;
  if (!token) return null;
  return verifySessionToken(token);
}

/**
 * Asserts that the request carries a valid, non-revoked session.
 */
export async function requireSession(req: NextRequest): Promise<SessionPayload> {
  const session = await getSessionFromRequest(req);
  if (!session) {
    throw new UnauthorizedError("Authentication required to access this endpoint.");
  }
  const { verifyServerTenantMembership } = await import("@/lib/tenant/context");
  const membership = await verifyServerTenantMembership(session.userId, session.organisationId);
  if (membership.role === "ADMIN" && !session.isMfaVerified) throw new ForbiddenError("MFA required");
  return { ...session, role: membership.role };
}

/**
 * Enforces role-based access control (RBAC).
 * Throws ForbiddenError if user does not hold one of the allowed roles.
 */
export function requireRole(session: SessionPayload, allowedRoles: Role[]): void {
  if (!allowedRoles.includes(session.role)) {
    throw new ForbiddenError(
      `Access Denied: Requires role [${allowedRoles.join(", ")}], but actor holds '${session.role}'.`
    );
  }
}

/**
 * Enforces strict multi-tenant boundary.
 * Guarantees an actor cannot query or mutate data for another organisation.
 */
export function requireTenantScope(session: SessionPayload, targetOrgId: string): void {
  if (session.organisationId !== targetOrgId) {
    throw new ForbiddenError(
      `Cross-Tenant Access Denied: User is bound to organisation '${session.organisationId}', attempted access to '${targetOrgId}'.`
    );
  }
}

/**
 * Enforces reauthentication for sensitive actions (e.g. key generation, role change).
 */
export function requireAdminSudo(session: SessionPayload): void {
  requireRole(session, [Role.ADMIN]);
  if (!isSudoActive(session)) {
    throw new ForbiddenError(
      "REAUTHENTICATION_REQUIRED: This sensitive action requires recent password confirmation (sudo mode)."
    );
  }
}
