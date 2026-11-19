import { prisma, isDatabaseConnected } from "@/lib/prisma";

export class TenantAccessDeniedError extends Error {
  constructor(message = "Forbidden: User is not an authorized member of this organisation") {
    super(message);
    this.name = "TenantAccessDeniedError";
  }
}

export interface TenantContext {
  userId: string;
  userEmail: string;
  userName: string;
  organisationId: string;
  organisationName: string;
  organisationSlug: string;
  role: "ADMIN" | "ANALYST";
}

// Demo organisations for prototype / development fallback
export const DEMO_ORGANISATIONS = [
  {
    id: "org_acme_corp",
    name: "Acme Corp (FinTech)",
    slug: "acme-corp",
  },
  {
    id: "org_cybershield",
    name: "CyberShield Logistics",
    slug: "cybershield",
  },
];

// Demo Analyst who belongs ONLY to Acme Corp by default
export const DEMO_ANALYST_USER = {
  id: "usr_analyst_alex",
  name: "Alex Chen",
  email: "alex.chen@sentineldesk.internal",
  authorizedOrgIds: ["org_acme_corp"], // Notice: NOT a member of org_cybershield!
};

/**
 * Server-side tenant verification.
 *
 * CRITICAL SECURITY PRINCIPLE:
 * We NEVER trust an organization ID provided by a client request directly.
 * The server verifies that the authenticated user possesses an active Membership
 * record in the database for the requested organisationId.
 */
export async function verifyServerTenantMembership(
  userId: string,
  requestedOrgId: string
): Promise<TenantContext> {
  const dbAvailable = await isDatabaseConnected();

  if (dbAvailable) {
    const membership = await prisma.membership.findUnique({
      where: {
        userId_organisationId: {
          userId,
          organisationId: requestedOrgId,
        },
      },
      include: {
        user: true,
        organisation: true,
      },
    });

    if (!membership) {
      throw new TenantAccessDeniedError(
        `Cross-Tenant Access Denied: User '${userId}' is not a verified member of organisation '${requestedOrgId}'.`
      );
    }

    return {
      userId: membership.user.id,
      userEmail: membership.user.email,
      userName: membership.user.name,
      organisationId: membership.organisation.id,
      organisationName: membership.organisation.name,
      organisationSlug: membership.organisation.slug,
      role: membership.role as "ADMIN" | "ANALYST",
    };
  }

  // Fallback demo validation (when PostgreSQL is not connected yet)
  if (userId === "usr_admin_morgan") {
    if (requestedOrgId !== "org_acme_corp") {
      throw new TenantAccessDeniedError(
        `Cross-Tenant Access Denied: Administrator 'Morgan Vance' is not an authorized member of '${requestedOrgId}'.`
      );
    }
    return {
      userId: "usr_admin_morgan",
      userEmail: "morgan.admin@sentineldesk.internal",
      userName: "Morgan Vance",
      organisationId: "org_acme_corp",
      organisationName: "Acme Corp (FinTech)",
      organisationSlug: "acme-corp",
      role: "ADMIN",
    };
  }

  if (userId === "usr_analyst_taylor") {
    if (requestedOrgId !== "org_cybershield") {
      throw new TenantAccessDeniedError(
        `Cross-Tenant Access Denied: Analyst 'Taylor Reed' is not an authorized member of '${requestedOrgId}'.`
      );
    }
    return {
      userId: "usr_analyst_taylor",
      userEmail: "taylor.reed@cybershield.logistics",
      userName: "Taylor Reed",
      organisationId: "org_cybershield",
      organisationName: "CyberShield Logistics",
      organisationSlug: "cybershield",
      role: "ANALYST",
    };
  }

  if (userId === "usr_analyst_alex" || !userId) {
    if (requestedOrgId !== "org_acme_corp") {
      throw new TenantAccessDeniedError(
        `Cross-Tenant Security Block: User 'Alex Chen' belongs to 'Acme Corp (FinTech)' and is FORBIDDEN from accessing '${requestedOrgId}'. Access blocked at the server boundary.`
      );
    }
    return {
      userId: "usr_analyst_alex",
      userEmail: "alex.chen@sentineldesk.internal",
      userName: "Alex Chen",
      organisationId: "org_acme_corp",
      organisationName: "Acme Corp (FinTech)",
      organisationSlug: "acme-corp",
      role: "ANALYST",
    };
  }

  const isAuthorized = DEMO_ANALYST_USER.authorizedOrgIds.includes(requestedOrgId);
  const org = DEMO_ORGANISATIONS.find((o) => o.id === requestedOrgId);

  if (!org || !isAuthorized) {
    throw new TenantAccessDeniedError(
      `Cross-Tenant Security Block: User '${DEMO_ANALYST_USER.name}' belongs to '${DEMO_ORGANISATIONS[0].name}' and is FORBIDDEN from accessing '${org ? org.name : requestedOrgId}'. Access blocked at the server boundary.`
    );
  }

  return {
    userId: DEMO_ANALYST_USER.id,
    userEmail: DEMO_ANALYST_USER.email,
    userName: DEMO_ANALYST_USER.name,
    organisationId: org.id,
    organisationName: org.name,
    organisationSlug: org.slug,
    role: "ANALYST",
  };
}
