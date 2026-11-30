import { secureRoute } from "@/lib/auth/secure-route";
import { NextRequest, NextResponse } from "next/server";
import { prisma, isDatabaseConnected } from "@/lib/prisma";
import { recordAuditEvent } from "@/lib/audit/tamper-evident";
import { verifyServerTenantMembership, TenantAccessDeniedError } from "@/lib/tenant/context";
import {
  requireSession,
  requireAdminSudo,
  UnauthorizedError,
  ForbiddenError,
} from "@/lib/auth/permissions";
import { verifyCsrfProtection } from "@/lib/auth/csrf";
import { Role } from "@prisma/client";

export const dynamic = "force-dynamic";

/**
 * POST /api/tenant/users/role
 * Admin-restricted endpoint to promote or adjust a user's role.
 * Logs an append-only audit record for role changes.
 */
async function handlePOST(req: NextRequest) {
  try {
    const csrf = verifyCsrfProtection(req);
    if (!csrf.valid) {
      return NextResponse.json({ success: false, error: csrf.reason }, { status: 403 });
    }

    const session = await requireSession(req);
    requireAdminSudo(session);

    const orgId = session.organisationId;
    const adminUserId = session.userId;
    const adminUserName = session.name;

    // Verify requesting admin's membership
    await verifyServerTenantMembership(adminUserId, orgId);

    const body = await req.json();
    const { targetUserId, newRole } = body;

    if (!targetUserId || !newRole) {
      return NextResponse.json(
        { success: false, error: "MISSING_FIELDS", message: "targetUserId and newRole are required." },
        { status: 400 }
      );
    }

    if (!["ADMIN", "ANALYST"].includes(newRole)) {
      return NextResponse.json(
        { success: false, error: "INVALID_ROLE", message: "Role must be ADMIN or ANALYST." },
        { status: 400 }
      );
    }

    const dbConnected = await isDatabaseConnected();

    if (dbConnected) {
      // Find existing membership
      const membership = await prisma.membership.findFirst({
        where: { userId: targetUserId, organisationId: orgId },
        include: { user: true },
      });

      if (!membership) {
        return NextResponse.json(
          { success: false, error: "USER_NOT_IN_TENANT", message: "User is not a member of this organisation." },
          { status: 404 }
        );
      }

      const previousRole = membership.role;

      await prisma.membership.update({
        where: { id: membership.id },
        data: { role: newRole as Role },
      });

      // Log append-only audit record
      await recordAuditEvent({
        organisationId: orgId,
        userId: adminUserId,
        userName: adminUserName,
        action: "USER_ROLE_CHANGED",
        targetType: "USER",
        targetId: targetUserId,
        details: {
          targetUserEmail: membership.user.email,
          previousRole,
          newRole,
        },
      });

      return NextResponse.json({
        success: true,
        message: `Role for ${membership.user.email} updated to ${newRole}.`,
        previousRole,
        newRole,
      });
    }

    // In-memory fallback
    await recordAuditEvent({
      organisationId: orgId,
      userId: adminUserId,
      userName: adminUserName,
      action: "USER_ROLE_CHANGED",
      targetType: "USER",
      targetId: targetUserId,
      details: {
        targetUserId,
        newRole,
      },
    });

    return NextResponse.json({
      success: true,
      message: `Role for user updated to ${newRole} (In-Memory).`,
      newRole,
    });
  } catch (error) {
    if (error instanceof UnauthorizedError) {
      return NextResponse.json(
        { success: false, error: "UNAUTHORIZED", message: error.message },
        { status: 401 }
      );
    }

    if (error instanceof ForbiddenError || error instanceof TenantAccessDeniedError) {
      return NextResponse.json(
        { success: false, error: "FORBIDDEN", message: error.message },
        { status: 403 }
      );
    }

    return NextResponse.json(
      { success: false, error: "Failed to update user role" },
      { status: 500 }
    );
  }
}

export const POST = secureRoute(handlePOST);
