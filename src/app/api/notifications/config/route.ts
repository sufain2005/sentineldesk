import { secureRoute } from "@/lib/auth/secure-route";
import { NextRequest, NextResponse } from "next/server";
import { verifyServerTenantMembership, TenantAccessDeniedError } from "@/lib/tenant/context";
import {
  getTenantNotificationConfig,
  updateTenantNotificationConfig,
} from "@/lib/notifications/dispatcher";

export const dynamic = "force-dynamic";

/**
 * GET /api/notifications/config
 * Retrieves tenant notification configuration.
 * RESTRICTED: Authorised ADMIN role only.
 */
async function handleGET(req: NextRequest) {
  try {
    const { searchParams } = new URL(req.url);
    const orgId = searchParams.get("orgId") || "org_acme_corp";
    const userId = searchParams.get("userId") || "usr_admin_morgan";

    // 1. Verify server tenant membership
    const membership = await verifyServerTenantMembership(userId, orgId);

    // 2. Restrict notification configuration to authorised ADMIN users
    if (membership.role !== "ADMIN") {
      return NextResponse.json(
        {
          success: false,
          error: "FORBIDDEN_ROLE_RESTRICTED",
          message: "Access Denied: Only organization administrators can inspect or configure alert notification settings.",
        },
        { status: 403 }
      );
    }

    const config = await getTenantNotificationConfig(orgId);

    return NextResponse.json({
      success: true,
      organisationId: orgId,
      config,
    });
  } catch (error) {
    if (error instanceof TenantAccessDeniedError) {
      return NextResponse.json(
        { success: false, error: "FORBIDDEN_CROSS_TENANT", message: error.message },
        { status: 403 }
      );
    }

    return NextResponse.json(
      { success: false, error: "INTERNAL_ERROR", message: "Failed to retrieve notification configuration." },
      { status: 500 }
    );
  }
}

/**
 * POST /api/notifications/config
 * Updates tenant notification configuration (recipient, severity threshold, enabled).
 * RESTRICTED: Authorised ADMIN role only.
 * Logs append-only tamper-evident audit record.
 */
async function handlePOST(req: NextRequest) {
  try {
    const body = await req.json();
    const {
      orgId = "org_acme_corp",
      userId = "usr_admin_morgan",
      updates,
    } = body;

    if (!updates) {
      return NextResponse.json(
        { success: false, error: "MISSING_UPDATES", message: "Notification updates payload required." },
        { status: 400 }
      );
    }

    // 1. Verify server tenant membership
    const membership = await verifyServerTenantMembership(userId, orgId);

    // 2. Restrict modification to authorised ADMIN users
    if (membership.role !== "ADMIN") {
      return NextResponse.json(
        {
          success: false,
          error: "FORBIDDEN_ROLE_RESTRICTED",
          message: "Access Denied: Only organization administrators are permitted to alter alert dispatch configuration.",
        },
        { status: 403 }
      );
    }

    const ipAddress = req.headers.get("x-forwarded-for") || "127.0.0.1";
    const config = await updateTenantNotificationConfig(orgId, updates, userId, ipAddress);

    return NextResponse.json({
      success: true,
      organisationId: orgId,
      message: "Notification configuration successfully updated and recorded in audit history.",
      config,
    });
  } catch (error: any) {
    if (error instanceof TenantAccessDeniedError) {
      return NextResponse.json(
        { success: false, error: "FORBIDDEN_CROSS_TENANT", message: error.message },
        { status: 403 }
      );
    }

    return NextResponse.json(
      {
        success: false,
        error: "NOTIFICATION_CONFIG_ERROR",
        message: error.message || "Failed to update notification configuration.",
      },
      { status: 400 }
    );
  }
}

export const GET = secureRoute(handleGET);

export const POST = secureRoute(handlePOST);
