import { secureRoute } from "@/lib/auth/secure-route";
import { NextRequest, NextResponse } from "next/server";
import { verifyServerTenantMembership, TenantAccessDeniedError } from "@/lib/tenant/context";
import { getTenantNotificationDeliveries } from "@/lib/notifications/dispatcher";

export const dynamic = "force-dynamic";

/**
 * GET /api/notifications/deliveries
 * Lists outbound notification deliveries for the current tenant.
 */
async function handleGET(req: NextRequest) {
  try {
    const { searchParams } = new URL(req.url);
    const orgId = searchParams.get("orgId") || "org_acme_corp";
    const userId = searchParams.get("userId") || "usr_analyst_alex";

    // Verify tenant membership
    await verifyServerTenantMembership(userId, orgId);

    const deliveries = await getTenantNotificationDeliveries(orgId, 50);

    return NextResponse.json({
      success: true,
      organisationId: orgId,
      count: deliveries.length,
      deliveries,
    });
  } catch (error) {
    if (error instanceof TenantAccessDeniedError) {
      return NextResponse.json(
        { success: false, error: "FORBIDDEN_CROSS_TENANT", message: error.message },
        { status: 403 }
      );
    }

    return NextResponse.json(
      { success: false, error: "INTERNAL_ERROR", message: "Failed to fetch notification deliveries." },
      { status: 500 }
    );
  }
}

export const GET = secureRoute(handleGET);
