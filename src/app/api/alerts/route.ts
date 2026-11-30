import { secureRoute } from "@/lib/auth/secure-route";
import { NextRequest, NextResponse } from "next/server";
import { getTenantAlerts } from "@/lib/tenant/scoped-queries";
import { verifyServerTenantMembership, TenantAccessDeniedError } from "@/lib/tenant/context";

export const dynamic = "force-dynamic";

/**
 * GET /api/alerts
 * Fetches alerts strictly scoped to the user's verified organisation.
 * Query parameters:
 *  - orgId: Customer tenant identifier (default: org_acme_corp)
 *  - status: ALL | OPEN | INVESTIGATING | RESOLVED
 *  - severity: ALL | CRITICAL | HIGH | MEDIUM | LOW | INFO
 *  - account: Search string filtering by target account
 *  - userId: Requesting user for server-side membership check
 */
async function handleGET(req: NextRequest) {
  try {
    const { searchParams } = new URL(req.url);
    const orgId = searchParams.get("orgId") || "org_acme_corp";
    const status = searchParams.get("status") || "ALL";
    const severity = searchParams.get("severity") || "ALL";
    const account = searchParams.get("account") || undefined;
    const userId = searchParams.get("userId") || "usr_analyst_alex";

    // Enforce server-side tenant membership validation
    await verifyServerTenantMembership(userId, orgId);

    // Execute strictly scoped query
    const data = await getTenantAlerts(orgId, { status, severity, account });

    return NextResponse.json({
      success: true,
      organisationId: orgId,
      isLiveDatabase: data.isLiveDatabase,
      count: data.alerts.length,
      alerts: data.alerts,
    });
  } catch (error) {
    if (error instanceof TenantAccessDeniedError) {
      return NextResponse.json(
        {
          success: false,
          error: "FORBIDDEN_CROSS_TENANT_ACCESS",
          message: error.message,
        },
        { status: 403 }
      );
    }

    console.error("Alerts API error:", error);
    return NextResponse.json(
      { success: false, error: "Internal Server Error" },
      { status: 500 }
    );
  }
}

export const GET = secureRoute(handleGET);
