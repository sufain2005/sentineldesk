import { secureRoute } from "@/lib/auth/secure-route";
import { NextRequest, NextResponse } from "next/server";

export const dynamic = "force-dynamic";
import { getTenantDashboardSummary, getTenantAlerts, getTenantEvents } from "@/lib/tenant/scoped-queries";
import { verifyServerTenantMembership, TenantAccessDeniedError } from "@/lib/tenant/context";

async function handleGET(req: NextRequest) {
  try {
    const { searchParams } = new URL(req.url);
    const orgId = searchParams.get("orgId") || "org_acme_corp";
    const userId = searchParams.get("userId") || "usr_analyst_alex";

    // Server-side membership verification
    await verifyServerTenantMembership(userId, orgId);

    // Run parallel tenant-scoped queries
    const [summaryRes, alertsRes, eventsRes] = await Promise.all([
      getTenantDashboardSummary(orgId),
      getTenantAlerts(orgId),
      getTenantEvents(orgId, { limit: 5 }),
    ]);

    return NextResponse.json({
      success: true,
      organisationId: orgId,
      isLiveDatabase: summaryRes.isLiveDatabase,
      summary: summaryRes.summary,
      recentAlerts: alertsRes.alerts.slice(0, 3),
      recentEvents: eventsRes.events.slice(0, 5),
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

    return NextResponse.json(
      { success: false, error: "Internal Server Error" },
      { status: 500 }
    );
  }
}

export const GET = secureRoute(handleGET);
