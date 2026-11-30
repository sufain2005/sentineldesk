import { secureRoute } from "@/lib/auth/secure-route";
import { NextRequest, NextResponse } from "next/server";
import { verifyServerTenantMembership, TenantAccessDeniedError } from "@/lib/tenant/context";
import { getSystemHealthMetrics } from "@/lib/health/monitoring";

export const dynamic = "force-dynamic";

/**
 * GET /api/health
 * Returns comprehensive telemetry health, processing delay percentiles,
 * ingestion error metrics, database latency, and event source liveness.
 *
 * CRITICAL SOC INVARIANT:
 * Distinguishes "no suspicious events" from "the source stopped reporting".
 */
async function handleGET(req: NextRequest) {
  try {
    const { searchParams } = new URL(req.url);
    const orgId = searchParams.get("orgId") || "org_acme_corp";
    const userId = searchParams.get("userId") || "usr_analyst_alex";

    // Server-side tenant verification
    await verifyServerTenantMembership(userId, orgId);

    const metrics = await getSystemHealthMetrics(orgId);

    return NextResponse.json({
      success: true,
      organisationId: orgId,
      metrics,
    });
  } catch (error) {
    if (error instanceof TenantAccessDeniedError) {
      return NextResponse.json(
        { success: false, error: "FORBIDDEN_CROSS_TENANT", message: error.message },
        { status: 403 }
      );
    }

    return NextResponse.json(
      { success: false, error: "INTERNAL_ERROR", message: "Failed to collect health telemetry." },
      { status: 500 }
    );
  }
}

export const GET = secureRoute(handleGET);
