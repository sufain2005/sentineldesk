import { NextRequest, NextResponse } from "next/server";
import {
  requireSession,
  requireTenantScope,
  UnauthorizedError,
  ForbiddenError,
} from "@/lib/auth/permissions";
import { exportFirewallHistoryCsv } from "@/lib/firewall/history";

export const dynamic = "force-dynamic";

/**
 * GET /api/firewall/export
 * Formula-injection-safe CSV export of filtered Adaptive Firewall history.
 * Strictly tenant-scoped and recorded in tamper-evident AuditRecord history.
 */
export async function GET(req: NextRequest) {
  try {
    const { guardPreAuthIpRateLimit } = await import("@/lib/firewall/self-protect");
    const preGuard = await guardPreAuthIpRateLimit(req, "fw_export", 30);
    if (preGuard) return preGuard;
    const session = await requireSession(req);
    const { searchParams } = new URL(req.url);
    const requestedOrgId = searchParams.get("orgId");
    if (requestedOrgId) {
      requireTenantScope(session, requestedOrgId);
    }

    const hoursParam = searchParams.get("hours");
    const { csv } = await exportFirewallHistoryCsv({
      organisationId: session.organisationId,
      userId: session.userId,
      userName: session.name,
      filters: {
        from: searchParams.get("from"),
        to: searchParams.get("to"),
        hours: hoursParam ? Number(hoursParam) : undefined,
        ip: searchParams.get("ip"),
        action: searchParams.get("action"),
        reason: searchParams.get("reason"),
        sourceId: searchParams.get("sourceId"),
        alertId: searchParams.get("alertId"),
      },
    });

    return new NextResponse(csv, {
      status: 200,
      headers: {
        "Content-Type": "text/csv; charset=utf-8",
        "Content-Disposition": `attachment; filename="sentinel_firewall_${session.organisationSlug}_${Date.now()}.csv"`,
        "Cache-Control": "no-store",
      },
    });
  } catch (error) {
    if (error instanceof UnauthorizedError) {
      return NextResponse.json({ error: error.message }, { status: 401 });
    }
    if (error instanceof ForbiddenError) {
      return NextResponse.json({ error: error.message }, { status: 403 });
    }
    console.error("Firewall CSV export error:", error);
    return NextResponse.json(
      { error: "Failed to export firewall history CSV." },
      { status: 500 }
    );
  }
}
