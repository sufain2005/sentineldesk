import net from "net";
import { NextRequest, NextResponse } from "next/server";
import {
  requireSession,
  requireTenantScope,
  UnauthorizedError,
  ForbiddenError,
} from "@/lib/auth/permissions";
import {
  getFirewallIpTimeline,
  queryFirewallHistory,
} from "@/lib/firewall/history";

export const dynamic = "force-dynamic";

/**
 * GET /api/firewall/history
 * Returns tenant-scoped live/historical firewall decisions, charts/analytics,
 * top offenders, pending permanent-block recommendations, and optional per-IP forensic timeline.
 * All authenticated tenant roles (Admin & Analyst) may view; never trusts client orgId override.
 */
export async function GET(req: NextRequest) {
  try {
    const { guardPreAuthIpRateLimit } = await import("@/lib/firewall/self-protect");
    const preGuard = await guardPreAuthIpRateLimit(req, "fw_history", 120);
    if (preGuard) return preGuard;
    const session = await requireSession(req);
    const { searchParams } = new URL(req.url);
    const requestedOrgId = searchParams.get("orgId");
    if (requestedOrgId) {
      requireTenantScope(session, requestedOrgId);
    }

    const timelineIp = searchParams.get("timelineIp")?.trim() || null;
    if (timelineIp && net.isIP(timelineIp) === 0) {
      return NextResponse.json(
        { error: "INVALID_IP", message: "timelineIp must be a valid IPv4 or IPv6 address." },
        { status: 400 }
      );
    }

    const hoursParam = searchParams.get("hours");
    const limitParam = searchParams.get("limit");
    const history = await queryFirewallHistory(session.organisationId, {
      from: searchParams.get("from"),
      to: searchParams.get("to"),
      hours: hoursParam ? Number(hoursParam) : undefined,
      ip: searchParams.get("ip"),
      action: searchParams.get("action"),
      reason: searchParams.get("reason"),
      sourceId: searchParams.get("sourceId"),
      alertId: searchParams.get("alertId"),
      limit: limitParam ? Number(limitParam) : 200,
    });

    const timeline = timelineIp
      ? await getFirewallIpTimeline(session.organisationId, timelineIp)
      : null;

    return NextResponse.json({
      success: true,
      organisationId: session.organisationId,
      ...history,
      timeline,
    });
  } catch (error) {
    if (error instanceof UnauthorizedError) {
      return NextResponse.json({ error: error.message }, { status: 401 });
    }
    if (error instanceof ForbiddenError) {
      return NextResponse.json({ error: error.message }, { status: 403 });
    }
    console.error("Firewall history GET error:", error);
    return NextResponse.json(
      { error: "Failed to load adaptive firewall history." },
      { status: 500 }
    );
  }
}
