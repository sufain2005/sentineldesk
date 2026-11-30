import { secureRoute } from "@/lib/auth/secure-route";
import { NextRequest, NextResponse } from "next/server";
import { addIncidentNote } from "@/lib/incidents/lifecycle";
import { verifyServerTenantMembership, TenantAccessDeniedError } from "@/lib/tenant/context";

export const dynamic = "force-dynamic";

interface RouteContext {
  params: { id: string };
}

/**
 * POST /api/alerts/[id]/notes
 * Adds a timestamped investigation note to an incident alert.
 */
async function handlePOST(req: NextRequest, { params }: RouteContext) {
  try {
    const alertId = params.id;
    const body = await req.json();
    const {
      orgId = "org_acme_corp",
      content,
      userId = "usr_analyst_alex",
      userName = "Alex Chen",
    } = body;

    // Server-side tenant membership verification
    await verifyServerTenantMembership(userId, orgId);

    const note = await addIncidentNote({
      alertId,
      organisationId: orgId,
      content,
      userId,
      userName,
    });

    return NextResponse.json({ success: true, note }, { status: 201 });
  } catch (error: any) {
    if (error instanceof TenantAccessDeniedError) {
      return NextResponse.json(
        { success: false, error: "FORBIDDEN", message: error.message },
        { status: 403 }
      );
    }

    return NextResponse.json(
      { success: false, error: error?.message || "Failed to add investigation note" },
      { status: 400 }
    );
  }
}

export const POST = secureRoute(handlePOST);
