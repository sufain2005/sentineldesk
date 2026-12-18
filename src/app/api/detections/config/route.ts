import { NextRequest, NextResponse } from "next/server";
import { verifyCsrfProtection } from "@/lib/auth/csrf";
import {
  requireSession,
  requireAdminSudo,
  UnauthorizedError,
  ForbiddenError,
} from "@/lib/auth/permissions";
import {
  getTenantDetectionConfig,
  updateTenantDetectionConfig,
} from "@/lib/detections/tenant-config";

export const dynamic = "force-dynamic";

export async function GET(req: NextRequest) {
  try {
    const session = await requireSession(req);
    const config = await getTenantDetectionConfig(session.organisationId);
    return NextResponse.json({ success: true, config });
  } catch (error) {
    if (error instanceof UnauthorizedError) {
      return NextResponse.json({ error: error.message }, { status: 401 });
    }
    return NextResponse.json({ error: "Failed to fetch detection config" }, { status: 500 });
  }
}

export async function PATCH(req: NextRequest) {
  try {
    const csrf = verifyCsrfProtection(req);
    if (!csrf.valid) {
      return NextResponse.json({ error: csrf.reason }, { status: 403 });
    }

    const session = await requireSession(req);
    requireAdminSudo(session);

    const body = await req.json();
    const updated = await updateTenantDetectionConfig({
      organisationId: session.organisationId,
      userId: session.userId,
      userName: session.name,
      updates: body,
    });

    return NextResponse.json({ success: true, config: updated });
  } catch (error) {
    if (error instanceof UnauthorizedError) {
      return NextResponse.json({ error: error.message }, { status: 401 });
    }
    if (error instanceof ForbiddenError) {
      return NextResponse.json({ error: error.message }, { status: 403 });
    }
    return NextResponse.json({ error: "Failed to update detection config" }, { status: 500 });
  }
}
