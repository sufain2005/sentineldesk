import { NextRequest, NextResponse } from "next/server";
import { requireSession, UnauthorizedError } from "@/lib/auth/permissions";
import { getTopSuspiciousIps } from "@/lib/ip/intelligence";

export const dynamic = "force-dynamic";

export async function GET(req: NextRequest) {
  try {
    const session = await requireSession(req);
    const ips = await getTopSuspiciousIps(session.organisationId);
    return NextResponse.json({
      success: true,
      organisationId: session.organisationId,
      ips,
    });
  } catch (error) {
    if (error instanceof UnauthorizedError) {
      return NextResponse.json({ error: error.message }, { status: 401 });
    }
    return NextResponse.json({ error: "Failed to load IP intelligence" }, { status: 500 });
  }
}
