import { NextRequest, NextResponse } from "next/server";
import { getSessionFromRequest } from "@/lib/auth/permissions";

export const dynamic = "force-dynamic";

export async function GET(req: NextRequest) {
  try {
    const session = await getSessionFromRequest(req);
    if (!session) {
      return NextResponse.json({ authenticated: false, session: null });
    }

    return NextResponse.json({
      authenticated: true,
      session: {
        userId: session.userId,
        email: session.email,
        name: session.name,
        role: session.role,
        organisationId: session.organisationId,
        organisationName: session.organisationName,
        organisationSlug: session.organisationSlug,
        isMfaVerified: session.isMfaVerified,
        sudoActive: session.sudoUntil
          ? session.sudoUntil > Math.floor(Date.now() / 1000)
          : false,
      },
    });
  } catch (error) {
    console.error("Auth me error:", error);
    return NextResponse.json({ error: "Internal Server Error" }, { status: 500 });
  }
}
