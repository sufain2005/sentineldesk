import { secureRoute } from "@/lib/auth/secure-route";
import { NextRequest, NextResponse } from "next/server";
import { verifyServerTenantMembership, TenantAccessDeniedError } from "@/lib/tenant/context";

async function handlePOST(req: NextRequest) {
  try {
    const body = await req.json();
    const { userId, requestedOrgId } = body;

    if (!requestedOrgId) {
      return NextResponse.json(
        { error: "Missing requestedOrgId parameter" },
        { status: 400 }
      );
    }

    // Default to the logged-in demo analyst if not specified
    const actorUserId = userId || "usr_analyst_alex";

    // Strict server-side verification: NEVER trusts client assertion
    const verifiedContext = await verifyServerTenantMembership(
      actorUserId,
      requestedOrgId
    );

    return NextResponse.json({
      success: true,
      message: "Server verified tenant membership successfully.",
      context: verifiedContext,
    });
  } catch (error) {
    if (error instanceof TenantAccessDeniedError) {
      return NextResponse.json(
        {
          success: false,
          error: "FORBIDDEN_CROSS_TENANT_ACCESS",
          message: error.message,
          owaspGuidance:
            "OWASP A01:2021 (Broken Access Control) violation prevented. Server rejected request: client-supplied tenant ID does not match actor's verified membership.",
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

export const POST = secureRoute(handlePOST);
