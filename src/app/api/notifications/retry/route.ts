import { secureRoute } from "@/lib/auth/secure-route";
import { NextRequest, NextResponse } from "next/server";
import { verifyServerTenantMembership, TenantAccessDeniedError } from "@/lib/tenant/context";
import { retryNotificationDelivery } from "@/lib/notifications/dispatcher";

export const dynamic = "force-dynamic";

/**
 * POST /api/notifications/retry
 * Retries a failed or retrying outbound notification delivery.
 * Increments attempt count and tracks delivery status.
 */
async function handlePOST(req: NextRequest) {
  try {
    const body = await req.json();
    const {
      orgId = "org_acme_corp",
      userId = "usr_analyst_alex",
      deliveryId,
    } = body;

    if (!deliveryId) {
      return NextResponse.json(
        { success: false, error: "MISSING_DELIVERY_ID", message: "deliveryId is required." },
        { status: 400 }
      );
    }

    // Verify tenant membership
    await verifyServerTenantMembership(userId, orgId);

    const delivery = await retryNotificationDelivery(deliveryId, orgId, userId);

    return NextResponse.json({
      success: true,
      organisationId: orgId,
      message: `Notification delivery retry initiated (Attempt ${delivery.attempts}/${delivery.maxAttempts}).`,
      delivery,
    });
  } catch (error: any) {
    if (error instanceof TenantAccessDeniedError) {
      return NextResponse.json(
        { success: false, error: "FORBIDDEN_CROSS_TENANT", message: error.message },
        { status: 403 }
      );
    }

    return NextResponse.json(
      {
        success: false,
        error: "RETRY_ERROR",
        message: error.message || "Failed to retry notification delivery.",
      },
      { status: 400 }
    );
  }
}

export const POST = secureRoute(handlePOST);
