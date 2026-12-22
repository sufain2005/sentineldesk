import { NextRequest, NextResponse } from "next/server";
import { verifyCsrfProtection } from "@/lib/auth/csrf";
import {
  requireSession,
  requireAdminSudo,
  UnauthorizedError,
  ForbiddenError,
} from "@/lib/auth/permissions";
import { getResponseSettings, updateResponseSettings } from "@/lib/response/actions";

export const dynamic = "force-dynamic";

export async function GET(req: NextRequest) {
  try {
    const session = await requireSession(req);
    const settings = await getResponseSettings(session.organisationId);
    return NextResponse.json({ success: true, settings });
  } catch (error) {
    if (error instanceof UnauthorizedError) {
      return NextResponse.json({ error: error.message }, { status: 401 });
    }
    return NextResponse.json({ error: "Failed to load response settings" }, { status: 500 });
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
    const {
      killSwitchEnabled,
      dryRunMode,
      maxBlockDurationHours,
      autoActionMaxPerHour,
      webhookUrl,
      revokeWebhookUrl,
    } = body as {
      killSwitchEnabled?: boolean;
      dryRunMode?: boolean;
      maxBlockDurationHours?: number;
      autoActionMaxPerHour?: number;
      webhookUrl?: string | null;
      revokeWebhookUrl?: string | null;
    };

    const settings = await updateResponseSettings({
      organisationId: session.organisationId,
      userId: session.userId,
      userName: session.name,
      killSwitchEnabled,
      dryRunMode,
      maxBlockDurationHours,
      autoActionMaxPerHour,
      webhookUrl,
      revokeWebhookUrl,
    });

    return NextResponse.json({ success: true, settings });
  } catch (error) {
    if (error instanceof UnauthorizedError) {
      return NextResponse.json({ error: error.message }, { status: 401 });
    }
    if (error instanceof ForbiddenError) {
      return NextResponse.json({ error: error.message }, { status: 403 });
    }
    return NextResponse.json(
      { error: (error as Error).message || "Failed to update response settings" },
      { status: 400 }
    );
  }
}
