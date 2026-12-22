import { NextRequest, NextResponse } from "next/server";
import { verifyCsrfProtection } from "@/lib/auth/csrf";
import {
  requireSession,
  requireAdminSudo,
  UnauthorizedError,
  ForbiddenError,
} from "@/lib/auth/permissions";
import {
  listResponseActions,
  proposeResponseAction,
  approveOrRejectResponseAction,
} from "@/lib/response/actions";

export const dynamic = "force-dynamic";

export async function GET(req: NextRequest) {
  try {
    const session = await requireSession(req);
    const actions = await listResponseActions(session.organisationId);
    return NextResponse.json({ success: true, actions });
  } catch (error) {
    if (error instanceof UnauthorizedError) {
      return NextResponse.json({ error: error.message }, { status: 401 });
    }
    return NextResponse.json({ error: "Failed to load response actions" }, { status: 500 });
  }
}

export async function POST(req: NextRequest) {
  try {
    const csrf = verifyCsrfProtection(req);
    if (!csrf.valid) {
      return NextResponse.json({ error: csrf.reason }, { status: 403 });
    }
    const session = await requireSession(req);
    // Analysts & Admins can propose actions; autoRun requires Admin + Sudo
    const body = await req.json();
    const { actionType, target, alertId, ruleId, reason, durationHours, autoRun } = body as {
      actionType?: string;
      target?: string;
      alertId?: string;
      ruleId?: string;
      reason?: string;
      durationHours?: number;
      autoRun?: boolean;
    };

    if (!actionType || !target) {
      return NextResponse.json({ error: "actionType and target are required." }, { status: 400 });
    }

    if (autoRun) {
      requireAdminSudo(session);
    }

    const action = await proposeResponseAction({
      organisationId: session.organisationId,
      actionType,
      target,
      alertId,
      ruleId,
      reason,
      durationHours,
      autoRun: Boolean(autoRun),
      actorUserId: session.userId,
      actorUserName: session.name,
    });

    return NextResponse.json({ success: true, action }, { status: 201 });
  } catch (error) {
    if (error instanceof UnauthorizedError) {
      return NextResponse.json({ error: error.message }, { status: 401 });
    }
    if (error instanceof ForbiddenError) {
      return NextResponse.json({ error: error.message }, { status: 403 });
    }
    return NextResponse.json(
      { error: (error as Error).message || "Failed to propose response action" },
      { status: 400 }
    );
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
    const { actionId, decision } = body as {
      actionId?: string;
      decision?: "APPROVE" | "REJECT";
    };

    if (!actionId || (decision !== "APPROVE" && decision !== "REJECT")) {
      return NextResponse.json(
        { error: "actionId and decision ('APPROVE' | 'REJECT') are required." },
        { status: 400 }
      );
    }

    const action = await approveOrRejectResponseAction({
      organisationId: session.organisationId,
      actionId,
      decision,
      userId: session.userId,
      userName: session.name,
    });

    return NextResponse.json({ success: true, action });
  } catch (error) {
    if (error instanceof UnauthorizedError) {
      return NextResponse.json({ error: error.message }, { status: 401 });
    }
    if (error instanceof ForbiddenError) {
      return NextResponse.json({ error: error.message }, { status: 403 });
    }
    return NextResponse.json(
      { error: (error as Error).message || "Failed to update response action" },
      { status: 400 }
    );
  }
}
