import { NextRequest, NextResponse } from "next/server";
import { verifyCsrfProtection } from "@/lib/auth/csrf";
import {
  requireSession,
  requireAdminSudo,
  UnauthorizedError,
  ForbiddenError,
} from "@/lib/auth/permissions";
import {
  listCorrelationRules,
  createCorrelationRule,
  updateCorrelationRule,
  CorrelationRuleType,
  CorrelationRuleDefinition,
} from "@/lib/detections/correlation";
import { Severity } from "@/types/security";

export const dynamic = "force-dynamic";

export async function GET(req: NextRequest) {
  try {
    const session = await requireSession(req);
    const rules = await listCorrelationRules(session.organisationId);
    return NextResponse.json({ success: true, rules });
  } catch (error) {
    if (error instanceof UnauthorizedError) {
      return NextResponse.json({ error: error.message }, { status: 401 });
    }
    return NextResponse.json({ error: "Failed to load correlation rules" }, { status: 500 });
  }
}

export async function POST(req: NextRequest) {
  try {
    const csrf = verifyCsrfProtection(req);
    if (!csrf.valid) {
      return NextResponse.json({ error: csrf.reason }, { status: 403 });
    }
    const session = await requireSession(req);
    requireAdminSudo(session);

    const body = await req.json();
    const {
      name,
      description,
      ruleType,
      definition,
      severity,
      mitreTechnique,
      mitreTactic,
      autoProposeAction,
      autoRun,
    } = body as {
      name: string;
      description?: string;
      ruleType: CorrelationRuleType;
      definition: CorrelationRuleDefinition;
      severity?: Severity;
      mitreTechnique?: string;
      mitreTactic?: string;
      autoProposeAction?: string | null;
      autoRun?: boolean;
    };

    const rule = await createCorrelationRule({
      organisationId: session.organisationId,
      userId: session.userId,
      userName: session.name,
      name,
      description: description || name,
      ruleType,
      definition,
      severity,
      mitreTechnique,
      mitreTactic,
      autoProposeAction,
      autoRun,
    });

    return NextResponse.json({ success: true, rule }, { status: 201 });
  } catch (error) {
    if (error instanceof UnauthorizedError) {
      return NextResponse.json({ error: error.message }, { status: 401 });
    }
    if (error instanceof ForbiddenError) {
      return NextResponse.json({ error: error.message }, { status: 403 });
    }
    return NextResponse.json(
      { error: (error as Error).message || "Failed to create rule" },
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
    const { ruleId, enabled, exceptIps, exceptAccounts, autoRun, autoProposeAction } = body as {
      ruleId?: string;
      enabled?: boolean;
      exceptIps?: string[];
      exceptAccounts?: string[];
      autoRun?: boolean;
      autoProposeAction?: string | null;
    };

    if (!ruleId) {
      return NextResponse.json({ error: "ruleId is required." }, { status: 400 });
    }

    const updated = await updateCorrelationRule({
      organisationId: session.organisationId,
      ruleId,
      userId: session.userId,
      userName: session.name,
      updates: { enabled, exceptIps, exceptAccounts, autoRun, autoProposeAction },
    });

    return NextResponse.json({ success: true, rule: updated });
  } catch (error) {
    if (error instanceof UnauthorizedError) {
      return NextResponse.json({ error: error.message }, { status: 401 });
    }
    if (error instanceof ForbiddenError) {
      return NextResponse.json({ error: error.message }, { status: 403 });
    }
    return NextResponse.json(
      { error: (error as Error).message || "Failed to update rule" },
      { status: 400 }
    );
  }
}
