import { NextRequest, NextResponse } from "next/server";
import { verifyCsrfProtection } from "@/lib/auth/csrf";
import {
  requireSession,
  requireRole,
  UnauthorizedError,
  ForbiddenError,
} from "@/lib/auth/permissions";
import { Role } from "@prisma/client";
import {
  dryRunCorrelationRule,
  CorrelationRuleType,
  CorrelationRuleDefinition,
} from "@/lib/detections/correlation";
import { Severity } from "@/types/security";

export const dynamic = "force-dynamic";

export async function POST(req: NextRequest) {
  try {
    const csrf = verifyCsrfProtection(req);
    if (!csrf.valid) {
      return NextResponse.json({ error: csrf.reason }, { status: 403 });
    }
    const session = await requireSession(req);
    requireRole(session, [Role.ADMIN]);

    const body = await req.json();
    const {
      name,
      ruleType,
      definition,
      severity,
      mitreTechnique,
      from,
      to,
    } = body as {
      name: string;
      ruleType: CorrelationRuleType;
      definition: CorrelationRuleDefinition;
      severity?: Severity;
      mitreTechnique?: string;
      from?: string;
      to?: string;
    };

    const toDate = to ? new Date(to) : new Date();
    const fromDate = from ? new Date(from) : new Date(toDate.getTime() - 24 * 60 * 60 * 1000);

    const preview = await dryRunCorrelationRule({
      organisationId: session.organisationId,
      rule: {
        name: name || "Dry Run Preview",
        ruleType,
        definition,
        severity: severity || "HIGH",
        mitreTechnique: mitreTechnique || null,
      },
      from: fromDate,
      to: toDate,
    });

    return NextResponse.json({ success: true, dryRun: true, ...preview });
  } catch (error) {
    if (error instanceof UnauthorizedError) {
      return NextResponse.json({ error: error.message }, { status: 401 });
    }
    if (error instanceof ForbiddenError) {
      return NextResponse.json({ error: error.message }, { status: 403 });
    }
    return NextResponse.json(
      { error: (error as Error).message || "Dry run failed" },
      { status: 400 }
    );
  }
}
