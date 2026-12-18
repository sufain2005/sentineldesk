import { NextRequest, NextResponse } from "next/server";
import { verifyCsrfProtection } from "@/lib/auth/csrf";
import { requireSession, UnauthorizedError } from "@/lib/auth/permissions";
import { prisma, isDatabaseConnected } from "@/lib/prisma";
import { memoryStore } from "@/lib/detection/memory-store";
import { generateAdvisoryAiTriage, isAiTriageEnabled } from "@/lib/ai/triage";
import { Severity } from "@/types/security";

export const dynamic = "force-dynamic";

export async function POST(
  req: NextRequest,
  { params }: { params: { id: string } }
) {
  try {
    const csrf = verifyCsrfProtection(req);
    if (!csrf.valid) {
      return NextResponse.json({ error: csrf.reason }, { status: 403 });
    }

    const session = await requireSession(req);

    if (!isAiTriageEnabled()) {
      return NextResponse.json(
        {
          error: "AI_TRIAGE_DISABLED",
          message: "AI-assisted triage is disabled (AI_TRIAGE_ENABLED=false).",
        },
        { status: 503 }
      );
    }

    const alertId = params.id;
    const dbConnected = await isDatabaseConnected();

    if (dbConnected) {
      const alert = await prisma.securityAlert.findFirst({
        where: { id: alertId, organisationId: session.organisationId },
        include: { events: { orderBy: { occurredAt: "asc" }, take: 10 } },
      });
      if (!alert) {
        return NextResponse.json({ error: "Alert not found." }, { status: 404 });
      }

      const summary = await generateAdvisoryAiTriage({
        alert: {
          id: alert.id,
          title: alert.title,
          description: alert.description,
          severity: alert.severity as Severity,
          detectionRule: alert.detectionRule,
          mitreTechnique: alert.mitreTechnique,
          account: alert.account,
          source: alert.source,
        },
        events: alert.events.map((e) => ({
          eventType: e.eventType as any,
          sourceIp: e.sourceIp,
          action: e.action,
          userAgent: e.userAgent || undefined,
          timestamp: e.occurredAt.toISOString(),
          metadata: (e.metadata as Record<string, unknown> | null) as any,
        })),
      });

      return NextResponse.json({ success: true, triage: summary });
    }

    const memAlert = memoryStore.getAlertById(alertId, session.organisationId);
    if (!memAlert) {
      return NextResponse.json({ error: "Alert not found." }, { status: 404 });
    }

    const summary = await generateAdvisoryAiTriage({
      alert: memAlert,
      events: memAlert.events || [],
    });

    return NextResponse.json({ success: true, triage: summary });
  } catch (error) {
    if (error instanceof UnauthorizedError) {
      return NextResponse.json({ error: error.message }, { status: 401 });
    }
    return NextResponse.json(
      { error: (error as Error).message || "AI triage failed" },
      { status: 500 }
    );
  }
}
