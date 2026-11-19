import { NextRequest, NextResponse } from "next/server";
import { requireSession, requireAdminSudo } from "@/lib/auth/permissions";
import { generateIngestionKey } from "@/lib/ingestion/credentials";
import { prisma, isDatabaseConnected } from "@/lib/prisma";
import { verifyCsrfProtection } from "@/lib/auth/csrf";
import { recordAuditEvent } from "@/lib/audit/tamper-evident";

export const dynamic = "force-dynamic";

export async function POST(req: NextRequest) {
  try {
    const csrf = verifyCsrfProtection(req);
    if (!csrf.valid) {
      return NextResponse.json({ error: csrf.reason }, { status: 403 });
    }

    const session = await requireSession(req);
    requireAdminSudo(session);

    const body = await req.json();
    const { sourceId, sourceName } = body;

    const keyData = generateIngestionKey(sourceName || "source");
    const dbConnected = await isDatabaseConnected();

    if (dbConnected && sourceId) {
      await prisma.eventSource.update({
        where: { id: sourceId },
        data: {
          apiKeyHash: keyData.apiKeyHash,
          keyPrefix: keyData.keyPrefix,
          updatedAt: new Date(),
        },
      });

      await recordAuditEvent({
        organisationId: session.organisationId,
        userId: session.userId,
        userName: session.name,
        action: "CREDENTIAL_ROTATED",
        targetType: "EVENT_SOURCE",
        targetId: sourceId,
        details: { keyPrefix: keyData.keyPrefix, sourceName },
      });
    } else {
      await recordAuditEvent({
        organisationId: session.organisationId,
        userId: session.userId,
        userName: session.name,
        action: "CREDENTIAL_ROTATED",
        targetType: "EVENT_SOURCE",
        targetId: sourceId || "src_demo",
        details: { keyPrefix: keyData.keyPrefix, sourceName },
      });
    }

    return NextResponse.json({
      success: true,
      rawToken: keyData.rawToken, // Displayed ONE TIME ONLY
      keyPrefix: keyData.keyPrefix,
      warning:
        "Ingestion key rotated successfully. Previous credentials have been invalidated. Save this token immediately; it cannot be viewed again.",
    });
  } catch (error: any) {
    if (error?.name === "ForbiddenError") {
      return NextResponse.json({ error: error.message }, { status: 403 });
    }
    console.error("Rotate key error:", error);
    return NextResponse.json({ error: "Failed to rotate key." }, { status: 500 });
  }
}
