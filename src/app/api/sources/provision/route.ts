import { secureRoute } from "@/lib/auth/secure-route";
import { NextRequest, NextResponse } from "next/server";
import {
  requireSession,
  requireAdminSudo,
  UnauthorizedError,
  ForbiddenError,
} from "@/lib/auth/permissions";
import { generateIngestionKey, registerMemorySource } from "@/lib/ingestion/credentials";
import { prisma, isDatabaseConnected } from "@/lib/prisma";
import { verifyCsrfProtection } from "@/lib/auth/csrf";
import { recordAuditEvent } from "@/lib/audit/tamper-evident";

export const dynamic = "force-dynamic";

async function handlePOST(req: NextRequest) {
  try {
    const csrf = verifyCsrfProtection(req);
    if (!csrf.valid) {
      return NextResponse.json({ error: csrf.reason }, { status: 403 });
    }

    const session = await requireSession(req);
    // Requires ADMIN role + active Sudo Reauthentication
    requireAdminSudo(session);

    const body = await req.json();
    const { name, type } = body;

    if (!name || !type) {
      return NextResponse.json(
        { error: "Source 'name' and 'type' are required." },
        { status: 400 }
      );
    }

    const keyData = generateIngestionKey(name);
    const dbConnected = await isDatabaseConnected();

    if (dbConnected) {
      const source = await prisma.eventSource.create({
        data: {
          organisationId: session.organisationId,
          name: name.trim(),
          type: type.trim().toUpperCase(),
          apiKeyHash: keyData.apiKeyHash,
          keyPrefix: keyData.keyPrefix,
          status: "ACTIVE",
          lastHeartbeat: null,
        },
      });

      // Append-Only Tamper-Evident Audit Record
      await recordAuditEvent({
        organisationId: session.organisationId,
        userId: session.userId,
        userName: session.name,
        action: "CREDENTIAL_PROVISIONED",
        targetType: "EVENT_SOURCE",
        targetId: source.id,
        details: {
          sourceName: source.name,
          keyPrefix: keyData.keyPrefix,
        },
      });

      return NextResponse.json({
        success: true,
        source: {
          id: source.id,
          name: source.name,
          type: source.type,
          keyPrefix: keyData.keyPrefix,
          status: "ACTIVE",
        },
        rawToken: keyData.rawToken, // Displayed ONE TIME ONLY
        warning:
          "Save this ingestion token now. It will NEVER be displayed again. Only its cryptographic hash is stored in the database.",
      });
    }

    // In-memory demo fallback: register key hash so POST /api/events immediately accepts it
    const memSourceId = `src_gen_${Date.now()}`;
    registerMemorySource({
      id: memSourceId,
      organisationId: session.organisationId,
      name: name.trim(),
      type: type.trim().toUpperCase(),
      apiKeyHash: keyData.apiKeyHash,
      keyPrefix: keyData.keyPrefix,
      status: "ACTIVE",
    });

    await recordAuditEvent({
      organisationId: session.organisationId,
      userId: session.userId,
      userName: session.name,
      action: "CREDENTIAL_PROVISIONED",
      targetType: "EVENT_SOURCE",
      targetId: memSourceId,
      details: {
        sourceName: name.trim(),
        keyPrefix: keyData.keyPrefix,
      },
    });

    return NextResponse.json({
      success: true,
      source: {
        id: memSourceId,
        name: name.trim(),
        type: type.trim().toUpperCase(),
        keyPrefix: keyData.keyPrefix,
        status: "ACTIVE",
      },
      rawToken: keyData.rawToken,
      warning:
        "Save this ingestion token now. It will NEVER be displayed again. Only its cryptographic hash is stored in the database.",
    });
  } catch (error: unknown) {
    if (error instanceof UnauthorizedError) {
      return NextResponse.json({ error: error.message }, { status: 401 });
    }
    if (error instanceof ForbiddenError) {
      return NextResponse.json({ error: error.message }, { status: 403 });
    }
    console.error("Provision source error:", error);
    return NextResponse.json(
      { error: "Failed to provision event source." },
      { status: 500 }
    );
  }
}

export const POST = secureRoute(handlePOST);
