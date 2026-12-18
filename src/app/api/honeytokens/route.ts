import { NextRequest, NextResponse } from "next/server";
import { verifyCsrfProtection } from "@/lib/auth/csrf";
import {
  requireSession,
  requireAdminSudo,
  UnauthorizedError,
  ForbiddenError,
} from "@/lib/auth/permissions";
import {
  listHoneytokens,
  createHoneytoken,
  deleteHoneytoken,
  HoneytokenType,
} from "@/lib/detections/honeytokens";

export const dynamic = "force-dynamic";

export async function GET(req: NextRequest) {
  try {
    const session = await requireSession(req);
    const tokens = await listHoneytokens(session.organisationId);
    // Never expose raw key hashes over API unnecessarily
    const safe = tokens.map((t) => ({
      id: t.id,
      type: t.type,
      label: t.label,
      username: t.username,
      keyPrefix: t.keyPrefix,
      routePath: t.routePath,
      createdAt: t.createdAt,
    }));
    return NextResponse.json({ success: true, honeytokens: safe });
  } catch (error) {
    if (error instanceof UnauthorizedError) {
      return NextResponse.json({ error: error.message }, { status: 401 });
    }
    return NextResponse.json({ error: "Failed to load honeytokens" }, { status: 500 });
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
    const { type, label, value } = body as {
      type?: HoneytokenType;
      label?: string;
      value?: string;
    };

    if (!type || !["USERNAME", "API_KEY", "HIDDEN_ROUTE"].includes(type)) {
      return NextResponse.json(
        { error: "type must be USERNAME, API_KEY, or HIDDEN_ROUTE." },
        { status: 400 }
      );
    }

    if (!label || typeof label !== "string" || label.trim().length < 2) {
      return NextResponse.json({ error: "label is required." }, { status: 400 });
    }

    const result = await createHoneytoken({
      organisationId: session.organisationId,
      userId: session.userId,
      userName: session.name,
      type,
      label: label.trim(),
      value,
    });

    return NextResponse.json(
      {
        success: true,
        honeytoken: {
          id: result.honeytoken.id,
          type: result.honeytoken.type,
          label: result.honeytoken.label,
          username: result.honeytoken.username,
          keyPrefix: result.honeytoken.keyPrefix,
          routePath: result.honeytoken.routePath,
          createdAt: result.honeytoken.createdAt,
        },
        ...(result.generatedFakeKey ? { generatedFakeKey: result.generatedFakeKey } : {}),
      },
      { status: 201 }
    );
  } catch (error) {
    if (error instanceof UnauthorizedError) {
      return NextResponse.json({ error: error.message }, { status: 401 });
    }
    if (error instanceof ForbiddenError) {
      return NextResponse.json({ error: error.message }, { status: 403 });
    }
    return NextResponse.json({ error: "Failed to create honeytoken" }, { status: 500 });
  }
}

export async function DELETE(req: NextRequest) {
  try {
    const csrf = verifyCsrfProtection(req);
    if (!csrf.valid) {
      return NextResponse.json({ error: csrf.reason }, { status: 403 });
    }

    const session = await requireSession(req);
    requireAdminSudo(session);

    const { searchParams } = new URL(req.url);
    const id = searchParams.get("id");
    if (!id) {
      return NextResponse.json({ error: "Honeytoken id is required." }, { status: 400 });
    }

    const deleted = await deleteHoneytoken({
      organisationId: session.organisationId,
      honeytokenId: id,
      userId: session.userId,
      userName: session.name,
    });

    if (!deleted) {
      return NextResponse.json({ error: "Honeytoken not found." }, { status: 404 });
    }

    return NextResponse.json({ success: true });
  } catch (error) {
    if (error instanceof UnauthorizedError) {
      return NextResponse.json({ error: error.message }, { status: 401 });
    }
    if (error instanceof ForbiddenError) {
      return NextResponse.json({ error: error.message }, { status: 403 });
    }
    return NextResponse.json({ error: "Failed to delete honeytoken" }, { status: 500 });
  }
}
