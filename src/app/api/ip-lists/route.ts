import { NextRequest, NextResponse } from "next/server";
import { verifyCsrfProtection } from "@/lib/auth/csrf";
import {
  requireSession,
  requireAdminSudo,
  UnauthorizedError,
  ForbiddenError,
} from "@/lib/auth/permissions";
import {
  listIpEntries,
  addIpListEntry,
  removeIpListEntry,
  IpListType,
} from "@/lib/ip/intelligence";

export const dynamic = "force-dynamic";

export async function GET(req: NextRequest) {
  try {
    const session = await requireSession(req);
    const { searchParams } = new URL(req.url);
    const listType = searchParams.get("listType") as IpListType | null;
    const entries = await listIpEntries(
      session.organisationId,
      listType === "BLOCKLIST" || listType === "ALLOWLIST" ? listType : undefined
    );
    return NextResponse.json({ success: true, entries });
  } catch (error) {
    if (error instanceof UnauthorizedError) {
      return NextResponse.json({ error: error.message }, { status: 401 });
    }
    return NextResponse.json({ error: "Failed to load IP lists" }, { status: 500 });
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
    const { ipAddress, listType, reason } = body as {
      ipAddress?: string;
      listType?: IpListType;
      reason?: string;
    };

    if (!ipAddress || !listType || !["BLOCKLIST", "ALLOWLIST"].includes(listType)) {
      return NextResponse.json(
        { error: "ipAddress and listType (BLOCKLIST | ALLOWLIST) are required." },
        { status: 400 }
      );
    }

    const entry = await addIpListEntry({
      organisationId: session.organisationId,
      ipAddress,
      listType,
      reason: reason || "Added by SOC Administrator",
      userId: session.userId,
      userName: session.name,
    });

    return NextResponse.json({ success: true, entry }, { status: 201 });
  } catch (error: unknown) {
    if (error instanceof UnauthorizedError) {
      return NextResponse.json({ error: error.message }, { status: 401 });
    }
    if (error instanceof ForbiddenError) {
      return NextResponse.json({ error: error.message }, { status: 403 });
    }
    return NextResponse.json(
      { error: (error as Error).message || "Failed to update IP list" },
      { status: 400 }
    );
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
      return NextResponse.json({ error: "Entry id is required." }, { status: 400 });
    }

    const removed = await removeIpListEntry({
      organisationId: session.organisationId,
      entryId: id,
      userId: session.userId,
      userName: session.name,
    });

    if (!removed) {
      return NextResponse.json({ error: "IP list entry not found." }, { status: 404 });
    }
    return NextResponse.json({ success: true });
  } catch (error) {
    if (error instanceof UnauthorizedError) {
      return NextResponse.json({ error: error.message }, { status: 401 });
    }
    if (error instanceof ForbiddenError) {
      return NextResponse.json({ error: error.message }, { status: 403 });
    }
    return NextResponse.json({ error: "Failed to remove IP list entry" }, { status: 500 });
  }
}
