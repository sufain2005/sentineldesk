import { NextRequest, NextResponse } from "next/server";
import { verifyCsrfProtection } from "@/lib/auth/csrf";
import { requireSession, UnauthorizedError } from "@/lib/auth/permissions";
import {
  listSavedSearches,
  createSavedSearch,
  deleteSavedSearch,
} from "@/lib/search/service";
import { QueryParseError } from "@/lib/search/query-parser";

export const dynamic = "force-dynamic";

export async function GET(req: NextRequest) {
  try {
    const session = await requireSession(req);
    const saved = await listSavedSearches(session.organisationId, session.userId);
    return NextResponse.json({ success: true, savedSearches: saved });
  } catch (error) {
    if (error instanceof UnauthorizedError) {
      return NextResponse.json({ error: error.message }, { status: 401 });
    }
    return NextResponse.json({ error: "Failed to load saved searches" }, { status: 500 });
  }
}

export async function POST(req: NextRequest) {
  try {
    const csrf = verifyCsrfProtection(req);
    if (!csrf.valid) {
      return NextResponse.json({ error: csrf.reason }, { status: 403 });
    }
    const session = await requireSession(req);
    const body = await req.json();
    const { name, query } = body as { name?: string; query?: string };

    if (!name || !name.trim() || typeof query !== "string") {
      return NextResponse.json(
        { error: "name and query are required." },
        { status: 400 }
      );
    }

    const saved = await createSavedSearch({
      organisationId: session.organisationId,
      userId: session.userId,
      name,
      query,
    });
    return NextResponse.json({ success: true, savedSearch: saved }, { status: 201 });
  } catch (error) {
    if (error instanceof UnauthorizedError) {
      return NextResponse.json({ error: error.message }, { status: 401 });
    }
    if (error instanceof QueryParseError) {
      return NextResponse.json({ error: error.message }, { status: 400 });
    }
    return NextResponse.json({ error: "Failed to save search" }, { status: 500 });
  }
}

export async function DELETE(req: NextRequest) {
  try {
    const csrf = verifyCsrfProtection(req);
    if (!csrf.valid) {
      return NextResponse.json({ error: csrf.reason }, { status: 403 });
    }
    const session = await requireSession(req);
    const { searchParams } = new URL(req.url);
    const id = searchParams.get("id");
    if (!id) {
      return NextResponse.json({ error: "Saved search id is required." }, { status: 400 });
    }
    const removed = await deleteSavedSearch({
      organisationId: session.organisationId,
      userId: session.userId,
      id,
    });
    if (!removed) {
      return NextResponse.json({ error: "Saved search not found." }, { status: 404 });
    }
    return NextResponse.json({ success: true });
  } catch (error) {
    if (error instanceof UnauthorizedError) {
      return NextResponse.json({ error: error.message }, { status: 401 });
    }
    return NextResponse.json({ error: "Failed to delete saved search" }, { status: 500 });
  }
}
