import { NextRequest, NextResponse } from "next/server";
import { requireSession, UnauthorizedError } from "@/lib/auth/permissions";
import { searchTenantEvents } from "@/lib/search/service";
import { QueryParseError } from "@/lib/search/query-parser";
import { safePublicError } from "@/lib/env";

export const dynamic = "force-dynamic";

export async function GET(req: NextRequest) {
  try {
    const session = await requireSession(req);
    const { searchParams } = new URL(req.url);

    const result = await searchTenantEvents({
      organisationId: session.organisationId,
      query: searchParams.get("q"),
      from: searchParams.get("from"),
      to: searchParams.get("to"),
      cursor: searchParams.get("cursor"),
      limit: Number(searchParams.get("limit") || 25),
    });

    return NextResponse.json({
      success: true,
      organisationId: session.organisationId,
      ...result,
    });
  } catch (error) {
    if (error instanceof UnauthorizedError) {
      return NextResponse.json({ error: error.message }, { status: 401 });
    }
    if (error instanceof QueryParseError) {
      return NextResponse.json({ error: error.message }, { status: 400 });
    }
    return NextResponse.json(
      { error: safePublicError(error, "Search failed.") },
      { status: 500 }
    );
  }
}
