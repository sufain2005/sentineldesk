import { NextRequest, NextResponse } from "next/server";
import { verifyIngestionToken } from "@/lib/ingestion/credentials";
import { listIpEntries } from "@/lib/ip/intelligence";

export const dynamic = "force-dynamic";

/**
 * GET /api/blocklist
 * Read-only endpoint for connected websites (e.g. Rameez Kitchen) to fetch their
 * tenant's recommended IP blocklist, authenticated via write-only ingestion Bearer token.
 * Recommend-only: never auto-blocks.
 */
export async function GET(req: NextRequest) {
  try {
    const authHeader = req.headers.get("authorization");
    if (!authHeader || !authHeader.startsWith("Bearer ")) {
      return NextResponse.json(
        { error: "MISSING_BEARER_TOKEN", message: "Authorization: Bearer snt_ingest_... required." },
        { status: 401 }
      );
    }

    const token = authHeader.substring(7).trim();
    const source = await verifyIngestionToken(token);
    if (!source) {
      return NextResponse.json(
        { error: "INVALID_INGESTION_CREDENTIAL", message: "Invalid or revoked ingestion key." },
        { status: 401 }
      );
    }

    const entries = await listIpEntries(source.organisationId, "BLOCKLIST");

    return NextResponse.json({
      success: true,
      organisationId: source.organisationId,
      mode: "RECOMMEND_ONLY",
      count: entries.length,
      blocklist: entries.map((e) => ({
        ipAddress: e.ipAddress,
        reason: e.reason,
        createdAt: e.createdAt,
      })),
    });
  } catch {
    return NextResponse.json({ error: "Failed to fetch blocklist" }, { status: 500 });
  }
}
