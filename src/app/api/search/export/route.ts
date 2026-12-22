import { NextRequest, NextResponse } from "next/server";
import { requireSession, UnauthorizedError } from "@/lib/auth/permissions";
import { searchTenantEvents } from "@/lib/search/service";
import { QueryParseError } from "@/lib/search/query-parser";
import { sanitizeCsvField } from "@/lib/security/xss-sanitizer";
import { recordAuditEvent } from "@/lib/audit/tamper-evident";

export const dynamic = "force-dynamic";

export async function GET(req: NextRequest) {
  try {
    const session = await requireSession(req);
    const { searchParams } = new URL(req.url);
    const query = searchParams.get("q") || "";

    const result = await searchTenantEvents({
      organisationId: session.organisationId,
      query,
      from: searchParams.get("from"),
      to: searchParams.get("to"),
      limit: 100,
    });

    await recordAuditEvent({
      organisationId: session.organisationId,
      userId: session.userId,
      userName: session.name,
      action: "TELEMETRY_EXPORTED",
      targetType: "EXPORT",
      targetId: `search_csv_${Date.now()}`,
      details: {
        format: "csv",
        query: query.slice(0, 200),
        exportedCount: result.events.length,
      },
    });

    const headers = [
      "Event ID",
      "Timestamp",
      "Event Type",
      "Severity",
      "Action",
      "Source IP",
      "Account",
      "Event Source",
      "Path",
      "Status Code",
      "Country",
      "ASN",
      "User Agent",
    ];

    const rows = result.events.map((ev) =>
      [
        ev.id,
        ev.timestamp,
        ev.eventType,
        ev.severity,
        ev.action,
        ev.sourceIp,
        ev.account,
        ev.eventSource,
        ev.httpPath ?? ev.metadata?.path ?? "",
        ev.httpStatus ?? ev.metadata?.statusCode ?? "",
        ev.geoCountry ?? "",
        ev.asn ?? "",
        ev.userAgent ?? "",
      ]
        .map((cell) => sanitizeCsvField(cell))
        .join(",")
    );

    const csv = [headers.join(","), ...rows].join("\n");

    return new NextResponse(csv, {
      status: 200,
      headers: {
        "Content-Type": "text/csv; charset=utf-8",
        "Content-Disposition": `attachment; filename="sentinel_search_${session.organisationSlug}_${Date.now()}.csv"`,
      },
    });
  } catch (error) {
    if (error instanceof UnauthorizedError) {
      return NextResponse.json({ error: error.message }, { status: 401 });
    }
    if (error instanceof QueryParseError) {
      return NextResponse.json({ error: error.message }, { status: 400 });
    }
    return NextResponse.json({ error: "Search CSV export failed" }, { status: 500 });
  }
}
