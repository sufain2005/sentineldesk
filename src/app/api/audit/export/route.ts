import { secureRoute } from "@/lib/auth/secure-route";
import { NextRequest, NextResponse } from "next/server";
import { prisma, isDatabaseConnected } from "@/lib/prisma";
import { memoryStore } from "@/lib/detection/memory-store";
import { recordAuditEvent } from "@/lib/audit/tamper-evident";
import { verifyServerTenantMembership, TenantAccessDeniedError } from "@/lib/tenant/context";

export const dynamic = "force-dynamic";

/**
 * GET /api/audit/export
 * Exports the tenant's append-only audit history as JSON or CSV.
 * Automatically logs an AUDIT_LOGS_EXPORTED audit record.
 */
async function handleGET(req: NextRequest) {
  try {
    const { searchParams } = new URL(req.url);
    const orgId = searchParams.get("orgId") || "org_acme_corp";
    const userId = searchParams.get("userId") || "usr_analyst_alex";
    const userName = searchParams.get("userName") || "Alex Chen";
    const format = searchParams.get("format") || "json";

    // Enforce server-side tenant membership verification
    await verifyServerTenantMembership(userId, orgId);

    const dbConnected = await isDatabaseConnected();
    let records = [];

    if (dbConnected) {
      records = await prisma.auditRecord.findMany({
        where: { organisationId: orgId },
        orderBy: { createdAt: "asc" },
        include: { user: { select: { name: true } } },
      });
    } else {
      records = memoryStore.getAuditRecords(orgId);
    }

    // Record the export action in the audit history!
    await recordAuditEvent({
      organisationId: orgId,
      userId,
      userName,
      action: "AUDIT_LOGS_EXPORTED",
      targetType: "EXPORT",
      targetId: `export_${format}_${Date.now()}`,
      details: {
        format,
        exportedRecordsCount: records.length,
        timestamp: new Date().toISOString(),
      },
    });

    if (format === "csv") {
      const headers = [
        "Record ID",
        "Timestamp (ISO)",
        "Action",
        "Target Type",
        "Target ID",
        "User ID",
        "Previous Hash",
        "Cryptographic Hash Seal",
      ];
      const rows = records.map((r: any) => [
        `"${r.id}"`,
        `"${r.createdAt instanceof Date ? r.createdAt.toISOString() : r.createdAt}"`,
        `"${r.action}"`,
        `"${r.targetType}"`,
        `"${r.targetId}"`,
        `"${r.userId || "SYSTEM"}"`,
        `"${r.previousHash || "GENESIS"}"`,
        `"${r.recordHash || ""}"`,
      ]);

      const csvContent = [headers.join(","), ...rows.map((row: string[]) => row.join(","))].join("\n");

      return new NextResponse(csvContent, {
        status: 200,
        headers: {
          "Content-Type": "text/csv; charset=utf-8",
          "Content-Disposition": `attachment; filename="sentinel_audit_${orgId}_${Date.now()}.csv"`,
        },
      });
    }

    // Default JSON export
    return new NextResponse(JSON.stringify(records, null, 2), {
      status: 200,
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "Content-Disposition": `attachment; filename="sentinel_audit_${orgId}_${Date.now()}.json"`,
      },
    });
  } catch (error) {
    if (error instanceof TenantAccessDeniedError) {
      return NextResponse.json(
        { success: false, error: "FORBIDDEN", message: error.message },
        { status: 403 }
      );
    }

    return NextResponse.json(
      { success: false, error: "Failed to export audit logs" },
      { status: 500 }
    );
  }
}

export const GET = secureRoute(handleGET);
