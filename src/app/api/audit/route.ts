import { secureRoute } from "@/lib/auth/secure-route";
import { NextRequest, NextResponse } from "next/server";
import { prisma, isDatabaseConnected } from "@/lib/prisma";
import { memoryStore } from "@/lib/detection/memory-store";
import { verifyAuditChain } from "@/lib/audit/tamper-evident";
import { verifyServerTenantMembership, TenantAccessDeniedError } from "@/lib/tenant/context";
import { AuditRecord, AuditAction } from "@/types/security";

export const dynamic = "force-dynamic";

/**
 * GET /api/audit
 * Fetches the tenant's append-only, tamper-evident audit history.
 * Supports cryptographic chain verification (?verify=true).
 */
async function handleGET(req: NextRequest) {
  try {
    const { searchParams } = new URL(req.url);
    const orgId = searchParams.get("orgId") || "org_acme_corp";
    const userId = searchParams.get("userId") || "usr_analyst_alex";
    const action = searchParams.get("action") || undefined;
    const targetType = searchParams.get("targetType") || undefined;
    const filterUserId = searchParams.get("filterUserId") || undefined;
    const shouldVerify = searchParams.get("verify") === "true";

    // Enforce server-side tenant membership verification
    await verifyServerTenantMembership(userId, orgId);

    const dbConnected = await isDatabaseConnected();
    let records: AuditRecord[] = [];

    if (dbConnected) {
      const whereClause: Record<string, unknown> = { organisationId: orgId };

      if (action && action !== "ALL") {
        whereClause.action = action;
      }
      if (targetType && targetType !== "ALL") {
        whereClause.targetType = targetType;
      }
      if (filterUserId && filterUserId !== "ALL") {
        whereClause.userId = filterUserId;
      }

      const rows = await prisma.auditRecord.findMany({
        where: whereClause,
        orderBy: { createdAt: "desc" },
        include: { user: { select: { name: true } } },
        take: 200,
      });

      records = rows.map((r) => ({
        id: r.id,
        organisationId: r.organisationId,
        userId: r.userId,
        userName: r.user?.name || null,
        action: r.action as AuditAction,
        targetType: r.targetType as AuditRecord["targetType"],
        targetId: r.targetId,
        details: (r.details as Record<string, unknown>) || undefined,
        ipAddress: r.ipAddress,
        createdAt: r.createdAt.toISOString(),
        previousHash: r.previousHash,
        recordHash: r.recordHash,
      }));
    } else {
      records = memoryStore.getAuditRecords(orgId, {
        action,
        targetType,
        userId: filterUserId,
      });
    }

    // Cryptographic Tamper-Evident Verification
    // Always verify the full uninterrupted chain of the organization, regardless of table filters
    let verification = null;
    if (shouldVerify) {
      let chainToVerify: AuditRecord[] = [];
      if (dbConnected) {
        const allDbRows = await prisma.auditRecord.findMany({
          where: { organisationId: orgId },
          orderBy: { createdAt: "asc" },
          take: 500,
        });
        chainToVerify = allDbRows.map((r) => ({
          id: r.id,
          organisationId: r.organisationId,
          userId: r.userId,
          action: r.action as AuditAction,
          targetType: r.targetType as AuditRecord["targetType"],
          targetId: r.targetId,
          details: (r.details as Record<string, unknown>) || undefined,
          ipAddress: r.ipAddress,
          createdAt: r.createdAt.toISOString(),
          previousHash: r.previousHash,
          recordHash: r.recordHash,
        }));
      } else {
        chainToVerify = memoryStore.getAuditRecords(orgId);
      }
      verification = verifyAuditChain(chainToVerify);
    }

    return NextResponse.json({
      success: true,
      organisationId: orgId,
      isLiveDatabase: dbConnected,
      count: records.length,
      records,
      verification,
    });
  } catch (error) {
    if (error instanceof TenantAccessDeniedError) {
      return NextResponse.json(
        { success: false, error: "FORBIDDEN", message: error.message },
        { status: 403 }
      );
    }

    console.error("Audit API error:", error);
    return NextResponse.json(
      { success: false, error: "Internal Server Error" },
      { status: 500 }
    );
  }
}

export const GET = secureRoute(handleGET);
