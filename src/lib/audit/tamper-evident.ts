import crypto from "crypto";
import { prisma, isDatabaseConnected } from "@/lib/prisma";
import { memoryStore } from "@/lib/detection/memory-store";
import { sanitizeMetadata } from "@/lib/ingestion/sanitization";
import { AuditRecord, AuditAction } from "@/types/security";
import { computeAuditRecordHash, canonicalizeJson } from "./hash";

export { computeAuditRecordHash, canonicalizeJson };

export interface CreateAuditRecordParams {
  organisationId: string;
  userId?: string | null;
  userName?: string | null;
  action: AuditAction;
  targetType: "ALERT" | "USER" | "EVENT_SOURCE" | "DETECTION_RULE" | "EXPORT" | "ORGANISATION" | "NOTIFICATION" | "HONEYTOKEN" | "IP_LIST" | "RESPONSE_ACTION" | "CORRELATION_RULE" | "FIREWALL_POLICY" | "FIREWALL_DECISION" | "CLIENT_REPUTATION" | "FIREWALL_CHALLENGE";
  targetId: string;
  details?: Record<string, unknown>;
  ipAddress?: string | null;
}

/**
 * Walks the audit chain in chronological order to verify tamper-evident integrity.
 */
export function verifyAuditChain(records: AuditRecord[]): {
  isValid: boolean;
  verifiedCount: number;
  compromisedRecordId?: string;
  reason?: string;
} {
  if (records.length === 0) {
    return { isValid: true, verifiedCount: 0 };
  }

  // Sort ascending by creation time to walk from genesis to latest
  const sorted = [...records].sort(
    (a, b) => new Date(a.createdAt).getTime() - new Date(b.createdAt).getTime()
  );

  let expectedPrevHash: string | null = null;

  for (let i = 0; i < sorted.length; i++) {
    const record = sorted[i];

    // 1. Verify previousHash continuity
    if (i === 0) {
      if (record.previousHash !== null && record.previousHash !== "GENESIS") {
        return {
          isValid: false,
          verifiedCount: 0,
          compromisedRecordId: record.id,
          reason: `Genesis record contains invalid previousHash (${record.previousHash})`,
        };
      }
    } else {
      if (record.previousHash !== expectedPrevHash) {
        return {
          isValid: false,
          verifiedCount: i,
          compromisedRecordId: record.id,
          reason: `Chain broken at record ${record.id}: previousHash does not match preceding recordHash.`,
        };
      }
    }

    // 2. Recompute and verify recordHash
    const expectedRecordHash = computeAuditRecordHash(record, record.previousHash || null);
    if (!record.recordHash || record.recordHash !== expectedRecordHash) {
      return {
        isValid: false,
        verifiedCount: i,
        compromisedRecordId: record.id,
        reason: `Record ${record.id} has been modified! Hash mismatch (recorded: ${record.recordHash}, calculated: ${expectedRecordHash}).`,
      };
    }

    expectedPrevHash = record.recordHash || expectedRecordHash;
  }

  return {
    isValid: true,
    verifiedCount: sorted.length,
  };
}

let lastAuditTimestamp = 0;

function getMonotonicTimestamp(): Date {
  let now = Date.now();
  if (now <= lastAuditTimestamp) {
    now = lastAuditTimestamp + 1;
  }
  lastAuditTimestamp = now;
  return new Date(now);
}

/**
 * Records an audit entry with automatic secret redaction and cryptographic hash chain linkage.
 */
export async function recordAuditEvent(
  params: CreateAuditRecordParams
): Promise<AuditRecord> {
  const {
    organisationId,
    userId,
    userName,
    action,
    targetType,
    targetId,
    details,
    ipAddress,
  } = params;

  // OWASP: Exclude secrets from audit logs (passwords, tokens, PANs)
  const sanitizedDetails = details
    ? (sanitizeMetadata(details) as Record<string, unknown>)
    : undefined;

  const id = `aud_${Date.now()}_${crypto.randomBytes(4).toString("hex")}`;
  const now = getMonotonicTimestamp();
  const createdAtStr = now.toISOString();

  const dbConnected = await isDatabaseConnected();

  if (dbConnected) {
    // 1. Fetch the latest audit record for this tenant to link hash chain
    const latestRecord = await prisma.auditRecord.findFirst({
      where: { organisationId },
      orderBy: { createdAt: "desc" },
      select: { recordHash: true },
    });

    const previousHash = latestRecord?.recordHash || "GENESIS";
    const recordHash = computeAuditRecordHash(
      {
        id,
        organisationId,
        action,
        targetType,
        targetId,
        userId: userId || null,
        ipAddress: ipAddress || null,
      createdAt: createdAtStr,
        details: sanitizedDetails,
      },
      previousHash
    );

    const created = await prisma.auditRecord.create({
      data: {
        id,
        organisationId,
        userId: userId || null,
        action,
        targetType,
        targetId,
        details: sanitizedDetails as any,
        ipAddress: ipAddress || null,
        createdAt: now,
        previousHash,
        recordHash,
      },
      include: {
        user: { select: { name: true } },
      },
    });

    return {
      id: created.id,
      organisationId: created.organisationId,
      userId: created.userId,
      userName: created.user?.name || userName || null,
      action: created.action as AuditAction,
      targetType: created.targetType as AuditRecord["targetType"],
      targetId: created.targetId,
      details: (created.details as Record<string, unknown>) || undefined,
      ipAddress: created.ipAddress,
      createdAt: created.createdAt.toISOString(),
      previousHash: created.previousHash,
      recordHash: created.recordHash,
    };
  }

  // In-Memory store fallback
  const existingAuditRecords = memoryStore.getAuditRecords(organisationId);
  const previousHash =
    existingAuditRecords.length > 0 && existingAuditRecords[0].recordHash
      ? existingAuditRecords[0].recordHash
      : "GENESIS";

  const recordHash = computeAuditRecordHash(
    {
      id,
      organisationId,
      action,
      targetType,
      targetId,
      userId: userId || null,
      ipAddress: ipAddress || null,
      createdAt: createdAtStr,
      details: sanitizedDetails,
    },
    previousHash
  );

  const memRecord: AuditRecord = {
    id,
    organisationId,
    userId: userId || null,
    userName: userName || (userId === "usr_admin_morgan" ? "Morgan Vance" : "Alex Chen"),
    action,
    targetType,
    targetId,
    details: sanitizedDetails,
    ipAddress: ipAddress || null,
    createdAt: createdAtStr,
    previousHash,
    recordHash,
  };

  memoryStore.addAuditRecord(memRecord as any);
  return memRecord;
}

export const appendAuditRecord = recordAuditEvent;
