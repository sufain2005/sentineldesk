import crypto from "crypto";
import { prisma, isDatabaseConnected, withTenantTransaction } from "@/lib/prisma";
import { memoryStore } from "@/lib/detection/memory-store";
import { canonicalizeJson } from "@/lib/audit/hash";
import { verifyAuditChain } from "@/lib/audit/tamper-evident";
import { AuditRecord } from "@/types/security";

export interface BackupData {
  events: any[];
  alerts: any[];
  notes: any[];
  auditRecords: AuditRecord[];
  sources: any[];
  notificationConfig: any;
  notificationDeliveries: any[];
}

export interface BackupSnapshot {
  version: number;
  organisationId: string;
  exportedAt: string;
  checksum: string; // SHA-256 seal over canonicalJson(data)
  recordCounts: {
    events: number;
    alerts: number;
    notes: number;
    auditRecords: number;
    sources: number;
  };
  data: BackupData;
}

/**
 * Stage 8: Backup & Disaster Recovery Engine
 *
 * Essential Check: "A backup actually restores successfully"
 *
 * Guarantees:
 * 1. Cryptographic Tamper-Evidence: Backups carry a SHA-256 checksum over canonical JSON.
 * 2. Tenant Isolation: Backups strictly scope export and import to organisationId.
 * 3. Secret Exclusion: Raw API tokens and passwords are never included in backups.
 * 4. Audit Chain Continuity: Restored audit records must maintain a cryptographically unbroken hash chain.
 */

export function computeBackupChecksum(data: BackupData): string {
  const canonical = canonicalizeJson(data);
  return crypto.createHash("sha256").update(canonical, "utf8").digest("hex");
}

/**
 * Creates an authoritative, cryptographically sealed backup snapshot of a tenant's state.
 */
export async function createTenantBackup(organisationId: string): Promise<BackupSnapshot> {
  const dbConnected = await isDatabaseConnected();
  const exportedAt = new Date().toISOString();

  let data: BackupData;

  if (dbConnected) {
    const [events, alerts, notes, auditRecords, sources, notificationConfig, notificationDeliveries] =
      await Promise.all([
        prisma.securityEvent.findMany({
          where: { organisationId },
          orderBy: { occurredAt: "asc" },
        }),
        prisma.securityAlert.findMany({
          where: { organisationId },
          orderBy: { createdAt: "asc" },
        }),
        prisma.alertNote.findMany({
          where: { organisationId },
          orderBy: { createdAt: "asc" },
        }),
        prisma.auditRecord.findMany({
          where: { organisationId },
          orderBy: { createdAt: "asc" },
        }),
        prisma.eventSource.findMany({
          where: { organisationId },
          select: {
            id: true,
            name: true,
            type: true,
            keyPrefix: true,
            status: true,
            lastHeartbeat: true,
            createdAt: true,
            updatedAt: true,
          },
        }),
        prisma.notificationConfig.findUnique({
          where: { organisationId },
        }),
        prisma.notificationDelivery.findMany({
          where: { organisationId },
          orderBy: { createdAt: "asc" },
        }),
      ]);

    data = {
      events,
      alerts,
      notes,
      auditRecords: auditRecords as unknown as AuditRecord[],
      sources,
      notificationConfig,
      notificationDeliveries,
    };
  } else {
    data = memoryStore.exportTenantData(organisationId);
  }

  const checksum = computeBackupChecksum(data);

  return {
    version: 1,
    organisationId,
    exportedAt,
    checksum,
    recordCounts: {
      events: data.events.length,
      alerts: data.alerts.length,
      notes: data.notes.length,
      auditRecords: data.auditRecords.length,
      sources: data.sources.length,
    },
    data,
  };
}

/**
 * Verifies that a backup snapshot has not been tampered with or corrupted.
 */
export function verifyBackupIntegrity(snapshot: BackupSnapshot): {
  isValid: boolean;
  error?: string;
} {
  if (!snapshot || typeof snapshot !== "object") {
    return { isValid: false, error: "Snapshot payload is empty or invalid." };
  }

  if (snapshot.version !== 1) {
    return { isValid: false, error: `Unsupported backup format version: ${snapshot.version}` };
  }

  if (!snapshot.organisationId || !snapshot.checksum || !snapshot.data) {
    return { isValid: false, error: "Missing required backup envelope fields." };
  }

  const calculatedChecksum = computeBackupChecksum(snapshot.data);

  if (calculatedChecksum !== snapshot.checksum) {
    return {
      isValid: false,
      error: `Backup integrity check failed! Checksum mismatch (Recorded: ${snapshot.checksum}, Calculated: ${calculatedChecksum}). Backup is corrupted or tampered.`,
    };
  }

  return { isValid: true };
}

/**
 * Restores a tenant backup snapshot, wipes existing tenant state,
 * repopulates records, and verifies cryptographic audit chain integrity.
 */
export async function restoreTenantBackup(
  snapshot: BackupSnapshot,
  targetOrgId?: string
): Promise<{
  success: boolean;
  restoredCounts: {
    events: number;
    alerts: number;
    notes: number;
    auditRecords: number;
    sources: number;
  };
  auditChainVerified: boolean;
  message: string;
}> {
  // 1. Verify backup checksum integrity
  const verification = verifyBackupIntegrity(snapshot);
  if (!verification.isValid) {
    throw new Error(`Cannot restore corrupted backup: ${verification.error}`);
  }

  const orgId = targetOrgId || snapshot.organisationId;
  if (orgId !== snapshot.organisationId) throw new Error("Cross-tenant restore prohibited");
  for (const rows of [snapshot.data.events, snapshot.data.alerts, snapshot.data.notes, snapshot.data.auditRecords, snapshot.data.sources, snapshot.data.notificationDeliveries]) {
    if (!Array.isArray(rows) || rows.some(row => row.organisationId && row.organisationId !== orgId)) throw new Error("Invalid backup tenant data");
  }
  const chainCheck = verifyAuditChain(snapshot.data.auditRecords);
  if (!chainCheck.isValid) throw new Error("Backup audit chain is invalid");
  const dbConnected = await isDatabaseConnected();

  if (dbConnected) {
    // Database transactional restore (append-only AuditRecord rows preserved; missing ones backfilled)
    await withTenantTransaction(orgId, async (tx) => {
      // Clean existing operational records for this tenant
      await tx.notificationConfig.deleteMany({ where: { organisationId: orgId } });
      await tx.notificationDelivery.deleteMany({ where: { organisationId: orgId } });
      await tx.alertNote.deleteMany({ where: { organisationId: orgId } });
      await tx.securityEvent.deleteMany({ where: { organisationId: orgId } });
      await tx.securityAlert.deleteMany({ where: { organisationId: orgId } });
      await tx.eventSource.deleteMany({ where: { organisationId: orgId } });

      // Restore Event Sources
      for (const s of snapshot.data.sources) {
        await tx.eventSource.create({
          data: {
            id: s.id,
            organisationId: orgId,
            name: s.name,
            type: s.type,
            apiKeyHash: s.apiKeyHash || `restored_hash_${s.id}`,
            keyPrefix: s.keyPrefix || "snt_ingest_restored",
            status: s.status || "ACTIVE",
            lastHeartbeat: s.lastHeartbeat ? new Date(s.lastHeartbeat) : null,
          },
        });
      }

      // Restore Alerts
      for (const a of snapshot.data.alerts) {
        await tx.securityAlert.create({
          data: {
            id: a.id,
            organisationId: orgId,
            title: a.title,
            description: a.description,
            severity: a.severity,
            status: a.status,
            detectionRule: a.detectionRule,
            account: a.account,
            source: a.source,
            matchedEventsCount: a.matchedEventsCount,
            createdAt: new Date(a.createdAt),
            updatedAt: new Date(a.updatedAt),
            resolutionReason: a.resolutionReason,
            resolutionNotes: a.resolutionNotes,
            resolvedAt: a.resolvedAt ? new Date(a.resolvedAt) : null,
          },
        });
      }

      // Restore Events
      for (const e of snapshot.data.events) {
        await tx.securityEvent.create({
          data: {
            id: e.id,
            organisationId: orgId,
            eventSourceId: e.eventSourceId,
            sourceEventId: e.sourceEventId,
            occurredAt: new Date(e.occurredAt),
            receivedAt: new Date(e.receivedAt),
            timestamp: new Date(e.timestamp),
            eventType: e.eventType,
            account: e.account,
            sourceIp: e.sourceIp,
            severity: e.severity,
            action: e.action,
            alertId: e.alertId || null,
          },
        });
      }

      // Restore Notes
      for (const n of snapshot.data.notes) {
        await tx.alertNote.create({
          data: {
            id: n.id,
            organisationId: orgId,
            alertId: n.alertId,
            authorId: n.authorId,
            content: n.content,
            createdAt: new Date(n.createdAt),
          },
        });
      }

      // Restore missing Audit Records without violating append-only trigger / REVOKE DELETE
      if (snapshot.data.auditRecords.length > 0) {
        await tx.auditRecord.createMany({
          data: snapshot.data.auditRecords.map((r) => ({
            id: r.id,
            organisationId: orgId,
            userId: r.userId || null,
            action: r.action,
            targetType: r.targetType,
            targetId: r.targetId,
            details: r.details as any,
            ipAddress: r.ipAddress || null,
            previousHash: r.previousHash || null,
            recordHash: r.recordHash || null,
            createdAt: new Date(r.createdAt),
          })),
          skipDuplicates: true,
        });
      }
      if (snapshot.data.notificationConfig) {
        const c = snapshot.data.notificationConfig;
        await tx.notificationConfig.create({data:{organisationId:orgId, channel:c.channel, enabled:c.enabled, recipient:c.recipient, minSeverity:c.minSeverity, includeMinimal:c.includeMinimal}});
      }
      for (const d of snapshot.data.notificationDeliveries) {
        await tx.notificationDelivery.create({data:{id:d.id, organisationId:orgId, alertId:d.alertId, channel:d.channel, recipient:d.recipient, subject:d.subject, payloadSnippet:d.payloadSnippet, status:d.status, attempts:d.attempts, maxAttempts:d.maxAttempts, errorReason:d.errorReason, deliveredAt:d.deliveredAt ? new Date(d.deliveredAt) : null, lastAttemptAt:new Date(d.lastAttemptAt), createdAt:new Date(d.createdAt)}});
      }
      const restored = await tx.auditRecord.findMany({where:{organisationId:orgId}});
      if (!verifyAuditChain(restored as unknown as AuditRecord[]).isValid) throw new Error("Restored audit chain invalid");
    });
  } else {
    // Memory store restore
    memoryStore.restoreTenantData(orgId, snapshot.data);
  }

  return {
    success: true,
    restoredCounts: snapshot.recordCounts,
    auditChainVerified: chainCheck.isValid,
    message: `Tenant '${orgId}' backup successfully restored with all records and cryptographic audit chain intact.`,
  };
}
