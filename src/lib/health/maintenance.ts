import { prisma, isDatabaseConnected, runWithTenant } from "@/lib/prisma";
import { evaluateSourceLiveness, SILENCE_THRESHOLD_MS } from "@/lib/health/monitoring";
import { retryNotificationDelivery } from "@/lib/notifications/dispatcher";
import { getStateStore } from "@/lib/storage/state-store";
import { recordAuditEvent } from "@/lib/audit/tamper-evident";
import { expireResponseActionsBatch } from "@/lib/response/actions";
import { cleanupFirewallRetentionBatch } from "@/lib/firewall/history";

export interface MaintenanceSummary {
  success: boolean;
  mode: "postgres" | "memory";
  retriedNotifications: number;
  silentSourcesFlagged: number;
  expiredRecordsCleaned: number;
  durationMs: number;
}

/**
 * Executes one bounded, idempotent maintenance pass in small batches.
 * Safe for serverless execution (Vercel Cron) within a few seconds.
 */
export async function runMaintenanceJob(): Promise<MaintenanceSummary> {
  const start = Date.now();
  const now = new Date();
  const dbConnected = await isDatabaseConnected();
  const stateStore = await getStateStore();

  let retriedNotifications = 0;
  let silentSourcesFlagged = 0;
  let expiredRecordsCleaned = 0;

  if (!dbConnected) {
    expiredRecordsCleaned += await expireResponseActionsBatch().catch(() => 0);
    for (const memOrgId of ["org_acme_corp", "org_cybershield"]) {
      expiredRecordsCleaned += await cleanupFirewallRetentionBatch(memOrgId, now).catch(() => 0);
    }
    return {
      success: true,
      mode: "memory",
      retriedNotifications: 0,
      silentSourcesFlagged: 0,
      expiredRecordsCleaned,
      durationMs: Date.now() - start,
    };
  }

  const orgs = await prisma.organisation.findMany({ select: { id: true } });
  const silenceCutoff = new Date(now.getTime() - SILENCE_THRESHOLD_MS);
  const retentionDays = Math.max(7, Number(process.env.EVENT_RETENTION_DAYS) || 90);
  const eventCutoff = new Date(now.getTime() - retentionDays * 24 * 60 * 60 * 1000);

  for (const org of orgs) {
    await runWithTenant(org.id, async () => {
      // 1. Batch Notification Retries (max 10 per run)
      const pendingDeliveries = await prisma.notificationDelivery.findMany({
        where: { organisationId: org.id, status: "RETRYING" },
        orderBy: { lastAttemptAt: "asc" },
        take: 10,
        select: { id: true, organisationId: true, attempts: true, maxAttempts: true },
      });

      for (const d of pendingDeliveries) {
        if (d.attempts < d.maxAttempts) {
          await retryNotificationDelivery(d.id, d.organisationId).catch(() => {});
          retriedNotifications += 1;
        }
      }

      // 2. Lazy Liveness Check for silent sources (batch of 20)
      const silentCandidates = await prisma.eventSource.findMany({
        where: {
          organisationId: org.id,
          status: "ACTIVE",
          OR: [{ lastHeartbeat: null }, { lastHeartbeat: { lt: silenceCutoff } }],
        },
        take: 20,
        select: { id: true, organisationId: true, name: true, type: true, status: true, lastHeartbeat: true },
      });

      for (const src of silentCandidates) {
        const liveness = evaluateSourceLiveness(src, now);
        if (liveness.isSilent) {
          const firstInHour = await stateStore.acquireIdempotencyKey(
            `silent:${src.organisationId}:${src.id}:${now.toISOString().slice(0, 13)}`,
            60 * 60 * 1000
          );
          if (firstInHour) {
            await recordAuditEvent({
              organisationId: src.organisationId,
              userId: null,
              userName: "Sentinel Maintenance Cron",
              action: "NOTIFICATION_DISPATCHED",
              targetType: "EVENT_SOURCE",
              targetId: src.id,
              details: {
                sourceName: src.name,
                silenceDurationMinutes: liveness.silenceDurationMinutes,
                status: liveness.status,
              },
            }).catch(() => {});
            silentSourcesFlagged += 1;
          }
        }
      }

      // Tenant-scoped cache & old event retention cleanup
      const [delCache, oldEvents] = await Promise.all([
        prisma.ipEnrichmentCache.deleteMany({
          where: { organisationId: org.id, expiresAt: { lte: now } },
        }),
        prisma.securityEvent.findMany({
          where: { organisationId: org.id, occurredAt: { lt: eventCutoff } },
          select: { id: true },
          take: 250,
        }),
      ]);
      expiredRecordsCleaned += delCache.count;

      if (oldEvents.length > 0) {
        const delEvents = await prisma.securityEvent.deleteMany({
          where: { organisationId: org.id, id: { in: oldEvents.map((e) => e.id) } },
        });
        expiredRecordsCleaned += delEvents.count;
      }

      expiredRecordsCleaned += await expireResponseActionsBatch(org.id).catch(() => 0);
      expiredRecordsCleaned += await cleanupFirewallRetentionBatch(org.id, now).catch(() => 0);
    });
  }

  // 3. Global (non-tenant) Ephemeral Token/Bucket Cleanup
  const [r1, r2, r3, r4] = await Promise.all([
    prisma.stateCounter.deleteMany({ where: { expiresAt: { lte: now } } }),
    prisma.rateLimitBucket.deleteMany({ where: { expiresAt: { lte: now } } }),
    prisma.sessionRevocation.deleteMany({ where: { expiresAt: { lte: now } } }),
    prisma.passwordResetToken.deleteMany({ where: { expiresAt: { lte: now } } }),
  ]);
  expiredRecordsCleaned += r1.count + r2.count + r3.count + r4.count;

  return {
    success: true,
    mode: "postgres",
    retriedNotifications,
    silentSourcesFlagged,
    expiredRecordsCleaned,
    durationMs: Date.now() - start,
  };
}
