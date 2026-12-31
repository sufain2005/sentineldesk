import { prisma, isDatabaseConnected, withTenantTransaction } from "@/lib/prisma";
import { withGroupLock } from "@/lib/detection/mutex";
import { memoryStore } from "@/lib/detection/memory-store";
import { dispatchAlertNotification } from "@/lib/notifications/dispatcher";
import { recordAuditEvent } from "@/lib/audit/tamper-evident";
import { SecurityAlert, Severity } from "@/types/security";

export interface UpsertDetectorAlertParams {
  organisationId: string;
  eventSourceId: string;
  sourceName: string;
  groupKey: string;
  account: string;
  title: string;
  description: string;
  severity: Severity;
  detectionRule: string;
  mitreTechnique: string;
  mitreTactic: string;
  eventId: string;
  matchedEventsCount?: number;
}

/**
 * Creates or increments a single OPEN/INVESTIGATING alert per matching group.
 * Mirrors engine.ts concurrency guarantees (mutex + DB transaction / memoryStore).
 */
export async function upsertDetectorAlert(
  params: UpsertDetectorAlertParams
): Promise<{ alert: SecurityAlert; action: "CREATED" | "UPDATED" }> {
  const {
    organisationId,
    eventSourceId,
    sourceName,
    groupKey,
    account,
    title,
    description,
    severity,
    detectionRule,
    mitreTechnique,
    mitreTactic,
    eventId,
    matchedEventsCount = 1,
  } = params;

  const outcome = await withGroupLock(organisationId, groupKey, eventSourceId, async () => {
    const dbConnected = await isDatabaseConnected();

    if (dbConnected) {
      const txResult = await withTenantTransaction(organisationId, async (tx) => {
        const existing = await tx.securityAlert.findFirst({
          where: {
            organisationId,
            detectionRule,
            account,
            source: sourceName,
            status: { in: ["OPEN", "INVESTIGATING"] },
          },
          orderBy: { createdAt: "desc" },
        });

        if (existing) {
          const nextCount = Math.max(existing.matchedEventsCount + 1, matchedEventsCount);
          const updated = await tx.securityAlert.update({
            where: { id: existing.id },
            data: {
              matchedEventsCount: nextCount,
              description,
              mitreTechnique: existing.mitreTechnique ?? mitreTechnique,
              mitreTactic: existing.mitreTactic ?? mitreTactic,
              updatedAt: new Date(),
            },
          });
          await tx.securityEvent
            .updateMany({ where: { id: eventId, organisationId }, data: { alertId: updated.id } })
            .catch(() => {});

          const alert: SecurityAlert = {
            id: updated.id,
            title: updated.title,
            description: updated.description,
            severity: updated.severity as Severity,
            status: updated.status,
            detectionRule: updated.detectionRule,
            mitreTechnique: updated.mitreTechnique,
            mitreTactic: updated.mitreTactic,
            account: updated.account,
            source: updated.source,
            matchedEventsCount: updated.matchedEventsCount,
            createdAt: updated.createdAt.toISOString(),
            updatedAt: updated.updatedAt.toISOString(),
          };
          return { alert, action: "UPDATED" as const };
        }

        const created = await tx.securityAlert.create({
          data: {
            organisationId,
            title,
            description,
            severity,
            status: "OPEN",
            detectionRule,
            mitreTechnique,
            mitreTactic,
            account,
            source: sourceName,
            matchedEventsCount,
          },
        });
        await tx.securityEvent
          .updateMany({ where: { id: eventId, organisationId }, data: { alertId: created.id } })
          .catch(() => {});

        const alert: SecurityAlert = {
          id: created.id,
          title: created.title,
          description: created.description,
          severity: created.severity as Severity,
          status: created.status,
          detectionRule: created.detectionRule,
          mitreTechnique: created.mitreTechnique,
          mitreTactic: created.mitreTactic,
          account: created.account,
          source: created.source,
          matchedEventsCount: created.matchedEventsCount,
          createdAt: created.createdAt.toISOString(),
          updatedAt: created.updatedAt.toISOString(),
        };
        return { alert, action: "CREATED" as const };
      });

      if (txResult.action === "CREATED") {
        await recordAuditEvent({
          organisationId,
          userId: null,
          userName: "Sentinel Detection Engine",
          action: "ALERT_GENERATED",
          targetType: "ALERT",
          targetId: txResult.alert.id,
          details: { detectionRule, mitreTechnique, mitreTactic, account, sourceName },
        }).catch(() => {});
      }

      return txResult;
    }

    // In-memory store path
    const existingMem = memoryStore
      .getAlerts(organisationId)
      .find(
        (a) =>
          a.detectionRule === detectionRule &&
          a.account.toLowerCase() === account.toLowerCase() &&
          a.source === sourceName &&
          (a.status === "OPEN" || a.status === "INVESTIGATING")
      );

    if (existingMem) {
      const nextCount = Math.max(existingMem.matchedEventsCount + 1, matchedEventsCount);
      const updated = memoryStore.updateAlert(existingMem.id, {
        matchedEventsCount: nextCount,
        description,
        mitreTechnique: existingMem.mitreTechnique ?? mitreTechnique,
        mitreTactic: existingMem.mitreTactic ?? mitreTactic,
      });
      return { alert: updated || existingMem, action: "UPDATED" as const };
    }

    const alertId = `ALT-DET-${Date.now()}-${Math.random().toString(36).slice(2, 5).toUpperCase()}`;
    const nowIso = new Date().toISOString();
    const newAlert: SecurityAlert & { organisationId: string } = {
      id: alertId,
      organisationId,
      title,
      description,
      severity,
      status: "OPEN",
      detectionRule,
      mitreTechnique,
      mitreTactic,
      account,
      source: sourceName,
      matchedEventsCount,
      createdAt: nowIso,
      updatedAt: nowIso,
      assignedTo: null,
      assignedToId: null,
    };
    memoryStore.createAlert(newAlert);

    await recordAuditEvent({
      organisationId,
      userId: null,
      userName: "Sentinel Detection Engine",
      action: "ALERT_GENERATED",
      targetType: "ALERT",
      targetId: alertId,
      details: { detectionRule, mitreTechnique, mitreTactic, account, sourceName },
    });

    return { alert: newAlert, action: "CREATED" as const };
  });

  if (outcome.action === "CREATED") {
    dispatchAlertNotification(
      {
        id: outcome.alert.id,
        title: outcome.alert.title,
        severity: outcome.alert.severity,
        detectionRule: outcome.alert.detectionRule,
        account: outcome.alert.account,
        source: outcome.alert.source,
        matchedEventsCount: outcome.alert.matchedEventsCount,
      },
      organisationId
    ).catch((err) => {
      console.error("Failed to dispatch detector notification:", err);
    });
  }

  return outcome;
}
