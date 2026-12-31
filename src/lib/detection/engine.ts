import crypto from "crypto";
import { prisma, isDatabaseConnected, withTenantTransaction } from "@/lib/prisma";
import { withGroupLock } from "./mutex";
import { memoryStore } from "./memory-store";
import { DetectionContext, DetectionResult } from "./types";
import { Severity, AlertStatus } from "@prisma/client";
import { dispatchAlertNotification } from "@/lib/notifications/dispatcher";
import { recordAuditEvent, computeAuditRecordHash } from "@/lib/audit/tamper-evident";

export const DETECTION_RULE_ID = "RULE_FAILED_LOGINS_THRESHOLD_5_IN_5MIN";
export const FAILED_LOGINS_THRESHOLD = 5;
export const SLIDING_WINDOW_MS = 5 * 60 * 1000; // 5 minutes in milliseconds

/**
 * Stage 5: Brute-Force Alert Detection Engine
 *
 * Evaluates whether the threshold of 5 failed logins within 5 minutes has been reached
 * for the same (organisationId, account, eventSourceId).
 *
 * Guarantees:
 * 1. Single Open Alert Per Matching Group: If an alert is already OPEN or INVESTIGATING,
 *    its matchedEventsCount is incremented without spawning duplicate alerts.
 * 2. Concurrency Safety: Process-level group mutex lock prevents race conditions
 *    during rapid concurrent ingestions.
 * 3. Strict Tenant Isolation: All evaluations and queries are strictly scoped to organisationId.
 * 4. Dual-Mode Operation: Runs seamlessly on PostgreSQL via Prisma transactions or in-memory store.
 */
export async function evaluateBruteForceDetection(
  context: DetectionContext
): Promise<DetectionResult> {
  const {
    organisationId,
    eventSourceId,
    sourceName,
    account,
    occurredAt,
    eventId,
  } = context;

  // Process-level serialization: only one request per (org, account, source) evaluates at a time
  const result = await withGroupLock(organisationId, account, eventSourceId, async () => {
    const windowEnd = occurredAt;
    const windowStart = new Date(windowEnd.getTime() - SLIDING_WINDOW_MS);
    const dbConnected = await isDatabaseConnected();

    if (dbConnected) {
      return evaluateDatabaseDetection(context, windowStart, windowEnd);
    }

    return evaluateMemoryDetection(context, windowStart, windowEnd);
  });

  // Stage 7: Trigger minimal-sensitive alert notification on new alert creation
  if (result.action === "CREATED" && result.alert) {
    dispatchAlertNotification(result.alert, organisationId).catch((err) => {
      console.error("Failed to dispatch alert notification:", err);
    });
  }

  return result;
}

/**
 * Database evaluation using Prisma interactive transaction
 */
async function evaluateDatabaseDetection(
  context: DetectionContext,
  windowStart: Date,
  windowEnd: Date
): Promise<DetectionResult> {
  const {
    organisationId,
    eventSourceId,
    sourceName,
    account,
    eventId,
  } = context;

  // Fast atomic batch CTE path: evaluates sliding window count and increments an existing
  // OPEN/INVESTIGATING alert (and links the current event) in a single PgBouncer roundtrip
  // with RLS tenant context set, avoiding multi-roundtrip transaction stalls under bursts.
  const [, fastRows] = await prisma.$transaction([
    prisma.$executeRaw`SELECT set_config('app.current_organisation_id', ${organisationId}, true)`,
    prisma.$queryRaw<
      Array<{
        matchCount: number;
        alertId: string | null;
        title: string | null;
        description: string | null;
        severity: string | null;
        status: string | null;
        detectionRule: string | null;
        account: string | null;
        source: string | null;
        matchedEventsCount: number | null;
        createdAt: Date | null;
        updatedAt: Date | null;
      }>
    >`
      WITH matched AS (
        SELECT COUNT(*)::int AS cnt
        FROM "SecurityEvent"
        WHERE "organisationId" = ${organisationId}
          AND "eventSourceId" = ${eventSourceId}
          AND LOWER("account") = LOWER(${account})
          AND "eventType" = 'auth.login.failed'
          AND "occurredAt" >= ${windowStart}
          AND "occurredAt" <= ${windowEnd}
      ),
      existing AS (
        SELECT "id", "matchedEventsCount"
        FROM "SecurityAlert"
        WHERE "organisationId" = ${organisationId}
          AND LOWER("account") = LOWER(${account})
          AND "source" = ${sourceName}
          AND "status" IN ('OPEN'::"AlertStatus", 'INVESTIGATING'::"AlertStatus")
          AND "detectionRule" = ${DETECTION_RULE_ID}
        ORDER BY "createdAt" DESC
        LIMIT 1
      ),
      upd_event AS (
        UPDATE "SecurityEvent" se
        SET "alertId" = e."id"
        FROM matched m, existing e
        WHERE m.cnt >= ${FAILED_LOGINS_THRESHOLD}
          AND se."organisationId" = ${organisationId}
          AND se."eventSourceId" = ${eventSourceId}
          AND se."eventType" = 'auth.login.failed'
          AND LOWER(se."account") = LOWER(${account})
          AND (
            (se."occurredAt" >= ${windowStart} AND se."occurredAt" <= ${windowEnd})
            OR (${eventId ?? ""} <> '' AND se."id" = ${eventId ?? ""})
          )
          AND (se."alertId" IS NULL OR se."alertId" <> e."id")
        RETURNING se."id"
      ),
      upd_alert AS (
        UPDATE "SecurityAlert" sa
        SET "matchedEventsCount" = CASE
              WHEN EXISTS (SELECT 1 FROM upd_event)
                THEN sa."matchedEventsCount" + (SELECT COUNT(*)::int FROM upd_event)
              WHEN ${eventId ?? ""} = ''
                THEN GREATEST(sa."matchedEventsCount" + 1, m.cnt)
              ELSE sa."matchedEventsCount"
            END,
            "updatedAt" = CASE
              WHEN EXISTS (SELECT 1 FROM upd_event) OR ${eventId ?? ""} = ''
                THEN NOW()
              ELSE sa."updatedAt"
            END
        FROM matched m, existing e
        WHERE sa."id" = e."id"
          AND m.cnt >= ${FAILED_LOGINS_THRESHOLD}
        RETURNING sa."id", sa."title", sa."description", sa."severity"::text AS "severity",
                  sa."status"::text AS "status", sa."detectionRule", sa."account", sa."source",
                  sa."matchedEventsCount", sa."createdAt", sa."updatedAt"
      )
      SELECT
        m.cnt AS "matchCount",
        ua."id" AS "alertId",
        ua."title",
        ua."description",
        ua."severity",
        ua."status",
        ua."detectionRule",
        ua."account",
        ua."source",
        ua."matchedEventsCount",
        ua."createdAt",
        ua."updatedAt"
      FROM matched m
      LEFT JOIN upd_alert ua ON TRUE
    `,
  ]);

  const fast = fastRows[0];
  if (fast) {
    if (fast.matchCount < FAILED_LOGINS_THRESHOLD) {
      return {
        ruleId: DETECTION_RULE_ID,
        thresholdCrossed: false,
        matchedEventsCount: fast.matchCount,
        action: "NONE",
        reason: `${fast.matchCount} of ${FAILED_LOGINS_THRESHOLD} failed logins detected in 5-minute window. Threshold not met.`,
      };
    }

    if (fast.alertId && fast.title && fast.severity && fast.status && fast.detectionRule && fast.account && fast.source && fast.createdAt && fast.updatedAt) {
      return {
        ruleId: DETECTION_RULE_ID,
        thresholdCrossed: true,
        matchedEventsCount: fast.matchedEventsCount ?? fast.matchCount,
        action: "UPDATED",
        alertId: fast.alertId,
        alert: {
          id: fast.alertId,
          title: fast.title,
          description: fast.description ?? "",
          severity: fast.severity as Severity,
          status: fast.status as AlertStatus,
          detectionRule: fast.detectionRule,
          account: fast.account,
          source: fast.source,
          matchedEventsCount: fast.matchedEventsCount ?? fast.matchCount,
          createdAt: new Date(fast.createdAt).toISOString(),
          updatedAt: new Date(fast.updatedAt).toISOString(),
        },
        reason: `Matched event incremented to existing open alert (${fast.alertId}). Duplicate alert prevented.`,
      };
    }
  }

  return withTenantTransaction(organisationId, async (tx) => {
    // 1. Query failed logins for this group within the 5-minute sliding window
    const matchingEvents = await tx.securityEvent.findMany({
      where: {
        organisationId,
        eventSourceId,
        account: {
          equals: account,
          mode: "insensitive",
        },
        eventType: "auth.login.failed",
        occurredAt: {
          gte: windowStart,
          lte: windowEnd,
        },
      },
      orderBy: { occurredAt: "asc" },
      select: { id: true, alertId: true },
    });

    const matchCount = matchingEvents.length;

    // Below threshold: do not alert
    if (matchCount < FAILED_LOGINS_THRESHOLD) {
      return {
        ruleId: DETECTION_RULE_ID,
        thresholdCrossed: false,
        matchedEventsCount: matchCount,
        action: "NONE",
        reason: `${matchCount} of ${FAILED_LOGINS_THRESHOLD} failed logins detected in 5-minute window. Threshold not met.`,
      };
    }

    // 2. Check for an existing OPEN or INVESTIGATING alert for this matching group
    const existingAlert = await tx.securityAlert.findFirst({
      where: {
        organisationId,
        account: {
          equals: account,
          mode: "insensitive",
        },
        source: sourceName,
        status: {
          in: [AlertStatus.OPEN, AlertStatus.INVESTIGATING],
        },
        detectionRule: DETECTION_RULE_ID,
      },
    });

    if (existingAlert) {
      // De-duplication: update the existing alert count, do not create duplicate
      const newCount = Math.max(existingAlert.matchedEventsCount + 1, matchCount);
      const updated = await tx.securityAlert.update({
        where: { id: existingAlert.id },
        data: {
          matchedEventsCount: newCount,
          updatedAt: new Date(),
        },
      });

      // Link current event to the existing alert if not yet linked
      if (eventId) {
        await tx.securityEvent.update({
          where: { id: eventId },
          data: { alertId: existingAlert.id },
        });
      }

      return {
        ruleId: DETECTION_RULE_ID,
        thresholdCrossed: true,
        matchedEventsCount: newCount,
        action: "UPDATED",
        alertId: existingAlert.id,
        alert: {
          id: updated.id,
          title: updated.title,
          description: updated.description,
          severity: updated.severity,
          status: updated.status,
          detectionRule: updated.detectionRule,
          account: updated.account,
          source: updated.source,
          matchedEventsCount: updated.matchedEventsCount,
          createdAt: updated.createdAt.toISOString(),
          updatedAt: updated.updatedAt.toISOString(),
        },
        reason: `Matched event incremented to existing open alert (${existingAlert.id}). Duplicate alert prevented.`,
      };
    }

    // 3. No existing open alert: create new SecurityAlert
    const newAlert = await tx.securityAlert.create({
      data: {
        organisationId,
        title: `Brute-force authentication burst detected for account '${account}'`,
        description: `${matchCount} consecutive failed login attempts detected targeting account '${account}' from source '${sourceName}' within 5 minutes.`,
        severity: Severity.CRITICAL,
        status: AlertStatus.OPEN,
        detectionRule: DETECTION_RULE_ID,
        account,
        source: sourceName,
        matchedEventsCount: matchCount,
      },
    });

    // 4. Associate all matching window events to this new alert
    const eventIdsToLink = matchingEvents.map((e) => e.id);
    if (eventId && !eventIdsToLink.includes(eventId)) {
      eventIdsToLink.push(eventId);
    }

    if (eventIdsToLink.length > 0) {
      await tx.securityEvent.updateMany({
        where: { id: { in: eventIdsToLink } },
        data: { alertId: newAlert.id },
      });
    }

    // 5. Create cryptographically sealed tamper-evident audit record
    const auditId = `aud_${Date.now()}_${crypto.randomBytes(4).toString("hex")}`;
    const auditTime = new Date();
    const auditDetails = {
      rule: DETECTION_RULE_ID,
      account,
      source: sourceName,
      matchedEventsCount: matchCount,
      windowMinutes: 5,
    };
    const latestAudit = await tx.auditRecord.findFirst({
      where: { organisationId },
      orderBy: { createdAt: "desc" },
      select: { recordHash: true },
    });
    const prevHash = latestAudit?.recordHash || "GENESIS";
    const recHash = computeAuditRecordHash(
      {
        id: auditId,
        organisationId,
        action: "ALERT_GENERATED",
        targetType: "ALERT",
        targetId: newAlert.id,
        createdAt: auditTime.toISOString(),
        details: auditDetails,
      },
      prevHash
    );
    await tx.auditRecord.create({
      data: {
        id: auditId,
        organisationId,
        userId: null, // Automated detection engine
        action: "ALERT_GENERATED",
        targetType: "ALERT",
        targetId: newAlert.id,
        details: auditDetails,
        createdAt: auditTime,
        previousHash: prevHash,
        recordHash: recHash,
      },
    });

    return {
      ruleId: DETECTION_RULE_ID,
      thresholdCrossed: true,
      matchedEventsCount: matchCount,
      action: "CREATED",
      alertId: newAlert.id,
      alert: {
        id: newAlert.id,
        title: newAlert.title,
        description: newAlert.description,
        severity: newAlert.severity,
        status: newAlert.status,
        detectionRule: newAlert.detectionRule,
        account: newAlert.account,
        source: newAlert.source,
        matchedEventsCount: newAlert.matchedEventsCount,
        createdAt: newAlert.createdAt.toISOString(),
        updatedAt: newAlert.updatedAt.toISOString(),
      },
      reason: `Threshold of ${FAILED_LOGINS_THRESHOLD} failed logins reached within 5 minutes. New CRITICAL alert created.`,
    };
  });
}

/**
 * In-memory fallback evaluation for demo and testing mode
 */
async function evaluateMemoryDetection(
  context: DetectionContext,
  windowStart: Date,
  windowEnd: Date
): Promise<DetectionResult> {
  const {
    organisationId,
    eventSourceId,
    sourceName,
    account,
    eventId,
  } = context;

  // 1. Query matching events in sliding window
  const matchingEvents = memoryStore.findRecentFailedLogins(
    organisationId,
    account,
    eventSourceId,
    windowStart,
    windowEnd
  );

  const matchCount = matchingEvents.length;

  if (matchCount < FAILED_LOGINS_THRESHOLD) {
    return {
      ruleId: DETECTION_RULE_ID,
      thresholdCrossed: false,
      matchedEventsCount: matchCount,
      action: "NONE",
      reason: `${matchCount} of ${FAILED_LOGINS_THRESHOLD} failed logins detected in 5-minute window. Threshold not met.`,
    };
  }

  // 2. Check for an existing open or investigating alert
  const existingAlert = memoryStore.findOpenAlertForGroup(
    organisationId,
    account,
    sourceName
  );

  if (existingAlert) {
    const newCount = Math.max(existingAlert.matchedEventsCount + 1, matchCount);
    memoryStore.updateAlert(existingAlert.id, {
      matchedEventsCount: newCount,
    });

    if (eventId) {
      memoryStore.linkEventsToAlert([eventId], existingAlert.id);
    }

    return {
      ruleId: DETECTION_RULE_ID,
      thresholdCrossed: true,
      matchedEventsCount: newCount,
      action: "UPDATED",
      alertId: existingAlert.id,
      alert: {
        ...existingAlert,
        matchedEventsCount: newCount,
        updatedAt: new Date().toISOString(),
      },
      reason: `Matched event incremented to existing open alert (${existingAlert.id}). Duplicate alert prevented (In-Memory).`,
    };
  }

  // 3. Create new SecurityAlert in memory
  const alertId = `ALT-${Date.now().toString().slice(-6)}`;
  const nowStr = new Date().toISOString();

  const newAlert = memoryStore.createAlert({
    id: alertId,
    organisationId,
    title: `Brute-force authentication burst detected for account '${account}'`,
    description: `${matchCount} consecutive failed login attempts detected targeting account '${account}' from source '${sourceName}' within 5 minutes.`,
    severity: "CRITICAL",
    status: "OPEN",
    detectionRule: DETECTION_RULE_ID,
    account,
    source: sourceName,
    matchedEventsCount: matchCount,
    createdAt: nowStr,
    updatedAt: nowStr,
    assignedTo: null,
  });

  // Link matching events
  const eventIds = matchingEvents.map((e) => e.id);
  if (eventId && !eventIds.includes(eventId)) {
    eventIds.push(eventId);
  }
  memoryStore.linkEventsToAlert(eventIds, alertId);

  // Add cryptographically sealed tamper-evident audit record
  await recordAuditEvent({
    organisationId,
    userId: null,
    action: "ALERT_GENERATED",
    targetType: "ALERT",
    targetId: alertId,
    details: {
      rule: DETECTION_RULE_ID,
      account,
      source: sourceName,
      matchedEventsCount: matchCount,
      windowMinutes: 5,
    },
  });

  return {
    ruleId: DETECTION_RULE_ID,
    thresholdCrossed: true,
    matchedEventsCount: matchCount,
    action: "CREATED",
    alertId,
    alert: newAlert,
    reason: `Threshold of ${FAILED_LOGINS_THRESHOLD} failed logins reached within 5 minutes. New CRITICAL alert created (In-Memory).`,
  };
}
