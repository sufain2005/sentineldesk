import { sendEmail } from "./email";
import { retryRawSignedWebhook } from "@/lib/response/webhook";
import { prisma, isDatabaseConnected, runWithTenant } from "@/lib/prisma";
import { memoryStore } from "@/lib/detection/memory-store";
import { appendAuditRecord } from "@/lib/audit/tamper-evident";
import {
  NotificationConfig,
  NotificationDelivery,
  DeliveryStatus,
  Severity,
  SecurityAlert,
} from "@/types/security";

// Severity ordering for threshold comparison
const SEVERITY_LEVELS: Record<Severity, number> = {
  INFO: 1,
  LOW: 2,
  MEDIUM: 3,
  HIGH: 4,
  CRITICAL: 5,
};

/**
 * Stage 7: SOC Alert Dispatcher with Minimal Sensitive Detail
 *
 * OWASP & SOC Best Practices:
 * 1. Minimal Sensitive Detail: Outbound notifications (emails, SMS, webhooks) must NEVER
 *    include cleartext credentials, tokens, passwords, or raw packet traces.
 *    They should include sufficient operational context (Alert ID, severity, account name,
 *    source, rule ID, and a link to the secure authenticated incident console).
 * 2. Tenant Isolation: Recipient emails and delivery records are strictly scoped to the organisation.
 * 3. Delivery Status Tracking: Full lifecycle tracked: PENDING -> DELIVERED / RETRYING / FAILED.
 * 4. Exponential Backoff & Controlled Retry: Failed notifications can be retried up to maxAttempts.
 */

// In-memory test failure toggle for unit testing retry flows
let mockTransportFailure = false;
let mockTransportErrorReason = "SMTP connection timed out to relay host (504 Gateway Timeout)";

export function setMockTransportFailure(shouldFail: boolean, reason?: string) {
  mockTransportFailure = shouldFail;
  if (reason) mockTransportErrorReason = reason;
}

/**
 * Formats a clean notification summary with minimal sensitive detail.
 */
export function formatMinimalAlertNotification(
  alert: Pick<
    SecurityAlert,
    "id" | "title" | "severity" | "detectionRule" | "account" | "source" | "matchedEventsCount"
  >,
  orgSlug: string = "default"
): { subject: string; snippet: string } {
  const subject = `[${alert.severity} ALERT] ${alert.title}`;
  const incidentUrl = `/alerts?alertId=${alert.id}&tenant=${orgSlug}`;

  const snippet = [
    `ALERT_ID: ${alert.id}`,
    `SEVERITY: ${alert.severity}`,
    `RULE: ${alert.detectionRule}`,
    `TARGET_ACCOUNT: ${alert.account}`,
    `SOURCE: ${alert.source}`,
    `MATCHED_EVENTS: ${alert.matchedEventsCount}`,
    `INCIDENT_CONSOLE: ${incidentUrl}`,
    `CLASSIFICATION: SENSITIVE - SOC EYES ONLY (Raw credentials redacted)`,
  ].join(" | ");

  return { subject, snippet };
}

/**
 * Checks if an alert's severity meets or exceeds the tenant's configured minimum severity.
 */
export function meetsSeverityThreshold(alertSeverity: Severity, minSeverity: Severity): boolean {
  return SEVERITY_LEVELS[alertSeverity] >= SEVERITY_LEVELS[minSeverity];
}

/**
 * Retrieves the notification configuration for a tenant.
 */
export async function getTenantNotificationConfig(
  organisationId: string
): Promise<NotificationConfig> {
  const dbConnected = await isDatabaseConnected();

  if (dbConnected) {
    const config = await prisma.notificationConfig.findUnique({
      where: { organisationId },
    });

    if (config) {
      return {
        id: config.id,
        organisationId: config.organisationId,
        channel: config.channel as "EMAIL" | "WEBHOOK",
        enabled: config.enabled,
        recipient: config.recipient,
        minSeverity: config.minSeverity as Severity,
        includeMinimal: config.includeMinimal,
        createdAt: config.createdAt.toISOString(),
        updatedAt: config.updatedAt.toISOString(),
      };
    }
  }

  return memoryStore.getNotificationConfig(organisationId);
}

/**
 * Updates notification configuration for a tenant (Admin only).
 * Records an append-only audit record.
 */
export async function updateTenantNotificationConfig(
  organisationId: string,
  updates: Partial<Pick<NotificationConfig, "enabled" | "recipient" | "minSeverity" | "channel">>,
  actorUserId: string,
  ipAddress?: string
): Promise<NotificationConfig> {
  if (updates.channel && updates.channel !== "EMAIL") throw new Error("Only EMAIL transport is supported");
  // Validate recipient email if provided
  if (updates.recipient !== undefined) {
    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    if (!emailRegex.test(updates.recipient)) {
      throw new Error(`Invalid recipient email address: '${updates.recipient}'`);
    }
  }

  const dbConnected = await isDatabaseConnected();
  let updatedConfig: NotificationConfig;

  if (dbConnected) {
    const saved = await prisma.notificationConfig.upsert({
      where: { organisationId },
      create: {
        organisationId,
        channel: updates.channel || "EMAIL",
        enabled: updates.enabled ?? true,
        recipient: updates.recipient || "soc-alerts@sentineldesk.internal",
        minSeverity: (updates.minSeverity as any) || "HIGH",
        includeMinimal: true,
      },
      update: {
        ...(updates.channel && { channel: updates.channel }),
        ...(updates.enabled !== undefined && { enabled: updates.enabled }),
        ...(updates.recipient && { recipient: updates.recipient }),
        ...(updates.minSeverity && { minSeverity: updates.minSeverity as any }),
      },
    });

    updatedConfig = {
      id: saved.id,
      organisationId: saved.organisationId,
      channel: saved.channel as "EMAIL" | "WEBHOOK",
      enabled: saved.enabled,
      recipient: saved.recipient,
      minSeverity: saved.minSeverity as Severity,
      includeMinimal: saved.includeMinimal,
      createdAt: saved.createdAt.toISOString(),
      updatedAt: saved.updatedAt.toISOString(),
    };
  } else {
    const current = memoryStore.getNotificationConfig(organisationId);
    updatedConfig = memoryStore.saveNotificationConfig({
      ...current,
      ...updates,
      updatedAt: new Date().toISOString(),
    });
  }

  // Record audit record in append-only cryptographic log
  await appendAuditRecord({
    organisationId,
    userId: actorUserId,
    action: "NOTIFICATION_CONFIG_UPDATED",
    targetType: "NOTIFICATION",
    targetId: updatedConfig.id,
    ipAddress,
    details: {
      channel: updatedConfig.channel,
      enabled: updatedConfig.enabled,
      recipient: updatedConfig.recipient,
      minSeverity: updatedConfig.minSeverity,
    },
  });

  return updatedConfig;
}

/**
 * Dispatches an alert notification if tenant notification rules match.
 */
export async function dispatchAlertNotification(
  alert: Pick<
    SecurityAlert,
    "id" | "title" | "severity" | "detectionRule" | "account" | "source" | "matchedEventsCount"
  >,
  organisationId: string
): Promise<NotificationDelivery | null> {
  const config = await getTenantNotificationConfig(organisationId);

  // 1. Check if notifications are enabled
  if (!config.enabled) {
    return null;
  }

  // 2. Check if severity meets minimum configured threshold
  if (!meetsSeverityThreshold(alert.severity, config.minSeverity)) {
    return null;
  }

  // 3. Format payload snippet with minimal sensitive detail
  const { subject, snippet } = formatMinimalAlertNotification(alert, organisationId);

  const deliveryId = `del_${Date.now()}_${Math.random().toString(36).substring(2, 6)}`;
  const now = new Date();

  // 4. Simulate delivery execution (mock transport / SMTP relay)
  let isFailed = mockTransportFailure;
  if (!isFailed) {
    try {
      if (config.channel !== "EMAIL") throw new Error("Unsupported transport");
      await sendEmail(config.recipient, subject, snippet);
    } catch { isFailed = true; }
  }
  const initialStatus: DeliveryStatus = isFailed ? "RETRYING" : "DELIVERED";
  const deliveredAt = isFailed ? null : now.toISOString();
  const errorReason = isFailed ? "Transport failed or is not configured" : null;

  const dbConnected = await isDatabaseConnected();

  if (dbConnected) {
    const record = await prisma.notificationDelivery.create({
      data: {
        id: deliveryId,
        organisationId,
        alertId: alert.id,
        channel: config.channel,
        recipient: config.recipient,
        subject,
        payloadSnippet: snippet,
        status: initialStatus as any,
        attempts: 1,
        maxAttempts: 3,
        errorReason,
        deliveredAt: deliveredAt ? new Date(deliveredAt) : null,
        lastAttemptAt: now,
      },
    });

    const delivery: NotificationDelivery = {
      id: record.id,
      organisationId: record.organisationId,
      alertId: record.alertId,
      alertTitle: alert.title,
      channel: record.channel,
      recipient: record.recipient,
      subject: record.subject,
      payloadSnippet: record.payloadSnippet,
      status: record.status as DeliveryStatus,
      attempts: record.attempts,
      maxAttempts: record.maxAttempts,
      errorReason: record.errorReason,
      deliveredAt: record.deliveredAt ? record.deliveredAt.toISOString() : null,
      lastAttemptAt: record.lastAttemptAt.toISOString(),
      createdAt: record.createdAt.toISOString(),
    };

    return delivery;
  }

  const memoryDelivery: NotificationDelivery = {
    id: deliveryId,
    organisationId,
    alertId: alert.id,
    alertTitle: alert.title,
    channel: config.channel,
    recipient: config.recipient,
    subject,
    payloadSnippet: snippet,
    status: initialStatus,
    attempts: 1,
    maxAttempts: 3,
    errorReason,
    deliveredAt,
    lastAttemptAt: now.toISOString(),
    createdAt: now.toISOString(),
  };

  return memoryStore.addNotificationDelivery(memoryDelivery);
}

/**
 * Retries a failed or retrying notification delivery with exponential backoff handling.
 */
export async function retryNotificationDelivery(
  deliveryId: string,
  organisationId: string,
  actorUserId?: string
): Promise<NotificationDelivery> {
  const dbConnected = await isDatabaseConnected();

  let delivery: NotificationDelivery | undefined;

  if (dbConnected) {
    const record = await prisma.notificationDelivery.findFirst({
      where: { id: deliveryId, organisationId },
    });
    if (record) {
      delivery = {
        id: record.id,
        organisationId: record.organisationId,
        alertId: record.alertId,
        channel: record.channel,
        recipient: record.recipient,
        subject: record.subject,
        payloadSnippet: record.payloadSnippet,
        status: record.status as DeliveryStatus,
        attempts: record.attempts,
        maxAttempts: record.maxAttempts,
        errorReason: record.errorReason,
        deliveredAt: record.deliveredAt ? record.deliveredAt.toISOString() : null,
        lastAttemptAt: record.lastAttemptAt.toISOString(),
        createdAt: record.createdAt.toISOString(),
      };
    }
  } else {
    delivery = memoryStore.getNotificationDeliveryById(deliveryId, organisationId);
  }

  if (!delivery) {
    throw new Error(`Notification delivery '${deliveryId}' not found for organisation '${organisationId}'.`);
  }

  // If already delivered, no retry needed
  if (delivery.status === "DELIVERED") {
    return delivery;
  }

  const nextAttempt = delivery.attempts + 1;
  const now = new Date();

  // If attempts have reached maxAttempts, transition to FAILED
  if (nextAttempt > delivery.maxAttempts) {
    const failedUpdates = {
      status: "FAILED" as DeliveryStatus,
      attempts: delivery.maxAttempts,
      errorReason: `Exceeded maximum allowable retry attempts (${delivery.maxAttempts}/${delivery.maxAttempts}). Delivery permanently failed.`,
      lastAttemptAt: now.toISOString(),
    };

    if (dbConnected) {
      await runWithTenant(organisationId, () =>
        prisma.notificationDelivery.update({
          where: { id: delivery.id },
          data: {
            status: "FAILED" as any,
            attempts: delivery.maxAttempts,
            errorReason: failedUpdates.errorReason,
            lastAttemptAt: now,
          },
        })
      );
    } else {
      memoryStore.updateNotificationDelivery(delivery.id, failedUpdates);
    }

    return { ...delivery, ...failedUpdates };
  }

  // Attempt delivery
  let isFailed = mockTransportFailure;
  if (!isFailed) {
    try {
      if (delivery.channel === "WEBHOOK") {
        const res = await retryRawSignedWebhook({
          url: delivery.recipient,
          payloadJson: delivery.payloadSnippet,
        });
        if (!res.ok) throw new Error(res.error || "Webhook retry failed");
      } else if (delivery.channel !== "EMAIL") {
        throw new Error("Unsupported transport");
      } else {
        await sendEmail(delivery.recipient, delivery.subject, delivery.payloadSnippet);
      }
    } catch { isFailed = true; }
  }
  const newStatus: DeliveryStatus = isFailed
    ? nextAttempt >= delivery.maxAttempts
      ? "FAILED"
      : "RETRYING"
    : "DELIVERED";
  const deliveredAt = isFailed ? null : now.toISOString();
  const errorReason = isFailed ? "Transport failed or is not configured" : null;

  const updates = {
    status: newStatus,
    attempts: nextAttempt,
    deliveredAt,
    errorReason,
    lastAttemptAt: now.toISOString(),
  };

  if (dbConnected) {
    await runWithTenant(organisationId, () =>
      prisma.notificationDelivery.update({
        where: { id: delivery.id },
        data: {
          status: newStatus as any,
          attempts: nextAttempt,
          deliveredAt: deliveredAt ? new Date(deliveredAt) : null,
          errorReason,
          lastAttemptAt: now,
        },
      })
    );
  } else {
    memoryStore.updateNotificationDelivery(delivery.id, updates);
  }

  // Audit record for the retry action
  await appendAuditRecord({
    organisationId,
    userId: actorUserId || null,
    action: "NOTIFICATION_RETRIED",
    targetType: "NOTIFICATION",
    targetId: delivery.id,
    details: {
      alertId: delivery.alertId,
      attemptNumber: nextAttempt,
      resultingStatus: newStatus,
      recipient: delivery.recipient,
    },
  });

  return { ...delivery, ...updates };
}

/**
 * Retrieves all notification deliveries for an organisation.
 */
export async function getTenantNotificationDeliveries(
  organisationId: string,
  limit = 50
): Promise<NotificationDelivery[]> {
  const dbConnected = await isDatabaseConnected();

  if (dbConnected) {
    const list = await prisma.notificationDelivery.findMany({
      where: { organisationId },
      orderBy: { createdAt: "desc" },
      take: limit,
      include: {
        alert: {
          select: { title: true },
        },
      },
    });

    return list.map((d) => ({
      id: d.id,
      organisationId: d.organisationId,
      alertId: d.alertId,
      alertTitle: d.alert?.title,
      channel: d.channel,
      recipient: d.recipient,
      subject: d.subject,
      payloadSnippet: d.payloadSnippet,
      status: d.status as DeliveryStatus,
      attempts: d.attempts,
      maxAttempts: d.maxAttempts,
      errorReason: d.errorReason,
      deliveredAt: d.deliveredAt ? d.deliveredAt.toISOString() : null,
      lastAttemptAt: d.lastAttemptAt.toISOString(),
      createdAt: d.createdAt.toISOString(),
    }));
  }

  return memoryStore.getNotificationDeliveries(organisationId, limit);
}

/**
 * Records a webhook notification attempt (SOAR NOTIFY / REVOKE_SESSIONS) in the delivery queue
 * so failed deliveries automatically enter RETRYING and appear in System Health.
 */
export async function enqueueWebhookNotificationDelivery(params: {
  organisationId: string;
  alertId: string;
  recipientUrl: string;
  subject: string;
  payloadJson: string;
  delivered: boolean;
  errorReason?: string | null;
}): Promise<void> {
  const now = new Date();
  const status: DeliveryStatus = params.delivered ? "DELIVERED" : "RETRYING";
  const deliveryId = `del_wh_${Date.now()}_${Math.random().toString(36).substring(2, 6)}`;
  const dbConnected = await isDatabaseConnected();

  if (dbConnected) {
    await prisma.notificationDelivery.create({
      data: {
        id: deliveryId,
        organisationId: params.organisationId,
        alertId: params.alertId,
        channel: "WEBHOOK",
        recipient: params.recipientUrl,
        subject: params.subject,
        payloadSnippet: params.payloadJson.slice(0, 1500),
        status: status as any,
        attempts: 1,
        maxAttempts: 3,
        errorReason: params.delivered ? null : params.errorReason || "Initial webhook delivery failed",
        deliveredAt: params.delivered ? now : null,
        lastAttemptAt: now,
      },
    });
    return;
  }

  memoryStore.addNotificationDelivery({
    id: deliveryId,
    organisationId: params.organisationId,
    alertId: params.alertId,
    channel: "WEBHOOK",
    recipient: params.recipientUrl,
    subject: params.subject,
    payloadSnippet: params.payloadJson.slice(0, 1500),
    status,
    attempts: 1,
    maxAttempts: 3,
    errorReason: params.delivered ? null : params.errorReason || "Initial webhook delivery failed",
    deliveredAt: params.delivered ? now.toISOString() : null,
    lastAttemptAt: now.toISOString(),
    createdAt: now.toISOString(),
  });
}
