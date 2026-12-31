import crypto from "crypto";
import { prisma, isDatabaseConnected, runWithTenant } from "@/lib/prisma";
import {
  isPrivateOrLoopbackIp,
  listIpEntries,
  addIpListEntry,
  removeIpListEntry,
} from "@/lib/ip/intelligence";
import { validateWebhookUrl } from "@/lib/notifications/webhook-validator";
import { consumeRateLimitBucket } from "@/lib/auth/db-rate-limit";
import { recordAuditEvent } from "@/lib/audit/tamper-evident";
import { enqueueWebhookNotificationDelivery } from "@/lib/notifications/dispatcher";
import { deliverSignedWebhook } from "./webhook";

export type ResponseActionType = "BLOCK_IP" | "REVOKE_SESSIONS" | "NOTIFY";
export type ResponseActionStatus =
  | "PROPOSED"
  | "APPROVED"
  | "EXECUTED"
  | "REJECTED"
  | "FAILED"
  | "EXPIRED"
  | "DRY_RUN";

export interface ResponseSettingsRecord {
  organisationId: string;
  killSwitchEnabled: boolean;
  dryRunMode: boolean;
  maxBlockDurationHours: number;
  autoActionMaxPerHour: number;
  webhookUrl: string | null;
  revokeWebhookUrl: string | null;
  updatedAt: string;
}

export interface ResponseActionRecord {
  id: string;
  organisationId: string;
  alertId: string | null;
  ruleId: string | null;
  actionType: ResponseActionType;
  target: string;
  payload: Record<string, unknown> | null;
  status: ResponseActionStatus;
  autoRun: boolean;
  proposedById: string | null;
  approvedById: string | null;
  expiresAt: string | null;
  executedAt: string | null;
  resultSummary: string | null;
  createdAt: string;
  updatedAt: string;
}

const memorySettings = new Map<string, ResponseSettingsRecord>();
const memoryActions = new Map<string, ResponseActionRecord[]>();

function makeDefaultSettings(organisationId: string): ResponseSettingsRecord {
  return {
    organisationId,
    killSwitchEnabled: false,
    dryRunMode: false,
    maxBlockDurationHours: 24,
    autoActionMaxPerHour: 10,
    webhookUrl: null,
    revokeWebhookUrl: null,
    updatedAt: new Date().toISOString(),
  };
}

export function normalizeResponseActionType(raw: string): ResponseActionType {
  const upper = raw.trim().toUpperCase();
  if (upper === "BLOCK_IP" || upper === "REVOKE_SESSIONS" || upper === "NOTIFY") {
    return upper;
  }
  throw new Error(`Unsupported response action type: ${raw}`);
}

export async function getResponseSettings(
  organisationId: string
): Promise<ResponseSettingsRecord> {
  const dbConnected = await isDatabaseConnected();
  if (dbConnected) {
    const row = await prisma.responseSettings.findUnique({ where: { organisationId } });
    if (row) {
      return {
        organisationId: row.organisationId,
        killSwitchEnabled: row.killSwitchEnabled,
        dryRunMode: row.dryRunMode,
        maxBlockDurationHours: row.maxBlockDurationHours,
        autoActionMaxPerHour: row.autoActionMaxPerHour,
        webhookUrl: row.webhookUrl,
        revokeWebhookUrl: row.revokeWebhookUrl,
        updatedAt: row.updatedAt.toISOString(),
      };
    }
    return makeDefaultSettings(organisationId);
  }

  const existing = memorySettings.get(organisationId);
  if (existing) return existing;
  const created = makeDefaultSettings(organisationId);
  memorySettings.set(organisationId, created);
  return created;
}

export async function updateResponseSettings(params: {
  organisationId: string;
  userId: string;
  userName: string;
  killSwitchEnabled?: boolean;
  dryRunMode?: boolean;
  maxBlockDurationHours?: number;
  autoActionMaxPerHour?: number;
  webhookUrl?: string | null;
  revokeWebhookUrl?: string | null;
}): Promise<ResponseSettingsRecord> {
  const current = await getResponseSettings(params.organisationId);

  let cleanWebhook = current.webhookUrl;
  if (params.webhookUrl !== undefined) {
    if (!params.webhookUrl || !params.webhookUrl.trim()) {
      cleanWebhook = null;
    } else {
      const check = validateWebhookUrl(params.webhookUrl.trim());
      if (!check.isValid || !check.sanitizedUrl) {
        throw new Error(check.error || "Notify webhook URL failed SSRF validation.");
      }
      cleanWebhook = check.sanitizedUrl;
    }
  }

  let cleanRevokeWebhook = current.revokeWebhookUrl;
  if (params.revokeWebhookUrl !== undefined) {
    if (!params.revokeWebhookUrl || !params.revokeWebhookUrl.trim()) {
      cleanRevokeWebhook = null;
    } else {
      const check = validateWebhookUrl(params.revokeWebhookUrl.trim());
      if (!check.isValid || !check.sanitizedUrl) {
        throw new Error(check.error || "Revoke webhook URL failed SSRF validation.");
      }
      cleanRevokeWebhook = check.sanitizedUrl;
    }
  }

  const maxBlockDurationHours =
    params.maxBlockDurationHours !== undefined
      ? Math.max(1, Math.min(168, Math.floor(params.maxBlockDurationHours)))
      : current.maxBlockDurationHours;

  const autoActionMaxPerHour =
    params.autoActionMaxPerHour !== undefined
      ? Math.max(1, Math.min(200, Math.floor(params.autoActionMaxPerHour)))
      : current.autoActionMaxPerHour;

  const next: ResponseSettingsRecord = {
    organisationId: params.organisationId,
    killSwitchEnabled: params.killSwitchEnabled ?? current.killSwitchEnabled,
    dryRunMode: params.dryRunMode ?? current.dryRunMode,
    maxBlockDurationHours,
    autoActionMaxPerHour,
    webhookUrl: cleanWebhook,
    revokeWebhookUrl: cleanRevokeWebhook,
    updatedAt: new Date().toISOString(),
  };

  const dbConnected = await isDatabaseConnected();
  if (dbConnected) {
    await prisma.responseSettings.upsert({
      where: { organisationId: params.organisationId },
      create: {
        organisationId: params.organisationId,
        killSwitchEnabled: next.killSwitchEnabled,
        dryRunMode: next.dryRunMode,
        maxBlockDurationHours: next.maxBlockDurationHours,
        autoActionMaxPerHour: next.autoActionMaxPerHour,
        webhookUrl: next.webhookUrl,
        revokeWebhookUrl: next.revokeWebhookUrl,
      },
      update: {
        killSwitchEnabled: next.killSwitchEnabled,
        dryRunMode: next.dryRunMode,
        maxBlockDurationHours: next.maxBlockDurationHours,
        autoActionMaxPerHour: next.autoActionMaxPerHour,
        webhookUrl: next.webhookUrl,
        revokeWebhookUrl: next.revokeWebhookUrl,
      },
    });
  } else {
    memorySettings.set(params.organisationId, next);
  }

  await recordAuditEvent({
    organisationId: params.organisationId,
    userId: params.userId,
    userName: params.userName,
    action: "RESPONSE_SETTINGS_UPDATED",
    targetType: "RESPONSE_ACTION",
    targetId: `settings:${params.organisationId}`,
    details: {
      killSwitchEnabled: next.killSwitchEnabled,
      dryRunMode: next.dryRunMode,
      maxBlockDurationHours: next.maxBlockDurationHours,
      autoActionMaxPerHour: next.autoActionMaxPerHour,
      hasWebhookUrl: Boolean(next.webhookUrl),
      hasRevokeWebhookUrl: Boolean(next.revokeWebhookUrl),
    },
  });

  return next;
}

function mapDbAction(row: {
  id: string;
  organisationId: string;
  alertId: string | null;
  ruleId: string | null;
  actionType: string;
  target: string;
  payload: unknown;
  status: string;
  autoRun: boolean;
  proposedById: string | null;
  approvedById: string | null;
  expiresAt: Date | null;
  executedAt: Date | null;
  resultSummary: string | null;
  createdAt: Date;
  updatedAt: Date;
}): ResponseActionRecord {
  return {
    id: row.id,
    organisationId: row.organisationId,
    alertId: row.alertId,
    ruleId: row.ruleId,
    actionType: row.actionType as ResponseActionType,
    target: row.target,
    payload: (row.payload as Record<string, unknown> | null) ?? null,
    status: row.status as ResponseActionStatus,
    autoRun: row.autoRun,
    proposedById: row.proposedById,
    approvedById: row.approvedById,
    expiresAt: row.expiresAt ? row.expiresAt.toISOString() : null,
    executedAt: row.executedAt ? row.executedAt.toISOString() : null,
    resultSummary: row.resultSummary,
    createdAt: row.createdAt.toISOString(),
    updatedAt: row.updatedAt.toISOString(),
  };
}

async function saveActionUpdate(
  action: ResponseActionRecord
): Promise<ResponseActionRecord> {
  const dbConnected = await isDatabaseConnected();
  const updated = { ...action, updatedAt: new Date().toISOString() };

  if (dbConnected) {
    await runWithTenant(updated.organisationId, async () => {
      await prisma.responseAction.update({
        where: { id: updated.id },
        data: {
          status: updated.status,
          approvedById: updated.approvedById,
          expiresAt: updated.expiresAt ? new Date(updated.expiresAt) : null,
          executedAt: updated.executedAt ? new Date(updated.executedAt) : null,
          resultSummary: updated.resultSummary,
          payload: (updated.payload ?? {}) as object,
        },
      });
    });
  } else {
    const list = memoryActions.get(updated.organisationId) || [];
    const idx = list.findIndex((a) => a.id === updated.id);
    if (idx >= 0) {
      list[idx] = updated;
      memoryActions.set(updated.organisationId, list);
    }
  }
  return updated;
}

async function validateActionSafety(
  organisationId: string,
  actionType: ResponseActionType,
  target: string,
  settings: ResponseSettingsRecord
): Promise<{ cleanTarget: string; resolvedWebhookUrl?: string }> {
  const trimmed = target.trim();
  if (!trimmed) {
    throw new Error("Response target is required.");
  }

  if (actionType === "BLOCK_IP") {
    if (isPrivateOrLoopbackIp(trimmed)) {
      throw new Error("Refused BLOCK_IP: private, loopback, or reserved IPs cannot be blocklisted.");
    }
    const allowlist = await listIpEntries(organisationId, "ALLOWLIST");
    if (allowlist.some((e) => e.ipAddress.toLowerCase() === trimmed.toLowerCase())) {
      throw new Error(`Refused BLOCK_IP: ${trimmed} is on the tenant allowlist.`);
    }
    return { cleanTarget: trimmed };
  }

  if (actionType === "REVOKE_SESSIONS") {
    const candidateUrl = trimmed.startsWith("http://") || trimmed.startsWith("https://")
      ? trimmed
      : settings.revokeWebhookUrl;
    if (trimmed.startsWith("http://") || trimmed.startsWith("https://") || candidateUrl) {
      const check = validateWebhookUrl(candidateUrl || "");
      if (!check.isValid || !check.sanitizedUrl) {
        throw new Error(check.error || "Session revocation webhook URL failed SSRF validation.");
      }
      return { cleanTarget: trimmed, resolvedWebhookUrl: check.sanitizedUrl };
    }
    // Note: can also be proposed without URL yet if Admin plans to configure revokeWebhookUrl before approval
    return { cleanTarget: trimmed };
  }

  // NOTIFY
  const notifyUrl = trimmed.startsWith("http://") || trimmed.startsWith("https://")
    ? trimmed
    : settings.webhookUrl;
  if (trimmed.startsWith("http://") || trimmed.startsWith("https://")) {
    const check = validateWebhookUrl(trimmed);
    if (!check.isValid || !check.sanitizedUrl) {
      throw new Error(check.error || "Notify webhook URL failed SSRF validation.");
    }
    return { cleanTarget: check.sanitizedUrl, resolvedWebhookUrl: check.sanitizedUrl };
  }
  if (notifyUrl) {
    const check = validateWebhookUrl(notifyUrl);
    if (!check.isValid || !check.sanitizedUrl) {
      throw new Error(check.error || "Configured webhook URL failed SSRF validation.");
    }
    return { cleanTarget: trimmed, resolvedWebhookUrl: check.sanitizedUrl };
  }

  return { cleanTarget: trimmed };
}

export async function executeResponseAction(params: {
  action: ResponseActionRecord;
  actorUserId?: string | null;
  actorUserName?: string;
}): Promise<ResponseActionRecord> {
  const { action } = params;
  const settings = await getResponseSettings(action.organisationId);
  const actorName = params.actorUserName || "Sentinel SOAR";

  // 1. Global kill switch check (blocks all live & dry executions)
  if (settings.killSwitchEnabled) {
    const halted = await saveActionUpdate({
      ...action,
      status: action.status === "APPROVED" ? "APPROVED" : "PROPOSED",
      resultSummary: "Halted: global SOAR kill switch is enabled.",
    });
    await recordAuditEvent({
      organisationId: halted.organisationId,
      userId: params.actorUserId ?? null,
      userName: actorName,
      action: "RESPONSE_EXECUTED",
      targetType: "RESPONSE_ACTION",
      targetId: halted.id,
      details: {
        actionType: halted.actionType,
        target: halted.target,
        haltedByKillSwitch: true,
      },
    });
    return halted;
  }

  // 2. Re-validate target safety right at execution time (handles allowlist/SSRF changes since proposal)
  let safety: { cleanTarget: string; resolvedWebhookUrl?: string };
  try {
    safety = await validateActionSafety(
      action.organisationId,
      action.actionType,
      action.target,
      settings
    );
  } catch (err) {
    const failed = await saveActionUpdate({
      ...action,
      status: "FAILED",
      resultSummary: err instanceof Error ? err.message : "Safety validation failed",
    });
    await recordAuditEvent({
      organisationId: failed.organisationId,
      userId: params.actorUserId ?? null,
      userName: actorName,
      action: "RESPONSE_EXECUTED",
      targetType: "RESPONSE_ACTION",
      targetId: failed.id,
      details: { actionType: failed.actionType, status: "FAILED", reason: failed.resultSummary },
    });
    return failed;
  }

  const now = new Date();
  const requestedHours = Number(action.payload?.durationHours || settings.maxBlockDurationHours);
  const clampedHours = Math.max(1, Math.min(settings.maxBlockDurationHours, requestedHours));
  const expiresAt =
    action.actionType === "BLOCK_IP"
      ? new Date(now.getTime() + clampedHours * 3600 * 1000).toISOString()
      : action.expiresAt;

  // 3. Dry-run mode: record audit + DRY_RUN status without mutating blocklist or calling outbound URLs
  if (settings.dryRunMode) {
    const dryAction = await saveActionUpdate({
      ...action,
      status: "DRY_RUN",
      executedAt: now.toISOString(),
      expiresAt,
      resultSummary: `DRY RUN: would have executed ${action.actionType} against ${safety.cleanTarget}`,
    });
    await recordAuditEvent({
      organisationId: dryAction.organisationId,
      userId: params.actorUserId ?? null,
      userName: actorName,
      action: "RESPONSE_EXECUTED",
      targetType: "RESPONSE_ACTION",
      targetId: dryAction.id,
      details: {
        actionType: dryAction.actionType,
        target: dryAction.target,
        dryRun: true,
      },
    });
    return dryAction;
  }

  // 4. Live execution per action type
  if (action.actionType === "BLOCK_IP") {
    const entry = await addIpListEntry({
      organisationId: action.organisationId,
      ipAddress: safety.cleanTarget,
      listType: "BLOCKLIST",
      reason: String(action.payload?.reason || `SOAR response action ${action.id}`),
      userId: params.actorUserId || "system_soar",
      userName: actorName,
    });

    const executed = await saveActionUpdate({
      ...action,
      status: "EXECUTED",
      executedAt: now.toISOString(),
      expiresAt,
      payload: { ...(action.payload || {}), blocklistEntryId: entry.id, durationHours: clampedHours },
      resultSummary: `IP ${safety.cleanTarget} added to blocklist for ${clampedHours}h (expires ${expiresAt}).`,
    });

    await recordAuditEvent({
      organisationId: executed.organisationId,
      userId: params.actorUserId ?? null,
      userName: actorName,
      action: "RESPONSE_EXECUTED",
      targetType: "RESPONSE_ACTION",
      targetId: executed.id,
      details: {
        actionType: executed.actionType,
        target: executed.target,
        blocklistEntryId: entry.id,
        expiresAt,
      },
    });
    return executed;
  }

  // Webhook actions: REVOKE_SESSIONS or NOTIFY
  const webhookUrl = safety.resolvedWebhookUrl;
  if (!webhookUrl) {
    const failed = await saveActionUpdate({
      ...action,
      status: "FAILED",
      resultSummary: `Missing verified HTTPS ${
        action.actionType === "REVOKE_SESSIONS" ? "revoke" : "notify"
      } webhook URL.`,
    });
    await recordAuditEvent({
      organisationId: failed.organisationId,
      userId: params.actorUserId ?? null,
      userName: actorName,
      action: "RESPONSE_EXECUTED",
      targetType: "RESPONSE_ACTION",
      targetId: failed.id,
      details: { actionType: failed.actionType, status: "FAILED", reason: failed.resultSummary },
    });
    return failed;
  }

  const dispatchResult = await deliverSignedWebhook({
    url: webhookUrl,
    eventType:
      action.actionType === "REVOKE_SESSIONS" ? "sentinel.revoke_sessions" : "sentinel.notify",
    organisationId: action.organisationId,
    actionId: action.id,
    target: safety.cleanTarget,
    alertId: action.alertId,
    summary: String(action.payload?.reason || `SOAR ${action.actionType} triggered`),
  });

  if (action.alertId) {
    await enqueueWebhookNotificationDelivery({
      organisationId: action.organisationId,
      alertId: action.alertId,
      recipientUrl: webhookUrl,
      subject: `[SOAR] ${action.actionType} (${safety.cleanTarget})`,
      payloadJson: JSON.stringify({
        actionId: action.id,
        actionType: action.actionType,
        target: safety.cleanTarget,
        alertId: action.alertId,
        summary: String(action.payload?.reason || `SOAR ${action.actionType}`),
      }),
      delivered: dispatchResult.ok,
      errorReason: dispatchResult.error ?? null,
    }).catch(() => {});
  }

  const finalStatus: ResponseActionStatus = dispatchResult.ok ? "EXECUTED" : "FAILED";
  const finalAction = await saveActionUpdate({
    ...action,
    status: finalStatus,
    executedAt: dispatchResult.ok ? now.toISOString() : null,
    resultSummary: dispatchResult.ok
      ? `Signed webhook delivered (${dispatchResult.statusCode ?? 200})`
      : `Webhook delivery failed (${dispatchResult.error || "queued for retry"})`,
  });

  await recordAuditEvent({
    organisationId: finalAction.organisationId,
    userId: params.actorUserId ?? null,
    userName: actorName,
    action: "RESPONSE_EXECUTED",
    targetType: "RESPONSE_ACTION",
    targetId: finalAction.id,
    details: {
      actionType: finalAction.actionType,
      target: finalAction.target,
      status: finalStatus,
      statusCode: dispatchResult.statusCode,
    },
  });

  return finalAction;
}

export async function proposeResponseAction(params: {
  organisationId: string;
  actionType: ResponseActionType | string;
  target: string;
  alertId?: string | null;
  ruleId?: string | null;
  reason?: string;
  durationHours?: number;
  autoRun?: boolean;
  actorUserId?: string | null;
  actorUserName?: string;
}): Promise<ResponseActionRecord> {
  const actionType = normalizeResponseActionType(params.actionType);
  const settings = await getResponseSettings(params.organisationId);

  const safety = await validateActionSafety(
    params.organisationId,
    actionType,
    params.target,
    settings
  );

  const id = `act_${crypto.randomUUID().slice(0, 12)}`;
  const now = new Date();
  const clampedHours = Math.max(
    1,
    Math.min(settings.maxBlockDurationHours, Math.floor(params.durationHours ?? settings.maxBlockDurationHours))
  );

  const record: ResponseActionRecord = {
    id,
    organisationId: params.organisationId,
    alertId: params.alertId ?? null,
    ruleId: params.ruleId ?? null,
    actionType,
    target: safety.cleanTarget,
    payload: {
      reason: params.reason || `Proposed ${actionType}`,
      durationHours: clampedHours,
    },
    status: "PROPOSED",
    autoRun: Boolean(params.autoRun),
    proposedById: params.actorUserId ?? null,
    approvedById: null,
    expiresAt: null,
    executedAt: null,
    resultSummary: "Awaiting Admin approval",
    createdAt: now.toISOString(),
    updatedAt: now.toISOString(),
  };

  const dbConnected = await isDatabaseConnected();
  if (dbConnected) {
    await prisma.responseAction.create({
      data: {
        id: record.id,
        organisationId: record.organisationId,
        alertId: record.alertId,
        ruleId: record.ruleId,
        actionType: record.actionType,
        target: record.target,
        payload: (record.payload ?? {}) as object,
        status: record.status,
        autoRun: record.autoRun,
        proposedById: record.proposedById,
        resultSummary: record.resultSummary,
      },
    });
  } else {
    const existing = memoryActions.get(record.organisationId) || [];
    memoryActions.set(record.organisationId, [record, ...existing]);
  }

  await recordAuditEvent({
    organisationId: record.organisationId,
    userId: params.actorUserId ?? null,
    userName: params.actorUserName || "Sentinel SOAR",
    action: "RESPONSE_PROPOSED",
    targetType: "RESPONSE_ACTION",
    targetId: record.id,
    details: {
      actionType: record.actionType,
      target: record.target,
      alertId: record.alertId,
      ruleId: record.ruleId,
      autoRun: record.autoRun,
    },
  });

  if (!record.autoRun) {
    return record;
  }

  // Enforce hourly rate cap on automatic executions
  const rate = await consumeRateLimitBucket({
    key: `soar:auto:${record.organisationId}`,
    limit: settings.autoActionMaxPerHour,
    windowMs: 60 * 60 * 1000,
  });

  if (!rate.allowed) {
    return saveActionUpdate({
      ...record,
      resultSummary: `Auto-execution skipped: hourly automatic action cap (${settings.autoActionMaxPerHour}/h) exceeded. Pending manual approval.`,
    });
  }

  return executeResponseAction({
    action: record,
    actorUserId: params.actorUserId ?? null,
    actorUserName: params.actorUserName || "Sentinel SOAR Auto-Run",
  });
}

export async function approveOrRejectResponseAction(params: {
  organisationId: string;
  actionId: string;
  decision: "APPROVE" | "REJECT";
  userId: string;
  userName: string;
}): Promise<ResponseActionRecord> {
  const actions = await listResponseActions(params.organisationId, { skipExpiry: true });
  const existing = actions.find((a) => a.id === params.actionId);
  if (!existing) {
    throw new Error("Response action not found for this organisation.");
  }
  if (existing.status !== "PROPOSED" && existing.status !== "APPROVED" && existing.status !== "FAILED") {
    throw new Error(`Action cannot transition from status '${existing.status}'.`);
  }

  if (params.decision === "REJECT") {
    const rejected = await saveActionUpdate({
      ...existing,
      status: "REJECTED",
      approvedById: params.userId,
      resultSummary: `Rejected by ${params.userName}`,
    });
    await recordAuditEvent({
      organisationId: rejected.organisationId,
      userId: params.userId,
      userName: params.userName,
      action: "RESPONSE_REJECTED",
      targetType: "RESPONSE_ACTION",
      targetId: rejected.id,
      details: { actionType: rejected.actionType, target: rejected.target },
    });
    return rejected;
  }

  const approved = await saveActionUpdate({
    ...existing,
    status: "APPROVED",
    approvedById: params.userId,
  });

  await recordAuditEvent({
    organisationId: approved.organisationId,
    userId: params.userId,
    userName: params.userName,
    action: "RESPONSE_APPROVED",
    targetType: "RESPONSE_ACTION",
    targetId: approved.id,
    details: { actionType: approved.actionType, target: approved.target },
  });

  return executeResponseAction({
    action: approved,
    actorUserId: params.userId,
    actorUserName: params.userName,
  });
}

/**
 * Expires overdue BLOCK_IP actions and cleans up their blocklist entries idempotently.
 */
export async function expireResponseActionsBatch(
  organisationId?: string
): Promise<number> {
  const now = new Date();
  const dbConnected = await isDatabaseConnected();
  let expiredCount = 0;

  if (dbConnected) {
    const orgIdsToCheck = organisationId
      ? [organisationId]
      : (await prisma.organisation.findMany({ select: { id: true } })).map((o) => o.id);

    for (const orgId of orgIdsToCheck) {
      await runWithTenant(orgId, async () => {
        const overdue = await prisma.responseAction.findMany({
          where: {
            organisationId: orgId,
            status: "EXECUTED",
            expiresAt: { lte: now },
          },
          take: 25,
        });

        for (const row of overdue) {
          const entryId = (row.payload as Record<string, unknown> | null)?.blocklistEntryId as
            | string
            | undefined;
          if (row.actionType === "BLOCK_IP" && entryId) {
            await removeIpListEntry({
              organisationId: row.organisationId,
              entryId,
              userId: null,
              userName: "Sentinel SOAR Auto-Expiry",
            }).catch(() => {});
          }
          await prisma.responseAction.update({
            where: { id: row.id },
            data: {
              status: "EXPIRED",
              resultSummary: `${row.resultSummary || "Executed"} [Expired at ${now.toISOString()}]`,
            },
          });
          await recordAuditEvent({
            organisationId: row.organisationId,
            userId: null,
            userName: "Sentinel SOAR Auto-Expiry",
            action: "RESPONSE_EXPIRED",
            targetType: "RESPONSE_ACTION",
            targetId: row.id,
            details: { actionType: row.actionType, target: row.target },
          });
          expiredCount += 1;
        }
      });
    }
    return expiredCount;
  }

  const orgIds = organisationId ? [organisationId] : Array.from(memoryActions.keys());
  for (const orgId of orgIds) {
    const list = memoryActions.get(orgId) || [];
    for (const act of list) {
      if (act.status === "EXECUTED" && act.expiresAt && new Date(act.expiresAt) <= now) {
        const entryId = act.payload?.blocklistEntryId as string | undefined;
        if (act.actionType === "BLOCK_IP" && entryId) {
          await removeIpListEntry({
            organisationId: orgId,
            entryId,
            userId: "system_soar_expiry",
            userName: "Sentinel SOAR Auto-Expiry",
          }).catch(() => {});
        }
        act.status = "EXPIRED";
        act.resultSummary = `${act.resultSummary || "Executed"} [Expired at ${now.toISOString()}]`;
        act.updatedAt = now.toISOString();
        await recordAuditEvent({
          organisationId: orgId,
          userId: null,
          userName: "Sentinel SOAR Auto-Expiry",
          action: "RESPONSE_EXPIRED",
          targetType: "RESPONSE_ACTION",
          targetId: act.id,
          details: { actionType: act.actionType, target: act.target },
        });
        expiredCount += 1;
      }
    }
  }

  return expiredCount;
}

export async function listResponseActions(
  organisationId: string,
  options?: { skipExpiry?: boolean }
): Promise<ResponseActionRecord[]> {
  if (!options?.skipExpiry) {
    await expireResponseActionsBatch(organisationId).catch(() => {});
  }

  const dbConnected = await isDatabaseConnected();
  if (dbConnected) {
    const rows = await prisma.responseAction.findMany({
      where: { organisationId },
      orderBy: { createdAt: "desc" },
      take: 100,
    });
    return rows.map(mapDbAction);
  }

  return [...(memoryActions.get(organisationId) || [])].sort(
    (a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime()
  );
}

export function resetResponseActionsForTesting(): void {
  memorySettings.clear();
  memoryActions.clear();
}
