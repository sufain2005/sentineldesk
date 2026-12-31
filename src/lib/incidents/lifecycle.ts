import { prisma, isDatabaseConnected, runWithTenant } from "@/lib/prisma";
import { memoryStore } from "@/lib/detection/memory-store";
import { recordAuditEvent } from "@/lib/audit/tamper-evident";
import { recordRuleFalsePositive } from "@/lib/detections/correlation";
import {
  AlertStatus,
  Severity,
  ResolutionReason,
  SecurityAlert,
  AlertNote,
} from "@/types/security";

export class InvalidStatusTransitionError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "InvalidStatusTransitionError";
  }
}

export class IncidentAccessDeniedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "IncidentAccessDeniedError";
  }
}

export interface TransitionStatusParams {
  alertId: string;
  organisationId: string;
  newStatus: AlertStatus;
  userId: string;
  userName?: string;
  resolutionReason?: ResolutionReason;
  resolutionNotes?: string;
  reopenReason?: string;
}

export interface AssignAlertParams {
  alertId: string;
  organisationId: string;
  assigneeId: string | null;
  assigneeName?: string | null;
  userId: string;
  userName?: string;
}

export interface UpdatePriorityParams {
  alertId: string;
  organisationId: string;
  newSeverity: Severity;
  userId: string;
  userName?: string;
  reason?: string;
}

export interface AddNoteParams {
  alertId: string;
  organisationId: string;
  content: string;
  userId: string;
  userName?: string;
}

/**
 * Validates and executes an incident status transition.
 * Enforces controlled reopening and mandatory resolution reasons.
 */
export async function transitionIncidentStatus(
  params: TransitionStatusParams
): Promise<SecurityAlert> {
  const {
    alertId,
    organisationId,
    newStatus,
    userId,
    userName,
    resolutionReason,
    resolutionNotes,
    reopenReason,
  } = params;

  const dbConnected = await isDatabaseConnected();

  if (dbConnected) {
    const alert = await prisma.securityAlert.findFirst({
      where: { id: alertId, organisationId },
      include: { assignedTo: true },
    });

    if (!alert) {
      throw new IncidentAccessDeniedError("Alert not found or access denied for this organisation.");
    }

    const currentStatus = alert.status as AlertStatus;

    // Validate lifecycle transition rules
    if (currentStatus === newStatus) {
      return formatAlert(alert);
    }

    // 1. Transitioning to RESOLVED requires a valid resolution reason
    if (newStatus === "RESOLVED") {
      if (
        !resolutionReason ||
        !["CONFIRMED_INCIDENT", "FALSE_POSITIVE", "EXPECTED_ACTIVITY"].includes(resolutionReason)
      ) {
        throw new InvalidStatusTransitionError(
          "Resolving an incident requires a valid resolution reason: 'CONFIRMED_INCIDENT', 'FALSE_POSITIVE', or 'EXPECTED_ACTIVITY'."
        );
      }
    }

    // 2. Controlled Reopening: transitioning from RESOLVED back to OPEN or INVESTIGATING
    if (currentStatus === "RESOLVED" && (newStatus === "OPEN" || newStatus === "INVESTIGATING")) {
      if (!reopenReason || reopenReason.trim().length < 5) {
        throw new InvalidStatusTransitionError(
          "Controlled reopening policy: Reopening a resolved incident requires an explicit justification (at least 5 characters)."
        );
      }
    }

    const now = new Date();
    const updateData: Record<string, unknown> = {
      status: newStatus,
      updatedAt: now,
    };

    let auditAction: "ALERT_STATUS_CHANGED" | "ALERT_RESOLVED" | "ALERT_REOPENED" =
      "ALERT_STATUS_CHANGED";
    const auditDetails: Record<string, unknown> = {
      previousStatus: currentStatus,
      newStatus,
    };

    if (newStatus === "RESOLVED") {
      updateData.resolutionReason = resolutionReason;
      updateData.resolutionNotes = resolutionNotes || null;
      updateData.resolvedAt = now;
      updateData.resolvedById = userId;
      auditAction = "ALERT_RESOLVED";
      auditDetails.resolutionReason = resolutionReason;
      auditDetails.resolutionNotes = resolutionNotes;
    } else if (currentStatus === "RESOLVED") {
      updateData.reopenReason = reopenReason;
      updateData.reopenedAt = now;
      updateData.reopenedById = userId;
      auditAction = "ALERT_REOPENED";
      auditDetails.reopenReason = reopenReason;
    }

    const updated = await runWithTenant(organisationId, () =>
      prisma.securityAlert.update({
        where: { id: alert.id },
        data: updateData,
        include: { assignedTo: true },
      })
    );

    if (newStatus === "RESOLVED" && resolutionReason === "FALSE_POSITIVE") {
      await recordRuleFalsePositive(organisationId, alert.detectionRule);
    }

    // Record append-only tamper-evident audit entry
    await recordAuditEvent({
      organisationId,
      userId,
      userName,
      action: auditAction,
      targetType: "ALERT",
      targetId: alertId,
      details: auditDetails,
    });

    return formatAlert(updated);
  }

  // In-Memory Fallback
  const alert = memoryStore.getAlerts(organisationId).find((a) => a.id === alertId);
  if (!alert) {
    throw new IncidentAccessDeniedError("Alert not found or access denied for this organisation (Memory).");
  }

  const currentStatus = alert.status;
  if (currentStatus === newStatus) return alert;

  if (newStatus === "RESOLVED") {
    if (
      !resolutionReason ||
      !["CONFIRMED_INCIDENT", "FALSE_POSITIVE", "EXPECTED_ACTIVITY"].includes(resolutionReason)
    ) {
      throw new InvalidStatusTransitionError(
        "Resolving an incident requires a valid resolution reason: 'CONFIRMED_INCIDENT', 'FALSE_POSITIVE', or 'EXPECTED_ACTIVITY'."
      );
    }
  }

  if (currentStatus === "RESOLVED" && (newStatus === "OPEN" || newStatus === "INVESTIGATING")) {
    if (!reopenReason || reopenReason.trim().length < 5) {
      throw new InvalidStatusTransitionError(
        "Controlled reopening policy: Reopening a resolved incident requires an explicit justification (at least 5 characters)."
      );
    }
  }

  const nowStr = new Date().toISOString();
  const updates: Partial<SecurityAlert> = {
    status: newStatus,
    updatedAt: nowStr,
  };

  let auditAction: "ALERT_STATUS_CHANGED" | "ALERT_RESOLVED" | "ALERT_REOPENED" =
    "ALERT_STATUS_CHANGED";
  const auditDetails: Record<string, unknown> = {
    previousStatus: currentStatus,
    newStatus,
  };

  if (newStatus === "RESOLVED") {
    updates.resolutionReason = resolutionReason;
    updates.resolutionNotes = resolutionNotes || null;
    updates.resolvedAt = nowStr;
    updates.resolvedBy = userName || userId;
    auditAction = "ALERT_RESOLVED";
    auditDetails.resolutionReason = resolutionReason;
    auditDetails.resolutionNotes = resolutionNotes;
  } else if (currentStatus === "RESOLVED") {
    updates.reopenReason = reopenReason;
    updates.reopenedAt = nowStr;
    updates.reopenedBy = userName || userId;
    auditAction = "ALERT_REOPENED";
    auditDetails.reopenReason = reopenReason;
  }

  const updated = memoryStore.updateAlert(alertId, updates);
  if (!updated) {
    throw new Error("Failed to update memory alert.");
  }

  if (newStatus === "RESOLVED" && resolutionReason === "FALSE_POSITIVE") {
    await recordRuleFalsePositive(organisationId, alert.detectionRule);
  }

  await recordAuditEvent({
    organisationId,
    userId,
    userName,
    action: auditAction,
    targetType: "ALERT",
    targetId: alertId,
    details: auditDetails,
  });

  return updated;
}

/**
 * Assigns an incident alert to an analyst within the same organisation.
 */
export async function assignIncidentAlert(
  params: AssignAlertParams
): Promise<SecurityAlert> {
  const { alertId, organisationId, assigneeId, assigneeName, userId, userName } = params;

  const dbConnected = await isDatabaseConnected();

  if (dbConnected) {
    const alert = await prisma.securityAlert.findFirst({
      where: { id: alertId, organisationId },
      include: { assignedTo: true },
    });

    if (!alert) {
      throw new IncidentAccessDeniedError("Alert not found or access denied.");
    }

    // Verify assignee membership in this organisation if not null
    let verifiedAssigneeName: string | null = null;
    if (assigneeId) {
      const membership = await prisma.membership.findFirst({
        where: { userId: assigneeId, organisationId },
        include: { user: true },
      });

      if (!membership) {
        throw new IncidentAccessDeniedError(
          "Cross-tenant assignment denied: Selected analyst is not a member of this organisation."
        );
      }
      verifiedAssigneeName = membership.user.name;
    }

    const previousAssignee = alert.assignedTo?.name || null;

    const updated = await runWithTenant(organisationId, () =>
      prisma.securityAlert.update({
        where: { id: alert.id },
        data: {
          assignedToId: assigneeId,
          updatedAt: new Date(),
        },
        include: { assignedTo: true },
      })
    );

    await recordAuditEvent({
      organisationId,
      userId,
      userName,
      action: "ALERT_ASSIGNED",
      targetType: "ALERT",
      targetId: alertId,
      details: {
        previousAssignee,
        newAssignee: verifiedAssigneeName || "Unassigned",
        assignedToId: assigneeId,
      },
    });

    return formatAlert(updated);
  }

  // Memory Fallback
  const alert = memoryStore.getAlerts(organisationId).find((a) => a.id === alertId);
  if (!alert) {
    throw new IncidentAccessDeniedError("Alert not found (Memory).");
  }

  const previousAssignee = alert.assignedTo || null;
  const newAssignee = assigneeId ? assigneeName || "Assigned Analyst" : null;

  const updated = memoryStore.updateAlert(alertId, {
    assignedTo: newAssignee,
    assignedToId: assigneeId,
  });

  await recordAuditEvent({
    organisationId,
    userId,
    userName,
    action: "ALERT_ASSIGNED",
    targetType: "ALERT",
    targetId: alertId,
    details: {
      previousAssignee,
      newAssignee: newAssignee || "Unassigned",
      assignedToId: assigneeId,
    },
  });

  return updated!;
}

/**
 * Updates priority / severity of an alert with audit logging.
 */
export async function updateIncidentPriority(
  params: UpdatePriorityParams
): Promise<SecurityAlert> {
  const { alertId, organisationId, newSeverity, userId, userName, reason } = params;

  const dbConnected = await isDatabaseConnected();

  if (dbConnected) {
    const alert = await prisma.securityAlert.findFirst({
      where: { id: alertId, organisationId },
      include: { assignedTo: true },
    });

    if (!alert) {
      throw new IncidentAccessDeniedError("Alert not found.");
    }

    const previousSeverity = alert.severity;

    const updated = await runWithTenant(organisationId, () =>
      prisma.securityAlert.update({
        where: { id: alert.id },
        data: {
          severity: newSeverity,
          updatedAt: new Date(),
        },
        include: { assignedTo: true },
      })
    );

    await recordAuditEvent({
      organisationId,
      userId,
      userName,
      action: "ALERT_SEVERITY_CHANGED",
      targetType: "ALERT",
      targetId: alertId,
      details: {
        previousSeverity,
        newSeverity,
        reason: reason || "Manual priority adjustment by analyst",
      },
    });

    return formatAlert(updated);
  }

  // Memory fallback
  const alert = memoryStore.getAlerts(organisationId).find((a) => a.id === alertId);
  if (!alert) throw new IncidentAccessDeniedError("Alert not found (Memory).");

  const previousSeverity = alert.severity;
  const updated = memoryStore.updateAlert(alertId, { severity: newSeverity });

  await recordAuditEvent({
    organisationId,
    userId,
    userName,
    action: "ALERT_SEVERITY_CHANGED",
    targetType: "ALERT",
    targetId: alertId,
    details: {
      previousSeverity,
      newSeverity,
      reason: reason || "Manual priority adjustment by analyst",
    },
  });

  return updated!;
}

/**
 * Adds an investigation note to an incident alert.
 */
export async function addIncidentNote(params: AddNoteParams): Promise<AlertNote> {
  const { alertId, organisationId, content, userId, userName } = params;

  if (!content || content.trim().length === 0) {
    throw new Error("Investigation note content cannot be empty.");
  }
  if (content.length > 2000) {
    throw new Error("Investigation note exceeds maximum length of 2000 characters.");
  }

  const dbConnected = await isDatabaseConnected();
  const authorName = userName || (userId === "usr_admin_morgan" ? "Morgan Vance" : "Alex Chen");

  if (dbConnected) {
    const alert = await prisma.securityAlert.findFirst({
      where: { id: alertId, organisationId },
    });

    if (!alert) {
      throw new IncidentAccessDeniedError("Alert not found or access denied.");
    }

    const note = await prisma.alertNote.create({
      data: {
        organisationId,
        alertId,
        authorId: userId,
        content: content.trim(),
      },
      include: { author: true },
    });

    await recordAuditEvent({
      organisationId,
      userId,
      userName: note.author.name,
      action: "INVESTIGATION_NOTE_ADDED",
      targetType: "ALERT",
      targetId: alertId,
      details: {
        noteId: note.id,
        noteLength: content.trim().length,
      },
    });

    return {
      id: note.id,
      alertId: note.alertId,
      authorId: note.authorId,
      authorName: note.author.name,
      content: note.content,
      createdAt: note.createdAt.toISOString(),
    };
  }

  // Memory Fallback
  const noteId = `note_${Date.now()}`;
  const nowStr = new Date().toISOString();

  const memNote: AlertNote = {
    id: noteId,
    alertId,
    authorId: userId,
    authorName,
    content: content.trim(),
    createdAt: nowStr,
  };

  memoryStore.addNote(memNote, organisationId);

  await recordAuditEvent({
    organisationId,
    userId,
    userName: authorName,
    action: "INVESTIGATION_NOTE_ADDED",
    targetType: "ALERT",
    targetId: alertId,
    details: {
      noteId,
      noteLength: content.trim().length,
    },
  });

  return memNote;
}

function formatAlert(alert: any): SecurityAlert {
  return {
    id: alert.id,
    title: alert.title,
    description: alert.description,
    severity: alert.severity as Severity,
    status: alert.status as AlertStatus,
    createdAt: alert.createdAt instanceof Date ? alert.createdAt.toISOString() : alert.createdAt,
    updatedAt: alert.updatedAt instanceof Date ? alert.updatedAt.toISOString() : alert.updatedAt,
    assignedTo: alert.assignedTo ? alert.assignedTo.name : null,
    assignedToId: alert.assignedToId || null,
    matchedEventsCount: alert.matchedEventsCount,
    account: alert.account,
    source: alert.source,
    detectionRule: alert.detectionRule,
    resolutionReason: alert.resolutionReason as ResolutionReason | null,
    resolutionNotes: alert.resolutionNotes || null,
    resolvedAt: alert.resolvedAt ? new Date(alert.resolvedAt).toISOString() : null,
    resolvedBy: alert.resolvedById || null,
    reopenReason: alert.reopenReason || null,
    reopenedAt: alert.reopenedAt ? new Date(alert.reopenedAt).toISOString() : null,
    reopenedBy: alert.reopenedById || null,
  };
}
