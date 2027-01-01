import { secureRoute } from "@/lib/auth/secure-route";
import { NextRequest, NextResponse } from "next/server";
import { prisma, isDatabaseConnected, runWithTenant } from "@/lib/prisma";
import { memoryStore } from "@/lib/detection/memory-store";
import {
  transitionIncidentStatus,
  assignIncidentAlert,
  updateIncidentPriority,
  InvalidStatusTransitionError,
  IncidentAccessDeniedError,
} from "@/lib/incidents/lifecycle";
import { verifyServerTenantMembership, TenantAccessDeniedError } from "@/lib/tenant/context";
import { enrichIpWithCache } from "@/lib/enrichment/provider";
import { getLinkedFirewallDecisionsForAlert } from "@/lib/firewall/history";
import { AlertStatus, Severity, ResolutionReason } from "@/types/security";

export const dynamic = "force-dynamic";

interface RouteContext {
  params: { id: string };
}

/**
 * GET /api/alerts/[id]
 * Fetches an incident alert along with investigation notes and related events.
 */
async function handleGET(req: NextRequest, { params }: RouteContext) {
  try {
    const alertId = params.id;
    const { searchParams } = new URL(req.url);
    const orgId = searchParams.get("orgId") || "org_acme_corp";
    const userId = searchParams.get("userId") || "usr_analyst_alex";

    // Server-side tenant membership verification
    await verifyServerTenantMembership(userId, orgId);

    const dbConnected = await isDatabaseConnected();

    if (dbConnected) {
      const alert = await runWithTenant(orgId, () =>
        prisma.securityAlert.findFirst({
          where: { id: alertId, organisationId: orgId },
          include: {
            assignedTo: true,
            notes: {
              include: { author: true },
              orderBy: { createdAt: "desc" },
            },
            events: {
              orderBy: { occurredAt: "asc" },
            },
          },
        })
      );

      if (!alert) {
        return NextResponse.json(
          { success: false, error: "ALERT_NOT_FOUND", message: "Alert not found in this organisation." },
          { status: 404 }
        );
      }

      const formatted = {
        id: alert.id,
        title: alert.title,
        description: alert.description,
        severity: alert.severity as Severity,
        status: alert.status as AlertStatus,
        createdAt: alert.createdAt.toISOString(),
        updatedAt: alert.updatedAt.toISOString(),
        assignedTo: alert.assignedTo ? alert.assignedTo.name : null,
        assignedToId: alert.assignedToId || null,
        matchedEventsCount: alert.matchedEventsCount,
        account: alert.account,
        source: alert.source,
        detectionRule: alert.detectionRule,
        mitreTechnique: alert.mitreTechnique ?? null,
        mitreTactic: alert.mitreTactic ?? null,
        aiTriageSummary: (alert.aiTriageSummary as Record<string, unknown>) ?? null,
        resolutionReason: alert.resolutionReason as ResolutionReason | null,
        resolutionNotes: alert.resolutionNotes || null,
        resolvedAt: alert.resolvedAt ? alert.resolvedAt.toISOString() : null,
        reopenReason: alert.reopenReason || null,
        reopenedAt: alert.reopenedAt ? alert.reopenedAt.toISOString() : null,
        notes: alert.notes.map((n) => ({
          id: n.id,
          alertId: n.alertId,
          authorId: n.authorId,
          authorName: n.author.name,
          content: n.content,
          createdAt: n.createdAt.toISOString(),
        })),
        events: await Promise.all(
          alert.events.map(async (e) => {
            const enriched = await enrichIpWithCache(orgId, e.sourceIp).catch(() => null);
            return {
              id: e.id,
              timestamp: e.occurredAt.toISOString(),
              eventType: e.eventType,
              eventSource: alert.source,
              account: e.account,
              sourceIp: e.sourceIp,
              severity: e.severity,
              action: e.action,
              geoCountry: e.geoCountry || enriched?.country || undefined,
              asn: e.asn || enriched?.asn || undefined,
              reputationScore: enriched?.reputationScore ?? undefined,
            };
          })
        ),
      };

      const alertIpHints: string[] = [];
      if (alert.account.startsWith("ip:")) alertIpHints.push(alert.account.slice(3));
      const descIps = alert.description.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || [];
      for (const ipMatch of descIps) alertIpHints.push(ipMatch);
      for (const ev of alert.events) {
        if (ev.sourceIp) alertIpHints.push(ev.sourceIp);
      }
      const linkedFirewallDecisions = await getLinkedFirewallDecisionsForAlert(
        orgId,
        alertId,
        alertIpHints
      ).catch(() => []);

      return NextResponse.json({
        success: true,
        alert: { ...formatted, linkedFirewallDecisions },
      });
    }

    // Memory Store lookup
    const memAlert = memoryStore.getAlertById(alertId, orgId);
    if (!memAlert) {
      return NextResponse.json(
        { success: false, error: "ALERT_NOT_FOUND", message: "Alert not found in memory store." },
        { status: 404 }
      );
    }

    const enrichedEvents = await Promise.all(
      (memAlert.events || []).map(async (ev) => {
        const enriched = await enrichIpWithCache(orgId, ev.sourceIp).catch(() => null);
        return {
          ...ev,
          geoCountry: ev.geoCountry || enriched?.country || undefined,
          asn: ev.asn || enriched?.asn || undefined,
          reputationScore: enriched?.reputationScore ?? undefined,
        };
      })
    );

    const memIpHints: string[] = [];
    if (memAlert.account.startsWith("ip:")) memIpHints.push(memAlert.account.slice(3));
    const memDescIps = memAlert.description.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || [];
    for (const ipMatch of memDescIps) memIpHints.push(ipMatch);
    for (const ev of enrichedEvents) {
      if (ev.sourceIp) memIpHints.push(ev.sourceIp);
    }
    const linkedFirewallDecisions = await getLinkedFirewallDecisionsForAlert(
      orgId,
      alertId,
      memIpHints
    ).catch(() => []);

    return NextResponse.json({
      success: true,
      alert: { ...memAlert, events: enrichedEvents, linkedFirewallDecisions },
    });
  } catch (error) {
    if (error instanceof TenantAccessDeniedError) {
      return NextResponse.json(
        { success: false, error: "FORBIDDEN", message: error.message },
        { status: 403 }
      );
    }
    return NextResponse.json({ success: false, error: "Internal Server Error" }, { status: 500 });
  }
}

/**
 * PATCH /api/alerts/[id]
 * Updates alert state:
 * - action: "transition_status" (OPEN -> INVESTIGATING -> RESOLVED, with controlled reopening)
 * - action: "assign" (Assign/unassign analyst)
 * - action: "priority" (Update severity)
 */
async function handlePATCH(req: NextRequest, { params }: RouteContext) {
  try {
    const alertId = params.id;
    const body = await req.json();
    const {
      orgId = "org_acme_corp",
      userId = "usr_analyst_alex",
      userName = "Alex Chen",
      action,
    } = body;

    // Server-side tenant membership verification
    await verifyServerTenantMembership(userId, orgId);

    if (action === "transition_status") {
      const { newStatus, resolutionReason, resolutionNotes, reopenReason } = body;
      const updated = await transitionIncidentStatus({
        alertId,
        organisationId: orgId,
        newStatus,
        userId,
        userName,
        resolutionReason,
        resolutionNotes,
        reopenReason,
      });

      return NextResponse.json({ success: true, alert: updated });
    }

    if (action === "assign") {
      const { assigneeId, assigneeName } = body;
      const updated = await assignIncidentAlert({
        alertId,
        organisationId: orgId,
        assigneeId: assigneeId || null,
        assigneeName: assigneeName || null,
        userId,
        userName,
      });

      return NextResponse.json({ success: true, alert: updated });
    }

    if (action === "priority") {
      const { newSeverity, reason } = body;
      const updated = await updateIncidentPriority({
        alertId,
        organisationId: orgId,
        newSeverity,
        userId,
        userName,
        reason,
      });

      return NextResponse.json({ success: true, alert: updated });
    }

    return NextResponse.json(
      { success: false, error: "INVALID_ACTION", message: "Action must be 'transition_status', 'assign', or 'priority'." },
      { status: 400 }
    );
  } catch (error: any) {
    if (error instanceof TenantAccessDeniedError || error instanceof IncidentAccessDeniedError) {
      return NextResponse.json(
        { success: false, error: "FORBIDDEN", message: error.message },
        { status: 403 }
      );
    }
    if (error instanceof InvalidStatusTransitionError) {
      return NextResponse.json(
        { success: false, error: "INVALID_STATUS_TRANSITION", message: error.message },
        { status: 400 }
      );
    }

    console.error("Alert update error:", error);
    return NextResponse.json(
      { success: false, error: error?.message || "Failed to update incident alert" },
      { status: 500 }
    );
  }
}

export const GET = secureRoute(handleGET);

export const PATCH = secureRoute(handlePATCH);
