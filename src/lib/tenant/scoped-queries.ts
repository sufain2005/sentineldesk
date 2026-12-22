import { prisma, isDatabaseConnected } from "@/lib/prisma";
import { Severity, AlertStatus, SecurityEvent, SecurityAlert, DashboardSummary } from "@/types/security";
import { memoryStore } from "@/lib/detection/memory-store";

/**
 * TENANT-ISOLATED SAMPLE DATA
 * Used when PostgreSQL is not yet configured or running.
 * Demonstrates 100% strict data separation between Acme Corp and CyberShield.
 */



/**
 * SCOPED QUERY: Fetch security events strictly scoped to organisationId
 */
export async function getTenantEvents(
  organisationId: string,
  options?: {
    severity?: string;
    source?: string;
    search?: string;
    limit?: number;
  }
): Promise<{ events: SecurityEvent[]; isLiveDatabase: boolean }> {
  const dbConnected = await isDatabaseConnected();

  if (dbConnected) {
    const whereClause: Record<string, unknown> = {
      organisationId, // STRICT MANDATORY TENANT FILTER
    };

    if (options?.severity && options.severity !== "ALL") {
      whereClause.severity = options.severity as Severity;
    }

    if (options?.source && options.source !== "ALL") {
      whereClause.eventSource = {
        name: options.source,
      };
    }

    if (options?.search && options.search.trim() !== "") {
      const q = options.search.trim();
      whereClause.OR = [
        { account: { contains: q, mode: "insensitive" } },
        { sourceIp: { contains: q } },
        { eventType: { contains: q, mode: "insensitive" } },
      ];
    }

    const records = await prisma.securityEvent.findMany({
      where: whereClause,
      orderBy: { timestamp: "desc" },
      take: options?.limit ?? 100,
      include: {
        eventSource: true,
      },
    });

    const mapped: SecurityEvent[] = records.map((r) => ({
      id: r.id,
      timestamp: r.timestamp.toISOString(),
      eventType: r.eventType as SecurityEvent["eventType"],
      eventSource: r.eventSource.name,
      account: r.account,
      sourceIp: r.sourceIp,
      severity: r.severity as Severity,
      action: r.action as SecurityEvent["action"],
      userAgent: r.userAgent ?? undefined,
      location: r.location ?? undefined,
      metadata: (r.metadata as Record<string, string | number | boolean>) ?? undefined,
      httpMethod: r.httpMethod ?? undefined,
      httpPath: r.httpPath ?? undefined,
      httpStatus: r.httpStatus ?? undefined,
      geoCountry: r.geoCountry ?? undefined,
      asn: r.asn ?? undefined,
    }));

    return { events: mapped, isLiveDatabase: true };
  }

  // Database offline fallback: return the isolated dataset from the memory store
  const filtered = memoryStore.getEvents(organisationId, options);
  return { events: filtered, isLiveDatabase: false };
}

/**
 * SCOPED QUERY: Fetch dashboard metrics strictly scoped to organisationId
 */
export async function getTenantDashboardSummary(
  organisationId: string
): Promise<{ summary: DashboardSummary; isLiveDatabase: boolean }> {
  const dbConnected = await isDatabaseConnected();

  if (dbConnected) {
    const [totalEvents, openAlerts, criticalAlerts, activeSources, severityCounts] =
      await Promise.all([
        prisma.securityEvent.count({ where: { organisationId } }),
        prisma.securityAlert.count({
          where: { organisationId, status: { in: ["OPEN", "INVESTIGATING"] } },
        }),
        prisma.securityAlert.count({
          where: { organisationId, severity: "CRITICAL", status: "OPEN" },
        }),
        prisma.eventSource.count({
          where: { organisationId, status: "ACTIVE" },
        }),
        prisma.securityEvent.groupBy({
          by: ["severity"],
          where: { organisationId },
          _count: { _all: true },
        }),
      ]);

    const breakdown = {
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      info: 0,
    };

    severityCounts.forEach((c) => {
      const key = c.severity.toLowerCase() as keyof typeof breakdown;
      if (key in breakdown) {
        breakdown[key] = c._count._all;
      }
    });

    return {
      summary: {
        totalEventsCount: totalEvents,
        openAlertsCount: openAlerts,
        criticalIncidentsCount: criticalAlerts,
        activeSourcesCount: activeSources,
        severityBreakdown: breakdown,
      },
      isLiveDatabase: true,
    };
  }

  // Fallback demo summary
  const summary = memoryStore.getSummary(organisationId);
  return { summary, isLiveDatabase: false };
}

/**
 * SCOPED QUERY: Fetch alerts strictly scoped to organisationId
 */
export async function getTenantAlerts(
  organisationId: string,
  options?: { status?: string; severity?: string; account?: string }
): Promise<{ alerts: SecurityAlert[]; isLiveDatabase: boolean }> {
  const dbConnected = await isDatabaseConnected();

  if (dbConnected) {
    const whereClause: Record<string, unknown> = { organisationId };

    if (options?.status && options.status !== "ALL") {
      whereClause.status = options.status as AlertStatus;
    }
    if (options?.severity && options.severity !== "ALL") {
      whereClause.severity = options.severity as Severity;
    }
    if (options?.account && options.account.trim() !== "") {
      whereClause.account = { contains: options.account.trim(), mode: "insensitive" };
    }

    const alerts = await prisma.securityAlert.findMany({
      where: whereClause,
      orderBy: { createdAt: "desc" },
      include: { assignedTo: true },
    });

    const mapped: SecurityAlert[] = alerts.map((a) => ({
      id: a.id,
      title: a.title,
      description: a.description,
      severity: a.severity as Severity,
      status: a.status as AlertStatus,
      createdAt: a.createdAt.toISOString(),
      updatedAt: a.updatedAt.toISOString(),
      assignedTo: a.assignedTo ? a.assignedTo.name : null,
      matchedEventsCount: a.matchedEventsCount,
      account: a.account,
      source: a.source,
      detectionRule: a.detectionRule,
      mitreTechnique: a.mitreTechnique ?? null,
      mitreTactic: a.mitreTactic ?? null,
      resolutionReason: (a.resolutionReason as SecurityAlert["resolutionReason"]) ?? null,
      resolutionNotes: a.resolutionNotes ?? null,
      resolvedAt: a.resolvedAt ? a.resolvedAt.toISOString() : null,
      reopenReason: a.reopenReason ?? null,
    }));

    return { alerts: mapped, isLiveDatabase: true };
  }

  const alerts = memoryStore.getAlerts(organisationId, options);
  return { alerts, isLiveDatabase: false };
}
