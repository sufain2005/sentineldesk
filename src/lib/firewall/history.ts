import crypto from "crypto";
import net from "net";
import { prisma, isDatabaseConnected, runWithTenant } from "@/lib/prisma";
import { getTenantAlerts } from "@/lib/tenant/scoped-queries";
import { recordAuditEvent } from "@/lib/audit/tamper-evident";
import { sanitizeCsvField } from "@/lib/security/xss-sanitizer";
import {
  addIpListEntry,
  isPrivateOrLoopbackIp,
  listIpEntries,
  removeIpListEntry,
  IpListRecord,
} from "@/lib/ip/intelligence";
import { memoryStore } from "@/lib/detection/memory-store";
import { getFirewallPolicy } from "./policy";
import {
  appendMemoryDecisionForAdmin,
  cleanupMemoryFirewallRetention,
  listClientReputations,
  listFirewallDecisions,
  upsertMemoryReputationForAdmin,
} from "./engine";
import {
  cleanupMemoryChallengesBefore,
  listFirewallChallenges,
  SanitizedFirewallChallengeSummary,
} from "./challenges";
import {
  ClientReputationRecord,
  DetailedFirewallReason,
  FirewallDecisionRecord,
  FirewallLadderAction,
  FirewallPolicyRecord,
  PermanentBlockStatus,
} from "./types";
import { SecurityAlert } from "@/types/security";

export interface FirewallHistoryFilters {
  from?: string | null;
  to?: string | null;
  hours?: number | null;
  ip?: string | null;
  action?: string | null;
  reason?: string | null;
  sourceId?: string | null;
  alertId?: string | null;
  limit?: number;
}

export interface LinkedAlertBadge {
  id: string;
  title: string;
  severity: string;
  status: string;
  detectionRule: string;
}

export interface EnrichedFirewallDecision extends FirewallDecisionRecord {
  sourceName: string | null;
  linkedAlerts: LinkedAlertBadge[];
}

export interface TimeSeriesBucket {
  label: string;
  timestampIso: string;
  allow: number;
  challenge: number;
  tarpit: number;
  rateLimit: number;
  block: number;
}

export interface OffenderSummary extends ClientReputationRecord {
  isAllowlisted: boolean;
  isBlocklisted: boolean;
  geoCountry: string | null;
  asn: string | null;
  linkedAlerts: LinkedAlertBadge[];
}

export interface FirewallAnalyticsSummary {
  totalDecisions: number;
  requestsBlocked: number;
  challengesIssued: number;
  challengesPassed: number;
  challengesFailed: number;
  challengePassRate: number;
  tarpitHits: number;
  tarpitSecondsWasted: number;
  estimatedBotSecondsWasted: number;
  actionsOverTime: TimeSeriesBucket[];
}

export interface FirewallIpTimelineEvent {
  id: string;
  kind: "DECISION" | "CHALLENGE" | "ADMIN_AUDIT";
  timestamp: string;
  title: string;
  detail: string;
  scoreBefore?: number;
  scoreAfter?: number;
  action?: string;
  outcome?: string;
  expiresAt?: string | null;
  reasonCodes?: DetailedFirewallReason[];
  alertId?: string | null;
}

export interface FirewallIpTimelineResult {
  ipAddress: string;
  reputation: ClientReputationRecord | null;
  isAllowlisted: boolean;
  isBlocklisted: boolean;
  geoCountry: string | null;
  asn: string | null;
  asOrg: string | null;
  reputationScore: number | null;
  summary: {
    currentScore: number;
    challengesIssued: number;
    challengesPassed: number;
    challengesFailed: number;
    tarpitHits: number;
    tarpitSecondsWasted: number;
    tempBlocksCount: number;
    activeBlockedUntil: string | null;
    permanentBlockStatus: PermanentBlockStatus;
  };
  linkedAlerts: LinkedAlertBadge[];
  timeline: FirewallIpTimelineEvent[];
}

export type FirewallManualActionType =
  | "MANUAL_BLOCK"
  | "UNBLOCK"
  | "APPROVE_PERMANENT_BLOCK"
  | "REJECT_PERMANENT_BLOCK";

async function listTenantSources(organisationId: string): Promise<Array<{ id: string; name: string; type: string }>> {
  const dbConnected = await isDatabaseConnected();
  if (dbConnected) {
    const rows = await runWithTenant(organisationId, () =>
      prisma.eventSource.findMany({
        where: { organisationId },
        select: { id: true, name: true, type: true },
        orderBy: { name: "asc" },
      })
    );
    return rows;
  }

  if (organisationId === "org_cybershield") {
    return [
      { id: "src_cs_01", name: "fleet-telematics-api", type: "IOT_TELEMATICS" },
      { id: "src_cs_02", name: "cargo-tracking-cluster", type: "K8S_CONTAINER_RUNTIME" },
    ];
  }
  return [
    { id: "src_01", name: "auth-service", type: "IDP_AUTHENTICATION" },
    { id: "src_02", name: "aws-cloudtrail", type: "CLOUD_AUDIT_LOGS" },
    { id: "src_03", name: "okta-idp", type: "SSO_PROVIDER" },
  ];
}

function buildAlertsByIpIndex(alerts: SecurityAlert[]): {
  byId: Map<string, LinkedAlertBadge>;
  byIp: Map<string, LinkedAlertBadge[]>;
} {
  const byId = new Map<string, LinkedAlertBadge>();
  const byIp = new Map<string, LinkedAlertBadge[]>();

  for (const a of alerts) {
    const badge: LinkedAlertBadge = {
      id: a.id,
      title: a.title,
      severity: a.severity,
      status: a.status,
      detectionRule: a.detectionRule,
    };
    byId.set(a.id, badge);

    const matchedIps = new Set<string>();
    if (a.account.startsWith("ip:")) {
      matchedIps.add(a.account.slice(3).trim().toLowerCase());
    }
    const ipv4Matches = a.description.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || [];
    for (const ipMatch of ipv4Matches) {
      matchedIps.add(ipMatch.toLowerCase());
    }
    for (const ev of a.events || []) {
      if (ev.sourceIp) matchedIps.add(ev.sourceIp.toLowerCase());
    }

    for (const ip of Array.from(matchedIps)) {
      const existing = byIp.get(ip) || [];
      if (!existing.some((x) => x.id === badge.id)) {
        existing.push(badge);
        byIp.set(ip, existing);
      }
    }
  }

  return { byId, byIp };
}

function buildActionsTimeSeries(
  decisions: FirewallDecisionRecord[],
  fromMs: number,
  toMs: number
): TimeSeriesBucket[] {
  const spanMs = Math.max(60 * 60 * 1000, toMs - fromMs);
  const bucketCount = 12;
  const stepMs = Math.max(60_000, Math.ceil(spanMs / bucketCount));

  const buckets: TimeSeriesBucket[] = Array.from({ length: bucketCount }, (_, i) => {
    const ts = new Date(fromMs + i * stepMs);
    const label =
      spanMs <= 48 * 3600 * 1000
        ? ts.toISOString().slice(11, 16)
        : ts.toISOString().slice(5, 10);
    return {
      label,
      timestampIso: ts.toISOString(),
      allow: 0,
      challenge: 0,
      tarpit: 0,
      rateLimit: 0,
      block: 0,
    };
  });

  for (const d of decisions) {
    const t = new Date(d.decidedAt).getTime();
    if (t < fromMs || t > toMs) continue;
    const idx = Math.min(
      bucketCount - 1,
      Math.max(0, Math.floor((t - fromMs) / stepMs))
    );
    const b = buckets[idx];
    if (d.action === "BLOCK_TEMP" || d.action === "BLOCK_PERM_RECOMMENDED") {
      b.block += 1;
    } else if (d.action === "RATE_LIMIT") {
      b.rateLimit += 1;
    } else if (d.action === "TARPIT") {
      b.tarpit += 1;
    } else if (d.action === "CHALLENGE") {
      b.challenge += 1;
    } else {
      b.allow += 1;
    }
  }

  return buckets;
}

export async function queryFirewallHistory(
  organisationId: string,
  filters: FirewallHistoryFilters = {}
): Promise<{
  policy: FirewallPolicyRecord;
  decisions: EnrichedFirewallDecision[];
  analytics: FirewallAnalyticsSummary;
  offenders: OffenderSummary[];
  pendingRecommendations: OffenderSummary[];
  sources: Array<{ id: string; name: string; type: string }>;
  ipLists: IpListRecord[];
}> {
  const nowMs = Date.now();
  const hours = filters.hours && filters.hours > 0 ? Math.min(24 * 90, filters.hours) : 24 * 30;
  const fromMs = filters.from ? new Date(filters.from).getTime() : nowMs - hours * 3600 * 1000;
  const toMs = filters.to ? new Date(filters.to).getTime() : nowMs;
  const validFromMs = Number.isFinite(fromMs) ? fromMs : nowMs - 24 * 30 * 3600 * 1000;
  const validToMs = Number.isFinite(toMs) ? toMs : nowMs;

  const dbConnected = await isDatabaseConnected();
  const [policy, rawDecisions, rawReps, challenges, alertResult, ipLists, sources] =
    await Promise.all([
      getFirewallPolicy(organisationId),
      listFirewallDecisions(organisationId, 500),
      listClientReputations(organisationId, 100),
      listFirewallChallenges(organisationId, { limit: 200 }),
      getTenantAlerts(organisationId),
      listIpEntries(organisationId),
      listTenantSources(organisationId),
    ]);

  const sourceMap = new Map<string, string>();
  for (const s of sources) sourceMap.set(s.id, s.name);

  const { byId: alertsById, byIp: alertsByIp } = buildAlertsByIpIndex(alertResult.alerts);

  const ipFilter = filters.ip?.trim().toLowerCase() || "";
  const actionFilter = filters.action?.trim().toUpperCase() || "ALL";
  const reasonFilter = filters.reason?.trim().toUpperCase() || "ALL";
  const sourceFilter = filters.sourceId?.trim() || "ALL";
  const alertFilter = filters.alertId?.trim() || "";
  const maxLimit = Math.min(500, Math.max(1, filters.limit ?? 200));

  const enrichedAll: EnrichedFirewallDecision[] = rawDecisions.map((d) => {
    const linked: LinkedAlertBadge[] = [];
    if (d.alertId && alertsById.has(d.alertId)) {
      linked.push(alertsById.get(d.alertId)!);
    }
    for (const a of alertsByIp.get(d.ipAddress.toLowerCase()) || []) {
      if (!linked.some((x) => x.id === a.id)) {
        linked.push(a);
      }
    }
    return {
      ...d,
      sourceName: d.eventSourceId ? sourceMap.get(d.eventSourceId) || d.eventSourceId : null,
      linkedAlerts: linked.slice(0, 5),
    };
  });

  const filtered = enrichedAll.filter((d) => {
    const t = new Date(d.decidedAt).getTime();
    if (t < validFromMs || t > validToMs) return false;
    if (ipFilter && !d.ipAddress.toLowerCase().includes(ipFilter)) return false;
    if (actionFilter !== "ALL") {
      if (actionFilter === "DROPPED") {
        if (d.outcome !== "DROPPED") return false;
      } else if (actionFilter === "DECOY") {
        if (d.outcome !== "DECOY_SERVED") return false;
      } else if (d.action !== actionFilter) {
        return false;
      }
    }
    if (
      reasonFilter !== "ALL" &&
      !d.reasonCodes.some((r) => String(r.code).toUpperCase() === reasonFilter)
    ) {
      return false;
    }
    if (sourceFilter !== "ALL" && d.eventSourceId !== sourceFilter) return false;
    if (alertFilter && !d.linkedAlerts.some((a) => a.id === alertFilter) && d.alertId !== alertFilter) {
      return false;
    }
    return true;
  });

  const filteredChallenges = challenges.filter((ch) => {
    const t = new Date(ch.issuedAt).getTime();
    if (t < validFromMs || t > validToMs) return false;
    if (ipFilter && !ch.ipAddress.toLowerCase().includes(ipFilter)) return false;
    return true;
  });

  let requestsBlocked = 0;
  let tarpitHits = 0;
  let tarpitSecondsWasted = 0;
  let challengeDecisionsCount = 0;

  for (const d of filtered) {
    if (
      d.action === "BLOCK_TEMP" ||
      d.action === "BLOCK_PERM_RECOMMENDED" ||
      d.outcome === "BLOCKED" ||
      d.outcome === "DROPPED"
    ) {
      requestsBlocked += 1;
    }
    if (d.action === "TARPIT" || d.outcome === "TARPITTED") {
      tarpitHits += 1;
      tarpitSecondsWasted += d.retryAfterSec ?? policy.tarpitDelayMs / 1000;
    }
    if (d.action === "CHALLENGE") {
      challengeDecisionsCount += 1;
    }
  }

  const challengesPassed = filteredChallenges.filter((c) => c.passed).length;
  const challengesFailed = filteredChallenges.filter((c) => !c.passed && c.attempts > 0).length;
  const challengesIssued = Math.max(challengeDecisionsCount, filteredChallenges.length);
  const completedAttempts = challengesPassed + challengesFailed;
  const challengePassRate =
    completedAttempts > 0 ? Math.round((challengesPassed / completedAttempts) * 100) : 0;

  const estimatedChallengeSecondsWasted = challengesIssued * 1.5;
  const estimatedBotSecondsWasted = Math.round(
    (tarpitSecondsWasted + estimatedChallengeSecondsWasted) * 10
  ) / 10;

  const allowSet = new Set(
    ipLists.filter((e) => e.listType === "ALLOWLIST").map((e) => e.ipAddress.toLowerCase())
  );
  const blockSet = new Set(
    ipLists.filter((e) => e.listType === "BLOCKLIST").map((e) => e.ipAddress.toLowerCase())
  );

  // Enrich offenders with cached GeoIP/ASN where available in Postgres
  const geoMap = new Map<string, { country: string | null; asn: string | null }>();
  if (dbConnected && rawReps.length > 0) {
    const ipAddresses = rawReps.slice(0, 50).map((r) => r.ipAddress);
    const cacheRows = await runWithTenant(organisationId, () =>
      prisma.ipEnrichmentCache.findMany({
        where: { organisationId, ipAddress: { in: ipAddresses } },
        select: { ipAddress: true, country: true, asn: true },
      })
    ).catch(() => []);
    for (const c of cacheRows) {
      geoMap.set(c.ipAddress.toLowerCase(), { country: c.country, asn: c.asn });
    }
  }

  const offenders: OffenderSummary[] = rawReps.map((r) => {
    const lowerIp = r.ipAddress.toLowerCase();
    const geo = geoMap.get(lowerIp);
    return {
      ...r,
      isAllowlisted: allowSet.has(lowerIp),
      isBlocklisted: blockSet.has(lowerIp),
      geoCountry: geo?.country ?? null,
      asn: geo?.asn ?? null,
      linkedAlerts: (alertsByIp.get(lowerIp) || []).slice(0, 5),
    };
  });

  const pendingRecommendations = offenders.filter(
    (o) => o.permanentBlockStatus === "PENDING_APPROVAL"
  );

  return {
    policy,
    decisions: filtered.slice(0, maxLimit),
    analytics: {
      totalDecisions: filtered.length,
      requestsBlocked,
      challengesIssued,
      challengesPassed,
      challengesFailed,
      challengePassRate,
      tarpitHits,
      tarpitSecondsWasted: Math.round(tarpitSecondsWasted * 10) / 10,
      estimatedBotSecondsWasted,
      actionsOverTime: buildActionsTimeSeries(filtered, validFromMs, validToMs),
    },
    offenders: offenders.slice(0, 30),
    pendingRecommendations,
    sources,
    ipLists,
  };
}

export async function getFirewallIpTimeline(
  organisationId: string,
  ipAddress: string
): Promise<FirewallIpTimelineResult> {
  const cleanIp = ipAddress.trim();
  const dbConnected = await isDatabaseConnected();

  const [policy, allDecisions, reps, challenges, alertResult, ipEntries] = await Promise.all([
    getFirewallPolicy(organisationId),
    listFirewallDecisions(organisationId, 500),
    listClientReputations(organisationId, 200),
    listFirewallChallenges(organisationId, { ipAddress: cleanIp, limit: 100 }),
    getTenantAlerts(organisationId),
    listIpEntries(organisationId),
  ]);

  const ipDecisions = allDecisions.filter(
    (d) => d.ipAddress.toLowerCase() === cleanIp.toLowerCase()
  );
  const reputation =
    reps.find((r) => r.ipAddress.toLowerCase() === cleanIp.toLowerCase()) || null;

  const { byId: alertsById, byIp: alertsByIp } = buildAlertsByIpIndex(alertResult.alerts);
  const linkedAlerts: LinkedAlertBadge[] = [...(alertsByIp.get(cleanIp.toLowerCase()) || [])];
  for (const d of ipDecisions) {
    if (d.alertId && alertsById.has(d.alertId)) {
      const a = alertsById.get(d.alertId)!;
      if (!linkedAlerts.some((x) => x.id === a.id)) linkedAlerts.push(a);
    }
  }

  let geoCountry: string | null = null;
  let asn: string | null = null;
  let asOrg: string | null = null;
  let reputationScore: number | null = null;
  let adminAudits: Array<{ id: string; action: string; userName: string | null; details: unknown; createdAt: string }> = [];

  if (dbConnected) {
    const [cache, auditRows] = await runWithTenant(organisationId, () =>
      Promise.all([
        prisma.ipEnrichmentCache.findFirst({
          where: { organisationId, ipAddress: cleanIp },
          select: { country: true, asn: true, asOrg: true, reputationScore: true },
        }),
        prisma.auditRecord.findMany({
          where: {
            organisationId,
            action: { in: ["FIREWALL_MANUAL_ACTION", "IP_LIST_UPDATED"] },
            OR: [{ ipAddress: cleanIp }, { targetId: cleanIp }],
          },
          orderBy: { createdAt: "desc" },
          take: 40,
          select: {
            id: true,
            action: true,
            details: true,
            createdAt: true,
            user: { select: { name: true } },
          },
        }),
      ])
    );
    geoCountry = cache?.country ?? null;
    asn = cache?.asn ?? null;
    asOrg = cache?.asOrg ?? null;
    reputationScore = cache?.reputationScore ?? null;
    adminAudits = auditRows.map((a) => ({
      id: a.id,
      action: a.action,
      userName: a.user?.name ?? null,
      details: a.details,
      createdAt: a.createdAt.toISOString(),
    }));
  } else {
    adminAudits = memoryStore
      .getAuditRecords(organisationId)
      .filter(
        (a) =>
          (a.action === "FIREWALL_MANUAL_ACTION" || a.action === "IP_LIST_UPDATED") &&
          (a.ipAddress === cleanIp || a.targetId === cleanIp)
      )
      .slice(0, 40)
      .map((a) => ({
        id: a.id,
        action: a.action,
        userName: a.userName ?? null,
        details: a.details,
        createdAt: a.createdAt,
      }));
  }

  let tarpitHits = 0;
  let tarpitSecondsWasted = 0;
  let tempBlocksCount = 0;
  const timeline: FirewallIpTimelineEvent[] = [];

  for (const d of ipDecisions) {
    if (d.action === "TARPIT" || d.outcome === "TARPITTED") {
      tarpitHits += 1;
      tarpitSecondsWasted += d.retryAfterSec ?? policy.tarpitDelayMs / 1000;
    }
    if (d.action === "BLOCK_TEMP") tempBlocksCount += 1;

    timeline.push({
      id: d.id,
      kind: "DECISION",
      timestamp: d.decidedAt,
      title: `${d.method} ${d.path} → ${d.action}`,
      detail: `Score ${d.scoreBefore} → ${d.scoreAfter} · Outcome: ${d.outcome}`,
      scoreBefore: d.scoreBefore,
      scoreAfter: d.scoreAfter,
      action: d.action,
      outcome: d.outcome,
      expiresAt: d.expiresAt,
      reasonCodes: d.reasonCodes,
      alertId: d.alertId,
    });
  }

  for (const ch of challenges as SanitizedFirewallChallengeSummary[]) {
    const stateLabel = ch.passed
      ? "PASSED"
      : ch.usedAt
      ? "CONSUMED"
      : ch.attempts > 0
      ? `FAILED (${ch.attempts}/${ch.maxAttempts})`
      : "ISSUED";
    timeline.push({
      id: ch.id,
      kind: "CHALLENGE",
      timestamp: ch.issuedAt,
      title: `Challenge ${ch.challengeType} (Difficulty ${ch.difficulty}) — ${stateLabel}`,
      detail: `Attempts: ${ch.attempts}/${ch.maxAttempts}${ch.cooldownUntil ? " · Cooldown triggered" : ""}`,
      expiresAt: ch.expiresAt,
    });
  }

  for (const aud of adminAudits) {
    const det = (aud.details || {}) as Record<string, unknown>;
    timeline.push({
      id: aud.id,
      kind: "ADMIN_AUDIT",
      timestamp: aud.createdAt,
      title: `${aud.action}: ${String(det.controlAction || det.operation || "updated")}`,
      detail: `By ${aud.userName || "Admin"}${det.reason ? ` — ${String(det.reason).slice(0, 120)}` : ""}`,
    });
  }

  timeline.sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime());

  const challengesIssued = challenges.length;
  const challengesPassed = challenges.filter((c) => c.passed).length;
  const challengesFailed = challenges.filter((c) => !c.passed && c.attempts > 0).length;

  return {
    ipAddress: cleanIp,
    reputation,
    isAllowlisted: ipEntries.some(
      (e) => e.listType === "ALLOWLIST" && e.ipAddress.toLowerCase() === cleanIp.toLowerCase()
    ),
    isBlocklisted: ipEntries.some(
      (e) => e.listType === "BLOCKLIST" && e.ipAddress.toLowerCase() === cleanIp.toLowerCase()
    ),
    geoCountry,
    asn,
    asOrg,
    reputationScore,
    summary: {
      currentScore: reputation?.score ?? 0,
      challengesIssued,
      challengesPassed,
      challengesFailed,
      tarpitHits,
      tarpitSecondsWasted: Math.round(tarpitSecondsWasted * 10) / 10,
      tempBlocksCount,
      activeBlockedUntil: reputation?.blockedUntil ?? null,
      permanentBlockStatus: reputation?.permanentBlockStatus ?? "NONE",
    },
    linkedAlerts,
    timeline,
  };
}

/**
 * Admin-only manual firewall enforcement controls (block/unblock/approve-perm/reject-perm).
 * Enforces private/loopback and allowlist safeguards and logs every change to AuditRecord.
 */
export async function adminExecuteFirewallIpControl(params: {
  organisationId: string;
  userId: string;
  userName: string;
  ipAddress: string;
  action: FirewallManualActionType;
  reason: string;
  durationHours?: number;
}): Promise<{ reputation: ClientReputationRecord }> {
  const cleanIp = params.ipAddress.trim();
  const cleanReason = params.reason.trim().slice(0, 240);
  if (!cleanIp || net.isIP(cleanIp) === 0) {
    throw new Error("Invalid IPv4 or IPv6 address.");
  }
  if (!cleanReason) {
    throw new Error("A written reason is required for manual firewall actions.");
  }

  const [policy, ipEntries, existingReps] = await Promise.all([
    getFirewallPolicy(params.organisationId),
    listIpEntries(params.organisationId),
    listClientReputations(params.organisationId, 500),
  ]);

  const isAllowlisted = ipEntries.some(
    (e) => e.listType === "ALLOWLIST" && e.ipAddress.toLowerCase() === cleanIp.toLowerCase()
  );

  if (params.action === "MANUAL_BLOCK" || params.action === "APPROVE_PERMANENT_BLOCK") {
    if (isPrivateOrLoopbackIp(cleanIp)) {
      throw new Error(`Safeguard violation: private/loopback IP '${cleanIp}' cannot be blocked.`);
    }
    if (isAllowlisted) {
      throw new Error(`Safeguard violation: allowlisted IP '${cleanIp}' cannot be blocked.`);
    }
  }

  const existing =
    existingReps.find((r) => r.ipAddress.toLowerCase() === cleanIp.toLowerCase()) || null;
  const nowDate = new Date();
  const nowMs = nowDate.getTime();
  const hours = Math.max(
    1,
    Math.min(policy.maxBlockDurationHours, Math.round(params.durationHours ?? 1))
  );

  let nextScore = existing?.score ?? 0;
  let nextBlockedUntil: Date | null = existing?.blockedUntil ? new Date(existing.blockedUntil) : null;
  let nextPermRecommended = existing?.permanentBlockRecommended ?? false;
  let nextPermStatus: PermanentBlockStatus = existing?.permanentBlockStatus ?? "NONE";
  let nextLadderAction: FirewallLadderAction = "ALLOW";
  let nextEscalationCount = existing?.escalationCount ?? 0;

  if (params.action === "MANUAL_BLOCK") {
    nextScore = Math.max(nextScore, policy.thresholds.tempBlockThreshold);
    nextBlockedUntil = new Date(nowMs + hours * 3600 * 1000);
    nextLadderAction = "BLOCK_TEMP";
    nextEscalationCount += 1;
  } else if (params.action === "UNBLOCK") {
    nextScore = 0;
    nextBlockedUntil = null;
    nextPermRecommended = false;
    nextPermStatus = "NONE";
    nextLadderAction = "ALLOW";
    nextEscalationCount = 0;
  } else if (params.action === "APPROVE_PERMANENT_BLOCK") {
    nextScore = Math.max(nextScore, policy.thresholds.permRecommendThreshold);
    nextBlockedUntil = new Date(nowMs + 365 * 24 * 3600 * 1000);
    nextPermRecommended = true;
    nextPermStatus = "APPROVED";
    nextLadderAction = "BLOCK_PERM_RECOMMENDED";
  } else if (params.action === "REJECT_PERMANENT_BLOCK") {
    nextPermRecommended = false;
    nextPermStatus = "REJECTED";
    nextBlockedUntil = null;
    nextScore = Math.min(nextScore, policy.thresholds.logThreshold);
    nextLadderAction = "LOG";
  }

  const manualReason: DetailedFirewallReason = {
    code: params.action === "UNBLOCK" ? "ALLOWLIST_SAFEGUARD" : "ACTIVE_BLOCK",
    weight: 0,
    detail: `Admin ${params.action}: ${cleanReason}`,
  };

  const dbConnected = await isDatabaseConnected();
  let updatedRep: ClientReputationRecord;

  const decisionId = `fwd_admin_${nowMs}_${crypto.randomBytes(3).toString("hex")}`;
  const decisionRecord: FirewallDecisionRecord = {
    id: decisionId,
    organisationId: params.organisationId,
    eventSourceId: null,
    ipAddress: cleanIp,
    uaHash: existing?.uaHash || "admin_manual",
    path: "/firewall",
    method: "ADMIN",
    reasonCodes: [manualReason],
    scoreBefore: existing?.score ?? 0,
    scoreAfter: nextScore,
    action: nextLadderAction,
    policyMode: policy.mode,
    outcome:
      params.action === "UNBLOCK" || params.action === "REJECT_PERMANENT_BLOCK"
        ? "ALLOWED"
        : "BLOCKED",
    challengeId: null,
    retryAfterSec: nextBlockedUntil
      ? Math.max(1, Math.ceil((nextBlockedUntil.getTime() - nowMs) / 1000))
      : null,
    expiresAt: nextBlockedUntil ? nextBlockedUntil.toISOString() : null,
    alertId: null,
    decidedAt: nowDate.toISOString(),
  };

  if (dbConnected) {
    const row = await runWithTenant(params.organisationId, async () => {
      const repRow = await prisma.clientReputation.upsert({
        where: {
          organisationId_ipAddress_fingerprint: {
            organisationId: params.organisationId,
            ipAddress: cleanIp,
            fingerprint: "ip",
          },
        },
        update: {
          score: nextScore,
          blockedUntil: nextBlockedUntil,
          permanentBlockRecommended: nextPermRecommended,
          permanentBlockStatus: nextPermStatus,
          escalationCount: nextEscalationCount,
          lastAction: nextLadderAction,
          lastReasonCodes: [manualReason] as any,
          lastSeenAt: nowDate,
        },
        create: {
          organisationId: params.organisationId,
          ipAddress: cleanIp,
          fingerprint: "ip",
          uaHash: "admin_manual",
          score: nextScore,
          totalRequests: 0,
          failedRequests: 0,
          failedChallenges: 0,
          passedChallenges: 0,
          escalationCount: nextEscalationCount,
          blockedUntil: nextBlockedUntil,
          permanentBlockRecommended: nextPermRecommended,
          permanentBlockStatus: nextPermStatus,
          lastAction: nextLadderAction,
          lastReasonCodes: [manualReason] as any,
          firstSeenAt: nowDate,
          lastSeenAt: nowDate,
        },
      });

      await prisma.firewallDecision.create({
        data: {
          id: decisionId,
          organisationId: params.organisationId,
          eventSourceId: null,
          ipAddress: cleanIp,
          uaHash: existing?.uaHash || "admin_manual",
          path: "/firewall",
          method: "ADMIN",
          reasonCodes: [manualReason] as any,
          scoreBefore: existing?.score ?? 0,
          scoreAfter: nextScore,
          action: nextLadderAction,
          policyMode: policy.mode,
          outcome: decisionRecord.outcome,
          challengeId: null,
          retryAfterSec: decisionRecord.retryAfterSec,
          expiresAt: nextBlockedUntil,
          alertId: null,
          decidedAt: nowDate,
        },
      });

      return repRow;
    });

    updatedRep = {
      id: row.id,
      organisationId: row.organisationId,
      ipAddress: row.ipAddress,
      fingerprint: row.fingerprint,
      uaHash: row.uaHash,
      score: row.score,
      totalRequests: row.totalRequests,
      failedRequests: row.failedRequests,
      failedChallenges: row.failedChallenges,
      passedChallenges: row.passedChallenges,
      escalationCount: row.escalationCount,
      blockedUntil: row.blockedUntil ? row.blockedUntil.toISOString() : null,
      permanentBlockRecommended: row.permanentBlockRecommended,
      permanentBlockStatus: row.permanentBlockStatus as PermanentBlockStatus,
      lastAction: row.lastAction,
      lastReasonCodes: (row.lastReasonCodes as DetailedFirewallReason[] | null) ?? null,
      firstSeenAt: row.firstSeenAt.toISOString(),
      lastSeenAt: row.lastSeenAt.toISOString(),
      updatedAt: row.updatedAt.toISOString(),
    };
  } else {
    updatedRep = upsertMemoryReputationForAdmin(params.organisationId, cleanIp, (prev) => ({
      id: prev?.id || `rep_${nowMs}_${crypto.randomBytes(3).toString("hex")}`,
      organisationId: params.organisationId,
      ipAddress: cleanIp,
      fingerprint: "ip",
      uaHash: prev?.uaHash || "admin_manual",
      score: nextScore,
      totalRequests: prev?.totalRequests ?? 0,
      failedRequests: prev?.failedRequests ?? 0,
      failedChallenges: prev?.failedChallenges ?? 0,
      passedChallenges: prev?.passedChallenges ?? 0,
      escalationCount: nextEscalationCount,
      blockedUntil: nextBlockedUntil ? nextBlockedUntil.toISOString() : null,
      permanentBlockRecommended: nextPermRecommended,
      permanentBlockStatus: nextPermStatus,
      lastAction: nextLadderAction,
      lastReasonCodes: [manualReason],
      firstSeenAt: prev?.firstSeenAt || nowDate.toISOString(),
      lastSeenAt: nowDate.toISOString(),
      updatedAt: nowDate.toISOString(),
    }));
    appendMemoryDecisionForAdmin(params.organisationId, decisionRecord);
  }

  // Synchronize BLOCKLIST entry so connected sites reading GET /api/blocklist enforce/release cleanly
  if (params.action === "MANUAL_BLOCK" || params.action === "APPROVE_PERMANENT_BLOCK") {
    await addIpListEntry({
      organisationId: params.organisationId,
      ipAddress: cleanIp,
      listType: "BLOCKLIST",
      reason: cleanReason,
      userId: params.userId,
      userName: params.userName,
    }).catch(() => {});
  } else if (params.action === "UNBLOCK" || params.action === "REJECT_PERMANENT_BLOCK") {
    const existingBlock = ipEntries.find(
      (e) => e.listType === "BLOCKLIST" && e.ipAddress.toLowerCase() === cleanIp.toLowerCase()
    );
    if (existingBlock) {
      await removeIpListEntry({
        organisationId: params.organisationId,
        entryId: existingBlock.id,
        userId: params.userId,
        userName: params.userName,
      }).catch(() => {});
    }
  }

  await runWithTenant(params.organisationId, () =>
    recordAuditEvent({
      organisationId: params.organisationId,
      userId: params.userId,
      userName: params.userName,
      action: "FIREWALL_MANUAL_ACTION",
      targetType: "CLIENT_REPUTATION",
      targetId: cleanIp,
      ipAddress: cleanIp,
      details: {
        controlAction: params.action,
        reason: cleanReason,
        durationHours: hours,
        blockedUntil: nextBlockedUntil ? nextBlockedUntil.toISOString() : null,
        permanentBlockStatus: nextPermStatus,
      },
    })
  );

  return { reputation: updatedRep };
}

/**
 * Generates formula-injection-safe CSV export for filtered firewall decisions and logs audit event.
 */
export async function exportFirewallHistoryCsv(params: {
  organisationId: string;
  userId: string;
  userName: string;
  filters: FirewallHistoryFilters;
}): Promise<{ csv: string; count: number }> {
  const { decisions } = await queryFirewallHistory(params.organisationId, {
    ...params.filters,
    limit: 500,
  });

  await runWithTenant(params.organisationId, () =>
    recordAuditEvent({
      organisationId: params.organisationId,
      userId: params.userId,
      userName: params.userName,
      action: "FIREWALL_HISTORY_EXPORTED",
      targetType: "EXPORT",
      targetId: `fw_csv_${Date.now()}`,
      details: {
        format: "csv",
        exportedCount: decisions.length,
        ipFilter: params.filters.ip || null,
        actionFilter: params.filters.action || "ALL",
      },
    })
  );

  const headers = [
    "Decision ID",
    "Decided At",
    "IP Address",
    "Method",
    "Path",
    "Score Before",
    "Score After",
    "Action",
    "Policy Mode",
    "Outcome",
    "Reason Codes",
    "Event Source",
    "Linked Alert IDs",
    "Expires At",
  ];

  const rows = decisions.map((d) =>
    [
      d.id,
      d.decidedAt,
      d.ipAddress,
      d.method,
      d.path,
      d.scoreBefore,
      d.scoreAfter,
      d.action,
      d.policyMode,
      d.outcome,
      d.reasonCodes.map((r) => `${r.code}(${r.weight >= 0 ? "+" : ""}${r.weight})`).join("; "),
      d.sourceName || d.eventSourceId || "",
      d.linkedAlerts.map((a) => a.id).join("; "),
      d.expiresAt || "",
    ]
      .map((cell) => sanitizeCsvField(cell))
      .join(",")
  );

  return {
    csv: [headers.join(","), ...rows].join("\n"),
    count: decisions.length,
  };
}

/**
 * Fetches firewall decisions linked to a given alert (via explicit alertId OR matching IPs).
 */
export async function getLinkedFirewallDecisionsForAlert(
  organisationId: string,
  alertId: string,
  ipHints: string[]
): Promise<FirewallDecisionRecord[]> {
  const cleanIps = new Set(ipHints.map((ip) => ip.trim().toLowerCase()).filter(Boolean));
  const dbConnected = await isDatabaseConnected();

  if (dbConnected) {
    const ipArr = Array.from(cleanIps);
    const rows = await runWithTenant(organisationId, () =>
      prisma.firewallDecision.findMany({
        where: {
          organisationId,
          OR: [
            { alertId },
            ...(ipArr.length > 0 ? [{ ipAddress: { in: ipArr } }] : []),
          ],
        },
        orderBy: { decidedAt: "desc" },
        take: 25,
      })
    );
    return rows.map((r) => ({
      id: r.id,
      organisationId: r.organisationId,
      eventSourceId: r.eventSourceId,
      ipAddress: r.ipAddress,
      uaHash: r.uaHash,
      path: r.path,
      method: r.method,
      reasonCodes: (r.reasonCodes as unknown as DetailedFirewallReason[]) || [],
      scoreBefore: r.scoreBefore,
      scoreAfter: r.scoreAfter,
      action: r.action as FirewallLadderAction,
      policyMode: r.policyMode === "ENFORCE" ? "ENFORCE" : "MONITOR",
      outcome: r.outcome as FirewallDecisionRecord["outcome"],
      challengeId: r.challengeId,
      retryAfterSec: r.retryAfterSec,
      expiresAt: r.expiresAt ? r.expiresAt.toISOString() : null,
      alertId: r.alertId,
      decidedAt: r.decidedAt.toISOString(),
    }));
  }

  const all = await listFirewallDecisions(organisationId, 500);
  return all
    .filter((d) => d.alertId === alertId || cleanIps.has(d.ipAddress.toLowerCase()))
    .slice(0, 25);
}

/**
 * Bounded, idempotent per-tenant firewall history retention cleanup for the maintenance cron.
 */
export async function cleanupFirewallRetentionBatch(
  organisationId: string,
  now: Date = new Date()
): Promise<number> {
  const policy = await getFirewallPolicy(organisationId);
  const cutoffMs = now.getTime() - Math.max(1, policy.retentionDays) * 24 * 60 * 60 * 1000;
  const cutoffDate = new Date(cutoffMs);
  const dbConnected = await isDatabaseConnected();

  if (!dbConnected) {
    const fwClean = cleanupMemoryFirewallRetention(organisationId, cutoffMs, now.getTime());
    const chClean = cleanupMemoryChallengesBefore(organisationId, cutoffMs);
    const total = fwClean.decisionsRemoved + fwClean.reputationsExpiredCleared + chClean;
    if (total > 0) {
      await recordAuditEvent({
        organisationId,
        userId: null,
        userName: "Sentinel Maintenance Cron",
        action: "FIREWALL_RETENTION_CLEANED",
        targetType: "FIREWALL_DECISION",
        targetId: `fw_retention_${organisationId}`,
        details: {
          retentionDays: policy.retentionDays,
          decisionsRemoved: fwClean.decisionsRemoved,
          challengesRemoved: chClean,
          blocksExpired: fwClean.reputationsExpiredCleared,
        },
      }).catch(() => {});
    }
    return total;
  }

  return await runWithTenant(organisationId, async () => {
    const [oldDecisions, oldChallenges, expiredBlocks] = await Promise.all([
      prisma.firewallDecision.findMany({
        where: { organisationId, decidedAt: { lt: cutoffDate } },
        select: { id: true },
        take: 250,
      }),
      prisma.firewallChallenge.findMany({
        where: {
          organisationId,
          OR: [{ expiresAt: { lte: now } }, { issuedAt: { lt: cutoffDate } }],
        },
        select: { id: true },
        take: 250,
      }),
      prisma.clientReputation.updateMany({
        where: {
          organisationId,
          blockedUntil: { lte: now },
          permanentBlockStatus: { not: "APPROVED" },
        },
        data: { blockedUntil: null },
      }),
    ]);

    let deletedDecisions = 0;
    let deletedChallenges = 0;

    if (oldDecisions.length > 0) {
      const res = await prisma.firewallDecision.deleteMany({
        where: { organisationId, id: { in: oldDecisions.map((x) => x.id) } },
      });
      deletedDecisions = res.count;
    }

    if (oldChallenges.length > 0) {
      const res = await prisma.firewallChallenge.deleteMany({
        where: { organisationId, id: { in: oldChallenges.map((x) => x.id) } },
      });
      deletedChallenges = res.count;
    }

    const total = deletedDecisions + deletedChallenges + expiredBlocks.count;
    if (total > 0) {
      await recordAuditEvent({
        organisationId,
        userId: null,
        userName: "Sentinel Maintenance Cron",
        action: "FIREWALL_RETENTION_CLEANED",
        targetType: "FIREWALL_DECISION",
        targetId: `fw_retention_${organisationId}`,
        details: {
          retentionDays: policy.retentionDays,
          decisionsRemoved: deletedDecisions,
          challengesRemoved: deletedChallenges,
          blocksExpired: expiredBlocks.count,
        },
      }).catch(() => {});
    }

    return total;
  });
}
