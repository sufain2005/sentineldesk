import net from "net";
import crypto from "crypto";
import { prisma, isDatabaseConnected } from "@/lib/prisma";
import { memoryStore } from "@/lib/detection/memory-store";
import { getTenantEvents, getTenantAlerts } from "@/lib/tenant/scoped-queries";
import { recordAuditEvent } from "@/lib/audit/tamper-evident";
import { enrichIpWithCache } from "@/lib/enrichment/provider";

export type IpListType = "BLOCKLIST" | "ALLOWLIST";

export interface IpListRecord {
  id: string;
  organisationId: string;
  ipAddress: string;
  listType: IpListType;
  reason: string;
  createdById?: string | null;
  createdAt: string;
}

export interface SuspiciousIpSummary {
  ipAddress: string;
  riskScore: number;
  eventVolume: number;
  failureCount: number;
  detectionsHit: number;
  contributingAlerts: Array<{
    id: string;
    title: string;
    severity: string;
    detectionRule: string;
    mitreTechnique?: string | null;
  }>;
  isBlocklisted: boolean;
  isAllowlisted: boolean;
  geoCountry?: string | null;
  asn?: string | null;
  asOrg?: string | null;
  reputationScore?: number | null;
}

const globalForIpIntel = globalThis as unknown as {
  memoryIpLists: Map<string, IpListRecord[]> | undefined;
};

const memoryIpLists =
  globalForIpIntel.memoryIpLists ?? new Map<string, IpListRecord[]>();

if (process.env.NODE_ENV !== "production") {
  globalForIpIntel.memoryIpLists = memoryIpLists;
}

function isPrivateIpv4(ip: string): boolean {
  const parts = ip.split(".").map((n) => Number(n));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
  if (a >= 224) return true; // Multicast / reserved
  return false;
}

/**
 * Returns true if the IP is invalid, loopback, private (RFC 1918), or link-local.
 */
export function isPrivateOrLoopbackIp(rawIp: string): boolean {
  const ip = rawIp.trim().toLowerCase();
  const version = net.isIP(ip);
  if (version === 0) return true;
  if (version === 4) return isPrivateIpv4(ip);

  // IPv6 checks
  if (ip === "::1" || ip === "::" || ip.startsWith("fe80:") || ip.startsWith("fc") || ip.startsWith("fd")) {
    return true;
  }
  if (ip.startsWith("::ffff:")) {
    const v4 = ip.slice(7);
    if (net.isIPv4(v4)) return isPrivateIpv4(v4);
  }
  return false;
}

export async function listIpEntries(
  organisationId: string,
  listType?: IpListType
): Promise<IpListRecord[]> {
  const dbConnected = await isDatabaseConnected();
  if (dbConnected) {
    const rows = await prisma.ipListEntry.findMany({
      where: {
        organisationId,
        ...(listType ? { listType } : {}),
      },
      orderBy: { createdAt: "desc" },
    });
    return rows.map((r) => ({
      id: r.id,
      organisationId: r.organisationId,
      ipAddress: r.ipAddress,
      listType: r.listType as IpListType,
      reason: r.reason,
      createdById: r.createdById,
      createdAt: r.createdAt.toISOString(),
    }));
  }

  const list = memoryIpLists.get(organisationId) || [];
  return listType ? list.filter((x) => x.listType === listType) : [...list];
}

export async function addIpListEntry(params: {
  organisationId: string;
  ipAddress: string;
  listType: IpListType;
  reason: string;
  userId: string;
  userName: string;
}): Promise<IpListRecord> {
  const cleanIp = params.ipAddress.trim();
  if (net.isIP(cleanIp) === 0) {
    throw new Error("Invalid IPv4 or IPv6 address.");
  }

  if (params.listType === "BLOCKLIST" && isPrivateOrLoopbackIp(cleanIp)) {
    throw new Error(
      `Blocked: Private, loopback, or reserved IP '${cleanIp}' cannot be added to the blocklist.`
    );
  }

  const existingAll = await listIpEntries(params.organisationId);
  const oppositeType: IpListType = params.listType === "BLOCKLIST" ? "ALLOWLIST" : "BLOCKLIST";
  const conflict = existingAll.find(
    (e) => e.ipAddress.toLowerCase() === cleanIp.toLowerCase() && e.listType === oppositeType
  );
  if (conflict) {
    throw new Error(
      `Conflict: IP '${cleanIp}' is already on the ${oppositeType}. Remove it from ${oppositeType} first.`
    );
  }

  const id = `ipl_${Date.now()}_${crypto.randomBytes(3).toString("hex")}`;
  const dbConnected = await isDatabaseConnected();
  let record: IpListRecord;

  if (dbConnected) {
    const created = await prisma.ipListEntry.upsert({
      where: {
        organisationId_ipAddress_listType: {
          organisationId: params.organisationId,
          ipAddress: cleanIp,
          listType: params.listType,
        },
      },
      update: { reason: params.reason.trim() },
      create: {
        id,
        organisationId: params.organisationId,
        ipAddress: cleanIp,
        listType: params.listType,
        reason: params.reason.trim(),
        createdById: params.userId,
      },
    });
    record = {
      id: created.id,
      organisationId: created.organisationId,
      ipAddress: created.ipAddress,
      listType: created.listType as IpListType,
      reason: created.reason,
      createdById: created.createdById,
      createdAt: created.createdAt.toISOString(),
    };
  } else {
    const list = memoryIpLists.get(params.organisationId) || [];
    const existing = list.find(
      (e) => e.ipAddress.toLowerCase() === cleanIp.toLowerCase() && e.listType === params.listType
    );
    if (existing) {
      existing.reason = params.reason.trim();
      record = existing;
    } else {
      record = {
        id,
        organisationId: params.organisationId,
        ipAddress: cleanIp,
        listType: params.listType,
        reason: params.reason.trim(),
        createdById: params.userId,
        createdAt: new Date().toISOString(),
      };
      list.unshift(record);
      memoryIpLists.set(params.organisationId, list);
    }
  }

  await recordAuditEvent({
    organisationId: params.organisationId,
    userId: params.userId,
    userName: params.userName,
    action: "IP_LIST_UPDATED",
    targetType: "IP_LIST",
    targetId: record.id,
    details: { operation: "ADD", ipAddress: cleanIp, listType: params.listType, reason: record.reason },
  });

  return record;
}

export async function removeIpListEntry(params: {
  organisationId: string;
  entryId: string;
  userId?: string | null;
  userName: string;
}): Promise<boolean> {
  const dbConnected = await isDatabaseConnected();
  let removed = false;

  if (dbConnected) {
    const res = await prisma.ipListEntry.deleteMany({
      where: { id: params.entryId, organisationId: params.organisationId },
    });
    removed = res.count > 0;
  } else {
    const list = memoryIpLists.get(params.organisationId) || [];
    const next = list.filter((e) => e.id !== params.entryId);
    removed = next.length < list.length;
    memoryIpLists.set(params.organisationId, next);
  }

  if (removed) {
    await recordAuditEvent({
      organisationId: params.organisationId,
      userId: params.userId ?? null,
      userName: params.userName,
      action: "IP_LIST_UPDATED",
      targetType: "IP_LIST",
      targetId: params.entryId,
      details: { operation: "REMOVE" },
    });
  }
  return removed;
}

export async function getTopSuspiciousIps(
  organisationId: string,
  limit = 20
): Promise<SuspiciousIpSummary[]> {
  const [{ events }, { alerts }, ipEntries] = await Promise.all([
    getTenantEvents(organisationId, { limit: 500 }),
    getTenantAlerts(organisationId),
    listIpEntries(organisationId),
  ]);

  const blockSet = new Set(
    ipEntries.filter((e) => e.listType === "BLOCKLIST").map((e) => e.ipAddress.toLowerCase())
  );
  const allowSet = new Set(
    ipEntries.filter((e) => e.listType === "ALLOWLIST").map((e) => e.ipAddress.toLowerCase())
  );

  const ipMap = new Map<
    string,
    {
      eventVolume: number;
      failureCount: number;
      alertMap: Map<string, SuspiciousIpSummary["contributingAlerts"][number]>;
    }
  >();

  for (const ev of events) {
    const ip = ev.sourceIp;
    if (!ip) continue;
    let entry = ipMap.get(ip);
    if (!entry) {
      entry = { eventVolume: 0, failureCount: 0, alertMap: new Map() };
      ipMap.set(ip, entry);
    }
    entry.eventVolume += 1;
    if (ev.action === "BLOCKED" || ev.eventType === "auth.login.failed") {
      entry.failureCount += 1;
    }
    if (ev.alertId) {
      const matchedAlert = alerts.find((a) => a.id === ev.alertId);
      if (matchedAlert) {
        entry.alertMap.set(matchedAlert.id, {
          id: matchedAlert.id,
          title: matchedAlert.title,
          severity: matchedAlert.severity,
          detectionRule: matchedAlert.detectionRule,
          mitreTechnique: matchedAlert.mitreTechnique,
        });
      }
    }
  }

  // Also correlate alerts whose account or description references an IP (e.g. "ip:203.0.113.5")
  for (const alert of alerts) {
    const ipMatch = alert.account.startsWith("ip:")
      ? alert.account.slice(3)
      : alert.description.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/)?.[0];
    if (ipMatch) {
      let entry = ipMap.get(ipMatch);
      if (!entry) {
        entry = { eventVolume: 0, failureCount: 0, alertMap: new Map() };
        ipMap.set(ipMatch, entry);
      }
      entry.alertMap.set(alert.id, {
        id: alert.id,
        title: alert.title,
        severity: alert.severity,
        detectionRule: alert.detectionRule,
        mitreTechnique: alert.mitreTechnique,
      });
    }
  }

  const summaries: SuspiciousIpSummary[] = [];
  for (const [ipAddress, stats] of Array.from(ipMap.entries())) {
    const contributingAlerts = Array.from(stats.alertMap.values());
    const detectionsHit = contributingAlerts.length;
    const rawScore = detectionsHit * 30 + stats.failureCount * 5 + Math.min(20, stats.eventVolume);
    const riskScore = Math.min(100, rawScore);
    if (riskScore === 0) continue;

    summaries.push({
      ipAddress,
      riskScore,
      eventVolume: stats.eventVolume,
      failureCount: stats.failureCount,
      detectionsHit,
      contributingAlerts,
      isBlocklisted: blockSet.has(ipAddress.toLowerCase()),
      isAllowlisted: allowSet.has(ipAddress.toLowerCase()),
    });
  }

  const sorted = summaries.sort((a, b) => b.riskScore - a.riskScore).slice(0, limit);

  await Promise.all(
    sorted.map(async (item) => {
      const enriched = await enrichIpWithCache(organisationId, item.ipAddress).catch(() => null);
      if (enriched) {
        item.geoCountry = enriched.country ?? null;
        item.asn = enriched.asn ?? null;
        item.asOrg = enriched.asOrg ?? null;
        item.reputationScore = enriched.reputationScore ?? null;
      }
    })
  );

  return sorted;
}

export function resetIpListsForTesting(): void {
  memoryIpLists.clear();
  // Keep memoryStore untouched
  void memoryStore;
}
