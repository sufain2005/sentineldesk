import crypto from "crypto";
import { prisma, isDatabaseConnected } from "@/lib/prisma";
import { recordAuditEvent } from "@/lib/audit/tamper-evident";
import { Detector, DetectorEvent, DetectorContext, registerDetector } from "./types";
import { upsertDetectorAlert } from "./alert-helper";
import { SecurityAlert } from "@/types/security";

export const HONEYTOKEN_RULE_ID = "RULE_HONEYTOKEN_TRIGGERED";

export type HoneytokenType = "USERNAME" | "API_KEY" | "HIDDEN_ROUTE";

export interface HoneytokenRecord {
  id: string;
  organisationId: string;
  type: HoneytokenType;
  label: string;
  username?: string | null;
  keyHash?: string | null;
  keyPrefix?: string | null;
  routePath?: string | null;
  createdById?: string | null;
  createdAt: string;
}

const memoryHoneytokens = new Map<string, HoneytokenRecord[]>();

function hashValue(raw: string): string {
  return crypto.createHash("sha256").update(raw).digest("hex");
}

export async function listHoneytokens(organisationId: string): Promise<HoneytokenRecord[]> {
  const dbConnected = await isDatabaseConnected();
  if (dbConnected) {
    const rows = await prisma.honeytoken.findMany({
      where: { organisationId },
      orderBy: { createdAt: "desc" },
    });
    return rows.map((r) => ({
      id: r.id,
      organisationId: r.organisationId,
      type: r.type as HoneytokenType,
      label: r.label,
      username: r.username,
      keyHash: r.keyHash,
      keyPrefix: r.keyPrefix,
      routePath: r.routePath,
      createdById: r.createdById,
      createdAt: r.createdAt.toISOString(),
    }));
  }
  return [...(memoryHoneytokens.get(organisationId) || [])];
}

export async function createHoneytoken(params: {
  organisationId: string;
  userId?: string | null;
  userName: string;
  type: HoneytokenType;
  label: string;
  value?: string;
}): Promise<{ honeytoken: HoneytokenRecord; generatedFakeKey?: string }> {
  const { organisationId, userId, userName, type, label, value } = params;
  const id = `ht_${Date.now()}_${crypto.randomBytes(3).toString("hex")}`;

  let username: string | null = null;
  let keyHash: string | null = null;
  let keyPrefix: string | null = null;
  let routePath: string | null = null;
  let generatedFakeKey: string | undefined;

  if (type === "USERNAME") {
    username = (value || `svc-backup-${crypto.randomBytes(2).toString("hex")}`).trim().toLowerCase();
  } else if (type === "API_KEY") {
    // Fake API key: stored ONLY as SHA-256 hash; never valid for authentication or ingestion
    generatedFakeKey = value?.trim() || `snt_honey_${crypto.randomBytes(16).toString("hex")}`;
    keyHash = hashValue(generatedFakeKey);
    keyPrefix = generatedFakeKey.slice(0, 16) + "...";
  } else if (type === "HIDDEN_ROUTE") {
    const clean = (value || `/internal/admin-vault-${crypto.randomBytes(2).toString("hex")}`).trim();
    routePath = clean.startsWith("/") ? clean.toLowerCase() : `/${clean.toLowerCase()}`;
  }

  const dbConnected = await isDatabaseConnected();
  let record: HoneytokenRecord;

  if (dbConnected) {
    const created = await prisma.honeytoken.create({
      data: {
        id,
        organisationId,
        type,
        label: label.trim(),
        username,
        keyHash,
        keyPrefix,
        routePath,
        createdById: userId ?? null,
      },
    });
    record = {
      id: created.id,
      organisationId: created.organisationId,
      type: created.type as HoneytokenType,
      label: created.label,
      username: created.username,
      keyHash: created.keyHash,
      keyPrefix: created.keyPrefix,
      routePath: created.routePath,
      createdById: created.createdById,
      createdAt: created.createdAt.toISOString(),
    };
  } else {
    record = {
      id,
      organisationId,
      type,
      label: label.trim(),
      username,
      keyHash,
      keyPrefix,
      routePath,
      createdById: userId ?? null,
      createdAt: new Date().toISOString(),
    };
    const list = memoryHoneytokens.get(organisationId) || [];
    list.unshift(record);
    memoryHoneytokens.set(organisationId, list);
  }

  await recordAuditEvent({
    organisationId,
    userId: userId ?? null,
    userName,
    action: "HONEYTOKEN_CREATED",
    targetType: "HONEYTOKEN",
    targetId: record.id,
    details: { type, label: record.label, keyPrefix: record.keyPrefix, routePath: record.routePath },
  });

  return { honeytoken: record, generatedFakeKey };
}

export async function deleteHoneytoken(params: {
  organisationId: string;
  honeytokenId: string;
  userId: string;
  userName: string;
}): Promise<boolean> {
  const { organisationId, honeytokenId, userId, userName } = params;
  const dbConnected = await isDatabaseConnected();
  let deleted = false;

  if (dbConnected) {
    const res = await prisma.honeytoken.deleteMany({
      where: { id: honeytokenId, organisationId },
    });
    deleted = res.count > 0;
  } else {
    const list = memoryHoneytokens.get(organisationId) || [];
    const next = list.filter((h) => h.id !== honeytokenId);
    deleted = next.length < list.length;
    memoryHoneytokens.set(organisationId, next);
  }

  if (deleted) {
    await recordAuditEvent({
      organisationId,
      userId,
      userName,
      action: "HONEYTOKEN_DELETED",
      targetType: "HONEYTOKEN",
      targetId: honeytokenId,
    });
  }
  return deleted;
}

export function findHoneytokenByKeyHashAcrossMemory(keyHash: string): HoneytokenRecord | null {
  for (const list of Array.from(memoryHoneytokens.values())) {
    for (const token of list) {
      if (token.type === "API_KEY" && token.keyHash === keyHash) {
        return token;
      }
    }
  }
  return null;
}

export function resetHoneytokensForTesting(): void {
  memoryHoneytokens.clear();
}

/**
 * Honeytoken Detector
 * Any interaction with a tenant's decoy username, decoy API key, or hidden decoy route
 * immediately raises a CRITICAL alert.
 * MITRE ATT&CK: T1078 / T1552
 */
export const honeytokenDetector: Detector = {
  id: HONEYTOKEN_RULE_ID,
  name: "Honeytoken / Decoy Asset Touched",
  mitreTechnique: "T1078",
  tactic: "Defense Evasion",
  severity: "CRITICAL",

  async evaluate(event: DetectorEvent, ctx: DetectorContext): Promise<SecurityAlert | null> {
    const tokens = await listHoneytokens(ctx.organisationId);
    if (tokens.length === 0) return null;

    const eventAccount = event.account.toLowerCase().trim();
    const eventPath = (
      event.path ||
      (typeof event.metadata?.path === "string" ? event.metadata.path : "") ||
      ""
    )
      .split("?")[0]
      .toLowerCase()
      .trim();
    const presentedKey =
      typeof event.metadata?.apiKey === "string"
        ? event.metadata.apiKey
        : typeof event.metadata?.honeytokenKey === "string"
        ? event.metadata.honeytokenKey
        : "";
    const presentedKeyHash = presentedKey ? hashValue(presentedKey.trim()) : "";

    let matched: HoneytokenRecord | undefined;
    let triggerDetail = "";

    for (const token of tokens) {
      if (token.type === "USERNAME" && token.username && eventAccount === token.username) {
        matched = token;
        triggerDetail = `Decoy username '${token.username}' used from IP ${event.sourceIp}`;
        break;
      }
      if (token.type === "HIDDEN_ROUTE" && token.routePath && eventPath === token.routePath) {
        matched = token;
        triggerDetail = `Decoy hidden route '${token.routePath}' accessed from IP ${event.sourceIp}`;
        break;
      }
      if (token.type === "API_KEY" && token.keyHash && presentedKeyHash === token.keyHash) {
        matched = token;
        triggerDetail = `Decoy API key (${token.keyPrefix}) presented from IP ${event.sourceIp}`;
        break;
      }
    }

    if (!matched) return null;

    const { alert } = await upsertDetectorAlert({
      organisationId: ctx.organisationId,
      eventSourceId: ctx.eventSourceId,
      sourceName: ctx.sourceName,
      groupKey: `honeytoken:${matched.id}:${event.sourceIp}`,
      account: matched.username || event.account,
      title: `CRITICAL: Honeytoken Triggered (${matched.label})`,
      description: `${triggerDetail}. Decoy type: ${matched.type}.`,
      severity: "CRITICAL",
      detectionRule: this.id,
      mitreTechnique: this.mitreTechnique,
      mitreTactic: this.tactic,
      eventId: event.id,
    });

    return alert;
  },
};

registerDetector(honeytokenDetector);
