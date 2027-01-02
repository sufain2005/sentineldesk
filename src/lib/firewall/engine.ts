import crypto from "crypto";
import net from "net";
import { prisma, isDatabaseConnected, runWithTenant } from "@/lib/prisma";
import { isPrivateOrLoopbackIp, listIpEntries } from "@/lib/ip/intelligence";
import { detectInjectionSignals } from "@/lib/detections/injection-probing";
import { listHoneytokens } from "@/lib/detections/honeytokens";
import scannerConfig from "@/lib/detections/scanner-paths.json";
import { getStateStore } from "@/lib/storage/state-store";
import { memoryStore } from "@/lib/detection/memory-store";
import { withGroupLock } from "@/lib/detection/mutex";
import { recordAuditEvent } from "@/lib/audit/tamper-evident";
import { issueFirewallChallenge, verifyFirewallPassToken } from "./challenges";
import { getFirewallPolicy } from "./policy";
import {
  checkTarpitCapacityAvailable,
  computeJitteredTarpitDelayMs,
  evaluateTrafficFloodAndDedupAlert,
} from "./mitigation";
import {
  detectCanaryTokenPresentation,
  generateDecoyResponse,
  isDecoyEligiblePath,
} from "./decoys";
import {
  ClientReputationRecord,
  DetailedFirewallReason,
  FirewallDecideInput,
  FirewallDecideResult,
  FirewallDecoyPayload,
  FirewallDecisionRecord,
  FirewallLadderAction,
  FirewallOutcome,
  FirewallPolicyRecord,
  FirewallPublicAction,
  PermanentBlockStatus,
} from "./types";

const SCANNER_UA_REGEX = /\b(sqlmap|nikto|nuclei|masscan|gobuster|dirbuster|hydra|nessus|zgrab|wfuzz|ffuf)\b/i;
const SENSITIVE_QUERY_PARAM_REGEX = /^(password|passwd|pwd|token|secret|api_?key|key|jwt|session|sid|cookie|auth|credential|code|otp|passcode)$/i;

const globalForFirewallEngine = globalThis as unknown as {
  memoryReputations: Map<string, ClientReputationRecord> | undefined;
  memoryDecisions: Map<string, FirewallDecisionRecord[]> | undefined;
  pendingPersistence: Set<Promise<void>> | undefined;
};

const memoryReputations =
  globalForFirewallEngine.memoryReputations ?? new Map<string, ClientReputationRecord>();
const memoryDecisions =
  globalForFirewallEngine.memoryDecisions ?? new Map<string, FirewallDecisionRecord[]>();
const pendingPersistence =
  globalForFirewallEngine.pendingPersistence ?? new Set<Promise<void>>();

if (process.env.NODE_ENV !== "production") {
  globalForFirewallEngine.memoryReputations = memoryReputations;
  globalForFirewallEngine.memoryDecisions = memoryDecisions;
  globalForFirewallEngine.pendingPersistence = pendingPersistence;
}

export function sha256Hex(value: string): string {
  return crypto.createHash("sha256").update(value).digest("hex");
}

/**
 * Strips control characters, caps length at 512 chars, and redacts sensitive query param values
 * so secrets, tokens, or passwords in URLs are never persisted in firewall logs.
 */
export function sanitizeFirewallPath(rawPath: string): string {
  const clean = String(rawPath || "/")
    .replace(/[\r\n\t\x00-\x1f\x7f]/g, "")
    .trim()
    .slice(0, 512);
  if (!clean) return "/";

  const qIdx = clean.indexOf("?");
  if (qIdx === -1) return clean;

  const base = clean.slice(0, qIdx);
  const query = clean.slice(qIdx + 1);
  const redactedPairs = query.split("&").map((pair) => {
    const eq = pair.indexOf("=");
    if (eq === -1) return pair;
    const key = pair.slice(0, eq);
    if (SENSITIVE_QUERY_PARAM_REGEX.test(key.trim())) {
      return `${key}=[REDACTED]`;
    }
    return pair;
  });

  return `${base}?${redactedPairs.join("&")}`.slice(0, 512);
}

function isScannerPath(cleanPath: string): boolean {
  const pathOnly = cleanPath.split("?")[0].toLowerCase().trim();
  if (!pathOnly) return false;
  for (const sensitive of scannerConfig.sensitivePaths) {
    if (pathOnly === sensitive || pathOnly.startsWith(sensitive + "/")) {
      return true;
    }
  }
  for (const ext of scannerConfig.backupExtensions) {
    if (pathOnly.endsWith(ext)) {
      return true;
    }
  }
  return false;
}

function roundScore(val: number): number {
  return Math.round(Math.min(1000, Math.max(0, val)) * 100) / 100;
}

function computeDecayedScore(
  storedScore: number,
  lastSeenIso: string | null,
  nowMs: number,
  halfLifeMinutes: number
): number {
  if (!storedScore || storedScore <= 0 || !lastSeenIso) return 0;
  const elapsedMinutes = Math.max(0, (nowMs - new Date(lastSeenIso).getTime()) / 60000);
  const halfLife = Math.max(5, halfLifeMinutes);
  const decayed = storedScore * Math.pow(0.5, elapsedMinutes / halfLife);
  return decayed < 0.05 ? 0 : roundScore(decayed);
}

function mapScoreToLadderAction(
  score: number,
  policy: FirewallPolicyRecord
): FirewallLadderAction {
  const t = policy.thresholds;
  if (score >= t.permRecommendThreshold) return "BLOCK_PERM_RECOMMENDED";
  if (score >= t.tempBlockThreshold) return "BLOCK_TEMP";
  if (score >= t.rateLimitThreshold) return "RATE_LIMIT";
  if (score >= t.tarpitThreshold) return "TARPIT";
  if (score >= t.challengeThreshold) return "CHALLENGE";
  if (score >= t.logThreshold) return "LOG";
  return "ALLOW";
}

function computeEscalatedBlockSeconds(
  escalationCount: number,
  maxBlockDurationHours: number
): number {
  const baseHours = escalationCount === 0 ? 0.25 : escalationCount === 1 ? 1 : 24;
  const cappedHours = Math.min(baseHours, Math.max(1 / 60, maxBlockDurationHours));
  return Math.max(60, Math.round(cappedHours * 3600));
}

function toPublicAction(ladder: FirewallLadderAction): FirewallPublicAction {
  switch (ladder) {
    case "ALLOW":
      return "allow";
    case "LOG":
      return "log";
    case "CHALLENGE":
      return "challenge";
    case "TARPIT":
      return "tarpit";
    case "RATE_LIMIT":
      return "rate_limit";
    case "BLOCK_TEMP":
    case "BLOCK_PERM_RECOMMENDED":
      return "block";
  }
}

function toOutcome(
  ladder: FirewallLadderAction,
  mode: "MONITOR" | "ENFORCE",
  killSwitchEnabled: boolean
): FirewallOutcome {
  if (killSwitchEnabled || ladder === "ALLOW") return "ALLOWED";
  if (mode === "MONITOR") return "MONITORED";
  switch (ladder) {
    case "LOG":
      return "ALLOWED";
    case "CHALLENGE":
      return "CHALLENGED";
    case "TARPIT":
      return "TARPITTED";
    case "RATE_LIMIT":
      return "RATE_LIMITED";
    case "BLOCK_TEMP":
      return "BLOCKED";
    case "BLOCK_PERM_RECOMMENDED":
      return "RECOMMENDED";
  }
}

/**
 * Returns non-evasion generic reason tokens for /api/firewall/decide responses.
 * Detailed signal breakdown, weights, and rule IDs are strictly kept internal for History UI only.
 */
function toPublicReasonCodes(params: {
  publicAction: FirewallPublicAction;
  mode: "MONITOR" | "ENFORCE";
  isAllowlisted: boolean;
  killSwitchEnabled: boolean;
}): string[] {
  if (params.isAllowlisted) return ["SAFETY_ALLOWLIST"];
  if (params.killSwitchEnabled) return ["KILL_SWITCH_ACTIVE"];
  if (params.mode === "MONITOR") return ["POLICY_MONITOR"];
  switch (params.publicAction) {
    case "allow":
      return ["REQUEST_ALLOWED"];
    case "log":
      return ["POLICY_LOG"];
    case "challenge":
      return ["CHALLENGE_REQUIRED"];
    case "tarpit":
      return ["TRAFFIC_DELAYED"];
    case "rate_limit":
      return ["RATE_POLICY_EXCEEDED"];
    case "block":
    case "drop_fast":
      return ["ACCESS_RESTRICTED"];
    case "decoy":
      return ["DECOY_RESPONSE"];
  }
}

async function getClientReputation(
  organisationId: string,
  ipAddress: string,
  fingerprint: string,
  dbConnected: boolean
): Promise<ClientReputationRecord | null> {
  if (dbConnected) {
    const row = await runWithTenant(organisationId, () =>
      prisma.clientReputation.findUnique({
        where: {
          organisationId_ipAddress_fingerprint: {
            organisationId,
            ipAddress,
            fingerprint,
          },
        },
      })
    );
    if (!row) return null;
    return {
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
  }

  return memoryReputations.get(`${organisationId}:${ipAddress}:${fingerprint}`) || null;
}

async function getActiveIpSignals(
  organisationId: string,
  ipAddress: string,
  dbConnected: boolean
): Promise<{
  activeAlertsCount: number;
  hasHoneytokenAlert: boolean;
  hasCredStuffingAlert: boolean;
  cachedReputationScore: number | null;
  primaryAlertId: string | null;
}> {
  if (dbConnected) {
    const [alerts, enrichment] = await runWithTenant(organisationId, () =>
      Promise.all([
        prisma.securityAlert.findMany({
          where: {
            organisationId,
            status: { in: ["OPEN", "INVESTIGATING"] },
            OR: [
              { account: `ip:${ipAddress}` },
              { description: { contains: ipAddress } },
            ],
          },
          select: { id: true, detectionRule: true },
          take: 25,
        }),
        prisma.ipEnrichmentCache.findFirst({
          where: {
            organisationId,
            ipAddress,
            expiresAt: { gt: new Date() },
          },
          select: { reputationScore: true },
        }),
      ])
    );

    return {
      activeAlertsCount: alerts.length,
      hasHoneytokenAlert: alerts.some((a) => a.detectionRule === "RULE_HONEYTOKEN_TRIGGERED"),
      hasCredStuffingAlert: alerts.some(
        (a) => a.detectionRule === "RULE_CREDENTIAL_STUFFING_DISTINCT_USERS"
      ),
      cachedReputationScore: enrichment?.reputationScore ?? null,
      primaryAlertId: alerts[0]?.id ?? null,
    };
  }

  const memAlerts = memoryStore
    .getAlerts(organisationId)
    .filter(
      (a) =>
        (a.status === "OPEN" || a.status === "INVESTIGATING") &&
        (a.account === `ip:${ipAddress}` || a.description.includes(ipAddress))
    );

  return {
    activeAlertsCount: memAlerts.length,
    hasHoneytokenAlert: memAlerts.some((a) => a.detectionRule === "RULE_HONEYTOKEN_TRIGGERED"),
    hasCredStuffingAlert: memAlerts.some(
      (a) => a.detectionRule === "RULE_CREDENTIAL_STUFFING_DISTINCT_USERS"
    ),
    cachedReputationScore: null,
    primaryAlertId: memAlerts[0]?.id ?? null,
  };
}

function scheduleFirewallPersistence(params: {
  organisationId: string;
  eventSourceId?: string | null;
  ipAddress: string;
  fingerprint: string;
  uaHash: string;
  decision: FirewallDecisionRecord;
  reputationUpdate: {
    score: number;
    totalRequests: number;
    failedRequests: number;
    failedChallenges: number;
    passedChallenges: number;
    escalationCount: number;
    blockedUntil: Date | null;
    permanentBlockRecommended: boolean;
    permanentBlockStatus: PermanentBlockStatus;
    lastAction: string;
    lastReasonCodes: DetailedFirewallReason[];
    nowDate: Date;
  };
}): void {
  const { organisationId, eventSourceId, ipAddress, fingerprint, uaHash, decision, reputationUpdate } = params;

  const task = withGroupLock(organisationId, "firewall_audit", "persist", async () => {
    const dbConnected = await isDatabaseConnected();
    if (dbConnected) {
      await runWithTenant(organisationId, async () => {
        await prisma.clientReputation.upsert({
          where: {
            organisationId_ipAddress_fingerprint: {
              organisationId,
              ipAddress,
              fingerprint,
            },
          },
          update: {
            uaHash,
            score: reputationUpdate.score,
            totalRequests: reputationUpdate.totalRequests,
            failedRequests: reputationUpdate.failedRequests,
            failedChallenges: reputationUpdate.failedChallenges,
            passedChallenges: reputationUpdate.passedChallenges,
            escalationCount: reputationUpdate.escalationCount,
            blockedUntil: reputationUpdate.blockedUntil,
            permanentBlockRecommended: reputationUpdate.permanentBlockRecommended,
            permanentBlockStatus: reputationUpdate.permanentBlockStatus,
            lastAction: reputationUpdate.lastAction,
            lastReasonCodes: reputationUpdate.lastReasonCodes as any,
            lastSeenAt: reputationUpdate.nowDate,
          },
          create: {
            organisationId,
            ipAddress,
            fingerprint,
            uaHash,
            score: reputationUpdate.score,
            totalRequests: reputationUpdate.totalRequests,
            failedRequests: reputationUpdate.failedRequests,
            failedChallenges: reputationUpdate.failedChallenges,
            passedChallenges: reputationUpdate.passedChallenges,
            escalationCount: reputationUpdate.escalationCount,
            blockedUntil: reputationUpdate.blockedUntil,
            permanentBlockRecommended: reputationUpdate.permanentBlockRecommended,
            permanentBlockStatus: reputationUpdate.permanentBlockStatus,
            lastAction: reputationUpdate.lastAction,
            lastReasonCodes: reputationUpdate.lastReasonCodes as any,
            firstSeenAt: reputationUpdate.nowDate,
            lastSeenAt: reputationUpdate.nowDate,
          },
        });

        await prisma.firewallDecision.create({
          data: {
            id: decision.id,
            organisationId,
            eventSourceId: eventSourceId ?? null,
            ipAddress: decision.ipAddress,
            uaHash: decision.uaHash,
            path: decision.path,
            method: decision.method,
            reasonCodes: decision.reasonCodes as any,
            scoreBefore: decision.scoreBefore,
            scoreAfter: decision.scoreAfter,
            action: decision.action,
            policyMode: decision.policyMode,
            outcome: decision.outcome,
            challengeId: decision.challengeId,
            retryAfterSec: decision.retryAfterSec,
            expiresAt: decision.expiresAt ? new Date(decision.expiresAt) : null,
            alertId: decision.alertId,
            decidedAt: new Date(decision.decidedAt),
          },
        });
      });
    } else {
      const repKey = `${organisationId}:${ipAddress}:${fingerprint}`;
      const existing = memoryReputations.get(repKey);
      memoryReputations.set(repKey, {
        id: existing?.id || `rep_${Date.now()}_${crypto.randomBytes(3).toString("hex")}`,
        organisationId,
        ipAddress,
        fingerprint,
        uaHash,
        score: reputationUpdate.score,
        totalRequests: reputationUpdate.totalRequests,
        failedRequests: reputationUpdate.failedRequests,
        failedChallenges: reputationUpdate.failedChallenges,
        passedChallenges: reputationUpdate.passedChallenges,
        escalationCount: reputationUpdate.escalationCount,
        blockedUntil: reputationUpdate.blockedUntil
          ? reputationUpdate.blockedUntil.toISOString()
          : null,
        permanentBlockRecommended: reputationUpdate.permanentBlockRecommended,
        permanentBlockStatus: reputationUpdate.permanentBlockStatus,
        lastAction: reputationUpdate.lastAction,
        lastReasonCodes: reputationUpdate.lastReasonCodes,
        firstSeenAt: existing?.firstSeenAt || reputationUpdate.nowDate.toISOString(),
        lastSeenAt: reputationUpdate.nowDate.toISOString(),
        updatedAt: reputationUpdate.nowDate.toISOString(),
      });

      const list = memoryDecisions.get(organisationId) || [];
      list.unshift(decision);
      if (list.length > 2000) list.length = 2000;
      memoryDecisions.set(organisationId, list);
    }

    await runWithTenant(organisationId, () =>
      recordAuditEvent({
        organisationId,
        userId: null,
        userName: "Sentinel Adaptive Firewall",
        action: "FIREWALL_DECISION_RECORDED",
        targetType: "FIREWALL_DECISION",
        targetId: decision.id,
        ipAddress,
        details: {
          action: decision.action,
          policyMode: decision.policyMode,
          outcome: decision.outcome,
          scoreBefore: decision.scoreBefore,
          scoreAfter: decision.scoreAfter,
          path: decision.path,
          method: decision.method,
          reasons: decision.reasonCodes.map((r) => r.code),
        },
      })
    );
  }).catch((err) => {
    console.error("Firewall async persistence error:", err);
  });

  pendingPersistence.add(task);
  void task.finally(() => {
    pendingPersistence.delete(task);
  });
}

/**
 * Awaits all background firewall decision / reputation / audit persistence tasks.
 * Primarily used by automated tests for deterministic verification without sleeps.
 */
export async function flushFirewallPersistence(): Promise<void> {
  while (pendingPersistence.size > 0) {
    await Promise.all(Array.from(pendingPersistence));
  }
}

/**
 * Evaluates an incoming request through the adaptive scoring & escalation engine.
 * Designed for low latency (<150ms target), tenant isolation, and fail-safe defaults.
 */
export async function decideFirewallRequest(
  input: FirewallDecideInput
): Promise<FirewallDecideResult> {
  const nowMs = input.nowMs ?? Date.now();
  const nowDate = new Date(nowMs);
  const cleanIp = (input.ip || "127.0.0.1").trim();
  const cleanUa = (input.ua || "").trim().slice(0, 512);
  const uaHash = sha256Hex(cleanUa);
  // Key ClientReputation by IP so attackers cannot reset reputation by rotating User-Agent
  const fingerprint = "ip";
  const cleanPath = sanitizeFirewallPath(input.path);
  const cleanMethod = (input.method || "GET").toUpperCase().slice(0, 12);
  const decisionId = `fwd_${nowMs}_${crypto.randomBytes(4).toString("hex")}`;

  // Touch hashed username in memory only if provided (never store plaintext usernames)
  const _accountHash = input.account ? sha256Hex(input.account.trim().toLowerCase()) : null;
  void _accountHash;

  // Verify signed pass token if supplied (works with or without cookies)
  let effectiveChallengeStatus: "NONE" | "PASSED" | "FAILED" =
    input.challengeTokenStatus ?? "NONE";
  if (input.challengeToken && input.challengeToken.trim()) {
    const passCheck = verifyFirewallPassToken({
      token: input.challengeToken.trim(),
      organisationId: input.organisationId,
      ip: cleanIp,
      ua: cleanUa,
      nowMs,
    });
    if (passCheck.valid) {
      effectiveChallengeStatus = "PASSED";
    } else if (effectiveChallengeStatus === "NONE") {
      effectiveChallengeStatus = "FAILED";
    }
  }

  const isPrivate = net.isIP(cleanIp) === 0 || isPrivateOrLoopbackIp(cleanIp);
  const dbConnected = await isDatabaseConnected();
  const stateStore = await getStateStore();

  // Safety Net #1: Private / Loopback IPs are NEVER blocked or delayed
  if (isPrivate) {
    const policy = await getFirewallPolicy(input.organisationId);
    const reasonCodes: DetailedFirewallReason[] = [
      { code: "ALLOWLIST_SAFEGUARD", weight: 0, detail: "Private or loopback IP cannot be blocked" },
    ];
    const decision: FirewallDecisionRecord = {
      id: decisionId,
      organisationId: input.organisationId,
      eventSourceId: input.eventSourceId ?? null,
      ipAddress: cleanIp,
      uaHash,
      path: cleanPath,
      method: cleanMethod,
      reasonCodes,
      scoreBefore: 0,
      scoreAfter: 0,
      action: "ALLOW",
      policyMode: policy.mode,
      outcome: "ALLOWED",
      challengeId: null,
      retryAfterSec: null,
      expiresAt: null,
      alertId: null,
      decidedAt: nowDate.toISOString(),
    };

    scheduleFirewallPersistence({
      organisationId: input.organisationId,
      eventSourceId: input.eventSourceId,
      ipAddress: cleanIp,
      fingerprint,
      uaHash,
      decision,
      reputationUpdate: {
        score: 0,
        totalRequests: 1,
        failedRequests: 0,
        failedChallenges: 0,
        passedChallenges: 0,
        escalationCount: 0,
        blockedUntil: null,
        permanentBlockRecommended: false,
        permanentBlockStatus: "NONE",
        lastAction: "ALLOW",
        lastReasonCodes: reasonCodes,
        nowDate,
      },
    });

    return {
      action: "allow",
      recommendedAction: "ALLOW",
      mode: policy.mode,
      reasonCodes: ["SAFETY_ALLOWLIST"],
      retryAfter: null,
      challengeId: null,
      decisionId,
      _internal: {
        scoreBefore: 0,
        scoreAfter: 0,
        detailedReasons: reasonCodes,
        outcome: "ALLOWED",
        expiresAt: null,
      },
    };
  }

  // Parallel signal & policy gather (1 parallel batch)
  const [policy, ipEntries, existingRep, activeSignals, honeytokens, rateHit] = await Promise.all([
    getFirewallPolicy(input.organisationId),
    listIpEntries(input.organisationId),
    getClientReputation(input.organisationId, cleanIp, fingerprint, dbConnected),
    getActiveIpSignals(input.organisationId, cleanIp, dbConnected),
    listHoneytokens(input.organisationId),
    stateStore.recordWindowHit(`fw:rate:${input.organisationId}:${cleanIp}`, 60_000, nowMs),
  ]);

  const isAllowlisted = ipEntries.some(
    (e) => e.listType === "ALLOWLIST" && e.ipAddress.toLowerCase() === cleanIp.toLowerCase()
  );
  const isBlocklisted = ipEntries.some(
    (e) => e.listType === "BLOCKLIST" && e.ipAddress.toLowerCase() === cleanIp.toLowerCase()
  );

  // Compute time-decayed baseline reputation score
  const scoreBefore = existingRep
    ? computeDecayedScore(
        existingRep.score,
        existingRep.lastSeenAt,
        nowMs,
        policy.decayHalfLifeMinutes
      )
    : 0;

  const totalRequests = (existingRep?.totalRequests ?? 0) + 1;
  const isFailedOutcome = input.outcomeHint === "FAILED";
  const failedRequests = (existingRep?.failedRequests ?? 0) + (isFailedOutcome ? 1 : 0);
  const failedChallenges =
    (existingRep?.failedChallenges ?? 0) + (effectiveChallengeStatus === "FAILED" ? 1 : 0);
  const passedChallenges =
    (existingRep?.passedChallenges ?? 0) + (effectiveChallengeStatus === "PASSED" ? 1 : 0);

  // Safety Net #2: Allowlisted IPs are NEVER blocked, challenged, or throttled
  if (isAllowlisted) {
    const reasonCodes: DetailedFirewallReason[] = [
      { code: "ALLOWLIST_SAFEGUARD", weight: 0, detail: "IP present on tenant ALLOWLIST" },
    ];
    const decision: FirewallDecisionRecord = {
      id: decisionId,
      organisationId: input.organisationId,
      eventSourceId: input.eventSourceId ?? null,
      ipAddress: cleanIp,
      uaHash,
      path: cleanPath,
      method: cleanMethod,
      reasonCodes,
      scoreBefore,
      scoreAfter: 0,
      action: "ALLOW",
      policyMode: policy.mode,
      outcome: "ALLOWED",
      challengeId: null,
      retryAfterSec: null,
      expiresAt: null,
      alertId: null,
      decidedAt: nowDate.toISOString(),
    };

    scheduleFirewallPersistence({
      organisationId: input.organisationId,
      eventSourceId: input.eventSourceId,
      ipAddress: cleanIp,
      fingerprint,
      uaHash,
      decision,
      reputationUpdate: {
        score: 0,
        totalRequests,
        failedRequests,
        failedChallenges,
        passedChallenges,
        escalationCount: 0,
        blockedUntil: null,
        permanentBlockRecommended: false,
        permanentBlockStatus: "NONE",
        lastAction: "ALLOW",
        lastReasonCodes: reasonCodes,
        nowDate,
      },
    });

    return {
      action: "allow",
      recommendedAction: "ALLOW",
      mode: policy.mode,
      reasonCodes: ["SAFETY_ALLOWLIST"],
      retryAfter: null,
      challengeId: null,
      decisionId,
      _internal: {
        scoreBefore,
        scoreAfter: 0,
        detailedReasons: reasonCodes,
        outcome: "ALLOWED",
        expiresAt: null,
      },
    };
  }

  // Phase 3 Drop-Fast: Confirmed abusive clients under an active unexpired block or approved permanent block
  // skip heavy scoring, challenge issuance, and decoy rendering completely.
  const preExistingBlockedUntilMs = existingRep?.blockedUntil
    ? new Date(existingRep.blockedUntil).getTime()
    : 0;
  const preHasUnexpiredBlock = preExistingBlockedUntilMs > nowMs;
  if (
    policy.mode === "ENFORCE" &&
    !policy.killSwitchEnabled &&
    existingRep &&
    (preHasUnexpiredBlock || existingRep.permanentBlockStatus === "APPROVED")
  ) {
    const dropAction: FirewallLadderAction =
      existingRep.permanentBlockStatus === "APPROVED" ? "BLOCK_PERM_RECOMMENDED" : "BLOCK_TEMP";
    const dropRetrySec = preHasUnexpiredBlock
      ? Math.max(1, Math.ceil((preExistingBlockedUntilMs - nowMs) / 1000))
      : Math.max(60, Math.round(policy.maxBlockDurationHours * 3600));
    const dropReasons: DetailedFirewallReason[] = [
      {
        code: "ACTIVE_BLOCK",
        weight: 0,
        detail: `Confirmed abusive client dropped fast (expires in ${dropRetrySec}s)`,
      },
    ];
    const dropDecision: FirewallDecisionRecord = {
      id: decisionId,
      organisationId: input.organisationId,
      eventSourceId: input.eventSourceId ?? null,
      ipAddress: cleanIp,
      uaHash,
      path: cleanPath,
      method: cleanMethod,
      reasonCodes: dropReasons,
      scoreBefore,
      scoreAfter: scoreBefore,
      action: dropAction,
      policyMode: policy.mode,
      outcome: "DROPPED",
      challengeId: null,
      retryAfterSec: dropRetrySec,
      expiresAt: existingRep.blockedUntil,
      alertId: activeSignals.primaryAlertId,
      decidedAt: nowDate.toISOString(),
    };

    scheduleFirewallPersistence({
      organisationId: input.organisationId,
      eventSourceId: input.eventSourceId,
      ipAddress: cleanIp,
      fingerprint,
      uaHash,
      decision: dropDecision,
      reputationUpdate: {
        score: scoreBefore,
        totalRequests,
        failedRequests,
        failedChallenges,
        passedChallenges,
        escalationCount: existingRep.escalationCount,
        blockedUntil: existingRep.blockedUntil ? new Date(existingRep.blockedUntil) : null,
        permanentBlockRecommended: existingRep.permanentBlockRecommended,
        permanentBlockStatus: existingRep.permanentBlockStatus,
        lastAction: dropAction,
        lastReasonCodes: dropReasons,
        nowDate,
      },
    });

    return {
      action: "drop_fast",
      recommendedAction: dropAction,
      mode: policy.mode,
      reasonCodes: ["ACCESS_RESTRICTED"],
      retryAfter: dropRetrySec,
      challengeId: null,
      decisionId,
      _internal: {
        scoreBefore,
        scoreAfter: scoreBefore,
        detailedReasons: dropReasons,
        outcome: "DROPPED",
        expiresAt: existingRep.blockedUntil,
      },
    };
  }

  // Phase 3 Rate Flood Protection: sliding-window counters per IP, key, and path in StateStore.
  // Switches to drop_fast and raises ONE deduplicated alert instead of spamming per request.
  if (policy.mode === "ENFORCE" && !policy.killSwitchEnabled) {
    const flood = await evaluateTrafficFloodAndDedupAlert({
      organisationId: input.organisationId,
      eventSourceId: input.eventSourceId,
      sourceName: input.sourceName,
      ip: cleanIp,
      path: cleanPath,
      nowMs,
    });
    if (flood.flooded) {
      const floodWeight = policy.signalWeights.HIGH_REQUEST_RATE;
      const floodScoreAfter = Math.round(Math.min(500, scoreBefore + floodWeight) * 100) / 100;
      const floodRetrySec = flood.resetSeconds ?? 10;
      const floodReasons: DetailedFirewallReason[] = [
        {
          code: "TRAFFIC_FLOOD",
          weight: floodWeight,
          detail: `Rate flood on ${flood.scope} (${flood.hitCount} req / 10s); switched to drop-fast`,
        },
      ];
      const floodDecision: FirewallDecisionRecord = {
        id: decisionId,
        organisationId: input.organisationId,
        eventSourceId: input.eventSourceId ?? null,
        ipAddress: cleanIp,
        uaHash,
        path: cleanPath,
        method: cleanMethod,
        reasonCodes: floodReasons,
        scoreBefore,
        scoreAfter: floodScoreAfter,
        action: "RATE_LIMIT",
        policyMode: policy.mode,
        outcome: "DROPPED",
        challengeId: null,
        retryAfterSec: floodRetrySec,
        expiresAt: existingRep?.blockedUntil ?? null,
        alertId: flood.alertId ?? activeSignals.primaryAlertId ?? null,
        decidedAt: nowDate.toISOString(),
      };

      scheduleFirewallPersistence({
        organisationId: input.organisationId,
        eventSourceId: input.eventSourceId,
        ipAddress: cleanIp,
        fingerprint,
        uaHash,
        decision: floodDecision,
        reputationUpdate: {
          score: floodScoreAfter,
          totalRequests,
          failedRequests,
          failedChallenges,
          passedChallenges,
          escalationCount: existingRep?.escalationCount ?? 0,
          blockedUntil: existingRep?.blockedUntil ? new Date(existingRep.blockedUntil) : null,
          permanentBlockRecommended: existingRep?.permanentBlockRecommended ?? false,
          permanentBlockStatus: existingRep?.permanentBlockStatus ?? "NONE",
          lastAction: "RATE_LIMIT",
          lastReasonCodes: floodReasons,
          nowDate,
        },
      });

      return {
        action: "drop_fast",
        recommendedAction: "RATE_LIMIT",
        mode: policy.mode,
        reasonCodes: ["ACCESS_RESTRICTED"],
        retryAfter: floodRetrySec,
        challengeId: null,
        floodTriggered: true,
        decisionId,
        _internal: {
          scoreBefore,
          scoreAfter: floodScoreAfter,
          detailedReasons: floodReasons,
          outcome: "DROPPED",
          expiresAt: existingRep?.blockedUntil ?? null,
        },
      };
    }
  }

  // Phase 3 Canary Presentation check (decoy API key or decoy username presented on request)
  let canaryTriggered = false;
  let canaryAlertId: string | null = null;
  if (input.canaryToken || input.account) {
    const canaryRes = await detectCanaryTokenPresentation({
      rawToken: input.canaryToken,
      username: input.account,
      organisationId: input.organisationId,
      sourceIp: cleanIp,
      path: cleanPath,
      eventSourceId: input.eventSourceId ?? undefined,
      sourceName: input.sourceName,
    }).catch(() => ({ triggered: false, alertId: undefined }));
    canaryTriggered = canaryRes.triggered;
    canaryAlertId = canaryRes.alertId ?? null;
  }

  // Evaluate additive behavioral & threat signals
  const detailedReasons: DetailedFirewallReason[] = [];
  const w = policy.signalWeights;
  let signalDelta = 0;

  const pathOnly = cleanPath.split("?")[0].toLowerCase().trim();
  const honeypotRouteMatch = honeytokens.some(
    (h) => h.type === "HIDDEN_ROUTE" && h.routePath && pathOnly === h.routePath.toLowerCase()
  );

  if (activeSignals.hasHoneytokenAlert || honeypotRouteMatch || canaryTriggered) {
    signalDelta += w.HONEYTOKEN_HIT;
    detailedReasons.push({
      code: "HONEYTOKEN_HIT",
      weight: w.HONEYTOKEN_HIT,
      detail: canaryTriggered
        ? "Decoy canary credential presented"
        : honeypotRouteMatch
        ? `Honeytoken hidden route touched (${pathOnly})`
        : "Active honeytoken trigger alert for IP",
    });
  }

  if (activeSignals.hasCredStuffingAlert) {
    signalDelta += w.CREDENTIAL_STUFFING;
    detailedReasons.push({
      code: "CREDENTIAL_STUFFING",
      weight: w.CREDENTIAL_STUFFING,
      detail: "Active credential stuffing / spraying alert for IP",
    });
  }

  const nonSpecializedAlerts =
    activeSignals.activeAlertsCount -
    (activeSignals.hasHoneytokenAlert ? 1 : 0) -
    (activeSignals.hasCredStuffingAlert ? 1 : 0);
  if (nonSpecializedAlerts > 0) {
    signalDelta += w.DETECTION_ALERT;
    detailedReasons.push({
      code: "DETECTION_ALERT",
      weight: w.DETECTION_ALERT,
      detail: `${nonSpecializedAlerts} active security alert(s) linked to IP`,
    });
  }

  if (isScannerPath(cleanPath)) {
    signalDelta += w.SCANNER_PATH;
    detailedReasons.push({
      code: "SCANNER_PATH",
      weight: w.SCANNER_PATH,
      detail: `Sensitive/backup path probe (${pathOnly})`,
    });
  }

  const injectionSignals = detectInjectionSignals(cleanPath);
  if (injectionSignals.length > 0) {
    signalDelta += w.INJECTION_SIGNAL;
    detailedReasons.push({
      code: "INJECTION_SIGNAL",
      weight: w.INJECTION_SIGNAL,
      detail: `Payload probing signature(s): ${injectionSignals.join(", ")}`,
    });
  }

  if (rateHit.count >= 30) {
    signalDelta += w.HIGH_REQUEST_RATE;
    detailedReasons.push({
      code: "HIGH_REQUEST_RATE",
      weight: w.HIGH_REQUEST_RATE,
      detail: `High request velocity (${rateHit.count} req / 60s)`,
    });
  }

  if (totalRequests >= 5 && failedRequests / totalRequests >= 0.6) {
    signalDelta += w.HIGH_FAILURE_RATIO;
    detailedReasons.push({
      code: "HIGH_FAILURE_RATIO",
      weight: w.HIGH_FAILURE_RATIO,
      detail: `High failure ratio (${failedRequests}/${totalRequests})`,
    });
  }

  if (
    isBlocklisted ||
    (activeSignals.cachedReputationScore !== null && activeSignals.cachedReputationScore >= 50)
  ) {
    signalDelta += w.THREAT_INTEL_HIGH;
    detailedReasons.push({
      code: "THREAT_INTEL_HIGH",
      weight: w.THREAT_INTEL_HIGH,
      detail: isBlocklisted
        ? "IP is listed on tenant blocklist"
        : `Cached threat intel reputation score (${activeSignals.cachedReputationScore})`,
    });
  }

  if (effectiveChallengeStatus === "FAILED") {
    signalDelta += w.CHALLENGE_FAILED;
    detailedReasons.push({
      code: "CHALLENGE_FAILED",
      weight: w.CHALLENGE_FAILED,
      detail: `Challenge verification failed (${failedChallenges} total fails)`,
    });
  } else if (effectiveChallengeStatus === "PASSED") {
    signalDelta -= 25;
    detailedReasons.push({
      code: "CHALLENGE_PASSED",
      weight: -25,
      detail: "Valid challenge pass token verified; score reduced",
    });
  }

  const oddHeaders =
    cleanUa.length === 0 ||
    SCANNER_UA_REGEX.test(cleanUa) ||
    (input.headersSubset && !input.headersSubset.accept);
  if (oddHeaders) {
    signalDelta += w.MISSING_OR_ODD_HEADERS;
    detailedReasons.push({
      code: "MISSING_OR_ODD_HEADERS",
      weight: w.MISSING_OR_ODD_HEADERS,
      detail: cleanUa.length === 0 ? "Missing User-Agent header" : "Suspicious scanner/missing Accept header",
    });
  }

  const scoreAfter = roundScore(scoreBefore + signalDelta);

  // Check active temporary block auto-expiry vs continuation
  const existingBlockedUntilMs = existingRep?.blockedUntil
    ? new Date(existingRep.blockedUntil).getTime()
    : 0;
  const hasUnexpiredBlock = existingBlockedUntilMs > nowMs;

  let recommendedAction = mapScoreToLadderAction(scoreAfter, policy);
  let escalationCount = existingRep?.escalationCount ?? 0;
  let nextBlockedUntil: Date | null = hasUnexpiredBlock ? new Date(existingBlockedUntilMs) : null;
  let retryAfterSec: number | null = null;
  let permanentBlockRecommended = existingRep?.permanentBlockRecommended ?? false;
  let permanentBlockStatus: PermanentBlockStatus = existingRep?.permanentBlockStatus ?? "NONE";

  // If a prior block expired and score has decayed below tempBlockThreshold, reset cleanly
  if (existingBlockedUntilMs > 0 && !hasUnexpiredBlock && scoreAfter < policy.thresholds.tempBlockThreshold) {
    nextBlockedUntil = null;
  }

  if (existingRep?.permanentBlockStatus === "APPROVED") {
    recommendedAction = "BLOCK_PERM_RECOMMENDED";
    permanentBlockRecommended = true;
    permanentBlockStatus = "APPROVED";
    retryAfterSec = Math.max(60, Math.round(policy.maxBlockDurationHours * 3600));
  } else if (effectiveChallengeStatus === "PASSED" && signalDelta <= 0 && !hasUnexpiredBlock) {
    if (scoreAfter < policy.thresholds.tempBlockThreshold) {
      recommendedAction = scoreAfter >= policy.thresholds.logThreshold ? "LOG" : "ALLOW";
    }
  } else if (hasUnexpiredBlock && recommendedAction !== "BLOCK_PERM_RECOMMENDED") {
    recommendedAction = "BLOCK_TEMP";
    retryAfterSec = Math.max(1, Math.ceil((existingBlockedUntilMs - nowMs) / 1000));
    detailedReasons.push({
      code: "ACTIVE_BLOCK",
      weight: 0,
      detail: `Active temporary block expires in ${retryAfterSec}s`,
    });
  } else if (recommendedAction === "BLOCK_TEMP") {
    const blockSec = computeEscalatedBlockSeconds(escalationCount, policy.maxBlockDurationHours);
    escalationCount += 1;
    nextBlockedUntil = new Date(nowMs + blockSec * 1000);
    retryAfterSec = blockSec;
  } else if (recommendedAction === "BLOCK_PERM_RECOMMENDED") {
    permanentBlockRecommended = true;
    if (permanentBlockStatus === "NONE") {
      permanentBlockStatus = "PENDING_APPROVAL";
    }
    const cappedSec = Math.max(60, Math.round(policy.maxBlockDurationHours * 3600));
    if (!hasUnexpiredBlock) {
      nextBlockedUntil = new Date(nowMs + cappedSec * 1000);
    }
    retryAfterSec = nextBlockedUntil
      ? Math.max(1, Math.ceil((nextBlockedUntil.getTime() - nowMs) / 1000))
      : cappedSec;
  } else if (recommendedAction === "RATE_LIMIT") {
    retryAfterSec = 60;
  } else if (recommendedAction === "TARPIT") {
    retryAfterSec = Math.max(1, Math.ceil(policy.tarpitDelayMs / 1000));
  }

  // Safety Net #3 & #4: Kill switch or default MONITOR mode never blocks/restricts customer traffic
  let finalPublicAction: FirewallPublicAction =
    policy.killSwitchEnabled || policy.mode === "MONITOR"
      ? "allow"
      : toPublicAction(recommendedAction);

  let outcome = toOutcome(recommendedAction, policy.mode, policy.killSwitchEnabled);
  let tarpitDelayMs: number | null = null;
  let decoyPayload: FirewallDecoyPayload | null = null;

  if (policy.killSwitchEnabled) {
    detailedReasons.push({
      code: "KILL_SWITCH",
      weight: 0,
      detail: "Global kill switch enabled; enforcement bypassed",
    });
  }

  // Phase 3 Tarpit Capacity Check: if saturated (tenant budget, tenant cap, or global cap), fall back to fast 429
  if (finalPublicAction === "tarpit") {
    const capCheck = await checkTarpitCapacityAvailable(input.organisationId, policy);
    if (!capCheck.available) {
      finalPublicAction = "rate_limit";
      recommendedAction = "RATE_LIMIT";
      outcome = "RATE_LIMITED";
      retryAfterSec = 60;
    } else {
      tarpitDelayMs = computeJitteredTarpitDelayMs(policy.tarpitDelayMs);
      retryAfterSec = Math.max(1, Math.ceil(tarpitDelayMs / 1000));
    }
  }

  // Phase 3 Decoy Content: for scanner/recon paths when caller requests decoy serving
  if (
    input.includeDecoy === true &&
    policy.mode === "ENFORCE" &&
    !policy.killSwitchEnabled &&
    effectiveChallengeStatus !== "PASSED" &&
    finalPublicAction !== "block" &&
    finalPublicAction !== "drop_fast" &&
    finalPublicAction !== "rate_limit" &&
    isDecoyEligiblePath(cleanPath)
  ) {
    decoyPayload = await generateDecoyResponse({
      organisationId: input.organisationId,
      path: cleanPath,
      sourceIp: cleanIp,
    });
    finalPublicAction = "decoy";
    outcome = "DECOY_SERVED";
    detailedReasons.push({
      code: "DECOY_SERVED",
      weight: 0,
      detail: `Inert canary decoy served for recon probe (${pathOnly})`,
    });
  }

  let issuedChallengeId: string | null = null;
  let issuedChallengeToken: string | null = null;
  let issuedChallengeUrl: string | null = null;
  if (finalPublicAction === "challenge") {
    const issued = await issueFirewallChallenge({
      organisationId: input.organisationId,
      ip: cleanIp,
      ua: cleanUa,
      score: scoreAfter,
      baseDifficulty: policy.puzzleDifficulty,
      failedChallenges,
      rotationSeed: totalRequests,
      nowMs,
    });
    issuedChallengeId = issued.challengeId;
    issuedChallengeToken = issued.challengeToken;
    issuedChallengeUrl = `/fw/challenge?c=${encodeURIComponent(issued.challengeToken)}`;
  }

  const expiresAtIso = nextBlockedUntil ? nextBlockedUntil.toISOString() : null;
  const decision: FirewallDecisionRecord = {
    id: decisionId,
    organisationId: input.organisationId,
    eventSourceId: input.eventSourceId ?? null,
    ipAddress: cleanIp,
    uaHash,
    path: cleanPath,
    method: cleanMethod,
    reasonCodes: detailedReasons,
    scoreBefore,
    scoreAfter,
    action: recommendedAction,
    policyMode: policy.mode,
    outcome,
    challengeId: issuedChallengeId,
    retryAfterSec,
    expiresAt: expiresAtIso,
    alertId: canaryAlertId ?? activeSignals.primaryAlertId ?? null,
    decidedAt: nowDate.toISOString(),
  };

  scheduleFirewallPersistence({
    organisationId: input.organisationId,
    eventSourceId: input.eventSourceId,
    ipAddress: cleanIp,
    fingerprint,
    uaHash,
    decision,
    reputationUpdate: {
      score: scoreAfter,
      totalRequests,
      failedRequests,
      failedChallenges,
      passedChallenges,
      escalationCount: Math.min(10, escalationCount),
      blockedUntil: nextBlockedUntil,
      permanentBlockRecommended,
      permanentBlockStatus,
      lastAction: recommendedAction,
      lastReasonCodes: detailedReasons,
      nowDate,
    },
  });

  return {
    action: finalPublicAction,
    recommendedAction,
    mode: policy.mode,
    reasonCodes: toPublicReasonCodes({
      publicAction: finalPublicAction,
      mode: policy.mode,
      isAllowlisted: false,
      killSwitchEnabled: policy.killSwitchEnabled,
    }),
    retryAfter: policy.mode === "ENFORCE" && !policy.killSwitchEnabled ? retryAfterSec : null,
    challengeId: issuedChallengeId,
    challengeToken: issuedChallengeToken,
    challengeUrl: issuedChallengeUrl,
    tarpitDelayMs,
    decoyPayload,
    decisionId,
    _internal: {
      scoreBefore,
      scoreAfter,
      detailedReasons,
      outcome,
      expiresAt: expiresAtIso,
    },
  };
}

export async function listFirewallDecisions(
  organisationId: string,
  limit = 100
): Promise<FirewallDecisionRecord[]> {
  const dbConnected = await isDatabaseConnected();
  if (dbConnected) {
    const rows = await runWithTenant(organisationId, () =>
      prisma.firewallDecision.findMany({
        where: { organisationId },
        orderBy: { decidedAt: "desc" },
        take: Math.min(500, Math.max(1, limit)),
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
      outcome: r.outcome as FirewallOutcome,
      challengeId: r.challengeId,
      retryAfterSec: r.retryAfterSec,
      expiresAt: r.expiresAt ? r.expiresAt.toISOString() : null,
      alertId: r.alertId,
      decidedAt: r.decidedAt.toISOString(),
    }));
  }

  return (memoryDecisions.get(organisationId) || []).slice(0, limit);
}

export async function listClientReputations(
  organisationId: string,
  limit = 100
): Promise<ClientReputationRecord[]> {
  const dbConnected = await isDatabaseConnected();
  if (dbConnected) {
    const rows = await runWithTenant(organisationId, () =>
      prisma.clientReputation.findMany({
        where: { organisationId },
        orderBy: { score: "desc" },
        take: Math.min(500, Math.max(1, limit)),
      })
    );
    return rows.map((r) => ({
      id: r.id,
      organisationId: r.organisationId,
      ipAddress: r.ipAddress,
      fingerprint: r.fingerprint,
      uaHash: r.uaHash,
      score: r.score,
      totalRequests: r.totalRequests,
      failedRequests: r.failedRequests,
      failedChallenges: r.failedChallenges,
      passedChallenges: r.passedChallenges,
      escalationCount: r.escalationCount,
      blockedUntil: r.blockedUntil ? r.blockedUntil.toISOString() : null,
      permanentBlockRecommended: r.permanentBlockRecommended,
      permanentBlockStatus: r.permanentBlockStatus as PermanentBlockStatus,
      lastAction: r.lastAction,
      lastReasonCodes: (r.lastReasonCodes as DetailedFirewallReason[] | null) ?? null,
      firstSeenAt: r.firstSeenAt.toISOString(),
      lastSeenAt: r.lastSeenAt.toISOString(),
      updatedAt: r.updatedAt.toISOString(),
    }));
  }

  const out: ClientReputationRecord[] = [];
  for (const rep of Array.from(memoryReputations.values())) {
    if (rep.organisationId === organisationId) out.push(rep);
  }
  return out.sort((a, b) => b.score - a.score).slice(0, limit);
}

export function upsertMemoryReputationForAdmin(
  organisationId: string,
  ipAddress: string,
  updater: (prev: ClientReputationRecord | null) => ClientReputationRecord
): ClientReputationRecord {
  const repKey = `${organisationId}:${ipAddress}:ip`;
  const next = updater(memoryReputations.get(repKey) || null);
  memoryReputations.set(repKey, next);
  return next;
}

export function appendMemoryDecisionForAdmin(
  organisationId: string,
  decision: FirewallDecisionRecord
): void {
  const list = memoryDecisions.get(organisationId) || [];
  list.unshift(decision);
  if (list.length > 2000) list.length = 2000;
  memoryDecisions.set(organisationId, list);
}

export function cleanupMemoryFirewallRetention(
  organisationId: string,
  cutoffMs: number,
  nowMs = Date.now()
): { decisionsRemoved: number; reputationsExpiredCleared: number } {
  const prev = memoryDecisions.get(organisationId) || [];
  const next = prev.filter((d) => new Date(d.decidedAt).getTime() >= cutoffMs);
  memoryDecisions.set(organisationId, next);
  const decisionsRemoved = prev.length - next.length;

  let reputationsExpiredCleared = 0;
  for (const [k, rep] of Array.from(memoryReputations.entries())) {
    if (rep.organisationId !== organisationId) continue;
    if (
      rep.blockedUntil &&
      new Date(rep.blockedUntil).getTime() <= nowMs &&
      rep.permanentBlockStatus !== "APPROVED"
    ) {
      rep.blockedUntil = null;
      memoryReputations.set(k, rep);
      reputationsExpiredCleared += 1;
    }
  }
  return { decisionsRemoved, reputationsExpiredCleared };
}

export function resetFirewallStateForTesting(): void {
  memoryReputations.clear();
  memoryDecisions.clear();
}
