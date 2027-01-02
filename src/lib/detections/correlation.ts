import crypto from "crypto";
import { prisma, isDatabaseConnected, runWithTenant } from "@/lib/prisma";
import { memoryStore } from "@/lib/detection/memory-store";
import { recordAuditEvent } from "@/lib/audit/tamper-evident";
import { detectInjectionSignals } from "./injection-probing";
import { listIpEntries } from "@/lib/ip/intelligence";
import { upsertDetectorAlert } from "./alert-helper";
import { proposeResponseAction } from "@/lib/response/actions";
import { Detector, DetectorEvent, DetectorContext, registerDetector } from "./types";
import { SecurityAlert, SecurityEvent, Severity } from "@/types/security";

export type CorrelationRuleType = "THRESHOLD" | "DISTINCT_COUNT" | "SEQUENCE";

export interface CorrelationStep {
  eventTypes: string[]; // Supports exact match or special "INJECTION_SIGNAL"
  action?: "BLOCKED" | "ALLOWED" | "ALERTED";
  minCount?: number;
}

export interface CorrelationRuleDefinition {
  groupBy: "sourceIp" | "account";
  windowSec: number; // 30..3600
  threshold?: number; // 2..200 for THRESHOLD / DISTINCT_COUNT
  distinctField?: "account" | "sourceIp" | "eventType";
  steps: CorrelationStep[]; // 1..5
  exceptIps?: string[];
  exceptAccounts?: string[];
}

export interface CorrelationRuleRecord {
  id: string;
  organisationId: string;
  name: string;
  description: string;
  ruleType: CorrelationRuleType;
  definition: CorrelationRuleDefinition;
  severity: Severity;
  mitreTechnique: string | null;
  mitreTactic: string | null;
  enabled: boolean;
  isBuiltin: boolean;
  autoProposeAction?: string | null;
  autoRun: boolean;
  falsePositiveCount: number;
  triggeredCount: number;
  createdAt: string;
  updatedAt: string;
}

export const MAX_CUSTOM_RULES_PER_TENANT = 20;
export const MAX_CORRELATION_WINDOW_SEC = 3600;
export const MAX_CORRELATION_STEPS = 5;
export const MAX_DRY_RUN_EVENTS = 500;

const globalForCorrelation = globalThis as unknown as {
  memoryRules: Map<string, CorrelationRuleRecord[]> | undefined;
};

const memoryRules =
  globalForCorrelation.memoryRules ?? new Map<string, CorrelationRuleRecord[]>();

if (process.env.NODE_ENV !== "production") {
  globalForCorrelation.memoryRules = memoryRules;
}

function buildBuiltinRules(organisationId: string): CorrelationRuleRecord[] {
  const now = new Date().toISOString();
  return [
    {
      id: `builtin_ato_${organisationId}`,
      organisationId,
      name: "Account Takeover Chain",
      description:
        "Ordered sequence on the same user: auth failures -> login success -> password/MFA change -> audit/data export.",
      ruleType: "SEQUENCE",
      definition: {
        groupBy: "account",
        windowSec: 900,
        steps: [
          { eventTypes: ["auth.login.failed"], minCount: 1 },
          { eventTypes: ["auth.login.success"], minCount: 1 },
          { eventTypes: ["auth.password.reset", "auth.mfa.changed"], minCount: 1 },
          { eventTypes: ["audit.export", "data.export"], minCount: 1 },
        ],
      },
      severity: "CRITICAL",
      mitreTechnique: "T1078",
      mitreTactic: "Credential Access",
      enabled: true,
      isBuiltin: true,
      autoProposeAction: "REVOKE_SESSIONS",
      autoRun: false,
      falsePositiveCount: 0,
      triggeredCount: 0,
      createdAt: now,
      updatedAt: now,
    },
    {
      id: `builtin_recon_exploit_${organisationId}`,
      organisationId,
      name: "Recon-Then-Exploit Chain",
      description:
        "Scanner reconnaissance probe followed by injection/exploit probing from the same IP within 15 minutes.",
      ruleType: "SEQUENCE",
      definition: {
        groupBy: "sourceIp",
        windowSec: 900,
        steps: [
          { eventTypes: ["http.scan.probe"], minCount: 1 },
          { eventTypes: ["injection.probe", "INJECTION_SIGNAL"], minCount: 1 },
        ],
      },
      severity: "CRITICAL",
      mitreTechnique: "T1595 -> T1190",
      mitreTactic: "Initial Access",
      enabled: true,
      isBuiltin: true,
      autoProposeAction: "BLOCK_IP",
      autoRun: false,
      falsePositiveCount: 0,
      triggeredCount: 0,
      createdAt: now,
      updatedAt: now,
    },
    {
      id: `builtin_spray_success_${organisationId}`,
      organisationId,
      name: "Password Spray Then Login Success",
      description:
        "Repeated failed login attempts followed by a successful login from the same IP within 15 minutes.",
      ruleType: "SEQUENCE",
      definition: {
        groupBy: "sourceIp",
        windowSec: 900,
        steps: [
          { eventTypes: ["auth.login.failed"], minCount: 3 },
          { eventTypes: ["auth.login.success"], minCount: 1 },
        ],
      },
      severity: "HIGH",
      mitreTechnique: "T1110.003",
      mitreTactic: "Credential Access",
      enabled: true,
      isBuiltin: true,
      autoProposeAction: "BLOCK_IP",
      autoRun: false,
      falsePositiveCount: 0,
      triggeredCount: 0,
      createdAt: now,
      updatedAt: now,
    },
  ];
}

export function validateCorrelationRuleInput(input: {
  name: string;
  ruleType: CorrelationRuleType;
  definition: CorrelationRuleDefinition;
}): void {
  if (!input.name || input.name.trim().length < 3 || input.name.length > 100) {
    throw new Error("Rule name must be between 3 and 100 characters.");
  }
  if (!["THRESHOLD", "DISTINCT_COUNT", "SEQUENCE"].includes(input.ruleType)) {
    throw new Error("ruleType must be THRESHOLD, DISTINCT_COUNT, or SEQUENCE.");
  }
  const def = input.definition;
  if (!def || !["sourceIp", "account"].includes(def.groupBy)) {
    throw new Error("definition.groupBy must be 'sourceIp' or 'account'.");
  }
  if (!Number.isFinite(def.windowSec) || def.windowSec < 30 || def.windowSec > MAX_CORRELATION_WINDOW_SEC) {
    throw new Error(`windowSec must be between 30 and ${MAX_CORRELATION_WINDOW_SEC} seconds.`);
  }
  if (!Array.isArray(def.steps) || def.steps.length === 0 || def.steps.length > MAX_CORRELATION_STEPS) {
    throw new Error(`Rule must specify between 1 and ${MAX_CORRELATION_STEPS} steps.`);
  }
  if (input.ruleType === "SEQUENCE" && def.steps.length < 2) {
    throw new Error("SEQUENCE rules require at least 2 ordered steps.");
  }
  for (const step of def.steps) {
    if (!Array.isArray(step.eventTypes) || step.eventTypes.length === 0 || step.eventTypes.length > 10) {
      throw new Error("Each step must list 1 to 10 eventTypes.");
    }
    if (step.minCount !== undefined && (step.minCount < 1 || step.minCount > 100)) {
      throw new Error("Step minCount must be between 1 and 100.");
    }
  }
  if (def.threshold !== undefined && (def.threshold < 2 || def.threshold > 200)) {
    throw new Error("Threshold must be between 2 and 200.");
  }
}

export async function listCorrelationRules(
  organisationId: string
): Promise<CorrelationRuleRecord[]> {
  const dbConnected = await isDatabaseConnected();
  if (dbConnected) {
    let rows = await prisma.correlationRule.findMany({
      where: { organisationId },
      orderBy: [{ isBuiltin: "desc" }, { createdAt: "asc" }],
    });

    if (rows.length === 0) {
      const builtins = buildBuiltinRules(organisationId);
      for (const b of builtins) {
        await prisma.correlationRule
          .create({
            data: {
              id: b.id,
              organisationId,
              name: b.name,
              description: b.description,
              ruleType: b.ruleType,
              definition: b.definition as any,
              severity: b.severity,
              mitreTechnique: b.mitreTechnique,
              mitreTactic: b.mitreTactic,
              enabled: b.enabled,
              isBuiltin: true,
              autoProposeAction: b.autoProposeAction ?? null,
              autoRun: false,
            },
          })
          .catch(() => {});
      }
      rows = await prisma.correlationRule.findMany({
        where: { organisationId },
        orderBy: [{ isBuiltin: "desc" }, { createdAt: "asc" }],
      });
    }

    return rows.map((r) => ({
      id: r.id,
      organisationId: r.organisationId,
      name: r.name,
      description: r.description,
      ruleType: r.ruleType as CorrelationRuleType,
      definition: r.definition as unknown as CorrelationRuleDefinition,
      severity: r.severity as Severity,
      mitreTechnique: r.mitreTechnique,
      mitreTactic: r.mitreTactic,
      enabled: r.enabled,
      isBuiltin: r.isBuiltin,
      autoProposeAction: r.autoProposeAction,
      autoRun: r.autoRun,
      falsePositiveCount: r.falsePositiveCount,
      triggeredCount: r.triggeredCount,
      createdAt: r.createdAt.toISOString(),
      updatedAt: r.updatedAt.toISOString(),
    }));
  }

  let list = memoryRules.get(organisationId);
  if (!list) {
    list = buildBuiltinRules(organisationId);
    memoryRules.set(organisationId, list);
  }
  return [...list];
}

export async function createCorrelationRule(params: {
  organisationId: string;
  userId: string;
  userName: string;
  name: string;
  description: string;
  ruleType: CorrelationRuleType;
  definition: CorrelationRuleDefinition;
  severity?: Severity;
  mitreTechnique?: string;
  mitreTactic?: string;
  autoProposeAction?: string | null;
  autoRun?: boolean;
}): Promise<CorrelationRuleRecord> {
  validateCorrelationRuleInput(params);
  const existing = await listCorrelationRules(params.organisationId);
  const customCount = existing.filter((r) => !r.isBuiltin).length;
  if (customCount >= MAX_CUSTOM_RULES_PER_TENANT) {
    throw new Error(`Maximum limit of ${MAX_CUSTOM_RULES_PER_TENANT} custom rules per tenant reached.`);
  }

  const id = `rule_${Date.now()}_${crypto.randomBytes(3).toString("hex")}`;
  const dbConnected = await isDatabaseConnected();
  let created: CorrelationRuleRecord;

  if (dbConnected) {
    const row = await prisma.correlationRule.create({
      data: {
        id,
        organisationId: params.organisationId,
        name: params.name.trim(),
        description: params.description.trim() || params.name.trim(),
        ruleType: params.ruleType,
        definition: params.definition as any,
        severity: params.severity || "HIGH",
        mitreTechnique: params.mitreTechnique || null,
        mitreTactic: params.mitreTactic || null,
        enabled: true,
        isBuiltin: false,
        autoProposeAction: params.autoProposeAction || null,
        autoRun: Boolean(params.autoRun),
        createdById: params.userId,
      },
    });
    created = {
      id: row.id,
      organisationId: row.organisationId,
      name: row.name,
      description: row.description,
      ruleType: row.ruleType as CorrelationRuleType,
      definition: row.definition as unknown as CorrelationRuleDefinition,
      severity: row.severity as Severity,
      mitreTechnique: row.mitreTechnique,
      mitreTactic: row.mitreTactic,
      enabled: row.enabled,
      isBuiltin: row.isBuiltin,
      autoProposeAction: row.autoProposeAction,
      autoRun: row.autoRun,
      falsePositiveCount: row.falsePositiveCount,
      triggeredCount: row.triggeredCount,
      createdAt: row.createdAt.toISOString(),
      updatedAt: row.updatedAt.toISOString(),
    };
  } else {
    const now = new Date().toISOString();
    created = {
      id,
      organisationId: params.organisationId,
      name: params.name.trim(),
      description: params.description.trim() || params.name.trim(),
      ruleType: params.ruleType,
      definition: params.definition,
      severity: params.severity || "HIGH",
      mitreTechnique: params.mitreTechnique || null,
      mitreTactic: params.mitreTactic || null,
      enabled: true,
      isBuiltin: false,
      autoProposeAction: params.autoProposeAction || null,
      autoRun: Boolean(params.autoRun),
      falsePositiveCount: 0,
      triggeredCount: 0,
      createdAt: now,
      updatedAt: now,
    };
    const list = memoryRules.get(params.organisationId) || buildBuiltinRules(params.organisationId);
    list.push(created);
    memoryRules.set(params.organisationId, list);
  }

  await recordAuditEvent({
    organisationId: params.organisationId,
    userId: params.userId,
    userName: params.userName,
    action: "DETECTION_RULE_UPDATED",
    targetType: "CORRELATION_RULE",
    targetId: created.id,
    details: { operation: "CREATE", name: created.name, ruleType: created.ruleType },
  });

  return created;
}

export async function updateCorrelationRule(params: {
  organisationId: string;
  ruleId: string;
  userId: string;
  userName: string;
  updates: {
    enabled?: boolean;
    exceptIps?: string[];
    exceptAccounts?: string[];
    autoRun?: boolean;
    autoProposeAction?: string | null;
  };
}): Promise<CorrelationRuleRecord> {
  const rules = await listCorrelationRules(params.organisationId);
  const target = rules.find((r) => r.id === params.ruleId);
  if (!target) {
    throw new Error("Correlation rule not found for this organisation.");
  }

  const nextDef: CorrelationRuleDefinition = {
    ...target.definition,
    ...(params.updates.exceptIps !== undefined ? { exceptIps: params.updates.exceptIps } : {}),
    ...(params.updates.exceptAccounts !== undefined ? { exceptAccounts: params.updates.exceptAccounts } : {}),
  };
  const nextEnabled = params.updates.enabled ?? target.enabled;
  const nextAutoRun = params.updates.autoRun ?? target.autoRun;
  const nextAutoAction =
    params.updates.autoProposeAction !== undefined
      ? params.updates.autoProposeAction
      : target.autoProposeAction;

  const dbConnected = await isDatabaseConnected();
  if (dbConnected) {
    await runWithTenant(params.organisationId, async () => {
      await prisma.correlationRule.update({
        where: { id: target.id },
        data: {
          enabled: nextEnabled,
          autoRun: nextAutoRun,
          autoProposeAction: nextAutoAction ?? null,
          definition: nextDef as any,
        },
      });
    });
  } else {
    target.enabled = nextEnabled;
    target.autoRun = nextAutoRun;
    target.autoProposeAction = nextAutoAction ?? null;
    target.definition = nextDef;
    target.updatedAt = new Date().toISOString();
  }

  await recordAuditEvent({
    organisationId: params.organisationId,
    userId: params.userId,
    userName: params.userName,
    action: "DETECTION_RULE_UPDATED",
    targetType: "CORRELATION_RULE",
    targetId: target.id,
    details: { operation: "UPDATE", enabled: nextEnabled, exceptIps: nextDef.exceptIps },
  });

  return { ...target, enabled: nextEnabled, autoRun: nextAutoRun, definition: nextDef };
}

export async function recordRuleFalsePositive(
  organisationId: string,
  detectionRuleId: string
): Promise<void> {
  const dbConnected = await isDatabaseConnected();
  if (dbConnected) {
    await prisma.correlationRule
      .updateMany({
        where: { organisationId, id: detectionRuleId },
        data: { falsePositiveCount: { increment: 1 } },
      })
      .catch(() => {});
  } else {
    const list = memoryRules.get(organisationId);
    const match = list?.find((r) => r.id === detectionRuleId);
    if (match) match.falsePositiveCount += 1;
  }
}

function eventMatchesStep(ev: { eventType: string; action: string; httpPath?: string; metadata?: Record<string, unknown> }, step: CorrelationStep): boolean {
  if (step.action && ev.action !== step.action) return false;
  for (const et of step.eventTypes) {
    if (et === "INJECTION_SIGNAL") {
      const p = ev.httpPath || (typeof ev.metadata?.path === "string" ? ev.metadata.path : "");
      if (detectInjectionSignals(p).length > 0) return true;
    } else if (ev.eventType.toLowerCase() === et.toLowerCase()) {
      return true;
    }
  }
  return false;
}

/**
 * Evaluates a correlation rule against a chronologically sorted slice of entity events.
 * Enforces strict step ordering for SEQUENCE rules within `windowSec`.
 */
export function evaluateRuleOnEntityEvents(
  rule: Pick<CorrelationRuleRecord, "ruleType" | "definition">,
  entityEventsAsc: Array<{
    id: string;
    eventType: string;
    action: string;
    account: string;
    sourceIp: string;
    occurredAt: Date;
    httpPath?: string;
    metadata?: Record<string, unknown>;
  }>
): { matched: boolean; matchedCount: number; reason: string } {
  const def = rule.definition;
  if (entityEventsAsc.length === 0) return { matched: false, matchedCount: 0, reason: "" };

  const latestTime = entityEventsAsc[entityEventsAsc.length - 1].occurredAt.getTime();
  const cutoff = latestTime - def.windowSec * 1000;
  const inWindow = entityEventsAsc.filter((e) => e.occurredAt.getTime() >= cutoff);

  if (rule.ruleType === "THRESHOLD") {
    const step = def.steps[0];
    const threshold = def.threshold ?? step?.minCount ?? 5;
    const hits = inWindow.filter((e) => eventMatchesStep(e, step));
    return hits.length >= threshold
      ? { matched: true, matchedCount: hits.length, reason: `${hits.length} matching events within ${def.windowSec}s` }
      : { matched: false, matchedCount: hits.length, reason: "" };
  }

  if (rule.ruleType === "DISTINCT_COUNT") {
    const step = def.steps[0];
    const threshold = def.threshold ?? 5;
    const field = def.distinctField || "account";
    const distinct = new Set<string>();
    let totalHits = 0;
    for (const e of inWindow) {
      if (!eventMatchesStep(e, step)) continue;
      totalHits++;
      distinct.add(String((e as Record<string, unknown>)[field] || ""));
    }
    return distinct.size >= threshold
      ? { matched: true, matchedCount: distinct.size, reason: `${distinct.size} distinct ${field} values within ${def.windowSec}s` }
      : { matched: false, matchedCount: totalHits, reason: "" };
  }

  // SEQUENCE: ordered step progression with per-step minCount
  let stepIdx = 0;
  let currentStepCount = 0;
  let matchedEvents = 0;

  for (const ev of inWindow) {
    const step = def.steps[stepIdx];
    if (!step) break;
    if (eventMatchesStep(ev, step)) {
      currentStepCount += 1;
      matchedEvents += 1;
      const needed = step.minCount ?? 1;
      if (currentStepCount >= needed) {
        stepIdx += 1;
        currentStepCount = 0;
        if (stepIdx >= def.steps.length) {
          return {
            matched: true,
            matchedCount: matchedEvents,
            reason: `Ordered ${def.steps.length}-step sequence completed within ${def.windowSec}s`,
          };
        }
      }
    }
  }

  return { matched: false, matchedCount: matchedEvents, reason: "" };
}

async function fetchEntityWindowEvents(params: {
  organisationId: string;
  groupBy: "sourceIp" | "account";
  entityValue: string;
  windowStart: Date;
  windowEnd: Date;
}) {
  const dbConnected = await isDatabaseConnected();
  if (dbConnected) {
    const rows = await prisma.securityEvent.findMany({
      where: {
        organisationId: params.organisationId,
        [params.groupBy]: params.entityValue,
        occurredAt: { gte: params.windowStart, lte: params.windowEnd },
      },
      orderBy: [{ occurredAt: "asc" }, { id: "asc" }],
      take: 200,
    });
    return rows.map((r) => ({
      id: r.id,
      eventType: r.eventType,
      action: r.action,
      account: r.account,
      sourceIp: r.sourceIp,
      occurredAt: r.occurredAt,
      httpPath: r.httpPath ?? undefined,
      metadata: (r.metadata as Record<string, unknown> | null) ?? undefined,
    }));
  }

  const all = memoryStore.getEvents(params.organisationId, { limit: 1000 });
  return all
    .filter((e) => {
      const t = new Date(e.timestamp).getTime();
      if (t < params.windowStart.getTime() || t > params.windowEnd.getTime()) return false;
      const val = params.groupBy === "sourceIp" ? e.sourceIp : e.account;
      return val.toLowerCase() === params.entityValue.toLowerCase();
    })
    .map((e) => ({
      id: e.id,
      eventType: e.eventType,
      action: e.action,
      account: e.account,
      sourceIp: e.sourceIp,
      occurredAt: new Date(e.timestamp),
      httpPath: e.httpPath,
      metadata: e.metadata as Record<string, unknown> | undefined,
    }))
    .sort((a, b) => a.occurredAt.getTime() - b.occurredAt.getTime());
}

/**
 * Dry Run: replays a correlation rule over historical events without creating alerts.
 */
export async function dryRunCorrelationRule(params: {
  organisationId: string;
  rule: Pick<CorrelationRuleRecord, "name" | "ruleType" | "definition" | "severity" | "mitreTechnique">;
  from: Date;
  to: Date;
}): Promise<{
  scannedEvents: number;
  wouldAlertCount: number;
  matches: Array<{ entity: string; matchedCount: number; reason: string }>;
}> {
  validateCorrelationRuleInput({
    name: params.rule.name,
    ruleType: params.rule.ruleType,
    definition: params.rule.definition,
  });

  const dbConnected = await isDatabaseConnected();
  let eventsAsc: Array<{
    id: string;
    eventType: string;
    action: string;
    account: string;
    sourceIp: string;
    occurredAt: Date;
    httpPath?: string;
    metadata?: Record<string, unknown>;
  }> = [];

  if (dbConnected) {
    const rows = await prisma.securityEvent.findMany({
      where: {
        organisationId: params.organisationId,
        occurredAt: { gte: params.from, lte: params.to },
      },
      orderBy: [{ occurredAt: "asc" }, { id: "asc" }],
      take: MAX_DRY_RUN_EVENTS,
    });
    eventsAsc = rows.map((r) => ({
      id: r.id,
      eventType: r.eventType,
      action: r.action,
      account: r.account,
      sourceIp: r.sourceIp,
      occurredAt: r.occurredAt,
      httpPath: r.httpPath ?? undefined,
      metadata: (r.metadata as Record<string, unknown> | null) ?? undefined,
    }));
  } else {
    eventsAsc = memoryStore
      .getEvents(params.organisationId, { limit: MAX_DRY_RUN_EVENTS })
      .filter((e) => {
        const ts = new Date(e.timestamp).getTime();
        return ts >= params.from.getTime() && ts <= params.to.getTime();
      })
      .map((e) => ({
        id: e.id,
        eventType: e.eventType,
        action: e.action,
        account: e.account,
        sourceIp: e.sourceIp,
        occurredAt: new Date(e.timestamp),
        httpPath: e.httpPath,
        metadata: e.metadata as Record<string, unknown> | undefined,
      }))
      .sort((a, b) => a.occurredAt.getTime() - b.occurredAt.getTime());
  }

  const byEntity = new Map<string, typeof eventsAsc>();
  for (const ev of eventsAsc) {
    const key = params.rule.definition.groupBy === "sourceIp" ? ev.sourceIp : ev.account;
    const list = byEntity.get(key) || [];
    list.push(ev);
    byEntity.set(key, list);
  }

  const matches: Array<{ entity: string; matchedCount: number; reason: string }> = [];
  for (const [entity, groupEvents] of Array.from(byEntity.entries())) {
    const res = evaluateRuleOnEntityEvents(params.rule, groupEvents);
    if (res.matched) {
      matches.push({ entity, matchedCount: res.matchedCount, reason: res.reason });
    }
  }

  return {
    scannedEvents: eventsAsc.length,
    wouldAlertCount: matches.length,
    matches,
  };
}

/**
 * Correlation Detector integrated into Task 1 Detector Registry.
 */
export const correlationEngineDetector: Detector = {
  id: "RULE_CORRELATION_ENGINE",
  name: "Multi-Event Correlation Engine",
  mitreTechnique: "T1078",
  tactic: "Credential Access",
  severity: "HIGH",

  async evaluate(event: DetectorEvent, ctx: DetectorContext): Promise<SecurityAlert | null> {
    return runWithTenant(ctx.organisationId, async () => {
      const [rules, allowEntries] = await Promise.all([
        listCorrelationRules(ctx.organisationId),
        listIpEntries(ctx.organisationId, "ALLOWLIST"),
      ]);

      const allowIps = new Set(allowEntries.map((a) => a.ipAddress.toLowerCase()));
      if (allowIps.has(event.sourceIp.toLowerCase())) {
        return null;
      }

      const activeRules = rules.filter((r) => {
        if (!r.enabled) return false;
        const def = r.definition;
        if (def.exceptIps?.some((ip) => ip.toLowerCase() === event.sourceIp.toLowerCase())) {
          return false;
        }
        if (def.exceptAccounts?.some((acc) => acc.toLowerCase() === event.account.toLowerCase())) {
          return false;
        }
        const evProbe = {
          eventType: event.eventType,
          action: event.action,
          httpPath: event.path,
          metadata: event.metadata,
        };
        if (r.ruleType === "SEQUENCE") {
          const lastStep = def.steps[def.steps.length - 1];
          return Boolean(lastStep && eventMatchesStep(evProbe, lastStep));
        }
        // Only evaluate THRESHOLD/DISTINCT_COUNT rules where current event matches a step
        return def.steps.some((step) => eventMatchesStep(evProbe, step));
      });

      if (activeRules.length === 0) {
        return null;
      }

      // Fetch entity window events at most ONCE per groupBy key (`sourceIp` / `account`)
      const windowCache = new Map<
        "sourceIp" | "account",
        Array<{
          id: string;
          eventType: string;
          action: string;
          account: string;
          sourceIp: string;
          occurredAt: Date;
          httpPath?: string;
          metadata?: Record<string, unknown>;
        }>
      >();

      for (const gb of ["sourceIp", "account"] as const) {
        const groupRules = activeRules.filter((r) => r.definition.groupBy === gb);
        if (groupRules.length === 0) continue;
        const maxWinSec = Math.max(...groupRules.map((r) => r.definition.windowSec));
        const entityVal = gb === "sourceIp" ? event.sourceIp : event.account;
        const windowEnd = event.occurredAt;
        const windowStart = new Date(windowEnd.getTime() - maxWinSec * 1000);
        const history = await fetchEntityWindowEvents({
          organisationId: ctx.organisationId,
          groupBy: gb,
          entityValue: entityVal,
          windowStart,
          windowEnd,
        });
        if (!history.some((h) => h.id === event.id)) {
          history.push({
            id: event.id,
            eventType: event.eventType,
            action: event.action,
            account: event.account,
            sourceIp: event.sourceIp,
            occurredAt: event.occurredAt,
            httpPath: event.path,
            metadata: event.metadata,
          });
          history.sort((a, b) => a.occurredAt.getTime() - b.occurredAt.getTime());
        }
        windowCache.set(gb, history);
      }

      let lastAlert: SecurityAlert | null = null;

      for (const rule of activeRules) {
        const def = rule.definition;
        const entityVal = def.groupBy === "sourceIp" ? event.sourceIp : event.account;
        const history = windowCache.get(def.groupBy) || [];
        const evalRes = evaluateRuleOnEntityEvents(rule, history);
        if (!evalRes.matched) continue;

        const entityAccount = def.groupBy === "sourceIp" ? `ip:${entityVal}` : entityVal;
        const { alert, action } = await upsertDetectorAlert({
          organisationId: ctx.organisationId,
          eventSourceId: ctx.eventSourceId,
          sourceName: ctx.sourceName,
          groupKey: `corr:${rule.id}:${entityVal}`,
          account: entityAccount,
          title: `Correlation Triggered: ${rule.name}`,
          description: `${rule.description} (${evalRes.reason}, entity: ${entityVal}).`,
          severity: rule.severity,
          detectionRule: rule.id,
          mitreTechnique: rule.mitreTechnique || "T1078",
          mitreTactic: rule.mitreTactic || "Credential Access",
          eventId: event.id,
          matchedEventsCount: evalRes.matchedCount,
        });

        if (action === "CREATED") {
          const dbConnected = await isDatabaseConnected();
          if (dbConnected) {
            await prisma.correlationRule
              .update({ where: { id: rule.id }, data: { triggeredCount: { increment: 1 } } })
              .catch(() => {});
          } else {
            rule.triggeredCount += 1;
          }

          if (rule.autoProposeAction) {
            await proposeResponseAction({
              organisationId: ctx.organisationId,
              actionType: rule.autoProposeAction,
              target: entityVal,
              alertId: alert.id,
              ruleId: rule.id,
              reason: `Auto-proposed by correlation rule '${rule.name}' (${evalRes.reason})`,
              autoRun: rule.autoRun,
            }).catch(() => {});
          }
        }

        lastAlert = alert;
      }

      return lastAlert;
    });
  },
};

export function resetCorrelationRulesForTesting(): void {
  memoryRules.clear();
}

registerDetector(correlationEngineDetector);
