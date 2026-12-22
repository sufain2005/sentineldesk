import crypto from "crypto";
import { Severity, EventAction } from "@prisma/client";
import { validateIngestionPayload, ValidatedIngestionPayload } from "./validation";

export const COMMON_EVENT_SCHEMA_VERSION = "1.0" as const;

export interface CommonEventV1 {
  schemaVersion: "1.0";
  event: {
    id: string;
    type: string;
  };
  outcome: EventAction;
  source: {
    ip: string;
  };
  user: {
    id: string; // Hashed identifier when normalizing SDK/common events
  };
  http?: {
    method?: string;
    path?: string;
    status?: number;
  };
  user_agent?: string;
  geo?: {
    country?: string;
  };
  asn?: string;
  occurredAt: Date;
  severity: Severity;
  location?: string;
  metadata?: Record<string, unknown>;
}

export interface NormalizedEventResult {
  isValid: boolean;
  errors: string[];
  legacy?: ValidatedIngestionPayload;
  common?: CommonEventV1;
}

/**
 * Deterministically hashes a raw user identifier (if not already hashed with usr_ prefix).
 */
export function hashUserIdentifier(rawId: string): string {
  const clean = rawId.trim();
  if (!clean || clean === "anonymous") return "anonymous";
  if (/^usr_[a-f0-9]{8,}$/i.test(clean)) return clean;
  const digest = crypto.createHash("sha256").update(clean.toLowerCase()).digest("hex").slice(0, 16);
  return `usr_${digest}`;
}

/**
 * Normalizes incoming telemetry from ANY of:
 * 1) Classic Sentinel Desk payload ({ eventId, eventType, account, sourceIp, action, ... })
 * 2) SDK payload ({ type, outcome, ip, userId, path, method, statusCode, meta })
 * 3) Common Event Schema v1 ({ schemaVersion: "1.0", event: { id, type }, outcome, source: { ip }, user: { id }, http, user_agent, geo, asn })
 *
 * Never mutates or breaks existing classic event formats.
 */
export function normalizeToCommonEvent(raw: unknown): NormalizedEventResult {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return { isValid: false, errors: ["Event must be a JSON object."] };
  }

  const obj = raw as Record<string, unknown>;
  const evObj = obj.event && typeof obj.event === "object" ? (obj.event as Record<string, unknown>) : undefined;
  const srcObj = obj.source && typeof obj.source === "object" ? (obj.source as Record<string, unknown>) : undefined;
  const usrObj = obj.user && typeof obj.user === "object" ? (obj.user as Record<string, unknown>) : undefined;
  const httpObj = obj.http && typeof obj.http === "object" ? (obj.http as Record<string, unknown>) : undefined;
  const geoObj = obj.geo && typeof obj.geo === "object" ? (obj.geo as Record<string, unknown>) : undefined;

  const metaObj =
    obj.metadata && typeof obj.metadata === "object" && !Array.isArray(obj.metadata)
      ? { ...(obj.metadata as Record<string, unknown>) }
      : obj.meta && typeof obj.meta === "object" && !Array.isArray(obj.meta)
      ? { ...(obj.meta as Record<string, unknown>) }
      : {};

  // Extract unified fields preserving classic defaults
  const eventId =
    (typeof obj.eventId === "string" && obj.eventId) ||
    (typeof evObj?.id === "string" && evObj.id) ||
    `evt_${Date.now()}_${crypto.randomBytes(4).toString("hex")}`;

  const eventType =
    (typeof obj.eventType === "string" && obj.eventType) ||
    (typeof evObj?.type === "string" && evObj.type) ||
    (typeof obj.type === "string" && obj.type) ||
    "";

  const rawAccount =
    (typeof obj.account === "string" && obj.account) ||
    (typeof usrObj?.id === "string" && usrObj.id) ||
    (typeof obj.userId === "string" && obj.userId) ||
    "anonymous";

  const sourceIp =
    (typeof obj.sourceIp === "string" && obj.sourceIp) ||
    (typeof srcObj?.ip === "string" && srcObj.ip) ||
    (typeof obj.ip === "string" && obj.ip) ||
    "";

  const action = obj.action ?? obj.outcome ?? "ALLOWED";
  const userAgent =
    (typeof obj.userAgent === "string" && obj.userAgent) ||
    (typeof obj.user_agent === "string" && obj.user_agent) ||
    undefined;

  const httpMethod =
    (typeof httpObj?.method === "string" && httpObj.method) ||
    (typeof obj.method === "string" && obj.method) ||
    (typeof metaObj.method === "string" && metaObj.method) ||
    undefined;
  const httpPath =
    (typeof httpObj?.path === "string" && httpObj.path) ||
    (typeof obj.path === "string" && obj.path) ||
    (typeof metaObj.path === "string" && metaObj.path) ||
    undefined;
  const httpStatus =
    typeof httpObj?.status === "number"
      ? httpObj.status
      : typeof obj.statusCode === "number"
      ? obj.statusCode
      : typeof metaObj.statusCode === "number"
      ? metaObj.statusCode
      : undefined;

  const geoCountry =
    typeof geoObj?.country === "string" ? geoObj.country.slice(0, 8) : undefined;
  const asn = typeof obj.asn === "string" ? obj.asn.slice(0, 32) : undefined;

  if (httpMethod && !metaObj.method) metaObj.method = httpMethod.slice(0, 16);
  if (httpPath && !metaObj.path) metaObj.path = httpPath.slice(0, 512);
  if (httpStatus !== undefined && metaObj.statusCode === undefined) {
    metaObj.statusCode = httpStatus;
  }

  // Validate using existing strict validator so classic invariants hold uniformly
  const legacyValidation = validateIngestionPayload({
    eventId,
    eventType,
    account: rawAccount,
    sourceIp,
    occurredAt: obj.occurredAt,
    severity: obj.severity || (httpStatus && httpStatus >= 500 ? "HIGH" : action === "BLOCKED" ? "MEDIUM" : "INFO"),
    action,
    userAgent,
    location: obj.location,
    metadata: Object.keys(metaObj).length > 0 ? metaObj : undefined,
  });

  if (!legacyValidation.isValid || !legacyValidation.data) {
    return { isValid: false, errors: legacyValidation.errors };
  }

  const valid = legacyValidation.data;
  const common: CommonEventV1 = {
    schemaVersion: COMMON_EVENT_SCHEMA_VERSION,
    event: { id: valid.eventId, type: valid.eventType },
    outcome: valid.action,
    source: { ip: valid.sourceIp },
    user: { id: hashUserIdentifier(valid.account) },
    ...(httpMethod || httpPath || httpStatus !== undefined
      ? {
          http: {
            ...(httpMethod ? { method: httpMethod.slice(0, 16).toUpperCase() } : {}),
            ...(httpPath ? { path: httpPath.slice(0, 512) } : {}),
            ...(httpStatus !== undefined ? { status: httpStatus } : {}),
          },
        }
      : {}),
    ...(valid.userAgent ? { user_agent: valid.userAgent } : {}),
    ...(geoCountry ? { geo: { country: geoCountry } } : {}),
    ...(asn ? { asn } : {}),
    occurredAt: valid.occurredAt,
    severity: valid.severity,
    ...(valid.location ? { location: valid.location } : {}),
    ...(valid.metadata ? { metadata: valid.metadata } : {}),
  };

  return {
    isValid: true,
    errors: [],
    legacy: valid,
    common,
  };
}
