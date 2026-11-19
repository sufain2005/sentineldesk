import { Severity, EventAction } from "@prisma/client";

export const MAX_PAYLOAD_BYTES = 64 * 1024; // 64 KB

export interface ValidatedIngestionPayload {
  eventId: string;
  eventType: string;
  occurredAt: Date;
  account: string;
  sourceIp: string;
  severity: Severity;
  action: EventAction;
  userAgent?: string;
  location?: string;
  metadata?: Record<string, unknown>;
}

export interface ValidationResult {
  isValid: boolean;
  errors: string[];
  data?: ValidatedIngestionPayload;
}

const ALLOWED_SEVERITIES: Severity[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
const ALLOWED_ACTIONS: EventAction[] = ["BLOCKED", "ALLOWED", "ALERTED"];

export function validateIngestionPayload(raw: unknown): ValidationResult {
  const errors: string[] = [];

  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return {
      isValid: false,
      errors: ["Payload must be a valid JSON object."],
    };
  }

  const obj = raw as Record<string, unknown>;

  // 1. eventId
  let eventId = "";
  if (!obj.eventId || typeof obj.eventId !== "string" || obj.eventId.trim().length === 0) {
    errors.push("Missing required field 'eventId' (unique event string/UUID).");
  } else if (obj.eventId.length > 128) {
    errors.push("'eventId' exceeds maximum length of 128 characters.");
  } else {
    eventId = obj.eventId.trim();
  }

  // 2. eventType
  let eventType = "";
  if (!obj.eventType || typeof obj.eventType !== "string" || obj.eventType.trim().length === 0) {
    errors.push("Missing required field 'eventType' (e.g. 'auth.login.failed').");
  } else if (obj.eventType.length > 64) {
    errors.push("'eventType' exceeds maximum length of 64 characters.");
  } else {
    eventType = obj.eventType.trim();
  }

  // 3. account
  let account = "";
  if (!obj.account || typeof obj.account !== "string" || obj.account.trim().length === 0) {
    errors.push("Missing required field 'account' (target account or user ID).");
  } else if (obj.account.length > 128) {
    errors.push("'account' exceeds maximum length of 128 characters.");
  } else {
    account = obj.account.trim();
  }

  // 4. sourceIp
  let sourceIp = "127.0.0.1";
  if (!obj.sourceIp || typeof obj.sourceIp !== "string" || obj.sourceIp.trim().length === 0) {
    errors.push("Missing required field 'sourceIp'.");
  } else if (obj.sourceIp.length > 45) {
    errors.push("'sourceIp' exceeds maximum IPv4/IPv6 length of 45 characters.");
  } else {
    sourceIp = obj.sourceIp.trim();
  }

  // 5. occurredAt
  let occurredAt = new Date();
  if (obj.occurredAt) {
    if (typeof obj.occurredAt === "string" || typeof obj.occurredAt === "number") {
      const parsed = new Date(obj.occurredAt);
      if (isNaN(parsed.getTime())) {
        errors.push("Invalid timestamp format for 'occurredAt'. Must be ISO 8601 string or epoch ms.");
      } else {
        occurredAt = parsed;
      }
    } else {
      errors.push("'occurredAt' must be an ISO 8601 string.");
    }
  }

  // 6. severity
  let severity: Severity = "INFO";
  if (obj.severity) {
    const s = String(obj.severity).toUpperCase() as Severity;
    if (ALLOWED_SEVERITIES.includes(s)) {
      severity = s;
    } else {
      errors.push(`Invalid 'severity'. Allowed values: ${ALLOWED_SEVERITIES.join(", ")}.`);
    }
  }

  // 7. action
  let action: EventAction = "ALLOWED";
  if (obj.action) {
    const a = String(obj.action).toUpperCase() as EventAction;
    if (ALLOWED_ACTIONS.includes(a)) {
      action = a;
    } else {
      errors.push(`Invalid 'action'. Allowed values: ${ALLOWED_ACTIONS.join(", ")}.`);
    }
  }

  // 8. userAgent
  let userAgent: string | undefined = undefined;
  if (obj.userAgent) {
    userAgent = String(obj.userAgent).slice(0, 512);
  }

  // 9. location
  let location: string | undefined = undefined;
  if (obj.location) {
    location = String(obj.location).slice(0, 128);
  }

  // 10. metadata
  let metadata: Record<string, unknown> | undefined = undefined;
  if (obj.metadata && typeof obj.metadata === "object" && !Array.isArray(obj.metadata)) {
    metadata = obj.metadata as Record<string, unknown>;
  }

  if (errors.length > 0) {
    return { isValid: false, errors };
  }

  return {
    isValid: true,
    errors: [],
    data: {
      eventId,
      eventType,
      occurredAt,
      account,
      sourceIp,
      severity,
      action,
      userAgent,
      location,
      metadata,
    },
  };
}
