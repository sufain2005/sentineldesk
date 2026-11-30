import crypto from "crypto";

/**
 * Deterministically serializes JSON objects with sorted keys to ensure hash stability
 */
export function canonicalizeJson(obj: unknown): string {
  if (obj === null || obj === undefined) return "null";
  if (obj instanceof Date) return JSON.stringify(obj.toISOString());
  if (typeof obj !== "object") return JSON.stringify(obj);
  if (Array.isArray(obj)) {
    return "[" + obj.map(canonicalizeJson).join(",") + "]";
  }

  const sortedKeys = Object.keys(obj as Record<string, unknown>).filter(k => (obj as Record<string, unknown>)[k] !== undefined).sort();
  const pairs = sortedKeys.map(
    (k) => `${JSON.stringify(k)}:${canonicalizeJson((obj as Record<string, unknown>)[k])}`
  );
  return "{" + pairs.join(",") + "}";
}

/**
 * Computes deterministic SHA-256 seal for an audit record linked to previousHash.
 */
export function computeAuditRecordHash(
  record: {
    userId?: string | null;
    ipAddress?: string | null;
    id: string;
    organisationId: string;
    action: string;
    targetType: string;
    targetId: string;
    createdAt: string;
    details?: Record<string, unknown>;
  },
  previousHash: string | null
): string {
  const payload = canonicalizeJson([
    previousHash || "GENESIS",
    record.id,
    record.organisationId,
    record.action,
    record.targetType,
    record.targetId,
    new Date(record.createdAt).toISOString(),
    record.userId || null,
    record.ipAddress || null,
    canonicalizeJson(record.details || {}),
  ]);

  return crypto.createHash("sha256").update(payload).digest("hex");
}
