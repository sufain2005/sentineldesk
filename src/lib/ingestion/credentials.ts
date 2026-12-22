import crypto from "crypto";
import { prisma, isDatabaseConnected } from "@/lib/prisma";

export interface GeneratedKeyResult {
  rawToken: string; // Displayed ONCE to administrator
  apiKeyHash: string; // Stored in database
  keyPrefix: string; // Displayed in UI table (e.g. snt_ingest_auth_...)
}

export interface VerifiedSourceContext {
  id: string;
  name: string;
  type: string;
  organisationId: string;
}

// In-memory credential store for development / offline fallback
const memorySources = new Map<
  string, // apiKeyHash
  {
    id: string;
    organisationId: string;
    name: string;
    type: string;
    keyPrefix: string;
    status: string;
    expiresAt?: Date | null;
  }
>();

// Pre-seeded default tokens for demo testing
const DEFAULT_DEMO_SOURCES = [
  {
    id: "src_acme_auth",
    name: "auth-service",
    type: "IDP_AUTHENTICATION",
    rawToken: "snt_ingest_auth_acme_demo_secret_token_2026",
    organisationId: "org_acme_corp",
  },
  {
    id: "src_acme_cloudtrail",
    name: "aws-cloudtrail",
    type: "CLOUD_AUDIT_LOGS",
    rawToken: "snt_ingest_cloudtrail_acme_secret_token_2026",
    organisationId: "org_acme_corp",
  },
  {
    id: "src_cs_fleet",
    name: "fleet-telematics-api",
    type: "IOT_TELEMATICS",
    rawToken: "snt_ingest_fleet_cybershield_secret_token_2026",
    organisationId: "org_cybershield",
  },
];

// Initialize memory store with pre-seeded demo sources
DEFAULT_DEMO_SOURCES.forEach((s) => {
  const hash = hashIngestionKey(s.rawToken);
  memorySources.set(hash, {
    id: s.id,
    organisationId: s.organisationId,
    name: s.name,
    type: s.type,
    keyPrefix: s.rawToken.substring(0, 18) + "...",
    status: "ACTIVE",
  });
});

/**
 * Computes a SHA-256 hash of an ingestion bearer token.
 */
export function hashIngestionKey(rawToken: string): string {
  return crypto.createHash("sha256").update(rawToken).digest("hex");
}

/**
 * Generates a write-only ingestion credential for an event source.
 * The rawToken must be shown to the administrator ONE TIME ONLY.
 */
export function generateIngestionKey(sourceName: string): GeneratedKeyResult {
  const cleanName = sourceName.toLowerCase().replace(/[^a-z0-9]/g, "").slice(0, 8);
  const randomEntropy = crypto.randomBytes(24).toString("hex");
  const rawToken = `snt_ingest_${cleanName}_${randomEntropy}`;
  const apiKeyHash = hashIngestionKey(rawToken);
  const keyPrefix = `snt_ingest_${cleanName}_${randomEntropy.slice(0, 6)}...`;

  return {
    rawToken,
    apiKeyHash,
    keyPrefix,
  };
}

/**
 * Validates an incoming Bearer token from an event source.
 * Derives source and organisation identity directly from the verified credential.
 */
export async function verifyIngestionToken(
  bearerToken: string
): Promise<VerifiedSourceContext | null> {
  if (!bearerToken || !bearerToken.startsWith("snt_ingest_")) {
    return null;
  }

  const tokenHash = hashIngestionKey(bearerToken);
  const dbConnected = await isDatabaseConnected();

  if (dbConnected) {
    const source = await prisma.eventSource.findUnique({
      where: { apiKeyHash: tokenHash },
    });

    if (!source || source.status !== "ACTIVE") {
      return null;
    }

    if (source.expiresAt && source.expiresAt < new Date()) {
      return null;
    }

    // Update heartbeat asynchronously
    prisma.eventSource
      .update({
        where: { id: source.id },
        data: { lastHeartbeat: new Date() },
      })
      .catch(() => {});

    return {
      id: source.id,
      name: source.name,
      type: source.type,
      organisationId: source.organisationId,
    };
  }

  // Memory fallback lookup with constant-time hash comparison
  let record:
    | {
        id: string;
        organisationId: string;
        name: string;
        type: string;
        keyPrefix: string;
        status: string;
        expiresAt?: Date | null;
      }
    | undefined;
  const targetBuf = Buffer.from(tokenHash, "hex");
  for (const [storedHash, rec] of Array.from(memorySources.entries())) {
    const storedBuf = Buffer.from(storedHash, "hex");
    if (
      storedBuf.length === targetBuf.length &&
      crypto.timingSafeEqual(storedBuf, targetBuf)
    ) {
      record = rec;
      break;
    }
  }
  if (!record || record.status !== "ACTIVE") {
    return null;
  }

  if (record.expiresAt && record.expiresAt < new Date()) {
    return null;
  }

  return {
    id: record.id,
    name: record.name,
    type: record.type,
    organisationId: record.organisationId,
  };
}

/**
 * Registers an ingestion key into memory store for testing and offline fallback.
 */
export function registerMemorySource(source: {
  id: string;
  organisationId: string;
  name: string;
  type: string;
  apiKeyHash: string;
  keyPrefix: string;
  status?: string;
  expiresAt?: Date | null;
}): void {
  memorySources.set(source.apiKeyHash, {
    id: source.id,
    organisationId: source.organisationId,
    name: source.name,
    type: source.type,
    keyPrefix: source.keyPrefix,
    status: source.status || "ACTIVE",
    expiresAt: source.expiresAt || null,
  });
}

/**
 * Revokes an event source ingestion token.
 */
export async function revokeIngestionToken(
  sourceId: string,
  organisationId: string
): Promise<boolean> {
  const dbConnected = await isDatabaseConnected();

  if (dbConnected) {
    await prisma.eventSource.update({
      where: { id: sourceId, organisationId },
      data: { status: "REVOKED", revokedAt: new Date() },
    });
  }

  // Update memory store
  for (const record of Array.from(memorySources.values())) {
    if (record.id === sourceId && record.organisationId === organisationId) {
      record.status = "REVOKED";
      return true;
    }
  }

  return true;
}

export function rotateMemorySource(sourceId: string, organisationId: string, key: GeneratedKeyResult): boolean {
  const entries = Array.from(memorySources.entries());
  const found = entries.find(([, value]) => value.id === sourceId && value.organisationId === organisationId);
  if (!found) return false;
  for (const [hash, value] of entries) if (value.id === sourceId && value.organisationId === organisationId) memorySources.delete(hash);
  memorySources.set(key.apiKeyHash, { ...found[1], keyPrefix: key.keyPrefix, status: "ACTIVE" });
  return true;
}
