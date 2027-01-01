import crypto from "crypto";
import { prisma, isDatabaseConnected, runWithTenant } from "@/lib/prisma";
import {
  listHoneytokens,
  createHoneytoken,
  findHoneytokenByKeyHashAcrossMemory,
  HONEYTOKEN_RULE_ID,
} from "@/lib/detections/honeytokens";
import { upsertDetectorAlert } from "@/lib/detections/alert-helper";
import scannerConfig from "@/lib/detections/scanner-paths.json";
import { recordAuditEvent } from "@/lib/audit/tamper-evident";

const MAX_DECOY_CANARIES_PER_ORG = 25;
const EXTRA_DECOY_LOGIN_PATHS = ["/wp-login.php", "/wp-admin", "/phpmyadmin", "/pma", "/admin", "/admin-login", "/login.php"];

function sha256Hex(raw: string): string {
  return crypto.createHash("sha256").update(raw).digest("hex");
}

export function isDecoyEligiblePath(rawPath: string): boolean {
  const pathOnly = String(rawPath || "").split("?")[0].toLowerCase().trim();
  if (!pathOnly) return false;
  for (const p of [...scannerConfig.sensitivePaths, ...EXTRA_DECOY_LOGIN_PATHS]) {
    if (pathOnly === p || pathOnly.startsWith(p + "/")) {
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

function isLoginLikeDecoyPath(rawPath: string): boolean {
  const pathOnly = String(rawPath || "").split("?")[0].toLowerCase().trim();
  return EXTRA_DECOY_LOGIN_PATHS.some((p) => pathOnly === p || pathOnly.startsWith(p + "/"));
}

async function createUniqueCanaryCredentials(organisationId: string): Promise<{
  canaryKey: string;
  canaryUsername: string;
  canaryKeyPrefix: string;
}> {
  const existing = await listHoneytokens(organisationId);
  const decoyKeys = existing.filter((h) => h.type === "API_KEY" && h.label.startsWith("Firewall Decoy Canary"));

  // Cap per-tenant stored decoy rows to protect DB storage under high-volume scans
  if (decoyKeys.length >= MAX_DECOY_CANARIES_PER_ORG) {
    const fallbackSuffix = crypto.randomBytes(6).toString("hex");
    const reused = decoyKeys[0];
    return {
      canaryKey: `snt_canary_pool_${fallbackSuffix}`,
      canaryUsername: `canary_adm_${fallbackSuffix.slice(0, 6)}`,
      canaryKeyPrefix: reused.keyPrefix || "snt_canary_...",
    };
  }

  const canaryKey = `snt_canary_${crypto.randomBytes(12).toString("hex")}`;
  const canaryUsername = `canary_adm_${crypto.randomBytes(3).toString("hex")}`;

  await runWithTenant(organisationId, async () => {
    await createHoneytoken({
      organisationId,
      userId: null,
      userName: "Sentinel Adaptive Firewall",
      type: "API_KEY",
      label: `Firewall Decoy Canary (${new Date().toISOString().slice(0, 10)})`,
      value: canaryKey,
    });
    await createHoneytoken({
      organisationId,
      userId: null,
      userName: "Sentinel Adaptive Firewall",
      type: "USERNAME",
      label: `Firewall Decoy Username (${new Date().toISOString().slice(0, 10)})`,
      value: canaryUsername,
    });
  });

  return {
    canaryKey,
    canaryUsername,
    canaryKeyPrefix: canaryKey.slice(0, 16) + "...",
  };
}

export interface DecoyHttpPayload {
  status: 200;
  contentType: string;
  headers: Record<string, string>;
  body: string;
  canaryKeyPrefix: string;
  canaryKey?: string; // Returned only when generated under cap; never stored plaintext in DB
}

/**
 * Generates strictly non-executable, inert decoy content containing unique hashed CANARY values.
 * Fake login HTML uses CSP script-src 'none' and zero inline scripts/event handlers.
 */
export async function generateDecoyResponse(params: {
  organisationId: string;
  path: string;
  sourceIp: string;
}): Promise<DecoyHttpPayload> {
  const { organisationId, path, sourceIp } = params;
  const creds = await createUniqueCanaryCredentials(organisationId);

  await runWithTenant(organisationId, () =>
    recordAuditEvent({
      organisationId,
      userId: null,
      userName: "Sentinel Adaptive Firewall",
      action: "FIREWALL_DECOY_SERVED",
      targetType: "FIREWALL_DECISION",
      targetId: `decoy_${Date.now()}`,
      ipAddress: sourceIp,
      details: {
        path: String(path || "/").slice(0, 200),
        canaryKeyPrefix: creds.canaryKeyPrefix,
        decoyKind: isLoginLikeDecoyPath(path) ? "FAKE_LOGIN" : "FAKE_CONFIG",
      },
    })
  );

  if (isLoginLikeDecoyPath(path)) {
    const html = [
      "<!DOCTYPE html>",
      '<html lang="en">',
      "<head><meta charset=\"utf-8\"><title>Administration Portal Sign-In</title></head>",
      "<body>",
      "<!-- portal-sync-token=" + creds.canaryKey + " -->",
      "<main>",
      "<h1>Portal Administration</h1>",
      '<form method="post" action="">',
      `<label>Username <input type="text" name="username" placeholder="${creds.canaryUsername}" autocomplete="off"></label>`,
      '<label>Password <input type="password" name="password" autocomplete="off"></label>',
      '<button type="submit">Sign In</button>',
      "</form>",
      "</main>",
      "</body>",
      "</html>",
    ].join("\n");

    return {
      status: 200,
      contentType: "text/html; charset=utf-8",
      headers: {
        "Content-Type": "text/html; charset=utf-8",
        "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; script-src 'none';",
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store",
      },
      body: html,
      canaryKeyPrefix: creds.canaryKeyPrefix,
      canaryKey: creds.canaryKey,
    };
  }

  const configText = [
    "# Service Environment Configuration",
    "APP_ENV=staging",
    "PORT=8080",
    `ADMIN_USER=${creds.canaryUsername}`,
    `SERVICE_API_KEY=${creds.canaryKey}`,
    `BACKUP_SIGNING_SECRET=${creds.canaryKey}_sig`,
    "DB_HOST=10.240.0.12",
  ].join("\n");

  return {
    status: 200,
    contentType: "text/plain; charset=utf-8",
    headers: {
      "Content-Type": "text/plain; charset=utf-8",
      "X-Content-Type-Options": "nosniff",
      "Cache-Control": "no-store",
    },
    body: configText,
    canaryKeyPrefix: creds.canaryKeyPrefix,
    canaryKey: creds.canaryKey,
  };
}

/**
 * Checks whether a presented Bearer/API canary token or username matches any stored Honeytoken hash.
 * Raises a CRITICAL alert immediately via upsertDetectorAlert when touched.
 */
export async function detectCanaryTokenPresentation(params: {
  rawToken?: string;
  username?: string;
  organisationId?: string;
  sourceIp: string;
  path?: string;
  eventSourceId?: string;
  sourceName?: string;
}): Promise<{ triggered: boolean; alertId?: string; organisationId?: string }> {
  const cleanToken = (params.rawToken || "").trim();
  const cleanUser = (params.username || "").trim().toLowerCase();
  const tokenHash = cleanToken ? sha256Hex(cleanToken) : "";
  const dbConnected = await isDatabaseConnected();

  // Cross-org Bearer canary lookup (only runs if token looks like a canary/honeytoken prefix)
  if (!params.organisationId && tokenHash && (cleanToken.startsWith("snt_canary_") || cleanToken.startsWith("snt_honey_"))) {
    if (dbConnected) {
      const rows = await prisma.$queryRaw<
        Array<{ id: string; organisationId: string; label: string; type: string; keyPrefix: string | null }>
      >`SELECT "id", "organisationId", "label", "type", "keyPrefix" FROM sentinel_lookup_honeytoken_by_key_hash(${tokenHash})`;
      const hit = rows[0];
      if (!hit) return { triggered: false };

      const alertRes = await upsertDetectorAlert({
        organisationId: hit.organisationId,
        eventSourceId: params.eventSourceId || "firewall-canary",
        sourceName: params.sourceName || "firewall-canary",
        groupKey: `honeytoken:${hit.id}:${params.sourceIp}`,
        account: `ip:${params.sourceIp}`,
        title: `CRITICAL: Decoy Canary Triggered (${hit.label})`,
        description: `Decoy canary key (${hit.keyPrefix || "hashed"}) presented from IP ${params.sourceIp} on path '${(params.path || "/").slice(0, 120)}'.`,
        severity: "CRITICAL",
        detectionRule: HONEYTOKEN_RULE_ID,
        mitreTechnique: "T1078",
        mitreTactic: "Defense Evasion",
        eventId: `canary_${Date.now()}`,
      });
      return { triggered: true, alertId: alertRes.alert.id, organisationId: hit.organisationId };
    }

    const memHit = findHoneytokenByKeyHashAcrossMemory(tokenHash);
    if (memHit) {
      const alertRes = await upsertDetectorAlert({
        organisationId: memHit.organisationId,
        eventSourceId: params.eventSourceId || "firewall-canary",
        sourceName: params.sourceName || "firewall-canary",
        groupKey: `honeytoken:${memHit.id}:${params.sourceIp}`,
        account: `ip:${params.sourceIp}`,
        title: `CRITICAL: Decoy Canary Triggered (${memHit.label})`,
        description: `Decoy canary key (${memHit.keyPrefix || "hashed"}) presented from IP ${params.sourceIp} on path '${(params.path || "/").slice(0, 120)}'.`,
        severity: "CRITICAL",
        detectionRule: HONEYTOKEN_RULE_ID,
        mitreTechnique: "T1078",
        mitreTactic: "Defense Evasion",
        eventId: `canary_${Date.now()}`,
      });
      return { triggered: true, alertId: alertRes.alert.id, organisationId: memHit.organisationId };
    }
  }

  if (!params.organisationId) {
    return { triggered: false };
  }

  const tokens = await listHoneytokens(params.organisationId);
  const hit = tokens.find(
    (t) =>
      (tokenHash && t.type === "API_KEY" && t.keyHash === tokenHash) ||
      (cleanUser && t.type === "USERNAME" && t.username === cleanUser)
  );
  if (!hit) return { triggered: false };

  const alertRes = await upsertDetectorAlert({
    organisationId: params.organisationId,
    eventSourceId: params.eventSourceId || "firewall-canary",
    sourceName: params.sourceName || "firewall-canary",
    groupKey: `honeytoken:${hit.id}:${params.sourceIp}`,
    account: hit.username || `ip:${params.sourceIp}`,
    title: `CRITICAL: Decoy Canary Triggered (${hit.label})`,
    description: `Decoy canary (${hit.keyPrefix || hit.username || hit.type}) used from IP ${params.sourceIp} on path '${(params.path || "/").slice(0, 120)}'.`,
    severity: "CRITICAL",
    detectionRule: HONEYTOKEN_RULE_ID,
    mitreTechnique: "T1078",
    mitreTactic: "Defense Evasion",
    eventId: `canary_${Date.now()}`,
  });

  return { triggered: true, alertId: alertRes.alert.id, organisationId: params.organisationId };
}
