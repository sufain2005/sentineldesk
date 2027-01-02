import crypto from "crypto";
import { prisma, isDatabaseConnected, runWithTenant } from "@/lib/prisma";
import { signingKey } from "@/lib/auth/secret";
import { recordAuditEvent } from "@/lib/audit/tamper-evident";

export type FirewallChallengeType = "POW" | "LOGIC" | "TIMING";

export interface FirewallChallengeRecord {
  id: string;
  organisationId: string;
  ipAddress: string;
  uaHash: string;
  bindingHash: string;
  challengeType: FirewallChallengeType;
  difficulty: number;
  salt: string;
  promptText: string;
  altPromptText: string;
  answerHash: string;
  minSolveMs: number;
  attempts: number;
  maxAttempts: number;
  cooldownUntil: string | null;
  issuedAt: string;
  expiresAt: string;
  usedAt: string | null;
  passed: boolean;
}

export interface IssuedChallengeResult {
  challengeId: string;
  challengeToken: string;
  challengeType: FirewallChallengeType;
  expiresAt: string;
}

interface SignedFwPayload {
  p: "fw_challenge" | "fw_pass";
  cid: string;
  orgId: string;
  b: string; // sha256(ip + ":" + uaHash)
  iat: number;
  exp: number;
}

export const FIREWALL_PASS_COOKIE_NAME = "sentinel_fw_pass";
const CHALLENGE_TTL_MS = 3 * 60 * 1000; // 3 minutes
const PASS_TOKEN_TTL_MS = 15 * 60 * 1000; // 15 minutes
const COOLDOWN_MS = 60 * 1000; // 1 minute cooldown on max attempts

const globalForFirewallChallenges = globalThis as unknown as {
  memoryChallenges: Map<string, FirewallChallengeRecord> | undefined;
};

const memoryChallenges =
  globalForFirewallChallenges.memoryChallenges ?? new Map<string, FirewallChallengeRecord>();

if (process.env.NODE_ENV !== "production") {
  globalForFirewallChallenges.memoryChallenges = memoryChallenges;
}

function sha256Hex(value: string): string {
  return crypto.createHash("sha256").update(value).digest("hex");
}

export function computeClientBindingHash(ip: string, ua: string): string {
  const cleanIp = (ip || "127.0.0.1").trim();
  const uaHash = sha256Hex((ua || "").trim().slice(0, 512));
  return sha256Hex(`${cleanIp}:${uaHash}`);
}

function constantTimeEqualUtf8(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function signFwToken(payload: SignedFwPayload): string {
  const bodyB64 = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
  const mac = crypto
    .createHmac("sha256", signingKey())
    .update(`sentinel-fw-v1:${bodyB64}`)
    .digest("base64url");
  return `${bodyB64}.${mac}`;
}

export function verifySignedFwToken(params: {
  token: string;
  expectedPurpose: "fw_challenge" | "fw_pass";
  ip: string;
  ua: string;
  nowMs?: number;
}): {
  valid: boolean;
  reason?: "INVALID_TOKEN" | "EXPIRED" | "BINDING_MISMATCH";
  payload?: SignedFwPayload;
} {
  const { token, expectedPurpose, ip, ua, nowMs = Date.now() } = params;
  if (!token || typeof token !== "string") {
    return { valid: false, reason: "INVALID_TOKEN" };
  }

  const parts = token.trim().split(".");
  if (parts.length !== 2) {
    return { valid: false, reason: "INVALID_TOKEN" };
  }

  const [bodyB64, sigB64] = parts;
  if (!bodyB64 || !sigB64) {
    return { valid: false, reason: "INVALID_TOKEN" };
  }

  let expectedSig: Buffer;
  let actualSig: Buffer;
  try {
    expectedSig = crypto
      .createHmac("sha256", signingKey())
      .update(`sentinel-fw-v1:${bodyB64}`)
      .digest();
    actualSig = Buffer.from(sigB64, "base64url");
  } catch {
    return { valid: false, reason: "INVALID_TOKEN" };
  }

  if (expectedSig.length !== actualSig.length || !crypto.timingSafeEqual(expectedSig, actualSig)) {
    return { valid: false, reason: "INVALID_TOKEN" };
  }

  let parsed: SignedFwPayload;
  try {
    parsed = JSON.parse(Buffer.from(bodyB64, "base64url").toString("utf8")) as SignedFwPayload;
  } catch {
    return { valid: false, reason: "INVALID_TOKEN" };
  }

  if (
    !parsed ||
    parsed.p !== expectedPurpose ||
    typeof parsed.cid !== "string" ||
    typeof parsed.orgId !== "string" ||
    typeof parsed.b !== "string" ||
    typeof parsed.exp !== "number"
  ) {
    return { valid: false, reason: "INVALID_TOKEN" };
  }

  if (nowMs >= parsed.exp) {
    return { valid: false, reason: "EXPIRED", payload: parsed };
  }

  const currentBinding = computeClientBindingHash(ip, ua);
  if (!constantTimeEqualUtf8(parsed.b, currentBinding)) {
    return { valid: false, reason: "BINDING_MISMATCH", payload: parsed };
  }

  return { valid: true, payload: parsed };
}

export function verifyFirewallPassToken(params: {
  token: string;
  organisationId: string;
  ip: string;
  ua: string;
  nowMs?: number;
}): { valid: boolean; reason?: string; challengeId?: string } {
  const res = verifySignedFwToken({
    token: params.token,
    expectedPurpose: "fw_pass",
    ip: params.ip,
    ua: params.ua,
    nowMs: params.nowMs,
  });
  if (!res.valid || !res.payload) {
    return { valid: false, reason: res.reason || "INVALID_TOKEN" };
  }
  if (!constantTimeEqualUtf8(res.payload.orgId, params.organisationId)) {
    return { valid: false, reason: "TENANT_MISMATCH" };
  }
  return { valid: true, challengeId: res.payload.cid };
}

function selectChallengeType(
  score: number,
  failedChallenges: number,
  rotationSeed: number
): FirewallChallengeType {
  if (failedChallenges >= 2 || score >= 48) {
    return "POW";
  }
  const rotation: FirewallChallengeType[] = ["POW", "LOGIC", "TIMING"];
  return rotation[Math.abs(rotationSeed + failedChallenges) % rotation.length];
}

function buildPuzzle(params: {
  challengeType: FirewallChallengeType;
  difficulty: number;
  salt: string;
}): {
  promptText: string;
  altPromptText: string;
  answerHash: string;
  minSolveMs: number;
} {
  const { challengeType, difficulty, salt } = params;
  const r = crypto.randomBytes(6);

  // Accessible alternative prompt available on every challenge
  const altA = 4 + (r[0] % 15);
  const altB = 3 + (r[1] % 12);
  const altAnswer = String(altA + altB);
  const altPromptText = `Accessible check: What is ${altA} plus ${altB}?`;
  const altHash = sha256Hex(`${salt}:alt:${altAnswer}`);

  if (challengeType === "POW") {
    const promptText = `Proof-of-work verification: find a nonce whose SHA-256 hash of "${salt}:<nonce>" begins with ${difficulty} zero hex digits.`;
    const primaryHash = sha256Hex(`${salt}:pow:${difficulty}`);
    return {
      promptText,
      altPromptText,
      answerHash: `${primaryHash}|${altHash}`,
      minSolveMs: 250,
    };
  }

  if (challengeType === "LOGIC") {
    const variant = r[2] % 3;
    let promptText = "";
    let expected = "";
    if (variant === 0) {
      const a = 2 + (r[3] % 9);
      const b = 3 + (r[4] % 7);
      const c = 2 + (r[5] % 5);
      promptText = `Security check: Calculate ${a} + (${b} x ${c}).`;
      expected = String(a + b * c);
    } else if (variant === 1) {
      const start = 2 + (r[3] % 10);
      const step = 2 + (r[4] % 6);
      promptText = `Complete the sequence: ${start}, ${start + step}, ${start + step * 2}, ${start + step * 3}, ?`;
      expected = String(start + step * 4);
    } else {
      const base = 2 + (r[3] % 6);
      promptText = `Complete the doubling sequence: ${base}, ${base * 2}, ${base * 4}, ?`;
      expected = String(base * 8);
    }
    const primaryHash = sha256Hex(`${salt}:logic:${expected}`);
    return {
      promptText,
      altPromptText,
      answerHash: `${primaryHash}|${altHash}`,
      minSolveMs: 500,
    };
  }

  // TIMING check: enforces real server-side human elapsed wait >= 1200ms + confirm code
  const confirmCode = sha256Hex(`${salt}:timing-code`).slice(0, 6);
  const promptText = `Human timing check: wait at least 1.5 seconds, then submit verification code "${confirmCode}".`;
  const primaryHash = sha256Hex(`${salt}:timing:${confirmCode}`);
  return {
    promptText,
    altPromptText,
    answerHash: `${primaryHash}|${altHash}`,
    minSolveMs: 1200,
  };
}

export async function issueFirewallChallenge(params: {
  organisationId: string;
  ip: string;
  ua: string;
  score: number;
  baseDifficulty: number;
  failedChallenges: number;
  rotationSeed: number;
  nowMs?: number;
}): Promise<IssuedChallengeResult> {
  const nowMs = params.nowMs ?? Date.now();
  const cleanIp = (params.ip || "127.0.0.1").trim();
  const cleanUa = (params.ua || "").trim().slice(0, 512);
  const uaHash = sha256Hex(cleanUa);
  const bindingHash = computeClientBindingHash(cleanIp, cleanUa);

  const challengeType = selectChallengeType(
    params.score,
    params.failedChallenges,
    params.rotationSeed
  );
  const difficulty = Math.min(5, Math.max(2, params.baseDifficulty + (params.failedChallenges > 0 ? 1 : 0)));
  const salt = crypto.randomBytes(8).toString("hex");
  const puzzle = buildPuzzle({ challengeType, difficulty, salt });

  const id = `fwc_${nowMs}_${crypto.randomBytes(4).toString("hex")}`;
  const issuedAt = new Date(nowMs);
  const expiresAt = new Date(nowMs + CHALLENGE_TTL_MS);

  const record: FirewallChallengeRecord = {
    id,
    organisationId: params.organisationId,
    ipAddress: cleanIp,
    uaHash,
    bindingHash,
    challengeType,
    difficulty,
    salt,
    promptText: puzzle.promptText,
    altPromptText: puzzle.altPromptText,
    answerHash: puzzle.answerHash,
    minSolveMs: puzzle.minSolveMs,
    attempts: 0,
    maxAttempts: 3,
    cooldownUntil: null,
    issuedAt: issuedAt.toISOString(),
    expiresAt: expiresAt.toISOString(),
    usedAt: null,
    passed: false,
  };

  const dbConnected = await isDatabaseConnected();
  if (dbConnected) {
    await runWithTenant(params.organisationId, () =>
      prisma.firewallChallenge.create({
        data: {
          id: record.id,
          organisationId: record.organisationId,
          ipAddress: record.ipAddress,
          uaHash: record.uaHash,
          bindingHash: record.bindingHash,
          challengeType: record.challengeType,
          difficulty: record.difficulty,
          salt: record.salt,
          promptText: record.promptText,
          altPromptText: record.altPromptText,
          answerHash: record.answerHash,
          minSolveMs: record.minSolveMs,
          attempts: 0,
          maxAttempts: 3,
          issuedAt,
          expiresAt,
        },
      })
    );
  } else {
    memoryChallenges.set(record.id, record);
  }

  const challengeToken = signFwToken({
    p: "fw_challenge",
    cid: record.id,
    orgId: record.organisationId,
    b: bindingHash,
    iat: nowMs,
    exp: expiresAt.getTime(),
  });

  await runWithTenant(params.organisationId, () =>
    recordAuditEvent({
      organisationId: params.organisationId,
      userId: null,
      userName: "Sentinel Adaptive Firewall",
      action: "FIREWALL_CHALLENGE_ISSUED",
      targetType: "FIREWALL_CHALLENGE",
      targetId: record.id,
      ipAddress: cleanIp,
      details: {
        challengeType: record.challengeType,
        difficulty: record.difficulty,
        expiresAt: record.expiresAt,
      },
    })
  );

  return {
    challengeId: record.id,
    challengeToken,
    challengeType: record.challengeType,
    expiresAt: record.expiresAt,
  };
}

async function loadChallengeRecord(
  organisationId: string,
  challengeId: string
): Promise<FirewallChallengeRecord | null> {
  const dbConnected = await isDatabaseConnected();
  if (dbConnected) {
    const row = await runWithTenant(organisationId, () =>
      prisma.firewallChallenge.findFirst({
        where: { id: challengeId, organisationId },
      })
    );
    if (!row) return null;
    return {
      id: row.id,
      organisationId: row.organisationId,
      ipAddress: row.ipAddress,
      uaHash: row.uaHash,
      bindingHash: row.bindingHash,
      challengeType: row.challengeType as FirewallChallengeType,
      difficulty: row.difficulty,
      salt: row.salt,
      promptText: row.promptText,
      altPromptText: row.altPromptText,
      answerHash: row.answerHash,
      minSolveMs: row.minSolveMs,
      attempts: row.attempts,
      maxAttempts: row.maxAttempts,
      cooldownUntil: row.cooldownUntil ? row.cooldownUntil.toISOString() : null,
      issuedAt: row.issuedAt.toISOString(),
      expiresAt: row.expiresAt.toISOString(),
      usedAt: row.usedAt ? row.usedAt.toISOString() : null,
      passed: row.passed,
    };
  }
  const mem = memoryChallenges.get(challengeId);
  if (!mem || mem.organisationId !== organisationId) return null;
  return mem;
}

export async function getPublicChallengeForVisitor(params: {
  token: string;
  ip: string;
  ua: string;
  nowMs?: number;
}): Promise<
  | {
      ok: true;
      challenge: {
        challengeId: string;
        challengeType: FirewallChallengeType;
        difficulty: number;
        salt: string;
        promptText: string;
        altPromptText: string;
        minSolveMs: number;
        attemptsRemaining: number;
        expiresAt: string;
        timingCode?: string;
      };
    }
  | { ok: false; status: number; code: string; message: string }
> {
  const nowMs = params.nowMs ?? Date.now();
  const verified = verifySignedFwToken({
    token: params.token,
    expectedPurpose: "fw_challenge",
    ip: params.ip,
    ua: params.ua,
    nowMs,
  });

  if (!verified.valid || !verified.payload) {
    if (verified.reason === "EXPIRED") {
      return { ok: false, status: 410, code: "CHALLENGE_EXPIRED", message: "Challenge has expired." };
    }
    if (verified.reason === "BINDING_MISMATCH") {
      return {
        ok: false,
        status: 403,
        code: "CHALLENGE_BINDING_MISMATCH",
        message: "Challenge is bound to a different client context.",
      };
    }
    return { ok: false, status: 401, code: "INVALID_CHALLENGE_TOKEN", message: "Invalid challenge token." };
  }

  const record = await loadChallengeRecord(verified.payload.orgId, verified.payload.cid);
  if (!record) {
    return { ok: false, status: 404, code: "CHALLENGE_NOT_FOUND", message: "Challenge not found." };
  }
  if (record.usedAt) {
    return { ok: false, status: 409, code: "CHALLENGE_ALREADY_USED", message: "Challenge was already used." };
  }
  if (nowMs >= new Date(record.expiresAt).getTime()) {
    return { ok: false, status: 410, code: "CHALLENGE_EXPIRED", message: "Challenge has expired." };
  }
  if (record.cooldownUntil && nowMs < new Date(record.cooldownUntil).getTime()) {
    return { ok: false, status: 429, code: "CHALLENGE_COOLDOWN", message: "Too many failed attempts; wait before retrying." };
  }

  return {
    ok: true,
    challenge: {
      challengeId: record.id,
      challengeType: record.challengeType,
      difficulty: record.difficulty,
      salt: record.salt,
      promptText: record.promptText,
      altPromptText: record.altPromptText,
      minSolveMs: record.minSolveMs,
      attemptsRemaining: Math.max(0, record.maxAttempts - record.attempts),
      expiresAt: record.expiresAt,
      ...(record.challengeType === "TIMING"
        ? { timingCode: sha256Hex(`${record.salt}:timing-code`).slice(0, 6) }
        : {}),
    },
  };
}

export async function verifyFirewallChallengeSubmission(params: {
  token: string;
  solution: string;
  useAccessibleAlt?: boolean;
  ip: string;
  ua: string;
  nowMs?: number;
}): Promise<
  | {
      passed: true;
      status: 200;
      passToken: string;
      expiresInSec: number;
      organisationId: string;
      challengeId: string;
    }
  | {
      passed: false;
      status: number;
      code: string;
      message: string;
      retryAfterSec?: number;
      attemptsRemaining?: number;
      organisationId?: string;
      challengeId?: string;
    }
> {
  const nowMs = params.nowMs ?? Date.now();
  const verified = verifySignedFwToken({
    token: params.token,
    expectedPurpose: "fw_challenge",
    ip: params.ip,
    ua: params.ua,
    nowMs,
  });

  if (!verified.valid || !verified.payload) {
    if (verified.reason === "EXPIRED") {
      return { passed: false, status: 410, code: "CHALLENGE_EXPIRED", message: "Challenge has expired." };
    }
    if (verified.reason === "BINDING_MISMATCH") {
      return {
        passed: false,
        status: 403,
        code: "CHALLENGE_BINDING_MISMATCH",
        message: "Challenge token cannot be used from a different client IP or User-Agent.",
      };
    }
    return { passed: false, status: 401, code: "INVALID_CHALLENGE_TOKEN", message: "Invalid challenge signature." };
  }

  const { cid, orgId } = verified.payload;
  const record = await loadChallengeRecord(orgId, cid);
  if (!record) {
    return { passed: false, status: 404, code: "CHALLENGE_NOT_FOUND", message: "Challenge not found." };
  }

  if (record.usedAt) {
    return {
      passed: false,
      status: 409,
      code: "CHALLENGE_ALREADY_USED",
      message: "Single-use challenge already consumed.",
      organisationId: orgId,
      challengeId: cid,
    };
  }

  if (nowMs >= new Date(record.expiresAt).getTime()) {
    return { passed: false, status: 410, code: "CHALLENGE_EXPIRED", message: "Challenge has expired." };
  }

  if (record.cooldownUntil && nowMs < new Date(record.cooldownUntil).getTime()) {
    const retryAfterSec = Math.max(1, Math.ceil((new Date(record.cooldownUntil).getTime() - nowMs) / 1000));
    return {
      passed: false,
      status: 429,
      code: "CHALLENGE_COOLDOWN",
      message: "Cooldown active after repeated failed attempts.",
      retryAfterSec,
      attemptsRemaining: 0,
      organisationId: orgId,
      challengeId: cid,
    };
  }

  const dbConnected = await isDatabaseConnected();
  const [primaryHash, altHash] = record.answerHash.split("|");
  const cleanSolution = String(params.solution || "").trim().slice(0, 128);

  const recordFailedAttempt = async (reasonCode: string, message: string) => {
    const nextAttempts = record.attempts + 1;
    const hitMax = nextAttempts >= record.maxAttempts;
    const cooldownDate = hitMax ? new Date(nowMs + COOLDOWN_MS) : null;
    const usedDate = hitMax ? new Date(nowMs) : null;

    if (dbConnected) {
      await runWithTenant(orgId, () =>
        prisma.firewallChallenge.updateMany({
          where: { id: cid, organisationId: orgId, usedAt: null },
          data: {
            attempts: nextAttempts,
            ...(cooldownDate ? { cooldownUntil: cooldownDate, usedAt: usedDate } : {}),
          },
        })
      );
    } else {
      record.attempts = nextAttempts;
      if (cooldownDate) {
        record.cooldownUntil = cooldownDate.toISOString();
        record.usedAt = usedDate!.toISOString();
      }
    }

    await runWithTenant(orgId, () =>
      recordAuditEvent({
        organisationId: orgId,
        userId: null,
        userName: "Sentinel Adaptive Firewall",
        action: "FIREWALL_CHALLENGE_FAILED",
        targetType: "FIREWALL_CHALLENGE",
        targetId: cid,
        ipAddress: params.ip,
        details: { reasonCode, attempts: nextAttempts, maxAttempts: record.maxAttempts },
      })
    );

    if (hitMax) {
      return {
        passed: false as const,
        status: 429,
        code: "CHALLENGE_COOLDOWN",
        message: "Max challenge attempts reached. Cooldown enforced.",
        retryAfterSec: Math.ceil(COOLDOWN_MS / 1000),
        attemptsRemaining: 0,
        organisationId: orgId,
        challengeId: cid,
      };
    }

    return {
      passed: false as const,
      status: 400,
      code: reasonCode,
      message,
      attemptsRemaining: Math.max(0, record.maxAttempts - nextAttempts),
      organisationId: orgId,
      challengeId: cid,
    };
  };

  // Server-enforced human interaction minimum elapsed time
  const elapsedMs = nowMs - new Date(record.issuedAt).getTime();
  if (elapsedMs < record.minSolveMs) {
    return recordFailedAttempt(
      "TOO_FAST_SOLVE",
      `Verification submitted too quickly (${elapsedMs}ms < ${record.minSolveMs}ms minimum).`
    );
  }

  let matched = false;
  if (params.useAccessibleAlt) {
    const candidate = sha256Hex(`${record.salt}:alt:${cleanSolution.toLowerCase()}`);
    matched = Boolean(altHash) && constantTimeEqualUtf8(candidate, altHash);
  } else if (record.challengeType === "POW") {
    if (cleanSolution.length > 0 && cleanSolution.length <= 64) {
      const digest = sha256Hex(`${record.salt}:${cleanSolution}`);
      const targetPrefix = "0".repeat(record.difficulty);
      const actualPrefix = digest.slice(0, record.difficulty);
      matched = constantTimeEqualUtf8(actualPrefix, targetPrefix);
    }
  } else if (record.challengeType === "LOGIC") {
    const candidate = sha256Hex(`${record.salt}:logic:${cleanSolution.toLowerCase()}`);
    matched = Boolean(primaryHash) && constantTimeEqualUtf8(candidate, primaryHash);
  } else {
    const candidate = sha256Hex(`${record.salt}:timing:${cleanSolution.toLowerCase()}`);
    matched = Boolean(primaryHash) && constantTimeEqualUtf8(candidate, primaryHash);
  }

  if (!matched) {
    return recordFailedAttempt("INVALID_CHALLENGE_SOLUTION", "Incorrect verification answer.");
  }

  // Atomic single-use mark (prevents concurrent replay races)
  const nowDate = new Date(nowMs);
  if (dbConnected) {
    const updated = await runWithTenant(orgId, () =>
      prisma.firewallChallenge.updateMany({
        where: { id: cid, organisationId: orgId, usedAt: null },
        data: { usedAt: nowDate, passed: true, attempts: record.attempts + 1 },
      })
    );
    if (updated.count !== 1) {
      return {
        passed: false,
        status: 409,
        code: "CHALLENGE_ALREADY_USED",
        message: "Single-use challenge already consumed.",
        organisationId: orgId,
        challengeId: cid,
      };
    }
  } else {
    if (record.usedAt) {
      return {
        passed: false,
        status: 409,
        code: "CHALLENGE_ALREADY_USED",
        message: "Single-use challenge already consumed.",
        organisationId: orgId,
        challengeId: cid,
      };
    }
    record.usedAt = nowDate.toISOString();
    record.passed = true;
    record.attempts += 1;
  }

  const passExpiresAt = nowMs + PASS_TOKEN_TTL_MS;
  const passToken = signFwToken({
    p: "fw_pass",
    cid,
    orgId,
    b: record.bindingHash,
    iat: nowMs,
    exp: passExpiresAt,
  });

  await runWithTenant(orgId, () =>
    recordAuditEvent({
      organisationId: orgId,
      userId: null,
      userName: "Sentinel Adaptive Firewall",
      action: "FIREWALL_CHALLENGE_PASSED",
      targetType: "FIREWALL_CHALLENGE",
      targetId: cid,
      ipAddress: params.ip,
      details: { challengeType: record.challengeType, useAccessibleAlt: Boolean(params.useAccessibleAlt) },
    })
  );

  return {
    passed: true,
    status: 200,
    passToken,
    expiresInSec: Math.floor(PASS_TOKEN_TTL_MS / 1000),
    organisationId: orgId,
    challengeId: cid,
  };
}

export interface SanitizedFirewallChallengeSummary {
  id: string;
  organisationId: string;
  ipAddress: string;
  challengeType: FirewallChallengeType;
  difficulty: number;
  attempts: number;
  maxAttempts: number;
  cooldownUntil: string | null;
  issuedAt: string;
  expiresAt: string;
  usedAt: string | null;
  passed: boolean;
}

export async function listFirewallChallenges(
  organisationId: string,
  options: { ipAddress?: string; limit?: number } = {}
): Promise<SanitizedFirewallChallengeSummary[]> {
  const limit = Math.min(200, Math.max(1, options.limit ?? 50));
  const dbConnected = await isDatabaseConnected();
  if (dbConnected) {
    const rows = await runWithTenant(organisationId, () =>
      prisma.firewallChallenge.findMany({
        where: {
          organisationId,
          ...(options.ipAddress ? { ipAddress: options.ipAddress } : {}),
        },
        orderBy: { issuedAt: "desc" },
        take: limit,
        select: {
          id: true,
          organisationId: true,
          ipAddress: true,
          challengeType: true,
          difficulty: true,
          attempts: true,
          maxAttempts: true,
          cooldownUntil: true,
          issuedAt: true,
          expiresAt: true,
          usedAt: true,
          passed: true,
        },
      })
    );
    return rows.map((r) => ({
      id: r.id,
      organisationId: r.organisationId,
      ipAddress: r.ipAddress,
      challengeType: r.challengeType as FirewallChallengeType,
      difficulty: r.difficulty,
      attempts: r.attempts,
      maxAttempts: r.maxAttempts,
      cooldownUntil: r.cooldownUntil ? r.cooldownUntil.toISOString() : null,
      issuedAt: r.issuedAt.toISOString(),
      expiresAt: r.expiresAt.toISOString(),
      usedAt: r.usedAt ? r.usedAt.toISOString() : null,
      passed: r.passed,
    }));
  }

  const out: SanitizedFirewallChallengeSummary[] = [];
  for (const ch of Array.from(memoryChallenges.values())) {
    if (ch.organisationId !== organisationId) continue;
    if (options.ipAddress && ch.ipAddress !== options.ipAddress) continue;
    out.push({
      id: ch.id,
      organisationId: ch.organisationId,
      ipAddress: ch.ipAddress,
      challengeType: ch.challengeType,
      difficulty: ch.difficulty,
      attempts: ch.attempts,
      maxAttempts: ch.maxAttempts,
      cooldownUntil: ch.cooldownUntil,
      issuedAt: ch.issuedAt,
      expiresAt: ch.expiresAt,
      usedAt: ch.usedAt,
      passed: ch.passed,
    });
  }
  return out
    .sort((a, b) => new Date(b.issuedAt).getTime() - new Date(a.issuedAt).getTime())
    .slice(0, limit);
}

export function cleanupMemoryChallengesBefore(organisationId: string, cutoffMs: number): number {
  let deleted = 0;
  for (const [id, ch] of Array.from(memoryChallenges.entries())) {
    if (ch.organisationId === organisationId && new Date(ch.issuedAt).getTime() < cutoffMs) {
      memoryChallenges.delete(id);
      deleted += 1;
    }
  }
  return deleted;
}

export function resetFirewallChallengesForTesting(): void {
  memoryChallenges.clear();
}
