import crypto from "crypto";

export interface EnvValidationResult {
  valid: boolean;
  errors: string[];
  mode: "production" | "development" | "test";
  storageBackend: "memory" | "postgres";
}

/**
 * Constant-time equality comparison for strings/secrets to prevent timing side channels.
 */
export function constantTimeEqualStrings(a: string, b: string): boolean {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const bufA = crypto.createHash("sha256").update(a).digest();
  const bufB = crypto.createHash("sha256").update(b).digest();
  return crypto.timingSafeEqual(bufA, bufB);
}

/**
 * Validates required environment variables.
 * In NODE_ENV=production (outside Next.js static build phase), enforces DATABASE_URL,
 * AUTH_SECRET/NEXTAUTH_SECRET (>=32 bytes), CRON_SECRET (>=16 bytes), and postgres storage.
 */
export function validateEnvironment(env: NodeJS.ProcessEnv = process.env): EnvValidationResult {
  const errors: string[] = [];
  const nodeEnv = env.NODE_ENV || "development";
  const isProdRuntime =
    nodeEnv === "production" && env.NEXT_PHASE !== "phase-production-build";

  const authSecret = env.AUTH_SECRET || env.NEXTAUTH_SECRET || "";
  if (isProdRuntime && Buffer.byteLength(authSecret) < 32) {
    errors.push("AUTH_SECRET (or NEXTAUTH_SECRET) must be at least 32 bytes in production.");
  }

  const dbUrl = (env.DATABASE_URL || "").trim();
  if (isProdRuntime && !dbUrl) {
    errors.push("DATABASE_URL is required in production.");
  }

  const storageBackend = (env.SENTINEL_STORAGE_BACKEND || "memory").toLowerCase();
  if (isProdRuntime && storageBackend !== "postgres") {
    errors.push("SENTINEL_STORAGE_BACKEND must be set to 'postgres' in production.");
  }

  const cronSecret = (env.CRON_SECRET || "").trim();
  if (isProdRuntime && cronSecret.length < 16) {
    errors.push("CRON_SECRET must be configured (>= 16 chars) in production.");
  }

  return {
    valid: errors.length === 0,
    errors,
    mode: nodeEnv === "production" ? "production" : nodeEnv === "test" ? "test" : "development",
    storageBackend: storageBackend === "postgres" ? "postgres" : "memory",
  };
}

/**
 * Throws a clear configuration error at runtime if production env requirements fail.
 */
export function assertProductionEnv(env: NodeJS.ProcessEnv = process.env): void {
  const check = validateEnvironment(env);
  if (!check.valid) {
    throw new Error(`FATAL ENVIRONMENT CONFIGURATION ERROR:\n- ${check.errors.join("\n- ")}`);
  }
}

/**
 * Verifies Authorization: Bearer <CRON_SECRET> in constant time.
 */
export function verifyCronSecretHeader(authHeader: string | null): boolean {
  const expected = (process.env.CRON_SECRET || "").trim();
  if (!expected || expected.length < 16 || !authHeader) return false;
  if (!authHeader.startsWith("Bearer ")) return false;
  const presented = authHeader.slice(7).trim();
  if (!presented) return false;
  return constantTimeEqualStrings(presented, expected);
}

/**
 * Verifies the one-time FIRST_ADMIN_BOOTSTRAP_TOKEN from env in constant time.
 */
export function verifyBootstrapToken(presentedToken: string | undefined | null): boolean {
  const expected = (process.env.FIRST_ADMIN_BOOTSTRAP_TOKEN || "").trim();
  if (!expected || expected.length < 16 || !presentedToken) return false;
  return constantTimeEqualStrings(presentedToken.trim(), expected);
}

/**
 * Returns a generic error message in production to avoid leaking internal stack/DB details.
 */
export function safePublicError(
  err: unknown,
  fallbackMessage = "An internal error occurred."
): string {
  if (process.env.NODE_ENV === "production") {
    return fallbackMessage;
  }
  return err instanceof Error ? err.message : fallbackMessage;
}
