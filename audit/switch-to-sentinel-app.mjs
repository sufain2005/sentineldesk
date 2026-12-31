import fs from "fs";
import path from "path";
import crypto from "crypto";
import { PrismaClient } from "@prisma/client";

function readEnvMap(filePath) {
  const lines = fs.readFileSync(filePath, "utf8").split(/\r?\n/);
  const map = {};
  for (const raw of lines) {
    const t = raw.trim();
    if (!t || t.startsWith("#")) continue;
    const eq = t.indexOf("=");
    if (eq > 0) {
      map[t.slice(0, eq).trim()] = t.slice(eq + 1).trim().replace(/^"(.*)"$/, "$1").replace(/^'(.*)'$/, "$1");
    }
  }
  return map;
}

function updateUrlInEnvFile(filePath, key, newVal) {
  const content = fs.readFileSync(filePath, "utf8");
  const lines = content.split(/\r?\n/);
  let replaced = false;
  const nextLines = lines.map((line) => {
    if (line.trim().startsWith(`${key}=`)) {
      replaced = true;
      return `${key}="${newVal}"`;
    }
    return line;
  });
  if (!replaced) {
    nextLines.unshift(`${key}="${newVal}"`);
  }
  fs.writeFileSync(filePath, nextLines.join("\n"), "utf8");
}

async function main() {
  const envPath = path.join(process.cwd(), ".env");
  const envLocalPath = path.join(process.cwd(), ".env.local");
  const env = readEnvMap(envPath);

  const directUrl = env.DIRECT_URL;
  const pooledUrl = env.DATABASE_URL;
  if (!directUrl || !pooledUrl) {
    throw new Error("Missing DIRECT_URL or DATABASE_URL in .env");
  }

  const appPassword = "SntApp_" + crypto.randomBytes(20).toString("hex");

  // 1. Ensure sentinel_app role has LOGIN + strong random password (owned by neondb_owner -> rolbypassrls=false)
  const admin = new PrismaClient({ datasources: { db: { url: directUrl } } });
  await admin.$executeRawUnsafe(
    `ALTER ROLE sentinel_app WITH LOGIN PASSWORD '${appPassword}'`
  );
  const roleCheck = await admin.$queryRawUnsafe(
    `SELECT rolname, rolsuper, rolbypassrls, rolcanlogin FROM pg_roles WHERE rolname = 'sentinel_app'`
  );
  await admin.$disconnect();

  // 2. Build pooled sentinel_app URL with connection_limit & pool_timeout tuned for PgBouncer bursts
  const nextUrl = new URL(pooledUrl);
  nextUrl.username = "sentinel_app";
  nextUrl.password = appPassword;
  nextUrl.searchParams.set("pgbouncer", "true");
  nextUrl.searchParams.set("connection_limit", "50");
  nextUrl.searchParams.set("pool_timeout", "120");

  // 3. Test connection as sentinel_app before persisting .env updates
  const appClient = new PrismaClient({ datasources: { db: { url: nextUrl.toString() } } });
  const verify = await appClient.$queryRawUnsafe(
    `SELECT current_user AS usr, (SELECT count(*)::int FROM "SecurityEvent") AS unscoped_events, (SELECT count(*)::int FROM "Membership") AS unscoped_memberships`
  );
  await appClient.$disconnect();

  // 4. Write new pooled DATABASE_URL (keeping DIRECT_URL untouched for migrations)
  updateUrlInEnvFile(envPath, "DATABASE_URL", nextUrl.toString());
  if (fs.existsSync(envLocalPath)) {
    updateUrlInEnvFile(envLocalPath, "DATABASE_URL", nextUrl.toString());
  }

  console.log("Switched runtime DATABASE_URL to sentinel_app:", JSON.stringify(roleCheck));
  console.log("Unscoped query verification as sentinel_app:", JSON.stringify(verify));
}

main().catch((err) => {
  console.error("switch-to-sentinel-app failed:", String(err.message).replace(/postgresql:\/\/[^\s]+/gi, "***"));
  process.exit(1);
});
