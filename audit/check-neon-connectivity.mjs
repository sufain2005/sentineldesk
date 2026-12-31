import fs from "fs";
import path from "path";
import { PrismaClient } from "@prisma/client";

function loadDotEnv() {
  const envPath = path.join(process.cwd(), ".env");
  if (!fs.existsSync(envPath)) return;
  for (const rawLine of fs.readFileSync(envPath, "utf8").split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const eq = line.indexOf("=");
    if (eq <= 0) continue;
    const key = line.slice(0, eq).trim();
    let val = line.slice(eq + 1).trim();
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      val = val.slice(1, -1);
    }
    process.env[key] = val;
  }
}

export function maskSecretText(text) {
  return String(text || "")
    .replace(/postgresql:\/\/[^@\s]+@[^\s"']+/gi, "postgresql://***:***@ep-***.<masked>.neon.tech/<db>")
    .replace(/postgres:\/\/[^@\s]+@[^\s"']+/gi, "postgres://***:***@ep-***.<masked>.neon.tech/<db>")
    .replace(/ep-[a-z0-9-]+(\.c-\d+)?\.[a-z0-9-]+\.aws\.neon\.tech/gi, "ep-***.<masked>.neon.tech")
    .replace(/ep-[a-z0-9-]+/gi, "ep-***");
}

async function checkEndpoint(label, url) {
  if (!url) {
    console.log(`${label}: MISSING`);
    return;
  }
  const client = new PrismaClient({ datasources: { db: { url } } });
  try {
    const rows = await client.$queryRawUnsafe(
      `SELECT current_database() AS db, current_user AS usr, version() AS ver`
    );
    const tables = await client.$queryRawUnsafe(
      `SELECT table_name FROM information_schema.tables WHERE table_schema = 'public' ORDER BY table_name`
    );
    const first = Array.isArray(rows) ? rows[0] : rows;
    console.log(
      `${label}: SUCCESS | db=${first?.db} | role=${first?.usr} | pg="${String(first?.ver || "").split(",")[0]}" | public_tables=${Array.isArray(tables) ? tables.length : 0}`
    );
    if (Array.isArray(tables) && tables.length > 0) {
      console.log(`  Existing tables: ${tables.map((t) => t.table_name).join(", ")}`);
    }
  } catch (err) {
    console.log(`${label}: FAILED -> ${maskSecretText(err?.message || err)}`);
  } finally {
    await client.$disconnect().catch(() => {});
  }
}

async function main() {
  loadDotEnv();
  await checkEndpoint("DATABASE_URL (pooled)", process.env.DATABASE_URL);
  await checkEndpoint("DIRECT_URL (direct)", process.env.DIRECT_URL);
}

main().catch((err) => {
  console.error("Connectivity check error:", maskSecretText(err?.message || err));
  process.exit(1);
});
