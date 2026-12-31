import fs from "fs";
import path from "path";
import crypto from "crypto";
import { PrismaClient } from "@prisma/client";

function loadDotEnv() {
  for (const rawLine of fs.readFileSync(path.join(process.cwd(), ".env"), "utf8").split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const eq = line.indexOf("=");
    if (eq <= 0) continue;
    const k = line.slice(0, eq).trim();
    const v = line.slice(eq + 1).trim().replace(/^"(.*)"$/, "$1").replace(/^'(.*)'$/, "$1");
    process.env[k] = v;
  }
}

async function main() {
  loadDotEnv();
  const admin = new PrismaClient({ datasources: { db: { url: process.env.DIRECT_URL } } });
  const testPass = "SntApp_" + crypto.randomBytes(16).toString("hex");
  await admin.$executeRawUnsafe(
    `ALTER ROLE sentinel_app WITH LOGIN PASSWORD '${testPass}'`
  );
  await admin.$disconnect();

  const u = new URL(process.env.DATABASE_URL);
  u.username = "sentinel_app";
  u.password = testPass;

  const app = new PrismaClient({ datasources: { db: { url: u.toString() } } });
  const r = await app.$queryRawUnsafe(`SELECT current_user AS usr, count(*)::int AS org_count FROM "Organisation"`);
  const ev = await app.$queryRawUnsafe(`SELECT count(*)::int AS evt_no_ctx FROM "SecurityEvent"`);
  console.log("sentinel_app pooled login OK:", JSON.stringify(r), "| unscoped SecurityEvent:", JSON.stringify(ev));
  await app.$disconnect();
}

main().catch((e) => {
  console.error("ROLE TEST ERR:", String(e.message).replace(/postgresql:\/\/[^\s]+/gi, "***"));
  process.exit(1);
});
