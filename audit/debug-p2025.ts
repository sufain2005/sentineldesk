import fs from "fs";
import path from "path";
import { prisma, runWithTenant, withTenantTransaction } from "../src/lib/prisma";

function loadDotEnv() {
  for (const rawLine of fs.readFileSync(path.join(process.cwd(), ".env"), "utf8").split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const eq = line.indexOf("=");
    if (eq <= 0) continue;
    process.env[line.slice(0, eq).trim()] = line.slice(eq + 1).trim().replace(/^"(.*)"$/, "$1");
  }
}

async function main() {
  loadDotEnv();
  const row = await runWithTenant("org_acme_corp", () =>
    prisma.notificationDelivery.findFirst({ where: { organisationId: "org_acme_corp" } })
  );
  console.log("Found row:", row?.id, "status:", row?.status);
  if (!row) return;

  try {
    const u1 = await runWithTenant("org_acme_corp", () =>
      prisma.notificationDelivery.update({
        where: { id: row.id },
        data: { errorReason: "test_runWithTenant" },
      })
    );
    console.log("runWithTenant update OK:", u1.id);
  } catch (e: any) {
    console.log("runWithTenant update ERR:", e.code, e.message.split("\n").slice(-2).join(" "));
  }

  try {
    const u2 = await withTenantTransaction("org_acme_corp", (tx) =>
      tx.notificationDelivery.update({
        where: { id: row.id },
        data: { errorReason: "test_withTenantTx" },
      })
    );
    console.log("withTenantTransaction update OK:", u2.id);
  } catch (e: any) {
    console.log("withTenantTransaction update ERR:", e.code, e.message);
  }

  await prisma.$disconnect();
}

main();
