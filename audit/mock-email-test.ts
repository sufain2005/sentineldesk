import fs from "fs";
import path from "path";
import https from "https";
import crypto from "crypto";
import { prisma, isDatabaseConnected } from "../src/lib/prisma";
import {
  dispatchAlertNotification,
  retryNotificationDelivery,
  setMockTransportFailure,
} from "../src/lib/notifications/dispatcher";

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

// Pure Node.js minimal ASN.1 DER builder for an ephemeral localhost self-signed X.509 cert (no external openssl binary required)
function derLen(len: number): Buffer {
  if (len < 128) return Buffer.from([len]);
  const bytes: number[] = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
function derTag(tag: number, content: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag]), derLen(content.length), content]);
}
function derSeq(...items: Buffer[]): Buffer {
  return derTag(0x30, Buffer.concat(items));
}
function derSet(...items: Buffer[]): Buffer {
  return derTag(0x31, Buffer.concat(items));
}
function derInt(val: Buffer): Buffer {
  const clean = val[0] & 0x80 ? Buffer.concat([Buffer.from([0]), val]) : val;
  return derTag(0x02, clean);
}
function derOid(parts: number[]): Buffer {
  const out = [parts[0] * 40 + parts[1]];
  for (let i = 2; i < parts.length; i++) {
    let v = parts[i];
    const tmp = [v & 0x7f];
    while ((v >>= 7) > 0) tmp.unshift((v & 0x7f) | 0x80);
    out.push(...tmp);
  }
  return derTag(0x06, Buffer.from(out));
}
function createSelfSignedCert(): { key: string; cert: string } {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("rsa", {
    modulusLength: 2048,
    publicKeyEncoding: { type: "spki", format: "der" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
  const sha256RsaAlg = derSeq(derOid([1, 2, 840, 113549, 1, 1, 11]), Buffer.from([0x05, 0x00]));
  const cn = derSeq(derSet(derSeq(derOid([2, 5, 4, 3]), derTag(0x0c, Buffer.from("127.0.0.1")))));
  const validity = derSeq(
    derTag(0x17, Buffer.from("260101000000Z")),
    derTag(0x17, Buffer.from("280101000000Z"))
  );
  const tbs = derSeq(
    derTag(0xa0, derInt(Buffer.from([2]))), // v3
    derInt(crypto.randomBytes(8)),
    sha256RsaAlg,
    cn,
    validity,
    cn,
    publicKey
  );
  const sig = crypto.sign("RSA-SHA256", tbs, privateKey);
  const certDer = derSeq(tbs, sha256RsaAlg, derTag(0x03, Buffer.concat([Buffer.from([0]), sig])));
  const b64 = certDer.toString("base64").match(/.{1,64}/g)!.join("\n");
  return {
    key: privateKey,
    cert: `-----BEGIN CERTIFICATE-----\n${b64}\n-----END CERTIFICATE-----\n`,
  };
}

async function main() {
  loadDotEnv();
  const dbConnected = await isDatabaseConnected();
  console.log("DB connected:", dbConnected);

  // Ensure an alert exists for FK if DB connected
  let alertId = "ALT-RETRY-01";
  if (dbConnected) {
    const existing = await prisma.securityAlert.findFirst({ where: { organisationId: "org_acme_corp" } });
    if (existing) {
      alertId = existing.id;
    } else {
      const created = await prisma.securityAlert.create({
        data: {
          id: "ALT-MOCK-EMAIL-01",
          organisationId: "org_acme_corp",
          title: "Mock Email Retry Test Alert",
          description: "Alert for Stage 8 Domain 5 verification",
          severity: "CRITICAL",
          status: "OPEN",
          detectionRule: "RULE_BURST",
          account: "admin@acme.corp",
          source: "auth-service",
          matchedEventsCount: 5,
        },
      });
      alertId = created.id;
    }
  }

  const testAlert = {
    id: alertId,
    title: "Brute Force Burst",
    severity: "CRITICAL" as const,
    detectionRule: "RULE_BURST",
    account: "admin@acme.corp",
    source: "auth-service",
    matchedEventsCount: 5,
  };

  // Phase 1: Confirm baseline failure WITHOUT EMAIL_GATEWAY_URL/TOKEN
  delete process.env.EMAIL_GATEWAY_URL;
  delete process.env.EMAIL_GATEWAY_TOKEN;
  setMockTransportFailure(true);
  const d1 = await dispatchAlertNotification(testAlert, "org_acme_corp");
  setMockTransportFailure(false);
  const r1 = await retryNotificationDelivery(d1!.id, "org_acme_corp", "usr_analyst_alex");
  console.log("BASELINE (missing EMAIL_GATEWAY_* env): status =", r1.status, "| errorReason =", r1.errorReason);

  // Phase 2: Start ephemeral local HTTPS mock email gateway and retry with env configured
  const { key, cert } = createSelfSignedCert();
  const receivedRequests: Array<{ auth?: string; body: unknown }> = [];
  const server = https.createServer({ key, cert }, (req, res) => {
    let raw = "";
    req.on("data", (c) => (raw += c));
    req.on("end", () => {
      try {
        receivedRequests.push({ auth: req.headers.authorization, body: JSON.parse(raw) });
      } catch {
        receivedRequests.push({ auth: req.headers.authorization, body: raw });
      }
      res.writeHead(202, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ accepted: true }));
    });
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  const port = typeof addr === "object" && addr ? addr.port : 0;

  process.env.EMAIL_GATEWAY_URL = `https://127.0.0.1:${port}/send`;
  process.env.EMAIL_GATEWAY_TOKEN = "mock_gateway_secret_2026";
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0"; // Self-signed local mock cert only

  setMockTransportFailure(true);
  const d2 = await dispatchAlertNotification(testAlert, "org_acme_corp");
  setMockTransportFailure(false);
  const r2 = await retryNotificationDelivery(d2!.id, "org_acme_corp", "usr_analyst_alex");

  console.log("WITH HTTPS MOCK GATEWAY: status =", r2.status, "| attempts =", r2.attempts, "| errorReason =", r2.errorReason);
  console.log("MOCK GATEWAY RECEIVED:", JSON.stringify(receivedRequests));

  server.close();
  if (dbConnected) {
    await prisma.notificationDelivery.deleteMany({ where: { id: { in: [d1!.id, d2!.id] } } }).catch(() => {});
  }
  await prisma.$disconnect().catch(() => {});
}

main().catch((err) => {
  console.error("Mock email test failed:", err);
  process.exit(1);
});
