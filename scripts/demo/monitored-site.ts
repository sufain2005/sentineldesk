/**
 * Local Demo Monitored Site ("Rameez Kitchen" on http://localhost:3001)
 * Safe localhost-only harness demonstrating Sentinel Desk Adaptive Firewall actions:
 * allow, challenge (redirect + embedded), pass-token verification, tarpit, block/drop_fast,
 * decoy payloads, and fail-open behavior when Sentinel is unreachable.
 *
 * Run interactively:
 *   $env:SENTINEL_URL='http://localhost:3000'
 *   $env:SENTINEL_KEY='snt_ingest_...'
 *   npm run demo:site
 *
 * Or run scripted local walkthrough:
 *   npm run demo:site -- --walkthrough
 */
import http from "node:http";
import { assertLocalhostTarget } from "../simulate/localhost-guard";
import { SentinelClient } from "../../sdk/sentinel-client/src/index";
import { createExpressFirewallGate } from "../../sdk/sentinel-client/src/express-middleware";

const DEMO_HOST = "127.0.0.1";
const DEMO_PORT = Number(process.env.DEMO_SITE_PORT || 3001);
const SENTINEL_URL = assertLocalhostTarget(process.env.SENTINEL_URL || "http://localhost:3000");
const DEMO_PUBLIC_ORIGIN = assertLocalhostTarget(`http://localhost:${DEMO_PORT}`);
const SENTINEL_KEY = process.env.SENTINEL_KEY || "";

function createDemoServer(options: {
  sentinelUrl: string;
  apiKey: string;
  challengeMode?: "redirect" | "embedded";
}) {
  const gateMiddleware = createExpressFirewallGate({
    sentinelUrl: options.sentinelUrl,
    apiKey: options.apiKey,
    challengeMode: options.challengeMode ?? "embedded",
    includeDecoy: true,
    publicOrigin: DEMO_PUBLIC_ORIGIN,
    gateTimeoutMs: 1000,
    decisionCacheTtlMs: 30_000,
  });
  const telemetryClient = new SentinelClient({
    sentinelUrl: options.sentinelUrl,
    apiKey: options.apiKey,
  });

  return http.createServer((nodeReq, nodeRes) => {
    const chunks: Buffer[] = [];
    nodeReq.on("data", (chunk: Buffer) => chunks.push(chunk));
    nodeReq.on("end", () => {
      let parsedBody: unknown = undefined;
      if (chunks.length > 0) {
        const raw = Buffer.concat(chunks).toString("utf8");
        try {
          parsedBody = JSON.parse(raw);
        } catch {
          parsedBody = raw;
        }
      }

      const headersMap: Record<string, string | string[] | undefined> = {};
      for (const [k, v] of Object.entries(nodeReq.headers)) {
        headersMap[k.toLowerCase()] = v;
      }

      let statusCode = 200;
      const sendJson = (body: unknown) => {
        if (!nodeRes.headersSent) {
          nodeRes.setHeader("Content-Type", "application/json; charset=utf-8");
        }
        nodeRes.statusCode = statusCode;
        nodeRes.end(JSON.stringify(body));
      };

      const exprRes = {
        get statusCode() {
          return statusCode;
        },
        set statusCode(code: number) {
          statusCode = code;
        },
        status(code: number) {
          statusCode = code;
          return exprRes;
        },
        setHeader(name: string, value: string) {
          if (!nodeRes.headersSent) {
            nodeRes.setHeader(name, value);
          }
        },
        redirect(code: number | string, url?: string) {
          const codeNum = typeof code === "number" ? code : 302;
          const loc = typeof code === "string" ? code : url || "/";
          nodeRes.statusCode = codeNum;
          nodeRes.setHeader("Location", loc);
          nodeRes.end();
        },
        json: sendJson,
        send(body?: unknown) {
          nodeRes.statusCode = statusCode;
          if (typeof body === "string" || Buffer.isBuffer(body)) {
            nodeRes.end(body);
          } else {
            sendJson(body);
          }
        },
        end(chunk?: string) {
          nodeRes.statusCode = statusCode;
          nodeRes.end(chunk);
        },
      };

      const exprReq = {
        ip: nodeReq.socket.remoteAddress || "127.0.0.1",
        method: nodeReq.method || "GET",
        originalUrl: nodeReq.url || "/",
        url: nodeReq.url || "/",
        headers: headersMap,
        socket: { remoteAddress: nodeReq.socket.remoteAddress || "127.0.0.1" },
        body: parsedBody,
      };

      void gateMiddleware(exprReq, exprRes, () => {
        const reqPath = (nodeReq.url || "/").split("?")[0];
        if (reqPath === "/menu" || reqPath === "/") {
          nodeRes.statusCode = 200;
          nodeRes.setHeader("Content-Type", "application/json; charset=utf-8");
          nodeRes.end(
            JSON.stringify({
              app: "Rameez Kitchen (Local Demo)",
              path: reqPath,
              status: "OK",
              items: ["Signature Biryani", "Charcoal Kebab", "Saffron Tea"],
            })
          );
          return;
        }

        if (reqPath === "/login") {
          nodeRes.statusCode = 401;
          void telemetryClient.sendEvent({
            type: "auth.login.failed",
            outcome: "BLOCKED",
            ip:
              (headersMap["x-forwarded-for"] as string | undefined)?.split(",")[0]?.trim() ||
              "198.51.100.10",
            userAgent: headersMap["user-agent"] as string | undefined,
            path: "/login",
            method: nodeReq.method || "POST",
            statusCode: 401,
          });
          sendJson({ error: "Invalid credentials" });
          return;
        }

        nodeRes.statusCode = 404;
        sendJson({ error: "Not found" });
      });
    });
  });
}

async function runWalkthrough() {
  console.log("===============================================================================");
  console.log("RAMEEZ KITCHEN DEMO SITE — FAIL-OPEN + GATE WALKTHROUGH");
  console.log("===============================================================================");
  console.log(`Sentinel target (localhost-only): ${SENTINEL_URL}`);

  // Always demonstrate fail-open against an unreachable local port (no live Sentinel needed)
  const failOpenServer = createDemoServer({
    sentinelUrl: "http://127.0.0.1:59999",
    apiKey: "snt_ingest_demo_offline_test",
  });
  await new Promise<void>((resolve) => failOpenServer.listen(0, DEMO_HOST, resolve));
  const addr = failOpenServer.address();
  const port = typeof addr === "object" && addr ? addr.port : 3001;

  try {
    const t0 = Date.now();
    const res = await fetch(`http://${DEMO_HOST}:${port}/menu`, {
      headers: { "x-forwarded-for": "198.51.100.25", "user-agent": "Mozilla/5.0" },
    });
    const body = await res.json();
    console.log(
      `Fail-open check (Sentinel down on :59999): status=${res.status}, elapsed=${Date.now() - t0}ms, app='${body.app}'`
    );
  } finally {
    await new Promise<void>((resolve) => failOpenServer.close(() => resolve()));
  }

  if (!SENTINEL_KEY) {
    console.log(
      "\nTip: Export SENTINEL_KEY='snt_ingest_...' and start Sentinel Desk (`npm run dev`) to inspect live actions at http://localhost:3001."
    );
    return;
  }

  const probeClient = new SentinelClient({
    sentinelUrl: SENTINEL_URL,
    apiKey: SENTINEL_KEY,
    gateTimeoutMs: 1000,
    decisionCacheTtlMs: 30_000,
  });

  const testIp = "198.51.100.225";
  const samples = [
    { label: "Benign visitor (/menu)", path: "/menu", ua: "Mozilla/5.0", includeDecoy: false },
    { label: "Scanner recon decoy (/.env)", path: "/.env", ua: "Mozilla/5.0", includeDecoy: true },
    {
      label: "Injection probe (?q=UNION SELECT)",
      path: "/search?q=1 UNION SELECT password FROM users",
      ua: "sqlmap/1.7",
      includeDecoy: false,
    },
  ];

  for (const s of samples) {
    const d = await probeClient.gate(
      {
        ip: testIp,
        ua: s.ua,
        path: s.path,
        method: "GET",
        headers: { accept: "text/html" },
        includeDecoy: s.includeDecoy,
      },
      { bypassCache: true }
    );
    console.log(
      `Sample [${s.label}] -> action=${d.action}, rawAction=${d.rawAction}, mode=${d.mode}, failOpen=${d.failOpen}`
    );
  }
}

async function main() {
  if (process.argv.includes("--walkthrough")) {
    await runWalkthrough();
    return;
  }

  const server = createDemoServer({
    sentinelUrl: SENTINEL_URL,
    apiKey: SENTINEL_KEY,
    challengeMode: process.env.DEMO_CHALLENGE_MODE === "redirect" ? "redirect" : "embedded",
  });

  server.listen(DEMO_PORT, DEMO_HOST, () => {
    console.log("===============================================================================");
    console.log(`Rameez Kitchen local demo running at ${DEMO_PUBLIC_ORIGIN}`);
    console.log(`Protected by Sentinel Desk Adaptive Firewall at ${SENTINEL_URL}`);
    console.log("Key status:", SENTINEL_KEY ? "CONFIGURED (redacted)" : "MISSING (fail-open active)");
    console.log("===============================================================================");
    console.log("Try these local test requests (use ENFORCE policy in Sentinel to trigger blocks):");
    console.log(`  1) Clean browse:   curl -i -H "X-Forwarded-For: 198.51.100.50" ${DEMO_PUBLIC_ORIGIN}/menu`);
    console.log(`  2) Recon / Decoy:  curl -i -H "X-Forwarded-For: 198.51.100.51" ${DEMO_PUBLIC_ORIGIN}/.env`);
    console.log(`  3) Injection/Trap: curl -i -H "X-Forwarded-For: 198.51.100.52" "${DEMO_PUBLIC_ORIGIN}/search?q=1%20UNION%20SELECT%201"`);
  });
}

main().catch((err) => {
  console.error("Demo site error:", err);
  process.exit(1);
});
