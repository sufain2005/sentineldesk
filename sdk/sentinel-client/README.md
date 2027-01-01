# `@sentineldesk/client` — Server-Side Connector SDK

Lightweight, zero-dependency, fail-open telemetry client for sending security events from your Next.js / Node.js backend to **Sentinel Desk**.

## Environment Setup

```env
SENTINEL_URL="http://localhost:3000"
SENTINEL_KEY="snt_ingest_your_write_only_key"
```

## 5-Line Setup

```ts
import { sendEvent } from "@sentineldesk/client";

await sendEvent({
  type: "auth.login.failed",
  outcome: "BLOCKED",
  ip: req.headers.get("x-forwarded-for") || "127.0.0.1",
  userId: email,
});
```

## Next.js Middleware Helper

```ts
import { createSentinelMiddleware } from "@sentineldesk/client/src/nextjs-middleware";

const reportToSentinel = createSentinelMiddleware();
// Inside middleware after computing response:
void reportToSentinel(req, response);
```

- **Fail-open:** 1.5s timeout (`AbortController`) with exponential backoff retries; never crashes your app if Sentinel is unreachable.
- **Server-side only:** Throws if imported in browser code and never logs `SENTINEL_KEY`.

## Batch Ingestion (`sendBatch`)

```ts
import { SentinelClient } from "@sentineldesk/client";

const client = new SentinelClient();
await client.sendBatch([
  { type: "auth.login.failed", outcome: "BLOCKED", ip: "203.0.113.10", userId: "a@example.com" },
  { type: "http.scan.probe", outcome: "BLOCKED", ip: "203.0.113.10", path: "/.env", statusCode: 404 },
]);
```

## Cached Blocklist Enforcement (`isBlocked` + Middleware)

```ts
// Next.js middleware (middleware.ts)
import { NextResponse, type NextRequest } from "next/server";
import {
  createSentinelMiddleware,
  createNextBlocklistGuard,
} from "@sentineldesk/client/src/nextjs-middleware";

const reportToSentinel = createSentinelMiddleware();
const isRequestBlocked = createNextBlocklistGuard();

export async function middleware(req: NextRequest) {
  if (await isRequestBlocked(req)) {
    return NextResponse.json({ error: "Access denied" }, { status: 403 });
  }
  const res = NextResponse.next();
  void reportToSentinel(req, res);
  return res;
}
```

### Express.js Backend Example

```ts
import express from "express";
import { createExpressMiddleware } from "@sentineldesk/client/src/express-middleware";

const app = express();
app.use(createExpressMiddleware());
```

## Adaptive Firewall Gate (`gate`)

Protects Next.js / Express routes using Sentinel Desk's `/api/firewall/decide` with:
- **1 s strict timeout** and **fail-open** guarantees (never locks real customers out if Sentinel is offline)
- **30–60 s in-memory decision caching** per IP + UA + path + pass-token fingerprint
- **Zero secret/key logging** (API key kept strictly server-side)
- **Redirect or Embedded challenge support** (`?fw_pass=...`, `x-sentinel-pass`, or `sentinel_fw_pass` HttpOnly cookie)

### Direct `gate(request)` Usage

```ts
import { gate } from "@sentineldesk/client";

const decision = await gate(req); // { action: "allow" | "challenge" | "block" | "tarpit", ... }
if (decision.action === "challenge" && decision.redirectUrl) {
  return Response.redirect(decision.redirectUrl, 302);
}
```

### Next.js Firewall Gate (`middleware.ts`)

See runnable example in `examples/nextjs-middleware.example.ts`:

```ts
import { NextResponse, type NextRequest } from "next/server";
import { createNextFirewallGate } from "@sentineldesk/client/src/nextjs-middleware";

const evaluateGate = createNextFirewallGate({
  challengeMode: "redirect", // or "embedded" (serves /__sentinel/challenge)
  includeDecoy: true,
});

export async function middleware(req: NextRequest) {
  const gateRes = await evaluateGate(req);
  if (gateRes.handled) {
    if (gateRes.redirectLocation) {
      return NextResponse.redirect(gateRes.redirectLocation, { status: gateRes.status, headers: gateRes.headers });
    }
    return new NextResponse(gateRes.body, { status: gateRes.status, headers: gateRes.headers });
  }
  const res = NextResponse.next();
  if (gateRes.setCookieHeader) {
    res.headers.append("Set-Cookie", gateRes.setCookieHeader);
  }
  return res;
}
```

### Express Adaptive Firewall Gate + Embedded Challenge Handler

See runnable example in `examples/express-app.example.ts`:

```ts
import express from "express";
import { createExpressFirewallGate } from "@sentineldesk/client/src/express-middleware";

const app = express();
app.use(express.json());
app.use(createExpressFirewallGate({ challengeMode: "embedded", includeDecoy: true }));
```

### Local Demo Site (`localhost:3001` -> `localhost:3000`)

```powershell
$env:SENTINEL_URL='http://localhost:3000'
$env:SENTINEL_KEY='snt_ingest_...'
npm run demo:site
```
