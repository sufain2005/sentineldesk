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
