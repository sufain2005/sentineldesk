/**
 * Express / Node Backend Example (copy into your Express server entrypoint)
 *
 * Required env vars:
 *   SENTINEL_URL="http://localhost:3000"
 *   SENTINEL_KEY="snt_ingest_..."
 *
 * Usage with `express`:
 *   import express from "express";
 *   import { registerSentinelFirewall } from "./express-app.example";
 *   const app = express();
 *   app.use(express.json());
 *   registerSentinelFirewall(app);
 */
import {
  createExpressFirewallGate,
  createExpressMiddleware,
  type ExpressGateRequestLike,
  type ExpressGateResponseLike,
  type ExpressNextFn,
} from "../src/express-middleware";

export interface MinimalExpressAppLike {
  use(
    fn: (
      req: ExpressGateRequestLike,
      res: ExpressGateResponseLike,
      next: ExpressNextFn
    ) => Promise<void> | void
  ): unknown;
}

export function registerSentinelFirewall(
  app: MinimalExpressAppLike,
  options: { challengeMode?: "redirect" | "embedded"; includeDecoy?: boolean } = {}
): void {
  // 1. Adaptive Firewall Gate: decide (1s timeout, 30-60s cache, fail-open),
  //    challenge redirect or /__sentinel/challenge embedded flow, pass-token cookie,
  //    tarpit, block/drop-fast, and decoy payloads.
  app.use(
    createExpressFirewallGate({
      challengeMode: options.challengeMode ?? "embedded",
      includeDecoy: options.includeDecoy ?? true,
    })
  );

  // 2. Telemetry collector: blocklist fallback + async status/probe reporting
  app.use(createExpressMiddleware());
}
