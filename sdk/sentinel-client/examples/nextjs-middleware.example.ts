/**
 * Next.js Middleware Example (copy to middleware.ts in your Next.js app)
 *
 * Required env vars in your monitored website:
 *   SENTINEL_URL="http://localhost:3000"
 *   SENTINEL_KEY="snt_ingest_..."
 */
import { NextResponse, type NextRequest } from "next/server";
import {
  createNextFirewallGate,
  createSentinelMiddleware,
} from "../src/nextjs-middleware";

const evaluateGate = createNextFirewallGate({
  challengeMode: "redirect", // Use "embedded" to render challenges under /__sentinel/challenge
  includeDecoy: true,
});

const reportToSentinel = createSentinelMiddleware();

export async function middleware(req: NextRequest) {
  // Skip Next.js static assets
  if (req.nextUrl.pathname.startsWith("/_next/")) {
    return NextResponse.next();
  }

  const gateOutcome = await evaluateGate(req);

  if (gateOutcome.handled) {
    if (gateOutcome.redirectLocation) {
      return NextResponse.redirect(gateOutcome.redirectLocation, {
        status: gateOutcome.status,
        headers: gateOutcome.headers,
      });
    }
    return new NextResponse(gateOutcome.body, {
      status: gateOutcome.status,
      headers: gateOutcome.headers,
    });
  }

  const response = NextResponse.next();
  if (gateOutcome.setCookieHeader) {
    response.headers.append("Set-Cookie", gateOutcome.setCookieHeader);
  }

  // Also report 401/403/404/429/500 & sensitive path telemetry asynchronously
  void reportToSentinel(req, response);
  return response;
}
