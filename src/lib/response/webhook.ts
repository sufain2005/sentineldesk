import crypto from "crypto";
import { validateWebhookUrl } from "@/lib/notifications/webhook-validator";
import { sanitizeLogText } from "@/lib/security/xss-sanitizer";

export interface WebhookDispatchInput {
  url: string;
  eventType: "sentinel.revoke_sessions" | "sentinel.notify";
  organisationId: string;
  actionId: string;
  target: string;
  alertId?: string | null;
  summary: string;
  metadata?: Record<string, unknown>;
}

export interface WebhookDispatchResult {
  ok: boolean;
  sanitizedUrl?: string;
  statusCode?: number;
  signatureHeader?: string;
  timestampHeader?: string;
  error?: string;
  blockedBySsrf?: boolean;
}

function getWebhookSigningSecret(): string {
  return (
    process.env.RESPONSE_WEBHOOK_SECRET ||
    process.env.AUTH_SECRET ||
    "sentinel-local-dev-webhook-hmac-key"
  );
}

/**
 * Signs a canonical webhook body using HMAC-SHA256 over `<unixTs>.<body>`.
 */
export function signWebhookPayload(
  payloadJson: string,
  timestampSec = Math.floor(Date.now() / 1000)
): { signatureHeader: string; timestampHeader: string } {
  const secret = getWebhookSigningSecret();
  const signedContent = `${timestampSec}.${payloadJson}`;
  const hmac = crypto.createHmac("sha256", secret).update(signedContent).digest("hex");
  return {
    signatureHeader: `sha256=${hmac}`,
    timestampHeader: String(timestampSec),
  };
}

/**
 * Verifies an incoming Sentinel Desk webhook signature (useful for monitored apps & tests).
 */
export function verifyWebhookSignature(
  payloadJson: string,
  timestampHeader: string,
  signatureHeader: string,
  maxAgeSec = 300
): boolean {
  const ts = Number(timestampHeader);
  if (!Number.isFinite(ts)) return false;
  if (Math.abs(Math.floor(Date.now() / 1000) - ts) > maxAgeSec) return false;

  const expected = signWebhookPayload(payloadJson, ts).signatureHeader;
  const a = Buffer.from(expected, "utf8");
  const b = Buffer.from(signatureHeader, "utf8");
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

/**
 * Validates destination URL via SSRF validator, builds a Slack/Discord/generic-compatible
 * minimal sanitized payload, signs with HMAC-SHA256 + timestamp, and sends POST.
 */
export async function deliverSignedWebhook(
  input: WebhookDispatchInput
): Promise<WebhookDispatchResult> {
  const validation = validateWebhookUrl(input.url);
  if (!validation.isValid || !validation.sanitizedUrl) {
    return {
      ok: false,
      blockedBySsrf: true,
      error: validation.error || "Webhook URL rejected by SSRF validator",
    };
  }

  const safeTarget = sanitizeLogText(input.target).safeDisplay.slice(0, 160);
  const safeSummary = sanitizeLogText(input.summary).safeDisplay.slice(0, 400);
  const textLine = `[Sentinel Desk] ${input.eventType} | target=${safeTarget} | ${safeSummary}`;

  const body = {
    schema: "sentinel.soar.webhook.v1",
    eventType: input.eventType,
    organisationId: input.organisationId,
    actionId: input.actionId,
    alertId: input.alertId ?? null,
    target: safeTarget,
    summary: safeSummary,
    // Compatibility fields for Slack, Discord, and Telegram/generic receivers
    text: textLine,
    content: textLine,
    issuedAt: new Date().toISOString(),
    metadata: input.metadata || {},
  };

  const payloadJson = JSON.stringify(body);
  const { signatureHeader, timestampHeader } = signWebhookPayload(payloadJson);

  // Skip real network call in explicit local mock-webhook test mode
  if (process.env.SENTINEL_WEBHOOK_DRY_TRANSPORT === "true") {
    return {
      ok: true,
      sanitizedUrl: validation.sanitizedUrl,
      statusCode: 200,
      signatureHeader,
      timestampHeader,
    };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 3000);

  try {
    const res = await fetch(validation.sanitizedUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "User-Agent": "SentinelDesk-SOAR-Webhook/1.0",
        "X-Sentinel-Event": input.eventType,
        "X-Sentinel-Timestamp": timestampHeader,
        "X-Sentinel-Signature": signatureHeader,
      },
      body: payloadJson,
      signal: controller.signal,
    });
    clearTimeout(timer);

    if (!res.ok) {
      return {
        ok: false,
        sanitizedUrl: validation.sanitizedUrl,
        statusCode: res.status,
        signatureHeader,
        timestampHeader,
        error: `Webhook endpoint returned HTTP ${res.status}`,
      };
    }

    return {
      ok: true,
      sanitizedUrl: validation.sanitizedUrl,
      statusCode: res.status,
      signatureHeader,
      timestampHeader,
    };
  } catch (err) {
    clearTimeout(timer);
    return {
      ok: false,
      sanitizedUrl: validation.sanitizedUrl,
      signatureHeader,
      timestampHeader,
      error: err instanceof Error ? err.message : "Webhook transport failed",
    };
  }
}

/**
 * Low-level signed POST helper used by NotificationDelivery queue retries for channel="WEBHOOK".
 */
export async function retryRawSignedWebhook(params: {
  url: string;
  eventType?: "sentinel.revoke_sessions" | "sentinel.notify";
  payloadJson: string;
}): Promise<WebhookDispatchResult> {
  const validation = validateWebhookUrl(params.url);
  if (!validation.isValid || !validation.sanitizedUrl) {
    return {
      ok: false,
      blockedBySsrf: true,
      error: validation.error || "Webhook URL rejected by SSRF validator",
    };
  }

  const { signatureHeader, timestampHeader } = signWebhookPayload(params.payloadJson);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 3000);

  try {
    const res = await fetch(validation.sanitizedUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "User-Agent": "SentinelDesk-SOAR-Webhook/1.0",
        "X-Sentinel-Event": params.eventType || "sentinel.notify",
        "X-Sentinel-Timestamp": timestampHeader,
        "X-Sentinel-Signature": signatureHeader,
      },
      body: params.payloadJson,
      signal: controller.signal,
    });
    clearTimeout(timer);
    return res.ok
      ? { ok: true, sanitizedUrl: validation.sanitizedUrl, statusCode: res.status, signatureHeader, timestampHeader }
      : { ok: false, sanitizedUrl: validation.sanitizedUrl, statusCode: res.status, error: `HTTP ${res.status}` };
  } catch (err) {
    clearTimeout(timer);
    return {
      ok: false,
      sanitizedUrl: validation.sanitizedUrl,
      error: err instanceof Error ? err.message : "Webhook retry failed",
    };
  }
}
