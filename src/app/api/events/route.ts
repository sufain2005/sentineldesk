import { secureRoute } from "@/lib/auth/secure-route";
import { NextRequest, NextResponse } from "next/server";
import { getTenantEvents } from "@/lib/tenant/scoped-queries";
import { verifyServerTenantMembership, TenantAccessDeniedError } from "@/lib/tenant/context";
import {
  requireSession,
  requireTenantScope,
  UnauthorizedError,
  ForbiddenError,
} from "@/lib/auth/permissions";
import { verifyIngestionToken } from "@/lib/ingestion/credentials";
import { validateIngestionPayload, MAX_PAYLOAD_BYTES } from "@/lib/ingestion/validation";
import { normalizeToCommonEvent } from "@/lib/ingestion/common-event";
import { scheduleEventEnrichment } from "@/lib/enrichment/provider";
import { sanitizeMetadata } from "@/lib/ingestion/sanitization";
import { checkSourceIngestionQuota } from "@/lib/ingestion/rate-limit";
import { consumeRateLimitBucket, extractClientIp } from "@/lib/auth/db-rate-limit";
import { prisma, isDatabaseConnected, runWithTenant } from "@/lib/prisma";
import { evaluateBruteForceDetection, DETECTION_RULE_ID } from "@/lib/detection/engine";
import { getRegisteredDetectors, evaluateRegisteredDetectors } from "@/lib/detections/types";
import "@/lib/detections";
import { getTenantDetectionConfig } from "@/lib/detections/tenant-config";
import { getStateStore } from "@/lib/storage/state-store";
import { memoryStore } from "@/lib/detection/memory-store";
import { recordIngestionFailure, updateSourceHeartbeat } from "@/lib/health/monitoring";
import { detectCanaryTokenPresentation } from "@/lib/firewall/decoys";
import {
  guardPreAuthIpRateLimit,
  recordInvalidAuthAttempt,
  checkPreAuthDropFastOnly,
} from "@/lib/firewall/self-protect";

export const dynamic = "force-dynamic";

// In-memory idempotency deduplication tracker for offline / demo mode
const memoryIngestedEventKeys = new Set<string>();

/**
 * GET /api/events
 * Authenticated dashboard explorer endpoint: fetches logs scoped to organisationId
 */
async function handleGET(req: NextRequest) {
  try {
    const ipGuard = await guardPreAuthIpRateLimit(req, "events_read", 120);
    if (ipGuard) return ipGuard;
    const session = await requireSession(req);
    const { searchParams } = new URL(req.url);
    const requestedOrgId = searchParams.get("orgId") || session.organisationId;
    const severity = searchParams.get("severity") || undefined;
    const source = searchParams.get("source") || undefined;
    const search = searchParams.get("search") || undefined;

    // Enforce strict tenant isolation against the verified session
    requireTenantScope(session, requestedOrgId);

    // Server-side membership verification
    await verifyServerTenantMembership(session.userId, session.organisationId);

    // Scoped query execution
    const data = await getTenantEvents(session.organisationId, { severity, source, search });

    return NextResponse.json({
      success: true,
      organisationId: session.organisationId,
      isLiveDatabase: data.isLiveDatabase,
      count: data.events.length,
      events: data.events,
    });
  } catch (error) {
    if (error instanceof UnauthorizedError) {
      return NextResponse.json(
        {
          success: false,
          error: "UNAUTHORIZED",
          message: error.message,
        },
        { status: 401 }
      );
    }

    if (error instanceof ForbiddenError || error instanceof TenantAccessDeniedError) {
      return NextResponse.json(
        {
          success: false,
          error: "FORBIDDEN_CROSS_TENANT_ACCESS",
          message: error.message,
        },
        { status: 403 }
      );
    }

    return NextResponse.json(
      { success: false, error: "Internal Server Error" },
      { status: 500 }
    );
  }
}

/**
 * POST /api/events
 * External Security Telemetry Ingestion API (Stage 4)
 * Authenticated via Write-Only Bearer Token
 */
export async function POST(req: NextRequest) {
  const receivedAt = new Date();

  try {
    // 1. Enforce Payload Size Limit (Max 64 KB)
    const contentLength = req.headers.get("content-length");
    if (contentLength && parseInt(contentLength, 10) > MAX_PAYLOAD_BYTES) {
      recordIngestionFailure("org_acme_corp", "413");
      return NextResponse.json(
        {
          error: "PAYLOAD_TOO_LARGE",
          message: `Payload exceeds maximum allowable size of ${MAX_PAYLOAD_BYTES} bytes (64 KB).`,
        },
        { status: 413 }
      );
    }

    // 2. Authenticate Bearer Ingestion Token (with pre-auth IP rate guard & invalid-auth cooldown)
    const preAuthGuard = await guardPreAuthIpRateLimit(req, "events", 300);
    if (preAuthGuard) {
      return preAuthGuard;
    }

    const authHeader = req.headers.get("authorization");
    if (!authHeader || !authHeader.startsWith("Bearer ")) {
      recordIngestionFailure("org_acme_corp", "401");
      return NextResponse.json(
        {
          error: "MISSING_BEARER_TOKEN",
          message:
            "Write-only Bearer token required in Authorization header (format: 'Authorization: Bearer snt_ingest_...').",
        },
        { status: 401 }
      );
    }

    const bearerToken = authHeader.substring(7).trim();
    if (!bearerToken || bearerToken.length > 256) {
      recordIngestionFailure("org_acme_corp", "401");
      const cooldownRes = await recordInvalidAuthAttempt(req, "events", 25);
      if (cooldownRes) return cooldownRes;
      return NextResponse.json(
        {
          error: "INVALID_INGESTION_CREDENTIAL",
          message: "Ingestion token is invalid, expired, or revoked.",
        },
        { status: 401 }
      );
    }

    let source;
    try {
      source = await verifyIngestionToken(bearerToken);
    } catch {
      return NextResponse.json(
        { error: "SERVICE_UNAVAILABLE", message: "Database temporarily unavailable; retry shortly." },
        { status: 503 }
      );
    }

    if (!source) {
      if (bearerToken.startsWith("snt_canary_") || bearerToken.startsWith("snt_honey_")) {
        await detectCanaryTokenPresentation({
          rawToken: bearerToken,
          sourceIp: extractClientIp(req),
          path: "/api/events",
        }).catch(() => {});
      }
      recordIngestionFailure("org_acme_corp", "401");
      const cooldownRes = await recordInvalidAuthAttempt(req, "events", 25);
      if (cooldownRes) return cooldownRes;
      return NextResponse.json(
        {
          error: "INVALID_INGESTION_CREDENTIAL",
          message: "Ingestion token is invalid, expired, or revoked.",
        },
        { status: 401 }
      );
    }

    const callerDropRes = await checkPreAuthDropFastOnly(req, source.organisationId);
    if (callerDropRes) {
      return callerDropRes;
    }

    return await runWithTenant(source.organisationId, async () => {

    // 3. Enforce Per-Source & Per-IP Ingestion Rate Quotas (DB-backed in Postgres mode, 120/min per key, 300/min per IP)
    const clientIp = extractClientIp(req);
    let keyBucket;
    let ipBucket;
    try {
      keyBucket = await consumeRateLimitBucket({
        key: `ingest:key:${source.organisationId}:${source.id}`,
        limit: 120,
        windowMs: 60 * 1000,
      });
      if (!keyBucket.allowed) {
        recordIngestionFailure(source.organisationId, "429");
        return NextResponse.json(
          {
            error: "SOURCE_QUOTA_EXCEEDED",
            message: "Event source exceeded ingestion rate limit. Retry shortly.",
            retryAfterSeconds: keyBucket.resetSeconds,
          },
          {
            status: 429,
            headers: {
              "X-RateLimit-Limit": String(keyBucket.limit),
              "X-RateLimit-Remaining": "0",
              "X-RateLimit-Reset": String(keyBucket.resetSeconds),
            },
          }
        );
      }
      ipBucket = await consumeRateLimitBucket({
        key: `ingest:ip:${clientIp}`,
        limit: 300,
        windowMs: 60 * 1000,
      });
    } catch {
      return NextResponse.json(
        { error: "SERVICE_UNAVAILABLE", message: "Database temporarily busy; retry shortly." },
        { status: 503 }
      );
    }
    const quota = checkSourceIngestionQuota(source.id);
    const allowed = quota.allowed && keyBucket.allowed && ipBucket.allowed;
    const remaining = Math.min(quota.remaining, keyBucket.remaining, ipBucket.remaining);
    const resetSeconds = Math.max(quota.resetSeconds, keyBucket.resetSeconds, ipBucket.resetSeconds);
    const headers = {
      "X-RateLimit-Limit": String(quota.limit),
      "X-RateLimit-Remaining": String(remaining),
      "X-RateLimit-Reset": String(resetSeconds),
    };

    if (!allowed) {
      recordIngestionFailure(source.organisationId, "429");
      return NextResponse.json(
        {
          error: "SOURCE_QUOTA_EXCEEDED",
          message: "Event source or IP exceeded ingestion rate limit. Retry shortly.",
          retryAfterSeconds: resetSeconds,
        },
        { status: 429, headers }
      );
    }

    // 4. Parse & Validate Payload Schema
    let rawBody;
    try {
      const reader = req.body?.getReader();
      const chunks: Uint8Array[] = [];
      let bytes = 0;
      if (reader) while (true) {
        const chunk = await reader.read();
        if (chunk.done) break;
        bytes += chunk.value.byteLength;
        if (bytes > MAX_PAYLOAD_BYTES) { await reader.cancel(); return NextResponse.json({error:"PAYLOAD_TOO_LARGE"}, {status:413}); }
        chunks.push(chunk.value);
      }
      rawBody = JSON.parse(Buffer.concat(chunks).toString("utf8"));
    } catch {
      recordIngestionFailure(source.organisationId, "400");
      return NextResponse.json(
        { error: "INVALID_JSON", message: "Malformed JSON payload." },
        { status: 400, headers }
      );
    }

    // Normalize classic, SDK, or v1 Common Event payloads without breaking existing events
    const normalized = normalizeToCommonEvent(rawBody);
    const validation = normalized.isValid && normalized.legacy
      ? { isValid: true, errors: [], data: normalized.legacy }
      : validateIngestionPayload(rawBody);
    if (!validation.isValid || !validation.data) {
      recordIngestionFailure(source.organisationId, "400");
      return NextResponse.json(
        {
          error: "SCHEMA_VALIDATION_FAILED",
          details: validation.errors,
        },
        { status: 400, headers }
      );
    }

    const validData = validation.data;
    const commonEvent = normalized.common;

    // 5. Redaction of Secrets and Sensitive Personal Data
    const sanitizedMetadata = validData.metadata
      ? (sanitizeMetadata(validData.metadata) as Record<string, unknown>)
      : undefined;

    // 6. Duplicate Prevention Check (Idempotency Key: sourceId + sourceEventId)
    const idempotencyKey = `${source.id}:${validData.eventId}`;
    const dbConnected = await isDatabaseConnected();

    if (dbConnected) {
      try {
        const createdEvent = await prisma.securityEvent.create({
          data: {
            organisationId: source.organisationId, // DERIVED FROM CREDENTIAL
            eventSourceId: source.id,             // DERIVED FROM CREDENTIAL
            sourceEventId: validData.eventId,
            occurredAt: validData.occurredAt,
            receivedAt,
            timestamp: validData.occurredAt,
            eventType: validData.eventType,
            account: validData.account,
            sourceIp: validData.sourceIp,
            severity: validData.severity,
            action: validData.action,
            userAgent: validData.userAgent,
            location: validData.location,
            metadata: sanitizedMetadata as any,
            httpMethod: commonEvent?.http?.method ?? null,
            httpPath: commonEvent?.http?.path ?? null,
            httpStatus: commonEvent?.http?.status ?? null,
            geoCountry: commonEvent?.geo?.country ?? null,
            asn: commonEvent?.asn ?? null,
          },
        });

        // Post-response non-blocking IP enrichment
        scheduleEventEnrichment(source.organisationId, createdEvent.id, validData.sourceIp);

        // Update in-memory health tracker (DB lastHeartbeat already refreshed via debounced token verification RPC)
        updateSourceHeartbeat(source.id, receivedAt);

        // Evaluate Brute-Force Alert Detection Engine (Stage 5) safely after event commit
        let detectionResult = null;
        if (validData.eventType === "auth.login.failed") {
          detectionResult = await evaluateBruteForceDetection({
            organisationId: source.organisationId,
            eventSourceId: source.id,
            sourceName: source.name,
            account: validData.account,
            sourceIp: validData.sourceIp,
            occurredAt: validData.occurredAt,
            eventId: createdEvent.id,
          }).catch((e) => {
            console.error("Detector brute-force error:", e);
            return null;
          });
        }

        // Evaluate Week 1 registered detectors (credential stuffing, scanner, injection, honeytokens)
        const [thresholds, stateStore] = await Promise.all([
          getTenantDetectionConfig(source.organisationId),
          getStateStore(),
        ]);
        const otherDetectors = getRegisteredDetectors().filter((d) => d.id !== DETECTION_RULE_ID);
        await Promise.all(
          otherDetectors.map((detector) =>
            detector
              .evaluate(
                {
                  id: createdEvent.id,
                  organisationId: source.organisationId,
                  eventSourceId: source.id,
                  sourceName: source.name,
                  eventType: validData.eventType,
                  account: validData.account,
                  sourceIp: validData.sourceIp,
                  severity: validData.severity,
                  action: validData.action,
                  occurredAt: validData.occurredAt,
                  userAgent: validData.userAgent,
                  path: typeof sanitizedMetadata?.path === "string" ? sanitizedMetadata.path : undefined,
                  method: typeof sanitizedMetadata?.method === "string" ? sanitizedMetadata.method : undefined,
                  statusCode: typeof sanitizedMetadata?.statusCode === "number" ? sanitizedMetadata.statusCode : undefined,
                  metadata: sanitizedMetadata,
                },
                {
                  organisationId: source.organisationId,
                  eventSourceId: source.id,
                  sourceName: source.name,
                  thresholds,
                  stateStore,
                }
              )
              .catch((e) => console.error(`Detector ${detector.id} error:`, e))
          )
        );

        const rawCanaryKey =
          typeof validData.metadata?.canaryToken === "string"
            ? validData.metadata.canaryToken
            : typeof validData.metadata?.honeytokenKey === "string"
            ? validData.metadata.honeytokenKey
            : typeof validData.metadata?.apiKey === "string"
            ? validData.metadata.apiKey
            : undefined;
        if (rawCanaryKey) {
          await detectCanaryTokenPresentation({
            rawToken: rawCanaryKey,
            organisationId: source.organisationId,
            sourceIp: validData.sourceIp,
            path: typeof sanitizedMetadata?.path === "string" ? sanitizedMetadata.path : "/api/events",
            eventSourceId: source.id,
            sourceName: source.name,
          }).catch(() => {});
        }

        return NextResponse.json(
          {
            success: true,
            status: "INGESTED",
            eventId: createdEvent.id,
            sourceEventId: validData.eventId,
            eventSource: source.name,
            organisationId: source.organisationId,
            occurredAt: validData.occurredAt.toISOString(),
            receivedAt: receivedAt.toISOString(),
            detection: detectionResult
              ? {
                  ruleId: detectionResult.ruleId,
                  thresholdCrossed: detectionResult.thresholdCrossed,
                  matchedEventsCount: detectionResult.matchedEventsCount,
                  action: detectionResult.action,
                  alertId: detectionResult.alertId ?? null,
                  reason: detectionResult.reason,
                }
              : undefined,
          },
          { status: 201, headers }
        );
      } catch (err: any) {
        // Handle Prisma Unique Constraint Violation (P2002 on eventSourceId_sourceEventId)
        if (err?.code === "P2002") {
          return NextResponse.json(
            {
              success: true,
              duplicate: true,
              status: "DUPLICATE_IGNORED",
              message: `Duplicate event detected. Event '${validData.eventId}' from source '${source.name}' was already ingested.`,
              sourceEventId: validData.eventId,
              receivedAt: receivedAt.toISOString(),
            },
            { status: 200, headers }
          );
        }
        if (err?.code === "P2024" || err?.code === "P1001") {
          return NextResponse.json(
            { error: "SERVICE_UNAVAILABLE", message: "Database connection pool busy; retry shortly." },
            { status: 503, headers }
          );
        }
        throw err;
      }
    }

    // In-memory demo mode idempotency check
    if (memoryIngestedEventKeys.has(idempotencyKey)) {
      return NextResponse.json(
        {
          success: true,
          duplicate: true,
          status: "DUPLICATE_IGNORED",
          message: `Duplicate event detected. Event '${validData.eventId}' from source '${source.name}' was already ingested (In-Memory).`,
          sourceEventId: validData.eventId,
          receivedAt: receivedAt.toISOString(),
        },
        { status: 200, headers }
      );
    }

    memoryIngestedEventKeys.add(idempotencyKey);

    // Save event into memory store
    const memEventId = `evt_mem_${Date.now()}_${Math.random().toString(36).substring(2, 6)}`;
    memoryStore.addEvent({
      id: memEventId,
      timestamp: validData.occurredAt.toISOString(),
      eventType: validData.eventType as any,
      eventSource: source.name,
      eventSourceId: source.id,
      sourceEventId: validData.eventId,
      organisationId: source.organisationId,
      account: validData.account,
      sourceIp: validData.sourceIp,
      severity: validData.severity,
      action: validData.action,
      userAgent: validData.userAgent,
      location: validData.location,
      metadata: sanitizedMetadata as any,
      occurredAt: validData.occurredAt,
      receivedAt,
    });

    // Update source telemetry heartbeat & post-response non-blocking enrichment
    updateSourceHeartbeat(source.id, receivedAt);
    scheduleEventEnrichment(source.organisationId, memEventId, validData.sourceIp);

    // Evaluate Brute-Force Alert Detection Engine in-memory (Stage 5)
    let detectionResult = null;
    if (validData.eventType === "auth.login.failed") {
      detectionResult = await evaluateBruteForceDetection({
        organisationId: source.organisationId,
        eventSourceId: source.id,
        sourceName: source.name,
        account: validData.account,
        sourceIp: validData.sourceIp,
        occurredAt: validData.occurredAt,
        eventId: memEventId,
      });
    }

    // Evaluate Week 1 registered detectors in-memory
    const [thresholds, stateStore] = await Promise.all([
      getTenantDetectionConfig(source.organisationId),
      getStateStore(),
    ]);
    const otherDetectors = getRegisteredDetectors().filter((d) => d.id !== DETECTION_RULE_ID);
    for (const detector of otherDetectors) {
      await detector
        .evaluate(
          {
            id: memEventId,
            organisationId: source.organisationId,
            eventSourceId: source.id,
            sourceName: source.name,
            eventType: validData.eventType,
            account: validData.account,
            sourceIp: validData.sourceIp,
            severity: validData.severity,
            action: validData.action,
            occurredAt: validData.occurredAt,
            userAgent: validData.userAgent,
            path: typeof sanitizedMetadata?.path === "string" ? sanitizedMetadata.path : undefined,
            method: typeof sanitizedMetadata?.method === "string" ? sanitizedMetadata.method : undefined,
            statusCode: typeof sanitizedMetadata?.statusCode === "number" ? sanitizedMetadata.statusCode : undefined,
            metadata: sanitizedMetadata,
          },
          {
            organisationId: source.organisationId,
            eventSourceId: source.id,
            sourceName: source.name,
            thresholds,
            stateStore,
          }
        )
        .catch((e) => console.error(`Detector ${detector.id} error:`, e));
    }

    const memCanaryKey =
      typeof validData.metadata?.canaryToken === "string"
        ? validData.metadata.canaryToken
        : typeof validData.metadata?.honeytokenKey === "string"
        ? validData.metadata.honeytokenKey
        : typeof validData.metadata?.apiKey === "string"
        ? validData.metadata.apiKey
        : undefined;
    if (memCanaryKey) {
      await detectCanaryTokenPresentation({
        rawToken: memCanaryKey,
        organisationId: source.organisationId,
        sourceIp: validData.sourceIp,
        path: typeof sanitizedMetadata?.path === "string" ? sanitizedMetadata.path : "/api/events",
        eventSourceId: source.id,
        sourceName: source.name,
      }).catch(() => {});
    }

    return NextResponse.json(
      {
        success: true,
        status: "INGESTED",
        eventId: memEventId,
        sourceEventId: validData.eventId,
        eventSource: source.name,
        organisationId: source.organisationId,
        occurredAt: validData.occurredAt.toISOString(),
        receivedAt: receivedAt.toISOString(),
        note: "Ingested into Sentinel Stream",
        detection: detectionResult
          ? {
              ruleId: detectionResult.ruleId,
              thresholdCrossed: detectionResult.thresholdCrossed,
              matchedEventsCount: detectionResult.matchedEventsCount,
              action: detectionResult.action,
              alertId: detectionResult.alertId ?? null,
              reason: detectionResult.reason,
            }
          : undefined,
      },
      { status: 201, headers }
    );
    });
  } catch (error) {
    console.error("Ingestion API error:", error);
    return NextResponse.json(
      { error: "INTERNAL_INGESTION_ERROR", message: "Failed to process security event." },
      { status: 500 }
    );
  }
}

export const GET = secureRoute(handleGET);
