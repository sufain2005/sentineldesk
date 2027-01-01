import { NextRequest, NextResponse } from "next/server";
import { verifyIngestionToken } from "@/lib/ingestion/credentials";
import { MAX_PAYLOAD_BYTES } from "@/lib/ingestion/validation";
import { normalizeToCommonEvent } from "@/lib/ingestion/common-event";
import { sanitizeMetadata } from "@/lib/ingestion/sanitization";
import { checkSourceIngestionQuota } from "@/lib/ingestion/rate-limit";
import { consumeRateLimitBucket, extractClientIp } from "@/lib/auth/db-rate-limit";
import { prisma, isDatabaseConnected, runWithTenant } from "@/lib/prisma";
import { memoryStore } from "@/lib/detection/memory-store";
import { evaluateBruteForceDetection, DETECTION_RULE_ID } from "@/lib/detection/engine";
import { getRegisteredDetectors } from "@/lib/detections/types";
import "@/lib/detections";
import { getTenantDetectionConfig } from "@/lib/detections/tenant-config";
import { getStateStore } from "@/lib/storage/state-store";
import { recordIngestionFailure, updateSourceHeartbeat } from "@/lib/health/monitoring";
import { scheduleEventEnrichment } from "@/lib/enrichment/provider";
import { safePublicError } from "@/lib/env";

export const dynamic = "force-dynamic";

const MAX_BATCH_EVENTS = 100;
const MAX_BATCH_BYTES = 512 * 1024; // 512 KB total request cap

/**
 * POST /api/events/batch
 * High-throughput batch telemetry ingestion (max 100 events per request).
 * Same write-only Bearer auth, per-event quota counting, per-event schema validation,
 * secret redaction, idempotency, detectors, and post-response enrichment.
 */
export async function POST(req: NextRequest) {
  const receivedAt = new Date();

  try {
    const contentLength = req.headers.get("content-length");
    if (contentLength && parseInt(contentLength, 10) > MAX_BATCH_BYTES) {
      recordIngestionFailure("org_acme_corp", "413");
      return NextResponse.json(
        { error: "PAYLOAD_TOO_LARGE", message: `Batch payload exceeds ${MAX_BATCH_BYTES} bytes.` },
        { status: 413 }
      );
    }

    const { guardPreAuthIpRateLimit, recordInvalidAuthAttempt, checkPreAuthDropFastOnly } =
      await import("@/lib/firewall/self-protect");
    const preAuthGuard = await guardPreAuthIpRateLimit(req, "events_batch", 120);
    if (preAuthGuard) return preAuthGuard;

    const authHeader = req.headers.get("authorization");
    if (!authHeader || !authHeader.startsWith("Bearer ")) {
      recordIngestionFailure("org_acme_corp", "401");
      return NextResponse.json(
        { error: "MISSING_BEARER_TOKEN", message: "Authorization: Bearer snt_ingest_... required." },
        { status: 401 }
      );
    }

    const bearerToken = authHeader.substring(7).trim();
    if (!bearerToken || bearerToken.length > 256) {
      recordIngestionFailure("org_acme_corp", "401");
      const cooldownRes = await recordInvalidAuthAttempt(req, "events_batch", 25);
      if (cooldownRes) return cooldownRes;
      return NextResponse.json(
        { error: "INVALID_INGESTION_CREDENTIAL", message: "Ingestion token is invalid, expired, or revoked." },
        { status: 401 }
      );
    }

    let source;
    try {
      source = await verifyIngestionToken(bearerToken);
    } catch {
      return NextResponse.json({ error: "SERVICE_UNAVAILABLE" }, { status: 503 });
    }
    if (!source) {
      recordIngestionFailure("org_acme_corp", "401");
      const cooldownRes = await recordInvalidAuthAttempt(req, "events_batch", 25);
      if (cooldownRes) return cooldownRes;
      return NextResponse.json(
        { error: "INVALID_INGESTION_CREDENTIAL", message: "Ingestion token is invalid, expired, or revoked." },
        { status: 401 }
      );
    }

    const callerDropRes = await checkPreAuthDropFastOnly(req, source.organisationId);
    if (callerDropRes) return callerDropRes;

    return await runWithTenant(source.organisationId, async () => {

    let parsedBody: unknown;
    try {
      const rawText = await req.text();
      if (Buffer.byteLength(rawText, "utf8") > MAX_BATCH_BYTES) {
        recordIngestionFailure(source.organisationId, "413");
        return NextResponse.json({ error: "PAYLOAD_TOO_LARGE" }, { status: 413 });
      }
      parsedBody = JSON.parse(rawText);
    } catch {
      recordIngestionFailure(source.organisationId, "400");
      return NextResponse.json({ error: "INVALID_JSON", message: "Malformed JSON payload." }, { status: 400 });
    }

    const rawEvents = Array.isArray(parsedBody)
      ? parsedBody
      : parsedBody && typeof parsedBody === "object" && Array.isArray((parsedBody as { events?: unknown }).events)
      ? (parsedBody as { events: unknown[] }).events
      : null;

    if (!rawEvents || rawEvents.length === 0) {
      recordIngestionFailure(source.organisationId, "400");
      return NextResponse.json(
        { error: "INVALID_BATCH", message: "Expected non-empty { events: [...] } array." },
        { status: 400 }
      );
    }

    if (rawEvents.length > MAX_BATCH_EVENTS) {
      recordIngestionFailure(source.organisationId, "400");
      return NextResponse.json(
        { error: "BATCH_LIMIT_EXCEEDED", message: `Maximum ${MAX_BATCH_EVENTS} events per batch.` },
        { status: 400 }
      );
    }

    // Count quota per event (DB-backed per ingestion key + per IP, plus in-memory compatibility)
    const clientIp = extractClientIp(req);
    const [keyBucket, ipBucket] = await Promise.all([
      consumeRateLimitBucket({
        key: `ingest:key:${source.organisationId}:${source.id}`,
        limit: 120,
        windowMs: 60 * 1000,
        units: rawEvents.length,
      }),
      consumeRateLimitBucket({
        key: `ingest:ip:${clientIp}`,
        limit: 300,
        windowMs: 60 * 1000,
        units: rawEvents.length,
      }),
    ]);

    let legacyAllowed = true;
    let legacyRemaining = 120;
    let legacyReset = 60;
    for (let i = 0; i < rawEvents.length; i++) {
      const q = checkSourceIngestionQuota(source.id);
      legacyAllowed = legacyAllowed && q.allowed;
      legacyRemaining = q.remaining;
      legacyReset = q.resetSeconds;
    }

    const allowed = legacyAllowed && keyBucket.allowed && ipBucket.allowed;
    const headers = {
      "X-RateLimit-Limit": "120",
      "X-RateLimit-Remaining": String(Math.min(legacyRemaining, keyBucket.remaining, ipBucket.remaining)),
      "X-RateLimit-Reset": String(Math.max(legacyReset, keyBucket.resetSeconds, ipBucket.resetSeconds)),
    };

    if (!allowed) {
      recordIngestionFailure(source.organisationId, "429");
      return NextResponse.json(
        {
          error: "SOURCE_QUOTA_EXCEEDED",
          message: "Batch exceeds ingestion rate limit quota (120 events/min per key).",
          retryAfterSeconds: Math.max(keyBucket.resetSeconds, ipBucket.resetSeconds),
        },
        { status: 429, headers }
      );
    }

    const dbConnected = await isDatabaseConnected();
    const [thresholds, stateStore] = await Promise.all([
      getTenantDetectionConfig(source.organisationId),
      getStateStore(),
    ]);
    const otherDetectors = getRegisteredDetectors().filter((d) => d.id !== DETECTION_RULE_ID);

    const accepted: Array<{ index: number; eventId: string; sourceEventId: string; status: string }> = [];
    const rejected: Array<{ index: number; errors: string[] }> = [];

    for (let i = 0; i < rawEvents.length; i++) {
      const item = rawEvents[i];
      if (Buffer.byteLength(JSON.stringify(item ?? {}), "utf8") > MAX_PAYLOAD_BYTES) {
        rejected.push({ index: i, errors: [`Event exceeds ${MAX_PAYLOAD_BYTES} bytes.`] });
        continue;
      }

      const norm = normalizeToCommonEvent(item);
      if (!norm.isValid || !norm.legacy || !norm.common) {
        rejected.push({ index: i, errors: norm.errors });
        continue;
      }

      const validData = norm.legacy;
      const common = norm.common;
      const sanitizedMetadata = validData.metadata
        ? (sanitizeMetadata(validData.metadata) as Record<string, unknown>)
        : undefined;

      let storedEventId = "";
      if (dbConnected) {
        try {
          const created = await prisma.securityEvent.create({
            data: {
              organisationId: source.organisationId,
              eventSourceId: source.id,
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
              httpMethod: common.http?.method ?? null,
              httpPath: common.http?.path ?? null,
              httpStatus: common.http?.status ?? null,
              geoCountry: common.geo?.country ?? null,
              asn: common.asn ?? null,
            },
          });
          storedEventId = created.id;
        } catch (err: any) {
          if (err?.code === "P2002") {
            accepted.push({
              index: i,
              eventId: validData.eventId,
              sourceEventId: validData.eventId,
              status: "DUPLICATE_IGNORED",
            });
            continue;
          }
          rejected.push({ index: i, errors: [safePublicError(err, "Persistence failure")] });
          continue;
        }
      } else {
        const fresh = await stateStore.acquireIdempotencyKey(`${source.id}:${validData.eventId}`);
        if (!fresh) {
          accepted.push({
            index: i,
            eventId: validData.eventId,
            sourceEventId: validData.eventId,
            status: "DUPLICATE_IGNORED",
          });
          continue;
        }
        storedEventId = `evt_batch_${Date.now()}_${i}`;
        memoryStore.addEvent({
          id: storedEventId,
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
          httpMethod: common.http?.method,
          httpPath: common.http?.path,
          httpStatus: common.http?.status,
          geoCountry: common.geo?.country,
          asn: common.asn,
        });
      }

      accepted.push({
        index: i,
        eventId: storedEventId,
        sourceEventId: validData.eventId,
        status: "INGESTED",
      });

      if (validData.eventType === "auth.login.failed") {
        await evaluateBruteForceDetection({
          organisationId: source.organisationId,
          eventSourceId: source.id,
          sourceName: source.name,
          account: validData.account,
          sourceIp: validData.sourceIp,
          occurredAt: validData.occurredAt,
          eventId: storedEventId,
        }).catch(() => {});
      }

      for (const detector of otherDetectors) {
        await detector
          .evaluate(
            {
              id: storedEventId,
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
              path: common.http?.path,
              method: common.http?.method,
              statusCode: common.http?.status,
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
          .catch(() => {});
      }

      // Non-blocking post-response enrichment
      scheduleEventEnrichment(source.organisationId, storedEventId, validData.sourceIp);
    }

    updateSourceHeartbeat(source.id, receivedAt);
    if (dbConnected) {
      prisma.eventSource
        .update({ where: { id: source.id }, data: { lastHeartbeat: receivedAt } })
        .catch(() => {});
    }

    return NextResponse.json(
      {
        success: true,
        acceptedCount: accepted.length,
        rejectedCount: rejected.length,
        accepted,
        rejected,
        receivedAt: receivedAt.toISOString(),
      },
      { status: accepted.length > 0 ? 201 : 400, headers }
    );
    });
  } catch (error) {
    return NextResponse.json(
      { error: safePublicError(error, "Batch ingestion error.") },
      { status: 500 }
    );
  }
}
