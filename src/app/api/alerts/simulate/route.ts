import { secureRoute } from "@/lib/auth/secure-route";
import { NextRequest, NextResponse } from "next/server";
import { evaluateBruteForceDetection } from "@/lib/detection/engine";
import { memoryStore } from "@/lib/detection/memory-store";
import { isDatabaseConnected, prisma } from "@/lib/prisma";
import { verifyServerTenantMembership } from "@/lib/tenant/context";

export const dynamic = "force-dynamic";

/**
 * POST /api/alerts/simulate
 *
 * Threat simulation utility for Stage 5:
 * Simulates rapid failed logins targeting a specific account and source
 * to demonstrate the sliding-window threshold detection and single-open-alert de-duplication.
 */
async function handlePOST(req: NextRequest) {
  try {
    const body = await req.json();
    const {
      orgId = "org_acme_corp",
      account = "admin@sentineldesk.internal",
      sourceName = "auth-service",
      burstCount = 5,
      action = "simulate",
      userId = "usr_analyst_alex",
    } = body;

    // Verify tenant membership
    await verifyServerTenantMembership(userId, orgId);

    // Support resetting demo state
    if (action === "reset") {
      memoryStore.resetForTesting();
      return NextResponse.json({
        success: true,
        message: "Memory telemetry and alerts store reset to default seed state.",
      });
    }

    const dbConnected = await isDatabaseConnected();
    const results = [];
    const now = Date.now();

    // Source ID lookup/fallback
    const sourceId = sourceName === "auth-service" ? "src_acme_auth" : `src_${sourceName}`;

    for (let i = 0; i < burstCount; i++) {
      // Space events 5 seconds apart within the last 60 seconds
      const occurredAt = new Date(now - (burstCount - i) * 5000);
      const eventId = `sim_evt_${Date.now()}_${i + 1}`;
      const sourceEventId = `sim-uuid-${Date.now()}-${i + 1}`;

      if (dbConnected) {
        // Find or use eventSource
        const eventSource = await prisma.eventSource.findFirst({
          where: { organisationId: orgId, name: sourceName },
        });

        if (eventSource) {
          const createdEvent = await prisma.securityEvent.create({
            data: {
              organisationId: orgId,
              eventSourceId: eventSource.id,
              sourceEventId,
              occurredAt,
              receivedAt: new Date(),
              timestamp: occurredAt,
              eventType: "auth.login.failed",
              account,
              sourceIp: "198.51.100.42",
              severity: "HIGH",
              action: "BLOCKED",
              userAgent: "Python-urllib/3.10 (Simulated Attack)",
              location: "Frankfurt, DE",
              metadata: {
                simulation: true,
                attemptIndex: i + 1,
              },
            },
          });

          const detection = await evaluateBruteForceDetection({
            organisationId: orgId,
            eventSourceId: eventSource.id,
            sourceName: eventSource.name,
            account,
            sourceIp: "198.51.100.42",
            occurredAt,
            eventId: createdEvent.id,
          });

          results.push({
            attempt: i + 1,
            eventId: createdEvent.id,
            occurredAt: occurredAt.toISOString(),
            detection,
          });
          continue;
        }
      }

      // In-Memory store simulation
      memoryStore.addEvent({
        id: eventId,
        timestamp: occurredAt.toISOString(),
        eventType: "auth.login.failed",
        eventSource: sourceName,
        eventSourceId: sourceId,
        sourceEventId,
        organisationId: orgId,
        account,
        sourceIp: "198.51.100.42",
        severity: "HIGH",
        action: "BLOCKED",
        userAgent: "Python-urllib/3.10 (Simulated Attack)",
        location: "Frankfurt, DE",
        occurredAt,
        receivedAt: new Date(),
        metadata: {
          simulation: true,
          attemptIndex: i + 1,
        },
      });

      const detection = await evaluateBruteForceDetection({
        organisationId: orgId,
        eventSourceId: sourceId,
        sourceName,
        account,
        sourceIp: "198.51.100.42",
        occurredAt,
        eventId,
      });

      results.push({
        attempt: i + 1,
        eventId,
        occurredAt: occurredAt.toISOString(),
        detection,
      });
    }

    const finalResult = results[results.length - 1];

    return NextResponse.json({
      success: true,
      simulation: {
        burstCount,
        account,
        source: sourceName,
        organisationId: orgId,
        isLiveDatabase: dbConnected,
        threshold: 5,
        windowMinutes: 5,
        finalAction: finalResult.detection.action,
        matchedEventsCount: finalResult.detection.matchedEventsCount,
        alertId: finalResult.detection.alertId,
        reason: finalResult.detection.reason,
      },
      attempts: results,
    });
  } catch (error: any) {
    console.error("Simulation error:", error);
    return NextResponse.json(
      { success: false, error: error?.message || "Simulation failed" },
      { status: 500 }
    );
  }
}

export const POST = secureRoute(handlePOST);
