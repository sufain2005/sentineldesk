import { secureRoute } from "@/lib/auth/secure-route";
import { NextRequest, NextResponse } from "next/server";
import { requireSession } from "@/lib/auth/permissions";
import { prisma, isDatabaseConnected } from "@/lib/prisma";

export const dynamic = "force-dynamic";

const DEMO_SOURCES_ACME = [
  {
    id: "src_01",
    name: "auth-service",
    type: "IDP_AUTHENTICATION",
    status: "ACTIVE",
    lastHeartbeat: "Just now",
    keyPrefix: "snt_ingest_auth_4f2a...",
    eventsIngested: 8920,
  },
  {
    id: "src_02",
    name: "aws-cloudtrail",
    type: "CLOUD_AUDIT_LOGS",
    status: "ACTIVE",
    lastHeartbeat: "45s ago",
    keyPrefix: "snt_ingest_cloud_9b1e...",
    eventsIngested: 3110,
  },
  {
    id: "src_03",
    name: "okta-idp",
    type: "SSO_PROVIDER",
    status: "ACTIVE",
    lastHeartbeat: "2m ago",
    keyPrefix: "snt_ingest_okta_2a7c...",
    eventsIngested: 1840,
  },
];

const DEMO_SOURCES_CYBERSHIELD = [
  {
    id: "src_cs_01",
    name: "fleet-telematics-api",
    type: "IOT_TELEMATICS",
    status: "ACTIVE",
    lastHeartbeat: "12s ago",
    keyPrefix: "snt_ingest_fleet_3d81...",
    eventsIngested: 2150,
  },
  {
    id: "src_cs_02",
    name: "cargo-tracking-cluster",
    type: "K8S_CONTAINER_RUNTIME",
    status: "ACTIVE",
    lastHeartbeat: "1m ago",
    keyPrefix: "snt_ingest_cargo_8e4f...",
    eventsIngested: 970,
  },
];

async function handleGET(req: NextRequest) {
  try {
    const { searchParams } = new URL(req.url);
    const orgId = searchParams.get("orgId") || "org_acme_corp";

    const dbConnected = await isDatabaseConnected();
    if (dbConnected) {
      const sources = await prisma.eventSource.findMany({
        where: { organisationId: orgId },
        orderBy: { createdAt: "desc" },
        include: {
          _count: {
            select: { events: true },
          },
        },
      });

      return NextResponse.json({
        success: true,
        sources: sources.map((s) => ({
          id: s.id,
          name: s.name,
          type: s.type,
          status: s.status,
          keyPrefix: s.keyPrefix || `${s.apiKeyHash.slice(0, 12)}...`,
          lastHeartbeat: s.lastHeartbeat ? s.lastHeartbeat.toISOString() : "Never",
          eventsIngested: s._count.events,
        })),
      });
    }

    const list = orgId === "org_cybershield" ? DEMO_SOURCES_CYBERSHIELD : DEMO_SOURCES_ACME;
    return NextResponse.json({ success: true, sources: list });
  } catch (error) {
    console.error("List sources error:", error);
    return NextResponse.json({ error: "Failed to list sources." }, { status: 500 });
  }
}

export const GET = secureRoute(handleGET);
