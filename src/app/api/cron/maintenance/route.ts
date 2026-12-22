import { NextRequest, NextResponse } from "next/server";
import { verifyCronSecretHeader, safePublicError } from "@/lib/env";
import { runMaintenanceJob } from "@/lib/health/maintenance";

export const dynamic = "force-dynamic";

async function handleMaintenance(req: NextRequest) {
  if (!verifyCronSecretHeader(req.headers.get("authorization"))) {
    return NextResponse.json(
      { error: "UNAUTHORIZED", message: "Valid CRON_SECRET Bearer token required." },
      { status: 401 }
    );
  }

  try {
    const summary = await runMaintenanceJob();
    return NextResponse.json(summary);
  } catch (error) {
    return NextResponse.json(
      { error: safePublicError(error, "Maintenance run failed.") },
      { status: 500 }
    );
  }
}

export const GET = handleMaintenance;
export const POST = handleMaintenance;
