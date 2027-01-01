import { NextRequest, NextResponse } from "next/server";
import { verifyCsrfProtection } from "@/lib/auth/csrf";
import {
  requireSession,
  requireAdminSudo,
  requireTenantScope,
  UnauthorizedError,
  ForbiddenError,
} from "@/lib/auth/permissions";
import { getFirewallPolicy, updateFirewallPolicy } from "@/lib/firewall/policy";
import { FirewallMode, FirewallSignalWeights, FirewallThresholds } from "@/lib/firewall/types";

export const dynamic = "force-dynamic";

export async function GET(req: NextRequest) {
  try {
    const { guardPreAuthIpRateLimit } = await import("@/lib/firewall/self-protect");
    const preGuard = await guardPreAuthIpRateLimit(req, "fw_policy_read", 120);
    if (preGuard) return preGuard;
    const session = await requireSession(req);
    const requestedOrgId = new URL(req.url).searchParams.get("orgId");
    if (requestedOrgId) {
      requireTenantScope(session, requestedOrgId);
    }
    const policy = await getFirewallPolicy(session.organisationId);
    return NextResponse.json({ success: true, policy });
  } catch (error) {
    if (error instanceof UnauthorizedError) {
      return NextResponse.json({ error: error.message }, { status: 401 });
    }
    if (error instanceof ForbiddenError) {
      return NextResponse.json({ error: error.message }, { status: 403 });
    }
    return NextResponse.json({ error: "Failed to load firewall policy" }, { status: 500 });
  }
}

export async function PATCH(req: NextRequest) {
  try {
    const { guardPreAuthIpRateLimit } = await import("@/lib/firewall/self-protect");
    const preGuard = await guardPreAuthIpRateLimit(req, "fw_policy_write", 60);
    if (preGuard) return preGuard;
    const csrf = verifyCsrfProtection(req);
    if (!csrf.valid) {
      return NextResponse.json({ error: csrf.reason }, { status: 403 });
    }

    const session = await requireSession(req);
    requireAdminSudo(session);

    const body = await req.json();
    if (!body || typeof body !== "object" || Array.isArray(body)) {
      return NextResponse.json({ error: "Invalid JSON body" }, { status: 400 });
    }

    const {
      mode,
      killSwitchEnabled,
      retentionDays,
      maxBlockDurationHours,
      tarpitMaxConcurrency,
      tarpitDelayMs,
      puzzleDifficulty,
      decayHalfLifeMinutes,
      thresholds,
      signalWeights,
    } = body as {
      mode?: FirewallMode;
      killSwitchEnabled?: boolean;
      retentionDays?: number;
      maxBlockDurationHours?: number;
      tarpitMaxConcurrency?: number;
      tarpitDelayMs?: number;
      puzzleDifficulty?: number;
      decayHalfLifeMinutes?: number;
      thresholds?: Partial<FirewallThresholds>;
      signalWeights?: Partial<FirewallSignalWeights>;
    };

    if (mode !== undefined && mode !== "MONITOR" && mode !== "ENFORCE") {
      return NextResponse.json(
        { error: "mode must be 'MONITOR' or 'ENFORCE'." },
        { status: 400 }
      );
    }

    const policy = await updateFirewallPolicy({
      organisationId: session.organisationId,
      userId: session.userId,
      userName: session.name,
      mode,
      killSwitchEnabled,
      retentionDays,
      maxBlockDurationHours,
      tarpitMaxConcurrency,
      tarpitDelayMs,
      puzzleDifficulty,
      decayHalfLifeMinutes,
      thresholds,
      signalWeights,
    });

    return NextResponse.json({ success: true, policy });
  } catch (error) {
    if (error instanceof UnauthorizedError) {
      return NextResponse.json({ error: error.message }, { status: 401 });
    }
    if (error instanceof ForbiddenError) {
      return NextResponse.json({ error: error.message }, { status: 403 });
    }
    return NextResponse.json({ error: "Failed to update firewall policy" }, { status: 500 });
  }
}
