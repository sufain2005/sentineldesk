import { NextRequest, NextResponse } from "next/server";
import { verifyCsrfProtection } from "@/lib/auth/csrf";
import {
  requireSession,
  requireAdminSudo,
  requireTenantScope,
  UnauthorizedError,
  ForbiddenError,
} from "@/lib/auth/permissions";
import { addIpListEntry, removeIpListEntry } from "@/lib/ip/intelligence";
import {
  adminExecuteFirewallIpControl,
  FirewallManualActionType,
} from "@/lib/firewall/history";

export const dynamic = "force-dynamic";

const ALLOWED_MANUAL_CONTROLS = new Set<FirewallManualActionType>([
  "MANUAL_BLOCK",
  "UNBLOCK",
  "APPROVE_PERMANENT_BLOCK",
  "REJECT_PERMANENT_BLOCK",
]);

/**
 * POST /api/firewall/actions
 * Admin-only (CSRF + requireAdminSudo) manual firewall actions:
 * MANUAL_BLOCK, UNBLOCK, APPROVE_PERMANENT_BLOCK, REJECT_PERMANENT_BLOCK,
 * ADD_ALLOWLIST, and REMOVE_ALLOWLIST. All mutations are audit logged.
 */
export async function POST(req: NextRequest) {
  try {
    const { guardPreAuthIpRateLimit } = await import("@/lib/firewall/self-protect");
    const preGuard = await guardPreAuthIpRateLimit(req, "fw_actions", 60);
    if (preGuard) return preGuard;
    const csrf = verifyCsrfProtection(req);
    if (!csrf.valid) {
      return NextResponse.json({ error: csrf.reason }, { status: 403 });
    }

    const session = await requireSession(req);
    requireAdminSudo(session);

    const body = (await req.json().catch(() => null)) as Record<string, unknown> | null;
    if (!body || typeof body !== "object" || Array.isArray(body)) {
      return NextResponse.json({ error: "Invalid JSON payload." }, { status: 400 });
    }

    if (typeof body.orgId === "string" && body.orgId.trim()) {
      requireTenantScope(session, body.orgId.trim());
    }

    const action = typeof body.action === "string" ? body.action.trim().toUpperCase() : "";
    const ipAddress = typeof body.ipAddress === "string" ? body.ipAddress.trim() : "";
    const reason = typeof body.reason === "string" ? body.reason.trim() : "";
    const durationHours =
      typeof body.durationHours === "number" && Number.isFinite(body.durationHours)
        ? body.durationHours
        : undefined;

    if (action === "ADD_ALLOWLIST") {
      if (!ipAddress || !reason) {
        return NextResponse.json(
          { error: "ipAddress and reason are required for ADD_ALLOWLIST." },
          { status: 400 }
        );
      }
      const entry = await addIpListEntry({
        organisationId: session.organisationId,
        ipAddress,
        listType: "ALLOWLIST",
        reason,
        userId: session.userId,
        userName: session.name,
      });
      return NextResponse.json({ success: true, entry });
    }

    if (action === "REMOVE_ALLOWLIST") {
      const entryId = typeof body.entryId === "string" ? body.entryId.trim() : "";
      if (!entryId) {
        return NextResponse.json(
          { error: "entryId is required for REMOVE_ALLOWLIST." },
          { status: 400 }
        );
      }
      const removed = await removeIpListEntry({
        organisationId: session.organisationId,
        entryId,
        userId: session.userId,
        userName: session.name,
      });
      return NextResponse.json({ success: true, removed });
    }

    if (!ALLOWED_MANUAL_CONTROLS.has(action as FirewallManualActionType)) {
      return NextResponse.json(
        { error: "Unsupported manual firewall action." },
        { status: 400 }
      );
    }

    const result = await adminExecuteFirewallIpControl({
      organisationId: session.organisationId,
      userId: session.userId,
      userName: session.name,
      ipAddress,
      action: action as FirewallManualActionType,
      reason,
      durationHours,
    });

    return NextResponse.json({ success: true, ...result });
  } catch (error: any) {
    if (error instanceof UnauthorizedError) {
      return NextResponse.json({ error: error.message }, { status: 401 });
    }
    if (error instanceof ForbiddenError) {
      return NextResponse.json({ error: error.message }, { status: 403 });
    }
    const msg = error?.message || "Firewall action failed.";
    if (
      msg.includes("Invalid IP") ||
      msg.includes("Safeguard") ||
      msg.includes("Blocked:") ||
      msg.includes("Conflict:") ||
      msg.includes("required")
    ) {
      return NextResponse.json({ error: msg }, { status: 400 });
    }
    console.error("Firewall manual action error:", error);
    return NextResponse.json({ error: "Firewall manual action failed." }, { status: 500 });
  }
}
