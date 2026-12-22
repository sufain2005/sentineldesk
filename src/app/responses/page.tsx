"use client";

import React, { useState, useEffect, useCallback } from "react";
import { ShieldAlert, Zap, PowerOff, FlaskConical, Check, X, Lock, Send } from "lucide-react";
import { StatusBanner } from "@/components/StatusBanner";
import { ReauthModal } from "@/components/ReauthModal";
import { useOrganisation } from "@/components/OrganisationProvider";

interface ResponseSettings {
  killSwitchEnabled: boolean;
  dryRunMode: boolean;
  maxBlockDurationHours: number;
  autoActionMaxPerHour: number;
  webhookUrl: string | null;
  revokeWebhookUrl: string | null;
}

interface ResponseAction {
  id: string;
  actionType: "BLOCK_IP" | "REVOKE_SESSIONS" | "NOTIFY";
  target: string;
  alertId: string | null;
  ruleId: string | null;
  status: string;
  autoRun: boolean;
  expiresAt: string | null;
  executedAt: string | null;
  resultSummary: string | null;
  createdAt: string;
}

export default function ResponsesPage() {
  const { currentOrg, currentUser } = useOrganisation();
  const [settings, setSettings] = useState<ResponseSettings | null>(null);
  const [actions, setActions] = useState<ResponseAction[]>([]);
  const [loading, setLoading] = useState(true);
  const [feedback, setFeedback] = useState<{ type: "ok" | "err"; text: string } | null>(null);

  const [webhookUrl, setWebhookUrl] = useState("");
  const [revokeWebhookUrl, setRevokeWebhookUrl] = useState("");
  const [maxBlockDurationHours, setMaxBlockDurationHours] = useState(24);
  const [autoActionMaxPerHour, setAutoActionMaxPerHour] = useState(10);

  // Proposal form
  const [proposeType, setProposeType] = useState<"BLOCK_IP" | "REVOKE_SESSIONS" | "NOTIFY">("BLOCK_IP");
  const [proposeTarget, setProposeTarget] = useState("");
  const [proposeReason, setProposeReason] = useState("");
  const [proposeHours, setProposeHours] = useState(24);

  const [reauthOpen, setReauthOpen] = useState(false);
  const [pendingAction, setPendingAction] = useState<(() => Promise<void>) | null>(null);

  const loadData = useCallback(async () => {
    setLoading(true);
    try {
      const [resSet, resAct] = await Promise.all([
        fetch("/api/responses/settings"),
        fetch("/api/responses"),
      ]);
      if (resSet.ok) {
        const ds = await resSet.json();
        setSettings(ds.settings);
        setWebhookUrl(ds.settings?.webhookUrl || "");
        setRevokeWebhookUrl(ds.settings?.revokeWebhookUrl || "");
        setMaxBlockDurationHours(ds.settings?.maxBlockDurationHours || 24);
        setAutoActionMaxPerHour(ds.settings?.autoActionMaxPerHour || 10);
      }
      if (resAct.ok) {
        const da = await resAct.json();
        setActions(da.actions || []);
      }
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const requireAdminAction = (fn: () => Promise<void>) => {
    if (currentUser.role !== "ADMIN") {
      setFeedback({
        type: "err",
        text: `Restricted: Only ADMIN users can modify SOAR settings or approve execution (current role: ${currentUser.role}).`,
      });
      return;
    }
    setPendingAction(() => fn);
    setReauthOpen(true);
  };

  const patchSettings = (updates: Partial<ResponseSettings>) => {
    requireAdminAction(async () => {
      const res = await fetch("/api/responses/settings", {
        method: "PATCH",
        headers: { "Content-Type": "application/json", "x-sentinel-csrf": "1" },
        body: JSON.stringify(updates),
      });
      const data = await res.json();
      if (!res.ok) {
        setFeedback({ type: "err", text: data.error || "Settings update failed" });
        return;
      }
      setSettings(data.settings);
      setFeedback({ type: "ok", text: "SOAR safety controls saved and audit-logged." });
    });
  };

  const handlePropose = async (e: React.FormEvent) => {
    e.preventDefault();
    setFeedback(null);
    const res = await fetch("/api/responses", {
      method: "POST",
      headers: { "Content-Type": "application/json", "x-sentinel-csrf": "1" },
      body: JSON.stringify({
        actionType: proposeType,
        target: proposeTarget,
        reason: proposeReason || `Manual proposal (${proposeType})`,
        durationHours: proposeHours,
      }),
    });
    const data = await res.json();
    if (!res.ok) {
      setFeedback({ type: "err", text: data.error || "Failed to propose action" });
      return;
    }
    setProposeTarget("");
    setProposeReason("");
    setFeedback({ type: "ok", text: `Action ${data.action.id} queued for Admin approval.` });
    await loadData();
  };

  const handleDecision = (actionId: string, decision: "APPROVE" | "REJECT") => {
    requireAdminAction(async () => {
      const res = await fetch("/api/responses", {
        method: "PATCH",
        headers: { "Content-Type": "application/json", "x-sentinel-csrf": "1" },
        body: JSON.stringify({ actionId, decision }),
      });
      const data = await res.json();
      if (!res.ok) {
        setFeedback({ type: "err", text: data.error || "Action decision failed" });
        return;
      }
      setFeedback({
        type: "ok",
        text: `Action ${actionId}: ${data.action.status} (${data.action.resultSummary || "done"})`,
      });
      await loadData();
    });
  };

  return (
    <div className="space-y-6">
      <StatusBanner
        statusText={`SOAR-Lite Response Queue — Kill Switch: ${
          settings?.killSwitchEnabled ? "ON (HALTED)" : "OFF"
        } | Dry Run: ${settings?.dryRunMode ? "ENABLED" : "OFF"}`}
      />

      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-slate-200 dark:border-slate-800 pb-4">
        <div>
          <h2 className="text-2xl font-bold text-slate-900 dark:text-white flex items-center gap-2">
            <Zap className="w-6 h-6 text-amber-500" />
            Response Actions (SOAR-Lite)
          </h2>
          <p className="text-sm text-slate-600 dark:text-slate-400">
            Human-in-the-loop IP blocklist proposals, signed session revocation webhooks, and Slack/Discord/Telegram notifications for {currentOrg.name}.
          </p>
        </div>

        {settings && (
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={() => patchSettings({ killSwitchEnabled: !settings.killSwitchEnabled })}
              className={`px-3 py-1.5 rounded-lg text-xs font-bold inline-flex items-center gap-1.5 cursor-pointer border ${
                settings.killSwitchEnabled
                  ? "bg-rose-600 text-white border-rose-700"
                  : "bg-white dark:bg-slate-900 text-rose-600 border-rose-300 dark:border-rose-900"
              }`}
            >
              <PowerOff className="w-3.5 h-3.5" />
              Kill Switch: {settings.killSwitchEnabled ? "ACTIVE (HALTED)" : "ARMED (OFF)"}
            </button>

            <button
              type="button"
              onClick={() => patchSettings({ dryRunMode: !settings.dryRunMode })}
              className={`px-3 py-1.5 rounded-lg text-xs font-bold inline-flex items-center gap-1.5 cursor-pointer border ${
                settings.dryRunMode
                  ? "bg-amber-600 text-white border-amber-700"
                  : "bg-white dark:bg-slate-900 text-amber-600 border-amber-300 dark:border-amber-900"
              }`}
            >
              <FlaskConical className="w-3.5 h-3.5" />
              Dry-Run Mode: {settings.dryRunMode ? "ON" : "OFF"}
            </button>
          </div>
        )}
      </div>

      {currentUser.role !== "ADMIN" && (
        <div className="p-3 rounded-lg bg-amber-500/10 border border-amber-500/30 text-amber-800 dark:text-amber-200 text-xs flex items-center gap-2">
          <Lock className="w-4 h-4" />
          Analysts can inspect and propose response actions; only ADMIN users with step-up MFA can approve/execute or toggle safety switches.
        </div>
      )}

      {feedback && (
        <div
          className={`p-3 rounded-lg text-xs border ${
            feedback.type === "ok"
              ? "bg-emerald-500/10 border-emerald-500/30 text-emerald-700 dark:text-emerald-300"
              : "bg-rose-500/10 border-rose-500/30 text-rose-700 dark:text-rose-300"
          }`}
        >
          {feedback.text}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Left: Settings + Manual Proposal */}
        <div className="space-y-4">
          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 space-y-3">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-white flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 text-indigo-500" />
              Safety &amp; Outbound Webhooks (Admin)
            </h3>
            <div className="space-y-2.5 text-xs">
              <div>
                <label className="text-slate-500 block mb-1">Notify Webhook URL (HTTPS only)</label>
                <input
                  value={webhookUrl}
                  onChange={(e) => setWebhookUrl(e.target.value)}
                  placeholder="https://hooks.slack.com/services/..."
                  className="w-full px-3 py-1.5 rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                />
              </div>
              <div>
                <label className="text-slate-500 block mb-1">Revoke Sessions Webhook URL (HTTPS only)</label>
                <input
                  value={revokeWebhookUrl}
                  onChange={(e) => setRevokeWebhookUrl(e.target.value)}
                  placeholder="https://api.example.com/security/revoke"
                  className="w-full px-3 py-1.5 rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                />
              </div>
              <div className="grid grid-cols-2 gap-2">
                <div>
                  <label className="text-slate-500 block mb-1">Max Block (hrs)</label>
                  <input
                    type="number"
                    min={1}
                    max={168}
                    value={maxBlockDurationHours}
                    onChange={(e) => setMaxBlockDurationHours(Number(e.target.value))}
                    className="w-full px-2.5 py-1.5 rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                  />
                </div>
                <div>
                  <label className="text-slate-500 block mb-1">Auto-Run Cap (/hr)</label>
                  <input
                    type="number"
                    min={1}
                    max={200}
                    value={autoActionMaxPerHour}
                    onChange={(e) => setAutoActionMaxPerHour(Number(e.target.value))}
                    className="w-full px-2.5 py-1.5 rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                  />
                </div>
              </div>
              <button
                type="button"
                onClick={() =>
                  patchSettings({
                    webhookUrl: webhookUrl || null,
                    revokeWebhookUrl: revokeWebhookUrl || null,
                    maxBlockDurationHours,
                    autoActionMaxPerHour,
                  })
                }
                className="w-full py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white font-semibold cursor-pointer"
              >
                Save SOAR Policy
              </button>
            </div>
          </div>

          <form
            onSubmit={handlePropose}
            className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 space-y-3 text-xs"
          >
            <h3 className="text-sm font-semibold text-slate-900 dark:text-white flex items-center gap-2">
              <Send className="w-4 h-4 text-emerald-500" />
              Propose Response Action
            </h3>
            <select
              value={proposeType}
              onChange={(e) => setProposeType(e.target.value as "BLOCK_IP" | "REVOKE_SESSIONS" | "NOTIFY")}
              className="w-full px-3 py-1.5 rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
            >
              <option value="BLOCK_IP">BLOCK_IP (Adds to GET /api/blocklist)</option>
              <option value="REVOKE_SESSIONS">REVOKE_SESSIONS (Signed HMAC Webhook)</option>
              <option value="NOTIFY">NOTIFY (Slack/Discord/Telegram Webhook)</option>
            </select>
            <input
              value={proposeTarget}
              onChange={(e) => setProposeTarget(e.target.value)}
              placeholder={
                proposeType === "BLOCK_IP"
                  ? "Public IP (e.g. 198.51.100.42)"
                  : proposeType === "REVOKE_SESSIONS"
                  ? "User ID or target HTTPS webhook URL"
                  : "HTTPS webhook URL or channel note"
              }
              required
              className="w-full px-3 py-1.5 rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
            />
            <input
              value={proposeReason}
              onChange={(e) => setProposeReason(e.target.value)}
              placeholder="Justification / incident context"
              className="w-full px-3 py-1.5 rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
            />
            {proposeType === "BLOCK_IP" && (
              <div>
                <label className="text-slate-500 block mb-1">Block Duration (hours)</label>
                <input
                  type="number"
                  min={1}
                  max={168}
                  value={proposeHours}
                  onChange={(e) => setProposeHours(Number(e.target.value))}
                  className="w-full px-3 py-1.5 rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                />
              </div>
            )}
            <button
              type="submit"
              className="w-full py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white font-semibold cursor-pointer"
            >
              Propose for Approval
            </button>
          </form>
        </div>

        {/* Right: Action Queue */}
        <div className="lg:col-span-2 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
              Response Queue ({actions.length})
            </h3>
            <span className="text-[11px] text-slate-500 font-mono">
              HMAC-SHA256 + SSRF Protected
            </span>
          </div>

          {loading ? (
            <p className="text-xs text-slate-500">Loading actions...</p>
          ) : actions.length === 0 ? (
            <p className="text-xs text-slate-500">No proposed or executed actions yet.</p>
          ) : (
            <div className="space-y-2.5">
              {actions.map((act) => (
                <div
                  key={act.id}
                  className="p-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs"
                >
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono font-bold text-slate-900 dark:text-white">
                        {act.actionType}
                      </span>
                      <span className="font-mono text-indigo-600 dark:text-indigo-400">
                        {act.target}
                      </span>
                      <span
                        className={`px-1.5 py-0.5 rounded text-[10px] font-bold uppercase ${
                          act.status === "EXECUTED"
                            ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300"
                            : act.status === "PROPOSED" || act.status === "APPROVED"
                            ? "bg-amber-500/15 text-amber-700 dark:text-amber-300"
                            : act.status === "DRY_RUN"
                            ? "bg-sky-500/15 text-sky-700 dark:text-sky-300"
                            : "bg-rose-500/15 text-rose-700 dark:text-rose-300"
                        }`}
                      >
                        {act.status}
                      </span>
                      {act.autoRun && (
                        <span className="px-1.5 py-0.5 rounded bg-indigo-500/15 text-indigo-600 dark:text-indigo-300 text-[10px]">
                          AUTO
                        </span>
                      )}
                    </div>
                    <p className="text-slate-600 dark:text-slate-400">{act.resultSummary || "—"}</p>
                    <p className="text-[11px] text-slate-400 font-mono">
                      ID: {act.id} {act.expiresAt ? `• Expires: ${new Date(act.expiresAt).toLocaleString()}` : ""}
                    </p>
                  </div>

                  {(act.status === "PROPOSED" || act.status === "APPROVED" || act.status === "FAILED") && (
                    <div className="flex items-center gap-2 shrink-0">
                      <button
                        type="button"
                        onClick={() => handleDecision(act.id, "APPROVE")}
                        className="px-2.5 py-1.5 rounded bg-emerald-600 hover:bg-emerald-500 text-white font-semibold inline-flex items-center gap-1 cursor-pointer"
                      >
                        <Check className="w-3.5 h-3.5" />
                        Approve &amp; Run
                      </button>
                      <button
                        type="button"
                        onClick={() => handleDecision(act.id, "REJECT")}
                        className="px-2.5 py-1.5 rounded bg-rose-600 hover:bg-rose-500 text-white font-semibold inline-flex items-center gap-1 cursor-pointer"
                      >
                        <X className="w-3.5 h-3.5" />
                        Reject
                      </button>
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      <ReauthModal
        isOpen={reauthOpen}
        onClose={() => {
          setReauthOpen(false);
          setPendingAction(null);
        }}
        onSuccess={async () => {
          setReauthOpen(false);
          if (pendingAction) {
            await pendingAction();
            setPendingAction(null);
          }
        }}
      />
    </div>
  );
}
