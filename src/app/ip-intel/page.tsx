"use client";

import React, { useState, useEffect, useCallback } from "react";
import { Globe, ShieldAlert, Ban, ShieldCheck, Trash2, AlertTriangle, CheckCircle2 } from "lucide-react";
import { StatusBanner } from "@/components/StatusBanner";
import { ReauthModal } from "@/components/ReauthModal";
import { useOrganisation } from "@/components/OrganisationProvider";

interface SuspiciousIp {
  ipAddress: string;
  riskScore: number;
  eventVolume: number;
  failureCount: number;
  detectionsHit: number;
  contributingAlerts: Array<{
    id: string;
    title: string;
    severity: string;
    detectionRule: string;
    mitreTechnique?: string | null;
  }>;
  isBlocklisted: boolean;
  isAllowlisted: boolean;
  geoCountry?: string | null;
  asn?: string | null;
  asOrg?: string | null;
  reputationScore?: number | null;
}

interface IpEntry {
  id: string;
  ipAddress: string;
  listType: "BLOCKLIST" | "ALLOWLIST";
  reason: string;
  createdAt: string;
}

export default function IpIntelPage() {
  const { currentOrg, currentUser } = useOrganisation();
  const [ips, setIps] = useState<SuspiciousIp[]>([]);
  const [entries, setEntries] = useState<IpEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [feedback, setFeedback] = useState<{ type: "ok" | "err"; text: string } | null>(null);

  const [newIp, setNewIp] = useState("");
  const [newListType, setNewListType] = useState<"BLOCKLIST" | "ALLOWLIST">("BLOCKLIST");
  const [newReason, setNewReason] = useState("");

  const [reauthOpen, setReauthOpen] = useState(false);
  const [pendingAction, setPendingAction] = useState<(() => Promise<void>) | null>(null);

  const loadData = useCallback(async () => {
    setLoading(true);
    try {
      const [resIps, resLists] = await Promise.all([
        fetch("/api/ip-intelligence"),
        fetch("/api/ip-lists"),
      ]);
      if (resIps.ok) {
        const d = await resIps.json();
        setIps(d.ips || []);
      }
      if (resLists.ok) {
        const l = await resLists.json();
        setEntries(l.entries || []);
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
        text: `Restricted: Only ADMIN users can modify blocklist/allowlist entries (current role: ${currentUser.role}).`,
      });
      return;
    }
    setPendingAction(() => fn);
    setReauthOpen(true);
  };

  const handleAddEntry = (e: React.FormEvent) => {
    e.preventDefault();
    requireAdminAction(async () => {
      const res = await fetch("/api/ip-lists", {
        method: "POST",
        headers: { "Content-Type": "application/json", "x-sentinel-csrf": "1" },
        body: JSON.stringify({
          ipAddress: newIp,
          listType: newListType,
          reason: newReason || "SOC recommendation",
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setFeedback({ type: "err", text: data.error || "Failed to add IP entry." });
        return;
      }
      setNewIp("");
      setNewReason("");
      setFeedback({ type: "ok", text: `IP ${data.entry.ipAddress} added to ${data.entry.listType} (Recommend-only).` });
      await loadData();
    });
  };

  const handleQuickList = (ip: string, listType: "BLOCKLIST" | "ALLOWLIST") => {
    requireAdminAction(async () => {
      const res = await fetch("/api/ip-lists", {
        method: "POST",
        headers: { "Content-Type": "application/json", "x-sentinel-csrf": "1" },
        body: JSON.stringify({
          ipAddress: ip,
          listType,
          reason: `Added from IP Intelligence risk console`,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setFeedback({ type: "err", text: data.error || "Failed to update list." });
        return;
      }
      setFeedback({ type: "ok", text: `Added ${ip} to ${listType}.` });
      await loadData();
    });
  };

  const handleRemoveEntry = (id: string) => {
    requireAdminAction(async () => {
      const res = await fetch(`/api/ip-lists?id=${encodeURIComponent(id)}`, {
        method: "DELETE",
        headers: { "x-sentinel-csrf": "1" },
      });
      if (res.ok) {
        setFeedback({ type: "ok", text: "IP entry removed and audit logged." });
        await loadData();
      }
    });
  };

  return (
    <div className="space-y-6">
      <StatusBanner statusText="IP Risk Intelligence & Recommend-Only Blocklist (No Auto-Block)" />

      <div className="border-b border-slate-200 dark:border-slate-800 pb-3">
        <div className="flex items-center gap-2">
          <Globe className="w-5 h-5 text-indigo-500" />
          <h2 className="text-2xl font-bold text-slate-900 dark:text-white">
            IP Intelligence &amp; Blocklist
          </h2>
        </div>
        <p className="text-sm text-slate-600 dark:text-slate-400 mt-1">
          Per-IP risk scores and recommend-only blocklist/allowlist for <strong>{currentOrg.name}</strong>. Connected sites read via <code>GET /api/blocklist</code>.
        </p>
      </div>

      {feedback && (
        <div
          className={`p-3.5 rounded-xl border text-xs flex items-center gap-2 ${
            feedback.type === "ok"
              ? "bg-emerald-50 dark:bg-emerald-950/30 border-emerald-200 dark:border-emerald-800 text-emerald-800 dark:text-emerald-200"
              : "bg-amber-50 dark:bg-amber-950/30 border-amber-200 dark:border-amber-800 text-amber-800 dark:text-amber-200"
          }`}
        >
          {feedback.type === "ok" ? <CheckCircle2 className="w-4 h-4" /> : <AlertTriangle className="w-4 h-4" />}
          <span>{feedback.text}</span>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Top Suspicious IPs */}
        <div className="lg:col-span-2 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-5 space-y-4">
          <h3 className="text-sm font-bold flex items-center gap-2 text-slate-900 dark:text-white">
            <ShieldAlert className="w-4 h-4 text-rose-500" />
            Top Suspicious IPs
          </h3>

          {loading ? (
            <p className="text-xs text-slate-400">Scoring IP telemetry...</p>
          ) : ips.length === 0 ? (
            <p className="text-xs text-slate-400">No suspicious IP activity recorded yet.</p>
          ) : (
            <div className="space-y-3">
              {ips.map((item) => (
                <div
                  key={item.ipAddress}
                  className="p-3.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/50 space-y-2 text-xs"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <span className="font-mono font-bold text-slate-900 dark:text-white">
                        {item.ipAddress}
                      </span>
                      <span
                        className={`px-2 py-0.5 rounded font-bold text-[11px] ${
                          item.riskScore >= 70
                            ? "bg-rose-500/15 text-rose-600 dark:text-rose-400"
                            : item.riskScore >= 35
                            ? "bg-amber-500/15 text-amber-600 dark:text-amber-400"
                            : "bg-blue-500/15 text-blue-600 dark:text-blue-400"
                        }`}
                      >
                        Risk {item.riskScore}/100
                      </span>
                      {item.isBlocklisted && (
                        <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-rose-600 text-white">
                          BLOCKLISTED
                        </span>
                      )}
                      {item.isAllowlisted && (
                        <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-emerald-600 text-white">
                          ALLOWLISTED
                        </span>
                      )}
                    </div>

                    <div className="flex items-center gap-2">
                      {!item.isBlocklisted && (
                        <button
                          type="button"
                          onClick={() => handleQuickList(item.ipAddress, "BLOCKLIST")}
                          className="inline-flex items-center gap-1 px-2 py-1 rounded bg-rose-600/10 hover:bg-rose-600/20 text-rose-600 dark:text-rose-400 font-semibold"
                        >
                          <Ban className="w-3 h-3" /> Recommend Block
                        </button>
                      )}
                      {!item.isAllowlisted && (
                        <button
                          type="button"
                          onClick={() => handleQuickList(item.ipAddress, "ALLOWLIST")}
                          className="inline-flex items-center gap-1 px-2 py-1 rounded bg-emerald-600/10 hover:bg-emerald-600/20 text-emerald-600 dark:text-emerald-400 font-semibold"
                        >
                          <ShieldCheck className="w-3 h-3" /> Allowlist
                        </button>
                      )}
                    </div>
                  </div>

                  <p className="text-[11px] text-slate-500 font-mono">
                    Events: {item.eventVolume} · Failures: {item.failureCount} · Detections Hit: {item.detectionsHit}
                    {item.geoCountry ? ` · Country: ${item.geoCountry}` : ""}
                    {item.asn ? ` · ASN: ${item.asn}` : ""}
                    {item.reputationScore !== undefined && item.reputationScore !== null
                      ? ` · Rep: ${item.reputationScore}/100`
                      : ""}
                  </p>

                  {item.contributingAlerts.length > 0 && (
                    <div className="flex flex-wrap gap-1.5 pt-1">
                      {item.contributingAlerts.map((a) => (
                        <span
                          key={a.id}
                          className="px-2 py-0.5 rounded bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 text-[10px]"
                        >
                          {a.title} {a.mitreTechnique ? `(${a.mitreTechnique})` : ""}
                        </span>
                      ))}
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Blocklist / Allowlist Editor */}
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-5 space-y-4">
          <h3 className="text-sm font-bold text-slate-900 dark:text-white">
            Blocklist &amp; Allowlist (Admin)
          </h3>

          <form onSubmit={handleAddEntry} className="space-y-2.5 text-xs">
            <input
              type="text"
              required
              value={newIp}
              onChange={(e) => setNewIp(e.target.value)}
              placeholder="Public IP (e.g. 203.0.113.50)"
              className="w-full px-2.5 py-2 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 font-mono"
            />
            <select
              value={newListType}
              onChange={(e) => setNewListType(e.target.value as "BLOCKLIST" | "ALLOWLIST")}
              className="w-full px-2.5 py-2 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950"
            >
              <option value="BLOCKLIST">BLOCKLIST (Recommend Only)</option>
              <option value="ALLOWLIST">ALLOWLIST (Trusted IP)</option>
            </select>
            <input
              type="text"
              value={newReason}
              onChange={(e) => setNewReason(e.target.value)}
              placeholder="Reason (e.g. Credential stuffing source)"
              className="w-full px-2.5 py-2 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950"
            />
            <button
              type="submit"
              className="w-full py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white font-semibold"
            >
              Add IP Entry
            </button>
          </form>

          <div className="divide-y divide-slate-100 dark:divide-slate-800 text-xs">
            {entries.map((entry) => (
              <div key={entry.id} className="py-2 flex items-center justify-between gap-2">
                <div>
                  <p className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                    {entry.ipAddress}{" "}
                    <span
                      className={`text-[10px] px-1.5 py-0.5 rounded ${
                        entry.listType === "BLOCKLIST"
                          ? "bg-rose-500/15 text-rose-500"
                          : "bg-emerald-500/15 text-emerald-500"
                      }`}
                    >
                      {entry.listType}
                    </span>
                  </p>
                  <p className="text-[11px] text-slate-500">{entry.reason}</p>
                </div>
                <button
                  type="button"
                  onClick={() => handleRemoveEntry(entry.id)}
                  className="p-1 text-rose-500 hover:bg-rose-50 dark:hover:bg-rose-950/30 rounded"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                </button>
              </div>
            ))}
          </div>
        </div>
      </div>

      <ReauthModal
        isOpen={reauthOpen}
        onClose={() => {
          setReauthOpen(false);
          setPendingAction(null);
        }}
        onSuccess={async () => {
          if (pendingAction) await pendingAction();
          setPendingAction(null);
        }}
        actionTitle="Update Tenant IP Blocklist / Allowlist"
      />
    </div>
  );
}
