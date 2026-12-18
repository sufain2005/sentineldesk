"use client";

import React, { useState, useEffect, useCallback } from "react";
import { Target, ShieldAlert, KeyRound, Trash2, Plus, Lock, CheckCircle2, AlertTriangle } from "lucide-react";
import { StatusBanner } from "@/components/StatusBanner";
import { ReauthModal } from "@/components/ReauthModal";
import { useOrganisation } from "@/components/OrganisationProvider";

interface HoneytokenItem {
  id: string;
  type: "USERNAME" | "API_KEY" | "HIDDEN_ROUTE";
  label: string;
  username?: string | null;
  keyPrefix?: string | null;
  routePath?: string | null;
  createdAt: string;
}

interface ThresholdConfig {
  bruteForceThreshold: number;
  bruteForceWindowSec: number;
  credStuffingUserThreshold: number;
  credStuffingWindowSec: number;
  scanner404Threshold: number;
  scannerWindowSec: number;
}

export default function DetectionsPage() {
  const { currentOrg, currentUser } = useOrganisation();
  const [honeytokens, setHoneytokens] = useState<HoneytokenItem[]>([]);
  const [config, setConfig] = useState<ThresholdConfig | null>(null);
  const [loading, setLoading] = useState(true);
  const [feedback, setFeedback] = useState<{ type: "ok" | "err"; text: string } | null>(null);
  const [generatedFakeKey, setGeneratedFakeKey] = useState<string | null>(null);

  // Create Honeytoken Form
  const [htType, setHtType] = useState<"USERNAME" | "API_KEY" | "HIDDEN_ROUTE">("USERNAME");
  const [htLabel, setHtLabel] = useState("");
  const [htValue, setHtValue] = useState("");

  // Sudo Modal
  const [reauthOpen, setReauthOpen] = useState(false);
  const [pendingAction, setPendingAction] = useState<(() => Promise<void>) | null>(null);

  const loadData = useCallback(async () => {
    setLoading(true);
    try {
      const [resHt, resCfg] = await Promise.all([
        fetch("/api/honeytokens"),
        fetch("/api/detections/config"),
      ]);
      if (resHt.ok) {
        const d = await resHt.json();
        setHoneytokens(d.honeytokens || []);
      }
      if (resCfg.ok) {
        const c = await resCfg.json();
        setConfig(c.config);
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
        text: `Restricted: Only ADMIN users can modify honeytokens or detection thresholds (current role: ${currentUser.role}).`,
      });
      return;
    }
    setPendingAction(() => fn);
    setReauthOpen(true);
  };

  const handleCreateHoneytoken = async (e: React.FormEvent) => {
    e.preventDefault();
    requireAdminAction(async () => {
      const res = await fetch("/api/honeytokens", {
        method: "POST",
        headers: { "Content-Type": "application/json", "x-sentinel-csrf": "1" },
        body: JSON.stringify({ type: htType, label: htLabel, value: htValue || undefined }),
      });
      const data = await res.json();
      if (!res.ok) {
        setFeedback({ type: "err", text: data.error || "Failed to create honeytoken." });
        return;
      }
      setHtLabel("");
      setHtValue("");
      if (data.generatedFakeKey) {
        setGeneratedFakeKey(data.generatedFakeKey);
      }
      setFeedback({ type: "ok", text: "Honeytoken created and sealed in audit history." });
      await loadData();
    });
  };

  const handleDeleteHoneytoken = (id: string) => {
    requireAdminAction(async () => {
      const res = await fetch(`/api/honeytokens?id=${encodeURIComponent(id)}`, {
        method: "DELETE",
        headers: { "x-sentinel-csrf": "1" },
      });
      if (res.ok) {
        setFeedback({ type: "ok", text: "Honeytoken removed and audit logged." });
        await loadData();
      }
    });
  };

  const handleSaveThresholds = (e: React.FormEvent) => {
    e.preventDefault();
    if (!config) return;
    requireAdminAction(async () => {
      const res = await fetch("/api/detections/config", {
        method: "PATCH",
        headers: { "Content-Type": "application/json", "x-sentinel-csrf": "1" },
        body: JSON.stringify(config),
      });
      const data = await res.json();
      if (!res.ok) {
        setFeedback({ type: "err", text: data.error || "Failed to update thresholds." });
        return;
      }
      setConfig(data.config);
      setFeedback({ type: "ok", text: "Tenant detection thresholds updated and audit logged." });
    });
  };

  return (
    <div className="space-y-6">
      <StatusBanner statusText="MITRE ATT&CK Detectors, Honeytokens & Per-Tenant Thresholds" />

      <div className="border-b border-slate-200 dark:border-slate-800 pb-3">
        <div className="flex items-center gap-2">
          <Target className="w-5 h-5 text-indigo-500" />
          <h2 className="text-2xl font-bold text-slate-900 dark:text-white">
            Detections &amp; Honeytokens
          </h2>
        </div>
        <p className="text-sm text-slate-600 dark:text-slate-400 mt-1">
          Configure decoy assets and per-tenant detection thresholds for <strong>{currentOrg.name}</strong>.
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

      {generatedFakeKey && (
        <div className="p-4 rounded-xl bg-rose-50 dark:bg-rose-950/30 border border-rose-300 dark:border-rose-800 text-xs space-y-1">
          <p className="font-bold text-rose-800 dark:text-rose-200">
            One-Time Fake Honeytoken API Key (Never valid for auth; any use triggers CRITICAL alert):
          </p>
          <code className="block p-2 rounded bg-white dark:bg-slate-950 border border-rose-200 dark:border-rose-900 font-mono break-all">
            {generatedFakeKey}
          </code>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Honeytokens Card */}
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-bold flex items-center gap-2 text-slate-900 dark:text-white">
              <KeyRound className="w-4 h-4 text-rose-500" />
              Decoy Honeytokens
            </h3>
            <span className="text-[10px] font-semibold px-2 py-0.5 rounded bg-indigo-500/10 text-indigo-500 flex items-center gap-1">
              <Lock className="w-2.5 h-2.5" /> ADMIN ONLY
            </span>
          </div>

          <form onSubmit={handleCreateHoneytoken} className="space-y-3 text-xs">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
              <select
                value={htType}
                onChange={(e) => setHtType(e.target.value as HoneytokenItem["type"])}
                className="px-2.5 py-2 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950"
              >
                <option value="USERNAME">Fake Admin Username</option>
                <option value="API_KEY">Fake API Key (Hashed)</option>
                <option value="HIDDEN_ROUTE">Fake Hidden Route</option>
              </select>
              <input
                type="text"
                required
                value={htLabel}
                onChange={(e) => setHtLabel(e.target.value)}
                placeholder="Label (e.g. Decoy Root Admin)"
                className="px-2.5 py-2 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950"
              />
            </div>
            <input
              type="text"
              value={htValue}
              onChange={(e) => setHtValue(e.target.value)}
              placeholder={
                htType === "USERNAME"
                  ? "Username (optional, auto-generated if blank)"
                  : htType === "HIDDEN_ROUTE"
                  ? "Route path (e.g. /internal/vault-export)"
                  : "Leave blank to auto-generate fake key"
              }
              className="w-full px-2.5 py-2 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950"
            />
            <button
              type="submit"
              className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white font-semibold"
            >
              <Plus className="w-3.5 h-3.5" /> Create Honeytoken
            </button>
          </form>

          <div className="divide-y divide-slate-100 dark:divide-slate-800 text-xs">
            {loading ? (
              <p className="py-4 text-slate-400">Loading honeytokens...</p>
            ) : honeytokens.length === 0 ? (
              <p className="py-4 text-slate-400">No honeytokens configured yet.</p>
            ) : (
              honeytokens.map((ht) => (
                <div key={ht.id} className="py-2.5 flex items-center justify-between gap-2">
                  <div>
                    <p className="font-semibold text-slate-900 dark:text-slate-100">{ht.label}</p>
                    <p className="font-mono text-[11px] text-slate-500">
                      {ht.type}: {ht.username || ht.keyPrefix || ht.routePath}
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => handleDeleteHoneytoken(ht.id)}
                    className="p-1.5 rounded text-rose-500 hover:bg-rose-50 dark:hover:bg-rose-950/30"
                    title="Delete honeytoken"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </div>
              ))
            )}
          </div>
        </div>

        {/* Thresholds Card */}
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-bold flex items-center gap-2 text-slate-900 dark:text-white">
              <ShieldAlert className="w-4 h-4 text-amber-500" />
              Per-Tenant Detection Thresholds
            </h3>
            <span className="text-[10px] font-semibold px-2 py-0.5 rounded bg-indigo-500/10 text-indigo-500 flex items-center gap-1">
              <Lock className="w-2.5 h-2.5" /> ADMIN ONLY
            </span>
          </div>

          {config && (
            <form onSubmit={handleSaveThresholds} className="space-y-3 text-xs">
              <div className="grid grid-cols-2 gap-3">
                <label className="space-y-1">
                  <span className="text-slate-500">Brute-Force Failures</span>
                  <input
                    type="number"
                    min={2}
                    max={100}
                    value={config.bruteForceThreshold}
                    onChange={(e) => setConfig({ ...config, bruteForceThreshold: Number(e.target.value) })}
                    className="w-full px-2.5 py-1.5 rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-slate-500">Brute-Force Window (sec)</span>
                  <input
                    type="number"
                    min={30}
                    max={3600}
                    value={config.bruteForceWindowSec}
                    onChange={(e) => setConfig({ ...config, bruteForceWindowSec: Number(e.target.value) })}
                    className="w-full px-2.5 py-1.5 rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-slate-500">Credential Stuffing (Distinct Users)</span>
                  <input
                    type="number"
                    min={2}
                    max={200}
                    value={config.credStuffingUserThreshold}
                    onChange={(e) => setConfig({ ...config, credStuffingUserThreshold: Number(e.target.value) })}
                    className="w-full px-2.5 py-1.5 rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-slate-500">Credential Stuffing Window (sec)</span>
                  <input
                    type="number"
                    min={30}
                    max={3600}
                    value={config.credStuffingWindowSec}
                    onChange={(e) => setConfig({ ...config, credStuffingWindowSec: Number(e.target.value) })}
                    className="w-full px-2.5 py-1.5 rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-slate-500">Scanner 404/403 Burst</span>
                  <input
                    type="number"
                    min={3}
                    max={500}
                    value={config.scanner404Threshold}
                    onChange={(e) => setConfig({ ...config, scanner404Threshold: Number(e.target.value) })}
                    className="w-full px-2.5 py-1.5 rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-slate-500">Scanner Window (sec)</span>
                  <input
                    type="number"
                    min={30}
                    max={3600}
                    value={config.scannerWindowSec}
                    onChange={(e) => setConfig({ ...config, scannerWindowSec: Number(e.target.value) })}
                    className="w-full px-2.5 py-1.5 rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950"
                  />
                </label>
              </div>
              <button
                type="submit"
                className="px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white font-semibold"
              >
                Save Thresholds
              </button>
            </form>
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
          if (pendingAction) {
            await pendingAction();
          }
          setPendingAction(null);
        }}
        actionTitle="Modify Detection Rules / Honeytokens"
      />
    </div>
  );
}
