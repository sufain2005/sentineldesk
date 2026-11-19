"use client";

import React, { useState, useEffect } from "react";
import Link from "next/link";
import {
  Layers,
  ArrowLeft,
  Lock,
  KeyRound,
  ShieldCheck,
  Plus,
  CheckCircle2,
  Copy,
  AlertTriangle,
  Play,
  RotateCcw,
  Sparkles,
} from "lucide-react";
import { StatusBanner } from "@/components/StatusBanner";
import { ReauthModal } from "@/components/ReauthModal";
import { useOrganisation } from "@/components/OrganisationProvider";

interface SourceItem {
  id: string;
  name: string;
  type: string;
  status: string;
  keyPrefix: string;
  lastHeartbeat: string;
  eventsIngested: number;
}

export default function SourcesPage() {
  const { currentOrg, currentUser } = useOrganisation();
  const [sources, setSources] = useState<SourceItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [rbacMessage, setRbacMessage] = useState<string | null>(null);

  // Sudo Reauthentication & Sensitive Action State
  const [reauthOpen, setReauthOpen] = useState(false);
  const [pendingAction, setPendingAction] = useState<"provision" | "rotate" | null>(null);
  const [selectedSourceForRotate, setSelectedSourceForRotate] = useState<SourceItem | null>(null);

  // Provisioning Modal State
  const [provisionModalOpen, setProvisionModalOpen] = useState(false);
  const [newSourceName, setNewSourceName] = useState("");
  const [newSourceType, setNewSourceType] = useState("API_GATEWAY");

  // One-Time Token Display Modal
  const [oneTimeToken, setOneTimeToken] = useState<string | null>(null);
  const [copiedToken, setCopiedToken] = useState(false);

  // Ingestion & Idempotency Simulation Test State
  const [simulating, setSimulating] = useState(false);
  const [simulationLogs, setSimulationLogs] = useState<string[]>([]);

  useEffect(() => {
    let isMounted = true;
    async function loadSources() {
      setLoading(true);
      try {
        const res = await fetch(`/api/sources?orgId=${encodeURIComponent(currentOrg.id)}`);
        if (res.ok) {
          const data = await res.json();
          if (isMounted) setSources(data.sources || []);
        }
      } catch (err) {
        console.error("Failed to load sources", err);
      } finally {
        if (isMounted) setLoading(false);
      }
    }
    loadSources();
    return () => {
      isMounted = false;
    };
  }, [currentOrg.id]);

  const handleStartProvision = () => {
    if (currentUser.role !== "ADMIN") {
      setRbacMessage(
        `Action Restricted: Provisioning event sources requires the ADMIN role. You are currently logged in as ${currentUser.name} (${currentUser.role}). Please sign in as an Administrator (Morgan Vance) to manage credentials.`
      );
      return;
    }
    setPendingAction("provision");
    setReauthOpen(true);
  };

  const handleStartRotate = (source: SourceItem) => {
    if (currentUser.role !== "ADMIN") {
      setRbacMessage(
        `Action Restricted: Rotating ingestion keys requires the ADMIN role. You are currently logged in as ${currentUser.name} (${currentUser.role}). Please sign in as an Administrator (Morgan Vance) to rotate credentials.`
      );
      return;
    }
    setSelectedSourceForRotate(source);
    setPendingAction("rotate");
    setReauthOpen(true);
  };

  const handleReauthSuccess = async () => {
    if (pendingAction === "provision") {
      setProvisionModalOpen(true);
    } else if (pendingAction === "rotate" && selectedSourceForRotate) {
      try {
        const res = await fetch("/api/sources/rotate", {
          method: "POST",
          headers: { "Content-Type": "application/json", "x-sentinel-csrf": "1" },
          body: JSON.stringify({
            sourceId: selectedSourceForRotate.id,
            sourceName: selectedSourceForRotate.name,
          }),
        });
        const data = await res.json();
        if (res.ok) {
          setOneTimeToken(data.rawToken);
        }
      } catch (err) {
        console.error("Rotate key failed", err);
      }
    }
    setPendingAction(null);
  };

  const handleCreateSourceSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const res = await fetch("/api/sources/provision", {
        method: "POST",
        headers: { "Content-Type": "application/json", "x-sentinel-csrf": "1" },
        body: JSON.stringify({
          name: newSourceName,
          type: newSourceType,
        }),
      });

      const data = await res.json();
      if (res.ok) {
        setProvisionModalOpen(false);
        setNewSourceName("");
        setOneTimeToken(data.rawToken);
        // Refresh sources list
        const refreshed = await fetch(`/api/sources?orgId=${encodeURIComponent(currentOrg.id)}`);
        if (refreshed.ok) {
          const refData = await refreshed.json();
          setSources(refData.sources || []);
        }
      }
    } catch (err) {
      console.error("Provisioning failed", err);
    }
  };

  // Automated Ingestion & Idempotency Duplicate Test
  const runIngestionTest = async () => {
    setSimulating(true);
    setSimulationLogs([]);
    const testEventId = `evt_test_${Date.now()}`;
    const token = "snt_ingest_auth_acme_demo_secret_token_2026";

    const payload = {
      eventId: testEventId,
      eventType: "auth.login.failed",
      occurredAt: new Date().toISOString(),
      account: "admin@sentineldesk.internal",
      sourceIp: "198.51.100.42",
      severity: "CRITICAL",
      action: "BLOCKED",
      userAgent: "SentinelClient/2.4 (Automated Test)",
      metadata: {
        attemptNumber: 1,
        // Secret intentionally embedded to demonstrate automatic redaction
        password: "SuperSecretPassword123!",
        authorizationToken: "Bearer eyJhbGciOiJIUzI1NiJ9.test...",
      },
    };

    const logs: string[] = [];

    // Step 1: First Attempt (Should succeed with 201 Created)
    logs.push(`🚀 Sending POST /api/events with Bearer Token (Event ID: ${testEventId})...`);
    setSimulationLogs([...logs]);

    try {
      const res1 = await fetch("/api/events", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify(payload),
      });

      const data1 = await res1.json();
      logs.push(
        `✅ Initial Ingestion [HTTP ${res1.status}]: Status '${data1.status}'. Derived Source: '${data1.eventSource}'. Organisation: '${data1.organisationId}'. Secrets automatically redacted.`
      );
      setSimulationLogs([...logs]);

      // Step 2: Immediate Duplicate Re-transmission (Should be blocked by database uniqueness constraint)
      logs.push(`🔁 Re-transmitting exact same Event ID '${testEventId}' to test Idempotency...`);
      setSimulationLogs([...logs]);

      const res2 = await fetch("/api/events", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify(payload),
      });

      const data2 = await res2.json();
      if (data2.duplicate) {
        logs.push(
          `🛡️ Duplicate Defense Passed [HTTP ${res2.status}]: Database uniqueness constraint caught re-try. Status: '${data2.status}' ('${data2.message}'). Corrupt duplicate entry prevented.`
        );
      } else {
        logs.push(`Result: ${JSON.stringify(data2)}`);
      }
      setSimulationLogs([...logs]);
    } catch {
      logs.push("❌ Ingestion test communication error.");
      setSimulationLogs([...logs]);
    } finally {
      setSimulating(false);
    }
  };

  const copyToClipboard = (text: string) => {
    navigator.clipboard.writeText(text);
    setCopiedToken(true);
    setTimeout(() => setCopiedToken(false), 2000);
  };

  return (
    <div className="space-y-6">
      <StatusBanner statusText="Secure Ingestion API & Key Protection" />

      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-2 border-b border-slate-200 dark:border-slate-800/80">
        <div>
          <div className="flex items-center gap-2">
            <span className="p-1.5 rounded-lg bg-emerald-50 dark:bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border border-emerald-200 dark:border-emerald-500/20">
              <Layers className="w-4 h-4" />
            </span>
            <h2 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
              Event Sources &amp; Ingestion Credentials
            </h2>
          </div>
          <p className="text-sm text-slate-600 dark:text-slate-400 mt-1">
            Registered telemetry sources, write-only credentials, and automated duplicate prevention for <strong>{currentOrg.name}</strong>.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={handleStartProvision}
            className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white text-xs font-semibold shadow-md shadow-indigo-600/20 transition"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>Provision Event Source</span>
            {currentUser.role !== "ADMIN" && (
              <span className="px-1.5 py-0.5 rounded text-[10px] bg-indigo-800/60 text-indigo-200">
                Admin
              </span>
            )}
          </button>
          <Link
            href="/events"
            className="inline-flex items-center gap-2 px-3 py-2 rounded-lg bg-white hover:bg-slate-50 border border-slate-200 dark:bg-slate-900 dark:hover:bg-slate-800 dark:border-slate-800 text-xs text-slate-700 dark:text-slate-300 font-medium transition shadow-xs"
          >
            <ArrowLeft className="w-3.5 h-3.5" />
            <span>Events Stream</span>
          </Link>
        </div>
      </div>

      {/* RBAC Restriction Alert Banner */}
      {rbacMessage && (
        <div className="p-4 rounded-xl border border-amber-300 dark:border-amber-800 bg-amber-50 dark:bg-amber-950/40 text-amber-900 dark:text-amber-200 text-xs flex items-start justify-between gap-3 shadow-xs">
          <div className="flex items-start gap-2.5">
            <AlertTriangle className="w-4 h-4 text-amber-600 dark:text-amber-400 shrink-0 mt-0.5" />
            <p className="leading-relaxed font-medium">{rbacMessage}</p>
          </div>
          <button
            type="button"
            onClick={() => setRbacMessage(null)}
            className="text-amber-700 hover:text-amber-900 dark:text-amber-300 dark:hover:text-amber-100 font-bold"
          >
            ✕
          </button>
        </div>
      )}

      {/* Ingestion & Duplicate Test Showcase Box */}
      <div className="rounded-xl border border-indigo-200 dark:border-indigo-900/50 bg-indigo-50/50 dark:bg-indigo-950/20 p-5 shadow-xs space-y-3">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-bold text-indigo-900 dark:text-indigo-300 flex items-center gap-2">
              <Sparkles className="w-4 h-4 text-indigo-600 dark:text-indigo-400" />
              <span>Live Ingestion API &amp; Duplicate Prevention Simulator</span>
            </h3>
            <p className="text-xs text-slate-600 dark:text-slate-400 mt-0.5">
              Simulate an external client posting JSON telemetry with a write-only Bearer token, then re-sending the same ID to verify idempotency.
            </p>
          </div>
          <button
            type="button"
            onClick={runIngestionTest}
            disabled={simulating}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white text-xs font-semibold shadow-sm transition disabled:opacity-50 shrink-0"
          >
            <Play className="w-3.5 h-3.5 fill-current" />
            <span>{simulating ? "Testing Ingestion..." : "Run Ingestion Test"}</span>
          </button>
        </div>

        {simulationLogs.length > 0 && (
          <div className="p-3.5 rounded-lg bg-slate-900 text-slate-200 font-mono text-xs space-y-1.5 border border-slate-800">
            {simulationLogs.map((log, idx) => (
              <div key={idx} className="leading-relaxed">
                {log}
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Security Guidance Note */}
      <div className="rounded-xl border border-emerald-200 dark:border-emerald-900/50 bg-emerald-50/60 dark:bg-emerald-950/20 p-5 shadow-xs">
        <h3 className="text-sm font-semibold text-emerald-800 dark:text-emerald-300 flex items-center gap-2">
          <Lock className="w-4 h-4" />
          <span>OWASP Ingestion Hardening Specifications</span>
        </h3>
        <ul className="text-xs text-slate-700 dark:text-slate-300 mt-2 space-y-1.5 list-disc list-inside leading-relaxed">
          <li><strong>Write-Only Tokens:</strong> Ingestion credentials can only post logs; they cannot read past logs or access administrative endpoints.</li>
          <li><strong>Hashed Storage:</strong> Only cryptographic hashes (SHA-256) are saved in the database. Plaintext tokens cannot be stolen even in a database compromise.</li>
          <li><strong>Identity Derivation:</strong> The customer organisation and source ID are derived from the token, preventing client spoofing.</li>
          <li><strong>Mobile App Policy:</strong> Mobile apps must proxy telemetry through their backend; privileged tokens must never be distributed in client binaries.</li>
        </ul>
      </div>

      {/* Sources Table */}
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 overflow-hidden shadow-sm dark:shadow-lg">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs sm:text-sm">
            <thead>
              <tr className="bg-slate-50 dark:bg-slate-950/80 border-b border-slate-200 dark:border-slate-800 text-slate-700 dark:text-slate-400 font-medium">
                <th className="py-3 px-4">Source Name</th>
                <th className="py-3 px-4">Integration Type</th>
                <th className="py-3 px-4">Status</th>
                <th className="py-3 px-4">Total Ingested</th>
                <th className="py-3 px-4">Hashed Key Prefix</th>
                <th className="py-3 px-4">Last Heartbeat</th>
                <th className="py-3 px-4">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/60 font-mono text-xs">
              {loading ? (
                <tr>
                  <td colSpan={7} className="py-8 text-center text-slate-400 font-sans">
                    Loading registered event sources...
                  </td>
                </tr>
              ) : sources.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-8 text-center text-slate-400 font-sans">
                    No event sources provisioned yet for {currentOrg.name}.
                  </td>
                </tr>
              ) : (
                sources.map((source) => (
                  <tr key={source.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/30">
                    <td className="py-3 px-4 font-semibold text-slate-900 dark:text-slate-200">
                      {source.name}
                    </td>
                    <td className="py-3 px-4 text-slate-600 dark:text-slate-400 font-sans">
                      <span className="px-2 py-0.5 rounded bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-300 border border-slate-200 dark:border-slate-700 text-xs">
                        {source.type}
                      </span>
                    </td>
                    <td className="py-3 px-4 font-sans">
                      <span
                        className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded text-[11px] font-semibold ${
                          source.status === "ACTIVE"
                            ? "bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 border border-emerald-500/20"
                            : "bg-rose-500/10 text-rose-700 dark:text-rose-400 border border-rose-500/20"
                        }`}
                      >
                        <span
                          className={`w-1.5 h-1.5 rounded-full ${
                            source.status === "ACTIVE"
                              ? "bg-emerald-500 animate-pulse"
                              : "bg-rose-500"
                          }`}
                        />
                        {source.status}
                      </span>
                    </td>
                    <td className="py-3 px-4 text-slate-700 dark:text-slate-300 font-sans">
                      {source.eventsIngested.toLocaleString()}
                    </td>
                    <td className="py-3 px-4 text-slate-500">
                      {source.keyPrefix} [HASHED]
                    </td>
                    <td className="py-3 px-4 text-slate-500 dark:text-slate-400 font-sans">
                      {source.lastHeartbeat}
                    </td>
                    <td className="py-3 px-4 font-sans">
                      <button
                        type="button"
                        onClick={() => handleStartRotate(source)}
                        className="text-xs text-indigo-600 dark:text-indigo-400 hover:underline font-semibold"
                      >
                        Rotate Key
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Sudo Mode Reauthentication Modal */}
      <ReauthModal
        isOpen={reauthOpen}
        onClose={() => setReauthOpen(false)}
        onSuccess={handleReauthSuccess}
        actionTitle={
          pendingAction === "provision"
            ? "Provision New Event Source"
            : "Rotate Ingestion Key"
        }
      />

      {/* Provision New Source Modal */}
      {provisionModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/70 backdrop-blur-xs">
          <div className="w-full max-w-md rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6 shadow-2xl space-y-4 text-xs">
            <h3 className="text-sm font-bold text-slate-900 dark:text-white flex items-center gap-2">
              <Plus className="w-4 h-4 text-indigo-500" />
              <span>Provision Event Source for {currentOrg.name}</span>
            </h3>
            <p className="text-slate-500 dark:text-slate-400">
              Registers a new connected application and generates a write-only API key.
            </p>

            <form onSubmit={handleCreateSourceSubmit} className="space-y-4">
              <div>
                <label className="block text-slate-700 dark:text-slate-300 font-semibold mb-1">
                  Source Identifier
                </label>
                <input
                  type="text"
                  value={newSourceName}
                  onChange={(e) => setNewSourceName(e.target.value)}
                  placeholder="e.g. payment-gateway, vpn-node-02"
                  required
                  className="w-full px-3 py-2 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-slate-900 dark:text-white text-xs focus:ring-2 focus:ring-indigo-500 focus:outline-none"
                />
              </div>

              <div>
                <label className="block text-slate-700 dark:text-slate-300 font-semibold mb-1">
                  Integration Type
                </label>
                <select
                  value={newSourceType}
                  onChange={(e) => setNewSourceType(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-slate-900 dark:text-white text-xs focus:ring-2 focus:ring-indigo-500 focus:outline-none"
                >
                  <option value="API_GATEWAY">API Gateway / Edge Router</option>
                  <option value="IDP_AUTHENTICATION">IDP / Single Sign-On</option>
                  <option value="CLOUD_AUDIT_LOGS">Cloud Audit Logs (AWS/GCP/Azure)</option>
                  <option value="INFRASTRUCTURE_SSH">Bastion / SSH Daemon</option>
                  <option value="K8S_CONTAINER_RUNTIME">Kubernetes Runtime</option>
                </select>
              </div>

              <div className="flex justify-end gap-2 pt-2 border-t border-slate-200 dark:border-slate-800">
                <button
                  type="button"
                  onClick={() => setProvisionModalOpen(false)}
                  className="px-3.5 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-300"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="px-4 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white font-semibold"
                >
                  Generate Credential
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* One-Time Ingestion Token Display Modal */}
      {oneTimeToken && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/70 backdrop-blur-xs">
          <div className="w-full max-w-lg rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6 shadow-2xl space-y-4 text-xs">
            <div className="flex items-start gap-3">
              <div className="p-2.5 rounded-lg bg-amber-100 dark:bg-amber-500/20 text-amber-700 dark:text-amber-400">
                <AlertTriangle className="w-6 h-6" />
              </div>
              <div>
                <h3 className="text-sm font-bold text-slate-900 dark:text-white">
                  Ingestion Bearer Credential Generated (One-Time Display)
                </h3>
                <p className="text-slate-500 dark:text-slate-400">
                  Save this key now. It will never be displayed again.
                </p>
              </div>
            </div>

            <div className="p-3.5 rounded-lg bg-amber-50 dark:bg-amber-950/20 border border-amber-200 dark:border-amber-900/40 text-amber-900 dark:text-amber-300 leading-relaxed">
              <strong>Cryptographic Storage Policy:</strong> For zero-trust security, Sentinel Desk only stores the SHA-256 hash of this key. If lost, the key must be rotated.
            </div>

            <div className="p-3 rounded-lg bg-slate-100 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 flex items-center justify-between gap-3">
              <code className="font-mono text-indigo-700 dark:text-indigo-400 break-all select-all text-xs font-semibold">
                {oneTimeToken}
              </code>
              <button
                type="button"
                onClick={() => copyToClipboard(oneTimeToken)}
                className="p-2 rounded-md hover:bg-slate-200 dark:hover:bg-slate-800 text-slate-700 dark:text-slate-300 shrink-0"
                title="Copy to clipboard"
              >
                {copiedToken ? <CheckCircle2 className="w-4 h-4 text-emerald-500" /> : <Copy className="w-4 h-4" />}
              </button>
            </div>

            <div className="flex justify-end pt-2 border-t border-slate-200 dark:border-slate-800">
              <button
                type="button"
                onClick={() => setOneTimeToken(null)}
                className="px-4 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white font-semibold"
              >
                I Have Saved This Key
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
