"use client";

import React, { useState } from "react";
import { createPortal } from "react-dom";
import { Building2, ShieldAlert, CheckCircle, X, ShieldX, Database } from "lucide-react";
import { useOrganisation } from "@/components/OrganisationProvider";

export function OrganisationSwitcher() {
  const { currentOrg, organisations, switchOrganisation, currentUser } = useOrganisation();
  const [testResult, setTestResult] = useState<{
    show: boolean;
    status?: number;
    title?: string;
    message?: string;
    isError?: boolean;
  }>({ show: false });
  const [testing, setTesting] = useState(false);

  // Simulates an attacker or analyst attempting to access Company B while authenticated to Company A
  const handleTestCrossTenantTamper = async () => {
    setTesting(true);
    try {
      // The actor is Alex Chen (authorized ONLY for Acme Corp)
      // He maliciously tries to request CyberShield Logistics (org_cybershield)
      const res = await fetch("/api/tenant/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          userId: currentUser.id,
          requestedOrgId: "org_cybershield",
        }),
      });

      const data = await res.json();

      if (res.status === 403) {
        setTestResult({
          show: true,
          status: 403,
          title: "🛡️ Server-Enforced Isolation Verified (HTTP 403 Forbidden)",
          message: data.message || "Cross-tenant access blocked by server verification.",
          isError: false, // It's a passing security defense test!
        });
      } else {
        setTestResult({
          show: true,
          status: res.status,
          title: "Cross-Tenant Access Result",
          message: data.message || "Access evaluated.",
          isError: true,
        });
      }
    } catch {
      setTestResult({
        show: true,
        status: 500,
        title: "Connection Error",
        message: "Failed to communicate with tenant verification endpoint.",
        isError: true,
      });
    } finally {
      setTesting(false);
    }
  };

  return (
    <>
      <div className="flex flex-wrap items-center gap-2">
        {/* Customer Org Selector */}
        <div className="flex items-center gap-1.5 bg-slate-100 dark:bg-slate-900 px-2.5 py-1.5 rounded-lg border border-slate-300 dark:border-slate-800 text-xs">
          <Building2 className="w-3.5 h-3.5 text-indigo-600 dark:text-indigo-400 shrink-0" />
          <span className="text-slate-500 dark:text-slate-400 hidden sm:inline">Org:</span>
          <select
            value={currentOrg.id}
            onChange={(e) => switchOrganisation(e.target.value)}
            className="bg-transparent text-slate-800 dark:text-slate-200 font-semibold focus:outline-none cursor-pointer"
            aria-label="Active Customer Organisation"
          >
            {organisations.map((org) => (
              <option key={org.id} value={org.id} className="bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100">
                {org.name}
              </option>
            ))}
          </select>
        </div>

        {/* Cross-Tenant Security Verification Test Trigger */}
        <button
          type="button"
          onClick={handleTestCrossTenantTamper}
          disabled={testing}
          title="Simulate an analyst attempting to access another customer's logs by forging an ID"
          className="flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border text-xs font-semibold transition-all shadow-xs
            bg-rose-50 hover:bg-rose-100 text-rose-700 border-rose-200
            dark:bg-rose-500/10 dark:hover:bg-rose-500/20 dark:text-rose-400 dark:border-rose-500/30"
        >
          <ShieldAlert className="w-3.5 h-3.5 text-rose-500" />
          <span className="hidden md:inline">Test Tenant Isolation</span>
          <span className="md:hidden">Isolation Test</span>
        </button>
      </div>

      {/* Security Demonstration Modal (portaled to body so sticky header blur never clips it) */}
      {testResult.show &&
        typeof document !== "undefined" &&
        createPortal(
          <div className="fixed inset-0 z-[100] flex items-center justify-center p-4 bg-black/70 backdrop-blur-xs overflow-y-auto">
            <div className="w-full max-w-lg max-h-[90vh] overflow-y-auto rounded-xl bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-800 p-6 shadow-2xl space-y-4">
              <div className="flex items-start justify-between">
                <div className="flex items-center gap-3">
                  <div className="p-2.5 rounded-lg bg-emerald-100 dark:bg-emerald-500/20 text-emerald-700 dark:text-emerald-400">
                    <CheckCircle className="w-6 h-6" />
                  </div>
                  <div>
                    <h3 className="text-sm font-bold text-slate-900 dark:text-white">
                      {testResult.title}
                    </h3>
                    <p className="text-xs text-slate-500 dark:text-slate-400">
                      OWASP Multi-Tenant Data Isolation Test
                    </p>
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => setTestResult({ show: false })}
                  className="text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
                >
                  <X className="w-5 h-5" />
                </button>
              </div>

              <div className="p-3.5 rounded-lg bg-slate-50 dark:bg-slate-950/80 border border-slate-200 dark:border-slate-800 text-xs space-y-2">
                <p className="font-semibold text-slate-800 dark:text-slate-200">
                  Security Scenario:
                </p>
                <p className="text-slate-600 dark:text-slate-400">
                  User <strong>{currentUser.name}</strong> (authenticated to <em>{currentOrg.name}</em>) attempted to query logs for <em>CyberShield Logistics</em> by altering the organisation parameter.
                </p>
                <div className="p-2.5 rounded bg-rose-50 dark:bg-rose-950/40 border border-rose-200 dark:border-rose-900/50 text-rose-800 dark:text-rose-300 font-mono text-[11px]">
                  {testResult.message}
                </div>
              </div>

              <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                <strong>Why this matters:</strong> Sentinel Desk enforces membership on the server and rejects client-supplied IDs without valid database membership records.
              </p>

              <div className="flex justify-end pt-2 border-t border-slate-200 dark:border-slate-800">
                <button
                  type="button"
                  onClick={() => setTestResult({ show: false })}
                  className="px-4 py-1.5 rounded-lg bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 text-xs font-semibold hover:opacity-90 transition"
                >
                  Dismiss
                </button>
              </div>
            </div>
          </div>,
          document.body
        )}
    </>
  );
}
