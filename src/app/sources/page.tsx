import React from "react";
import Link from "next/link";
import { Layers, ShieldCheck, KeyRound, ArrowLeft, Lock } from "lucide-react";
import { StatusBanner } from "@/components/StatusBanner";

export const metadata = {
  title: "Event Sources | Sentinel Desk",
  description: "Manage registered security event sources, API keys, and ingestion tokens.",
};

const SAMPLE_SOURCES = [
  {
    id: "src_01",
    name: "auth-service",
    type: "IDP_AUTHENTICATION",
    status: "ACTIVE",
    lastHeartbeat: "10s ago",
    eventsIngested: "8,920",
    keyPrefix: "sk_live_auth_...",
  },
  {
    id: "src_02",
    name: "aws-cloudtrail",
    type: "CLOUD_AUDIT_LOGS",
    status: "ACTIVE",
    lastHeartbeat: "45s ago",
    eventsIngested: "3,110",
    keyPrefix: "sk_live_trail_...",
  },
  {
    id: "src_03",
    name: "okta-idp",
    type: "SSO_PROVIDER",
    status: "ACTIVE",
    lastHeartbeat: "2m ago",
    eventsIngested: "1,840",
    keyPrefix: "sk_live_okta_...",
  },
  {
    id: "src_04",
    name: "bastion-ssh-01",
    type: "INFRASTRUCTURE_SSH",
    status: "ACTIVE",
    lastHeartbeat: "5m ago",
    eventsIngested: "620",
    keyPrefix: "sk_live_ssh_...",
  },
  {
    id: "src_05",
    name: "api-gateway",
    type: "EDGE_ROUTER",
    status: "ACTIVE",
    lastHeartbeat: "12s ago",
    eventsIngested: "330",
    keyPrefix: "sk_live_gw_...",
  },
];

export default function SourcesPage() {
  return (
    <div className="space-y-6">
      <StatusBanner
        currentStage={1}
        stageName="Stage 1: Ingestion Sources Preview"
      />

      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-2 border-b border-slate-800/80">
        <div>
          <div className="flex items-center gap-2">
            <span className="p-1.5 rounded-lg bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">
              <Layers className="w-4 h-4" />
            </span>
            <h2 className="text-2xl font-bold tracking-tight text-white">
              Event Sources &amp; Ingestion Credentials
            </h2>
          </div>
          <p className="text-sm text-slate-400 mt-1">
            Registered event streaming clients, hashed API credentials, and ingestion endpoints.
          </p>
        </div>

        <Link
          href="/events"
          className="inline-flex items-center gap-2 px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 text-xs text-slate-300 font-medium transition"
        >
          <ArrowLeft className="w-3.5 h-3.5" />
          <span>Back to Events Feed</span>
        </Link>
      </div>

      <div className="rounded-xl border border-emerald-900/50 bg-emerald-950/20 p-5">
        <h3 className="text-sm font-semibold text-emerald-300 flex items-center gap-2">
          <Lock className="w-4 h-4" />
          <span>Security Architecture Specification (Stage 4)</span>
        </h3>
        <p className="text-xs text-slate-300 mt-2 leading-relaxed">
          In Stage 4, event source ingestion will require an authenticated Bearer token. To uphold strict security standards:
          <strong> source API secrets will never be stored in plain text</strong>; they will be stored strictly as cryptographic hashes (Argon2id/bcrypt), and payload schemas will be rigorously validated.
        </p>
      </div>

      <div className="rounded-xl border border-slate-800 bg-slate-900/60 overflow-hidden shadow-lg">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs sm:text-sm">
            <thead>
              <tr className="bg-slate-950/80 border-b border-slate-800 text-slate-400 font-medium">
                <th className="py-3 px-4">Source Identifier</th>
                <th className="py-3 px-4">Integration Type</th>
                <th className="py-3 px-4">Status</th>
                <th className="py-3 px-4">Total Ingested</th>
                <th className="py-3 px-4">Credential Key Hash</th>
                <th className="py-3 px-4">Heartbeat</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 font-mono text-xs">
              {SAMPLE_SOURCES.map((source) => (
                <tr key={source.id} className="hover:bg-slate-800/30">
                  <td className="py-3 px-4 font-semibold text-slate-200">
                    {source.name}
                  </td>
                  <td className="py-3 px-4 text-slate-400 font-sans">
                    <span className="px-2 py-0.5 rounded bg-slate-800 text-slate-300 border border-slate-700 text-xs">
                      {source.type}
                    </span>
                  </td>
                  <td className="py-3 px-4 font-sans">
                    <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded text-[11px] font-semibold bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">
                      <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse" />
                      {source.status}
                    </span>
                  </td>
                  <td className="py-3 px-4 text-slate-300 font-sans">
                    {source.eventsIngested}
                  </td>
                  <td className="py-3 px-4 text-slate-500">
                    {source.keyPrefix} [HASHED]
                  </td>
                  <td className="py-3 px-4 text-slate-400 font-sans">
                    {source.lastHeartbeat}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
