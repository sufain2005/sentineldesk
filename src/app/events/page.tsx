"use client";

import React, { useState, useEffect } from "react";
import { EventsTable } from "@/components/EventsTable";
import { StatusBanner } from "@/components/StatusBanner";
import { Radio, ShieldCheck, Building2 } from "lucide-react";
import { useOrganisation } from "@/components/OrganisationProvider";
import { SecurityEvent } from "@/types/security";
import { EventsTableSkeleton } from "@/components/LoadingSkeleton";

export default function EventsPage() {
  const { currentOrg, currentUser } = useOrganisation();
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [loading, setLoading] = useState(true);
  const [isLiveDatabase, setIsLiveDatabase] = useState(false);

  useEffect(() => {
    let isMounted = true;
    async function fetchEvents() {
      setLoading(true);
      try {
        const res = await fetch(
          `/api/events?orgId=${encodeURIComponent(currentOrg.id)}&userId=${encodeURIComponent(
            currentUser.id
          )}`
        );
        if (res.ok) {
          const json = await res.json();
          if (isMounted) {
            setEvents(json.events || []);
            setIsLiveDatabase(Boolean(json.isLiveDatabase));
          }
        }
      } catch (err) {
        console.error("Failed to fetch tenant events", err);
      } finally {
        if (isMounted) setLoading(false);
      }
    }

    fetchEvents();
    return () => {
      isMounted = false;
    };
  }, [currentOrg.id, currentUser.id]);

  return (
    <div className="space-y-6">
      {/* Sample Data Notice */}
      <StatusBanner statusText="Events Explorer (Tenant Isolated)" />

      {/* Header and Telemetry Stream Status */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-2 border-b border-slate-200 dark:border-slate-800/80">
        <div>
          <div className="flex items-center gap-2">
            <span className="p-1.5 rounded-lg bg-indigo-50 dark:bg-indigo-500/10 text-indigo-600 dark:text-indigo-400 border border-indigo-200 dark:border-indigo-500/20">
              <Radio className="w-4 h-4" />
            </span>
            <h2 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
              Security Events Stream
            </h2>
            <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-xs font-semibold bg-indigo-100 text-indigo-800 dark:bg-indigo-500/20 dark:text-indigo-300 border border-indigo-200 dark:border-indigo-500/30">
              <Building2 className="w-3 h-3" />
              {currentOrg.name}
            </span>
          </div>
          <p className="text-sm text-slate-600 dark:text-slate-400 mt-1">
            Displaying security telemetry strictly partitioned for <strong>{currentOrg.name}</strong> (<code>{currentOrg.id}</code>).
          </p>
        </div>

        <div className="flex items-center gap-3 text-xs">
          <div className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-100 dark:bg-slate-900 border border-slate-200 dark:border-slate-800 text-slate-700 dark:text-slate-400 font-mono shadow-xs">
            <ShieldCheck className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" />
            <span>Storage: {isLiveDatabase ? "Live PostgreSQL" : "Scoped In-Memory"}</span>
          </div>
        </div>
      </div>

      {/* Interactive Events Table with Loading / Empty / Error demonstration controls */}
      {loading ? (
        <EventsTableSkeleton />
      ) : (
        <EventsTable initialEvents={events} />
      )}
    </div>
  );
}
