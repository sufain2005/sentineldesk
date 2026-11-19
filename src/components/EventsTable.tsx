"use client";

import React, { useState, useMemo } from "react";
import { SecurityEvent } from "@/types/security";
import { SeverityBadge } from "@/components/SeverityBadge";
import { formatDateTime, formatRelativeTime } from "@/lib/utils";
import { EventsTableSkeleton } from "@/components/LoadingSkeleton";
import { EmptyState } from "@/components/EmptyState";
import { ErrorState } from "@/components/ErrorState";
import {
  Search,
  ChevronDown,
  ChevronUp,
  Globe,
  Terminal,
  SlidersHorizontal,
} from "lucide-react";

interface EventsTableProps {
  initialEvents: SecurityEvent[];
}

export function EventsTable({ initialEvents }: EventsTableProps) {
  const [searchTerm, setSearchTerm] = useState("");
  const [selectedSeverity, setSelectedSeverity] = useState<string>("ALL");
  const [selectedSource, setSelectedSource] = useState<string>("ALL");
  const [expandedEventId, setExpandedEventId] = useState<string | null>(null);

  // States to test and demo loading/error/empty UI
  const [simulatedState, setSimulatedState] = useState<"normal" | "loading" | "empty" | "error">("normal");

  // Extract unique sources for the filter dropdown
  const uniqueSources = useMemo(() => {
    const sources = new Set(initialEvents.map((e) => e.eventSource));
    return Array.from(sources);
  }, [initialEvents]);

  // Filter events based on active filters
  const filteredEvents = useMemo(() => {
    if (simulatedState === "empty") return [];

    return initialEvents.filter((event) => {
      // Severity filter
      if (selectedSeverity !== "ALL" && event.severity !== selectedSeverity) {
        return false;
      }
      // Source filter
      if (selectedSource !== "ALL" && event.eventSource !== selectedSource) {
        return false;
      }
      // Search term
      if (searchTerm.trim() !== "") {
        const query = searchTerm.toLowerCase();
        const matchesAccount = event.account.toLowerCase().includes(query);
        const matchesIp = event.sourceIp.toLowerCase().includes(query);
        const matchesType = event.eventType.toLowerCase().includes(query);
        const matchesSource = event.eventSource.toLowerCase().includes(query);
        return matchesAccount || matchesIp || matchesType || matchesSource;
      }
      return true;
    });
  }, [initialEvents, selectedSeverity, selectedSource, searchTerm, simulatedState]);

  const toggleExpand = (id: string) => {
    setExpandedEventId(expandedEventId === id ? null : id);
  };

  const handleResetFilters = () => {
    setSearchTerm("");
    setSelectedSeverity("ALL");
    setSelectedSource("ALL");
    setSimulatedState("normal");
  };

  return (
    <div className="space-y-4">
      {/* State Switcher & Simulation Controls for Portfolio Review */}
      <div className="flex flex-wrap items-center justify-between gap-3 p-3 rounded-lg bg-slate-100 dark:bg-slate-900/40 border border-slate-200 dark:border-slate-800 text-xs shadow-xs">
        <div className="flex items-center gap-2 text-slate-600 dark:text-slate-400">
          <SlidersHorizontal className="w-3.5 h-3.5 text-indigo-600 dark:text-indigo-400" />
          <span className="font-semibold text-slate-800 dark:text-slate-300">Portfolio UI Preview:</span>
          <span className="hidden sm:inline text-slate-500 dark:text-slate-400">Test how the UI renders different states:</span>
        </div>
        <div className="flex items-center gap-1.5 bg-white dark:bg-slate-950 p-1 rounded-md border border-slate-200 dark:border-slate-800 shadow-2xs">
          <button
            type="button"
            onClick={() => setSimulatedState("normal")}
            className={`px-2.5 py-1 rounded text-xs transition font-medium ${
              simulatedState === "normal"
                ? "bg-indigo-600 text-white shadow-xs"
                : "text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200"
            }`}
          >
            Normal Data
          </button>
          <button
            type="button"
            onClick={() => setSimulatedState("loading")}
            className={`px-2.5 py-1 rounded text-xs transition font-medium ${
              simulatedState === "loading"
                ? "bg-indigo-600 text-white shadow-xs"
                : "text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200"
            }`}
          >
            Loading State
          </button>
          <button
            type="button"
            onClick={() => setSimulatedState("empty")}
            className={`px-2.5 py-1 rounded text-xs transition font-medium ${
              simulatedState === "empty"
                ? "bg-indigo-600 text-white shadow-xs"
                : "text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200"
            }`}
          >
            Empty State
          </button>
          <button
            type="button"
            onClick={() => setSimulatedState("error")}
            className={`px-2.5 py-1 rounded text-xs transition font-medium ${
              simulatedState === "error"
                ? "bg-rose-600 text-white shadow-xs"
                : "text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200"
            }`}
          >
            Error State
          </button>
        </div>
      </div>

      {/* Filter and Search Bar */}
      <div className="grid grid-cols-1 sm:grid-cols-12 gap-3">
        {/* Search Input */}
        <div className="sm:col-span-6 relative">
          <div className="absolute inset-y-0 left-0 pl-3 flex items-center pointer-events-none text-slate-400 dark:text-slate-500">
            <Search className="w-4 h-4" />
          </div>
          <input
            type="text"
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            placeholder="Search by account, IP, event type, or source..."
            className="w-full pl-9 pr-3 py-2 rounded-lg bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-800 text-slate-900 dark:text-slate-100 placeholder-slate-400 dark:placeholder-slate-500 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-500 shadow-xs transition"
          />
        </div>

        {/* Severity Filter */}
        <div className="sm:col-span-3">
          <select
            value={selectedSeverity}
            onChange={(e) => setSelectedSeverity(e.target.value)}
            className="w-full px-3 py-2 rounded-lg bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-800 text-slate-900 dark:text-slate-200 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-500 shadow-xs transition"
          >
            <option value="ALL">All Severities</option>
            <option value="CRITICAL">Critical</option>
            <option value="HIGH">High</option>
            <option value="MEDIUM">Medium</option>
            <option value="LOW">Low</option>
            <option value="INFO">Info</option>
          </select>
        </div>

        {/* Source Filter */}
        <div className="sm:col-span-3">
          <select
            value={selectedSource}
            onChange={(e) => setSelectedSource(e.target.value)}
            className="w-full px-3 py-2 rounded-lg bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-800 text-slate-900 dark:text-slate-200 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-500 shadow-xs transition"
          >
            <option value="ALL">All Sources</option>
            {uniqueSources.map((source) => (
              <option key={source} value={source}>
                {source}
              </option>
            ))}
          </select>
        </div>
      </div>

      {/* Main Table / State Render */}
      {simulatedState === "loading" ? (
        <EventsTableSkeleton />
      ) : simulatedState === "error" ? (
        <ErrorState
          title="Security Event Ingestion Stream Disrupted"
          message="Failed to stream synthetic log batches. Verification endpoint timed out."
          onRetry={() => setSimulatedState("normal")}
        />
      ) : filteredEvents.length === 0 ? (
        <EmptyState
          title="No security events match criteria"
          description="Try broadening your search query or selecting 'All Severities' and 'All Sources'."
          actionText="Reset filters"
          onAction={handleResetFilters}
        />
      ) : (
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 overflow-hidden shadow-sm dark:shadow-xl">
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs sm:text-sm">
              <thead>
                <tr className="bg-slate-50 dark:bg-slate-950/80 border-b border-slate-200 dark:border-slate-800 text-slate-700 dark:text-slate-400 font-medium">
                  <th scope="col" className="py-3 px-4 w-10"></th>
                  <th scope="col" className="py-3 px-4">Timestamp (UTC)</th>
                  <th scope="col" className="py-3 px-4">Event Type</th>
                  <th scope="col" className="py-3 px-4">Severity</th>
                  <th scope="col" className="py-3 px-4">Source</th>
                  <th scope="col" className="py-3 px-4">Account / Target</th>
                  <th scope="col" className="py-3 px-4">Source IP</th>
                  <th scope="col" className="py-3 px-4">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/60 font-mono text-xs">
                {filteredEvents.map((event) => {
                  const isExpanded = expandedEventId === event.id;
                  return (
                    <React.Fragment key={event.id}>
                      <tr
                        className={`hover:bg-slate-50 dark:hover:bg-slate-800/40 transition-colors cursor-pointer ${
                          isExpanded ? "bg-indigo-50/50 dark:bg-slate-800/30" : ""
                        }`}
                        onClick={() => toggleExpand(event.id)}
                      >
                        <td className="py-3 px-4 text-center">
                          <button
                            type="button"
                            aria-label={isExpanded ? "Collapse event details" : "Expand event details"}
                            className="text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 transition"
                          >
                            {isExpanded ? (
                              <ChevronUp className="w-4 h-4" />
                            ) : (
                              <ChevronDown className="w-4 h-4" />
                            )}
                          </button>
                        </td>

                        <td className="py-3 px-4 text-slate-800 dark:text-slate-300 whitespace-nowrap">
                          <div>{formatDateTime(event.timestamp)}</div>
                          <span className="text-[10px] text-slate-500 font-sans">
                            {formatRelativeTime(event.timestamp)}
                          </span>
                        </td>

                        <td className="py-3 px-4 whitespace-nowrap font-sans">
                          <span className="px-2 py-0.5 rounded font-mono text-xs bg-slate-100 dark:bg-slate-800 text-indigo-700 dark:text-indigo-300 border border-slate-200 dark:border-slate-700 font-semibold">
                            {event.eventType}
                          </span>
                        </td>

                        <td className="py-3 px-4 whitespace-nowrap font-sans">
                          <SeverityBadge severity={event.severity} />
                        </td>

                        <td className="py-3 px-4 text-slate-700 dark:text-slate-300 whitespace-nowrap font-sans">
                          <span className="text-xs px-2 py-0.5 rounded bg-slate-100 dark:bg-slate-800/70 border border-slate-200 dark:border-slate-700/60 text-slate-700 dark:text-slate-300">
                            {event.eventSource}
                          </span>
                        </td>

                        <td className="py-3 px-4 text-slate-900 dark:text-slate-200 whitespace-nowrap font-medium">
                          {event.account}
                        </td>

                        <td className="py-3 px-4 text-slate-700 dark:text-slate-300 whitespace-nowrap">
                          <div className="flex items-center gap-1.5">
                            <Globe className="w-3.5 h-3.5 text-slate-400 dark:text-slate-500 shrink-0" />
                            <span>{event.sourceIp}</span>
                          </div>
                        </td>

                        <td className="py-3 px-4 whitespace-nowrap font-sans">
                          <span
                            className={`inline-block px-2 py-0.5 rounded text-[11px] font-semibold tracking-wider ${
                              event.action === "BLOCKED"
                                ? "bg-rose-500/10 text-rose-700 dark:text-rose-400 border border-rose-500/20"
                                : event.action === "ALERTED"
                                ? "bg-amber-500/10 text-amber-700 dark:text-amber-400 border border-amber-500/20"
                                : "bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 border border-emerald-500/20"
                            }`}
                          >
                            {event.action}
                          </span>
                        </td>
                      </tr>

                      {/* Expanded Details Row */}
                      {isExpanded && (
                        <tr className="bg-slate-50/80 dark:bg-slate-950/70">
                          <td colSpan={8} className="p-4 border-t border-b border-indigo-100 dark:border-indigo-950/40">
                            <div className="space-y-3 font-sans">
                              <div className="flex items-center justify-between">
                                <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-indigo-700 dark:text-indigo-400">
                                  <Terminal className="w-4 h-4" />
                                  <span>Synthetic Raw Payload &amp; Context Details (ID: {event.id})</span>
                                </div>
                                <span className="text-[11px] text-slate-500">
                                  Location: {event.location || "N/A"}
                                </span>
                              </div>

                              <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
                                <div className="bg-white dark:bg-slate-900/90 rounded-lg p-3 border border-slate-200 dark:border-slate-800 shadow-2xs">
                                  <p className="text-slate-600 dark:text-slate-400 font-semibold mb-1">User Agent Header</p>
                                  <p className="font-mono text-slate-800 dark:text-slate-300 break-all">
                                    {event.userAgent || "No user agent provided"}
                                  </p>
                                </div>

                                <div className="bg-white dark:bg-slate-900/90 rounded-lg p-3 border border-slate-200 dark:border-slate-800 shadow-2xs">
                                  <p className="text-slate-600 dark:text-slate-400 font-semibold mb-1">Geographic Origin</p>
                                  <p className="font-mono text-slate-800 dark:text-slate-300">
                                    {event.location || "Unknown Geo-IP"}
                                  </p>
                                </div>
                              </div>

                              <div className="bg-white dark:bg-slate-900/90 rounded-lg p-3 border border-slate-200 dark:border-slate-800 shadow-2xs">
                                <p className="text-slate-600 dark:text-slate-400 font-semibold mb-1">Event Metadata</p>
                                <pre className="font-mono text-xs text-indigo-700 dark:text-indigo-300 bg-slate-50 dark:bg-slate-950 p-2.5 rounded border border-slate-200 dark:border-slate-800 overflow-x-auto">
                                  {JSON.stringify(event.metadata || {}, null, 2)}
                                </pre>
                              </div>
                            </div>
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
                  );
                })}
              </tbody>
            </table>
          </div>

          <div className="py-3 px-4 bg-slate-50 dark:bg-slate-950/80 border-t border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row items-center justify-between gap-2 text-xs text-slate-600 dark:text-slate-400">
            <span>
              Showing <strong className="text-slate-900 dark:text-slate-200">{filteredEvents.length}</strong> of{" "}
              <strong className="text-slate-900 dark:text-slate-200">{initialEvents.length}</strong> synthetic sample events
            </span>
            <span className="text-slate-500">
              Live PostgreSQL & Ingestion Telemetry Stream
            </span>
          </div>
        </div>
      )}
    </div>
  );
}
