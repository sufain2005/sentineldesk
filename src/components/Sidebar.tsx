"use client";

import React, { useState } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  Shield,
  Activity,
  AlertTriangle,
  Radio,
  Layers,
  Menu,
  X,
  User,
  Building2,
  ShieldCheck,
  Server,
  Target,
  Globe,
  Search,
  GitMerge,
  Zap,
  ShieldAlert,
} from "lucide-react";
import { cn } from "@/lib/utils";
import { useOrganisation } from "@/components/OrganisationProvider";

const NAV_ITEMS = [
  {
    name: "Dashboard",
    href: "/",
    icon: Activity,
    badge: null,
  },
  {
    name: "Security Events",
    href: "/events",
    icon: Radio,
    badge: null,
  },
  {
    name: "Event Search",
    href: "/search",
    icon: Search,
    badge: null,
  },
  {
    name: "Incident Alerts",
    href: "/alerts",
    icon: AlertTriangle,
    badge: null,
  },
  {
    name: "Audit History",
    href: "/audit",
    icon: ShieldCheck,
    badge: null,
  },
  {
    name: "Event Sources",
    href: "/sources",
    icon: Layers,
    badge: null,
  },
  {
    name: "Detections & Honeytokens",
    href: "/detections",
    icon: Target,
    badge: null,
  },
  {
    name: "Correlation Rules",
    href: "/rules",
    icon: GitMerge,
    badge: null,
  },
  {
    name: "Response Actions",
    href: "/responses",
    icon: Zap,
    badge: null,
  },
  {
    name: "IP Intelligence",
    href: "/ip-intel",
    icon: Globe,
    badge: null,
  },
  {
    name: "Adaptive Firewall",
    href: "/firewall",
    icon: ShieldAlert,
    badge: null,
  },
  {
    name: "System Health",
    href: "/health",
    icon: Server,
    badge: null,
  },
];

export function Sidebar() {
  const pathname = usePathname();
  const [mobileOpen, setMobileOpen] = useState(false);
  const { currentOrg, currentUser } = useOrganisation();

  return (
    <>
      {/* Mobile Hamburger Button */}
      <div className="lg:hidden fixed top-3.5 left-4 z-50">
        <button
          type="button"
          onClick={() => setMobileOpen(!mobileOpen)}
          className="p-2 rounded-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 text-slate-700 dark:text-slate-300 hover:text-indigo-600 dark:hover:text-white shadow-md focus:outline-none focus:ring-2 focus:ring-indigo-500"
          aria-label="Toggle navigation menu"
        >
          {mobileOpen ? <X className="w-5 h-5" /> : <Menu className="w-5 h-5" />}
        </button>
      </div>

      {/* Mobile Backdrop */}
      {mobileOpen && (
        <div
          className="lg:hidden fixed inset-0 bg-black/50 dark:bg-black/70 backdrop-blur-xs z-40"
          onClick={() => setMobileOpen(false)}
          aria-hidden="true"
        />
      )}

      {/* Sidebar Container */}
      <aside
        className={cn(
          "fixed top-0 bottom-0 left-0 z-40 w-64 bg-white dark:bg-slate-950 border-r border-slate-200 dark:border-slate-800/80 flex flex-col transition-all duration-300 ease-in-out lg:translate-x-0",
          mobileOpen ? "translate-x-0 shadow-2xl" : "-translate-x-full"
        )}
      >
        {/* Brand Header */}
        <div className="p-5 border-b border-slate-200 dark:border-slate-800/80 flex items-center gap-3">
          <div className="w-9 h-9 rounded-xl bg-gradient-to-tr from-indigo-600 to-indigo-500 flex items-center justify-center text-white shadow-md shadow-indigo-600/30">
            <Shield className="w-5 h-5" />
          </div>
          <div>
            <h1 className="text-base font-bold text-slate-900 dark:text-white tracking-tight flex items-center gap-2">
              Sentinel Desk
            </h1>
            <p className="text-[11px] text-slate-500 dark:text-slate-400 tracking-wider uppercase font-medium">
              Multi-Tenant SOC
            </p>
          </div>
        </div>

        {/* Active Customer Org Badge */}
        <div className="px-4 py-3 border-b border-slate-100 dark:border-slate-800/60 bg-slate-50/50 dark:bg-slate-900/30">
          <div className="flex items-center gap-2 text-xs">
            <Building2 className="w-4 h-4 text-indigo-600 dark:text-indigo-400 shrink-0" />
            <div className="min-w-0">
              <p className="text-[10px] text-slate-400 uppercase font-semibold">Active Customer</p>
              <p className="font-semibold text-slate-800 dark:text-slate-200 truncate">{currentOrg.name}</p>
            </div>
          </div>
        </div>

        {/* Navigation Links */}
        <nav className="flex-1 px-3 py-4 space-y-1.5 overflow-y-auto">
          <p className="px-3 text-[11px] font-semibold text-slate-400 dark:text-slate-500 uppercase tracking-wider mb-2">
            Operations Center
          </p>
          {NAV_ITEMS.map((item) => {
            const isActive = pathname === item.href;
            const Icon = item.icon;
            return (
              <Link
                key={item.name}
                href={item.href}
                onClick={() => setMobileOpen(false)}
                className={cn(
                  "flex items-center justify-between px-3.5 py-2.5 rounded-lg text-sm font-medium transition-all group",
                  isActive
                    ? "bg-indigo-50 text-indigo-700 border border-indigo-200 dark:bg-indigo-600/15 dark:text-indigo-400 dark:border-indigo-500/30 font-semibold"
                    : "text-slate-600 hover:text-slate-900 hover:bg-slate-100 dark:text-slate-400 dark:hover:text-slate-200 dark:hover:bg-slate-900/80"
                )}
              >
                <div className="flex items-center gap-3">
                  <Icon
                    className={cn(
                      "w-4 h-4 transition-colors",
                      isActive
                        ? "text-indigo-600 dark:text-indigo-400"
                        : "text-slate-400 dark:text-slate-500 group-hover:text-slate-700 dark:group-hover:text-slate-300"
                    )}
                  />
                  <span>{item.name}</span>
                </div>
                {item.badge && (
                  <span
                    className={cn(
                      "text-[10px] uppercase font-bold tracking-wider px-1.5 py-0.5 rounded",
                      isActive
                        ? "bg-indigo-200/60 text-indigo-800 dark:bg-indigo-500/20 dark:text-indigo-300"
                        : "bg-slate-100 text-slate-600 dark:bg-slate-800/80 dark:text-slate-400"
                    )}
                  >
                    {item.badge}
                  </span>
                )}
              </Link>
            );
          })}
        </nav>

        {/* Current Tenant & Analyst Profile */}
        <div className="p-4 border-t border-slate-200 dark:border-slate-800/80">
          <div className="flex items-center gap-3 px-2 py-1.5 text-xs text-slate-700 dark:text-slate-300">
            <div className="w-8 h-8 rounded-full bg-slate-100 dark:bg-slate-800 border border-slate-200 dark:border-slate-700 flex items-center justify-center text-slate-600 dark:text-slate-400">
              <User className="w-4 h-4" />
            </div>
            <div className="flex-1 min-w-0">
              <p className="font-semibold text-slate-900 dark:text-slate-100 truncate">{currentUser.name}</p>
              <div className="flex items-center gap-1.5 mt-0.5">
                <span
                  className={`px-1.5 py-0.5 rounded text-[9px] font-bold tracking-wider ${
                    currentUser.role === "ADMIN"
                      ? "bg-purple-100 text-purple-700 dark:bg-purple-900/40 dark:text-purple-300 border border-purple-200 dark:border-purple-800"
                      : "bg-blue-100 text-blue-700 dark:bg-blue-900/40 dark:text-blue-300 border border-blue-200 dark:border-blue-800"
                  }`}
                >
                  {currentUser.role}
                </span>
                <span className="text-[10px] text-slate-500 dark:text-slate-400 font-mono">
                  {currentOrg.slug.toUpperCase()}
                </span>
              </div>
            </div>
          </div>
        </div>
      </aside>
    </>
  );
}
