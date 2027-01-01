"use client";

import React from "react";
import { usePathname } from "next/navigation";
import { Sidebar } from "@/components/Sidebar";
import { Header } from "@/components/Header";

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const isStandalonePage =
    pathname === "/login" ||
    pathname?.startsWith("/login/") ||
    pathname === "/fw/challenge" ||
    pathname?.startsWith("/fw/challenge/");

  if (isStandalonePage) {
    return (
      <main className="min-h-screen w-full flex items-center justify-center p-4 bg-slate-50 dark:bg-slate-950">
        {children}
      </main>
    );
  }

  return (
    <div className="flex min-h-screen">
      {/* Navigation Sidebar */}
      <Sidebar />

      {/* Main Area Offset for Sidebar on Large Screens */}
      <div className="flex-1 flex flex-col min-w-0 lg:pl-64">
        <Header />
        <main className="flex-1 p-4 sm:p-6 lg:p-8 max-w-7xl w-full mx-auto">
          {children}
        </main>
      </div>
    </div>
  );
}
