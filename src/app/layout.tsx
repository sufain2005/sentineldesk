import type { Metadata } from "next";
import "./globals.css";
import { ThemeProvider } from "@/components/ThemeProvider";
import { OrganisationProvider } from "@/components/OrganisationProvider";
import { AppShell } from "@/components/AppShell";

export const metadata: Metadata = {
  title: "Sentinel Desk | Security Monitoring & Incident Management",
  description:
    "Security operations center (SOC) event ingestion, detection, and incident response platform.",
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="en" suppressHydrationWarning>
      <body className="min-h-screen bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 antialiased selection:bg-indigo-600 selection:text-white transition-colors duration-200">
        <ThemeProvider>
          <OrganisationProvider>
            <AppShell>{children}</AppShell>
          </OrganisationProvider>
        </ThemeProvider>
      </body>
    </html>
  );
}
