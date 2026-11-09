import type { Metadata } from "next";
import "./globals.css";
import { Sidebar } from "@/components/Sidebar";
import { Header } from "@/components/Header";
import { ThemeProvider } from "@/components/ThemeProvider";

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
        </ThemeProvider>
      </body>
    </html>
  );
}
