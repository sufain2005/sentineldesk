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

const THEME_INIT_SCRIPT = `
(function () {
  try {
    var saved = localStorage.getItem("sentinel_theme");
    var scheme = saved === "light" ? "light" : "dark";
    var root = document.documentElement;
    if (scheme === "dark") {
      root.classList.add("dark");
      root.classList.remove("light");
    } else {
      root.classList.remove("dark");
      root.classList.add("light");
    }
    var meta = document.querySelector('meta[name="color-scheme"]');
    if (meta) meta.setAttribute("content", scheme);
  } catch (e) {}
})();
`;

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="en" className="dark" suppressHydrationWarning>
      <head>
        <meta name="color-scheme" content="light dark" />
        <script dangerouslySetInnerHTML={{ __html: THEME_INIT_SCRIPT }} />
      </head>
      <body className="min-h-screen bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 antialiased selection:bg-indigo-600 selection:text-white">
        <ThemeProvider>
          <OrganisationProvider>
            <AppShell>{children}</AppShell>
          </OrganisationProvider>
        </ThemeProvider>
      </body>
    </html>
  );
}
