import type { Metadata } from "next";
import Link from "next/link";
import "./globals.css";

export const metadata: Metadata = {
  title: "KEV Time-to-Exploit",
  description:
    "Tracking the compressed window between vulnerability disclosure and known exploitation.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body className="min-h-screen bg-bg text-ink">
        <header className="border-b border-border">
          <div className="mx-auto flex max-w-7xl items-center justify-between px-6 py-4">
            <Link href="/" className="flex items-center gap-3">
              <span className="inline-block h-2 w-2 rounded-full bg-accent" />
              <span className="text-sm font-medium tracking-tight">
                KEV · Time-to-Exploit
              </span>
            </Link>
            <nav className="flex gap-6 text-sm text-muted">
              <Link href="/" className="hover:text-ink">Snapshot</Link>
              <Link href="/trend" className="hover:text-ink">Trend</Link>
              <Link href="/vendors" className="hover:text-ink">Vendors</Link>
              <Link href="/cwe" className="hover:text-ink">CWE</Link>
              <Link href="/vulnerabilities" className="hover:text-ink">CVEs</Link>
            </nav>
          </div>
        </header>
        <main className="mx-auto max-w-7xl px-6 py-10">{children}</main>
        <footer className="mx-auto mt-16 max-w-7xl border-t border-border px-6 py-6 text-xs text-muted">
          Data sources: CISA KEV · NVD · VulnCheck. Cohort floor: CVE publication ≥ 2022 (KEV
          launched Nov 2021; older entries are heavily back-filled and would distort trends).
        </footer>
      </body>
    </html>
  );
}
