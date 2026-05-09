import Link from "next/link";
import { getJson, type CweStat } from "@/lib/api";

export const dynamic = "force-dynamic";

export default async function CwePage() {
  const rows = await getJson<CweStat[]>("/api/breakdown/cwe?top_n=25");

  return (
    <div className="space-y-6">
      <section>
        <h1 className="text-2xl font-semibold tracking-tight">Weakness breakdown</h1>
        <p className="mt-2 max-w-2xl text-sm text-muted">
          Top CWE categories among KEV entries (CVE publication ≥ 2022). The same CVE can map
          to multiple CWEs.
        </p>
      </section>

      <section className="overflow-x-auto rounded-xl border border-border">
        <table className="w-full text-sm">
          <thead className="bg-panel text-xs uppercase tracking-wide text-muted">
            <tr>
              <th className="px-4 py-3 text-left">CWE</th>
              <th className="px-4 py-3 text-left">Name</th>
              <th className="px-4 py-3 text-right">CVEs</th>
              <th className="px-4 py-3 text-right">Median time-to-KEV</th>
              <th className="px-4 py-3 text-right">≤ 30d</th>
              <th className="px-4 py-3 text-right">% ransomware</th>
              <th className="px-4 py-3 text-right">Drilldown</th>
            </tr>
          </thead>
          <tbody className="font-mono tabular-nums">
            {rows.map((r) => (
              <tr key={r.cwe} className="border-t border-border">
                <td className="px-4 py-2">
                  <a
                    href={`https://cwe.mitre.org/data/definitions/${r.cwe.replace("CWE-", "")}.html`}
                    target="_blank"
                    rel="noreferrer"
                    className="text-accent hover:underline"
                  >
                    {r.cwe}
                  </a>
                </td>
                <td className="px-4 py-2 font-sans text-ink">{r.name}</td>
                <td className="px-4 py-2 text-right">{r.count}</td>
                <td className="px-4 py-2 text-right">
                  {r.median_days_to_kev?.toFixed(0) ?? "—"}
                </td>
                <td className="px-4 py-2 text-right">
                  {r.pct_within_30d?.toFixed(0) ?? "—"}%
                </td>
                <td className="px-4 py-2 text-right">{r.pct_ransomware.toFixed(0)}%</td>
                <td className="px-4 py-2 text-right">
                  <Link
                    href={`/vulnerabilities?cwe=${r.cwe}`}
                    className="font-sans text-muted hover:text-ink"
                  >
                    view CVEs →
                  </Link>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
    </div>
  );
}
