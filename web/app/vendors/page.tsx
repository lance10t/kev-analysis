import Link from "next/link";
import { Sparkline } from "@/components/Sparkline";
import { getJson, type LeaderboardRow } from "@/lib/api";

export const dynamic = "force-dynamic";

type SearchParams = { group?: string };

const fmtDelta = (d: number | null) => {
  if (d === null) return "—";
  if (d === 0) return "0";
  return `${d > 0 ? "+" : ""}${d.toFixed(0)}d`;
};

const deltaClass = (d: number | null) => {
  if (d === null || d === 0) return "text-muted";
  return d < 0 ? "text-worse" : "text-better";
};

function SignificanceBadge({ p }: { p: number | null }) {
  if (p === null) return <span className="text-xs text-muted">—</span>;
  if (p <= 0.05)
    return (
      <span className="rounded bg-worse/20 px-1.5 py-0.5 font-mono text-[10px] text-worse">
        p≤.05
      </span>
    );
  if (p <= 0.1)
    return (
      <span className="rounded bg-accent/20 px-1.5 py-0.5 font-mono text-[10px] text-accent">
        p≤.10
      </span>
    );
  return <span className="font-mono text-[10px] text-muted">p={p.toFixed(2)}</span>;
}

export default async function VendorsPage({
  searchParams,
}: {
  searchParams: Promise<SearchParams>;
}) {
  const params = await searchParams;
  const group = params.group === "product" ? "product" : "vendor";

  const [rows, movers] = await Promise.all([
    getJson<LeaderboardRow[]>(`/api/breakdown/leaderboard?group=${group}&top_n=25`),
    getJson<LeaderboardRow[]>(`/api/breakdown/movers?top_n=10`),
  ]);

  return (
    <div className="space-y-8">
      <section>
        <h1 className="text-2xl font-semibold tracking-tight">Vendor &amp; product leaderboards</h1>
        <p className="mt-2 max-w-2xl text-sm text-muted">
          Vendors and products most represented in the KEV catalog (CVE publication ≥ 2022),
          with how their median time-to-KEV has shifted in the last 180 days vs prior, and a
          bootstrap p-value flagging whether the shift is statistically meaningful.
        </p>
      </section>

      <section>
        <h2 className="mb-3 text-sm uppercase tracking-wide text-muted">
          Biggest movers — vendors getting exploited faster (↓ delta = worse)
        </h2>
        <div className="overflow-x-auto rounded-xl border border-border">
          <table className="w-full text-sm">
            <thead className="bg-panel text-xs uppercase tracking-wide text-muted">
              <tr>
                <th className="px-4 py-3 text-left">Vendor</th>
                <th className="px-4 py-3 text-right">CVEs</th>
                <th className="px-4 py-3 text-right">Recent median</th>
                <th className="px-4 py-3 text-right">Prior median</th>
                <th className="px-4 py-3 text-right">Δ days</th>
                <th className="px-4 py-3 text-right">Significance</th>
              </tr>
            </thead>
            <tbody className="font-mono tabular-nums">
              {movers.map((r) => (
                <tr key={r.name} className="border-t border-border">
                  <td className="px-4 py-2 font-sans text-ink">{r.name}</td>
                  <td className="px-4 py-2 text-right">{r.count}</td>
                  <td className="px-4 py-2 text-right">{r.median_recent?.toFixed(0) ?? "—"}</td>
                  <td className="px-4 py-2 text-right text-muted">
                    {r.median_prior?.toFixed(0) ?? "—"}
                  </td>
                  <td className={`px-4 py-2 text-right ${deltaClass(r.delta)}`}>
                    {fmtDelta(r.delta)}
                  </td>
                  <td className="px-4 py-2 text-right">
                    <SignificanceBadge p={r.p_value} />
                  </td>
                </tr>
              ))}
              {movers.length === 0 && (
                <tr>
                  <td colSpan={6} className="px-4 py-4 text-center text-muted">
                    Not enough data yet — needs vendors with ≥ 5 KEV entries split across
                    recent and prior windows.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>

      <section>
        <div className="mb-3 flex items-center gap-4 text-sm">
          <span className="text-muted">Group by:</span>
          <Link
            href="/vendors?group=vendor"
            className={group === "vendor" ? "text-ink underline" : "text-muted hover:text-ink"}
          >
            vendor
          </Link>
          <Link
            href="/vendors?group=product"
            className={group === "product" ? "text-ink underline" : "text-muted hover:text-ink"}
          >
            product
          </Link>
        </div>
        <div className="overflow-x-auto rounded-xl border border-border">
          <table className="w-full text-sm">
            <thead className="bg-panel text-xs uppercase tracking-wide text-muted">
              <tr>
                <th className="px-4 py-3 text-left">{group === "vendor" ? "Vendor" : "Product"}</th>
                <th className="px-4 py-3 text-right">CVEs</th>
                <th className="px-4 py-3 text-left">8q trend</th>
                <th className="px-4 py-3 text-right">Median d-to-KEV</th>
                <th className="px-4 py-3 text-right">Fastest</th>
                <th className="px-4 py-3 text-right">≤ 30d</th>
                <th className="px-4 py-3 text-right">% ransomware</th>
                <th className="px-4 py-3 text-right">Δ recent vs prior</th>
                <th className="px-4 py-3 text-right">Drilldown</th>
              </tr>
            </thead>
            <tbody className="font-mono tabular-nums">
              {rows.map((r) => (
                <tr key={r.name} className="border-t border-border">
                  <td className="px-4 py-2 font-sans text-ink">{r.name}</td>
                  <td className="px-4 py-2 text-right">{r.count}</td>
                  <td className="px-2 py-1">
                    <Sparkline data={r.sparkline} />
                  </td>
                  <td className="px-4 py-2 text-right">
                    {r.median_days_to_kev?.toFixed(0) ?? "—"}
                  </td>
                  <td className="px-4 py-2 text-right">{r.fastest_days ?? "—"}</td>
                  <td className="px-4 py-2 text-right">
                    {r.pct_within_30d?.toFixed(0) ?? "—"}%
                  </td>
                  <td className="px-4 py-2 text-right">{r.pct_ransomware.toFixed(0)}%</td>
                  <td className={`px-4 py-2 text-right ${deltaClass(r.delta)}`}>
                    {fmtDelta(r.delta)}
                  </td>
                  <td className="px-4 py-2 text-right">
                    {group === "vendor" && r.vendor && (
                      <Link
                        href={`/vulnerabilities?vendor=${encodeURIComponent(r.vendor)}`}
                        className="font-sans text-muted hover:text-ink"
                      >
                        view CVEs →
                      </Link>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
