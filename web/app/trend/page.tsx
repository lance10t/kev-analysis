import { EpssScatterChart } from "@/components/EpssScatterChart";
import { EpssOverlayChart, ShareChart, TrendChart } from "@/components/TrendChart";
import { getJson, type CohortPoint, type ScatterResponse } from "@/lib/api";

export const dynamic = "force-dynamic";

type SearchParams = { bucket?: string; include_pre_2022?: string; band?: string };

export default async function TrendPage({
  searchParams,
}: {
  searchParams: Promise<SearchParams>;
}) {
  const params = await searchParams;
  const bucket =
    params.bucket === "year" || params.bucket === "month" ? params.bucket : "quarter";
  const includePre = params.include_pre_2022 === "1";
  const band = params.band === "ci" ? "ci" : "iqr";

  const qs = new URLSearchParams({ bucket });
  if (includePre) qs.set("include_pre_2022", "1");

  const [trend, scatter] = await Promise.all([
    getJson<CohortPoint[]>(`/api/trend?${qs}`),
    getJson<ScatterResponse>("/api/scatter/epss-vs-kev"),
  ]);

  const linkBase = (overrides: Record<string, string>) => {
    const u = new URLSearchParams({
      bucket,
      ...(includePre ? { include_pre_2022: "1" } : {}),
      band,
      ...overrides,
    });
    return `/trend?${u}`;
  };

  return (
    <div className="space-y-8">
      <section>
        <h1 className="text-2xl font-semibold tracking-tight">Trend over time</h1>
        <p className="mt-2 max-w-2xl text-sm text-muted">
          Each point is a cohort of CVEs published in that period. Y-axis is days from
          publication to KEV listing.
        </p>
      </section>

      <section className="flex flex-wrap gap-x-6 gap-y-2 text-sm">
        <span className="text-muted">Bucket:</span>
        {(["quarter", "month", "year"] as const).map((b) => (
          <a
            key={b}
            href={linkBase({ bucket: b })}
            className={bucket === b ? "text-ink underline" : "text-muted hover:text-ink"}
          >
            {b}
          </a>
        ))}

        <span className="ml-4 text-muted">Floor:</span>
        <a
          href={linkBase({ include_pre_2022: "" })}
          className={!includePre ? "text-ink underline" : "text-muted hover:text-ink"}
        >
          ≥ 2022
        </a>
        <a
          href={linkBase({ include_pre_2022: "1" })}
          className={includePre ? "text-ink underline" : "text-muted hover:text-ink"}
        >
          all-time
        </a>

        <span className="ml-4 text-muted">Band:</span>
        <a
          href={linkBase({ band: "iqr" })}
          className={band === "iqr" ? "text-ink underline" : "text-muted hover:text-ink"}
        >
          IQR (descriptive)
        </a>
        <a
          href={linkBase({ band: "ci" })}
          className={band === "ci" ? "text-ink underline" : "text-muted hover:text-ink"}
        >
          95% CI (inferential)
        </a>
      </section>

      <TrendChart data={trend} band={band} />
      <ShareChart data={trend} />
      <EpssOverlayChart data={trend} />
      <EpssScatterChart points={scatter.points} spearman={scatter.spearman} n={scatter.n} />

      <section className="overflow-x-auto rounded-xl border border-border">
        <table className="w-full text-sm">
          <thead className="bg-panel text-xs uppercase tracking-wide text-muted">
            <tr>
              <th className="px-4 py-3 text-left">Period</th>
              <th className="px-4 py-3 text-right">n</th>
              <th className="px-4 py-3 text-right">median</th>
              <th className="px-4 py-3 text-right">95% CI</th>
              <th className="px-4 py-3 text-right">p25–p75</th>
              <th className="px-4 py-3 text-right">≤ 7d</th>
              <th className="px-4 py-3 text-right">≤ 30d</th>
              <th className="px-4 py-3 text-right">≤ 90d</th>
              <th className="px-4 py-3 text-right">EPSS</th>
            </tr>
          </thead>
          <tbody className="font-mono tabular-nums">
            {trend.map((p) => (
              <tr key={p.period} className="border-t border-border">
                <td className="px-4 py-2">{p.period}</td>
                <td className="px-4 py-2 text-right">{p.n}</td>
                <td className="px-4 py-2 text-right">{p.median_days?.toFixed(0) ?? "—"}</td>
                <td className="px-4 py-2 text-right text-muted">
                  {p.median_ci_low !== null && p.median_ci_high !== null
                    ? `${p.median_ci_low.toFixed(0)}–${p.median_ci_high.toFixed(0)}`
                    : "—"}
                </td>
                <td className="px-4 py-2 text-right text-muted">
                  {p.p25_days?.toFixed(0)}–{p.p75_days?.toFixed(0)}
                </td>
                <td className="px-4 py-2 text-right">{p.pct_within_7d?.toFixed(0)}%</td>
                <td className="px-4 py-2 text-right">{p.pct_within_30d?.toFixed(0)}%</td>
                <td className="px-4 py-2 text-right">{p.pct_within_90d?.toFixed(0)}%</td>
                <td className="px-4 py-2 text-right">
                  {p.median_epss_percentile !== null
                    ? (p.median_epss_percentile * 100).toFixed(0) + "%"
                    : "—"}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
    </div>
  );
}
