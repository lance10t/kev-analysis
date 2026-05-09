import { AlertBanner } from "@/components/AlertBanner";
import { KpiCard } from "@/components/KpiCard";
import { TrendChart } from "@/components/TrendChart";
import { getJson, type AlertCard, type CohortPoint, type Snapshot } from "@/lib/api";

export const dynamic = "force-dynamic";

const fmt = (n: number | null, suffix = "") =>
  n === null || n === undefined ? "—" : `${Math.round(n)}${suffix}`;

export default async function Home() {
  const [snapshot, alerts, trend] = await Promise.all([
    getJson<Snapshot>("/api/snapshot"),
    getJson<AlertCard[]>("/api/alerts"),
    getJson<CohortPoint[]>("/api/trend?bucket=quarter"),
  ]);

  return (
    <div className="space-y-10">
      <section>
        <h1 className="text-3xl font-semibold tracking-tight">
          The window between disclosure and exploitation is closing.
        </h1>
        <p className="mt-3 max-w-2xl text-muted">
          Time-to-exploit on the CISA Known Exploited Vulnerabilities catalog, framed against
          the post-Mythos / GPT-5.5-Cyber threat environment that&apos;s now drawing regulator
          attention. Lower is worse.
        </p>
      </section>

      <section className="grid gap-4 sm:grid-cols-2 lg:grid-cols-5">
        <KpiCard
          label="Total KEV entries"
          value={String(snapshot.total_kev_entries)}
          hint={`${snapshot.total_with_publish_date} with NVD publish date`}
        />
        <KpiCard
          label="Median time-to-KEV (last 90 days)"
          value={fmt(snapshot.median_days_to_kev_recent, " d")}
          hint={`vs ${fmt(snapshot.median_days_to_kev_all, " d")} all-time`}
          tone={
            snapshot.median_days_to_kev_recent !== null &&
            snapshot.median_days_to_kev_all !== null &&
            snapshot.median_days_to_kev_recent < snapshot.median_days_to_kev_all
              ? "warning"
              : "default"
          }
        />
        <KpiCard
          label="Added within 30 days (last 90 days)"
          value={fmt(snapshot.pct_within_30d_recent, "%")}
          hint="of newly listed KEV entries"
          tone={
            snapshot.pct_within_30d_recent !== null && snapshot.pct_within_30d_recent >= 50
              ? "critical"
              : "default"
          }
        />
        <KpiCard
          label="Same-day weaponization (90d)"
          value={String(snapshot.same_day_count_recent)}
          hint="exploit and disclosure on same day"
          tone={snapshot.same_day_count_recent > 5 ? "critical" : "default"}
        />
        <KpiCard
          label="Median EPSS percentile (90d)"
          value={
            snapshot.median_epss_percentile_recent === null
              ? "—"
              : (snapshot.median_epss_percentile_recent * 100).toFixed(1) + "%"
          }
          hint="prediction model rank of recent KEV entries"
          tone={
            snapshot.median_epss_percentile_recent !== null &&
            snapshot.median_epss_percentile_recent < 0.7
              ? "warning"
              : "default"
          }
        />
      </section>

      {alerts.length > 0 && (
        <section className="grid gap-4 lg:grid-cols-3">
          {alerts.map((a) => (
            <AlertBanner key={a.title} alert={a} />
          ))}
        </section>
      )}

      <section>
        <TrendChart data={trend} />
      </section>

      <section className="rounded-xl border border-border bg-panel p-5 text-xs text-muted">
        <div className="font-mono">
          last refresh:{" "}
          {snapshot.last_refreshed_at
            ? new Date(snapshot.last_refreshed_at).toISOString()
            : "never"}{" "}
          · cohort floor: {snapshot.cohort_floor}
        </div>
        <p className="mt-2">
          <strong className="text-ink">Methodology note.</strong> Time-to-KEV measures the gap
          between NVD CVE publication and CISA KEV listing. Trend cohorts use CVE publication
          quarter (≥ 2022) to avoid distortion from CISA&apos;s back-fill of pre-2022 CVEs when
          KEV launched in November 2021. Recent quarters are right-censored — newly published
          CVEs that will eventually be exploited haven&apos;t hit KEV yet, so very recent
          medians are biased low.
        </p>
      </section>
    </div>
  );
}
