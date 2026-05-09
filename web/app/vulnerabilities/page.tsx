import Link from "next/link";
import { getJson, type Vulnerability } from "@/lib/api";

export const dynamic = "force-dynamic";

type SearchParams = { sort?: string; vendor?: string; cwe?: string };

const sortOptions = ["fastest", "slowest", "newest", "ransomware", "highest_epss"] as const;

export default async function VulnerabilitiesPage({
  searchParams,
}: {
  searchParams: Promise<SearchParams>;
}) {
  const params = await searchParams;
  const sort = (sortOptions as readonly string[]).includes(params.sort ?? "")
    ? (params.sort as (typeof sortOptions)[number])
    : "fastest";

  const qs = new URLSearchParams({ sort, limit: "100" });
  if (params.vendor) qs.set("vendor", params.vendor);
  if (params.cwe) qs.set("cwe", params.cwe);

  const rows = await getJson<Vulnerability[]>(`/api/vulnerabilities?${qs}`);

  return (
    <div className="space-y-6">
      <section>
        <h1 className="text-2xl font-semibold tracking-tight">CVE drilldown</h1>
        <p className="mt-2 text-sm text-muted">
          Individual KEV entries with computed time-to-exploit, CVSS and EPSS context.
        </p>
        {(params.vendor || params.cwe) && (
          <div className="mt-3 flex flex-wrap gap-2 text-sm">
            {params.vendor && (
              <span className="rounded-full border border-border bg-panel px-3 py-1 text-muted">
                vendor: <span className="text-ink">{params.vendor}</span>{" "}
                <Link href="/vulnerabilities" className="ml-2 hover:text-ink">
                  ×
                </Link>
              </span>
            )}
            {params.cwe && (
              <span className="rounded-full border border-border bg-panel px-3 py-1 text-muted">
                cwe: <span className="text-ink">{params.cwe}</span>{" "}
                <Link href="/vulnerabilities" className="ml-2 hover:text-ink">
                  ×
                </Link>
              </span>
            )}
          </div>
        )}
      </section>

      <section className="flex flex-wrap gap-4 text-sm">
        {sortOptions.map((s) => {
          const ns = new URLSearchParams(qs);
          ns.set("sort", s);
          return (
            <Link
              key={s}
              href={`/vulnerabilities?${ns}`}
              className={sort === s ? "text-ink underline" : "text-muted hover:text-ink"}
            >
              {s.replace("_", " ")}
            </Link>
          );
        })}
      </section>

      <section className="overflow-x-auto rounded-xl border border-border">
        <table className="w-full text-sm">
          <thead className="bg-panel text-xs uppercase tracking-wide text-muted">
            <tr>
              <th className="px-4 py-3 text-left">CVE</th>
              <th className="px-4 py-3 text-left">Vendor / Product</th>
              <th className="px-4 py-3 text-right">Published</th>
              <th className="px-4 py-3 text-right">KEV listed</th>
              <th className="px-4 py-3 text-right">days</th>
              <th className="px-4 py-3 text-right">CVSS</th>
              <th className="px-4 py-3 text-right">EPSS %</th>
              <th className="px-4 py-3 text-center">ransomware</th>
            </tr>
          </thead>
          <tbody className="font-mono tabular-nums">
            {rows.map((v) => (
              <tr key={v.cve_id} className="border-t border-border">
                <td className="px-4 py-2">
                  <a
                    href={`https://nvd.nist.gov/vuln/detail/${v.cve_id}`}
                    target="_blank"
                    rel="noreferrer"
                    className="text-accent hover:underline"
                  >
                    {v.cve_id}
                  </a>
                </td>
                <td className="px-4 py-2 font-sans text-ink">
                  {v.vendor_project}{" "}
                  <span className="text-muted">/ {v.product}</span>
                </td>
                <td className="px-4 py-2 text-right text-muted">
                  {v.nvd_published_date ?? "—"}
                </td>
                <td className="px-4 py-2 text-right text-muted">
                  {v.cisa_date_added ?? "—"}
                </td>
                <td className="px-4 py-2 text-right text-ink">{v.days_to_kev ?? "—"}</td>
                <td className="px-4 py-2 text-right text-muted">
                  {v.cvss_v3_score?.toFixed(1) ?? "—"}
                </td>
                <td className="px-4 py-2 text-right text-muted">
                  {v.epss_percentile !== null
                    ? (v.epss_percentile * 100).toFixed(0) + "%"
                    : "—"}
                </td>
                <td className="px-4 py-2 text-center">
                  {v.known_ransomware_use ? (
                    <span className="rounded bg-worse/20 px-2 py-0.5 text-xs text-worse">
                      yes
                    </span>
                  ) : (
                    <span className="text-muted">—</span>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
    </div>
  );
}
