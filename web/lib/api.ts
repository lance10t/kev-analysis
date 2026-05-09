export type Snapshot = {
  total_kev_entries: number;
  total_with_publish_date: number;
  median_days_to_kev_all: number | null;
  median_days_to_kev_recent: number | null;
  pct_within_30d_recent: number | null;
  same_day_count_recent: number;
  median_epss_percentile_recent: number | null;
  last_refreshed_at: string | null;
  cohort_floor: string;
};

export type CohortPoint = {
  period: string;
  period_start: string;
  n: number;
  median_days: number | null;
  p25_days: number | null;
  p75_days: number | null;
  median_ci_low: number | null;
  median_ci_high: number | null;
  pct_within_7d: number | null;
  pct_within_30d: number | null;
  pct_within_90d: number | null;
  pct_same_day: number | null;
  median_epss_percentile: number | null;
};

export type CweStat = {
  cwe: string;
  name: string;
  count: number;
  median_days_to_kev: number | null;
  pct_within_30d: number | null;
  pct_ransomware: number;
};

export type SparklinePoint = { period: string; count: number };

export type LeaderboardRow = {
  name: string;
  vendor: string | null;
  count: number;
  median_days_to_kev: number | null;
  fastest_days: number | null;
  pct_within_30d: number | null;
  pct_ransomware: number;
  median_recent: number | null;
  median_prior: number | null;
  delta: number | null;
  p_value: number | null;
  sparkline: SparklinePoint[];
};

export type ScatterPoint = {
  cve_id: string;
  vendor: string | null;
  days_to_kev: number;
  epss_percentile: number;
  ransomware: boolean;
  cvss: number | null;
};

export type ScatterResponse = {
  points: ScatterPoint[];
  spearman: number | null;
  n: number;
};

export type AlertCard = {
  title: string;
  direction: "worse" | "better" | "no_change";
  severity: "critical" | "warning" | "info";
  headline: string;
  detail: string;
  current_value: number | null;
  prior_value: number | null;
  delta: number | null;
  delta_pct: number | null;
  p_value: number | null;
  n_current: number;
  n_prior: number;
};

export type Vulnerability = {
  cve_id: string;
  vendor_project: string | null;
  product: string | null;
  vulnerability_name: string | null;
  cisa_date_added: string | null;
  nvd_published_date: string | null;
  vulncheck_first_exploited: string | null;
  days_to_kev: number | null;
  days_to_first_exploited: number | null;
  cvss_v3_score: number | null;
  cvss_v3_severity: string | null;
  epss_score: number | null;
  epss_percentile: number | null;
  known_ransomware_use: boolean;
  cwes: string | null;
};

const BASE = process.env.NEXT_PUBLIC_API_BASE ?? "";

export async function getJson<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${BASE}${path}`, { cache: "no-store", ...init });
  if (!res.ok) throw new Error(`${res.status} ${res.statusText} for ${path}`);
  return res.json();
}

export const fetcher = (url: string) => getJson(url);
