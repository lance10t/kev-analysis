from datetime import date, datetime

from pydantic import BaseModel


class VulnerabilityOut(BaseModel):
    cve_id: str
    vendor_project: str | None
    product: str | None
    vulnerability_name: str | None
    cisa_date_added: date | None
    nvd_published_date: date | None
    vulncheck_first_exploited: date | None
    days_to_kev: int | None
    days_to_first_exploited: int | None
    cvss_v3_score: float | None
    cvss_v3_severity: str | None
    epss_score: float | None
    epss_percentile: float | None
    known_ransomware_use: bool
    cwes: str | None


class CohortPointOut(BaseModel):
    period: str
    period_start: date
    n: int
    median_days: float | None
    p25_days: float | None
    p75_days: float | None
    median_ci_low: float | None
    median_ci_high: float | None
    pct_within_7d: float | None
    pct_within_30d: float | None
    pct_within_90d: float | None
    pct_same_day: float | None
    median_epss_percentile: float | None


class CweStatOut(BaseModel):
    cwe: str
    name: str
    count: int
    median_days_to_kev: float | None
    pct_within_30d: float | None
    pct_ransomware: float


class SparklinePointOut(BaseModel):
    period: str
    count: int


class LeaderboardRowOut(BaseModel):
    name: str
    vendor: str | None
    count: int
    median_days_to_kev: float | None
    fastest_days: int | None
    pct_within_30d: float | None
    pct_ransomware: float
    median_recent: float | None
    median_prior: float | None
    delta: float | None
    p_value: float | None
    sparkline: list[SparklinePointOut]


class ScatterPointOut(BaseModel):
    cve_id: str
    vendor: str | None
    days_to_kev: int
    epss_percentile: float
    ransomware: bool
    cvss: float | None


class AlertOut(BaseModel):
    title: str
    direction: str
    severity: str
    headline: str
    detail: str
    current_value: float | None
    prior_value: float | None
    delta: float | None
    delta_pct: float | None
    p_value: float | None
    n_current: int
    n_prior: int


class SnapshotOut(BaseModel):
    total_kev_entries: int
    total_with_publish_date: int
    median_days_to_kev_all: float | None
    median_days_to_kev_recent: float | None
    pct_within_30d_recent: float | None
    same_day_count_recent: int
    median_epss_percentile_recent: float | None
    last_refreshed_at: datetime | None
    cohort_floor: date


class RefreshStatusOut(BaseModel):
    success: bool
    cisa_count: int | None
    nvd_enriched: int | None
    vulncheck_enriched: int | None
    epss_enriched: int | None
    started_at: datetime | None
    finished_at: datetime | None
    error: str | None
