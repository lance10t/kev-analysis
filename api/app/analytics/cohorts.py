from dataclasses import dataclass
from datetime import date
from typing import Literal

import numpy as np
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Vulnerability

PUBLISHED_FLOOR = date(2022, 1, 1)
Bucket = Literal["quarter", "year", "month"]


@dataclass(slots=True)
class CohortPoint:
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


def _bucket_label(d: date, bucket: Bucket) -> tuple[str, date]:
    if bucket == "quarter":
        q = (d.month - 1) // 3 + 1
        start = date(d.year, (q - 1) * 3 + 1, 1)
        return f"{d.year} Q{q}", start
    if bucket == "year":
        return str(d.year), date(d.year, 1, 1)
    return d.strftime("%Y-%m"), date(d.year, d.month, 1)


def _percentile(values: list[int], p: float) -> float | None:
    if not values:
        return None
    return float(np.percentile(values, p))


def _bootstrap_median_ci(
    values: list[int], iterations: int = 1500, alpha: float = 0.05
) -> tuple[float | None, float | None]:
    if len(values) < 5:
        return None, None
    rng = np.random.default_rng(seed=42)
    arr = np.array(values)
    medians = np.empty(iterations)
    n = len(arr)
    for i in range(iterations):
        medians[i] = np.median(rng.choice(arr, size=n, replace=True))
    low = float(np.percentile(medians, 100 * alpha / 2))
    high = float(np.percentile(medians, 100 * (1 - alpha / 2)))
    return low, high


def _pct(values: list[int], threshold: int) -> float | None:
    if not values:
        return None
    hits = sum(1 for v in values if v <= threshold)
    return round(100 * hits / len(values), 2)


Source = Literal["kev", "first_exploited"]


def compute_cohorts(
    session: Session,
    bucket: Bucket = "quarter",
    source: Source = "kev",
    floor: date | None = PUBLISHED_FLOOR,
) -> list[CohortPoint]:
    days_col = (
        Vulnerability.days_to_kev if source == "kev" else Vulnerability.days_to_first_exploited
    )
    stmt = select(
        Vulnerability.nvd_published_date,
        days_col,
        Vulnerability.epss_percentile,
    ).where(
        Vulnerability.nvd_published_date.is_not(None),
        days_col.is_not(None),
    )
    if floor is not None:
        stmt = stmt.where(Vulnerability.nvd_published_date >= floor)

    grouped: dict[str, list[int]] = {}
    epss_grouped: dict[str, list[float]] = {}
    starts: dict[str, date] = {}

    for published_date, days, epss_pct in session.execute(stmt).all():
        if days is None or days < 0:
            continue
        label, period_start = _bucket_label(published_date, bucket)
        grouped.setdefault(label, []).append(int(days))
        starts[label] = period_start
        if epss_pct is not None:
            epss_grouped.setdefault(label, []).append(float(epss_pct))

    points: list[CohortPoint] = []
    for label, values in grouped.items():
        ci_low, ci_high = _bootstrap_median_ci(values)
        epss_values = epss_grouped.get(label, [])
        median_epss = float(np.median(epss_values)) if epss_values else None
        points.append(
            CohortPoint(
                period=label,
                period_start=starts[label],
                n=len(values),
                median_days=_percentile(values, 50),
                p25_days=_percentile(values, 25),
                p75_days=_percentile(values, 75),
                median_ci_low=ci_low,
                median_ci_high=ci_high,
                pct_within_7d=_pct(values, 7),
                pct_within_30d=_pct(values, 30),
                pct_within_90d=_pct(values, 90),
                pct_same_day=_pct(values, 0),
                median_epss_percentile=median_epss,
            )
        )

    points.sort(key=lambda p: p.period_start)
    return points
