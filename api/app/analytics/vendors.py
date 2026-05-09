from dataclasses import dataclass
from datetime import date, timedelta
from typing import Literal

import numpy as np
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.analytics.cohorts import PUBLISHED_FLOOR
from app.models import Vulnerability

GroupBy = Literal["vendor", "product"]
SPARKLINE_QUARTERS = 8


@dataclass(slots=True)
class SparklinePoint:
    period: str
    count: int


@dataclass(slots=True)
class LeaderboardRow:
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
    sparkline: list[SparklinePoint]


def _quarter_label(d: date) -> str:
    return f"{d.year} Q{(d.month - 1) // 3 + 1}"


def _recent_quarters(today: date, n: int = SPARKLINE_QUARTERS) -> list[str]:
    cur_q = (today.month - 1) // 3 + 1
    cur_year = today.year
    out: list[str] = []
    for _ in range(n):
        out.append(f"{cur_year} Q{cur_q}")
        cur_q -= 1
        if cur_q == 0:
            cur_q = 4
            cur_year -= 1
    return list(reversed(out))


def _bootstrap_median_p(a: list[int], b: list[int], iterations: int = 1500) -> float | None:
    if len(a) < 5 or len(b) < 5:
        return None
    rng = np.random.default_rng(seed=42)
    arr_a = np.array(a)
    arr_b = np.array(b)
    observed = abs(np.median(arr_a) - np.median(arr_b))
    pooled = np.concatenate([arr_a, arr_b])
    diffs = np.empty(iterations)
    for i in range(iterations):
        sample = rng.choice(pooled, size=len(pooled), replace=True)
        diffs[i] = abs(np.median(sample[: len(arr_a)]) - np.median(sample[len(arr_a) :]))
    return round(float(np.mean(diffs >= observed)), 4)


def _compute_for_window(items: list[int]) -> tuple[float | None, int | None, float | None]:
    if not items:
        return None, None, None
    return (
        float(np.median(items)),
        min(items),
        round(sum(1 for d in items if d <= 30) / len(items) * 100, 1),
    )


def compute_leaderboard(
    session: Session, group: GroupBy = "vendor", top_n: int = 20
) -> list[LeaderboardRow]:
    today = date.today()
    cutoff = today - timedelta(days=180)
    quarters = _recent_quarters(today)

    rows = session.execute(
        select(
            Vulnerability.vendor_project,
            Vulnerability.product,
            Vulnerability.days_to_kev,
            Vulnerability.cisa_date_added,
            Vulnerability.known_ransomware_use,
        ).where(
            Vulnerability.days_to_kev.is_not(None),
            Vulnerability.days_to_kev >= 0,
            Vulnerability.nvd_published_date >= PUBLISHED_FLOOR,
        )
    ).all()

    bucketed: dict[str, dict] = {}
    for vendor, product, days, kev_date, ransom in rows:
        if group == "vendor":
            key = vendor
            v_label = vendor
        else:
            if not vendor or not product:
                continue
            key = f"{vendor} / {product}"
            v_label = vendor
        if not key:
            continue
        slot = bucketed.setdefault(
            key,
            {
                "vendor": v_label,
                "all": [],
                "recent": [],
                "prior": [],
                "ransom": 0,
                "n": 0,
                "by_quarter": {},
            },
        )
        slot["all"].append(int(days))
        slot["n"] += 1
        if ransom:
            slot["ransom"] += 1
        if kev_date and kev_date >= cutoff:
            slot["recent"].append(int(days))
        elif kev_date and kev_date < cutoff:
            slot["prior"].append(int(days))
        if kev_date:
            q = _quarter_label(kev_date)
            slot["by_quarter"][q] = slot["by_quarter"].get(q, 0) + 1

    leaderboard: list[LeaderboardRow] = []
    for name, slot in bucketed.items():
        all_items = slot["all"]
        median, fastest, pct_30 = _compute_for_window(all_items)
        median_recent = float(np.median(slot["recent"])) if slot["recent"] else None
        median_prior = float(np.median(slot["prior"])) if slot["prior"] else None
        delta = (
            median_recent - median_prior
            if median_recent is not None and median_prior is not None
            else None
        )
        p_value = (
            _bootstrap_median_p(slot["recent"], slot["prior"])
            if slot["recent"] and slot["prior"]
            else None
        )
        sparkline = [
            SparklinePoint(period=q, count=slot["by_quarter"].get(q, 0)) for q in quarters
        ]
        leaderboard.append(
            LeaderboardRow(
                name=name,
                vendor=slot["vendor"],
                count=slot["n"],
                median_days_to_kev=median,
                fastest_days=fastest,
                pct_within_30d=pct_30,
                pct_ransomware=round(slot["ransom"] / slot["n"] * 100, 1),
                median_recent=median_recent,
                median_prior=median_prior,
                delta=delta,
                p_value=p_value,
                sparkline=sparkline,
            )
        )

    leaderboard.sort(key=lambda r: r.count, reverse=True)
    return leaderboard[:top_n]


def compute_movers(session: Session, top_n: int = 10) -> list[LeaderboardRow]:
    """Vendors whose median time-to-KEV moved most (negative delta = getting worse)."""
    full = compute_leaderboard(session, group="vendor", top_n=200)
    movers = [r for r in full if r.delta is not None and r.count >= 5]
    movers.sort(key=lambda r: r.delta)
    return movers[:top_n]
