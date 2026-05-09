from dataclasses import dataclass
from datetime import date
from typing import Literal

import numpy as np
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.analytics.cohorts import PUBLISHED_FLOOR
from app.models import Vulnerability

Direction = Literal["worse", "better", "no_change"]
Severity = Literal["critical", "warning", "info"]


@dataclass(slots=True)
class AlertCard:
    title: str
    direction: Direction
    severity: Severity
    headline: str
    detail: str
    current_value: float | None
    prior_value: float | None
    delta: float | None
    delta_pct: float | None
    p_value: float | None
    n_current: int
    n_prior: int


def _current_and_prior_quarters(today: date) -> tuple[tuple[date, date], tuple[date, date]]:
    q = (today.month - 1) // 3 + 1
    cur_start = date(today.year, (q - 1) * 3 + 1, 1)
    prior_q = q - 1
    prior_year = today.year
    if prior_q == 0:
        prior_q = 4
        prior_year -= 1
    prior_start = date(prior_year, (prior_q - 1) * 3 + 1, 1)
    return (cur_start, prior_start), (prior_start, cur_start)


def _bootstrap_median_p(a: list[int], b: list[int], iterations: int = 2000) -> float | None:
    """Two-sided p-value for difference in medians via bootstrap."""
    if len(a) < 5 or len(b) < 5:
        return None
    rng = np.random.default_rng(seed=42)
    arr_a = np.array(a)
    arr_b = np.array(b)
    observed = np.median(arr_a) - np.median(arr_b)
    pooled = np.concatenate([arr_a, arr_b])
    diffs = np.empty(iterations)
    for i in range(iterations):
        sample = rng.choice(pooled, size=len(pooled), replace=True)
        diffs[i] = np.median(sample[: len(arr_a)]) - np.median(sample[len(arr_a) :])
    p = float(np.mean(np.abs(diffs) >= np.abs(observed)))
    return round(p, 4)


def _direction_for_lower_is_better(delta: float, p: float | None) -> tuple[Direction, Severity]:
    if p is None or p > 0.1:
        return "no_change", "info"
    if delta < 0:
        return "worse", "critical" if abs(delta) >= 30 else "warning"
    return "better", "info"


def compute_alerts(session: Session) -> list[AlertCard]:
    today = date.today()
    (cur_start, _), (prior_start, prior_end) = _current_and_prior_quarters(today)

    def _by_window(start: date, end: date) -> list[int]:
        stmt = select(Vulnerability.days_to_kev).where(
            Vulnerability.cisa_date_added >= start,
            Vulnerability.cisa_date_added < end,
            Vulnerability.days_to_kev.is_not(None),
            Vulnerability.days_to_kev >= 0,
            Vulnerability.nvd_published_date >= PUBLISHED_FLOOR,
        )
        return [int(v) for (v,) in session.execute(stmt).all() if v is not None]

    far_future = date(today.year + 1, 1, 1)
    cur_values = _by_window(cur_start, far_future)
    prior_values = _by_window(prior_start, prior_end)

    cards: list[AlertCard] = []

    if cur_values and prior_values:
        cur_median = float(np.median(cur_values))
        prior_median = float(np.median(prior_values))
        delta = cur_median - prior_median
        delta_pct = (delta / prior_median * 100) if prior_median > 0 else None
        p = _bootstrap_median_p(cur_values, prior_values)
        direction, severity = _direction_for_lower_is_better(delta, p)
        cards.append(
            AlertCard(
                title="Median time-to-KEV (quarter-over-quarter)",
                direction=direction,
                severity=severity,
                headline=f"{cur_median:.0f} days vs {prior_median:.0f} days last quarter",
                detail=(
                    f"Median time from CVE publication to CISA KEV listing among newly added "
                    f"CVEs (publication ≥ 2022). Δ = {delta:+.0f} days "
                    f"({delta_pct:+.1f}% vs prior quarter) "
                    f"{'(statistically significant)' if p is not None and p <= 0.1 else '(not significant)'}."
                ),
                current_value=cur_median,
                prior_value=prior_median,
                delta=delta,
                delta_pct=delta_pct,
                p_value=p,
                n_current=len(cur_values),
                n_prior=len(prior_values),
            )
        )

        cur_fast = sum(1 for v in cur_values if v <= 30) / len(cur_values) * 100
        prior_fast = sum(1 for v in prior_values if v <= 30) / len(prior_values) * 100
        delta_pp = cur_fast - prior_fast
        worse = delta_pp > 5
        cards.append(
            AlertCard(
                title="Share of CVEs exploited within 30 days",
                direction="worse" if worse else ("better" if delta_pp < -5 else "no_change"),
                severity="critical" if delta_pp >= 10 else ("warning" if worse else "info"),
                headline=f"{cur_fast:.0f}% this quarter vs {prior_fast:.0f}% last quarter",
                detail=(
                    f"{cur_fast:.0f}% of newly listed KEV entries were added within 30 days of "
                    f"CVE publication this quarter, vs {prior_fast:.0f}% prior quarter "
                    f"(Δ {delta_pp:+.1f} percentage points)."
                ),
                current_value=cur_fast,
                prior_value=prior_fast,
                delta=delta_pp,
                delta_pct=None,
                p_value=None,
                n_current=len(cur_values),
                n_prior=len(prior_values),
            )
        )

        cur_same = sum(1 for v in cur_values if v == 0) / len(cur_values) * 100
        prior_same = sum(1 for v in prior_values if v == 0) / len(prior_values) * 100
        cards.append(
            AlertCard(
                title="Same-day weaponization rate",
                direction="worse" if cur_same > prior_same + 2 else "no_change",
                severity="warning" if cur_same > prior_same + 5 else "info",
                headline=f"{cur_same:.1f}% same-day vs {prior_same:.1f}% prior quarter",
                detail=(
                    "Share of KEV entries added on the same day the CVE was published. "
                    "These are 0-days where exploitation and disclosure are essentially simultaneous."
                ),
                current_value=cur_same,
                prior_value=prior_same,
                delta=cur_same - prior_same,
                delta_pct=None,
                p_value=None,
                n_current=len(cur_values),
                n_prior=len(prior_values),
            )
        )

    return cards
