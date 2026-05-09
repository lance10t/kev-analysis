from datetime import date, timedelta

import numpy as np
from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.analytics.cohorts import PUBLISHED_FLOOR
from app.db import get_session
from app.models import RefreshRun, Vulnerability
from app.schemas import SnapshotOut

router = APIRouter()


@router.get("/snapshot", response_model=SnapshotOut)
def get_snapshot(s: Session = Depends(get_session)) -> SnapshotOut:
    total = s.scalar(select(func.count()).select_from(Vulnerability)) or 0
    total_with_pub = (
        s.scalar(
            select(func.count())
            .select_from(Vulnerability)
            .where(Vulnerability.nvd_published_date.is_not(None))
        )
        or 0
    )

    all_days = [
        v
        for (v,) in s.execute(
            select(Vulnerability.days_to_kev).where(
                Vulnerability.days_to_kev.is_not(None),
                Vulnerability.days_to_kev >= 0,
            )
        ).all()
    ]
    median_all = float(np.median(all_days)) if all_days else None

    recent_days = [
        v
        for (v,) in s.execute(
            select(Vulnerability.days_to_kev).where(
                Vulnerability.days_to_kev.is_not(None),
                Vulnerability.days_to_kev >= 0,
                Vulnerability.nvd_published_date >= PUBLISHED_FLOOR,
                Vulnerability.cisa_date_added >= date.today() - timedelta(days=90),
            )
        ).all()
    ]
    median_recent = float(np.median(recent_days)) if recent_days else None
    pct_30 = (
        round(sum(1 for d in recent_days if d <= 30) / len(recent_days) * 100, 1)
        if recent_days
        else None
    )
    same_day_count = sum(1 for d in recent_days if d == 0)

    recent_epss = [
        v
        for (v,) in s.execute(
            select(Vulnerability.epss_percentile).where(
                Vulnerability.epss_percentile.is_not(None),
                Vulnerability.cisa_date_added >= date.today() - timedelta(days=90),
            )
        ).all()
    ]
    median_epss_recent = float(np.median(recent_epss)) if recent_epss else None

    last_run = s.scalar(
        select(RefreshRun)
        .where(RefreshRun.success.is_(True))
        .order_by(RefreshRun.finished_at.desc())
        .limit(1)
    )

    return SnapshotOut(
        total_kev_entries=total,
        total_with_publish_date=total_with_pub,
        median_days_to_kev_all=median_all,
        median_days_to_kev_recent=median_recent,
        pct_within_30d_recent=pct_30,
        same_day_count_recent=same_day_count,
        median_epss_percentile_recent=median_epss_recent,
        last_refreshed_at=last_run.finished_at if last_run else None,
        cohort_floor=PUBLISHED_FLOOR,
    )
