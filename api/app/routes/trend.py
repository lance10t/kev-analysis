from dataclasses import asdict
from typing import Literal

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.analytics.cohorts import PUBLISHED_FLOOR, compute_cohorts
from app.db import get_session
from app.schemas import CohortPointOut

router = APIRouter()


@router.get("/trend", response_model=list[CohortPointOut])
def get_trend(
    bucket: Literal["quarter", "year", "month"] = "quarter",
    source: Literal["kev", "first_exploited"] = "kev",
    include_pre_2022: bool = Query(False),
    s: Session = Depends(get_session),
) -> list[CohortPointOut]:
    points = compute_cohorts(
        s,
        bucket=bucket,
        source=source,
        floor=None if include_pre_2022 else PUBLISHED_FLOOR,
    )
    return [CohortPointOut(**asdict(p)) for p in points]
