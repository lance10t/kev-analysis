from dataclasses import asdict
from typing import Literal

import numpy as np
from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.analytics.cohorts import PUBLISHED_FLOOR
from app.analytics.cwe import compute_cwe_breakdown
from app.analytics.vendors import compute_leaderboard, compute_movers
from app.db import get_session
from app.models import Vulnerability
from app.schemas import CweStatOut, LeaderboardRowOut, ScatterPointOut

router = APIRouter()


@router.get("/breakdown/cwe", response_model=list[CweStatOut])
def cwe_breakdown(
    top_n: int = Query(20, le=100),
    s: Session = Depends(get_session),
) -> list[CweStatOut]:
    return [CweStatOut(**asdict(c)) for c in compute_cwe_breakdown(s, top_n=top_n)]


@router.get("/breakdown/leaderboard", response_model=list[LeaderboardRowOut])
def leaderboard(
    group: Literal["vendor", "product"] = "vendor",
    top_n: int = Query(20, le=100),
    s: Session = Depends(get_session),
) -> list[LeaderboardRowOut]:
    return [LeaderboardRowOut(**asdict(r)) for r in compute_leaderboard(s, group=group, top_n=top_n)]


@router.get("/breakdown/movers", response_model=list[LeaderboardRowOut])
def movers(
    top_n: int = Query(10, le=50),
    s: Session = Depends(get_session),
) -> list[LeaderboardRowOut]:
    return [LeaderboardRowOut(**asdict(r)) for r in compute_movers(s, top_n=top_n)]


@router.get("/scatter/epss-vs-kev")
def scatter_epss_vs_kev(
    s: Session = Depends(get_session),
) -> dict:
    """Per-CVE scatter data for EPSS percentile vs days-to-KEV, plus a Spearman correlation."""
    rows = s.execute(
        select(
            Vulnerability.cve_id,
            Vulnerability.vendor_project,
            Vulnerability.days_to_kev,
            Vulnerability.epss_percentile,
            Vulnerability.known_ransomware_use,
            Vulnerability.cvss_v3_score,
        ).where(
            Vulnerability.days_to_kev.is_not(None),
            Vulnerability.days_to_kev >= 0,
            Vulnerability.epss_percentile.is_not(None),
            Vulnerability.nvd_published_date >= PUBLISHED_FLOOR,
        )
    ).all()

    points = [
        ScatterPointOut(
            cve_id=r.cve_id,
            vendor=r.vendor_project,
            days_to_kev=int(r.days_to_kev),
            epss_percentile=float(r.epss_percentile),
            ransomware=bool(r.known_ransomware_use),
            cvss=float(r.cvss_v3_score) if r.cvss_v3_score is not None else None,
        )
        for r in rows
    ]

    spearman: float | None = None
    if len(points) >= 10:
        x = np.array([p.epss_percentile for p in points])
        y = np.array([p.days_to_kev for p in points])
        rx = np.argsort(np.argsort(x))
        ry = np.argsort(np.argsort(y))
        rx_dev = rx - rx.mean()
        ry_dev = ry - ry.mean()
        denom = np.sqrt((rx_dev**2).sum() * (ry_dev**2).sum())
        spearman = float((rx_dev * ry_dev).sum() / denom) if denom > 0 else None

    return {
        "points": [p.model_dump() for p in points],
        "spearman": round(spearman, 4) if spearman is not None else None,
        "n": len(points),
    }
