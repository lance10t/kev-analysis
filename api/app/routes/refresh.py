from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import get_session
from app.models import RefreshRun
from app.pipeline.refresh import run_refresh
from app.schemas import RefreshStatusOut

router = APIRouter()


@router.post("/refresh", response_model=RefreshStatusOut)
async def trigger_refresh(s: Session = Depends(get_session)) -> RefreshStatusOut:
    result = await run_refresh()
    last_run = s.scalar(select(RefreshRun).order_by(RefreshRun.id.desc()).limit(1))
    return RefreshStatusOut(
        success=result["success"],
        cisa_count=result["cisa_count"],
        nvd_enriched=result["nvd_enriched"],
        vulncheck_enriched=result["vulncheck_enriched"],
        epss_enriched=result.get("epss_enriched"),
        started_at=last_run.started_at if last_run else None,
        finished_at=last_run.finished_at if last_run else None,
        error=None,
    )


@router.get("/refresh/last", response_model=RefreshStatusOut)
def last_refresh(s: Session = Depends(get_session)) -> RefreshStatusOut:
    last_run = s.scalar(select(RefreshRun).order_by(RefreshRun.id.desc()).limit(1))
    if last_run is None:
        return RefreshStatusOut(
            success=False,
            cisa_count=None,
            nvd_enriched=None,
            vulncheck_enriched=None,
            epss_enriched=None,
            started_at=None,
            finished_at=None,
            error="never run",
        )
    return RefreshStatusOut(
        success=last_run.success,
        cisa_count=last_run.cisa_count,
        nvd_enriched=last_run.nvd_enriched,
        vulncheck_enriched=last_run.vulncheck_enriched,
        epss_enriched=last_run.epss_enriched,
        started_at=last_run.started_at,
        finished_at=last_run.finished_at,
        error=last_run.error,
    )
