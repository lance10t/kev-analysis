import asyncio
import logging

from apscheduler.schedulers.asyncio import AsyncIOScheduler
from apscheduler.triggers.cron import CronTrigger

from app.config import settings
from app.pipeline.refresh import run_refresh

log = logging.getLogger(__name__)


def _run_refresh_job() -> None:
    try:
        asyncio.run(run_refresh())
    except Exception:
        log.exception("Scheduled refresh failed")


def build_scheduler() -> AsyncIOScheduler:
    sched = AsyncIOScheduler()
    sched.add_job(
        _run_refresh_job,
        CronTrigger(
            day=settings.refresh_cron_day,
            hour=settings.refresh_cron_hour,
            minute=0,
        ),
        id="monthly_refresh",
        replace_existing=True,
        misfire_grace_time=3600,
    )
    return sched
