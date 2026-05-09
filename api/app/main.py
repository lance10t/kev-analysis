import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import func, select

from app.config import settings
from app.db import init_db, session_scope
from app.models import Vulnerability
from app.pipeline.refresh import run_refresh
from app.routes import alerts, breakdown, refresh, snapshot, trend, vulnerabilities
from app.scheduler import build_scheduler

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s — %(message)s",
)
log = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    with session_scope() as s:
        count = s.scalar(select(func.count()).select_from(Vulnerability)) or 0
    log.info("DB initialized; %d vulnerabilities present", count)

    if count == 0:
        log.info("Empty DB — running initial refresh in background")
        import asyncio

        asyncio.create_task(_initial_refresh())

    sched = build_scheduler()
    sched.start()
    log.info("Scheduler started; monthly refresh on day %d at %dh UTC",
             settings.refresh_cron_day, settings.refresh_cron_hour)

    try:
        yield
    finally:
        sched.shutdown(wait=False)


async def _initial_refresh() -> None:
    try:
        await run_refresh()
    except Exception:
        log.exception("Initial refresh failed")


app = FastAPI(title="KEV time-to-exploit API", version="0.1.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_allow_origins,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(snapshot.router, prefix="/api", tags=["snapshot"])
app.include_router(trend.router, prefix="/api", tags=["trend"])
app.include_router(alerts.router, prefix="/api", tags=["alerts"])
app.include_router(vulnerabilities.router, prefix="/api", tags=["vulnerabilities"])
app.include_router(breakdown.router, prefix="/api", tags=["breakdown"])
app.include_router(refresh.router, prefix="/api", tags=["refresh"])


@app.get("/healthz")
def healthz() -> dict:
    return {"ok": True}
