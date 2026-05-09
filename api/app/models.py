from datetime import UTC, date, datetime

from sqlalchemy import Boolean, Date, DateTime, Float, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base


def _utcnow() -> datetime:
    return datetime.now(UTC).replace(tzinfo=None)


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"

    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)

    vendor_project: Mapped[str | None] = mapped_column(String(128))
    product: Mapped[str | None] = mapped_column(String(256))
    vulnerability_name: Mapped[str | None] = mapped_column(Text)
    short_description: Mapped[str | None] = mapped_column(Text)
    required_action: Mapped[str | None] = mapped_column(Text)
    notes: Mapped[str | None] = mapped_column(Text)

    cisa_date_added: Mapped[date | None] = mapped_column(Date, index=True)
    due_date: Mapped[date | None] = mapped_column(Date)
    known_ransomware_use: Mapped[bool] = mapped_column(Boolean, default=False)
    cwes: Mapped[str | None] = mapped_column(String(256))

    nvd_published_date: Mapped[date | None] = mapped_column(Date, index=True)
    nvd_last_modified: Mapped[date | None] = mapped_column(Date)
    cvss_v3_score: Mapped[float | None] = mapped_column(Float)
    cvss_v3_severity: Mapped[str | None] = mapped_column(String(16))

    vulncheck_first_exploited: Mapped[date | None] = mapped_column(Date, index=True)
    vulncheck_sources_count: Mapped[int | None] = mapped_column(Integer)

    epss_score: Mapped[float | None] = mapped_column(Float)
    epss_percentile: Mapped[float | None] = mapped_column(Float, index=True)
    epss_as_of: Mapped[date | None] = mapped_column(Date)

    days_to_kev: Mapped[int | None] = mapped_column(Integer, index=True)
    days_to_first_exploited: Mapped[int | None] = mapped_column(Integer, index=True)

    last_refreshed_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow)


class RefreshRun(Base):
    __tablename__ = "refresh_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    started_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime)
    success: Mapped[bool] = mapped_column(Boolean, default=False)
    cisa_count: Mapped[int | None] = mapped_column(Integer)
    nvd_enriched: Mapped[int | None] = mapped_column(Integer)
    vulncheck_enriched: Mapped[int | None] = mapped_column(Integer)
    epss_enriched: Mapped[int | None] = mapped_column(Integer)
    error: Mapped[str | None] = mapped_column(Text)
