from typing import Literal

from fastapi import APIRouter, Depends, Query
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.db import get_session
from app.models import Vulnerability
from app.schemas import VulnerabilityOut

router = APIRouter()


@router.get("/vulnerabilities", response_model=list[VulnerabilityOut])
def list_vulnerabilities(
    limit: int = Query(50, le=500),
    offset: int = 0,
    sort: Literal["fastest", "slowest", "newest", "ransomware", "highest_epss"] = "fastest",
    vendor: str | None = None,
    cwe: str | None = None,
    s: Session = Depends(get_session),
) -> list[VulnerabilityOut]:
    stmt = select(Vulnerability).where(Vulnerability.days_to_kev.is_not(None))
    if vendor:
        stmt = stmt.where(Vulnerability.vendor_project == vendor)
    if cwe:
        stmt = stmt.where(Vulnerability.cwes.like(f"%{cwe}%"))

    if sort == "fastest":
        stmt = stmt.order_by(Vulnerability.days_to_kev.asc())
    elif sort == "slowest":
        stmt = stmt.order_by(desc(Vulnerability.days_to_kev))
    elif sort == "newest":
        stmt = stmt.order_by(desc(Vulnerability.cisa_date_added))
    elif sort == "ransomware":
        stmt = stmt.where(Vulnerability.known_ransomware_use.is_(True)).order_by(
            Vulnerability.days_to_kev.asc()
        )
    elif sort == "highest_epss":
        stmt = stmt.where(Vulnerability.epss_percentile.is_not(None)).order_by(
            desc(Vulnerability.epss_percentile)
        )

    stmt = stmt.limit(limit).offset(offset)
    rows = s.scalars(stmt).all()
    return [
        VulnerabilityOut(
            cve_id=v.cve_id,
            vendor_project=v.vendor_project,
            product=v.product,
            vulnerability_name=v.vulnerability_name,
            cisa_date_added=v.cisa_date_added,
            nvd_published_date=v.nvd_published_date,
            vulncheck_first_exploited=v.vulncheck_first_exploited,
            days_to_kev=v.days_to_kev,
            days_to_first_exploited=v.days_to_first_exploited,
            cvss_v3_score=v.cvss_v3_score,
            cvss_v3_severity=v.cvss_v3_severity,
            epss_score=v.epss_score,
            epss_percentile=v.epss_percentile,
            known_ransomware_use=v.known_ransomware_use,
            cwes=v.cwes,
        )
        for v in rows
    ]
