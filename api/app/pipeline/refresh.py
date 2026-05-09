import logging
from datetime import UTC, datetime

from sqlalchemy import select

from app.db import session_scope
from app.models import RefreshRun, Vulnerability
from app.pipeline.cisa_kev import fetch_cisa_kev
from app.pipeline.epss import fetch_epss
from app.pipeline.nvd import fetch_nvd_for
from app.pipeline.vulncheck import fetch_vulncheck_kev

log = logging.getLogger(__name__)


def _utcnow() -> datetime:
    return datetime.now(UTC).replace(tzinfo=None)


def _compute_days(start, end) -> int | None:
    if not start or not end:
        return None
    return (end - start).days


async def run_refresh() -> dict:
    started = _utcnow()
    log.info("Refresh started")

    with session_scope() as s:
        run = RefreshRun(started_at=started)
        s.add(run)
        s.flush()
        run_id = run.id

    try:
        kev_entries = await fetch_cisa_kev()
        log.info("CISA KEV: %d entries", len(kev_entries))

        with session_scope() as s:
            existing = {v.cve_id: v for v in s.scalars(select(Vulnerability)).all()}
            for entry in kev_entries:
                v = existing.get(entry.cve_id)
                if v is None:
                    v = Vulnerability(cve_id=entry.cve_id)
                    s.add(v)
                v.vendor_project = entry.vendor_project
                v.product = entry.product
                v.vulnerability_name = entry.vulnerability_name
                v.short_description = entry.short_description
                v.required_action = entry.required_action
                v.notes = entry.notes
                v.cisa_date_added = entry.date_added
                v.due_date = entry.due_date
                v.known_ransomware_use = entry.known_ransomware_use
                v.cwes = entry.cwes
                v.last_refreshed_at = _utcnow()

        with session_scope() as s:
            cves_needing_nvd = [
                v.cve_id
                for v in s.scalars(
                    select(Vulnerability).where(Vulnerability.nvd_published_date.is_(None))
                ).all()
            ]
        nvd_results = await fetch_nvd_for(cves_needing_nvd)
        log.info("NVD: enriched %d / %d", len(nvd_results), len(cves_needing_nvd))
        with session_scope() as s:
            for n in nvd_results:
                v = s.get(Vulnerability, n.cve_id)
                if v is None:
                    continue
                v.nvd_published_date = n.published_date
                v.nvd_last_modified = n.last_modified
                v.cvss_v3_score = n.cvss_v3_score
                v.cvss_v3_severity = n.cvss_v3_severity

        vulncheck_results = await fetch_vulncheck_kev()
        log.info("VulnCheck: %d entries", len(vulncheck_results))
        if vulncheck_results:
            with session_scope() as s:
                for entry in vulncheck_results:
                    v = s.get(Vulnerability, entry.cve_id)
                    if v is None:
                        continue
                    v.vulncheck_first_exploited = entry.first_exploited
                    v.vulncheck_sources_count = entry.sources_count

        cve_set = {e.cve_id for e in kev_entries}
        epss_results = await fetch_epss(cve_set)
        if epss_results:
            with session_scope() as s:
                for entry in epss_results:
                    v = s.get(Vulnerability, entry.cve_id)
                    if v is None:
                        continue
                    v.epss_score = entry.score
                    v.epss_percentile = entry.percentile
                    v.epss_as_of = entry.as_of

        with session_scope() as s:
            for v in s.scalars(select(Vulnerability)).all():
                v.days_to_kev = _compute_days(v.nvd_published_date, v.cisa_date_added)
                v.days_to_first_exploited = _compute_days(
                    v.nvd_published_date, v.vulncheck_first_exploited
                )

        with session_scope() as s:
            run = s.get(RefreshRun, run_id)
            run.finished_at = _utcnow()
            run.success = True
            run.cisa_count = len(kev_entries)
            run.nvd_enriched = len(nvd_results)
            run.vulncheck_enriched = len(vulncheck_results)
            run.epss_enriched = len(epss_results)

        log.info("Refresh complete")
        return {
            "success": True,
            "cisa_count": len(kev_entries),
            "nvd_enriched": len(nvd_results),
            "vulncheck_enriched": len(vulncheck_results),
            "epss_enriched": len(epss_results),
        }

    except Exception as e:
        log.exception("Refresh failed")
        with session_scope() as s:
            run = s.get(RefreshRun, run_id)
            run.finished_at = _utcnow()
            run.success = False
            run.error = str(e)
        raise
