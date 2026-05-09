import asyncio
import logging
from dataclasses import dataclass
from datetime import date, datetime

import httpx

from app.config import settings

log = logging.getLogger(__name__)

PAGE_SIZE = 200
RATE_DELAY_AUTH = 0.7
RATE_DELAY_PUBLIC = 6.5


@dataclass(slots=True)
class NvdEntry:
    cve_id: str
    published_date: date | None
    last_modified: date | None
    cvss_v3_score: float | None
    cvss_v3_severity: str | None


def _parse_iso(value: str | None) -> date | None:
    if not value:
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00")).date()


def _extract_cvss(metrics: dict) -> tuple[float | None, str | None]:
    for key in ("cvssMetricV31", "cvssMetricV30"):
        items = metrics.get(key) or []
        if not items:
            continue
        primary = next((m for m in items if m.get("type") == "Primary"), items[0])
        cvss = primary.get("cvssData") or {}
        return cvss.get("baseScore"), cvss.get("baseSeverity")
    return None, None


async def _fetch_page(
    client: httpx.AsyncClient, cve_ids: list[str], headers: dict
) -> list[NvdEntry]:
    results: list[NvdEntry] = []
    for cve_id in cve_ids:
        try:
            resp = await client.get(
                settings.nvd_api_base, params={"cveId": cve_id}, headers=headers
            )
            if resp.status_code == 404:
                continue
            resp.raise_for_status()
        except httpx.HTTPError as e:
            log.warning("NVD fetch failed for %s: %s", cve_id, e)
            continue

        data = resp.json()
        for item in data.get("vulnerabilities", []):
            cve = item.get("cve", {})
            score, severity = _extract_cvss(cve.get("metrics") or {})
            results.append(
                NvdEntry(
                    cve_id=cve.get("id", cve_id),
                    published_date=_parse_iso(cve.get("published")),
                    last_modified=_parse_iso(cve.get("lastModified")),
                    cvss_v3_score=score,
                    cvss_v3_severity=severity,
                )
            )
        delay = RATE_DELAY_AUTH if settings.nvd_api_key else RATE_DELAY_PUBLIC
        await asyncio.sleep(delay)
    return results


async def fetch_nvd_for(cve_ids: list[str]) -> list[NvdEntry]:
    if not cve_ids:
        return []
    headers = {"apiKey": settings.nvd_api_key} if settings.nvd_api_key else {}
    log.info(
        "NVD enrichment for %d CVEs (rate=%.1fs/req)",
        len(cve_ids),
        RATE_DELAY_AUTH if settings.nvd_api_key else RATE_DELAY_PUBLIC,
    )
    async with httpx.AsyncClient(timeout=60) as client:
        return await _fetch_page(client, cve_ids, headers)
