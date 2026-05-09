import logging
from dataclasses import dataclass
from datetime import date, datetime

import httpx

from app.config import settings

log = logging.getLogger(__name__)


@dataclass(slots=True)
class VulnCheckEntry:
    cve_id: str
    first_exploited: date | None
    sources_count: int | None


def _parse_iso(value: str | None) -> date | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).date()
    except ValueError:
        return None


async def fetch_vulncheck_kev() -> list[VulnCheckEntry]:
    if not settings.vulncheck_api_key:
        log.info("VulnCheck API key not set; skipping enrichment")
        return []

    headers = {"Authorization": f"Bearer {settings.vulncheck_api_key}"}
    entries: list[VulnCheckEntry] = []
    cursor = None

    async with httpx.AsyncClient(timeout=60) as client:
        while True:
            params = {"limit": 200}
            if cursor:
                params["cursor"] = cursor
            try:
                resp = await client.get(
                    settings.vulncheck_api_url, params=params, headers=headers
                )
                resp.raise_for_status()
            except httpx.HTTPError as e:
                log.warning("VulnCheck fetch failed: %s", e)
                return entries

            payload = resp.json()
            for item in payload.get("data", []):
                cve_list = item.get("cve") or []
                if not cve_list:
                    continue
                date_added = item.get("date_added") or item.get("vulncheck_xdb", {}).get(
                    "date_added"
                )
                xdb = item.get("vulncheck_xdb") or []
                sources_count = len(xdb) if isinstance(xdb, list) else None
                first = _parse_iso(date_added)
                for cve_id in cve_list:
                    entries.append(
                        VulnCheckEntry(
                            cve_id=cve_id,
                            first_exploited=first,
                            sources_count=sources_count,
                        )
                    )

            meta = payload.get("_meta") or {}
            cursor = meta.get("next_cursor")
            if not cursor:
                break

    return entries
