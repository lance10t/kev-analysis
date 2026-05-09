import csv
import gzip
import io
import logging
from dataclasses import dataclass
from datetime import date, datetime

import httpx

log = logging.getLogger(__name__)

EPSS_BULK_URL = "https://epss.cyentia.com/epss_scores-current.csv.gz"


@dataclass(slots=True)
class EpssEntry:
    cve_id: str
    score: float
    percentile: float
    as_of: date | None


async def fetch_epss(cve_filter: set[str]) -> list[EpssEntry]:
    """Bulk-fetch EPSS scores; return only entries matching cve_filter."""
    if not cve_filter:
        return []

    async with httpx.AsyncClient(timeout=180, follow_redirects=True) as client:
        resp = await client.get(EPSS_BULK_URL)
        resp.raise_for_status()
        raw = resp.content

    decompressed = gzip.decompress(raw).decode("utf-8")
    reader = csv.reader(io.StringIO(decompressed))

    as_of: date | None = None
    entries: list[EpssEntry] = []
    for row in reader:
        if not row:
            continue
        first = row[0]
        if first.startswith("#"):
            if "score_date" in first:
                try:
                    iso = first.split(":", 1)[1].strip()
                    as_of = datetime.fromisoformat(iso.replace("Z", "+00:00")).date()
                except (ValueError, IndexError):
                    pass
            continue
        if first == "cve":
            continue
        if len(row) < 3:
            continue
        cve_id = row[0]
        if cve_id not in cve_filter:
            continue
        try:
            entries.append(
                EpssEntry(
                    cve_id=cve_id,
                    score=float(row[1]),
                    percentile=float(row[2]),
                    as_of=as_of,
                )
            )
        except ValueError:
            continue

    log.info("EPSS: matched %d / %d KEV CVEs", len(entries), len(cve_filter))
    return entries
