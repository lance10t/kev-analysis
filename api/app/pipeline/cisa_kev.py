from dataclasses import dataclass
from datetime import date, datetime

import httpx

from app.config import settings


@dataclass(slots=True)
class CisaKevEntry:
    cve_id: str
    vendor_project: str | None
    product: str | None
    vulnerability_name: str | None
    short_description: str | None
    required_action: str | None
    notes: str | None
    date_added: date | None
    due_date: date | None
    known_ransomware_use: bool
    cwes: str | None


def _parse_date(value: str | None) -> date | None:
    if not value:
        return None
    return datetime.strptime(value, "%Y-%m-%d").date()


async def fetch_cisa_kev() -> list[CisaKevEntry]:
    async with httpx.AsyncClient(timeout=60) as client:
        resp = await client.get(settings.cisa_kev_url)
        resp.raise_for_status()
        payload = resp.json()

    entries: list[CisaKevEntry] = []
    for v in payload.get("vulnerabilities", []):
        cwes = v.get("cwes") or []
        entries.append(
            CisaKevEntry(
                cve_id=v["cveID"],
                vendor_project=v.get("vendorProject"),
                product=v.get("product"),
                vulnerability_name=v.get("vulnerabilityName"),
                short_description=v.get("shortDescription"),
                required_action=v.get("requiredAction"),
                notes=v.get("notes"),
                date_added=_parse_date(v.get("dateAdded")),
                due_date=_parse_date(v.get("dueDate")),
                known_ransomware_use=(v.get("knownRansomwareCampaignUse") or "").lower() == "known",
                cwes=",".join(cwes) if cwes else None,
            )
        )
    return entries
