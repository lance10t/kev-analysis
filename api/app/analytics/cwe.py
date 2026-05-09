from dataclasses import dataclass

import numpy as np
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.analytics.cohorts import PUBLISHED_FLOOR
from app.models import Vulnerability

CWE_NAMES: dict[str, str] = {
    "CWE-20": "Improper Input Validation",
    "CWE-22": "Path Traversal",
    "CWE-77": "Command Injection",
    "CWE-78": "OS Command Injection",
    "CWE-79": "Cross-site Scripting",
    "CWE-89": "SQL Injection",
    "CWE-94": "Code Injection",
    "CWE-119": "Buffer Overflow",
    "CWE-120": "Buffer Copy w/o Size Check",
    "CWE-121": "Stack-based Buffer Overflow",
    "CWE-122": "Heap-based Buffer Overflow",
    "CWE-125": "Out-of-bounds Read",
    "CWE-190": "Integer Overflow",
    "CWE-200": "Information Exposure",
    "CWE-269": "Improper Privilege Management",
    "CWE-284": "Improper Access Control",
    "CWE-287": "Improper Authentication",
    "CWE-288": "Auth Bypass via Alt Path",
    "CWE-306": "Missing Authentication",
    "CWE-352": "Cross-site Request Forgery",
    "CWE-362": "Race Condition",
    "CWE-400": "Resource Exhaustion",
    "CWE-416": "Use After Free",
    "CWE-426": "Untrusted Search Path",
    "CWE-434": "Unrestricted File Upload",
    "CWE-476": "Null Pointer Dereference",
    "CWE-502": "Deserialization of Untrusted Data",
    "CWE-522": "Insufficiently Protected Credentials",
    "CWE-552": "Files Accessible to External Parties",
    "CWE-601": "Open Redirect",
    "CWE-611": "XML External Entity",
    "CWE-732": "Incorrect Permission Assignment",
    "CWE-770": "Resource Allocation Without Limits",
    "CWE-787": "Out-of-bounds Write",
    "CWE-798": "Hard-coded Credentials",
    "CWE-862": "Missing Authorization",
    "CWE-863": "Incorrect Authorization",
    "CWE-918": "Server-Side Request Forgery",
    "CWE-1188": "Insecure Default Init",
    "CWE-1321": "Prototype Pollution",
}


@dataclass(slots=True)
class CweStat:
    cwe: str
    name: str
    count: int
    median_days_to_kev: float | None
    pct_within_30d: float | None
    pct_ransomware: float


def compute_cwe_breakdown(session: Session, top_n: int = 20) -> list[CweStat]:
    rows = session.execute(
        select(
            Vulnerability.cwes,
            Vulnerability.days_to_kev,
            Vulnerability.known_ransomware_use,
        ).where(
            Vulnerability.cwes.is_not(None),
            Vulnerability.nvd_published_date >= PUBLISHED_FLOOR,
        )
    ).all()

    bucketed: dict[str, list[tuple[int | None, bool]]] = {}
    for cwes_str, days, ransom in rows:
        if not cwes_str:
            continue
        for cwe in cwes_str.split(","):
            cwe = cwe.strip()
            if not cwe:
                continue
            bucketed.setdefault(cwe, []).append((days, bool(ransom)))

    stats: list[CweStat] = []
    for cwe, items in bucketed.items():
        days_list = [int(d) for d, _ in items if d is not None and d >= 0]
        ransom_count = sum(1 for _, r in items if r)
        median = float(np.median(days_list)) if days_list else None
        pct_30 = (
            round(sum(1 for d in days_list if d <= 30) / len(days_list) * 100, 1)
            if days_list
            else None
        )
        stats.append(
            CweStat(
                cwe=cwe,
                name=CWE_NAMES.get(cwe, cwe),
                count=len(items),
                median_days_to_kev=median,
                pct_within_30d=pct_30,
                pct_ransomware=round(ransom_count / len(items) * 100, 1),
            )
        )

    stats.sort(key=lambda s: s.count, reverse=True)
    return stats[:top_n]
