"""CVE helpers: extract IDs, build product queries, optional online lookup.

Offline by default. ``lookup_cve_online`` is the only network path and sends
*only* the product/version string (never the target's identity); callers gate it
behind an explicit opt-in (``--enrich``).
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
_VERSION_RE = re.compile(r"\d+(?:\.\d+){1,3}")
_NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
_GENERIC_WORDS = {"httpd", "server", "daemon", "service"}


def extract_cves(text: str) -> list[str]:
    """Return unique CVE ids found in ``text``, preserving first-seen order."""
    seen: list[str] = []
    for match in _CVE_RE.findall(text or ""):
        cve = match.upper()
        if cve not in seen:
            seen.append(cve)
    return seen


def product_query(service: str, version: str) -> str:
    """Build a concise 'product version' query from an nmap service string.

    e.g. ('http', 'Apache httpd 2.4.66 ((Debian))') -> 'Apache 2.4.66'.
    """
    text = re.sub(r"\(.*?\)", "", version or "").strip()
    found_version = ""
    match = _VERSION_RE.search(text)
    if match:
        found_version = match.group(0)
        text = text[: match.start()].strip()
    words = [w for w in text.split() if w.lower() not in _GENERIC_WORDS]
    product = " ".join(words[:2]) if words else (service or "")
    return f"{product} {found_version}".strip()


@dataclass(frozen=True)
class CveRecord:
    cve_id: str
    severity: str
    summary: str


def lookup_cve_online(
    product: str, version: str = "", timeout: int = 15, limit: int = 10
) -> list[CveRecord]:
    """Query NVD for CVEs matching product+version. Returns [] on any error."""
    keyword = f"{product} {version}".strip()
    if not keyword:
        return []
    params = urllib.parse.urlencode({"keywordSearch": keyword, "resultsPerPage": limit})
    request = urllib.request.Request(
        f"{_NVD_URL}?{params}", headers={"User-Agent": "cyberj-scanner"}
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            data = json.loads(response.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, ValueError, OSError):
        return []
    records: list[CveRecord] = []
    for item in data.get("vulnerabilities", [])[:limit]:
        cve = item.get("cve", {})
        cve_id = cve.get("id", "")
        if not cve_id:
            continue
        summary = ""
        for description in cve.get("descriptions", []):
            if description.get("lang") == "en":
                summary = description.get("value", "")[:200]
                break
        records.append(CveRecord(cve_id, _nvd_severity(cve.get("metrics", {})), summary))
    return records


def _nvd_severity(metrics: dict) -> str:
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if entries:
            cvss = entries[0].get("cvssData", {})
            return str(cvss.get("baseSeverity") or entries[0].get("baseSeverity") or "unknown")
    return "unknown"
