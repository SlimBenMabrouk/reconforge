"""
CVE correlation — strict version-matching rules.

Rules:
- ONLY correlate if an exact version is extracted from the banner
- ONLY use NVD API (no static fallback maps — they cause false positives)
- If version is missing or uncertain → return empty CVE list
- CVE is included only if the NVD keyword search returns results for
  the specific product+version combination
"""

import re
import requests

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# Strict version pattern: must have at least major.minor (e.g. 2.4.51, 8.9p1)
VERSION_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9_-]+)[/\s](\d+\.\d+[\w.\-]*)")


def _extract(banner: str) -> tuple[str, str] | None:
    """Return (product, version) only if both are unambiguously present."""
    if not banner:
        return None
    m = VERSION_RE.search(banner)
    if m:
        return m.group(1).lower(), m.group(2)
    return None


def _query_nvd(product: str, version: str) -> list[dict]:
    try:
        r = requests.get(
            NVD_API,
            params={"keywordSearch": f"{product} {version}", "resultsPerPage": 5},
            timeout=10,
        )
        r.raise_for_status()
        cves = []
        for item in r.json().get("vulnerabilities", []):
            cve = item.get("cve", {})
            cve_id = cve.get("id", "")
            desc = (cve.get("descriptions") or [{}])[0].get("value", "")

            # Skip if the description doesn't mention the product — reduces false positives
            if product.lower() not in desc.lower():
                continue

            metrics = cve.get("metrics", {})
            severity = "UNKNOWN"
            for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                if key in metrics:
                    severity = metrics[key][0]["cvssData"].get("baseSeverity", "UNKNOWN")
                    break

            cves.append({
                "id": cve_id,
                "severity": severity,
                "desc": desc[:120],
                "source": "NVD",
                "confirmed_version": version,
            })
        return cves
    except Exception:
        return []


def correlate(open_ports: list[dict]) -> list[dict]:
    results = []
    for port_info in open_ports:
        banner = port_info.get("banner") or ""
        parsed = _extract(banner)

        if not parsed:
            # No version → skip entirely, do not guess
            continue

        product, version = parsed
        cves = _query_nvd(product, version)

        if cves:
            results.append({
                "port": port_info["port"],
                "service": port_info.get("service", ""),
                "banner": banner,
                "product": product,
                "version": version,
                "cves": cves,
            })

    return results
