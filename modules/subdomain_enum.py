"""
Subdomain enumeration — subfinder + amass in parallel, crt.sh fallback.

Priority:
  1. Run subfinder and amass concurrently (if installed)
  2. Fall back to crt.sh certificate transparency lookup (pure Python)
Results are merged and deduplicated.
"""

import json
import shutil
import subprocess
import requests
from concurrent.futures import ThreadPoolExecutor, as_completed


def _run_subfinder(domain: str, timeout: int) -> list[str]:
    if not shutil.which("subfinder"):
        return []
    try:
        result = subprocess.run(
            ["subfinder", "-d", domain, "-silent", "-json"],
            capture_output=True, text=True, timeout=timeout,
        )
        subdomains = []
        for line in result.stdout.splitlines():
            try:
                subdomains.append(json.loads(line)["host"])
            except Exception:
                if line.strip():
                    subdomains.append(line.strip())
        return subdomains
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return []


def _run_amass(domain: str, timeout: int) -> list[str]:
    if not shutil.which("amass"):
        return []
    try:
        result = subprocess.run(
            ["amass", "enum", "-passive", "-d", domain, "-silent"],
            capture_output=True, text=True, timeout=timeout,
        )
        return [line.strip() for line in result.stdout.splitlines() if line.strip()]
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return []


def _run_crtsh(domain: str, timeout: int = 15) -> list[str]:
    try:
        r = requests.get(
            f"https://crt.sh/?q=%.{domain}&output=json",
            timeout=timeout,
            headers={"User-Agent": "ReconForge/2.0"},
        )
        entries = r.json()
        subdomains = set()
        for entry in entries:
            for name in entry.get("name_value", "").splitlines():
                name = name.strip().lstrip("*.")
                if name.endswith(domain):
                    subdomains.add(name)
        return list(subdomains)
    except Exception:
        return []


def run(domain: str, timeout: int = 60) -> dict:
    """
    Returns:
        {
          "subdomains": [str, ...],   # deduplicated list
          "sources": [str, ...],      # which tools contributed
          "error": str | None
        }
    """
    # Strip scheme/path — we need a bare domain
    domain = domain.replace("https://", "").replace("http://", "").split("/")[0]

    sources_used = []
    all_found: set[str] = set()

    tool_timeout = timeout // 2  # each tool gets half the budget when run in parallel

    with ThreadPoolExecutor(max_workers=2) as ex:
        futures = {
            ex.submit(_run_subfinder, domain, tool_timeout): "subfinder",
            ex.submit(_run_amass, domain, tool_timeout): "amass",
        }
        for future in as_completed(futures):
            tool = futures[future]
            results = future.result()
            if results:
                all_found.update(results)
                sources_used.append(tool)

    # Fall back to crt.sh if neither tool is installed or found nothing
    if not all_found:
        crt_results = _run_crtsh(domain)
        if crt_results:
            all_found.update(crt_results)
            sources_used.append("crt.sh")

    subdomains = sorted(all_found)

    return {
        "subdomains": subdomains,
        "sources": sources_used,
        "error": None if subdomains else "No subdomains found",
    }
