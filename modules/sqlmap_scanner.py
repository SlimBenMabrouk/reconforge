"""
sqlmap scanner module — automated SQLi detection via sqlmap CLI.

Runs sqlmap against discovered forms and URLs with parameters.
Uses --batch (non-interactive) and --level=2 --risk=1 for safe automated use.
"""

import json
import shutil
import subprocess
import tempfile
import os


def run(target: str, urls: list[str] | None = None,
        forms: list[dict] | None = None, timeout: int = 180) -> dict:
    """
    Run sqlmap against target URL and any discovered form URLs.
    Returns {"findings": [...], "error": None | str}
    """
    sqlmap = shutil.which("sqlmap")
    if not sqlmap:
        return {"findings": [], "error": "sqlmap not found in PATH"}

    targets = list({target, *(urls or [])})
    all_findings = []

    for url in targets[:10]:  # cap at 10 URLs to avoid very long scans
        findings = _scan_url(sqlmap, url, timeout // len(targets[:10]))
        all_findings.extend(findings)

    return {"findings": all_findings, "error": None}


def _scan_url(sqlmap: str, url: str, timeout: int) -> list[dict]:
    out_dir = tempfile.mkdtemp()

    cmd = [
        sqlmap, "-u", url,
        "--batch",           # non-interactive
        "--level=2",
        "--risk=1",
        "--output-dir", out_dir,
        "--forms",           # auto-detect forms
        "--crawl=2",
        "--json-output",
        "-q",                # quiet
    ]

    try:
        subprocess.run(cmd, timeout=timeout, check=False,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        pass  # partial results may still exist
    except FileNotFoundError:
        return []

    return _parse_output(out_dir, url)


def _parse_output(out_dir: str, url: str) -> list[dict]:
    findings = []
    # sqlmap writes per-target JSON under out_dir/<host>/
    for root, _, files in os.walk(out_dir):
        for fname in files:
            if fname == "log":
                path = os.path.join(root, fname)
                try:
                    content = open(path).read()
                    if "sqlmap identified the following injection point" in content:
                        findings.append(_make_finding(url, content))
                except Exception:
                    pass
    return findings


def _make_finding(url: str, log: str) -> dict:
    # Extract parameter name from log if present
    param = ""
    for line in log.splitlines():
        if "Parameter:" in line:
            param = line.split("Parameter:")[-1].strip()
            break
    return {
        "type":        "sql_injection",
        "confirmed":   True,
        "severity":    "HIGH",
        "cvss":        8.8,
        "confidence":  0.95,
        "source":      "sqlmap",
        "description": f"SQL injection confirmed by sqlmap{f' — parameter: {param}' if param else ''}",
        "evidence":    "sqlmap identified injection point",
        "url":         url,
        "parameter":   param,
    }
