"""
Arjun scanner module — HTTP parameter discovery via arjun CLI.

Discovers hidden GET/POST parameters on target URLs.
Found parameters are fed back to sqlmap/vuln_detector for deeper testing.
"""

import json
import shutil
import subprocess
import tempfile
import os


def run(target: str, urls: list[str] | None = None, timeout: int = 120) -> dict:
    """
    Discover parameters on target and discovered URLs.
    Returns {"findings": [...], "parameters": {url: [params]}, "error": None | str}
    """
    arjun = shutil.which("arjun")
    if not arjun:
        return {"findings": [], "parameters": {}, "error": "arjun not found in PATH"}

    targets = list({target, *(urls or [])})
    all_params: dict[str, list[str]] = {}
    all_findings = []

    for url in targets[:10]:
        params = _discover(arjun, url, timeout // max(len(targets[:10]), 1))
        if params:
            all_params[url] = params
            all_findings.append({
                "type":        "parameter_discovery",
                "confirmed":   True,
                "severity":    "INFO",
                "cvss":        0.0,
                "confidence":  0.90,
                "source":      "arjun",
                "description": f"Hidden parameters found: {', '.join(params)}",
                "evidence":    f"{len(params)} parameter(s) discovered",
                "url":         url,
                "parameters":  params,
            })

    return {"findings": all_findings, "parameters": all_params, "error": None}


def _discover(arjun: str, url: str, timeout: int) -> list[str]:
    out_file = tempfile.mktemp(suffix=".json")

    cmd = [
        arjun, "-u", url,
        "-oJ", out_file,
        "--stable",   # slower but more accurate
        "-q",
    ]

    try:
        subprocess.run(cmd, timeout=timeout, check=False,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return []

    if not os.path.exists(out_file):
        return []

    try:
        with open(out_file) as f:
            data = json.load(f)
        os.unlink(out_file)
        # arjun output: list of {url, params} or direct param list
        if isinstance(data, list):
            params = []
            for entry in data:
                if isinstance(entry, dict):
                    params.extend(entry.get("params", []))
                elif isinstance(entry, str):
                    params.append(entry)
            return params
        if isinstance(data, dict):
            return data.get("params", [])
    except Exception:
        pass

    return []
