"""
ffuf scanner module — directory and parameter fuzzing via ffuf CLI.

Uses SecLists wordlists if available, falls back to a built-in minimal list.
"""

import json
import shutil
import subprocess
import tempfile
import os

# Common SecLists paths on Kali
_WORDLISTS = [
    "/usr/share/seclists/Discovery/Web-Content/common.txt",
    "/usr/share/wordlists/dirb/common.txt",
    "/usr/share/dirb/wordlists/common.txt",
]

_BUILTIN = [
    "admin", "login", "api", "backup", "config", "dashboard", "upload",
    "static", "assets", "js", "css", "images", "test", "dev", "old",
    "wp-admin", "phpmyadmin", ".git", ".env", "robots.txt", "sitemap.xml",
]


def run(target: str, timeout: int = 120) -> dict:
    """
    Fuzz directories on target. Returns {"findings": [...], "error": None | str}
    """
    ffuf = shutil.which("ffuf")
    if not ffuf:
        return {"findings": [], "error": "ffuf not found in PATH"}

    wordlist = next((w for w in _WORDLISTS if os.path.exists(w)), None)

    with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as wf:
        if wordlist:
            wf.write(open(wordlist).read())
        else:
            wf.write("\n".join(_BUILTIN))
        wf_path = wf.name

    out_file = tempfile.mktemp(suffix=".json")
    base = target.rstrip("/")

    cmd = [
        ffuf, "-u", f"{base}/FUZZ",
        "-w", wf_path,
        "-o", out_file, "-of", "json",
        "-mc", "200,201,204,301,302,403",
        "-t", "50", "-timeout", "10",
        "-s",  # silent
    ]

    try:
        subprocess.run(cmd, timeout=timeout, check=False,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        return {"findings": [], "error": f"ffuf timed out after {timeout}s"}
    except FileNotFoundError:
        return {"findings": [], "error": "ffuf not found"}
    finally:
        os.unlink(wf_path)

    if not os.path.exists(out_file):
        return {"findings": [], "error": None}

    try:
        with open(out_file) as f:
            data = json.load(f)
        os.unlink(out_file)
    except Exception:
        return {"findings": [], "error": None}

    findings = []
    for result in data.get("results", []):
        status = result.get("status", 0)
        url    = result.get("url", "")
        severity = "MEDIUM" if status == 200 else "LOW"
        findings.append({
            "type":        "ffuf_discovery",
            "confirmed":   status == 200,
            "severity":    severity,
            "cvss":        3.0 if status == 200 else 1.0,
            "confidence":  0.90,
            "source":      "ffuf",
            "description": f"Directory/path found: {result.get('input', {}).get('FUZZ', '')} (HTTP {status})",
            "evidence":    f"HTTP {status} | {result.get('length', 0)} bytes",
            "url":         url,
        })

    return {"findings": findings, "error": None}
