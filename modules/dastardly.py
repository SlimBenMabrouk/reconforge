"""
Dastardly scan module — runs PortSwigger's Dastardly via Docker and parses JUnit XML output.

Requirements:
  - Docker installed and running
  - No license needed (free tool)

Usage:
  results = run("http://testfire.net")
"""

import subprocess
import tempfile
import os
import xml.etree.ElementTree as ET


DOCKER_IMAGE = "public.ecr.aws/portswigger/dastardly:latest"


def run(target: str, timeout: int = 300) -> dict:
    """
    Pull and run Dastardly against target, return parsed findings.
    Returns:
      {
        "findings": [...],
        "error": "..." | None,
        "raw_xml": "..."
      }
    """
    with tempfile.TemporaryDirectory() as tmpdir:
        report_path = os.path.join(tmpdir, "dastardly-report.xml")

        cmd = [
            "docker", "run", "--rm",
            "--network", "host",          # lets container reach external targets
            "-v", f"{tmpdir}:/dastardly",
            "-e", f"BURP_START_URL={target}",
            "-e", "BURP_REPORT_FILE_PATH=/dastardly/dastardly-report.xml",
            DOCKER_IMAGE,
        ]

        try:
            result = subprocess.run(cmd, timeout=timeout, check=False,
                                    capture_output=True, text=True)
        except FileNotFoundError:
            return {"findings": [], "error": "Docker not found — install Docker to use Dastardly", "raw_xml": ""}
        except subprocess.TimeoutExpired:
            return {"findings": [], "error": f"Dastardly timed out after {timeout}s", "raw_xml": ""}

        if not os.path.exists(report_path):
            reason = result.stderr.strip().splitlines()[-1] if result.stderr.strip() else "unknown"
            return {"findings": [], "error": f"Dastardly produced no report — {reason}", "raw_xml": ""}

        with open(report_path) as f:
            raw_xml = f.read()

    return {"findings": _parse(raw_xml), "error": None, "raw_xml": raw_xml}


def _parse(xml_str: str) -> list[dict]:
    """Parse JUnit XML from Dastardly into ReconForge finding dicts."""
    findings = []
    try:
        root = ET.fromstring(xml_str)
    except ET.ParseError:
        return findings

    for suite in root.iter("testsuite"):
        for case in suite.iter("testcase"):
            failure = case.find("failure")
            if failure is None:
                continue

            name    = case.get("name", "Unknown issue")
            message = failure.get("message", "")
            text    = (failure.text or "").strip()

            severity = _severity(name)
            findings.append({
                "type":        "dastardly",
                "confirmed":   True,
                "severity":    severity,
                "cvss":        _cvss(severity),
                "confidence":  0.80,
                "source":      "Dastardly",
                "description": name,
                "evidence":    message or text[:200],
                "url":         _extract_url(text) or "",
            })

    return findings


def _severity(issue_name: str) -> str:
    name = issue_name.lower()
    if any(k in name for k in ("injection", "xss", "rce", "deserialization")):
        return "HIGH"
    if any(k in name for k in ("csrf", "redirect", "disclosure", "header")):
        return "MEDIUM"
    return "LOW"


def _cvss(severity: str) -> float:
    return {"CRITICAL": 9.0, "HIGH": 7.5, "MEDIUM": 5.0, "LOW": 2.0}.get(severity, 2.0)


def _extract_url(text: str) -> str | None:
    import re
    m = re.search(r"https?://\S+", text)
    return m.group(0) if m else None
