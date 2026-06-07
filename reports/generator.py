"""
Report generator — Burp-validated edition.

Output schema:
{
  "target": "",
  "risk_score": "LOW|MEDIUM|HIGH|CRITICAL",
  "cvss_summary": { "average_score": 0.0, "highest_score": 0.0 },
  "confirmed_vulnerabilities": [...],
  "potential_issues": [...],
  "rejected_findings": [...],
  "evidence_log": [{ "request": "", "response_summary": "", "proxy_source": "Burp Suite" }],
  "security_posture": { "open_ports": [], "services": [], "headers": [] },
  "informational_findings": [],
  "summary": { "confirmed": 0, "potential": 0, "rejected": 0, "info": 0 }
}

Risk score based on confirmed vulnerabilities only.
"""

import json
import os
from datetime import datetime

SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0, "UNKNOWN": 0}
POSTURE_TYPES = {"missing_header", "info_disclosure", "open_port"}


def _risk_from_confirmed(confirmed: list[dict]) -> str:
    if not confirmed:
        return "LOW"
    scores = [SEVERITY_RANK.get(f.get("severity", "INFO"), 0) for f in confirmed]
    top = max(scores)
    if sum(1 for s in scores if s >= 3) >= 2:
        return "CRITICAL"
    return next(k for k, v in SEVERITY_RANK.items() if v == top)


def _cvss_summary(confirmed: list[dict]) -> dict:
    scores = [f.get("cvss", 0.0) for f in confirmed if f.get("cvss", 0.0) > 0]
    if not scores:
        return {"average_score": 0.0, "highest_score": 0.0}
    return {
        "average_score": round(sum(scores) / len(scores), 1),
        "highest_score": max(scores),
    }


def _split(all_findings: list[dict]) -> tuple[list, list, list, list]:
    confirmed, potential, rejected, info = [], [], [], []
    for f in all_findings:
        ftype = f.get("type", "")
        severity = f.get("severity", "INFO")
        is_confirmed = f.get("confirmed", False) and ftype not in POSTURE_TYPES

        if severity == "INFO" or ftype in POSTURE_TYPES:
            info.append(f)
        elif is_confirmed:
            confirmed.append(f)
        elif ftype.startswith("potential_"):
            potential.append(f)
        else:
            rejected.append(f)

    return confirmed, potential, rejected, info


def _fmt_confirmed(f: dict) -> dict:
    from utils.exploit_guidance import for_finding
    return {
        "type": f.get("type", ""),
        "cvss": f.get("cvss", 0.0),
        "severity": f.get("severity", ""),
        "description": f.get("description") or f.get("detail", ""),
        "evidence": f.get("evidence", ""),
        "exploitability": f.get("exploitability", "LOW"),
        "confidence": f.get("confidence", 0.0),
        "url": f.get("url", ""),
        "exploitation_guidance": for_finding(f),
    }


def _fmt_potential(f: dict) -> dict:
    return {
        "type": f.get("type", ""),
        "cvss": f.get("cvss", 0.0),
        "severity": f.get("severity", "LOW"),
        "description": f.get("description") or f.get("detail", ""),
        "reason": f.get("reason", "Not fully confirmed"),
        "confidence": f.get("confidence", 0.0),
        "url": f.get("url", ""),
    }


def _fmt_rejected(f: dict) -> dict:
    return {
        "type": f.get("type", ""),
        "url": f.get("url", ""),
        "reason": f.get("reason") or f.get("reject_reason", "No proxy evidence"),
        "evidence": f.get("evidence", ""),
    }


def _fmt_evidence(ev: dict) -> dict:
    return {
        "source": ev.get("source") or ev.get("proxy_source", "direct"),
        "request": ev.get("request_summary", ""),
        "response_summary": ev.get("response_summary", ""),
        "result": ev.get("result", ""),
        "confirmed": ev.get("confirmed", False),
    }


def build_report(target: str, scan_results: dict) -> dict:
    web_findings = scan_results.get("web", {}).get("findings", [])
    vuln_findings = scan_results.get("vulns", [])
    evidence_log_raw = scan_results.get("evidence_log", [])

    cve_findings = [
        {
            "type": "cve_match",
            "confirmed": True,
            "cvss": 0.0,
            "severity": cve["severity"],
            "exploitability": "MEDIUM",
            "confidence": 0.80,
            "evidence": f"NVD confirmed: {cve['id']} affects {entry['product']} {entry['version']}",
            "description": f"[{cve['id']}] {cve['desc']}",
            "url": f"port {entry['port']}",
        }
        for entry in scan_results.get("cves", [])
        for cve in entry.get("cves", [])
    ]

    all_findings = web_findings + vuln_findings + cve_findings
    confirmed, potential, rejected, info = _split(all_findings)

    # Collect rejected findings from evidence log (proxy-rejected test cases)
    proxy_rejected = [
        {
            "type": "proxy_rejected",
            "url": ev.get("request_summary", ""),
            "reason": ev.get("reject_reason", "No proxy evidence"),
            "evidence": ev.get("evidence", ""),
        }
        for ev in evidence_log_raw
        if ev.get("rejected")
    ]

    ports = scan_results.get("ports", [])
    posture_ports = [
        {
            "port": p["port"],
            "service": p["service"],
            "state": "open",
            "version": p.get("version"),
            "confidence": p.get("confidence", "unverified"),
            "exposure_risk": p.get("exposure_risk", False),
            "banner": p.get("banner"),
        }
        for p in ports
    ]
    posture_headers = [
        f.get("description") or f.get("detail", "")
        for f in info if f.get("type") == "missing_header"
    ]

    return {
        "target": target,
        "transport_mode": scan_results.get("transport_mode", "direct"),
        "risk_score": _risk_from_confirmed(confirmed),
        "cvss_summary": _cvss_summary(confirmed),
        "confirmed_vulnerabilities": [_fmt_confirmed(f) for f in confirmed],
        "potential_issues": [_fmt_potential(f) for f in potential],
        "rejected_findings": [_fmt_rejected(f) for f in rejected] + proxy_rejected,
        "evidence_log": [_fmt_evidence(ev) for ev in evidence_log_raw],
        "security_posture": {
            "open_ports": posture_ports,
            "services": list({p["service"] for p in ports if p.get("service") != "unknown"}),
            "headers": posture_headers,
        },
        "informational_findings": [
            f.get("description") or f.get("detail", "") or f.get("evidence", "")
            for f in info
        ],
        "tool_findings": {
            "zap":     scan_results.get("zap", []),
            "ffuf":    scan_results.get("ffuf", []),
            "sqlmap":  scan_results.get("sqlmap", []),
            "arjun":   scan_results.get("arjun", []),
            "dastardly": scan_results.get("dastardly", []),
        },
        "subdomains": scan_results.get("subdomains", {"subdomains": [], "sources": [], "error": None}),
        "summary": {
            "confirmed": len(confirmed),
            "potential": len(potential),
            "rejected": len(rejected) + len(proxy_rejected),
            "info": len(info),
            "open_ports": len(ports),
            "pages_crawled": len(scan_results.get("crawled_pages", [])),
        },
        "meta": {
            "tool": "ReconForge Pro v2.0",
            "burp_validated": len(evidence_log_raw) > 0,
            "timestamp": datetime.utcnow().isoformat() + "Z",
        },
    }


def save(report: dict, output_dir: str = ".") -> str:
    os.makedirs(output_dir, exist_ok=True)
    slug = report["target"].replace("://", "_").replace("/", "_").replace(".", "_")
    ts = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    path = os.path.join(output_dir, f"reconforge_{slug}_{ts}.json")
    with open(path, "w") as f:
        json.dump(report, f, indent=2)
    return path
