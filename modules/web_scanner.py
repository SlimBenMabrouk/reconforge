"""Web security analysis — Pro edition."""

import requests
from utils.cvss import for_type as cvss_for

HEADER_RULES = [
    ("Content-Security-Policy",   "missing_header"),
    ("Strict-Transport-Security", "missing_header"),
    ("X-Frame-Options",           "missing_header"),
    ("X-Content-Type-Options",    "missing_header"),
    ("Referrer-Policy",           "missing_header"),
    ("Permissions-Policy",        "missing_header"),
]

SENSITIVE_PATHS = [
    "/.git/config", "/.env", "/admin", "/phpinfo.php",
    "/wp-admin", "/config.php", "/backup.zip", "/api/v1/users",
    "/.htaccess", "/server-status",
]


def _check_headers(headers: dict) -> list[dict]:
    findings = []
    for header, ftype in HEADER_RULES:
        if header not in headers:
            score, severity = cvss_for(ftype)
            findings.append({
                "type": ftype,
                "confirmed": False,          # posture issue — not a confirmed vulnerability
                "cvss": score,
                "severity": severity,
                "exploitability": "LOW",
                "confidence": 1.0,
                "evidence": f"HTTP response missing '{header}' header",
                "description": f"Missing security header: {header}",
                "reason": "Security posture issue — not directly exploitable without chained attack",
            })
    for h in ("Server", "X-Powered-By"):
        if h in headers:
            findings.append({
                "type": "info_disclosure",
                "confirmed": False,
                "cvss": 0.0,
                "severity": "INFO",
                "exploitability": "LOW",
                "confidence": 1.0,
                "evidence": f"{h}: {headers[h]}",
                "description": f"Technology disclosure via {h} header",
            })
    return findings


def _probe_paths(base_url: str, session: requests.Session) -> list[dict]:
    findings = []
    for path in SENSITIVE_PATHS:
        try:
            r = session.get(base_url.rstrip("/") + path, timeout=5, allow_redirects=False)
            if r.status_code == 200:
                content_type = r.headers.get("Content-Type", "")
                body = r.text[:500].lower()
                # Reject SPA shells — they return HTML with <app-root> or <!doctype html> for every path
                is_spa_shell = (
                    "text/html" in content_type and
                    any(sig in body for sig in ("<app-root", "ng-version", "react", "__next",
                                                "<!doctype html", "<html"))
                )
                if is_spa_shell:
                    continue
                score, severity = cvss_for("exposed_path")
                findings.append({
                    "type": "exposed_path",
                    "confirmed": True,
                    "cvss": score,
                    "severity": severity,
                    "exploitability": "LOW",
                    "confidence": 0.95,
                    "evidence": f"HTTP 200 from {path} ({len(r.content)} bytes, {content_type})",
                    "description": f"Sensitive path accessible: {path}",
                })
            elif r.status_code == 403:
                findings.append({
                    "type": "exposed_path",
                    "confirmed": False,
                    "cvss": 0.0,
                    "severity": "INFO",
                    "exploitability": "LOW",
                    "confidence": 0.5,
                    "evidence": f"HTTP 403 from {path} — resource exists but access denied",
                    "description": f"Sensitive path exists but blocked: {path}",
                    "reason": "Access denied — not exploitable",
                })
        except requests.RequestException:
            pass
    return findings


def run(target: str, session: requests.Session | None = None) -> dict:
    base_url = target if target.startswith("http") else f"http://{target}"
    if session is None:
        session = requests.Session()
        session.headers["User-Agent"] = "ReconForge/2.0 (Security Assessment)"
    findings = []

    try:
        r = session.get(base_url, timeout=10)
        findings += _check_headers(r.headers)
        findings += _probe_paths(base_url, session)

        if base_url.startswith("http://"):
            try:
                hr = session.get(base_url.replace("http://", "https://", 1), timeout=5)
                if hr.status_code >= 400:
                    score, severity = cvss_for("no_https")
                    findings.append({
                        "type": "no_https",
                        "confirmed": True,
                        "cvss": score,
                        "severity": severity,
                        "exploitability": "LOW",
                        "confidence": 0.9,
                        "evidence": f"HTTPS endpoint returned HTTP {hr.status_code}",
                        "description": "HTTPS not properly configured — plaintext traffic possible",
                    })
            except requests.RequestException:
                score, severity = cvss_for("no_https")
                findings.append({
                    "type": "no_https",
                    "confirmed": True,
                    "cvss": score,
                    "severity": severity,
                    "exploitability": "LOW",
                    "confidence": 0.9,
                    "evidence": "HTTPS connection refused or timed out",
                    "description": "HTTPS not available",
                })

        return {"url": base_url, "status_code": r.status_code, "findings": findings}

    except requests.RequestException as e:
        return {"url": base_url, "error": str(e), "findings": findings}
