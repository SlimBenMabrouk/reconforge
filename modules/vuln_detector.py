"""
Vulnerability detection — Burp-validated edition.

Confirmation rules (strict):
  - XSS confirmed ONLY if Burp returns payload reflected + context identified
  - SQLi confirmed ONLY if Burp returns DB error pattern in response
  - No Burp proxy → all findings are potential_issue, never confirmed
  - No guessing, no static inference
"""

from utils.cvss import for_type as cvss_for
from modules.validator import Validator as BurpValidator

XSS_PAYLOADS = [
    "<script>alert(1)</script>",
    '"><img src=x onerror=alert(1)>',
    "';alert(1)//",
]
SQLI_PAYLOADS = ["'", "' OR '1'='1", "1 AND 1=2--"]


def _xss_finding(url: str, payload: str, ctx: str, via: str, evidence_rec: dict) -> dict:
    score, severity = cvss_for("reflected_xss")
    return {
        "type": "reflected_xss",
        "confirmed": True,
        "cvss": score,
        "severity": severity,
        "exploitability": "MEDIUM",
        "confidence": 0.85,
        "url": url,
        "payload": payload,
        "reflection_context": ctx,
        "evidence": evidence_rec["evidence"],
        "description": f"Reflected XSS in {ctx} context — payload rendered unsanitized via {via}",
        "_evidence_record": evidence_rec,
    }


def _sqli_finding(url: str, payload: str, via: str, evidence_rec: dict) -> dict:
    score, severity = cvss_for("sql_injection")
    return {
        "type": "sql_injection",
        "confirmed": True,
        "cvss": score,
        "severity": severity,
        "exploitability": "HIGH",
        "confidence": 0.90,
        "url": url,
        "payload": payload,
        "evidence": evidence_rec["evidence"],
        "description": f"SQL injection — DB error in response via {via}",
        "_evidence_record": evidence_rec,
    }


def _potential(vuln_type: str, url: str, payload: str, reason: str, evidence_rec: dict) -> dict:
    score, _ = cvss_for("reflected_xss")
    return {
        "type": f"potential_{vuln_type}",
        "confirmed": False,
        "cvss": round(score * 0.4, 1),
        "severity": "LOW",
        "exploitability": "LOW",
        "confidence": 0.25,
        "url": url,
        "payload": payload,
        "evidence": evidence_rec.get("evidence", ""),
        "description": f"Potential {vuln_type} — {reason}",
        "reason": reason,
        "_evidence_record": evidence_rec,
    }


def _test_url(url: str, validator: BurpValidator, method: str = "GET",
              params: dict | None = None) -> tuple[list[dict], list[dict]]:
    """Returns (findings, evidence_log)."""
    findings, evidence_log = [], []

    for payload in XSS_PAYLOADS:
        tc = {"url": url, "method": method, "payload": payload,
              "parameter": "q", "vuln_type": "xss"}
        if params:
            tc["parameter"] = next(iter(params))
        ev = validator.validate(tc)
        evidence_log.append(ev)

        if ev["confirmed"]:
            findings.append(_xss_finding(url, payload, ev["context"], method, ev))
            break  # one confirmed is enough
        elif not ev["rejected"]:
            findings.append(_potential("xss", url, payload, ev.get("reject_reason", ""), ev))
            break

    for payload in SQLI_PAYLOADS:
        tc = {"url": url, "method": method, "payload": payload,
              "parameter": "id", "vuln_type": "sqli"}
        ev = validator.validate(tc)
        evidence_log.append(ev)

        if ev["confirmed"]:
            findings.append(_sqli_finding(url, payload, method, ev))
            break
        elif not ev["rejected"]:
            findings.append(_potential("sqli", url, payload, ev.get("reject_reason", ""), ev))
            break

    return findings, evidence_log


def _test_form(form: dict, validator: BurpValidator) -> tuple[list[dict], list[dict]]:
    url = form["url"]
    inputs = form.get("inputs") or ["q"]
    findings, evidence_log = [], []

    for payload in XSS_PAYLOADS[:2]:
        tc = {"url": url, "method": "POST", "payload": payload,
              "parameter": inputs[0], "vuln_type": "xss"}
        ev = validator.validate(tc)
        evidence_log.append(ev)
        if ev["confirmed"]:
            findings.append(_xss_finding(url, payload, ev["context"], "POST form", ev))
            break

    for payload in SQLI_PAYLOADS[:2]:
        tc = {"url": url, "method": "POST", "payload": payload,
              "parameter": inputs[0], "vuln_type": "sqli"}
        ev = validator.validate(tc)
        evidence_log.append(ev)
        if ev["confirmed"]:
            findings.append(_sqli_finding(url, payload, "POST form", ev))
            break

    return findings, evidence_log


def run(target: str, crawl_data: dict | None = None,
        validator: BurpValidator | None = None) -> tuple[list[dict], list[dict]]:
    """
    Returns (findings, evidence_log).
    findings  — confirmed + potential vulnerabilities
    evidence_log — all Burp request/response records
    """
    base_url = target if target.startswith("http") else f"http://{target}"
    if validator is None:
        validator = BurpValidator()  # default 127.0.0.1:8080

    all_findings, all_evidence = [], []

    f, e = _test_url(base_url, validator)
    all_findings += f
    all_evidence += e

    if crawl_data:
        seen = {base_url}
        for url in crawl_data.get("pages", []):
            if url not in seen:
                seen.add(url)
                f, e = _test_url(url, validator)
                all_findings += f
                all_evidence += e
        for form in crawl_data.get("forms", []):
            f, e = _test_form(form, validator)
            all_findings += f
            all_evidence += e

    # Deduplicate by (type, url)
    deduped, seen_keys = [], set()
    for finding in all_findings:
        key = (finding["type"], finding.get("url", ""))
        if key not in seen_keys:
            seen_keys.add(key)
            deduped.append(finding)

    return deduped, all_evidence
