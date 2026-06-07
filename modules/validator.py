"""
Proxy validation layer — transport-agnostic (Burp / ZAP / mitmproxy).

Confirmation rules:
  XSS  — payload reflected + execution context identified (html/attribute/script)
  SQLi — DB error pattern present in response body
"""

import re
import requests
from modules.transport import Transport

SQLI_ERROR_RE = re.compile(
    r"(sql syntax|mysql_fetch|ORA-\d{4,}|pg_query|sqlite_|unclosed quotation|"
    r"syntax error.*sql|you have an error in your sql|warning.*mysql|"
    r"supplied argument is not a valid mysql)",
    re.IGNORECASE,
)

CONTEXT_PATTERNS = [
    ("script",    re.compile(r"<script[^>]*>[^<]*PAYLOAD", re.IGNORECASE)),
    ("attribute", re.compile(r'=\s*["\'][^"\']*PAYLOAD',   re.IGNORECASE)),
    ("html",      re.compile(r"PAYLOAD",                    re.IGNORECASE)),
]


def _reflection_context(payload: str, body: str) -> str | None:
    esc = re.escape(payload)
    for name, pat in CONTEXT_PATTERNS:
        if re.search(pat.pattern.replace("PAYLOAD", esc), body, re.IGNORECASE):
            return name
    return None


class Validator:
    def __init__(self, transport: Transport):
        self.transport = transport
        self.available = transport.available

    def validate(self, test_case: dict) -> dict:
        if not self.available:
            return _unavailable(test_case, self.transport.source_label)

        url      = test_case["url"]
        method   = test_case.get("method", "GET").upper()
        payload  = test_case.get("payload", "")
        param    = test_case.get("parameter", "q")
        vuln_type = test_case.get("vuln_type", "xss")

        try:
            session = self.transport.session()
            r = (session.post(url, data={param: payload}, timeout=8)
                 if method == "POST"
                 else session.get(url, params={param: payload}, timeout=8))

            body         = r.text[:50_000]  # cap at 50KB to avoid OOM on large pages
            req_summary  = f"{method} {url} | param={param} payload={payload[:60]}"
            resp_summary = f"HTTP {r.status_code} | {len(body)} bytes"
            confirmed, context, evidence, rejected, reject_reason = False, None, "", False, ""

            if vuln_type in ("xss", "reflected_xss", "potential_xss"):
                if payload in body:
                    context = _reflection_context(payload, body)
                    if context:
                        confirmed = True
                        evidence  = f"Payload reflected in {context} context"
                    else:
                        rejected      = True
                        reject_reason = "Payload reflected but execution context not identified"
                        evidence      = "Payload present in body — context unknown"
                else:
                    rejected      = True
                    reject_reason = "Payload not reflected in response"

            elif vuln_type in ("sqli", "sql_injection"):
                if SQLI_ERROR_RE.search(body):
                    confirmed = True
                    evidence  = "DB error pattern found in response body"
                else:
                    rejected      = True
                    reject_reason = "No DB error pattern in response"

            else:
                confirmed = r.status_code == 200 and len(body) > 0
                evidence  = f"HTTP {r.status_code}" if confirmed else "No exploitable response"
                if not confirmed:
                    rejected      = True
                    reject_reason = f"HTTP {r.status_code} — no exploitable response"

            return {
                "confirmed": confirmed,
                "result": "confirmed_vulnerability" if confirmed else (
                    "false_positive" if rejected else "potential_issue"),
                "context": context,
                "evidence": evidence,
                "request_summary": req_summary,
                "response_summary": resp_summary,
                "source": self.transport.source_label,
                "rejected": rejected,
                "reject_reason": reject_reason,
            }

        except requests.RequestException as e:
            return {
                "confirmed": False, "result": "potential_issue", "context": None,
                "evidence": "", "request_summary": f"{method} {url}",
                "response_summary": f"Transport error: {e}",
                "source": self.transport.source_label,
                "rejected": True, "reject_reason": f"Request failed: {e}",
            }


# Backwards-compat alias so existing imports don't break immediately
BurpValidator = Validator


def _unavailable(test_case: dict, source: str) -> dict:
    return {
        "confirmed": False, "result": "potential_issue", "context": None,
        "evidence": "", "request_summary": f"{test_case.get('method','GET')} {test_case.get('url','')}",
        "response_summary": f"{source} transport unavailable",
        "source": source, "rejected": True,
        "reject_reason": f"{source} not reachable — cannot confirm",
    }
