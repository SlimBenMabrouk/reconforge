"""
ReconForge AI Agent — agentic loop edition.

Flow:
  1. Analyze scan evidence → identify anomalies + generate follow-up test cases
  2. Execute each test case via the validator (same transport as main scan)
  3. Conclude — confirm or reject based on executed evidence
  4. Act — for each confirmed finding, run the appropriate tool automatically
  5. Summarize — LLM receives tool output and produces a final exploitation report
"""

import os
import json
from openai import OpenAI
from dotenv import load_dotenv
from modules import sqlmap_scanner, ffuf_scanner

load_dotenv(os.path.join(os.path.dirname(__file__), "..", ".env"))

_ANALYZE_PROMPT = """You are a professional penetration tester reviewing HTTP scan evidence.

Rules:
- Review ALL pages in all_pages and generate follow-up tests for each one
- Prioritize pages with anomalous responses (non-500, size differences)
- Generate at least 2 follow-up tests per anomalous page (one XSS, one SQLi)
- Use common parameter names: q, id, search, query, username, page, cat, item
- Be thorough — test every page that could have user input

Return valid JSON:
{
  "anomalies": [
    {
      "url": "",
      "observation": "",
      "severity": "LOW|MEDIUM|HIGH|CRITICAL",
      "follow_up_tests": [
        { "method": "GET|POST", "parameter": "", "payload": "", "vuln_type": "xss|sqli|other", "reason": "" }
      ]
    }
  ],
  "assessment": ""
}"""

_CONCLUDE_PROMPT = """You are a professional penetration tester reviewing follow-up test results.

Strict rules:
- CONFIRM only if the evidence field explicitly says payload was reflected OR DB error was found
- If evidence says "Payload not reflected" or "No DB error" → REJECT, do not confirm
- If rejected=true in the evidence → always REJECT
- Never confirm based on assumption
- For each confirmed finding, extract the exact parameter name and payload from the test case

Return valid JSON:
{
  "confirmed_vulnerabilities": [
    {
      "url": "",
      "type": "",
      "severity": "LOW|MEDIUM|HIGH|CRITICAL",
      "evidence": "",
      "description": "",
      "burp_ready": {
        "method": "",
        "parameter": "",
        "payload": "",
        "instruction": ""
      }
    }
  ],
  "rejected": [
    { "url": "", "type": "", "reason": "" }
  ],
  "final_assessment": ""
}"""

_ACTION_TARGETS_PROMPT = """You are a penetration tester. Given a list of URLs crawled from a web application, identify which URLs are most likely to have SQL injection vulnerabilities.

Rules:
- Prioritize URLs with query parameters, login forms, search endpoints, API paths
- Look for patterns like /login, /search, /api/, /user, /product, /query, /account
- For SPAs (Angular/React), look for /api/ and /rest/ endpoints
- Return at most 6 URLs

Return valid JSON:
{
  "sqli_targets": ["url1", "url2"],
  "xss_targets": ["url1", "url2"],
  "reasoning": ""
}"""

_ACTION_SUMMARY_PROMPT = """You are a professional penetration tester. You have just executed exploitation tools against confirmed vulnerabilities.
Review the tool output below and write a clear exploitation summary for each finding.

For each action:
- State what tool was run and against which URL
- State exactly what was found (parameters, injection points, paths)
- State the impact
- State the next recommended step

Be direct and technical. No fluff."""


def _llm(client: OpenAI, model: str, system: str, user: str) -> dict:
    response = client.chat.completions.create(
        model=model,
        messages=[{"role": "system", "content": system}, {"role": "user", "content": user}],
        temperature=0.2,
        max_tokens=2048,
    )
    raw = response.choices[0].message.content.strip()
    if not raw:
        raise ValueError("LLM returned empty response")
    if "```" in raw:
        raw = raw.split("```")[1]
        if raw.startswith("json"):
            raw = raw[4:]
    # Extract first JSON object/array if there's trailing text
    for end in (raw.rfind("}"), raw.rfind("]")):
        if end != -1:
            try:
                return json.loads(raw[:end + 1])
            except json.JSONDecodeError:
                pass
    return json.loads(raw)


def _llm_text(client: OpenAI, model: str, system: str, user: str) -> str:
    """LLM call that returns plain text instead of JSON."""
    response = client.chat.completions.create(
        model=model,
        messages=[{"role": "system", "content": system}, {"role": "user", "content": user}],
        temperature=0.2,
        max_tokens=1024,
    )
    return response.choices[0].message.content.strip()


def _execute_tests(test_cases: list[dict], validator) -> list[dict]:
    """Run each agent-generated test case through the validator and return evidence."""
    results = []
    for tc in test_cases:
        ev = validator.validate(tc)
        results.append({**tc, "evidence": ev})
    return results


def _run_actions(confirmed_vulnerabilities: list[dict], validator, scan_results: dict,
                 agent_targets: dict | None = None) -> list[dict]:
    """
    Execute tools on agent-selected targets + confirmed vulnerabilities.
    """
    action_results = []
    base = scan_results.get("target", "").split("#")[0].rstrip("/")

    # Use agent-selected SQLi targets if available, else fall back to crawled pages
    sqli_urls = (agent_targets or {}).get("sqli_targets", [])
    xss_urls  = (agent_targets or {}).get("xss_targets", [])

    if not sqli_urls:
        sqli_urls = [p.split("#")[0].rstrip("/") for p in scan_results.get("crawled_pages", [])
                     if any(kw in p.lower() for kw in ("login","search","api","user","query","product"))][:6]

    # If still empty (SPA or no crawlable API links), ask the AI to generate likely endpoints
    if not sqli_urls:
        base = scan_results.get("target", "").split("#")[0].rstrip("/")
        web  = scan_results.get("web", {})
        server_header = next((f.get("evidence","") for f in web.get("findings",[])
                              if "Server" in f.get("evidence","")), "")
        try:
            endpoint_result = _llm(client, model,
                """You are a penetration tester. Given a target URL, server info, and crawled pages,
generate a list of likely API/form endpoints that could be vulnerable to SQL injection.
Consider the tech stack from server headers, common REST API patterns, and app type (SPA, PHP, Java, etc).
Return valid JSON: {"endpoints": ["full_url1", "full_url2"], "reasoning": ""}
Return at most 6 URLs.""",
                json.dumps({"base_url": base, "server": server_header,
                            "crawled_pages": scan_results.get("crawled_pages", []),
                            "web_findings": [f.get("description") for f in web.get("findings",[])]}))
            sqli_urls = endpoint_result.get("endpoints", [])[:6]
            from utils import formatter as fmt
            fmt.info(f"  AI endpoint reasoning: {endpoint_result.get('reasoning','')}")
        except Exception:
            pass

    seen = set()
    for url in sqli_urls[:6]:
        if url in seen or not url:
            continue
        seen.add(url)
        r = sqlmap_scanner.run(url, urls=[url])
        action_results.append({
            "url": url, "type": "sqli_probe", "tool": "sqlmap",
            "output": r.get("findings", []), "error": r.get("error"),
        })

    for url in xss_urls[:4]:
        if url in seen or not url:
            continue
        seen.add(url)
        hits = []
        for p in ("<script>alert(document.domain)</script>", '"><svg onload=alert(1)>'):
            ev = validator.validate({"url": url, "method": "GET",
                                     "parameter": "q", "payload": p, "vuln_type": "xss"})
            hits.append({"payload": p, "confirmed": ev["confirmed"], "evidence": ev["evidence"]})
        action_results.append({"url": url, "type": "xss_probe", "tool": "xss_prober",
                                "output": hits, "error": None})

    for v in confirmed_vulnerabilities:
        raw_type  = v.get("type", "")
        vuln_type = raw_type.lower().replace("-", "_").replace(" ", "_")
        url   = v.get("url", "").split("#")[0].rstrip("/") or base
        burp  = v.get("burp_ready", {})
        param = burp.get("parameter", "q")
        method = burp.get("method", "GET")
        result = {"url": url, "type": raw_type, "tool": None, "output": [], "error": None}

        if any(k in vuln_type for k in ("sql", "inject")):
            result["tool"] = "sqlmap"
            r = sqlmap_scanner.run(url, urls=[url])
            result["output"] = r.get("findings", [])
            result["error"]  = r.get("error")
        elif any(k in vuln_type for k in ("xss", "cross_site", "script")):
            result["tool"] = "xss_prober"
            hits = []
            for p in ("<script>alert(document.domain)</script>",
                      '"><svg onload=alert(1)>', "javascript:alert(1)"):
                ev = validator.validate({"url": url, "method": method,
                                         "parameter": param, "payload": p, "vuln_type": "xss"})
                hits.append({"payload": p, "confirmed": ev["confirmed"], "evidence": ev["evidence"]})
            result["output"] = hits
        elif any(k in vuln_type for k in ("path", "ffuf", "exposed", "directory")):
            result["tool"] = "ffuf"
            r = ffuf_scanner.run(url)
            result["output"] = r.get("findings", [])
            result["error"]  = r.get("error")
        else:
            result["tool"] = "sqlmap"
            r = sqlmap_scanner.run(url, urls=[url])
            result["output"] = r.get("findings", [])
            result["error"]  = r.get("error")

        if url not in seen:
            action_results.append(result)

    return action_results


def get_client() -> tuple:
    """Return (client, model) for reuse by orchestrator."""
    api_key = os.getenv("NVIDIA_API_KEY")
    model   = os.getenv("NVIDIA_MODEL", "meta/llama-3.1-8b-instruct")
    if not api_key:
        return None, model
    client = OpenAI(base_url="https://integrate.api.nvidia.com/v1", api_key=api_key, http_client=None)
    return client, model


def run(target: str, scan_results: dict, validator) -> dict:
    """
    Full agentic loop:
      Phase 1 — analyze scan evidence, generate follow-up tests
      Phase 2 — execute follow-up tests via validator
      Phase 3 — conclude based on executed evidence
      Phase 4 — run exploitation tools on confirmed findings
      Phase 5 — LLM summarizes tool output as exploitation report
    """
    client, model = get_client()
    if not client:
        return {"error": "NVIDIA_API_KEY not set — agent disabled"}

    evidence_log  = scan_results.get("evidence_log", [])
    summary       = scan_results.get("summary", {})
    crawled_pages = scan_results.get("crawled_pages", [])
    web_findings  = scan_results.get("web", {}).get("findings", [])

    confirmed_ev = [ev for ev in evidence_log if ev.get("confirmed")]
    anomalous_ev = [ev for ev in evidence_log
                    if not ev.get("confirmed") and "500" not in ev.get("response_summary", "")]

    phase1_input = {
        "target": target,
        "confirmed_findings": confirmed_ev[:5],
        "anomalous_responses": anomalous_ev[:10],
        "all_pages": crawled_pages[:15],
        "web_findings": [f.get("description") for f in web_findings if f.get("confirmed")],
    }

    # ── Phase 1: Analyze ──────────────────────────────────────────────────────
    try:
        phase1 = _llm(client, model, _ANALYZE_PROMPT, json.dumps(phase1_input))
    except Exception as e:
        return {"error": f"Phase 1 failed: {e}"}

    anomalies = phase1.get("anomalies", [])
    if not anomalies:
        return {
            "anomalies": [], "executed_tests": [],
            "confirmed_vulnerabilities": [], "rejected": [],
            "final_assessment": phase1.get("assessment", "No anomalies found."),
            "actions": [], "exploitation_summary": "",
        }

    # ── Phase 2: Execute follow-up tests ──────────────────────────────────────
    all_tests = []
    for anomaly in anomalies:
        for tc in anomaly.get("follow_up_tests", []):
            tc["url"] = tc.get("url") or anomaly["url"]
            all_tests.append(tc)

    executed = _execute_tests(all_tests[:20], validator)

    # ── Phase 3: Conclude ─────────────────────────────────────────────────────
    try:
        phase3 = _llm(client, model, _CONCLUDE_PROMPT, f"""Target: {target}
Follow-up test results:
{json.dumps(executed, indent=2)}""")
    except Exception as e:
        phase3 = {"error": f"Phase 3 failed: {e}", "confirmed_vulnerabilities": [], "rejected": []}

    REJECT_SIGNALS = (
        "not reflected", "no db error", "payload not", "no error", "rejected",
        "potential", "could not", "unable to", "no specific", "manual analysis",
        "was reflected in the response",  # vague — not from actual validator output
        "db error was found",             # vague — not from actual validator output
    )
    # Only accept evidence that matches exact validator output strings
    CONFIRM_REQUIRED = {
        "xss": "payload reflected in",
        "sql": "db error pattern found",
    }
    filtered_confirmed, extra_rejected = [], []
    for v in phase3.get("confirmed_vulnerabilities", []):
        ev_text = v.get("evidence", "").lower()
        vtype   = v.get("type", "").lower()
        # Hard reject on vague signals
        if any(sig in ev_text for sig in REJECT_SIGNALS):
            extra_rejected.append({"url": v.get("url"), "type": v.get("type"),
                                   "reason": f"Hard filter rejected: '{v.get('evidence')}'"})
            continue
        # Require exact validator evidence strings for XSS/SQLi
        if "xss" in vtype and CONFIRM_REQUIRED["xss"] not in ev_text:
            extra_rejected.append({"url": v.get("url"), "type": v.get("type"),
                                   "reason": f"No validator confirmation in evidence: '{v.get('evidence')}'"})
            continue
        if ("sql" in vtype or "inject" in vtype) and CONFIRM_REQUIRED["sql"] not in ev_text:
            extra_rejected.append({"url": v.get("url"), "type": v.get("type"),
                                   "reason": f"No validator confirmation in evidence: '{v.get('evidence')}'"})
            continue
        filtered_confirmed.append(v)

    # ── Phase 4: AI picks which URLs to probe ────────────────────────────────
    agent_targets = {"sqli_targets": [], "xss_targets": []}
    try:
        agent_targets = _llm(client, model, _ACTION_TARGETS_PROMPT,
                             json.dumps({"target": target, "crawled_pages": crawled_pages,
                                         "confirmed_vulnerabilities": filtered_confirmed}))
        from utils import formatter as fmt
        fmt.info(f"Agent selected {len(agent_targets.get('sqli_targets', []))} SQLi targets, "
                 f"{len(agent_targets.get('xss_targets', []))} XSS targets")
        fmt.info(f"  Reasoning: {agent_targets.get('reasoning', '')}")
    except Exception:
        pass  # fallback to scan_results-based selection in _run_actions

    # ── Phase 5: Execute actions ───────────────────────────────────────────────
    actions = _run_actions(filtered_confirmed, validator, scan_results, agent_targets)

    # ── Phase 6: LLM summarizes tool output ───────────────────────────────────
    exploitation_summary = ""
    if actions:
        try:
            exploitation_summary = _llm_text(
                client, model, _ACTION_SUMMARY_PROMPT,
                f"Target: {target}\n\nTool execution results:\n{json.dumps(actions, indent=2)}"
            )
        except Exception as e:
            exploitation_summary = f"Summary failed: {e}"

    return {
        "anomalies": anomalies,
        "executed_tests": executed,
        "confirmed_vulnerabilities": filtered_confirmed,
        "rejected": phase3.get("rejected", []) + extra_rejected,
        "final_assessment": phase3.get("final_assessment", ""),
        "actions": actions,
        "exploitation_summary": exploitation_summary,
    }
