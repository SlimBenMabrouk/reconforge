"""
AI-driven scan orchestrator.

Instead of a fixed pipeline, the AI decides after each discovery what to do next.
The loop runs until the AI says "done" or the step budget is exhausted.

Loop:
  1. AI receives current scan state
  2. AI returns next action: {tool, target, params, reason}
  3. ReconForge executes the action
  4. Results are added to state
  5. Repeat from 1
"""

import json
from core.agent import get_client, _llm_text
from modules import port_scanner, web_scanner, crawler, vuln_detector
from modules import ffuf_scanner, sqlmap_scanner, subdomain_enum
from utils import formatter as fmt

_ORCHESTRATOR_SYSTEM = """You are an autonomous penetration testing AI.
You control a security scanner. At each step you receive the current scan state and decide what to do next.

Available tools:
- port_scan: {"tool": "port_scan", "target": "host", "reason": ""}
- web_scan: {"tool": "web_scan", "target": "url", "reason": ""}
- crawl: {"tool": "crawl", "target": "url", "reason": ""}
- vuln_detect: {"tool": "vuln_detect", "target": "url", "reason": ""}
- ffuf: {"tool": "ffuf", "target": "url", "reason": ""}
- sqlmap: {"tool": "sqlmap", "target": "url", "reason": ""}
- subdomain_enum: {"tool": "subdomain_enum", "target": "host", "reason": ""}
- done: {"tool": "done", "reason": "summary of all findings"}

Rules:
- NEVER repeat a tool on the same target — if it shows SKIP in the state, pick something else
- Start with port_scan then web_scan on the base URL
- Always run crawl early to discover pages
- If spa_detected=true in crawl results, run sqlmap and vuln_detect on EACH of the API URLs found in pages
- If crawl finds forms, run vuln_detect on the base URL then sqlmap on form URLs
- If a finding is HIGH/CRITICAL, run a follow-up tool on the affected URL
- Use specific full URLs as targets when probing API endpoints (e.g. http://site.com/rest/user/login)
- Call done when all interesting URLs have been tested or after 12 steps

Return ONLY valid JSON for the next action. No explanation outside the JSON."""


def _call_action(action: dict, state: dict, validator) -> dict:
    """Execute a single AI-chosen action and return the result."""
    tool   = action.get("tool")
    target = action.get("target", state["target"])

    if tool == "port_scan":
        host = target.replace("https://","").replace("http://","").split("/")[0]
        results = port_scanner.run(host)
        return {"tool": tool, "target": target, "output": results}

    elif tool == "web_scan":
        results = web_scanner.run(target, session=validator.transport.session())
        return {"tool": tool, "target": target, "output": results}

    elif tool == "crawl":
        url = target if target.startswith("http") else f"http://{target}"
        session = validator.transport.session()
        results = crawler.crawl(url, max_pages=20, session=session)

        # SPA detection — crawl found almost nothing, probe for API routes
        if not results.get("forms") and len(results.get("pages", [])) <= 2:
            base = url.rstrip("/")
            api_pages = set(results.get("pages", []))

            # 1. Check robots.txt and sitemap for hints
            for path in ("/robots.txt", "/sitemap.xml", "/api", "/api/v1",
                         "/swagger.json", "/openapi.json", "/.well-known/api"):
                try:
                    r = session.get(f"{base}{path}", timeout=5, allow_redirects=False)
                    if r.status_code == 200 and "text/html" not in r.headers.get("Content-Type",""):
                        api_pages.add(f"{base}{path}")
                        # Extract any /api/ or /rest/ paths from the response text
                        import re
                        for m in re.findall(r'["\'](/(?:api|rest|v\d)[^\s"\'<>]+)["\']', r.text):
                            api_pages.add(f"{base}{m.split('?')[0]}")
                except Exception:
                    pass

            # 2. Scan the main JS bundle for API route patterns
            try:
                main = session.get(base, timeout=8)
                import re
                js_links = re.findall(r'src=["\']([^"\']+\.js)["\']', main.text)
                for js in js_links[:3]:
                    js_url = js if js.startswith("http") else f"{base}/{js.lstrip('/')}"
                    try:
                        js_resp = session.get(js_url, timeout=8)
                        for m in re.findall(r'["\'](/(?:api|rest|v\d)[/\w\-{}:]+)["\']', js_resp.text):
                            clean = m.split("{")[0].rstrip("/")
                            if len(clean) > 3:
                                api_pages.add(f"{base}{clean}")
                    except Exception:
                        pass
            except Exception:
                pass

            results["pages"] = list(api_pages)[:20]
            results["spa_detected"] = True

        return {"tool": tool, "target": target, "output": results}

    elif tool == "vuln_detect":
        # Pull crawl data from state if available
        crawl_data = next((r["output"] for r in state["results"]
                           if r["tool"] == "crawl"), {"pages": [], "forms": []})
        findings, evidence = vuln_detector.run(target, crawl_data=crawl_data, validator=validator)
        return {"tool": tool, "target": target, "output": {"findings": findings, "evidence": evidence}}

    elif tool == "ffuf":
        url = target if target.startswith("http") else f"http://{target}"
        results = ffuf_scanner.run(url)
        return {"tool": tool, "target": target, "output": results}

    elif tool == "sqlmap":
        url = target if target.startswith("http") else f"http://{target}"
        results = sqlmap_scanner.run(url, urls=[url])
        return {"tool": tool, "target": target, "output": results}

    elif tool == "subdomain_enum":
        host = target.replace("https://","").replace("http://","").split("/")[0]
        results = subdomain_enum.run(host)
        return {"tool": tool, "target": target, "output": results}

    return {"tool": tool, "target": target, "output": {}}


def _summarize_state(state: dict) -> dict:
    """Build a compact state summary to feed to the LLM — avoids token overflow."""
    summary = {"target": state["target"], "steps_taken": len(state["results"]), "findings": []}
    for r in state["results"]:
        tool = r["tool"]
        out  = r["output"]
        if tool == "port_scan":
            summary["findings"].append({"tool": tool, "open_ports": [p["port"] for p in out]})
        elif tool == "web_scan":
            summary["findings"].append({"tool": tool,
                "confirmed": [f["description"] for f in out.get("findings",[]) if f.get("confirmed")][:5],
                "status": out.get("status_code")})
        elif tool == "crawl":
            summary["findings"].append({"tool": tool,
                "pages": out.get("pages", [])[:15],
                "forms": len(out.get("forms", [])),
                "spa_detected": out.get("spa_detected", False)})
        elif tool == "vuln_detect":
            summary["findings"].append({"tool": tool,
                "confirmed": [f["description"] for f in out.get("findings",[]) if f.get("confirmed")][:5]})
        elif tool in ("ffuf", "sqlmap"):
            summary["findings"].append({"tool": tool,
                "findings": [f.get("description","") for f in out.get("findings",[])][:5],
                "error": out.get("error")})
        elif tool == "subdomain_enum":
            summary["findings"].append({"tool": tool,
                "subdomains": out.get("subdomains", [])[:10]})
    return summary


def run(target: str, validator, output_dir: str = ".") -> dict:
    """
    AI-driven orchestration loop.
    Returns full state with all results when done.
    """
    client, model = get_client()
    if not client:
        return {"error": "NVIDIA_API_KEY not set"}

    state = {"target": target, "results": [], "done": False}
    used  = set()  # track (tool, target) pairs to avoid repeats
    max_steps = 12

    fmt.section("AI ORCHESTRATOR  [autonomous scan loop]")

    for step in range(1, max_steps + 1):
        compact = _summarize_state(state)

        try:
            raw = _llm_text(client, model, _ORCHESTRATOR_SYSTEM,
                            f"Step {step}/{max_steps}\nCurrent state:\n{json.dumps(compact, indent=2)}")
            # Extract JSON from response
            start = raw.find("{")
            end   = raw.rfind("}") + 1
            action = json.loads(raw[start:end])
        except Exception as e:
            fmt.warn(f"Orchestrator parse error at step {step}: {e}")
            break

        tool   = action.get("tool", "done")
        reason = action.get("reason", "")

        if tool == "done":
            fmt.success(f"Orchestrator done — {reason}")
            state["final_summary"] = reason
            state["done"] = True
            break

        key = (tool, action.get("target", target))
        if key in used:
            # Tell the LLM it already ran this — inject a hint into state and continue
            state["results"].append({"tool": f"SKIP:{tool}", "target": key[1],
                                     "output": {"note": "already executed, pick a different tool or target"}})
            continue
        used.add(key)

        fmt.info(f"  Step {step}: [{tool.upper()}] → {action.get('target', target)}")
        fmt.info(f"           Reason: {reason}")

        result = _call_action(action, state, validator)
        state["results"].append(result)

        # Print key findings immediately
        out = result.get("output", {})
        if tool == "port_scan":
            for p in out:
                fmt.info(f"           Port {p['port']}/tcp {p['service']} [{p.get('confidence','unverified')}]")
        elif tool == "web_scan":
            for f in out.get("findings", []):
                if f.get("confirmed"):
                    fmt.finding(f["severity"], f"[CONFIRMED] {f['description']}")
        elif tool == "crawl":
            fmt.success(f"           {len(out.get('pages',[]))} pages, {len(out.get('forms',[]))} forms")
        elif tool == "vuln_detect":
            for f in out.get("findings", []):
                if f.get("confirmed"):
                    fmt.finding(f["severity"], f"[CONFIRMED] {f['description']}")
        elif tool in ("ffuf", "sqlmap"):
            for f in out.get("findings", []):
                fmt.finding(f.get("severity","INFO"), f"[{tool}] {f.get('description','')}")
            if out.get("error"):
                fmt.warn(f"           {tool}: {out['error']}")
        elif tool == "subdomain_enum":
            for sd in out.get("subdomains", [])[:10]:
                fmt.info(f"           {sd}")

    return state
