"""Core orchestration engine — transport-aware edition."""

from utils import formatter as fmt
from modules import port_scanner, web_scanner, cve_correlator, crawler, vuln_detector, dastardly
from modules import zap_scanner, ffuf_scanner, sqlmap_scanner, arjun_scanner
from modules import login_bruteforce, subdomain_enum
from modules.transport import Transport
from modules.validator import Validator
from reports import generator
from core import agent as ai_agent
from core import orchestrator


def run(target: str, ports: list[int] | None = None, output_dir: str = ".",
        max_pages: int = 20, transport_mode: str = "direct",
        tor_port: int = 9050, proxy_host: str = "127.0.0.1", proxy_port: int = 8080,
        run_dastardly: bool = False, run_bruteforce: bool = False,
        bruteforce_creds: list[tuple] | None = None,
        level: str = "lvl2",
        # legacy aliases
        burp_host: str | None = None, burp_port: int | None = None) -> dict:

    fmt.banner()
    fmt.info(f"Target     : {target}")
    fmt.info(f"Transport  : {transport_mode.upper()}")
    fmt.info(f"Level      : {level.upper()}\n")

    host = target.replace("https://", "").replace("http://", "").split("/")[0]

    # ── Transport ──────────────────────────────────────────────────────────────
    fmt.section("TRANSPORT LAYER")
    transport = Transport(mode=transport_mode, tor_port=tor_port,
                          proxy_host=burp_host or proxy_host,
                          proxy_port=burp_port or proxy_port)
    if transport.available:
        fmt.success(f"Transport [{transport_mode.upper()}] ready — {transport.source_label}")
    else:
        fmt.warn(f"Transport [{transport_mode.upper()}] NOT reachable — findings will be potential_issue only")

    validator = Validator(transport)

    # ── Subdomain Enumeration ──────────────────────────────────────────────────
    subdomain_result = {"subdomains": [], "sources": [], "error": "skipped (lvl1)"}
    if level in ("lvl2", "lvl3"):
        fmt.section("SUBDOMAIN ENUMERATION  [subfinder + amass + crt.sh]")
        subdomain_result = subdomain_enum.run(host)
        if subdomain_result["subdomains"]:
            fmt.success(f"Found {len(subdomain_result['subdomains'])} subdomains via {', '.join(subdomain_result['sources'])}")
            for sd in subdomain_result["subdomains"][:20]:
                fmt.info(f"  {sd}")
            if len(subdomain_result["subdomains"]) > 20:
                fmt.info(f"  ... and {len(subdomain_result['subdomains']) - 20} more")
        else:
            fmt.warn(f"Subdomain enumeration: {subdomain_result['error']}")

    # ── Port Scan ──────────────────────────────────────────────────────────────
    fmt.section("SERVICE FINGERPRINTING")
    proxy_addr = ("127.0.0.1", transport.tor_port) if transport.mode == "tor" else None
    open_ports = port_scanner.run(host, ports, proxy_addr=proxy_addr)
    if open_ports:
        for p in open_ports:
            ver = f" v{p['version']}" if p.get("version") else ""
            exp = f" {fmt.RED}[HIGH EXPOSURE]{fmt.RESET}" if p.get("exposure_risk") else ""
            fmt.info(f"  {p['port']}/tcp  {p['service']}{ver}  [{p.get('confidence','unverified')}]{exp}")
    else:
        fmt.warn("No open ports found.")

    # ── CVE Correlation ────────────────────────────────────────────────────────
    fmt.section("CVE CORRELATION  [strict version-match only]")
    cve_results = cve_correlator.correlate(open_ports)
    if cve_results:
        for entry in cve_results:
            for cve in entry["cves"]:
                fmt.finding(cve["severity"],
                    f"[{cve['id']}] {entry['product']} {entry['version']} — {cve['desc'][:80]}")
    else:
        fmt.info("No version-verified CVE matches.")

    # ── Web Analysis ───────────────────────────────────────────────────────────
    fmt.section("WEB SECURITY ANALYSIS")
    web_results = web_scanner.run(target, session=transport.session())
    if "error" in web_results:
        fmt.error(f"Web scan failed: {web_results['error']}")
    else:
        fmt.info(f"HTTP {web_results.get('status_code')} — {web_results.get('url')}")
        for f in web_results.get("findings", []):
            cvss_str = f"  CVSS:{f['cvss']}" if f.get("cvss") else ""
            label = "[CONFIRMED]" if f.get("confirmed") else "[INFO]"
            fmt.finding(f["severity"], f"{label} {f['description']}{cvss_str}")

    # ── Crawler ────────────────────────────────────────────────────────────────
    crawl_data = {"pages": [], "forms": []}
    if level in ("lvl2", "lvl3"):
        fmt.section("CRAWLER")
        fmt.info(f"Crawling up to {max_pages} pages...")
        crawl_data = crawler.crawl(
            target if target.startswith("http") else f"http://{target}",
            max_pages=max_pages,
            session=transport.session(),
        )
        fmt.success(f"Discovered {len(crawl_data['pages'])} pages, {len(crawl_data['forms'])} forms")

    # ── Login Bruteforce ───────────────────────────────────────────────────────
    bf_result = {"login_forms": [], "attempts": 0, "hits": [], "error": None}
    if run_bruteforce and level == "lvl3":
        fmt.section("LOGIN BRUTEFORCE  [auto-detect]")
        bf_result = login_bruteforce.run(crawl_data, session=transport.session(),
                                         credentials=bruteforce_creds)
        if bf_result["error"]:
            fmt.warn(f"Bruteforce: {bf_result['error']}")
        else:
            fmt.info(f"Login forms found : {len(bf_result['login_forms'])}")
            fmt.info(f"Attempts made     : {bf_result['attempts']}")
            if bf_result["hits"]:
                for hit in bf_result["hits"]:
                    fmt.finding("CRITICAL",
                        f"[BRUTEFORCE] Valid credentials — {hit['username']}:{hit['password']}  @ {hit['url']}")
            else:
                fmt.success("No valid credentials found.")

    # ── Vulnerability Detection ────────────────────────────────────────────────
    vuln_results, evidence_log = [], []
    if level in ("lvl2", "lvl3"):
        fmt.section(f"VULNERABILITY DETECTION  [{transport_mode.upper()} transport, evidence-based]")
        fmt.info(f"Testing {len(crawl_data['pages'])} pages + {len(crawl_data['forms'])} forms...")
        vuln_results, evidence_log = vuln_detector.run(target, crawl_data=crawl_data, validator=validator)

        for v in vuln_results:
            label = "[CONFIRMED]" if v.get("confirmed") else "[POTENTIAL]"
            cvss_str = f"  CVSS:{v['cvss']}" if v.get("cvss") else ""
            fmt.finding(v["severity"],
                f"{label} {v.get('description', '')}  confidence:{v.get('confidence', 0):.0%}{cvss_str}")
            if v.get("evidence"):
                print(f"           {fmt.DIM}Evidence: {v['evidence']}{fmt.RESET}")
            if v.get("confirmed"):
                from utils.exploit_guidance import for_finding
                g = for_finding(v)
                print(f"           {fmt.YELLOW}→ Tool    : {g['tool']}{fmt.RESET}")
                print(f"           {fmt.YELLOW}→ Step 1  : {g['steps'][0]}{fmt.RESET}")
                if g["payloads"]:
                    print(f"           {fmt.YELLOW}→ Payload : {g['payloads'][0]}{fmt.RESET}")
        if not vuln_results:
            fmt.success("No injection vulnerabilities detected.")

        fmt.info(f"Evidence records: {len(evidence_log)}")

    # ── Dastardly ──────────────────────────────────────────────────────────────
    dastardly_findings = []
    if run_dastardly and level == "lvl3":
        fmt.section("DASTARDLY SCAN  [PortSwigger DAST via Docker]")
        fmt.info(f"Scanning {target} — this may take a few minutes...")
        d_result = dastardly.run(target if target.startswith("http") else f"http://{target}")
        if d_result["error"]:
            fmt.warn(f"Dastardly: {d_result['error']}")
        else:
            dastardly_findings = d_result["findings"]
            if dastardly_findings:
                for f in dastardly_findings:
                    fmt.finding(f["severity"], f"[DASTARDLY] {f['description']}  {f.get('url','')}")
            else:
                fmt.success("Dastardly found no issues.")

    # ── Arjun — Parameter Discovery ───────────────────────────────────────────
    arjun_result = {"parameters": {}, "findings": [], "error": "skipped (lvl1)"}
    if level in ("lvl2", "lvl3"):
        fmt.section("PARAMETER DISCOVERY  [arjun]")
        arjun_result = arjun_scanner.run(
            target if target.startswith("http") else f"http://{target}",
            urls=crawl_data["pages"][:20],
        )
        if arjun_result["error"]:
            fmt.warn(f"Arjun: {arjun_result['error']}")
        else:
            discovered_params = arjun_result["parameters"]
            if discovered_params:
                for url, params in discovered_params.items():
                    fmt.success(f"Found params {params} on {url}")
            else:
                fmt.info("No hidden parameters discovered.")
    discovered_params = arjun_result.get("parameters", {})

    # ── ffuf — Directory Fuzzing ───────────────────────────────────────────────
    ffuf_result = {"findings": [], "error": "skipped (lvl1)"}
    if level in ("lvl2", "lvl3"):
        fmt.section("DIRECTORY FUZZING  [ffuf]")
        ffuf_result = ffuf_scanner.run(target if target.startswith("http") else f"http://{target}")
        if ffuf_result["error"]:
            fmt.warn(f"ffuf: {ffuf_result['error']}")
        else:
            for f in ffuf_result["findings"]:
                fmt.finding(f["severity"], f"[ffuf] {f['description']}")
            if not ffuf_result["findings"]:
                fmt.info("No directories found.")

    # ── sqlmap — SQL Injection ─────────────────────────────────────────────────
    sqlmap_result = {"findings": [], "error": "skipped (lvl1/lvl2)"}
    if level == "lvl3":
        fmt.section("SQL INJECTION SCAN  [sqlmap]")
        sqlmap_result = sqlmap_scanner.run(
            target if target.startswith("http") else f"http://{target}",
            urls=list(discovered_params.keys()) if arjun_result.get("parameters") else crawl_data["pages"][:5],
        )
        if sqlmap_result["error"]:
            fmt.warn(f"sqlmap: {sqlmap_result['error']}")
        else:
            for f in sqlmap_result["findings"]:
                fmt.finding(f["severity"], f"[sqlmap] {f['description']}")
            if not sqlmap_result["findings"]:
                fmt.success("sqlmap found no SQL injection.")

    # ── ZAP Active Scan ────────────────────────────────────────────────────────
    zap_findings = []
    if transport_mode == "zap" and level == "lvl3":
        fmt.section("ZAP ACTIVE SCAN  [OWASP ZAP]")
        fmt.info("Running ZAP spider + active scan...")
        zap_result = zap_scanner.run(
            target if target.startswith("http") else f"http://{target}",
            zap_port=proxy_port,
        )
        if zap_result["error"]:
            fmt.warn(f"ZAP: {zap_result['error']}")
        else:
            zap_findings = zap_result["findings"]
            for f in zap_findings:
                fmt.finding(f["severity"], f"[ZAP] {f['description']}  {f.get('url','')}")
            if not zap_findings:
                fmt.success("ZAP found no issues.")

    # ── Report ─────────────────────────────────────────────────────────────────
    scan_results = {
        "target": target,
        "ports": open_ports, "web": web_results, "vulns": vuln_results,
        "cves": cve_results, "crawled_pages": crawl_data["pages"],
        "crawled_pages_forms": crawl_data["forms"],
        "evidence_log": evidence_log, "transport_mode": transport_mode,
        "dastardly": dastardly_findings,
        "zap": zap_findings,
        "ffuf": ffuf_result.get("findings", []),
        "sqlmap": sqlmap_result.get("findings", []),
        "arjun": arjun_result.get("findings", []),
        "bruteforce": bf_result,
        "subdomains": subdomain_result,
    }
    report = generator.build_report(target, scan_results)
    report_path = generator.save(report, output_dir)

    # ── AI Orchestrator (lvl3) ─────────────────────────────────────────────────
    if level == "lvl3":
        orch_state = orchestrator.run(target, validator, output_dir)

        # Merge orchestrator discoveries into scan_results
        for r in orch_state.get("results", []):
            tool = r["tool"]
            out  = r["output"]
            if tool == "port_scan" and not open_ports:
                open_ports = out
            elif tool == "crawl":
                crawl_data = out
            elif tool == "vuln_detect":
                vuln_results += out.get("findings", [])
                evidence_log += out.get("evidence", [])
            elif tool == "sqlmap":
                sqlmap_result["findings"] += out.get("findings", [])
            elif tool == "ffuf":
                ffuf_result["findings"] += out.get("findings", [])
            elif tool == "subdomain_enum":
                if not subdomain_result["subdomains"]:
                    subdomain_result = out

        # Update scan_results with merged data
        scan_results.update({
            "ports": open_ports,
            "crawled_pages": crawl_data.get("pages", []),
            "crawled_pages_forms": crawl_data.get("forms", []),
            "vulns": vuln_results,
            "evidence_log": evidence_log,
            "orchestrator": orch_state,
        })
        report = generator.build_report(target, scan_results)
        report_path = generator.save(report, output_dir)

        # Run final agent analysis on top of everything orchestrator found
        fmt.section("AI AGENT ANALYSIS  [agentic loop]")
        fmt.info("Phase 1: Analyzing evidence...")
        # Truncate evidence log to avoid LLM token overflow
        agent_input = {**scan_results, "evidence_log": scan_results.get("evidence_log", [])[:30]}
        agent_result = ai_agent.run(target, agent_input, validator)

        if "error" in agent_result:
            fmt.warn(f"Agent: {agent_result['error']}")
        else:
            anomalies = agent_result.get("anomalies", [])
            executed  = agent_result.get("executed_tests", [])
            confirmed = agent_result.get("confirmed_vulnerabilities", [])

            fmt.info(f"Anomalies detected : {len(anomalies)}")
            fmt.info(f"Follow-up tests run: {len(executed)}")

            if confirmed:
                fmt.section("AGENT-CONFIRMED VULNERABILITIES")
                for v in confirmed:
                    fmt.finding(v.get("severity", "INFO"),
                        f"[AGENT-CONFIRMED] {v.get('description', v.get('type', ''))}")
                    print(f"           {fmt.DIM}Evidence : {v.get('evidence', '')}{fmt.RESET}")
                    print(f"           {fmt.DIM}URL      : {v.get('url', '')}{fmt.RESET}")
                    b = v.get("burp_ready", {})
                    if b:
                        print(f"           {fmt.YELLOW}── Burp Ready ──────────────────────────{fmt.RESET}")
                        print(f"           {fmt.YELLOW}Method   : {b.get('method', 'GET')}{fmt.RESET}")
                        print(f"           {fmt.YELLOW}Parameter: {b.get('parameter', '')}{fmt.RESET}")
                        print(f"           {fmt.YELLOW}Payload  : {b.get('payload', '')}{fmt.RESET}")
                        print(f"           {fmt.YELLOW}Action   : {b.get('instruction', '')}{fmt.RESET}")
            else:
                fmt.success("Agent found no additional confirmed vulnerabilities.")

            assessment = agent_result.get("final_assessment", "")
            if assessment:
                print(f"\n  {fmt.CYAN}Agent Assessment:{fmt.RESET} {assessment}\n")

            actions = agent_result.get("actions", [])
            if actions:
                fmt.section("AGENT ACTIONS  [automated follow-up]")
                for action in actions:
                    tool     = action.get("tool", "unknown")
                    url      = action.get("url", "")
                    err      = action.get("error")
                    findings = action.get("output", [])
                    if err:
                        fmt.warn(f"[{tool}] {url} — {err}")
                    elif findings:
                        for f in findings:
                            desc = f.get("description") or f.get("payload") or str(f)
                            fmt.finding(f.get("severity","INFO"), f"[{tool}] {desc}")
                    else:
                        fmt.info(f"[{tool}] {url} — no additional findings")

            exploitation_summary = agent_result.get("exploitation_summary", "")
            if exploitation_summary:
                fmt.section("AGENT EXPLOITATION REPORT")
                print(f"\n{exploitation_summary}\n")

            report["agent_analysis"] = agent_result
            report_path = generator.save(report, output_dir)

    # ── Risk Summary ───────────────────────────────────────────────────────────
    fmt.section("RISK SUMMARY")
    risk = report["risk_score"]
    cvss = report["cvss_summary"]
    s = report["summary"]
    risk_color = fmt.SEVERITY_COLORS.get(risk, fmt.RESET)

    print(f"\n  Risk Score     : {risk_color}{fmt.BOLD}{risk}{fmt.RESET}")
    print(f"  CVSS Highest   : {cvss['highest_score']}   Average: {cvss['average_score']}")
    print(f"\n  Confirmed      : {s['confirmed']}")
    print(f"  Potential      : {s['potential']}")
    print(f"  Rejected       : {s['rejected']}")
    print(f"  Informational  : {s['info']}")
    print(f"  Open Ports     : {s['open_ports']}")
    print(f"  Pages Crawled  : {s['pages_crawled']}")
    print(f"  Transport      : {transport_mode.upper()}")
    fmt.info(f"\n  Report → {report_path}\n")

    return report
