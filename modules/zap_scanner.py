"""
ZAP Active Scan module — triggers ZAP's active scanner via REST API
and returns findings in ReconForge format.

Requires ZAP running in daemon mode (auto-started by transport.py).
ZAP API key is disabled (api.disablekey=true) so no key needed.
"""

import time
import requests

ZAP_BASE = "http://127.0.0.1:{port}/JSON"
POLL_INTERVAL = 5
SPIDER_TIMEOUT = 180   # spider can take a while on large sites
ASCAN_TIMEOUT  = 300


def run(target: str, zap_port: int = 8080) -> dict:
    base = ZAP_BASE.format(port=zap_port)

    # 1. Spider
    try:
        r = requests.get(f"{base}/spider/action/scan/", params={"url": target}, timeout=10)
        spider_id = r.json().get("scan", "0")
        _wait_progress(base, "spider", spider_id, "Spider", SPIDER_TIMEOUT)
    except Exception as e:
        return {"findings": [], "error": f"ZAP spider failed: {e}"}

    # 2. Verify ZAP still alive before active scan
    if not _zap_alive(base):
        return {"findings": [], "error": "ZAP became unreachable after spider — daemon may have crashed"}

    # 3. Active scan
    try:
        r = requests.get(f"{base}/ascan/action/scan/", params={"url": target, "recurse": "true"}, timeout=10)
        scan_id = r.json().get("scan", "0")
        _wait_progress(base, "ascan", scan_id, "Active Scan", ASCAN_TIMEOUT)
    except Exception as e:
        return {"findings": [], "error": f"ZAP active scan failed: {e}"}

    # 4. Fetch alerts
    try:
        r = requests.get(f"{base}/core/view/alerts/", params={"baseurl": target}, timeout=10)
        alerts = r.json().get("alerts", [])
    except Exception as e:
        return {"findings": [], "error": f"ZAP alerts fetch failed: {e}"}

    return {"findings": [_parse_alert(a) for a in alerts], "error": None}


def _zap_alive(base: str) -> bool:
    try:
        requests.get(f"{base}/core/view/version/", timeout=5)
        return True
    except Exception:
        return False


def _wait_progress(base: str, component: str, scan_id: str, label: str, timeout: int):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            r = requests.get(f"{base}/{component}/view/status/", params={"scanId": scan_id}, timeout=5)
            progress = int(r.json().get("status", 0))
            print(f"  [*] ZAP {label}: {progress}%", end="\r", flush=True)
            if progress >= 100:
                print()
                return
        except Exception:
            pass
        time.sleep(POLL_INTERVAL)
    print(f"\n  [!] ZAP {label} timed out")


def _parse_alert(alert: dict) -> dict:
    risk = alert.get("risk", "Low")
    severity = {"High": "HIGH", "Medium": "MEDIUM", "Low": "LOW", "Informational": "INFO"}.get(risk, "LOW")
    return {
        "type":        "zap_" + alert.get("alertRef", "finding").replace(" ", "_").lower(),
        "confirmed":   risk in ("High", "Medium"),
        "severity":    severity,
        "cvss":        {"High": 7.5, "Medium": 5.0, "Low": 2.0, "Informational": 0.0}.get(risk, 2.0),
        "confidence":  0.85 if risk == "High" else 0.65,
        "source":      "ZAP Active Scan",
        "description": alert.get("name", ""),
        "evidence":    alert.get("evidence", "") or alert.get("solution", ""),
        "url":         alert.get("url", ""),
    }
