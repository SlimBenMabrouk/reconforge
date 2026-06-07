"""
Port scanning with Nmap-style service fingerprinting.

Each result includes:
- service name
- version (if parseable from banner)
- confidence: "verified" | "inferred" | "unverified"
- exposure_risk: flag for admin/dangerous services

Open ports are NOT vulnerabilities — they are informational.
"""

import re
import socket
import socks
from concurrent.futures import ThreadPoolExecutor, as_completed

COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 6379: "Redis",
    8080: "HTTP-Alt", 8443: "HTTPS-Alt", 27017: "MongoDB",
}

# Services that are inherently higher exposure if internet-facing
HIGH_EXPOSURE = {23, 445, 3306, 3389, 5432, 6379, 27017}
MEDIUM_EXPOSURE = {21, 25, 110, 143, 8080, 8443}


def _exposure(port: int) -> str:
    if port in HIGH_EXPOSURE:
        return "HIGH"
    if port in MEDIUM_EXPOSURE:
        return "MEDIUM"
    return "LOW"

VERSION_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9_-]+)[/\s](\d+\.\d+[\w.\-]*)")


def _fingerprint(banner: str, port: int) -> dict:
    """Extract service/version from banner and assign confidence."""
    if not banner:
        return {"version": None, "confidence": "unverified", "exposure_risk": _exposure(port)}
    m = VERSION_RE.search(banner)
    if m:
        return {"version": m.group(2), "confidence": "verified", "exposure_risk": _exposure(port)}
    return {"version": None, "confidence": "inferred", "exposure_risk": _exposure(port)}


def _make_socket(proxy_addr: tuple | None):
    """Return a socket (plain or SOCKS5-wrapped for Tor)."""
    if proxy_addr:
        s = socks.socksocket()
        s.set_proxy(socks.SOCKS5, proxy_addr[0], proxy_addr[1], rdns=True)
        return s
    return socket.socket(socket.AF_INET, socket.SOCK_STREAM)


def _grab_banner(host: str, port: int, timeout: float = 2.0,
                 proxy_addr: tuple | None = None) -> str:
    try:
        s = _make_socket(proxy_addr)
        s.settimeout(timeout)
        s.connect((host, port))
        s.settimeout(timeout)
        try:
            return s.recv(1024).decode(errors="ignore").strip()
        except Exception:
            return ""
        finally:
            s.close()
    except Exception:
        return ""


def _scan_port(host: str, port: int, timeout: float = 1.5,
               proxy_addr: tuple | None = None) -> dict | None:
    try:
        s = _make_socket(proxy_addr)
        s.settimeout(timeout)
        s.connect((host, port))
        s.close()
        banner = _grab_banner(host, port, proxy_addr=proxy_addr)
        fp = _fingerprint(banner, port)
        return {
            "port": port,
            "service": COMMON_PORTS.get(port, "unknown"),
            "banner": banner[:200] if banner else None,
            "state": "open",
            **fp,
        }
    except (socket.timeout, ConnectionRefusedError, OSError):
        return None


def run(target: str, ports: list[int] | None = None, workers: int = 20,
        proxy_addr: tuple | None = None) -> list[dict]:
    ports = ports or list(COMMON_PORTS.keys())
    results = []
    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = {executor.submit(_scan_port, target, p, proxy_addr=proxy_addr): p for p in ports}
        for future in as_completed(futures):
            result = future.result()
            if result:
                results.append(result)
    return sorted(results, key=lambda x: x["port"])
