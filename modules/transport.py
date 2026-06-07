"""
Unified transport layer — direct / tor / burp / zap / mitmproxy.

ZAP and mitmproxy are auto-started if not already running.
If auto-start fails, transport falls back to direct so the scan still runs.
"""

import socket
import subprocess
import time
import shutil
import requests

MODES = ("direct", "tor", "burp", "zap", "mitmproxy")
_PROXY_MODES = {"burp", "zap", "mitmproxy"}

_LABELS = {
    "direct":    "direct",
    "tor":       "Tor",
    "burp":      "Burp Suite",
    "zap":       "OWASP ZAP",
    "mitmproxy": "mitmproxy",
}

_proc: subprocess.Popen | None = None


class Transport:
    def __init__(self, mode: str = "direct", tor_port: int = 9050,
                 proxy_host: str = "127.0.0.1", proxy_port: int = 8080,
                 burp_host: str | None = None, burp_port: int | None = None):
        if mode not in MODES:
            raise ValueError(f"transport mode must be one of {MODES}")

        self.mode = mode
        self.tor_port = tor_port
        self.proxy_host = burp_host or proxy_host
        self.proxy_port = burp_port or proxy_port

        # Auto-start if needed
        if mode == "zap" and not _port_open(self.proxy_host, self.proxy_port):
            _autostart_zap(self.proxy_port)
        elif mode == "mitmproxy" and not _port_open(self.proxy_host, self.proxy_port):
            _autostart_mitmproxy(self.proxy_port)

        self.available = self._check()

        # Fallback to direct if proxy still not reachable after auto-start
        if mode in _PROXY_MODES and not self.available:
            print(f"  [!] {_LABELS[mode]} not reachable — falling back to direct transport")
            self.mode = "direct"
            self.available = True

    def _check(self) -> bool:
        if self.mode == "direct":
            return True
        if self.mode == "tor":
            return _port_open("127.0.0.1", self.tor_port)
        if self.mode in _PROXY_MODES:
            return _port_open(self.proxy_host, self.proxy_port)

    def session(self) -> requests.Session:
        s = requests.Session()
        s.headers["User-Agent"] = "ReconForge/2.0 (Security Assessment)"
        if self.mode == "tor":
            socks = f"socks5h://127.0.0.1:{self.tor_port}"
            s.proxies = {"http": socks, "https": socks}
        elif self.mode in _PROXY_MODES:
            proxy = f"http://{self.proxy_host}:{self.proxy_port}"
            s.proxies = {"http": proxy, "https": proxy}
            s.verify = False
        return s

    @property
    def source_label(self) -> str:
        return _LABELS.get(self.mode, self.mode)


# ── Auto-start helpers ────────────────────────────────────────────────────────

def _autostart_zap(port: int):
    global _proc
    zap_bin = shutil.which("zaproxy") or shutil.which("zap.sh") or shutil.which("zap")
    if not zap_bin:
        print("  [!] ZAP not found in PATH")
        return
    print(f"  [*] Starting ZAP on port {port} (may take up to 60s)...")
    _proc = subprocess.Popen(
        [zap_bin, "-daemon", "-port", str(port), "-config", "api.disablekey=true"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    _wait_for_port("127.0.0.1", port, timeout=60, label="ZAP")


def _autostart_mitmproxy(port: int):
    global _proc
    bin_name = shutil.which("mitmdump") or shutil.which("mitmproxy")
    if not bin_name:
        print("  [!] mitmproxy not found in PATH")
        return
    print(f"  [*] Starting mitmproxy on port {port}...")
    _proc = subprocess.Popen(
        [bin_name, "--listen-port", str(port), "--quiet", "--ssl-insecure"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    _wait_for_port("127.0.0.1", port, timeout=10, label="mitmproxy")


def _wait_for_port(host: str, port: int, timeout: int, label: str):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if _port_open(host, port):
            print(f"  [+] {label} ready on port {port}")
            return
        time.sleep(1)
    print(f"  [!] {label} did not become ready within {timeout}s")


def _port_open(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, port), timeout=2):
            return True
    except OSError:
        return False
