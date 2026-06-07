# ReconForge

A professional-grade Security Assessment CLI tool built for educational and portfolio purposes.
Simulates a lightweight penetration testing framework.

## Features

- **Port Scanning** — Concurrent TCP scan with banner grabbing
- **Web Security Analysis** — HTTP header checks, sensitive path probing
- **Vulnerability Detection** — Heuristic XSS and SQLi detection
- **CVE Correlation** — Maps service banners to NVD CVE database
- **Risk Classification** — LOW / MEDIUM / HIGH / CRITICAL scoring
- **JSON Reports** — Structured output saved locally

## Installation

```bash
pip install -r requirements.txt
```

## Usage

```bash
# Scan a domain with default common ports
python reconforge.py -t example.com

# Scan specific ports
python reconforge.py -t 192.168.1.1 -p 22,80,443,8080

# Custom report output directory
python reconforge.py -t example.com -o ./my_reports
```

## Project Structure

```
reconforge/
├── reconforge.py          # CLI entry point
├── core/
│   └── engine.py          # Orchestration engine
├── modules/
│   ├── port_scanner.py    # TCP port scan + banner grab
│   ├── web_scanner.py     # HTTP security analysis
│   ├── vuln_detector.py   # XSS / SQLi heuristics
│   └── cve_correlator.py  # NVD CVE correlation
├── reports/
│   └── generator.py       # Risk scoring + JSON output
└── utils/
    └── formatter.py       # Colorized terminal output
```

## Disclaimer

This tool is for **educational and portfolio demonstration only**.
Do not use against systems you do not own or have explicit permission to test.
