#!/usr/bin/env python3
"""ReconForge — Security Assessment CLI"""

import argparse
import sys
import os

sys.path.insert(0, os.path.dirname(__file__))

from core import engine
from utils.formatter import RESET, BOLD, CYAN, GREEN, YELLOW, MAGENTA, DIM


def print_help():
    print(f"""
{CYAN}{BOLD}██████╗ ███████╗ ██████╗ ██████╗ ███╗   ██╗███████╗ ██████╗ ██████╗  ██████╗ ███████╗
██╔══██╗██╔════╝██╔════╝██╔═══██╗████╗  ██║██╔════╝██╔═══██╗██╔══██╗██╔════╝ ██╔════╝
██████╔╝█████╗  ██║     ██║   ██║██╔██╗ ██║█████╗  ██║   ██║██████╔╝██║  ███╗█████╗
██╔══██╗██╔══╝  ██║     ██║   ██║██║╚██╗██║██╔══╝  ██║   ██║██╔══██╗██║   ██║██╔══╝
██║  ██║███████╗╚██████╗╚██████╔╝██║ ╚████║██║     ╚██████╔╝██║  ██║╚██████╔╝███████╗
╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═══╝╚═╝      ╚═════╝ ╚═╝  ╚═╝ ╚═════╝ ╚══════╝{RESET}
{DIM}  Security Assessment Framework v2.0 | Educational Use Only{RESET}

{CYAN}{BOLD}USAGE{RESET}
  python reconforge.py -t <target> [options]

{CYAN}{BOLD}TARGET{RESET}
  {GREEN}-t, --target{RESET}       Target IP, domain, or URL  {DIM}(required){RESET}

{CYAN}{BOLD}SCAN OPTIONS{RESET}
  {GREEN}-p, --ports{RESET}        Comma-separated ports to scan  {DIM}(default: common ports){RESET}
  {GREEN}--level{RESET}            Scan depth: {YELLOW}lvl1{RESET} | {YELLOW}lvl2{RESET} | {YELLOW}lvl3{RESET}  {DIM}(default: lvl2){RESET}
                     {DIM}lvl1: port scan + web analysis + CVE{RESET}
                     {DIM}lvl2: + subdomain enum, crawler, vuln detection, ffuf, arjun{RESET}
                     {DIM}lvl3: + sqlmap, ZAP/Dastardly, bruteforce, AI agent{RESET}
  {GREEN}--max-pages{RESET}        Max pages to crawl  {DIM}(default: 20){RESET}

{CYAN}{BOLD}TRANSPORT{RESET}
  {GREEN}--transport{RESET}        {YELLOW}direct{RESET} | {YELLOW}tor{RESET} | {YELLOW}burp{RESET} | {YELLOW}zap{RESET} | {YELLOW}mitmproxy{RESET}  {DIM}(default: tor){RESET}
  {GREEN}--tor-port{RESET}         Tor SOCKS5 port  {DIM}(default: 9050){RESET}
  {GREEN}--proxy-host{RESET}       Proxy host for burp/zap/mitmproxy  {DIM}(default: 127.0.0.1){RESET}
  {GREEN}--proxy-port{RESET}       Proxy port for burp/zap/mitmproxy  {DIM}(default: 8080){RESET}

{CYAN}{BOLD}BRUTEFORCE{RESET}  {DIM}(requires -lvl3){RESET}
  {GREEN}--bruteforce{RESET}       Auto-detect login forms and attempt credential bruteforce
  {GREEN}--username{RESET}         Username for bruteforce
  {GREEN}--email{RESET}            Email for bruteforce  {DIM}(overrides --username){RESET}
  {GREEN}--password{RESET}         Password for bruteforce

  {DIM}Examples:{RESET}
    python reconforge.py -t example.com {YELLOW}-lvl3 --bruteforce --email admin@example.com --password admin123{RESET}
    python reconforge.py -t example.com {YELLOW}-lvl3 --bruteforce --username admin --password admin123{RESET}

{CYAN}{BOLD}EXTERNAL TOOLS{RESET}
  {GREEN}--dastardly{RESET}        Run Dastardly DAST scan via Docker

{CYAN}{BOLD}OUTPUT{RESET}
  {GREEN}-o, --output{RESET}       Report output directory  {DIM}(default: ./reports_output){RESET}

{CYAN}{BOLD}SUBDOMAIN ENUMERATION{RESET}
  {DIM}Runs automatically — uses subfinder + amass in parallel, falls back to crt.sh{RESET}

{CYAN}{BOLD}EXAMPLES{RESET}
  {DIM}# Basic scan{RESET}
  python reconforge.py -t example.com

  {DIM}# Scan specific ports{RESET}
  python reconforge.py -t 192.168.1.1 -p 22,80,443,8080

  {DIM}# Use Burp Suite as proxy{RESET}
  python reconforge.py -t example.com --transport burp --proxy-port 8080

  {DIM}# Route through Tor{RESET}
  python reconforge.py -t example.com --transport tor

  {DIM}# Full scan with ZAP + Dastardly{RESET}
  python reconforge.py -t example.com --transport zap --dastardly

  {DIM}# Bruteforce login with custom credentials{RESET}
  python reconforge.py -t example.com --bruteforce --email admin@example.com --password admin123

  {DIM}# Custom report directory{RESET}
  python reconforge.py -t example.com -o ./my_reports

{MAGENTA}{DIM}  This tool is for educational and portfolio demonstration only.
  Do not use against systems you do not own or have explicit permission to test.{RESET}
""")


def parse_args():
    parser = argparse.ArgumentParser(
        prog="reconforge",
        description="ReconForge — Security Assessment Framework (Educational Use Only)",
        add_help=False,
    )
    parser.add_argument("-help", "--help", "-h", action="store_true",
                        help="Show this help message and exit")
    parser.add_argument("-t", "--target", help="Target IP or domain")
    parser.add_argument("-p", "--ports", help="Comma-separated ports (default: common ports)")
    parser.add_argument("-lvl1", action="store_true", help="Level 1: basic scan")
    parser.add_argument("-lvl2", action="store_true", help="Level 2: standard scan (default)")
    parser.add_argument("-lvl3", action="store_true", help="Level 3: full professional scan")
    parser.add_argument("--level", choices=["lvl1", "lvl2", "lvl3"], default="lvl2",
                        help="Scan depth: lvl1 (basic), lvl2 (standard), lvl3 (full)")
    parser.add_argument("-o", "--output", default="./reports_output", help="Report output directory")
    parser.add_argument("--max-pages", type=int, default=20, help="Max pages to crawl (default: 20)")
    parser.add_argument("--transport", choices=["direct", "tor", "burp", "zap", "mitmproxy"],
                        default="tor",
                        help="Transport mode: tor (default), direct, burp, zap, mitmproxy")
    parser.add_argument("--tor-port", type=int, default=9050, help="Tor SOCKS5 port (default: 9050)")
    parser.add_argument("--proxy-host", default="127.0.0.1", help="Proxy host for burp/zap/mitmproxy (default: 127.0.0.1)")
    parser.add_argument("--proxy-port", type=int, default=8080, help="Proxy port for burp/zap/mitmproxy (default: 8080)")
    parser.add_argument("--dastardly", action="store_true", help="Run Dastardly DAST scan via Docker")
    parser.add_argument("--bruteforce", action="store_true", help="Auto-detect login forms and attempt credential bruteforce")
    parser.add_argument("--username", help="Username to use for login bruteforce")
    parser.add_argument("--email", help="Email to use for login bruteforce (overrides --username)")
    parser.add_argument("--password", help="Password to use for login bruteforce")
    return parser.parse_args()


def main():
    args = parse_args()

    if args.help or not args.target:
        print_help()
        sys.exit(0)

    ports = [int(p.strip()) for p in args.ports.split(",")] if args.ports else None
    if args.lvl1:
        args.level = "lvl1"
    elif args.lvl3:
        args.level = "lvl3"
    elif args.lvl2:
        args.level = "lvl2"
    custom_creds = None
    if args.password:
        identity = args.email or args.username
        if identity:
            custom_creds = [(identity, args.password)]

    engine.run(
        args.target,
        ports=ports,
        output_dir=args.output,
        max_pages=args.max_pages,
        transport_mode=args.transport,
        tor_port=args.tor_port,
        proxy_host=args.proxy_host,
        proxy_port=args.proxy_port,
        run_dastardly=args.dastardly,
        run_bruteforce=args.bruteforce,
        bruteforce_creds=custom_creds,
        level=args.level,
    )


if __name__ == "__main__":
    main()
