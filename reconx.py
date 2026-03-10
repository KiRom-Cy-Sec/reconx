#!/usr/bin/env python3
"""
ReconX - Automated Reconnaissance Tool for Ethical Hackers & Bug Bounty Hunters
Author: KiRom
GitHub: https://github.com/KiRom-Cy-Sec/reconx
License: MIT

⚠️  LEGAL DISCLAIMER: This tool is intended for authorized security testing only.
    Always obtain written permission before scanning any system you don't own.
    Unauthorized use is illegal and unethical.
"""

import argparse
import sys
import time
import os
from datetime import datetime
from colorama import init, Fore, Style

REPORTS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "reports")

from modules.banner import print_banner
from modules.subdomain import SubdomainEnumerator
from modules.portscan import PortScanner
from modules.headers import HeaderAnalyzer
from modules.techdetect import TechDetector
from modules.reporter import ReportGenerator

init(autoreset=True)


def print_phase(name: str, icon: str = "►"):
    print(f"\n{Fore.CYAN}{Style.BRIGHT}{'─' * 50}")
    print(f"  {icon}  {name}")
    print(f"{'─' * 50}{Style.RESET_ALL}")


def run_recon(args):
    target = args.target.strip().lower().replace("https://", "").replace("http://", "").rstrip("/")
    start_time = datetime.now()
    results = {"target": target, "timestamp": start_time.isoformat(), "modules": {}}

    print_banner()
    print(f"\n{Fore.GREEN}[+] Target      : {Fore.WHITE}{target}")
    print(f"{Fore.GREEN}[+] Scan Started: {Fore.WHITE}{start_time.strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"{Fore.GREEN}[+] Modules     : {Fore.WHITE}{', '.join(get_active_modules(args))}")

    # --- Subdomain Enumeration ---
    if not args.no_subdomains:
        print_phase("Subdomain Enumeration", "🌐")
        enumerator = SubdomainEnumerator(target)
        subdomains = enumerator.enumerate()
        results["modules"]["subdomains"] = subdomains
        print(f"\n{Fore.GREEN}[✓] Found {len(subdomains)} subdomains")
        for sub in subdomains[:10]:
            status_color = Fore.GREEN if sub["status"] == "alive" else Fore.RED
            print(f"    {status_color}{'✓' if sub['status'] == 'alive' else '✗'}  {sub['subdomain']} [{sub['ip']}]")
        if len(subdomains) > 10:
            print(f"    {Fore.YELLOW}... and {len(subdomains) - 10} more (see report)")

    # --- Port Scanning ---
    if not args.no_ports:
        print_phase("Port Scanning", "🔍")
        scanner = PortScanner(target, fast=args.fast)
        ports = scanner.scan()
        results["modules"]["ports"] = ports
        open_ports = [p for p in ports if p["state"] == "open"]
        print(f"\n{Fore.GREEN}[✓] Scanned {len(ports)} ports — {len(open_ports)} open")
        for port in open_ports:
            print(f"    {Fore.GREEN}●  {port['port']}/tcp  {Fore.CYAN}{port['service']:<15}{Fore.WHITE}{port.get('version', '')}")

    # --- HTTP Header Security Analysis ---
    if not args.no_headers:
        print_phase("Security Header Analysis", "🛡️")
        analyzer = HeaderAnalyzer(target)
        header_results = analyzer.analyze()
        results["modules"]["headers"] = header_results
        score = header_results["score"]
        score_color = Fore.GREEN if score >= 70 else Fore.YELLOW if score >= 40 else Fore.RED
        print(f"\n{Fore.GREEN}[✓] Security Score: {score_color}{score}/100")
        for finding in header_results["findings"]:
            icon = "✓" if finding["status"] == "present" else "✗"
            color = Fore.GREEN if finding["status"] == "present" else Fore.RED
            print(f"    {color}{icon}  {finding['header']:<40} {finding['severity']}")

    # --- Technology Detection ---
    if not args.no_tech:
        print_phase("Technology Fingerprinting", "🔬")
        detector = TechDetector(target)
        tech_results = detector.detect()
        results["modules"]["technologies"] = tech_results
        print(f"\n{Fore.GREEN}[✓] Detected {len(tech_results)} technologies")
        for tech in tech_results:
            print(f"    {Fore.CYAN}◆  {tech['name']:<25}{Fore.WHITE}{tech['category']:<20}{Fore.YELLOW}{tech.get('version', '')}")

    # --- Report Generation ---
    elapsed = (datetime.now() - start_time).seconds
    results["elapsed_seconds"] = elapsed

    if args.report:
        print_phase("Generating Report", "📄")
        reporter = ReportGenerator(results)
        if args.output:
            output_path = args.output
        else:
            os.makedirs(REPORTS_DIR, exist_ok=True)
            filename = f"reconx_report_{target}_{start_time.strftime('%Y%m%d_%H%M%S')}.html"
            output_path = os.path.join(REPORTS_DIR, filename)
        reporter.generate_html(output_path)
        print(f"\n{Fore.GREEN}[✓] Report saved to: {Fore.WHITE}{output_path}")

    print(f"\n{Fore.CYAN}{'═' * 50}")
    print(f"{Fore.GREEN}  ✅ Recon complete in {elapsed}s")
    print(f"{Fore.CYAN}{'═' * 50}{Style.RESET_ALL}\n")

    return results


def get_active_modules(args):
    modules = []
    if not args.no_subdomains: modules.append("subdomains")
    if not args.no_ports:      modules.append("ports")
    if not args.no_headers:    modules.append("headers")
    if not args.no_tech:       modules.append("tech")
    return modules


def main():
    parser = argparse.ArgumentParser(
        prog="reconx",
        description="ReconX — Automated Recon for Ethical Hackers",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python reconx.py -t example.com
  python reconx.py -t example.com --report -o results.html
  python reconx.py -t example.com --fast --no-subdomains
  python reconx.py -t example.com --no-ports --no-tech

⚠️  Only use on systems you own or have written permission to test.
        """
    )

    parser.add_argument("-t", "--target", required=True, help="Target domain (e.g. example.com)")
    parser.add_argument("--report", action="store_true", help="Generate HTML report")
    parser.add_argument("-o", "--output", help="Output file path for report")
    parser.add_argument("--fast", action="store_true", help="Fast scan (top 100 ports only)")
    parser.add_argument("--no-subdomains", action="store_true", help="Skip subdomain enumeration")
    parser.add_argument("--no-ports", action="store_true", help="Skip port scanning")
    parser.add_argument("--no-headers", action="store_true", help="Skip header analysis")
    parser.add_argument("--no-tech", action="store_true", help="Skip tech fingerprinting")

    if len(sys.argv) == 1:
        parser.print_help()
        sys.exit(0)

    args = parser.parse_args()
    run_recon(args)


if __name__ == "__main__":
    main()