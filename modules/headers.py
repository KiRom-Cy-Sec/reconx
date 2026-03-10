"""
HTTP Security Header Analysis Module
Checks for OWASP-recommended security headers and scores the target.
"""

import requests
from colorama import Fore
from urllib3.exceptions import InsecureRequestWarning
import urllib3

urllib3.disable_warnings(InsecureRequestWarning)


SECURITY_HEADERS = [
    {
        "header": "Strict-Transport-Security",
        "description": "Enforces HTTPS connections (HSTS)",
        "severity": "HIGH",
        "owasp": "A05:2021",
        "recommendation": "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains",
        "points": 20,
    },
    {
        "header": "Content-Security-Policy",
        "description": "Prevents XSS and data injection attacks",
        "severity": "HIGH",
        "owasp": "A03:2021",
        "recommendation": "Add a strict CSP policy. Start with: Content-Security-Policy: default-src 'self'",
        "points": 20,
    },
    {
        "header": "X-Frame-Options",
        "description": "Prevents clickjacking attacks",
        "severity": "MEDIUM",
        "owasp": "A04:2021",
        "recommendation": "Add: X-Frame-Options: DENY or SAMEORIGIN",
        "points": 15,
    },
    {
        "header": "X-Content-Type-Options",
        "description": "Prevents MIME-type sniffing",
        "severity": "MEDIUM",
        "owasp": "A05:2021",
        "recommendation": "Add: X-Content-Type-Options: nosniff",
        "points": 10,
    },
    {
        "header": "Referrer-Policy",
        "description": "Controls referrer information leakage",
        "severity": "LOW",
        "owasp": "A01:2021",
        "recommendation": "Add: Referrer-Policy: strict-origin-when-cross-origin",
        "points": 10,
    },
    {
        "header": "Permissions-Policy",
        "description": "Controls browser features (camera, mic, geolocation)",
        "severity": "MEDIUM",
        "owasp": "A05:2021",
        "recommendation": "Add: Permissions-Policy: geolocation=(), microphone=(), camera=()",
        "points": 10,
    },
    {
        "header": "X-XSS-Protection",
        "description": "Legacy XSS filter (older browsers)",
        "severity": "LOW",
        "owasp": "A03:2021",
        "recommendation": "Add: X-XSS-Protection: 1; mode=block",
        "points": 5,
    },
    {
        "header": "Cache-Control",
        "description": "Prevents sensitive data caching",
        "severity": "LOW",
        "owasp": "A02:2021",
        "recommendation": "Add: Cache-Control: no-store for sensitive pages",
        "points": 5,
    },
    {
        "header": "Server",
        "description": "Server version disclosure (should be hidden)",
        "severity": "INFO",
        "owasp": "A05:2021",
        "recommendation": "Remove or obscure the Server header to prevent version disclosure",
        "points": 5,
        "should_be_absent": True,
    },
]


class HeaderAnalyzer:
    def __init__(self, target: str, timeout: int = 10):
        self.target = target
        self.timeout = timeout

    def _fetch_headers(self) -> dict:
        """Fetch HTTP headers from both http and https."""
        for scheme in ["https", "http"]:
            try:
                url = f"{scheme}://{self.target}"
                response = requests.get(url, timeout=self.timeout, verify=False,
                                        allow_redirects=True,
                                        headers={"User-Agent": "ReconX Security Scanner/1.0"})
                return dict(response.headers), response.status_code, url
            except Exception:
                continue
        return {}, 0, ""

    def analyze(self) -> dict:
        """Analyze security headers and return scored results."""
        print(f"  {Fore.WHITE}Fetching headers from {self.target}...")

        headers, status_code, url = self._fetch_headers()
        findings = []
        score = 0
        max_score = sum(h["points"] for h in SECURITY_HEADERS)

        headers_lower = {k.lower(): v for k, v in headers.items()}

        for header_def in SECURITY_HEADERS:
            header_name = header_def["header"]
            header_key = header_name.lower()
            is_present = header_key in headers_lower
            should_be_absent = header_def.get("should_be_absent", False)

            if should_be_absent:
                # Server header: good if absent
                finding_status = "absent" if not is_present else "present"
                finding_color_good = not is_present
            else:
                finding_status = "present" if is_present else "missing"
                finding_color_good = is_present

            if finding_color_good:
                score += header_def["points"]

            finding = {
                "header": header_name,
                "status": finding_status,
                "severity": header_def["severity"],
                "description": header_def["description"],
                "owasp": header_def["owasp"],
                "recommendation": header_def["recommendation"],
                "value": headers_lower.get(header_key, ""),
                "is_good": finding_color_good,
            }
            findings.append(finding)

            status_icon = "✓" if finding_color_good else "✗"
            color = Fore.GREEN if finding_color_good else Fore.RED
            print(f"  {color}[{status_icon}] {header_name:<40} [{header_def['severity']}]")

        # Normalize score to 100
        normalized_score = int((score / max_score) * 100)

        return {
            "url": url,
            "status_code": status_code,
            "score": normalized_score,
            "raw_headers": {k: v for k, v in headers.items()},
            "findings": findings,
        }
