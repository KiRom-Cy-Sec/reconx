"""
Technology Fingerprinting Module
Detects web technologies, frameworks, and services via HTTP responses.
"""

import requests
import re
from colorama import Fore
from urllib3.exceptions import InsecureRequestWarning
import urllib3

urllib3.disable_warnings(InsecureRequestWarning)


# Fingerprint signatures: {name, category, indicators}
SIGNATURES = [
    # Web Servers
    {"name": "Apache", "category": "Web Server", "checks": [
        {"type": "header", "key": "server", "pattern": r"Apache"},
    ]},
    {"name": "Nginx", "category": "Web Server", "checks": [
        {"type": "header", "key": "server", "pattern": r"nginx"},
    ]},
    {"name": "IIS", "category": "Web Server", "checks": [
        {"type": "header", "key": "server", "pattern": r"Microsoft-IIS"},
    ]},
    {"name": "LiteSpeed", "category": "Web Server", "checks": [
        {"type": "header", "key": "server", "pattern": r"LiteSpeed"},
    ]},

    # Languages & Runtimes
    {"name": "PHP", "category": "Language", "checks": [
        {"type": "header", "key": "x-powered-by", "pattern": r"PHP"},
        {"type": "header", "key": "set-cookie", "pattern": r"PHPSESSID"},
    ]},
    {"name": "ASP.NET", "category": "Language", "checks": [
        {"type": "header", "key": "x-powered-by", "pattern": r"ASP\.NET"},
        {"type": "header", "key": "x-aspnet-version", "pattern": r".+"},
    ]},
    {"name": "Node.js", "category": "Runtime", "checks": [
        {"type": "header", "key": "x-powered-by", "pattern": r"Express|Node"},
    ]},

    # CMS
    {"name": "WordPress", "category": "CMS", "checks": [
        {"type": "body", "pattern": r"wp-content|wp-includes|WordPress"},
        {"type": "header", "key": "link", "pattern": r"rel=\"https://api\.w\.org"},
    ]},
    {"name": "Drupal", "category": "CMS", "checks": [
        {"type": "body", "pattern": r"Drupal|drupal\.org"},
        {"type": "header", "key": "x-generator", "pattern": r"Drupal"},
    ]},
    {"name": "Joomla", "category": "CMS", "checks": [
        {"type": "body", "pattern": r"Joomla|/components/com_"},
    ]},

    # JavaScript Frameworks
    {"name": "React", "category": "JS Framework", "checks": [
        {"type": "body", "pattern": r"react\.production|__react|data-reactroot"},
    ]},
    {"name": "Vue.js", "category": "JS Framework", "checks": [
        {"type": "body", "pattern": r"vue\.min\.js|__vue__|data-v-"},
    ]},
    {"name": "Angular", "category": "JS Framework", "checks": [
        {"type": "body", "pattern": r"ng-version|angular\.min\.js"},
    ]},
    {"name": "jQuery", "category": "JS Library", "checks": [
        {"type": "body", "pattern": r"jquery\.min\.js|jquery-\d"},
    ]},
    {"name": "Bootstrap", "category": "CSS Framework", "checks": [
        {"type": "body", "pattern": r"bootstrap\.min\.css|bootstrap\.min\.js"},
    ]},

    # CDN / Infrastructure
    {"name": "Cloudflare", "category": "CDN / WAF", "checks": [
        {"type": "header", "key": "cf-ray", "pattern": r".+"},
        {"type": "header", "key": "server", "pattern": r"cloudflare"},
    ]},
    {"name": "AWS CloudFront", "category": "CDN", "checks": [
        {"type": "header", "key": "x-amz-cf-id", "pattern": r".+"},
        {"type": "header", "key": "via", "pattern": r"CloudFront"},
    ]},
    {"name": "Fastly", "category": "CDN", "checks": [
        {"type": "header", "key": "x-fastly-request-id", "pattern": r".+"},
    ]},
    {"name": "Varnish", "category": "Cache", "checks": [
        {"type": "header", "key": "x-varnish", "pattern": r".+"},
        {"type": "header", "key": "via", "pattern": r"varnish"},
    ]},

    # Analytics & Marketing
    {"name": "Google Analytics", "category": "Analytics", "checks": [
        {"type": "body", "pattern": r"google-analytics\.com/analytics\.js|gtag\(|UA-\d+-\d+"},
    ]},
    {"name": "Google Tag Manager", "category": "Tag Manager", "checks": [
        {"type": "body", "pattern": r"googletagmanager\.com"},
    ]},

    # E-commerce
    {"name": "Shopify", "category": "E-commerce", "checks": [
        {"type": "body", "pattern": r"Shopify\.shop|cdn\.shopify\.com"},
    ]},
    {"name": "WooCommerce", "category": "E-commerce", "checks": [
        {"type": "body", "pattern": r"woocommerce|wc-cart"},
    ]},

    # Security
    {"name": "reCAPTCHA", "category": "Security", "checks": [
        {"type": "body", "pattern": r"recaptcha\.net|google\.com/recaptcha"},
    ]},
    {"name": "hCaptcha", "category": "Security", "checks": [
        {"type": "body", "pattern": r"hcaptcha\.com"},
    ]},
]


class TechDetector:
    def __init__(self, target: str, timeout: int = 10):
        self.target = target
        self.timeout = timeout

    def detect(self) -> list[dict]:
        """Fetch page and detect technologies."""
        print(f"  {Fore.WHITE}Fingerprinting technologies on {self.target}...")

        body = ""
        headers = {}

        for scheme in ["https", "http"]:
            try:
                url = f"{scheme}://{self.target}"
                resp = requests.get(url, timeout=self.timeout, verify=False,
                                    headers={"User-Agent": "Mozilla/5.0 (compatible; ReconX/1.0)"})
                body = resp.text
                headers = {k.lower(): v for k, v in resp.headers.items()}
                break
            except Exception:
                continue

        found = []
        for sig in SIGNATURES:
            for check in sig["checks"]:
                matched = False
                version = ""

                if check["type"] == "header":
                    header_val = headers.get(check["key"], "")
                    match = re.search(check["pattern"], header_val, re.IGNORECASE)
                    if match:
                        matched = True
                        # Try to extract version from header
                        ver_match = re.search(r"[\d.]+", header_val)
                        if ver_match:
                            version = ver_match.group(0)

                elif check["type"] == "body":
                    match = re.search(check["pattern"], body, re.IGNORECASE)
                    if match:
                        matched = True

                if matched:
                    # Don't add duplicates
                    if not any(t["name"] == sig["name"] for t in found):
                        found.append({
                            "name": sig["name"],
                            "category": sig["category"],
                            "version": version,
                        })
                        print(f"  {Fore.CYAN}[+] Detected: {sig['name']:<25} [{sig['category']}]")
                    break

        return found
