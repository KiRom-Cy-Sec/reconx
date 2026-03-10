"""
Subdomain Enumeration Module
Uses a wordlist-based approach + DNS resolution to discover live subdomains.
"""

import socket
import concurrent.futures
from colorama import Fore


# Common subdomains wordlist (built-in, no external files needed)
COMMON_SUBDOMAINS = [
    "www", "mail", "ftp", "localhost", "webmail", "smtp", "pop", "ns1", "ns2",
    "vpn", "m", "mobile", "api", "dev", "staging", "test", "beta", "admin",
    "portal", "dashboard", "app", "blog", "shop", "store", "support", "help",
    "docs", "status", "cdn", "media", "images", "img", "static", "assets",
    "login", "auth", "sso", "secure", "db", "database", "sql", "mysql",
    "remote", "ssh", "git", "gitlab", "github", "jenkins", "ci", "jira",
    "confluence", "intranet", "internal", "corp", "office", "hr", "finance",
    "cloud", "aws", "azure", "gcp", "s3", "backup", "old", "legacy", "new",
    "v2", "v3", "api-v1", "api-v2", "sandbox", "uat", "qa", "preprod",
    "prod", "production", "monitor", "grafana", "kibana", "elastic", "search",
    "mx", "smtp2", "mail2", "webdisk", "cpanel", "whm", "autodiscover",
    "autoconfig", "ns3", "ns4", "imap", "pop3", "webmin", "phpmyadmin",
]


class SubdomainEnumerator:
    def __init__(self, domain: str, threads: int = 50, timeout: float = 2.0):
        self.domain = domain
        self.threads = threads
        self.timeout = timeout

    def _check_subdomain(self, subdomain: str) -> dict | None:
        """Try to resolve a subdomain. Returns result dict if alive."""
        full = f"{subdomain}.{self.domain}"
        try:
            ip = socket.gethostbyname(full)
            return {
                "subdomain": full,
                "ip": ip,
                "status": "alive"
            }
        except socket.gaierror:
            return None

    def enumerate(self) -> list[dict]:
        """Run threaded subdomain enumeration."""
        found = []
        print(f"  {Fore.WHITE}Checking {len(COMMON_SUBDOMAINS)} common subdomains with {self.threads} threads...")

        with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as executor:
            futures = {executor.submit(self._check_subdomain, sub): sub for sub in COMMON_SUBDOMAINS}
            for future in concurrent.futures.as_completed(futures):
                result = future.result()
                if result:
                    found.append(result)
                    print(f"  {Fore.GREEN}[+] Found: {result['subdomain']} → {result['ip']}")

        return sorted(found, key=lambda x: x["subdomain"])
