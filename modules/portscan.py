"""
Port Scanner Module
Performs TCP connect scanning with service detection.
"""

import socket
import concurrent.futures
from colorama import Fore


# Top 100 common ports with service names
TOP_100_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
    1723, 3306, 3389, 5900, 8080, 8443, 8888, 9090, 9200, 27017,
    20, 69, 79, 81, 82, 83, 88, 8000, 8001, 8008, 8081, 8082,
    1080, 1433, 1521, 2049, 2181, 2375, 2376, 3000, 3001, 4000, 4200,
    4443, 4848, 5000, 5432, 5601, 6379, 6443, 7001, 7443, 7474,
    8161, 8180, 8500, 8983, 9000, 9042, 9092, 9300, 9418, 9999,
    10000, 10250, 10255, 11211, 15672, 27018, 28017, 50000, 50070,
    50075, 61616,
]

# Extended port list for full scan
TOP_1000_PORTS = list(range(1, 1025)) + [
    1433, 1521, 1723, 2049, 2082, 2083, 2086, 2087, 2095, 2096,
    3306, 3389, 3690, 4444, 4899, 5000, 5432, 5800, 5900, 6379,
    6667, 7001, 7443, 8000, 8080, 8443, 8888, 9090, 9200, 9300,
    27017, 27018, 28017,
]

SERVICE_MAP = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 135: "RPC", 139: "NetBIOS", 143: "IMAP",
    443: "HTTPS", 445: "SMB", 993: "IMAPS", 995: "POP3S",
    1433: "MSSQL", 1521: "Oracle", 1723: "PPTP", 2049: "NFS",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC",
    6379: "Redis", 8080: "HTTP-Alt", 8443: "HTTPS-Alt",
    8888: "HTTP-Alt", 9200: "Elasticsearch", 27017: "MongoDB",
}


class PortScanner:
    def __init__(self, target: str, fast: bool = True, timeout: float = 1.0, threads: int = 200):
        self.target = target
        self.fast = fast
        self.timeout = timeout
        self.threads = threads
        self.ports = TOP_100_PORTS if fast else TOP_1000_PORTS

    def _scan_port(self, port: int) -> dict:
        """Attempt TCP connection to a port."""
        try:
            ip = socket.gethostbyname(self.target)
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            result = sock.connect_ex((ip, port))
            sock.close()

            if result == 0:
                service = SERVICE_MAP.get(port, "Unknown")
                # Try banner grab for version info
                version = self._grab_banner(ip, port)
                return {"port": port, "state": "open", "service": service, "version": version}
            return {"port": port, "state": "closed", "service": SERVICE_MAP.get(port, ""), "version": ""}
        except Exception:
            return {"port": port, "state": "error", "service": "", "version": ""}

    def _grab_banner(self, ip: str, port: int) -> str:
        """Attempt to grab a service banner for version info."""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(1.5)
            sock.connect((ip, port))
            if port in [80, 8080, 8443, 443]:
                sock.send(b"HEAD / HTTP/1.0\r\n\r\n")
            banner = sock.recv(1024).decode("utf-8", errors="ignore").strip()
            sock.close()
            # Extract first meaningful line
            first_line = banner.split("\n")[0][:60]
            return first_line if first_line else ""
        except Exception:
            return ""

    def scan(self) -> list[dict]:
        """Run threaded port scan."""
        scan_type = "fast (top 100)" if self.fast else "full (top 1000)"
        print(f"  {Fore.WHITE}Running {scan_type} scan on {self.target}...")

        results = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as executor:
            futures = {executor.submit(self._scan_port, port): port for port in self.ports}
            for future in concurrent.futures.as_completed(futures):
                result = future.result()
                results.append(result)
                if result["state"] == "open":
                    print(f"  {Fore.GREEN}[+] Open: {result['port']}/tcp → {result['service']}")

        return sorted(results, key=lambda x: x["port"])
