# ⚡ ReconX
### Automated Reconnaissance Tool for Ethical Hackers & Bug Bounty Hunters

![Python](https://img.shields.io/badge/Python-3.10+-blue?style=flat-square&logo=python)
![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)
![Status](https://img.shields.io/badge/Status-Active-brightgreen?style=flat-square)
![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey?style=flat-square)

> **ReconX** automates the reconnaissance phase of ethical penetration testing — the most critical step in any security assessment. It combines subdomain enumeration, port scanning, HTTP security header analysis, and technology fingerprinting into a single, fast, and beautifully reported tool.

---

## ⚠️ Legal Disclaimer

**This tool is for authorized security testing only.**
- Only use ReconX on systems you **own** or have **explicit written permission** to test.
- Unauthorized use against systems you don't have permission to access is **illegal** and **unethical**.
- The author assumes no liability for misuse of this tool.

---

## ✨ Features

| Module | Description |
|---|---|
| 🌐 **Subdomain Enumeration** | Discovers hidden subdomains using threaded DNS resolution |
| 🔍 **Port Scanner** | Fast TCP connect scan with service + banner detection |
| 🛡️ **Header Security Analysis** | Scores HTTP security headers against OWASP standards |
| 🔬 **Tech Fingerprinting** | Detects web servers, frameworks, CDNs, and more |
| 📄 **HTML Report Generator** | Exports a professional, shareable HTML report |

---

## 🚀 Quick Start

### Requirements
- Python 3.10+
- pip

### Installation

```bash
# Clone the repository
git clone https://github.com/KiRom-Cy-Sec/reconx.git
cd reconx

# Install dependencies
pip install -r requirements.txt
```

### Basic Usage

```bash
# Full recon on a target (that you own or have permission to scan)
python reconx.py -t example.com

# Full recon + generate HTML report
python reconx.py -t example.com --report -o my_report.html

# Fast mode (top 100 ports only, quicker)
python reconx.py -t example.com --fast --report

# Skip specific modules
python reconx.py -t example.com --no-subdomains --no-tech

# Only run header analysis
python reconx.py -t example.com --no-subdomains --no-ports --no-tech
```

---

## 📋 All Flags

```
  -t, --target        Target domain (required) e.g. example.com
  --report            Generate HTML report after scan
  -o, --output        Output file path for the report
  --fast              Scan top 100 ports instead of top 1000
  --no-subdomains     Skip subdomain enumeration
  --no-ports          Skip port scanning
  --no-headers        Skip header security analysis
  --no-tech           Skip technology fingerprinting
```

---

## 📸 Sample Output

```
██████╗ ███████╗ ██████╗ ██████╗ ███╗   ██╗██╗  ██╗
██╔══██╗██╔════╝██╔════╝██╔═══██╗████╗  ██║╚██╗██╔╝
██████╔╝█████╗  ██║     ██║   ██║██╔██╗ ██║ ╚███╔╝
██╔══██╗██╔══╝  ██║     ██║   ██║██║╚██╗██║ ██╔██╗
██║  ██║███████╗╚██████╗╚██████╔╝██║ ╚████║██╔╝ ██╗
╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═══╝╚═╝  ╚═╝

[+] Target      : example.com
[+] Scan Started: 2024-11-10 14:22:05

──────────────────────────────────────────────────
  🌐  Subdomain Enumeration
──────────────────────────────────────────────────
  [+] Found: api.example.com → 93.184.216.34
  [+] Found: mail.example.com → 93.184.216.12
  [+] Found: dev.example.com → 93.184.216.55
  [✓] Found 3 subdomains

──────────────────────────────────────────────────
  🔍  Port Scanning
──────────────────────────────────────────────────
  [+] Open: 22/tcp → SSH
  [+] Open: 80/tcp → HTTP
  [+] Open: 443/tcp → HTTPS

──────────────────────────────────────────────────
  🛡️  Security Header Analysis
──────────────────────────────────────────────────
  [✓] Security Score: 45/100

  ✅  Strict-Transport-Security    [HIGH]
  ✗   Content-Security-Policy      [HIGH]
  ✗   X-Frame-Options              [MEDIUM]

──────────────────────────────────────────────────
  🔬  Technology Fingerprinting
──────────────────────────────────────────────────
  [+] Detected: Nginx              [Web Server]
  [+] Detected: Cloudflare         [CDN / WAF]
  [+] Detected: React              [JS Framework]

══════════════════════════════════════════════════
  ✅ Recon complete in 12s
══════════════════════════════════════════════════
```

---

## 🗂️ Project Structure

```
reconx/
├── reconx.py              # Main CLI entry point
├── requirements.txt       # Python dependencies
├── README.md              # This file
└── modules/
    ├── __init__.py
    ├── banner.py          # ASCII banner
    ├── subdomain.py       # Subdomain enumeration engine
    ├── portscan.py        # TCP port scanner with banner grabbing
    ├── headers.py         # HTTP security header analyzer
    ├── techdetect.py      # Technology fingerprinting engine
    └── reporter.py        # HTML report generator
```

---

## 🔬 How It Works

### Subdomain Enumeration
Uses a curated wordlist of 100+ common subdomain prefixes and resolves them concurrently using Python's `socket` module with a thread pool for speed.

### Port Scanner
Performs TCP connect scans using `socket.connect_ex()`. Attempts banner grabbing on open ports for service version detection. Supports fast mode (top 100 ports) or full mode (top 1000 ports).

### Header Security Analysis
Fetches HTTP response headers and checks for the presence/absence of 9 critical security headers aligned with OWASP guidelines. Assigns a weighted score from 0–100.

Headers analyzed:
- `Strict-Transport-Security` (HSTS)
- `Content-Security-Policy` (CSP)
- `X-Frame-Options`
- `X-Content-Type-Options`
- `Referrer-Policy`
- `Permissions-Policy`
- `X-XSS-Protection`
- `Cache-Control`
- `Server` (should be hidden)

### Technology Fingerprinting
Uses 25+ regex-based signatures to detect technologies from HTTP headers and response body, including: web servers, CMS platforms, JavaScript frameworks, CDNs, and analytics tools.

---

## 🛣️ Roadmap

- [ ] DNS record enumeration (A, MX, TXT, CNAME, NS)
- [ ] WHOIS data integration
- [ ] Shodan API integration for passive recon
- [ ] SSL/TLS certificate analysis
- [ ] JSON export format
- [ ] CVE lookup for detected technologies
- [ ] Web crawling for endpoint discovery
- [ ] Config file support (YAML)

---

## 🤝 Contributing

Contributions are welcome! Please:
1. Fork the repository
2. Create a feature branch (`git checkout -b feature/my-feature`)
3. Commit your changes (`git commit -m 'Add my feature'`)
4. Push to the branch (`git push origin feature/my-feature`)
5. Open a Pull Request

---

## 📚 Learning Resources

If you're learning ethical hacking alongside this project:
- [TryHackMe](https://tryhackme.com) — Beginner-friendly hacking labs
- [HackTheBox](https://hackthebox.com) — More advanced CTFs
- [PortSwigger Web Academy](https://portswigger.net/web-security) — Free web security training
- [OWASP Top 10](https://owasp.org/www-project-top-ten/) — The web security bible

---

## 👤 Author

**[KiRom]**
- GitHub: [@KiRom-Cy-Sec](https://github.com/KiRom-Cy-Sec)
- Email: ikraamm.bussiness@gmail.com

*Senior High School student from Indonesia, passionate about cybersecurity and ethical hacking.*

---

## 📄 License

MIT License — see [LICENSE](LICENSE) for details.

---

<p align="center">
  Built with ❤️ for the ethical hacking community
  <br>
  ⭐ Star this repo if you found it useful!
</p>
