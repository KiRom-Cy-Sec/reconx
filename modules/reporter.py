"""
Report Generator Module
Generates a clean, professional HTML report from scan results.
"""

from datetime import datetime


class ReportGenerator:
    def __init__(self, results: dict):
        self.results = results

    def generate_html(self, output_path: str):
        target = self.results.get("target", "Unknown")
        timestamp = self.results.get("timestamp", datetime.now().isoformat())
        elapsed = self.results.get("elapsed_seconds", 0)
        modules = self.results.get("modules", {})

        subdomains = modules.get("subdomains", [])
        ports = modules.get("ports", [])
        header_data = modules.get("headers", {})
        technologies = modules.get("technologies", [])

        open_ports = [p for p in ports if p["state"] == "open"]
        header_score = header_data.get("score", 0)
        header_findings = header_data.get("findings", [])

        score_color = "#22c55e" if header_score >= 70 else "#f59e0b" if header_score >= 40 else "#ef4444"
        score_label = "Good" if header_score >= 70 else "Moderate" if header_score >= 40 else "Poor"

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>ReconX Report — {target}</title>
<style>
  @import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;600;700&family=Inter:wght@300;400;500;600&display=swap');

  :root {{
    --bg: #0a0e17;
    --surface: #111827;
    --surface2: #1a2235;
    --border: #1e2d45;
    --accent: #e63946;
    --accent2: #06b6d4;
    --green: #22c55e;
    --yellow: #f59e0b;
    --red: #ef4444;
    --text: #e2e8f0;
    --muted: #64748b;
    --mono: 'JetBrains Mono', monospace;
    --sans: 'Inter', sans-serif;
  }}

  * {{ box-sizing: border-box; margin: 0; padding: 0; }}

  body {{
    background: var(--bg);
    color: var(--text);
    font-family: var(--sans);
    line-height: 1.6;
    padding: 0;
  }}

  .header {{
    background: linear-gradient(135deg, #0a0e17 0%, #0f1a2e 50%, #0a0e17 100%);
    border-bottom: 1px solid var(--border);
    padding: 48px 60px;
    position: relative;
    overflow: hidden;
  }}

  .header::before {{
    content: '';
    position: absolute;
    top: -50%;
    left: -50%;
    width: 200%;
    height: 200%;
    background: radial-gradient(ellipse at 60% 40%, rgba(230,57,70,0.08) 0%, transparent 60%),
                radial-gradient(ellipse at 20% 80%, rgba(6,182,212,0.06) 0%, transparent 50%);
    pointer-events: none;
  }}

  .header-inner {{ position: relative; max-width: 1200px; margin: 0 auto; }}

  .logo {{
    font-family: var(--mono);
    font-size: 28px;
    font-weight: 700;
    color: var(--accent);
    letter-spacing: -0.5px;
    margin-bottom: 24px;
  }}

  .logo span {{ color: var(--text); }}

  .target-badge {{
    display: inline-block;
    background: var(--surface2);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 8px 16px;
    font-family: var(--mono);
    font-size: 14px;
    color: var(--accent2);
    margin-bottom: 16px;
  }}

  h1 {{ font-size: 36px; font-weight: 600; margin-bottom: 8px; }}

  .meta {{
    display: flex;
    gap: 24px;
    flex-wrap: wrap;
    margin-top: 16px;
  }}

  .meta-item {{
    font-size: 13px;
    color: var(--muted);
    font-family: var(--mono);
  }}

  .meta-item strong {{ color: var(--text); }}

  .disclaimer {{
    margin-top: 20px;
    padding: 12px 16px;
    background: rgba(230,57,70,0.08);
    border: 1px solid rgba(230,57,70,0.25);
    border-radius: 8px;
    font-size: 12px;
    color: #fca5a5;
    max-width: 700px;
  }}

  .main {{ max-width: 1200px; margin: 40px auto; padding: 0 60px; }}

  .stats-grid {{
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    gap: 16px;
    margin-bottom: 40px;
  }}

  .stat-card {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 24px;
    text-align: center;
    transition: border-color 0.2s;
  }}

  .stat-card:hover {{ border-color: var(--accent2); }}

  .stat-num {{
    font-family: var(--mono);
    font-size: 40px;
    font-weight: 700;
    color: var(--accent2);
    display: block;
    line-height: 1;
    margin-bottom: 8px;
  }}

  .stat-label {{ font-size: 13px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.5px; }}

  .section {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 16px;
    margin-bottom: 24px;
    overflow: hidden;
  }}

  .section-header {{
    padding: 20px 28px;
    border-bottom: 1px solid var(--border);
    display: flex;
    align-items: center;
    gap: 12px;
    background: var(--surface2);
  }}

  .section-title {{
    font-size: 16px;
    font-weight: 600;
    letter-spacing: -0.3px;
  }}

  .badge {{
    font-family: var(--mono);
    font-size: 11px;
    padding: 3px 8px;
    border-radius: 4px;
    background: rgba(6,182,212,0.15);
    color: var(--accent2);
    border: 1px solid rgba(6,182,212,0.3);
  }}

  .section-body {{ padding: 24px 28px; }}

  table {{
    width: 100%;
    border-collapse: collapse;
    font-size: 13px;
  }}

  th {{
    text-align: left;
    padding: 10px 14px;
    border-bottom: 1px solid var(--border);
    color: var(--muted);
    font-weight: 500;
    text-transform: uppercase;
    letter-spacing: 0.5px;
    font-size: 11px;
    font-family: var(--mono);
  }}

  td {{
    padding: 10px 14px;
    border-bottom: 1px solid rgba(30,45,69,0.5);
    font-family: var(--mono);
    font-size: 13px;
  }}

  tr:last-child td {{ border-bottom: none; }}
  tr:hover td {{ background: rgba(255,255,255,0.02); }}

  .pill {{
    display: inline-block;
    padding: 2px 8px;
    border-radius: 4px;
    font-size: 11px;
    font-weight: 600;
    font-family: var(--mono);
    text-transform: uppercase;
  }}

  .pill-green {{ background: rgba(34,197,94,0.15); color: #4ade80; border: 1px solid rgba(34,197,94,0.3); }}
  .pill-red {{ background: rgba(239,68,68,0.15); color: #f87171; border: 1px solid rgba(239,68,68,0.3); }}
  .pill-yellow {{ background: rgba(245,158,11,0.15); color: #fbbf24; border: 1px solid rgba(245,158,11,0.3); }}
  .pill-blue {{ background: rgba(6,182,212,0.15); color: var(--accent2); border: 1px solid rgba(6,182,212,0.3); }}
  .pill-gray {{ background: rgba(100,116,139,0.15); color: #94a3b8; border: 1px solid rgba(100,116,139,0.3); }}

  .score-ring {{
    display: flex;
    align-items: center;
    gap: 24px;
    padding: 8px 0 20px;
  }}

  .score-circle {{
    width: 100px;
    height: 100px;
    border-radius: 50%;
    border: 6px solid;
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
  }}

  .score-num {{
    font-family: var(--mono);
    font-size: 26px;
    font-weight: 700;
    line-height: 1;
  }}

  .score-sub {{
    font-size: 10px;
    color: var(--muted);
    margin-top: 2px;
    text-transform: uppercase;
    letter-spacing: 0.5px;
  }}

  .score-desc {{ font-size: 13px; color: var(--muted); line-height: 1.6; }}

  .tech-grid {{
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
  }}

  .tech-tag {{
    background: var(--surface2);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 8px 14px;
    display: flex;
    align-items: center;
    gap: 8px;
  }}

  .tech-name {{ font-size: 14px; font-weight: 500; font-family: var(--mono); }}
  .tech-cat {{ font-size: 11px; color: var(--muted); }}

  .empty-state {{
    text-align: center;
    padding: 40px;
    color: var(--muted);
    font-size: 14px;
  }}

  .footer {{
    max-width: 1200px;
    margin: 0 auto 60px;
    padding: 0 60px;
    text-align: center;
    font-size: 12px;
    color: var(--muted);
  }}

  .recommendation {{
    margin-top: 8px;
    padding: 8px 12px;
    background: rgba(245,158,11,0.05);
    border-left: 3px solid var(--yellow);
    border-radius: 0 4px 4px 0;
    font-size: 12px;
    color: #94a3b8;
    font-family: var(--mono);
    display: none;
  }}

  tr.missing:hover .recommendation {{ display: block; }}

  @media (max-width: 768px) {{
    .header {{ padding: 32px 24px; }}
    .main {{ padding: 0 24px; }}
    .stats-grid {{ grid-template-columns: repeat(2, 1fr); }}
  }}
</style>
</head>
<body>

<div class="header">
  <div class="header-inner">
    <div class="logo">RECON<span>X</span></div>
    <div class="target-badge">🎯 {target}</div>
    <h1>Reconnaissance Report</h1>
    <div class="meta">
      <div class="meta-item">🕒 Scanned: <strong>{timestamp[:19].replace('T', ' ')}</strong></div>
      <div class="meta-item">⏱ Duration: <strong>{elapsed}s</strong></div>
      <div class="meta-item">🔬 Modules: <strong>Subdomains, Ports, Headers, Tech</strong></div>
    </div>
    <div class="disclaimer">
      ⚠️ This report is for authorized security testing only. Unauthorized use of this tool against systems you don't own or have explicit permission to test is illegal.
    </div>
  </div>
</div>

<div class="main">

  <!-- Stats -->
  <div class="stats-grid">
    <div class="stat-card">
      <span class="stat-num">{len(subdomains)}</span>
      <span class="stat-label">Subdomains Found</span>
    </div>
    <div class="stat-card">
      <span class="stat-num">{len(open_ports)}</span>
      <span class="stat-label">Open Ports</span>
    </div>
    <div class="stat-card">
      <span class="stat-num" style="color: {score_color}">{header_score}</span>
      <span class="stat-label">Security Score</span>
    </div>
    <div class="stat-card">
      <span class="stat-num">{len(technologies)}</span>
      <span class="stat-label">Technologies</span>
    </div>
  </div>

  <!-- Subdomains -->
  <div class="section">
    <div class="section-header">
      <span>🌐</span>
      <span class="section-title">Subdomain Enumeration</span>
      <span class="badge">{len(subdomains)} found</span>
    </div>
    <div class="section-body">
      {"<table><thead><tr><th>Subdomain</th><th>IP Address</th><th>Status</th></tr></thead><tbody>" +
       "".join(f'<tr><td>{s["subdomain"]}</td><td>{s["ip"]}</td><td><span class="pill pill-green">ALIVE</span></td></tr>' for s in subdomains) +
       "</tbody></table>" if subdomains else '<div class="empty-state">No subdomains discovered or module skipped.</div>'}
    </div>
  </div>

  <!-- Open Ports -->
  <div class="section">
    <div class="section-header">
      <span>🔍</span>
      <span class="section-title">Port Scan Results</span>
      <span class="badge">{len(open_ports)} open</span>
    </div>
    <div class="section-body">
      {"<table><thead><tr><th>Port</th><th>Protocol</th><th>Service</th><th>Banner</th></tr></thead><tbody>" +
       "".join(f'<tr><td>{p["port"]}</td><td>TCP</td><td><span class="pill pill-blue">{p["service"]}</span></td><td style=\"color:#64748b;font-size:11px\">{p.get("version","")[:60]}</td></tr>' for p in open_ports) +
       "</tbody></table>" if open_ports else '<div class="empty-state">No open ports found or module skipped.</div>'}
    </div>
  </div>

  <!-- Security Headers -->
  <div class="section">
    <div class="section-header">
      <span>🛡️</span>
      <span class="section-title">Security Header Analysis</span>
      <span class="badge">Score: {header_score}/100 — {score_label}</span>
    </div>
    <div class="section-body">
      <div class="score-ring">
        <div class="score-circle" style="border-color: {score_color}; color: {score_color}">
          <span class="score-num">{header_score}</span>
          <span class="score-sub">/100</span>
        </div>
        <div class="score-desc">
          {"✅ Good security posture. Most headers are properly configured." if header_score >= 70 else
           "⚠️ Some headers are missing. Review the findings below and apply recommendations." if header_score >= 40 else
           "🚨 Poor security posture. Critical headers are missing. Immediate action recommended."}
          <br><br>Hover over missing headers to see remediation recommendations.
        </div>
      </div>
      {"<table><thead><tr><th>Header</th><th>Status</th><th>Severity</th><th>OWASP</th></tr></thead><tbody>" +
       "".join(
           f'<tr class="{"missing" if not f["is_good"] else ""}">'
           f'<td>{f["header"]}'
           f'{"<div class=recommendation>" + f["recommendation"] + "</div>" if not f["is_good"] else ""}'
           f'</td>'
           f'<td><span class="pill {"pill-green" if f["is_good"] else "pill-red"}">'
           f'{"✓ " + f["status"].upper() if f["is_good"] else "✗ " + f["status"].upper()}</span></td>'
           f'<td><span class="pill {"pill-red" if f["severity"]=="HIGH" else "pill-yellow" if f["severity"]=="MEDIUM" else "pill-gray"}">{f["severity"]}</span></td>'
           f'<td style="color:#64748b;font-size:12px">{f["owasp"]}</td>'
           f'</tr>'
           for f in header_findings
       ) +
       "</tbody></table>" if header_findings else '<div class="empty-state">Header analysis was skipped.</div>'}
    </div>
  </div>

  <!-- Technologies -->
  <div class="section">
    <div class="section-header">
      <span>🔬</span>
      <span class="section-title">Technology Fingerprinting</span>
      <span class="badge">{len(technologies)} detected</span>
    </div>
    <div class="section-body">
      {"<div class='tech-grid'>" +
       "".join(f'<div class="tech-tag"><div><div class="tech-name">{t["name"]}{" v" + t["version"] if t.get("version") else ""}</div><div class="tech-cat">{t["category"]}</div></div></div>' for t in technologies) +
       "</div>" if technologies else '<div class="empty-state">No technologies detected or module skipped.</div>'}
    </div>
  </div>

</div>

<div class="footer">
  Generated by <strong>ReconX v1.0.0</strong> — github.com/KiRom-Cy-Sec/reconx<br>
  For authorized security testing only. Always obtain written permission before scanning.
</div>

</body>
</html>"""

        with open(output_path, "w", encoding="utf-8") as f:
            f.write(html)
