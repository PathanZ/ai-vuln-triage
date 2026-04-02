#!/usr/bin/env python3
"""
AI-Assisted Vulnerability Triage Tool
Maps Nmap findings to NIST 800-53 controls using Claude API.
Outputs HTML, JSON, and CSV reports.
"""

import json
import csv
import os
import sys
import argparse
import xml.etree.ElementTree as ET
from datetime import datetime
from anthropic import Anthropic

# ── Claude client ──────────────────────────────────────────────────────────────
client = Anthropic()

# ── NIST 800-53 control hint map (service → likely controls) ───────────────────
NIST_HINTS = {
    "ssh":    ["AC-17", "IA-2", "SC-8"],
    "ftp":    ["AC-17", "SC-8", "CM-7"],
    "http":   ["SC-8", "SI-3", "CM-7"],
    "https":  ["SC-8", "SC-23", "IA-8"],
    "smtp":   ["SC-8", "SI-8", "CM-7"],
    "rdp":    ["AC-17", "AC-3", "IA-2"],
    "smb":    ["AC-3", "CM-7", "SI-3"],
    "mysql":  ["AC-3", "AU-9", "SC-28"],
    "dns":    ["SC-20", "CM-7", "SI-3"],
    "telnet": ["AC-17", "IA-2", "SC-8"],
    "vnc":    ["AC-17", "IA-2", "AC-3"],
    "snmp":   ["AC-3", "CM-7", "AU-12"],
    "ldap":   ["AC-2", "IA-5", "AC-3"],
}

def get_nist_hints(service_name: str) -> list[str]:
    service_name = (service_name or "").lower()
    for key, controls in NIST_HINTS.items():
        if key in service_name:
            return controls
    return ["CM-7", "SI-3"]  # default: least functionality + malicious code protection


# ── Nmap XML parser ────────────────────────────────────────────────────────────
def parse_nmap_xml(xml_path: str) -> dict:
    tree = ET.parse(xml_path)
    root = tree.getroot()
    results = {"target": "", "scan_time": "", "ports": []}

    host = root.find("host")
    if host is None:
        print("[!] No host found in XML.")
        sys.exit(1)

    addr = host.find("address")
    results["target"] = addr.get("addr", "unknown") if addr is not None else "unknown"

    run_stats = root.find("runstats/finished")
    results["scan_time"] = run_stats.get("timestr", "") if run_stats is not None else ""

    ports_el = host.find("ports")
    if ports_el is None:
        return results

    for port in ports_el.findall("port"):
        state = port.find("state")
        if state is None or state.get("state") != "open":
            continue

        service = port.find("service")
        port_info = {
            "port":     port.get("portid"),
            "protocol": port.get("protocol"),
            "service":  service.get("name", "unknown") if service is not None else "unknown",
            "product":  service.get("product", "") if service is not None else "",
            "version":  service.get("version", "") if service is not None else "",
            "extrainfo":service.get("extrainfo", "") if service is not None else "",
        }
        results["ports"].append(port_info)

    return results


# ── Claude triage ──────────────────────────────────────────────────────────────
def triage_finding(port_info: dict) -> dict:
    service_str = f"{port_info['service']} {port_info['product']} {port_info['version']}".strip()
    nist_hints  = get_nist_hints(port_info["service"])

    prompt = f"""You are a cybersecurity analyst performing vulnerability triage for a security assurance team in a regulated financial environment.

Analyze the following open port finding and respond ONLY with a JSON object (no markdown, no explanation):

Finding:
- Port: {port_info['port']}/{port_info['protocol']}
- Service: {service_str}
- Extra info: {port_info['extrainfo']}

Likely NIST 800-53 controls to consider: {', '.join(nist_hints)}

Return this exact JSON structure:
{{
  "risk_level": "Critical|High|Medium|Low|Informational",
  "exploitability": "string — 1 sentence on how easily this could be exploited",
  "likely_cves": ["CVE-XXXX-XXXXX or 'None identified'"],
  "nist_controls": [
    {{
      "control_id": "XX-XX",
      "control_name": "short name",
      "relevance": "1 sentence why this control applies"
    }}
  ],
  "remediation": "2-3 sentence plain-English remediation recommendation",
  "analyst_summary": "2-3 sentence plain-English summary for a non-technical audience",
  "confidence_score": 0-100,
  "confidence_note": "1 sentence explaining confidence level and any limitations"
}}"""

    message = client.messages.create(
        model="claude-opus-4-5",
        max_tokens=1024,
        messages=[{"role": "user", "content": prompt}]
    )

    raw = message.content[0].text.strip()

    # strip accidental markdown fences
    if raw.startswith("```"):
        raw = raw.split("```")[1]
        if raw.startswith("json"):
            raw = raw[4:]
    raw = raw.strip()

    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return {
            "risk_level": "Unknown",
            "exploitability": "AI parse error",
            "likely_cves": [],
            "nist_controls": [],
            "remediation": raw,
            "analyst_summary": "Parse error — see raw remediation field.",
            "confidence_score": 0,
            "confidence_note": "Response could not be parsed."
        }


# ── Report generators ──────────────────────────────────────────────────────────
RISK_COLORS = {
    "Critical":      "#ff4444",
    "High":          "#ff8800",
    "Medium":        "#ffcc00",
    "Low":           "#44bb44",
    "Informational": "#4488ff",
    "Unknown":       "#888888",
}

def generate_html(scan_data: dict, findings: list, out_path: str):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    target    = scan_data["target"]

    rows = ""
    cards = ""
    for f in findings:
        p    = f["port_info"]
        ai   = f["ai_analysis"]
        color = RISK_COLORS.get(ai.get("risk_level", "Unknown"), "#888")
        service_str = f"{p['service']} {p['product']} {p['version']}".strip()

        nist_tags = " ".join(
            f'<span class="tag">{c["control_id"]}</span>'
            for c in ai.get("nist_controls", [])
        )
        cve_tags = " ".join(
            f'<span class="tag cve">{c}</span>'
            for c in ai.get("likely_cves", []) if c and c.lower() != "none identified"
        ) or '<span class="tag none">None identified</span>'

        rows += f"""
        <tr>
          <td><strong>{p['port']}/{p['protocol']}</strong></td>
          <td>{service_str}</td>
          <td><span class="badge" style="background:{color}">{ai.get('risk_level','?')}</span></td>
          <td>{ai.get('confidence_score','?')}%</td>
          <td>{nist_tags}</td>
        </tr>"""

        nist_rows = "".join(
            f"<tr><td><strong>{c['control_id']}</strong></td><td>{c.get('control_name','')}</td><td>{c.get('relevance','')}</td></tr>"
            for c in ai.get("nist_controls", [])
        )

        cards += f"""
        <div class="card">
          <div class="card-header" style="border-left:5px solid {color}">
            <span class="port-label">Port {p['port']}/{p['protocol']}</span>
            <span class="service-label">{service_str}</span>
            <span class="badge" style="background:{color}">{ai.get('risk_level','?')}</span>
            <span class="confidence">AI Confidence: {ai.get('confidence_score','?')}%</span>
          </div>
          <div class="card-body">
            <h4>📋 Analyst Summary</h4>
            <p>{ai.get('analyst_summary','')}</p>
            <h4>⚡ Exploitability</h4>
            <p>{ai.get('exploitability','')}</p>
            <h4>🔧 Remediation</h4>
            <p>{ai.get('remediation','')}</p>
            <h4>🛡️ NIST 800-53 Controls</h4>
            <table class="nist-table"><tr><th>ID</th><th>Name</th><th>Relevance</th></tr>{nist_rows}</table>
            <h4>🐛 Likely CVEs</h4>
            <p>{cve_tags}</p>
            <p class="confidence-note"><em>⚠️ {ai.get('confidence_note','')}</em></p>
          </div>
        </div>"""

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>AI Vulnerability Triage — {target}</title>
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ font-family: 'Segoe UI', sans-serif; background: #0f1117; color: #e0e0e0; padding: 2rem; }}
  h1 {{ color: #00d4ff; margin-bottom: .25rem; }}
  .meta {{ color: #888; font-size: .9rem; margin-bottom: 2rem; }}
  table {{ width: 100%; border-collapse: collapse; margin-bottom: 2rem; background: #1a1d27; border-radius: 8px; overflow: hidden; }}
  th {{ background: #00d4ff22; color: #00d4ff; padding: .75rem 1rem; text-align: left; }}
  td {{ padding: .65rem 1rem; border-bottom: 1px solid #ffffff11; }}
  tr:last-child td {{ border-bottom: none; }}
  .badge {{ padding: .25rem .65rem; border-radius: 12px; font-size: .8rem; font-weight: bold; color: #000; }}
  .tag {{ display: inline-block; background: #00d4ff22; color: #00d4ff; padding: .15rem .5rem; border-radius: 4px; font-size: .78rem; margin: 2px; }}
  .tag.cve {{ background: #ff444422; color: #ff6666; }}
  .tag.none {{ background: #ffffff11; color: #888; }}
  .card {{ background: #1a1d27; border-radius: 10px; margin-bottom: 1.5rem; overflow: hidden; }}
  .card-header {{ padding: 1rem 1.25rem; display: flex; align-items: center; gap: 1rem; flex-wrap: wrap; background: #ffffff08; }}
  .port-label {{ font-size: 1.1rem; font-weight: bold; color: #00d4ff; }}
  .service-label {{ color: #ccc; flex: 1; }}
  .confidence {{ font-size: .85rem; color: #888; margin-left: auto; }}
  .card-body {{ padding: 1.25rem; }}
  .card-body h4 {{ color: #00d4ff; margin: 1rem 0 .4rem; font-size: .95rem; }}
  .card-body p {{ color: #ccc; line-height: 1.6; font-size: .92rem; }}
  .nist-table {{ margin: .5rem 0; font-size: .88rem; }}
  .nist-table th {{ font-size: .82rem; }}
  .confidence-note {{ color: #888 !important; font-size: .85rem !important; margin-top: .75rem; }}
  h2 {{ color: #00d4ff; margin: 2rem 0 1rem; }}
  .disclaimer {{ background: #ff880011; border: 1px solid #ff8800; border-radius: 8px; padding: 1rem; margin-top: 2rem; color: #ffaa44; font-size: .88rem; }}
</style>
</head>
<body>
<h1>🔍 AI Vulnerability Triage Report</h1>
<p class="meta">Target: <strong>{target}</strong> &nbsp;|&nbsp; Scan time: {scan_data.get('scan_time','')} &nbsp;|&nbsp; Report generated: {timestamp} &nbsp;|&nbsp; Findings: {len(findings)}</p>

<h2>Summary Table</h2>
<table>
  <tr><th>Port</th><th>Service</th><th>Risk</th><th>AI Confidence</th><th>NIST Controls</th></tr>
  {rows}
</table>

<h2>Detailed Findings</h2>
{cards}

<div class="disclaimer">
  ⚠️ <strong>Disclaimer:</strong> This report is AI-generated and intended to assist — not replace — qualified security analysts.
  All findings should be validated manually before remediation. Only use on systems you are authorized to test.
</div>
</body>
</html>"""

    with open(out_path, "w") as f:
        f.write(html)
    print(f"[+] HTML report → {out_path}")


def generate_json(scan_data: dict, findings: list, out_path: str):
    output = {
        "meta": {
            "target":    scan_data["target"],
            "scan_time": scan_data.get("scan_time", ""),
            "generated": datetime.now().isoformat(),
            "tool":      "AI Vulnerability Triage Tool"
        },
        "findings": findings
    }
    with open(out_path, "w") as f:
        json.dump(output, f, indent=2)
    print(f"[+] JSON report → {out_path}")


def generate_csv(findings: list, out_path: str):
    with open(out_path, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow([
            "Port", "Protocol", "Service", "Product", "Version",
            "Risk Level", "Confidence Score", "Exploitability",
            "Likely CVEs", "NIST Controls", "Remediation", "Analyst Summary"
        ])
        for finding in findings:
            p  = finding["port_info"]
            ai = finding["ai_analysis"]
            writer.writerow([
                p["port"], p["protocol"], p["service"], p["product"], p["version"],
                ai.get("risk_level", ""),
                ai.get("confidence_score", ""),
                ai.get("exploitability", ""),
                "; ".join(ai.get("likely_cves", [])),
                "; ".join(c["control_id"] for c in ai.get("nist_controls", [])),
                ai.get("remediation", ""),
                ai.get("analyst_summary", "")
            ])
    print(f"[+] CSV report  → {out_path}")


# ── Main ───────────────────────────────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(
        description="AI-Assisted Vulnerability Triage Tool — maps Nmap findings to NIST 800-53 controls via Claude API"
    )
    parser.add_argument("nmap_xml",  help="Path to Nmap XML output file")
    parser.add_argument("--out",     default="reports", help="Output directory (default: reports/)")
    args = parser.parse_args()

    if not os.path.exists(args.nmap_xml):
        print(f"[!] File not found: {args.nmap_xml}")
        sys.exit(1)

    os.makedirs(args.out, exist_ok=True)

    print(f"[*] Parsing Nmap XML: {args.nmap_xml}")
    scan_data = parse_nmap_xml(args.nmap_xml)
    print(f"[*] Target: {scan_data['target']} | Open ports found: {len(scan_data['ports'])}")

    if not scan_data["ports"]:
        print("[!] No open ports found. Exiting.")
        sys.exit(0)

    findings = []
    for i, port in enumerate(scan_data["ports"], 1):
        service_str = f"{port['service']} {port['product']} {port['version']}".strip()
        print(f"[{i}/{len(scan_data['ports'])}] Triaging port {port['port']}/{port['protocol']} ({service_str})...")
        ai_result = triage_finding(port)
        findings.append({"port_info": port, "ai_analysis": ai_result})
        print(f"    → Risk: {ai_result.get('risk_level','?')} | Confidence: {ai_result.get('confidence_score','?')}%")

    # build output filenames
    ts     = datetime.now().strftime("%Y%m%d_%H%M%S")
    target = scan_data["target"].replace(".", "_")
    base   = os.path.join(args.out, f"triage_{target}_{ts}")

    generate_html(scan_data, findings, f"{base}.html")
    generate_json(scan_data, findings, f"{base}.json")
    generate_csv(findings,             f"{base}.csv")

    print(f"\n✅ Triage complete — {len(findings)} finding(s) processed.")
    print(f"   Reports saved to: {args.out}/")


if __name__ == "__main__":
    main()
