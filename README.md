# AI-Assisted Vulnerability Triage Tool

A Python tool that parses Nmap scan output and uses the Claude API to classify
findings by exploitability, map results to NIST 800-53 controls, and generate
auditor-ready reports — built for security assurance workflows in regulated environments.

Part of my SOC/Pentesting home lab series.

## Features

- **AI-powered triage** — Claude API classifies each open port by risk level and exploitability
- **NIST 800-53 mapping** — each finding mapped to relevant security controls
- **CVE identification** — likely CVEs surfaced per service/version
- **Confidence scoring** — AI rates its own confidence (0–100) to support human-in-the-loop review
- **Triple output** — HTML dashboard, JSON (machine-readable), CSV (spreadsheet-ready)
- **Plain-English summaries** — analyst summaries written for non-technical audiences

## Architecture

```
Nmap XML Output
      │
      ▼
┌─────────────────────────┐
│   Nmap XML Parser       │  Extracts open ports, services, versions
└──────────┬──────────────┘
           │
           ▼
┌─────────────────────────┐
│   NIST Hint Mapper      │  Pre-maps services to likely 800-53 controls
└──────────┬──────────────┘
           │
           ▼
┌─────────────────────────┐
│   Claude API (Triage)   │  Risk level · CVEs · NIST controls
│   claude-opus-4-5       │  Remediation · Confidence score
└──────────┬──────────────┘
           │
           ▼
┌──────────────────────────────────────┐
│          Report Generator            │
│   HTML Dashboard · JSON · CSV        │
└──────────────────────────────────────┘
```

## Setup

### 1. Clone & install

```bash
git clone https://github.com/PathanZ/ai-vuln-triage.git
cd ai-vuln-triage
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

### 2. Set your Anthropic API key

```bash
export ANTHROPIC_API_KEY="your-api-key-here"
```

### 3. Run an Nmap scan and save as XML

```bash
# Safe legal test target provided by Nmap
nmap -sV -oX scan.xml scanme.nmap.org
```

## Usage

```bash
# Basic usage
python3 triage.py scan.xml

# Custom output directory
python3 triage.py scan.xml --out reports/

# Using the included sample scan
python3 triage.py sample_scans/sample.xml --out reports/
```

## Output

Reports are saved to the output directory with a timestamp:

```
reports/
  triage_45_33_32_156_20260318_210229.html   ← visual dashboard
  triage_45_33_32_156_20260318_210229.json   ← full structured data
  triage_45_33_32_156_20260318_210229.csv    ← flat summary
```

### HTML Dashboard includes:
- Summary table with risk level and NIST controls per port
- Detailed cards per finding with exploitability, remediation, CVEs
- AI confidence score and limitation notes
- Plain-English analyst summaries

### JSON structure:
```json
{
  "meta": { "target": "...", "scan_time": "...", "generated": "..." },
  "findings": [
    {
      "port_info": { "port": "22", "service": "ssh", "product": "OpenSSH", ... },
      "ai_analysis": {
        "risk_level": "High",
        "exploitability": "...",
        "likely_cves": ["CVE-2016-6210"],
        "nist_controls": [{ "control_id": "AC-17", "control_name": "Remote Access", "relevance": "..." }],
        "remediation": "...",
        "analyst_summary": "...",
        "confidence_score": 82,
        "confidence_note": "..."
      }
    }
  ]
}
```

## NIST 800-53 Controls Covered

| Service | Controls Mapped |
|---|---|
| SSH | AC-17, IA-2, SC-8 |
| HTTP/HTTPS | SC-8, SI-3, CM-7, SC-23 |
| FTP | AC-17, SC-8, CM-7 |
| MySQL/DB | AC-3, AU-9, SC-28 |
| Telnet | AC-17, IA-2, SC-8 |
| SMB | AC-3, CM-7, SI-3 |
| SMTP | SC-8, SI-8, CM-7 |
| SNMP | AC-3, CM-7, AU-12 |
| DNS | SC-20, CM-7, SI-3 |

## 🤖 AI Triage Integration

The tool uses Anthropic's Claude API with structured prompt engineering to extract
consistent JSON output across variable scan results. Each finding is sent with
service context and NIST control hints, and Claude returns a structured assessment
covering risk, CVEs, controls, and remediation. A confidence score field explicitly
surfaces AI limitations — supporting human-in-the-loop review as required in
security assurance workflows.

## Extending This Project

- Add **CVSS score lookup** via NVD API for verified CVE scoring
- Integrate **live Nmap execution** (remove need for pre-saved XML)
- Add **SARIF output** for integration with GitHub Advanced Security
- Build **CI/CD pipeline** running triage on every code push
- Add **delta reports** comparing two scans over time

## Skills Demonstrated

- Python scripting for security automation
- Anthropic Claude API integration and prompt engineering
- NIST 800-53 compliance framework knowledge
- Structured AI output evaluation and confidence scoring
- XML parsing and multi-format report generation
- Security assurance workflow design

## ⚠️ Legal Disclaimer

This tool is for **authorized testing and educational purposes only**.
Only scan targets you have explicit permission to test.
AI-generated findings must be validated by a qualified analyst before action.

---

*Part of my SOC/Pentesting home lab series.*  
*See also: [Python AutoRecon](https://github.com/PathanZ/python-autorecon) · [Threat Intel Feed Integrator](https://github.com/PathanZ/threat-intel-feed-integrator) · [Mini Home SOC](https://github.com/PathanZ/mini-home-soc)*
