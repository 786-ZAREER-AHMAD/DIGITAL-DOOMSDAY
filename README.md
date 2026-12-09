# Project FIREWALL

Cybersecurity threat inspection and incident management platform powered by **FastAPI**, an interactive **Threat Defense SOC frontend**, **SQLite / Supabase** persistence, and optional **Gemini 2.5 Flash** & **VirusTotal** integrations.

## Features

- **Command Overview**: Live KPI counters, severity distribution chart, and recent incident feed.
- **Phishing Detector**: Analyzes emails/messages using Gemini AI (when configured) or a built-in social-engineering heuristic engine, and auto-logs high/critical detections.
- **URL Threat Inspector**: Checks structural URL heuristics (raw IP, `@` credential tricks, missing HTTPS, Punycode, risky TLDs, shorteners) plus optional VirusTotal & Gemini scoring.
- **Security Log Monitor**: Detects brute-force SSH login attempts, SQL injection payloads, data exfiltration / privilege anomalies, and directory traversal / XSS probes.
- **Incident Management Console**: Search, filter, create, update status (`Open`, `Investigating`, `Resolved`, `False Positive`), and delete incidents persisted in local SQLite (`firewall_incidents.db`) or Supabase.
- **AI Security Assistant**: Context-aware guidance referencing active incidents.

## Quick Start

1. Activate the virtual environment and start the server:
   ```powershell
   .\.venv\Scripts\python.exe main.py
   ```
   Or with Uvicorn directly:
   ```powershell
   .\.venv\Scripts\uvicorn.exe main:app --host 127.0.0.1 --port 8000 --reload
   ```
2. Open **http://127.0.0.1:8000/** in your browser.

## Optional API Configuration

Update `api.env` (or create `.env`) with real credentials if you want cloud AI, VirusTotal, or Supabase storage:

- `GEMINI_API_KEY`: Enables Gemini 2.5 Flash for phishing, URL, and assistant analysis. Without it, the built-in local heuristic & playbook engine is used automatically.
- `VIRUSTOTAL_API_KEY`: Enriches URL analysis with VirusTotal engine stats.
- `SUPABASE_URL` & `SUPABASE_KEY`: Stores incidents in Supabase instead of local `firewall_incidents.db` SQLite.
