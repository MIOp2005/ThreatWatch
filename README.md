# ThreatWatch — Mini SOC Dashboard

ThreatWatch is a lightweight Security Operations Center (SOC) dashboard built with Python, Flask, SQLite, HTML, CSS and JavaScript.

## Features
- Upload and parse authentication and web-server logs.
- Detect repeated failed logins, brute-force patterns, SQL injection indicators and path traversal attempts.
- Assign severity levels and review security events.
- Track incidents as Open, Investigating or Resolved.
- View event summaries and severity charts.
- Generate sample events for a quick demonstration.

## Requirements
- Python 3.9+
- pip

## Run locally
```bash
python -m venv .venv
# Windows:
.venv\Scripts\activate
# macOS/Linux:
source .venv/bin/activate
pip install -r requirements.txt
python app.py
```
Open http://127.0.0.1:5000 in your browser.

## Demo
Use **Load demo events** in the dashboard, or upload a plain-text log file. The included `data/sample_logs.txt` contains sample authentication and web requests.

## Safety
This project is intended for defensive learning and local log analysis. Detection is heuristic and should not be treated as a replacement for a production SIEM or incident-response process.
