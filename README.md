# HoneyTrap Live

**Deception Honeypot & SOC Telemetry Dashboard** built with Python, FastAPI, and SQLite.

**Live Demo:** https://honeytrap-live.onrender.com

## Features
- **Decoy Service Traps:** Captures simulated or webhook intrusion probes across decoy targets (`SSH-22`, `Admin-Portal`, `Fake-Env-Bucket`, `DB-Auth`).
- **MITRE ATT&CK Tactic Tagging:** Classifies decoy interactions into SOC-aligned tactics (`Credential Access`, `Discovery`, `Initial Access`).
- **Attacker Telemetry & Triage:** Persists source IPs, regions, payloads, and analyst triage states (`New Alert`, `Investigating`, `Contained`) in SQLite (`honeytrap.db`).

## Run Locally
```bash
pip install -r requirements.txt
uvicorn app:app --reload --port 8083

