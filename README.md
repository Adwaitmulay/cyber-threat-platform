# AI Cybersecurity Threat Detection Platform
FastAPI + Pandas + scikit-learn backend, Bootstrap + Chart.js dashboard.

Run: `pip install -r requirements.txt` then `uvicorn main:app --reload`

Render: Build `pip install -r requirements.txt`, Start `uvicorn main:app --host 0.0.0.0 --port $PORT`

| Feature | How it works |
|---|---|
| Network traffic monitoring | traffic chart, top sources, demo auto-refresh |
| Intrusion detection | port scan and flood rules |
| Malware behaviour classification | ransomware, beaconing, exfiltration rules |
| Suspicious login detection | brute force, foreign country, odd hour |
| Anomaly detection | Isolation Forest |
| Security log analysis | CSV upload, event counts |
| Threat intelligence | local bad-IP list |
| Automated alerts | severity alerts, optional ALERT_WEBHOOK env var (Slack/Discord) |
| SOC dashboard | risk score and all panels on one page |

Limits: analyses uploaded logs and simulated traffic (no live packet capture); intel list is a demo; no login on the dashboard.
