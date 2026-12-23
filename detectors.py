import pandas as pd
from sklearn.ensemble import IsolationForest

COLUMNS = ["timestamp", "src_ip", "dst_ip", "dst_port", "bytes", "user", "event", "country", "process"]
# Demo threat-intel list. Replace with a real feed for production.
BAD_IPS = {"185.220.101.4": "Tor exit / scanner", "45.155.205.9": "Brute-force botnet",
           "91.219.236.18": "Command and control server", "103.75.190.11": "Data drop server"}
HOME_COUNTRY = "IN"

def analyze(df):
    df = df[COLUMNS].copy()
    for c in ["src_ip", "dst_ip", "user", "event", "country", "process"]:
        df[c] = df[c].fillna("").astype(str)
    df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
    for c in ["dst_port", "bytes"]:
        df[c] = pd.to_numeric(df[c], errors="coerce").fillna(0)
    df = df.dropna(subset=["timestamp"]).sort_values("timestamp")
    alerts = []
    def alert(category, kind, severity, source, detail):
        alerts.append(dict(category=category, type=kind, severity=severity, source=source, detail=detail))

    for ip, g in df.groupby("src_ip"):
        if g.dst_port.nunique() >= 15:
            alert("Intrusion", "Port scan", "High", ip, f"{g.dst_port.nunique()} different ports probed")
        peak = g.set_index("timestamp").bytes.resample("1min").count().max()
        if peak >= 100:
            alert("Intrusion", "Traffic flood (DoS)", "Critical", ip, f"{peak} connections in one minute")
        failed = g[g.event == "login_failed"]
        if len(failed) >= 5:
            won = ((g.event == "login_success") & (g.timestamp >= failed.timestamp.min())).any()
            alert("Login", "Brute force then success" if won else "Brute force", "Critical" if won else "High",
                  ip, f"{len(failed)} failed logins")
        enc = g[g.event == "file_encrypt"]
        if len(enc) >= 10:
            alert("Malware", "Ransomware behaviour", "Critical", ip, f"{len(enc)} files encrypted by {enc.process.iloc[0]}")

    for (src, dst), g in df.groupby(["src_ip", "dst_ip"]):
        gaps = g.timestamp.diff().dt.total_seconds().dropna()
        if len(g) >= 8 and gaps.mean() > 30 and gaps.std() / gaps.mean() < 0.1:
            alert("Malware", "Beaconing (C2)", "High", src, f"Calls {dst} every {gaps.mean():.0f}s")
        if g.bytes.sum() >= 50_000_000:
            alert("Malware", "Data exfiltration", "Critical", src, f"{g.bytes.sum()/1e6:.0f} MB sent to {dst}")

    logins = df[df.event == "login_success"]
    for r in logins.itertuples():
        reasons = []
        if r.country != HOME_COUNTRY: reasons.append(f"from {r.country}")
        if r.timestamp.hour < 5: reasons.append(f"at {r.timestamp:%H:%M}")
        if reasons:
            alert("Login", "Suspicious login", "Medium", r.src_ip, f"User {r.user} {' '.join(reasons)}")

    anomalies = []
    if len(df) >= 50:
        feats = df[["dst_port", "bytes"]].assign(hour=df.timestamp.dt.hour)
        model = IsolationForest(contamination=0.03, random_state=42)
        flagged = df[model.fit_predict(feats) == -1]
        anomalies = [dict(time=f"{r.timestamp:%d %b %H:%M}", source=r.src_ip, port=int(r.dst_port), bytes=int(r.bytes))
                     for r in flagged.nlargest(10, "bytes").itertuples()]

    seen = set(df.src_ip) | set(df.dst_ip)
    intel = [dict(ip=ip, label=label, hits=int(((df.src_ip == ip) | (df.dst_ip == ip)).sum()))
             for ip, label in BAD_IPS.items() if ip in seen]
    for i in intel:
        alert("Threat intel", "Known bad IP", "High", i["ip"], i["label"])

    weight = {"Critical": 25, "High": 10, "Medium": 4}
    alerts.sort(key=lambda a: -weight[a["severity"]])
    traffic = df.set_index("timestamp").resample("30min").bytes.count()
    return dict(
        summary=dict(events=len(df), alerts=len(alerts), sources=int(df.src_ip.nunique()),
                     risk=min(100, sum(weight[a["severity"]] for a in alerts))),
        traffic=dict(labels=[f"{t:%H:%M}" for t in traffic.index], counts=traffic.tolist()),
        log_events=df.event.value_counts().to_dict(),
        top_sources=df.src_ip.value_counts().head(5).to_dict(),
        alerts=alerts, anomalies=anomalies, intel=intel)
