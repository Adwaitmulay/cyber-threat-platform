import io, os, json, random, urllib.request
from datetime import datetime, timedelta
import pandas as pd
from fastapi import FastAPI, UploadFile, File, HTTPException
from fastapi.responses import FileResponse
from detectors import analyze, COLUMNS

app = FastAPI(title="AI Cybersecurity Threat Detection Platform")
BASE = os.path.dirname(os.path.abspath(__file__))

def sample(n=400):
    r, now = random.Random(), (datetime.utcnow() + timedelta(hours=5, minutes=30)).replace(microsecond=0)
    rows = []
    def add(src, port=443, size=None, user="", event="connection", country="IN", proc="", dst="10.0.0.5", mins=None):
        t = now - timedelta(minutes=r.randint(0, 600) if mins is None else mins)
        rows.append(dict(zip(COLUMNS, [t.isoformat(), src, dst, port, size or r.randint(200, 6000), user, event, country, proc])))
    for _ in range(n):
        u = r.choice(["asha", "ravi", "neha", "omkar"])
        add(f"10.0.1.{r.randint(2,30)}", r.choice([80, 443, 53, 22]), user=u,
            event=r.choice(["connection"]*6 + ["login_success"]))
    for p in range(20, 45): add("185.220.101.4", p, country="RU", mins=15)
    for _ in range(12): add("45.155.205.9", 22, user="admin", event="login_failed", country="CN", mins=9)
    add("45.155.205.9", 22, user="admin", event="login_success", country="CN", mins=8)
    for _ in range(15): add("10.0.1.17", 445, event="file_encrypt", proc="locky.exe", mins=5)
    for i in range(12): add("10.0.1.22", 8443, 512, proc="updater.exe", dst="91.219.236.18", mins=i*5)
    add("10.0.1.9", 443, 95_000_000, user="ravi", proc="rclone.exe", dst="103.75.190.11", mins=3)
    df = pd.DataFrame(rows); df.loc[(df.event == "login_success") & (df.user != "admin") & (df.timestamp.str[11:13] < "05"), "event"] = "connection"; return df

def respond(df):
    result = analyze(df)
    hook = os.getenv("ALERT_WEBHOOK")
    high = [a for a in result["alerts"] if a["severity"] == "Critical"]
    if hook and high:
        try:
            text = "\n".join(f'{a["type"]}: {a["source"]}' for a in high)
            body = json.dumps({"text": text, "content": text[:1900]}).encode()
            urllib.request.urlopen(urllib.request.Request(hook, body, {"Content-Type": "application/json"}), timeout=5)
        except Exception as e:
            print("Webhook failed:", e)
    return result

@app.get("/")
def home():
    return FileResponse(os.path.join(BASE, "static", "index.html"))

@app.get("/api/demo")
def demo():
    return respond(sample())

@app.get("/api/sample.csv")
def sample_csv():
    path = "/tmp/sample_logs.csv"
    sample().to_csv(path, index=False)
    return FileResponse(path, filename="sample_logs.csv")

@app.post("/api/upload")
async def upload(file: UploadFile = File(...)):
    raw = await file.read(5_000_001)
    if len(raw) > 5_000_000:
        raise HTTPException(400, "File is over 5 MB.")
    try:
        df = pd.read_csv(io.BytesIO(raw))
    except Exception:
        raise HTTPException(400, "Could not read this file as CSV.")
    missing = [c for c in COLUMNS if c not in df.columns]
    if missing or df.empty:
        raise HTTPException(400, f"Missing columns or no rows: {', '.join(missing)}")
    return respond(df)
