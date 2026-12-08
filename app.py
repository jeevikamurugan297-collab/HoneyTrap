import random
import sqlite3
from datetime import datetime
from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

app = FastAPI(title="HoneyTrap Live | Deception Honeypot & SOC Telemetry")
DB_NAME = "honeytrap.db"

SAMPLE_PROFILES = [
    {
        "ip": "185.220.101.42",
        "region": "Frankfurt, DE",
        "service": "SSH-22",
        "payload": "user=root pass=123456",
        "ttp": "Brute Force",
        "mitre": "Credential Access (TA0006)",
    },
    {
        "ip": "45.155.205.99",
        "region": "Amsterdam, NL",
        "service": "Admin-Portal",
        "payload": "GET /wp-login.php",
        "ttp": "Credential Stuffing",
        "mitre": "Credential Access (TA0006)",
    },
    {
        "ip": "103.21.244.18",
        "region": "Singapore, SG",
        "service": "Fake-Env-Bucket",
        "payload": "GET /.env",
        "ttp": "Recon & Secret Probe",
        "mitre": "Discovery (TA0007)",
    },
    {
        "ip": "198.51.100.77",
        "region": "Mumbai, IN",
        "service": "DB-Auth",
        "payload": "AUTH admin / Admin@123",
        "ttp": "Unauthorized Access",
        "mitre": "Initial Access (TA0001)",
    },
]


def get_db():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    try:
        with conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS trap_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    source_ip TEXT,
                    region TEXT,
                    service TEXT,
                    ttp TEXT,
                    mitre TEXT,
                    payload TEXT,
                    status TEXT,
                    detected_at TEXT
                )
            """)
    finally:
        conn.close()


init_db()


class TrapEventIn(BaseModel):
    source_ip: str = ""
    region: str = ""
    service: str = "SSH-22"
    ttp: str = ""
    payload: str = ""


class StatusIn(BaseModel):
    status: str


def classify_event(service: str, payload: str, fallback_ttp: str):
    text = f"{service} {payload}".lower()
    if "pass=" in text or "ssh" in text or "brute" in text:
        return "Brute Force", "Credential Access (TA0006)"
    if ".env" in text or "config" in text or "git" in text or "bucket" in text:
        return "Recon & Secret Probe", "Discovery (TA0007)"
    if "login" in text or "admin" in text:
        return "Credential Stuffing", "Credential Access (TA0006)"
    return (fallback_ttp or "Unauthorized Probe"), "Initial Access (TA0001)"


@app.post("/api/events")
def record_event(ev: TrapEventIn):
    pick = random.choice(SAMPLE_PROFILES)
    ip = ev.source_ip.strip() or pick["ip"]
    region = ev.region.strip() or pick["region"]
    service = ev.service.strip() or pick["service"]
    payload = ev.payload.strip() or pick["payload"]
    ttp, mitre = classify_event(service, payload, ev.ttp.strip() or pick["ttp"])
    detected_at = datetime.now().strftime("%d %b %Y, %I:%M:%S %p")

    conn = get_db()
    try:
        with conn:
            cur = conn.execute(
                """
                INSERT INTO trap_events (source_ip, region, service, ttp, mitre, payload, status, detected_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
                (ip, region, service, ttp, mitre, payload, "New Alert", detected_at),
            )
            eid = cur.lastrowid
    finally:
        conn.close()

    return {
        "id": eid,
        "source_ip": ip,
        "region": region,
        "service": service,
        "ttp": ttp,
        "mitre": mitre,
        "payload": payload,
        "status": "New Alert",
        "detected_at": detected_at,
    }


@app.post("/api/simulate")
def simulate_burst(count: int = 4):
    created = []
    for _ in range(max(1, min(count, 10))):
        pick = random.choice(SAMPLE_PROFILES)
        ip_parts = pick["ip"].split(".")
        ip_parts[-1] = str(random.randint(10, 240))
        created.append(
            record_event(
                TrapEventIn(
                    source_ip=".".join(ip_parts),
                    region=pick["region"],
                    service=pick["service"],
                    ttp=pick["ttp"],
                    payload=pick["payload"],
                )
            )
        )
    return {"inserted": len(created), "events": created}


@app.get("/api/events")
def list_events(service: str = "ALL"):
    conn = get_db()
    try:
        if service and service != "ALL":
            rows = conn.execute(
                "SELECT * FROM trap_events WHERE service = ? ORDER BY id DESC LIMIT 50",
                (service,),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM trap_events ORDER BY id DESC LIMIT 50"
            ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


@app.patch("/api/events/{event_id}")
def update_status(event_id: int, body: StatusIn):
    conn = get_db()
    try:
        with conn:
            conn.execute(
                "UPDATE trap_events SET status = ? WHERE id = ?",
                (body.status, event_id),
            )
    finally:
        conn.close()
    return {"message": "Status updated"}


@app.get("/", response_class=HTMLResponse)
def home():
    return """
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>HoneyTrap Live | Deception Honeypot & SOC Telemetry</title>
<style>
  :root {
    --bg: #070b10;
    --card: #101722;
    --border: #1d2b3d;
    --emerald: #10b981;
    --blue: #3b82f6;
    --orange: #f97316;
    --text: #f1f5f9;
    --muted: #94a3b8;
  }
  * { box-sizing: border-box; font-family: 'Segoe UI', system-ui, sans-serif; }
  body { margin: 0; background: var(--bg); color: var(--text); }
  header {
    background: linear-gradient(90deg, #0b1324, #064e3b);
    padding: 18px 28px;
    border-bottom: 1px solid var(--border);
    display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px;
  }
  header h1 { margin: 0; font-size: 1.35rem; }
  header span { color: var(--emerald); }
  .container { max-width: 1160px; margin: 24px auto; padding: 0 18px; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 18px; }
  .card {
    background: var(--card); border: 1px solid var(--border); border-radius: 12px;
    padding: 20px; margin-bottom: 18px;
  }
  label { display: block; font-size: 0.86rem; color: var(--muted); margin: 10px 0 5px; }
  input, select {
    width: 100%; padding: 9px 12px; border-radius: 8px;
    border: 1px solid var(--border); background: #090e15; color: var(--text);
  }
  .btn {
    background: var(--emerald); color: #051810; border: none; padding: 10px 16px;
    border-radius: 8px; font-weight: 700; cursor: pointer; margin-top: 12px;
  }
  .btn-orange {
    background: var(--orange); color: #190900; border: none; padding: 10px 16px;
    border-radius: 8px; font-weight: 700; cursor: pointer; margin-top: 12px; margin-left: 8px;
  }
  .kpi { font-size: 1.8rem; font-weight: 800; color: var(--emerald); }
  .region-pill {
    display: inline-block; background: #0c1522; border: 1px solid var(--border);
    padding: 6px 10px; border-radius: 8px; margin: 4px 6px 4px 0; font-size: 0.84rem;
  }
  .mitre-tag {
    display: inline-block; background: rgba(59, 130, 246, 0.16); color: #60a5fa;
    padding: 3px 8px; border-radius: 6px; font-size: 0.78rem; font-weight: 600;
  }
  table { width: 100%; border-collapse: collapse; }
  th, td { text-align: left; padding: 10px; border-bottom: 1px solid var(--border); font-size: 0.87rem; }
  th { color: var(--muted); }
  code { color: #34d399; font-size: 0.82rem; }
</style>
</head>
<body>
<header>
  <h1>Honey<span>Trap</span> Live &mdash; Deception Honeypot &amp; SOC Telemetry</h1>
  <small style="color:#a7f3d0;">MITRE ATT&amp;CK Mapped Blue Team Feed</small>
</header>

<div class="container">
  <div class="grid">
    <div class="card">
      <h2 style="margin-top:0;">Trigger Decoy Trap Event</h2>
      <label>Decoy Service</label>
      <select id="service">
        <option value="SSH-22">SSH-22</option>
        <option value="Admin-Portal">Admin-Portal</option>
        <option value="Fake-Env-Bucket">Fake-Env-Bucket</option>
        <option value="DB-Auth">DB-Auth</option>
      </select>
      <label>Source IP (leave blank for sample attacker IP)</label>
      <input id="ip" placeholder="e.g., 185.220.101.42" />
      <label>Origin Region</label>
      <input id="region" placeholder="e.g., Mumbai, IN" />
      <label>Probe Payload / Attempt</label>
      <input id="payload" placeholder="e.g., GET /.env or user=root pass=123456" />
      <div>
        <button class="btn" onclick="logEvent()">Log Trap Hit</button>
        <button class="btn-orange" onclick="simulateBurst()">Simulate 4-Event Burst</button>
      </div>
    </div>

    <div class="card">
      <h2 style="margin-top:0;">SOC Attacker Snapshot</h2>
      <div style="display:flex; gap:30px; flex-wrap:wrap;">
        <div>
          <div style="color:var(--muted); font-size:0.84rem;">Total Trap Hits</div>
          <div class="kpi" id="totalHits">0</div>
        </div>
        <div>
          <div style="color:var(--muted); font-size:0.84rem;">Unique Source IPs</div>
          <div class="kpi" id="uniqueIps" style="color:var(--blue);">0</div>
        </div>
        <div>
          <div style="color:var(--muted); font-size:0.84rem;">Open Alerts</div>
          <div class="kpi" id="openAlerts" style="color:var(--orange);">0</div>
        </div>
      </div>
      <div style="margin-top:16px;">
        <div style="color:var(--muted); font-size:0.84rem; margin-bottom:6px;">Active Origin Regions</div>
        <div id="regionList"><span style="color:var(--muted);">No events recorded yet.</span></div>
      </div>
    </div>
  </div>

  <div class="card">
    <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:10px; margin-bottom:12px;">
      <h2 style="margin:0;">Live Honeypot Event Log (SQLite)</h2>
      <div style="width:220px;">
        <select id="filterService" onchange="loadEvents()">
          <option value="ALL">All Decoy Services</option>
          <option value="SSH-22">SSH-22</option>
          <option value="Admin-Portal">Admin-Portal</option>
          <option value="Fake-Env-Bucket">Fake-Env-Bucket</option>
          <option value="DB-Auth">DB-Auth</option>
        </select>
      </div>
    </div>
    <table>
      <thead>
        <tr>
          <th>Source IP</th>
          <th>Region</th>
          <th>Decoy</th>
          <th>TTP &amp; MITRE ATT&amp;CK</th>
          <th>Payload</th>
          <th>Time</th>
          <th>Triage Status</th>
        </tr>
      </thead>
      <tbody id="eventsBody"></tbody>
    </table>
  </div>
</div>

<script>
async function logEvent() {
  await fetch('/api/events', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      service: document.getElementById('service').value,
      source_ip: document.getElementById('ip').value,
      region: document.getElementById('region').value,
      payload: document.getElementById('payload').value
    })
  });
  loadEvents();
}

async function simulateBurst() {
  await fetch('/api/simulate?count=4', { method: 'POST' });
  loadEvents();
}

async function updateStatus(id, status) {
  await fetch('/api/events/' + id, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ status })
  });
  loadEvents();
}

async function loadEvents() {
  const filter = document.getElementById('filterService').value;
  const res = await fetch('/api/events?service=' + encodeURIComponent(filter));
  const rows = await res.json();

  document.getElementById('totalHits').textContent = rows.length;
  document.getElementById('uniqueIps').textContent = new Set(rows.map(r => r.source_ip)).size;
  document.getElementById('openAlerts').textContent = rows.filter(r => r.status === 'New Alert').length;

  const regionCounts = {};
  rows.forEach(r => { regionCounts[r.region] = (regionCounts[r.region] || 0) + 1; });
  const regionBox = document.getElementById('regionList');
  const regions = Object.entries(regionCounts);
  regionBox.innerHTML = regions.length
    ? regions.map(([reg, cnt]) => `<span class="region-pill">${reg}: <strong>${cnt}</strong></span>`).join('')
    : '<span style="color:var(--muted);">No events recorded yet.</span>';

  const tbody = document.getElementById('eventsBody');
  if (!rows.length) {
    tbody.innerHTML = '<tr><td colspan="7" style="color:var(--muted);">No trap events yet. Click "Simulate 4-Event Burst" to test the SOC feed.</td></tr>';
    return;
  }

  tbody.innerHTML = rows.map(r => `
    <tr>
      <td><strong>${r.source_ip}</strong></td>
      <td>${r.region}</td>
      <td>${r.service}</td>
      <td><div><strong>${r.ttp}</strong></div><span class="mitre-tag">${r.mitre}</span></td>
      <td><code>${r.payload}</code></td>
      <td>${r.detected_at}</td>
      <td>
        <select onchange="updateStatus(${r.id}, this.value)">
          ${['New Alert', 'Investigating', 'Contained'].map(s =>
            `<option value="${s}" ${r.status === s ? 'selected' : ''}>${s}</option>`
          ).join('')}
        </select>
      </td>
    </tr>
  `).join('');
}

loadEvents();
</script>
</body>
</html>
"""