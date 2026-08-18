"""End-to-end API test: signup → login → create session → join → send alert → heartbeat → report"""
import urllib.request
import json

BASE = "http://localhost:9090"

def post(path, data, token=None):
    payload = json.dumps(data).encode('utf-8')
    headers = {'Content-Type': 'application/json'}
    if token:
        headers['Authorization'] = f'Bearer {token}'
    req = urllib.request.Request(f"{BASE}{path}", data=payload, headers=headers)
    try:
        resp = urllib.request.urlopen(req, timeout=5)
        return json.loads(resp.read()), resp.status
    except urllib.error.HTTPError as e:
        return json.loads(e.read()), e.code

def get(path, token=None):
    headers = {}
    if token:
        headers['Authorization'] = f'Bearer {token}'
    req = urllib.request.Request(f"{BASE}{path}", headers=headers)
    try:
        resp = urllib.request.urlopen(req, timeout=5)
        return json.loads(resp.read()), resp.status
    except urllib.error.HTTPError as e:
        return json.loads(e.read()), e.code

print("=" * 60)
print("DeGhost API — End-to-End Test")
print("=" * 60)

# 1. Signup
print("\n1. POST /auth/signup")
data, status = post("/auth/signup", {
    "email": "recruiter@test.com",
    "password": "securepass123",
    "name": "Test Recruiter",
    "org_name": "Acme Corp"
})
print(f"   Status: {status}")
print(f"   Token: {data.get('access_token', 'MISSING')[:40]}...")
token = data.get('access_token')

# 2. Login
print("\n2. POST /auth/login")
data, status = post("/auth/login", {
    "email": "recruiter@test.com",
    "password": "securepass123"
})
print(f"   Status: {status}")
token = data.get('access_token', token)

# 3. Create session
print("\n3. POST /api/v1/sessions")
data, status = post("/api/v1/sessions", {
    "candidate_name": "John Doe",
    "position": "Senior Backend Engineer",
    "platform": "zoom"
}, token=token)
print(f"   Status: {status}")
print(f"   Session Code: {data.get('code', 'MISSING')}")
print(f"   Session ID: {data.get('id', 'MISSING')}")
session_id = data.get('id')
session_code = data.get('code')

# 4. Join session (candidate)
print("\n4. POST /api/v1/sessions/join")
data, status = post("/api/v1/sessions/join", {"code": session_code})
print(f"   Status: {status}")
print(f"   Session Token: {data.get('session_token', 'MISSING')[:40]}...")
session_token = data.get('session_token')

# 5. Send alert (from scanner)
print("\n5. POST /api/v1/alerts")
data, status = post("/api/v1/alerts", {
    "timestamp": "2026-08-18T22:50:00",
    "session_id": session_id,
    "alert_type": "INVISIBLE_OVERLAY",
    "process_name": "parakeet-desktop.exe",
    "tool_name": "Parakeet AI",
    "risk_score": 200,
    "integrity_score": 70,
    "integrity_label": "warning",
    "detection_method": "PROCESS_WATCH",
    "display_affinity": "WDA_EXCLUDEFROMCAPTURE"
}, token=session_token)
print(f"   Status: {status}")
print(f"   Alert ID: {data.get('alert_id', data.get('detail', 'MISSING'))}")

# 6. Heartbeat
print("\n6. POST /api/v1/heartbeat")
data, status = post("/api/v1/heartbeat", {
    "timestamp": "2026-08-18T22:50:10",
    "session_id": session_id,
    "alerts_sent": 1,
    "active_pids": [1234],
    "integrity": {"score": 70, "label": "warning", "deductions": []}
}, token=session_token)
print(f"   Status: {status}")
print(f"   Response: {data}")

# 7. Get report
print("\n7. GET /api/v1/reports/{session_id}")
data, status = get(f"/api/v1/reports/{session_id}", token=token)
print(f"   Status: {status}")
print(f"   Integrity Score: {data.get('integrity_score', 'MISSING')}")
print(f"   Tools Detected: {data.get('tools_detected', 'MISSING')}")
print(f"   Alerts Count: {data.get('alerts_count', 'MISSING')}")

# 8. List sessions
print("\n8. GET /api/v1/sessions")
data, status = get("/api/v1/sessions", token=token)
print(f"   Status: {status}")
print(f"   Total Sessions: {data.get('total', 'MISSING')}")

print("\n" + "=" * 60)
print("✅ ALL TESTS COMPLETE")
print("=" * 60)
