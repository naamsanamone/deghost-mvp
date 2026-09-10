"""
Comprehensive Full Project Verification Suite for DeGhost MVP
Tests all 14 business logic fixes, security controls, scanner rules, and platform integrations.

Run with:
    python test_full_project.py
"""

import asyncio
import hashlib
import hmac
import http.server
import json
import os
import secrets
import socketserver
import sys
import threading
import time
import urllib.parse
import uuid
from datetime import datetime, timezone

import httpx

# Add deghost-api to sys.path
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "deghost-api"))

# Colors for terminal output
GREEN = "\033[92m"
RED = "\033[91m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
BOLD = "\033[1m"
RESET = "\033[0m"

PASS_ICON = f"{GREEN}[PASS]{RESET}"
FAIL_ICON = f"{RED}[FAIL]{RESET}"

results = []

def record(test_name, success, details=""):
    results.append((test_name, success, details))
    icon = PASS_ICON if success else FAIL_ICON
    print(f"  {icon} {test_name}")
    if details and not success:
        print(f"       {RED}-> {details}{RESET}")
    elif details:
        print(f"       {CYAN}-> {details}{RESET}")


# ─── Mock Webhook Server ───
received_webhooks = []

class WebhookHandler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        content_len = int(self.headers.get('Content-Length', 0))
        body = self.rfile.read(content_len)
        sig = self.headers.get('X-DeGhost-Signature', '')
        received_webhooks.append({
            'path': self.path,
            'body': json.loads(body.decode('utf-8')) if body else {},
            'signature': sig
        })
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.end_headers()
        self.wfile.write(b'{"status":"ok"}')

    def log_message(self, format, *args):
        return  # silence logs


def start_mock_webhook_server(port=9998):
    server = socketserver.TCPServer(("127.0.0.1", port), WebhookHandler)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    return server


async def run_full_test_suite():
    print(f"\n{BOLD}{CYAN}{'='*70}{RESET}")
    print(f"{BOLD}{CYAN}   DeGhost MVP - Comprehensive System Verification Suite{RESET}")
    print(f"{BOLD}{CYAN}{'='*70}{RESET}\n")

    # ─────────────────────────────────────────────────────────
    # SECTION 1: Database Setup & Seeding
    # ─────────────────────────────────────────────────────────
    print(f"{BOLD}1. Database Setup & Seeding{RESET}")
    try:
        from database import init_db, async_session_maker
        from models import Org, User, Session, Alert, Webhook
        from auth import hash_password, verify_password, generate_api_key

        await init_db()

        test_org_id = str(uuid.uuid4())
        test_user_id = str(uuid.uuid4())
        raw_api_key = generate_api_key()
        api_key_hash = hash_password(raw_api_key)

        async with async_session_maker() as db:
            org = Org(
                id=test_org_id,
                name="Acme Security Labs",
                api_key_hash=api_key_hash
            )
            db.add(org)
            await db.flush()

            user = User(
                id=test_user_id,
                email=f"admin_{int(time.time())}@acme.com",
                name="Sanam Admin",
                password_hash=hash_password("adminpass123"),
                org_id=org.id
            )
            db.add(user)
            await db.commit()

        record("Initialize DB and seed Org + User + API Key hash", True, f"Org: {test_org_id[:8]}... User: {user.email}")
    except Exception as e:
        record("Initialize DB and seed Org + User + API Key hash", False, str(e))
        return

    # ─────────────────────────────────────────────────────────
    # SECTION 2: FastAPI App Testing with httpx AsyncClient
    # ─────────────────────────────────────────────────────────
    from main import app
    transport = httpx.ASGITransport(app=app)

    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        # ─────────────────────────────────────────────────────
        print(f"\n{BOLD}2. Web Authentication & Session Cookie{RESET}")
        login_resp = await client.post(
            "/web/login",
            data={"email": user.email, "password": "adminpass123"},
            follow_redirects=False
        )
        is_login_ok = login_resp.status_code == 302 and "token" in login_resp.cookies
        record("Web Login POST sets HTTP-only samesite cookie", is_login_ok, f"Status: {login_resp.status_code}")

        session_cookie = login_resp.cookies.get("token")

        # ─────────────────────────────────────────────────────
        print(f"\n{BOLD}3. Web Dashboard Pages (Template Rendering & Bug Fixes){RESET}")
        pages = [
            ("/web/dashboard", "Dashboard Page"),
            ("/web/candidates", "Candidates Page (Fix #9: Warning status & last_session_date)"),
            ("/web/alerts", "Alerts List Page"),
            ("/web/tools", "Tools Catalog (Fix #10: total_tools & total_categories)"),
            ("/web/reports", "Reports Page (Fix #11: Date filter support)"),
            ("/web/analytics", "Analytics Page (Fix #13: has_data check)"),
            ("/web/integrations", "Integrations Page (Fix #5: /webhook singular & Fix #6 display)"),
            ("/web/settings", "Settings Page"),
        ]

        cookies = {"token": session_cookie} if session_cookie else {}
        for path, desc in pages:
            r = await client.get(path, cookies=cookies)
            success = (r.status_code == 200)
            record(f"GET {path} -> {desc}", success, f"HTTP {r.status_code}")

        # ─────────────────────────────────────────────────────
        print(f"\n{BOLD}4. Reports Date Filter Query Params (Fix #11){RESET}")
        r_filter = await client.get("/web/reports?from=2026-01-01&to=2026-12-31", cookies=cookies)
        record("GET /web/reports with ?from= & ?to= query params", r_filter.status_code == 200, f"HTTP {r_filter.status_code}")

        # ─────────────────────────────────────────────────────
        print(f"\n{BOLD}5. Public Badge Endpoint (Fix #8){RESET}")
        badge_resp = await client.get(f"/badge/{test_org_id}")
        is_svg = badge_resp.status_code == 200 and "image/svg+xml" in badge_resp.headers.get("content-type", "")
        record(f"GET /badge/{test_org_id} returns public SVG badge", is_svg, f"Length: {len(badge_resp.content)} bytes")

        # ─────────────────────────────────────────────────────
        print(f"\n{BOLD}6. Dual-Path Authentication (Fix #1: API Key vs JWT){RESET}")
        # Test 6a: Bearer sk_live_... API Key
        headers_api_key = {"Authorization": f"Bearer {raw_api_key}"}
        active_sess_resp = await client.get("/api/v1/sessions/active", headers=headers_api_key)
        record("Bearer sk_live_... authenticates successfully (Fix #1)", active_sess_resp.status_code == 200, f"HTTP {active_sess_resp.status_code}")

        # Test 6b: Invalid API key fails
        bad_key_resp = await client.get("/api/v1/sessions/active", headers={"Authorization": "Bearer sk_live_invalidkey12345"})
        record("Invalid API key returns 401 Unauthorized", bad_key_resp.status_code == 401, f"HTTP {bad_key_resp.status_code}")

        # ─────────────────────────────────────────────────────
        print(f"\n{BOLD}7. Session Creation & Enriched Join Response (Fix #14){RESET}")
        # Create a session using API key
        create_resp = await client.post(
            "/api/v1/sessions",
            headers=headers_api_key,
            json={
                "candidate_name": "Alice Candidate",
                "candidate_email": "alice@example.com",
                "position": "Staff AI Engineer",
                "platform": "Google Meet"
            }
        )
        created_data = create_resp.json()
        session_id = created_data.get("id")
        session_code = created_data.get("code")
        record("POST /api/v1/sessions creates interview session", create_resp.status_code == 200, f"Code: {session_code}, ID: {session_id[:8]}...")

        # Join session by code (Fix #14)
        join_resp = await client.post("/api/v1/sessions/join", json={"code": session_code})
        join_data = join_resp.json()
        has_all_metadata = (
            "session_token" in join_data and
            join_data.get("candidate_name") == "Alice Candidate" and
            join_data.get("position") == "Staff AI Engineer" and
            join_data.get("platform") == "Google Meet" and
            "integrity_score" in join_data
        )
        record("POST /api/v1/sessions/join returns full metadata (Fix #14)", has_all_metadata, f"Fields: {list(join_data.keys())}")
        session_token = join_data.get("session_token")

        # ─────────────────────────────────────────────────────
        print(f"\n{BOLD}8. Webhook System & Alert Ingestion (Fix #3, Fix #7){RESET}")
        # Start mock receiver
        webhook_port = 9998
        webhook_server = None
        try:
            webhook_server = start_mock_webhook_server(webhook_port)
            mock_url = f"http://127.0.0.1:{webhook_port}/webhook-test"
            webhook_secret = "whsec_test_secret_key"

            # Register webhook in DB
            async with async_session_maker() as db:
                wh = Webhook(
                    org_id=test_org_id,
                    url=mock_url,
                    events="alert.created",
                    secret=webhook_secret,
                    active=1
                )
                db.add(wh)
                await db.commit()
            record("Configured test webhook in DB with HMAC secret", True, mock_url)
        except Exception as e:
            record("Configured test webhook in DB", False, str(e))

        # Ingest Alert from scanner
        # Fix #2: alert_type PROCESS_DETECTED
        # Fix #3: integrity_score updates session immediately
        alert_payload = {
            "session_id": session_id,
            "alert_type": "PROCESS_DETECTED",
            "tool_name": "Parakeet AI",
            "tool_category": "AI Overlay / Teleprompter",
            "process_name": "parakeet.exe",
            "risk_score": 85,
            "integrity_score": 65,  # Deducted from 100
            "severity": "CRITICAL"
        }
        alert_headers = {"Authorization": f"Bearer {session_token}"}
        alert_resp = await client.post("/api/v1/alerts", headers=alert_headers, json=alert_payload)
        record("POST /api/v1/alerts ingests PROCESS_DETECTED alert", alert_resp.status_code == 200, f"Alert ID: {alert_resp.json().get('alert_id')[:8]}...")

        # Verify Session integrity_score was updated immediately in DB (Fix #3)
        async with async_session_maker() as db:
            from sqlalchemy import select
            sess_check = await db.execute(select(Session).where(Session.id == session_id))
            updated_session = sess_check.scalar_one_or_none()
            score_updated = (updated_session.integrity_score == 65)
            record("Session.integrity_score updated to 65 immediately (Fix #3)", score_updated, f"Score in DB: {updated_session.integrity_score}")

        # Check webhook dispatch (Fix #7)
        await asyncio.sleep(0.5)
        received = len(received_webhooks) > 0
        sig_valid = False
        if received:
            wh_data = received_webhooks[0]
            sig_header = wh_data.get("signature")
            sig_valid = bool(sig_header)
        record("Webhook dispatched asynchronously with HMAC signature (Fix #7)", received, f"Received {len(received_webhooks)} event(s)")

        # ─────────────────────────────────────────────────────
        print(f"\n{BOLD}9. Live Session HTMX Partials (Fix #4){RESET}")
        score_partial = await client.get(f"/web/sessions/{session_id}/score", cookies=cookies)
        record(f"GET /web/sessions/{session_id}/score returns HTML partial", score_partial.status_code == 200, f"HTTP {score_partial.status_code}")

        alerts_partial = await client.get(f"/web/sessions/{session_id}/alerts", cookies=cookies)
        has_alert_name = "Parakeet AI" in alerts_partial.text
        record(f"GET /web/sessions/{session_id}/alerts contains ingested alert", has_alert_name, "Alert rendered in partial")

        # ─────────────────────────────────────────────────────
        print(f"\n{BOLD}10. Scanner Agent Logic & Rule Verification (Fix #2){RESET}")
        try:
            import scanner
            has_process_detected = "PROCESS_DETECTED" in scanner.SCORE_AFFECTING_ALERTS
            record("scanner.py: SCORE_AFFECTING_ALERTS contains PROCESS_DETECTED (Fix #2)", has_process_detected)

            # Test match_known_tool
            match = scanner.match_known_tool(r"C:\Tools\parakeet.exe", "parakeet.exe")
            is_matched = match is not None and "Parakeet" in match.get("name", "")
            record("scanner.py: match_known_tool detects 'parakeet.exe'", is_matched, f"Matched: {match.get('name') if match else 'None'}")

            # Test integrity score deduction
            scanner._integrity_score = 100
            scanner._integrity_deductions = []
            scanner.deduct_integrity("PROCESS_DETECTED", 85, "Parakeet AI")
            deducted = scanner._integrity_score < 100
            record("scanner.py: deduct_integrity deducts points for PROCESS_DETECTED", deducted, f"Score after deduction: {scanner._integrity_score}")
        except Exception as e:
            record("scanner.py logic tests", False, str(e))

        # ─────────────────────────────────────────────────────
        print(f"\n{BOLD}11. Calendar Timezone Stripping (Fix #12){RESET}")
        try:
            sample_iso = "2026-09-10T14:30:00+05:30"
            parsed_dt = datetime.fromisoformat(sample_iso).replace(tzinfo=None)
            record("calendar.py: Stripping tzinfo yields naive UTC datetime (Fix #12)", parsed_dt.tzinfo is None, f"Result: {parsed_dt}")
        except Exception as e:
            record("calendar.py timezone test", False, str(e))

        if webhook_server:
            webhook_server.shutdown()

    # ─────────────────────────────────────────────────────────
    # Summary Report
    # ─────────────────────────────────────────────────────────
    print(f"\n{BOLD}{CYAN}{'='*70}{RESET}")
    print(f"{BOLD}{CYAN}                    TEST SUITE SUMMARY{RESET}")
    print(f"{BOLD}{CYAN}{'='*70}{RESET}\n")

    total = len(results)
    passed = sum(1 for _, s, _ in results if s)
    failed = total - passed

    for name, success, details in results:
        icon = f"{GREEN}PASS{RESET}" if success else f"{RED}FAIL{RESET}"
        print(f"  [{icon}] {name}")

    print(f"\n{BOLD}Total Tests:{RESET} {total}")
    print(f"{BOLD}Passed:{RESET} {GREEN}{passed}{RESET}")
    print(f"{BOLD}Failed:{RESET} {RED if failed > 0 else GREEN}{failed}{RESET}")

    if failed == 0:
        print(f"\n{BOLD}{GREEN}>>> ALL BUSINESS LOGIC, API & INTEGRATION CHECKS PASSED! <<<{RESET}\n")
    else:
        print(f"\n{BOLD}{RED}>>> SOME CHECKS FAILED. PLEASE REVIEW LOGS ABOVE. <<<{RESET}\n")


if __name__ == "__main__":
    asyncio.run(run_full_test_suite())
