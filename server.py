"""
DeGhost Dashboard Server v3.0
==============================
HTTP server that serves the recruiter dashboard, pre-check page,
and receives enriched scanner alerts with evidence logging.
"""

import http.server
import json
import os
import threading
import time
from datetime import datetime

# Safe imports - don't crash server if modules have issues
try:
    from precheck import run_full_precheck
    PRECHECK_AVAILABLE = True
except Exception as e:
    print(f"[SERVER] Warning: precheck module failed to import: {e}")
    PRECHECK_AVAILABLE = False

try:
    from report import generate_report
    REPORT_AVAILABLE = True
except Exception as e:
    print(f"[SERVER] Warning: report module failed to import: {e}")
    REPORT_AVAILABLE = False

# --- History Persistence ---
HISTORY_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "evidence_logs")
HISTORY_FILE = os.path.join(HISTORY_DIR, "alert_history.json")

def load_history():
    """Load alert history from disk on server startup."""
    if os.path.exists(HISTORY_FILE):
        try:
            with open(HISTORY_FILE, 'r', encoding='utf-8') as f:
                data = json.load(f)
                print(f"[SERVER] Loaded {len(data)} historical alerts from disk")
                return data
        except Exception as e:
            print(f"[SERVER] Warning: could not load history: {e}")
    return []

def save_history():
    """Save alert history to disk (called under lock)."""
    try:
        os.makedirs(HISTORY_DIR, exist_ok=True)
        with open(HISTORY_FILE, 'w', encoding='utf-8') as f:
            json.dump(alert_history, f, indent=2, ensure_ascii=False)
    except Exception as e:
        print(f"[SERVER] Warning: could not save history: {e}")

# --- Shared State ---
alerts = []           # Currently active threats
alert_history = load_history()  # Resolved past threats (persisted to disk)
session_start = datetime.now().isoformat()
last_heartbeat = {"timestamp": None, "alive": False, "integrity": {"score": 100, "label": "clean", "deductions": []}}
lock = threading.Lock()
alerted_exes = {}  # Server-side dedup: exe_path -> last_seen_time
DEDUP_WINDOW = 30  # seconds — allow re-detection after this window


class DeGhostHandler(http.server.SimpleHTTPRequestHandler):
    """Serves the dashboard, precheck page, and handles scanner alert API."""

    def log_request(self, code='-', size='-'):
        """Suppress HTTP access log for duplicate alert POSTs."""
        if getattr(self, '_duplicate', False):
            return  # Don't log duplicate alerts
        super().log_request(code, size)

    def do_GET(self):
        try:
            if self.path == '/':
                self.path = '/dashboard.html'
                return super().do_GET()
            elif self.path == '/precheck':
                self.path = '/precheck.html'
                return super().do_GET()
            elif self.path == '/api/alerts':
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Access-Control-Allow-Origin', '*')
                self.end_headers()
                with lock:
                    max_score = max((a.get("risk_score", 0) for a in alerts), default=0)
                    if max_score >= 90:
                        status = "critical"
                    elif max_score >= 61:
                        status = "high"
                    elif max_score >= 31:
                        status = "medium"
                    elif len(alerts) > 0:
                        status = "low"
                    else:
                        status = "clean"

                    payload = {
                        "session_start": session_start,
                        "alert_count": len(alerts),
                        "status": status,
                        "max_risk_score": max_score,
                        "alerts": alerts,
                        "alert_history": alert_history,
                        "history_count": len(alert_history),
                        "heartbeat": dict(last_heartbeat),
                    }
                self.wfile.write(json.dumps(payload).encode())
                return
            elif self.path == '/api/precheck':
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Access-Control-Allow-Origin', '*')
                self.end_headers()

                if PRECHECK_AVAILABLE:
                    print("[SERVER] Running pre-interview environment check...")
                    result = run_full_precheck(scanner_alerts=list(alerts))
                    passed = result['pass_count']
                    total = result['total_checks']
                    status = result['overall_label']
                    print(f"[SERVER] Pre-check complete: {status} ({passed}/{total} passed)")
                else:
                    result = {"error": "Precheck module not available"}

                self.wfile.write(json.dumps(result).encode())
                return
            elif self.path == '/api/report':
                if REPORT_AVAILABLE:
                    with lock:
                        # Only include alerts from THIS session (not old history)
                        session_history = [a for a in alert_history if a.get('timestamp', '') >= session_start]
                        report_alerts = list(alerts) + session_history
                    print(f"[SERVER] PDF: {len(alerts)} active + {len(session_history)} resolved this session (skipped {len(alert_history) - len(session_history)} from old sessions)")
                    pdf_bytes = generate_report(report_alerts, session_start)
                    self.send_response(200)
                    self.send_header('Content-Type', 'application/pdf')
                    self.send_header('Content-Disposition',
                        f'attachment; filename="DeGhost_Report_{datetime.now().strftime("%Y%m%d_%H%M")}.pdf"')
                    self.end_headers()
                    self.wfile.write(pdf_bytes)
                    print(f"[SERVER] PDF report generated ({len(report_alerts)} alerts)")
                else:
                    self.send_response(500)
                    self.send_header('Content-Type', 'application/json')
                    self.end_headers()
                    self.wfile.write(json.dumps({"error": "Report module not available"}).encode())
                return
            elif self.path.startswith('/evidence_logs/'):
                # Serve screenshot evidence files (BMP images)
                filepath = os.path.join(os.path.dirname(__file__), self.path.lstrip('/'))
                if os.path.isfile(filepath) and filepath.endswith('.bmp'):
                    self.send_response(200)
                    self.send_header('Content-Type', 'image/bmp')
                    self.send_header('Access-Control-Allow-Origin', '*')
                    self.end_headers()
                    with open(filepath, 'rb') as f:
                        self.wfile.write(f.read())
                else:
                    self.send_response(404)
                    self.end_headers()
                return
            else:
                return super().do_GET()
        except (ConnectionAbortedError, BrokenPipeError):
            pass

    def do_POST(self):
        if self.path == '/api/alert':
            content_length = int(self.headers.get('Content-Length', 0))
            body = self.rfile.read(content_length)
            try:
                data = json.loads(body.decode())
                if 'timestamp' not in data:
                    data['timestamp'] = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

                # Server-side dedup: one alert per exe_path+pid within time window
                exe_path = data.get('exe_path', '')
                alert_pid = data.get('pid', 0)
                now = time.time()
                with lock:
                    if exe_path and exe_path in alerted_exes:
                        last_seen, last_pid = alerted_exes[exe_path]
                        # Same exe + same PID within window = duplicate
                        # Same exe + different PID = overlay restarted → allow
                        if alert_pid == last_pid and now - last_seen < DEDUP_WINDOW:
                            self._duplicate = True
                            self.send_response(200)
                            self.send_header('Content-Type', 'application/json')
                            self.end_headers()
                            self.wfile.write(json.dumps({"status": "duplicate"}).encode())
                            return
                    if exe_path:
                        alerted_exes[exe_path] = (now, alert_pid)
                    data['id'] = len(alerts) + len(alert_history) + 1
                    data['status'] = 'active'
                    alerts.append(data)

                process = data.get('process_name', data.get('title', 'Unknown'))
                safe_process = process.encode('ascii', errors='replace').decode('ascii') if process else 'Unknown'
                risk = data.get('risk_level', 'Unknown')
                score = data.get('risk_score', '?')
                print(f"[SERVER] [!] Alert #{data['id']}: {safe_process} -- Risk: {risk} (Score: {score})")

                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(json.dumps({"status": "ok"}).encode())
            except ConnectionAbortedError:
                pass  # Scanner moved on, alert already saved
            except BrokenPipeError:
                pass  # Scanner moved on, alert already saved
            except Exception as e:
                print(f"[SERVER] [X] Error processing alert: {e}")
                try:
                    self.send_response(400)
                    self.send_header('Content-Type', 'application/json')
                    self.end_headers()
                    self.wfile.write(json.dumps({"error": str(e)}).encode())
                except Exception:
                    pass
            return

        elif self.path == '/api/heartbeat':
            content_length = int(self.headers.get('Content-Length', 0))
            body = self.rfile.read(content_length)
            try:
                data = json.loads(body.decode())
                with lock:
                    last_heartbeat['timestamp'] = data.get('timestamp', datetime.now().isoformat())
                    last_heartbeat['alive'] = True
                    # Update integrity score from scanner
                    if 'integrity' in data:
                        last_heartbeat['integrity'] = data['integrity']

                    # PID-based resolution: resolve alerts whose PID is no longer active
                    active_pids = data.get('active_pids', None)
                    if active_pids is not None and alerts:
                        still_active = []
                        for a in alerts:
                            alert_pid = a.get('pid', 0)
                            if alert_pid in active_pids:
                                still_active.append(a)
                            else:
                                a['resolved_at'] = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
                                a['status'] = 'resolved'
                                alert_history.append(a)
                                process = a.get('process_name', 'Unknown')
                                print(f"[SERVER] Alert #{a.get('id')} resolved: {process} (PID {alert_pid} no longer active)")
                        if len(still_active) != len(alerts):
                            alerts.clear()
                            alerts.extend(still_active)
                            alerted_exes.clear()
                            save_history()  # Persist resolved alerts to disk

                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(json.dumps({"status": "ok"}).encode())
            except (ConnectionAbortedError, BrokenPipeError):
                pass
            except Exception:
                pass
            return

        self.send_response(404)
        self.end_headers()

    def log_message(self, format, *args):
        if '/api/alert' in str(args) and 'POST' in str(args):
            super().log_message(format, *args)


def run_server(port=8080):
    class QuietHTTPServer(http.server.HTTPServer):
        """Suppress noisy ConnectionResetError from browser connections."""
        def handle_error(self, request, client_address):
            import sys
            exc = sys.exc_info()[1]
            if isinstance(exc, ConnectionResetError):
                pass  # Browser closed connection — harmless
            else:
                super().handle_error(request, client_address)

    server = QuietHTTPServer(('0.0.0.0', port), DeGhostHandler)
    print(f"\n{'='*55}")
    print(f"   DeGhost Dashboard Server v3.1")
    print(f"{'='*55}")
    print(f"\n   Dashboard:   http://localhost:{port}")
    print(f"   Pre-Check:   http://localhost:{port}/precheck")
    print(f"   PDF Report:  http://localhost:{port}/api/report")
    print(f"   API Alerts:  http://localhost:{port}/api/alerts")
    print(f"   Session:     {session_start}")
    print(f"\n   Waiting for scanner alerts...\n")
    server.serve_forever()

if __name__ == '__main__':
    import os, sys
    server_dir = os.path.dirname(os.path.abspath(__file__))
    os.chdir(server_dir)
    sys.path.insert(0, server_dir)
    print(f"[SERVER] Serving files from: {server_dir}")
    run_server()
