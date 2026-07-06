"""
TrustLayer — Sales Demo Mode
===============================
Sends realistic simulated detections to the dashboard server
for investor demos, sales presentations, and trade shows.

Usage:
    python demo.py              # Run full demo sequence
    python demo.py --fast       # Fast mode (1s between alerts)
    python demo.py --instant    # All alerts at once
"""

import json
import urllib.request
import time
import sys
import random
from datetime import datetime

SERVER_URL = "http://localhost:8080/api/alert"

# ─── Realistic Demo Threat Database ───
DEMO_THREATS = [
    {
        "name": "Parakeet AI",
        "process_name": "\u2800.exe",
        "exe_path": r"C:\Users\Candidate\AppData\Local\Programs\parakeetai-desktop\\.exe",
        "sha256": "9fdc2339cbd9980d8e294eab4ad47a60eae2ba20333966a8970740f4766d78c1",
        "window_title": "pmodule",
        "display_affinity": "WDA_EXCLUDEFROMCAPTURE",
        "display_affinity_hex": "0x11",
        "window_style_flags": ["WS_EX_TOPMOST", "WS_EX_TRANSPARENT", "WS_EX_LAYERED"],
        "signature": {"status": "Valid", "signer": "PARAKEETAI d.o.o.", "signed": True, "is_trusted": False},
        "risk_score": 150,
        "risk_level": "Critical",
        "reason": "Invisible AI overlay — screen-capture evasion",
    },
    {
        "name": "Chiku AI (uihost)",
        "process_name": "uihost.exe",
        "exe_path": r"C:\Users\Candidate\AppData\Local\Programs\uihost\uihost.exe",
        "sha256": "bab98e910ac4905a2c56bbd3c79a8028b0ca9ed649a1943ff9fc01adde1e772c",
        "window_title": "uihost",
        "display_affinity": "WDA_EXCLUDEFROMCAPTURE",
        "display_affinity_hex": "0x11",
        "window_style_flags": ["WS_EX_TOPMOST", "WS_EX_TRANSPARENT", "WS_EX_LAYERED"],
        "signature": {"status": "NotSigned", "signer": "Unknown", "signed": False, "is_trusted": False},
        "risk_score": 160,
        "risk_level": "Critical",
        "reason": "Unsigned invisible overlay — high risk",
    },
    {
        "name": "Interview Copilot",
        "process_name": "copilot-overlay.exe",
        "exe_path": r"C:\Users\Candidate\AppData\Local\Programs\interview-copilot\copilot-overlay.exe",
        "sha256": "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2",
        "window_title": "(no title)",
        "display_affinity": "WDA_EXCLUDEFROMCAPTURE",
        "display_affinity_hex": "0x11",
        "window_style_flags": ["WS_EX_TOPMOST", "WS_EX_TRANSPARENT", "WS_EX_LAYERED", "WS_EX_TOOLWINDOW"],
        "signature": {"status": "Valid", "signer": "Interview Copilot Inc.", "signed": True, "is_trusted": False},
        "risk_score": 145,
        "risk_level": "Critical",
        "reason": "AI answer overlay with capture evasion",
    },
    {
        "name": "Ghost Screen",
        "process_name": "gs-renderer.exe",
        "exe_path": r"C:\Users\Candidate\AppData\Roaming\ghostscreen\gs-renderer.exe",
        "sha256": "f0e1d2c3b4a5f6e7d8c9b0a1f2e3d4c5b6a7f8e9d0c1b2a3f4e5d6c7b8a9f0e1",
        "window_title": "",
        "display_affinity": "WDA_MONITOR",
        "display_affinity_hex": "0x1",
        "window_style_flags": ["WS_EX_TOPMOST", "WS_EX_TRANSPARENT", "WS_EX_LAYERED", "WS_EX_NOACTIVATE"],
        "signature": {"status": "NotSigned", "signer": "Unknown", "signed": False, "is_trusted": False},
        "risk_score": 170,
        "risk_level": "Critical",
        "reason": "Unsigned ghost overlay — WDA_MONITOR stealth",
    },
]


def send_demo_alert(threat):
    """Send a single demo alert to the server."""
    evidence = {
        "timestamp": datetime.now().isoformat(),
        "session_id": f"DEMO-{datetime.now().strftime('%Y%m%d')}",
        "alert_type": "INVISIBLE_OVERLAY",
        "detection_method": random.choice(["EVENT_HOOK", "EVENT_HOOK", "PROCESS_WATCH"]),
        "window_title": threat["window_title"],
        "process_name": threat["process_name"],
        "exe_path": threat["exe_path"],
        "pid": random.randint(1000, 30000),
        "sha256": threat["sha256"],
        "hwnd": random.randint(1000000, 20000000),
        "display_affinity": threat["display_affinity"],
        "display_affinity_hex": threat["display_affinity_hex"],
        "window_style_flags": threat["window_style_flags"],
        "window_style_raw": "0x80000",
        "signature": threat["signature"],
        "risk_score": threat["risk_score"],
        "risk_level": threat["risk_level"],
    }

    payload = json.dumps(evidence).encode('utf-8')
    try:
        req = urllib.request.Request(
            SERVER_URL,
            data=payload,
            headers={'Content-Type': 'application/json'}
        )
        urllib.request.urlopen(req, timeout=5)
        return True
    except Exception as e:
        print(f"  [!] Failed to send: {e}")
        return False


def run_demo(mode="normal"):
    """Run the demo sequence."""
    if mode == "instant":
        delay = 0
    elif mode == "fast":
        delay = 1
    else:
        delay = 4  # Dramatic pause for presentations

    print(r"""
  ___________                  __  .____                                 
  \__    ___/______ __ _______/  |_|    |   _____  ___ __  ___________  
    |    |  \_  __ \  |  \  ___|   __\    |   \__  \<   |  |/ __ \_  __ \ 
    |    |   |  | \/  |  /\___ \|  | |    |___ / __ \\___  \  ___/|  | \/ 
    |____|   |__|  |____//____  >__| |_______ (____  / ____|\___  >__|    
                              \/             \/    \/\/         \/        
    """)

    print(f"{'='*55}")
    print(f"   SALES DEMO MODE")
    print(f"{'='*55}")
    print(f"\n   Mode:     {mode.upper()}")
    print(f"   Threats:  {len(DEMO_THREATS)} simulated detections")
    print(f"   Server:   {SERVER_URL}")
    print(f"\n   Open dashboard: http://localhost:8080")
    print(f"\n{'='*55}\n")

    if mode == "normal":
        print("   [*] Starting demo in 3 seconds...")
        print("       (Open the dashboard now!)\n")
        time.sleep(3)

    for i, threat in enumerate(DEMO_THREATS):
        safe_name = threat['process_name'].encode('ascii', errors='replace').decode('ascii')
        print(f"   [{i+1}/{len(DEMO_THREATS)}] Injecting: {threat['name']}")
        print(f"       Process:  {safe_name}")
        print(f"       Risk:     {threat['risk_level']} (Score: {threat['risk_score']})")
        print(f"       Stealth:  {threat['display_affinity']}")

        if send_demo_alert(threat):
            sig = threat['signature']
            print(f"       Signed:   {sig['status']} | Signer: {sig['signer']}")
            print(f"       \033[91m>>> ALERT SENT TO DASHBOARD <<<\033[0m")
        print()

        if delay > 0 and i < len(DEMO_THREATS) - 1:
            time.sleep(delay)

    print(f"{'='*55}")
    print(f"   Demo complete! {len(DEMO_THREATS)} threats injected.")
    print(f"   Dashboard: http://localhost:8080")
    print(f"   Download PDF report from the dashboard.")
    print(f"{'='*55}\n")


if __name__ == '__main__':
    mode = "normal"
    if "--fast" in sys.argv:
        mode = "fast"
    elif "--instant" in sys.argv:
        mode = "instant"

    try:
        # Quick server connectivity check
        urllib.request.urlopen("http://localhost:8080/api/alerts", timeout=3)
    except Exception:
        print("\n  [!] ERROR: Server not running on port 8080!")
        print("      Start the server first:")
        print("        python server.py")
        print("      or:")
        print("        TrustLayer.exe\n")
        sys.exit(1)

    run_demo(mode)
