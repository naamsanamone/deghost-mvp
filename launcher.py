"""
TrustLayer — Single Launcher
==============================
Starts the dashboard server + scanner in one process.
Opens the recruiter dashboard in the default browser.
"""

import sys
import os
import threading
import time
import webbrowser

# Ensure we can find our modules
if getattr(sys, 'frozen', False):
    # Running as PyInstaller bundle
    BASE_DIR = sys._MEIPASS
    DATA_DIR = os.path.dirname(sys.executable)
else:
    BASE_DIR = os.path.dirname(os.path.abspath(__file__))
    DATA_DIR = BASE_DIR

os.chdir(BASE_DIR)
sys.path.insert(0, BASE_DIR)

# Now import our modules
from server import run_server
from scanner import scan_windows, ensure_log_dir

SCAN_INTERVAL = 2  # seconds


def scanner_loop():
    """Background scanner loop."""
    ensure_log_dir()
    print(f"[SCANNER] Overlay scanner active (every {SCAN_INTERVAL}s)")
    while True:
        try:
            scan_windows()
        except Exception as e:
            print(f"[SCANNER] Error: {e}")
        time.sleep(SCAN_INTERVAL)


def main():
    PORT = 8080

    print(r"""
  ___________                  __  .____                                 
  \__    ___/______ __ _______/  |_|    |   _____  ___ __  ___________  
    |    |  \_  __ \  |  \  ___|   __\    |   \__  \<   |  |/ __ \_  __ \ 
    |    |   |  | \/  |  /\___ \|  | |    |___ / __ \\___  \  ___/|  | \/ 
    |____|   |__|  |____//____  >__| |_______ (____  / ____|\___  >__|    
                              \/             \/    \/\/         \/        
    """)

    print(f"{'='*55}")
    print(f"   TrustLayer Interview Integrity Platform v3.1")
    print(f"{'='*55}")
    print(f"\n   Dashboard:   http://localhost:{PORT}")
    print(f"   Pre-Check:   http://localhost:{PORT}/precheck")
    print(f"   PDF Report:  http://localhost:{PORT}/api/report")
    print(f"\n   Press Ctrl+C to stop.\n")

    # Start scanner in background thread
    scanner_thread = threading.Thread(target=scanner_loop, daemon=True)
    scanner_thread.start()

    # Open browser after a short delay
    def open_browser():
        time.sleep(1.5)
        webbrowser.open(f"http://localhost:{PORT}")

    browser_thread = threading.Thread(target=open_browser, daemon=True)
    browser_thread.start()

    # Start server (blocks)
    try:
        run_server(PORT)
    except KeyboardInterrupt:
        print("\n[TRUSTLAYER] Shutting down...")
        sys.exit(0)


if __name__ == '__main__':
    main()
