"""
TrustLayer Watchdog (P9: Anti-Tamper)
======================================
Lightweight process that monitors the scanner and restarts it if killed.
Mutual monitoring: scanner watches watchdog, watchdog watches scanner.

Usage:
    python watchdog.py <parent_pid> [--exe <path>] [--stealth]
"""

import ctypes
from ctypes import wintypes
import sys
import os
import time
import subprocess

kernel32 = ctypes.windll.kernel32
user32 = ctypes.windll.user32

# Process access constants
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
SYNCHRONIZE = 0x00100000
STILL_ACTIVE = 259

# Console window constants
SW_HIDE = 0


def is_process_alive(pid):
    """Check if a process with given PID is still running."""
    handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        return False
    try:
        exit_code = wintypes.DWORD()
        kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code))
        return exit_code.value == STILL_ACTIVE
    finally:
        kernel32.CloseHandle(handle)


def hide_console():
    """Hide the watchdog's console window."""
    hwnd = kernel32.GetConsoleWindow()
    if hwnd:
        user32.ShowWindow(hwnd, SW_HIDE)


def restart_scanner(exe_path=None, stealth=False):
    """Restart the scanner process.
    
    Args:
        exe_path: Path to TrustLayer.exe or scanner.py
        stealth: Whether to pass --stealth flag
    
    Returns:
        subprocess.Popen or None
    """
    # Send death alert to dashboard FIRST
    try:
        import json
        alert = {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "session_id": "WATCHDOG",
            "alert_type": "SCANNER_KILLED",
            "detection_method": "WATCHDOG",
            "window_title": "SCANNER TERMINATED (killed via Task Manager)",
            "process_name": "TrustLayer",
            "exe_path": "self",
            "pid": 0,
            "sha256": "",
            "hwnd": 0,
            "display_affinity": "N/A",
            "display_affinity_hex": "0x0",
            "window_style_flags": [],
            "window_style_raw": "0x0",
            "signature": {"signed": True, "signer": "TrustLayer", "status": "Self", "is_trusted": True},
            "risk_score": 100,
            "risk_level": "Critical",
        }
        import urllib.request
        payload = json.dumps(alert).encode("utf-8")
        req = urllib.request.Request(
            "http://localhost:8080/api/alert",
            data=payload,
            headers={"Content-Type": "application/json"},
        )
        urllib.request.urlopen(req, timeout=2)
        print("[WATCHDOG] Death alert sent to dashboard!")
    except Exception as e:
        print(f"[WATCHDOG] Could not send death alert: {e}")

    if exe_path and os.path.exists(exe_path):
        cmd = [exe_path]
    else:
        # Default: restart scanner.py in same directory
        script_dir = os.path.dirname(os.path.abspath(__file__))
        scanner_path = os.path.join(script_dir, "scanner.py")
        if os.path.exists(scanner_path):
            cmd = [sys.executable, scanner_path]
        else:
            print("[WATCHDOG] Cannot find scanner to restart!")
            return None

    if stealth:
        cmd.append("--stealth")

    try:
        # Start with CREATE_NEW_PROCESS_GROUP so it survives our death
        CREATE_NEW_PROCESS_GROUP = 0x00000200
        proc = subprocess.Popen(
            cmd,
            creationflags=CREATE_NEW_PROCESS_GROUP,
            cwd=os.path.dirname(os.path.abspath(__file__)),
        )
        print(f"[WATCHDOG] Restarted scanner (PID: {proc.pid})")
        return proc
    except Exception as e:
        print(f"[WATCHDOG] Failed to restart: {e}")
        return None


def main():
    """Monitor parent process and restart if killed."""
    if len(sys.argv) < 2:
        print("Usage: python watchdog.py <parent_pid> [--exe <path>] [--stealth]")
        sys.exit(1)

    parent_pid = int(sys.argv[1])
    exe_path = None
    stealth = "--stealth" in sys.argv

    # Parse --exe argument
    if "--exe" in sys.argv:
        idx = sys.argv.index("--exe")
        if idx + 1 < len(sys.argv):
            exe_path = sys.argv[idx + 1]

    # Hide watchdog console if stealth
    if stealth:
        hide_console()

    print(f"[WATCHDOG] Started — monitoring PID {parent_pid}")
    print(f"[WATCHDOG] Checking every 3 seconds")

    CHECK_INTERVAL = 3  # seconds
    restart_count = 0
    MAX_RESTARTS = 10  # Give up after 10 restarts (prevent infinite loops)

    while True:
        time.sleep(CHECK_INTERVAL)

        if not is_process_alive(parent_pid):
            restart_count += 1
            print(f"\n[WATCHDOG] ⚠️  Scanner (PID {parent_pid}) was KILLED!")
            print(f"[WATCHDOG] Restart attempt {restart_count}/{MAX_RESTARTS}")

            if restart_count > MAX_RESTARTS:
                print("[WATCHDOG] Max restarts reached. Exiting.")
                break

            proc = restart_scanner(exe_path, stealth)
            if proc:
                parent_pid = proc.pid
                print(f"[WATCHDOG] Now monitoring new PID {parent_pid}")
            else:
                print("[WATCHDOG] Restart failed. Will retry...")
                time.sleep(5)


if __name__ == "__main__":
    main()
