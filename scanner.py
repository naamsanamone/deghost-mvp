"""
TrustLayer Affinity Scanner v3.1
================================
OS-level detection engine for hidden AI interview overlays.

Detection capabilities:
- WDA_EXCLUDEFROMCAPTURE (fully invisible to screen capture)
- WDA_MONITOR (black rectangle in screen capture)
- Window style flag analysis (WS_EX_TOPMOST, WS_EX_TRANSPARENT, etc.)
- Digital signature verification (signed vs unsigned executables)
- SHA-256 forensic hashing
- Executable path extraction
- Structured JSON evidence logging
- Real-time dashboard integration
"""

import ctypes
from ctypes import wintypes
import time
import hashlib
import os
import json
import subprocess
import urllib.request
from datetime import datetime

user32 = ctypes.windll.user32
kernel32 = ctypes.windll.kernel32
psapi = ctypes.windll.psapi

# ─── Display Affinity Constants ───
WDA_NONE = 0x00000000
WDA_MONITOR = 0x00000001              # Older flag: shows black rectangle in capture
WDA_EXCLUDEFROMCAPTURE = 0x00000011   # Modern flag: completely invisible in capture

# ─── Process Access Constants ───
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010

# ─── Window Style Flags (Extended) ───
GWL_EXSTYLE = -20
WS_EX_TOPMOST       = 0x00000008   # Always on top of all windows
WS_EX_TRANSPARENT    = 0x00000020   # Click-through (mouse passes through)
WS_EX_TOOLWINDOW     = 0x00000080   # Hidden from taskbar and Alt-Tab
WS_EX_LAYERED        = 0x00080000   # Supports per-pixel transparency
WS_EX_NOACTIVATE     = 0x08000000   # Never takes focus

# Map flag values to readable names
STYLE_FLAG_MAP = {
    WS_EX_TOPMOST:    "WS_EX_TOPMOST",
    WS_EX_TRANSPARENT: "WS_EX_TRANSPARENT",
    WS_EX_TOOLWINDOW:  "WS_EX_TOOLWINDOW",
    WS_EX_LAYERED:     "WS_EX_LAYERED",
    WS_EX_NOACTIVATE:  "WS_EX_NOACTIVATE",
}

# ─── Risk Scoring ───
RISK_SCORES = {
    "WDA_EXCLUDEFROMCAPTURE": 90,
    "WDA_MONITOR": 80,
    "WS_EX_TOPMOST": 15,
    "WS_EX_TRANSPARENT": 25,
    "WS_EX_TOOLWINDOW": 15,
    "WS_EX_LAYERED": 10,
    "WS_EX_NOACTIVATE": 10,
    "unsigned_exe": 20,
    "unknown_signer": 10,
    "no_window_title": 30,
}

# ─── Configuration ───
SERVER_URL = "http://localhost:8080/api/alert"
LOG_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "evidence_logs")
SESSION_ID = f"TL-{datetime.now().strftime('%Y%m%d-%H%M%S')}"

# Define EnumWindowsProc type
WNDENUMPROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

# Track windows/processes/executables we've already alerted on to avoid duplicates
alerted_hwnds = set()
alerted_pids = set()
alerted_exes = set()

# Whitelist safe, standard Windows background tasks that use display affinity
ignore_titles = ['Default IME', 'MSCTFIME UI', 'Program Manager']

# Known trusted signers (legitimate software that may use display affinity)
TRUSTED_SIGNERS = [
    "microsoft",
    "google",
    "zoom video communications",
    "cisco systems",       # WebEx
    "slack technologies",
    "discord",
    "nvidia",
    "intel",
    "amd",
    "adobe",
    "apple",
]

# Cache signature lookups to avoid repeated PowerShell calls
_signature_cache = {}

# Session-level evidence collection
session_events = []


# ═══════════════════════════════════════════
#  Evidence Collection Functions
# ═══════════════════════════════════════════

def get_window_title(hwnd):
    """Extract the window title text from a window handle."""
    length = user32.GetWindowTextLengthW(hwnd)
    if length > 0:
        buff = ctypes.create_unicode_buffer(length + 1)
        user32.GetWindowTextW(hwnd, buff, length + 1)
        return buff.value
    return ""

def get_process_info(hwnd):
    """Extract PID and executable path from a window handle."""
    pid = wintypes.DWORD()
    user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))

    exe_path = ""
    hProcess = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid.value)
    if hProcess:
        buffer = ctypes.create_unicode_buffer(260)
        if psapi.GetModuleFileNameExW(hProcess, 0, buffer, ctypes.sizeof(buffer) // 2):
            exe_path = buffer.value
        kernel32.CloseHandle(hProcess)

    return pid.value, exe_path

def get_file_hash(filepath):
    """Calculate SHA-256 hash of an executable file."""
    if not filepath or not os.path.exists(filepath):
        return "N/A"
    try:
        sha256_hash = hashlib.sha256()
        with open(filepath, "rb") as f:
            for byte_block in iter(lambda: f.read(4096), b""):
                sha256_hash.update(byte_block)
        return sha256_hash.hexdigest()
    except Exception:
        return "Access Denied"

def get_window_style_flags(hwnd):
    """Extract extended window style flags and return a list of detected flag names."""
    ex_style = user32.GetWindowLongW(hwnd, GWL_EXSTYLE)
    detected_flags = []
    for flag_value, flag_name in STYLE_FLAG_MAP.items():
        if ex_style & flag_value:
            detected_flags.append(flag_name)
    return detected_flags, ex_style

def get_affinity_name(affinity_value):
    """Convert affinity value to a readable name."""
    if affinity_value == WDA_EXCLUDEFROMCAPTURE:
        return "WDA_EXCLUDEFROMCAPTURE"
    elif affinity_value == WDA_MONITOR:
        return "WDA_MONITOR"
    return "WDA_NONE"


# ═══════════════════════════════════════════
#  Digital Signature Verification (P0.4)
# ═══════════════════════════════════════════

def get_digital_signature(exe_path):
    """Verify the digital signature of an executable using PowerShell.
    
    Returns a dict with:
        signed: bool - whether the exe has a valid signature
        status: str - 'Valid', 'NotSigned', 'HashMismatch', 'NotTrusted', 'Error'
        signer: str - name of the signer (e.g., 'Microsoft Corporation')
        issuer: str - certificate issuer (e.g., 'DigiCert')
        is_trusted: bool - whether the signer is in our trusted list
    """
    if not exe_path or not os.path.exists(exe_path):
        return {
            "signed": False,
            "status": "FileNotFound",
            "signer": "Unknown",
            "issuer": "Unknown",
            "is_trusted": False,
        }

    # Check cache first to avoid repeated PowerShell calls
    if exe_path in _signature_cache:
        return _signature_cache[exe_path]

    try:
        # PowerShell command to get authenticode signature details
        sq = "'"  # single quote helper for f-string
        ps_cmd = (
            f"$sig = Get-AuthenticodeSignature -LiteralPath {sq}{exe_path}{sq}; "
            f"$s = $sig.SignerCertificate; "
            f"[PSCustomObject]@{{ "
            f'  Status = $sig.Status.ToString(); '
            f'  Subject = if($s) {{ $s.Subject }} else {{ "" }}; '
            f'  Issuer = if($s) {{ $s.Issuer }} else {{ "" }} '
            f"}} | ConvertTo-Json -Compress"
        )

        result = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            timeout=5,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )

        if result.returncode == 0 and result.stdout.strip():
            data = json.loads(result.stdout.strip())
            status = data.get("Status", "Unknown")
            subject = data.get("Subject", "")
            issuer_raw = data.get("Issuer", "")

            # Extract signer common name from the Subject field
            # Subject looks like: "CN=Microsoft Corporation, O=Microsoft Corporation, ..."
            signer = "Unknown"
            if subject:
                for part in subject.split(","):
                    part = part.strip()
                    if part.upper().startswith("CN="):
                        signer = part[3:].strip()
                        break
                if signer == "Unknown" and subject:
                    signer = subject[:60]  # Fallback: use raw subject

            # Extract issuer common name
            issuer = "Unknown"
            if issuer_raw:
                for part in issuer_raw.split(","):
                    part = part.strip()
                    if part.upper().startswith("CN="):
                        issuer = part[3:].strip()
                        break

            is_signed = (status == "Valid")
            is_trusted = any(
                trusted in signer.lower()
                for trusted in TRUSTED_SIGNERS
            )

            sig_result = {
                "signed": is_signed,
                "status": status,
                "signer": signer,
                "issuer": issuer,
                "is_trusted": is_trusted,
            }
        else:
            sig_result = {
                "signed": False,
                "status": "NotSigned",
                "signer": "Unknown",
                "issuer": "Unknown",
                "is_trusted": False,
            }

    except subprocess.TimeoutExpired:
        sig_result = {
            "signed": False,
            "status": "Timeout",
            "signer": "Unknown",
            "issuer": "Unknown",
            "is_trusted": False,
        }
    except Exception:
        sig_result = {
            "signed": False,
            "status": "Error",
            "signer": "Unknown",
            "issuer": "Unknown",
            "is_trusted": False,
        }

    # Cache the result
    _signature_cache[exe_path] = sig_result
    return sig_result


def calculate_risk_score(affinity_value, style_flags, title, exe_path, signature):
    """Calculate a numeric risk score based on all detected signals."""
    score = 0

    # Display affinity score
    affinity_name = get_affinity_name(affinity_value)
    score += RISK_SCORES.get(affinity_name, 0)

    # Window style flag scores
    for flag in style_flags:
        score += RISK_SCORES.get(flag, 0)

    # No window title is suspicious
    if not title:
        score += RISK_SCORES["no_window_title"]

    # Digital signature scoring
    if not signature.get("signed", False):
        score += RISK_SCORES["unsigned_exe"]
    elif not signature.get("is_trusted", False):
        score += RISK_SCORES["unknown_signer"]

    return score

def get_risk_level(score):
    """Convert numeric score to risk level."""
    if score >= 90:
        return "Critical"
    elif score >= 61:
        return "High"
    elif score >= 31:
        return "Medium"
    return "Low"

# ═══════════════════════════════════════════
#  Evidence Logging
# ═══════════════════════════════════════════

def ensure_log_dir():
    """Create evidence log directory if it doesn't exist."""
    os.makedirs(LOG_DIR, exist_ok=True)

def save_evidence(evidence):
    """Append a single evidence record to the session's JSON Lines log file."""
    ensure_log_dir()
    log_file = os.path.join(LOG_DIR, f"{SESSION_ID}.jsonl")
    with open(log_file, "a", encoding="utf-8") as f:
        f.write(json.dumps(evidence, ensure_ascii=False) + "\n")

def save_session_summary():
    """Save a complete session summary JSON file on exit."""
    ensure_log_dir()
    summary = {
        "session_id": SESSION_ID,
        "session_start": session_start_time,
        "session_end": datetime.now().isoformat(),
        "total_alerts": len(session_events),
        "max_risk_score": max((e["risk_score"] for e in session_events), default=0),
        "overall_risk_level": get_risk_level(max((e["risk_score"] for e in session_events), default=0)),
        "events": session_events,
    }
    summary_file = os.path.join(LOG_DIR, f"{SESSION_ID}_summary.json")
    with open(summary_file, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2, ensure_ascii=False)
    print(f"\n[Evidence] Session summary saved: {summary_file}")


# ═══════════════════════════════════════════
#  Dashboard Communication
# ═══════════════════════════════════════════

def send_alert(evidence):
    """Send enriched alert to the TrustLayer dashboard server."""
    payload = json.dumps(evidence).encode('utf-8')
    try:
        req = urllib.request.Request(
            SERVER_URL,
            data=payload,
            headers={'Content-Type': 'application/json'}
        )
        urllib.request.urlopen(req, timeout=2)
    except Exception:
        pass  # Server might not be running; evidence is still saved to disk


# ═══════════════════════════════════════════
#  Core Detection Engine
# ═══════════════════════════════════════════

def check_affinity(hwnd, lparam):
    """Check each window for display affinity stealth flags."""
    affinity = wintypes.DWORD()
    success = user32.GetWindowDisplayAffinity(hwnd, ctypes.byref(affinity))

    # Detect BOTH capture-exclusion methods
    if success and affinity.value in (WDA_EXCLUDEFROMCAPTURE, WDA_MONITOR):
        title = get_window_title(hwnd)

        # Filter out safe whitelist apps
        if title in ignore_titles:
            return True

        # Collect process info early for dedup
        pid, exe_path = get_process_info(hwnd)
        file_hash = get_file_hash(exe_path)

        # Deduplicate by SHA-256 hash (bulletproof — same binary = same hash)
        # This handles multi-window AND multi-process overlays
        if file_hash and file_hash in alerted_exes:
            alerted_hwnds.add(hwnd)
            return True
        if hwnd in alerted_hwnds:
            return True

        # -- New detection: collect all evidence --
        style_flags, raw_style = get_window_style_flags(hwnd)
        affinity_name = get_affinity_name(affinity.value)
        signature = get_digital_signature(exe_path)
        risk_score = calculate_risk_score(affinity.value, style_flags, title, exe_path, signature)
        risk_level = get_risk_level(risk_score)
        timestamp = datetime.now().isoformat()

        # -- Build structured evidence record --
        evidence = {
            "timestamp": timestamp,
            "session_id": SESSION_ID,
            "alert_type": "INVISIBLE_OVERLAY",
            "window_title": title if title else "(no title)",
            "process_name": os.path.basename(exe_path) if exe_path else "Unknown",
            "exe_path": exe_path if exe_path else "Unknown",
            "pid": pid,
            "sha256": file_hash,
            "hwnd": hwnd,
            "display_affinity": affinity_name,
            "display_affinity_hex": hex(affinity.value),
            "window_style_flags": style_flags,
            "window_style_raw": hex(raw_style),
            "signature": signature,
            "risk_score": risk_score,
            "risk_level": risk_level,
        }

        # -- Save evidence to disk --
        save_evidence(evidence)
        session_events.append(evidence)

        # -- Print to terminal (ASCII-safe for Windows cp1252) --
        sig_status = signature['status']
        sig_signer = signature['signer']
        sig_trusted = 'YES' if signature['is_trusted'] else 'NO'

        print(f"\n{'='*55}")
        print(f"  [!] ALERT: INVISIBLE OVERLAY DETECTED")
        print(f"{'='*55}")
        print(f"  Timestamp:    {timestamp}")
        print(f"  Window:       '{title}'" if title else "  Window:       (no title)")
        print(f"  Process:      {os.path.basename(exe_path)}" if exe_path else "  Process:      Unknown")
        print(f"  PID:          {pid}")
        print(f"  Exe Path:     {exe_path}" if exe_path else "  Exe Path:     Unknown")
        print(f"  SHA-256:      {file_hash}")
        print(f"  HWND:         {hwnd}")
        print(f"  Stealth:      {affinity_name}")
        print(f"  Style Flags:  {', '.join(style_flags) if style_flags else 'None'}")
        print(f"  Signed:       {sig_status} | Signer: {sig_signer}")
        print(f"  Trusted:      {sig_trusted}")
        print(f"  Risk Score:   {risk_score} ({risk_level})")
        print(f"{'='*55}\n")

        # -- Send to dashboard --
        send_alert(evidence)

        # -- Mark as alerted (all dedup keys) --
        alerted_hwnds.add(hwnd)
        if file_hash:
            alerted_exes.add(file_hash)

    return True

def send_heartbeat():
    """Send heartbeat to the dashboard server so it knows the scanner is alive."""
    payload = json.dumps({
        "timestamp": datetime.now().isoformat(),
        "session_id": SESSION_ID,
        "alerts_sent": len(session_events),
    }).encode('utf-8')
    try:
        req = urllib.request.Request(
            "http://localhost:8080/api/heartbeat",
            data=payload,
            headers={'Content-Type': 'application/json'}
        )
        urllib.request.urlopen(req, timeout=2)
    except Exception:
        pass


def scan_windows():
    """Enumerate all windows and check for stealth flags."""
    cb_func = WNDENUMPROC(check_affinity)
    user32.EnumWindows(cb_func, 0)
    send_heartbeat()


# ═══════════════════════════════════════════
#  Main Entry Point
# ═══════════════════════════════════════════

if __name__ == "__main__":
    session_start_time = datetime.now().isoformat()
    ensure_log_dir()

    print("=" * 55)
    print("      TrustLayer Affinity Scanner v3.1")
    print("      + Digital Signature Verification")
    print("=" * 55)
    print(f"\n  Session:     {SESSION_ID}")
    print(f"  Evidence:    {LOG_DIR}")
    print(f"  Dashboard:   http://localhost:8080")
    print(f"  Started:     {session_start_time}")
    print(f"\n  Scanning for hidden AI overlays...\n")

    try:
        while True:
            scan_windows()
            time.sleep(2)
    except KeyboardInterrupt:
        print("\n[Scanner] Stopped by user.")
        save_session_summary()
        print(f"[Scanner] Total alerts this session: {len(session_events)}")
