"""
TrustLayer Scanner v4.0 (Multi-Threaded Architecture)
=====================================================
OS-level detection engine for hidden AI interview overlays.

Detection layers:
  Layer 1: Event-driven window monitor (SetWinEventHook)    [P1.2]
  Layer 2: Process creation watcher (CreateToolhelp32Snapshot) [P1.3]
  Layer 3: Polling fallback (EnumWindows every 5s)           [v1.0]

Evidence collection:
- WDA_EXCLUDEFROMCAPTURE / WDA_MONITOR detection
- Window style flag analysis
- Digital signature verification
- SHA-256 forensic hashing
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
import threading
import atexit
import sys
from datetime import datetime
from capture import capture_evidence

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

# ─── Event Hook Constants (P1.2: Real-Time Detection) ───
EVENT_OBJECT_CREATE       = 0x8000   # Window/object created
EVENT_OBJECT_SHOW         = 0x8002   # Window/object shown
EVENT_OBJECT_STATECHANGE  = 0x800A   # Window state changed
WINEVENT_OUTOFCONTEXT     = 0x0000   # Callback runs in our process
OBJID_WINDOW              = 0        # The window object itself

# WinEventProc callback signature
# VOID CALLBACK WinEventProc(HWINEVENTHOOK, DWORD, HWND, LONG, LONG, DWORD, DWORD)
WinEventProcType = ctypes.WINFUNCTYPE(
    None,                    # return void
    wintypes.HANDLE,         # hWinEventHook
    wintypes.DWORD,          # event
    wintypes.HWND,           # hwnd
    wintypes.LONG,           # idObject
    wintypes.LONG,           # idChild
    wintypes.DWORD,          # dwEventThread
    wintypes.DWORD,          # dwmsEventTime
)

# Track windows/processes/executables we've already alerted on to avoid duplicates
alerted_hwnds = set()
alerted_pids = set()
alerted_exes = set()
_alert_lock = threading.Lock()  # Prevents race condition between detection threads

# Pending re-check queue: windows recently created that need WDA re-checking
# Key: hwnd, Value: (first_seen_time, detection_method)
_pending_windows = {}
_pending_lock = threading.Lock()

# ─── Process Snapshot Constants (P1.3: Process Watcher) ───
TH32CS_SNAPPROCESS = 0x00000002
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

class PROCESSENTRY32(ctypes.Structure):
    """Win32 PROCESSENTRY32 structure for process enumeration."""
    _fields_ = [
        ("dwSize",              wintypes.DWORD),
        ("cntUsage",            wintypes.DWORD),
        ("th32ProcessID",       wintypes.DWORD),
        ("th32DefaultHeapID",   ctypes.POINTER(ctypes.c_ulong)),
        ("th32ModuleID",        wintypes.DWORD),
        ("cntThreads",          wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase",      wintypes.LONG),
        ("dwFlags",             wintypes.DWORD),
        ("szExeFile",           ctypes.c_char * 260),
    ]

# Known cheat tool process names (lowercase, without .exe)
KNOWN_CHEAT_PROCESSES = {
    "parakeet", "parakeetai",
    "chiku", "chikuai",
    "copilot-overlay", "interview-copilot",
    "gs-renderer", "ghostscreen",
    "uihost",
    "screenwhisper", "codeassist",
    "interview-helper", "interviewhelper",
    "ai-overlay", "aioverlay",
    "finalround", "finalroundai",
}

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

def check_window(hwnd, detection_method="POLL_SCAN"):
    """Check a window for display affinity stealth flags.
    
    Args:
        hwnd: Window handle to check.
        detection_method: How this window was found.
            'POLL_SCAN'     - v1.0 polling fallback
            'EVENT_HOOK'    - real-time event hook (P1.2)
            'PROCESS_WATCH' - process creation watcher (P1.3)
    """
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
        # Thread-safe dedup: only the FIRST thread to detect gets to alert
        with _alert_lock:
            dedup_key = (file_hash, pid) if file_hash else None
            if dedup_key and dedup_key in alerted_exes:
                alerted_hwnds.add(hwnd)
                return True
            if hwnd in alerted_hwnds:
                return True
            # Claim this detection NOW (before slow operations)
            alerted_hwnds.add(hwnd)
            if file_hash:
                alerted_exes.add((file_hash, pid))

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
            "detection_method": detection_method,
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

        # -- Capture visual evidence (P3: Screen Capture Comparison) --
        try:
            capture_result = capture_evidence(hwnd, LOG_DIR, SESSION_ID)
            evidence["screenshot_real"] = capture_result.get("screenshot_real")
            evidence["screenshot_capture"] = capture_result.get("screenshot_capture")
            evidence["diff_percent"] = capture_result.get("diff_percent", 0.0)
            evidence["capture_success"] = capture_result.get("capture_success", False)
        except Exception as e:
            print(f"  [Capture] Error: {e}")
            evidence["capture_success"] = False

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
        print(f"  Detected By:  {detection_method}")
        if evidence.get("capture_success"):
            print(f"  Screenshot:   {evidence['screenshot_real']}")
            print(f"  Diff:         {evidence['diff_percent']}% hidden from capture")
        print(f"{'='*55}\n")

        # -- Send to dashboard --
        send_alert(evidence)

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


# ═══════════════════════════════════════════
#  Layer 1: Event-Driven Window Monitor (P1.2)
# ═══════════════════════════════════════════

def _event_callback(hWinEventHook, event, hwnd, idObject, idChild, dwEventThread, dwmsEventTime):
    """OS-level callback fired on window CREATE/SHOW/STATECHANGE.
    
    This runs inside our process (WINEVENT_OUTOFCONTEXT) on the
    thread that installed the hook. Fires within milliseconds of
    the window event -- dramatically faster than polling.
    """
    # Only care about actual windows, not child objects (menus, carets, etc.)
    if idObject != OBJID_WINDOW:
        return
    if not hwnd:
        return

    # Check immediately (may catch WDA if already set)
    try:
        check_window(hwnd, detection_method="EVENT_HOOK")
    except Exception:
        pass  # Never crash inside OS callback

    # Schedule deferred re-checks (WDA is often set AFTER window creation)
    try:
        with _pending_lock:
            if hwnd not in _pending_windows and hwnd not in alerted_hwnds:
                _pending_windows[hwnd] = (time.time(), "EVENT_HOOK")
    except Exception:
        pass


# Must keep a reference to prevent garbage collection
_win_event_proc = WinEventProcType(_event_callback)


def start_event_monitor():
    """Thread entry: Install OS-level window event hooks and run message loop.
    
    Hooks EVENT_OBJECT_CREATE through EVENT_OBJECT_STATECHANGE.
    The OS calls _event_callback whenever any window is created, shown,
    or changes state — giving us <50ms detection latency.
    """
    # Install hook for CREATE → STATECHANGE range
    hook = user32.SetWinEventHook(
        EVENT_OBJECT_CREATE,       # eventMin
        EVENT_OBJECT_STATECHANGE,  # eventMax
        0,                         # hmodWinEventProc (0 = our process)
        _win_event_proc,           # callback
        0,                         # idProcess (0 = all processes)
        0,                         # idThread (0 = all threads)
        WINEVENT_OUTOFCONTEXT      # flags
    )

    if not hook:
        print("  [Layer 1] WARNING: SetWinEventHook failed — falling back to polling only")
        return

    print("  [Layer 1] Event-driven monitor ACTIVE (<50ms detection)")

    # Run Windows message loop — required for WINEVENT_OUTOFCONTEXT hooks.
    # GetMessage blocks until a message arrives, keeping CPU usage near zero.
    msg = wintypes.MSG()
    try:
        while user32.GetMessageW(ctypes.byref(msg), 0, 0, 0) != 0:
            user32.TranslateMessage(ctypes.byref(msg))
            user32.DispatchMessageW(ctypes.byref(msg))
    finally:
        user32.UnhookWinEvent(hook)


# ═══════════════════════════════════════════
#  Layer 2: Process Creation Watcher (P1.3)
# ═══════════════════════════════════════════

def get_process_snapshot():
    """Take a snapshot of all running processes using CreateToolhelp32Snapshot.
    
    Returns:
        dict[int, str]: Mapping of PID → process name (lowercase).
    """
    processes = {}
    hSnap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if hSnap == INVALID_HANDLE_VALUE:
        return processes

    pe32 = PROCESSENTRY32()
    pe32.dwSize = ctypes.sizeof(PROCESSENTRY32)

    try:
        if kernel32.Process32First(hSnap, ctypes.byref(pe32)):
            while True:
                try:
                    name = pe32.szExeFile.decode('utf-8', errors='replace').lower()
                except Exception:
                    name = ''
                processes[pe32.th32ProcessID] = name
                if not kernel32.Process32Next(hSnap, ctypes.byref(pe32)):
                    break
    finally:
        kernel32.CloseHandle(hSnap)

    return processes


def _enumerate_process_windows(target_pid):
    """Find all windows belonging to a specific PID and check them."""
    found = []

    def _callback(hwnd, lparam):
        pid = wintypes.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        if pid.value == target_pid:
            found.append(hwnd)
        return True

    cb = WNDENUMPROC(_callback)
    user32.EnumWindows(cb, 0)

    for hwnd in found:
        try:
            check_window(hwnd, detection_method="PROCESS_WATCH")
        except Exception:
            pass
    
    # Also schedule deferred re-checks for these windows
    with _pending_lock:
        for hwnd in found:
            if hwnd not in _pending_windows and hwnd not in alerted_hwnds:
                _pending_windows[hwnd] = (time.time(), "PROCESS_WATCH")


def start_process_watcher():
    """Thread entry: Monitor for new process creation via snapshot diffing.
    
    Takes a process snapshot every 500ms and compares against the previous.
    New PIDs are checked against KNOWN_CHEAT_PROCESSES by:
      1. Process name (e.g., uihost.exe -> "uihost")
      2. Full exe path (e.g., parakeetai-desktop -> "parakeetai")
    This catches tools that disguise their process name.
    """
    WATCH_INTERVAL = 0.5  # seconds between snapshots

    # Initial snapshot — baseline of currently running processes
    known_pids = set(get_process_snapshot().keys())
    print(f"  [Layer 2] Process watcher ACTIVE (monitoring {len(known_pids)} processes)")

    while True:
        try:
            time.sleep(WATCH_INTERVAL)
            current = get_process_snapshot()
            current_pids = set(current.keys())

            # Find newly launched processes
            new_pids = current_pids - known_pids

            for pid in new_pids:
                proc_name = current.get(pid, '')
                name_base = proc_name.replace('.exe', '').strip().lower()

                # Check 1: Process name against cheat DB
                is_suspicious = any(cheat in name_base for cheat in KNOWN_CHEAT_PROCESSES)

                # Check 2: Full exe path against cheat DB (catches disguised names)
                if not is_suspicious:
                    try:
                        hProc = kernel32.OpenProcess(
                            PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid
                        )
                        if hProc:
                            buf = ctypes.create_unicode_buffer(260)
                            if psapi.GetModuleFileNameExW(hProc, 0, buf, 260):
                                path_lower = buf.value.lower()
                                is_suspicious = any(
                                    cheat in path_lower for cheat in KNOWN_CHEAT_PROCESSES
                                )
                            kernel32.CloseHandle(hProc)
                    except Exception:
                        pass

                if is_suspicious:
                    print(f"  [Layer 2] Suspicious process launched: {proc_name} (PID: {pid})")
                    # Give process a moment to create its windows
                    time.sleep(0.3)
                    _enumerate_process_windows(pid)

            # Update baseline
            known_pids = current_pids

        except Exception as e:
            print(f"  [Layer 2] Error: {e}")
            time.sleep(1)


# ═══════════════════════════════════════════
#  EnumWindows callback wrapper (for polling)
# ═══════════════════════════════════════════

def _enum_callback(hwnd, lparam):
    """EnumWindows callback — wraps check_window for polling."""
    check_window(hwnd, detection_method="POLL_SCAN")
    return True


def scan_windows():
    """Enumerate all windows and check for stealth flags."""
    cb_func = WNDENUMPROC(_enum_callback)
    user32.EnumWindows(cb_func, 0)


# ═══════════════════════════════════════════
#  Thread Entry Points
# ═══════════════════════════════════════════

POLL_INTERVAL = 5  # seconds (backup — event hooks are primary in v2.0)
RECHECK_INTERVAL = 0.5  # seconds between pending window re-checks
RECHECK_MAX_AGE = 5.0   # stop re-checking a window after 5 seconds

def recheck_loop():
    """Thread: Re-check recently created windows for delayed WDA flags.
    
    Overlay apps typically set SetWindowDisplayAffinity AFTER creating the
    window. This loop catches the WDA flag when it's eventually set,
    crediting the original detection layer (EVENT_HOOK or PROCESS_WATCH).
    """
    while True:
        try:
            time.sleep(RECHECK_INTERVAL)
            now = time.time()
            with _pending_lock:
                expired = []
                for hwnd, (first_seen, method) in list(_pending_windows.items()):
                    age = now - first_seen
                    if age > RECHECK_MAX_AGE or hwnd in alerted_hwnds:
                        expired.append(hwnd)
                        continue
                    try:
                        check_window(hwnd, detection_method=method)
                    except Exception:
                        pass
                for hwnd in expired:
                    _pending_windows.pop(hwnd, None)
        except Exception:
            time.sleep(1)


def polling_loop():
    """Thread: Polling fallback — EnumWindows scan every N seconds."""
    while True:
        try:
            scan_windows()
        except Exception as e:
            print(f"[POLL] Error: {e}")
        time.sleep(POLL_INTERVAL)


def heartbeat_loop():
    """Thread: Send heartbeat to dashboard every 2 seconds."""
    while True:
        try:
            send_heartbeat()
        except Exception:
            pass
        time.sleep(2)


# ═══════════════════════════════════════════
#  Anti-Tamper Protection (P9)
# ═══════════════════════════════════════════

# Console window constants
SW_HIDE = 0
SW_SHOW = 5

# SetConsoleCtrlHandler callback type
HandlerRoutine = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.DWORD)

# Keep reference to prevent garbage collection
_ctrl_handler_ref = None
_watchdog_proc = None


def hide_console():
    """Hide the console window (stealth mode).
    
    Candidate cannot see the scanner is running.
    Console is still there — just invisible.
    """
    hwnd = kernel32.GetConsoleWindow()
    if hwnd:
        user32.ShowWindow(hwnd, SW_HIDE)
        print("  [Stealth] Console window hidden")


def show_console():
    """Show the console window (for debugging)."""
    hwnd = kernel32.GetConsoleWindow()
    if hwnd:
        user32.ShowWindow(hwnd, SW_SHOW)


def send_death_alert():
    """Send SCANNER_KILLED alert to dashboard.
    
    Called on exit — tells the recruiter the scanner was terminated.
    Must be fast (process is dying).
    """
    try:
        alert = {
            "timestamp": datetime.now().isoformat(),
            "session_id": SESSION_ID,
            "alert_type": "SCANNER_KILLED",
            "detection_method": "EXIT_HANDLER",
            "window_title": "SCANNER TERMINATED",
            "process_name": "TrustLayer",
            "exe_path": "self",
            "pid": os.getpid(),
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
        payload = json.dumps(alert).encode("utf-8")
        req = urllib.request.Request(
            SERVER_URL,
            data=payload,
            headers={"Content-Type": "application/json"},
        )
        urllib.request.urlopen(req, timeout=2)
        print("\n  [!] DEATH ALERT sent to dashboard")
    except Exception:
        pass  # Process is dying, can't do much


def install_exit_handler():
    """Install handlers that fire when scanner is killed.
    
    Catches:
    - Ctrl+C (CTRL_C_EVENT)
    - Console close (CTRL_CLOSE_EVENT)
    - Logoff (CTRL_LOGOFF_EVENT)
    - Shutdown (CTRL_SHUTDOWN_EVENT)
    - Task Manager kill (atexit as backup)
    """
    global _ctrl_handler_ref

    def ctrl_handler(ctrl_type):
        """Windows console control handler callback."""
        # 0=Ctrl+C, 2=Close, 5=Logoff, 6=Shutdown
        if ctrl_type in (0, 2, 5, 6):
            send_death_alert()
            save_session_summary()
            return False  # Let default handler run (exit)
        return False

    _ctrl_handler_ref = HandlerRoutine(ctrl_handler)
    kernel32.SetConsoleCtrlHandler(_ctrl_handler_ref, True)

    # atexit as backup (doesn't catch Task Manager kill, but catches normal exit)
    atexit.register(send_death_alert)
    atexit.register(save_session_summary)

    print("  [P9] Exit handler installed (death alert on kill)")


def spawn_watchdog():
    """Spawn the watchdog process that monitors us.
    
    If we're killed, watchdog restarts us within 3 seconds.
    """
    global _watchdog_proc

    watchdog_script = os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "watchdog.py"
    )

    if not os.path.exists(watchdog_script):
        print("  [P9] Watchdog script not found, skipping")
        return

    stealth = "--stealth" in sys.argv
    cmd = [
        sys.executable, watchdog_script,
        str(os.getpid()),
    ]
    if stealth:
        cmd.append("--stealth")

    try:
        CREATE_NEW_PROCESS_GROUP = 0x00000200
        CREATE_NO_WINDOW = 0x08000000
        _watchdog_proc = subprocess.Popen(
            cmd,
            creationflags=CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW,
            cwd=os.path.dirname(os.path.abspath(__file__)),
        )
        print(f"  [P9] Watchdog spawned (PID: {_watchdog_proc.pid})")
    except Exception as e:
        print(f"  [P9] Failed to spawn watchdog: {e}")


def run_scanner():
    """Main entry point — starts all detection threads + anti-tamper.
    
    Detection layers:
      Layer 1: Event-driven window monitor (SetWinEventHook, <50ms)
      Layer 2: Process creation watcher (CreateToolhelp32Snapshot, 500ms)
      Layer 3: Polling fallback (EnumWindows, every 5s)
    
    Anti-tamper (P9):
      - Stealth mode (--stealth flag hides console)
      - Exit handler (sends SCANNER_KILLED alert on death)
      - Watchdog process (auto-restarts if killed)
    """
    ensure_log_dir()

    # Stealth mode: hide console if --stealth flag is passed
    stealth = "--stealth" in sys.argv

    print("=" * 55)
    print("      TrustLayer Scanner v5.0")
    print("      Multi-Threaded Detection Engine")
    print("=" * 55)
    print(f"\n  Session:     {SESSION_ID}")
    print(f"  Evidence:    {LOG_DIR}")
    print(f"  Dashboard:   http://localhost:8080")
    print(f"  Started:     {datetime.now().isoformat()}")
    print(f"  Stealth:     {'ON' if stealth else 'OFF'}")

    # Install anti-tamper protection (P9)
    install_exit_handler()
    spawn_watchdog()

    print(f"  [Heartbeat] Sending every 2s")
    print(f"  [Layer 3] Polling fallback active (every {POLL_INTERVAL}s)")

    # Start heartbeat thread
    hb_thread = threading.Thread(target=heartbeat_loop, daemon=True, name="heartbeat")
    hb_thread.start()

    # Start event-driven monitor (Layer 1 — primary detection)
    event_thread = threading.Thread(target=start_event_monitor, daemon=True, name="event_monitor")
    event_thread.start()

    # Start process creation watcher (Layer 2)
    proc_thread = threading.Thread(target=start_process_watcher, daemon=True, name="process_watcher")
    proc_thread.start()

    # Start deferred re-check loop (catches WDA flags set AFTER window creation)
    recheck_thread = threading.Thread(target=recheck_loop, daemon=True, name="recheck")
    recheck_thread.start()

    print(f"\n  Scanning for hidden AI overlays...\n")

    # Hide console LAST (so startup messages are visible briefly)
    if stealth:
        time.sleep(1)  # Let user see startup for 1 second
        hide_console()

    # Polling runs on main thread (blocks) — safety net
    polling_loop()


# ═══════════════════════════════════════════
#  Main Entry Point
# ═══════════════════════════════════════════

if __name__ == "__main__":
    try:
        run_scanner()
    except KeyboardInterrupt:
        print("\n[Scanner] Stopped by user.")
        save_session_summary()
        print(f"[Scanner] Total alerts this session: {len(session_events)}")
