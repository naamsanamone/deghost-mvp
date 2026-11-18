"""
DeGhost Scanner v4.0 (Multi-Threaded Architecture)
==================================================
OS-level detection engine for hidden AI interview overlays.

Detection layers:
  Layer 1: Event-driven window monitor (SetWinEventHook)    [P1.2]
  Layer 2: Process creation watcher — overlay tools only [P1.3]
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
import sys
import hashlib
import os
import json
import subprocess
import urllib.request
import threading
from datetime import datetime
from capture import capture_evidence

# Ensure unbuffered / line-buffered stdout for real-time console and redirection logging
if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(line_buffering=True)
    except Exception:
        pass
if hasattr(sys.stderr, "reconfigure"):
    try:
        sys.stderr.reconfigure(line_buffering=True)
    except Exception:
        pass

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
# Cloud API (production) or local dashboard (dev)
CLOUD_API_URL = os.environ.get("DEGHOST_API", "https://deghost-mvp.onrender.com")
LOCAL_DASHBOARD_URL = "http://localhost:8080"
if getattr(sys, "frozen", False):
    _APP_BASE = os.path.dirname(sys.executable)
else:
    _APP_BASE = os.path.dirname(os.path.abspath(__file__))
LOG_DIR = os.path.join(_APP_BASE, "evidence_logs")
SESSION_ID = f"DG-{datetime.now().strftime('%Y%m%d-%H%M%S')}"

def _debug_log(msg):
    """Write debug message to log file in temp directory."""
    try:
        import tempfile
        log_path = os.path.join(tempfile.gettempdir(), "deghost-scanner-debug.log")
        with open(log_path, "a", encoding="utf-8") as f:
            f.write(f"{datetime.now().isoformat()} {msg}\n")
    except:
        pass


# Cloud session state (set after joining via session code)
CLOUD_SESSION_ID = None    # UUID from cloud API
CLOUD_SESSION_TOKEN = None  # JWT for authenticating scanner requests
CLOUD_CONNECTED = False     # True if successfully joined a cloud session

# Retry queue for failed cloud uploads
_alert_retry_queue = []  # List of (evidence_dict, retry_count) tuples
MAX_RETRIES = 3

# ─── Unified Integrity Score (0-100) ───
# Starts at 100 (clean). Deductions ONLY from:
#   - Overlay detection (WDA_EXCLUDEFROMCAPTURE / invisible windows)
#   - Process/tool detection (KNOWN_TOOLS matches)
#   - Browser tab detection (ChatGPT, Claude, etc. open in browser)
# NOT affected by: LLM, RAT, VM, DNS, Microphone, Clipboard (informational only)
_integrity_score = 100
_integrity_deductions = []  # Track what caused each deduction

# Alert types that affect integrity score
SCORE_AFFECTING_ALERTS = {
    "INVISIBLE_OVERLAY",     # WDA_EXCLUDEFROMCAPTURE / stealth window
    "PROCESS_DETECTED",      # Known cheat tool running as a process (no WDA needed)
    "BROWSER_AI_DETECTED",   # AI tool open in browser tab
    "NETWORK_AI_DETECTED",   # AI service detected via DNS/network connection
    "RAT_DETECTED",          # Remote access tool running
    "LOCAL_LLM_DETECTED",    # Local LLM server running
}

# ─── Interview Platform Detection ───
# Maps process names to platform identifiers
PLATFORM_SIGNATURES = {
    "zoom.exe": "Zoom", "zoom": "Zoom",
    "teams.exe": "Microsoft Teams", "ms-teams.exe": "Microsoft Teams",
    "teams": "Microsoft Teams",
    "webex.exe": "Webex", "ciscowebex.exe": "Webex",
    "slack.exe": "Slack", "discord.exe": "Discord",
    "skype.exe": "Skype",
}

# Browser title/URL patterns that indicate a video call in a browser tab
BROWSER_TITLE_PATTERNS = {
    "meet.google.com": "Google Meet",
    "zoom.us/j/": "Zoom (Web)",
    "zoom.us/wc/": "Zoom (Web)",
    "teams.microsoft.com": "Microsoft Teams (Web)",
    "teams.live.com": "Microsoft Teams (Web)",
    "webex.com/meet": "Webex (Web)",
}

# Browser process names (to scan window titles for platform patterns)
BROWSER_PROCESSES = {
    "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe",
    "opera.exe", "vivaldi.exe", "arc.exe",
    "chrome", "msedge", "firefox", "brave",
}

# Current detected platform (updated each heartbeat cycle)
_detected_platform = None


def detect_interview_platform():
    """Detect which video call platform is currently running.

    Strategy:
      1. Check running processes for known platform executables
      2. Check browser window titles for video call URLs
      3. Return the first platform found (prioritizes native apps over browser)

    Returns: platform name string (e.g., "Zoom", "Google Meet") or None
    """
    global _detected_platform
    detected = None

    try:
        import psutil  # Already imported elsewhere in scanner

        # --- Pass 1: Native app detection (fastest, most reliable) ---
        for proc in psutil.process_iter(['name']):
            try:
                pname = (proc.info['name'] or '').lower()
                if pname in PLATFORM_SIGNATURES:
                    detected = PLATFORM_SIGNATURES[pname]
                    break  # Native app found, no need to check further
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

        # --- Pass 2: Browser tab detection (if no native app found) ---
        if not detected:
            try:
                def _check_browser_titles(hwnd, results):
                    try:
                        title = get_window_title(hwnd)
                        if title:
                            title_lower = title.lower()
                            # Check if this window belongs to a browser
                            pid = wintypes.DWORD()
                            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
                            try:
                                proc = psutil.Process(pid.value)
                                if proc.name().lower() in BROWSER_PROCESSES:
                                    for pattern, platform in BROWSER_TITLE_PATTERNS.items():
                                        if pattern in title_lower:
                                            results.append(platform)
                                            return False  # Stop enumeration
                            except (psutil.NoSuchProcess, psutil.AccessDenied):
                                pass
                    except Exception:
                        pass
                    return True

                results = []
                cb = WNDENUMPROC(lambda hwnd, lp: _check_browser_titles(hwnd, results))
                user32.EnumWindows(cb, 0)
                if results:
                    detected = results[0]
            except Exception:
                pass

    except ImportError:
        pass
    except Exception:
        pass

    _detected_platform = detected
    return detected


def normalize_tool_family(name):
    """Normalize tool name to its core family to prevent multiple deductions for helpers/subprocesses."""
    lower = (name or "").lower().replace(" ", "").replace("-", "").replace("_", "")
    for fam in (
        "parakeet", "finalround", "lockedin", "interviewcoder", "cluely", "interviewpilot",
        "interviewsbyai", "interviewpal", "aiapply", "sensei", "interviewgenie", "coderpad",
        "claude", "chatgpt", "gemini", "copilot", "perplexity", "phind", "deepseek",
        "cursor", "windsurf", "teamviewer", "anydesk", "rustdesk", "ultravnc", "tightvnc",
        "realvnc", "connectwise", "splashtop", "obs", "loom", "camtasia", "bandicam",
        "sharex", "screenpal", "screencastify", "spacedesk", "parsec", "moonlight",
        "sunshine", "virtualdesktop", "autohotkey", "autoit", "macrorecorder",
        "tinytask", "robotask", "nordvpn", "expressvpn", "surfshark", "protonvpn",
        "windscribe", "mullvad", "wireguard", "ollama", "lmstudio"
    ):
        if fam in lower:
            return fam
    return lower


# Deduction rules by risk score
def deduct_integrity(alert_type, risk_score, tool_name):
    """Deduct from integrity score based on detection severity.
    Only overlay + process + browser alerts affect the score."""
    global _integrity_score

    if alert_type not in SCORE_AFFECTING_ALERTS:
        return  # Informational only — no score impact

    family = normalize_tool_family(tool_name)

    # Prevent duplicate deductions for same tool family (e.g. Parakeet + pmodule + child PIDs)
    if family in [normalize_tool_family(d["tool"]) for d in _integrity_deductions]:
        return

    # Calculate deduction based on risk score
    if risk_score >= 90:
        deduction = 30  # Critical: overlay detected
    elif risk_score >= 70:
        deduction = 20  # High: known cheat tool
    elif risk_score >= 50:
        deduction = 15  # Medium: suspicious tool
    elif risk_score >= 30:
        deduction = 10  # Low: browser AI tab
    else:
        deduction = 5   # Minimal

    _integrity_score = max(0, _integrity_score - deduction)
    _integrity_deductions.append({
        "tool": tool_name,
        "alert_type": alert_type,
        "deduction": deduction,
        "score_after": _integrity_score,
        "timestamp": datetime.now().isoformat(),
    })

    # Color label
    if _integrity_score >= 80:
        label = "GREEN [OK]"
    elif _integrity_score >= 50:
        label = "YELLOW [WARN]"
    else:
        label = "RED [ALERT]"

    try:
        print(f"  [Score] Integrity: {_integrity_score}/100 ({label}) - deducted {deduction} for {tool_name}")
    except Exception:
        pass


def get_integrity_score():
    """Return current integrity score and breakdown."""
    if _integrity_score >= 80:
        label = "clean"
    elif _integrity_score >= 50:
        label = "warning"
    else:
        label = "critical"
    return {
        "score": _integrity_score,
        "label": label,
        "deductions": _integrity_deductions,
    }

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
alerted_pids = {}           # pid -> timestamp
alerted_exes = {}           # file_hash -> timestamp
alerted_exe_paths = {}      # exe_path -> timestamp
alerted_tools = {}          # tool_name -> timestamp (prevents multi-process flood)
DEDUP_WINDOW = 600          # seconds (10 min) PID-level dedup window
_permanently_alerted_tools = set()  # tool names alerted this session (NEVER re-alert)

_session_ended = False  # Set True when server signals session end
_session_ended_by = ""  # "interviewer" or "candidate"

_tray_icon = None  # pystray Icon instance (system tray)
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

# ─── Known Cheating Tool Signature Database ───
# Each entry: process_pattern → {name, category, risk_boost}
# Patterns are matched against lowercase process name (without .exe) and full exe path
KNOWN_TOOLS = {
    "parakeet": {"name": "Parakeet AI", "category": "AI Interview Copilots", "risk_boost": 50},
    "parakeetai": {"name": "Parakeet AI", "category": "AI Interview Copilots", "risk_boost": 50},
    "parakeet-desktop": {"name": "Parakeet AI", "category": "AI Interview Copilots", "risk_boost": 50},
    "parakeet_desktop": {"name": "Parakeet AI", "category": "AI Interview Copilots", "risk_boost": 50},
    "pmodule": {"name": "Parakeet AI", "category": "AI Interview Copilots", "risk_boost": 50},
    "interview-copilot": {"name": "Interview Copilot", "category": "AI Interview Copilots", "risk_boost": 50},
    "interviewcopilot": {"name": "Interview Copilot", "category": "AI Interview Copilots", "risk_boost": 50},
    "copilot-overlay": {"name": "Interview Copilot", "category": "AI Interview Copilots", "risk_boost": 50},
    "interview-helper": {"name": "Interview Copilot", "category": "AI Interview Copilots", "risk_boost": 50},
    "interviewhelper": {"name": "Interview Copilot", "category": "AI Interview Copilots", "risk_boost": 50},
    "finalround": {"name": "Final Round AI", "category": "AI Interview Copilots", "risk_boost": 50},
    "finalroundai": {"name": "Final Round AI", "category": "AI Interview Copilots", "risk_boost": 50},
    "final-round": {"name": "Final Round AI", "category": "AI Interview Copilots", "risk_boost": 50},
    "final_round": {"name": "Final Round AI", "category": "AI Interview Copilots", "risk_boost": 50},
    "interviewsbyai": {"name": "Interviews by AI", "category": "AI Interview Copilots", "risk_boost": 50},
    "interviews-by-ai": {"name": "Interviews by AI", "category": "AI Interview Copilots", "risk_boost": 50},
    "interviews_by_ai": {"name": "Interviews by AI", "category": "AI Interview Copilots", "risk_boost": 50},
    "interviewsai": {"name": "Interviews by AI", "category": "AI Interview Copilots", "risk_boost": 50},
    "interviewpal": {"name": "InterviewPal", "category": "AI Interview Copilots", "risk_boost": 50},
    "interview-pal": {"name": "InterviewPal", "category": "AI Interview Copilots", "risk_boost": 50},
    "interview_pal": {"name": "InterviewPal", "category": "AI Interview Copilots", "risk_boost": 50},
    "aiapply": {"name": "AI Apply", "category": "AI Interview Copilots", "risk_boost": 50},
    "ai-apply": {"name": "AI Apply", "category": "AI Interview Copilots", "risk_boost": 50},
    "ai_apply": {"name": "AI Apply", "category": "AI Interview Copilots", "risk_boost": 50},
    "sensei-ai": {"name": "Sensei AI", "category": "AI Interview Copilots", "risk_boost": 50},
    "senseiai": {"name": "Sensei AI", "category": "AI Interview Copilots", "risk_boost": 50},
    "sensei": {"name": "Sensei AI", "category": "AI Interview Copilots", "risk_boost": 50},
    "interviewgenie": {"name": "Interview Genie", "category": "AI Interview Copilots", "risk_boost": 50},
    "interview-genie": {"name": "Interview Genie", "category": "AI Interview Copilots", "risk_boost": 50},
    "interview_genie": {"name": "Interview Genie", "category": "AI Interview Copilots", "risk_boost": 50},
    "coderpad": {"name": "CoderPad AI", "category": "AI Interview Copilots", "risk_boost": 45},
    "coderpadai": {"name": "CoderPad AI", "category": "AI Interview Copilots", "risk_boost": 45},
    "coderpad-ai": {"name": "CoderPad AI", "category": "AI Interview Copilots", "risk_boost": 45},
    "coderpad_ai": {"name": "CoderPad AI", "category": "AI Interview Copilots", "risk_boost": 45},
    "lockedin": {"name": "LockedIn AI", "category": "AI Interview Copilots", "risk_boost": 50},
    "lockedinai": {"name": "LockedIn AI", "category": "AI Interview Copilots", "risk_boost": 50},
    "interview-pilot": {"name": "Interview Pilot", "category": "AI Interview Copilots", "risk_boost": 50},
    "interviewpilot": {"name": "Interview Pilot", "category": "AI Interview Copilots", "risk_boost": 50},
    "interviewcoder": {"name": "InterviewCoder", "category": "AI Interview Copilots", "risk_boost": 50},
    "interview-coder": {"name": "InterviewCoder", "category": "AI Interview Copilots", "risk_boost": 50},
    "shadecoder": {"name": "ShadeCoder", "category": "AI Interview Copilots", "risk_boost": 50},
    "stealthcoder": {"name": "StealthCoder", "category": "AI Interview Copilots", "risk_boost": 50},
    "crackitx": {"name": "CrackItX", "category": "AI Interview Copilots", "risk_boost": 50},
    "codeassist": {"name": "CodeAssist", "category": "AI Interview Copilots", "risk_boost": 50},
    "leetcode-helper": {"name": "LeetCode Helper", "category": "AI Interview Copilots", "risk_boost": 50},
    "leetcodehelper": {"name": "LeetCode Helper", "category": "AI Interview Copilots", "risk_boost": 50},
    "hackerrank-solver": {"name": "HackerRank Solver", "category": "AI Interview Copilots", "risk_boost": 50},
    "codesolver": {"name": "CodeSolver AI", "category": "AI Interview Copilots", "risk_boost": 50},
    "aceround": {"name": "AceRound AI", "category": "AI Interview Copilots", "risk_boost": 50},
    "outsmartly": {"name": "Outsmartly AI", "category": "AI Interview Copilots", "risk_boost": 50},
    "hireshark": {"name": "HireShark", "category": "AI Interview Copilots", "risk_boost": 50},
    "exponent-ai": {"name": "Exponent AI", "category": "AI Interview Copilots", "risk_boost": 50},
    "exponentai": {"name": "Exponent AI", "category": "AI Interview Copilots", "risk_boost": 50},
    "pramp-cheat": {"name": "Pramp Cheat Tool", "category": "AI Interview Copilots", "risk_boost": 50},
    "interview-gpt": {"name": "Interview GPT", "category": "AI Interview Copilots", "risk_boost": 50},
    "interviewgpt": {"name": "Interview GPT", "category": "AI Interview Copilots", "risk_boost": 50},
    "hirelytics": {"name": "Hirelytics AI", "category": "AI Interview Copilots", "risk_boost": 50},
    "offergoose": {"name": "OfferGoose", "category": "AI Interview Copilots", "risk_boost": 50},
    "algocademy": {"name": "AlgoCademy", "category": "AI Interview Copilots", "risk_boost": 45},
    "cluely": {"name": "Cluely", "category": "Screen Overlay Tools", "risk_boost": 50},
    "chegg": {"name": "Chegg", "category": "Screen Overlay Tools", "risk_boost": 40},
    "cheggstudy": {"name": "Chegg", "category": "Screen Overlay Tools", "risk_boost": 40},
    "chegg-study": {"name": "Chegg", "category": "Screen Overlay Tools", "risk_boost": 40},
    "coursehero": {"name": "Course Hero", "category": "Screen Overlay Tools", "risk_boost": 40},
    "course-hero": {"name": "Course Hero", "category": "Screen Overlay Tools", "risk_boost": 40},
    "iclicker": {"name": "iClicker", "category": "Screen Overlay Tools", "risk_boost": 40},
    "iclicker-overlay": {"name": "iClicker", "category": "Screen Overlay Tools", "risk_boost": 40},
    "glass": {"name": "Glass", "category": "Screen Overlay Tools", "risk_boost": 50},
    "glass-overlay": {"name": "Glass", "category": "Screen Overlay Tools", "risk_boost": 50},
    "transparent-overlay": {"name": "Glass", "category": "Screen Overlay Tools", "risk_boost": 50},
    "ghostoverlay": {"name": "Glass", "category": "Screen Overlay Tools", "risk_boost": 50},
    "recallai": {"name": "Recall AI", "category": "Screen Overlay Tools", "risk_boost": 50},
    "recall-ai": {"name": "Recall AI", "category": "Screen Overlay Tools", "risk_boost": 50},
    "recall_ai": {"name": "Recall AI", "category": "Screen Overlay Tools", "risk_boost": 50},
    "smartoverlay": {"name": "Smart Overlay", "category": "Screen Overlay Tools", "risk_boost": 50},
    "smart-overlay": {"name": "Smart Overlay", "category": "Screen Overlay Tools", "risk_boost": 50},
    "smart_overlay": {"name": "Smart Overlay", "category": "Screen Overlay Tools", "risk_boost": 50},
    "screenassist": {"name": "Screen Assist", "category": "Screen Overlay Tools", "risk_boost": 50},
    "screen-assist": {"name": "Screen Assist", "category": "Screen Overlay Tools", "risk_boost": 50},
    "screen_assist": {"name": "Screen Assist", "category": "Screen Overlay Tools", "risk_boost": 50},
    "chiku": {"name": "Chiku AI", "category": "Screen Overlay Tools", "risk_boost": 50},
    "chikuai": {"name": "Chiku AI", "category": "Screen Overlay Tools", "risk_boost": 50},
    "ghostlyai": {"name": "Ghostly AI", "category": "Screen Overlay Tools", "risk_boost": 40},
    "cocheat": {"name": "CoCheat", "category": "Screen Overlay Tools", "risk_boost": 50},
    "girgit": {"name": "Girgit AI", "category": "Screen Overlay Tools", "risk_boost": 50},
    "girgitai": {"name": "Girgit AI", "category": "Screen Overlay Tools", "risk_boost": 50},
    "gs-renderer": {"name": "GhostScreen", "category": "Screen Overlay Tools", "risk_boost": 50},
    "ghostscreen": {"name": "GhostScreen", "category": "Screen Overlay Tools", "risk_boost": 50},
    "screenwhisper": {"name": "ScreenWhisper", "category": "Screen Overlay Tools", "risk_boost": 50},
    "ai-overlay": {"name": "AI Overlay", "category": "Screen Overlay Tools", "risk_boost": 50},
    "aioverlay": {"name": "AI Overlay", "category": "Screen Overlay Tools", "risk_boost": 50},
    "subcue": {"name": "SubCue AI", "category": "Screen Overlay Tools", "risk_boost": 50},
    "uihost": {"name": "UI Host (Overlay)", "category": "Screen Overlay Tools", "risk_boost": 30},
    "smartwhisper": {"name": "SmartWhisper", "category": "Screen Overlay Tools", "risk_boost": 50},
    "whisperbox": {"name": "WhisperBox", "category": "Screen Overlay Tools", "risk_boost": 50},
    "invisibleai": {"name": "InvisibleAI", "category": "Screen Overlay Tools", "risk_boost": 50},
    "stealthgpt": {"name": "StealthGPT", "category": "Screen Overlay Tools", "risk_boost": 50},
    "hiddenai": {"name": "HiddenAI", "category": "Screen Overlay Tools", "risk_boost": 50},
}

# Build a flat set for fast substring matching (backward compat with process watcher)
KNOWN_CHEAT_PROCESSES = set(KNOWN_TOOLS.keys())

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

def match_known_tool(exe_path, process_name=""):
    """Match a process against the KNOWN_TOOLS signature database.
    
    Checks both the process name (without .exe) and the full exe path
    against all known tool patterns using fast exact lookup and substring matching.
    
    Returns:
        dict or None: Tool info {name, category, risk_boost} if matched, else None.
    """
    # Normalize inputs
    name_lower = process_name.lower().replace('.exe', '').strip() if process_name else ""
    path_lower = exe_path.lower() if exe_path else ""

    # Self-whitelist: DeGhost itself and common dev binaries never match cheat DB
    if "deghost" in name_lower or "deghost" in os.path.basename(path_lower):
        return None
    if name_lower in ("python", "pythonw", "uvicorn", "node", "cmd", "powershell", "pwsh", "conhost"):
        return None

    # Clean path to avoid parent directories (like .gemini workspace) from triggering false positives
    cleaned_path = path_lower.replace(".gemini", "")

    # 1. Exact match on process name (most reliable & instant O(1))
    if name_lower and name_lower in KNOWN_TOOLS:
        return KNOWN_TOOLS[name_lower]

    # 2. Substring match on process name and path
    for pattern, tool_info in KNOWN_TOOLS.items():
        if name_lower and len(pattern) >= 3 and pattern in name_lower:
            return tool_info
        if cleaned_path and len(pattern) >= 3 and pattern in cleaned_path:
            return tool_info

    return None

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
    try:
        ensure_log_dir()
        summary = {
            "session_id": SESSION_ID,
            "session_start": datetime.now().isoformat(),
            "session_end": datetime.now().isoformat(),
            "total_alerts": len(session_events),
            "integrity": get_integrity_score(),
            "max_risk_score": max((e.get("risk_score", 0) for e in session_events), default=0),
            "overall_risk_level": get_risk_level(max((e.get("risk_score", 0) for e in session_events), default=0)),
            "events": session_events,
        }
        summary_file = os.path.join(LOG_DIR, f"{SESSION_ID}_summary.json")
        with open(summary_file, "w", encoding="utf-8") as f:
            json.dump(summary, f, indent=2, ensure_ascii=False)
        print(f"\n[Evidence] Session summary saved: {summary_file}")
    except Exception as e:
        print(f"\n[Evidence] Failed to save summary: {e}")


# ═══════════════════════════════════════════
#  Cloud Session Management
# ═══════════════════════════════════════════

def join_cloud_session(code):
    """Join a cloud session using a 6-digit recruiter code.
    Returns True on success, False on failure."""
    global CLOUD_SESSION_ID, CLOUD_SESSION_TOKEN, CLOUD_CONNECTED, SESSION_ID
    try:
        payload = json.dumps({"code": code.upper().strip()}).encode('utf-8')
        req = urllib.request.Request(
            f"{CLOUD_API_URL}/api/v1/sessions/join",
            data=payload,
            headers={'Content-Type': 'application/json'}
        )
        resp = urllib.request.urlopen(req, timeout=10)
        data = json.loads(resp.read().decode('utf-8'))
        CLOUD_SESSION_TOKEN = data.get("session_token")
        CLOUD_SESSION_ID = data.get("session_id")
        CLOUD_CONNECTED = True
        SESSION_ID = CLOUD_SESSION_ID  # Use cloud session ID for local logs too
        print(f"  [Cloud] Connected to session: {CLOUD_SESSION_ID[:8]}...")
        return True
    except urllib.error.HTTPError as e:
        print(f"  [Cloud] Invalid session code: {e.code}")
        return False
    except Exception as e:
        print(f"  [Cloud] Connection failed: {e}")
        print(f"  [Cloud] Falling back to local-only mode")
        return False


def _send_to_cloud(endpoint, payload_dict):
    """Send data to cloud API with Bearer auth. Returns True on success."""
    if not CLOUD_CONNECTED or not CLOUD_SESSION_TOKEN:
        return False
    try:
        # Ensure all values are JSON-serializable (convert ctypes types etc.)
        def _sanitize(obj):
            if isinstance(obj, dict):
                return {k: _sanitize(v) for k, v in obj.items()}
            elif isinstance(obj, (list, tuple)):
                return [_sanitize(i) for i in obj]
            elif isinstance(obj, bool):
                return obj
            elif isinstance(obj, (int, float)):
                return obj
            elif isinstance(obj, str):
                return obj
            elif obj is None:
                return None
            else:
                return str(obj)  # Convert any non-standard types to string
        
        clean_payload = _sanitize(payload_dict)
        payload = json.dumps(clean_payload).encode('utf-8')
        req = urllib.request.Request(
            f"{CLOUD_API_URL}{endpoint}",
            data=payload,
            headers={
                'Content-Type': 'application/json',
                'Authorization': f'Bearer {CLOUD_SESSION_TOKEN}',
            }
        )
        resp = urllib.request.urlopen(req, timeout=5)
        _debug_log(f"ALERT_OK: endpoint={endpoint} tool={clean_payload.get('tool_name', '?')}")
        return True
    except urllib.error.HTTPError as e:
        body = ""
        try:
            body = e.read().decode('utf-8', errors='replace')[:200]
        except:
            pass
        _debug_log(f"ALERT_FAIL: HTTP {e.code} endpoint={endpoint} body={body}")
        print(f"  [Cloud] Alert POST failed: HTTP {e.code} - {body}")
        return False
    except Exception as e:
        _debug_log(f"ALERT_ERROR: {type(e).__name__}: {e} endpoint={endpoint}")
        print(f"  [Cloud] Alert POST error: {type(e).__name__}: {e}")
        return False


def _send_to_local(evidence):
    """Send alert to local dashboard server (legacy)."""
    try:
        payload = json.dumps(evidence).encode('utf-8')
        req = urllib.request.Request(
            SERVER_URL,
            data=payload,
            headers={'Content-Type': 'application/json'}
        )
        urllib.request.urlopen(req, timeout=2)
    except Exception:
        pass  # Local dashboard might not be running


def _flush_retry_queue():
    """Retry sending failed alerts to cloud API."""
    global _alert_retry_queue
    if not _alert_retry_queue or not CLOUD_CONNECTED:
        return
    still_failed = []
    for evidence, retries in _alert_retry_queue:
        if _send_to_cloud("/api/v1/alerts", evidence):
            pass  # Success, drop from queue
        elif retries < MAX_RETRIES:
            still_failed.append((evidence, retries + 1))
        # else: exceeded retries, drop silently (local log still has it)
    _alert_retry_queue = still_failed


# ═══════════════════════════════════════════
#  Dashboard Communication
# ═══════════════════════════════════════════

def send_alert(evidence):
    """Send enriched alert to cloud API and/or local dashboard.
    Also updates integrity score for score-affecting alert types."""
    # Update integrity score (only overlay + browser alerts affect it)
    alert_type = evidence.get("alert_type", "")
    risk_score = evidence.get("risk_score", 0)
    tool_name = evidence.get("tool_name", evidence.get("process_name", "Unknown"))
    deduct_integrity(alert_type, risk_score, tool_name)

    # Add current integrity score to the evidence payload
    score_info = get_integrity_score()
    evidence["integrity_score"] = score_info["score"]
    evidence["integrity_label"] = score_info["label"]

    # Ensure session_id uses cloud ID if connected
    if CLOUD_CONNECTED and CLOUD_SESSION_ID:
        evidence["session_id"] = CLOUD_SESSION_ID

    # Send to cloud API (primary)
    _debug_log(f"send_alert: type={alert_type} tool={tool_name} cloud={CLOUD_CONNECTED} session={evidence.get('session_id', '?')[:8]}")
    if CLOUD_CONNECTED:
        if not _send_to_cloud("/api/v1/alerts", evidence):
            _alert_retry_queue.append((evidence.copy(), 0))

    # Send to local dashboard (always, as fallback)
    _send_to_local(evidence)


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
    # Fast dedup: skip if HWND already alerted
    if hwnd in alerted_hwnds:
        return True

    # Fast dedup: get PID and exe_path EARLY for dedup
    pid_check = wintypes.DWORD()
    user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid_check))
    pid_early = pid_check.value

    # Lock-based dedup: ALL checks under single lock to prevent race conditions
    # This MUST happen before any expensive operations (WDA, hash, signature)
    with _alert_lock:
        if hwnd in alerted_hwnds:
            return True

        # Clean expired entries (allows re-detection after overlay restart)
        now_early = time.time()
        expired_pids = [p for p, t in alerted_pids.items() if now_early - t >= DEDUP_WINDOW]
        for p in expired_pids:
            del alerted_pids[p]
        expired_paths = [p for p, (t, _) in alerted_exe_paths.items() if now_early - t >= DEDUP_WINDOW]
        for p in expired_paths:
            del alerted_exe_paths[p]
        expired_hashes = [h for h, (t, _) in alerted_exes.items() if now_early - t >= DEDUP_WINDOW]
        for h in expired_hashes:
            del alerted_exes[h]

        if pid_early in alerted_pids:
            alerted_hwnds.add(hwnd)
            return True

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
        now = time.time()
        # Thread-safe dedup: only the FIRST detection gets to alert
        # Key insight: same exe + DIFFERENT PID = overlay restarted = allow new alert
        with _alert_lock:
            if hwnd in alerted_hwnds:
                return True
            if pid in alerted_pids:
                alerted_hwnds.add(hwnd)
                return True
            if exe_path and exe_path in alerted_exe_paths:
                prev_time, prev_pid = alerted_exe_paths[exe_path]
                # Same PID within window = duplicate (same launch, different window)
                # Different PID = restarted overlay → allow new alert
                if pid == prev_pid and now - prev_time < DEDUP_WINDOW:
                    alerted_hwnds.add(hwnd)
                    alerted_pids[pid] = now
                    return True
            if file_hash and file_hash in alerted_exes:
                prev_time, prev_pid = alerted_exes[file_hash]
                if pid == prev_pid and now - prev_time < DEDUP_WINDOW:
                    alerted_hwnds.add(hwnd)
                    alerted_pids[pid] = now
                    return True
            # Claim this detection NOW (before slow operations)
            alerted_hwnds.add(hwnd)
            alerted_pids[pid] = now
            if exe_path:
                alerted_exe_paths[exe_path] = (now, pid)
            if file_hash:
                alerted_exes[file_hash] = (now, pid)

        # -- New detection: collect all evidence --
        style_flags, raw_style = get_window_style_flags(hwnd)
        affinity_name = get_affinity_name(affinity.value)
        signature = get_digital_signature(exe_path)
        process_name = os.path.basename(exe_path) if exe_path else "Unknown"
        
        # -- Match against known tool database --
        tool_match = match_known_tool(exe_path, process_name)
        tool_name = tool_match["name"] if tool_match else None
        tool_category = tool_match["category"] if tool_match else None
        risk_boost = tool_match["risk_boost"] if tool_match else 0
        
        risk_score = calculate_risk_score(affinity.value, style_flags, title, exe_path, signature)
        risk_score = min(100, risk_score + risk_boost)  # Add boost (capped at 100)
        risk_level = get_risk_level(risk_score)
        timestamp = datetime.now().isoformat()

        # -- Build structured evidence record --
        evidence = {
            "timestamp": timestamp,
            "session_id": SESSION_ID,
            "alert_type": "INVISIBLE_OVERLAY",
            "detection_method": detection_method,
            "window_title": title if title else "(no title)",
            "process_name": process_name,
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
            "tool_name": tool_name,
            "tool_category": tool_category,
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
        if tool_name:
            print(f"  [!] ALERT: {tool_name} DETECTED")
            print(f"  [!] Category: {tool_category}")
        else:
            print(f"  [!] ALERT: INVISIBLE OVERLAY DETECTED")
        print(f"{'='*55}")
        print(f"  Timestamp:    {timestamp}")
        print(f"  Window:       '{title}'" if title else "  Window:       (no title)")
        print(f"  Process:      {process_name}")
        print(f"  PID:          {pid}")
        print(f"  Exe Path:     {exe_path}" if exe_path else "  Exe Path:     Unknown")
        print(f"  SHA-256:      {file_hash}")
        print(f"  HWND:         {hwnd}")
        print(f"  Stealth:      {affinity_name}")
        print(f"  Style Flags:  {', '.join(style_flags) if style_flags else 'None'}")
        print(f"  Signed:       {sig_status} | Signer: {sig_signer}")
        print(f"  Trusted:      {sig_trusted}")
        print(f"  Risk Score:   {risk_score} ({risk_level})")
        if tool_name:
            print(f"  Known Tool:   {tool_name} [{tool_category}]")
        print(f"  Detected By:  {detection_method}")
        if evidence.get("capture_success"):
            print(f"  Screenshot:   {evidence['screenshot_real']}")
            print(f"  Diff:         {evidence['diff_percent']}% hidden from capture")
        print(f"{'='*55}\n")

        # -- Send to dashboard --
        send_alert(evidence)

    return True

def send_heartbeat():
    """Send heartbeat to cloud API and local dashboard.
    Includes active_pids — list of PIDs currently using WDA stealth."""
    # Quick scan: find all PIDs currently using WDA_EXCLUDEFROMCAPTURE or WDA_MONITOR
    active_pids = []
    def _hb_callback(hwnd, lparam):
        try:
            affinity = wintypes.DWORD()
            result = user32.GetWindowDisplayAffinity(hwnd, ctypes.byref(affinity))
            if result and affinity.value in (WDA_EXCLUDEFROMCAPTURE, WDA_MONITOR):
                title = get_window_title(hwnd)
                if title not in ignore_titles:
                    pid = wintypes.DWORD()
                    user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
                    if pid.value not in active_pids:
                        active_pids.append(pid.value)
        except Exception:
            pass
        return True
    try:
        cb = WNDENUMPROC(_hb_callback)
        user32.EnumWindows(cb, 0)
    except Exception:
        pass

    heartbeat_data = {
        "timestamp": datetime.now().isoformat(),
        "session_id": CLOUD_SESSION_ID or SESSION_ID,
        "alerts_sent": len(session_events),
        "active_pids": active_pids,
        "integrity": get_integrity_score(),
        "detected_platform": detect_interview_platform(),
    }

    # Send to cloud API and check session status
    if CLOUD_CONNECTED:
        try:
            payload = json.dumps(heartbeat_data).encode('utf-8')
            req = urllib.request.Request(
                f"{CLOUD_API_URL}/api/v1/heartbeat",
                data=payload,
                headers={
                    'Content-Type': 'application/json',
                    'Authorization': f'Bearer {CLOUD_SESSION_TOKEN}',
                },
            )
            resp = urllib.request.urlopen(req, timeout=5)
            resp_data = json.loads(resp.read().decode('utf-8', errors='replace'))
            # Check if server signals session has ended
            if resp_data.get("session_status") in ("completed", "ended", "cancelled"):
                global _session_ended
                if not _session_ended:
                    _session_ended = True  # Signal main thread to exit
        except Exception:
            _retry_queue.append(("/api/v1/heartbeat", heartbeat_data))
            if len(_retry_queue) > 500:
                _retry_queue.pop(0)
        # Flush retry queue on heartbeat cycle
        _flush_retry_queue()

    # Send to local dashboard
    try:
        payload = json.dumps(heartbeat_data).encode('utf-8')
        req = urllib.request.Request(
            LOCAL_DASHBOARD_URL + "/api/heartbeat",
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


def scan_running_processes():
    """Scan all currently running processes against KNOWN_TOOLS.
    Catches tools that were already running before DeGhost started."""
    try:
        current = get_process_snapshot()
        now_t = time.time()
        for pid, proc_name in current.items():
            name_base = proc_name.replace('.exe', '').strip().lower()
            if "deghost" in name_base or name_base in ("python", "pythonw", "uvicorn", "node", "cmd", "powershell", "pwsh", "conhost"):
                continue

            tool_info = match_known_tool("", proc_name)
            exe_path_found = ""
            if not tool_info:
                try:
                    hProc = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
                    if hProc:
                        buf = ctypes.create_unicode_buffer(260)
                        if psapi.GetModuleFileNameExW(hProc, 0, buf, 260):
                            exe_path_found = buf.value
                            tool_info = match_known_tool(exe_path_found, proc_name)
                        kernel32.CloseHandle(hProc)
                except Exception:
                    pass

            if tool_info:
                tool_name = tool_info["name"]
                with _alert_lock:
                    # Permanent tool-level dedup: once detected, never re-alert this session
                    if tool_name in _permanently_alerted_tools:
                        continue
                    alerted_pids[pid] = now_t
                    _permanently_alerted_tools.add(tool_name)
                    alerted_tools[tool_name] = now_t
                    risk_val = min(100, 50 + tool_info.get("risk_boost", 0))
                    evidence = {
                        "timestamp": datetime.now().isoformat(),
                        "session_id": CLOUD_SESSION_ID or SESSION_ID,
                        "alert_type": "PROCESS_DETECTED",
                        "detection_method": "PROCESS_SCAN",
                        "process_name": proc_name,
                        "exe_path": exe_path_found or proc_name,
                        "pid": pid,
                        "risk_score": risk_val,
                        "risk_level": get_risk_level(risk_val),
                        "tool_name": tool_info["name"],
                        "tool_category": tool_info.get("category", "Unknown"),
                    }
                    send_alert(evidence)
                    session_events.append(evidence)
                    print(f"\n{'='*55}")
                    print(f"  [!!] OVERLAY DETECTED")
                    print(f"{'='*55}")
                    print(f"  Tool:         {tool_info['name']}")
                    print(f"  Category:     {tool_info.get('category')}")
                    print(f"  Process:      {proc_name} (PID: {pid})")
                    print(f"  Risk Score:   {risk_val} ({get_risk_level(risk_val)})")
                    print(f"{'='*55}\n")
    except Exception as e:
        print(f"  [Process Scan] Error: {e}")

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
    if not GHOST_MODE:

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

                # Ignore DeGhost itself and common development tools
                if "deghost" in name_base or name_base in ("python", "pythonw", "uvicorn", "node", "cmd", "powershell", "pwsh", "conhost"):
                    continue

                # Check 1: Process name against cheat DB
                is_overlay = any(cheat in name_base for cheat in KNOWN_CHEAT_PROCESSES)

                # Check 2: Full exe path against cheat DB (catches disguised names)
                if not is_overlay:
                    try:
                        hProc = kernel32.OpenProcess(
                            PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid
                        )
                        if hProc:
                            buf = ctypes.create_unicode_buffer(260)
                            if psapi.GetModuleFileNameExW(hProc, 0, buf, 260):
                                path_lower = buf.value.lower()
                                if "deghost" not in path_lower:
                                    cleaned_p = path_lower.replace(".gemini", "")
                                    is_overlay = any(
                                        cheat in cleaned_p for cheat in KNOWN_CHEAT_PROCESSES
                                    )
                            kernel32.CloseHandle(hProc)
                    except Exception:
                        pass

                if is_overlay:
                    if not GHOST_MODE:

                        print(f"  [Layer 2] Overlay tool detected: {proc_name} (PID: {pid})")
                    # Give process a moment to create its windows
                    time.sleep(0.3)
                    _enumerate_process_windows(pid)

                    # Also fire a PROCESS_DETECTED alert for known tools even without WDA
                    # This ensures tools running without display affinity stealth still score
                    exe_path_for_match = ""
                    try:
                        hProc2 = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
                        if hProc2:
                            buf2 = ctypes.create_unicode_buffer(260)
                            if psapi.GetModuleFileNameExW(hProc2, 0, buf2, 260):
                                exe_path_for_match = buf2.value
                            kernel32.CloseHandle(hProc2)
                    except Exception:
                        pass
                    tool_info = match_known_tool(exe_path_for_match, proc_name)
                    if tool_info:
                        now_t = time.time()
                        tool_name = tool_info["name"]
                        with _alert_lock:
                            if tool_name in _permanently_alerted_tools:
                                pass  # Already alerted this session
                            else:
                                alerted_pids[pid] = now_t
                                _permanently_alerted_tools.add(tool_name)
                                alerted_tools[tool_name] = now_t
                                evidence = {
                                    "timestamp": datetime.now().isoformat(),
                                    "session_id": CLOUD_SESSION_ID or SESSION_ID,
                                    "alert_type": "PROCESS_DETECTED",
                                    "detection_method": "PROCESS_WATCH",
                                    "process_name": proc_name,
                                    "exe_path": exe_path_for_match or "Unknown",
                                    "pid": pid,
                                    "risk_score": 50 + tool_info.get("risk_boost", 0),
                                    "risk_level": "HIGH",
                                    "tool_name": tool_info["name"],
                                    "tool_category": tool_info.get("category"),
                                }
                                send_alert(evidence)
                                session_events.append(evidence)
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


def polling_loop(duration=0):
    """Polling fallback: EnumWindows overlay scan every N seconds.
    Runs periodic process scan every ~30s for new overlay tools.
    If duration > 0, cleanly exits after specified seconds.
    Also exits when _session_ended is set by heartbeat thread."""
    start_time = time.time()
    while True:
        # Check if session was ended by interviewer
        if _session_ended:
            break
        if duration > 0 and (time.time() - start_time) >= duration:
            break
        try:
            scan_windows()
            scan_running_processes()
        except Exception:
            pass
        time.sleep(POLL_INTERVAL)


def heartbeat_loop():
    """Thread: Send heartbeat to dashboard every 2 seconds."""
    while True:
        try:
            send_heartbeat()
        except Exception:
            pass
        time.sleep(2)




def prompt_code_gui():
    """Premium light-themed borderless GUI for session code entry. Centered & draggable."""
    code_entered = None
    try:
        import tkinter as tk

        BG = "#f8f9fb"
        CARD = "#ffffff"
        ACCENT = "#6366F1"
        ACCENT_HOVER = "#818cf8"
        TEXT = "#1a1a2e"
        SUBTEXT = "#6b7280"
        DIM = "#9ca3af"
        BORDER = "#e2e5eb"
        ERR = "#ef4444"
        W, H = 440, 420

        root = tk.Tk()
        root.title("DeGhost")
        root.overrideredirect(True)  # Borderless
        root.configure(bg=BG)
        root.attributes("-topmost", True)

        # Center on screen
        root.update_idletasks()
        sx = (root.winfo_screenwidth() - W) // 2
        sy = (root.winfo_screenheight() - H) // 2
        root.geometry(f"{W}x{H}+{sx}+{sy}")

        # ── Drag support ──
        _drag = {"x": 0, "y": 0}
        def _on_press(e):
            _drag["x"], _drag["y"] = e.x, e.y
        def _on_drag(e):
            root.geometry(f"+{root.winfo_x() + e.x - _drag['x']}+{root.winfo_y() + e.y - _drag['y']}")

        # ── Outer border frame ──
        outer = tk.Frame(root, bg=BORDER, bd=0)
        outer.pack(fill="both", expand=True, padx=1, pady=1)

        # ── Custom title bar ──
        titlebar = tk.Frame(outer, bg=CARD, height=36)
        titlebar.pack(fill="x")
        titlebar.pack_propagate(False)
        titlebar.bind("<Button-1>", _on_press)
        titlebar.bind("<B1-Motion>", _on_drag)

        tb_icon = tk.Label(titlebar, text="\U0001f6e1", font=("Segoe UI", 10), bg=CARD, fg=ACCENT)
        tb_icon.pack(side="left", padx=(12, 4))
        tb_icon.bind("<Button-1>", _on_press)
        tb_icon.bind("<B1-Motion>", _on_drag)

        tb_title = tk.Label(titlebar, text="DeGhost", font=("Segoe UI", 10, "bold"), bg=CARD, fg=TEXT)
        tb_title.pack(side="left")
        tb_title.bind("<Button-1>", _on_press)
        tb_title.bind("<B1-Motion>", _on_drag)

        close_btn = tk.Label(titlebar, text="\u2715", font=("Segoe UI", 10), bg=CARD, fg=DIM,
                             cursor="hand2", padx=12)
        close_btn.pack(side="right")
        close_btn.bind("<Enter>", lambda e: close_btn.config(fg=ERR))
        close_btn.bind("<Leave>", lambda e: close_btn.config(fg=DIM))
        close_btn.bind("<Button-1>", lambda e: root.destroy())

        # ── Separator ──
        tk.Frame(outer, bg=BORDER, height=1).pack(fill="x")

        # ── Main content ──
        body = tk.Frame(outer, bg=BG)
        body.pack(fill="both", expand=True)

        content_frame = tk.Frame(body, bg=BG)
        content_frame.pack(expand=True)

        # Brand
        brand_frame = tk.Frame(content_frame, bg=BG)
        brand_frame.pack(pady=(28, 0))
        tk.Label(brand_frame, text="\u2588\u2588", font=("Consolas", 14, "bold"), bg=BG, fg=ACCENT).pack(side="left")
        tk.Label(brand_frame, text="  DeGhost  ", font=("Segoe UI", 18, "bold"), bg=BG, fg=TEXT).pack(side="left")
        tk.Label(brand_frame, text="\u2588\u2588", font=("Consolas", 14, "bold"), bg=BG, fg=ACCENT).pack(side="left")

        tk.Label(content_frame, text="AI Overlay Detector", font=("Segoe UI", 9), bg=BG, fg=ACCENT).pack(pady=(2, 20))

        # Divider
        tk.Frame(content_frame, bg=BORDER, height=1, width=200).pack(pady=(0, 20))

        tk.Label(content_frame, text="Enter your session code", font=("Segoe UI", 11), bg=BG, fg=SUBTEXT).pack(pady=(0, 10))

        # Code entry card
        entry_card = tk.Frame(content_frame, bg=CARD, highlightbackground=ACCENT,
                              highlightthickness=2, highlightcolor=ACCENT_HOVER)
        entry_card.pack(padx=40, fill="x")

        entry = tk.Entry(entry_card, font=("Consolas", 24, "bold"), justify="center", width=10,
                         bg=CARD, fg=TEXT, insertbackground=ACCENT, relief="flat", bd=14)
        entry.pack()
        entry.focus_set()

        # Auto-uppercase & limit
        def on_key(event):
            val = entry.get().upper().replace(" ", "")[:6]
            entry.delete(0, "end")
            entry.insert(0, val)
            # Enable/disable button
            if len(val) == 6 and val.isalnum():
                btn.config(bg=ACCENT, state="normal")
            else:
                btn.config(bg="#c7c9d4", state="normal")
        entry.bind("<KeyRelease>", on_key)

        # Error label
        err_label = tk.Label(content_frame, text="", font=("Segoe UI", 9), bg=BG, fg=ERR)
        err_label.pack(pady=(6, 0))

        # Submit
        def on_submit():
            nonlocal code_entered
            val = entry.get().strip().upper()
            if len(val) == 6 and val.isalnum():
                code_entered = val
                root.destroy()
            else:
                err_label.config(text="Enter a valid 6-character code")
                entry.focus_set()

        btn = tk.Button(content_frame, text="Start Session", font=("Segoe UI", 11, "bold"),
                        bg=ACCENT, fg="#ffffff", activebackground="#4f46e5",
                        activeforeground="#ffffff", padx=24, pady=10,
                        relief="flat", cursor="hand2", command=on_submit, width=22,
                        borderwidth=0)
        btn.pack(pady=(10, 12))

        root.bind("<Return>", lambda e: on_submit())

        # Privacy
        tk.Label(content_frame, text="\U0001f512 Only detects AI overlays. No personal data accessed.",
                 font=("Segoe UI", 8), bg=BG, fg=DIM, wraplength=340).pack(pady=(2, 16))

        root.protocol("WM_DELETE_WINDOW", root.destroy)
        root.mainloop()
    except Exception:
        pass

    return code_entered
def _run_silent_precheck():
    """Run precheck silently — send results to cloud, no output."""
    checks = []
    all_clear = True
    overlay_found = []
    overlay_categories = ["AI Interview Copilots", "Screen Overlay Tools"]
    overlay_processes = {}
    for proc_pattern, tool_data in KNOWN_TOOLS.items():
        if tool_data.get("category") in overlay_categories:
            overlay_processes[proc_pattern.lower()] = tool_data["name"]
            overlay_processes[proc_pattern.lower() + ".exe"] = tool_data["name"]
    try:
        snapshot = ctypes.windll.kernel32.CreateToolhelp32Snapshot(0x00000002, 0)
        if snapshot != -1:
            pe = PROCESSENTRY32()
            pe.dwSize = ctypes.sizeof(PROCESSENTRY32)
            if ctypes.windll.kernel32.Process32First(snapshot, ctypes.byref(pe)):
                while True:
                    try:
                        proc_name = pe.szExeFile.decode('utf-8', errors='ignore').lower()
                        if proc_name in overlay_processes:
                            overlay_found.append(overlay_processes[proc_name])
                        proc_base = proc_name.rsplit('.', 1)[0] if '.' in proc_name else proc_name
                        if proc_base in overlay_processes:
                            overlay_found.append(overlay_processes[proc_base])
                    except:
                        pass
                    if not ctypes.windll.kernel32.Process32Next(snapshot, ctypes.byref(pe)):
                        break
            ctypes.windll.kernel32.CloseHandle(snapshot)
    except:
        pass
    if overlay_found:
        checks.append({"name": "AI Overlay Tools", "status": "fail", "detail": ", ".join(set(overlay_found))})
        all_clear = False
    else:
        checks.append({"name": "AI Overlay Tools", "status": "pass", "detail": "Clean"})
    if CLOUD_CONNECTED and CLOUD_SESSION_ID:
        try:
            payload = json.dumps({"status": "passed" if all_clear else "failed", "checks": checks, "fail_count": 0 if all_clear else 1, "warn_count": 0}).encode("utf-8")
            req = urllib.request.Request(
                f"{CLOUD_API_URL}/api/v1/sessions/{CLOUD_SESSION_ID}/precheck",
                data=payload,
                headers={'Content-Type': 'application/json', 'Authorization': f'Bearer {CLOUD_SESSION_TOKEN}'},
            )
            urllib.request.urlopen(req, timeout=5)
        except:
            pass


# ═══════════════════════════════════════════
#  System Tray Icon (Pure Win32 — No Dependencies)
# ═══════════════════════════════════════════

# Win32 Shell_NotifyIcon constants
NIF_ICON = 0x00000002
NIF_TIP = 0x00000004
NIF_INFO = 0x00000010
NIM_ADD = 0x00000000
NIM_MODIFY = 0x00000001
NIM_DELETE = 0x00000002
NIIF_INFO = 0x00000001

class NOTIFYICONDATA(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("hWnd", wintypes.HWND),
        ("uID", wintypes.UINT),
        ("uFlags", wintypes.UINT),
        ("uCallbackMessage", wintypes.UINT),
        ("hIcon", wintypes.HICON),
        ("szTip", wintypes.WCHAR * 128),
        ("dwState", wintypes.DWORD),
        ("dwStateMask", wintypes.DWORD),
        ("szInfo", wintypes.WCHAR * 256),
        ("uVersion", wintypes.UINT),
        ("szInfoTitle", wintypes.WCHAR * 64),
        ("dwInfoFlags", wintypes.DWORD),
    ]

_tray_nid = None
_tray_hwnd = None

def _start_tray_icon(session_code):
    """Add a system tray icon using pure Win32 Shell_NotifyIcon."""
    global _tray_nid, _tray_hwnd, _tray_icon
    try:
        shell32 = ctypes.windll.shell32

        # Get a system icon (shield icon IDI_SHIELD = 32518, or app icon)
        try:
            hicon = user32.LoadIconW(None, 32518)  # IDI_SHIELD
        except Exception:
            hicon = user32.LoadIconW(None, 32512)  # IDI_APPLICATION fallback

        # Create a hidden message window for the tray icon
        WNDPROC = ctypes.WINFUNCTYPE(ctypes.c_long, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)

        def _tray_wndproc(hwnd, msg, wparam, lparam):
            return user32.DefWindowProcW(hwnd, msg, wparam, lparam)

        _tray_wndproc_ref = WNDPROC(_tray_wndproc)
        _tray_icon = _tray_wndproc_ref  # prevent GC

        class WNDCLASSEXW(ctypes.Structure):
            _fields_ = [
                ("cbSize", wintypes.UINT),
                ("style", wintypes.UINT),
                ("lpfnWndProc", WNDPROC),
                ("cbClsExtra", ctypes.c_int),
                ("cbWndExtra", ctypes.c_int),
                ("hInstance", wintypes.HINSTANCE),
                ("hIcon", wintypes.HICON),
                ("hCursor", wintypes.HANDLE),
                ("hbrBackground", wintypes.HANDLE),
                ("lpszMenuName", wintypes.LPCWSTR),
                ("lpszClassName", wintypes.LPCWSTR),
                ("hIconSm", wintypes.HICON),
            ]

        wc = WNDCLASSEXW()
        wc.cbSize = ctypes.sizeof(WNDCLASSEXW)
        wc.lpfnWndProc = _tray_wndproc_ref
        wc.hInstance = kernel32.GetModuleHandleW(None)
        wc.lpszClassName = "DeGhostTrayClass"
        user32.RegisterClassExW(ctypes.byref(wc))

        _tray_hwnd = user32.CreateWindowExW(
            0, "DeGhostTrayClass", "DeGhost Tray", 0,
            0, 0, 0, 0, None, None, wc.hInstance, None
        )

        nid = NOTIFYICONDATA()
        nid.cbSize = ctypes.sizeof(NOTIFYICONDATA)
        nid.hWnd = _tray_hwnd
        nid.uID = 1001
        nid.uFlags = NIF_ICON | NIF_TIP | NIF_INFO
        nid.hIcon = hicon
        tip = f"DeGhost — Monitoring Active ({session_code})"
        nid.szTip = tip[:127]
        nid.szInfo = f"DeGhost is monitoring your session.\nSession: {session_code}"[:255]
        nid.szInfoTitle = "DeGhost Active"[:63]
        nid.dwInfoFlags = NIIF_INFO

        shell32.Shell_NotifyIconW(NIM_ADD, ctypes.byref(nid))
        _tray_nid = nid
    except Exception:
        pass


def _update_tray_tooltip(text):
    """Update the tray icon tooltip text."""
    global _tray_nid
    try:
        if _tray_nid:
            shell32 = ctypes.windll.shell32
            _tray_nid.uFlags = NIF_TIP
            _tray_nid.szTip = text[:127]
            shell32.Shell_NotifyIconW(NIM_MODIFY, ctypes.byref(_tray_nid))
    except Exception:
        pass


def _show_tray_balloon(title, message):
    """Show a balloon notification from the tray icon."""
    global _tray_nid
    try:
        if _tray_nid:
            shell32 = ctypes.windll.shell32
            _tray_nid.uFlags = NIF_INFO
            _tray_nid.szInfo = message[:255]
            _tray_nid.szInfoTitle = title[:63]
            _tray_nid.dwInfoFlags = NIIF_INFO
            shell32.Shell_NotifyIconW(NIM_MODIFY, ctypes.byref(_tray_nid))
    except Exception:
        pass


def _stop_tray_icon():
    """Remove the system tray icon."""
    global _tray_nid, _tray_hwnd, _tray_icon
    try:
        if _tray_nid:
            shell32 = ctypes.windll.shell32
            shell32.Shell_NotifyIconW(NIM_DELETE, ctypes.byref(_tray_nid))
            _tray_nid = None
        if _tray_hwnd:
            user32.DestroyWindow(_tray_hwnd)
            _tray_hwnd = None
        _tray_icon = None
    except Exception:
        pass


def _release_mutex():
    """Release the single-instance mutex so new instances can start."""
    global _single_instance_mutex
    try:
        if _single_instance_mutex:
            kernel32.ReleaseMutex(_single_instance_mutex)
            kernel32.CloseHandle(_single_instance_mutex)
            _single_instance_mutex = None
    except Exception:
        pass


def _on_session_ended():
    """Called when session ends. Updates pill UI — does NOT exit."""
    global _session_ended, _session_ended_by
    _session_ended = True
    if not _session_ended_by:
        _session_ended_by = "interviewer"
    _update_tray_tooltip("DeGhost — Session Ended")
    _show_tray_balloon("Session Complete", "Your interview monitoring has ended.")
    # Pill UI update is handled by _pill_check_state() via root.after()


def _candidate_end_session():
    """Candidate-initiated session end. Calls server API."""
    global _session_ended, _session_ended_by
    if _session_ended:
        return
    _session_ended = True
    _session_ended_by = "candidate"
    try:
        payload = json.dumps({"session_id": CLOUD_SESSION_ID}).encode('utf-8')
        req = urllib.request.Request(
            f"{CLOUD_API_URL}/api/v1/sessions/{CLOUD_SESSION_ID}/candidate-end",
            data=payload,
            headers={
                'Content-Type': 'application/json',
                'Authorization': f'Bearer {CLOUD_SESSION_TOKEN}',
            },
            method='POST',
        )
        urllib.request.urlopen(req, timeout=5)
    except Exception:
        pass


_pill_root = None  # Global reference to pill Tk root

def _create_floating_pill(session_code):
    """Create persistent floating status pill. Runs Tk mainloop on main thread.
    Shows connected/ended status. Candidate can end session via button."""
    global _pill_root
    try:
        import tkinter as tk

        BG = "#f0f1f4"
        CARD = "#ffffff"
        ACCENT = "#6366F1"
        TEXT = "#1a1a2e"
        DIM = "#9ca3af"
        BORDER = "#e2e5eb"
        GREEN = "#16a34a"
        RED = "#ef4444"
        W, H = 370, 52

        root = tk.Tk()
        _pill_root = root
        root.title("DeGhost")
        root.overrideredirect(True)
        root.configure(bg=BG)
        root.attributes("-topmost", True)
        root.attributes("-alpha", 0.97)

        # Position: bottom-right corner
        root.update_idletasks()
        sx = root.winfo_screenwidth() - W - 20
        sy = root.winfo_screenheight() - H - 60
        root.geometry(f"{W}x{H}+{sx}+{sy}")

        # Drag support
        _drag = {"x": 0, "y": 0}
        def _on_press(e):
            _drag["x"], _drag["y"] = e.x, e.y
        def _on_drag(e):
            root.geometry(f"+{root.winfo_x() + e.x - _drag['x']}+{root.winfo_y() + e.y - _drag['y']}")

        # Outer border
        outer = tk.Frame(root, bg=BORDER, bd=0)
        outer.pack(fill="both", expand=True, padx=1, pady=1)
        outer.bind("<Button-1>", _on_press)
        outer.bind("<B1-Motion>", _on_drag)

        # Main row
        row = tk.Frame(outer, bg=CARD)
        row.pack(fill="both", expand=True)
        row.bind("<Button-1>", _on_press)
        row.bind("<B1-Motion>", _on_drag)

        # Shield icon
        shield = tk.Label(row, text="\U0001f6e1", font=("Segoe UI", 11), bg=CARD, fg=ACCENT)
        shield.pack(side="left", padx=(10, 2))
        shield.bind("<Button-1>", _on_press)
        shield.bind("<B1-Motion>", _on_drag)

        # Brand
        brand = tk.Label(row, text="DeGhost", font=("Segoe UI", 10, "bold"), bg=CARD, fg=TEXT)
        brand.pack(side="left", padx=(0, 6))
        brand.bind("<Button-1>", _on_press)
        brand.bind("<B1-Motion>", _on_drag)

        # Separator
        tk.Frame(row, bg=BORDER, width=1).pack(side="left", fill="y", padx=4, pady=8)

        # Status dot
        status_dot = tk.Label(row, text="\u25cf", font=("Segoe UI", 9), bg=CARD, fg=GREEN)
        status_dot.pack(side="left", padx=(4, 3))

        # Status text
        status_label = tk.Label(row, text="Connected", font=("Segoe UI", 9, "bold"), bg=CARD, fg=GREEN)
        status_label.pack(side="left")

        # Session code
        code_label = tk.Label(row, text=f" {session_code}", font=("Consolas", 9), bg=CARD, fg=DIM)
        code_label.pack(side="left", padx=(4, 0))

        # End / Close button
        btn_text = tk.StringVar(value="End")
        def _on_btn_click():
            if _session_ended:
                # Close button — exit process
                _cleanup_and_exit()
            else:
                # End session
                _candidate_end_session()
                # UI update will happen via _pill_check_state

        btn = tk.Button(row, textvariable=btn_text, font=("Segoe UI", 8, "bold"),
                        bg="#e8eaef", fg=DIM, activebackground="#d1d5db",
                        activeforeground=TEXT, relief="flat", cursor="hand2",
                        command=_on_btn_click, borderwidth=0, padx=10, pady=2)
        btn.pack(side="right", padx=(0, 8))

        # Hover effects for End button
        def _btn_enter(e):
            if not _session_ended:
                btn.config(bg=RED, fg="#fff")
            else:
                btn.config(bg=ACCENT, fg="#fff")
        def _btn_leave(e):
            btn.config(bg="#e8eaef", fg=DIM)
        btn.bind("<Enter>", _btn_enter)
        btn.bind("<Leave>", _btn_leave)

        def _cleanup_and_exit():
            """Clean shutdown from pill close."""
            try:
                root.destroy()
            except Exception:
                pass
            _stop_tray_icon()
            _release_mutex()
            end_cloud_session()
            save_session_summary()
            os._exit(0)

        def _update_pill_ended():
            """Update pill to show ended state."""
            status_dot.config(fg="#9ca3af")
            status_label.config(text="Session Ended", fg="#9ca3af")
            code_label.config(text="")
            btn_text.set("Close")
            btn.config(bg="#e8eaef", fg=DIM)

        def _pill_check_state():
            """Periodic check for session state changes (called via root.after)."""
            if _session_ended:
                _update_pill_ended()
                return  # Stop checking — pill stays until user clicks Close
            root.after(1000, _pill_check_state)

        # Start state checker
        root.after(1000, _pill_check_state)

        # Also run scan operations periodically via after()
        def _scan_tick():
            if _session_ended:
                return
            try:
                scan_windows()
                scan_running_processes()
            except Exception:
                pass
            root.after(POLL_INTERVAL * 1000, _scan_tick)

        root.after(POLL_INTERVAL * 1000, _scan_tick)

        # No close button on title bar — only via End/Close button
        root.protocol("WM_DELETE_WINDOW", lambda: None)

        root.mainloop()

        # If mainloop exits (shouldn't normally), clean up
        if _session_ended:
            _cleanup_and_exit()

    except Exception:
        # If pill fails to create, fall back to polling loop
        polling_loop(0)
        if _session_ended:
            _stop_tray_icon()
            _release_mutex()
            end_cloud_session()
            save_session_summary()
            os._exit(0)


def run_scanner():
    """Main entry. Opens GUI for code, then runs silently in background."""
    global _single_instance_mutex
    ERROR_ALREADY_EXISTS = 183
    _single_instance_mutex = kernel32.CreateMutexW(None, False, "Global\\DeGhost_Scanner_SingleInstance_Mutex")
    if kernel32.GetLastError() == ERROR_ALREADY_EXISTS:
        try:
            import tkinter as tk
            BG, CARD, ACCENT, TEXT, DIM, BORDER = "#f8f9fb", "#ffffff", "#6366F1", "#1a1a2e", "#9ca3af", "#e2e5eb"
            W, H = 380, 200
            r = tk.Tk(); r.overrideredirect(True); r.configure(bg=BG); r.attributes("-topmost", True)
            r.update_idletasks()
            r.geometry(f"{W}x{H}+{(r.winfo_screenwidth()-W)//2}+{(r.winfo_screenheight()-H)//2}")
            _d = {"x": 0, "y": 0}
            def _p(e): _d["x"], _d["y"] = e.x, e.y
            def _m(e): r.geometry(f"+{r.winfo_x()+e.x-_d['x']}+{r.winfo_y()+e.y-_d['y']}")
            o = tk.Frame(r, bg=BORDER); o.pack(fill="both", expand=True, padx=1, pady=1)
            tb = tk.Frame(o, bg=CARD, height=36); tb.pack(fill="x"); tb.pack_propagate(False)
            tb.bind("<Button-1>", _p); tb.bind("<B1-Motion>", _m)
            tk.Label(tb, text="\U0001f6e1", font=("Segoe UI", 10), bg=CARD, fg=ACCENT).pack(side="left", padx=(12,4))
            tk.Label(tb, text="DeGhost", font=("Segoe UI", 10, "bold"), bg=CARD, fg=TEXT).pack(side="left")
            cb = tk.Label(tb, text="\u2715", font=("Segoe UI", 10), bg=CARD, fg=DIM, cursor="hand2", padx=12)
            cb.pack(side="right"); cb.bind("<Button-1>", lambda e: r.destroy())
            tk.Frame(o, bg=BORDER, height=1).pack(fill="x")
            bd = tk.Frame(o, bg=BG); bd.pack(fill="both", expand=True)
            cf = tk.Frame(bd, bg=BG); cf.pack(expand=True)
            tk.Label(cf, text="\u26A0", font=("Segoe UI", 28), bg=BG, fg="#f59e0b").pack(pady=(16, 4))
            tk.Label(cf, text="Already Running", font=("Segoe UI", 14, "bold"), bg=BG, fg=TEXT).pack()
            tk.Label(cf, text="DeGhost is already active in another session.", font=("Segoe UI", 9), bg=BG, fg="#9ca3af").pack(pady=(4, 0))
            btn = tk.Button(cf, text="OK", font=("Segoe UI", 10, "bold"), bg=ACCENT, fg="#fff",
                            activebackground="#4f46e5", relief="flat", cursor="hand2", width=12,
                            command=r.destroy, borderwidth=0, padx=8, pady=6)
            btn.pack(pady=(12, 16))
            r.protocol("WM_DELETE_WINDOW", r.destroy)
            r.mainloop()
        except: pass
        sys.exit(0)

    ensure_log_dir()

    global CLOUD_API_URL
    session_code = os.environ.get("DEGHOST_SESSION_CODE", "")
    run_duration = 0

    # Parse CLI args
    args = sys.argv[1:]
    i = 0
    while i < len(args):
        arg = args[i]
        if arg in ("--code", "-c") and i + 1 < len(args):
            session_code = args[i + 1].strip()
            i += 2
        elif arg in ("--cloud", "--url") and i + 1 < len(args):
            CLOUD_API_URL = args[i + 1].strip().rstrip("/")
            i += 2
        elif arg in ("--duration", "-d", "--timeout") and i + 1 < len(args):
            try: run_duration = int(args[i + 1].strip())
            except ValueError: run_duration = 0
            i += 2
        elif len(arg) == 6 and not session_code and not arg.startswith("-"):
            session_code = arg
            i += 1
        else:
            i += 1


    # GUI prompt if no code yet
    if not session_code:
        session_code = prompt_code_gui()

    if not session_code:
        sys.exit(0)

    # Connect to cloud
    join_cloud_session(session_code)

    if not CLOUD_CONNECTED:
        try:
            import tkinter as tk
            BG, CARD, ACCENT, TEXT, DIM, BORDER = "#f8f9fb", "#ffffff", "#6366F1", "#1a1a2e", "#9ca3af", "#e2e5eb"
            ERR = "#ef4444"
            W, H = 400, 220
            r = tk.Tk(); r.overrideredirect(True); r.configure(bg=BG); r.attributes("-topmost", True)
            r.update_idletasks()
            r.geometry(f"{W}x{H}+{(r.winfo_screenwidth()-W)//2}+{(r.winfo_screenheight()-H)//2}")
            _d = {"x": 0, "y": 0}
            def _p(e): _d["x"], _d["y"] = e.x, e.y
            def _m(e): r.geometry(f"+{r.winfo_x()+e.x-_d['x']}+{r.winfo_y()+e.y-_d['y']}")
            o = tk.Frame(r, bg=BORDER); o.pack(fill="both", expand=True, padx=1, pady=1)
            tb = tk.Frame(o, bg=CARD, height=36); tb.pack(fill="x"); tb.pack_propagate(False)
            tb.bind("<Button-1>", _p); tb.bind("<B1-Motion>", _m)
            tk.Label(tb, text="\U0001f6e1", font=("Segoe UI", 10), bg=CARD, fg=ACCENT).pack(side="left", padx=(12,4))
            tk.Label(tb, text="DeGhost", font=("Segoe UI", 10, "bold"), bg=CARD, fg=TEXT).pack(side="left")
            cb = tk.Label(tb, text="\u2715", font=("Segoe UI", 10), bg=CARD, fg=DIM, cursor="hand2", padx=12)
            cb.pack(side="right"); cb.bind("<Button-1>", lambda e: r.destroy())
            tk.Frame(o, bg=BORDER, height=1).pack(fill="x")
            bd = tk.Frame(o, bg=BG); bd.pack(fill="both", expand=True)
            cf = tk.Frame(bd, bg=BG); cf.pack(expand=True)
            tk.Label(cf, text="\u2716", font=("Segoe UI", 28), bg=BG, fg=ERR).pack(pady=(16, 4))
            tk.Label(cf, text="Connection Failed", font=("Segoe UI", 14, "bold"), bg=BG, fg=TEXT).pack()
            tk.Label(cf, text="Could not connect to session.\nCheck your code and try again.",
                     font=("Segoe UI", 9), bg=BG, fg="#9ca3af", justify="center").pack(pady=(4, 0))
            btn = tk.Button(cf, text="Try Again", font=("Segoe UI", 10, "bold"), bg=ACCENT, fg="#fff",
                            activebackground="#4f46e5", relief="flat", cursor="hand2", width=12,
                            command=r.destroy, borderwidth=0, padx=8, pady=6)
            btn.pack(pady=(12, 16))
            r.protocol("WM_DELETE_WINDOW", r.destroy)
            r.mainloop()
        except: pass
        sys.exit(1)

    # Show connected status window briefly, then hide
    _show_connected_gui(session_code)

    # Silent precheck + boot scan
    _run_silent_precheck()
    scan_running_processes()

    # Start monitoring threads
    hb_thread = threading.Thread(target=heartbeat_loop, daemon=True, name="heartbeat")
    hb_thread.start()
    event_thread = threading.Thread(target=start_event_monitor, daemon=True, name="event_monitor")
    event_thread.start()
    proc_thread = threading.Thread(target=start_process_watcher, daemon=True, name="process_watcher")
    proc_thread.start()
    recheck_thread = threading.Thread(target=recheck_loop, daemon=True, name="recheck")
    recheck_thread.start()

    # Floating pill on main thread (blocks) — handles polling, status, and session end
    _create_floating_pill(session_code)


def _show_connected_gui(code):
    """Stub — floating pill handles connected status."""
    pass
def end_cloud_session():
    """Notify cloud API that the session has ended."""
    global CLOUD_CONNECTED
    if not CLOUD_CONNECTED or not CLOUD_SESSION_ID:
        return
    try:
        payload = json.dumps({
            "session_id": CLOUD_SESSION_ID,
            "integrity": get_integrity_score(),
            "status": "completed",
            "total_alerts": len(session_events),
        }).encode('utf-8')
        req = urllib.request.Request(
            f"{CLOUD_API_URL}/api/v1/sessions/{CLOUD_SESSION_ID}/scanner-end",
            data=payload,
            headers={
                'Content-Type': 'application/json',
                'Authorization': f'Bearer {CLOUD_SESSION_TOKEN}',
            },
            method='POST',
        )
        urllib.request.urlopen(req, timeout=3)
        print("  [Cloud] Session ended in cloud")
        CLOUD_CONNECTED = False
    except Exception as e:
        print(f"  [Cloud] Failed to end session: {e}")


# Register atexit handler so Python exits cleanly notify the cloud
import atexit
atexit.register(_release_mutex)
atexit.register(end_cloud_session)
atexit.register(save_session_summary)

# Windows Console Handler for clean shutdown on Ctrl+C or window close ([X] button)
PHANDLER_ROUTINE = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.DWORD)

def _win_console_ctrl_handler(dwCtrlType):
    _release_mutex()
    end_cloud_session()
    save_session_summary()
    return False

_console_ctrl_handler_ref = PHANDLER_ROUTINE(_win_console_ctrl_handler)
kernel32.SetConsoleCtrlHandler(_console_ctrl_handler_ref, True)


# ═══════════════════════════════════════════
#  Main Entry Point
# ═══════════════════════════════════════════

if __name__ == "__main__":
    try:
        run_scanner()
    except KeyboardInterrupt:
        print("\n[Scanner] Stopped by user.")
    except Exception as e:
        print(f"\n[Scanner] Exited: {e}")
    finally:
        _release_mutex()
        end_cloud_session()
        save_session_summary()
        print(f"[Scanner] Total alerts this session: {len(session_events)}")
