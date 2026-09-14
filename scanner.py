"""
DeGhost Scanner v4.0 (Multi-Threaded Architecture)
==================================================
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
DEDUP_WINDOW = 30           # seconds — allow re-detection after this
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
    "teamviewer": {"name": "TeamViewer", "category": "Remote Access (RAT)", "risk_boost": 40},
    "teamviewer_service": {"name": "TeamViewer", "category": "Remote Access (RAT)", "risk_boost": 40},
    "anydesk": {"name": "AnyDesk", "category": "Remote Access (RAT)", "risk_boost": 40},
    "rustdesk": {"name": "RustDesk", "category": "Remote Access (RAT)", "risk_boost": 40},
    "winvnc": {"name": "UltraVNC", "category": "Remote Access (RAT)", "risk_boost": 40},
    "ultravnc": {"name": "UltraVNC", "category": "Remote Access (RAT)", "risk_boost": 40},
    "tvnserver": {"name": "TightVNC", "category": "Remote Access (RAT)", "risk_boost": 40},
    "tvnviewer": {"name": "TightVNC", "category": "Remote Access (RAT)", "risk_boost": 40},
    "tightvnc": {"name": "TightVNC", "category": "Remote Access (RAT)", "risk_boost": 40},
    "vncserver": {"name": "RealVNC", "category": "Remote Access (RAT)", "risk_boost": 40},
    "vncviewer": {"name": "RealVNC", "category": "Remote Access (RAT)", "risk_boost": 40},
    "vnc": {"name": "RealVNC", "category": "Remote Access (RAT)", "risk_boost": 40},
    "realvnc": {"name": "RealVNC", "category": "Remote Access (RAT)", "risk_boost": 40},
    "screenconnect": {"name": "ConnectWise", "category": "Remote Access (RAT)", "risk_boost": 40},
    "connectwise": {"name": "ConnectWise", "category": "Remote Access (RAT)", "risk_boost": 40},
    "splashtop": {"name": "Splashtop", "category": "Remote Access (RAT)", "risk_boost": 40},
    "sstransfer": {"name": "Splashtop", "category": "Remote Access (RAT)", "risk_boost": 40},
    "remoting_host": {"name": "Chrome Remote Desktop", "category": "Remote Access (RAT)", "risk_boost": 40},
    "remoting-host": {"name": "Chrome Remote Desktop", "category": "Remote Access (RAT)", "risk_boost": 40},
    "ultraviewer": {"name": "UltraViewer", "category": "Remote Access (RAT)", "risk_boost": 40},
    "rdpclip": {"name": "Windows RDP", "category": "Remote Access (RAT)", "risk_boost": 30},
    "mstsc": {"name": "Windows RDP Client", "category": "Remote Access (RAT)", "risk_boost": 30},
    "msra": {"name": "Windows Remote Assist", "category": "Remote Access (RAT)", "risk_boost": 30},
    "ammyy_admin": {"name": "Ammyy Admin", "category": "Remote Access (RAT)", "risk_boost": 40},
    "supremo": {"name": "Supremo Remote", "category": "Remote Access (RAT)", "risk_boost": 40},
    "bomgar-scc": {"name": "BeyondTrust (Bomgar)", "category": "Remote Access (RAT)", "risk_boost": 40},
    "logmein": {"name": "LogMeIn", "category": "Remote Access (RAT)", "risk_boost": 40},
    "chatgpt": {"name": "ChatGPT", "category": "AI Assistants", "risk_boost": 30},
    "claude": {"name": "Claude", "category": "AI Assistants", "risk_boost": 30},
    "gemini": {"name": "Gemini", "category": "AI Assistants", "risk_boost": 20},
    "copilot": {"name": "Copilot", "category": "AI Assistants", "risk_boost": 20},
    "mscopilot": {"name": "Copilot", "category": "AI Assistants", "risk_boost": 20},
    "mscopilot_proxy": {"name": "Copilot", "category": "AI Assistants", "risk_boost": 20},
    "perplexity": {"name": "Perplexity", "category": "AI Assistants", "risk_boost": 30},
    "phind": {"name": "Phind", "category": "AI Assistants", "risk_boost": 30},
    "deepseek": {"name": "DeepSeek", "category": "AI Assistants", "risk_boost": 30},
    "cursor": {"name": "Cursor AI", "category": "AI Assistants", "risk_boost": 35},
    "cursor.exe": {"name": "Cursor AI", "category": "AI Assistants", "risk_boost": 35},
    "windsurf": {"name": "Windsurf", "category": "AI Assistants", "risk_boost": 35},
    "windsurf.exe": {"name": "Windsurf", "category": "AI Assistants", "risk_boost": 35},
    "poe": {"name": "Poe AI", "category": "AI Assistants", "risk_boost": 25},
    "bolt": {"name": "Bolt.new Desktop", "category": "AI Assistants", "risk_boost": 30},
    "replit": {"name": "Replit Desktop", "category": "AI Assistants", "risk_boost": 25},
    "amazon-q": {"name": "Amazon Q Developer", "category": "AI Assistants", "risk_boost": 30},
    "amazonq": {"name": "Amazon Q Developer", "category": "AI Assistants", "risk_boost": 30},
    "tabnine": {"name": "Tabnine AI", "category": "AI Assistants", "risk_boost": 25},
    "codeium": {"name": "Codeium", "category": "AI Assistants", "risk_boost": 25},
    "supermaven": {"name": "Supermaven", "category": "AI Assistants", "risk_boost": 25},
    "cody": {"name": "Sourcegraph Cody", "category": "AI Assistants", "risk_boost": 25},
    "sourcegraph": {"name": "Sourcegraph Cody", "category": "AI Assistants", "risk_boost": 20},
    "continue": {"name": "Continue.dev", "category": "AI Assistants", "risk_boost": 20},
    "aider": {"name": "Aider", "category": "AI Assistants", "risk_boost": 30},
    "github-copilot": {"name": "GitHub Copilot", "category": "AI Assistants", "risk_boost": 20},
    "ollama": {"name": "Ollama", "category": "AI Assistants", "risk_boost": 40},
    "lm-studio": {"name": "LM Studio", "category": "AI Assistants", "risk_boost": 40},
    "lmstudio": {"name": "LM Studio", "category": "AI Assistants", "risk_boost": 40},
    "llama": {"name": "llama.cpp", "category": "AI Assistants", "risk_boost": 40},
    "koboldcpp": {"name": "KoboldCPP", "category": "AI Assistants", "risk_boost": 40},
    "gpt4all": {"name": "GPT4All", "category": "AI Assistants", "risk_boost": 40},
    "jan": {"name": "Jan.ai", "category": "AI Assistants", "risk_boost": 35},
    "vllm": {"name": "vLLM", "category": "AI Assistants", "risk_boost": 40},
    "text-generation": {"name": "Text Gen WebUI", "category": "AI Assistants", "risk_boost": 35},
    "localai": {"name": "LocalAI", "category": "AI Assistants", "risk_boost": 40},
    "llamafile": {"name": "LlamaFile", "category": "AI Assistants", "risk_boost": 40},
    "mlx-server": {"name": "MLX Server", "category": "AI Assistants", "risk_boost": 35},
    "openinterpreter": {"name": "Open Interpreter", "category": "AI Assistants", "risk_boost": 40},
    "open-interpreter": {"name": "Open Interpreter", "category": "AI Assistants", "risk_boost": 40},
    "msty": {"name": "Msty.app", "category": "AI Assistants", "risk_boost": 35},
    "obs64": {"name": "OBS Studio", "category": "Screen Recording", "risk_boost": 20},
    "obs": {"name": "OBS Studio", "category": "Screen Recording", "risk_boost": 20},
    "obs32": {"name": "OBS Studio", "category": "Screen Recording", "risk_boost": 20},
    "streamlabs": {"name": "OBS Studio", "category": "Screen Recording", "risk_boost": 20},
    "loom": {"name": "Loom", "category": "Screen Recording", "risk_boost": 15},
    "camtasia": {"name": "Camtasia", "category": "Screen Recording", "risk_boost": 15},
    "camtasiastudio": {"name": "Camtasia", "category": "Screen Recording", "risk_boost": 15},
    "bandicam": {"name": "Bandicam", "category": "Screen Recording", "risk_boost": 20},
    "bdcam": {"name": "Bandicam", "category": "Screen Recording", "risk_boost": 20},
    "sharex": {"name": "ShareX", "category": "Screen Recording", "risk_boost": 10},
    "screenpal": {"name": "ScreenPal", "category": "Screen Recording", "risk_boost": 15},
    "screencastify": {"name": "Screencastify", "category": "Screen Recording", "risk_boost": 15},
    "screenrec": {"name": "ScreenRec", "category": "Screen Recording", "risk_boost": 15},
    "virtualdisplaymanager": {"name": "Virtual Display Manager", "category": "Virtual Display", "risk_boost": 35},
    "virtual-display-manager": {"name": "Virtual Display Manager", "category": "Virtual Display", "risk_boost": 35},
    "vdm": {"name": "Virtual Display Manager", "category": "Virtual Display", "risk_boost": 35},
    "spacedesk": {"name": "spacedesk", "category": "Virtual Display", "risk_boost": 35},
    "spacedeskservice": {"name": "spacedesk", "category": "Virtual Display", "risk_boost": 35},
    "spacedeskview": {"name": "spacedesk", "category": "Virtual Display", "risk_boost": 35},
    "parsec": {"name": "Parsec", "category": "Virtual Display", "risk_boost": 35},
    "parsecd": {"name": "Parsec", "category": "Virtual Display", "risk_boost": 35},
    "moonlight": {"name": "Moonlight", "category": "Virtual Display", "risk_boost": 35},
    "sunshine": {"name": "Sunshine", "category": "Virtual Display", "risk_boost": 35},
    "virtualdesktop": {"name": "Virtual Desktop", "category": "Virtual Display", "risk_boost": 35},
    "virtualdesktop.streamer": {"name": "Virtual Desktop", "category": "Virtual Display", "risk_boost": 35},
    "chatgpt browser": {"name": "ChatGPT Browser", "category": "Browser Extensions", "risk_boost": 25},
    "chatgpt-extension": {"name": "ChatGPT Browser", "category": "Browser Extensions", "risk_boost": 25},
    "claude browser": {"name": "Claude Browser", "category": "Browser Extensions", "risk_boost": 25},
    "claude-extension": {"name": "Claude Browser", "category": "Browser Extensions", "risk_boost": 25},
    "bard tab": {"name": "Bard Tab", "category": "Browser Extensions", "risk_boost": 25},
    "bard-extension": {"name": "Bard Tab", "category": "Browser Extensions", "risk_boost": 25},
    "stackoverflow ai": {"name": "StackOverflow AI", "category": "Browser Extensions", "risk_boost": 25},
    "overflowai": {"name": "StackOverflow AI", "category": "Browser Extensions", "risk_boost": 25},
    "github copilot chat": {"name": "GitHub Copilot Chat", "category": "Browser Extensions", "risk_boost": 25},
    "copilot chat": {"name": "GitHub Copilot Chat", "category": "Browser Extensions", "risk_boost": 25},
    "monica": {"name": "Monica AI", "category": "Browser Extensions", "risk_boost": 25},
    "monicaai": {"name": "Monica AI", "category": "Browser Extensions", "risk_boost": 25},
    "merlin": {"name": "Merlin AI", "category": "Browser Extensions", "risk_boost": 25},
    "merlinai": {"name": "Merlin AI", "category": "Browser Extensions", "risk_boost": 25},
    "maxai": {"name": "MaxAI", "category": "Browser Extensions", "risk_boost": 25},
    "sider": {"name": "Sider AI", "category": "Browser Extensions", "risk_boost": 25},
    "siderai": {"name": "Sider AI", "category": "Browser Extensions", "risk_boost": 25},
    "harpa": {"name": "Harpa AI", "category": "Browser Extensions", "risk_boost": 25},
    "jasper": {"name": "Jasper AI", "category": "Browser Extensions", "risk_boost": 20},
    "writesonic": {"name": "Writesonic", "category": "Browser Extensions", "risk_boost": 20},
    "compose-ai": {"name": "Compose AI", "category": "Browser Extensions", "risk_boost": 25},
    "hyperwrite": {"name": "HyperWrite", "category": "Browser Extensions", "risk_boost": 25},
    "textblaze": {"name": "Text Blaze", "category": "Browser Extensions", "risk_boost": 15},
    "autohotkey": {"name": "AutoHotkey", "category": "Automation", "risk_boost": 35},
    "autohotkey64": {"name": "AutoHotkey", "category": "Automation", "risk_boost": 35},
    "autohotkey32": {"name": "AutoHotkey", "category": "Automation", "risk_boost": 35},
    "ahk": {"name": "AutoHotkey", "category": "Automation", "risk_boost": 35},
    "autoit": {"name": "AutoIt", "category": "Automation", "risk_boost": 35},
    "autoit3": {"name": "AutoIt", "category": "Automation", "risk_boost": 35},
    "autoit3_x64": {"name": "AutoIt", "category": "Automation", "risk_boost": 35},
    "macrorecorder": {"name": "Macro Recorder", "category": "Automation", "risk_boost": 30},
    "macro-recorder": {"name": "Macro Recorder", "category": "Automation", "risk_boost": 30},
    "tinytask": {"name": "TinyTask", "category": "Automation", "risk_boost": 30},
    "robotask": {"name": "RoboTask", "category": "Automation", "risk_boost": 30},
    "nordvpn": {"name": "NordVPN", "category": "Network/VPN", "risk_boost": 25},
    "nordvpn-service": {"name": "NordVPN", "category": "Network/VPN", "risk_boost": 25},
    "expressvpn": {"name": "ExpressVPN", "category": "Network/VPN", "risk_boost": 25},
    "expressvpn-service": {"name": "ExpressVPN", "category": "Network/VPN", "risk_boost": 25},
    "surfshark": {"name": "Surfshark", "category": "Network/VPN", "risk_boost": 25},
    "surfsharkservice": {"name": "Surfshark", "category": "Network/VPN", "risk_boost": 25},
    "protonvpn": {"name": "ProtonVPN", "category": "Network/VPN", "risk_boost": 25},
    "protonvpnservice": {"name": "ProtonVPN", "category": "Network/VPN", "risk_boost": 25},
    "windscribe": {"name": "Windscribe", "category": "Network/VPN", "risk_boost": 25},
    "windscribeservice": {"name": "Windscribe", "category": "Network/VPN", "risk_boost": 25},
    "mullvad-vpn": {"name": "Mullvad", "category": "Network/VPN", "risk_boost": 25},
    "mullvad": {"name": "Mullvad", "category": "Network/VPN", "risk_boost": 25},
    "wireguard": {"name": "WireGuard", "category": "Network/VPN", "risk_boost": 25},
    "otter": {"name": "Otter.ai", "category": "Voice/STT", "risk_boost": 30},
    "otterai": {"name": "Otter.ai", "category": "Voice/STT", "risk_boost": 30},
    "fireflies": {"name": "Fireflies.ai", "category": "Voice/STT", "risk_boost": 30},
    "firefliesai": {"name": "Fireflies.ai", "category": "Voice/STT", "risk_boost": 30},
    "krisp": {"name": "Krisp AI", "category": "Voice/STT", "risk_boost": 20},
    "whisper": {"name": "Whisper (OpenAI STT)", "category": "Voice/STT", "risk_boost": 35},
    "vosk": {"name": "Vosk (Offline STT)", "category": "Voice/STT", "risk_boost": 35},
    "deepgram": {"name": "Deepgram", "category": "Voice/STT", "risk_boost": 30},
    "assemblyai": {"name": "AssemblyAI", "category": "Voice/STT", "risk_boost": 30},
    "tactiq": {"name": "Tactiq", "category": "Voice/STT", "risk_boost": 25},
    "notta": {"name": "Notta AI", "category": "Voice/STT", "risk_boost": 25},
    "tldv": {"name": "tl;dv", "category": "Voice/STT", "risk_boost": 25},
    "fathom": {"name": "Fathom", "category": "Voice/STT", "risk_boost": 25},
    "grain": {"name": "Grain", "category": "Voice/STT", "risk_boost": 25},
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
        payload = json.dumps(payload_dict).encode('utf-8')
        req = urllib.request.Request(
            f"{CLOUD_API_URL}{endpoint}",
            data=payload,
            headers={
                'Content-Type': 'application/json',
                'Authorization': f'Bearer {CLOUD_SESSION_TOKEN}',
            }
        )
        urllib.request.urlopen(req, timeout=5)
        return True
    except Exception:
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
    if CLOUD_CONNECTED:
        if not _send_to_cloud("/api/v1/alerts", evidence):
            _alert_retry_queue.append((evidence.copy(), 0))

    # Send to local dashboard (always, as fallback)
    _send_to_local(evidence)


# ═══════════════════════════════════════════
#  VM / Sandbox Detection (v5.0)
# ═══════════════════════════════════════════

# Known VM-related processes
VM_PROCESSES = {
    "vmtoolsd.exe":       "VMware",
    "vmwaretray.exe":     "VMware",
    "vmwareuser.exe":     "VMware",
    "vmacthlp.exe":       "VMware",
    "vboxservice.exe":    "VirtualBox",
    "vboxtray.exe":       "VirtualBox",
    "vboxclient.exe":     "VirtualBox",
    "qemu-ga.exe":        "QEMU/KVM",
    "spice-vdagent.exe":  "QEMU/KVM (Spice)",
    "xenservice.exe":     "Xen/Citrix",
    "prl_tools.exe":      "Parallels",
    "prl_cc.exe":         "Parallels",
}

# Known VM MAC address prefixes (OUI)
VM_MAC_PREFIXES = {
    "00:0c:29": "VMware",
    "00:50:56": "VMware",
    "00:05:69": "VMware",
    "08:00:27": "VirtualBox",
    "0a:00:27": "VirtualBox",
    "00:15:5d": "Hyper-V",
    "00:1c:42": "Parallels",
    "52:54:00": "QEMU/KVM",
    "00:16:3e": "Xen",
}

# Track if VM alert already sent this session
_vm_alerted = False


def detect_vm():
    """Run all VM/Sandbox detection checks. Returns dict of findings or None."""
    findings = []
    vm_type = None
    
    # ── Check 1: WMI System Model ──
    try:
        result = subprocess.run(
            ["powershell", "-NoProfile", "-Command",
             "Get-CimInstance -ClassName Win32_ComputerSystem | "
             "Select-Object Manufacturer, Model | ConvertTo-Json -Compress"],
            capture_output=True, text=True, timeout=5,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        if result.returncode == 0 and result.stdout.strip():
            data = json.loads(result.stdout.strip())
            model = (data.get("Model", "") or "").lower()
            manufacturer = (data.get("Manufacturer", "") or "").lower()
            
            vm_keywords = {
                "virtual": "Generic VM",
                "vmware": "VMware",
                "virtualbox": "VirtualBox",
                "kvm": "QEMU/KVM",
                "qemu": "QEMU/KVM",
                "xen": "Xen/Citrix",
                "hyper-v": "Hyper-V",
                "parallels": "Parallels",
                "bhyve": "bhyve",
            }
            for keyword, vm_name in vm_keywords.items():
                if keyword in model or keyword in manufacturer:
                    findings.append(f"WMI: Model='{data.get('Model')}', Manufacturer='{data.get('Manufacturer')}'")
                    vm_type = vm_name
                    break
    except Exception:
        pass
    
    # ── Check 2: VM Processes Running ──
    try:
        current_procs = get_process_snapshot()
        for pid, proc_name in current_procs.items():
            if proc_name in VM_PROCESSES:
                detected_vm = VM_PROCESSES[proc_name]
                findings.append(f"Process: {proc_name} (PID: {pid}) -> {detected_vm}")
                if not vm_type:
                    vm_type = detected_vm
    except Exception:
        pass
    
    # ── Check 3: MAC Address Prefixes ──
    try:
        result = subprocess.run(
            ["getmac", "/fo", "csv", "/nh"],
            capture_output=True, text=True, timeout=5,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        if result.returncode == 0:
            for line in result.stdout.strip().splitlines():
                parts = line.strip('"').split('","')
                if parts:
                    mac = parts[0].lower().replace("-", ":")
                    prefix = mac[:8]
                    if prefix in VM_MAC_PREFIXES:
                        detected_vm = VM_MAC_PREFIXES[prefix]
                        findings.append(f"MAC: {mac} -> {detected_vm}")
                        if not vm_type:
                            vm_type = detected_vm
    except Exception:
        pass
    
    # ── Check 4: Registry Keys ──
    try:
        import winreg
        vm_registry_keys = [
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\VMware, Inc.\VMware Tools", "VMware"),
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Oracle\VirtualBox Guest Additions", "VirtualBox"),
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters", "Hyper-V"),
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Parallels\Parallels Tools", "Parallels"),
        ]
        for hive, key_path, vm_name in vm_registry_keys:
            try:
                key = winreg.OpenKey(hive, key_path)
                winreg.CloseKey(key)
                findings.append(f"Registry: {key_path} -> {vm_name}")
                if not vm_type:
                    vm_type = vm_name
            except FileNotFoundError:
                pass
    except ImportError:
        pass
    
    if not findings:
        return None
    
    return {
        "is_vm": True,
        "vm_type": vm_type or "Unknown VM",
        "findings": findings,
        "checks_passed": len(findings),
    }


def run_vm_check():
    """Execute VM detection and send alert if VM is found."""
    global _vm_alerted
    if _vm_alerted:
        return
    
    vm_result = detect_vm()
    if not vm_result:
        print("  [VM Check] No virtual machine detected")
        return
    
    _vm_alerted = True
    timestamp = datetime.now().isoformat()
    
    evidence = {
        "timestamp": timestamp,
        "session_id": SESSION_ID,
        "alert_type": "VM_DETECTED",
        "detection_method": "VM_SCAN",
        "vm_type": vm_result["vm_type"],
        "vm_findings": vm_result["findings"],
        "checks_passed": vm_result["checks_passed"],
        "risk_score": 85,
        "risk_level": "High",
        "tool_name": vm_result["vm_type"],
        "tool_category": "Virtual Machine",
        "process_name": "System",
        "window_title": f"Virtual Machine: {vm_result['vm_type']}",
        "exe_path": "N/A",
        "pid": 0,
        "sha256": "N/A",
        "display_affinity": "N/A",
    }
    
    # Save and send
    save_evidence(evidence)
    session_events.append(evidence)
    send_alert(evidence)
    
    print(f"\n{'='*55}")
    print(f"  [!!] ALERT: VIRTUAL MACHINE DETECTED")
    print(f"{'='*55}")
    print(f"  VM Type:      {vm_result['vm_type']}")
    print(f"  Evidence:")
    for finding in vm_result["findings"]:
        print(f"    - {finding}")
    print(f"  Risk Score:   85 (High)")
    print(f"{'='*55}\n")


# ═══════════════════════════════════════════
#  Remote Access Tool (RAT) Detection (v5.0)
# ═══════════════════════════════════════════

# Known remote access tools — process name (lowercase) → display name
RAT_TOOLS = {
    "anydesk.exe": {"name": "AnyDesk", "category": "Remote Access (RAT)", "risk": 85},
    "teamviewer.exe": {"name": "TeamViewer", "category": "Remote Access (RAT)", "risk": 85},
    "teamviewer_service.exe": {"name": "TeamViewer", "category": "Remote Access (RAT)", "risk": 85},
    "rustdesk.exe": {"name": "RustDesk", "category": "Remote Access (RAT)", "risk": 85},
    "winvnc.exe": {"name": "UltraVNC", "category": "Remote Access (RAT)", "risk": 80},
    "ultravnc.exe": {"name": "UltraVNC", "category": "Remote Access (RAT)", "risk": 80},
    "tvnserver.exe": {"name": "TightVNC", "category": "Remote Access (RAT)", "risk": 80},
    "tvnviewer.exe": {"name": "TightVNC", "category": "Remote Access (RAT)", "risk": 80},
    "tightvnc.exe": {"name": "TightVNC", "category": "Remote Access (RAT)", "risk": 80},
    "vncserver.exe": {"name": "RealVNC", "category": "Remote Access (RAT)", "risk": 80},
    "vncviewer.exe": {"name": "RealVNC", "category": "Remote Access (RAT)", "risk": 80},
    "vnc.exe": {"name": "RealVNC", "category": "Remote Access (RAT)", "risk": 80},
    "realvnc.exe": {"name": "RealVNC", "category": "Remote Access (RAT)", "risk": 80},
    "screenconnect.exe": {"name": "ConnectWise", "category": "Remote Access (RAT)", "risk": 85},
    "screenconnect.client.exe": {"name": "ConnectWise", "category": "Remote Access (RAT)", "risk": 85},
    "connectwise.exe": {"name": "ConnectWise", "category": "Remote Access (RAT)", "risk": 85},
    "splashtop.exe": {"name": "Splashtop", "category": "Remote Access (RAT)", "risk": 80},
    "sstransfer.exe": {"name": "Splashtop", "category": "Remote Access (RAT)", "risk": 80},
    "remoting_host.exe": {"name": "Chrome Remote Desktop", "category": "Remote Access (RAT)", "risk": 80},
    "ultraviewer.exe": {"name": "UltraViewer", "category": "Remote Access (RAT)", "risk": 80},
    "rdpclip.exe": {"name": "Windows RDP", "category": "Remote Access (RAT)", "risk": 60},
    "mstsc.exe": {"name": "Windows RDP Client", "category": "Remote Access (RAT)", "risk": 70},
    "msra.exe": {"name": "Windows Remote Assist", "category": "Remote Access (RAT)", "risk": 70},
    "ammyy_admin.exe": {"name": "Ammyy Admin", "category": "Remote Access (RAT)", "risk": 85},
    "supremo.exe": {"name": "Supremo Remote", "category": "Remote Access (RAT)", "risk": 80},
    "bomgar-scc.exe": {"name": "BeyondTrust (Bomgar)", "category": "Remote Access (RAT)", "risk": 70},
    "logmein.exe": {"name": "LogMeIn", "category": "Remote Access (RAT)", "risk": 75},
}

# Track RATs already alerted this session (by process name)
_alerted_rats = set()


def detect_rats():
    """Scan for running remote access tools. Returns list of findings."""
    findings = []
    try:
        current_procs = get_process_snapshot()
        for pid, proc_name in current_procs.items():
            if proc_name in RAT_TOOLS and proc_name not in _alerted_rats:
                rat_info = RAT_TOOLS[proc_name]
                findings.append({
                    "process": proc_name,
                    "pid": pid,
                    "name": rat_info["name"],
                    "risk": rat_info["risk"],
                })
    except Exception:
        pass
    return findings


def run_rat_check():
    """Execute RAT detection and send alerts for each found tool."""
    findings = detect_rats()
    if not findings:
        return
    
    for rat in findings:
        _alerted_rats.add(rat["process"])
        timestamp = datetime.now().isoformat()
        
        evidence = {
            "timestamp": timestamp,
            "session_id": CLOUD_SESSION_ID or SESSION_ID,
            "alert_type": "RAT_DETECTED",
            "detection_method": "RAT_SCAN",
            "process_name": rat["process"],
            "window_title": f"Remote Access: {rat['name']}",
            "pid": rat["pid"],
            "risk_score": rat["risk"],
            "risk_level": get_risk_level(rat["risk"]),
            "tool_name": rat["name"],
            "tool_category": "Remote Access (RAT)",
            "exe_path": "N/A",
            "sha256": "N/A",
            "display_affinity": "N/A",
        }
        
        save_evidence(evidence)
        session_events.append(evidence)
        send_alert(evidence)
        
        print(f"\n{'='*55}")
        print(f"  [!!] ALERT: REMOTE ACCESS TOOL DETECTED")
        print(f"{'='*55}")
        print(f"  Tool:         {rat['name']}")
        print(f"  Process:      {rat['process']} (PID: {rat['pid']})")
        print(f"  Risk Score:   {rat['risk']} ({get_risk_level(rat['risk'])})")
        print(f"{'='*55}\n")


# ═══════════════════════════════════════════
#  Local LLM Server Detection (v5.0)
# ═══════════════════════════════════════════

# Known LLM server endpoints: (port, path, name, response_key)
# response_key = JSON key in the response that confirms it's the right server
LLM_ENDPOINTS = [
    # Ollama — default API
    {"port": 11434, "path": "/api/tags",       "name": "Ollama",          "confirm_key": "models"},
    {"port": 11434, "path": "/",               "name": "Ollama",          "confirm_text": "Ollama"},
    # LM Studio — OpenAI-compatible
    {"port": 1234,  "path": "/v1/models",      "name": "LM Studio",      "confirm_key": "data"},
    # text-generation-webui (oobabooga)
    {"port": 5000,  "path": "/api/v1/model",   "name": "Text Gen WebUI",  "confirm_key": "result"},
    {"port": 7860,  "path": "/api/v1/model",   "name": "Text Gen WebUI",  "confirm_key": "result"},
    # KoboldCPP
    {"port": 5001,  "path": "/api/v1/model",   "name": "KoboldCPP",      "confirm_key": "result"},
    # vLLM — OpenAI-compatible
    {"port": 8000,  "path": "/v1/models",      "name": "vLLM",           "confirm_key": "data"},
    # GPT4All
    {"port": 4891,  "path": "/v1/models",      "name": "GPT4All",        "confirm_key": "data"},
    # Jan.ai — OpenAI-compatible
    {"port": 1337,  "path": "/v1/models",      "name": "Jan.ai",         "confirm_key": "data"},
    # LocalAI
    {"port": 8080,  "path": "/v1/models",      "name": "LocalAI",        "confirm_key": "data"},
    # llama.cpp server
    {"port": 8081,  "path": "/v1/models",      "name": "llama.cpp",      "confirm_key": "data"},
]

# Track LLM servers already alerted this session (by port)
_alerted_llm_ports = set()


def probe_llm_endpoint(endpoint):
    """Probe a single LLM endpoint. Returns detection info dict or None."""
    port = endpoint["port"]
    path = endpoint["path"]
    name = endpoint["name"]
    url = f"http://localhost:{port}{path}"
    
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "DeGhost-Scanner/5.0"})
        resp = urllib.request.urlopen(req, timeout=1.5)
        body = resp.read().decode("utf-8", errors="replace")
        
        # Check confirmation
        confirm_key = endpoint.get("confirm_key")
        confirm_text = endpoint.get("confirm_text")
        
        if confirm_key:
            try:
                data = json.loads(body)
                if confirm_key not in data:
                    return None
                # Extract model names if available
                models = []
                if confirm_key == "models" and isinstance(data.get("models"), list):
                    models = [m.get("name", "unknown") for m in data["models"][:5]]
                elif confirm_key == "data" and isinstance(data.get("data"), list):
                    models = [m.get("id", "unknown") for m in data["data"][:5]]
                elif confirm_key == "result":
                    result = data.get("result", "")
                    if result:
                        models = [result]
                
                return {
                    "name": name,
                    "port": port,
                    "url": url,
                    "models": models,
                    "response_size": len(body),
                }
            except (json.JSONDecodeError, KeyError):
                return None
        
        if confirm_text and confirm_text.lower() in body.lower():
            return {
                "name": name,
                "port": port,
                "url": url,
                "models": [],
                "response_size": len(body),
            }
        
        return None
    except Exception:
        return None


def detect_local_llms():
    """Scan all known LLM ports for running servers. Returns list of findings."""
    findings = []
    checked_ports = set()
    
    for endpoint in LLM_ENDPOINTS:
        port = endpoint["port"]
        # Skip if this port was already detected (avoid duplicate entries)
        if port in checked_ports or port in _alerted_llm_ports:
            continue
        
        result = probe_llm_endpoint(endpoint)
        if result:
            findings.append(result)
            checked_ports.add(port)
    
    return findings


def run_llm_check():
    """Execute LLM detection and send alerts for each found server."""
    findings = detect_local_llms()
    if not findings:
        return
    
    for llm in findings:
        _alerted_llm_ports.add(llm["port"])
        timestamp = datetime.now().isoformat()
        model_list = ", ".join(llm["models"]) if llm["models"] else "Unknown"
        
        evidence = {
            "timestamp": timestamp,
            "session_id": CLOUD_SESSION_ID or SESSION_ID,
            "alert_type": "LLM_SERVER_DETECTED",
            "detection_method": "LLM_PORT_SCAN",
            "process_name": f"localhost:{llm['port']}",
            "window_title": f"LLM Server: {llm['name']}",
            "pid": 0,
            "risk_score": 75,
            "risk_level": "High",
            "tool_name": llm["name"],
            "tool_category": "AI Assistants",
            "exe_path": llm["url"],
            "sha256": "N/A",
            "display_affinity": "N/A",
            "llm_models": llm["models"],
            "llm_port": llm["port"],
        }
        
        save_evidence(evidence)
        session_events.append(evidence)
        send_alert(evidence)
        
        print(f"\n{'='*55}")
        print(f"  [!!] ALERT: LOCAL LLM SERVER DETECTED")
        print(f"{'='*55}")
        print(f"  Server:       {llm['name']}")
        print(f"  Port:         {llm['port']}")
        print(f"  URL:          {llm['url']}")
        print(f"  Models:       {model_list}")
        print(f"  Risk Score:   75 (High)")
        print(f"{'='*55}\n")


# ═══════════════════════════════════════════
#  DNS / Network Inspection (v5.0)
# ═══════════════════════════════════════════

# Suspicious AI-related domains — domain substring → {name, category, risk}
AI_DOMAINS = {
    # ── LLM API Providers ──
    "api.openai.com":           {"name": "OpenAI API",          "category": "LLM API",          "risk": 70},
    "api.anthropic.com":        {"name": "Anthropic API",       "category": "LLM API",          "risk": 70},
    "generativelanguage.googleapis.com": {"name": "Gemini API", "category": "LLM API",          "risk": 65},
    "api.groq.com":             {"name": "Groq API",            "category": "LLM API",          "risk": 70},
    "api.mistral.ai":           {"name": "Mistral API",         "category": "LLM API",          "risk": 70},
    "api.cohere.ai":            {"name": "Cohere API",          "category": "LLM API",          "risk": 65},
    "api.together.xyz":         {"name": "Together AI",         "category": "LLM API",          "risk": 65},
    "api.fireworks.ai":         {"name": "Fireworks AI",        "category": "LLM API",          "risk": 65},
    "api.deepseek.com":         {"name": "DeepSeek API",        "category": "LLM API",          "risk": 70},
    "api.perplexity.ai":        {"name": "Perplexity API",      "category": "LLM API",          "risk": 70},
    # ── Chat Interfaces ──
    "chatgpt.com":              {"name": "ChatGPT",             "category": "AI Chat",          "risk": 50},
    "chat.openai.com":          {"name": "ChatGPT",             "category": "AI Chat",          "risk": 50},
    "claude.ai":                {"name": "Claude",              "category": "AI Chat",          "risk": 50},
    "gemini.google.com":        {"name": "Gemini",              "category": "AI Chat",          "risk": 45},
    "perplexity.ai":            {"name": "Perplexity",          "category": "AI Chat",          "risk": 50},
    "poe.com":                  {"name": "Poe",                 "category": "AI Chat",          "risk": 50},
    "you.com":                  {"name": "You.com",             "category": "AI Chat",          "risk": 45},
    "phind.com":                {"name": "Phind",               "category": "AI Chat",          "risk": 55},
    "deepseek.com":             {"name": "DeepSeek",            "category": "AI Chat",          "risk": 50},
    # ── Interview Cheating Tools ──
    "parakeet.ai":              {"name": "Parakeet AI",         "category": "Interview Copilot", "risk": 90},
    "finalroundai.com":         {"name": "Final Round AI",      "category": "Interview Copilot", "risk": 90},
    "lockedinai.com":           {"name": "LockedIn AI",         "category": "Interview Copilot", "risk": 90},
    "interviewcoder.co":        {"name": "InterviewCoder",      "category": "Coding Copilot",   "risk": 90},
    "cluely.com":               {"name": "Cluely",              "category": "Interview Copilot", "risk": 90},
    "interviewpilot.io":        {"name": "Interview Pilot",     "category": "Interview Copilot", "risk": 90},
    # ── Coding Assistants ──
    "copilot.github.com":       {"name": "GitHub Copilot",      "category": "Coding Assistant",  "risk": 55},
    "codeium.com":              {"name": "Codeium",             "category": "Coding Assistant",  "risk": 55},
    "cursor.sh":                {"name": "Cursor",              "category": "Coding Assistant",  "risk": 55},
    "tabnine.com":              {"name": "Tabnine",             "category": "Coding Assistant",  "risk": 50},
    "replit.com":               {"name": "Replit AI",           "category": "Coding Assistant",  "risk": 45},
    # ── Remote Access ──
    "anydesk.com":              {"name": "AnyDesk",             "category": "Remote Access",     "risk": 75},
    "teamviewer.com":           {"name": "TeamViewer",          "category": "Remote Access",     "risk": 75},
    "rustdesk.com":             {"name": "RustDesk",            "category": "Remote Access",     "risk": 75},
}

# Track domains already alerted this session
_alerted_domains = set()


def scan_dns_cache():
    """Parse Windows DNS cache for AI-related domain lookups.
    Uses 'ipconfig /displaydns' — no admin rights required.
    Returns list of matched domain info dicts.
    """
    findings = []
    try:
        result = subprocess.run(
            ["ipconfig", "/displaydns"],
            capture_output=True, text=True, timeout=10,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        if result.returncode != 0:
            return findings
        
        output = result.stdout.lower()
        for domain, info in AI_DOMAINS.items():
            if domain.lower() in output and domain not in _alerted_domains:
                findings.append({
                    "domain": domain,
                    "name": info["name"],
                    "category": info["category"],
                    "risk": info["risk"],
                    "source": "DNS_CACHE",
                })
    except Exception:
        pass
    return findings


def scan_active_connections():
    """Check active TCP connections for AI service IPs/domains.
    Uses 'netstat -no' — no admin rights required.
    Returns list of matched connection info dicts.
    """
    findings = []
    try:
        # Get active connections with PIDs
        result = subprocess.run(
            ["netstat", "-no"],
            capture_output=True, text=True, timeout=10,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        if result.returncode != 0:
            return findings
        
        # Also resolve DNS to check domain → IP mapping
        # Use a secondary DNS query for known high-risk domains
        dns_result = subprocess.run(
            ["powershell", "-NoProfile", "-Command",
             "Get-DnsClientCache | Select-Object Entry, Data | ConvertTo-Json -Compress"],
            capture_output=True, text=True, timeout=5,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        
        dns_map = {}  # IP → domain
        if dns_result.returncode == 0 and dns_result.stdout.strip():
            try:
                cache = json.loads(dns_result.stdout.strip())
                if isinstance(cache, dict):
                    cache = [cache]
                for entry in cache:
                    domain = (entry.get("Entry", "") or "").lower()
                    ip = (entry.get("Data", "") or "")
                    if ip:
                        dns_map[ip] = domain
            except (json.JSONDecodeError, TypeError):
                pass
        
        # Parse netstat output for ESTABLISHED connections
        for line in result.stdout.splitlines():
            line = line.strip()
            if "ESTABLISHED" not in line:
                continue
            parts = line.split()
            if len(parts) < 5:
                continue
            remote_addr = parts[2]  # e.g., 104.18.32.47:443
            pid = parts[4]
            
            # Check if remote IP maps to a known AI domain
            remote_ip = remote_addr.rsplit(":", 1)[0] if ":" in remote_addr else remote_addr
            mapped_domain = dns_map.get(remote_ip, "")
            
            if mapped_domain:
                for domain, info in AI_DOMAINS.items():
                    if domain in mapped_domain and domain not in _alerted_domains:
                        findings.append({
                            "domain": domain,
                            "name": info["name"],
                            "category": info["category"],
                            "risk": info["risk"],
                            "source": "ACTIVE_CONNECTION",
                            "remote_addr": remote_addr,
                            "pid": pid,
                        })
                        break
    except Exception:
        pass
    return findings


def run_network_check():
    """Execute DNS + network inspection and send alerts."""
    # Run both checks
    dns_findings = scan_dns_cache()
    net_findings = scan_active_connections()
    
    # Merge and deduplicate by domain
    all_findings = {}
    for f in dns_findings + net_findings:
        domain = f["domain"]
        if domain not in all_findings:
            all_findings[domain] = f
        elif f["source"] == "ACTIVE_CONNECTION":
            # Active connection is stronger evidence — upgrade
            all_findings[domain] = f
    
    if not all_findings:
        return
    
    for domain, finding in all_findings.items():
        _alerted_domains.add(domain)
        timestamp = datetime.now().isoformat()
        
        evidence = {
            "timestamp": timestamp,
            "session_id": SESSION_ID,
            "alert_type": "NETWORK_AI_DETECTED",
            "detection_method": finding["source"],
            "process_name": f"Network: {finding['name']}",
            "window_title": f"AI Service: {finding['name']} ({finding['domain']})",
            "pid": int(finding.get("pid", 0)),
            "risk_score": finding["risk"],
            "risk_level": get_risk_level(finding["risk"]),
            "tool_name": finding["name"],
            "tool_category": finding["category"],
            "exe_path": finding["domain"],
            "sha256": "N/A",
            "display_affinity": "N/A",
            "network_domain": finding["domain"],
            "network_source": finding["source"],
        }
        
        save_evidence(evidence)
        session_events.append(evidence)
        send_alert(evidence)
        
        source_label = "DNS Cache" if finding["source"] == "DNS_CACHE" else "Active Connection"
        print(f"\n{'='*55}")
        print(f"  [!!] ALERT: AI SERVICE NETWORK ACTIVITY")
        print(f"{'='*55}")
        print(f"  Service:      {finding['name']}")
        print(f"  Domain:       {finding['domain']}")
        print(f"  Category:     {finding['category']}")
        print(f"  Detected Via: {source_label}")
        if finding.get("remote_addr"):
            print(f"  Remote Addr:  {finding['remote_addr']}")
        print(f"  Risk Score:   {finding['risk']} ({get_risk_level(finding['risk'])})")
        print(f"{'='*55}\n")


# ═══════════════════════════════════════════
#  Browser URL / Tab Extraction (v5.0)
# ═══════════════════════════════════════════

# Browser process names (lowercase)
BROWSER_PROCESSES = {
    "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe",
    "arc.exe", "opera.exe", "vivaldi.exe", "chromium.exe",
    "iexplore.exe", "safari.exe",
}

# Suspicious patterns to match in browser window titles
# Browser titles usually show: "Page Title - Browser Name"
BROWSER_SUSPICIOUS_PATTERNS = {
    "parakeet": {"name": "Parakeet AI", "category": "AI Interview Copilots", "risk": 90},
    "final round": {"name": "Final Round AI", "category": "AI Interview Copilots", "risk": 90},
    "finalround": {"name": "Final Round AI", "category": "AI Interview Copilots", "risk": 90},
    "lockedin": {"name": "LockedIn AI", "category": "AI Interview Copilots", "risk": 90},
    "interviewcoder": {"name": "InterviewCoder", "category": "AI Interview Copilots", "risk": 90},
    "interview pilot": {"name": "Interview Pilot", "category": "AI Interview Copilots", "risk": 90},
    "interviewpilot": {"name": "Interview Pilot", "category": "AI Interview Copilots", "risk": 90},
    "interviews by ai": {"name": "Interviews by AI", "category": "AI Interview Copilots", "risk": 90},
    "interviewpal": {"name": "InterviewPal", "category": "AI Interview Copilots", "risk": 90},
    "ai apply": {"name": "AI Apply", "category": "AI Interview Copilots", "risk": 90},
    "aiapply": {"name": "AI Apply", "category": "AI Interview Copilots", "risk": 90},
    "sensei ai": {"name": "Sensei AI", "category": "AI Interview Copilots", "risk": 90},
    "interview genie": {"name": "Interview Genie", "category": "AI Interview Copilots", "risk": 90},
    "coderpad": {"name": "CoderPad AI", "category": "AI Interview Copilots", "risk": 85},
    "cluely": {"name": "Cluely", "category": "Screen Overlay Tools", "risk": 90},
    "chegg": {"name": "Chegg", "category": "Screen Overlay Tools", "risk": 80},
    "course hero": {"name": "Course Hero", "category": "Screen Overlay Tools", "risk": 80},
    "iclicker": {"name": "iClicker", "category": "Screen Overlay Tools", "risk": 80},
    "recall ai": {"name": "Recall AI", "category": "Screen Overlay Tools", "risk": 85},
    "smart overlay": {"name": "Smart Overlay", "category": "Screen Overlay Tools", "risk": 85},
    "screen assist": {"name": "Screen Assist", "category": "Screen Overlay Tools", "risk": 85},
    "chatgpt": {"name": "ChatGPT Browser", "category": "Browser Extensions", "risk": 65},
    "chat.openai": {"name": "ChatGPT Browser", "category": "Browser Extensions", "risk": 65},
    "claude": {"name": "Claude Browser", "category": "Browser Extensions", "risk": 65},
    "claude.ai": {"name": "Claude Browser", "category": "Browser Extensions", "risk": 65},
    "bard": {"name": "Bard Tab", "category": "Browser Extensions", "risk": 60},
    "gemini.google": {"name": "Bard Tab", "category": "Browser Extensions", "risk": 60},
    "stackoverflow": {"name": "StackOverflow AI", "category": "Browser Extensions", "risk": 60},
    "stack overflow": {"name": "StackOverflow AI", "category": "Browser Extensions", "risk": 60},
    "overflowai": {"name": "StackOverflow AI", "category": "Browser Extensions", "risk": 60},
    "copilot chat": {"name": "GitHub Copilot Chat", "category": "Browser Extensions", "risk": 65},
    "copilot": {"name": "GitHub Copilot Chat", "category": "Browser Extensions", "risk": 65},
    "perplexity": {"name": "Perplexity", "category": "AI Assistants", "risk": 60},
    "deepseek": {"name": "DeepSeek", "category": "AI Assistants", "risk": 60},
    "poe.com": {"name": "Poe", "category": "AI Assistants", "risk": 55},
    "phind": {"name": "Phind", "category": "AI Assistants", "risk": 60},
    "you.com": {"name": "You.com AI", "category": "AI Assistants", "risk": 50},
    "replit": {"name": "Replit AI", "category": "AI Assistants", "risk": 50},
    "cursor.sh": {"name": "Cursor AI", "category": "AI Assistants", "risk": 55},
    "codeium": {"name": "Codeium", "category": "AI Assistants", "risk": 55},
    "v0.dev": {"name": "Vercel v0", "category": "AI Assistants", "risk": 55},
    "bolt.new": {"name": "Bolt.new", "category": "AI Assistants", "risk": 55},
    "playground.openai": {"name": "OpenAI Playground", "category": "AI Assistants", "risk": 70},
    "console.anthropic": {"name": "Anthropic Console", "category": "AI Assistants", "risk": 70},
    "aistudio.google": {"name": "AI Studio", "category": "AI Assistants", "risk": 65},
    "huggingface.co/chat": {"name": "HuggingChat", "category": "AI Assistants", "risk": 60},
    "groq.com": {"name": "Groq Playground", "category": "AI Assistants", "risk": 65},
}

# Track browser tabs already alerted this session (by pattern match)
_alerted_browser_patterns = set()


def scan_browser_tabs():
    """Enumerate all browser windows and check titles for suspicious AI patterns.
    
    Uses EnumWindows + GetWindowThreadProcessId to find browser windows,
    then checks their titles against BROWSER_SUSPICIOUS_PATTERNS.
    No browser extension or admin rights required.
    """
    findings = []
    
    def _browser_callback(hwnd, lparam):
        try:
            # Only check visible windows
            if not user32.IsWindowVisible(hwnd):
                return True
            
            # Get PID and check if it's a browser
            pid = wintypes.DWORD()
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            
            # Get process name for this PID
            hProc = kernel32.OpenProcess(
                PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid.value
            )
            if not hProc:
                return True
            
            buf = ctypes.create_unicode_buffer(260)
            proc_name = ""
            if psapi.GetModuleFileNameExW(hProc, 0, buf, 260):
                proc_name = os.path.basename(buf.value).lower()
            kernel32.CloseHandle(hProc)
            
            if proc_name not in BROWSER_PROCESSES:
                return True
            
            # Get window title
            title = get_window_title(hwnd)
            if not title or len(title) < 3:
                return True
            
            title_lower = title.lower()
            
            # Check against suspicious patterns
            for pattern, info in BROWSER_SUSPICIOUS_PATTERNS.items():
                if pattern in title_lower and pattern not in _alerted_browser_patterns:
                    findings.append({
                        "pattern": pattern,
                        "title": title,
                        "browser": proc_name,
                        "pid": pid.value,
                        "name": info["name"],
                        "category": info["category"],
                        "risk": info["risk"],
                    })
                    break  # One match per window is enough
        except Exception:
            pass
        return True
    
    try:
        cb = WNDENUMPROC(_browser_callback)
        user32.EnumWindows(cb, 0)
    except Exception:
        pass
    
    return findings


def run_browser_check():
    """Execute browser tab scan and send alerts for suspicious tabs."""
    findings = scan_browser_tabs()
    if not findings:
        return
    
    for tab in findings:
        _alerted_browser_patterns.add(tab["pattern"])
        timestamp = datetime.now().isoformat()
        
        # Truncate title for cleaner display
        display_title = tab["title"][:80] + "..." if len(tab["title"]) > 80 else tab["title"]
        
        evidence = {
            "timestamp": timestamp,
            "session_id": CLOUD_SESSION_ID or SESSION_ID,
            "alert_type": "BROWSER_AI_DETECTED",
            "detection_method": "BROWSER_TAB_SCAN",
            "process_name": tab["browser"],
            "window_title": display_title,
            "pid": tab["pid"],
            "risk_score": tab["risk"],
            "risk_level": get_risk_level(tab["risk"]),
            "tool_name": tab["name"],
            "tool_category": tab["category"],
            "exe_path": tab["browser"],
            "sha256": "N/A",
            "display_affinity": "N/A",
            "browser_full_title": tab["title"],
            "matched_pattern": tab["pattern"],
        }
        
        save_evidence(evidence)
        session_events.append(evidence)
        send_alert(evidence)
        
        print(f"\n{'='*55}")
        print(f"  [!!] ALERT: SUSPICIOUS BROWSER TAB DETECTED")
        print(f"{'='*55}")
        print(f"  Service:      {tab['name']}")
        print(f"  Category:     {tab['category']}")
        print(f"  Browser:      {tab['browser']}")
        print(f"  Tab Title:    {display_title}")
        print(f"  Risk Score:   {tab['risk']} ({get_risk_level(tab['risk'])})")
        print(f"{'='*55}\n")


# ═══════════════════════════════════════════
#  Microphone Tap Detection (v5.0)
# ═══════════════════════════════════════════

# Legitimate apps that are EXPECTED to use the microphone during interviews
MIC_WHITELIST = {
    # Interview / communication platforms
    "zoom.exe", "zoom", "teams.exe", "teams", "ms-teams.exe",
    "webex.exe", "ciscowebex.exe", "slack.exe",
    "discord.exe", "skype.exe", "googlemeetapp",
    # Browsers (used for video calls)
    "chrome.exe", "chrome", "msedge.exe", "msedge", "firefox.exe", "firefox",
    "brave.exe", "brave", "opera.exe", "vivaldi.exe", "arc.exe",
    # Windows audio system processes
    "audiodg.exe", "audiodg",           # Windows Audio Device Graph Isolation
    "sndvol.exe", "sndvol",             # Windows Volume Mixer
    "audiosr", "audiosrv",               # Windows Audio Service
    # Windows system processes (load audio DLLs normally)
    "svchost.exe", "svchost",           # Service Host (many audio services run here)
    "runtimebroker.exe", "runtimebroker", # Runtime Broker (UWP app permissions)
    "sihost.exe", "sihost",              # Shell Infrastructure Host
    "explorer.exe", "explorer",          # Windows Explorer
    "shellexperiencehost.exe", "shellexperiencehost",  # Shell Experience Host
    "taskhostw.exe", "taskhostw",        # Task Host Window
    "systemsettings.exe", "systemsettings",  # Windows Settings
    "searchhost.exe", "searchhost",      # Windows Search
    "startmenuexperiencehost.exe", "startmenuexperiencehost",
    "lockapp.exe", "lockapp",
    "backgroundtaskhost.exe", "backgroundtaskhost",
    "dwm.exe", "dwm",                   # Desktop Window Manager
    "conhost.exe", "conhost",
    "csrss.exe", "csrss",
    "winlogon.exe", "winlogon",
    "lsass.exe", "lsass",
    "spoolsv.exe", "spoolsv",
    "dllhost.exe", "dllhost",
    "wmiprvse.exe", "wmiprvse",
    "wudfhost.exe", "wudfhost",
    "dashost.exe", "dashost",            # Device Association Framework
    "ctfmon.exe", "ctfmon",              # Input method
    "fontdrvhost.exe", "fontdrvhost",
    "securityhealthservice.exe",
    "msiexec.exe", "msiexec",
    "smartscreen.exe", "smartscreen",
    # Audio driver processes (Realtek, Intel, etc.)
    "rtkauduservice64", "rtkauduservice", "rtkaudioservice",
    "ravbg64.exe", "ravbg64",            # Realtek Audio
    "rtkngui64.exe", "rtkngui64",        # Realtek HD Audio Manager
    "maaboron", "maxoto",                 # Realtek variants
    "nahimic", "nahimicservice",          # Nahimic (MSI/Lenovo audio)
    "dolbydam", "dolbydax",               # Dolby Audio
    "wavessvc64", "wavesmaxxaudioservice", # Waves MaxxAudio
    "hardwareaudiocodec",
    # Common utilities (not suspicious)
    "snippingtool.exe", "snippingtool",  # Snipping Tool
    "snipingtool", "screenclip",
    "calculatorapp", "calculator",
    "notepad.exe", "notepad",
    "mspaint.exe", "mspaint",
    "wordpad.exe",
    # DeGhost itself
    "antigravity", "deghost", "trustlayer", "scanner",
    "python.exe", "python", "pythonw.exe", "pythonw",
}

# Suspicious apps that should NOT be using the mic
MIC_SUSPICIOUS_KEYWORDS = {
    "parakeet":      {"name": "Parakeet AI",      "category": "Interview Copilot", "risk": 95},
    "finalround":    {"name": "Final Round AI",   "category": "Interview Copilot", "risk": 95},
    "lockedin":      {"name": "LockedIn AI",      "category": "Interview Copilot", "risk": 95},
    "cluely":        {"name": "Cluely",           "category": "Interview Copilot", "risk": 95},
    "interviewpilot":{"name": "Interview Pilot",  "category": "Interview Copilot", "risk": 95},
    "chiku":         {"name": "Chiku AI",         "category": "AI Assistant",      "risk": 90},
    "whisper":       {"name": "Whisper (STT)",    "category": "Speech-to-Text",    "risk": 80},
    "vosk":          {"name": "Vosk (STT)",       "category": "Speech-to-Text",    "risk": 80},
    "deepgram":      {"name": "Deepgram",         "category": "Speech-to-Text",    "risk": 80},
    "assemblyai":    {"name": "AssemblyAI",       "category": "Speech-to-Text",    "risk": 80},
    "recorder":      {"name": "Audio Recorder",   "category": "Recording",         "risk": 60},
    "audacity":      {"name": "Audacity",         "category": "Recording",         "risk": 55},
    "obs":           {"name": "OBS Studio",       "category": "Recording",         "risk": 50},
    "obs64":         {"name": "OBS Studio",       "category": "Recording",         "risk": 50},
    "streamlabs":    {"name": "Streamlabs",       "category": "Recording",         "risk": 50},
}

# Track mic alerts this session
_alerted_mic_apps = set()


def get_mic_using_apps():
    """Query Windows for apps currently using or permitted to use the microphone.
    
    Method 1: Registry — Check microphone permission grants
    Method 2: PowerShell — Query active audio capture processes
    
    Returns list of {app_name, source} dicts.
    """
    mic_apps = []
    
    # ── Method 1: Registry microphone permissions ──
    try:
        import winreg
        # Windows stores mic permissions per-app under this key
        mic_key_paths = [
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\microphone",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\microphone\NonPackaged",
        ]
        for key_path in mic_key_paths:
            try:
                key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path)
                i = 0
                while True:
                    try:
                        subkey_name = winreg.EnumKey(key, i)
                        try:
                            subkey = winreg.OpenKey(key, subkey_name)
                            # Check LastUsedTimeStop — if 0, app is currently using mic
                            try:
                                stop_time, _ = winreg.QueryValueEx(subkey, "LastUsedTimeStop")
                                start_time, _ = winreg.QueryValueEx(subkey, "LastUsedTimeStart")
                                # stop_time == 0 means mic is CURRENTLY in use
                                if stop_time == 0 and start_time > 0:
                                    mic_apps.append({
                                        "app_name": subkey_name,
                                        "source": "REGISTRY_ACTIVE",
                                    })
                            except FileNotFoundError:
                                pass
                            winreg.CloseKey(subkey)
                        except Exception:
                            pass
                        i += 1
                    except OSError:
                        break
                winreg.CloseKey(key)
            except FileNotFoundError:
                pass
    except ImportError:
        pass
    
    # ── Method 2: PowerShell — Active audio capture processes ──
    try:
        ps_cmd = (
            "Get-Process | Where-Object {"
            "$_.Modules.ModuleName -match 'audioses|mmdevapi|wdmaud|portcls' "
            "-or $_.Name -match 'audiodg'"
            "} | Select-Object Name, Id | ConvertTo-Json -Compress"
        )
        result = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_cmd],
            capture_output=True, text=True, timeout=8,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        if result.returncode == 0 and result.stdout.strip():
            try:
                data = json.loads(result.stdout.strip())
                if isinstance(data, dict):
                    data = [data]
                for proc in data:
                    name = (proc.get("Name", "") or "").lower()
                    pid = proc.get("Id", 0)
                    if name:
                        mic_apps.append({
                            "app_name": name,
                            "pid": pid,
                            "source": "AUDIO_MODULE",
                        })
            except (json.JSONDecodeError, TypeError):
                pass
    except Exception:
        pass
    
    return mic_apps


def run_mic_check():
    """Execute microphone tap detection and alert on suspicious apps."""
    mic_apps = get_mic_using_apps()
    if not mic_apps:
        return
    
    for app in mic_apps:
        app_name = app["app_name"].lower()
        # Extract just the exe name from registry paths like "C:#Users#...#app.exe"
        if "#" in app_name:
            app_name = app_name.split("#")[-1].replace(".exe", "")
        app_name_clean = app_name.replace(".exe", "").strip()
        
        # Skip unresolvable / garbage process names
        if len(app_name_clean) < 3 or app_name_clean in ("?", "??", "n/a", "unknown", "none"):
            continue
        
        # Skip whitelisted apps
        if any(w in app_name_clean for w in MIC_WHITELIST):
            continue
        
        # Skip if already alerted
        if app_name_clean in _alerted_mic_apps:
            continue
        
        # Check if it matches a known suspicious tool
        matched_tool = None
        for keyword, info in MIC_SUSPICIOUS_KEYWORDS.items():
            if keyword in app_name_clean:
                matched_tool = info
                break
        
        # If not a known tool, still flag as unknown mic user (lower risk)
        if not matched_tool:
            matched_tool = {
                "name": f"Unknown App ({app_name_clean})",
                "category": "Unknown Mic User",
                "risk": 45,
            }
        
        _alerted_mic_apps.add(app_name_clean)
        timestamp = datetime.now().isoformat()
        
        evidence = {
            "timestamp": timestamp,
            "session_id": SESSION_ID,
            "alert_type": "MIC_TAP_DETECTED",
            "detection_method": app.get("source", "MIC_SCAN"),
            "process_name": app_name_clean,
            "window_title": f"Microphone Access: {matched_tool['name']}",
            "pid": app.get("pid", 0),
            "risk_score": matched_tool["risk"],
            "risk_level": get_risk_level(matched_tool["risk"]),
            "tool_name": matched_tool["name"],
            "tool_category": matched_tool["category"],
            "exe_path": app["app_name"],
            "sha256": "N/A",
            "display_affinity": "N/A",
            "mic_source": app.get("source", "UNKNOWN"),
        }
        
        save_evidence(evidence)
        session_events.append(evidence)
        send_alert(evidence)
        
        print(f"\n{'='*55}")
        print(f"  [!!] ALERT: UNAUTHORIZED MICROPHONE ACCESS")
        print(f"{'='*55}")
        print(f"  App:          {matched_tool['name']}")
        print(f"  Category:     {matched_tool['category']}")
        print(f"  Process:      {app_name_clean}")
        print(f"  Detected Via: {app.get('source', 'UNKNOWN')}")
        print(f"  Risk Score:   {matched_tool['risk']} ({get_risk_level(matched_tool['risk'])})")
        print(f"{'='*55}\n")


# ═══════════════════════════════════════════
#  Clipboard Monitoring (v5.0 — Phase 3A.1)
# ═══════════════════════════════════════════

# Clipboard Win32 constants
CF_UNICODETEXT = 13
CF_TEXT = 1
GMEM_MOVEABLE = 0x0002

# ─── Clipboard State Tracking ───
_clipboard_last_seq = 0         # Last seen clipboard sequence number
_clipboard_events = []          # Recent clipboard events for frequency analysis
_clipboard_alerted_hashes = set()  # Avoid duplicate alerts for same content

# ─── Clipboard Source Whitelist ───
# Processes that legitimately copy/paste during interviews
CLIPBOARD_WHITELIST = {
    # Code editors (candidate's own work)
    "code.exe", "devenv.exe", "idea64.exe", "pycharm64.exe",
    "webstorm64.exe", "rider64.exe", "sublime_text.exe", "notepad++.exe",
    "notepad.exe", "atom.exe",
    # Interview platforms
    "zoom.exe", "teams.exe", "slack.exe", "webex.exe",
    # System
    "explorer.exe", "searchui.exe", "shellexperiencehost.exe",
    # Terminal
    "windowsterminal.exe", "cmd.exe", "powershell.exe", "pwsh.exe",
    "conhost.exe", "wt.exe",
}

# ─── Suspicious Clipboard Source Patterns ───
CLIPBOARD_SUSPICIOUS_SOURCES = {
    # AI tools
    "chatgpt": {"name": "ChatGPT Desktop", "risk": 90, "category": "AI Assistant"},
    "claude": {"name": "Claude Desktop", "risk": 90, "category": "AI Assistant"},
    "copilot": {"name": "GitHub Copilot", "risk": 75, "category": "AI Coding"},
    "cursor": {"name": "Cursor Editor", "risk": 80, "category": "AI Coding"},
    "windsurf": {"name": "Windsurf Editor", "risk": 80, "category": "AI Coding"},
    "cluely": {"name": "Cluely", "risk": 95, "category": "Interview Copilot"},
    "parakeet": {"name": "Parakeet AI", "risk": 95, "category": "Interview Copilot"},
    "interviewcoder": {"name": "InterviewCoder", "risk": 95, "category": "Interview Copilot"},
    "finalround": {"name": "Final Round AI", "risk": 95, "category": "Interview Copilot"},
    # Browsers (could be copying from AI sites)
    "chrome.exe": {"name": "Chrome", "risk": 40, "category": "Browser"},
    "msedge.exe": {"name": "Edge", "risk": 40, "category": "Browser"},
    "firefox.exe": {"name": "Firefox", "risk": 40, "category": "Browser"},
}


def get_clipboard_text():
    """Read current clipboard text content using Win32 API."""
    text = ""
    try:
        if user32.OpenClipboard(0):
            try:
                # Try Unicode first
                handle = user32.GetClipboardData(CF_UNICODETEXT)
                if handle:
                    ptr = kernel32.GlobalLock(handle)
                    if ptr:
                        try:
                            text = ctypes.wstring_at(ptr)
                        finally:
                            kernel32.GlobalUnlock(handle)
                else:
                    # Fallback to ANSI text
                    handle = user32.GetClipboardData(CF_TEXT)
                    if handle:
                        ptr = kernel32.GlobalLock(handle)
                        if ptr:
                            try:
                                text = ctypes.string_at(ptr).decode('utf-8', errors='replace')
                            finally:
                                kernel32.GlobalUnlock(handle)
            finally:
                user32.CloseClipboard()
    except Exception:
        pass
    return text


def get_clipboard_owner_process():
    """Identify which process last wrote to the clipboard.
    Falls back to foreground window if clipboard owner is unavailable
    (common with browsers like Chrome/Edge)."""
    # Method 1: Try GetClipboardOwner (works for most apps)
    try:
        hwnd_owner = user32.GetClipboardOwner()
        if hwnd_owner:
            pid = wintypes.DWORD()
            user32.GetWindowThreadProcessId(hwnd_owner, ctypes.byref(pid))
            if pid.value:
                h_process = kernel32.OpenProcess(
                    PROCESS_QUERY_INFORMATION | PROCESS_VM_READ,
                    False, pid.value
                )
                if h_process:
                    try:
                        exe_buf = (ctypes.c_char * 1024)()
                        length = psapi.GetModuleFileNameExA(h_process, None, exe_buf, 1024)
                        if length:
                            exe_path = exe_buf.value.decode('utf-8', errors='replace')
                            return {
                                "pid": pid.value,
                                "exe_path": exe_path,
                                "exe_name": os.path.basename(exe_path).lower(),
                                "method": "clipboard_owner",
                            }
                    finally:
                        kernel32.CloseHandle(h_process)
    except Exception:
        pass

    # Method 2: Fallback — use foreground window (the window user just copied from)
    try:
        hwnd_fg = user32.GetForegroundWindow()
        if hwnd_fg:
            pid = wintypes.DWORD()
            user32.GetWindowThreadProcessId(hwnd_fg, ctypes.byref(pid))
            if pid.value:
                h_process = kernel32.OpenProcess(
                    PROCESS_QUERY_INFORMATION | PROCESS_VM_READ,
                    False, pid.value
                )
                if h_process:
                    try:
                        exe_buf = (ctypes.c_char * 1024)()
                        length = psapi.GetModuleFileNameExA(h_process, None, exe_buf, 1024)
                        if length:
                            exe_path = exe_buf.value.decode('utf-8', errors='replace')
                            return {
                                "pid": pid.value,
                                "exe_path": exe_path,
                                "exe_name": os.path.basename(exe_path).lower(),
                                "method": "foreground_window",
                            }
                    finally:
                        kernel32.CloseHandle(h_process)
    except Exception:
        pass

    return {"pid": 0, "exe_path": "unknown", "exe_name": "unknown", "method": "none"}


def analyze_clipboard_content(text):
    """Analyze clipboard text for AI-generated content signals."""
    signals = []
    length = len(text)

    # Signal 1: Content length — AI answers are typically verbose
    if length > 1500:
        signals.append(("VERY_LONG_PASTE", f"{length} chars — likely AI-generated", 30))
    elif length > 800:
        signals.append(("LONG_PASTE", f"{length} chars — possibly AI-generated", 15))
    elif length > 400:
        signals.append(("MEDIUM_PASTE", f"{length} chars — monitor", 5))

    # Signal 2: Code block markers (AI output often has markdown)
    if "```" in text:
        signals.append(("CODE_BLOCK_MARKERS", "Contains markdown code fences", 15))

    # Signal 3: Structured list patterns (AI loves numbered lists)
    import re
    numbered_lines = re.findall(r'^\d+[\.\)]\s', text, re.MULTILINE)
    if len(numbered_lines) >= 4:
        signals.append(("STRUCTURED_LIST", f"{len(numbered_lines)} numbered items — AI pattern", 10))

    # Signal 4: Explanation patterns common in AI output
    ai_phrases = [
        "here's how", "here is a", "let me explain", "the approach is",
        "time complexity", "space complexity", "edge cases",
        "step 1", "step 2", "first,", "second,", "finally,",
        "this solution", "the key insight", "we can use",
    ]
    phrase_count = sum(1 for p in ai_phrases if p.lower() in text.lower())
    if phrase_count >= 3:
        signals.append(("AI_LANGUAGE_PATTERN", f"{phrase_count} AI-typical phrases detected", 20))

    return signals


def run_clipboard_check():
    """Monitor clipboard for suspicious paste activity."""
    global _clipboard_last_seq

    try:
        # Get current clipboard sequence number (changes on every clipboard update)
        current_seq = user32.GetClipboardSequenceNumber()

        if current_seq == 0:
            return  # API failed

        # First run — just record the baseline
        if _clipboard_last_seq == 0:
            _clipboard_last_seq = current_seq
            print(f"  [Clipboard] Monitoring initialized (seq: {current_seq})")
            return

        # No change since last check
        if current_seq == _clipboard_last_seq:
            return

        # Clipboard changed — analyze it
        _clipboard_last_seq = current_seq
        now = time.time()
        timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

        # Get clipboard content
        text = get_clipboard_text()
        if not text or len(text) < 20:
            return  # Too short to be suspicious

        # Log every clipboard change for debugging
        preview_short = text[:60].replace('\n', ' ').replace('\r', '')
        print(f"  [Clipboard] Change detected: {len(text)} chars — \"{preview_short}...\"")

        # Deduplicate — don't alert on same content twice
        content_hash = hashlib.sha256(text[:500].encode('utf-8', errors='replace')).hexdigest()[:16]
        if content_hash in _clipboard_alerted_hashes:
            return
        _clipboard_alerted_hashes.add(content_hash)

        # Keep hash set manageable
        if len(_clipboard_alerted_hashes) > 200:
            _clipboard_alerted_hashes.clear()

        # Get source process
        owner = get_clipboard_owner_process()
        owner_exe = owner["exe_name"]

        # Track event frequency
        _clipboard_events.append(now)
        # Keep only events from last 60 seconds
        while _clipboard_events and now - _clipboard_events[0] > 60:
            _clipboard_events.pop(0)

        # Check if source is whitelisted
        is_whitelisted = owner_exe in CLIPBOARD_WHITELIST

        # Check if source is a known suspicious tool
        matched_source = None
        for pattern, info in CLIPBOARD_SUSPICIOUS_SOURCES.items():
            if pattern in owner_exe:
                matched_source = info
                break

        # Analyze content for AI signals
        content_signals = analyze_clipboard_content(text)

        # Calculate risk score
        risk_score = 0

        # Source-based risk
        if matched_source:
            risk_score = matched_source["risk"]
        elif not is_whitelisted:
            risk_score = 45  # Unknown source

        # Content-based risk boost
        for signal_name, signal_desc, signal_boost in content_signals:
            risk_score = min(100, risk_score + signal_boost)

        # Frequency boost: multiple pastes in 60 seconds
        if len(_clipboard_events) >= 5:
            risk_score = min(100, risk_score + 15)
            content_signals.append(("RAPID_PASTE", f"{len(_clipboard_events)} pastes in 60s", 15))
        elif len(_clipboard_events) >= 3:
            risk_score = min(100, risk_score + 5)

        # Determine alert threshold
        if risk_score < 30:
            return  # Not suspicious enough

        # Determine severity
        if risk_score >= 80:
            severity = "CRITICAL"
        elif risk_score >= 50:
            severity = "HIGH"
        else:
            severity = "MEDIUM"

        # Build alert
        text_preview = text[:150].replace('\n', ' ').replace('\r', '')
        if len(text) > 150:
            text_preview += "..."

        source_label = matched_source["name"] if matched_source else owner_exe
        category_label = matched_source["category"] if matched_source else "Unknown"

        evidence = {
            "timestamp": timestamp,
            "session_id": SESSION_ID,
            "alert_type": "CLIPBOARD_SUSPICIOUS",
            "detection_method": "CLIPBOARD_MONITOR",
            "process_name": source_label,
            "window_title": f"Clipboard: {len(text)} chars from {source_label}",
            "pid": owner["pid"],
            "risk_score": risk_score,
            "risk_level": get_risk_level(risk_score),
            "tool_name": source_label,
            "tool_category": category_label,
            "exe_path": owner["exe_path"],
            "sha256": content_hash,
            "display_affinity": "N/A",
            "clipboard_length": len(text),
            "clipboard_preview": text_preview,
            "clipboard_signals": [s[0] for s in content_signals],
            "clipboard_source_whitelisted": is_whitelisted,
            "clipboard_paste_count_60s": len(_clipboard_events),
        }

        save_evidence(evidence)
        session_events.append(evidence)
        send_alert(evidence)

        print(f"\n{'='*55}")
        print(f"  [!!] ALERT: SUSPICIOUS CLIPBOARD ACTIVITY")
        print(f"{'='*55}")
        print(f"  Source:       {source_label} (PID: {owner['pid']})")
        print(f"  Category:     {category_label}")
        print(f"  Content:      {len(text)} chars")
        print(f"  Preview:      {text_preview[:80]}")
        print(f"  Severity:     {severity}")
        print(f"  Risk Score:   {risk_score} ({get_risk_level(risk_score)})")
        if content_signals:
            print(f"  Signals:      {', '.join(s[0] for s in content_signals)}")
        print(f"  Pastes/60s:   {len(_clipboard_events)}")
        print(f"{'='*55}\n")

    except Exception as e:
        print(f"  [Clipboard] Error: {e}")


# ═══════════════════════════════════════════
#  Self-Destruct Agent (v5.0)
# ═══════════════════════════════════════════

def self_destruct(reason="session_end"):
    """Remove all traces of the scanner after the interview session ends.
    
    Steps:
    1. Save final session summary
    2. Upload any remaining evidence to server
    3. Delete local evidence logs
    4. Schedule self-deletion of the executable
    5. Exit process
    
    Args:
        reason: Why self-destruct was triggered ('session_end', 'heartbeat_lost', 'server_signal')
    """
    print(f"\n{'='*55}")
    print(f"  [SELF-DESTRUCT] Triggered: {reason}")
    print(f"{'='*55}")
    
    # Step 1: Save final session summary
    try:
        save_session_summary()
        print("  [1/4] Session summary saved")
    except Exception as e:
        print(f"  [1/4] Session summary failed: {e}")
    
    # Step 2: Upload remaining evidence to server
    try:
        summary = {
            "session_id": SESSION_ID,
            "action": "self_destruct",
            "reason": reason,
            "timestamp": datetime.now().isoformat(),
            "total_alerts": len(session_events),
        }
        payload = json.dumps(summary).encode('utf-8')
        req = urllib.request.Request(
            "http://localhost:8080/api/alert",
            data=payload,
            headers={'Content-Type': 'application/json'}
        )
        urllib.request.urlopen(req, timeout=3)
        print("  [2/4] Final evidence uploaded to server")
    except Exception:
        print("  [2/4] Server not reachable — evidence saved locally")
    
    # Step 3: Delete local evidence logs
    try:
        import shutil
        if os.path.exists(LOG_DIR):
            shutil.rmtree(LOG_DIR, ignore_errors=True)
            print(f"  [3/4] Evidence logs deleted: {LOG_DIR}")
        else:
            print("  [3/4] No local logs to delete")
    except Exception as e:
        print(f"  [3/4] Log cleanup failed: {e}")
    
    # Step 4: Schedule self-deletion via batch command
    try:
        script_path = os.path.abspath(__file__)
        # Create a self-deleting batch file that waits then deletes
        bat_path = os.path.join(os.path.dirname(script_path), "_cleanup.bat")
        with open(bat_path, "w") as f:
            f.write("@echo off\n")
            f.write("timeout /t 2 /nobreak >nul\n")
            f.write(f'del /f /q "{script_path}" 2>nul\n')
            f.write(f'del /f /q "{bat_path}" 2>nul\n')
        # Launch the batch file detached
        subprocess.Popen(
            ["cmd", "/c", bat_path],
            creationflags=subprocess.CREATE_NO_WINDOW | subprocess.DETACHED_PROCESS,
            close_fds=True,
        )
        print(f"  [4/4] Self-deletion scheduled")
    except Exception as e:
        print(f"  [4/4] Self-deletion scheduling failed: {e}")
    
    print(f"\n  DeGhost agent shutting down. Goodbye.")
    print(f"{'='*55}\n")
    os._exit(0)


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
        risk_score += risk_boost  # Add boost for known cheating tools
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

    # Send to cloud API
    if CLOUD_CONNECTED:
        _send_to_cloud("/api/v1/heartbeat", heartbeat_data)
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
                    if pid not in alerted_pids:
                        alerted_pids[pid] = now_t
                        last_t = alerted_tools.get(tool_name, 0)
                        if now_t - last_t >= DEDUP_WINDOW:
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
                            print(f"  [!!] ALERT: KNOWN TOOL DETECTED (RUNNING PROCESS)")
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
                                if "deghost" not in path_lower:
                                    cleaned_p = path_lower.replace(".gemini", "")
                                    is_suspicious = any(
                                        cheat in cleaned_p for cheat in KNOWN_CHEAT_PROCESSES
                                    )
                            kernel32.CloseHandle(hProc)
                    except Exception:
                        pass

                if is_suspicious:
                    print(f"  [Layer 2] Suspicious process launched: {proc_name} (PID: {pid})")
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
                            if pid not in alerted_pids:
                                alerted_pids[pid] = now_t
                                # Deduplicate per tool name so multi-process apps don't flood 10+ alerts
                                last_t = alerted_tools.get(tool_name, 0)
                                if now_t - last_t >= DEDUP_WINDOW:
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


# RAT scan counter — run RAT check every 6th poll cycle (~30s)
_rat_poll_counter = 0

def polling_loop(duration=0):
    """Thread: Polling fallback — EnumWindows scan every N seconds.
    Also runs periodic RAT detection every ~30s and LLM scan every ~60s.
    If duration > 0, cleanly exits after specified seconds."""
    global _rat_poll_counter
    start_time = time.time()
    while True:
        if duration > 0 and (time.time() - start_time) >= duration:
            print(f"\n  [Scanner] Duration limit reached ({duration}s). Exiting.")
            break
        try:
            scan_windows()
            run_clipboard_check()  # Every cycle (5s) — pastes are time-critical
            _rat_poll_counter += 1
            # Run RAT check every 6th cycle (~30s at 5s interval)
            if _rat_poll_counter % 6 == 0:
                run_rat_check()
                scan_running_processes()
            # Run LLM + network + browser + mic check every 12th cycle (~60s)
            if _rat_poll_counter % 12 == 0:
                run_llm_check()
                run_network_check()
                run_browser_check()
                # run_mic_check()  # Disabled — too many false positives, revisit later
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


def run_precheck():
    """Run pre-interview environment check.
    Scans the system and shows results to the candidate.
    Candidate can fix issues and re-check before the interview starts.
    This is a UNIQUE DIFFERENTIATOR — no competitor does this."""
    print()
    print("  " + "=" * 55)
    print("  PRE-INTERVIEW ENVIRONMENT CHECK")
    print("  " + "=" * 55)
    print()

    while True:
        checks = []
        all_clear = True

        # Check 1: Virtual Machine / Sandbox
        print("  Checking environment...", end="\r")
        vm_found = False
        try:
            # Quick VM check using the same logic as run_vm_check but without alerting
            import platform
            sys_info = platform.platform().lower()
            vm_indicators = ['vmware', 'virtualbox', 'hyper-v', 'qemu', 'xen', 'parallels']
            for indicator in vm_indicators:
                if indicator in sys_info:
                    vm_found = True
                    break
            # Check common VM registry keys / processes
            vm_processes = ['vmtoolsd.exe', 'vmwaretray.exe', 'vboxservice.exe', 'vboxtray.exe']
            snapshot = ctypes.windll.kernel32.CreateToolhelp32Snapshot(0x00000002, 0)
            if snapshot != -1:
                pe = PROCESSENTRY32()
                pe.dwSize = ctypes.sizeof(PROCESSENTRY32)
                if ctypes.windll.kernel32.Process32First(snapshot, ctypes.byref(pe)):
                    while True:
                        try:
                            proc_name = pe.szExeFile.decode('utf-8', errors='ignore').lower()
                            if proc_name in vm_processes:
                                vm_found = True
                                break
                        except:
                            pass
                        if not ctypes.windll.kernel32.Process32Next(snapshot, ctypes.byref(pe)):
                            break
                ctypes.windll.kernel32.CloseHandle(snapshot)
        except:
            pass

        if vm_found:
            checks.append({"name": "Virtual Machine", "status": "warning", "detail": "VM/sandbox detected — may affect monitoring"})
        else:
            checks.append({"name": "Virtual Machine", "status": "pass", "detail": "No VM detected"})

        # Check 2: Remote Access Tools (RAT)
        rat_found = []
        rat_processes = {
            'anydesk.exe': 'AnyDesk', 'teamviewer.exe': 'TeamViewer',
            'rustdesk.exe': 'RustDesk', 'ultraviewer_desktop.exe': 'UltraViewer',
            'ammyy.exe': 'Ammyy Admin', 'screenconnect.clientservice.exe': 'ConnectWise',
        }
        try:
            snapshot = ctypes.windll.kernel32.CreateToolhelp32Snapshot(0x00000002, 0)
            if snapshot != -1:
                pe = PROCESSENTRY32()
                pe.dwSize = ctypes.sizeof(PROCESSENTRY32)
                if ctypes.windll.kernel32.Process32First(snapshot, ctypes.byref(pe)):
                    while True:
                        try:
                            proc_name = pe.szExeFile.decode('utf-8', errors='ignore').lower()
                            if proc_name in rat_processes:
                                rat_found.append(rat_processes[proc_name])
                        except:
                            pass
                        if not ctypes.windll.kernel32.Process32Next(snapshot, ctypes.byref(pe)):
                            break
                ctypes.windll.kernel32.CloseHandle(snapshot)
        except:
            pass

        if rat_found:
            checks.append({"name": "Remote Access Tools", "status": "fail", "detail": f"Found: {', '.join(set(rat_found))} — please close"})
            all_clear = False
        else:
            checks.append({"name": "Remote Access Tools", "status": "pass", "detail": "No remote access tools running"})

        # Check 3: AI Overlay Tools (the big ones)
        overlay_found = []
        # Build lookup from KNOWN_TOOLS: keys are process name patterns,
        # values have "category" and "name" — match Interview Copilot, Coding Copilot, AI Assistant
        overlay_processes = {}
        for proc_pattern, tool_data in KNOWN_TOOLS.items():
            if tool_data.get("category") in ["Interview Copilot", "Coding Copilot", "AI Assistant"]:
                # Keys may or may not have .exe — check both forms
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
                            # Also check without .exe extension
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
            checks.append({"name": "AI Overlay Tools", "status": "fail", "detail": f"Found: {', '.join(set(overlay_found))} — please close before interview"})
            all_clear = False
        else:
            checks.append({"name": "AI Overlay Tools", "status": "pass", "detail": "No AI overlay tools detected"})

        # Check 4: AI Services via Network (DNS cache)
        ai_network_found = []
        try:
            result = subprocess.run(['ipconfig', '/displaydns'], capture_output=True, text=True, timeout=5, creationflags=0x08000000)
            dns_output = result.stdout.lower()
            ai_domains = {
                'chatgpt.com': 'ChatGPT', 'chat.openai.com': 'ChatGPT',
                'claude.ai': 'Claude', 'gemini.google.com': 'Gemini',
                'copilot.microsoft.com': 'Copilot',
            }
            for domain, name in ai_domains.items():
                if domain in dns_output:
                    ai_network_found.append(name)
        except:
            pass

        if ai_network_found:
            checks.append({"name": "AI Services (Network)", "status": "warning", "detail": f"Recent: {', '.join(set(ai_network_found))} — close browser tabs"})
        else:
            checks.append({"name": "AI Services (Network)", "status": "pass", "detail": "No AI service connections detected"})

        # Check 5: Screen sharing / recording
        screen_tools = []
        screen_processes = {
            'obs64.exe': 'OBS Studio', 'obs32.exe': 'OBS Studio',
            'streamlabs.exe': 'Streamlabs', 'loom.exe': 'Loom',
            'screenpal.exe': 'ScreenPal',
        }
        try:
            snapshot = ctypes.windll.kernel32.CreateToolhelp32Snapshot(0x00000002, 0)
            if snapshot != -1:
                pe = PROCESSENTRY32()
                pe.dwSize = ctypes.sizeof(PROCESSENTRY32)
                if ctypes.windll.kernel32.Process32First(snapshot, ctypes.byref(pe)):
                    while True:
                        try:
                            proc_name = pe.szExeFile.decode('utf-8', errors='ignore').lower()
                            if proc_name in screen_processes:
                                screen_tools.append(screen_processes[proc_name])
                        except:
                            pass
                        if not ctypes.windll.kernel32.Process32Next(snapshot, ctypes.byref(pe)):
                            break
                ctypes.windll.kernel32.CloseHandle(snapshot)
        except:
            pass

        if screen_tools:
            checks.append({"name": "Screen Recording", "status": "warning", "detail": f"Found: {', '.join(set(screen_tools))} — consider closing"})
        else:
            checks.append({"name": "Screen Recording", "status": "pass", "detail": "No screen recording software detected"})

        # ── Display Results ──
        print("  " + "-" * 55)
        print("  ENVIRONMENT CHECK RESULTS")
        print("  " + "-" * 55)

        fail_count = 0
        warn_count = 0
        for check in checks:
            if check["status"] == "pass":
                icon = "  [PASS]"
            elif check["status"] == "warning":
                icon = "  [WARN]"
                warn_count += 1
            else:
                icon = "  [FAIL]"
                fail_count += 1
            print(f"{icon}  {check['name']}")
            print(f"          {check['detail']}")

        print("  " + "-" * 55)

        # ── Send results to cloud ──
        precheck_status = "passed" if all_clear else "failed"
        if CLOUD_CONNECTED and CLOUD_SESSION_ID:
            try:
                payload = json.dumps({
                    "status": precheck_status,
                    "checks": checks,
                    "fail_count": fail_count,
                    "warn_count": warn_count,
                }).encode('utf-8')
                req = urllib.request.Request(
                    f"{CLOUD_API_URL}/api/v1/sessions/{CLOUD_SESSION_ID}/precheck",
                    data=payload,
                    headers={
                        'Content-Type': 'application/json',
                        'Authorization': f'Bearer {CLOUD_SESSION_TOKEN}',
                    },
                )
                urllib.request.urlopen(req, timeout=5)
            except:
                pass

        if all_clear and warn_count == 0:
            print()
            print("  ALL CLEAR! Your environment is clean.")
            print("  Starting interview monitoring...")
            print()
            break
        elif all_clear:  # warnings only, no fails
            print()
            print(f"  {warn_count} warning(s) found (non-blocking).")
            print("  Starting interview monitoring...")
            print()
            break
        else:
            print()
            print(f"  {fail_count} issue(s) found that must be resolved.")
            print("  Please close the detected tools, then:")
            if not sys.stdin or not hasattr(sys.stdin, "isatty") or not sys.stdin.isatty():
                print("  Non-interactive mode: proceeding...")
                break
            try:
                user_input = input("  Press Enter to re-check, or type 'skip' to proceed anyway: ").strip().lower()
                if user_input == 'skip':
                    print("  Proceeding with issues (will be flagged in report)...")
                    print()
                    break
            except (EOFError, KeyboardInterrupt):
                print("\n  Skipping pre-check...")
                break
            print()



def get_code_from_filename():
    """Extract session code from the executable or script filename (e.g. DeGhost-7K9X2M.exe)."""
    try:
        import re
        target = sys.executable if getattr(sys, "frozen", False) else sys.argv[0]
        fname = os.path.basename(target)
        m = re.search(r'[-_]([A-Za-z0-9]{6})\.(exe|py)', fname, re.IGNORECASE)
        if m:
            return m.group(1).upper()
    except Exception:
        pass
    return None


def prompt_code_gui():
    """Display a clean, branded GUI popup window to enter the 6-digit code without terminal typing."""
    code_entered = None
    try:
        import tkinter as tk
        from tkinter import messagebox

        root = tk.Tk()
        root.title("DeGhost Scanner")
        root.geometry("380x240")
        root.resizable(False, False)
        root.configure(bg="#FAF8F4")

        root.lift()
        root.attributes("-topmost", True)
        root.after_idle(root.attributes, "-topmost", False)

        lbl = tk.Label(root, text="🛡️ DeGhost Interview Integrity", font=("Segoe UI", 12, "bold"), bg="#FAF8F4", fg="#2D5016")
        lbl.pack(pady=(20, 4))

        sub = tk.Label(root, text="Enter the 6-character code from your interview invitation:", font=("Segoe UI", 9), bg="#FAF8F4", fg="#555555", wraplength=320)
        sub.pack(pady=(0, 14))

        entry = tk.Entry(root, font=("Consolas", 18, "bold"), justify="center", width=10, bg="#FFFFFF", relief="solid", bd=1)
        entry.pack(pady=4)
        entry.focus_set()

        def on_submit():
            nonlocal code_entered
            val = entry.get().strip().upper()
            if len(val) == 6 and val.isalnum():
                code_entered = val
                root.destroy()
            else:
                messagebox.showwarning("Invalid Code", "Please enter a valid 6-character code.", parent=root)

        btn = tk.Button(root, text="Start Monitoring", font=("Segoe UI", 10, "bold"), bg="#2D5016", fg="#FFFFFF", padx=16, pady=6, relief="flat", cursor="hand2", command=on_submit)
        btn.pack(pady=16)

        root.bind("<Return>", lambda event: on_submit())
        root.mainloop()
    except Exception:
        pass

    return code_entered


def run_scanner():
    """Main entry point — starts all detection threads.
    
    Detection layers:
      Layer 1: Event-driven window monitor (SetWinEventHook, <50ms)
      Layer 2: Process creation watcher (CreateToolhelp32Snapshot, 500ms)
      Layer 3: Polling fallback (EnumWindows, every 5s)
    """
    # Single-instance guard (prevents multiple scanner processes from fighting over the same session)
    global _single_instance_mutex
    ERROR_ALREADY_EXISTS = 183
    _single_instance_mutex = kernel32.CreateMutexW(None, False, "Global\\DeGhost_Scanner_SingleInstance_Mutex")
    if kernel32.GetLastError() == ERROR_ALREADY_EXISTS:
        print("\n  [Notice] DeGhost Scanner is already running in another window.")
        print("  Please close the other scanner before opening a new one.\n")
        time.sleep(3)
        sys.exit(0)

    ensure_log_dir()

    print("=" * 55)
    print("      DeGhost Scanner v6.0")
    print("      Cloud-Connected Detection Engine")
    print("=" * 55)

    # Count unique tools in database
    unique_tools = len(set(t["name"] for t in KNOWN_TOOLS.values()))
    unique_cats = len(set(t["category"] for t in KNOWN_TOOLS.values()))

    global CLOUD_API_URL
    # Check if session code or cloud URL provided via CLI args or env var
    session_code = os.environ.get("DEGHOST_SESSION_CODE", "")
    run_duration = 0  # 0 = run indefinitely until Ctrl+C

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
            try:
                run_duration = int(args[i + 1].strip())
            except ValueError:
                run_duration = 0
            i += 2
        elif len(arg) == 6 and not session_code and not arg.startswith("-"):
            session_code = arg
            i += 1
        else:
            i += 1

    # Check if session code is embedded in filename (e.g. DeGhost-7K9X2M.exe)
    if not session_code:
        session_code = get_code_from_filename()
        if session_code:
            print(f"  [Auto-Detected Code from filename: {session_code}]")

    # If still not found, prompt via clean GUI window
    if not session_code:
        session_code = prompt_code_gui()
        if session_code:
            print(f"  [Code entered via GUI: {session_code}]")

    # ── Cloud session join ──
    print(f"\n  Cloud API:   {CLOUD_API_URL}")
    print(f"  Tool DB:     {unique_tools} tools across {unique_cats} categories")
    print()

    if not session_code:
        if sys.stdin and hasattr(sys.stdin, "isatty") and sys.stdin.isatty():
            print("  Enter 6-digit session code (or press Enter for local-only):")
            try:
                session_code = input("  > ").strip()
            except (EOFError, KeyboardInterrupt):
                session_code = ""
        else:
            print("  [Cloud] Non-interactive mode - running in local-only mode")

    if session_code:
        join_cloud_session(session_code)
    else:
        print("  [Cloud] Skipped - running in local-only mode")

    # Print session info
    mode = "CLOUD + LOCAL" if CLOUD_CONNECTED else "LOCAL ONLY"
    print(f"\n  Mode:        {mode}")
    print(f"  Session:     {SESSION_ID}")
    print(f"  Evidence:    {LOG_DIR}")
    if not CLOUD_CONNECTED:
        print(f"  Dashboard:   http://localhost:8080")
    print(f"  Started:     {datetime.now().isoformat()}")
    print(f"  [Heartbeat] Sending every 2s")
    print(f"  [Layer 3] Polling fallback active (every {POLL_INTERVAL}s)")

    # ── Pre-interview environment check (UNIQUE DIFFERENTIATOR) ──
    run_precheck()

    # ── Run one-time environment checks ──
    print(f"\n  [Boot] Running environment integrity checks...")
    run_vm_check()
    run_rat_check()
    scan_running_processes()
    run_llm_check()
    run_network_check()
    run_browser_check()
    # run_mic_check()  # Disabled — too many false positives, revisit later
    run_clipboard_check()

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

    # Polling runs on main thread (blocks) — safety net
    polling_loop(run_duration)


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
atexit.register(end_cloud_session)
atexit.register(save_session_summary)

# Windows Console Handler for clean shutdown on Ctrl+C or window close ([X] button)
PHANDLER_ROUTINE = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.DWORD)

def _win_console_ctrl_handler(dwCtrlType):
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
        end_cloud_session()
        save_session_summary()
        print(f"[Scanner] Total alerts this session: {len(session_events)}")
