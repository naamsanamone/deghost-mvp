"""
TrustLayer — System Tray Launcher (P2)
========================================
Single-click launch: tray icon + scanner + server + dashboard.
No console windows visible. Pure ctypes, zero dependencies.
"""

import sys
import os
import threading
import time
import webbrowser
import ctypes
from ctypes import wintypes

# ═══════════════════════════════════════════
#  Path Setup
# ═══════════════════════════════════════════

if getattr(sys, 'frozen', False):
    BASE_DIR = sys._MEIPASS
    DATA_DIR = os.path.dirname(sys.executable)
else:
    BASE_DIR = os.path.dirname(os.path.abspath(__file__))
    DATA_DIR = BASE_DIR

os.chdir(BASE_DIR)
sys.path.insert(0, BASE_DIR)

from server import run_server
from scanner import run_scanner, ensure_log_dir

# ═══════════════════════════════════════════
#  Windows API Constants
# ═══════════════════════════════════════════

user32 = ctypes.windll.user32
kernel32 = ctypes.windll.kernel32
shell32 = ctypes.windll.shell32

# Set proper argtypes for 64-bit compatibility
user32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
user32.DefWindowProcW.restype = ctypes.c_long
user32.CreateWindowExW.restype = wintypes.HWND
user32.GetMessageW.argtypes = [ctypes.POINTER(wintypes.MSG), wintypes.HWND, wintypes.UINT, wintypes.UINT]
user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]

# Window messages
WM_DESTROY = 0x0002
WM_COMMAND = 0x0111
WM_USER = 0x0400
WM_TRAYICON = WM_USER + 1
WM_RBUTTONUP = 0x0205
WM_LBUTTONDBLCLK = 0x0203

# Shell_NotifyIcon operations
NIM_ADD = 0x00000000
NIM_MODIFY = 0x00000001
NIM_DELETE = 0x00000002

# NOTIFYICONDATA flags
NIF_ICON = 0x00000002
NIF_MESSAGE = 0x00000001
NIF_TIP = 0x00000004

# Menu flags
MF_STRING = 0x00000000
MF_SEPARATOR = 0x00000800
TPM_LEFTALIGN = 0x0000
TPM_BOTTOMALIGN = 0x0020
TPM_RETURNCMD = 0x0100

# ShowWindow
SW_HIDE = 0

# Icon constants
IDI_SHIELD = 32518

# Menu IDs
ID_OPEN_DASHBOARD = 1001
ID_OPEN_PRECHECK = 1002
ID_EXIT = 1003

# ═══════════════════════════════════════════
#  NOTIFYICONDATAW Structure
# ═══════════════════════════════════════════

class NOTIFYICONDATAW(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("hWnd", wintypes.HWND),
        ("uID", wintypes.UINT),
        ("uFlags", wintypes.UINT),
        ("uCallbackMessage", wintypes.UINT),
        ("hIcon", wintypes.HICON),
        ("szTip", wintypes.WCHAR * 128),
    ]


# ═══════════════════════════════════════════
#  Window Procedure (message handler)
# ═══════════════════════════════════════════

WNDPROC = ctypes.WINFUNCTYPE(
    ctypes.c_long,        # LRESULT
    wintypes.HWND,        # hWnd
    wintypes.UINT,        # uMsg
    wintypes.WPARAM,      # wParam
    wintypes.LPARAM,      # lParam
)

PORT = 8080
_nid = None  # NOTIFYICONDATAW reference
_hwnd = None


def show_context_menu(hwnd):
    """Show right-click context menu on tray icon."""
    hmenu = user32.CreatePopupMenu()

    user32.AppendMenuW(hmenu, MF_STRING, ID_OPEN_DASHBOARD,
                       "\U0001F4CA  Open Dashboard")
    user32.AppendMenuW(hmenu, MF_STRING, ID_OPEN_PRECHECK,
                       "\U00002705  Pre-Interview Check")
    user32.AppendMenuW(hmenu, MF_SEPARATOR, 0, None)
    user32.AppendMenuW(hmenu, MF_STRING, ID_EXIT,
                       "\U0000274C  Stop && Exit")

    # Get cursor position for menu placement
    pt = wintypes.POINT()
    user32.GetCursorPos(ctypes.byref(pt))

    # Required: set foreground window before TrackPopupMenu
    user32.SetForegroundWindow(hwnd)

    cmd = user32.TrackPopupMenu(
        hmenu,
        TPM_LEFTALIGN | TPM_BOTTOMALIGN | TPM_RETURNCMD,
        pt.x, pt.y, 0, hwnd, None
    )

    user32.DestroyMenu(hmenu)

    if cmd == ID_OPEN_DASHBOARD:
        webbrowser.open(f"http://localhost:{PORT}")
    elif cmd == ID_OPEN_PRECHECK:
        webbrowser.open(f"http://localhost:{PORT}/precheck")
    elif cmd == ID_EXIT:
        cleanup_tray(hwnd)
        user32.PostMessageW(hwnd, WM_DESTROY, 0, 0)


def wnd_proc(hwnd, msg, wparam, lparam):
    """Window procedure — handles tray icon messages."""
    if msg == WM_TRAYICON:
        if lparam == WM_RBUTTONUP:
            show_context_menu(hwnd)
        elif lparam == WM_LBUTTONDBLCLK:
            webbrowser.open(f"http://localhost:{PORT}")
        return 0
    elif msg == WM_COMMAND:
        return 0
    elif msg == WM_DESTROY:
        user32.PostQuitMessage(0)
        return 0

    return user32.DefWindowProcW(hwnd, msg, wparam, lparam)


# ═══════════════════════════════════════════
#  Tray Icon Management
# ═══════════════════════════════════════════

def create_tray_icon():
    """Create hidden window + system tray icon."""
    global _nid, _hwnd

    # Register window class
    wc = ctypes.create_string_buffer(80)  # WNDCLASSEXW
    hinstance = kernel32.GetModuleHandleW(None)

    # Use WNDCLASSEXW structure manually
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

    # Keep reference to prevent garbage collection
    global _wnd_proc_ref
    _wnd_proc_ref = WNDPROC(wnd_proc)

    wc = WNDCLASSEXW()
    wc.cbSize = ctypes.sizeof(WNDCLASSEXW)
    wc.lpfnWndProc = _wnd_proc_ref
    wc.hInstance = hinstance
    wc.lpszClassName = "TrustLayerTray"

    atom = user32.RegisterClassExW(ctypes.byref(wc))
    if not atom:
        print("[TRAY] Failed to register window class")
        return False

    # Create hidden message-only window
    _hwnd = user32.CreateWindowExW(
        0,                    # dwExStyle
        "TrustLayerTray",     # lpClassName
        "TrustLayer",         # lpWindowName
        0,                    # dwStyle
        0, 0, 0, 0,          # x, y, w, h
        0,                    # hWndParent (HWND_MESSAGE = -3 doesn't work well)
        0,                    # hMenu
        hinstance,            # hInstance
        0,                    # lpParam
    )

    if not _hwnd:
        print("[TRAY] Failed to create window")
        return False

    # Load shield icon
    hicon = user32.LoadIconW(None, IDI_SHIELD)
    if not hicon:
        # Fallback to application icon
        hicon = user32.LoadIconW(None, 32512)  # IDI_APPLICATION

    # Create tray icon
    _nid = NOTIFYICONDATAW()
    _nid.cbSize = ctypes.sizeof(NOTIFYICONDATAW)
    _nid.hWnd = _hwnd
    _nid.uID = 1
    _nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP
    _nid.uCallbackMessage = WM_TRAYICON
    _nid.hIcon = hicon
    _nid.szTip = "TrustLayer — Scanning Active"

    result = shell32.Shell_NotifyIconW(NIM_ADD, ctypes.byref(_nid))
    if not result:
        print("[TRAY] Failed to add tray icon")
        return False

    print("[TRAY] System tray icon created")
    return True


def cleanup_tray(hwnd=None):
    """Remove tray icon on exit."""
    global _nid
    if _nid:
        shell32.Shell_NotifyIconW(NIM_DELETE, ctypes.byref(_nid))
        _nid = None


def run_message_loop():
    """Windows message loop — processes tray icon events."""
    msg = wintypes.MSG()
    while user32.GetMessageW(ctypes.byref(msg), 0, 0, 0) > 0:
        user32.TranslateMessage(ctypes.byref(msg))
        user32.DispatchMessageW(ctypes.byref(msg))


# ═══════════════════════════════════════════
#  Background Threads
# ═══════════════════════════════════════════

def scanner_loop():
    """Background scanner thread."""
    try:
        run_scanner()
    except Exception as e:
        print(f"[SCANNER] Error: {e}")


def server_loop(port):
    """Background server thread."""
    try:
        run_server(port)
    except Exception as e:
        print(f"[SERVER] Error: {e}")


def hide_console():
    """Hide the console window."""
    hwnd = kernel32.GetConsoleWindow()
    if hwnd:
        user32.ShowWindow(hwnd, SW_HIDE)


# ═══════════════════════════════════════════
#  Main
# ═══════════════════════════════════════════

def main():
    print(f"{'='*55}")
    print(f"   TrustLayer Interview Integrity Platform v5.0")
    print(f"{'='*55}")
    print(f"\n   Starting in system tray mode...")
    print(f"   Dashboard:   http://localhost:{PORT}")
    print(f"   Pre-Check:   http://localhost:{PORT}/precheck")

    # Start server in background thread
    server_thread = threading.Thread(target=server_loop, args=(PORT,), daemon=True)
    server_thread.start()

    # Start scanner in background thread
    scanner_thread = threading.Thread(target=scanner_loop, daemon=True)
    scanner_thread.start()

    # Open browser after a short delay
    def open_browser():
        time.sleep(2)
        webbrowser.open(f"http://localhost:{PORT}")

    browser_thread = threading.Thread(target=open_browser, daemon=True)
    browser_thread.start()

    # Create system tray icon
    tray_ok = create_tray_icon()

    if tray_ok:
        print(f"\n   Right-click tray icon for options.")
        print(f"   Console will hide in 2 seconds...\n")
        time.sleep(2)
        hide_console()

        # Run message loop (blocks until exit)
        try:
            run_message_loop()
        except KeyboardInterrupt:
            cleanup_tray()
    else:
        print(f"\n   Tray icon failed — running in console mode.")
        print(f"   Press Ctrl+C to stop.\n")
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            print("\n[TRUSTLAYER] Shutting down...")

    sys.exit(0)


if __name__ == '__main__':
    main()
