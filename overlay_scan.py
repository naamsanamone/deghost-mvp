"""
TrustLayer Overlay Scanner Helper
Standalone script that scans for WDA_EXCLUDEFROMCAPTURE windows
and outputs results as JSON to stdout.
Called by precheck.py as a subprocess.
"""
import ctypes
import ctypes.wintypes as wt
import json
import os

user32 = ctypes.windll.user32
kernel32 = ctypes.windll.kernel32
psapi = ctypes.windll.psapi

WNDENUMPROC = ctypes.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)

ignore = ["Default IME", "MSCTFIME UI", "Program Manager"]
found = []

def cb(hwnd, lp):
    a = wt.DWORD()
    if user32.GetWindowDisplayAffinity(hwnd, ctypes.byref(a)) and a.value in (0x11, 0x01):
        n = user32.GetWindowTextLengthW(hwnd)
        t = ""
        if n > 0:
            b = ctypes.create_unicode_buffer(n + 1)
            user32.GetWindowTextW(hwnd, b, n + 1)
            t = b.value
        if t not in ignore:
            pid = wt.DWORD()
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            exe = "Unknown"
            h = kernel32.OpenProcess(0x0410, False, pid.value)
            if h:
                buf = ctypes.create_unicode_buffer(260)
                if psapi.GetModuleFileNameExW(h, 0, buf, 130):
                    exe = os.path.basename(buf.value)
                kernel32.CloseHandle(h)
            found.append({"title": t or "(no title)", "process": exe})
    return True

wrapped = WNDENUMPROC(cb)
user32.EnumWindows(wrapped, 0)
print(json.dumps(found))
