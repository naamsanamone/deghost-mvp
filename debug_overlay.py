"""Debug v3: Test if EnumWindows works when run from the USER's terminal directly"""
import ctypes
import ctypes.wintypes as wt
import os

user32 = ctypes.windll.user32
kernel32 = ctypes.windll.kernel32

# Check window station
print(f"Process ID: {os.getpid()}")

# Try basic window count with GetDesktopWindow
desktop = user32.GetDesktopWindow()
print(f"Desktop HWND: {desktop}")

# Try using GetTopWindow + GetWindow (GW_HWNDNEXT=2) loop instead of EnumWindows
GW_HWNDNEXT = 2
GW_CHILD = 5

user32.GetTopWindow.restype = wt.HWND
user32.GetTopWindow.argtypes = [wt.HWND]
user32.GetWindow.restype = wt.HWND
user32.GetWindow.argtypes = [wt.HWND, wt.UINT]
user32.GetWindowDisplayAffinity.argtypes = [wt.HWND, ctypes.POINTER(wt.DWORD)]
user32.GetWindowDisplayAffinity.restype = wt.BOOL
user32.IsWindowVisible.argtypes = [wt.HWND]
user32.IsWindowVisible.restype = wt.BOOL
user32.GetWindowTextW.argtypes = [wt.HWND, ctypes.c_wchar_p, ctypes.c_int]
user32.GetWindowTextW.restype = ctypes.c_int
user32.GetWindowTextLengthW.argtypes = [wt.HWND]
user32.GetWindowTextLengthW.restype = ctypes.c_int

count = 0
with_affinity = []

hwnd = user32.GetTopWindow(None)
print(f"First top window: {hwnd}")

while hwnd:
    count += 1
    a = wt.DWORD()
    r = user32.GetWindowDisplayAffinity(hwnd, ctypes.byref(a))
    if r and a.value != 0:
        n = user32.GetWindowTextLengthW(hwnd)
        t = ""
        if n > 0:
            b = ctypes.create_unicode_buffer(n + 1)
            user32.GetWindowTextW(hwnd, b, n + 1)
            t = b.value
        with_affinity.append({"hwnd": int(hwnd), "affinity": hex(a.value), "title": t})
    hwnd = user32.GetWindow(hwnd, GW_HWNDNEXT)

print(f"Total windows via GetTopWindow/GetWindow: {count}")
print(f"Windows with non-zero affinity: {len(with_affinity)}")
for w in with_affinity:
    print(f"  HWND={w['hwnd']} affinity={w['affinity']} title='{w['title']}'")
