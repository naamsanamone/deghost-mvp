"""
TrustLayer Screen Capture Module (P3)
======================================
Captures visual evidence of hidden overlays using two methods:

  1. PrintWindow  — bypasses WDA, captures what candidate ACTUALLY sees
  2. BitBlt       — respects WDA, captures what screen share shows

If they differ, the overlay is provably hiding content from capture.
All pure ctypes — zero external dependencies. BMP output format.
"""

import ctypes
from ctypes import wintypes
import struct
import os
import time
from datetime import datetime

# ─── GDI32 Library ───
gdi32 = ctypes.windll.gdi32
user32 = ctypes.windll.user32

# ─── GDI Constants ───
SRCCOPY = 0x00CC0020
DIB_RGB_COLORS = 0
BI_RGB = 0
PW_RENDERFULLCONTENT = 0x00000002  # PrintWindow flag: capture full content

# ─── BITMAPINFOHEADER struct ───
class BITMAPINFOHEADER(ctypes.Structure):
    _fields_ = [
        ("biSize", wintypes.DWORD),
        ("biWidth", wintypes.LONG),
        ("biHeight", wintypes.LONG),
        ("biPlanes", wintypes.WORD),
        ("biBitCount", wintypes.WORD),
        ("biCompression", wintypes.DWORD),
        ("biSizeImage", wintypes.DWORD),
        ("biXPelsPerMeter", wintypes.LONG),
        ("biYPelsPerMeter", wintypes.LONG),
        ("biClrUsed", wintypes.DWORD),
        ("biClrImportant", wintypes.DWORD),
    ]


class BITMAPINFO(ctypes.Structure):
    _fields_ = [
        ("bmiHeader", BITMAPINFOHEADER),
        ("bmiColors", wintypes.DWORD * 3),
    ]


class RECT(ctypes.Structure):
    _fields_ = [
        ("left", wintypes.LONG),
        ("top", wintypes.LONG),
        ("right", wintypes.LONG),
        ("bottom", wintypes.LONG),
    ]


# ═══════════════════════════════════════════
#  Core Capture Functions
# ═══════════════════════════════════════════

def _get_window_rect(hwnd):
    """Get window position and size as (x, y, width, height)."""
    rect = RECT()
    user32.GetWindowRect(hwnd, ctypes.byref(rect))
    width = rect.right - rect.left
    height = rect.bottom - rect.top
    return rect.left, rect.top, max(width, 1), max(height, 1)


def _create_bmp_bytes(width, height, pixel_data):
    """Create a complete BMP file from raw pixel data (bottom-up BGR)."""
    row_size = ((width * 3 + 3) // 4) * 4  # BMP rows are 4-byte aligned
    pixel_size = row_size * height
    file_size = 14 + 40 + pixel_size  # header + info + pixels

    # BMP File Header (14 bytes)
    bmp_header = struct.pack(
        '<2sIHHI',
        b'BM',          # Signature
        file_size,       # File size
        0,               # Reserved
        0,               # Reserved
        14 + 40,         # Pixel data offset
    )

    # BMP Info Header (40 bytes)
    info_header = struct.pack(
        '<IiiHHIIiiII',
        40,              # Header size
        width,           # Width
        height,          # Height (positive = bottom-up)
        1,               # Color planes
        24,              # Bits per pixel (BGR)
        0,               # Compression (BI_RGB)
        pixel_size,      # Image size
        0,               # X pixels per meter
        0,               # Y pixels per meter
        0,               # Colors used
        0,               # Important colors
    )

    return bmp_header + info_header + bytes(pixel_data)


def _is_mostly_black(pixel_buf, total_pixels):
    """Check if a pixel buffer is mostly black (>95% black pixels)."""
    if total_pixels == 0:
        return True
    black_count = 0
    # Sample every 50th pixel for speed
    step = max(1, total_pixels // 200)
    sampled = 0
    for i in range(0, len(pixel_buf) - 2, 3 * step):
        sampled += 1
        if abs(pixel_buf[i]) < 10 and abs(pixel_buf[i+1]) < 10 and abs(pixel_buf[i+2]) < 10:
            black_count += 1
    if sampled == 0:
        return True
    return (black_count / sampled) > 0.95


def _capture_with_method(hwnd, width, height, method_name):
    """Try a single capture method and return (bmp_bytes, pixel_buf, success).
    
    Methods:
        'printwindow_full' - PrintWindow with PW_RENDERFULLCONTENT (flag 2)
        'window_dc'        - BitBlt from window's own device context
        'printwindow_basic'- PrintWindow with flag 0 (basic)
    """
    hdc_screen = user32.GetDC(0)
    hdc_mem = gdi32.CreateCompatibleDC(hdc_screen)
    hbmp = gdi32.CreateCompatibleBitmap(hdc_screen, width, height)
    old_bmp = gdi32.SelectObject(hdc_mem, hbmp)

    success = False

    if method_name == 'printwindow_full':
        success = bool(user32.PrintWindow(hwnd, hdc_mem, PW_RENDERFULLCONTENT))
    elif method_name == 'window_dc':
        hdc_window = user32.GetWindowDC(hwnd)
        if hdc_window:
            success = bool(gdi32.BitBlt(hdc_mem, 0, 0, width, height, hdc_window, 0, 0, SRCCOPY))
            user32.ReleaseDC(hwnd, hdc_window)
    elif method_name == 'printwindow_basic':
        success = bool(user32.PrintWindow(hwnd, hdc_mem, 0))

    bmp_bytes = None
    pixel_buf = None
    if success:
        bmi = BITMAPINFO()
        bmi.bmiHeader.biSize = ctypes.sizeof(BITMAPINFOHEADER)
        bmi.bmiHeader.biWidth = width
        bmi.bmiHeader.biHeight = height
        bmi.bmiHeader.biPlanes = 1
        bmi.bmiHeader.biBitCount = 24
        bmi.bmiHeader.biCompression = BI_RGB

        row_size = ((width * 3 + 3) // 4) * 4
        buf_size = row_size * height
        pixel_buf = (ctypes.c_byte * buf_size)()

        gdi32.GetDIBits(
            hdc_mem, hbmp, 0, height,
            pixel_buf, ctypes.byref(bmi), DIB_RGB_COLORS
        )

        bmp_bytes = _create_bmp_bytes(width, height, pixel_buf)

    # Cleanup
    gdi32.SelectObject(hdc_mem, old_bmp)
    gdi32.DeleteObject(hbmp)
    gdi32.DeleteDC(hdc_mem)
    user32.ReleaseDC(0, hdc_screen)

    return bmp_bytes, pixel_buf, success


def capture_window_content(hwnd):
    """Capture window content using multiple methods (BYPASSES WDA).
    
    Tries 3 techniques in order, picks the first that returns non-black content:
      1. PrintWindow + PW_RENDERFULLCONTENT (DWM composition capture)
      2. BitBlt from window DC (reads pixels from window's own surface)
      3. PrintWindow basic (sends WM_PRINT message)
    
    Args:
        hwnd: Window handle to capture.
    
    Returns:
        tuple: (bmp_bytes, width, height, method_used) or (None, 0, 0, None).
    """
    x, y, width, height = _get_window_rect(hwnd)
    if width <= 0 or height <= 0:
        return None, 0, 0, None

    total_pixels = width * height
    methods = [
        ('printwindow_full', 'PrintWindow+FULL'),
        ('window_dc', 'WindowDC+BitBlt'),
        ('printwindow_basic', 'PrintWindow+BASIC'),
    ]

    best_bmp = None
    best_method = None

    for method_key, method_label in methods:
        try:
            bmp_bytes, pixel_buf, ok = _capture_with_method(hwnd, width, height, method_key)
            if ok and bmp_bytes and pixel_buf:
                if not _is_mostly_black(pixel_buf, total_pixels):
                    # Found non-black content — this is the overlay!
                    print(f"  [Capture] Method '{method_label}' captured overlay content")
                    return bmp_bytes, width, height, method_label
                elif best_bmp is None:
                    # Keep first result as fallback even if black
                    best_bmp = bmp_bytes
                    best_method = method_label
        except Exception:
            continue

    # All methods returned black — return best available
    if best_bmp:
        print(f"  [Capture] All methods returned black (overlay blocks capture)")
        return best_bmp, width, height, best_method

    return None, 0, 0, None


def capture_screen_region(hwnd):
    """Capture the screen region where the window is using BitBlt (RESPECTS WDA).
    
    This captures what a screen share or recording would see.
    WDA windows appear as black/empty rectangles.
    
    Args:
        hwnd: Window handle (used to get position/size).
    
    Returns:
        tuple: (bmp_bytes, width, height) or (None, 0, 0) on failure.
    """
    x, y, width, height = _get_window_rect(hwnd)
    if width <= 0 or height <= 0:
        return None, 0, 0

    # Create device contexts and bitmap
    hdc_screen = user32.GetDC(0)
    hdc_mem = gdi32.CreateCompatibleDC(hdc_screen)
    hbmp = gdi32.CreateCompatibleBitmap(hdc_screen, width, height)
    old_bmp = gdi32.SelectObject(hdc_mem, hbmp)

    # BitBlt copies screen pixels — respects WDA (hidden windows = black)
    gdi32.BitBlt(hdc_mem, 0, 0, width, height, hdc_screen, x, y, SRCCOPY)

    # Extract pixel data
    bmi = BITMAPINFO()
    bmi.bmiHeader.biSize = ctypes.sizeof(BITMAPINFOHEADER)
    bmi.bmiHeader.biWidth = width
    bmi.bmiHeader.biHeight = height
    bmi.bmiHeader.biPlanes = 1
    bmi.bmiHeader.biBitCount = 24
    bmi.bmiHeader.biCompression = BI_RGB

    row_size = ((width * 3 + 3) // 4) * 4
    buf_size = row_size * height
    pixel_buf = (ctypes.c_byte * buf_size)()

    gdi32.GetDIBits(
        hdc_mem, hbmp, 0, height,
        pixel_buf, ctypes.byref(bmi), DIB_RGB_COLORS
    )

    bmp_bytes = _create_bmp_bytes(width, height, pixel_buf)

    # Cleanup GDI resources
    gdi32.SelectObject(hdc_mem, old_bmp)
    gdi32.DeleteObject(hbmp)
    gdi32.DeleteDC(hdc_mem)
    user32.ReleaseDC(0, hdc_screen)

    return bmp_bytes, width, height


# ═══════════════════════════════════════════
#  Comparison
# ═══════════════════════════════════════════

def compare_captures(bmp1_bytes, bmp2_bytes):
    """Compare two BMP captures pixel-by-pixel.
    
    Skips the 54-byte BMP header and compares raw pixel data.
    Returns the percentage of pixels that differ.
    
    Args:
        bmp1_bytes: First BMP image bytes (PrintWindow capture).
        bmp2_bytes: Second BMP image bytes (BitBlt capture).
    
    Returns:
        dict: {"match": bool, "diff_percent": float}
    """
    if not bmp1_bytes or not bmp2_bytes:
        return {"match": False, "diff_percent": 100.0}

    # Skip 54-byte BMP header (14 file + 40 info)
    pixels1 = bmp1_bytes[54:]
    pixels2 = bmp2_bytes[54:]

    if len(pixels1) != len(pixels2):
        return {"match": False, "diff_percent": 100.0}

    total_pixels = len(pixels1) // 3  # 3 bytes per pixel (BGR)
    if total_pixels == 0:
        return {"match": True, "diff_percent": 0.0}

    # Count pixels that differ (threshold: any channel differs by > 10)
    diff_count = 0
    threshold = 10
    for i in range(0, len(pixels1) - 2, 3):
        b_diff = abs(pixels1[i] - pixels2[i])
        g_diff = abs(pixels1[i + 1] - pixels2[i + 1])
        r_diff = abs(pixels1[i + 2] - pixels2[i + 2])
        if b_diff > threshold or g_diff > threshold or r_diff > threshold:
            diff_count += 1

    diff_percent = round((diff_count / total_pixels) * 100, 1)
    return {
        "match": diff_percent < 1.0,  # <1% difference = essentially the same
        "diff_percent": diff_percent,
    }


# ═══════════════════════════════════════════
#  Main Entry Point
# ═══════════════════════════════════════════

def capture_evidence(hwnd, evidence_dir, session_id=""):
    """Capture visual evidence of a hidden overlay window.
    
    Takes two screenshots:
      1. PrintWindow (what candidate sees — bypasses WDA)
      2. BitBlt (what screen share shows — respects WDA)
    
    Saves both as BMP files and returns metadata for the evidence record.
    
    Args:
        hwnd: Window handle of the detected overlay.
        evidence_dir: Directory to save screenshot files.
        session_id: Session ID for filename prefix.
    
    Returns:
        dict with keys:
            screenshot_real: filename of PrintWindow capture
            screenshot_capture: filename of BitBlt capture  
            diff_percent: percentage of pixels that differ
            capture_success: bool
    """
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    prefix = f"{session_id}_{timestamp}_hwnd{hwnd}"

    result = {
        "screenshot_real": None,
        "screenshot_capture": None,
        "diff_percent": 0.0,
        "capture_success": False,
        "capture_method": None,
    }

    try:
        # Capture 1: What candidate actually sees (tries multiple methods)
        real_bmp, w1, h1, method_used = capture_window_content(hwnd)

        # Capture 2: What screen share would show (respects WDA)
        capture_bmp, w2, h2 = capture_screen_region(hwnd)

        if not real_bmp or not capture_bmp:
            print(f"  [Capture] Failed to capture window {hwnd}")
            return result

        # Save BMP files
        os.makedirs(evidence_dir, exist_ok=True)

        real_filename = f"{prefix}_real.bmp"
        capture_filename = f"{prefix}_capture.bmp"

        real_path = os.path.join(evidence_dir, real_filename)
        capture_path = os.path.join(evidence_dir, capture_filename)

        with open(real_path, "wb") as f:
            f.write(real_bmp)

        with open(capture_path, "wb") as f:
            f.write(capture_bmp)

        # Compare
        comparison = compare_captures(real_bmp, capture_bmp)

        result["screenshot_real"] = real_filename
        result["screenshot_capture"] = capture_filename
        result["diff_percent"] = comparison["diff_percent"]
        result["capture_success"] = True
        result["capture_method"] = method_used

        size_kb = len(real_bmp) // 1024
        print(f"  [Capture] Saved evidence: {real_filename} ({w1}x{h1}, {size_kb}KB)")
        print(f"  [Capture] Screen view:    {capture_filename}")
        print(f"  [Capture] Method:         {method_used}")
        print(f"  [Capture] Diff:           {comparison['diff_percent']}% pixels differ")

    except Exception as e:
        print(f"  [Capture] Error: {e}")

    return result


# ═══════════════════════════════════════════
#  Standalone Test
# ═══════════════════════════════════════════

if __name__ == "__main__":
    """Quick test: capture all windows with WDA flags."""
    print("TrustLayer Capture Module — Test")
    print("=" * 40)

    WNDENUMPROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

    WDA_EXCLUDEFROMCAPTURE = 0x00000011
    WDA_MONITOR = 0x00000001

    found = []

    def _find_wda(hwnd, lparam):
        aff = wintypes.DWORD()
        user32.GetWindowDisplayAffinity(hwnd, ctypes.byref(aff))
        if aff.value in (WDA_EXCLUDEFROMCAPTURE, WDA_MONITOR):
            found.append(hwnd)
        return True

    cb = WNDENUMPROC(_find_wda)
    user32.EnumWindows(cb, 0)

    if not found:
        print("No WDA windows found. Open an overlay and try again.")
    else:
        print(f"Found {len(found)} WDA window(s)\n")
        test_dir = os.path.join(os.path.dirname(__file__), "evidence_logs", "capture_test")
        for hwnd in found:
            print(f"Capturing HWND {hwnd}...")
            result = capture_evidence(hwnd, test_dir, "TEST")
            print(f"  Success: {result['capture_success']}")
            print(f"  Diff:    {result['diff_percent']}%")
            print()
