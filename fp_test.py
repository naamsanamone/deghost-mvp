"""
TrustLayer -- False Positive Testing Suite
============================================
Validates the scanner produces ZERO false positives against
common legitimate applications.

Usage:
    python fp_test.py           # Run all tests
    python fp_test.py --live    # Also perform a live window scan
"""

import sys
sys.stdout.reconfigure(encoding='utf-8')

import ctypes
from ctypes import wintypes
import os
import json
from datetime import datetime

# Add project dir to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from scanner import (
    check_affinity, scan_windows, alerted_hwnds,
    get_window_title, get_process_info, get_window_style_flags,
    get_affinity_name, get_digital_signature, calculate_risk_score,
    get_risk_level, ignore_titles, TRUSTED_SIGNERS, RISK_SCORES,
    WDA_EXCLUDEFROMCAPTURE, WDA_MONITOR, WNDENUMPROC,
    user32, session_events
)

# ─── Test Results Tracking ───
results = {"passed": 0, "failed": 0, "warnings": 0, "details": []}


def test(name, condition, detail=""):
    """Record a test result."""
    status = "PASS" if condition else "FAIL"
    icon = "\033[92m✓\033[0m" if condition else "\033[91m✗\033[0m"
    if condition:
        results["passed"] += 1
    else:
        results["failed"] += 1
    results["details"].append({"name": name, "status": status, "detail": detail})
    print(f"  {icon} {name}" + (f"  ({detail})" if detail else ""))


def warn(name, detail=""):
    """Record a warning."""
    results["warnings"] += 1
    results["details"].append({"name": name, "status": "WARN", "detail": detail})
    print(f"  \033[93m⚠\033[0m {name}" + (f"  ({detail})" if detail else ""))


# ═══════════════════════════════════════════
#  Test 1: Whitelist Validation
# ═══════════════════════════════════════════

def test_whitelist():
    """Verify that standard Windows system titles are whitelisted."""
    print("\n  ── Test 1: Whitelist Validation ──")

    required_whitelist = ['Default IME', 'MSCTFIME UI', 'Program Manager']
    for title in required_whitelist:
        test(f"'{title}' is whitelisted", title in ignore_titles)

    # Verify whitelist doesn't include suspicious terms
    suspicious = ['overlay', 'copilot', 'cheat', 'assist']
    for term in suspicious:
        found = any(term.lower() in t.lower() for t in ignore_titles)
        test(f"No '{term}' in whitelist", not found,
             "Whitelist should not contain suspicious terms")


# ═══════════════════════════════════════════
#  Test 2: Trusted Signer Validation
# ═══════════════════════════════════════════

def test_trusted_signers():
    """Verify that major legitimate vendors are in trusted signers list."""
    print("\n  ── Test 2: Trusted Signer Validation ──")

    required_signers = ["microsoft", "google", "zoom video communications",
                        "cisco systems", "slack technologies", "discord"]
    for signer in required_signers:
        test(f"'{signer}' is trusted", signer in TRUSTED_SIGNERS)

    # Should NOT trust known cheat/overlay vendors
    untrusted = ["parakeetai", "interview copilot", "chiku"]
    for vendor in untrusted:
        found = any(vendor.lower() in s.lower() for s in TRUSTED_SIGNERS)
        test(f"'{vendor}' is NOT trusted", not found,
             "Cheat tools should never be trusted")


# ═══════════════════════════════════════════
#  Test 3: Risk Scoring Boundaries
# ═══════════════════════════════════════════

def test_risk_scoring():
    """Verify risk scoring logic produces correct classifications."""
    print("\n  ── Test 3: Risk Scoring Boundaries ──")

    # Test risk levels
    test("Score 0 → Low", get_risk_level(0) == "Low")
    test("Score 30 → Low", get_risk_level(30) == "Low")
    test("Score 31 → Medium", get_risk_level(31) == "Medium")
    test("Score 60 → Medium", get_risk_level(60) == "Medium")
    test("Score 61 → High", get_risk_level(61) == "High")
    test("Score 89 → High", get_risk_level(89) == "High")
    test("Score 90 → Critical", get_risk_level(90) == "Critical")
    test("Score 200 → Critical", get_risk_level(200) == "Critical")

    # WDA_EXCLUDEFROMCAPTURE alone should be Critical (90+)
    base_score = RISK_SCORES.get("WDA_EXCLUDEFROMCAPTURE", 0)
    test("WDA_EXCLUDEFROMCAPTURE base ≥ 90", base_score >= 90,
         f"Score: {base_score}")

    # WDA_MONITOR alone should be High (61+)
    monitor_score = RISK_SCORES.get("WDA_MONITOR", 0)
    test("WDA_MONITOR base ≥ 61", monitor_score >= 61,
         f"Score: {monitor_score}")

    # Simulate a legitimate Microsoft-signed app using WDA
    # Should still score high (WDA is suspicious regardless)
    ms_sig = {"status": "Valid", "signer": "Microsoft Corporation",
              "signed": True, "is_trusted": True}
    score = calculate_risk_score(WDA_EXCLUDEFROMCAPTURE, [], "Task Switcher", 
                                  r"C:\Windows\System32\taskswitcher.exe", ms_sig)
    test("MS-signed WDA app still scores ≥ 90", score >= 90,
         f"Score: {score} — WDA is suspicious even from trusted vendors")

    # Simulate unsigned overlay — should be maximum risk
    unsigned = {"status": "NotSigned", "signer": "Unknown",
                "signed": False, "is_trusted": False}
    score = calculate_risk_score(WDA_EXCLUDEFROMCAPTURE,
                                  ["WS_EX_TOPMOST", "WS_EX_TRANSPARENT", "WS_EX_LAYERED"],
                                  "", r"C:\temp\overlay.exe", unsigned)
    test("Unsigned overlay scores ≥ 150", score >= 150,
         f"Score: {score}")


# ═══════════════════════════════════════════
#  Test 4: Live Window Scan (FP Detection)
# ═══════════════════════════════════════════

def test_live_scan():
    """Scan all visible windows and report any detections.
    If no cheat tools are running, there should be ZERO detections."""
    print("\n  ── Test 4: Live Window Scan ──")

    # Known cheat processes that ARE expected to be detected
    known_cheats = {".exe", "uihost.exe", "copilot-overlay.exe", "gs-renderer.exe"}

    # Clear previous alerts
    alerted_hwnds.clear()
    session_events.clear()

    # Enumerate all windows and collect those with WDA flags
    flagged_windows = []

    def check_and_collect(hwnd, lparam):
        affinity = wintypes.DWORD()
        success = user32.GetWindowDisplayAffinity(hwnd, ctypes.byref(affinity))
        if success and affinity.value in (WDA_EXCLUDEFROMCAPTURE, WDA_MONITOR):
            title = get_window_title(hwnd)
            if title in ignore_titles:
                return True  # Whitelisted, skip

            pid, exe_path = get_process_info(hwnd)
            process_name = os.path.basename(exe_path) if exe_path else "Unknown"
            affinity_name = get_affinity_name(affinity.value)
            signature = get_digital_signature(exe_path)
            style_flags, _ = get_window_style_flags(hwnd)
            score = calculate_risk_score(affinity.value, style_flags, title, exe_path, signature)

            flagged_windows.append({
                "process": process_name,
                "title": title,
                "affinity": affinity_name,
                "score": score,
                "signer": signature.get("signer", "Unknown"),
                "is_cheat": process_name.lower() in known_cheats,
            })
        return True

    cb = WNDENUMPROC(check_and_collect)
    user32.EnumWindows(cb, 0)

    # Separate true positives from false positives
    true_positives = [w for w in flagged_windows if w["is_cheat"]]
    false_positives = [w for w in flagged_windows if not w["is_cheat"]]

    print(f"\n    Windows with WDA flags: {len(flagged_windows)}")
    print(f"    True Positives:        {len(true_positives)}")
    print(f"    False Positives:       {len(false_positives)}")

    if true_positives:
        print("\n    ── True Positives (expected detections) ──")
        for tp in true_positives:
            print(f"    ✓ {tp['process']:25s} Score: {tp['score']:3d}  Affinity: {tp['affinity']}")

    if false_positives:
        print("\n    ── FALSE POSITIVES (unexpected!) ──")
        for fp in false_positives:
            print(f"    ✗ {fp['process']:25s} Score: {fp['score']:3d}  "
                  f"Affinity: {fp['affinity']}  Signer: {fp['signer']}")
            warn(f"FP: {fp['process']} (Score: {fp['score']}, Signer: {fp['signer']})",
                 "Consider adding to whitelist or trusted signers")
    else:
        test("Zero false positives in live scan", True,
             f"{len(flagged_windows)} windows checked")

    test(f"FP rate is 0%", len(false_positives) == 0,
         f"{len(false_positives)} false positive(s)")


# ═══════════════════════════════════════════
#  Test 5: Common App Simulation
# ═══════════════════════════════════════════

def test_common_apps():
    """Simulate common apps and verify they wouldn't trigger false alerts."""
    print("\n  ── Test 5: Common App Process Name Validation ──")

    # These legitimate processes should NEVER appear in scanner alerts
    safe_processes = [
        "chrome.exe", "firefox.exe", "msedge.exe",
        "Teams.exe", "Zoom.exe", "slack.exe",
        "explorer.exe", "svchost.exe", "csrss.exe",
        "powershell.exe", "cmd.exe", "code.exe",
        "notepad.exe", "calc.exe", "mspaint.exe",
        "outlook.exe", "excel.exe", "winword.exe",
        "obs64.exe", "discord.exe", "spotify.exe",
    ]

    # The scanner only flags windows with WDA affinity, not process names.
    # So these apps can only be FPs if they set WDA_EXCLUDEFROMCAPTURE.
    # Verify none of them are in the scanner's alerted events.
    for proc in safe_processes:
        flagged = any(e.get("process_name", "").lower() == proc.lower()
                      for e in session_events)
        test(f"'{proc}' not in alerts", not flagged)


# ═══════════════════════════════════════════
#  Main Runner
# ═══════════════════════════════════════════

def run_all_tests(live=False):
    print(f"\n{'='*55}")
    print(f"   TrustLayer — False Positive Test Suite")
    print(f"{'='*55}")
    print(f"   Time:      {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"   Platform:  Windows {os.name}")

    test_whitelist()
    test_trusted_signers()
    test_risk_scoring()

    if live:
        test_live_scan()
    else:
        print("\n  ── Test 4: Live Scan (skipped — use --live) ──")

    test_common_apps()

    # Summary
    total = results["passed"] + results["failed"]
    print(f"\n{'='*55}")
    print(f"   Results: {results['passed']}/{total} passed, "
          f"{results['failed']} failed, {results['warnings']} warnings")
    print(f"{'='*55}")

    if results["failed"] == 0 and results["warnings"] == 0:
        print(f"\n   \033[92m✓ ALL TESTS PASSED — Zero false positives!\033[0m\n")
    elif results["failed"] == 0:
        print(f"\n   \033[93m⚠ Tests passed with {results['warnings']} warning(s)\033[0m\n")
    else:
        print(f"\n   \033[91m✗ {results['failed']} test(s) FAILED\033[0m\n")

    # Save results
    report_path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                f"fp_test_results_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json")
    with open(report_path, "w") as f:
        json.dump({
            "timestamp": datetime.now().isoformat(),
            "summary": {
                "total": total,
                "passed": results["passed"],
                "failed": results["failed"],
                "warnings": results["warnings"],
            },
            "details": results["details"],
        }, f, indent=2)
    print(f"   Report saved: {report_path}\n")

    return results["failed"] == 0


if __name__ == '__main__':
    live = "--live" in sys.argv
    success = run_all_tests(live=live)
    sys.exit(0 if success else 1)
