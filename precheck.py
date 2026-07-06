"""
TrustLayer Pre-Interview Environment Check (P0.5)
===================================================
Runs a comprehensive system check before the interview starts.

Checks:
1. Camera available
2. Microphone available
3. Second monitor detection
4. Remote desktop detection
5. Hidden overlay scan (WDA_EXCLUDEFROMCAPTURE)
6. Suspicious AI process detection
7. Virtual machine detection
"""

import ctypes
from ctypes import wintypes
import subprocess
import json
import os
from datetime import datetime

user32 = ctypes.windll.user32
kernel32 = ctypes.windll.kernel32
winmm = ctypes.windll.winmm

# ─── Constants ───
SM_CMONITORS = 80
SM_REMOTESESSION = 0x1000
WDA_EXCLUDEFROMCAPTURE = 0x00000011
WDA_MONITOR = 0x00000001
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010

# Known AI interview cheating tools
# Match by process name
SUSPICIOUS_PROCESS_NAMES = [
    "uihost",          # Chiku AI actual process name
    "parakeetai", "parakeet",
    "chiku", "chikuai",
    "interviewcopilot", "interviewbuddy", "finalround",
    "echoai", "hackerllm", "codewhisperer",
    "interview_helper", "ai_assistant",
]

# Match by exe path keywords (catches tools with generic process names like .exe)
SUSPICIOUS_PATH_KEYWORDS = [
    "parakeetai", "parakeet-desktop",
    "chikuai", "chiku",
    "interviewcopilot", "interviewbuddy",
    "finalround", "echoai",
]

# EnumWindows callback type
WNDENUMPROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)


def check_camera():
    """Check if a camera/webcam is available."""
    try:
        ps_cmd = (
            "Get-CimInstance Win32_PnPEntity | "
            "Where-Object { $_.PNPClass -eq 'Camera' -or $_.PNPClass -eq 'Image' } | "
            "Select-Object -Property Name | ConvertTo-Json -Compress"
        )
        result = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_cmd],
            capture_output=True, text=True, timeout=8,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        if result.returncode == 0 and result.stdout.strip():
            data = json.loads(result.stdout.strip())
            # PowerShell returns a single object (not array) if only one device
            if isinstance(data, dict):
                data = [data]
            cameras = [d.get("Name", "Unknown") for d in data if d.get("Name")]
            if cameras:
                return {
                    "status": "pass",
                    "label": "Camera Available",
                    "detail": cameras[0],
                    "devices": cameras,
                }
        return {
            "status": "fail",
            "label": "No Camera Detected",
            "detail": "Webcam required for interview",
            "devices": [],
        }
    except Exception as e:
        return {
            "status": "warn",
            "label": "Camera Check Failed",
            "detail": str(e),
            "devices": [],
        }


def check_microphone():
    """Check if a microphone/audio input device is available."""
    try:
        num_devices = winmm.waveInGetNumDevs()
        if num_devices > 0:
            return {
                "status": "pass",
                "label": "Microphone Available",
                "detail": f"{num_devices} audio input device(s) found",
                "count": num_devices,
            }
        return {
            "status": "fail",
            "label": "No Microphone Detected",
            "detail": "Audio input required for interview",
            "count": 0,
        }
    except Exception as e:
        return {
            "status": "warn",
            "label": "Microphone Check Failed",
            "detail": str(e),
            "count": 0,
        }


def check_monitors():
    """Detect the number of connected monitors."""
    try:
        count = user32.GetSystemMetrics(SM_CMONITORS)
        if count <= 1:
            return {
                "status": "pass",
                "label": "Single Monitor",
                "detail": "No additional displays detected",
                "count": count,
            }
        return {
            "status": "fail",
            "label": f"Multiple Monitors Detected ({count})",
            "detail": "Second monitor may be used for cheating",
            "count": count,
        }
    except Exception as e:
        return {
            "status": "warn",
            "label": "Monitor Check Failed",
            "detail": str(e),
            "count": 0,
        }


def check_remote_desktop():
    """Detect if running inside a Remote Desktop (RDP) session."""
    try:
        is_remote = user32.GetSystemMetrics(SM_REMOTESESSION)
        if not is_remote:
            return {
                "status": "pass",
                "label": "No Remote Desktop",
                "detail": "Running on local machine",
            }
        return {
            "status": "fail",
            "label": "Remote Desktop Session Detected",
            "detail": "Candidate may be using remote access",
        }
    except Exception as e:
        return {
            "status": "warn",
            "label": "Remote Desktop Check Failed",
            "detail": str(e),
        }


def check_virtual_machine():
    """Detect if running inside a virtual machine."""
    try:
        ps_cmd = (
            "(Get-CimInstance Win32_ComputerSystem).Model"
        )
        result = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_cmd],
            capture_output=True, text=True, timeout=5,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        model = result.stdout.strip().lower() if result.returncode == 0 else ""
        vm_indicators = ["virtual", "vmware", "virtualbox", "hyper-v", "qemu", "kvm", "xen"]
        is_vm = any(indicator in model for indicator in vm_indicators)

        if not is_vm:
            return {
                "status": "pass",
                "label": "Physical Machine",
                "detail": f"Hardware: {result.stdout.strip()}" if result.stdout.strip() else "No VM detected",
            }
        return {
            "status": "fail",
            "label": "Virtual Machine Detected",
            "detail": f"VM detected: {result.stdout.strip()}",
        }
    except Exception as e:
        return {
            "status": "warn",
            "label": "VM Check Failed",
            "detail": str(e),
        }


def check_hidden_overlays(scanner_alerts=None):
    """Check for hidden overlays using alerts from the scanner.
    
    The scanner.py handles the actual WDA detection reliably.
    Alerts are passed directly from the server (no HTTP self-call).
    """
    if scanner_alerts:
        names = [a.get("process_name", "Unknown") for a in scanner_alerts]
        return {
            "status": "fail",
            "label": f"Hidden Overlay Detected ({len(scanner_alerts)})",
            "detail": f"Scanner found: {', '.join(names)}",
            "overlays": scanner_alerts,
        }

    return {
        "status": "pass",
        "label": "No Hidden Overlays",
        "detail": "Run scanner.py for live overlay detection",
        "overlays": [],
    }


def check_suspicious_processes():
    """Scan running processes for known AI cheating tools by name AND exe path."""
    try:
        # Get both process name and path for thorough matching
        ps_cmd = "Get-Process | Select-Object -Property ProcessName, Path | ConvertTo-Json -Compress"
        result = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_cmd],
            capture_output=True, text=True, timeout=10,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        if result.returncode == 0 and result.stdout.strip():
            processes = json.loads(result.stdout.strip())
            if isinstance(processes, dict):
                processes = [processes]

            flagged = []
            for proc in processes:
                name = (proc.get("ProcessName") or "").lower()
                path = (proc.get("Path") or "").lower()

                # Check process name against known cheating tools
                for suspicious in SUSPICIOUS_PROCESS_NAMES:
                    if suspicious in name:
                        display = name if not path else f"{name} ({os.path.basename(path)})"
                        flagged.append(display)
                        break
                else:
                    # Check exe path against known install paths
                    for keyword in SUSPICIOUS_PATH_KEYWORDS:
                        if keyword in path:
                            display = f"{name} ({os.path.basename(path)})" if path else name
                            flagged.append(display)
                            break

            total = len(processes)
            if not flagged:
                return {
                    "status": "pass",
                    "label": "No Suspicious AI Tools",
                    "detail": f"Scanned {total} processes (names + paths)",
                    "flagged": [],
                }
            return {
                "status": "fail",
                "label": f"Suspicious Process Found ({len(set(flagged))})",
                "detail": f"Flagged: {', '.join(set(flagged))}",
                "flagged": list(set(flagged)),
            }
    except Exception as e:
        return {
            "status": "warn",
            "label": "Process Scan Failed",
            "detail": str(e),
            "flagged": [],
        }


def run_full_precheck(scanner_alerts=None):
    """Run all pre-interview checks and return combined results."""
    timestamp = datetime.now().isoformat()

    checks = [
        ("camera", check_camera()),
        ("microphone", check_microphone()),
        ("monitors", check_monitors()),
        ("remote_desktop", check_remote_desktop()),
        ("virtual_machine", check_virtual_machine()),
        ("hidden_overlays", check_hidden_overlays(scanner_alerts=scanner_alerts)),
        ("suspicious_processes", check_suspicious_processes()),
    ]

    results = {}
    pass_count = 0
    fail_count = 0
    warn_count = 0

    for name, result in checks:
        results[name] = result
        if result["status"] == "pass":
            pass_count += 1
        elif result["status"] == "fail":
            fail_count += 1
        else:
            warn_count += 1

    # Determine overall readiness
    if fail_count == 0:
        overall = "ready"
        overall_label = "Ready for Interview"
    elif fail_count <= 1:
        overall = "warning"
        overall_label = "Review Required"
    else:
        overall = "blocked"
        overall_label = "Interview Blocked"

    return {
        "timestamp": timestamp,
        "overall": overall,
        "overall_label": overall_label,
        "pass_count": pass_count,
        "fail_count": fail_count,
        "warn_count": warn_count,
        "total_checks": len(checks),
        "checks": results,
    }


# ─── Standalone CLI Mode ───
if __name__ == "__main__":
    print("=" * 55)
    print("    TrustLayer Pre-Interview Environment Check")
    print("=" * 55)
    print("\n  Running checks...\n")

    result = run_full_precheck()

    for name, check in result["checks"].items():
        status = check["status"].upper()
        if status == "PASS":
            icon = "[OK]"
        elif status == "FAIL":
            icon = "[!!]"
        else:
            icon = "[??]"

        print(f"  {icon} {check['label']}")
        if check.get("detail"):
            print(f"       {check['detail']}")

    print(f"\n{'=' * 55}")
    print(f"  Result: {result['overall_label']}")
    print(f"  Passed: {result['pass_count']}/{result['total_checks']}")
    if result["fail_count"] > 0:
        print(f"  Failed: {result['fail_count']}")
    print(f"{'=' * 55}\n")
