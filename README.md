# TrustLayer — Interview Integrity Platform

> Detect and expose hidden AI overlays that cheat tools use to evade screen capture during remote interviews.

## What It Does

TrustLayer scans Windows for processes using **`SetWindowDisplayAffinity`** — the Win32 API that makes windows invisible to screen sharing (Zoom, Teams, Meet). Tools like Parakeet AI, Chiku AI, Interview Copilot, and others exploit this API to feed candidates AI-generated answers undetected.

**TrustLayer catches them.**

## Key Features

| Feature | Description |
|---------|-------------|
| **Real-Time Scanner** | Detects `WDA_EXCLUDEFROMCAPTURE` and `WDA_MONITOR` flags every 2s |
| **Forensic Evidence** | SHA-256 hash, digital signature, window style flags, process chain |
| **Risk Scoring** | 0–200 composite score based on stealth behavior signals |
| **Live Dashboard** | Real-time web dashboard with threat visualization |
| **PDF Reports** | One-click downloadable forensic reports |
| **Pre-Check** | Pre-interview environment scan |
| **Agent Heartbeat** | Live monitoring of scanner health |
| **Sales Demo Mode** | Simulated threats for presentations |
| **Single EXE** | Portable — no install required |

## Quick Start

### Option 1: Python (Development)
```bash
# Start the server + dashboard
python server.py

# In another terminal, start the scanner
python scanner.py
```
Open `http://localhost:8080` in your browser.

### Option 2: Single EXE (Production)
```bash
# Build the EXE
pip install pyinstaller fpdf2 requests Pillow numpy lxml
python -m PyInstaller --clean trustlayer.spec

# Run it
dist\TrustLayer.exe
```

### Demo Mode
```bash
python demo.py           # Dramatic 4s pauses (live demos)
python demo.py --fast    # 1s between alerts
python demo.py --instant # All 4 threats at once
```

## Architecture

```
┌─────────────────────────────────────────┐
│              TrustLayer.exe             │
│  ┌──────────┐    ┌───────────────────┐  │
│  │ Scanner  │───→│   HTTP Server     │  │
│  │ (Thread) │    │   :8080           │  │
│  │          │    │  ├─ /             │  │
│  │ EnumWin  │    │  ├─ /precheck    │  │
│  │ WDA Check│    │  ├─ /api/alerts  │  │
│  │ Evidence │    │  ├─ /api/alert   │  │
│  │ Heartbeat│    │  ├─ /api/report  │  │
│  └──────────┘    │  └─ /api/heartbeat│ │
│                  └───────────────────┘  │
└─────────────────────────────────────────┘
```

## Detection Signals

| Signal | Risk Points | Description |
|--------|------------|-------------|
| `WDA_EXCLUDEFROMCAPTURE` | +90 | Window hidden from all screen capture |
| `WDA_MONITOR` | +80 | Window only visible on monitor (not capture) |
| `WS_EX_TRANSPARENT` | +25 | Click-through window |
| `WS_EX_TOPMOST` | +15 | Always-on-top window |
| `WS_EX_TOOLWINDOW` | +15 | Hidden from taskbar/Alt-Tab |
| `WS_EX_LAYERED` | +10 | Supports transparency |
| `WS_EX_NOACTIVATE` | +10 | Never takes focus |
| Unsigned EXE | +20 | No digital signature |
| No window title | +30 | Deliberately unnamed window |

## False Positive Testing

```bash
python fp_test.py --live   # Full suite with live window scan
# 51/51 tests passed — Zero false positives
```

## Files

| File | Purpose |
|------|---------|
| `scanner.py` | Core detection engine |
| `server.py` | HTTP server + API |
| `dashboard.html` | Real-time monitoring UI |
| `precheck.html` | Pre-interview environment check |
| `report.py` | PDF report generator |
| `launcher.py` | EXE entry point |
| `demo.py` | Sales demo threat simulator |
| `fp_test.py` | False positive test suite |
| `trustlayer.spec` | PyInstaller build config |

## License

Proprietary — All rights reserved.
