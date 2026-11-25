# <img src="https://img.shields.io/badge/🛡️-DeGhost-6366F1?style=for-the-badge" alt="DeGhost"/> DeGhost — AI Overlay Detector

> **See through invisible AI cheating overlays that hide from screen capture during remote interviews.**

[![Live](https://img.shields.io/badge/Live-deghost--mvp.onrender.com-6366F1?style=flat-square)](https://deghost-mvp.onrender.com)
[![Python](https://img.shields.io/badge/Python-3.12-3776AB?style=flat-square&logo=python&logoColor=white)](https://python.org)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.100+-009688?style=flat-square&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com)
[![License](https://img.shields.io/badge/License-Proprietary-red?style=flat-square)](LICENSE)

---

## 🎯 The Problem

AI cheating tools like **Parakeet AI, Cluely, InterviewCoder, Final Round AI**, and 50+ others exploit the Windows `SetWindowDisplayAffinity` API to create **invisible overlay windows** that feed candidates AI-generated answers during interviews. These overlays are:

- ❌ **Invisible to Zoom, Teams, Meet** screen sharing
- ❌ **Invisible to screenshot tools** and screen recording
- ❌ **Invisible to browser-based proctoring** software
- ❌ **Undetectable** by standard HR proctoring platforms

**DeGhost catches them all.** It operates at the OS level — below what screen capture can see — detecting the exact Win32 API flags these tools use to hide.

---

## ✨ Key Features

| Feature | Description |
|---------|-------------|
| 🔍 **Real-Time Overlay Detection** | Detects `WDA_EXCLUDEFROMCAPTURE` and `WDA_MONITOR` display affinity flags every 5 seconds |
| ⚡ **Multi-Threaded Detection Engine** | 3-layer detection: event-driven hooks (P1.2), process watcher (P1.3), polling fallback (v1.0) |
| 🧬 **Forensic Evidence** | SHA-256 hash, Authenticode digital signature verification, window style flags, process chain |
| 📊 **Integrity Scoring** | 0–100 real-time integrity score based on stealth behavior signals |
| 🖥️ **Live Web Dashboard** | Real-time session monitoring with HTMX live updates + WebSocket |
| 📄 **PDF Integrity Reports** | One-click downloadable, branded forensic reports |
| 🎯 **50+ Cheat Tool Signatures** | Known tool database covering AI copilots, screen overlays, and stealth tools |
| 🌐 **Platform Detection** | Auto-detects Zoom, Teams, Google Meet, WebEx, Slack Huddles |
| 🔐 **JWT + API Key Auth** | Dual authentication — JWT tokens for dashboard, API keys for integrations |
| 📡 **Webhook Notifications** | Real-time webhook dispatch with HMAC signing + SSRF protection |
| 📅 **Google Calendar Sync** | Auto-create sessions from interview calendar events |
| 🏢 **Multi-Tenant** | Org-based isolation with role-based access |
| 📱 **Mobile Responsive** | Hamburger menu, responsive grids, touch-friendly UI |
| 🎨 **Light + Dark Theme** | Dashboard: Midnight Command dark theme + light mode toggle |
| 💊 **Ghost Mode** | Candidate sees only a minimal floating pill — no technical details exposed |
| 📦 **Single EXE** | Portable ~11MB scanner — no install required |

---

## 🏗️ Architecture

```
                          ┌─────────────────────────────────┐
                          │         CLOUD (Render)           │
                          │                                  │
                          │  ┌──────────────────────────┐    │
                          │  │  FastAPI (main.py)        │    │
                          │  │  ├─ /auth/*   (JWT/Login) │    │
                          │  │  ├─ /api/v1/* (REST API)  │    │
                          │  │  ├─ /web/*    (Dashboard) │    │
                          │  │  ├─ /ws/*     (WebSocket) │    │
                          │  │  └─ /calendar/* (OAuth2)  │    │
                          │  └──────────┬───────────────┘    │
                          │             │                     │
                          │  ┌──────────▼───────────────┐    │
                          │  │  PostgreSQL (Render DB)   │    │
                          │  │  8 tables, auto-migrate   │    │
                          │  └──────────────────────────┘    │
                          └──────────────┬───────────────────┘
                                         │ HTTPS
         ┌───────────────────────────────┼───────────────────────────────┐
         │                               │                               │
┌────────▼─────────┐          ┌──────────▼──────────┐         ┌──────────▼──────────┐
│  Scanner EXE     │          │  Web Dashboard      │         │  Chrome Extension   │
│  (Candidate PC)  │          │  (Interviewer)      │         │  (Browser sidebar)  │
│                  │          │                     │         │                     │
│  • Overlay scan  │──alerts──│  • Session mgmt     │         │  • Badge overlay    │
│  • Heartbeat     │──────────│  • Live monitoring  │         │  • Quick controls   │
│  • Evidence      │          │  • PDF reports      │         │  • Session status    │
│  • Consent GUI   │          │  • Analytics        │         │                     │
│  • Floating pill │          │  • Integrations     │         │                     │
└──────────────────┘          └─────────────────────┘         └─────────────────────┘
```

---

## 🚀 Quick Start

### Prerequisites

- **Python 3.12+**
- **Git**
- **Windows** (scanner requires Win32 APIs)

### 1. Clone & Setup

```bash
git clone https://github.com/naamsanamone/deghost-mvp.git
cd deghost-mvp
git checkout v3.1-cloud-api
```

### 2. Start the API Server (Local Dev)

```bash
cd deghost-api
pip install -r requirements.txt

# Create .env file
echo "SECRET_KEY=your-random-secret-key-here" > .env
echo "DATABASE_URL=sqlite+aiosqlite:///deghost.db" >> .env

# Start server
uvicorn main:app --host 0.0.0.0 --port 9090 --reload
```

Dashboard at: **http://localhost:9090**

### 3. Run the Scanner (Windows)

```bash
# From project root
py -3 scanner.py
```

Or build and run the portable EXE:

```bash
py -3 -m PyInstaller --onefile --noconsole --name DeGhost-Scanner --version-file file_version_info.txt scanner.py
dist\DeGhost-Scanner.exe
```

### 4. Deploy to Render

The project includes `render.yaml` for one-click deploy:

```yaml
# Auto-provisions PostgreSQL + web service
# Env vars: DATABASE_URL, SECRET_KEY (auto-generated)
```

---

## 📂 Project Structure

```
deghost-mvp/
├── scanner.py                 # 🔍 Core detection engine (2,335 lines)
├── capture.py                 # 📸 Evidence capture (screenshots, comparison)
├── file_version_info.txt      # 🏷️ Windows PE version metadata
│
├── deghost-api/               # 🌐 Cloud API + Dashboard
│   ├── main.py                #    FastAPI app, middleware, router mounting
│   ├── config.py              #    Settings (env vars, secrets)
│   ├── database.py            #    Async SQLAlchemy engine + auto-migration
│   ├── models.py              #    8 SQLAlchemy models
│   ├── schemas.py             #    Pydantic request/response schemas
│   ├── auth.py                #    JWT + API key authentication
│   ├── email_utils.py         #    SMTP transactional emails
│   ├── requirements.txt       #    Python dependencies
│   ├── Procfile               #    Render start command
│   ├── alembic.ini            #    Database migration config
│   │
│   ├── routers/
│   │   ├── auth_router.py     #    /auth/* — signup, login, API keys
│   │   ├── sessions.py        #    /api/v1/sessions/* — CRUD, join, end
│   │   ├── alerts.py          #    /api/v1/alerts, /api/v1/heartbeat
│   │   ├── reports.py         #    /api/v1/reports/*
│   │   ├── web.py             #    /web/* — full dashboard (1,849 lines)
│   │   ├── pdf_report.py      #    PDF generation (fpdf2)
│   │   ├── calendar.py        #    Google Calendar OAuth2 integration
│   │   └── websocket_router.py #   /ws/session/{id} — real-time updates
│   │
│   ├── templates/             #    Jinja2 HTML templates
│   │   ├── base.html          #    Layout with sidebar, theme, HTMX
│   │   ├── overview.html      #    📊 Dashboard overview (stats, charts)
│   │   ├── dashboard.html     #    📋 Sessions list table
│   │   ├── session_live.html  #    🔴 Live session monitoring
│   │   ├── session_new.html   #    ➕ Create new session form
│   │   ├── candidates.html    #    👥 Candidate management
│   │   ├── alerts_page.html   #    🚨 All detections across sessions
│   │   ├── reports.html       #    📄 Reports center
│   │   ├── analytics.html     #    📈 Analytics & trends
│   │   ├── tools.html         #    🔧 Overlay database (known tools)
│   │   ├── integrations.html  #    🔌 API keys, webhooks, calendar
│   │   ├── settings.html      #    ⚙️ Account & data settings
│   │   ├── audit_log.html     #    📝 Activity audit trail
│   │   ├── login.html         #    🔐 Login page
│   │   ├── signup.html        #    📝 Registration page
│   │   └── partials/          #    HTMX partial templates
│   │       ├── _sidebar.html
│   │       ├── alerts.html
│   │       ├── dashboard_rows.html
│   │       ├── score.html
│   │       └── session_header_bar.html
│   │
│   └── static/
│       ├── style.css          #    Dashboard CSS (dark + light themes)
│       └── DeGhost-Scanner.exe #   Pre-built scanner (~11MB)
│
├── chrome-extension/          # 🧩 Chrome extension
│   ├── manifest.json
│   ├── background.js
│   ├── content.js
│   ├── popup.html / popup.js
│   └── icons/
│
├── deghost-site/              # 🌍 Marketing landing page
│   └── index.html
│
├── meet-app/                  # 📹 Google Meet integration (Node.js)
├── teams-app/                 # 📹 Microsoft Teams integration (Node.js)
├── zoom-app/                  # 📹 Zoom integration (Node.js)
│
├── evidence_logs/             # 📁 Local forensic evidence (dev)
├── render.yaml                # ☁️ Render deployment config
├── demo.py                    # 🎭 Sales demo threat simulator
├── fp_test.py                 # ✅ False positive test suite
└── README.md                  # 📖 This file
```

---

## 🗄️ Database Schema

8 models across the system:

```
┌──────────┐     ┌──────────┐     ┌──────────┐
│   Orgs   │◄────│  Users   │     │ Webhooks │
│          │     │          │     │          │
│ id       │     │ id       │     │ org_id   │
│ name     │     │ email    │     │ url      │
│ plan     │     │ name     │     │ events   │
│ api_key  │     │ org_id   │     │ secret   │
└────┬─────┘     │ role     │     │ active   │
     │           └──────────┘     └──────────┘
     │
     ├───────────────────────────┐
     │                           │
┌────▼─────┐              ┌─────▼──────────┐
│ Sessions │              │  Calendar      │
│          │              │  Integrations  │
│ id       │              │                │
│ code     │              │ provider       │
│ candidate│              │ access_token   │
│ position │              │ refresh_token  │
│ platform │              │ sync_enabled   │
│ status   │              └────────────────┘
│ integrity│
│ flagged  │       ┌──────────┐
│ ...      │       │ Audit    │
└────┬─────┘       │ Logs     │
     │             │          │
     │             │ action   │
┌────▼─────┐       │ resource │
│  Alerts  │       │ ip_addr  │
│          │       └──────────┘
│ type     │
│ severity │       ┌──────────┐
│ tool_name│       │Whitelists│
│ risk_score│      │          │
│ process  │       │ tool_name│
│ details  │       │ approved │
└────┬─────┘       └──────────┘
     │
┌────▼─────┐
│ Evidence │
│          │
│ file_type│
│ file_url │
│ sha256   │
└──────────┘
```

---

## 🔍 Detection Engine

### Three-Layer Detection Architecture

| Layer | Method | Speed | Coverage |
|-------|--------|-------|----------|
| **P1.2** | `SetWinEventHook` — event-driven window creation/show callbacks | **Instant** | New windows as they appear |
| **P1.3** | Process watcher — `CreateToolhelp32Snapshot` process enumeration | **~2s** | Known tool processes by name |
| **v1.0** | `EnumWindows` polling fallback | **5s** | All existing windows |

### Detection Signals & Risk Scoring

| Signal | Risk Points | Description |
|--------|:-----------:|-------------|
| `WDA_EXCLUDEFROMCAPTURE` | **+90** | Window completely invisible to screen capture |
| `WDA_MONITOR` | **+80** | Window shows black rectangle in capture |
| `WS_EX_TRANSPARENT` | +25 | Click-through (mouse passes through window) |
| `WS_EX_TOPMOST` | +15 | Always-on-top of all windows |
| `WS_EX_TOOLWINDOW` | +15 | Hidden from taskbar and Alt-Tab |
| `WS_EX_LAYERED` | +10 | Supports per-pixel transparency |
| `WS_EX_NOACTIVATE` | +10 | Never takes focus |
| Unsigned executable | +20 | No Authenticode digital signature |
| No window title | +30 | Deliberately unnamed window |
| Known cheat tool match | +50 | Matches signature database |

### Known Tool Signature Database

**50+ cheat tools** tracked across 2 categories:

| Category | Tools |
|----------|-------|
| **AI Interview Copilots** | Parakeet AI, Final Round AI, InterviewCoder, LockedIn AI, Cluely, Sensei AI, Interview Genie, CodeAssist, AceRound, OfferGoose, and 30+ more |
| **Screen Overlay Tools** | Chiku AI, GhostScreen, SmartWhisper, Girgit AI, SubCue AI, Glass, Recall AI, and 15+ more |

### False Positive Prevention

- **Trusted Signer Whitelist**: Microsoft, Google, Zoom, Cisco, Slack, Discord, NVIDIA, Intel, AMD, Adobe, Apple
- **System Window Whitelist**: Default IME, MSCTFIME UI, Program Manager
- **51/51 tests passed** — zero false positives on clean Windows system

---

## 🌐 API Reference

### Authentication

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/auth/signup` | POST | Register new account + organization |
| `/auth/login` | POST | Login → JWT token |
| `/auth/api-key` | POST | Generate org API key (`sk_live_...`) |

### Sessions

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/v1/sessions` | POST | Create new monitoring session |
| `/api/v1/sessions` | GET | List all org sessions |
| `/api/v1/sessions/active` | GET | Get most recent active session |
| `/api/v1/sessions/{id}` | GET | Get session details |
| `/api/v1/sessions/join` | POST | Candidate joins with 6-char code |
| `/api/v1/sessions/{id}/end` | PATCH | End session (interviewer) |
| `/api/v1/sessions/{id}/scanner-end` | POST | End session (scanner) |
| `/api/v1/sessions/{id}/candidate-end` | POST | End session (candidate pill) |
| `/api/v1/sessions/{id}/precheck` | POST | Submit pre-check results |
| `/api/v1/sessions/{id}/alerts` | GET | Get session alerts |

### Scanner Communication

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/v1/alerts` | POST | Ingest overlay detection alert |
| `/api/v1/heartbeat` | POST | Scanner heartbeat + integrity score |

### WebSocket

| Endpoint | Description |
|----------|-------------|
| `/ws/session/{id}?token=JWT` | Real-time alerts + heartbeat stream |

### Web Dashboard (50+ routes)

Full HTML dashboard served via Jinja2 + HTMX:

| Route | Page |
|-------|------|
| `/web/overview` | Dashboard home — stats, charts, recent sessions |
| `/web/dashboard` | Sessions table with filters |
| `/web/sessions/new` | Create session form |
| `/web/sessions/{id}` | Live session monitoring |
| `/web/candidates` | Candidate management |
| `/web/alerts` | All detections (Detections page) |
| `/web/tools` | Overlay database — known tools catalog |
| `/web/reports` | Reports center + CSV export |
| `/web/analytics` | Analytics & trend charts |
| `/web/integrations` | API keys, webhooks, calendar |
| `/web/settings` | Account settings, data retention |
| `/web/audit-log` | Activity audit trail |
| `/download/scanner` | Download scanner EXE |
| `/join/{code}` | Candidate join page |
| `/report/{id}` | Public shareable report |
| `/badge/{org_id}` | Embeddable trust badge |

---

## 🔧 Configuration

### Environment Variables

| Variable | Required | Default | Description |
|----------|:--------:|---------|-------------|
| `DATABASE_URL` | ✅ | SQLite (local) | PostgreSQL connection string |
| `SECRET_KEY` | ✅ | Random | JWT signing key (persist across restarts!) |
| `CORS_ORIGINS` | ❌ | `*` | Comma-separated allowed origins |
| `LOG_LEVEL` | ❌ | `INFO` | Logging level (DEBUG, INFO, WARNING) |
| `LOG_TO_FILE` | ❌ | `true` | Write to `deghost.log` file |
| `GOOGLE_CLIENT_ID` | ❌ | — | Google Calendar OAuth2 |
| `GOOGLE_CLIENT_SECRET` | ❌ | — | Google Calendar OAuth2 |
| `SMTP_HOST` | ❌ | — | Email host (e.g., `smtp.gmail.com`) |
| `SMTP_PORT` | ❌ | `587` | Email port |
| `SMTP_USER` | ❌ | — | Email username |
| `SMTP_PASSWORD` | ❌ | — | Email app password |
| `SENTRY_DSN` | ❌ | — | Sentry error tracking |
| `BASE_URL` | ❌ | `https://deghost-mvp.onrender.com` | For email links |

---

## 🛡️ Security

- **JWT Authentication** with configurable expiry (default 24h)
- **bcrypt** password hashing with auto-generated salts
- **API Key** auth with O(1) prefix-indexed lookup (`sk_live_<prefix>_<secret>`)
- **SSRF Protection** — webhook URLs validated against private IP ranges
- **Rate Limiting** — 200 req/min via SlowAPI
- **CORS** — configurable allowed origins
- **Proxy Headers** — Render/HTTPS reverse proxy support
- **Session Token Scoping** — scanner tokens locked to specific session
- **Webhook HMAC Signing** — `X-DeGhost-Signature` header
- **Audit Logging** — all admin actions tracked with IP + user agent
- **Input Validation** — Pydantic schemas with field validators
- **Auto-Flag** — candidates auto-flagged when integrity drops below 60 or CRITICAL severity detected

---

## 📊 Dashboard Pages

| Page | Key Features |
|------|-------------|
| **Overview** | Active sessions, clean rate, detection rate, recent activity chart |
| **Sessions** | Sortable table, status badges, integrity scores, quick actions |
| **Live Session** | Real-time integrity ring, overlay scan log, WebSocket updates, flag/whitelist/notes |
| **Candidates** | Cross-session candidate history, session count, avg integrity |
| **Detections** | All alerts across sessions, severity filters, tool category grouping |
| **Overlay Database** | Known cheating tool catalog with risk levels |
| **Reports** | Session reports, PDF download, CSV export, shareable links |
| **Analytics** | Trend charts, detection patterns, platform breakdown |
| **Integrations** | API key management, webhook CRUD, Google Calendar OAuth2 |
| **Settings** | Profile, password change, data retention (auto-delete), account deletion |
| **Audit Log** | Timestamped activity trail — logins, session actions, config changes |

---

## 🏃 Scanner Flow

```
Candidate receives invite link
         │
         ▼
Downloads DeGhost-Scanner.exe (~11MB)
         │
         ▼
┌────────────────────────┐
│   Code Entry GUI       │  Light theme, branded
│   Enter session code   │  "Only detects AI overlays.
│   [Start Session]      │   No personal data accessed."
└───────────┬────────────┘
            │ JOIN /api/v1/sessions/join
            ▼
┌────────────────────────┐
│   Silent Pre-Check     │  Scans for existing overlays
│   (~2 seconds)         │  Results sent to dashboard
└───────────┬────────────┘
            │
            ▼
┌────────────────────────┐
│   Floating Pill        │  Minimal bar: "DeGhost • Connected • CODE"
│   (always on top)      │  [End] button for candidate
│                        │
│   Background threads:  │
│   • Event monitor      │  Real-time window creation hooks
│   • Process watcher    │  Known tool process scanning
│   • Polling loop       │  EnumWindows every 5s
│   • Heartbeat loop     │  POST /heartbeat every 5s
│   • System tray icon   │  Balloon notifications
└────────────────────────┘
            │
            │ On detection:
            │ POST /api/v1/alerts
            │ + WebSocket broadcast
            │ + Local evidence log
            ▼
┌────────────────────────┐
│   Session End          │  Via pill [End] button
│                        │  or interviewer dashboard
│   POST /candidate-end  │
│   Cleanup + exit       │
└────────────────────────┘
```

---

## 🧪 Testing

```bash
# False positive test suite
py -3 fp_test.py --live     # Full suite with live window scan
# 51/51 tests passed — Zero false positives

# API tests
cd deghost-api
py -3 test_api.py

# Demo mode (simulated threats for sales demos)
py -3 demo.py               # Dramatic 4s pauses
py -3 demo.py --fast         # 1s between alerts
py -3 demo.py --instant      # All threats at once
```

---

## 📡 Integrations

| Integration | Status | Description |
|-------------|:------:|-------------|
| **REST API** | ✅ | Full CRUD with JWT + API key auth |
| **WebSocket** | ✅ | Real-time session updates |
| **Webhooks** | ✅ | HMAC-signed event notifications |
| **Google Calendar** | ✅ | OAuth2 — auto-create sessions from interview events |
| **Chrome Extension** | ✅ | Browser sidebar badge + controls |
| **PDF Reports** | ✅ | Branded integrity reports with fpdf2 |
| **Shareable Reports** | ✅ | Public link for sharing with hiring team |
| **Trust Badge** | ✅ | Embeddable HTML badge for career pages |
| **Sentry** | ✅ | Error tracking + performance monitoring |
| **Zoom App** | 🔧 | Node.js integration (in development) |
| **Teams App** | 🔧 | Node.js integration (in development) |
| **Meet App** | 🔧 | Node.js integration (in development) |

---

## 🎨 Theming

### Dashboard

- **Dark**: "Midnight Command" — deep navy (#0B1224) with indigo accents (#6366F1)
- **Light**: Clean white (#F8F9FB) with the same indigo accent system
- Toggle via `[data-theme="light"]` CSS attribute

### Scanner GUI

- **Light theme** matching the dashboard: white backgrounds, dark text, indigo accents
- 4 GUI components: Code entry, floating pill, already-running dialog, connection failed dialog

---

## 📜 Changelog

| Version | Highlights |
|---------|-----------|
| **v4.0** | Multi-threaded detection (event hooks + process watcher + polling), cloud API, 50+ tool signatures, PDF reports |
| **v3.1** | Cloud API migration (Render), PostgreSQL, JWT auth, WebSocket, webhooks |
| **v3.0** | Web dashboard, session management, candidate flow |
| **v2.0** | Real-time dashboard, heartbeat, integrity scoring |
| **v1.0** | Core scanner — `EnumWindows` + `GetWindowDisplayAffinity` polling |

---

## 🗺️ Roadmap (v5.0)

- [ ] **AI Text/Code Detection** — detect LLM-generated answers via GPTZero, Originality.ai, Copyleaks APIs
- [ ] **Meeting Bot Integration** — join Zoom/Teams/Meet calls, transcribe, post-interview AI analysis
- [ ] **Behavioral Biometrics** — keystroke dynamics, typing cadence, copy-paste tracking
- [ ] **Anti-Humanizer Engine** — adversarially-trained detection (RADAR-style) resistant to humanizer tools
- [ ] **AST Code Analysis** — detect modified LLM-generated code via abstract syntax tree fingerprinting
- [ ] **ATS Integrations** — push integrity data to Greenhouse, Lever, Workday
- [ ] **Code Replay** — visual playback of candidate's coding process

---

## 📄 License

**Proprietary** — All rights reserved. © DeGhost Security Technologies
