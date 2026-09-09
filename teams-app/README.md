# DeGhost Microsoft Teams App

Teams Bot + Meeting Tab for real-time interview integrity monitoring.

## Features

### 🤖 Bot Commands
| Command | Description |
|---------|-------------|
| `status` | Check current session integrity score (Adaptive Card) |
| `alerts` | Show recent alerts with severity |
| `help` | Show available commands |

### 📋 Meeting Tab
- Integrity score ring (animated SVG)
- Live alert feed (updated every 5s)
- Platform detection badge
- Link to full DeGhost dashboard

### 🔔 Proactive Notifications
- POST to `/api/notify` sends critical alerts to all registered conversations
- Triggered by DeGhost webhook on critical detections

## Setup

### 1. Azure App Registration

1. Go to [Azure Portal](https://portal.azure.com) → **App registrations** → **New registration**
2. Set redirect URI: `http://localhost:3001/auth/callback`
3. Under **Certificates & secrets** → create new client secret
4. Note the **Application (client) ID** and **secret value**

### 2. Bot Framework

1. Go to [Bot Framework Portal](https://dev.botframework.com/bots/new)
2. Use the same Azure App ID
3. Set messaging endpoint: `https://your-domain.com/api/messages`

### 3. Configure

```bash
cp .env.example .env
# Edit .env with Azure + Bot credentials
```

### 4. Install & Run

```bash
npm install
npm start
```

### 5. Install in Teams

1. Download manifest from `http://localhost:3001/manifest`
2. Go to Teams Admin → **Manage apps** → **Upload app**
3. Upload the manifest JSON
4. Add bot to a team or chat
5. Add tab to a meeting

## Architecture

```
teams-app/
├── server.js          # Express + Bot Framework
├── views/
│   ├── tab.ejs        # Meeting tab (rendered inside Teams)
│   ├── config.ejs     # Tab configuration page
│   └── home.ejs       # Landing page
├── public/
│   └── style.css      # Warm ivory theme
├── package.json
└── .env.example
```

## Bot Commands (Adaptive Cards)

The bot responds with rich **Adaptive Cards** for `status` and `help` commands, showing:
- Integrity score with color-coded severity
- Session code, candidate name, platform
- Action buttons to open dashboard
