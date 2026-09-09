# DeGhost Google Meet App

Google Meet side panel + calendar sync for real-time interview integrity monitoring.

## Features

- **Side Panel** — Integrity score ring + live alerts during Meet calls
- **Calendar Integration** — Auto-finds upcoming interviews from Google Calendar
- **One-Click Start** — Create DeGhost session directly from calendar event
- **Meet Webhooks** — Auto-create/end sessions on meeting lifecycle (via Pub/Sub)
- **Workspace Add-on** — Manifest for Google Workspace Marketplace

## Setup

### 1. Google Cloud Project

1. Go to [Google Cloud Console](https://console.cloud.google.com)
2. Create a new project (or use existing)
3. Enable APIs:
   - **Google Calendar API**
   - **Google Meet REST API**
4. Create OAuth2 credentials:
   - Type: Web application
   - Redirect URI: `http://localhost:3002/auth/callback`
5. Note **Client ID** and **Client Secret**

### 2. Configure

```bash
cp .env.example .env
# Edit .env with Google credentials + DeGhost API key
```

### 3. Install & Run

```bash
npm install
npm start
```

### 4. Connect

Visit `http://localhost:3002/auth/connect` to authorize your Google account.

## Architecture

```
meet-app/
├── server.js          # Express server — OAuth, calendar, webhooks
├── views/
│   ├── panel.ejs      # Side panel (score + alerts + upcoming)
│   └── home.ejs       # Landing page
├── public/
│   └── style.css      # Warm ivory theme
├── package.json
└── .env.example
```

## How It Works

1. **Connect** → Google OAuth with Calendar + Meet scopes
2. **Scan Calendar** → Finds events with "interview", "screening", etc.
3. **Side Panel** → Shows integrity score ring + live alert feed
4. **One-Click** → "Start" button on upcoming interview creates DeGhost session
5. **Real-Time** → Polls DeGhost API every 5 seconds for score updates
6. **Webhooks** → Meet lifecycle events auto-create/end sessions

## Workspace Add-on

Access the add-on manifest at `/addon-manifest` for Google Workspace Marketplace submission. The manifest configures:
- Meet side panel trigger
- Calendar event trigger
- OAuth scopes
