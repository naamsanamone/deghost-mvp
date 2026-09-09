# DeGhost Zoom Marketplace App

Official Zoom side panel app for real-time interview integrity monitoring.

## Features

- **Side Panel** — Integrity score ring + alert feed visible during meetings
- **Auto-Create Sessions** — Webhook fires on `meeting.started` → auto-creates DeGhost session
- **Auto-End Sessions** — `meeting.ended` → auto-ends session
- **Real-Time Polling** — Score updates every 5 seconds
- **Flag for Review** — One-click flag suspicious candidates
- **Dashboard Link** — Jump to full DeGhost dashboard

## Setup

### 1. Create Zoom App

1. Go to [Zoom Marketplace](https://marketplace.zoom.us) → **Develop** → **Build App**
2. Choose **General App**
3. Set:
   - **App Name**: DeGhost Interview Integrity
   - **App Type**: Meeting Side Panel
   - **OAuth Redirect URL**: `http://localhost:3000/auth/callback`
   - **Scopes**: `meeting:read`, `user:read`
4. Under **Feature** → **Meeting Side Panel**:
   - **Home URL**: `http://localhost:3000/sidebar`
5. Under **Feature** → **Event Subscriptions**:
   - **Webhook URL**: `http://localhost:3000/webhooks/zoom`
   - Events: `meeting.started`, `meeting.ended`, `meeting.participant_joined`

### 2. Configure

```bash
cp .env.example .env
# Edit .env with your Zoom credentials and DeGhost API key
```

### 3. Install & Run

```bash
npm install
npm start
```

### 4. Install in Zoom

Visit `http://localhost:3000/auth/install` to authorize the app with your Zoom account.

## Architecture

```
zoom-app/
├── server.js          # Express server — OAuth, webhooks, API proxy
├── views/
│   ├── sidebar.ejs    # Side panel rendered inside Zoom
│   ├── home.ejs       # Landing page
│   └── error.ejs      # Error page
├── public/
│   └── style.css      # Side panel styles
├── package.json
└── .env.example
```

## Webhook Events

| Event | Action |
|-------|--------|
| `meeting.started` | Auto-creates DeGhost session |
| `meeting.ended` | Auto-ends DeGhost session |
| `meeting.participant_joined` | Logs participant (future: match to candidate) |
| `endpoint.url_validation` | Returns validation response to Zoom |
