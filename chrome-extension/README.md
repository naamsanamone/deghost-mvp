# DeGhost Chrome Extension

Real-time interview integrity badge for Google Meet, Zoom (Web), and Microsoft Teams.

## Features

- **Floating badge** on video call pages showing integrity score (0-100)
- **Color-coded**: green (≥80), yellow (50-79), red (<50)
- **Click to expand**: shows score ring, recent alerts, session info
- **Polls API** every 5 seconds for real-time updates
- **Platform detection**: auto-identifies Meet/Zoom/Teams

## Installation (Developer Mode)

1. Open Chrome → `chrome://extensions`
2. Enable **Developer mode** (top right toggle)
3. Click **Load unpacked**
4. Select this `chrome-extension/` directory
5. Pin the extension to your toolbar

## Configuration

1. Click the DeGhost extension icon
2. Enter your **API URL** (default: `https://deghost-mvp.onrender.com`)
3. Enter your **API Key** (from Integrations → API Keys)
4. Click **Save & Connect**

## How It Works

1. When you navigate to `meet.google.com`, `zoom.us/j/`, or `teams.microsoft.com`:
   - Content script injects a floating badge (bottom-right)
   - Badge shows current integrity score
   - Click to expand for alerts and session details
2. Background worker detects video call tabs and shows green dot on extension icon
3. Popup shows quick session status and settings

## Files

| File | Purpose |
|------|---------|
| `manifest.json` | Extension config — Manifest V3 |
| `content.js` | Injected on video call pages — creates floating badge |
| `badge.css` | Styles for the floating badge |
| `background.js` | Service worker — settings, message passing |
| `popup.html` | Extension popup UI |
| `popup.js` | Popup logic — settings, session status |
| `icons/` | Extension icons (16, 48, 128px) |
