/**
 * DeGhost Google Meet App — Server
 *
 * Provides:
 * - Google OAuth2 (Calendar + Meet scopes)
 * - Meet side panel (rendered as Google Workspace Add-on)
 * - Calendar event webhooks → auto-detect interview meetings
 * - Meet REST API integration for participant/meeting lifecycle
 * - Proxy to DeGhost API for integrity data
 */

require("dotenv").config();
const express = require("express");
const session = require("express-session");
const path = require("path");
const crypto = require("crypto");

const app = express();
const PORT = process.env.PORT || 3002;

// ── Config ──
const GOOGLE = {
  clientId: process.env.GOOGLE_CLIENT_ID || "",
  clientSecret: process.env.GOOGLE_CLIENT_SECRET || "",
  redirectUri: process.env.GOOGLE_REDIRECT_URI || `http://localhost:${PORT}/auth/callback`,
  scopes: [
    "https://www.googleapis.com/auth/calendar.readonly",
    "https://www.googleapis.com/auth/meetings.space.readonly",
    "https://www.googleapis.com/auth/userinfo.email",
    "https://www.googleapis.com/auth/userinfo.profile",
  ],
};

const DEGHOST = {
  apiUrl: process.env.DEGHOST_API_URL || "https://deghost-mvp.onrender.com",
  apiKey: process.env.DEGHOST_API_KEY || "",
};

// ── Middleware ──
app.set("view engine", "ejs");
app.set("views", path.join(__dirname, "views"));
app.use(express.static(path.join(__dirname, "public")));
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(
  session({
    secret: process.env.SESSION_SECRET || "deghost-meet-dev",
    resave: false,
    saveUninitialized: false,
    cookie: {
      maxAge: 24 * 60 * 60 * 1000,
      httpOnly: true,
      sameSite: "lax",
    },
  })
);

// Security headers
app.use((req, res, next) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "SAMEORIGIN");
  res.setHeader("X-XSS-Protection", "1; mode=block");
  res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
  next();
});

// ── In-memory stores ──
const tokenStore = new Map(); // googleUserId → { accessToken, refreshToken, expiresAt, email, name }
const meetSessionMap = new Map(); // meetingCode → deghostSessionId

// Interview keyword matching
const INTERVIEW_KEYWORDS = [
  "interview", "screening", "technical round", "coding round",
  "phone screen", "onsite", "final round", "hr round",
  "assessment", "panel", "hiring", "debrief",
];

// ═══════════════════════════════════════════
//  OAuth2 Routes
// ═══════════════════════════════════════════

app.get("/auth/connect", (req, res) => {
  const url = new URL("https://accounts.google.com/o/oauth2/v2/auth");
  url.searchParams.set("client_id", GOOGLE.clientId);
  url.searchParams.set("redirect_uri", GOOGLE.redirectUri);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("scope", GOOGLE.scopes.join(" "));
  url.searchParams.set("access_type", "offline");
  url.searchParams.set("prompt", "consent");
  res.redirect(url.toString());
});

app.get("/auth/callback", async (req, res) => {
  const { code, error } = req.query;
  if (error) return res.redirect(`/?error=${error}`);
  if (!code) return res.redirect("/?error=no_code");

  try {
    // Exchange code for tokens
    const tokenResp = await fetch("https://oauth2.googleapis.com/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        code,
        client_id: GOOGLE.clientId,
        client_secret: GOOGLE.clientSecret,
        redirect_uri: GOOGLE.redirectUri,
        grant_type: "authorization_code",
      }),
    });
    const tokens = await tokenResp.json();
    if (!tokenResp.ok) {
      console.error("Token exchange failed:", tokens);
      return res.redirect("/?error=token_failed");
    }

    // Get user info
    const userResp = await fetch("https://www.googleapis.com/oauth2/v2/userinfo", {
      headers: { Authorization: `Bearer ${tokens.access_token}` },
    });
    const user = await userResp.json();

    tokenStore.set(user.id, {
      accessToken: tokens.access_token,
      refreshToken: tokens.refresh_token,
      expiresAt: Date.now() + (tokens.expires_in || 3600) * 1000,
      email: user.email,
      name: user.name,
    });

    req.session.googleUserId = user.id;
    console.log(`✓ Google OAuth complete for ${user.email}`);
    res.redirect("/panel");
  } catch (err) {
    console.error("OAuth error:", err);
    res.redirect("/?error=oauth_failed");
  }
});

/**
 * Refresh access token
 */
async function refreshAccessToken(googleUserId) {
  const stored = tokenStore.get(googleUserId);
  if (!stored?.refreshToken) return null;

  const resp = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      client_id: GOOGLE.clientId,
      client_secret: GOOGLE.clientSecret,
      refresh_token: stored.refreshToken,
      grant_type: "refresh_token",
    }),
  });
  const tokens = await resp.json();
  if (resp.ok) {
    stored.accessToken = tokens.access_token;
    stored.expiresAt = Date.now() + (tokens.expires_in || 3600) * 1000;
    tokenStore.set(googleUserId, stored);
    return stored.accessToken;
  }
  return null;
}

async function getValidToken(googleUserId) {
  const stored = tokenStore.get(googleUserId);
  if (!stored) return null;
  if (Date.now() > stored.expiresAt - 60000) {
    return await refreshAccessToken(googleUserId);
  }
  return stored.accessToken;
}

// ═══════════════════════════════════════════
//  Side Panel
// ═══════════════════════════════════════════

app.get("/panel", async (req, res) => {
  const googleUserId = req.session.googleUserId;
  const hasRealGoogle = GOOGLE.clientId && !GOOGLE.clientId.startsWith("your_");
  const isAuthenticated = googleUserId && tokenStore.has(googleUserId);

  // If not authenticated and no real Google credentials, use dev/demo mode
  if (!isAuthenticated && hasRealGoogle) {
    return res.redirect("/auth/connect");
  }

  const stored = isAuthenticated
    ? tokenStore.get(googleUserId)
    : { email: "demo@deghost.dev", name: "Demo User" };

  let session = null;
  let alerts = [];
  let upcomingMeetings = [];

  // Fetch active DeGhost session
  try {
    const resp = await fetch(`${DEGHOST.apiUrl}/api/v1/sessions/active`, {
      headers: { Authorization: `Bearer ${DEGHOST.apiKey}` },
    });
    if (resp.ok) {
      const data = await resp.json();
      session = data.session;
      if (session) {
        const alertResp = await fetch(
          `${DEGHOST.apiUrl}/api/v1/sessions/${session.id}/alerts`,
          { headers: { Authorization: `Bearer ${DEGHOST.apiKey}` } }
        );
        if (alertResp.ok) {
          const ad = await alertResp.json();
          alerts = ad.alerts || [];
        }
      }
    }
  } catch (err) {
    console.error("DeGhost API error:", err.message);
  }

  // Fetch upcoming interview meetings from Google Calendar (only if authenticated)
  if (isAuthenticated) {
    try {
      const token = await getValidToken(googleUserId);
      if (token) {
        const now = new Date().toISOString();
        const endTime = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();
        const calResp = await fetch(
          `https://www.googleapis.com/calendar/v3/calendars/primary/events?` +
          `timeMin=${encodeURIComponent(now)}&timeMax=${encodeURIComponent(endTime)}` +
          `&singleEvents=true&orderBy=startTime&maxResults=10`,
          { headers: { Authorization: `Bearer ${token}` } }
        );
        if (calResp.ok) {
          const calData = await calResp.json();
          upcomingMeetings = (calData.items || [])
            .filter((e) => {
              const text = ((e.summary || "") + " " + (e.description || "")).toLowerCase();
              const hasKeyword = INTERVIEW_KEYWORDS.some((kw) => text.includes(kw));
              const hasMeetLink = e.hangoutLink || (e.conferenceData?.entryPoints || []).some(
                (ep) => ep.entryPointType === "video"
              );
              return hasKeyword || hasMeetLink;
            })
            .map((e) => ({
              id: e.id,
              title: e.summary || "Meeting",
              start: e.start?.dateTime || e.start?.date,
              meetLink: e.hangoutLink || (e.conferenceData?.entryPoints || []).find(
                (ep) => ep.entryPointType === "video"
              )?.uri,
              attendees: (e.attendees || []).length,
            }));
        }
      }
    } catch (err) {
      console.error("Calendar fetch error:", err.message);
    }
  }

  res.render("panel", {
    user: stored,
    session,
    alerts,
    upcomingMeetings,
    deghostUrl: DEGHOST.apiUrl,
  });
});

// ═══════════════════════════════════════════
//  Auto-Create Session from Meeting
// ═══════════════════════════════════════════

app.post("/api/create-from-meeting", async (req, res) => {
  const { meetingTitle, meetLink, attendees } = req.body;
  const googleUserId = req.session.googleUserId;
  if (!googleUserId) return res.status(401).json({ error: "Not authenticated" });

  const stored = tokenStore.get(googleUserId);

  try {
    // Detect platform from meet link
    let platform = "Google Meet";

    // Extract candidate (first external attendee if available)
    let candidateName = meetingTitle || "Interview";

    const resp = await fetch(`${DEGHOST.apiUrl}/api/v1/sessions`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${DEGHOST.apiKey}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        candidate_name: candidateName,
        position: meetingTitle,
        platform: platform,
      }),
    });

    if (resp.ok) {
      const session = await resp.json();
      const meetCode = meetLink ? meetLink.split("/").pop() : null;
      if (meetCode) meetSessionMap.set(meetCode, session.id);
      console.log(`✓ Session created from Meet: ${session.code}`);
      return res.json({ status: "ok", session });
    } else {
      const err = await resp.text();
      return res.status(resp.status).json({ error: err });
    }
  } catch (err) {
    console.error("Create session error:", err.message);
    return res.status(500).json({ error: err.message });
  }
});

// ═══════════════════════════════════════════
//  API Polling + Webhook
// ═══════════════════════════════════════════

app.get("/api/session-data", async (req, res) => {
  try {
    const resp = await fetch(`${DEGHOST.apiUrl}/api/v1/sessions/active`, {
      headers: { Authorization: `Bearer ${DEGHOST.apiKey}` },
    });
    if (resp.ok) {
      const data = await resp.json();
      if (data.session) {
        const alertResp = await fetch(
          `${DEGHOST.apiUrl}/api/v1/sessions/${data.session.id}/alerts`,
          { headers: { Authorization: `Bearer ${DEGHOST.apiKey}` } }
        );
        const ad = alertResp.ok ? await alertResp.json() : { alerts: [] };
        return res.json({ session: data.session, alerts: ad.alerts });
      }
    }
    res.json({ session: null, alerts: [] });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

/**
 * POST /webhooks/meet — Google Meet webhook (via Pub/Sub or Calendar push)
 * Receives meeting lifecycle events
 */
app.post("/webhooks/meet", async (req, res) => {
  const event = req.body;
  console.log("📡 Meet webhook:", JSON.stringify(event).substring(0, 200));

  // Google uses Pub/Sub for Meet events
  // The message is base64-encoded in event.message.data
  if (event.message?.data) {
    try {
      const decoded = Buffer.from(event.message.data, "base64").toString();
      const meetEvent = JSON.parse(decoded);
      console.log("Meet event:", meetEvent);

      // Handle different event types
      if (meetEvent.eventType === "MEETING_STARTED") {
        // Auto-create DeGhost session
        const resp = await fetch(`${DEGHOST.apiUrl}/api/v1/sessions`, {
          method: "POST",
          headers: {
            Authorization: `Bearer ${DEGHOST.apiKey}`,
            "Content-Type": "application/json",
          },
          body: JSON.stringify({
            candidate_name: meetEvent.meetingTitle || "Google Meet",
            platform: "Google Meet",
          }),
        });
        if (resp.ok) {
          const session = await resp.json();
          if (meetEvent.meetingCode) {
            meetSessionMap.set(meetEvent.meetingCode, session.id);
          }
          console.log(`✓ Session created for Meet: ${session.code}`);
        }
      } else if (meetEvent.eventType === "MEETING_ENDED") {
        const sessionId = meetSessionMap.get(meetEvent.meetingCode);
        if (sessionId) {
          await fetch(`${DEGHOST.apiUrl}/api/v1/sessions/${sessionId}/end`, {
            method: "PATCH",
            headers: { Authorization: `Bearer ${DEGHOST.apiKey}` },
          });
          meetSessionMap.delete(meetEvent.meetingCode);
          console.log(`✓ Session ended for Meet`);
        }
      }
    } catch (err) {
      console.error("Webhook parse error:", err.message);
    }
  }

  res.json({ status: "ok" });
});

// ═══════════════════════════════════════════
//  Google Workspace Add-on Manifest
// ═══════════════════════════════════════════

/**
 * GET /addon-manifest — Google Workspace Add-on descriptor
 */
app.get("/addon-manifest", (req, res) => {
  const host = `${req.protocol}://${req.get("host")}`;
  const manifest = {
    oauthScopes: GOOGLE.scopes,
    addOns: {
      common: {
        name: "DeGhost Interview Integrity",
        logoUrl: `${host}/icon.png`,
        layoutProperties: {
          primaryColor: "#2D5016",
          secondaryColor: "#FAF8F4",
        },
      },
      meet: {
        sidePanelTrigger: {
          runFunction: `${host}/panel`,
        },
        activeTrigger: {
          runFunction: `${host}/panel`,
        },
      },
      calendar: {
        eventOpenTrigger: {
          runFunction: `${host}/panel`,
        },
      },
    },
  };
  res.json(manifest);
});

// ═══════════════════════════════════════════
//  Health + Home
// ═══════════════════════════════════════════

app.get("/", (req, res) => {
  const hasRealGoogle = GOOGLE.clientId && !GOOGLE.clientId.startsWith("your_");
  res.render("home", {
    connected: !!req.session.googleUserId,
    devMode: !hasRealGoogle,
    deghostUrl: DEGHOST.apiUrl,
  });
});

app.get("/health", (req, res) => {
  res.json({
    status: "ok",
    version: "1.0.0",
    users: tokenStore.size,
    meetings_tracked: meetSessionMap.size,
  });
});

app.listen(PORT, () => {
  console.log(`\n  🔒 DeGhost Meet App running at http://localhost:${PORT}`);
  console.log(`  📋 Side Panel: http://localhost:${PORT}/panel`);
  console.log(`  📡 Webhook: http://localhost:${PORT}/webhooks/meet`);
  console.log(`  🔗 Connect: http://localhost:${PORT}/auth/connect\n`);
});
