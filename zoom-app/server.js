/**
 * DeGhost Zoom Marketplace App — Server
 *
 * Provides:
 * - Zoom OAuth2 flow (install + authorize)
 * - Meeting side panel (rendered inside Zoom client)
 * - Webhook handlers for meeting lifecycle events
 * - Proxy to DeGhost API for integrity data
 */

require("dotenv").config();
const express = require("express");
const session = require("express-session");
const crypto = require("crypto");
const path = require("path");

const app = express();
const PORT = process.env.PORT || 3000;

// ── Config ──
const ZOOM = {
  clientId: process.env.ZOOM_CLIENT_ID || "",
  clientSecret: process.env.ZOOM_CLIENT_SECRET || "",
  redirectUri: process.env.ZOOM_REDIRECT_URI || `http://localhost:${PORT}/auth/callback`,
  webhookSecret: process.env.ZOOM_WEBHOOK_SECRET || "",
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
    secret: process.env.SESSION_SECRET || "deghost-zoom-dev",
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

// ── In-memory token store (use Redis/DB in production) ──
const tokenStore = new Map(); // zoomUserId → { accessToken, refreshToken, expiresAt }
const meetingSessionMap = new Map(); // zoomMeetingId → deghostSessionId

// ═══════════════════════════════════════════
//  OAuth2 Routes
// ═══════════════════════════════════════════

/**
 * GET /auth/install — Redirect to Zoom OAuth consent
 */
app.get("/auth/install", (req, res) => {
  const url = new URL("https://zoom.us/oauth/authorize");
  url.searchParams.set("response_type", "code");
  url.searchParams.set("client_id", ZOOM.clientId);
  url.searchParams.set("redirect_uri", ZOOM.redirectUri);
  res.redirect(url.toString());
});

/**
 * GET /auth/callback — Handle Zoom OAuth callback
 */
app.get("/auth/callback", async (req, res) => {
  const { code } = req.query;
  if (!code) return res.status(400).send("Missing authorization code");

  try {
    // Exchange code for tokens
    const tokenResp = await fetch("https://zoom.us/oauth/token", {
      method: "POST",
      headers: {
        Authorization: `Basic ${Buffer.from(`${ZOOM.clientId}:${ZOOM.clientSecret}`).toString("base64")}`,
        "Content-Type": "application/x-www-form-urlencoded",
      },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        redirect_uri: ZOOM.redirectUri,
      }),
    });

    const tokens = await tokenResp.json();
    if (!tokenResp.ok) {
      console.error("Token exchange failed:", tokens);
      return res.status(400).render("error", { message: "OAuth failed", detail: JSON.stringify(tokens) });
    }

    // Get user info
    const userResp = await fetch("https://api.zoom.us/v2/users/me", {
      headers: { Authorization: `Bearer ${tokens.access_token}` },
    });
    const user = await userResp.json();

    // Store tokens
    tokenStore.set(user.id, {
      accessToken: tokens.access_token,
      refreshToken: tokens.refresh_token,
      expiresAt: Date.now() + tokens.expires_in * 1000,
      email: user.email,
      name: `${user.first_name} ${user.last_name}`,
    });

    req.session.zoomUserId = user.id;
    console.log(`✓ Zoom OAuth complete for ${user.email}`);

    res.redirect("/sidebar");
  } catch (err) {
    console.error("OAuth error:", err);
    res.status(500).render("error", { message: "OAuth failed", detail: err.message });
  }
});

/**
 * Refresh Zoom access token
 */
async function refreshToken(zoomUserId) {
  const stored = tokenStore.get(zoomUserId);
  if (!stored?.refreshToken) return null;

  const resp = await fetch("https://zoom.us/oauth/token", {
    method: "POST",
    headers: {
      Authorization: `Basic ${Buffer.from(`${ZOOM.clientId}:${ZOOM.clientSecret}`).toString("base64")}`,
      "Content-Type": "application/x-www-form-urlencoded",
    },
    body: new URLSearchParams({
      grant_type: "refresh_token",
      refresh_token: stored.refreshToken,
    }),
  });

  const tokens = await resp.json();
  if (resp.ok) {
    stored.accessToken = tokens.access_token;
    stored.refreshToken = tokens.refresh_token || stored.refreshToken;
    stored.expiresAt = Date.now() + tokens.expires_in * 1000;
    tokenStore.set(zoomUserId, stored);
    return stored.accessToken;
  }
  return null;
}

/**
 * Get valid access token (refresh if needed)
 */
async function getValidToken(zoomUserId) {
  const stored = tokenStore.get(zoomUserId);
  if (!stored) return null;
  if (Date.now() > stored.expiresAt - 60000) {
    return await refreshToken(zoomUserId);
  }
  return stored.accessToken;
}

// ═══════════════════════════════════════════
//  Side Panel Routes
// ═══════════════════════════════════════════

/**
 * GET /sidebar — Main side panel view (rendered inside Zoom)
 */
app.get("/sidebar", async (req, res) => {
  const zoomUserId = req.session.zoomUserId;
  if (!zoomUserId || !tokenStore.has(zoomUserId)) {
    return res.redirect("/auth/install");
  }

  const stored = tokenStore.get(zoomUserId);

  // Fetch active session from DeGhost
  let session = null;
  let alerts = [];
  try {
    const resp = await fetch(`${DEGHOST.apiUrl}/api/v1/sessions/active`, {
      headers: { Authorization: `Bearer ${DEGHOST.apiKey}` },
    });
    if (resp.ok) {
      const data = await resp.json();
      session = data.session;

      if (session) {
        const alertResp = await fetch(`${DEGHOST.apiUrl}/api/v1/sessions/${session.id}/alerts`, {
          headers: { Authorization: `Bearer ${DEGHOST.apiKey}` },
        });
        if (alertResp.ok) {
          const alertData = await alertResp.json();
          alerts = alertData.alerts || [];
        }
      }
    }
  } catch (err) {
    console.error("DeGhost API error:", err.message);
  }

  res.render("sidebar", {
    user: stored,
    session,
    alerts,
    deghostUrl: DEGHOST.apiUrl,
  });
});

/**
 * GET /api/session-data — AJAX endpoint for real-time score polling
 */
app.get("/api/session-data", async (req, res) => {
  try {
    const resp = await fetch(`${DEGHOST.apiUrl}/api/v1/sessions/active`, {
      headers: { Authorization: `Bearer ${DEGHOST.apiKey}` },
    });
    if (resp.ok) {
      const data = await resp.json();
      if (data.session) {
        // Also get alerts
        const alertResp = await fetch(`${DEGHOST.apiUrl}/api/v1/sessions/${data.session.id}/alerts`, {
          headers: { Authorization: `Bearer ${DEGHOST.apiKey}` },
        });
        const alertData = alertResp.ok ? await alertResp.json() : { alerts: [] };
        return res.json({ session: data.session, alerts: alertData.alerts });
      }
    }
    res.json({ session: null, alerts: [] });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ═══════════════════════════════════════════
//  Zoom Webhooks
// ═══════════════════════════════════════════

/**
 * POST /webhooks/zoom — Handle Zoom webhook events
 * Events: meeting.started, meeting.ended, meeting.participant_joined
 */
app.post("/webhooks/zoom", async (req, res) => {
  const body = req.body;

  // ── URL Validation (required by Zoom) ──
  if (body.event === "endpoint.url_validation") {
    const hashForValidate = crypto
      .createHmac("sha256", ZOOM.webhookSecret)
      .update(body.payload.plainToken)
      .digest("hex");

    return res.json({
      plainToken: body.payload.plainToken,
      encryptedToken: hashForValidate,
    });
  }

  // ── Verify webhook signature ──
  const signature = req.headers["x-zm-signature"];
  const timestamp = req.headers["x-zm-request-timestamp"];
  if (signature && timestamp && ZOOM.webhookSecret) {
    const message = `v0:${timestamp}:${JSON.stringify(body)}`;
    const expected = `v0=${crypto.createHmac("sha256", ZOOM.webhookSecret).update(message).digest("hex")}`;
    if (signature !== expected) {
      console.warn("⚠ Invalid webhook signature");
      return res.status(401).json({ error: "Invalid signature" });
    }
  }

  const event = body.event;
  const payload = body.payload?.object || {};
  console.log(`📡 Zoom webhook: ${event}`, payload.id ? `meeting=${payload.id}` : "");

  switch (event) {
    case "meeting.started": {
      // Auto-create DeGhost session
      const meetingId = payload.id;
      const topic = payload.topic || "Zoom Meeting";

      try {
        const resp = await fetch(`${DEGHOST.apiUrl}/api/v1/sessions`, {
          method: "POST",
          headers: {
            Authorization: `Bearer ${DEGHOST.apiKey}`,
            "Content-Type": "application/json",
          },
          body: JSON.stringify({
            candidate_name: topic,
            position: `Zoom Meeting ${meetingId}`,
            platform: "Zoom",
          }),
        });

        if (resp.ok) {
          const session = await resp.json();
          meetingSessionMap.set(String(meetingId), session.id);
          console.log(`✓ Session created for meeting ${meetingId}: ${session.code}`);
        }
      } catch (err) {
        console.error("Failed to create session:", err.message);
      }
      break;
    }

    case "meeting.ended": {
      // Auto-end DeGhost session
      const meetingId = String(payload.id);
      const sessionId = meetingSessionMap.get(meetingId);

      if (sessionId) {
        try {
          await fetch(`${DEGHOST.apiUrl}/api/v1/sessions/${sessionId}/end`, {
            method: "PATCH",
            headers: { Authorization: `Bearer ${DEGHOST.apiKey}` },
          });
          meetingSessionMap.delete(meetingId);
          console.log(`✓ Session ended for meeting ${meetingId}`);
        } catch (err) {
          console.error("Failed to end session:", err.message);
        }
      }
      break;
    }

    case "meeting.participant_joined": {
      const participant = payload.participant || {};
      console.log(`👤 Participant joined: ${participant.user_name || participant.email || "unknown"}`);
      break;
    }

    default:
      console.log(`Unhandled event: ${event}`);
  }

  res.json({ status: "ok" });
});

// ═══════════════════════════════════════════
//  Health + Home
// ═══════════════════════════════════════════

app.get("/", (req, res) => {
  res.render("home", { installed: !!req.session.zoomUserId });
});

app.get("/health", (req, res) => {
  res.json({ status: "ok", version: "1.0.0", meetings_tracked: meetingSessionMap.size });
});

// ── Start ──
app.listen(PORT, () => {
  console.log(`\n  🔒 DeGhost Zoom App running at http://localhost:${PORT}`);
  console.log(`  📡 Webhook URL: http://localhost:${PORT}/webhooks/zoom`);
  console.log(`  🔗 Install URL: http://localhost:${PORT}/auth/install\n`);
});
