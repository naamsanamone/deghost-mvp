/**
 * DeGhost Microsoft Teams App — Server
 *
 * Provides:
 * - Teams Bot (proactive alerts on critical detections)
 * - Meeting Tab (integrity dashboard inside Teams meetings)
 * - Bot Framework messaging endpoint
 * - Webhook proxy to DeGhost API
 */

require("dotenv").config();
const express = require("express");
const session = require("express-session");
const path = require("path");
const {
  BotFrameworkAdapter,
  ActivityTypes,
  CardFactory,
  TurnContext,
} = require("botbuilder");

const app = express();
const PORT = process.env.PORT || 3001;

// ── Config ──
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
    secret: process.env.SESSION_SECRET || "deghost-teams-dev",
    resave: false,
    saveUninitialized: false,
    cookie: {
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
const conversationRefs = new Map(); // For proactive messaging

// ═══════════════════════════════════════════
//  Bot Framework Adapter
// ═══════════════════════════════════════════

const adapter = new BotFrameworkAdapter({
  appId: process.env.BOT_ID || "",
  appPassword: process.env.BOT_PASSWORD || "",
});

adapter.onTurnError = async (context, error) => {
  console.error("[Bot] Error:", error.message);
  await context.sendActivity("Sorry, something went wrong. Please try again.");
};

// ═══════════════════════════════════════════
//  Bot Message Handler
// ═══════════════════════════════════════════

async function onMessage(context) {
  // Save conversation reference for proactive messaging
  const ref = TurnContext.getConversationReference(context.activity);
  conversationRefs.set(ref.conversation.id, ref);

  const text = (context.activity.text || "").trim().toLowerCase();

  // ── Command: status ──
  if (text === "status" || text === "check" || text === "score") {
    try {
      const resp = await fetch(`${DEGHOST.apiUrl}/api/v1/sessions/active`, {
        headers: { Authorization: `Bearer ${DEGHOST.apiKey}` },
      });
      const data = await resp.json();

      if (data.session) {
        const s = data.session;
        const score = s.integrity_score != null ? s.integrity_score : 100;
        const color = score >= 80 ? "Good" : score >= 50 ? "Warning" : "Attention";
        const emoji = score >= 80 ? "🟢" : score >= 50 ? "🟡" : "🔴";

        const card = CardFactory.adaptiveCard({
          type: "AdaptiveCard",
          version: "1.4",
          body: [
            {
              type: "TextBlock",
              text: "🔒 DeGhost Session Status",
              weight: "Bolder",
              size: "Medium",
            },
            {
              type: "ColumnSet",
              columns: [
                {
                  type: "Column",
                  width: "auto",
                  items: [
                    {
                      type: "TextBlock",
                      text: `${emoji} ${score}%`,
                      size: "ExtraLarge",
                      weight: "Bolder",
                      color: color,
                    },
                  ],
                },
                {
                  type: "Column",
                  width: "stretch",
                  items: [
                    { type: "TextBlock", text: `**Session:** ${s.code}`, spacing: "None" },
                    { type: "TextBlock", text: `**Candidate:** ${s.candidate_name || "Unknown"}`, spacing: "None" },
                    { type: "TextBlock", text: `**Platform:** ${s.detected_platform || s.platform || "N/A"}`, spacing: "None" },
                    { type: "TextBlock", text: `**Status:** ${s.status}`, spacing: "None" },
                  ],
                },
              ],
            },
          ],
          actions: [
            {
              type: "Action.OpenUrl",
              title: "Open Dashboard",
              url: `${DEGHOST.apiUrl}/web/sessions/${s.id}`,
            },
          ],
        });

        await context.sendActivity({ attachments: [card] });
      } else {
        await context.sendActivity("No active sessions right now. Start one at " + DEGHOST.apiUrl + "/web/sessions/new");
      }
    } catch (err) {
      await context.sendActivity("❌ Could not reach DeGhost API: " + err.message);
    }
    return;
  }

  // ── Command: help ──
  if (text === "help" || text === "hi" || text === "hello") {
    const card = CardFactory.adaptiveCard({
      type: "AdaptiveCard",
      version: "1.4",
      body: [
        {
          type: "TextBlock",
          text: "🔒 DeGhost Interview Integrity Bot",
          weight: "Bolder",
          size: "Medium",
        },
        {
          type: "TextBlock",
          text: "I monitor interview integrity in real-time. Here's what I can do:",
          wrap: true,
        },
        {
          type: "FactSet",
          facts: [
            { title: "status", value: "Check current session integrity score" },
            { title: "alerts", value: "Show recent alerts" },
            { title: "help", value: "Show this help message" },
          ],
        },
      ],
      actions: [
        {
          type: "Action.OpenUrl",
          title: "Open Dashboard",
          url: `${DEGHOST.apiUrl}/web/overview`,
        },
        {
          type: "Action.OpenUrl",
          title: "New Session",
          url: `${DEGHOST.apiUrl}/web/sessions/new`,
        },
      ],
    });

    await context.sendActivity({ attachments: [card] });
    return;
  }

  // ── Command: alerts ──
  if (text === "alerts" || text === "alert") {
    try {
      const resp = await fetch(`${DEGHOST.apiUrl}/api/v1/sessions/active`, {
        headers: { Authorization: `Bearer ${DEGHOST.apiKey}` },
      });
      const data = await resp.json();

      if (data.session) {
        const alertResp = await fetch(
          `${DEGHOST.apiUrl}/api/v1/sessions/${data.session.id}/alerts`,
          { headers: { Authorization: `Bearer ${DEGHOST.apiKey}` } }
        );
        const alertData = await alertResp.json();
        const alerts = alertData.alerts || [];

        if (alerts.length === 0) {
          await context.sendActivity("✅ No alerts — environment is clean.");
        } else {
          const items = alerts.slice(0, 5).map((a) => {
            const emoji = a.severity === "CRITICAL" ? "🔴" : a.severity === "HIGH" ? "🟠" : "🟡";
            return `${emoji} **${a.tool_name || a.alert_type}** — ${a.process_name || ""} (risk: ${a.risk_score})`;
          });
          await context.sendActivity(`⚠️ **${alerts.length} Alert(s)**\n\n${items.join("\n\n")}`);
        }
      } else {
        await context.sendActivity("No active session. Start one first.");
      }
    } catch (err) {
      await context.sendActivity("❌ Error: " + err.message);
    }
    return;
  }

  // ── Unknown command ──
  await context.sendActivity(`I didn't understand "${text}". Type **help** for available commands.`);
}

// ── Bot messaging endpoint ──
app.post("/api/messages", async (req, res) => {
  await adapter.process(req, res, async (context) => {
    if (context.activity.type === ActivityTypes.Message) {
      await onMessage(context);
    } else if (context.activity.type === ActivityTypes.ConversationUpdate) {
      // Welcome new members
      if (context.activity.membersAdded) {
        for (const member of context.activity.membersAdded) {
          if (member.id !== context.activity.recipient.id) {
            await context.sendActivity(
              "👋 Hi! I'm the **DeGhost** bot. I monitor interview integrity in real-time.\n\nType **help** to see what I can do, or **status** to check the current session."
            );
          }
        }
      }
    }
  });
});

// ═══════════════════════════════════════════
//  Proactive Notifications
// ═══════════════════════════════════════════

/**
 * POST /api/notify — Send proactive alert to all registered conversations
 * Called by DeGhost API webhook when critical alert detected
 */
app.post("/api/notify", async (req, res) => {
  const { alert_type, tool_name, risk_score, session_code, integrity_score } = req.body;

  const message = `🚨 **Critical Alert Detected**\n\n` +
    `**Type:** ${alert_type}\n` +
    `**Tool:** ${tool_name || "Unknown"}\n` +
    `**Risk:** ${risk_score}/100\n` +
    `**Session:** ${session_code}\n` +
    `**Integrity:** ${integrity_score}%`;

  let sent = 0;
  for (const [id, ref] of conversationRefs) {
    try {
      await adapter.continueConversationAsync(
        process.env.BOT_ID || "",
        ref,
        async (context) => {
          await context.sendActivity(message);
        }
      );
      sent++;
    } catch (err) {
      console.error(`Failed to notify ${id}:`, err.message);
      conversationRefs.delete(id);
    }
  }

  res.json({ status: "ok", notified: sent });
});

// ═══════════════════════════════════════════
//  Meeting Tab Routes
// ═══════════════════════════════════════════

/**
 * GET /tab — Meeting tab content (rendered inside Teams meeting)
 */
app.get("/tab", async (req, res) => {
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

  res.render("tab", { session, alerts, deghostUrl: DEGHOST.apiUrl });
});

/**
 * GET /tab/config — Tab configuration page
 */
app.get("/tab/config", (req, res) => {
  res.render("config", { deghostUrl: DEGHOST.apiUrl });
});

/**
 * GET /api/session-data — AJAX polling for real-time updates
 */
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

// ═══════════════════════════════════════════
//  App Manifest
// ═══════════════════════════════════════════

/**
 * GET /manifest — Download Teams app manifest
 */
app.get("/manifest", (req, res) => {
  const manifest = {
    "$schema": "https://developer.microsoft.com/en-us/json-schemas/teams/v1.16/MicrosoftTeams.schema.json",
    manifestVersion: "1.16",
    version: "1.0.0",
    id: process.env.AZURE_APP_ID || "00000000-0000-0000-0000-000000000000",
    developer: {
      name: "DeGhost",
      websiteUrl: "https://deghost.netlify.app",
      privacyUrl: "https://deghost.netlify.app/privacy",
      termsOfUseUrl: "https://deghost.netlify.app/terms",
    },
    name: { short: "DeGhost", full: "DeGhost Interview Integrity Monitor" },
    description: {
      short: "Real-time interview integrity monitoring",
      full: "DeGhost monitors interview integrity in real-time, detecting AI tools, screen overlays, and suspicious browser activity. Get integrity scores and alerts directly inside your Teams meetings.",
    },
    icons: { outline: "icon-outline.png", color: "icon-color.png" },
    accentColor: "#2D5016",
    bots: [
      {
        botId: process.env.BOT_ID || process.env.AZURE_APP_ID,
        scopes: ["personal", "team", "groupchat"],
        commandLists: [
          {
            scopes: ["personal", "team", "groupchat"],
            commands: [
              { title: "status", description: "Check current session integrity score" },
              { title: "alerts", description: "Show recent alerts" },
              { title: "help", description: "Show available commands" },
            ],
          },
        ],
      },
    ],
    configurableTabs: [
      {
        configurationUrl: `${req.protocol}://${req.get("host")}/tab/config`,
        canUpdateConfiguration: true,
        scopes: ["team", "groupchat"],
        context: ["meetingTab", "meetingSidePanel", "meetingStage"],
      },
    ],
    permissions: ["identity", "messageTeamMembers"],
    validDomains: [req.get("host"), "deghost-mvp.onrender.com"],
  };

  res.setHeader("Content-Type", "application/json");
  res.setHeader("Content-Disposition", "attachment; filename=manifest.json");
  res.json(manifest);
});

// ═══════════════════════════════════════════
//  Health + Home
// ═══════════════════════════════════════════

app.get("/", (req, res) => {
  res.render("home", { deghostUrl: DEGHOST.apiUrl });
});

app.get("/health", (req, res) => {
  res.json({
    status: "ok",
    version: "1.0.0",
    conversations: conversationRefs.size,
  });
});

// ── Start ──
app.listen(PORT, () => {
  console.log(`\n  🔒 DeGhost Teams App running at http://localhost:${PORT}`);
  console.log(`  🤖 Bot endpoint: http://localhost:${PORT}/api/messages`);
  console.log(`  📋 Meeting tab: http://localhost:${PORT}/tab`);
  console.log(`  📦 Manifest: http://localhost:${PORT}/manifest\n`);
});
