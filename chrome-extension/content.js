/**
 * DeGhost Content Script — Floating Integrity Badge
 * Injected on Google Meet, Zoom Web, and Microsoft Teams pages.
 * Polls the DeGhost API for real-time integrity score + alerts.
 */

(function () {
  "use strict";
  if (document.getElementById("deghost-badge")) return; // Already injected

  // ── State ──
  let state = {
    expanded: false,
    score: null,
    status: "idle", // idle | live | error
    session: null,  // { id, code, candidate_name, detected_platform }
    alerts: [],
    platform: detectPlatform(),
    apiUrl: "",
    apiKey: "",
    pollInterval: null,
  };

  // ── Platform Detection ──
  function detectPlatform() {
    const host = location.hostname;
    if (host.includes("meet.google.com")) return "Google Meet";
    if (host.includes("zoom.us")) return "Zoom";
    if (host.includes("teams.microsoft.com") || host.includes("teams.live.com")) return "Microsoft Teams";
    return "Unknown";
  }

  // ── Badge HTML ──
  function createBadge() {
    const badge = document.createElement("div");
    badge.id = "deghost-badge";
    badge.innerHTML = `
      <!-- Collapsed Pill -->
      <div class="dg-pill" id="dg-pill">
        <div class="dg-logo">
          <svg viewBox="0 0 24 24"><path d="M12 2L3 7v10l9 5 9-5V7l-9-5zm0 2.18L18.82 8 12 11.82 5.18 8 12 4.18zM5 9.82l6 3.33V19.5l-6-3.33V9.82zm8 6.68V19.5l6-3.33V9.82l-6 3.33z"/></svg>
        </div>
        <span class="dg-score green" id="dg-score-pill">—</span>
        <span class="dg-dot idle" id="dg-dot"></span>
      </div>

      <!-- Expanded Panel -->
      <div class="dg-panel" id="dg-panel">
        <div class="dg-panel-header">
          <span class="dg-title">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="white"><path d="M12 2L3 7v10l9 5 9-5V7l-9-5z"/></svg>
            DeGhost
            <span class="dg-platform" id="dg-platform">${state.platform}</span>
          </span>
          <button class="dg-close" id="dg-close">&times;</button>
        </div>

        <!-- Score Section -->
        <div class="dg-score-section" id="dg-score-section">
          <div class="dg-score-ring">
            <svg viewBox="0 0 56 56">
              <circle class="track" cx="28" cy="28" r="24"/>
              <circle class="progress" id="dg-ring" cx="28" cy="28" r="24"
                      stroke-dasharray="150.8" stroke-dashoffset="150.8"/>
            </svg>
            <div class="score-text" id="dg-score-text">—</div>
          </div>
          <div class="dg-score-info">
            <div class="dg-label">INTEGRITY SCORE</div>
            <div class="dg-value" id="dg-session-info">Connecting…</div>
          </div>
        </div>

        <!-- Alert List -->
        <div class="dg-alerts" id="dg-alerts">
          <div class="dg-alert-item">
            <span class="dg-alert-icon info"></span>
            <span class="dg-alert-text">Waiting for session data…</span>
          </div>
        </div>

        <!-- No Session -->
        <div class="dg-no-session" id="dg-no-session" style="display:none">
          <div>No active session found</div>
          <div class="dg-code-input">
            <input type="text" id="dg-code-input" placeholder="CODE" maxlength="6">
            <button id="dg-join-btn">Join</button>
          </div>
        </div>

        <div class="dg-panel-footer">
          <span id="dg-footer-text">Polling every 5s</span>
          <a href="#" id="dg-open-dashboard">Open Dashboard ↗</a>
        </div>
      </div>
    `;
    document.body.appendChild(badge);
    return badge;
  }

  // ── Score Color ──
  function scoreColor(score) {
    if (score >= 80) return "#2D5016";
    if (score >= 50) return "#92400E";
    return "#B8352E";
  }

  function scoreClass(score) {
    if (score >= 80) return "green";
    if (score >= 50) return "yellow";
    return "red";
  }

  // ── Update UI ──
  function updateUI() {
    const pill = document.getElementById("dg-score-pill");
    const dot = document.getElementById("dg-dot");
    const ring = document.getElementById("dg-ring");
    const scoreText = document.getElementById("dg-score-text");
    const sessionInfo = document.getElementById("dg-session-info");
    const alertsDiv = document.getElementById("dg-alerts");
    const noSession = document.getElementById("dg-no-session");
    const scoreSection = document.getElementById("dg-score-section");
    const footerText = document.getElementById("dg-footer-text");

    if (!state.session) {
      // No session
      pill.textContent = "—";
      pill.className = "dg-score";
      dot.className = "dg-dot idle";
      if (noSession) noSession.style.display = "block";
      if (scoreSection) scoreSection.style.display = "none";
      if (alertsDiv) alertsDiv.style.display = "none";
      return;
    }

    // Has session
    if (noSession) noSession.style.display = "none";
    if (scoreSection) scoreSection.style.display = "flex";
    if (alertsDiv) alertsDiv.style.display = "block";

    const score = state.score !== null ? state.score : 100;

    // Pill
    pill.textContent = score + "%";
    pill.className = `dg-score ${scoreClass(score)}`;
    dot.className = `dg-dot ${state.status === "live" ? "live" : "idle"}`;

    // Ring
    const circumference = 2 * Math.PI * 24; // r=24
    const offset = circumference - (score / 100) * circumference;
    ring.style.stroke = scoreColor(score);
    ring.style.strokeDasharray = circumference;
    ring.style.strokeDashoffset = offset;

    // Score text
    scoreText.textContent = score;
    scoreText.style.color = scoreColor(score);

    // Session info
    const s = state.session;
    sessionInfo.textContent = s.candidate_name || s.code || "Active Session";

    // Footer
    footerText.textContent = `Session ${s.code} · ${state.platform}`;

    // Alerts
    if (state.alerts.length > 0) {
      alertsDiv.innerHTML = state.alerts.slice(0, 5).map(a => {
        const severity = (a.severity || "").toLowerCase();
        const iconClass = severity === "critical" || severity === "high" ? "critical" :
                          severity === "medium" ? "warning" : "info";
        const time = a.detected_at ? new Date(a.detected_at).toLocaleTimeString([], {hour: "2-digit", minute: "2-digit"}) : "";
        return `<div class="dg-alert-item">
          <span class="dg-alert-icon ${iconClass}"></span>
          <span class="dg-alert-text">${a.tool_name || a.alert_type || "Detection"}</span>
          <span class="dg-alert-time">${time}</span>
        </div>`;
      }).join("");
    } else {
      alertsDiv.innerHTML = `<div class="dg-alert-item">
        <span class="dg-alert-icon info"></span>
        <span class="dg-alert-text">No alerts — environment is clean</span>
      </div>`;
    }
  }

  // ── API Polling ──
  async function fetchSessionData() {
    if (!state.apiUrl || !state.apiKey) return;

    try {
      // Find active session for this org
      const resp = await fetch(`${state.apiUrl}/api/v1/sessions/active`, {
        headers: { "Authorization": `Bearer ${state.apiKey}` },
      });

      if (resp.ok) {
        const data = await resp.json();
        if (data.session) {
          state.session = data.session;
          state.score = data.session.integrity_score;
          state.status = data.session.status === "active" ? "live" : "idle";

          // Fetch alerts
          try {
            const alertResp = await fetch(
              `${state.apiUrl}/api/v1/sessions/${data.session.id}/alerts`,
              { headers: { "Authorization": `Bearer ${state.apiKey}` } }
            );
            if (alertResp.ok) {
              const alertData = await alertResp.json();
              state.alerts = alertData.alerts || [];
            }
          } catch (e) { /* ignore */ }
        } else {
          state.session = null;
          state.status = "idle";
        }
      } else if (resp.status === 401) {
        state.status = "error";
        console.warn("[DeGhost] Invalid API key");
      }
    } catch (e) {
      console.warn("[DeGhost] API unreachable:", e.message);
    }

    updateUI();
  }

  // ── Join Session by Code ──
  async function joinSession(code) {
    if (!state.apiUrl || !code) return;
    try {
      const resp = await fetch(`${state.apiUrl}/api/v1/sessions/join`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Authorization": `Bearer ${state.apiKey}`,
        },
        body: JSON.stringify({ code: code.toUpperCase() }),
      });
      if (resp.ok) {
        const data = await resp.json();
        state.session = {
          session_id: data.session_id,
          session_token: data.session_token,
          code: data.code,
          candidate_name: data.candidate_name || "Unknown",
          position: data.position || "",
          platform: data.platform || "",
          integrity_score: data.integrity_score || 100,
          status: data.status || "active",
        };
        state.status = "live";
        updateUI();
      }
    } catch (e) {
      console.warn("[DeGhost] Join failed:", e.message);
    }
  }

  // ── Initialize ──
  async function init() {
    const badge = createBadge();

    // Load settings from extension storage
    try {
      const settings = await chrome.storage.sync.get(["apiUrl", "apiKey"]);
      state.apiUrl = settings.apiUrl || "https://deghost-mvp.onrender.com";
      state.apiKey = settings.apiKey || "";
    } catch (e) {
      // Not in extension context (testing), use defaults
      state.apiUrl = "https://deghost-mvp.onrender.com";
    }

    // Event listeners
    document.getElementById("dg-pill").addEventListener("click", () => {
      state.expanded = true;
      badge.classList.add("expanded");
    });

    document.getElementById("dg-close").addEventListener("click", () => {
      state.expanded = false;
      badge.classList.remove("expanded");
    });

    document.getElementById("dg-join-btn")?.addEventListener("click", () => {
      const input = document.getElementById("dg-code-input");
      if (input?.value) joinSession(input.value);
    });

    document.getElementById("dg-open-dashboard")?.addEventListener("click", (e) => {
      e.preventDefault();
      const url = state.session
        ? `${state.apiUrl}/web/sessions/${state.session.id}`
        : `${state.apiUrl}/web/overview`;
      window.open(url, "_blank");
    });

    // Start polling
    updateUI();
    if (state.apiKey) {
      fetchSessionData();
      state.pollInterval = setInterval(fetchSessionData, 5000);
    }

    // Notify background
    try {
      chrome.runtime.sendMessage({
        type: "PLATFORM_DETECTED",
        platform: state.platform,
        url: location.href,
      });
    } catch (e) { /* not in extension context */ }

    console.log(`[DeGhost] Integrity badge loaded — ${state.platform}`);
  }

  // Wait for DOM
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
