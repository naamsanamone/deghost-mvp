/**
 * DeGhost Content Script — Floating Integrity Badge
 * Injected on Google Meet, Zoom Web, and Microsoft Teams pages.
 * Polls the DeGhost API for real-time integrity score + alerts.
 *
 * Robust injection: handles SPA navigation, DOM mutations,
 * and delayed rendering (Google Meet rebuilds the DOM after join).
 */

(function () {
  "use strict";

  // Prevent duplicate injection
  if (window.__DEGHOST_LOADED__) {
    console.log("[DeGhost] Already loaded, skipping.");
    return;
  }
  window.__DEGHOST_LOADED__ = true;
  console.log("[DeGhost] Content script starting on", location.href);

  // ── State ──
  let state = {
    expanded: false,
    score: null,
    status: "idle", // idle | live | error
    session: null,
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
    // Remove old badge if it exists
    const old = document.getElementById("deghost-badge");
    if (old) old.remove();

    const badge = document.createElement("div");
    badge.id = "deghost-badge";
    badge.innerHTML = `
      <!-- Collapsed Pill -->
      <div class="dg-pill" id="dg-pill">
        <div class="dg-logo">
          <svg viewBox="0 0 24 24"><path d="M12 2L3 7v10l9 5 9-5V7l-9-5zm0 2.18L18.82 8 12 11.82 5.18 8 12 4.18zM5 9.82l6 3.33V19.5l-6-3.33V9.82zm8 6.68V19.5l6-3.33V9.82l-6 3.33z"/></svg>
        </div>
        <span class="dg-score green" id="dg-score-pill">---</span>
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
            <div class="score-text" id="dg-score-text">---</div>
          </div>
          <div class="dg-score-info">
            <div class="dg-label">INTEGRITY SCORE</div>
            <div class="dg-value" id="dg-session-info">Connecting...</div>
          </div>
        </div>

        <!-- Alert List -->
        <div class="dg-alerts" id="dg-alerts">
          <div class="dg-alert-item">
            <span class="dg-alert-icon info"></span>
            <span class="dg-alert-text">Waiting for session data...</span>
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
          <a href="#" id="dg-open-dashboard">Open Dashboard &#8599;</a>
        </div>
      </div>
    `;
    return badge;
  }

  // ── Inject Badge Inline Styles (fallback if CSS file fails to load) ──
  function injectFallbackStyles() {
    if (document.getElementById("deghost-fallback-css")) return;
    const style = document.createElement("style");
    style.id = "deghost-fallback-css";
    style.textContent = `
      #deghost-badge {
        position: fixed !important;
        bottom: 80px !important;
        right: 24px !important;
        z-index: 2147483647 !important;
        font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif !important;
        font-size: 13px !important;
        line-height: 1.4 !important;
        color: #F0F4FF !important;
        pointer-events: auto !important;
        transition: all 0.3s ease !important;
        user-select: none !important;
      }
      #deghost-badge .dg-pill {
        display: flex !important;
        align-items: center !important;
        gap: 8px !important;
        padding: 10px 16px !important;
        background: #0B1224 !important;
        border: 2px solid #6366F1 !important;
        border-radius: 24px !important;
        box-shadow: 0 4px 20px rgba(0,0,0,0.25) !important;
        cursor: pointer !important;
        white-space: nowrap !important;
      }
      #deghost-badge .dg-pill:hover {
        box-shadow: 0 6px 24px rgba(0,0,0,0.3) !important;
        transform: translateY(-2px) !important;
      }
      #deghost-badge .dg-pill .dg-logo {
        width: 22px !important;
        height: 22px !important;
        border-radius: 50% !important;
        background: #6366F1 !important;
        display: flex !important;
        align-items: center !important;
        justify-content: center !important;
        flex-shrink: 0 !important;
      }
      #deghost-badge .dg-pill .dg-logo svg {
        width: 13px !important;
        height: 13px !important;
        fill: white !important;
      }
      #deghost-badge .dg-pill .dg-score {
        font-weight: 700 !important;
        font-size: 16px !important;
      }
      #deghost-badge .dg-pill .dg-score.green { color: #6366F1 !important; }
      #deghost-badge .dg-pill .dg-score.yellow { color: #F59E0B !important; }
      #deghost-badge .dg-pill .dg-score.red { color: #EF4444 !important; }
      #deghost-badge .dg-pill .dg-dot {
        width: 10px !important;
        height: 10px !important;
        border-radius: 50% !important;
        flex-shrink: 0 !important;
      }
      #deghost-badge .dg-dot.live { background: #10B981 !important; animation: dg-pulse 2s infinite !important; }
      #deghost-badge .dg-dot.idle { background: #4A6294 !important; }
      @keyframes dg-pulse { 0%, 100% { opacity: 1; } 50% { opacity: 0.4; } }

      /* Expanded Panel */
      #deghost-badge .dg-panel {
        display: none !important;
        width: 300px !important;
        background: #0B1224 !important;
        border: 2px solid #6366F1 !important;
        border-radius: 12px !important;
        box-shadow: 0 8px 32px rgba(0,0,0,0.2) !important;
        overflow: hidden !important;
      }
      #deghost-badge.expanded .dg-pill { display: none !important; }
      #deghost-badge.expanded .dg-panel { display: block !important; }

      .dg-panel-header {
        display: flex !important;
        align-items: center !important;
        justify-content: space-between !important;
        padding: 12px 16px !important;
        background: #6366F1 !important;
        color: white !important;
      }
      .dg-panel-header .dg-title {
        font-weight: 600 !important;
        font-size: 13px !important;
        display: flex !important;
        align-items: center !important;
        gap: 6px !important;
      }
      .dg-panel-header .dg-close {
        background: none !important;
        border: none !important;
        color: white !important;
        cursor: pointer !important;
        font-size: 18px !important;
        padding: 0 !important;
      }
      .dg-score-section {
        display: flex !important;
        align-items: center !important;
        gap: 16px !important;
        padding: 16px !important;
        border-bottom: 1px solid #162448 !important;
      }
      .dg-score-ring {
        width: 56px !important;
        height: 56px !important;
        position: relative !important;
        flex-shrink: 0 !important;
      }
      .dg-score-ring svg {
        width: 56px !important;
        height: 56px !important;
        transform: rotate(-90deg) !important;
      }
      .dg-score-ring .track { fill: none !important; stroke: #162448 !important; stroke-width: 5 !important; }
      .dg-score-ring .progress { fill: none !important; stroke-width: 5 !important; stroke-linecap: round !important; transition: stroke-dashoffset 0.6s ease !important; }
      .dg-score-ring .score-text {
        position: absolute !important;
        inset: 0 !important;
        display: flex !important;
        align-items: center !important;
        justify-content: center !important;
        font-weight: 700 !important;
        font-size: 15px !important;
      }
      .dg-score-info .dg-label {
        font-size: 11px !important;
        text-transform: uppercase !important;
        letter-spacing: 0.05em !important;
        color: #4A6294 !important;
      }
      .dg-score-info .dg-value { font-weight: 600 !important; font-size: 14px !important; }
      .dg-alerts {
        max-height: 160px !important;
        overflow-y: auto !important;
        border-bottom: 1px solid #162448 !important;
      }
      .dg-alert-item {
        display: flex !important;
        align-items: center !important;
        gap: 8px !important;
        padding: 8px 16px !important;
        font-size: 12px !important;
        border-bottom: 1px solid #162448 !important;
      }
      .dg-alert-icon { width: 6px !important; height: 6px !important; border-radius: 50% !important; flex-shrink: 0 !important; }
      .dg-alert-icon.critical { background: #EF4444 !important; }
      .dg-alert-icon.warning { background: #F59E0B !important; }
      .dg-alert-icon.info { background: #3B82F6 !important; }
      .dg-alert-text { flex: 1 !important; color: #8BA3D4 !important; overflow: hidden !important; text-overflow: ellipsis !important; white-space: nowrap !important; }
      .dg-alert-time { color: #4A6294 !important; font-size: 11px !important; flex-shrink: 0 !important; }
      .dg-panel-footer {
        padding: 10px 16px !important;
        display: flex !important;
        align-items: center !important;
        justify-content: space-between !important;
        font-size: 11px !important;
        color: #4A6294 !important;
      }
      .dg-panel-footer a { color: #6366F1 !important; text-decoration: none !important; font-weight: 600 !important; }
      .dg-no-session {
        padding: 24px 16px !important;
        text-align: center !important;
        color: #4A6294 !important;
        font-size: 13px !important;
      }
      .dg-no-session .dg-code-input { margin-top: 12px !important; display: flex !important; gap: 8px !important; justify-content: center !important; }
      .dg-no-session input {
        width: 100px !important;
        padding: 6px 10px !important;
        border: 1px solid #1E2A50 !important;
        border-radius: 6px !important;
        font-size: 14px !important;
        text-align: center !important;
        text-transform: uppercase !important;
        background: #111D38 !important;
        color: #F0F4FF !important;
      }
      .dg-no-session button {
        padding: 6px 14px !important;
        background: #6366F1 !important;
        color: white !important;
        border: none !important;
        border-radius: 6px !important;
        font-size: 13px !important;
        font-weight: 600 !important;
        cursor: pointer !important;
      }
      .dg-platform {
        display: inline-flex !important;
        align-items: center !important;
        padding: 2px 8px !important;
        border-radius: 4px !important;
        font-size: 11px !important;
        font-weight: 600 !important;
        background: rgba(255,255,255,0.15) !important;
        color: white !important;
      }
    `;
    document.head.appendChild(style);
    console.log("[DeGhost] Fallback CSS injected.");
  }

  // ── Score Color ──
  function scoreColor(score) {
    if (score >= 80) return "#6366F1";
    if (score >= 50) return "#F59E0B";
    return "#EF4444";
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

    if (!pill) {
      console.warn("[DeGhost] Badge elements not found in DOM, re-injecting...");
      ensureBadgeExists();
      return;
    }

    if (!state.session) {
      pill.textContent = "---";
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
    const circumference = 2 * Math.PI * 24;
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
    if (!state.apiUrl || !state.apiKey) {
      console.log("[DeGhost] No API URL or key configured, skipping poll.");
      return;
    }

    try {
      const resp = await fetch(`${state.apiUrl}/api/v1/sessions/active`, {
        headers: { "Authorization": `Bearer ${state.apiKey}` },
      });

      if (resp.ok) {
        const data = await resp.json();
        if (data.session) {
          state.session = data.session;
          state.score = data.session.integrity_score;
          state.status = data.session.status === "active" ? "live" : "idle";
          console.log("[DeGhost] Session found:", data.session.code, "score:", state.score);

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

  // ── Ensure badge exists in DOM (re-inject if Meet removed it) ──
  function ensureBadgeExists() {
    if (document.getElementById("deghost-badge")) return true;
    if (!document.body) return false;

    console.log("[DeGhost] (Re)injecting badge into DOM...");
    injectFallbackStyles();
    const badge = createBadge();
    document.body.appendChild(badge);
    attachEventListeners(badge);
    console.log("[DeGhost] Badge injected successfully. Check bottom-right corner.");
    return true;
  }

  // ── Attach Event Listeners ──
  function attachEventListeners(badge) {
    const pill = document.getElementById("dg-pill");
    const close = document.getElementById("dg-close");
    const joinBtn = document.getElementById("dg-join-btn");
    const dashboardLink = document.getElementById("dg-open-dashboard");

    if (pill) {
      pill.addEventListener("click", () => {
        state.expanded = true;
        badge.classList.add("expanded");
      });
    }

    if (close) {
      close.addEventListener("click", () => {
        state.expanded = false;
        badge.classList.remove("expanded");
      });
    }

    if (joinBtn) {
      joinBtn.addEventListener("click", () => {
        const input = document.getElementById("dg-code-input");
        if (input && input.value) joinSession(input.value);
      });
    }

    if (dashboardLink) {
      dashboardLink.addEventListener("click", (e) => {
        e.preventDefault();
        const url = state.session
          ? `${state.apiUrl}/web/sessions/${state.session.id}`
          : `${state.apiUrl}/web/overview`;
        window.open(url, "_blank");
      });
    }
  }

  // ── MutationObserver: re-inject badge if Meet's SPA removes it ──
  function startBadgeWatcher() {
    const observer = new MutationObserver(() => {
      if (!document.getElementById("deghost-badge") && document.body) {
        console.log("[DeGhost] Badge was removed from DOM, re-injecting...");
        ensureBadgeExists();
        updateUI();
      }
    });

    observer.observe(document.documentElement, {
      childList: true,
      subtree: true,
    });
    console.log("[DeGhost] MutationObserver watching for badge removal.");
  }

  // ── Initialize ──
  async function init() {
    console.log("[DeGhost] Initializing on", state.platform, "...");

    // Inject fallback CSS (in case badge.css didn't load)
    injectFallbackStyles();

    // Create and append badge
    const badge = createBadge();
    document.body.appendChild(badge);
    attachEventListeners(badge);
    console.log("[DeGhost] Badge appended to document.body");

    // Load settings from extension storage
    try {
      const settings = await chrome.storage.sync.get(["apiUrl", "apiKey"]);
      state.apiUrl = settings.apiUrl || "https://deghost-mvp.onrender.com";
      state.apiKey = settings.apiKey || "";
      console.log("[DeGhost] Settings loaded. API URL:", state.apiUrl, "Key:", state.apiKey ? "(set)" : "(empty)");
    } catch (e) {
      console.warn("[DeGhost] Could not load settings:", e.message);
      state.apiUrl = "https://deghost-mvp.onrender.com";
    }

    // Start MutationObserver to keep badge alive
    startBadgeWatcher();

    // Start polling
    updateUI();
    if (state.apiKey) {
      fetchSessionData();
      state.pollInterval = setInterval(fetchSessionData, 5000);
      console.log("[DeGhost] API polling started (every 5s).");
    } else {
      console.log("[DeGhost] No API key — badge visible but not polling.");
    }

    // Notify background
    try {
      chrome.runtime.sendMessage({
        type: "PLATFORM_DETECTED",
        platform: state.platform,
        url: location.href,
      });
    } catch (e) { /* not in extension context */ }

    console.log("[DeGhost] Integrity badge loaded. Platform:", state.platform);
  }

  // ── Start (with retries for SPA) ──
  function tryInit() {
    if (document.body) {
      init();
    } else {
      console.log("[DeGhost] document.body not ready, retrying in 500ms...");
      setTimeout(tryInit, 500);
    }
  }

  // Initial attempt
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", tryInit);
  } else {
    tryInit();
  }

  // Additional retry after 3s (handles Meet's delayed SPA transition after "Join now")
  setTimeout(() => {
    if (!document.getElementById("deghost-badge")) {
      console.log("[DeGhost] Badge missing after 3s, retrying init...");
      tryInit();
    }
  }, 3000);

  // Additional retry after 6s (handles slow network / Meet rendering)
  setTimeout(() => {
    if (!document.getElementById("deghost-badge")) {
      console.log("[DeGhost] Badge missing after 6s, retrying init...");
      tryInit();
    }
  }, 6000);

})();
