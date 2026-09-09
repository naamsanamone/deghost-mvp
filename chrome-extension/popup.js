/**
 * DeGhost Popup Script
 * Manages settings and displays active session status.
 */

document.addEventListener("DOMContentLoaded", async () => {
  const apiUrlInput = document.getElementById("api-url");
  const apiKeyInput = document.getElementById("api-key");
  const saveBtn = document.getElementById("save-btn");
  const dashboardBtn = document.getElementById("dashboard-btn");
  const statusDot = document.getElementById("status-dot");
  const statusText = document.getElementById("status-text");
  const sessionCard = document.getElementById("session-card");
  const sessionCode = document.getElementById("session-code");
  const sessionScore = document.getElementById("session-score");
  const sessionMeta = document.getElementById("session-meta");
  const messageEl = document.getElementById("message");

  // Load saved settings
  const settings = await chrome.storage.sync.get(["apiUrl", "apiKey"]);
  apiUrlInput.value = settings.apiUrl || "https://deghost-mvp.onrender.com";
  apiKeyInput.value = settings.apiKey || "";

  // Show message
  function showMessage(text, type = "success") {
    messageEl.textContent = text;
    messageEl.className = `message ${type}`;
    messageEl.style.display = "block";
    setTimeout(() => { messageEl.style.display = "none"; }, 3000);
  }

  // Update status
  function setStatus(status, text) {
    statusDot.className = `status-dot ${status}`;
    statusText.textContent = text;
  }

  // Score color class
  function scoreClass(score) {
    if (score >= 80) return "green";
    if (score >= 50) return "yellow";
    return "red";
  }

  // Check for active session
  async function checkSession() {
    const settings = await chrome.storage.sync.get(["apiUrl", "apiKey"]);
    if (!settings.apiKey) {
      setStatus("idle", "No API key — configure below");
      sessionCard.style.display = "none";
      return;
    }

    setStatus("idle", "Connecting…");

    try {
      const response = await chrome.runtime.sendMessage({ type: "GET_ACTIVE_SESSION" });
      if (response.error) {
        setStatus("error", response.error);
        sessionCard.style.display = "none";
        return;
      }

      if (response.session) {
        const s = response.session;
        setStatus("live", `Monitoring · ${s.detected_platform || "Active"}`);
        sessionCard.style.display = "block";
        sessionCode.textContent = s.code || "——";
        const score = s.integrity_score !== null ? s.integrity_score : 100;
        sessionScore.textContent = score + "%";
        sessionScore.className = `score-badge ${scoreClass(score)}`;
        sessionMeta.textContent = `${s.candidate_name || "Unknown"} · ${s.position || "N/A"}`;
      } else {
        setStatus("idle", "No active session");
        sessionCard.style.display = "none";
      }
    } catch (e) {
      setStatus("error", "Connection failed");
      sessionCard.style.display = "none";
    }
  }

  // Save settings
  saveBtn.addEventListener("click", async () => {
    const apiUrl = apiUrlInput.value.trim().replace(/\/+$/, "");
    const apiKey = apiKeyInput.value.trim();

    await chrome.storage.sync.set({ apiUrl, apiKey });
    showMessage("Settings saved!");

    // Re-check session with new settings
    setTimeout(checkSession, 500);
  });

  // Open dashboard
  dashboardBtn.addEventListener("click", async () => {
    const settings = await chrome.storage.sync.get(["apiUrl"]);
    const url = settings.apiUrl || "https://deghost-mvp.onrender.com";
    chrome.tabs.create({ url: `${url}/web/overview` });
  });

  // Initial check
  checkSession();
});
