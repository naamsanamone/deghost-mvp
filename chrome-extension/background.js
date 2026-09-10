/**
 * DeGhost Background Service Worker
 * Handles extension-level events, manages API key storage,
 * and coordinates between content scripts and popup.
 */

// ── Default Settings ──
const DEFAULTS = {
  apiUrl: "https://deghost-mvp.onrender.com",
  apiKey: "",
  pollIntervalMs: 5000,
};

// ── Install / Update ──
chrome.runtime.onInstalled.addListener((details) => {
  if (details.reason === "install") {
    chrome.storage.sync.set(DEFAULTS);
    console.log("[DeGhost] Extension installed — configure API key in popup");
  }
});

// ── Message Handler ──
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  switch (message.type) {
    case "PLATFORM_DETECTED":
      // Content script detected a video call platform
      console.log(`[DeGhost] Platform: ${message.platform} at ${message.url}`);
      // Update badge icon to indicate active monitoring
      chrome.action.setBadgeText({ text: "●", tabId: sender.tab?.id });
      chrome.action.setBadgeBackgroundColor({ color: "#2D5016", tabId: sender.tab?.id });
      sendResponse({ status: "ok" });
      break;

    case "GET_SETTINGS":
      chrome.storage.sync.get(["apiUrl", "apiKey"], (settings) => {
        sendResponse(settings);
      });
      return true; // Keep channel open for async response

    case "SAVE_SETTINGS":
      chrome.storage.sync.set({
        apiUrl: message.apiUrl || DEFAULTS.apiUrl,
        apiKey: message.apiKey || "",
      }, () => {
        sendResponse({ status: "saved" });
      });
      return true;

    case "GET_ACTIVE_SESSION":
      // Proxy API call from popup
      chrome.storage.sync.get(["apiUrl", "apiKey"], async (settings) => {
        if (!settings.apiKey) {
          sendResponse({ error: "No API key configured" });
          return;
        }
        try {
          const resp = await fetch(`${settings.apiUrl}/api/v1/sessions/active`, {
            headers: { "Authorization": `Bearer ${settings.apiKey}` },
          });
          if (resp.ok) {
            const data = await resp.json();
            sendResponse(data);
          } else {
            sendResponse({ error: `API returned ${resp.status}` });
          }
        } catch (e) {
          sendResponse({ error: e.message });
        }
      });
      return true;

    default:
      sendResponse({ error: "Unknown message type" });
  }
});

// ── Tab Updated — Check if navigated to video call ──
chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status !== "complete" || !tab.url) return;

  const videoCallPatterns = [
    "meet.google.com",
    "zoom.us/j/",
    "zoom.us/wc/",
    "teams.microsoft.com",
    "teams.live.com",
  ];

  const isVideoCall = videoCallPatterns.some(p => tab.url.includes(p));

  if (isVideoCall) {
    chrome.action.setBadgeText({ text: "●", tabId });
    chrome.action.setBadgeBackgroundColor({ color: "#2D5016", tabId });

    // Programmatically inject content script as fallback for SPA routing.
    // Wait 2 seconds for the Meet SPA to finish rendering.
    setTimeout(() => {
      chrome.scripting.executeScript({
        target: { tabId },
        files: ["content.js"],
      }).catch((err) => {
        console.log("[DeGhost] Content script already loaded or blocked:", err.message);
      });
      chrome.scripting.insertCSS({
        target: { tabId },
        files: ["badge.css"],
      }).catch(() => {});
    }, 2000);
  } else {
    chrome.action.setBadgeText({ text: "", tabId });
  }
});
