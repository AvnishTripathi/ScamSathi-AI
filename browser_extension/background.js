const API_BASE = "http://127.0.0.1:5000";

chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({
    id: "scamsathi-check-selection",
    title: "Check selected text with ScamSathi AI",
    contexts: ["selection"]
  });
  chrome.contextMenus.create({
    id: "scamsathi-check-link",
    title: "Check link safety with ScamSathi AI",
    contexts: ["link"]
  });
});

chrome.contextMenus.onClicked.addListener(async (info) => {
  if (info.menuItemId === "scamsathi-check-selection" && info.selectionText) {
    await fetch(`${API_BASE}/api/analyze`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ message: info.selectionText.slice(0, 5000), language: "English" })
    }).catch(() => {});
    chrome.tabs.create({ url: `${API_BASE}/history` });
  } else if (info.menuItemId === "scamsathi-check-link" && info.linkUrl) {
    await fetch(`${API_BASE}/api/check-url`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: info.linkUrl, language: "English" })
    }).catch(() => {});
    chrome.tabs.create({ url: `${API_BASE}/history` });
  }
});
