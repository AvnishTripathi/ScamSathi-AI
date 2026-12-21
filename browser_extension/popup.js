const API_BASE = "http://127.0.0.1:5000";
const out = document.getElementById("out");
const msg = document.getElementById("msg");

function showResult(data) {
  out.style.display = "block";
  if (data.error) {
    out.textContent = data.error;
    return;
  }
  out.innerHTML = `<b>${data.risk_level} Risk (${data.risk_score}/100)</b><br>${data.category}<br><br>${data.summary}`;
}

document.getElementById("check-text").addEventListener("click", async () => {
  const res = await fetch(`${API_BASE}/api/analyze`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ message: msg.value, language: "English" })
  });
  showResult(await res.json());
});

document.getElementById("check-tab").addEventListener("click", async () => {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const res = await fetch(`${API_BASE}/api/check-url`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ url: tab?.url || "", language: "English" })
  });
  showResult(await res.json());
});
