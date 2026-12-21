document.addEventListener("DOMContentLoaded", () => {
  const box = document.getElementById("message");
  const counter = document.getElementById("counter");
  if (box && counter) {
    const update = () => counter.textContent = `${box.value.length} / 5000`;
    box.addEventListener("input", update);
    update();

    document.querySelectorAll("[data-sample]").forEach((btn) => {
      btn.addEventListener("click", () => {
        box.value = btn.getAttribute("data-sample") || "";
        update();
        box.focus();
      });
    });
  }

  const urlInput = document.getElementById("url_input");
  if (urlInput) {
    document.querySelectorAll("[data-url-sample]").forEach((btn) => {
      btn.addEventListener("click", () => {
        urlInput.value = btn.getAttribute("data-url-sample") || "";
        urlInput.focus();
      });
    });
  }

  const tabs = document.querySelectorAll(".mode-tab");
  tabs.forEach((tab) => {
    tab.addEventListener("click", () => {
      tabs.forEach((t) => t.classList.remove("active"));
      tab.classList.add("active");
      const targetId = tab.getAttribute("data-tab");
      ["text-tab", "doc-tab", "url-tab", "voice-tab"].forEach((id) => {
        const el = document.getElementById(id);
        if (el) el.classList.toggle("d-none", id !== targetId);
      });
    });
  });

  const voiceBox = document.getElementById("voice_transcript");
  const voiceBtn = document.getElementById("btn-voice-record");
  if (voiceBox) {
    document.querySelectorAll("[data-voice-sample]").forEach((btn) => {
      btn.addEventListener("click", () => {
        voiceBox.value = btn.getAttribute("data-voice-sample") || "";
        voiceBox.focus();
      });
    });
  }
  if (voiceBtn && voiceBox) {
    const SpeechRec = window.SpeechRecognition || window.webkitSpeechRecognition;
    if (!SpeechRec) {
      voiceBtn.textContent = "🎤 Mic unsupported (paste text)";
      voiceBtn.disabled = true;
    } else {
      const rec = new SpeechRec();
      rec.continuous = false;
      rec.interimResults = false;
      rec.onresult = (ev) => {
        const text = ev.results[0][0].transcript;
        voiceBox.value = (voiceBox.value ? voiceBox.value + " " : "") + text;
      };
      rec.onend = () => { voiceBtn.textContent = "🎤 Start Live Dictation"; };
      voiceBtn.addEventListener("click", () => {
        voiceBtn.textContent = "🔴 Listening...";
        rec.start();
      });
    }
  }

  const copyBtn = document.getElementById("copy-family-alert");
  if (copyBtn && navigator.clipboard) {
    copyBtn.addEventListener("click", async () => {
      const msg = copyBtn.getAttribute("data-alert") || "";
      await navigator.clipboard.writeText(msg);
      copyBtn.textContent = "✅ Copied Alert!";
      setTimeout(() => { copyBtn.textContent = "📋 Copy Family Alert"; }, 2500);
    });
  }
});
