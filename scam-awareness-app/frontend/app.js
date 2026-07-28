const API_BASE = ""; // same origin (served by Express)

// ---------- Navigation ----------
const navButtons = document.querySelectorAll(".nav-btn");
const pages = document.querySelectorAll(".page");

function goToPage(pageId) {
  pages.forEach((p) => p.classList.remove("active"));
  navButtons.forEach((b) => b.classList.remove("active"));

  document.getElementById(`page-${pageId}`).classList.add("active");
  document.querySelectorAll(`.nav-btn[data-page="${pageId}"]`).forEach((b) => b.classList.add("active"));

  // Lazy-load content the first time a page is visited
  if (pageId === "scam-types" && !loaded.scamTypes) loadScamTypes();
  if (pageId === "safety-tips" && !loaded.safetyTips) loadSafetyTips();
  if (pageId === "alerts" && !loaded.alerts) loadAlerts();
}

document.querySelectorAll("[data-page]").forEach((el) => {
  el.addEventListener("click", () => goToPage(el.dataset.page));
});

const loaded = { scamTypes: false, safetyTips: false, alerts: false, emergency: false };

// ---------- Home: Emergency contacts ----------
async function loadEmergencyContacts() {
  try {
    const res = await fetch(`${API_BASE}/api/emergency-contacts`);
    const data = await res.json();
    const container = document.getElementById("emergency-list");
    container.innerHTML = data
      .map(
        (c) => `
      <div class="emergency-item">
        <span>${escapeHtml(c.name)}</span>
        <strong>${escapeHtml(c.contact)}</strong>
      </div>`
      )
      .join("");
    loaded.emergency = true;
  } catch (err) {
    document.getElementById("emergency-list").textContent = "Could not load emergency contacts.";
  }
}

// ---------- Scam Types ----------
async function loadScamTypes() {
  const container = document.getElementById("scam-types-list");
  try {
    const res = await fetch(`${API_BASE}/api/scam-types`);
    const data = await res.json();
    container.innerHTML = data
      .map(
        (s) => `
      <div class="scam-card">
        <h3>${s.icon} ${escapeHtml(s.name)}</h3>
        <p class="summary">${escapeHtml(s.summary)}</p>
        <details>
          <summary>How it works</summary>
          <p>${escapeHtml(s.howItWorks)}</p>
        </details>
        <details>
          <summary>Examples</summary>
          <ul>${s.examples.map((e) => `<li>${escapeHtml(e)}</li>`).join("")}</ul>
        </details>
        <details>
          <summary>Prevention</summary>
          <ul>${s.prevention.map((p) => `<li>${escapeHtml(p)}</li>`).join("")}</ul>
        </details>
      </div>`
      )
      .join("");
    loaded.scamTypes = true;
  } catch (err) {
    container.textContent = "Could not load scam types. Is the backend running?";
  }
}

// ---------- Safety Tips ----------
async function loadSafetyTips() {
  const container = document.getElementById("safety-tips-list");
  try {
    const res = await fetch(`${API_BASE}/api/safety-tips`);
    const data = await res.json();
    container.innerHTML = data
      .map(
        (group) => `
      <div class="tip-card">
        <h3>${escapeHtml(group.category)}</h3>
        <ul>${group.tips.map((t) => `<li>${escapeHtml(t)}</li>`).join("")}</ul>
      </div>`
      )
      .join("");
    loaded.safetyTips = true;
  } catch (err) {
    container.textContent = "Could not load safety tips. Is the backend running?";
  }
}

// ---------- Latest Alerts ----------
async function loadAlerts() {
  const container = document.getElementById("alerts-list");
  try {
    const res = await fetch(`${API_BASE}/api/alerts`);
    const data = await res.json();
    container.innerHTML = data
      .map(
        (a) => `
      <div class="alert-card ${a.severity}">
        <div class="alert-header">
          <h3>${escapeHtml(a.title)}</h3>
          <span class="alert-date">${escapeHtml(a.date)} · ${escapeHtml(a.severity)} severity</span>
        </div>
        <p>${escapeHtml(a.description)}</p>
      </div>`
      )
      .join("");
    loaded.alerts = true;
  } catch (err) {
    container.textContent = "Could not load alerts. Is the backend running?";
  }
}

// ---------- Scam Checker ----------
const checkerForm = document.getElementById("checker-form");
checkerForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const input = document.getElementById("checker-input").value;
  const inputType = document.getElementById("input-type").value;
  const resultBox = document.getElementById("checker-result");

  resultBox.classList.remove("hidden", "safe", "suspicious", "danger", "error");
  resultBox.innerHTML = "Analysing...";

  try {
    const res = await fetch(`${API_BASE}/api/scam-checker`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ input, inputType })
    });
    const data = await res.json();

    if (!res.ok) {
      resultBox.classList.add("error");
      resultBox.innerHTML = `<h3>Error</h3><p>${escapeHtml(data.error || "Something went wrong.")}</p>`;
      return;
    }

    let cssClass = "safe";
    let badgeLabel = "✅ Likely Safe";
    if (data.verdict === "Suspicious") {
      cssClass = "suspicious";
      badgeLabel = "⚠️ Suspicious";
    } else if (data.verdict === "Highly Suspicious") {
      cssClass = "danger";
      badgeLabel = "🚨 Highly Suspicious";
    }

    resultBox.classList.add(cssClass);
    resultBox.innerHTML = `
      <span class="badge ${cssClass}">${badgeLabel}</span>
      <h3>Analysis Result (score: ${data.score})</h3>
      <p><strong>Findings:</strong></p>
      <ul>${data.reasons.map((r) => `<li>${escapeHtml(r)}</li>`).join("")}</ul>
      <p><strong>Recommendations:</strong></p>
      <ul>${data.recommendations.map((r) => `<li>${escapeHtml(r)}</li>`).join("")}</ul>
    `;
  } catch (err) {
    resultBox.classList.add("error");
    resultBox.innerHTML = "<h3>Error</h3><p>Could not reach the backend. Make sure the server is running.</p>";
  }
});

// ---------- Report Scam ----------
const reportForm = document.getElementById("report-form");
reportForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const resultBox = document.getElementById("report-result");

  const payload = {
    scamType: document.getElementById("report-scamType").value,
    description: document.getElementById("report-description").value,
    contactInfo: document.getElementById("report-contact").value,
    dateOccurred: document.getElementById("report-date").value,
    reporterName: document.getElementById("report-name").value
  };

  resultBox.classList.remove("hidden", "success", "error");
  resultBox.innerHTML = "Submitting...";

  try {
    const res = await fetch(`${API_BASE}/api/report`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    });
    const data = await res.json();

    if (!res.ok) {
      resultBox.classList.add("error");
      resultBox.innerHTML = `<h3>Error</h3><p>${escapeHtml(data.error || "Something went wrong.")}</p>`;
      return;
    }

    resultBox.classList.add("success");
    resultBox.innerHTML = `<h3>✅ Report Submitted</h3><p>${escapeHtml(data.message)}</p>`;
    reportForm.reset();
  } catch (err) {
    resultBox.classList.add("error");
    resultBox.innerHTML = "<h3>Error</h3><p>Could not reach the backend. Make sure the server is running.</p>";
  }
});

// ---------- Utility ----------
function escapeHtml(str) {
  if (str === null || str === undefined) return "";
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");
}

// ---------- Init ----------
loadEmergencyContacts();
