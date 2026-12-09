const state = {
  incidents: [],
  health: null,
  activeTab: "overview",
};

const TAB_META = {
  overview: {
    title: "Command Overview",
    subtitle: "Real-time threat telemetry, inspection modules, and incident response",
  },
  phishing: {
    title: "Phishing Detector",
    subtitle: "Analyze suspicious emails, SMS, and social engineering lures",
  },
  url: {
    title: "URL Threat Inspector",
    subtitle: "Structural heuristics, VirusTotal telemetry, and AI risk scoring",
  },
  logs: {
    title: "Security Log Monitor",
    subtitle: "Detect brute force, SQL injection, exfiltration, and exploit probes",
  },
  incidents: {
    title: "Incident Management Console",
    subtitle: "Track, triage, update status, and resolve recorded security alerts",
  },
  assistant: {
    title: "AI Security Assistant",
    subtitle: "Interactive incident triage and practical defensive playbooks",
  },
};

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function severityClass(sev) {
  const s = String(sev || "low").toLowerCase();
  if (s === "critical") return "critical";
  if (s === "high") return "high";
  if (s === "medium") return "medium";
  return "low";
}

function formatDate(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return escapeHtml(iso);
  return d.toLocaleString();
}

function showToast(message, isError = false) {
  const container = document.getElementById("toast-container");
  const el = document.createElement("div");
  el.className = `toast${isError ? " error" : ""}`;
  el.textContent = message;
  container.appendChild(el);
  setTimeout(() => el.remove(), 3500);
}

async function apiFetch(url, options = {}) {
  const res = await fetch(url, {
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
    ...options,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.detail || `Request failed (${res.status})`);
  }
  return data;
}

/* --- Navigation --- */
function switchTab(tabId) {
  state.activeTab = tabId;
  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.tab === tabId);
  });
  document.querySelectorAll(".tab-panel").forEach((panel) => {
    panel.classList.toggle("active", panel.id === `tab-${tabId}`);
  });
  const meta = TAB_META[tabId] || TAB_META.overview;
  document.getElementById("page-title").textContent = meta.title;
  document.getElementById("page-subtitle").textContent = meta.subtitle;
  document.getElementById("sidebar").classList.remove("open");
}

/* --- Health & Incidents Sync --- */
async function loadHealth() {
  const dot = document.getElementById("backend-dot");
  const statusText = document.getElementById("backend-status-text");
  const pills = document.getElementById("integration-pills");

  try {
    const data = await apiFetch("/api/health");
    state.health = data;
    dot.className = "dot online";
    statusText.textContent = "Backend Online";

    const aiOk = data.integrations?.gemini;
    const dbSupa = data.integrations?.supabase;
    const vtOk = data.integrations?.virustotal;

    pills.innerHTML = `
      <span class="pill ${aiOk ? "ok" : ""}" title="AI Engine">${aiOk ? "AI: Gemini" : "AI: Heuristic"}</span>
      <span class="pill ${dbSupa ? "ok" : "ok"}" title="Storage Backend">${dbSupa ? "DB: Supabase" : "DB: SQLite"}</span>
      <span class="pill ${vtOk ? "ok" : ""}" title="VirusTotal">${vtOk ? "VT: Live" : "VT: Off"}</span>
    `;
  } catch (err) {
    dot.className = "dot offline";
    statusText.textContent = "Backend Offline";
    pills.innerHTML = `<span class="pill">Check Server</span>`;
  }
}

async function loadIncidents() {
  try {
    const data = await apiFetch("/api/incidents");
    state.incidents = data.incidents || [];
    renderOverview();
    renderIncidentsTable();
  } catch (err) {
    showToast(`Failed to load incidents: ${err.message}`, true);
  }
}

function renderOverview() {
  const total = state.incidents.length;
  const severe = state.incidents.filter((i) =>
    ["critical", "high"].includes(String(i.severity).toLowerCase())
  ).length;
  const open = state.incidents.filter((i) =>
    ["open", "investigating"].includes(String(i.status).toLowerCase())
  ).length;
  const resolved = state.incidents.filter(
    (i) => String(i.status).toLowerCase() === "resolved"
  ).length;

  document.getElementById("kpi-total").textContent = total;
  document.getElementById("kpi-severe").textContent = severe;
  document.getElementById("kpi-open").textContent = open;
  document.getElementById("kpi-resolved").textContent = resolved;
  document.getElementById("open-incident-badge").textContent = open;
  document.getElementById("dist-total-label").textContent = `${total} total`;

  const counts = { Critical: 0, High: 0, Medium: 0, Low: 0 };
  state.incidents.forEach((i) => {
    const key = ["Critical", "High", "Medium", "Low"].find(
      (k) => k.toLowerCase() === String(i.severity).toLowerCase()
    );
    if (key) counts[key] += 1;
  });

  const distEl = document.getElementById("severity-distribution");
  distEl.innerHTML = Object.entries(counts)
    .map(([sev, count]) => {
      const pct = total ? Math.round((count / total) * 100) : 0;
      return `
        <div class="dist-row">
          <div class="dist-meta">
            <span>${sev}</span>
            <span>${count} (${pct}%)</span>
          </div>
          <div class="bar-track">
            <div class="bar-fill ${sev.toLowerCase()}" style="width: ${pct}%"></div>
          </div>
        </div>
      `;
    })
    .join("");

  const recentEl = document.getElementById("overview-recent-incidents");
  if (!total) {
    recentEl.innerHTML = `<p class="empty-state">No incidents recorded yet. Run a scan or add a manual incident to get started.</p>`;
    return;
  }

  recentEl.innerHTML = state.incidents
    .slice(0, 5)
    .map(
      (inc) => `
      <div class="recent-item">
        <div class="recent-item-main">
          <div class="recent-item-title">
            <span class="badge badge-${severityClass(inc.severity)}">${escapeHtml(inc.severity)}</span>
            <strong>${escapeHtml(inc.category)}</strong>
            <span class="muted">• ${escapeHtml(inc.target)}</span>
          </div>
          <span class="muted">${escapeHtml(inc.summary)}</span>
        </div>
        <span class="badge badge-info">${escapeHtml(inc.status)}</span>
      </div>
    `
    )
    .join("");
}

function renderIncidentsTable() {
  const tbody = document.getElementById("incidents-tbody");
  const search = document.getElementById("incident-search").value.trim().toLowerCase();
  const sevFilter = document.getElementById("incident-severity-filter").value;
  const statusFilter = document.getElementById("incident-status-filter").value;

  const filtered = state.incidents.filter((inc) => {
    if (sevFilter && inc.severity !== sevFilter) return false;
    if (statusFilter && inc.status !== statusFilter) return false;
    if (search) {
      const blob = `${inc.category} ${inc.target} ${inc.summary}`.toLowerCase();
      if (!blob.includes(search)) return false;
    }
    return true;
  });

  if (!filtered.length) {
    tbody.innerHTML = `<tr><td colspan="7" class="empty-cell">No matching incidents found.</td></tr>`;
    return;
  }

  tbody.innerHTML = filtered
    .map((inc) => {
      const statuses = ["Open", "Investigating", "Resolved", "False Positive"];
      const options = statuses
        .map(
          (s) =>
            `<option value="${s}" ${inc.status === s ? "selected" : ""}>${s}</option>`
        )
        .join("");

      return `
        <tr>
          <td><span class="badge badge-${severityClass(inc.severity)}">${escapeHtml(inc.severity)}</span></td>
          <td>${escapeHtml(inc.category)}</td>
          <td class="target-cell">${escapeHtml(inc.target)}</td>
          <td>
            <div>${escapeHtml(inc.summary)}</div>
            ${inc.recommendation ? `<div class="rec-note">Mitigation: ${escapeHtml(inc.recommendation)}</div>` : ""}
          </td>
          <td>
            <select class="status-select" data-incident-id="${escapeHtml(inc.id)}" aria-label="Incident status">
              ${options}
            </select>
          </td>
          <td class="muted">${formatDate(inc.created_at)}</td>
          <td>
            <button class="btn btn-danger btn-sm delete-incident-btn" data-incident-id="${escapeHtml(inc.id)}">Delete</button>
          </td>
        </tr>
      `;
    })
    .join("");
}

/* --- 1. Phishing Detector --- */
async function handlePhishingSubmit(e) {
  e.preventDefault();
  const text = document.getElementById("phishing-input").value.trim();
  if (!text) {
    showToast("Please paste a message to analyze.", true);
    return;
  }

  const btn = document.getElementById("phishing-submit-btn");
  const resultEl = document.getElementById("phishing-result");
  const modeTag = document.getElementById("phishing-mode-tag");

  btn.disabled = true;
  btn.textContent = "Analyzing...";
  resultEl.innerHTML = `<p class="empty-state">Running phishing detection...</p>`;

  try {
    const data = await apiFetch("/api/analyze-phishing", {
      method: "POST",
      body: JSON.stringify({ text }),
    });

    modeTag.textContent = data.analysisMode === "gemini-ai" ? "Gemini 2.5 Flash" : "Local Heuristic Engine";
    const isDanger = Boolean(data.isPhishing);
    const sevClass = severityClass(data.severity);
    const indicators = Array.isArray(data.indicators) ? data.indicators : [];

    resultEl.innerHTML = `
      <div class="result-block">
        <div class="verdict-banner ${isDanger ? "danger" : "safe"}">
          <div>
            <strong>${isDanger ? "PHISHING THREAT DETECTED" : "NO PHISHING DETECTED"}</strong>
            <div class="muted">Confidence: ${Number(data.confidence || 0)}%</div>
          </div>
          <span class="badge badge-${sevClass}">${escapeHtml(data.severity)}</span>
        </div>

        <div class="detail-section">
          <h4>Detected Indicators</h4>
          <ul class="indicator-list">
            ${indicators.map((ind) => `<li>${escapeHtml(ind)}</li>`).join("")}
          </ul>
        </div>

        <div class="detail-section">
          <h4>Explanation</h4>
          <p>${escapeHtml(data.explanation)}</p>
        </div>

        <div class="detail-section">
          <h4>Recommended Action</h4>
          <p>${escapeHtml(data.recommendation)}</p>
        </div>

        ${data.incidentRecorded ? `<span class="badge badge-info">Auto-logged to Incident Console</span>` : ""}
      </div>
    `;

    if (data.incidentRecorded) {
      await loadIncidents();
      showToast("Phishing threat recorded in Incident Console.");
    }
  } catch (err) {
    resultEl.innerHTML = `<p class="empty-state">${escapeHtml(err.message)}</p>`;
    showToast(err.message, true);
  } finally {
    btn.disabled = false;
    btn.textContent = "Analyze Message";
  }
}

/* --- 2. URL Inspector --- */
async function handleUrlSubmit(e) {
  e.preventDefault();
  const url = document.getElementById("url-input").value.trim();
  if (!url) {
    showToast("Please enter a URL to inspect.", true);
    return;
  }

  const btn = document.getElementById("url-submit-btn");
  const resultEl = document.getElementById("url-result");
  const modeTag = document.getElementById("url-mode-tag");

  btn.disabled = true;
  btn.textContent = "Inspecting...";
  resultEl.innerHTML = `<p class="empty-state">Checking heuristics and threat telemetry...</p>`;

  try {
    const data = await apiFetch("/api/analyze-url", {
      method: "POST",
      body: JSON.stringify({ url }),
    });

    modeTag.textContent = data.analysisMode === "gemini-ai" ? "Gemini 2.5 Flash" : "Local Heuristic Engine";
    const score = Math.max(0, Math.min(100, Number(data.riskScore || 0)));
    const sevClass = severityClass(data.riskLevel);
    const heuristics = Array.isArray(data.heuristics) ? data.heuristics : [];
    const vt = data.vtStats;

    resultEl.innerHTML = `
      <div class="result-block">
        <div class="verdict-banner ${["critical", "high"].includes(sevClass) ? "danger" : "safe"}">
          <div>
            <strong>Risk Score: ${score} / 100</strong>
            <div class="muted">${escapeHtml(url)}</div>
          </div>
          <span class="badge badge-${sevClass}">${escapeHtml(data.riskLevel)}</span>
        </div>

        <div class="score-meter">
          <span class="muted">0</span>
          <div class="score-track">
            <div class="score-fill bar-fill ${sevClass}" style="width: ${score}%"></div>
          </div>
          <span class="muted">100</span>
        </div>

        <div class="detail-section">
          <h4>Structural Heuristics</h4>
          <ul class="indicator-list">
            ${
              heuristics.length
                ? heuristics.map((h) => `<li>${escapeHtml(h)}</li>`).join("")
                : `<li>No structural anomalies detected.</li>`
            }
          </ul>
        </div>

        ${
          vt
            ? `
          <div class="detail-section">
            <h4>VirusTotal Engine Breakdown</h4>
            <div class="vt-grid">
              <div class="vt-stat"><strong>${vt.malicious ?? 0}</strong><span>Malicious</span></div>
              <div class="vt-stat"><strong>${vt.suspicious ?? 0}</strong><span>Suspicious</span></div>
              <div class="vt-stat"><strong>${vt.harmless ?? 0}</strong><span>Harmless</span></div>
              <div class="vt-stat"><strong>${vt.undetected ?? 0}</strong><span>Undetected</span></div>
            </div>
          </div>
        `
            : ""
        }

        <div class="detail-section">
          <h4>Assessment</h4>
          <p>${escapeHtml(data.explanation)}</p>
        </div>

        <div class="detail-section">
          <h4>Recommendation</h4>
          <p>${escapeHtml(data.recommendation)}</p>
        </div>

        ${data.incidentRecorded ? `<span class="badge badge-info">Auto-logged to Incident Console</span>` : ""}
      </div>
    `;

    if (data.incidentRecorded) {
      await loadIncidents();
      showToast("Suspicious URL logged to Incident Console.");
    }
  } catch (err) {
    resultEl.innerHTML = `<p class="empty-state">${escapeHtml(err.message)}</p>`;
    showToast(err.message, true);
  } finally {
    btn.disabled = false;
    btn.textContent = "Inspect URL";
  }
}

/* --- 3. Log Monitor --- */
async function handleLogsSubmit(e) {
  e.preventDefault();
  const logs = document.getElementById("logs-input").value;
  if (!logs.trim()) {
    showToast("Please paste or upload logs to scan.", true);
    return;
  }

  const btn = document.getElementById("logs-submit-btn");
  const resultEl = document.getElementById("logs-result");
  const tag = document.getElementById("logs-summary-tag");

  btn.disabled = true;
  btn.textContent = "Scanning...";

  try {
    const data = await apiFetch("/api/analyze-logs", {
      method: "POST",
      body: JSON.stringify({ logs }),
    });

    const alerts = data.alerts || [];
    tag.textContent = `${data.totalAlerts} alert(s) across ${data.linesScanned ?? "?"} line(s)`;

    if (!alerts.length) {
      resultEl.innerHTML = `<p class="empty-state">Scan complete: 0 malicious patterns detected across ${data.linesScanned ?? 0} log line(s).</p>`;
      return;
    }

    resultEl.innerHTML = `
      <div class="result-block">
        ${alerts
          .map(
            (a) => `
          <div class="alert-card ${severityClass(a.severity)}">
            <div class="alert-head">
              <strong>Line ${a.lineNum}: ${escapeHtml(a.type)}</strong>
              <span class="badge badge-${severityClass(a.severity)}">${escapeHtml(a.severity)}</span>
            </div>
            <div class="muted">${escapeHtml(a.detail)}</div>
            <pre class="code-snippet">${escapeHtml(a.raw)}</pre>
          </div>
        `
          )
          .join("")}
      </div>
    `;

    await loadIncidents();
    showToast(`Detected ${alerts.length} log anomaly alert(s).`);
  } catch (err) {
    resultEl.innerHTML = `<p class="empty-state">${escapeHtml(err.message)}</p>`;
    showToast(err.message, true);
  } finally {
    btn.disabled = false;
    btn.textContent = "Scan Logs";
  }
}

/* --- 4. AI Security Assistant --- */
function formatAssistantMarkdown(text) {
  let safe = escapeHtml(text);
  safe = safe.replace(/`([^`]+)`/g, "<code>$1</code>");
  safe = safe.replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
  const lines = safe.split("\n");
  let html = "";
  let inList = false;

  for (const line of lines) {
    const trimmed = line.trim();
    if (/^(-|\*|\d+\.)\s+/.test(trimmed)) {
      if (!inList) {
        html += "<ul>";
        inList = true;
      }
      html += `<li>${trimmed.replace(/^(-|\*|\d+\.)\s+/, "")}</li>`;
    } else {
      if (inList) {
        html += "</ul>";
        inList = false;
      }
      if (trimmed) {
        html += `<p>${trimmed}</p>`;
      }
    }
  }
  if (inList) html += "</ul>";
  return html;
}

function appendChatMessage(role, content, isHtml = false) {
  const feed = document.getElementById("chat-feed");
  const wrapper = document.createElement("div");
  wrapper.className = `chat-msg ${role}`;
  const bubble = document.createElement("div");
  bubble.className = "chat-bubble";
  if (isHtml) {
    bubble.innerHTML = content;
  } else {
    bubble.textContent = content;
  }
  wrapper.appendChild(bubble);
  feed.appendChild(wrapper);
  feed.scrollTop = feed.scrollHeight;
}

async function sendAssistantMessage(message) {
  const trimmed = message.trim();
  if (!trimmed) return;

  const input = document.getElementById("assistant-input");
  const btn = document.getElementById("assistant-submit-btn");
  input.value = "";
  appendChatMessage("user", trimmed);

  btn.disabled = true;
  btn.textContent = "Thinking...";

  try {
    const data = await apiFetch("/api/assistant", {
      method: "POST",
      body: JSON.stringify({
        message: trimmed,
        recent_incidents: state.incidents.slice(0, 8),
      }),
    });
    const modeLabel = data.analysisMode === "gemini-ai" ? "Gemini 2.5 Flash" : "Local Playbook";
    appendChatMessage(
      "assistant",
      `<strong>FIREWALL Assistant <span class="muted">(${modeLabel})</span></strong>${formatAssistantMarkdown(data.reply)}`,
      true
    );
  } catch (err) {
    appendChatMessage("assistant", `Error: ${err.message}`);
    showToast(err.message, true);
  } finally {
    btn.disabled = false;
    btn.textContent = "Send";
  }
}

/* --- Event Bindings --- */
document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });

  document.querySelectorAll("[data-jump]").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.jump));
  });

  document.getElementById("mobile-menu-btn").addEventListener("click", () => {
    document.getElementById("sidebar").classList.toggle("open");
  });

  document.getElementById("refresh-all-btn").addEventListener("click", async () => {
    await Promise.all([loadHealth(), loadIncidents()]);
    showToast("Telemetry synchronized.");
  });

  // Phishing bindings
  document.getElementById("phishing-form").addEventListener("submit", handlePhishingSubmit);
  document.getElementById("clear-phishing-btn").addEventListener("click", () => {
    document.getElementById("phishing-input").value = "";
  });
  document.getElementById("sample-phishing-btn").addEventListener("click", () => {
    document.getElementById("phishing-input").value =
      "Dear Customer,\n\nURGENT ACTION REQUIRED: Your corporate bank account has been temporarily suspended due to unauthorized login attempts. Verify your account password and OTP within 24 hours at http://198.51.100.77/bank/kyc-verify or your account will be permanently locked.\n\nSecurity Team";
  });
  document.getElementById("sample-safe-email-btn").addEventListener("click", () => {
    document.getElementById("phishing-input").value =
      "Hi team,\n\nJust a quick reminder that our weekly engineering sync is scheduled for Thursday at 10:00 AM. Let me know if you have items to add to the agenda.\n\nBest,\nAlex";
  });

  // URL bindings
  document.getElementById("url-form").addEventListener("submit", handleUrlSubmit);
  document.querySelectorAll(".url-sample").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.getElementById("url-input").value = btn.dataset.url;
    });
  });

  // Logs bindings
  document.getElementById("logs-form").addEventListener("submit", handleLogsSubmit);
  document.getElementById("clear-logs-btn").addEventListener("click", () => {
    document.getElementById("logs-input").value = "";
  });
  document.getElementById("sample-logs-btn").addEventListener("click", () => {
    document.getElementById("logs-input").value = [
      "Dec 08 09:12:01 web-01 sshd[4412]: Failed password for invalid user admin from 203.0.113.55 port 51234 ssh2",
      "Dec 08 09:12:04 web-01 sshd[4412]: Failed password for invalid user admin from 203.0.113.55 port 51235 ssh2",
      "Dec 08 09:12:07 web-01 sshd[4412]: Failed password for invalid user admin from 203.0.113.55 port 51236 ssh2",
      'Dec 08 09:14:22 web-01 nginx: 198.51.100.22 "GET /login?user=admin\' OR \'1\'=\'1 HTTP/1.1" 200',
      "Dec 08 09:16:05 db-01 audit: Large data export initiated by svc_backup to external endpoint",
      'Dec 08 09:18:10 web-01 nginx: 192.0.2.99 "GET /download?file=../../etc/passwd HTTP/1.1" 403',
    ].join("\n");
  });
  document.getElementById("log-file-input").addEventListener("change", (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      document.getElementById("logs-input").value = String(reader.result || "");
      showToast(`Loaded ${file.name}`);
    };
    reader.readAsText(file);
  });

  // Incident filters & actions
  document.getElementById("incident-search").addEventListener("input", renderIncidentsTable);
  document.getElementById("incident-severity-filter").addEventListener("change", renderIncidentsTable);
  document.getElementById("incident-status-filter").addEventListener("change", renderIncidentsTable);

  document.getElementById("incidents-tbody").addEventListener("change", async (e) => {
    const select = e.target.closest(".status-select");
    if (!select) return;
    const id = select.dataset.incidentId;
    try {
      await apiFetch(`/api/incidents/${encodeURIComponent(id)}`, {
        method: "PATCH",
        body: JSON.stringify({ status: select.value }),
      });
      await loadIncidents();
      showToast("Incident status updated.");
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById("incidents-tbody").addEventListener("click", async (e) => {
    const btn = e.target.closest(".delete-incident-btn");
    if (!btn) return;
    const id = btn.dataset.incidentId;
    try {
      await apiFetch(`/api/incidents/${encodeURIComponent(id)}`, { method: "DELETE" });
      await loadIncidents();
      showToast("Incident deleted.");
    } catch (err) {
      showToast(err.message, true);
    }
  });

  // Modal bindings
  const modal = document.getElementById("incident-modal");
  const closeModal = () => modal.classList.add("hidden");
  document.getElementById("open-new-incident-modal").addEventListener("click", () => modal.classList.remove("hidden"));
  document.getElementById("close-modal-btn").addEventListener("click", closeModal);
  document.getElementById("cancel-modal-btn").addEventListener("click", closeModal);

  document.getElementById("new-incident-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const payload = {
      category: document.getElementById("new-inc-category").value,
      severity: document.getElementById("new-inc-severity").value,
      target: document.getElementById("new-inc-target").value.trim(),
      summary: document.getElementById("new-inc-summary").value.trim(),
      recommendation: document.getElementById("new-inc-rec").value.trim(),
    };
    try {
      await apiFetch("/api/incidents", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      e.target.reset();
      closeModal();
      await loadIncidents();
      showToast("New incident recorded.");
    } catch (err) {
      showToast(err.message, true);
    }
  });

  // Assistant bindings
  document.getElementById("assistant-form").addEventListener("submit", (e) => {
    e.preventDefault();
    sendAssistantMessage(document.getElementById("assistant-input").value);
  });

  document.querySelectorAll(".chip").forEach((chip) => {
    chip.addEventListener("click", () => sendAssistantMessage(chip.dataset.prompt));
  });

  document.getElementById("clear-chat-btn").addEventListener("click", () => {
    document.getElementById("chat-feed").innerHTML = `
      <div class="chat-msg assistant">
        <div class="chat-bubble">
          <strong>FIREWALL Assistant</strong>
          <p>Chat cleared. Ask me anything about detected threats or incident containment.</p>
        </div>
      </div>
    `;
  });

  // Initial load
  loadHealth();
  loadIncidents();
});
