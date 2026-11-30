let severityChart, typeChart, timelineChart;
let eventSource = "All";
const $ = (id) => document.getElementById(id);
const escapeHtml = (value) => String(value ?? "").replace(/[&<>"']/g, ch => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[ch]));

async function refreshDashboard() {
  const query = eventSource === "All" ? "" : "?source=" + encodeURIComponent(eventSource);
  const response = await fetch("/api/dashboard" + query);
  const data = await response.json();
  const stats = data.stats;
  $("totalEvents").textContent = stats.total;
  $("openIncidents").textContent = stats.open;
  $("criticalAlerts").textContent = stats.critical;
  $("highAlerts").textContent = stats.high;
  $("eventCount").textContent = data.events.length + " EVENTS";
  renderCharts(stats);
  renderEvents(data.events);
  renderAttackTimeline(data.events);
  renderLiveFeed(data.events);
}

function renderCharts(stats) {
  const severityLabels = ["Critical", "High", "Medium", "Low"];
  const severityValues = severityLabels.map(k => stats.severity[k] || 0);
  if (severityChart) severityChart.destroy();
  severityChart = new Chart($("severityChart"), {
    type: "doughnut",
    data: { labels: severityLabels, datasets: [{ data: severityValues, backgroundColor: ["#ff647c","#ff9a69","#f5c66c","#49cfc1"], borderWidth: 0, hoverOffset: 5 }] },
    options: { maintainAspectRatio: false, cutout: "70%", plugins: { legend: { position: "right", labels: { color: "#aab8cf", usePointStyle: true, boxWidth: 7, padding: 16, font: { size: 10 } } } } }
  });
  const labels = Object.keys(stats.types);
  if (typeChart) typeChart.destroy();
  typeChart = new Chart($("typeChart"), {
    type: "bar",
    data: { labels, datasets: [{ label: "Events", data: labels.map(k => stats.types[k]), backgroundColor: "#5799f5", borderRadius: 4, maxBarThickness: 28 }] },
    options: { maintainAspectRatio: false, plugins: { legend: { display: false } }, scales: { x: { ticks: { color: "#8492ad", font: { size: 9 } }, grid: { display: false } }, y: { beginAtZero: true, ticks: { color: "#8492ad", precision: 0 }, grid: { color: "#24314a" } } } }
  });
}

function renderAttackTimeline(events) {
  const recent = [...events].slice(0, 20).reverse();
  const severityScore = {Low: 1, Medium: 2, High: 3, Critical: 4};
  const labels = recent.map(event => {
    const parsed = new Date(event.timestamp);
    return Number.isNaN(parsed.getTime()) ? String(event.timestamp).slice(0, 16) : parsed.toLocaleString();
  });
  const values = recent.map(event => severityScore[event.severity] || 1);
  if (timelineChart) timelineChart.destroy();
  timelineChart = new Chart($("timelineChart"), {
    type: "line",
    data: {labels, datasets: [{label: "Severity level", data: values, borderColor: "#456b70", backgroundColor: "rgba(69,107,112,.14)", pointBackgroundColor: values.map(v => v === 4 ? "#a94d48" : v === 3 ? "#b8793f" : v === 2 ? "#b89b45" : "#557d72"), pointRadius: 4, tension: .25, fill: true}]},
    options: {maintainAspectRatio:false, plugins:{legend:{display:false},tooltip:{callbacks:{label:context => "Severity: " + (["","Low","Medium","High","Critical"][context.parsed.y] || "Unknown")}}}, scales:{x:{ticks:{color:"#64716a",maxRotation:35,autoSkip:true,maxTicksLimit:6,font:{size:9}},grid:{display:false}},y:{min:0,max:4,ticks:{stepSize:1,color:"#64716a",callback:value => (["","Low","Medium","High","Critical"][value] || "")},grid:{color:"#d8d0ad"}}}}
  });
}

function renderLiveFeed(events) {
  const feed = $("liveFeed");
  const recent = events.slice(0, 8);
  if (!recent.length) {
    feed.innerHTML = '<p class="empty">No events received yet. Upload a log file or load demo events.</p>';
    return;
  }
  feed.innerHTML = recent.map(event => {
    const severity = String(event.severity || "Low").toLowerCase();
    return `<article class="feed-item">
      <span class="feed-severity feed-${escapeHtml(severity)}"></span>
      <div class="feed-copy"><strong>${escapeHtml(event.event_type)}</strong><span>${escapeHtml(event.source_ip)} · ${escapeHtml(event.timestamp)}</span></div>
      <span class="feed-level">${escapeHtml(event.severity)}</span>
    </article>`;
  }).join("");
}

function showIncidentDetails(event) {
  let modal = $("incidentDetailsModal");
  if (!modal) {
    modal = document.createElement("div");
    modal.id = "incidentDetailsModal";
    modal.className = "incident-details-modal";
    modal.innerHTML = `
      <div class="incident-details-backdrop" data-close-details></div>
      <section class="incident-details-card" role="dialog" aria-modal="true" aria-labelledby="incidentDetailsTitle">
        <header class="incident-details-header">
          <div><span class="incident-details-kicker">SECURITY INCIDENT</span><h2 id="incidentDetailsTitle">Incident details</h2><p id="incidentDetailsSubtitle"></p></div>
          <button type="button" class="incident-details-close" aria-label="Close" data-close-details>×</button>
        </header>
        <div class="incident-details-fields" id="incidentDetailsFields"></div>
        <section class="incident-details-section"><h3>Why this was detected</h3><p id="incidentDetailsContext"></p></section>
        <section class="incident-details-section"><h3>Suggested analyst checks</h3><ul id="incidentDetailsChecks"></ul></section>
        <section class="incident-details-section"><h3>Original log entry</h3><pre id="incidentDetailsRaw"></pre></section>
      </section>`;
    document.body.appendChild(modal);
    modal.addEventListener("click", click => {
      if (click.target.closest("[data-close-details]")) modal.remove();
    });
    document.addEventListener("keydown", function closeOnEscape(keyEvent) {
      if (keyEvent.key === "Escape" && document.getElementById("incidentDetailsModal")) {
        document.getElementById("incidentDetailsModal").remove();
        document.removeEventListener("keydown", closeOnEscape);
      }
    });
  }

  const checksByType = {
    "Brute Force": ["Check whether the source IP is expected.", "Review for a successful login after the failed attempts.", "Verify MFA, rate limits and account-lockout protections."],
    "Failed Login": ["Confirm whether the account and source IP are legitimate.", "Check for repeated failures or a later successful login.", "Escalate if a privileged account is being targeted."],
    "SQL Injection": ["Inspect the requested endpoint and full request.", "Correlate with application and database logs to check for impact.", "Verify parameterized queries and input handling."],
    "Path Traversal": ["Inspect the requested path and server response.", "Check whether sensitive files may have been accessed.", "Verify path normalization and file-access restrictions."],
    "Scanner Activity": ["Determine whether the scan was authorized.", "Review nearby requests for additional probing.", "Apply monitoring or blocking controls if unauthorized."],
    "Successful Login": ["Confirm the account, source IP and login time are expected.", "Correlate with preceding failed logins.", "Review for unusual device, location or access patterns."]
  };
  const checks = checksByType[event.event_type] || ["Review the original log entry and nearby events.", "Validate whether this activity is expected in your environment.", "Record findings and update the incident status."];
  const fields = [
    ["Event ID", "#" + event.id], ["Event type", event.event_type],
    ["Severity", event.severity], ["Status", event.status],
    ["Source IP", event.source_ip], ["Username", event.username || "Not available"],
    ["Timestamp", event.timestamp], ["Source", event.source || "Uploaded"]
  ];
  $("incidentDetailsSubtitle").textContent = "Investigation context for event #" + event.id;
  $("incidentDetailsFields").innerHTML = fields.map(([label,value]) =>
    `<div class="incident-details-field"><span>${escapeHtml(label)}</span><strong>${escapeHtml(value)}</strong></div>`
  ).join("");
  $("incidentDetailsContext").textContent = event.description || "This event matched a configured detection rule.";
  $("incidentDetailsChecks").innerHTML = checks.map(item => `<li>${escapeHtml(item)}</li>`).join("");
  $("incidentDetailsRaw").textContent = event.raw_log || "Original log entry is not available.";
  modal.classList.add("is-open");
}

function renderEvents(events) {
  const body = $("eventRows");
  if (!events.length) {
    body.innerHTML = '<tr><td colspan="7" class="empty">No events in this view. Upload a .txt or .log file to detect real events.</td></tr>';
    return;
  }
  body.innerHTML = events.map(event => {
    const severityClass = "sev-" + event.severity.toLowerCase();
    const time = escapeHtml(event.timestamp);
    return `<tr>
      <td title="${escapeHtml(event.description)}">${escapeHtml(event.event_type)}</td>
      <td>${escapeHtml(event.source_ip)}</td>
      <td>${time}</td>
      <td><span class="severity ${severityClass}">${escapeHtml(event.severity)}</span></td>
      <td>${escapeHtml(event.source || "Uploaded")}</td>
      <td><select class="status-select" data-id="${event.id}" aria-label="Incident status">
        ${["Open","Investigating","Resolved"].map(s => `<option ${event.status===s?"selected":""}>${s}</option>`).join("")}
      </select></td>
      <td><button class="btn btn-secondary details-btn" data-id="${event.id}">Details</button></td>
    </tr>`;
  }).join("");
  body.querySelectorAll(".status-select").forEach(select => select.addEventListener("change", async () => {
    await fetch("/api/events/" + select.dataset.id, { method: "POST", headers: {"Content-Type":"application/json"}, body: JSON.stringify({status: select.value}) });
    refreshDashboard();
setInterval(refreshDashboard, 10000);
  }));
  body.querySelectorAll(".details-btn").forEach(button => button.addEventListener("click", () => {
    const event = events.find(item => String(item.id) === button.dataset.id);
    if (event) showIncidentDetails(event);
  }));
}

$("refreshBtn").addEventListener("click", refreshDashboard);
$("logFile").addEventListener("change", () => { $("fileName").textContent = $("logFile").files[0]?.name || "Choose a .txt or .log file"; });
$("uploadForm").addEventListener("submit", async event => {
  event.preventDefault();
  const file = $("logFile").files[0];
  if (!file) return;
  const form = new FormData();
  form.append("file", file);
  $("uploadMessage").textContent = "Analyzing logs…";
  const response = await fetch("/api/upload", {method:"POST", body:form});
  const result = await response.json();
  $("uploadMessage").textContent = result.message || result.error;
  if (response.ok) {
    eventSource = "Uploaded";
    $("uploadForm").reset();
    $("fileName").textContent = "Choose a .txt or .log file";
    refreshDashboard();
  }
});
$("demoBtn").addEventListener("click", async () => {
  const response = await fetch("/api/demo", {method:"POST"});
  const result = await response.json();
  eventSource = "All";
  $("uploadMessage").textContent = result.message;
  refreshDashboard();
});
$("realEventsBtn").addEventListener("click", async () => {
  $("realEventsBtn").disabled = true;
  $("uploadMessage").textContent = "Removing demo events…";
  try {
    const response = await fetch("/api/events/switch-to-real", {method:"POST"});
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || "Could not switch event source.");
    eventSource = "Uploaded";
    $("uploadMessage").textContent = result.message;
    await refreshDashboard();
  } catch (error) {
    $("uploadMessage").textContent = error.message;
  } finally {
    $("realEventsBtn").disabled = false;
  }
});
refreshDashboard();
