let severityChart, typeChart;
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

function detectionGuidance(event) {
  const guidance = {
    "Brute Force": ["Multiple failed authentication attempts from the same IP were found in this uploaded batch.", ["Verify whether the source IP is expected.", "Review authentication logs for successful access after the failures.", "Consider rate limiting, account lockout controls and MFA."]],
    "Failed Login": ["A failed authentication attempt matched the login-failure detection rule.", ["Check whether the username and source IP are expected.", "Look for repeated failures or a later successful login.", "Escalate if the activity targets privileged accounts."]],
    "SQL Injection": ["The raw request matched a SQL injection pattern such as UNION SELECT or a tautology.", ["Inspect the full request and affected endpoint.", "Review application and database logs for unusual queries.", "Use parameterized queries and validate input; confirm whether exploitation succeeded."]],
    "Path Traversal": ["The request contains a directory traversal sequence such as ../.", ["Check which file or endpoint was requested and the HTTP response.", "Review web-server access logs for related requests.", "Normalize paths and enforce strict file-access boundaries."]],
    "Scanner Activity": ["A known security-tool signature was present in the log entry.", ["Identify the source and confirm whether the scan was authorized.", "Review adjacent requests for probing or exploitation attempts.", "Apply monitoring or blocking controls if the activity is unauthorized."]],
    "Successful Login": ["The log entry matched a successful authentication pattern.", ["Confirm the account, source IP and login time are expected.", "Correlate with preceding failed attempts and account activity.", "Investigate unusual locations, devices or access times."]
  };
  return guidance[event.event_type] || ["This event was flagged by the configured heuristic detection rules.", ["Review the original log entry and surrounding events.", "Validate the alert against the system's expected activity.", "Document findings and update the incident status."]];
}

function openIncidentDetails(event) {
  const guidance = detectionGuidance(event);
  const fields = [
    ["Event ID", "#" + event.id], ["Event type", event.event_type],
    ["Severity", event.severity], ["Status", event.status],
    ["Source IP", event.source_ip], ["Username", event.username || "Not available"],
    ["Timestamp", event.timestamp], ["Event source", event.source || "Uploaded"]
  ];
  $("detailSubtitle").textContent = "Detailed context for event #" + event.id;
  $("detailGrid").innerHTML = fields.map(([label,value]) =>
    `<div class="detail-field"><span>${escapeHtml(label)}</span><strong>${escapeHtml(value)}</strong></div>`
  ).join("");
  $("detailContext").textContent = event.description + " " + guidance[0];
  $("detailActions").innerHTML = guidance[1].map(item => `<li>${escapeHtml(item)}</li>`).join("");
  $("detailRawLog").textContent = event.raw_log || "Original log entry not available.";
  $("incidentModal").hidden = false;
  $("closeModal").focus();
}

function closeIncidentDetails() {
  $("incidentModal").hidden = true;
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
  }));
  body.querySelectorAll(".details-btn").forEach(button => button.addEventListener("click", () => {
    const selected = events.find(event => String(event.id) === button.dataset.id);
    if (selected) openIncidentDetails(selected);
  }));
}

$("refreshBtn").addEventListener("click", refreshDashboard);
$("closeModal").addEventListener("click", closeIncidentDetails);
$("modalBackdrop").addEventListener("click", closeIncidentDetails);
document.addEventListener("keydown", event => {
  if (event.key === "Escape" && !$("incidentModal").hidden) closeIncidentDetails();
});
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
