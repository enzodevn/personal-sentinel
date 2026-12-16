"use strict";

const element = (id) => document.getElementById(id);
const number = new Intl.NumberFormat();
const percentage = new Intl.NumberFormat(undefined, { style: "percent", maximumFractionDigits: 1 });
const time = new Intl.DateTimeFormat(undefined, { hour: "numeric", minute: "2-digit" });
const dateTime = new Intl.DateTimeFormat(undefined, { dateStyle: "short", timeStyle: "short" });
const refresh = element("refresh");
const autoRefresh = element("auto-refresh");
const trend = element("trend");
let activity = [];
let renderedAlerts = "";
let refreshTimer;

function drawActivity() {
  if (trend.hidden) return;
  const { width, height } = trend.getBoundingClientRect();
  const scale = window.devicePixelRatio || 1;
  trend.width = Math.round(width * scale);
  trend.height = Math.round(height * scale);
  const context = trend.getContext("2d");
  context.scale(scale, scale);
  const top = 12;
  const bottom = height - 28;
  const max = Math.max(1, ...activity.map(({ count }) => count));
  const step = (width - 26) / activity.length;
  context.font = "11px system-ui";
  context.fillStyle = "#a4b1be";
  context.fillText(number.format(max), 0, top + 4);
  context.fillText("0", 0, bottom + 4);
  context.strokeStyle = "#25323e";
  for (const y of [top, (top + bottom) / 2, bottom]) {
    context.beginPath();
    context.moveTo(26, y);
    context.lineTo(width, y);
    context.stroke();
  }
  activity.forEach(({ hour, count }, index) => {
    const barHeight = count * (bottom - top) / max;
    const x = 26 + step * (index + 0.5);
    const barWidth = Math.min(step * 0.62, 33);
    context.fillStyle = "#73dfeb";
    context.fillRect(x - barWidth / 2, bottom - barHeight, barWidth, barHeight);
    if (index % (width < 420 ? 4 : 2) === 0) {
      context.fillStyle = "#a4b1be";
      const label = time.format(new Date(hour));
      context.fillText(label, Math.min(x - 12, width - context.measureText(label).width), bottom + 19);
    }
  });
}

function fillRow(row, title, detail, badge, level) {
  const text = document.createElement("div");
  text.className = "item-text";
  const heading = document.createElement("strong");
  heading.textContent = title;
  text.append(heading);
  if (detail) {
    const subtitle = document.createElement("small");
    subtitle.textContent = detail;
    text.append(subtitle);
  }
  const label = document.createElement("span");
  label.className = "badge";
  if (["high", "critical", "moderate"].includes(level)) label.classList.add(level);
  label.textContent = badge;
  row.append(text, label);
}

function listItem(title, detail, badge) {
  const item = document.createElement("li");
  fillRow(item, title, detail, badge);
  return item;
}

function addAlertSection(container, title, entries) {
  if (!entries.length) return;
  const heading = document.createElement("h3");
  heading.textContent = title;
  const list = document.createElement("ul");
  for (const entry of entries) {
    const item = document.createElement("li");
    item.textContent = entry;
    list.append(item);
  }
  container.append(heading, list);
}

function alertItem(alert, expanded) {
  const item = document.createElement("li");
  item.className = "alert-item";
  const disclosure = document.createElement("details");
  disclosure.dataset.alertId = alert.id;
  disclosure.open = expanded;
  const summary = document.createElement("summary");
  fillRow(summary, alert.name,
    `${alert.rule_id} · ${dateTime.format(new Date(alert.timestamp))}`,
    `${alert.risk_level} · ${alert.risk_score}/100`, alert.risk_level);

  const details = document.createElement("div");
  details.className = "alert-details";
  const scores = document.createElement("p");
  scores.textContent = `Severity: ${alert.severity} · Confidence: ${alert.confidence}/100`;
  details.append(scores);
  addAlertSection(details, "Why this alert fired", [alert.criteria]);
  addAlertSection(details, "Evidence sources", alert.evidence.map(({ event_type, source, source_event_id }) =>
    [event_type, source, source_event_id == null ? null : `Event ID ${source_event_id}`].filter(Boolean).join(" · ")));
  addAlertSection(details, "What to review", alert.recommendations);
  disclosure.append(summary, details);
  item.append(disclosure);
  return item;
}

function renderAlerts(alerts, message) {
  const signature = JSON.stringify([alerts, message]);
  if (signature === renderedAlerts) return;
  renderedAlerts = signature;
  const list = element("alert-list");
  const expanded = new Set(Array.from(list.querySelectorAll("details[open]"), (item) => item.dataset.alertId));
  renderList("alert-list", "alerts-empty",
    alerts.map((alert) => alertItem(alert, expanded.has(alert.id))), message);
}

function renderList(list, empty, rows, message) {
  element(list).replaceChildren(...rows);
  element(list).hidden = !rows.length;
  element(empty).hidden = Boolean(rows.length);
  element(empty).textContent = message;
}

function renderHealth(health) {
  element("sampled-at").textContent = health ? `Sampled at ${time.format(new Date(health.sampled_at))}` : "Host sample unavailable.";
  for (const [id, value] of Object.entries({
    cpu: health?.cpu_percent,
    memory: health?.memory_percent,
    disk: health?.disk_percent,
  })) {
    const available = Number.isFinite(value);
    const meter = element(`${id}-load`);
    meter.hidden = !available;
    meter.value = available ? value : 0;
    element(`${id}-value`).textContent = available ? percentage.format(value / 100) : "—";
  }
}

function render(snapshot) {
  const ready = snapshot.state === "ready";
  const states = {
    ready: "Local database connected",
    missing: "Database not found · Run sentinel monitor to start collecting.",
    unsupported: "This database schema is unsupported.",
    unavailable: "The database cannot be read right now.",
    offline: "The dashboard server cannot be reached.",
  };
  const connection = element("connection");
  const connectionStatus = states[snapshot.state] || states.unavailable;
  if (connection.textContent !== connectionStatus) connection.textContent = connectionStatus;
  renderHealth(snapshot.host_health);
  element("updated").textContent = ready ? (snapshot.last_event_at
    ? `Last event ${dateTime.format(new Date(snapshot.last_event_at))}`
    : "No events stored yet") : "";
  for (const [id, value] of Object.entries({
    total: snapshot.events?.all,
    process: snapshot.events?.process,
    network: snapshot.events?.network,
    "alert-total": snapshot.alert_total,
  })) {
    element(id).textContent = value == null ? "—" : number.format(value);
  }
  activity = snapshot.activity ?? [];
  const hasActivity = activity.some(({ count }) => count > 0);
  trend.hidden = !hasActivity;
  element("activity-empty").hidden = hasActivity;
  element("activity-empty").textContent = ready
    ? "No retained events in the last 12 hours." : "Hourly activity is unavailable.";
  trend.setAttribute("aria-label", activity.map(({ hour, count }) =>
    `${time.format(new Date(hour))}: ${count} events`).join("; "));
  drawActivity();
  renderAlerts(snapshot.alerts ?? [], ready
    ? (snapshot.alert_total === null ? "Alert storage is not present in this database." : "No alerts stored.")
    : "Alerts are unavailable.");
  renderList("source-list", "sources-empty", (snapshot.sources ?? []).map((source) => listItem(
    source.channel, "", source.checkpoint_recorded ? "Checkpoint recorded" : "No checkpoint"
  )), "Event source checkpoints are unavailable.");
}

async function load() {
  if (refresh.disabled) return;
  clearTimeout(refreshTimer);
  refresh.disabled = true;
  try {
    const response = await fetch("/api/v1/snapshot", { cache: "no-store", signal: AbortSignal.timeout(4500) });
    if (!response.ok) throw new Error("Snapshot unavailable");
    render(await response.json());
  } catch {
    render({ state: "offline" });
  } finally {
    refresh.disabled = false;
    scheduleRefresh();
  }
}

function scheduleRefresh() {
  clearTimeout(refreshTimer);
  if (autoRefresh.checked && !document.hidden) refreshTimer = setTimeout(load, 5000);
}

refresh.addEventListener("click", load);
autoRefresh.addEventListener("change", scheduleRefresh);
document.addEventListener("visibilitychange", scheduleRefresh);
new ResizeObserver(drawActivity).observe(trend);
load();
