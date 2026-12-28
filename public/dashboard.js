import { identifyPortService } from "./port-services.mjs";
import { mergeEvents } from "./event-window.mjs";

const byId = (id) => document.getElementById(id);
const elements = {
  period: byId("period"), search: byId("search"), direction: byId("direction"), outcome: byId("outcome"),
  status: byId("collector-status"), statusText: byId("collector-text"), message: byId("message"),
  demoButton: byId("demo-button"), demoNotice: byId("demo-notice"), file: byId("log-file"), importButton: byId("import-button"),
  inbound: byId("metric-inbound"), outbound: byId("metric-outbound"), attacks: byId("metric-attacks"), blocked: byId("metric-blocked"),
  coverage: byId("data-coverage"), preview: byId("journal-preview"),
  detections: byId("detections"), detectionsEmpty: byId("detections-empty"), detectionsEmptyText: byId("detections-empty-text"),
  views: document.querySelectorAll(".journal-view"),
  chart: byId("chart"), canvas: byId("trend-canvas"), points: byId("chart-points"), chartEmpty: byId("chart-empty"), tooltip: byId("chart-tooltip"),
  journal: byId("journal"), rows: byId("event-rows"), count: byId("event-count"), empty: byId("table-empty"), emptyTitle: byId("empty-title"), emptyDescription: byId("empty-description"),
  footer: byId("table-footer"), pageCounter: byId("page-counter"), previous: byId("previous"), next: byId("next"),
  eventDialog: byId("event-dialog"), eventDetails: byId("event-details"), eventServiceHint: byId("event-service-hint"), raw: byId("event-raw"),
  setupDialog: byId("setup-dialog"), setupState: byId("setup-state"), setupButton: byId("setup-button"),
};

const day = 86400000;
const hour = day / 24;
const durations = { "24h": day, "7d": 7 * day, "30d": 30 * day };
const pageSize = 12;
const number = new Intl.NumberFormat("en-GB");
const fullDate = new Intl.DateTimeFormat("en-GB", { dateStyle: "short", timeStyle: "medium" });
const compactDate = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short" });
const clockTime = new Intl.DateTimeFormat("en-GB", { hour: "2-digit", minute: "2-digit" });
const results = {
  failure: "Authentication failed", success: "Authentication succeeded",
  blocked: "Blocked traffic", passed: "Allowed traffic", observed: "Observed",
};
const categories = { management: "Administration", vpn: "VPN", firewall: "Filtering", traffic: "Traffic" };
const directions = { inbound: "Inbound", outbound: "Outbound", internal: "Internal", unknown: "Unknown" };
const missing = "—";
const state = {
  events: [], cursor: null, total: 0, receiver: null, synced: false, error: false, preview: null, loading: false,
  demo: null, realPeriod: "all", page: 0, chart: [], request: 0, view: "all", attackType: null, periodCount: 0,
};

function node(tag, className, content) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  if (content !== undefined) element.textContent = content;
  return element;
}

function eventTime(event) {
  return event.timestamp ? Date.parse(event.timestamp) : Number.NaN;
}

function describeTime(event) {
  const timestamp = eventTime(event);
  return Number.isFinite(timestamp) ? fullDate.format(timestamp) : "Unrecognised date";
}

function internetDirection(event) {
  return event.flowDirection === "inbound" || event.flowDirection === "outbound" ? event.flowDirection : null;
}

function describeEndpoint(address, port) {
  if (!address) return missing;
  if (port == null) return address;
  return address.includes(":") ? `[${address}]:${port}` : `${address}:${port}`;
}

function eventsInPeriod(now) {
  const events = state.demo || state.events;
  const duration = durations[elements.period.value];
  return duration ? events.filter((event) => {
    const time = eventTime(event);
    return time >= now - duration && time <= now;
  }) : events;
}

function updateStatus() {
  let tone = "waiting";
  let label = "Checking collector";
  let setup = "Checking the local collector.";
  if (state.error) {
    tone = "error";
    label = "Local service unavailable";
    setup = "The dashboard cannot reach the local service. Previously loaded events remain visible.";
  } else if (state.receiver?.listening) {
    const lastReceived = Date.parse(state.receiver.lastReceivedAt);
    const received = Number.isFinite(lastReceived);
    if (received) tone = "live";
    label = `${received ? "Collecting" : "Waiting for the Vigor"} · UDP ${state.receiver.port}`;
    const reception = received ? `Last message received at ${fullDate.format(lastReceived)}.` : "Waiting for the first message from the Vigor.";
    setup = `Listening on UDP port ${state.receiver.port}. Allowed router ${state.receiver.router}. ${reception}`;
  } else if (state.synced) {
    label = "Live collection disabled";
    setup = "You can import log files. To collect live events, start the local service with the Vigor’s IP address.";
  }
  if (elements.statusText.textContent !== label) elements.statusText.textContent = label;
  elements.status.dataset.state = tone;
  elements.setupState.textContent = setup;
}

async function loadEvents() {
  const request = ++state.request;
  state.loading = true;
  try {
    const url = state.cursor ? "./api/events?since=" + encodeURIComponent(state.cursor) : "./api/events";
    const response = await fetch(url, { cache: "no-store" });
    if (!response.ok) throw new Error("Could not load events.");
    const data = await response.json();
    if (request !== state.request) return;
    // On an inconsistent patch, request a fresh window on the next tick.
    // A network failure, on the other hand, keeps the last successful cursor.
    state.cursor = null;
    const events = mergeEvents(state.events, data);
    const changed = !state.synced || state.preview !== data.preview || state.total !== data.total || events !== state.events ||
      state.receiver?.listening !== data.receiver?.listening;
    state.events = events;
    state.cursor = data.cursor;
    state.total = data.total;
    state.preview = data.preview;
    state.receiver = data.receiver;
    state.synced = true;
    state.error = false;
    updateStatus();
    const periodChanged = elements.period.value !== "all" && state.periodCount !== eventsInPeriod(Date.now()).length;
    if (!state.demo && (changed || periodChanged)) renderDashboard(false);
  } catch {
    if (request !== state.request) return;
    state.error = true;
    updateStatus();
    if (!state.synced && !state.demo) renderJournal();
  } finally {
    if (request === state.request) state.loading = false;
  }
}

function showMessage(message, tone = "info") {
  elements.message.dataset.tone = tone;
  elements.message.hidden = false;
  elements.message.textContent = message;
}

function renderDashboard(refreshAnalysis = true) {
  const now = Date.now();
  const events = eventsInPeriod(now);
  state.periodCount = events.length;
  const counts = { inbound: 0, outbound: 0, attacks: 0, blocked: 0 };
  const detectionCounts = new Map();
  let inferred = 0;
  for (const event of events) {
    const direction = internetDirection(event);
    if (direction) {
      counts[direction] += 1;
      if (event.directionInferred) inferred += 1;
    }
    if (event.outcome === "blocked") counts.blocked += 1;
    if (event.detection) {
      const { type, label } = event.detection;
      const detection = detectionCounts.get(type) || { type, label, count: 0 };
      detection.count += 1;
      detectionCounts.set(type, detection);
      counts.attacks += 1;
    }
  }
  const hasData = Boolean(state.demo || state.synced);
  for (const [metric, count] of Object.entries(counts)) {
    elements[metric].textContent = hasData ? number.format(count) : missing;
  }
  const limited = !state.demo && state.total > state.events.length;
  const coverage = [];
  if (!state.demo && state.preview) {
    const status = state.preview === "error" ? "Index unavailable" : "Updating log history";
    coverage.push(`${status}. Showing recent events while the full log is unavailable. This view refreshes automatically.`);
  }
  if (limited) coverage.push(`${number.format(state.events.length)} most recent events shown out of ${number.format(state.total)} recorded.`);
  if (inferred > 0) coverage.push(`Direction inferred from IP addresses for ${number.format(inferred)} event${inferred > 1 ? "s" : ""}.`);
  elements.coverage.hidden = coverage.length === 0;
  elements.coverage.textContent = coverage.join(" ");
  elements.chartEmpty.textContent = hasData ? "No timestamped Internet events in this time range" : "Data temporarily unavailable";
  elements.detectionsEmptyText.textContent = hasData ? "No attacks reported in this time range." : "Data temporarily unavailable.";
  renderDetections(detectionCounts);
  state.chart = summarizeChart(events, now);
  renderChart();
  renderJournal(events);
  if (refreshAnalysis) {
    window.dispatchEvent(new CustomEvent("dashboard:selection", { detail: { period: elements.period.value, demo: state.demo } }));
  }
}

function renderDetections(detectionCounts) {
  const top = [...detectionCounts.values()].sort((a, b) => b.count - a.count || a.label.localeCompare(b.label)).slice(0, 5);
  elements.detectionsEmpty.hidden = top.length > 0;
  elements.detections.replaceChildren();
  for (const { type, label, count } of top) {
    const item = node("li", "detection-item");
    const head = node("div", "detection-head");
    const link = node("button", "detection-link", label);
    link.type = "button";
    link.title = label;
    link.setAttribute("aria-label", `Show attacks of type ${label}`);
    link.addEventListener("click", () => {
      resetTableFilters();
      elements.search.value = label;
      selectJournalView("attacks", type);
      if (location.hash !== "#journal") location.hash = "#journal";
      elements.search.focus({ preventScroll: true });
      elements.journal.scrollIntoView({ block: "start" });
    });
    head.append(link, node("strong", "detection-count", number.format(count)));
    const progress = node("progress", "detection-meter");
    progress.value = count;
    progress.max = top[0].count;
    progress.setAttribute("aria-label", `${number.format(count)} event${count > 1 ? "s" : ""} of type ${label}`);
    item.append(head, progress);
    elements.detections.append(item);
  }
}

function summarizeChart(events, now) {
  const known = events.flatMap((event) => {
    const direction = internetDirection(event);
    const time = eventTime(event);
    return direction && Number.isFinite(time) ? [{ time, direction }] : [];
  });
  if (known.length === 0) return [];
  const period = elements.period.value;
  let start;
  let step;
  let count;
  if (period === "all") {
    const timestamps = known.map((entry) => entry.time);
    const oldest = Math.min(...timestamps);
    const latest = Math.max(...timestamps);
    const span = latest - oldest;
    step = span < day ? 3 * hour : span < 14 * day ? day : Math.ceil(span / (day * 8)) * day;
    start = Math.floor(oldest / step) * step;
    count = Math.max(2, Math.floor((latest - start) / step) + 1);
  } else {
    const bins = { "24h": 8, "7d": 7, "30d": 10 };
    count = bins[period];
    step = durations[period] / count;
    start = now - durations[period];
  }
  const points = Array.from({ length: count }, (_, index) => ({
    start: start + index * step, end: start + (index + 1) * step, short: step < day,
    inbound: 0, outbound: 0,
  }));
  for (const { time, direction } of known) {
    const index = Math.min(Math.floor((time - start) / step), count - 1);
    if (index >= 0) points[index][direction] += 1;
  }
  return points;
}

function renderChart() {
  const points = state.chart;
  const { width, height } = elements.chart.getBoundingClientRect();
  if (!width || !height) return;
  const ratio = window.devicePixelRatio || 1;
  elements.canvas.width = Math.round(width * ratio);
  elements.canvas.height = Math.round(height * ratio);
  const context = elements.canvas.getContext("2d");
  if (!context) return;
  context.scale(ratio, ratio);
  const limits = { left: 36, right: width - 18, top: 11, bottom: height - 31 };
  const maxValue = Math.max(0, ...points.flatMap(({ inbound, outbound }) => [inbound, outbound]));
  const tick = Math.max(1, Math.ceil(maxValue / 4));
  const max = tick * 4;
  const y = (value) => limits.bottom - value / max * (limits.bottom - limits.top);
  const x = (index) => limits.left + 12 + index * (limits.right - limits.left - 19) / Math.max(points.length - 1, 1);
  context.font = "12px 'Segoe UI', sans-serif";
  context.textBaseline = "middle";
  context.fillStyle = "#a7b5ca";
  for (let value = 0; value <= max; value += tick) {
    const rowY = y(value);
    context.strokeStyle = "#2c3c4f";
    context.beginPath();
    context.moveTo(limits.left, rowY);
    context.lineTo(limits.right, rowY);
    context.stroke();
    context.textAlign = "right";
    context.fillText(number.format(value), limits.left - 7, rowY);
  }
  elements.points.replaceChildren();
  elements.chartEmpty.hidden = points.length > 0;
  elements.tooltip.hidden = true;
  if (points.length === 0) return;
  const labelStep = Math.max(1, Math.ceil(points.length / Math.max(2, Math.floor(width / 87))));
  for (let index = 0; index < points.length; index += 1) {
    const point = points[index];
    if (index % labelStep === 0) {
      context.textAlign = "center";
      const label = point.short ? clockTime.format(point.start) : compactDate.format(point.start);
      context.fillText(label, Math.min(width - 23, x(index)), height - 14);
    }
    let interval = `${compactDate.format(point.start)} ${clockTime.format(point.start)} – ${compactDate.format(point.end)} ${clockTime.format(point.end)}`;
    if (!point.short && point.end - point.start === day && clockTime.format(point.start) === "00:00") {
      interval = compactDate.format(point.start);
    }
    const detail = `${interval} · ${number.format(point.inbound)} inbound · ${number.format(point.outbound)} outbound`;
    const focus = node("button", "chart-point");
    focus.type = "button";
    focus.style.left = `${x(index)}px`;
    focus.setAttribute("aria-label", detail);
    const show = () => {
      elements.tooltip.textContent = detail;
      elements.tooltip.hidden = false;
      const maxLeft = Math.max(4, width - elements.tooltip.offsetWidth - 4);
      elements.tooltip.style.left = `${Math.max(4, Math.min(x(index) + 16, maxLeft))}px`;
    };
    focus.addEventListener("mouseenter", show);
    focus.addEventListener("mouseleave", () => { if (document.activeElement !== focus) elements.tooltip.hidden = true; });
    focus.addEventListener("focus", show);
    focus.addEventListener("blur", () => { elements.tooltip.hidden = true; });
    focus.addEventListener("click", show);
    elements.points.append(focus);
  }

  const drawPath = (key) => {
    context.beginPath();
    points.forEach((point, index) => {
      if (index === 0) context.moveTo(x(index), y(point[key]));
      else context.lineTo(x(index), y(point[key]));
    });
  };
  const gradient = context.createLinearGradient(0, limits.top, 0, limits.bottom);
  gradient.addColorStop(0, "#62dded3a");
  gradient.addColorStop(1, "#62dded02");
  drawPath("inbound");
  context.lineTo(x(points.length - 1), limits.bottom);
  context.lineTo(x(0), limits.bottom);
  context.closePath();
  context.fillStyle = gradient;
  context.fill();
  for (const [key, color, dash] of [["inbound", "#62dded", []], ["outbound", "#78e2bd", [5, 4]]]) {
    drawPath(key);
    context.strokeStyle = color;
    context.lineWidth = 2;
    context.setLineDash(dash);
    context.stroke();
    context.fillStyle = color;
    points.forEach((point, index) => {
      if (point[key] === 0) return;
      context.beginPath();
      context.arc(x(index), y(point[key]), 3, 0, 2 * Math.PI);
      context.fill();
    });
  }
}

function filterEvents(events) {
  const query = elements.search.value.trim().toLocaleLowerCase("en-GB");
  const direction = elements.direction.value;
  const outcome = elements.outcome.value;
  return events.filter((event) => {
    if (state.view === "traffic" && (event.detection || !["traffic", "firewall"].includes(event.category))) return false;
    if (state.view === "attacks" && !event.detection) return false;
    if (state.view === "authentication" && !["success", "failure"].includes(event.outcome)) return false;
    if (direction !== "all" && (event.flowDirection || "unknown") !== direction) return false;
    if (outcome !== "all" && event.outcome !== outcome) return false;
    if (state.attackType) return event.detection?.type === state.attackType;
    if (!query) return true;
    const portService = identifyPortService(event.protocol, event.destinationPort);
    return [event.source, event.sourcePort, event.destination, event.destinationPort, event.username, event.service,
      event.protocol, categories[event.category], event.detection?.label, portService?.name, portService?.label,
      describeEndpoint(event.source, event.sourcePort), describeEndpoint(event.destination, event.destinationPort),
    ].some((value) => String(value ?? "").toLocaleLowerCase("en-GB").includes(query));
  });
}

function renderJournal(events = eventsInPeriod(Date.now())) {
  const matches = filterEvents(events);
  const preview = !state.demo && state.preview;
  elements.preview.hidden = !preview;
  if (preview) elements.preview.textContent = preview === "error"
    ? "Index unavailable. Only the most recent events are shown."
    : "Updating log history. You can still browse recent events.";
  const rawCount = state.demo?.length ?? state.events.length;
  const ready = Boolean(state.demo || state.synced);
  elements.count.hidden = !ready;
  elements.count.textContent = number.format(matches.length);
  elements.empty.hidden = matches.length > 0;
  elements.rows.replaceChildren();
  if (matches.length === 0) {
    let title = "No events recorded";
    let description = "Import a Vigor 3910 Syslog file or set up live collection.";
    if (!ready && state.error) {
      title = "The local service is unavailable";
      description = "The dashboard will try to reconnect automatically.";
    } else if (!ready) {
      title = "Loading event log";
      description = "Events will appear when the dashboard connects to the local service.";
    } else if (preview) {
      title = "No matches among recent events";
      description = "The search will run again automatically when the index is ready.";
    } else if (rawCount > 0) {
      title = state.view === "attacks" ? "No attacks match these filters" : "No events match these filters";
      description = "Try a wider time range or fewer filters.";
    } else if (state.receiver?.listening) {
      description = "The collector is listening for Vigor messages. Events will appear as they arrive.";
    }
    elements.emptyTitle.textContent = title;
    elements.emptyDescription.textContent = description;
  }
  const pages = Math.ceil(matches.length / pageSize);
  state.page = Math.max(0, Math.min(state.page, pages - 1));
  const start = state.page * pageSize;
  const visible = matches.slice(start, start + pageSize);
  const demo = Boolean(state.demo);
  for (const event of visible) {
    const row = node("tr");
    const sense = event.flowDirection || "unknown";
    const direction = node("td", "event-direction", directions[sense] || directions.unknown);
    direction.dataset.direction = sense;
    if (event.directionInferred) direction.title = "Direction inferred from IP addresses";
    const source = node("td", "endpoint");
    source.append(window.vigorIps.address(event.source, { port: event.sourcePort, demo }));
    const destination = node("td", "endpoint");
    destination.append(window.vigorIps.address(event.destination, { port: event.destinationPort, demo }));
    const service = node("td", undefined, event.service || categories[event.category] || missing);
    const serviceDetail = [event.protocol, event.username].filter(Boolean).join(" · ");
    if (serviceDetail) service.append(node("span", "event-protocol", serviceDetail));
    if (event.destinationPort != null) {
      const portService = identifyPortService(event.protocol, event.destinationPort);
      service.append(node("span", "event-port-service", `Likely service · ${portService?.label || "Unlisted"}`));
    }
    const outcome = node("td");
    const badge = node("span", "event-tag", results[event.outcome] || event.outcome || missing);
    badge.dataset.outcome = event.outcome;
    outcome.append(badge);
    if (event.detection) outcome.append(node("span", "event-detection", event.detection.label));
    const actions = node("td");
    const details = node("button", "event-detail-button", "Details");
    details.type = "button";
    details.setAttribute("aria-label", `Event details for ${describeTime(event)}${event.source ? `, source ${event.source}` : ""}`);
    details.addEventListener("click", () => openEvent(event, demo));
    actions.append(details);
    row.append(node("td", undefined, describeTime(event)), direction, source, destination, service, outcome, actions);
    elements.rows.append(row);
  }
  elements.footer.hidden = visible.length === 0;
  if (visible.length > 0) elements.pageCounter.textContent = `${number.format(start + 1)}–${number.format(start + visible.length)} of ${number.format(matches.length)}`;
  elements.previous.disabled = state.page === 0;
  elements.next.disabled = state.page + 1 >= pages;
}

function openEvent(event, demo) {
  const direction = directions[event.flowDirection] || directions.unknown;
  const sourceService = identifyPortService(event.protocol, event.sourcePort);
  const destinationService = identifyPortService(event.protocol, event.destinationPort);
  const fields = [
    ["Date and time", describeTime(event)],
    ["Traffic direction", event.directionInferred ? `${direction} · inferred from IP addresses` : direction],
    ["Source IP address", window.vigorIps.address(event.source, { demo })], ["Source port", event.sourcePort],
  ];
  if (sourceService) fields.push(["Likely service (source port)", sourceService.label]);
  fields.push(
    ["Destination IP address", window.vigorIps.address(event.destination, { demo })], ["Destination port", event.destinationPort],
    ["Likely service (destination port)", destinationService?.label || (event.destinationPort == null ? missing : "Unlisted")],
    ["Protocol", event.protocol], ["Logged service", event.service || categories[event.category]],
    ["Outcome", results[event.outcome] || event.outcome],
  );
  if (event.direction) fields.push(["Logged interface", event.direction]);
  if (event.filterRule) fields.push(["Filter rule", event.filterRule]);
  if (event.phase === "closed") fields.push(["Connection status", "Closure reported"]);
  if (event.username) fields.push(["Account", event.username]);
  if (event.detection) {
    fields.push(["Reported attack", event.detection.label]);
    if (event.detection.detail) fields.push(["Report details", event.detection.detail]);
  }
  elements.eventDetails.replaceChildren();
  for (const [label, value] of fields) {
    const description = node("dd");
    if (value instanceof Node) description.append(value);
    else description.textContent = value ?? missing;
    elements.eventDetails.append(node("dt", undefined, label), description);
  }
  elements.eventServiceHint.hidden = event.destinationPort == null && !sourceService;
  elements.raw.textContent = event.raw || missing;
  elements.eventDialog.showModal();
}

function demoEvents() {
  const external = ["203.0.113.42", "198.51.100.27", "192.0.2.86", "203.0.113.109", "2001:db8::34"];
  const traffic = [[5, 13], [2, 8], [8, 20], [4, 16], [12, 24], [8, 17], [6, 21]];
  const detectionExamples = [
    { type: "port_scan", label: "Port scan", detail: "Multiple destination ports targeted." },
    { type: "flood", label: "SYN flood", detail: "High rate of SYN packets." },
    { type: "brute_force", label: "Brute force", detail: "Management service protection." },
  ];
  const now = Date.now();
  const events = [];
  const at = (index, minutes) => new Date(now - (6 - index) * day - minutes * 60000).toISOString();
  traffic.forEach(([inbound, outbound], index) => {
    for (const [flowDirection, count] of [["inbound", inbound], ["outbound", outbound]]) {
      const incoming = flowDirection === "inbound";
      const direction = incoming ? "WAN->LAN" : "LAN->WAN";
      for (let entry = 0; entry < count; entry += 1) {
        const timestamp = at(index, (entry + 2) * 32);
        const remote = external[(entry + index) % external.length];
        const local = remote.includes(":") ? "fd00::24" : `192.168.10.${24 + entry % 3}`;
        const source = incoming ? remote : local;
        const destination = incoming ? local : remote;
        const sourcePort = 51020 + entry;
        const destinationPort = incoming && entry % 2 === 0 ? 22 : 443;
        const outcome = incoming && entry % 4 !== 0 ? "blocked" : "passed";
        const action = outcome === "blocked" ? "Block" : "Pass";
        const raw = `${timestamp} Vigor3910 [FILTER][${action}][${direction}][${describeEndpoint(source, sourcePort)}->${describeEndpoint(destination, destinationPort)}][TCP]`;
        events.push({ timestamp, source, sourcePort, destination, destinationPort, protocol: "TCP", direction, flowDirection, service: "Network filtering", category: "firewall", outcome, raw });
      }
    }
    if (index % 2 === 0) {
      const timestamp = at(index, 28);
      const source = "192.168.10.24";
      const success = index % 3 === 0;
      const raw = `${timestamp} Vigor3910 [Web]WebUI login ${success ? "success" : "fail"} from IP ${source}`;
      events.push({ timestamp, source, service: "Web administration", category: "management", outcome: success ? "success" : "failure", username: "admin-demo", raw });
    }
    if (index > 2) {
      const timestamp = at(index, 21);
      const detection = detectionExamples[Math.floor((index - 3) / 2) + (index === 6 ? 1 : 0)];
      const source = external[index - 3];
      const destination = "192.0.2.15";
      const raw = `${timestamp} Vigor3910 [DoS][${detection.type}] source ${source} destination ${destination}`;
      events.push({ timestamp, source, destination, protocol: "TCP", service: "Firewall protection", category: "firewall", outcome: "blocked", flowDirection: "inbound", detection, raw });
    }
  });
  return events.sort((left, right) => eventTime(right) - eventTime(left));
}

function setJournalView(view, attackType = null) {
  state.view = view;
  state.attackType = attackType;
  for (const control of elements.views) {
    control.setAttribute("aria-pressed", String(control.dataset.view === view));
  }
  state.page = 0;
}

function selectJournalView(view, attackType = null) {
  if (state.attackType && !attackType) elements.search.value = "";
  setJournalView(view, attackType);
  renderJournal();
}

function resetTableFilters() {
  elements.search.value = "";
  elements.direction.value = "all";
  elements.outcome.value = "all";
  setJournalView("all");
}

function toggleDemo(enabled) {
  if (enabled === Boolean(state.demo)) return;
  if (enabled) state.realPeriod = elements.period.value;
  state.demo = enabled ? demoEvents() : null;
  elements.demoNotice.hidden = !enabled;
  elements.demoButton.setAttribute("aria-pressed", String(enabled));
  elements.demoButton.textContent = enabled ? "Exit demo" : "View demo";
  elements.period.value = enabled ? "7d" : state.realPeriod;
  resetTableFilters();
  renderDashboard();
}

elements.importButton.addEventListener("click", () => elements.file.click());
elements.file.addEventListener("change", async () => {
  const file = elements.file.files[0];
  if (!file) return;
  elements.file.value = "";
  elements.importButton.disabled = true;
  showMessage(`Importing ${file.name}…`);
  try {
    const response = await fetch("./api/import", { method: "POST", headers: { "Content-Type": "text/plain" }, body: file });
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || "Import failed.");
    toggleDemo(false);
    elements.period.value = "all";
    resetTableFilters();
    renderDashboard();
    await loadEvents();
    showMessage(`Import complete · ${number.format(result.added)} added · ${number.format(result.duplicates)} duplicates · ${number.format(result.ignored)} skipped lines`);
  } catch (error) {
    showMessage(error.message || "Import failed.", "error");
  } finally {
    elements.importButton.disabled = false;
  }
});

elements.demoButton.addEventListener("click", () => {
  elements.message.hidden = true;
  toggleDemo(!state.demo);
});
elements.period.addEventListener("change", () => { state.page = 0; renderDashboard(); });
elements.search.addEventListener("input", () => { state.attackType = null; state.page = 0; renderJournal(); });
for (const view of elements.views) {
  view.addEventListener("click", () => selectJournalView(view.dataset.view));
}
for (const select of [elements.direction, elements.outcome]) {
  select.addEventListener("change", () => { state.page = 0; renderJournal(); });
}
elements.previous.addEventListener("click", () => { state.page -= 1; renderJournal(); });
elements.next.addEventListener("click", () => { state.page += 1; renderJournal(); });
elements.setupButton.addEventListener("click", () => elements.setupDialog.showModal());
for (const button of document.querySelectorAll(".dialog-close")) {
  button.addEventListener("click", () => button.closest("dialog").close());
}
window.addEventListener("hashchange", () => {
  const current = ["#journal", "#network-analysis"].includes(location.hash) ? location.hash : "#overview";
  for (const link of document.querySelectorAll(".navigation a")) {
    const selected = link.getAttribute("href") === current;
    link.classList.toggle("is-active", selected);
    if (selected) link.setAttribute("aria-current", "location");
    else link.removeAttribute("aria-current");
  }
});
window.dispatchEvent(new Event("hashchange"));
new ResizeObserver(renderChart).observe(elements.chart);
renderDashboard();
updateStatus();
loadEvents();
function refreshEvents() {
  if (!document.hidden && !state.loading) loadEvents();
}
window.setInterval(refreshEvents, 2000);
document.addEventListener("visibilitychange", refreshEvents);
