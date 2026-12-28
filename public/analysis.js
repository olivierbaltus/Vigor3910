import { analyzeEvents } from './analysis-engine.js';
import { identifyPortService } from './port-services.mjs';

const root = document.getElementById('network-analysis');
const number = new Intl.NumberFormat('en-GB');
const date = new Intl.DateTimeFormat('en-GB', { dateStyle: 'short', timeStyle: 'medium' });
const directions = { inbound: 'Inbound', outbound: 'Outbound', internal: 'Internal', unknown: 'Unknown' };
const periods = { '24h': 1, '7d': 7, '30d': 30 };

root.innerHTML = `
  <div class="analysis-layout">
    <section class="panel analysis-flows" aria-labelledby="flows-title">
      <div class="panel-heading">
        <div><h2 id="flows-title">Flow analysis</h2><p>Observations grouped by IP addresses, ports and protocol. The likely service is inferred from the destination port and protocol.</p></div>
      </div>
      <div class="analysis-filters">
        <label class="search"><span class="icon icon-search" aria-hidden="true"></span><span class="sr-only">Search flows</span>
          <input id="flow-query" type="search" placeholder="IP, port, protocol or service" maxlength="128" autocomplete="off">
        </label>
        <label><span class="sr-only">Flow direction</span>
          <select id="flow-direction"><option value="all">All directions</option><option value="inbound">Inbound</option><option value="outbound">Outbound</option><option value="internal">Internal</option><option value="unknown">Unknown</option></select>
        </label>
      </div>
      <p class="analysis-summary" id="flow-summary" role="status">Loading flows…</p>
      <div class="table-scroll" id="flows-table" hidden tabindex="0" aria-label="Connections by flow">
        <table>
          <thead><tr><th scope="col">Source and port</th><th scope="col">Destination and port</th><th scope="col">Protocol</th><th scope="col">Likely service</th><th scope="col">Direction</th><th scope="col">Events</th><th scope="col"><span class="sr-only">Details</span></th></tr></thead>
          <tbody id="flow-rows"></tbody>
        </table>
      </div>
    </section>
    <section class="panel analysis-alerts" aria-labelledby="signals-title">
      <div class="panel-heading">
        <div><h2 id="signals-title">Alerts and signals</h2><p>Vigor alerts and patterns found in the logs.</p></div>
      </div>
      <p class="analysis-summary" id="signals-summary" role="status">Loading alerts…</p>
      <ul class="signal-list" id="signal-list"></ul>
      <button id="more-signals" class="button secondary analysis-more" type="button" hidden>Show more alerts</button>
    </section>
  </div>
  <dialog id="analysis-dialog" aria-labelledby="analysis-dialog-title">
    <div class="dialog-header"><h2 id="analysis-dialog-title"></h2><button class="button secondary" id="analysis-close" type="button">Close</button></div>
    <dl id="analysis-details" class="event-details"></dl>
    <p id="analysis-service-hint" class="service-hint" hidden>Ports and protocol suggest a service. Verify which application actually used it.</p>
  </dialog>`;
root.hidden = false;

const get = (name) => root.querySelector(`#${name}`);
const query = get('flow-query');
const direction = get('flow-direction');
const signals = get('signal-list');
const more = get('more-signals');
const dialog = get('analysis-dialog');
const rows = get('flow-rows');
const summary = get('flow-summary');
let selection = { period: document.getElementById('period').value, demo: null };
let current;
let currentFilters;
let snapshot;
let pending;
let searchTimer;
let visibleAlerts = 5;

function node(tag, className, value) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  if (value !== undefined) element.textContent = value;
  return element;
}

function endpoint(address, port) {
  if (!address) return '—';
  if (port == null) return address;
  return `${address.includes(':') ? `[${address}]` : address}:${port}`;
}

function formatTime(value) {
  const time = Date.parse(value);
  return Number.isFinite(time) ? date.format(time) : 'Time unknown';
}

function quantity(value, singular, plural) {
  return `${number.format(value)} ${value === 1 ? singular : plural}`;
}

function renderDetails(title, fields, hasServiceHint = false) {
  get('analysis-dialog-title').textContent = title;
  get('analysis-service-hint').hidden = !hasServiceHint;
  const entries = fields.filter(([, value]) => value != null && value !== '');
  get('analysis-details').replaceChildren(...entries.map(([key, value]) => {
    const item = node('div');
    const description = node('dd');
    if (value instanceof Node) description.append(value);
    else description.textContent = value;
    item.append(node('dt', '', key), description);
    return item;
  }));
  if (!dialog.open) dialog.showModal();
}

function showFlow(flow, demo) {
  const dispositions = [
    quantity(flow.outcomes.passed || 0, 'allowed event', 'allowed events'),
    quantity(flow.outcomes.blocked || 0, 'blocked event', 'blocked events'),
    quantity(flow.outcomes.observed || 0, 'observation without a decision', 'observations without a decision'),
  ];
  const scope = directions[flow.flowDirection] || directions.unknown;
  const sourceService = identifyPortService(flow.protocol, flow.sourcePort);
  const destinationService = identifyPortService(flow.protocol, flow.destinationPort);
  const fields = [
    ['Source', window.vigorIps.address(flow.source, { port: flow.sourcePort, demo })],
  ];
  if (sourceService) fields.push(['Likely service (source port)', sourceService.label]);
  fields.push(
    ['Destination', window.vigorIps.address(flow.destination, { port: flow.destinationPort, demo })],
    ['Likely service (destination port)', destinationService?.label || (flow.destinationPort == null ? '—' : 'Unlisted')],
    ['Protocol', flow.protocol || '—'],
    ['Direction', flow.directionInferred ? `${scope}, inferred from IP addresses` : scope],
    ['Events', number.format(flow.count)],
    ['Decisions and observations', dispositions.join(' · ')],
    ['Filter rules', flow.filterRules?.join(', ')],
    ['Reported closures', flow.closedCount ? number.format(flow.closedCount) : null],
    ['First seen', formatTime(flow.firstSeen)],
    ['Last seen', formatTime(flow.lastSeen)],
  );
  renderDetails('Flow details', fields, flow.destinationPort != null || Boolean(sourceService));
}

function renderFlows(result) {
  const description = quantity(result.flowCount, 'flow', 'flows');
  const sampling = quantity(result.trafficObservations, 'network event in this time range', 'network events in this time range');
  const limited = result.flows.length < result.flowCount ? ` · ${result.flows.length} shown` : '';
  summary.textContent = result.flowCount
    ? `${description} · ${sampling}${limited}`
    : result.trafficObservations ? `No flows match this filter · ${sampling}` : 'No flows logged in this time range.';
  get('flows-table').hidden = !result.flows.length;
  const demo = Boolean(selection.demo);
  rows.replaceChildren(...result.flows.map((flow) => {
    const row = node('tr');
    const source = endpoint(flow.source, flow.sourcePort);
    const destination = endpoint(flow.destination, flow.destinationPort);
    const portService = identifyPortService(flow.protocol, flow.destinationPort);
    const serviceLabel = portService?.label || (flow.destinationPort == null ? '—' : 'Unlisted');
    const scope = directions[flow.flowDirection] || directions.unknown;
    const detail = node('button', 'event-detail-button', 'Details');
    detail.type = 'button';
    detail.setAttribute('aria-label', `Flow details from ${source} to ${destination}`);
    detail.addEventListener('click', () => showFlow(flow, demo));
    const sourceCell = node('td', 'analysis-endpoint');
    sourceCell.append(window.vigorIps.address(flow.source, { port: flow.sourcePort, demo }));
    const destinationCell = node('td', 'analysis-endpoint');
    destinationCell.append(window.vigorIps.address(flow.destination, { port: flow.destinationPort, demo }));
    const lastCell = node('td');
    lastCell.appendChild(detail);
    row.append(sourceCell, destinationCell,
      node('td', '', flow.protocol || '—'), node('td', '', serviceLabel), node('td', '', `${scope}${flow.directionInferred ? ' (inferred)' : ''}`),
      node('td', 'analysis-number', number.format(flow.count)), lastCell);
    return row;
  }));
}

function renderSignals(result) {
  get('signals-summary').textContent = result.alertCount
    ? quantity(result.alertCount, 'alert or signal in this time range', 'alerts or signals in this time range')
    : 'No alerts in this time range.';
  const demo = Boolean(selection.demo);
  signals.replaceChildren(...result.alerts.slice(0, visibleAlerts).map((alert) => {
    const item = node('li', 'signal-card');
    const detail = node('button', 'signal-title', alert.label);
    detail.type = 'button';
    detail.setAttribute('aria-label', `Alert details for ${alert.label}`);
    const origin = alert.origin === 'router' ? 'Reported by the Vigor' : 'Pattern to investigate';
    const badge = node('span', `signal-origin ${alert.origin === 'router' ? 'signal-router' : 'signal-heuristic'}`, origin);
    const source = node('span', 'signal-source');
    source.append(window.vigorIps.address(alert.source, { demo, missing: 'Unknown source IP' }));
    item.append(badge, detail, source,
      node('span', 'signal-time', `${formatTime(alert.lastSeen)} · ${quantity(alert.count, 'event', 'events')}`));
    detail.addEventListener('click', () => renderDetails(alert.label, [
      ['Origin', origin], ['Source IP', alert.source ? window.vigorIps.address(alert.source, { demo }) : null],
      ['Destination IP', alert.destination ? window.vigorIps.address(alert.destination, { demo }) : null],
      ['Service', alert.service], ['Related events', number.format(alert.count)],
      ['First signal', formatTime(alert.firstSeen)], ['Last signal', formatTime(alert.lastSeen)], ['Evidence', alert.detail],
    ]));
    return item;
  }));
  more.hidden = result.alerts.length <= visibleAlerts;
}

function showAnalysis(result) {
  const signature = JSON.stringify(result);
  if (signature === snapshot) return;
  snapshot = signature;
  const alertsChanged = !current || JSON.stringify(current.alerts) !== JSON.stringify(result.alerts);
  current = result;
  renderFlows(result);
  if (alertsChanged) renderSignals(result);
}

async function loadAnalysis() {
  pending?.abort();
  const request = new AbortController();
  pending = request;
  const options = { direction: direction.value, query: query.value.trim() };
  const period = selection.period;

  try {
    if (selection.demo) {
      currentFilters = undefined;
      const days = periods[period];
      const now = Date.now();
      const since = days ? now - days * 86_400_000 : null;
      showAnalysis(analyzeEvents(selection.demo, { since, until: days ? now : null, ...options }));
      return;
    }
    const params = new URLSearchParams({ period, direction: options.direction, q: options.query });
    const response = await fetch(`./api/analysis?${params}`, { signal: request.signal, cache: 'no-store' });
    if (request.signal.aborted) return;
    if (response.status === 202) {
      snapshot = undefined;
      if (current && currentFilters === params.toString()) {
        summary.textContent = 'Updating flows. Showing the last analysis.';
      } else {
        current = undefined;
        get('flows-table').hidden = true;
        signals.replaceChildren();
        more.hidden = true;
        summary.textContent = 'Analysing traffic. Flows will appear automatically.';
        get('signals-summary').textContent = 'Calculating alerts.';
      }
      return;
    }
    if (!response.ok) throw new Error('Analysis unavailable');
    const result = await response.json();
    if (!request.signal.aborted) {
      currentFilters = params.toString();
      showAnalysis(result);
    }
  } catch {
    if (!request.signal.aborted) {
      snapshot = undefined;
      summary.textContent = 'Analysis unavailable. Check that the local service is running.';
      if (!current) get('signals-summary').textContent = 'Alerts unavailable.';
    }
  } finally {
    if (pending === request) pending = undefined;
  }
}

query.addEventListener('input', () => {
  clearTimeout(searchTimer);
  searchTimer = setTimeout(loadAnalysis, 240);
});
direction.addEventListener('change', loadAnalysis);
more.addEventListener('click', () => {
  visibleAlerts += 5;
  if (current) renderSignals(current);
});
get('analysis-close').addEventListener('click', () => dialog.close());
window.addEventListener('dashboard:selection', ({ detail }) => {
  if (selection.period !== detail.period || selection.demo !== detail.demo) {
    visibleAlerts = 5;
    snapshot = undefined;
    current = undefined;
  }
  selection = detail;
  loadAnalysis();
});
function refreshAnalysis() {
  if (!document.hidden && !selection.demo && !pending) loadAnalysis();
}
window.setInterval(refreshAnalysis, 2000);
document.addEventListener('visibilitychange', refreshAnalysis);
refreshAnalysis();
