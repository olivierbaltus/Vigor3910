import { identifyPortService } from './port-services.mjs';

const MAX_RESULTS = 100;
const SCAN_WINDOW = 120_000;
const AUTH_WINDOW = 300_000;
const ROUTER_ALERT_GAP = 120_000;
const SCAN_THRESHOLD = 12;
const AUTH_THRESHOLD = 8;

function eventTime(timestamp) {
  if (typeof timestamp !== 'string') return null;
  const time = Date.parse(timestamp);
  return Number.isFinite(time) ? time : null;
}

function isoTime(time) {
  return time === null ? null : new Date(time).toISOString();
}

function isAddress(address) {
  if (typeof address !== 'string') return false;
  if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(address)) {
    return address.split('.').every((octet) => Number(octet) <= 255);
  }
  return address.includes(':') && /^[\da-f:.]+$/i.test(address) && URL.canParse(`http://[${address}]/`);
}

function addToGroup(groups, keyParts, record) {
  const key = JSON.stringify(keyParts);
  const group = groups.get(key);
  if (group) group.push(record);
  else groups.set(key, [record]);
}

function addFlow(flows, event, time) {
  const { source, destination, sourcePort = null, destinationPort = null, protocol = null, flowDirection = null } = event;
  const key = JSON.stringify([source, sourcePort, destination, destinationPort, protocol, flowDirection]);
  let flow = flows.get(key);
  if (!flow) {
    flow = {
      source, sourcePort, destination, destinationPort, protocol, flowDirection,
      directionInferred: Boolean(flowDirection), count: 0, firstSeen: null, lastSeen: null,
      outcomes: new Map(), filterRules: new Set(), closedCount: 0,
    };
    flows.set(key, flow);
  }
  flow.directionInferred &&= event.directionInferred === true;
  flow.count++;
  if (event.outcome) flow.outcomes.set(event.outcome, (flow.outcomes.get(event.outcome) ?? 0) + 1);
  if (event.filterRule) flow.filterRules.add(event.filterRule);
  if (event.phase === 'closed') flow.closedCount++;
  if (time === null) return;
  if (flow.firstSeen === null || time < flow.firstSeen) flow.firstSeen = time;
  if (flow.lastSeen === null || time > flow.lastSeen) flow.lastSeen = time;
}

function matchingFlows(flows, direction, query) {
  const search = query.trim().toLowerCase();
  return [...flows.values()].filter((flow) => {
    if (direction !== 'all' && direction !== (flow.flowDirection ?? 'unknown')) return false;
    if (!search) return true;
    const service = identifyPortService(flow.protocol, flow.destinationPort);
    return [flow.source, flow.sourcePort, flow.destination, flow.destinationPort, flow.protocol,
      flow.flowDirection ?? 'unknown', service?.name, service?.label]
      .some((value) => value != null && String(value).toLowerCase().includes(search));
  });
}

function newRouterAlert(event, time) {
  return {
    type: event.detection.type,
    label: event.detection.label ?? event.detection.type,
    origin: 'router',
    source: event.source ?? null,
    destination: event.destination ?? null,
    service: event.service ?? null,
    count: 1,
    firstSeen: time,
    lastSeen: time,
    detail: event.detection.detail ?? null,
  };
}

function routerAlerts(groups) {
  const alerts = [];
  for (const records of groups.values()) {
    records.sort((first, second) => (first.time ?? Infinity) - (second.time ?? Infinity));
    let active = null;
    for (const { event, time } of records) {
      if (time === null || !active || active.lastSeen === null || time - active.lastSeen > ROUTER_ALERT_GAP) {
        active = newRouterAlert(event, time);
        alerts.push(active);
      } else {
        active.lastSeen = time;
        active.count++;
        active.detail = event.detection.detail ?? active.detail;
      }
    }
  }
  return alerts;
}

function rollingEpisodes(records, window, threshold, distinctPort = false) {
  records.sort((first, second) => first.time - second.time);
  const ports = new Map();
  const episodes = [];
  let start = 0;
  let active = null;

  for (let end = 0; end < records.length; end++) {
    if (distinctPort) {
      const port = records[end].event.destinationPort;
      ports.set(port, (ports.get(port) ?? 0) + 1);
    }
    while (records[end].time - records[start].time > window) {
      if (distinctPort) {
        const port = records[start].event.destinationPort;
        if (ports.get(port) === 1) ports.delete(port);
        else ports.set(port, ports.get(port) - 1);
      }
      start++;
    }

    const evidence = distinctPort ? ports.size : end - start + 1;
    if (evidence < threshold) continue;
    if (active && start <= active.end) {
      active.end = end;
      active.peakEvidence = Math.max(active.peakEvidence, evidence);
    } else {
      active = { start, end, peakEvidence: evidence };
      episodes.push(active);
    }
  }

  return episodes;
}

function scanAlerts(groups) {
  const alerts = [];
  for (const records of groups.values()) {
    for (const { start, end, peakEvidence } of rollingEpisodes(records, SCAN_WINDOW, SCAN_THRESHOLD, true)) {
      const { source, destination, protocol } = records[start].event;
      alerts.push({
        type: 'port_scan', label: 'Possible port scan', origin: 'heuristic',
        source, destination, service: protocol, count: end - start + 1,
        firstSeen: records[start].time, lastSeen: records[end].time,
        detail: `${peakEvidence} distinct destination ports blocked within 120 seconds`,
      });
    }
  }
  return alerts;
}

function authenticationAlerts(groups) {
  const alerts = [];
  for (const records of groups.values()) {
    for (const { start, end, peakEvidence } of rollingEpisodes(records, AUTH_WINDOW, AUTH_THRESHOLD)) {
      const { source, service } = records[start].event;
      alerts.push({
        type: 'brute_force', label: 'Repeated authentication failures', origin: 'heuristic',
        source, destination: null, service, count: end - start + 1,
        firstSeen: records[start].time, lastSeen: records[end].time,
        detail: `${peakEvidence} authentication failures within 5 minutes`,
      });
    }
  }
  return alerts;
}

function latestFirst(first, second) {
  return ((second.lastSeen ?? -Infinity) - (first.lastSeen ?? -Infinity)) || second.count - first.count;
}

function formatSeen(record) {
  return { ...record, firstSeen: isoTime(record.firstSeen), lastSeen: isoTime(record.lastSeen) };
}

export function analyzeEvents(events, { since = null, until = null, direction = 'all', query = '' } = {}) {
  const flows = new Map();
  const detections = new Map();
  const candidateScans = new Map();
  const candidateAuthFailures = new Map();
  let observations = 0;
  let trafficObservations = 0;

  for (const event of events) {
    const time = eventTime(event.timestamp);
    if (since !== null && (time === null || time < since)) continue;
    if (until !== null && time !== null && time > until) continue;
    observations++;

    const knownSource = isAddress(event.source);
    const knownEndpoints = knownSource && isAddress(event.destination);
    if (knownEndpoints && (event.category === 'traffic' || event.category === 'firewall')) {
      trafficObservations++;
      addFlow(flows, event, time);
    }

    if (event.detection?.type) {
      addToGroup(detections, [event.detection.type, event.source, event.destination, event.service], { event, time });
      // The router's explicit detection is evidence independent of the local rules.
      continue;
    }
    if (time === null || !knownSource) continue;

    if (knownEndpoints && event.category === 'firewall' && event.outcome === 'blocked'
      && event.flowDirection === 'inbound' && !event.directionInferred
      && (event.protocol === 'TCP' || event.protocol === 'UDP')
      && Number.isInteger(event.destinationPort) && event.destinationPort > 0 && event.destinationPort <= 65535) {
      addToGroup(candidateScans, [event.source, event.destination, event.protocol], { event, time });
    }
    if (event.outcome === 'failure' && event.service && (event.category === 'vpn'
      || (event.category === 'management' && ['Web administration', 'SSH administration'].includes(event.service)))) {
      addToGroup(candidateAuthFailures, [event.source, event.category, event.service], { event, time });
    }
  }

  const selectedFlows = matchingFlows(flows, direction, query);
  const alerts = [...routerAlerts(detections), ...scanAlerts(candidateScans), ...authenticationAlerts(candidateAuthFailures)];
  return {
    observations,
    trafficObservations,
    flowCount: selectedFlows.length,
    flows: selectedFlows.sort(latestFirst).slice(0, MAX_RESULTS)
      .map((flow) => formatSeen({ ...flow, outcomes: Object.fromEntries(flow.outcomes), filterRules: [...flow.filterRules] })),
    alertCount: alerts.length,
    alerts: alerts.sort(latestFirst).slice(0, MAX_RESULTS).map(formatSeen),
  };
}
