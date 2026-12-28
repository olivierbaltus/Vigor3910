import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeEvents } from '../lib/analysis.mjs';

const START = Date.parse('2026-12-03T08:00:00Z');

function timestamp(seconds) {
  return new Date(START + seconds * 1000).toISOString();
}

function block(destinationPort, seconds, fields = {}) {
  return {
    timestamp: timestamp(seconds), category: 'firewall', outcome: 'blocked',
    source: '198.51.100.24', sourcePort: 49152, destination: '203.0.113.8',
    destinationPort, protocol: 'TCP', flowDirection: 'inbound', ...fields,
  };
}

function authFailure(seconds, fields = {}) {
  return {
    timestamp: timestamp(seconds), category: 'management', service: 'Web administration',
    outcome: 'failure', source: '198.51.100.24', ...fields,
  };
}

test('aggregates only network records and preserves outcomes, ports, direction and time bounds', () => {
  const result = analyzeEvents([
    block(443, 20, { category: 'traffic', outcome: 'observed', directionInferred: true, phase: 'closed' }),
    block(443, 0, { filterRule: '6:1' }),
    block(443, 10, { outcome: 'passed', filterRule: '6:2' }),
    block(443, 2, { sourcePort: 49153 }),
    block(443, 4, { flowDirection: null }),
    block(443, 6, { destination: null }),
    authFailure(3),
  ]);
  assert.equal(result.observations, 7);
  assert.equal(result.trafficObservations, 5);
  assert.equal(result.flowCount, 3);
  assert.deepEqual(result.flows[0], {
    source: '198.51.100.24', sourcePort: 49152, destination: '203.0.113.8',
    destinationPort: 443, protocol: 'TCP', flowDirection: 'inbound', directionInferred: false,
    count: 3, firstSeen: timestamp(0), lastSeen: timestamp(20), outcomes: { observed: 1, blocked: 1, passed: 1 },
    filterRules: ['6:1', '6:2'], closedCount: 1,
  });
  assert.equal(result.alertCount, 0);
});

test('filters by time, direction and query without changing the observation or alert counts for flow filters', () => {
  const routerAlert = block(8443, 10, { detection: { type: 'port_scan', label: 'Port scan' } });
  const events = [block(443, 2), block(8443, 7, { flowDirection: null }), routerAlert, block(8443, 15, { timestamp: 'invalid' })];
  const result = analyzeEvents(events, { since: START + 7000, direction: 'unknown', query: 'tCp' });
  assert.equal(result.observations, 2);
  assert.equal(result.trafficObservations, 2);
  assert.equal(result.flowCount, 1);
  assert.equal(result.flows[0].destinationPort, 8443);
  assert.equal(result.alertCount, 1);
  assert.equal(analyzeEvents(events, { query: '49152' }).flowCount, 3);
  assert.equal(analyzeEvents(events, { query: '8443' }).flowCount, 2);
  assert.equal(analyzeEvents(events, { query: '203.0.113.8' }).flowCount, 3);
});

test('groups router detections by identity and time and keeps undated detections separate', () => {
  const detection = { type: 'port_scan', label: 'Scan detected', detail: 'port_scan' };
  const events = [
    block(443, 242, { detection }),
    block(443, 0, { detection }),
    block(443, 120, { detection }),
    block(443, 50, { detection, timestamp: null }),
    block(443, 60, { detection, timestamp: null }),
  ];
  const result = analyzeEvents(events);
  assert.equal(result.alertCount, 4);
  assert.ok(result.alerts.every((alert) => alert.origin === 'router'));
  assert.deepEqual(result.alerts[1], {
    type: 'port_scan', label: 'Scan detected', origin: 'router',
    source: '198.51.100.24', destination: '203.0.113.8', service: null,
    count: 2, firstSeen: timestamp(0), lastSeen: timestamp(120), detail: 'port_scan',
  });
  assert.equal(result.alerts[2].firstSeen, null);
  assert.equal(result.alerts[3].count, 1);
});

test('detects distinct blocked inbound TCP or UDP ports over rolling windows and merges overlapping windows', () => {
  const firstScan = Array.from({ length: 14 }, (_, index) => block(6000 + index, 110 + index * 6));
  const secondScan = Array.from({ length: 12 }, (_, index) => block(7000 + index, 450 + index * 6, { protocol: 'UDP' }));
  const result = analyzeEvents([...firstScan.reverse(), ...secondScan]);
  assert.equal(result.alertCount, 2);
  assert.deepEqual(result.alerts.map(({ count, firstSeen, lastSeen }) => ({ count, firstSeen, lastSeen })), [
    { count: 12, firstSeen: timestamp(450), lastSeen: timestamp(516) },
    { count: 14, firstSeen: timestamp(110), lastSeen: timestamp(188) },
  ]);
  assert.equal(result.alerts[0].service, 'UDP');
  assert.equal(result.alerts[1].origin, 'heuristic');
  assert.match(result.alerts[1].detail, /14 distinct destination ports/);
});

test('ignores repeated ports, permissive or inferred traffic and blocks outside a scan window', () => {
  const events = Array.from({ length: 11 }, (_, index) => block(6000 + index, index));
  const excluded = [
    block(6001, 11),
    block(6100, 11, { outcome: 'passed' }),
    block(6101, 11, { directionInferred: true }),
    block(6102, 11, { flowDirection: 'outbound' }),
    block(6103, 11, { destination: '203.0.113.9' }),
    block(6104, 11, { source: '198.51.100.23' }),
    block(6105, 11, { protocol: 'UDP' }),
    block(6106, 11, { timestamp: 'invalid' }),
    block(6107, 121),
  ];
  assert.equal(analyzeEvents([...events, ...excluded]).alertCount, 0);
  assert.equal(analyzeEvents([...events, block(6108, 120)]).alertCount, 1);
});

test('counts explicit failures per source and service and keeps native and heuristic alerts separate', () => {
  const failures = Array.from({ length: 9 }, (_, index) => authFailure(index * 31, { source: '2001:db8::24' }));
  const routerAlert = block(443, 100, {
    detection: { type: 'brute_force', label: 'Blocked by router' }, source: '2001:db8::24',
  });
  const result = analyzeEvents([
    ...failures, routerAlert,
    authFailure(50, { source: '2001:db8::24', service: 'SSH administration' }),
    authFailure(50, { source: '2001:db8::24', service: 'SSL VPN', category: 'vpn' }),
    authFailure(50, { source: '2001:db8::24', outcome: 'success' }),
    authFailure(50, { source: '2001:db8::24', timestamp: null }),
    authFailure(50, { source: null }),
  ]);
  assert.equal(result.alertCount, 2);
  assert.equal(result.alerts[0].origin, 'heuristic');
  assert.equal(result.alerts[0].count, 9);
  assert.equal(result.alerts[0].source, '2001:db8::24');
  assert.equal(result.alerts[1].origin, 'router');
  assert.equal(result.alerts[1].count, 1);

  const earlyFailures = Array.from({ length: 7 }, (_, index) => authFailure(index * 31));
  assert.equal(analyzeEvents([...earlyFailures, authFailure(300)]).alertCount, 1);
  assert.equal(analyzeEvents([...earlyFailures, authFailure(301)]).alertCount, 0);
});

test('counts all matching flows and alerts before the result cap', () => {
  const result = analyzeEvents(Array.from({ length: 101 }, (_, index) => block(6000 + index, index * 180, {
    detection: { type: 'port_scan', label: 'Scan detected' },
  })));
  assert.equal(result.flowCount, 101);
  assert.equal(result.flows.length, 100);
  assert.equal(result.alertCount, 101);
  assert.equal(result.alerts.length, 100);
});
