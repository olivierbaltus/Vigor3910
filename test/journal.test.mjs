import assert from 'node:assert/strict';
import { closeSync, mkdtempSync, openSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { analyzeEvents } from '../lib/analysis.mjs';
import { createJournal } from '../lib/journal.mjs';
import { openHistory, readRecords, readTail } from '../lib/journal-index.mjs';
import { mergeEvents } from '../public/event-window.mjs';

function directory(t) {
  const dir = mkdtempSync(join(tmpdir(), 'vigor-segments-'));
  t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 3 }));
  return dir;
}

test('handles split UTF-8, a damaged line larger than a chunk and an unterminated record', t => {
  const dir = directory(t);
  const file = join(dir, 'events.jsonl');
  const start = '{"category":"traffic","raw":"';
  const prior = 'x'.repeat(512 * 1024 - start.length - 2) + '\n';
  writeFileSync(file, prior + start + '🌐 screen"}\r\n' + 'x'.repeat(1300000) + '\n' + start + 'second"}');
  const journal = createJournal(dir);
  journal.append([{ category: 'traffic', raw: 'third' }]);
  const bytes = readFileSync(file);
  const fd = openSync(file, 'r');
  try {
    const records = [...readRecords(fd, 0, bytes.length)];
    assert.deepEqual(records.map(r => r.event?.raw), [undefined, '🌐 screen', undefined, 'second', 'third']);
    for (const { offset, length, event } of records.filter(r => r.event)) {
      assert.deepEqual(JSON.parse(bytes.subarray(offset, offset + length)), event);
    }
  } finally { closeSync(fd); }
});

test('rotation keeps the complete original bytes and bounds each new segment', t => {
  const dir = directory(t);
  const original = 'damaged'.repeat(10000);
  writeFileSync(join(dir, 'events.jsonl'), original);
  const journal = createJournal(dir, 100);
  const records = Array.from({ length: 64 }, (_, i) => ({ raw: 'é'.repeat(13) + i, category: 'traffic' }));
  journal.append(records);
  const archive = join(dir, 'archive');
  const paths = readdirSync(archive).sort().map(name => join(archive, name));
  assert.equal(readFileSync(paths.shift(), 'utf8'), original);
  const segments = [...paths, join(dir, 'events.jsonl')].map(path => readFileSync(path));
  assert.ok(segments.every(buffer => buffer.length <= 100));
  assert.deepEqual(Buffer.concat(segments).toString().trimEnd().split('\n').map(line => JSON.parse(line)), records);
});

test('live preview spans rotations, ignores damage and sorts equal timestamps newest first', t => {
  const dir = directory(t);
  const journal = createJournal(dir, 100);
  const event = (raw, timestamp) => ({ category: 'traffic', raw, timestamp });
  const first = event('🌐 screen', '1970-01-01T00:00:00Z');
  const second = event('network', first.timestamp);
  const unknown = event('unknown', null);
  const last = event('recent', '2026-12-27T18:00:00Z');
  writeFileSync(join(dir, 'events.jsonl'), 'broken\n');
  journal.append([first, second, unknown, last]);
  writeFileSync(join(dir, 'events.jsonl'), JSON.stringify(last));
  assert.deepEqual(readTail(dir), { total: null, events: [last, second, first, unknown] });
  assert.ok(readdirSync(join(dir, 'archive')).every(name => name.endsWith('.jsonl')));
});

test('preview and indexed results translate legacy labels without changing the source record', t => {
  const dir = directory(t);
  const file = join(dir, 'events.jsonl');
  const event = { raw: 'Scan de ports', category: 'firewall', flowDirection: 'inbound',
    service: 'Scan de ports · TCP :443', detection: { type: 'port_scan', label: 'Scan de ports' } };
  const bytes = JSON.stringify(event) + '\n';
  writeFileSync(file, bytes);
  for (const result of [readTail(dir), openHistory(dir)('rows')]) {
    assert.equal(result.events[0].raw, event.raw);
    assert.equal(result.events[0].service, 'Port scan · TCP :443');
    assert.equal(result.events[0].detection.label, 'Port scan');
  }
  assert.equal(readFileSync(file, 'utf8'), bytes);
});

test('live preview limits the number of records and drops a cut first line', t => {
  const dir = directory(t);
  const file = join(dir, 'events.jsonl');
  const row = raw => JSON.stringify({ category: 'traffic', raw }) + '\n';
  writeFileSync(file, row('old') + 'x'.repeat(8 * 1024 * 1024) + '\n' + row('new'));
  assert.deepEqual(readTail(dir).events.map(e => e.raw), ['new']);
  writeFileSync(file, row('old') + row('new').repeat(10000));
  const { events } = readTail(dir);
  assert.equal(events.length, 10000);
  assert.ok(events.every(e => e.raw === 'new'));
});

test('cursor follows append order across ties, duplicates and null dates, and resets on rebuild', t => {
  const dir = directory(t);
  const journal = createJournal(dir);
  const read = openHistory(dir);
  const event = (raw, second) => ({ raw, timestamp: second == null ? null : new Date(second * 1000).toISOString(), category: 'traffic' });
  const same = event('same', 20);
  journal.append([event('old', 10), same, event('unknown')]);
  const first = read('rows');
  journal.append([same, event('late', 15), event('new', 30), event('unknown again'), same]);
  const delta = read('rows', first.cursor);
  assert.deepEqual(delta.positions, [0, 1, 2, 4, 6]);
  assert.equal(delta.events.length, 5);
  assert.deepEqual(mergeEvents(first.events, delta), read('rows').events);
  writeFileSync(join(dir, 'events.jsonl'), JSON.stringify(event('replacement', 40)) + '\n');
  const reset = read('rows', delta.cursor);
  assert.equal(reset.positions, undefined);
  assert.deepEqual(mergeEvents(first.events, reset), [event('replacement', 40)]);
});

test('preview removes evicted lines by position and rejects malformed insertions', () => {
  const patch = { total: null, removed: [1], positions: [2], events: ['fresh'] };
  assert.deepEqual(mergeEvents(['a', 'b', 'c'], patch), ['a', 'c', 'fresh']);
  assert.throws(() => mergeEvents([], { ...patch, positions: [8] }));
  assert.throws(() => mergeEvents([], { ...patch, positions: [] }));
});

test('incremental flow results match a full scan across rank changes, filters and late imports', t => {
  const dir = directory(t);
  const journal = createJournal(dir);
  const read = openHistory(dir);
  const event = (id, seconds) => ({
    raw: String(id), category: 'traffic', protocol: 'TCP', flowDirection: 'inbound',
    source: '192.0.2.1', destination: '203.0.113.1', sourcePort: 1000 + id, destinationPort: 443,
    timestamp: seconds == null ? null : new Date(1700000000000 + seconds * 1000).toISOString(),
  });
  const filters = [
    { days: 0, direction: 'all', query: '' },
    { days: 0, direction: 'inbound', query: 'https' },
    { days: 0, direction: 'outbound', query: '' },
  ];
  for (const batch of [
    Array.from({ length: 130 }, (_, i) => event(i, i)),
    [event(1, 150), event(1, 150), event(99, 150), event(131, null), event(132, -20)],
    [event(133, 150), event(131, 160), { ...event(14, 280), flowDirection: 'outbound' }],
    [{ raw: 'authentication', category: 'management', outcome: 'failure' }],
  ]) {
    journal.append(batch);
    const full = openHistory(dir);
    for (const options of filters) {
      assert.deepEqual(read('analysis', options), full('analysis', options));
    }
  }
});

test('sliding windows match a full scan across expiry, future records, ties and filtered views', t => {
  const dir = directory(t);
  const journal = createJournal(dir);
  const read = openHistory(dir);
  const start = Date.parse('2026-12-27T12:00:00Z');
  const day = 86400000;
  t.mock.timers.enable({ apis: ['Date'], now: start });
  const event = (id, offset, extra = {}) => ({
    raw: String(id), category: 'traffic', protocol: 'TCP', flowDirection: 'inbound',
    source: '192.0.2.1', destination: '203.0.113.1', sourcePort: 1000 + id, destinationPort: 443,
    timestamp: new Date(start + offset).toISOString(), outcome: 'passed', directionInferred: true, ...extra,
  });
  const signal = { detection: { type: 'port_scan', label: 'Scan' } };
  journal.append([
    ...Array.from({ length: 125 }, (_, i) => event(i, -day + 100 + i)),
    event(7, -day, { ...signal, filterRule: 'old', directionInferred: false }),
    event(7, 0, { filterRule: 'new', phase: 'closed' }),
    event(7, 2000, { ...signal, filterRule: 'future', phase: 'closed' }),
    event(3, 5000, { ...signal, flowDirection: 'outbound' }),
    event(2, 0, { timestamp: null, ...signal }),
  ]);
  for (const tick of [0, 1, 150, 300, 1999, 2000, 5000, 7000, day + 5000, day + 5001, 0]) {
    t.mock.timers.setTime(start + tick);
    if (tick === 150) journal.append([event(7, -100, { filterRule: 'late' }), event(200, 120)]);
    if (tick === 7000) journal.append([event(7, 6000, signal), event(7, 7000, { outcome: 'blocked' })]);
    const scan = openHistory(dir);
    for (const days of [0, 1, 7, 30]) {
      for (const [direction, query] of [['all', ''], ['inbound', 'https'], ['outbound', '']]) {
        const options = { days, direction, query };
        assert.deepEqual(read('analysis', options), scan('analysis', options), JSON.stringify({ tick, ...options }));
      }
    }
  }
});

test('traffic reuses alerts and untouched flow details, then new evidence updates the alert engine', t => {
  const dir = directory(t);
  const journal = createJournal(dir);
  const read = openHistory(dir);
  const options = { days: 0, direction: 'all', query: '' };
  const event = (port, extra = {}) => ({
    raw: String(port), category: 'firewall', protocol: 'TCP', flowDirection: 'inbound',
    source: '192.0.2.1', destination: '203.0.113.1', sourcePort: 1000, destinationPort: port,
    timestamp: '2026-12-27T12:00:00Z', outcome: 'blocked', ...extra,
  });
  journal.append(Array.from({ length: 11 }, (_, i) => event(i + 1)));
  const first = read('analysis', options);
  journal.append([event(1, { outcome: 'passed', phase: 'closed', filterRule: '2:1' })]);
  const second = read('analysis', options);
  assert.equal(first.alertCount, 0);
  assert.equal(first.alerts, second.alerts);
  assert.equal(first.flows[1], second.flows[1]);
  assert.equal(first.flows[0].count, 1);
  assert.equal(second.flows[0].count, 2);
  assert.equal(second.flows[0].closedCount, 1);
  assert.equal(read('analysis', { ...options, query: 'https' }).alerts, second.alerts);
  journal.append([event(12)]);
  const third = read('analysis', options);
  assert.equal(third.alertCount, 1);
  assert.deepEqual(third, openHistory(dir)('analysis', options));
  writeFileSync(join(dir, 'events.jsonl'), JSON.stringify(event(80)) + '\n');
  assert.deepEqual(read('analysis', options), openHistory(dir)('analysis', options));
});

test('disk query matches the existing flow and alert engine, including filters', t => {
  const dir = directory(t);
  const now = Date.now() - 600000;
  const events = Array.from({ length: 13 }, (_, i) => ({
    raw: 'test-' + i, category: 'firewall', source: '192.0.2.1', destination: '203.0.113.1',
    sourcePort: 50001, destinationPort: 443 + i, protocol: 'TCP', outcome: 'blocked',
    timestamp: new Date(now + i * 1000).toISOString(), flowDirection: 'inbound', filterRule: '1:3',
  }));
  events.push({ ...events[0], raw: 'repeat', outcome: 'passed', phase: 'closed', filterRule: '1:4' },
    { ...events[1], raw: 'r', timestamp: null, detection: { type: 'port_scan', label: 'Scan' } },
    { ...events[0], raw: 'older', protocol: 'UDP', timestamp: new Date(now - 86400000).toISOString() });
  createJournal(dir).append(events);
  const read = openHistory(dir);
  for (const [days, direction, query] of [[0, 'all', ''], [1, 'inbound', 'https'], [7, 'unknown', ''], [0, 'all', '192.0.2']]) {
    const expected = analyzeEvents(events, { since: days ? Date.now() - days * 86400000 : null, direction, query });
    assert.deepEqual(read('analysis', { days, direction, query }), expected);
  }
});
