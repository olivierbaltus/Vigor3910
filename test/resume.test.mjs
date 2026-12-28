import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { inflateRawSync } from 'node:zlib';
import test from 'node:test';
import { createJournal } from '../lib/journal.mjs';
import { analyzeEvents } from '../lib/analysis.mjs';

const engine = new URL('../lib/journal-index.mjs', import.meta.url).href;
const start = Date.parse('2026-12-27T18:00:00Z');
const day = 86400000;
const segment = 'events-20261227T140000Z.jsonl';

// Each read uses a fresh process. Count expensive queries as well as checking
// the returned results: a correct full scan is not a successful fast restart.
function restart(dir, { days = 0, query = '', now = start, sync = false } = {}) {
  const script = `
    import { DatabaseSync } from 'node:sqlite';
    import { openHistory } from ${JSON.stringify(engine)};
    const prepare = DatabaseSync.prototype.prepare;
    let groups = 0, signals = 0;
    DatabaseSync.prototype.prepare = function(sql) {
      if (sql.includes('GROUP BY flow')) groups++;
      if (sql.includes('SELECT data FROM signals')) signals++;
      return prepare.call(this, sql);
    };
    Date.now = () => ${now};
    const read = openHistory(process.argv[1]);
    if (${sync}) read('sync');
    const result = read('analysis', ${JSON.stringify({ days, direction: 'all', query })});
    console.log(JSON.stringify({ result, groups, signals }));
  `;
  return JSON.parse(execFileSync(process.execPath, ['--no-warnings', '--input-type=module', '-e', script, dir],
    { windowsHide: true, encoding: 'utf8' }));
}

function setup(t, events) {
  const dir = mkdtempSync(join(tmpdir(), 'vigor-restart-'));
  t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 3 }));
  mkdirSync(join(dir, 'archive'));
  writeFileSync(join(dir, 'archive', segment), events.map(e => JSON.stringify(e) + '\n').join(''));
  return dir;
}

function event(port, offset = 0, fields = {}) {
  return {
    raw: 'record-' + port, timestamp: new Date(start + offset).toISOString(),
    category: 'firewall', flowDirection: 'inbound', source: '192.0.2.1', sourcePort: 49152,
    destination: '203.0.113.1', destinationPort: port, protocol: 'TCP', outcome: 'passed', ...fields,
  };
}

test('upgrading a legacy index keeps flows together and counts earlier login failures', t => {
  const failure = event(443, 0, { category: 'management', service: 'Administration Web', outcome: 'failure' });
  const dir = setup(t, [event(8080), ...Array(7).fill(failure)]);
  restart(dir);
  const db = new DatabaseSync(join(dir, 'archive', 'index-v1.sqlite'));
  try {
    db.exec(`PRAGMA user_version=0;
      UPDATE entries SET flow=replace(flow,'alternate http','http alternatif');
      UPDATE signals SET data=replace(data,'Web administration','Administration Web')`);
  } finally { db.close(); }
  createJournal(dir).append([event(8080, 1000), { ...failure, service: 'Web administration' }]);
  const { result } = restart(dir, { query: 'alternate http' });
  assert.equal(result.flowCount, 1);
  assert.equal(result.flows[0].count, 2);
  assert.equal(result.alerts[0].service, 'Web administration');
  assert.equal(result.alerts[0].count, 8);
  assert.equal(restart(dir).result.flowCount, 1);
});

test('startup reuses summaries across rotations, catches up traffic and rechecks new signals', t => {
  const records = Array.from({ length: 11 }, (_, i) => event(i + 1, -1000, { outcome: 'blocked' }));
  const dir = setup(t, records);
  const first = restart(dir, { sync: true });
  assert.ok(first.groups > 0);
  assert.equal(first.signals, 1);
  assert.equal(first.result.alertCount, 0);
  const journal = createJournal(dir);
  const batch = [event(1, -2000, { phase: 'closed', filterRule: '1:2' }), event(80), event(80)];
  journal.append(batch);
  records.push(...batch);
  renameSync(join(dir, 'events.jsonl'), join(dir, 'archive', 'events-20261227T150000Z.jsonl'));
  const resumed = restart(dir, { sync: true });
  assert.deepEqual(resumed, { groups: 0, signals: 0, result: analyzeEvents(records) });
  const last = event(12, 0, { outcome: 'blocked' });
  journal.append([last]);
  records.push(last);
  const changed = restart(dir);
  assert.deepEqual(changed, { groups: 0, signals: 1, result: analyzeEvents(records) });
  assert.equal(changed.result.alertCount, 1);
  const more = Array.from({ length: 260 }, () => event(80));
  journal.append(more);
  records.push(...more);
  assert.deepEqual(restart(dir, { sync: true }).result, analyzeEvents(records));
  assert.deepEqual(restart(dir), { groups: 0, signals: 0, result: analyzeEvents(records) });
});

test('restarted rolling views include signals entering the window and drop expired ones', t => {
  const signal = { detection: { type: 'port_scan', label: 'Scan' } };
  const records = [event(300, -day, signal), event(443, 0), event(80, 5000, signal)];
  const dir = setup(t, records);
  restart(dir, { days: 1 });
  const now = start + 5000;
  assert.deepEqual(restart(dir, { days: 1, now }), {
    groups: 0, signals: 1, result: analyzeEvents(records, { since: now - day, until: now }),
  });
  assert.ok(restart(dir, { days: 1, query: 'https' }).groups > 0);
  assert.ok(restart(dir, { days: 1, query: 'https' }).groups > 0);
});

test('damaged checkpoints and replaced history trigger a fresh calculation', t => {
  const records = [event(443), event(22)];
  const dir = setup(t, records);
  restart(dir);
  const db = new DatabaseSync(join(dir, 'archive', 'index-v1.sqlite'));
  try { db.exec('UPDATE analysis_checkpoints SET payload = zeroblob(4)'); } finally { db.close(); }
  const repaired = restart(dir);
  assert.ok(repaired.groups > 0);
  assert.deepEqual(repaired.result, analyzeEvents(records));
  assert.equal(restart(dir).groups, 0);
  const replacement = event(500);
  writeFileSync(join(dir, 'archive', segment), JSON.stringify(replacement) + '\n');
  const rebuilt = restart(dir);
  assert.ok(rebuilt.groups > 0);
  assert.deepEqual(rebuilt.result, analyzeEvents([replacement]));
});

test('an existing narrow index is upgraded once and covers the detail query', t => {
  const records = Array.from({ length: 60 }, (_, i) => event(80, -i, {
    filterRule: String(i % 3), outcome: i % 2 ? 'passed' : 'blocked', phase: i % 4 ? 'open' : 'closed',
  }));
  const dir = setup(t, records);
  const path = join(dir, 'archive', 'index-v1.sqlite');
  restart(dir);
  let db = new DatabaseSync(path);
  try {
    db.exec('DROP INDEX by_flow; CREATE INDEX by_flow ON entries(flow,ts) WHERE flow IS NOT NULL; DELETE FROM analysis_checkpoints');
  } finally { db.close(); }
  assert.deepEqual(restart(dir).result, analyzeEvents(records));
  db = new DatabaseSync(path, { readOnly: true });
  let version;
  try {
    version = db.prepare('PRAGMA schema_version').get().schema_version;
    for (const period of ['', ' AND ts BETWEEN ? AND ?']) {
      const plan = db.prepare(`EXPLAIN QUERY PLAN SELECT ts,outcome,rule,inferred,closed
        FROM entries INDEXED BY by_flow WHERE flow = ?${period} ORDER BY id`).all();
      assert.match(plan[0].detail, /COVERING INDEX by_flow/);
    }
  } finally { db.close(); }
  assert.equal(restart(dir).groups, 0);
  db = new DatabaseSync(path, { readOnly: true });
  try { assert.equal(db.prepare('PRAGMA schema_version').get().schema_version, version); }
  finally { db.close(); }
});

test('idle sync advances previously used rolling windows without computing unused ones', t => {
  const dir = setup(t, [event(80)]);
  restart(dir, { days: 7 });
  const script = `
    import { openHistory } from ${JSON.stringify(engine)};
    import { createJournal } from ${JSON.stringify(new URL('../lib/journal.mjs', import.meta.url).href)};
    Date.now = () => ${start};
    const read = openHistory(process.argv[1]);
    read('sync');
    createJournal(process.argv[1]).append(Array.from({ length: 256 }, () => (${JSON.stringify(event(443))})));
    read('sync');
  `;
  execFileSync(process.execPath, ['--no-warnings', '--input-type=module', '-e', script, dir], { windowsHide: true });
  const db = new DatabaseSync(join(dir, 'archive', 'index-v1.sqlite'), { readOnly: true });
  try {
    const rows = db.prepare('SELECT days,payload FROM analysis_checkpoints ORDER BY days').all();
    assert.deepEqual(rows.map(row => [row.days, JSON.parse(inflateRawSync(row.payload)).total]), [[0, 257], [7, 257]]);
  } finally { db.close(); }
});
