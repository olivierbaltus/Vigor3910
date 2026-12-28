import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createSocket } from 'node:dgram';
import { once } from 'node:events';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { mergeEvents } from '../public/event-window.mjs';

const loopback = '127.0.0.1';
const server = fileURLToPath(new URL('../server.mjs', import.meta.url));
const epoch = Date.parse('2026-12-19T06:00:00Z');

function event(second, host) {
  const timestamp = new Date(epoch + second * 1000).toISOString();
  const source = `198.51.100.${host}`;
  return {
    timestamp, source, sourcePort: 60475, destination: '203.0.113.8', destinationPort: 443,
    protocol: 'TCP', category: 'firewall', flowDirection: 'inbound', direction: 'WAN->Localhost',
    filterRule: '6:1', outcome: 'blocked', service: 'TCP :443', username: null,
    raw: `${timestamp} [FILTER][Block][WAN->Localhost, 0:53:53 ][@S:R=6:1, ${source}:60475->203.0.113.8:443][TCP]`,
  };
}

async function freePort(socket) {
  await once(socket, 'listening');
  const { port } = socket.address();
  const closed = once(socket, 'close');
  socket.close();
  await closed;
  return port;
}

async function sendSyslog(line, port) {
  const socket = createSocket('udp4');
  try {
    await new Promise((resolve, reject) => {
      socket.send(line, port, loopback, (error) => error ? reject(error) : resolve());
    });
  } finally {
    socket.close();
  }
}

test('rotated and active logs preserve global order, analysis and import occurrences across restarts', async () => {
  const root = resolve(tmpdir());
  const data = await mkdtemp(join(root, 'vigor3910-rotation-'));
  let child;
  let diagnostics = '';
  async function stop() {
    if (!child || child.exitCode !== null || child.signalCode !== null) return;
    const closed = once(child, 'close');
    child.kill();
    await closed;
  }

  try {
    const archive = join(data, 'archive');
    await mkdir(archive, { mode: 0o700 });
    // These two identical observations are both outside the 10,000 visible rows.
    const oldest = event(0, 91);
    const history = Array.from({ length: 9999 }, (_, i) => event(10000 - i, 92));
    history.push(oldest, oldest);
    const jsonl = (rows) => rows.map((row) => JSON.stringify(row)).join('\n') + '\n';
    await writeFile(join(archive, 'events-20261219T094140Z.jsonl'), jsonl(history), { mode: 0o600 });
    // Ordering must follow event timestamps even when the last append is old.
    await writeFile(join(data, 'events.jsonl'), jsonl([event(10001, 93), event(-1, 93)]), { mode: 0o600 });

    const port = await freePort(createServer().listen(0, loopback));
    const udpPort = await freePort(createSocket('udp4').bind(0, loopback));
    const base = `http://${loopback}:${port}`;
    function launch() {
      diagnostics = '';
      child = spawn(process.execPath, [server, '--port', String(port), '--router', loopback,
        '--syslog-port', String(udpPort)], {
        env: { ...process.env, VIGOR_DATA_DIR: data, VIGOR_SEGMENT_BYTES: '100000' },
        stdio: ['ignore', 'ignore', 'pipe'],
        windowsHide: true,
      });
      child.stderr.on('data', (chunk) => { diagnostics = (diagnostics + chunk).slice(-2000); });
    }

    async function waitFor(path, ready) {
      const deadline = Date.now() + 20000;
      let status = 'starting';
      do {
        if (child.exitCode !== null || child.signalCode !== null) {
          assert.fail(`Collector exited before ${path} was ready. ${diagnostics}`);
        }
        const response = await fetch(base + path, { signal: AbortSignal.timeout(10000) }).catch((error) => {
          if (error.cause?.code !== 'ECONNREFUSED') throw error;
        });
        if (response?.status === 200) {
          const result = await response.json();
          if (ready(result)) return result;
          status = `total=${result.total ?? result.observations}`;
        } else if (response) {
          status = `HTTP ${response.status}`;
          await response.body?.cancel();
          assert.ok([202, 503].includes(response.status), `${path} returned ${status}. ${diagnostics}`);
        }
        await delay(100);
      } while (Date.now() < deadline);
      assert.fail(`${path} did not finish indexing (${status}). ${diagnostics}`);
    }

    async function checkHistory(latest, counts) {
      const total = Object.values(counts).reduce((sum, count) => sum + count, 0);
      const snapshot = await waitFor('/api/events', (result) =>
        result.receiver?.listening && result.total === total && result.events.length === 10000);
      assert.equal(snapshot.receiver.router, loopback);
      for (const [index, row] of snapshot.events.entries()) {
        assert.equal(Date.parse(row.timestamp), epoch + (latest - index) * 1000, `row ${index}`);
      }
      const result = await waitFor('/api/analysis?period=all', (result) => result.observations === total);
      assert.equal(result.trafficObservations, total);
      assert.equal(result.flowCount, Object.keys(counts).length);
      assert.deepEqual(Object.fromEntries(result.flows.map((flow) => [flow.source, flow.count])), counts);
      return snapshot;
    }

    async function importLines(lines, added, duplicates) {
      const response = await fetch(base + '/api/import', {
        method: 'POST', headers: { 'Content-Type': 'text/plain' }, body: lines.join('\n') + '\n',
        signal: AbortSignal.timeout(20000),
      });
      assert.equal(response.status, 200, diagnostics);
      const result = await response.json();
      assert.deepEqual([result.added, result.duplicates, result.ignored], [added, duplicates, 0]);
    }

    launch();
    const counts = { '198.51.100.91': 2, '198.51.100.92': 9999, '198.51.100.93': 2 };
    const first = await checkHistory(10001, counts);
    const changes = async cursor => {
      const response = await fetch(base + '/api/events?since=' + encodeURIComponent(cursor));
      assert.equal(response.status, 200);
      return response.json();
    };
    const idle = await changes(first.cursor);
    assert.deepEqual(idle.events, []);
    assert.deepEqual(idle.positions, []);
    assert.equal(idle.cursor, first.cursor);
    assert.equal(mergeEvents(first.events, idle), first.events);
    const repeated = [oldest.raw, oldest.raw, oldest.raw];
    await importLines(repeated, 1, 2);
    counts['198.51.100.91']++;
    const late = await changes(first.cursor);
    assert.notEqual(late.cursor, first.cursor);
    assert.equal(late.total, first.total + 1);
    assert.deepEqual(late.events, []); // An old import falls outside the visible window.

    // Multiple writes over the segment threshold exercise rotation before and after an append.
    const lines = Array.from({ length: 1200 }, (_, i) => event(10002 + i, 94).raw);
    for (let offset = 0; offset < lines.length; offset += 400) {
      await importLines(lines.slice(offset, offset + 400), 400, 0);
    }
    counts['198.51.100.94'] = lines.length;
    const live = event(11202, 95);
    await sendSyslog(live.raw, udpPort);
    counts[live.source] = 1;
    const before = await checkHistory(11202, counts);
    const delta = await changes(first.cursor);
    assert.equal(delta.events.length, 1201);
    assert.deepEqual(mergeEvents(first.events, delta), before.events);
    assert.deepEqual(await changes(first.cursor), delta); // Retry after a lost response.
    assert.deepEqual((await changes('invalid')).events, before.events);
    assert.equal(before.events[0].raw, live.raw);
    assert.ok(Number.isFinite(Date.parse(before.receiver.lastReceivedAt)));

    await stop();
    launch();
    const restarted = await checkHistory(11202, counts);
    const reset = await changes(before.cursor);
    assert.equal(reset.positions, undefined);
    assert.notEqual(reset.cursor, before.cursor);
    assert.deepEqual(reset.events, restarted.events);
    const again = [...repeated, ...lines, live.raw];
    await importLines(again, 0, again.length);
    await checkHistory(11202, counts);
  } finally {
    await stop();
    assert.equal(dirname(resolve(data)), root);
    await rm(data, { recursive: true, force: true, maxRetries: 3 });
  }
});
