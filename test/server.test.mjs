import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createSocket } from 'node:dgram';
import { once } from 'node:events';
import { mkdir, mkdtemp, readFile, rm, rmdir, writeFile } from 'node:fs/promises';
import { DatabaseSync } from 'node:sqlite';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { setTimeout } from 'node:timers/promises';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { mergeEvents } from '../public/event-window.mjs';

const webFailure = '2026-12-02T18:50:00Z draytek: [Web]WebUI login fail from IP 198.51.100.24, Invalid user!';
const vpnFailure = '2026-12-02T18:55:00Z draytek: [PPTP][@198.51.100.45] CHAP Login Failed ()';
const block = '2026-12-02T19:00:00Z [FILTER][Block][WAN->Localhost, 0:53:53 ][@S:R=6:1, 198.51.100.99:60475->203.0.113.8:443][TCP]';

async function availableTcpPort() {
  const server = createServer().listen(0, '127.0.0.1');
  await once(server, 'listening');
  const { port } = server.address();
  const closed = once(server, 'close');
  server.close();
  await closed;
  return port;
}

async function availableUdpPort() {
  const socket = createSocket('udp4').bind(0, '0.0.0.0');
  await once(socket, 'listening');
  const { port } = socket.address();
  const closed = once(socket, 'close');
  socket.close();
  await closed;
  return port;
}

async function waitFor(probe, message) {
  for (let attempt = 0; attempt < 40; attempt++) {
    const result = await probe();
    if (result) return result;
    await setTimeout(50);
  }
  assert.fail(message);
}

async function stop(process) {
  if (!process || process.exitCode !== null || process.signalCode !== null) return;
  const exited = once(process, 'exit');
  process.kill();
  await exited;
}

async function sendSyslog(line, port) {
  const socket = createSocket('udp4');
  try {
    await new Promise((resolve, reject) => {
      socket.send(line, port, '127.0.0.1', (error) => error ? reject(error) : resolve());
    });
  } finally {
    socket.close();
  }
}

test('without HTTP the collector catches up, indexes 100 events immediately and flushes small batches after 2 s', async () => {
  const data = await mkdtemp(join(tmpdir(), 'vigor-background-'));
  let collector;
  try {
    const [port, udpPort] = await Promise.all([availableTcpPort(), availableUdpPort()]);
    const archive = join(data, 'archive');
    await mkdir(archive);
    await writeFile(join(archive, 'events-20261227T140000Z.jsonl'), '{"category":"traffic","raw":"one"}\n');
    const entry = fileURLToPath(new URL('../server.mjs', import.meta.url));
    collector = spawn(process.execPath, [entry, '--port', String(port), '--router', '127.0.0.1',
      '--syslog-port', String(udpPort)], { env: { ...process.env, VIGOR_DATA_DIR: data }, stdio: 'ignore', windowsHide: true });
    function indexed() {
      let db;
      try {
        db = new DatabaseSync(join(archive, 'index-v1.sqlite'), { readOnly: true });
        return db.prepare('SELECT sum(records) AS n FROM files').get().n;
      } catch {
        return null;
      } finally { db?.close(); }
    }
    await waitFor(() => indexed() === 1, 'No startup catch-up');
    await sendSyslog((block + '\n').repeat(99) + 'Info: heartbeat\n', udpPort);
    await setTimeout(250);
    assert.equal(indexed(), 1);
    await sendSyslog(webFailure, udpPort);
    await waitFor(() => indexed() === 101, 'Missing threshold batch');
    await sendSyslog(vpnFailure, udpPort);
    await setTimeout(1500);
    assert.equal(indexed(), 101);
    await waitFor(() => indexed() === 102, 'No timed flush');
  } finally {
    await stop(collector);
    await rm(data, { recursive: true, force: true, maxRetries: 3 });
  }
});

test('a stalled SQLite worker cannot block live UDP events or exhaust the read queue', async () => {
  const data = await mkdtemp(join(tmpdir(), 'vigor-busy-'));
  let collector;
  try {
    const [port, udpPort] = await Promise.all([availableTcpPort(), availableUdpPort()]);
    const base = `http://127.0.0.1:${port}`;
    const gate = join(data, 'gate.mjs');
    const unlock = join(data, 'released');
    // Pause only SQLite in the child process. The HTTP and UDP sockets,
    // JSONL files, rotations, readers and subsequent indexing are real.
    await writeFile(gate, `
      import { DatabaseSync } from 'node:sqlite';
      import { existsSync } from 'node:fs';
      const original = DatabaseSync.prototype.exec;
      DatabaseSync.prototype.exec = function (...args) {
        const signal = new Int32Array(new SharedArrayBuffer(4));
        while (!existsSync(${JSON.stringify(unlock)})) Atomics.wait(signal, 0, 0, 25);
        return original.apply(this, args);
      };
    `);
    const entry = fileURLToPath(new URL('../server.mjs', import.meta.url));
    collector = spawn(process.execPath, ['--import', pathToFileURL(gate).href, entry,
      '--port', String(port), '--router', '127.0.0.1', '--syslog-port', String(udpPort)], {
      env: { ...process.env, VIGOR_DATA_DIR: data, VIGOR_SEGMENT_BYTES: '100' },
      stdio: 'ignore', windowsHide: true,
    });
    const get = path => fetch(base + path, { signal: AbortSignal.timeout(6000) });
    const inspect = async () => {
      const response = await get('/api/events');
      assert.equal(response.status, 200);
      return response.json();
    };
    await waitFor(async () => (await get('/').catch(() => null))?.ok, 'Server did not start');
    const pending = get('/api/analysis');
    const initial = await inspect();
    assert.equal(initial.receiver.listening, true);
    assert.equal(initial.preview, 'busy');
    assert.equal((await pending).status, 202);
    await sendSyslog(webFailure, udpPort);
    const first = await waitFor(async () => {
      const data = await inspect();
      return data.events.length === 1 && data;
    }, 'Missing first packet');
    await sendSyslog(block, udpPort);
    await waitFor(async () => (await inspect()).events.length === 2, 'Missing second packet');
    const results = await Promise.all(Array.from({ length: 32 }, () => inspect()));
    for (const result of results) {
      assert.equal(result.preview, 'busy');
      assert.equal(result.total, null);
      assert.deepEqual(result.events.map(event => event.raw), [block, webFailure]);
    }
    const preview = await (await get('/api/events?since=' + first.cursor)).json();
    assert.equal(preview.events.length, 1);
    assert.deepEqual(mergeEvents(first.events, preview), results[0].events);
    const noChange = await (await get('/api/events?since=' + preview.cursor)).json();
    assert.deepEqual(noChange.events, []);
    assert.equal((await get('/api/analysis?q=other')).status, 202);
    await writeFile(unlock, '');
    await waitFor(async () => (await inspect()).total === 2, 'Index did not recover');
    const recovered = await (await get('/api/events?since=' + preview.cursor)).json();
    assert.equal(recovered.positions, undefined);
    assert.equal(recovered.events.length, 2);
    assert.equal((await (await get('/api/analysis')).json()).observations, 2);
  } finally {
    await stop(collector);
    await rm(data, { recursive: true, force: true, maxRetries: 3 });
  }
});

test('imports safely, preserves occurrences, and collects only from the configured router', async () => {
  const data = await mkdtemp(join(tmpdir(), 'vigor3910-test-'));
  const fixture = join(data, 'dbip-country-lite-2026-12.csv');
  let collector;
  try {
    await writeFile(fixture, '1.1.1.0,1.1.1.255,AU\n2001:4860::,2001:4860::ffff,US\n');
    const [port, udpPort] = await Promise.all([availableTcpPort(), availableUdpPort()]);
    const base = `http://127.0.0.1:${port}`;
    const inspect = async () => {
      const response = await fetch(`${base}/api/events`);
      assert.equal(response.status, 200);
      return response.json();
    };
    const launch = async (router) => {
      const entry = fileURLToPath(new URL('../server.mjs', import.meta.url));
      const args = [entry, '--port', `${port}`];
      if (router) args.push('--router', router, '--syslog-port', `${udpPort}`);
      collector = spawn(process.execPath, args, {
        env: { ...process.env, VIGOR_DATA_DIR: data, VIGOR_COUNTRY_DB: fixture },
        stdio: 'ignore',
      });
      await waitFor(async () => {
        const status = await inspect().catch(() => null);
        return status?.receiver.listening && status.receiver.router === (router || '127.0.0.1');
      }, 'Collector failed to start.');
    };
    const importText = async (body, extra = {}) => fetch(`${base}/api/import`, {
      method: 'POST', headers: { 'Content-Type': 'text/plain', ...extra }, body,
    });
    const ipRequest = (operation, payload, headers = {}) => fetch(`${base}/api/ip/${operation}`, {
      method: 'POST', headers: { 'Content-Type': 'application/json', ...headers }, body: JSON.stringify(payload),
    });

    await launch('127.0.0.2');
    assert.equal((await inspect()).total, 0);
    const countryResponse = await ipRequest('countries', { addresses: ['1.1.1.1', '10.0.0.3', '2001:4860::1', '2001:db8::1'] });
    assert.deepEqual(await countryResponse.json(), {
      countries: { '1.1.1.1': 'AU', '10.0.0.3': null, '2001:4860::1': 'US', '2001:db8::1': null },
      available: true, dataset: 'dbip-country-lite-2026-12.csv',
    });
    assert.deepEqual(await (await ipRequest('details', { address: '::ffff:10.0.0.3' })).json(), {
      address: '10.0.0.3', scope: 'private', countryCode: null, countryDataDate: null, rdap: { status: 'not_applicable' },
    });
    assert.equal((await ipRequest('details', { address: 'https://example.test' })).status, 400);
    assert.equal((await ipRequest('details', { address: '1.1.1.1' }, { Origin: 'https://example.test' })).status, 403);
    assert.equal((await importText(webFailure, { Origin: 'https://example.test' })).status, 403);
    assert.equal((await importText(Buffer.alloc(10 * 1024 * 1024 + 1))).status, 413);

    const file = Buffer.from(`\uFEFF${webFailure}\r\n${webFailure}\r\n${block}\r\nInfo: heartbeat\r\n`, 'utf16le');
    assert.deepEqual(await (await importText(file)).json(), { added: 3, duplicates: 0, ignored: 1 });
    assert.deepEqual(await (await importText(file)).json(), { added: 0, duplicates: 3, ignored: 1 });
    const filterResponse = await fetch(`${base}/api/analysis?period=all&direction=inbound&q=198.51.100.99`);
    assert.equal(filterResponse.status, 200);
    const filtered = await filterResponse.json();
    assert.equal(filtered.flowCount, 1);
    assert.deepEqual(filtered.flows[0].filterRules, ['6:1']);
    assert.equal(filtered.alertCount, 0);
    const byService = await fetch(`${base}/api/analysis?q=https&direction=inbound`);
    assert.equal((await byService.json()).flows[0].destinationPort, 443);
    const serviceModule = await fetch(`${base}/port-services.mjs`);
    assert.match(serviceModule.headers.get('content-type'), /javascript/);
    assert.equal(serviceModule.status, 200);
    assert.equal((await fetch(`${base}/api/analysis?direction=invalid`)).status, 400);
    await sendSyslog(vpnFailure, udpPort);
    await setTimeout(100);
    const ignoredPacket = await inspect();
    assert.equal(ignoredPacket.total, 3);
    assert.equal(ignoredPacket.receiver.lastReceivedAt, null);
    await stop(collector);

    // Simulate an existing firewall event saved by the first version of the dashboard.
    const eventsPath = join(data, 'events.jsonl');
    const saved = (await readFile(eventsPath, 'utf8')).trimEnd().split('\n').map((line) => JSON.parse(line));
    for (const event of saved.filter((item) => item.category === 'firewall')) {
      delete event.flowDirection;
      delete event.filterRule;
      delete event.sourcePort;
      delete event.protocol;
    }
    await writeFile(eventsPath, `${saved.map((event) => JSON.stringify(event)).join('\n')}\n`);
    await writeFile(join(data, 'syslog.json'), JSON.stringify({ router: '127.0.0.1', port: udpPort }));
    await launch();
    const history = await inspect();
    assert.deepEqual(history.events.map((event) => [event.category, event.outcome]), [
      ['firewall', 'blocked'], ['management', 'failure'], ['management', 'failure'],
    ]);
    assert.equal(history.events[0].flowDirection, 'inbound');
    assert.equal(history.events[0].filterRule, '6:1');
    await sendSyslog(vpnFailure, udpPort);
    const live = await waitFor(async () => {
      const status = await inspect();
      return status.total === 4 && status;
    }, 'Missing message from the authorised Vigor.');
    assert.equal(live.events[1].source, '198.51.100.45');
    assert.equal(live.events[1].category, 'vpn');
    assert.ok(Number.isFinite(Date.parse(live.receiver.lastReceivedAt)));
  } finally {
    await stop(collector);
    await rm(join(data, 'events.jsonl'), { force: true });
    await rm(join(data, 'syslog.json'), { force: true });
    await rm(fixture, { force: true });
    await rmdir(data);
  }
});
