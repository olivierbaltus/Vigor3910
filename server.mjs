import { createHash, randomUUID } from 'node:crypto';
import { createSocket } from 'node:dgram';
import { readFileSync, readdirSync } from 'node:fs';
import { createServer } from 'node:http';
import { isIPv4 } from 'node:net';
import { homedir } from 'node:os';
import { join, resolve } from 'node:path';
import { parseArgs } from 'node:util';
import { createJournal } from './lib/journal.mjs';
import { createIndexScheduler } from './lib/index-scheduler.mjs';
import { loadCountries, parseAddress } from './lib/ip-countries.mjs';
import { parseLine } from './lib/parser.mjs';
import { createRdap } from './lib/rdap.mjs';

const MAX_IMPORT_BYTES = 10 * 1024 * 1024;
const MAX_IP_REQUEST_BYTES = 16 * 1024;
const MAX_IP_BATCH = 200;
const staticFiles = new Map([
  ['/', ['index.html', 'text/html; charset=utf-8']],
  ['/styles.css', ['styles.css', 'text/css; charset=utf-8']],
  ['/dashboard.js', ['dashboard.js', 'text/javascript; charset=utf-8']],
  ['/event-window.mjs', ['event-window.mjs', 'text/javascript; charset=utf-8']],
  ['/analysis.css', ['analysis.css', 'text/css; charset=utf-8']],
  ['/analysis.js', ['analysis.js', 'text/javascript; charset=utf-8']],
  ['/analysis-engine.js', ['../lib/analysis.mjs', 'text/javascript; charset=utf-8']],
  ['/port-services.mjs', ['../lib/port-services.mjs', 'text/javascript; charset=utf-8']],
  ['/port-registry.mjs', ['../lib/port-registry.mjs', 'text/javascript; charset=utf-8']],
  ['/ip-details.js', ['ip-details.js', 'text/javascript; charset=utf-8']],
  ['/ip-details.css', ['ip-details.css', 'text/css; charset=utf-8']],
  ['/flags.css', ['flags.css', 'text/css; charset=utf-8']],
  ['/flags.png', ['flags.png', 'image/png']],
]);
const analysisPeriods = new Map([['all', 0], ['24h', 1], ['7d', 7], ['30d', 30]]);
const analysisDirections = new Set(['all', 'inbound', 'outbound', 'internal', 'unknown']);

const { values: options } = parseArgs({ options: {
  port: { type: 'string', default: '8765' },
  router: { type: 'string' },
  'syslog-port': { type: 'string' },
  help: { type: 'boolean', short: 'h' },
} });

if (options.help) {
  console.log('node server.mjs [--port 8765] [--router VIGOR_LAN_IP] [--syslog-port 514]');
  process.exit(0);
}

function parsePort(value, label) {
  const port = Number(value);
  if (!/^\d+$/.test(value) || port < 1 || port > 65_535) {
    throw new Error(`${label} must be between 1 and 65535.`);
  }
  return port;
}

const port = parsePort(options.port, 'HTTP port');
const dataDirectory = resolve(process.env.VIGOR_DATA_DIR || join(
  process.env.LOCALAPPDATA || homedir(), 'Vigor3910Dashboard',
));

const { lookup: lookupRdap } = createRdap();
let loadedCountries;

async function openCountries() {
  try {
    if (process.env.VIGOR_COUNTRY_DB) return await loadCountries(resolve(process.env.VIGOR_COUNTRY_DB));
    const newest = readdirSync(dataDirectory, { withFileTypes: true })
      .filter((entry) => entry.isFile() && /^dbip-country-lite-\d{4}-\d{2}\.csv(?:\.gz)?$/.test(entry.name))
      .map((entry) => entry.name).sort().at(-1);
    return newest ? await loadCountries(join(dataDirectory, newest)) : null;
  } catch (error) {
    if (error.code !== 'ENOENT') console.warn('Could not read the local geolocation database.');
    return null;
  }
}

function countryDatabase() {
  loadedCountries ??= openCountries();
  return loadedCountries;
}

function readSyslogConfig() {
  try {
    return JSON.parse(readFileSync(join(dataDirectory, 'syslog.json'), 'utf8'));
  } catch (error) {
    if (error.code === 'ENOENT') return {};
    throw error;
  }
}

const syslogConfig = readSyslogConfig();
const router = options.router ?? syslogConfig.router ?? null;
const syslogPort = parsePort(String(options['syslog-port'] ?? syslogConfig.port ?? 514), 'Syslog port');
if (router !== null && (typeof router !== 'string' || !isIPv4(router))) {
  throw new Error('The router address must be the IPv4 address the Vigor uses to send its logs.');
}

const journal = createJournal(dataDirectory,
  process.env.VIGOR_SEGMENT_BYTES ? Number(process.env.VIGOR_SEGMENT_BYTES) : undefined);
const indexing = createIndexScheduler(
  () => journal.query('sync'),
  error => console.error(`Could not index the log (${error.message}). Retrying in 2 seconds.`),
);

function appendEvents(events) {
  journal.append(events);
  indexing.appended(events.length);
}

function fingerprint(raw) {
  return createHash('sha256').update(raw).digest('hex');
}

// Share identical reads and bound the queue even when tabs have different
// cursors. The timeout belongs to the job, not each poll.
const jobs = new Map();
let completedAnalysis;

function indexedRead(method, params) {
  const key = JSON.stringify(params);
  // Deliver a slow rolling-window calculation once on the next poll. New
  // arrivals must not cause every retry to start another expensive scan.
  if (method === 'analysis' && completedAnalysis?.key === key) {
    const ready = completedAnalysis;
    completedAnalysis = undefined;
    if (Date.now() < ready.expires) return ready.result;
  }
  const slot = method === 'rows' ? 'rows:' + key : method;
  const existing = jobs.get(slot);
  if (existing) return existing.key === key ? existing.response : null;
  if (method === 'rows' && jobs.size >= 4) return null;
  let timer, timedOut = false;
  const timeout = new Promise(resolve => {
    timer = setTimeout(() => {
      timedOut = true;
      resolve(null);
    }, 1500);
  });
  const work = journal.query(method, params).then(result => {
    if (timedOut && method === 'analysis' && params.days) {
      completedAnalysis = { key, result, expires: Date.now() + 4000 };
    }
    return result;
  }).catch(error => {
    console.error(`Index read failed (${method}) — ${error.message}`);
    return { failed: true };
  }).finally(() => {
    clearTimeout(timer);
    jobs.delete(slot);
  });
  const response = Promise.race([work, timeout]);
  jobs.set(slot, { key, response });
  return response;
}

// The temporary tail is bounded by bytes and arrival order, so evictions
// can occur anywhere in its time-sorted display. File offsets distinguish
// repeated messages without exposing internal file identifiers to the UI.
const previews = new Map();
function previewWindow({ keys, events }, since) {
  const previous = previews.get(since);
  const latest = Array.from(previews.values()).at(-1);
  let cursor = latest?.cursor;
  if (!latest || keys.length !== latest.keys.length || keys.some((key, i) => key !== latest.keys[i])) {
    cursor = 'p.' + randomUUID();
    if (previews.size >= 3) previews.delete(previews.keys().next().value);
    previews.set(cursor, { cursor, keys });
  }
  if (!previous) return { total: null, cursor, events };
  const before = new Set(previous.keys);
  const now = new Set(keys);
  const removed = [], positions = [];
  previous.keys.forEach((key, i) => { if (!now.has(key)) removed.push(i); });
  keys.forEach((key, i) => { if (!before.has(key)) positions.push(i); });
  return { total: null, cursor, positions, removed, events: positions.map(i => events[i]) };
}

async function sendEvents(response, params) {
  const since = params.get('since');
  const indexed = /^[0-9a-f-]{36}\.\d{1,16}$/.test(since) ? since : undefined;
  const rows = await indexedRead('rows', indexed);
  if (rows && !rows.failed) return sendJson(response, 200, { ...rows, receiver });
  const recent = previewWindow(await journal.recent(), since);
  return sendJson(response, 200, { ...recent, receiver, preview: rows?.failed ? 'error' : 'busy' });
}

async function sendAnalysis(response, params) {
  const period = params.get('period') || 'all';
  const direction = params.get('direction') || 'all';
  const query = (params.get('q') || '').trim().toLowerCase();
  if (!analysisPeriods.has(period) || !analysisDirections.has(direction) || query.length > 128) {
    return sendJson(response, 400, { error: 'Invalid time range or analysis filter.' });
  }

  const days = analysisPeriods.get(period);
  const analysis = await indexedRead('analysis', { days, direction, query });
  if (!analysis) return sendJson(response, 202, { pending: true });
  if (analysis.failed) return sendJson(response, 503, { error: 'Analysis unavailable.' });
  return sendJson(response, 200, analysis);
}

function decodeLog(buffer) {
  if (buffer[0] === 0xff && buffer[1] === 0xfe) return buffer.subarray(2).toString('utf16le');
  if (buffer[0] === 0xfe && buffer[1] === 0xff) {
    const bytes = buffer.subarray(2, buffer.length - (buffer.length % 2));
    return Buffer.from(bytes).swap16().toString('utf16le');
  }
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(buffer);
  } catch {
    return new TextDecoder('windows-1252').decode(buffer);
  }
}

async function importLog(logText) {
  const events = [];
  const keys = new Set();
  let ignored = 0;
  for (const line of logText.split(/\r\n|\n|\r/)) {
    if (!line.trim()) continue;
    const event = parseLine(line, null);
    if (!event) { ignored++; continue; }
    const key = fingerprint(event.raw);
    keys.add(key);
    events.push({ event, key });
  }
  if (!events.length) return { added: 0, duplicates: 0, ignored };
  const existing = await journal.query('duplicates', [...keys]);
  const counts = new Map(existing.map(({ key, n }) => [key, n]));
  const additions = [];
  for (const { event, key } of events) {
    const count = counts.get(key) || 0;
    if (count) counts.set(key, count - 1);
    else additions.push(event);
  }
  appendEvents(additions);
  return { added: additions.length, duplicates: events.length - additions.length, ignored };
}

let importing = false;

const receiver = { listening: false, port: router ? syslogPort : null, router, lastReceivedAt: null };

function startReceiver() {
  const socket = createSocket('udp4');
  socket.on('error', (error) => {
    receiver.listening = false;
    console.error(`Syslog collection unavailable on UDP port ${syslogPort} (${error.code || error.message}).`);
    socket.close();
  });
  socket.on('message', (message, remote) => {
    // The sender is the router. The source of a logged event comes from the message itself.
    if (remote.address !== router || message.length === 0) return;
    const receivedAt = new Date();
    receiver.lastReceivedAt = receivedAt.toISOString();
    const additions = decodeLog(message).split(/\r\n|\n|\r/)
      .map((line) => parseLine(line, receivedAt)).filter(Boolean);
    try {
      appendEvents(additions);
    } catch (error) {
      console.error(`Could not save a Syslog message (${error.code || error.message}).`);
    }
  });
  socket.bind(syslogPort, '0.0.0.0', () => {
    receiver.listening = true;
    void indexing.catchUp();
    console.log(`Collecting Syslog on UDP port ${syslogPort}, allowed sender ${router}`);
  });
}

function sendJson(response, status, data) {
  response.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
  response.end(JSON.stringify(data));
}

const allowedHosts = new Set([`127.0.0.1:${port}`, `localhost:${port}`]);

function localRequest(request) {
  return (!request.headers.origin || request.headers.origin === `http://${request.headers.host}`)
    && request.headers['sec-fetch-site'] !== 'cross-site';
}

async function readBody(request, limit) {
  if (Number(request.headers['content-length']) > limit) {
    request.resume();
    return null;
  }
  const chunks = [];
  let bytes = 0;
  for await (const chunk of request.iterator({ destroyOnReturn: false })) {
    bytes += chunk.length;
    if (bytes > limit) {
      request.resume();
      return null;
    }
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

async function handleImport(request, response) {
  if (!localRequest(request)) return sendJson(response, 403, { error: 'Imports are restricted to the local dashboard.' });
  if (!/^text\/plain(?:\s*;|$)/i.test(request.headers['content-type'] || '')) {
    return sendJson(response, 415, { error: 'Select a plain text log file.' });
  }
  const body = await readBody(request, MAX_IMPORT_BYTES);
  if (!body) return sendJson(response, 413, { error: 'The file exceeds the 10 MiB limit.' });
  if (importing) return sendJson(response, 409, { error: 'An import is already in progress.' });
  importing = true;
  try {
    sendJson(response, 200, await importLog(decodeLog(body)));
  } finally {
    importing = false;
  }
}

async function handleIpLookup(request, response, batch) {
  if (!localRequest(request)) return sendJson(response, 403, { error: 'Lookups are restricted to the local dashboard.' });
  if (!/^application\/json(?:\s*;|$)/i.test(request.headers['content-type'] || '')) {
    return sendJson(response, 415, { error: 'Expected a JSON request for the IP lookup.' });
  }
  const body = await readBody(request, MAX_IP_REQUEST_BYTES);
  if (!body) return sendJson(response, 413, { error: 'The IP lookup request is too large.' });
  let payload;
  try {
    payload = JSON.parse(body.toString('utf8'));
  } catch {
    return sendJson(response, 400, { error: 'Invalid IP lookup request.' });
  }

  if (batch) {
    const addresses = payload?.addresses;
    if (!Array.isArray(addresses) || addresses.length > MAX_IP_BATCH || addresses.some((address) => !parseAddress(address))) {
      return sendJson(response, 400, { error: 'Invalid list of IP addresses.' });
    }
    const database = await countryDatabase();
    const countries = Object.fromEntries([...new Set(addresses)].map((address) => [address, database?.lookup(address)?.countryCode ?? null]));
    return sendJson(response, 200, { countries, available: Boolean(database?.available), dataset: database?.dataset ?? null });
  }

  const parsed = parseAddress(payload?.address);
  if (!parsed) return sendJson(response, 400, { error: 'Invalid IP address.' });
  const { address, scope } = parsed;
  if (scope !== 'public') {
    return sendJson(response, 200, { address, scope, countryCode: null, countryDataDate: null, rdap: { status: 'not_applicable' } });
  }
  const [database, rdap] = await Promise.all([countryDatabase(), lookupRdap(address)]);
  const countryCode = database?.lookup(address)?.countryCode ?? null;
  const countryDataDate = database?.dataset?.match(/(\d{4}-\d{2})\.csv(?:\.gz)?$/)?.[1] ?? null;
  return sendJson(response, 200, { address, scope, countryCode, countryDataDate, rdap });
}

const http = createServer(async (request, response) => {
  response.setHeader('Cache-Control', 'no-store');
  response.setHeader('X-Content-Type-Options', 'nosniff');
  response.setHeader('Referrer-Policy', 'no-referrer');
  response.setHeader('Content-Security-Policy', "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'");
  if (!allowedHosts.has(request.headers.host)) {
    return sendJson(response, 403, { error: 'This dashboard is restricted to local access.' });
  }

  try {
    const { pathname: path, searchParams } = new URL(request.url, `http://${request.headers.host}`);
    if (request.method === 'POST' && path === '/api/import') return await handleImport(request, response);
    if (request.method === 'POST' && (path === '/api/ip/countries' || path === '/api/ip/details')) {
      return await handleIpLookup(request, response, path.endsWith('/countries'));
    }
    if (request.method === 'GET' && path === '/api/events') return await sendEvents(response, searchParams);
    if (request.method === 'GET' && path === '/api/analysis') return await sendAnalysis(response, searchParams);
    const asset = staticFiles.get(path);
    if (asset && request.method === 'GET') {
      response.writeHead(200, { 'Content-Type': asset[1] });
      return response.end(readFileSync(new URL(`./public/${asset[0]}`, import.meta.url)));
    }
    if (path === '/favicon.ico' && request.method === 'GET') {
      response.writeHead(204);
      return response.end();
    }
    return sendJson(response, 404, { error: 'Page not found.' });
  } catch (error) {
    console.error(`Dashboard error (${error.code || error.message}).`);
    if (response.headersSent) return response.end();
    return sendJson(response, 500, { error: 'Operation failed. Check the data directory and console.' });
  }
});

http.on('error', (error) => {
  console.error(`Dashboard unavailable on port ${port} (${error.code || error.message}).`);
  process.exitCode = 1;
});
http.listen(port, '127.0.0.1', () => {
  console.log(`Dashboard at http://127.0.0.1:${port}`);
  if (router) startReceiver();
});
