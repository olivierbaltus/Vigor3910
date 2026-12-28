import { parseAddress } from './ip-countries.mjs';

const BOOTSTRAP_URLS = {
  4: 'https://data.iana.org/rdap/ipv4.json',
  6: 'https://data.iana.org/rdap/ipv6.json',
};

// IANA's regional registries and their documented referral hosts.
const REGISTRIES = new Map([
  ['rdap.afrinic.net', ['AFRINIC', '/rdap/']],
  ['rdap.apnic.net', ['APNIC', '/']],
  ['rdap.arin.net', ['ARIN', '/registry/']],
  ['rdap.db.ripe.net', ['RIPE NCC', '/']],
  ['rdap.lacnic.net', ['LACNIC', '/rdap/']],
  ['idnic.rdap.apnic.net', ['IDNIC', '/']],
  ['jpnic.rdap.apnic.net', ['JPNIC', '/']],
  ['krnic.rdap.apnic.net', ['KRNIC', '/']],
  ['twnic.rdap.apnic.net', ['TWNIC', '/']],
  ['rdap.registro.br', ['Registro.br', '/']],
  ['registro.br', ['Registro.br', '/rdap/']],
]);

const DAY = 86_400_000;
const MINUTE = 60_000;
const REQUEST_TIMEOUT = 5000;
const MAX_REDIRECTS = 3;
const MAX_BODY_BYTES = 2 * 1024 * 1024;
const MAX_CACHE_SIZE = 512;
const MAX_CONCURRENT_LOOKUPS = 16;
const REDIRECT_STATUS = new Set([301, 302, 303, 307, 308]);

function parseCidr(value, version) {
  if (typeof value !== 'string') return null;
  const parts = /^([\da-f:.]+)\/(\d{1,3})$/i.exec(value);
  if (!parts) return null;
  const address = parseAddress(parts[1]);
  const length = Number(parts[2]);
  const width = version === 4 ? 32 : 128;
  if (address?.version !== version || length > width) return null;
  const hostBits = BigInt(width - length);
  return { address, length, hostBits, prefix: BigInt(address.value) >> hostBits };
}

function covers(cidr, address) {
  return cidr.address.version === address.version && (BigInt(address.value) >> cidr.hostBits) === cidr.prefix;
}

function registryUrl(value, base) {
  if (typeof value !== 'string' || value.length > 512 || !URL.canParse(value, base)) return null;
  const url = new URL(value, base);
  const registry = REGISTRIES.get(url.hostname);
  if (!registry || url.protocol !== 'https:' || url.username || url.password || url.port || url.search || url.hash) return null;
  return { url, registry: registry[0], basePath: registry[1] };
}

function baseUrl(value) {
  const allowed = registryUrl(value);
  if (!allowed) return null;
  const { url, basePath } = allowed;
  if (url.pathname !== basePath && `${url.pathname}/` !== basePath) return null;
  url.pathname = basePath;
  return url;
}

function lookupUrl(value, address, base) {
  const allowed = registryUrl(value, base);
  if (!allowed) return null;
  const { url, basePath } = allowed;
  if (!url.pathname.startsWith(basePath)) return null;
  const suffix = decodeURIComponent(url.pathname.slice(basePath.length));
  const match = /^ip\/([\da-f:.]+)(?:\/(\d{1,3}))?\/?$/i.exec(suffix);
  if (!match) return null;
  const target = parseAddress(match[1]);
  if (target?.scope !== 'public' || target.version !== address.version) return null;
  if (!match[2]) return target.value === address.value ? allowed : null;
  const prefix = parseCidr(`${match[1]}/${match[2]}`, address.version);
  return prefix && covers(prefix, address) ? allowed : null;
}

function parseBootstrap(payload, version) {
  if (!Array.isArray(payload?.services)) throw new Error('Invalid IANA bootstrap response');
  const entries = [];
  for (const service of payload.services) {
    if (!Array.isArray(service?.[0]) || !Array.isArray(service?.[1])) continue;
    const urls = service[1].map(baseUrl).filter(Boolean);
    for (const key of service[0]) {
      const cidr = parseCidr(key, version);
      if (cidr) entries.push({ ...cidr, urls });
    }
  }
  if (!entries.length) throw new Error('Empty IANA bootstrap response');
  return entries.sort((first, second) => second.length - first.length);
}

function matchBootstrap(entries, address) {
  const best = entries.find((entry) => covers(entry, address));
  if (!best) return null;
  return [...new Set(entries.filter((entry) => entry.length === best.length && covers(entry, address))
    .flatMap((entry) => entry.urls.map((url) => url.href)))];
}

function safeText(value) {
  if (typeof value !== 'string') return undefined;
  const text = value.trim();
  return text && text.length <= 256 && !/[\x00-\x1f\x7f@]|^\+?[\d ().-]{7,}$/.test(text) ? text : undefined;
}

function registrantOrganization(entities) {
  if (!Array.isArray(entities)) return undefined;
  for (const entity of entities) {
    if (!Array.isArray(entity?.roles) || !entity.roles.includes('registrant')) continue;
    const [format, fields] = Array.isArray(entity.vcardArray) ? entity.vcardArray : [];
    if (format !== 'vcard' || !Array.isArray(fields)) continue;
    const rawKind = fields.find((field) => field?.[0] === 'kind')?.[3];
    const kind = typeof rawKind === 'string' ? rawKind.toLowerCase() : undefined;
    if (kind && kind !== 'org') continue;
    const organization = fields.find((field) => field?.[0] === 'org')?.[3];
    const formattedName = kind === 'org' ? fields.find((field) => field?.[0] === 'fn')?.[3] : undefined;
    const name = safeText(Array.isArray(organization) ? organization[0] : organization) ?? safeText(formattedName);
    if (name) return name;
  }
  return undefined;
}

function eventDate(events, action, choose) {
  if (!Array.isArray(events)) return undefined;
  let date;
  for (const event of events) {
    if (event?.eventAction !== action || typeof event.eventDate !== 'string') continue;
    const time = Date.parse(event.eventDate);
    if (Number.isFinite(time)) date = date === undefined ? time : choose(date, time);
  }
  return date === undefined ? undefined : new Date(date).toISOString();
}

function networkCidrs(values, version) {
  if (!Array.isArray(values)) return undefined;
  const prefix = version === 4 ? 'v4prefix' : 'v6prefix';
  const cidrs = new Set();
  for (const entry of values) {
    const cidr = parseCidr(`${entry?.[prefix]}/${entry?.length}`, version);
    if (cidr) cidrs.add(`${cidr.address.address}/${cidr.length}`);
    if (cidrs.size === 32) break;
  }
  return cidrs.size ? [...cidrs] : undefined;
}

function registrationFields(payload, address) {
  if (payload?.objectClassName !== 'ip network') throw new Error('Invalid RDAP IP network');
  const start = parseAddress(payload.startAddress);
  const end = parseAddress(payload.endAddress);
  if ((start && (start.version !== address.version || start.value > address.value))
    || (end && (end.version !== address.version || end.value < address.value))) {
    throw new Error('RDAP network does not cover this address');
  }
  const fields = {
    name: safeText(payload.name),
    handle: safeText(payload.handle),
    organization: registrantOrganization(payload.entities),
    startAddress: start?.address,
    endAddress: end?.address,
    cidrs: networkCidrs(payload.cidr0_cidrs, address.version),
    countryCode: typeof payload.country === 'string' && /^[a-z]{2}$/i.test(payload.country) ? payload.country.toUpperCase() : undefined,
    updatedAt: eventDate(payload.events, 'last changed', Math.max),
    registeredAt: eventDate(payload.events, 'registration', Math.min),
    type: safeText(payload.type),
  };
  return Object.fromEntries(Object.entries(fields).filter(([, value]) => value !== undefined));
}

async function readJson(response) {
  const reader = response.body?.getReader();
  if (!reader) throw new Error('Missing RDAP response body');
  const decoder = new TextDecoder();
  let size = 0;
  let text = '';
  for (;;) {
    const { done, value } = await reader.read();
    if (done) return JSON.parse(text + decoder.decode());
    size += value.byteLength;
    if (size > MAX_BODY_BYTES) {
      await reader.cancel();
      throw new Error('RDAP response too large');
    }
    text += decoder.decode(value, { stream: true });
  }
}

export function createRdap({ fetchImpl = fetch } = {}) {
  const bootstrap = new Map();
  const cachedResults = new Map();
  const inFlight = new Map();

  async function getBootstrap(version) {
    const current = bootstrap.get(version);
    if (current?.pending) return current.pending;
    if (current?.expiresAt > Date.now()) return current.entries;

    const pending = Promise.resolve().then(async () => {
      try {
        const response = await fetchImpl(BOOTSTRAP_URLS[version], {
          redirect: 'manual', signal: AbortSignal.timeout(REQUEST_TIMEOUT), headers: { Accept: 'application/json' },
        });
        if (!response.ok) {
          await response.body?.cancel();
          throw new Error('IANA bootstrap unavailable');
        }
        const entries = parseBootstrap(await readJson(response), version);
        bootstrap.set(version, { entries, expiresAt: Date.now() + DAY });
        return entries;
      } catch {
        const entries = current?.entries ?? null;
        bootstrap.set(version, { entries, expiresAt: Date.now() + MINUTE });
        return entries;
      }
    });
    bootstrap.set(version, { pending });
    return pending;
  }

  async function queryRegistry(base, address, signal) {
    let request = lookupUrl(new URL(`ip/${address.address}`, base).href, address);
    for (let redirects = 0; request && redirects <= MAX_REDIRECTS; redirects++) {
      const { url, registry } = request;
      const response = await fetchImpl(url.href, {
        redirect: 'manual', signal, headers: { Accept: 'application/rdap+json, application/json' },
      });
      if (REDIRECT_STATUS.has(response.status)) {
        await response.body?.cancel();
        request = lookupUrl(response.headers.get('location'), address, url);
        continue;
      }
      const metadata = { registry, url: url.href };
      if (!response.ok) {
        await response.body?.cancel();
        const status = [404, 410].includes(response.status) ? 'not_found' : 'unavailable';
        return { status, ...metadata };
      }
      return { status: 'ok', ...metadata, ...registrationFields(await readJson(response), address) };
    }
    return { status: 'unavailable' };
  }

  async function resolve(address) {
    const entries = await getBootstrap(address.version);
    if (!entries) return { status: 'unavailable' };
    const matches = matchBootstrap(entries, address);
    if (!matches) return { status: 'not_found' };
    const signal = AbortSignal.timeout(REQUEST_TIMEOUT);
    let result = { status: 'unavailable' };
    for (const base of matches) {
      try {
        result = await queryRegistry(base, address, signal);
        if (result.status !== 'unavailable') return result;
      } catch {
        if (signal.aborted) break;
      }
    }
    return result;
  }

  async function lookup(value) {
    const address = parseAddress(value);
    if (address?.scope !== 'public') return { status: 'not_applicable' };
    const key = address.address;
    const cached = cachedResults.get(key);
    if (cached) {
      cachedResults.delete(key);
      if (cached.expiresAt > Date.now()) {
        cachedResults.set(key, cached);
        return cached.result;
      }
    }
    if (inFlight.has(key)) return inFlight.get(key);
    if (inFlight.size >= MAX_CONCURRENT_LOOKUPS) return { status: 'unavailable' };
    const pending = resolve(address);
    inFlight.set(key, pending);
    try {
      const result = await pending;
      const ttl = result.status === 'ok' ? DAY : result.status === 'not_found' ? 60 * MINUTE : MINUTE;
      if (cachedResults.size >= MAX_CACHE_SIZE) cachedResults.delete(cachedResults.keys().next().value);
      cachedResults.set(key, { result, expiresAt: Date.now() + ttl });
      return result;
    } finally {
      inFlight.delete(key);
    }
  }

  return { lookup };
}
