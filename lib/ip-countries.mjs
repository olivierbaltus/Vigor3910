import { createReadStream } from 'node:fs';
import { isIP } from 'node:net';
import { basename } from 'node:path';
import { pipeline } from 'node:stream/promises';
import { StringDecoder } from 'node:string_decoder';
import { createGunzip } from 'node:zlib';

const MAX_ROW_LENGTH = 160;
const IPV4_MAPPED_PREFIX = 0xffffn;
const IPV4_MASK = 0xffffffffn;

function ipv4Value(address) {
  return address.split('.').reduce((value, octet) => value * 256 + Number(octet), 0);
}

function ipv4Address(value) {
  return [24, 16, 8, 0].map((shift) => (value >>> shift) & 255).join('.');
}

function ipv6Value(address) {
  const [before, after] = address.split('::');
  const leading = before ? before.split(':') : [];
  const trailing = after ? after.split(':') : [];
  const padding = after === undefined ? [] : Array(8 - leading.length - trailing.length).fill('0');
  return [...leading, ...padding, ...trailing].reduce((value, group) => (value << 16n) + BigInt(`0x${group}`), 0n);
}

function parseIp(input, normalizeMapped = true) {
  if (typeof input !== 'string' || input.length > 128) return null;
  const trimmed = input.trim();
  const address = trimmed.startsWith('[') && trimmed.endsWith(']') ? trimmed.slice(1, -1) : trimmed;
  const version = isIP(address);
  if (version === 4) return { address, version, value: ipv4Value(address) };
  if (version !== 6) return null;

  const normalized = new URL(`http://[${address.split('%', 1)[0]}]/`).hostname.slice(1, -1);
  const value = ipv6Value(normalized);
  if (normalizeMapped && value >> 32n === IPV4_MAPPED_PREFIX) {
    const mapped = Number(value & IPV4_MASK);
    return { address: ipv4Address(mapped), version: 4, value: mapped };
  }
  return { address: normalized, version, value };
}

function ipv4Ranges(prefixes) {
  return prefixes.map((prefix) => {
    const [address, bits] = prefix.split('/');
    const start = ipv4Value(address);
    return [start, start + 2 ** (32 - Number(bits)) - 1];
  });
}

function ipv6Ranges(prefixes) {
  return prefixes.map((prefix) => {
    const [address, bits] = prefix.split('/');
    const start = ipv6Value(address);
    return [start, start + (1n << (128n - BigInt(bits))) - 1n];
  });
}

const PRIVATE_V4 = ipv4Ranges(['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16']);
const SPECIAL_V4 = ipv4Ranges([
  '0.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16',
  '192.0.0.0/24', '192.0.2.0/24', '192.88.99.0/24', '198.18.0.0/15',
  '198.51.100.0/24', '203.0.113.0/24', '224.0.0.0/4', '240.0.0.0/4',
]);
const PUBLIC_V4_EXCEPTIONS = new Set(['192.0.0.9', '192.0.0.10']);
const PRIVATE_V6 = ipv6Ranges(['fc00::/7']);
const GLOBAL_V6 = ipv6Ranges(['2000::/3']);
const SPECIAL_V6 = ipv6Ranges(['2001::/23', '2001:db8::/32', '2002::/16', '3fff::/20']);
const PUBLIC_V6_EXCEPTIONS = ipv6Ranges([
  '2001:1::1/128', '2001:1::2/128', '2001:1::3/128', '2001:3::/32', '2001:4:112::/48',
  '2001:20::/28', '2001:30::/28',
]);

function inRanges(value, ranges) {
  return ranges.some(([start, end]) => value >= start && value <= end);
}

function scopeOf({ address, version, value }) {
  if (version === 4) {
    if (inRanges(value, PRIVATE_V4)) return 'private';
    return inRanges(value, SPECIAL_V4) && !PUBLIC_V4_EXCEPTIONS.has(address) ? 'special' : 'public';
  }

  if (inRanges(value, PRIVATE_V6)) return 'private';
  const isPreferredGlobal = inRanges(value, GLOBAL_V6)
    && (!inRanges(value, SPECIAL_V6) || inRanges(value, PUBLIC_V6_EXCEPTIONS));
  return isPreferredGlobal ? 'public' : 'special';
}

export function parseAddress(input) {
  const parsed = parseIp(input);
  return parsed ? { ...parsed, scope: scopeOf(parsed) } : null;
}

function findCountry(value, ranges) {
  let low = 0;
  let high = ranges.length - 1;

  while (low <= high) {
    const middle = Math.floor((low + high) / 2);
    const { start, end, countryCode } = ranges[middle];
    if (value < start) high = middle - 1;
    else if (value > end) low = middle + 1;
    else return countryCode;
  }
  return null;
}

function countryDatabase(ranges, dataset = null) {
  return {
    available: dataset !== null,
    dataset,
    lookup(input) {
      const parsed = parseAddress(input);
      if (!parsed) return null;
      const { address, scope, value, version } = parsed;
      const countryCode = scope === 'public' ? findCountry(value, ranges[version]) : null;
      return { address, scope, countryCode };
    },
  };
}

function addRange(line, ranges) {
  const fields = line.split(',');
  if (fields.length !== 3) return;
  const [startField, endField, codeField] = fields.map((field) => field.trim().replace(/^"(.*)"$/, '$1'));
  const start = parseIp(startField, false);
  const end = parseIp(endField, false);
  const code = codeField.toUpperCase();
  if (!start || !end || start.version !== end.version || start.value > end.value || !/^[A-Z]{2}$/.test(code)) return;
  ranges[start.version].push({ start: start.value, end: end.value, countryCode: code === 'ZZ' ? null : code });
}

async function collectRanges(chunks, ranges) {
  const decoder = new StringDecoder('utf8');
  let pending = '';

  function collect(text) {
    const lines = text.split('\n');
    for (const [index, part] of lines.entries()) {
      pending = pending !== null && pending.length + part.length <= MAX_ROW_LENGTH ? pending + part : null;
      if (index < lines.length - 1) {
        if (pending !== null) addRange(pending, ranges);
        pending = '';
      }
    }
  }

  for await (const chunk of chunks) collect(decoder.write(chunk));
  collect(`${decoder.end()}\n`);
}

function orderRanges(ranges) {
  ranges.sort((left, right) => left.start < right.start ? -1 : left.start > right.start ? 1 : 0);
  return ranges.every((range, index) => index === 0 || ranges[index - 1].end < range.start);
}

export async function loadCountries(filePath) {
  const empty = { 4: [], 6: [] };
  if (typeof filePath !== 'string' || !filePath) return countryDatabase(empty);

  const ranges = { 4: [], 6: [] };
  try {
    const input = createReadStream(filePath);
    const decoders = /\.gz$/i.test(filePath) ? [createGunzip()] : [];
    await pipeline(input, ...decoders, (chunks) => collectRanges(chunks, ranges));
  } catch {
    return countryDatabase(empty);
  }

  if ((!ranges[4].length && !ranges[6].length) || !orderRanges(ranges[4]) || !orderRanges(ranges[6])) {
    return countryDatabase(empty);
  }
  return countryDatabase(ranges, basename(filePath));
}
