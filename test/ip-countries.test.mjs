import assert from 'node:assert/strict';
import { mkdtemp, rmdir, unlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { gzipSync } from 'node:zlib';
import { loadCountries, parseAddress } from '../lib/ip-countries.mjs';

async function fixture(t, name, contents) {
  const directory = await mkdtemp(join(tmpdir(), 'vigor-country-test-'));
  const path = join(directory, name);
  await writeFile(path, contents);
  t.after(async () => {
    await unlink(path);
    await rmdir(directory);
  });
  return path;
}

test('canonicalizes IPv4, IPv6 and mapped IPv6 for geography and CIDR comparison', () => {
  assert.deepEqual(parseAddress('  [::FFFF:192.168.10.11]  '), {
    address: '192.168.10.11', version: 4, value: 3232238091, scope: 'private',
  });
  assert.deepEqual(parseAddress('2001:0DB8:0:0:0:0:0:12'), {
    address: '2001:db8::12', version: 6, value: 0x20010db8000000000000000000000012n, scope: 'special',
  });
  assert.equal(parseAddress('[fe80::a%12]').address, 'fe80::a');
  assert.equal(parseAddress('999.0.0.1'), null);
  assert.equal(parseAddress('8.8.8.8:443'), null);
});

test('distinguishes locally assigned, reserved and globally routable ranges', () => {
  for (const address of ['10.0.0.1', '172.31.0.1', '192.168.255.254', 'fd12::a']) {
    assert.equal(parseAddress(address).scope, 'private', address);
  }
  for (const address of ['0.0.0.0', '100.64.0.1', '127.0.0.1', '169.254.1.1', '192.0.2.1',
    '198.51.100.1', '203.0.113.1', '224.0.0.1', '255.255.255.255', '::', '::1', 'fe80::1',
    '2001:db8::12', '3fff::12', 'ff02::1']) {
    assert.equal(parseAddress(address).scope, 'special', address);
  }
  assert.equal(parseAddress('8.8.8.8').scope, 'public');
  assert.equal(parseAddress('2001:4860:4860::8888').scope, 'public');
});

test('loads gzipped CSV and searches ordered IPv4 and IPv6 ranges at their boundaries', async (t) => {
  const file = await fixture(t, 'dbip-test-2026-12.csv.gz', gzipSync([
    '2001:4860:4860::8888,2001:4860:4860::88ff,DE',
    '9.8.0.0,9.8.0.255,FR',
    'invalid,row,GB',
    '1.0.0.0,1.0.0.255,BE',
    '1.0.1.0,1.0.1.255,ZZ',
    '10.0.0.0,10.255.255.255,US',
    '::ffff:0:0,::ffff:ffff:ffff,ZZ',
    'overflow '.repeat(30),
    '"1.0.2.0","1.0.2.255","LU"',
  ].join('\r\n')));
  const database = await loadCountries(file);
  assert.equal(database.available, true);
  assert.equal(database.dataset, 'dbip-test-2026-12.csv.gz');
  assert.deepEqual(database.lookup('::ffff:1.0.0.255'), { address: '1.0.0.255', scope: 'public', countryCode: 'BE' });
  assert.equal(database.lookup('1.0.1.0').countryCode, null);
  assert.equal(database.lookup('1.0.2.255').countryCode, 'LU');
  assert.equal(database.lookup('1.0.3.0').countryCode, null);
  assert.equal(database.lookup('9.8.0.0').countryCode, 'FR');
  assert.equal(database.lookup('9.8.1.0').countryCode, null);
  assert.equal(database.lookup('2001:4860:4860::8888').countryCode, 'DE');
  assert.equal(database.lookup('2001:4860:4860::8900').countryCode, null);
  assert.equal(database.lookup('10.0.0.8').countryCode, null);
  assert.equal(database.lookup('name.invalid'), null);
});

test('falls back for corrupt, missing or overlapping datasets', async (t) => {
  const corruptFile = await fixture(t, 'bad.csv.gz', 'invalid gzip');
  const overlappingFile = await fixture(t, 'overlapping.csv', '1.0.0.0,1.0.0.255,BE\n1.0.0.5,1.0.1.255,FR');
  for (const file of [corruptFile, `${corruptFile}.missing`, overlappingFile]) {
    const database = await loadCountries(file);
    assert.equal(database.available, false);
    assert.equal(database.dataset, null);
    assert.deepEqual(database.lookup('1.0.0.15'), { address: '1.0.0.15', scope: 'public', countryCode: null });
    assert.deepEqual(database.lookup('192.168.0.2'), { address: '192.168.0.2', scope: 'private', countryCode: null });
  }
});
