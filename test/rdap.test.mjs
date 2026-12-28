import test from 'node:test';
import assert from 'node:assert/strict';
import { createRdap } from '../lib/rdap.mjs';

const IPV4_BOOTSTRAP = 'https://data.iana.org/rdap/ipv4.json';
const IPV6_BOOTSTRAP = 'https://data.iana.org/rdap/ipv6.json';
const ARIN = 'https://rdap.arin.net/registry/';
const APNIC = 'https://rdap.apnic.net/';
const RIPE = 'https://rdap.db.ripe.net/';

function ipv4Bootstrap(...services) {
  return Response.json({ services });
}

function ipNetwork(fields = {}) {
  return Response.json({ objectClassName: 'ip network', ...fields });
}

function mockRdap(respond) {
  const calls = [];
  const rdap = createRdap({ fetchImpl: async (url, options) => {
    calls.push(url);
    assert.equal(options.redirect, 'manual');
    assert.ok(options.signal instanceof AbortSignal);
    return respond(url);
  } });
  return { ...rdap, calls };
}

test('makes no network requests for private, special-purpose or invalid input', async () => {
  const { lookup, calls } = mockRdap(() => assert.fail('Unexpected request'));
  for (const address of [undefined, 'not a host', '8.8.8.8@localhost', '8.8.8.8:443', '10.1.2.3', '100.64.1.2',
    '169.254.1.2', '127.0.0.1', '192.0.2.1', '198.51.100.10', '224.1.2.3', '::', '::1', 'fe80::1%12',
    'fc00::1', '2001:db8::1', '::ffff:192.168.10.10']) {
    assert.deepEqual(await lookup(address), { status: 'not_applicable' }, String(address));
  }
  assert.deepEqual(calls, []);
});

test('looks up the longest IPv4 prefix and returns only selected registration metadata', async () => {
  const { lookup, calls } = mockRdap((url) => {
    if (url === IPV4_BOOTSTRAP) return ipv4Bootstrap([['8.0.0.0/8'], [ARIN]], [['8.8.8.0/24'], [RIPE]]);
    assert.equal(url, `${RIPE}ip/8.8.8.8`);
    return ipNetwork({
      name: 'EXAMPLE-NET', handle: 'EXAMPLE-8', startAddress: '8.8.8.0', endAddress: '8.8.8.255',
      type: 'DIRECT ALLOCATION', country: 'be',
      cidr0_cidrs: [{ v4prefix: '8.8.8.0', length: 24 }, { v4prefix: '8.8.8.0', length: 99 }],
      entities: [
        { roles: ['registrant'], vcardArray: ['vcard', [['kind', {}, 'text', 'individual'], ['fn', {}, 'text', 'Test Contact']]] },
        { roles: ['abuse'], vcardArray: ['vcard', [['fn', {}, 'text', 'Abuse Contact']]] },
        { roles: ['registrant'], vcardArray: ['vcard', [
          ['kind', {}, 'text', 'org'], ['fn', {}, 'text', 'Example Network'],
          ['email', {}, 'text', 'abuse@example.test'], ['tel', {}, 'text', '+32 12345678'],
        ]] },
      ],
      events: [
        { eventAction: 'registration', eventDate: '2000-01-01T10:00:00Z' },
        { eventAction: 'last changed', eventDate: '2020-05-01T18:00:00+02:00' },
        { eventAction: 'last update of RDAP database', eventDate: '2026-01-01T10:00:00Z' },
      ],
    });
  });

  const expected = {
    status: 'ok', registry: 'RIPE NCC', url: `${RIPE}ip/8.8.8.8`,
    name: 'EXAMPLE-NET', handle: 'EXAMPLE-8', organization: 'Example Network',
    startAddress: '8.8.8.0', endAddress: '8.8.8.255', cidrs: ['8.8.8.0/24'],
    countryCode: 'BE', updatedAt: '2020-05-01T16:00:00.000Z', registeredAt: '2000-01-01T10:00:00.000Z', type: 'DIRECT ALLOCATION',
  };
  const results = await Promise.all([lookup('8.8.8.8'), lookup('::ffff:8.8.8.8')]);
  assert.deepEqual(results, [expected, expected]);
  assert.deepEqual(await lookup('8.8.8.8'), expected);
  assert.deepEqual(calls, [IPV4_BOOTSTRAP, `${RIPE}ip/8.8.8.8`]);
});

test('canonicalizes IPv6 and matches the most specific IANA IPv6 prefix', async () => {
  const { lookup, calls } = mockRdap((url) => {
    if (url === IPV6_BOOTSTRAP) return Response.json({ services: [
      [['2a00::/12'], [RIPE]], [['2a00:1450::/32'], [APNIC]],
    ] });
    assert.equal(url, `${APNIC}ip/2a00:1450::1`);
    return ipNetwork({ handle: 'TEST-IPV6' });
  });
  assert.deepEqual(await lookup('2A00:1450:0:0:0:0:0:1'), {
    status: 'ok', registry: 'APNIC', url: `${APNIC}ip/2a00:1450::1`, handle: 'TEST-IPV6',
  });
  assert.equal((await lookup('2a00:1450::1')).status, 'ok');
  assert.deepEqual(calls, [IPV6_BOOTSTRAP, `${APNIC}ip/2a00:1450::1`]);
});

test('follows approved RDAP redirects to a covering prefix only', async () => {
  const referral = 'https://jpnic.rdap.apnic.net/ip/1.1.1.0/24';
  const { lookup, calls } = mockRdap((url) => {
    if (url === IPV4_BOOTSTRAP) return ipv4Bootstrap([['1.0.0.0/8'], [APNIC]]);
    if (url === `${APNIC}ip/1.1.1.1`) return Response.redirect(referral, 307);
    assert.equal(url, referral);
    return ipNetwork({ country: 'JP' });
  });
  assert.deepEqual(await lookup('1.1.1.1'), { status: 'ok', registry: 'JPNIC', url: referral, countryCode: 'JP' });
  assert.deepEqual(calls, [IPV4_BOOTSTRAP, `${APNIC}ip/1.1.1.1`, referral]);
});

test('rejects disallowed bootstrap hosts and unsafe, unencrypted or unrelated redirect targets', async () => {
  const initial = `${ARIN}ip/8.8.8.8`;
  const badReferrals = [
    'https://127.0.0.1/ip/8.8.8.8', 'https://rdap.arin.net.example.test/registry/ip/8.8.8.8',
    'http://rdap.arin.net/registry/ip/8.8.8.8', 'https://rdap.arin.net:444/registry/ip/8.8.8.8',
    'https://rdap.arin.net@rdap.arin.net/registry/ip/8.8.8.8', `${ARIN}entity/EXAMPLE`,
    `${ARIN}ip/8.8.8.8?request=extra`, `${ARIN}ip/8.8.4.4`, `${ARIN}ip/8.8.4.0/24`,
  ];
  for (const redirect of badReferrals) {
    const { lookup, calls } = mockRdap((url) => {
      if (url === IPV4_BOOTSTRAP) return ipv4Bootstrap([['8.0.0.0/8'], [ARIN]]);
      assert.equal(url, initial);
      return Response.redirect(redirect);
    });
    assert.deepEqual(await lookup('8.8.8.8'), { status: 'unavailable' }, redirect);
    assert.deepEqual(calls, [IPV4_BOOTSTRAP, initial], redirect);
  }

  const { lookup, calls } = mockRdap(() => ipv4Bootstrap(
    [['8.0.0.0/8'], [ARIN]], [['8.8.8.0/24'], ['https://host.example.test/']],
  ));
  assert.deepEqual(await lookup('8.8.8.8'), { status: 'unavailable' });
  assert.deepEqual(calls, [IPV4_BOOTSTRAP]);
});

test('distinguishes no registration from temporary registry failures and rejects unrelated network records', async () => {
  const { lookup, calls } = mockRdap((url) => {
    if (url === IPV4_BOOTSTRAP) return ipv4Bootstrap([['8.0.0.0/8'], [ARIN]]);
    if (url === `${ARIN}ip/8.8.8.8`) return new Response(null, { status: 404 });
    if (url === `${ARIN}ip/8.8.4.4`) return new Response(null, { status: 429 });
    return ipNetwork({ startAddress: '9.0.0.0', endAddress: '9.255.255.255' });
  });
  assert.deepEqual(await lookup('1.1.1.1'), { status: 'not_found' });
  assert.equal((await lookup('8.8.8.8')).status, 'not_found');
  assert.equal((await lookup('8.8.4.4')).status, 'unavailable');
  assert.equal((await lookup('8.8.5.5')).status, 'unavailable');
  assert.equal((await lookup('8.8.8.8')).status, 'not_found');
  assert.deepEqual(calls, [IPV4_BOOTSTRAP, `${ARIN}ip/8.8.8.8`, `${ARIN}ip/8.8.4.4`, `${ARIN}ip/8.8.5.5`]);
});

test('honors a bounded result cache', async () => {
  const { lookup, calls } = mockRdap((url) => url === IPV4_BOOTSTRAP
    ? ipv4Bootstrap([['8.0.0.0/8'], [ARIN]]) : ipNetwork());
  for (let index = 0; index <= 512; index++) {
    await lookup(`8.2.${Math.floor(index / 256)}.${index % 256}`);
  }
  await lookup('8.2.2.0');
  assert.equal(calls.length, 514);
  await lookup('8.2.0.0');
  assert.equal(calls.length, 515);
});
