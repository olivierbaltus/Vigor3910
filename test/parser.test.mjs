import test from 'node:test';
import assert from 'node:assert/strict';
import { parseLine } from '../lib/parser.mjs';

const receivedAt = new Date('2026-01-02T18:00:00.000Z');

test('parses Web UI attempts independently of the Syslog envelope', () => {
  const raw = '<181>1 2026-01-02T16:34:12.123+01:00 192.0.2.1 DrayTek - - - [Web]WebUI login fail from IP 198.51.100.24, authenticating using local admin account [username and, or password is invalid][admin]';
  assert.deepEqual(parseLine(raw, receivedAt), {
    timestamp: '2026-01-02T15:34:12.123Z',
    source: '198.51.100.24',
    service: 'Web administration',
    category: 'management',
    outcome: 'failure',
    username: 'admin',
    raw,
  });
  assert.equal(parseLine('[Web]WebUI login success from IP 192.0.2.10, authenticating using local admin account [admin]', null).outcome, 'success');
  assert.equal(parseLine('[Web]WebUI login fail, Invalid user!', null).source, null);
  assert.equal(parseLine('[Web]WebUI login fail, Invalid user!', null).timestamp, null);
  assert.equal(parseLine('[SSH]Login fail from IP [2001:0DB8:0::5]:57231', receivedAt).source, '2001:db8::5');
});

test('handles router exports and recent year boundaries without moving unzoned times to UTC', () => {
  const expected = new Date(2025, 11, 31, 23, 55, 12).toISOString();
  assert.equal(parseLine('<181>Dec 31 23:55:12 fw: [Web]WebUI login fail, Invalid user!', receivedAt).timestamp, expected);
  assert.equal(parseLine('176570:Dec 31 23:55:12 fw: [Web]WebUI login fail, Invalid user!', receivedAt).timestamp, expected);
  assert.equal(parseLine('2025-12-31 23:55:12 [Web]WebUI login fail, Invalid user!', receivedAt).timestamp, expected);
  assert.equal(parseLine('2025-02-31 23:55:12 [Web]WebUI login fail, Invalid user!', receivedAt).timestamp, null);
  assert.equal(parseLine('[Web]WebUI login fail, Invalid user!', receivedAt).timestamp, receivedAt.toISOString());
});

test('captures an inbound rule action separately from authentication and preserves the target', () => {
  const vl = '[FILTER][Block][WAN->Localhost, 0:53:53 ][@S:R=6:1, 198.51.100.24:60475->203.0.113.8:443][TCP]';
  const event = parseLine(vl, null);
  assert.equal(event.category, 'firewall');
  assert.equal(event.outcome, 'blocked');
  assert.equal(event.source, '198.51.100.24');
  assert.equal(event.service, 'TCP :443');
  assert.equal(event.direction, 'WAN->Localhost');
  assert.equal(event.flowDirection, 'inbound');
  assert.equal(event.sourcePort, 60475);
  assert.equal(event.destination, '203.0.113.8');
  assert.equal(event.destinationPort, 443);
  assert.equal(event.protocol, 'TCP');
  assert.equal(event.filterRule, '6:1');
  assert.equal(event.detection, undefined);

  const v6 = '[FILTER][Pass][WAN2 -> LAN, 0:53:53 ][@S:R=6:1, [2001:db8::a]:60475->[2001:db8::b]:8443][TCP]';
  assert.equal(parseLine(v6, null).source, '2001:db8::a');
  assert.equal(parseLine(v6, null).outcome, 'passed');
  assert.equal(parseLine(v6, null).direction, 'WAN2->LAN');
  assert.equal(parseLine(v6, null).destinationPort, 8443);

  const icmp = '[FILTER][Block][WAN->Localhost][@S:R=6:1, 198.51.100.24->203.0.113.8][ICMP]';
  assert.equal(parseLine(icmp, null).service, 'ICMP');
  assert.equal(parseLine(icmp, null).destinationPort, null);
  assert.equal(parseLine(vl.replace('WAN->Localhost', 'LAN/RT/VPN->WAN'), null).flowDirection, 'outbound');
  assert.equal(parseLine(vl.replace('WAN->Localhost', 'LAN->LAN'), null).flowDirection, 'internal');
});

test('detects explicit VPN authentication errors and active remote tunnels', () => {
  const vpn = parseLine('[PPTP][Radius/LDAP][0:admin][@198.51.100.24] Radius authentication fail', null);
  assert.equal(vpn.source, '198.51.100.24');
  assert.equal(vpn.username, 'admin');
  assert.equal(vpn.service, 'PPTP');
  assert.equal(vpn.category, 'vpn');
  assert.equal(vpn.outcome, 'failure');
  assert.equal(parseLine('[PPTP][@198.51.100.24] -CHAP Login Failed ()', null).outcome, 'failure');
  assert.equal(parseLine('Incoming Call Failed : No Such Entry for alicia', null).username, 'alicia');
  assert.equal(parseLine('[SSL]Portal login fail from IP 198.51.100.24!', null).service, 'SSL VPN');
  assert.equal(parseLine('[Dynamic][UP][IPsec][@198.51.100.24]', null).outcome, 'success');
  assert.equal(parseLine('[IPSEC/IKE][remote:198.51.100.24] AUTHENTICATION_FAILED', null).source, '198.51.100.24');
  assert.equal(vpn.detection, undefined);
});

test('records scan and force-protection blocks as network protection events', () => {
  const scan = parseLine('[DOS][Block][port_scan][198.51.100.24:53110->203.0.113.8:443][TCP]', null);
  assert.equal(scan.source, '198.51.100.24');
  assert.equal(scan.service, 'Port scan · TCP :443');
  assert.equal(scan.category, 'firewall');
  assert.equal(scan.outcome, 'blocked');
  assert.equal(scan.detection.type, 'port_scan');
  assert.equal(scan.filterRule, undefined);

  const flagScan = parseLine('"2026-12-03 19:40:25Z", "[DOS][Block][tcp_flag, scanner=no_flags][198.51.100.24:35953->203.0.113.8:0][TCP][HLen=20, Flag=]"', null);
  assert.equal(flagScan.timestamp, '2026-12-03T19:40:25.000Z');
  assert.equal(flagScan.source, '198.51.100.24');
  assert.equal(flagScan.sourcePort, 35953);
  assert.equal(flagScan.destination, '203.0.113.8');
  assert.equal(flagScan.destinationPort, 0);
  assert.equal(flagScan.protocol, 'TCP');
  assert.equal(flagScan.outcome, 'blocked');
  assert.deepEqual(flagScan.detection, { type: 'port_scan', label: 'Port scan', detail: 'tcp_flag, scanner=no_flags' });
  const bfp = parseLine('[BFP]198.51.100.24 was blocked by Brute Force Protection', null);
  assert.equal(bfp.source, '198.51.100.24');
  assert.equal(bfp.outcome, 'blocked');
  assert.equal(bfp.detection.type, 'brute_force');
  const flood = parseLine('[DOS][Block][udp_flood][198.51.100.24:53110->203.0.113.8:443, 1550 Pkts][UDP]', null);
  assert.equal(flood.detection.type, 'flood');
  assert.equal(flood.destinationPort, 443);

  const reputation = parseLine('[IP Reputation][WAN->Localhost][DROP][198.51.100.24:1712 -> 203.0.113.8:23][TCP][reputation:13][Windows Exploits + Scanners]', null);
  assert.equal(reputation.source, '198.51.100.24');
  assert.equal(reputation.flowDirection, 'inbound');
  assert.equal(reputation.outcome, 'blocked');
  assert.deepEqual(reputation.detection, { type: 'ip_reputation', label: 'IP reputation', detail: 'Score 13 · Windows Exploits + Scanners' });
});

test('parses exported Local User observations, including inferred and unknown direction', () => {
  const raw = '"2026-12-02 21:15:16", "Local User (MAC=AA-BB-CC-00-11-22): 192.168.10.11:57431 -> 8.8.4.4:53 (UDP) "';
  const event = parseLine(raw, null);
  assert.equal(event.timestamp, new Date(2026, 11, 2, 21, 15, 16).toISOString());
  assert.equal(event.category, 'traffic');
  assert.equal(event.outcome, 'observed');
  assert.equal(event.source, '192.168.10.11');
  assert.equal(event.sourcePort, 57431);
  assert.equal(event.destination, '8.8.4.4');
  assert.equal(event.destinationPort, 53);
  assert.equal(event.protocol, 'UDP');
  assert.equal(event.flowDirection, 'outbound');
  assert.equal(event.directionInferred, true);
  assert.equal(event.detection, undefined);
  assert.equal(parseLine(raw.replace('8.8.4.4', '10.0.0.2'), null).flowDirection, 'internal');
  assert.equal(parseLine(raw.replace('8.8.4.4', '100.64.10.11'), null).flowDirection, undefined);
  assert.equal(parseLine(raw.replace('8.8.4.4', '203.0.113.8'), null).flowDirection, undefined);
  assert.equal(parseLine(raw.replace('8.8.4.4', '[2001:4860:4860::8844]'), null).flowDirection, 'outbound');
  assert.equal(parseLine(raw.replace('8.8.4.4', '[2001:db8::8]'), null).flowDirection, undefined);
});

test('preserves port-forward observations without presuming a WAN origin', () => {
  for (const prefix of ['Virtual Server', 'Open port']) {
    const raw = `${prefix}: 198.51.100.24:62898 -> 192.168.1.10:3389 (TCP)`;
    const event = parseLine(raw, null);
    assert.equal(event.category, 'traffic');
    assert.equal(event.outcome, 'observed');
    assert.equal(event.destinationPort, 3389);
    assert.equal(event.flowDirection, undefined);
    assert.equal(event.detection, undefined);
  }
});

test('keeps transport lines without a MAC and distinguishes closure from authentication', () => {
  const tcp = '"2026-12-02 21:15:16", "Local User: 192.168.10.11:57431 -> 8.8.4.4:443 (TCP) close connection"';
  const event = parseLine(tcp, null);
  assert.equal(event.outcome, 'observed');
  assert.equal(event.phase, 'closed');
  assert.equal(event.flowDirection, 'outbound');
  const icmp = parseLine('"2026-12-02 21:15:16", "Local User: 192.168.10.11 -> 8.8.8.8 (ICMP) Echo Reply"', null);
  assert.equal(icmp.protocol, 'ICMP');
  assert.equal(icmp.outcome, 'observed');
  assert.equal(icmp.phase, undefined);
  assert.equal(icmp.destinationPort, null);
});

test('ignores companion notices, speculative VPN outcomes and unrelated router traffic', () => {
  const ignored = [
    'Local User (MAC=12-34-56-78-90-AB): 192.0.2.10 DNS -> 192.0.2.1 inquire example.invalid',
    'Virtual Server: 198.51.100.24:62898',
    'PPTP accept client from 198.51.100.24:50212 ...',
    '[PPTP][Radius/LDAP][0:][@198.51.100.24] I/O read error, fast close',
    'OpenVPN (VPN-11, 198.51.100.24) HARD RESET V2, start negotiation',
    '[Unknown][DOWN][OpenVPN]',
    '[IPSEC/IKE][Local][502:-][@198.51.100.24] malformed payload: probable authentication (preshared secret) failure',
    'CHAP Login Failed (VPN : L2L Dial-out, Profile index = 2, Name = Example)',
    'Temporary deny PPTP client from 198.51.100.24',
    '[BFP] 198.51.100.24 was unblocked',
    '[Web]WebUI login success\nsecond record',
    '[Web]WebUI login success ' + ' '.repeat(8192),
  ];
  for (const raw of ignored) assert.equal(parseLine(raw, null), null, raw);
});
