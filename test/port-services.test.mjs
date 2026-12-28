import assert from 'node:assert/strict';
import test from 'node:test';
import { identifyPortService } from '../lib/port-services.mjs';

test('keeps canonical IANA tokens with familiar display labels', () => {
  assert.deepEqual(identifyPortService('TCP', 22), { name: 'ssh', label: 'SSH' });
  assert.deepEqual(identifyPortService('udp', '53'), { name: 'domain', label: 'DNS' });
  assert.deepEqual(identifyPortService(' TCP ', 443), { name: 'https', label: 'HTTPS' });
  assert.deepEqual(identifyPortService('tcp', 3389), { name: 'ms-wbt-server', label: 'RDP' });
  assert.deepEqual(identifyPortService('tcp', 445), { name: 'microsoft-ds', label: 'SMB' });
  assert.deepEqual(identifyPortService('tcp', 1), { name: 'tcpmux', label: 'tcpmux' });
});

test('keeps independent assignments for transport variants', () => {
  assert.deepEqual(identifyPortService('udp', 514), { name: 'syslog', label: 'Syslog' });
  assert.deepEqual(identifyPortService('tcp', 514), { name: 'shell', label: 'shell' });
  assert.equal(identifyPortService('icmp', 443), null);
  assert.equal(identifyPortService('dccp', 22), null);
  assert.equal(identifyPortService('udp', 5146), null);
});

test('leaves invalid, unassigned and dynamic ports unlabeled', () => {
  for (const port of [null, false, 0, -22, 22.5, '2e1', '22,5', 49152, 51820, 65536]) {
    assert.equal(identifyPortService('tcp', port), null, String(port));
  }
  assert.equal(identifyPortService('__proto__', 22), null);
});
