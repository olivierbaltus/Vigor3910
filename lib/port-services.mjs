import { portRegistry } from './port-registry.mjs';

const LAST_USER_PORT = 49151;
const FRIENDLY_NAMES = new Map([
  ['bgp', 'BGP'],
  ['bootpc', 'BOOTP client'],
  ['bootps', 'BOOTP server'],
  ['dhcpv6-client', 'DHCPv6 client'],
  ['dhcpv6-server', 'DHCPv6 server'],
  ['domain', 'DNS'],
  ['domain-s', 'Encrypted DNS'],
  ['ftp', 'FTP'],
  ['ftp-data', 'FTP data'],
  ['ftps', 'FTPS'],
  ['http', 'HTTP'],
  ['http-alt', 'Alternate HTTP'],
  ['https', 'HTTPS'],
  ['imap', 'IMAP'],
  ['imaps', 'IMAPS'],
  ['ipsec-nat-t', 'IPsec NAT-T'],
  ['isakmp', 'IKE / ISAKMP'],
  ['kerberos', 'Kerberos'],
  ['l2tp', 'L2TP'],
  ['ldap', 'LDAP'],
  ['ldaps', 'LDAPS'],
  ['llmnr', 'LLMNR'],
  ['mdns', 'mDNS'],
  ['microsoft-ds', 'SMB'],
  ['ms-sql-s', 'Microsoft SQL Server'],
  ['ms-wbt-server', 'RDP'],
  ['mysql', 'MySQL'],
  ['netbios-dgm', 'NetBIOS datagrams'],
  ['netbios-ns', 'NetBIOS name service'],
  ['netbios-ssn', 'NetBIOS session'],
  ['ntp', 'NTP'],
  ['openvpn', 'OpenVPN'],
  ['pop3', 'POP3'],
  ['pop3s', 'POP3S'],
  ['postgresql', 'PostgreSQL'],
  ['pptp', 'PPTP'],
  ['rfb', 'RFB / VNC'],
  ['rtsp', 'RTSP'],
  ['sip', 'SIP'],
  ['sips', 'SIPS'],
  ['smtp', 'SMTP'],
  ['snmp', 'SNMP'],
  ['snmptrap', 'SNMP notifications'],
  ['ssh', 'SSH'],
  ['submission', 'SMTP submission'],
  ['submissions', 'Secure SMTP submission'],
  ['syslog', 'Syslog'],
  ['syslog-tls', 'Encrypted Syslog'],
  ['telnet', 'Telnet'],
]);

export function identifyPortService(protocol, port) {
  if (typeof protocol !== 'string') return null;
  const transport = protocol.trim().toLowerCase();
  if (!Object.hasOwn(portRegistry, transport)) return null;

  const number = typeof port === 'string' && /^\d{1,5}$/.test(port.trim()) ? Number(port) : port;
  if (!Number.isInteger(number) || number < 1 || number > LAST_USER_PORT) return null;

  const name = portRegistry[transport][number];
  if (!name) return null;
  return { name, label: FRIENDLY_NAMES.get(name.toLowerCase()) ?? name };
}
