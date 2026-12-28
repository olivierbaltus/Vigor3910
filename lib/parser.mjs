import { isIP } from 'node:net';

const MAX_LINE_LENGTH = 8192;
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
const FULL_DATE = /^(\d{4})[-/](\d{2})[-/](\d{2})[ T](\d{2}:\d{2}:\d{2})(\.\d+)?(?: ?(Z|[+-]\d{2}:?\d{2}))?(?=$|[\s\]",;])/i;
const SYSLOG_DATE = /^([a-z]{3})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})(?=$|[\s\]",;])/i;
const FIREWALL_FILTER = /\[FILTER\]\s*\[(block|pass)\]\s*\[([^,\]]+)(?:,[^\]]*)?\]/i;
const DOS_BLOCK = /\[DOS\]\s*\[Block\]\s*\[([a-z0-9_ -]+)(?:,\s*([^\]]+))?\]/i;
const REPUTATION_BLOCK = /\[IP Reputation\]\s*\[([^\]]+)\]\s*\[DROP\]/i;
const ROUTER_SIDE = String.raw`WAN\d*|Localhost|(?:LAN\d*|RT|VPN)(?:\/(?:LAN\d*|RT|VPN))*`;
const ROUTER_DIRECTION = new RegExp(String.raw`^\s*(${ROUTER_SIDE})\s*(?:->|→)\s*(${ROUTER_SIDE})\s*$`, 'i');
const ADDRESS_TOKEN = String.raw`\[[^\]\s]+\](?::\d+)?|[0-9a-f:.]+`;
const FLOW_ENDPOINTS = String.raw`(${ADDRESS_TOKEN})\s*(?:->|→)\s*(${ADDRESS_TOKEN})`;
const FILTER_FLOW = new RegExp(String.raw`(?:^|[\s,\[])${FLOW_ENDPOINTS}\s*(?:,[^\]]+)?\]\s*\[([a-z0-9/-]+)\]`, 'i');
const TRAFFIC_FLOW = new RegExp(String.raw`^${FLOW_ENDPOINTS}\s*\((TCP|UDP|ICMP(?:v6)?)\)`, 'i');
const LOCAL_USER = /\bLocal User(?:\s*\(MAC=[\da-f:-]+\))?\s*:\s*/i;
const PORT_FORWARD = /\b(?:Virtual Server|Open Port)\s*:\s*/i;
const VPN_TUNNEL_UP = /\[(?:Dynamic|(?:Remote )?Dial-in)\]\s*\[UP\]\s*\[(IPsec|PPTP|L2TP(?: over IPsec)?|SSL(?: VPN|Tunnel)?|OpenVPN|WireGuard|IKEv2)\]/i;

function normalizedAddress(value) {
  if (!value) return null;
  const address = value.trim().replace(/^\[|\]$/g, '');
  if (isIP(address) === 4) return address;
  const unscopedAddress = address.split('%')[0];
  if (isIP(unscopedAddress) === 6) {
    return new URL(`http://[${unscopedAddress}]/`).hostname.slice(1, -1);
  }
  return null;
}

function endpoint(token) {
  const withPort = /^(?:\[([^\]]+)\]|([\d.]+)):(\d{1,5})$/.exec(token);
  if (!withPort) return { address: normalizedAddress(token), port: null };
  const port = Number(withPort[3]);
  return { address: normalizedAddress(withPort[1] ?? withPort[2]), port: port <= 65535 ? port : null };
}

function sourceFromMessage(message) {
  const tokens = [
    message.match(/\[@(\[[^\]]+\](?::\d+)?|[^\]\s,]+)\]/i)?.[1],
    message.match(/\bfrom\s+(?:IP(?: address)?\s+)?(\[[^\]]+\](?::\d+)?|[^\s,;)!\]]+)/i)?.[1],
    message.match(/\[(?:remote|peer)\s*:\s*(\[[^\]]+\](?::\d+)?|[^\]\s,]+)\]/i)?.[1],
  ];
  for (const token of tokens) {
    if (!token) continue;
    const { address, port } = endpoint(token.replace(/\.$/, ''));
    if (address) return { source: address, ...(port === null ? {} : { sourcePort: port }) };
  }
  return { source: null };
}

function isoDate(year, month, day, time, suffix = '') {
  const probe = new Date(Date.UTC(year, month - 1, day));
  if (probe.getUTCFullYear() !== year || probe.getUTCMonth() !== month - 1 || probe.getUTCDate() !== day) {
    return null;
  }
  const calendar = `${year}-${String(month).padStart(2, '0')}-${String(day).padStart(2, '0')}`;
  const value = new Date(`${calendar}T${time}${suffix}`);
  return Number.isNaN(value.valueOf()) ? null : value.toISOString();
}

function readTimestamp(raw, receivedAt) {
  let start = raw.replace(/^<\d{1,3}>\s*(?:\d{1,3}\s+)?/, '');
  start = start.replace(/^\d+:(?=\s*[A-Za-z]{3}\s)/, '').replace(/^[\["\s]+/, '');
  const full = start.match(FULL_DATE);
  if (full) {
    const [, year, month, day, time, fraction = '', offset = ''] = full;
    return isoDate(Number(year), Number(month), Number(day), time, fraction + offset.toUpperCase());
  }

  const short = start.match(SYSLOG_DATE);
  const reference = receivedAt instanceof Date && !Number.isNaN(receivedAt.valueOf()) ? receivedAt : null;
  if (!short) return reference?.toISOString() ?? null;

  // RFC 3164 carries no year or zone. Use the nearby past year and the host's local zone.
  const [, label, day, time] = short;
  const month = MONTHS.findIndex((entry) => entry.toLowerCase() === label.toLowerCase()) + 1;
  const now = reference ?? new Date();
  const year = now.getFullYear();
  const currentYear = isoDate(year, month, Number(day), time);
  if (currentYear && Date.parse(currentYear) <= now.valueOf() + 2 * 86400_000) return currentYear;
  return isoDate(year - 1, month, Number(day), time);
}

function cleanUsername(candidate) {
  const name = candidate?.trim();
  if (!name || name.length > 128 || /^(?:invalid (?:user|password)!?|username and,? or password is invalid)$/i.test(name)) {
    return null;
  }
  return name;
}

function username(message) {
  const localAccount = message.match(/\blocal admin account\s*((?:\[[^\]]*\]\s*)+)/i);
  const bracketed = localAccount?.[1].match(/\[([^\]]*)\]\s*$/);
  const radius = message.match(/\[Radius(?:\/LDAP)?\]\s*\[\d+:([^\]]*)\]/i);
  const named = message.match(/\b(?:username|user)\s*[=:]\s*["']?([^\s,;\]"']+)/i);
  return cleanUsername(bracketed?.[1] ?? radius?.[1] ?? named?.[1]);
}

function vpnService(message) {
  if (/\b(?:SSL VPN|SSL\s*Tunnel)\b|\[SSL\]/i.test(message)) return 'SSL VPN';
  if (/\bOpenVPN\b/i.test(message)) return 'OpenVPN';
  if (/\bWireGuard\b/i.test(message)) return 'WireGuard';
  if (/\bL2TP\b/i.test(message)) return 'L2TP';
  if (/\bPPTP\b/i.test(message)) return 'PPTP';
  if (/\b(?:IPsec|IKEv2)\b/i.test(message)) return 'IPsec';
  return 'VPN';
}

function routerDirection(value) {
  const match = ROUTER_DIRECTION.exec(value);
  if (!match) return { direction: null };
  const [origin, target] = match.slice(1).map((side) => /^localhost$/i.test(side) ? 'Localhost' : side.toUpperCase());
  const direction = `${origin}->${target}`;
  const fromWan = origin.startsWith('WAN');
  const toWan = target.startsWith('WAN');
  if (fromWan && toWan) return { direction };
  return { direction, flowDirection: fromWan ? 'inbound' : toWan ? 'outbound' : 'internal' };
}

function addressScope(address) {
  const version = isIP(address ?? '');
  if (version === 4) {
    const [first, second, third] = address.split('.').map(Number);
    if (first === 10 || (first === 172 && second >= 16 && second <= 31)
      || (first === 192 && second === 168) || (first === 169 && second === 254)) return 'private';
    if ([0, 127].includes(first) || first >= 224 || (first === 100 && second >= 64 && second <= 127)
      || (first === 192 && ((second === 0 && [0, 2].includes(third)) || (second === 88 && third === 99)))
      || (first === 198 && ([18, 19].includes(second) || (second === 51 && third === 100)))
      || (first === 203 && second === 0 && third === 113)) return null;
    return 'public';
  }
  if (version === 6) {
    if (/^(?:f[cd]|fe[89ab])/i.test(address)) return 'private';
    if (/^[23][\da-f]{3}:/i.test(address) && !/^(?:2001:(?:db8:|[0-9a-f]{0,2}:)|2002:|3fff:)/i.test(address)) return 'public';
  }
  return null;
}

function flowDetails(match) {
  const origin = match ? endpoint(match[1]) : null;
  const target = match ? endpoint(match[2]) : null;
  return {
    source: origin?.address ?? null,
    sourcePort: origin?.port ?? null,
    destination: target?.address ?? null,
    destinationPort: target?.port ?? null,
    protocol: match?.[3].toUpperCase() ?? null,
  };
}

function flowService({ protocol, destinationPort }) {
  if (!protocol) return 'Network traffic';
  return destinationPort === null ? protocol : `${protocol} :${destinationPort}`;
}

function firewallEvent(message, marker, outcome, directions, detection) {
  const tail = message.slice(marker.index + marker[0].length);
  const endpoints = flowDetails(tail.match(FILTER_FLOW));
  const service = flowService(endpoints);
  return {
    ...endpoints,
    ...directions,
    ...(detection ? { detection } : {}),
    service: detection ? `${detection.label} · ${service}` : service,
    category: 'firewall',
    outcome,
    username: null,
  };
}

function localTrafficEvent(message, marker, isLocalUser) {
  const tail = message.slice(marker.index + marker[0].length);
  const flow = tail.match(TRAFFIC_FLOW);
  const endpoints = flowDetails(flow);
  if (!endpoints.source || !endpoints.destination) return null;

  const scope = isLocalUser ? addressScope(endpoints.destination) : null;
  const isPrivateFlow = scope === 'private' && addressScope(endpoints.source) === 'private';
  const flowDirection = scope === 'public' ? 'outbound' : isPrivateFlow ? 'internal' : undefined;
  const isClosed = /^\s*close connection\s*"?$/i.test(tail.slice(flow[0].length));
  return {
    ...endpoints,
    ...(flowDirection ? { flowDirection, directionInferred: true } : {}),
    ...(isClosed ? { phase: 'closed' } : {}),
    service: flowService(endpoints),
    category: 'traffic',
    outcome: 'observed',
    username: null,
  };
}

function classify(message) {
  const filter = message.match(FIREWALL_FILTER);
  if (filter) {
    const directions = routerDirection(filter[2]);
    if (!directions.direction) return null;
    const outcome = /^block$/i.test(filter[1]) ? 'blocked' : 'passed';
    const filterRule = message.slice(filter.index + filter[0].length).match(/^\s*\[@S:R=(\d+:\d+),/i)?.[1];
    return { ...firewallEvent(message, filter, outcome, directions), ...(filterRule ? { filterRule } : {}) };
  }

  const reputation = message.match(REPUTATION_BLOCK);
  if (reputation) {
    const [, score, reason] = message.match(/\[reputation:\s*(\d+)\]\s*(?:\[([^\]]+)\])?/i) ?? [];
    const detail = [score && `Score ${score}`, reason].filter(Boolean).join(' · ');
    const detection = { type: 'ip_reputation', label: 'IP reputation', ...(detail ? { detail } : {}) };
    return firewallEvent(message, reputation, 'blocked', routerDirection(reputation[1]), detection);
  }

  const dos = message.match(DOS_BLOCK);
  if (dos) {
    const signature = dos[1].trim();
    const qualifier = dos[2]?.trim();
    const scan = /^(?:port[_ -]scan|tcp[_ -]flag)$/i.test(signature);
    const flood = /\bflood\b/i.test(signature.replaceAll('_', ' '));
    const detection = {
      type: scan ? 'port_scan' : flood ? 'flood' : 'dos',
      label: scan ? 'Port scan' : 'DoS defence',
      detail: qualifier ? `${signature}, ${qualifier}` : signature,
    };
    return firewallEvent(message, dos, 'blocked', { direction: null }, detection);
  }

  const bruteForce = message.match(/\[BFP\]\s*(\S+)\s+was blocked by Brute Force Protection\b/i);
  if (bruteForce) {
    return {
      source: endpoint(bruteForce[1]).address,
      service: 'Brute force protection',
      category: 'firewall',
      outcome: 'blocked',
      username: null,
      detection: { type: 'brute_force', label: 'Brute force protection' },
    };
  }

  const localUser = message.match(LOCAL_USER);
  if (localUser) return localTrafficEvent(message, localUser, true);
  const portForward = message.match(PORT_FORWARD);
  if (portForward) return localTrafficEvent(message, portForward, false);

  const management = message.match(/\bWebUI\s+login\s+(success(?:ful)?|fail(?:ed|ure)?)\b|\[SSH\]\s*login\s+(success(?:ful)?|fail(?:ed|ure)?)\b/i);
  if (management) {
    return {
      ...sourceFromMessage(message),
      service: management[2] ? 'SSH administration' : 'Web administration',
      category: 'management',
      outcome: /^success/i.test(management[1] ?? management[2]) ? 'success' : 'failure',
      username: username(message),
    };
  }

  // Explicit outbound VPN diagnostics cannot describe a remote client's attempt.
  if (/\bdial-out\b/i.test(message)) return null;

  const portal = message.match(/\[SSL\]\s*Portal\s+login\s+(success(?:ful)?|fail(?:ed|ure)?)\b/i);
  const incoming = message.match(/\bIncoming Call Failed\s*:\s*No Such Entry for\s+([^\s,;\]]+)/i);
  const chap = /\bCHAP\s+Login\s+Failed\b/i.test(message);
  const service = vpnService(message);
  const authFailure = service !== 'VPN' && !/\bprobable\s+authentication\b/i.test(message)
    && /\bauthentication(?:\s*\([^)]*\))?[ _]+(?:fail(?:ed|ure)?|rejected)\b/i.test(message);
  const tunnelUp = VPN_TUNNEL_UP.test(message);

  if (portal || incoming || chap || authFailure || tunnelUp) {
    return {
      ...sourceFromMessage(message),
      service,
      category: 'vpn',
      outcome: tunnelUp || (portal && /^success/i.test(portal[1])) ? 'success' : 'failure',
      username: cleanUsername(incoming?.[1]) ?? username(message),
    };
  }

  return null;
}

export function parseLine(raw, receivedAt = new Date()) {
  if (typeof raw !== 'string' || raw.length > MAX_LINE_LENGTH || /[\r\n]/.test(raw)) return null;
  const message = raw.replace(/\0+$/, '').trim();
  if (!message) return null;
  const event = classify(message);
  if (!event) return null;
  return { timestamp: readTimestamp(message, receivedAt), ...event, raw: message };
}
