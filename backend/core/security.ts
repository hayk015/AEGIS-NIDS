import net from 'node:net';
import os from 'node:os';

function isOwnHostInterfaceIp(ip: string): boolean {
  const normalized = ip.toLowerCase();
  const ifaces = os.networkInterfaces();
  for (const entries of Object.values(ifaces)) {
    if (!entries) continue;
    for (const entry of entries) {
      const addr = entry.address.split('%')[0].toLowerCase();
      if (addr === normalized) return true;
    }
  }
  return false;
}

/**
 * Never-Block Protected Infrastructure IPs (loopback, core DNS, gateways).
 */
export const NEVER_BLOCK_IPS = new Set<string>([
  '127.0.0.1',
  '::1',
  '0.0.0.0',
  '1.1.1.1',
  '8.8.8.8',
  '8.8.4.4',
  '192.168.1.1',
  '10.0.0.1',
]);

export function validateIpAddress(ip: string): string {
  const cleaned = String(ip || '').trim().replace(/^\[|\]$/g, '');
  if (!cleaned || net.isIP(cleaned) === 0) {
    throw new Error(`Invalid IP address: '${ip}'`);
  }
  return cleaned;
}

function parseIpv4Octets(ip: string): [number, number, number, number] | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  const nums = parts.map((p) => (/^\d+$/.test(p) ? Number(p) : -1));
  if (nums.some((n) => n < 0 || n > 255)) return null;
  return [nums[0], nums[1], nums[2], nums[3]];
}

function classifyIpv4(ip: string): 'public' | 'loopback' | 'link_local' | 'private' | 'reserved' {
  const o = parseIpv4Octets(ip);
  if (!o) return 'reserved';
  const [a, b] = o;
  if (a === 127) return 'loopback';
  if (a === 169 && b === 254) return 'link_local';
  if (a === 10) return 'private';
  if (a === 172 && b >= 16 && b <= 31) return 'private';
  if (a === 192 && b === 168) return 'private';
  if (a === 100 && b >= 64 && b <= 127) return 'private';
  if (a === 0) return 'reserved';
  if (a === 192 && b === 0 && (o[2] === 0 || o[2] === 2)) return 'reserved';
  if (a === 198 && (b === 18 || b === 19)) return 'reserved';
  if (a === 198 && b === 51 && o[2] === 100) return 'reserved';
  if (a === 203 && b === 0 && o[2] === 113) return 'reserved';
  if (a >= 224) return 'reserved';
  return 'public';
}

function extractMappedIpv4FromIpv6(ip: string): string | null {
  const lower = ip.toLowerCase();
  const dottedMatch = lower.match(/(?:^|:)ffff:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/);
  if (dottedMatch) return dottedMatch[1];
  const compatMatch = lower.match(/^::(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/);
  if (compatMatch) return compatMatch[1];
  const hexMatch = lower.match(/(?:^|:)ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
  if (hexMatch) {
    const hi = parseInt(hexMatch[1], 16);
    const lo = parseInt(hexMatch[2], 16);
    if (!Number.isNaN(hi) && !Number.isNaN(lo)) {
      return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
    }
  }
  return null;
}

function expandIpv6FirstGroup(ip: string): number {
  const clean = ip.toLowerCase().split('%')[0];
  if (clean.startsWith('::')) return 0;
  const first = clean.split(':')[0];
  return parseInt(first || '0', 16);
}

function classifyIpv6(ip: string): 'public' | 'loopback' | 'link_local' | 'private' | 'reserved' {
  const clean = ip.toLowerCase().split('%')[0];
  const mappedV4 = extractMappedIpv4FromIpv6(clean);
  if (mappedV4) {
    return classifyIpv4(mappedV4);
  }
  if (clean === '::' || /^0(?::0){7}$/.test(clean)) return 'reserved';
  if (clean === '::1' || /^0(?::0){6}:0*1$/.test(clean)) return 'loopback';

  const firstWord = expandIpv6FirstGroup(clean);
  if ((firstWord & 0xffc0) === 0xfe80) return 'link_local';
  if ((firstWord & 0xffc0) === 0xfec0) return 'private';
  if ((firstWord & 0xfe00) === 0xfc00) return 'private';
  if ((firstWord & 0xff00) === 0xff00) return 'reserved';
  if (firstWord === 0x2001 && clean.startsWith('2001:db8:')) return 'reserved';
  if (firstWord === 0) return 'reserved';
  return 'public';
}

/**
 * Hardened SSRF Guard for /api/probe, /api/proxy, and webhook targets.
 * Blocks RFC1918 private networks, 127.0.0.0/8, 0.0.0.0/8, 169.254.0.0/16 metadata,
 * ::, ::1, fc00::/7, fe80::/10, multicast/reserved blocks, and IPv4-mapped IPv6 addresses.
 */
export function validateSafeProbeTarget(rawIp: string, allowLocal = false): string {
  const cleaned = String(rawIp || '').trim().replace(/^\[|\]$/g, '');
  const version = net.isIP(cleaned);
  if (!cleaned || version === 0) {
    throw new Error(`Invalid IP address: '${rawIp}'`);
  }

  const classification = version === 4 ? classifyIpv4(cleaned) : classifyIpv6(cleaned);
  if (classification === 'link_local') {
    throw new Error(`Blocked SSRF target: link-local / cloud metadata address (${cleaned}) is forbidden.`);
  }
  if (classification === 'reserved') {
    throw new Error(`Blocked SSRF target: reserved/unspecified/multicast address (${cleaned}) is forbidden.`);
  }
  if (classification === 'private') {
    if (allowLocal && isOwnHostInterfaceIp(cleaned)) {
      return cleaned;
    }
    throw new Error(`Blocked SSRF target: RFC1918 / private network address (${cleaned}) is forbidden.`);
  }
  if (classification === 'loopback') {
    const isExplicitLoopback = cleaned === '127.0.0.1' || cleaned === '::1';
    if (!allowLocal || !isExplicitLoopback) {
      throw new Error(
        `Blocked SSRF target: loopback address (${cleaned}) is forbidden unless allow_local=1 for 127.0.0.1/::1.`
      );
    }
  }
  return cleaned;
}

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'metadata.google.internal',
  'metadata',
  'instance-data',
]);

/**
 * SSRF-hardened URL validator for webhooks and external SIEM HTTP endpoints.
 */
export async function validateSafeWebhookUrl(rawUrl: string): Promise<{ url: URL; resolvedIp: string }> {
  let parsed: URL;
  try {
    parsed = new URL(String(rawUrl || '').trim());
  } catch {
    throw new Error('Invalid webhook URL format.');
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Unsupported webhook protocol '${parsed.protocol}'. Only http: and https: are allowed.`);
  }
  if (parsed.username || parsed.password) {
    throw new Error('Webhook URL must not contain embedded credentials.');
  }

  const hostname = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (!hostname || BLOCKED_HOSTNAMES.has(hostname) || hostname.endsWith('.local') || hostname.endsWith('.internal')) {
    throw new Error(`Blocked SSRF webhook hostname: '${hostname}' is forbidden.`);
  }

  if (net.isIP(hostname) !== 0) {
    const safeIp = validateSafeProbeTarget(hostname, false);
    return { url: parsed, resolvedIp: safeIp };
  }

  const dns = await import('node:dns/promises');
  let records: Array<{ address: string; family: number }>;
  try {
    records = await dns.lookup(hostname, { all: true });
  } catch {
    throw new Error(`Unable to resolve webhook hostname '${hostname}'.`);
  }
  if (!records || records.length === 0) {
    throw new Error(`Webhook hostname '${hostname}' resolved to no IP addresses.`);
  }

  for (const rec of records) {
    validateSafeProbeTarget(rec.address, false);
  }

  return { url: parsed, resolvedIp: records[0].address };
}
