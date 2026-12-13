import dns from 'node:dns/promises';
import net from 'node:net';
import { validateSafeProbeTarget } from '../core/security.js';

async function probeTcpSocket(host: string, port: number, timeoutMs = 900): Promise<{ open: boolean; banner: string | null }> {
  return new Promise((resolve) => {
    let settled = false;
    let bannerBuf = '';
    const socket = net.createConnection({ host, port });

    const finish = (open: boolean) => {
      if (settled) return;
      settled = true;
      try {
        socket.destroy();
      } catch {
        // ignore
      }
      const clean = bannerBuf.replace(/[^\x20-\x7E\r\n\t]/g, '.').trim();
      resolve({ open, banner: clean ? clean.slice(0, 512) : null });
    };

    socket.setTimeout(timeoutMs);
    socket.on('connect', () => {
      // Wait briefly for server greeting banner (SSH/SMTP/FTP/etc.) before closing
      setTimeout(() => finish(true), 250);
    });
    socket.on('data', (chunk: Buffer) => {
      bannerBuf += chunk.toString('utf-8');
      if (bannerBuf.length >= 512) finish(true);
    });
    socket.on('timeout', () => finish(false));
    socket.on('error', () => finish(false));
  });
}

function ipv4ToBytes(ip: string, fallback: [number, number, number, number]): Buffer {
  const parts = String(ip || '').split('.').map((p) => Number(p));
  if (parts.length === 4 && parts.every((n) => Number.isInteger(n) && n >= 0 && n <= 255)) {
    return Buffer.from(parts);
  }
  return Buffer.from(fallback);
}

function ipv4Checksum(header: Buffer): number {
  let sum = 0;
  for (let i = 0; i < header.length; i += 2) {
    const word = (header[i] << 8) + (i + 1 < header.length ? header[i + 1] : 0);
    sum += word;
  }
  while (sum >> 16) {
    sum = (sum & 0xffff) + (sum >> 16);
  }
  return ~sum & 0xffff;
}

/**
 * Generates a valid libpcap capture buffer for forensic download in Wireshark/tcpdump.
 */
export function buildFlowPcap(opts: {
  src_ip?: string;
  dst_ip?: string;
  src_port?: number;
  dst_port?: number;
  protocol?: string | number;
  label?: string;
  packet_count?: number;
}): Buffer {
  const srcBytes = ipv4ToBytes(opts.src_ip || '192.168.1.100', [192, 168, 1, 100]);
  const dstBytes = ipv4ToBytes(opts.dst_ip || '10.0.0.1', [10, 0, 0, 1]);
  const sport = Math.max(0, Math.min(65535, Number(opts.src_port || 49152)));
  const dport = Math.max(0, Math.min(65535, Number(opts.dst_port || 80)));
  const protoStr = String(opts.protocol || 'TCP').toUpperCase();
  const proto = protoStr === '17' || protoStr === 'UDP' ? 17 : 6;
  const label = String(opts.label || 'BENIGN');
  const count = Math.max(1, Math.min(20, Number(opts.packet_count || 3)));

  const globalHdr = Buffer.alloc(24);
  globalHdr.writeUInt32LE(0xa1b2c3d4, 0);
  globalHdr.writeUInt16LE(2, 4);
  globalHdr.writeUInt16LE(4, 6);
  globalHdr.writeInt32LE(0, 8);
  globalHdr.writeUInt32LE(0, 12);
  globalHdr.writeUInt32LE(65535, 16);
  globalHdr.writeUInt32LE(1, 20);

  const ethHdr = Buffer.from([
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
    0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
    0x08, 0x00,
  ]);

  const chunks: Buffer[] = [globalHdr];
  const baseTs = Date.now() / 1000;

  for (let idx = 0; idx < count; idx++) {
    const payload = Buffer.from(`AEGIS-NIDS FLOW EXPORT | idx=${idx} | verdict=${label}`, 'ascii');
    let l4Hdr: Buffer;
    if (proto === 17) {
      l4Hdr = Buffer.alloc(8 + payload.length);
      l4Hdr.writeUInt16BE(sport, 0);
      l4Hdr.writeUInt16BE(dport, 2);
      l4Hdr.writeUInt16BE(8 + payload.length, 4);
      l4Hdr.writeUInt16BE(0, 6);
      payload.copy(l4Hdr, 8);
    } else {
      const flags = idx === 0 ? 0x02 : idx < count - 1 ? 0x18 : 0x11;
      l4Hdr = Buffer.alloc(20 + payload.length);
      l4Hdr.writeUInt16BE(sport, 0);
      l4Hdr.writeUInt16BE(dport, 2);
      l4Hdr.writeUInt32BE(1000 + idx * payload.length, 4);
      l4Hdr.writeUInt32BE(idx > 0 ? 1 : 0, 8);
      l4Hdr.writeUInt8(0x50, 12);
      l4Hdr.writeUInt8(flags, 13);
      l4Hdr.writeUInt16BE(65535, 14);
      l4Hdr.writeUInt16BE(0, 16);
      l4Hdr.writeUInt16BE(0, 18);
      payload.copy(l4Hdr, 20);
    }

    const totalLen = 20 + l4Hdr.length;
    const ipHdr = Buffer.alloc(20);
    ipHdr.writeUInt8(0x45, 0);
    ipHdr.writeUInt8(0, 1);
    ipHdr.writeUInt16BE(totalLen, 2);
    ipHdr.writeUInt16BE(100 + idx, 4);
    ipHdr.writeUInt16BE(0x4000, 6);
    ipHdr.writeUInt8(64, 8);
    ipHdr.writeUInt8(proto, 9);
    ipHdr.writeUInt16BE(0, 10);
    srcBytes.copy(ipHdr, 12);
    dstBytes.copy(ipHdr, 16);
    ipHdr.writeUInt16BE(ipv4Checksum(ipHdr), 10);

    const frame = Buffer.concat([ethHdr, ipHdr, l4Hdr]);
    const ts = baseTs + idx * 0.005;
    const tsSec = Math.floor(ts);
    const tsUsec = Math.floor((ts - tsSec) * 1_000_000);
    const pktHdr = Buffer.alloc(16);
    pktHdr.writeUInt32LE(tsSec, 0);
    pktHdr.writeUInt32LE(tsUsec, 4);
    pktHdr.writeUInt32LE(frame.length, 8);
    pktHdr.writeUInt32LE(frame.length, 12);

    chunks.push(pktHdr, frame);
  }

  return Buffer.concat(chunks);
}

/**
 * SSRF-guarded forensic inspection of remote endpoints (PTR lookup + HTTP/HTTPS header/banner probe).
 */
export async function inspectRemoteEndpoint(
  rawIp: string,
  rawPort: string | number = 80,
  hostOverride?: string | null,
  allowLocal = false
) {
  const targetIp = validateSafeProbeTarget(rawIp, allowLocal);
  const parsedPort = Number(rawPort);
  const targetPort = Number.isInteger(parsedPort) && parsedPort > 0 && parsedPort <= 65535 ? parsedPort : 80;
  const urlHost = targetIp.includes(':') ? `[${targetIp}]` : targetIp;

  const result: Record<string, unknown> = {
    target_ip: targetIp,
    target_port: targetPort,
    reverse_dns: null as string | null,
    tcp_open: false,
    tcp_banner: null as string | null,
    tls_cert_cn: null,
    tls_sans: [],
    http: null as Record<string, unknown> | null,
    https: null as Record<string, unknown> | null,
    active_probe: null as Record<string, unknown> | null,
    is_cloudflare: false,
    diagnosis: '',
    virustotal_url: `https://www.virustotal.com/gui/ip-address/${targetIp}`,
    abuseipdb_url: `https://www.abuseipdb.com/check/${targetIp}`,
    shodan_url: `https://www.shodan.io/host/${targetIp}`,
    ipinfo_url: `https://ipinfo.io/${targetIp}`,
    http_url: `http://${urlHost}${targetPort === 80 ? '' : `:${targetPort}`}/`,
    https_url: `https://${urlHost}${targetPort === 443 ? '' : `:${targetPort}`}/`,
  };

  try {
    const ptrs = await Promise.race([
      dns.reverse(targetIp),
      new Promise<string[]>((_, rej) => setTimeout(() => rej(new Error('timeout')), 700)),
    ]);
    if (Array.isArray(ptrs) && ptrs.length > 0) {
      result.reverse_dns = ptrs[0];
    }
  } catch {
    result.reverse_dns = null;
  }

  const schemes: Array<['http' | 'https', number]> =
    targetPort === 443
      ? [
          ['https', 443],
          ['http', 80],
        ]
      : targetPort === 80
        ? [
            ['http', 80],
            ['https', 443],
          ]
        : [
            ['http', targetPort],
            ['https', targetPort],
          ];

  for (const [scheme, port] of schemes) {
    const url = port === 80 || port === 443 ? `${scheme}://${urlHost}/` : `${scheme}://${urlHost}:${port}/`;
    const headers: Record<string, string> = {
      'User-Agent': 'Mozilla/5.0 AEGIS-NIDS/2.0 (Enterprise SOC Inspector)',
    };
    if (hostOverride) headers.Host = hostOverride;

    try {
      const resp = await fetch(url, {
        headers,
        redirect: 'manual',
        signal: AbortSignal.timeout(2000),
      });
      const respHeaders: Record<string, string> = {};
      resp.headers.forEach((v, k) => {
        respHeaders[k] = v;
      });
      const bodyText = (await resp.text()).slice(0, 8192);
      const probeData = {
        status: resp.status,
        reason: resp.statusText || 'OK',
        server: respHeaders.server || respHeaders.Server || 'Unknown',
        content_type: respHeaders['content-type'] || 'text/html',
        headers: respHeaders,
        body: bodyText,
        redirect_blocked: resp.status >= 300 && resp.status < 400,
        url,
      };
      result[scheme] = probeData;
      result.tcp_open = true;
      if (!result.active_probe) result.active_probe = probeData;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      result[scheme] = { error: msg, url };
    }
  }

  if (!result.tcp_open) {
    const tcpRes = await probeTcpSocket(targetIp, targetPort);
    result.tcp_open = tcpRes.open;
    result.tcp_banner = tcpRes.banner;
  }

  const httpHeaders = JSON.stringify((result.http as { headers?: unknown } | null)?.headers || {}).toLowerCase();
  const httpsHeaders = JSON.stringify((result.https as { headers?: unknown } | null)?.headers || {}).toLowerCase();
  const rdns = String(result.reverse_dns || '').toLowerCase();
  const isCf =
    rdns.includes('cloudflare') ||
    httpHeaders.includes('cloudflare') ||
    httpHeaders.includes('cf-ray') ||
    httpHeaders.includes('cf-cache-status') ||
    httpsHeaders.includes('cloudflare') ||
    httpsHeaders.includes('cf-ray') ||
    httpsHeaders.includes('cf-cache-status');
  result.is_cloudflare = isCf;

  const active = result.active_probe as { status?: number; server?: string } | null;
  const httpsRes = result.https as { error?: string } | null;
  if (isCf) {
    result.diagnosis =
      'Cloudflare Edge CDN detected. Direct IP access over HTTPS requires a domain name passed via Server Name Indication (SNI) and HTTP Host header.';
  } else if (active) {
    result.diagnosis = `Active Web Service detected (HTTP ${active.status}, Server: ${active.server}).`;
  } else if (result.tcp_open) {
    result.diagnosis = result.tcp_banner
      ? `Active TCP service listening on ${targetIp}:${targetPort} (banner captured; non-HTTP protocol).`
      : `TCP port ${targetPort} is OPEN on ${targetIp} (no HTTP response; raw TCP/binary or TLS-SNI service).`;
  } else if (httpsRes?.error) {
    result.diagnosis = `Probe connection returned: ${httpsRes.error}`;
  } else {
    result.diagnosis = `No active HTTP/HTTPS or TCP service responded on ${targetIp}:${targetPort}.`;
  }

  return result;
}
