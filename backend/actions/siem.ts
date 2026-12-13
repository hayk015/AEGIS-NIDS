import dgram from 'node:dgram';
import net from 'node:net';
import os from 'node:os';
import { validateSafeProbeTarget, validateSafeWebhookUrl } from '../core/security.js';

export interface SiemDispatchResult {
  channel: 'webhook' | 'syslog';
  delivered: boolean;
  target: string;
  detail: string;
}

export interface SyslogAlertPayload {
  id: string;
  case_id: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  category: string;
  src_ip: string;
  dst_ip: string;
  src_port: number;
  dst_port: number;
  protocol: string;
  confidence: number;
  detection_layer: string;
  mitre_id: string;
  model: string;
}

/**
 * Formats an RFC 5424 syslog message with structured data element [aegis@32473 ...].
 * Facility = 10 (security/authorization), Severity mapped from SOC alert severity.
 */
export function formatRfc5424Syslog(alert: SyslogAlertPayload): string {
  const sevMap: Record<SyslogAlertPayload['severity'], number> = {
    CRITICAL: 2, // Critical
    HIGH: 3, // Error
    MEDIUM: 4, // Warning
    LOW: 5, // Notice
  };
  const facility = 10;
  const pri = facility * 8 + (sevMap[alert.severity] ?? 4);
  const timestamp = new Date().toISOString();
  const hostname = (os.hostname() || 'aegis-nids').replace(/\s+/g, '-').slice(0, 64);
  const pid = String(process.pid);
  const msgId = alert.case_id.replace(/[^A-Za-z0-9_-]/g, '') || 'AEGIS-ALERT';
  const esc = (v: unknown) => String(v ?? '').replace(/[\\"[\]]/g, '');

  const sd =
    `[aegis@32473 ` +
    `src="${esc(alert.src_ip)}" ` +
    `dst="${esc(alert.dst_ip)}" ` +
    `sport="${esc(alert.src_port)}" ` +
    `dport="${esc(alert.dst_port)}" ` +
    `proto="${esc(alert.protocol)}" ` +
    `mitre="${esc(alert.mitre_id)}" ` +
    `layer="${esc(alert.detection_layer)}" ` +
    `conf="${(alert.confidence * 100).toFixed(1)}"]`;

  const msg = `AEGIS-NIDS ${alert.severity} ${alert.category} ${alert.src_ip}:${alert.src_port} -> ${alert.dst_ip}:${alert.dst_port} (${alert.mitre_id}, model=${alert.model})`;
  return `<${pri}>1 ${timestamp} ${hostname} AEGIS-NIDS ${pid} ${msgId} ${sd} ${msg}`;
}

/**
 * Parses syslog target specification (`udp://host:514`, `tcp://host:514`, or `host:514`).
 */
export function parseSyslogTarget(rawTarget: string): {
  transport: 'udp' | 'tcp';
  host: string;
  port: number;
} {
  const trimmed = String(rawTarget || '').trim();
  if (!trimmed) throw new Error('Empty syslog server address.');

  let transport: 'udp' | 'tcp' = 'udp';
  let remainder = trimmed;
  if (trimmed.toLowerCase().startsWith('tcp://')) {
    transport = 'tcp';
    remainder = trimmed.slice(6);
  } else if (trimmed.toLowerCase().startsWith('udp://')) {
    transport = 'udp';
    remainder = trimmed.slice(6);
  }

  let host = remainder;
  let port = 514;
  if (remainder.startsWith('[')) {
    const closeIdx = remainder.indexOf(']');
    if (closeIdx === -1) throw new Error('Invalid IPv6 syslog target.');
    host = remainder.slice(1, closeIdx);
    const after = remainder.slice(closeIdx + 1);
    if (after.startsWith(':')) port = Number(after.slice(1));
  } else {
    const lastColon = remainder.lastIndexOf(':');
    if (lastColon > 0 && remainder.indexOf(':') === lastColon) {
      host = remainder.slice(0, lastColon);
      port = Number(remainder.slice(lastColon + 1));
    }
  }

  if (!host || !Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`Invalid syslog target '${rawTarget}'. Expected udp://host:514 or tcp://host:514.`);
  }
  return { transport, host, port };
}

/**
 * Sends a real RFC 5424 syslog packet via UDP (node:dgram) or TCP (node:net).
 */
export async function sendSyslogRfc5424(
  rawServer: string,
  alert: SyslogAlertPayload
): Promise<SiemDispatchResult> {
  const { transport, host, port } = parseSyslogTarget(rawServer);
  const allowLocalSyslog = process.env.AEGIS_ALLOW_LOCAL_SYSLOG === '1';

  // Block link-local / cloud metadata addresses even for syslog
  if (net.isIP(host) !== 0) {
    if (host.startsWith('169.254.') || host.toLowerCase().startsWith('fe80:')) {
      throw new Error(`Blocked syslog target: link-local/metadata address (${host}) is forbidden.`);
    }
    if (!allowLocalSyslog && (host === '127.0.0.1' || host === '::1')) {
      validateSafeProbeTarget(host, false);
    }
  }

  const message = formatRfc5424Syslog(alert);

  if (transport === 'udp') {
    await new Promise<void>((resolve, reject) => {
      const sockType = net.isIPv6(host) ? 'udp6' : 'udp4';
      const client = dgram.createSocket(sockType);
      const buf = Buffer.from(message, 'utf-8');
      client.send(buf, port, host, (err) => {
        client.close();
        if (err) reject(err);
        else resolve();
      });
    });
    return {
      channel: 'syslog',
      delivered: true,
      target: `udp://${host}:${port}`,
      detail: `Dispatched RFC 5424 UDP syslog (${Buffer.byteLength(message)} bytes)`,
    };
  }

  // TCP octet-counted framing (RFC 6587)
  await new Promise<void>((resolve, reject) => {
    const framed = `${Buffer.byteLength(message, 'utf-8')} ${message}`;
    const socket = net.createConnection({ host, port, timeout: 2500 }, () => {
      socket.write(framed, 'utf-8', (err) => {
        socket.end();
        if (err) reject(err);
        else resolve();
      });
    });
    socket.on('timeout', () => {
      socket.destroy();
      reject(new Error(`Syslog TCP connection timed out (${host}:${port})`));
    });
    socket.on('error', (err) => {
      socket.destroy();
      reject(err);
    });
  });

  return {
    channel: 'syslog',
    delivered: true,
    target: `tcp://${host}:${port}`,
    detail: `Dispatched RFC 5424 TCP syslog (${Buffer.byteLength(message)} bytes)`,
  };
}

/**
 * Dispatches a JSON alert payload to an SSRF-validated webhook URL with automatic redirects disabled.
 */
export async function sendWebhookAlert(
  rawUrl: string,
  payload: Record<string, unknown>
): Promise<SiemDispatchResult & { status_code?: number }> {
  const { url } = await validateSafeWebhookUrl(rawUrl);

  const resp = await fetch(url.toString(), {
    method: 'POST',
    redirect: 'manual',
    headers: {
      'Content-Type': 'application/json',
      'User-Agent': 'AEGIS-NIDS/3.0 SIEM-Forwarder',
    },
    body: JSON.stringify(payload),
    signal: AbortSignal.timeout(3000),
  });

  if (resp.status >= 300 && resp.status < 400) {
    throw new Error(`Webhook redirect (${resp.status}) blocked by SSRF policy.`);
  }

  return {
    channel: 'webhook',
    delivered: resp.ok,
    target: url.origin + url.pathname,
    status_code: resp.status,
    detail: resp.ok ? `HTTP ${resp.status} Delivered` : `HTTP ${resp.status} Rejected`,
  };
}
