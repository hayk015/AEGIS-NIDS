import { execFileSync } from 'node:child_process';
import net from 'node:net';
import { NEVER_BLOCK_IPS, validateIpAddress } from '../core/security.js';
import type { AegisStorage } from '../storage/sqlite.js';

export interface FirewallRule {
  ip: string;
  reason: string;
  direction: 'in' | 'out' | 'both';
  ttl_seconds: number;
  created_at: string;
  expires_at: string;
  dry_run: boolean;
  status_detail: string;
  command: string;
  active: boolean;
}

export interface FirewallAuditEntry {
  timestamp: string;
  action: 'BLOCK' | 'UNBLOCK' | 'DRY_RUN_BLOCK' | 'EXPIRED' | 'REJECTED';
  ip: string;
  direction?: string;
  ttl_seconds?: number;
  reason: string;
  command?: string;
}

/**
 * Active Host IPS Firewall Manager: enforces netsh (Windows) or iptables/ip6tables (Linux)
 * via execFileSync with TTL expiry, dry-run mode, Never-Block guard, and SQLite audit trail.
 */
export class FirewallManager {
  public rules = new Map<string, FirewallRule>();
  public audit: FirewallAuditEntry[] = [];
  private storage: AegisStorage;

  constructor(storage: AegisStorage) {
    this.storage = storage;
  }

  public loadPersisted(): void {
    const dbRules = this.storage.loadFirewallRules<FirewallRule>();
    for (const r of dbRules) {
      if (r && r.ip && new Date(r.expires_at).getTime() > Date.now()) {
        this.rules.set(r.ip, r);
      } else if (r && r.ip) {
        this.storage.deleteFirewallRule(r.ip);
      }
    }
    this.audit = this.storage.loadFirewallAudit<FirewallAuditEntry>(200);
  }

  private executeOsFirewall(
    action: 'add' | 'delete',
    cleanIp: string,
    direction: 'in' | 'out' | 'both'
  ): { applied: boolean; command: string; detail: string } {
    const isV6 = net.isIPv6(cleanIp);
    const ruleBaseName = `AEGIS_NIDS_BLOCK_${cleanIp.replace(/[^a-zA-Z0-9]/g, '_')}`;

    if (process.platform === 'win32') {
      const dirs: Array<'in' | 'out'> = direction === 'both' ? ['in', 'out'] : [direction];
      const cmds: string[] = [];
      try {
        for (const d of dirs) {
          const ruleName = `${ruleBaseName}_${d.toUpperCase()}`;
          const args =
            action === 'add'
              ? ['advfirewall', 'firewall', 'add', 'rule', `name=${ruleName}`, `dir=${d}`, 'action=block', `remoteip=${cleanIp}`]
              : ['advfirewall', 'firewall', 'delete', 'rule', `name=${ruleName}`];
          cmds.push(`netsh ${args.join(' ')}`);
          execFileSync('netsh', args, { stdio: 'pipe', timeout: 3000 });
        }
        return {
          applied: true,
          command: cmds.join(' && '),
          detail: action === 'add' ? 'Windows Defender Firewall rule enforced via netsh' : 'Windows Defender Firewall rule removed',
        };
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        return {
          applied: false,
          command: cmds.join(' && '),
          detail: `OS firewall command requires Administrator privileges (${msg.slice(0, 120)})`,
        };
      }
    }

    const bin = isV6 ? 'ip6tables' : 'iptables';
    const flag = action === 'add' ? '-I' : '-D';
    const chains: Array<[string, string]> =
      direction === 'out'
        ? [['OUTPUT', '-d']]
        : direction === 'both'
          ? [
              ['INPUT', '-s'],
              ['OUTPUT', '-d'],
            ]
          : [['INPUT', '-s']];

    const cmds = chains.map(([chain, matchFlag]) => `${bin} ${flag} ${chain} ${matchFlag} ${cleanIp} -j DROP`);
    try {
      for (const [chain, matchFlag] of chains) {
        execFileSync(bin, [flag, chain, matchFlag, cleanIp, '-j', 'DROP'], {
          stdio: 'pipe',
          timeout: 3000,
        });
      }
      return {
        applied: true,
        command: cmds.join(' && '),
        detail: action === 'add' ? `Enforced in kernel via ${bin}` : `Removed from kernel via ${bin}`,
      };
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      const msg = err instanceof Error ? err.message : String(err);
      const reason =
        code === 'ENOENT'
          ? `${bin} binary not installed in container/host — tracked in AEGIS IPS policy table`
          : `Requires CAP_NET_ADMIN / root privileges (${msg.slice(0, 120)})`;
      return {
        applied: false,
        command: cmds.join(' && '),
        detail: reason,
      };
    }
  }

  public purgeExpired(): void {
    const now = Date.now();
    for (const [ip, rule] of this.rules.entries()) {
      if (new Date(rule.expires_at).getTime() <= now) {
        this.rules.delete(ip);
        this.storage.deleteFirewallRule(ip);
        let rollbackDetail = 'TTL auto-expired; rule removed cleanly';
        if (!rule.dry_run) {
          const osRes = this.executeOsFirewall('delete', ip, rule.direction);
          rollbackDetail = `TTL auto-expired; ${osRes.detail}`;
        }
        const auditEntry: FirewallAuditEntry = {
          timestamp: new Date().toISOString(),
          action: 'EXPIRED',
          ip,
          direction: rule.direction,
          ttl_seconds: rule.ttl_seconds,
          reason: rollbackDetail,
        };
        this.audit.unshift(auditEntry);
        this.storage.appendFirewallAudit(auditEntry.timestamp, auditEntry);
      }
    }
  }

  public blockIp(
    ip: string,
    whitelist: Set<string>,
    reason = 'Manual SOC Block',
    direction: 'in' | 'out' | 'both' = 'in',
    ttlSeconds = 3600,
    dryRun = false
  ): FirewallRule {
    this.purgeExpired();
    const cleanIp = validateIpAddress(ip);
    const safeDir: 'in' | 'out' | 'both' = ['in', 'out', 'both'].includes(direction) ? direction : 'in';
    const safeTtl = Math.max(60, Math.min(86400 * 7, Number(ttlSeconds || 3600)));

    if (whitelist.has(cleanIp) || NEVER_BLOCK_IPS.has(cleanIp)) {
      const rejectEntry: FirewallAuditEntry = {
        timestamp: new Date().toISOString(),
        action: 'REJECTED',
        ip: cleanIp,
        reason: 'Protected by Never-Block / Trusted Host Whitelist (loopback, DNS, gateway, or whitelisted)',
      };
      this.audit.unshift(rejectEntry);
      this.storage.appendFirewallAudit(rejectEntry.timestamp, rejectEntry);
      throw new Error(`IP ${cleanIp} is protected by the Never-Block / Trusted Host Whitelist.`);
    }

    let cmd = '';
    let statusDetail = '';
    let osApplied = false;

    if (dryRun) {
      const bin = process.platform === 'win32' ? 'netsh advfirewall' : net.isIPv6(cleanIp) ? 'ip6tables' : 'iptables';
      cmd =
        process.platform === 'win32'
          ? `netsh advfirewall firewall add rule name=AEGIS_NIDS_BLOCK_${cleanIp} dir=${safeDir} action=block remoteip=${cleanIp}`
          : `${bin} -I ${safeDir === 'out' ? 'OUTPUT -d' : 'INPUT -s'} ${cleanIp} -j DROP`;
      statusDetail = `Dry-Run Simulated (${safeDir.toUpperCase()}, TTL ${safeTtl}s)`;
    } else {
      const osRes = this.executeOsFirewall('add', cleanIp, safeDir);
      cmd = osRes.command;
      osApplied = osRes.applied;
      statusDetail = osRes.applied
        ? `Active OS Firewall Rule (${safeDir.toUpperCase()}, TTL ${safeTtl}s) — ${osRes.detail}`
        : `Policy Enforced (${safeDir.toUpperCase()}, TTL ${safeTtl}s) — ${osRes.detail}`;
    }

    const now = Date.now();
    const rule: FirewallRule = {
      ip: cleanIp,
      reason,
      direction: safeDir,
      ttl_seconds: safeTtl,
      created_at: new Date(now).toISOString(),
      expires_at: new Date(now + safeTtl * 1000).toISOString(),
      dry_run: dryRun,
      status_detail: statusDetail,
      command: cmd,
      active: !dryRun && osApplied,
    };

    this.rules.set(cleanIp, rule);
    this.storage.upsertFirewallRule(cleanIp, rule, rule.expires_at);

    const auditEntry: FirewallAuditEntry = {
      timestamp: rule.created_at,
      action: dryRun ? 'DRY_RUN_BLOCK' : 'BLOCK',
      ip: cleanIp,
      direction: safeDir,
      ttl_seconds: safeTtl,
      reason: `${reason} [${statusDetail}]`,
      command: cmd,
    };
    this.audit.unshift(auditEntry);
    if (this.audit.length > 200) this.audit.pop();
    this.storage.appendFirewallAudit(auditEntry.timestamp, auditEntry);
    return rule;
  }

  public unblockIp(ip: string) {
    const cleanIp = validateIpAddress(ip);
    const existing = this.rules.get(cleanIp);
    const existed = this.rules.delete(cleanIp);
    this.storage.deleteFirewallRule(cleanIp);

    let osDetail = existed ? 'IPS Policy Rule Removed (Rolled Back)' : 'No active rule found';
    if (existing && !existing.dry_run) {
      const osRes = this.executeOsFirewall('delete', cleanIp, existing.direction);
      osDetail = osRes.applied ? `OS Firewall Rule Removed (${osRes.detail})` : `Policy Removed (${osRes.detail})`;
    }

    const auditEntry: FirewallAuditEntry = {
      timestamp: new Date().toISOString(),
      action: 'UNBLOCK',
      ip: cleanIp,
      reason: existed ? `Analyst manual rollback / unblock — ${osDetail}` : 'No active rule present',
    };
    this.audit.unshift(auditEntry);
    this.storage.appendFirewallAudit(auditEntry.timestamp, auditEntry);
    return {
      ip: cleanIp,
      status: 'unblocked',
      removed: existed,
      status_detail: osDetail,
    };
  }
}
