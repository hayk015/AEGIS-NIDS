import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import type { CbrCase } from '../ml/anomaly.js';

export interface StoredAdminAuth {
  salt_hex: string;
  hash_hex: string;
  created_at: string;
}

const MAX_FLOW_ROWS = 5000;
const MAX_ALERT_ROWS = 5000;
const MAX_AUDIT_ROWS = 2000;

/**
 * Persistent SQLite storage layer powered by Node 22's built-in node:sqlite (DatabaseSync).
 * All queries are strictly parameterized with bound `?` placeholders.
 */
export class AegisStorage {
  public readonly dbPath: string;
  private db: DatabaseSync;
  private writeCounter = 0;

  constructor(logsDir: string) {
    fs.mkdirSync(logsDir, { recursive: true });
    this.dbPath = path.join(logsDir, 'aegis.sqlite');
    this.db = new DatabaseSync(this.dbPath);
    this.initSchema();
  }

  private initSchema() {
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA synchronous = NORMAL;

      CREATE TABLE IF NOT EXISTS settings (
        key TEXT PRIMARY KEY,
        value_json TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS whitelist (
        ip TEXT PRIMARY KEY,
        added_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS firewall_rules (
        ip TEXT PRIMARY KEY,
        rule_json TEXT NOT NULL,
        expires_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS firewall_audit (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT NOT NULL,
        entry_json TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS flows (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp REAL NOT NULL,
        flow_key TEXT NOT NULL,
        prediction INTEGER NOT NULL,
        record_json TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_flows_ts ON flows(timestamp DESC);

      CREATE TABLE IF NOT EXISTS alerts (
        id TEXT PRIMARY KEY,
        created_ms INTEGER NOT NULL,
        case_id TEXT NOT NULL,
        src_ip TEXT NOT NULL,
        record_json TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_alerts_created ON alerts(created_ms DESC);

      CREATE TABLE IF NOT EXISTS incidents (
        group_key TEXT PRIMARY KEY,
        updated_ms INTEGER NOT NULL,
        record_json TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS feedback (
        id TEXT PRIMARY KEY,
        created_ms INTEGER NOT NULL,
        entry_json TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS cbr_cases (
        case_id TEXT PRIMARY KEY,
        created_ms INTEGER NOT NULL,
        case_json TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS auth_credentials (
        id TEXT PRIMARY KEY,
        salt_hex TEXT NOT NULL,
        hash_hex TEXT NOT NULL,
        created_at TEXT NOT NULL
      );
    `);
  }

  public getSetting<T>(key: string): T | null {
    const row = this.db.prepare('SELECT value_json FROM settings WHERE key = ?').get(key);
    if (!row || typeof row.value_json !== 'string') return null;
    try {
      return JSON.parse(row.value_json) as T;
    } catch {
      return null;
    }
  }

  public saveSetting(key: string, value: unknown) {
    this.db
      .prepare(
        `INSERT INTO settings (key, value_json, updated_at)
         VALUES (?, ?, ?)
         ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at`
      )
      .run(key, JSON.stringify(value), new Date().toISOString());
  }

  public getAdminAuth(): StoredAdminAuth | null {
    const row = this.db
      .prepare('SELECT salt_hex, hash_hex, created_at FROM auth_credentials WHERE id = ?')
      .get('primary_admin');
    if (!row) return null;
    return {
      salt_hex: String(row.salt_hex),
      hash_hex: String(row.hash_hex),
      created_at: String(row.created_at),
    };
  }

  /**
   * Atomically claims the primary admin credential only if unclaimed (first-run bootstrap).
   * Returns true if inserted, false if already claimed.
   */
  public claimAdminAuthIfEmpty(saltHex: string, hashHex: string): boolean {
    const res = this.db
      .prepare(
        `INSERT OR IGNORE INTO auth_credentials (id, salt_hex, hash_hex, created_at)
         VALUES (?, ?, ?, ?)`
      )
      .run('primary_admin', saltHex, hashHex, new Date().toISOString());
    return Number(res.changes) > 0;
  }

  public loadWhitelist(): string[] {
    const rows = this.db.prepare('SELECT ip FROM whitelist ORDER BY ip ASC').all();
    return rows.map((r) => String(r.ip));
  }

  public replaceWhitelist(ips: string[]) {
    this.db.exec('BEGIN');
    try {
      this.db.prepare('DELETE FROM whitelist').run();
      const stmt = this.db.prepare('INSERT OR IGNORE INTO whitelist (ip, added_at) VALUES (?, ?)');
      const now = new Date().toISOString();
      for (const ip of ips) {
        stmt.run(ip, now);
      }
      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
  }

  public loadFirewallRules<T>(): T[] {
    const rows = this.db.prepare('SELECT rule_json FROM firewall_rules').all();
    const out: T[] = [];
    for (const r of rows) {
      try {
        out.push(JSON.parse(String(r.rule_json)) as T);
      } catch {
        // skip corrupted row
      }
    }
    return out;
  }

  public upsertFirewallRule(ip: string, rule: unknown, expiresAt: string) {
    this.db
      .prepare(
        `INSERT INTO firewall_rules (ip, rule_json, expires_at)
         VALUES (?, ?, ?)
         ON CONFLICT(ip) DO UPDATE SET rule_json = excluded.rule_json, expires_at = excluded.expires_at`
      )
      .run(ip, JSON.stringify(rule), expiresAt);
  }

  public deleteFirewallRule(ip: string) {
    this.db.prepare('DELETE FROM firewall_rules WHERE ip = ?').run(ip);
  }

  public appendFirewallAudit(timestamp: string, entry: unknown) {
    this.db
      .prepare('INSERT INTO firewall_audit (timestamp, entry_json) VALUES (?, ?)')
      .run(timestamp, JSON.stringify(entry));
    this.maybePrune();
  }

  public loadFirewallAudit<T>(limit = 200): T[] {
    const rows = this.db
      .prepare('SELECT entry_json FROM firewall_audit ORDER BY id DESC LIMIT ?')
      .all(limit);
    return rows.map((r) => JSON.parse(String(r.entry_json)) as T);
  }

  public insertFlow(timestamp: number, flowKey: string, prediction: number, record: unknown) {
    this.db
      .prepare('INSERT INTO flows (timestamp, flow_key, prediction, record_json) VALUES (?, ?, ?, ?)')
      .run(timestamp, flowKey, prediction, JSON.stringify(record));
    this.maybePrune();
  }

  public loadRecentFlows<T>(limit = 150): T[] {
    const rows = this.db
      .prepare('SELECT record_json FROM flows ORDER BY id DESC LIMIT ?')
      .all(limit);
    return rows.map((r) => JSON.parse(String(r.record_json)) as T);
  }

  public upsertAlert(id: string, createdMs: number, caseId: string, srcIp: string, record: unknown) {
    this.db
      .prepare(
        `INSERT INTO alerts (id, created_ms, case_id, src_ip, record_json)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET record_json = excluded.record_json`
      )
      .run(id, createdMs, caseId, srcIp, JSON.stringify(record));
    this.maybePrune();
  }

  public loadRecentAlerts<T>(limit = 200): T[] {
    const rows = this.db
      .prepare('SELECT record_json FROM alerts ORDER BY created_ms DESC LIMIT ?')
      .all(limit);
    return rows.map((r) => JSON.parse(String(r.record_json)) as T);
  }

  public upsertIncident(groupKey: string, updatedMs: number, record: unknown) {
    this.db
      .prepare(
        `INSERT INTO incidents (group_key, updated_ms, record_json)
         VALUES (?, ?, ?)
         ON CONFLICT(group_key) DO UPDATE SET updated_ms = excluded.updated_ms, record_json = excluded.record_json`
      )
      .run(groupKey, updatedMs, JSON.stringify(record));
  }

  public loadIncidents<T>(limit = 200): Array<{ key: string; record: T }> {
    const rows = this.db
      .prepare('SELECT group_key, record_json FROM incidents ORDER BY updated_ms DESC LIMIT ?')
      .all(limit);
    return rows.map((r) => ({
      key: String(r.group_key),
      record: JSON.parse(String(r.record_json)) as T,
    }));
  }

  public insertFeedback(id: string, createdMs: number, entry: unknown) {
    this.db
      .prepare('INSERT OR REPLACE INTO feedback (id, created_ms, entry_json) VALUES (?, ?, ?)')
      .run(id, createdMs, JSON.stringify(entry));
  }

  public loadFeedback<T>(limit = 200): T[] {
    const rows = this.db
      .prepare('SELECT entry_json FROM feedback ORDER BY created_ms DESC LIMIT ?')
      .all(limit);
    return rows.map((r) => JSON.parse(String(r.entry_json)) as T);
  }

  public upsertCbrCase(cbrCase: CbrCase) {
    const ts = Date.parse(cbrCase.timestamp) || Date.now();
    this.db
      .prepare(
        `INSERT INTO cbr_cases (case_id, created_ms, case_json)
         VALUES (?, ?, ?)
         ON CONFLICT(case_id) DO UPDATE SET case_json = excluded.case_json`
      )
      .run(cbrCase.case_id, ts, JSON.stringify(cbrCase));
  }

  public loadCbrCases(limit = 200): CbrCase[] {
    const rows = this.db
      .prepare('SELECT case_json FROM cbr_cases ORDER BY created_ms DESC LIMIT ?')
      .all(limit);
    return rows.map((r) => JSON.parse(String(r.case_json)) as CbrCase);
  }

  public getRowCounts(): Record<string, number> {
    const countOf = (table: string): number => {
      const row = this.db.prepare(`SELECT COUNT(*) AS cnt FROM ${table}`).get();
      return Number(row?.cnt ?? 0);
    };
    return {
      flows: countOf('flows'),
      alerts: countOf('alerts'),
      incidents: countOf('incidents'),
      firewall_rules: countOf('firewall_rules'),
      firewall_audit: countOf('firewall_audit'),
      feedback: countOf('feedback'),
      cbr_cases: countOf('cbr_cases'),
    };
  }

  private maybePrune() {
    this.writeCounter += 1;
    if (this.writeCounter % 50 !== 0) return;
    try {
      this.db
        .prepare('DELETE FROM flows WHERE id NOT IN (SELECT id FROM flows ORDER BY id DESC LIMIT ?)')
        .run(MAX_FLOW_ROWS);
      this.db
        .prepare('DELETE FROM alerts WHERE id NOT IN (SELECT id FROM alerts ORDER BY created_ms DESC LIMIT ?)')
        .run(MAX_ALERT_ROWS);
      this.db
        .prepare('DELETE FROM firewall_audit WHERE id NOT IN (SELECT id FROM firewall_audit ORDER BY id DESC LIMIT ?)')
        .run(MAX_AUDIT_ROWS);
    } catch {
      // Non-fatal pruning error
    }
  }

  public close() {
    try {
      this.db.close();
    } catch {
      // Already closed
    }
  }
}
