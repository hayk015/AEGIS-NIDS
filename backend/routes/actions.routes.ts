import net from 'node:net';
import { Router, type Request, type Response } from 'express';
import { buildFlowPcap, inspectRemoteEndpoint } from '../actions/forensics.js';
import { sendSyslogRfc5424, sendWebhookAlert } from '../actions/siem.js';
import { synthesizeAttackFeatures } from '../actions/simulation.js';
import type { AuthService } from '../core/auth.js';
import { strictLimiter } from '../core/middleware.js';
import { validateIpAddress, validateSafeProbeTarget } from '../core/security.js';
import type { AegisEngine } from '../engine.js';
import type { ActiveModelSelection } from '../ml/catalog.js';

/**
 * Parses an optional target endpoint string (`host`, `host:port`, or `[ipv6]:port`) for simulation.
 */
function parseSimulationTarget(raw: unknown): { ip: string | null; port: number | null } {
  const s = String(raw || '').trim();
  if (!s) return { ip: null, port: null };
  let host = s;
  let port: number | null = null;

  if (s.startsWith('[')) {
    const close = s.indexOf(']');
    if (close > 1) {
      host = s.slice(1, close);
      const rest = s.slice(close + 1);
      if (rest.startsWith(':')) {
        const p = Number(rest.slice(1));
        if (Number.isInteger(p) && p >= 1 && p <= 65535) port = p;
      }
    }
  } else {
    const lastColon = s.lastIndexOf(':');
    if (lastColon > 0 && s.indexOf(':') === lastColon) {
      host = s.slice(0, lastColon);
      const p = Number(s.slice(lastColon + 1));
      if (Number.isInteger(p) && p >= 1 && p <= 65535) port = p;
    }
  }

  return { ip: net.isIP(host) !== 0 ? host : null, port };
}

export function createActionsRouter(engine: AegisEngine, auth: AuthService): Router {
  const router = Router();

  router.post('/simulate', strictLimiter, (req: Request, res: Response) => {
    if (!auth.requireAuth(req, res)) return;
    const count = Math.max(1, Math.min(500, Number(req.body?.count || 10)));
    const attackType = String(req.body?.attack_type || '').toLowerCase();
    const targetParsed = parseSimulationTarget(req.body?.target_ip);
    const randomizeIp = req.body?.randomize_ip !== false;

    let attackRatio: number;
    if (req.body?.attack_ratio !== undefined) {
      attackRatio = Math.max(0, Math.min(1, Number(req.body.attack_ratio)));
    } else if (attackType === 'benign') {
      attackRatio = 0;
    } else if (['portscan', 'dos', 'bruteforce', 'ddos', 'webattack', 'pingofdeath', 'zeroday'].includes(attackType)) {
      attackRatio = 1;
    } else {
      attackRatio = 0.5;
    }

    const portMap: Record<string, number[]> = {
      portscan: [21, 22, 23, 25, 53, 80, 110, 135, 139, 443, 445, 1433, 3306, 3389, 8080],
      dos: [80, 443, 8080],
      ddos: [80, 443, 8080],
      bruteforce: [21, 22],
      webattack: [80, 443, 8080, 8443],
      pingofdeath: [0, 80, 443],
      zeroday: [4444, 8080, 9001],
    };

    const results: Array<Record<string, unknown>> = [];

    for (let i = 0; i < count; i++) {
      const isAtt = Math.random() < attackRatio;
      const chosenType = isAtt
        ? attackType && attackType !== 'mixed'
          ? attackType
          : ['portscan', 'dos', 'bruteforce', 'webattack', 'zeroday'][i % 5]
        : 'benign';

      const ports = isAtt ? portMap[chosenType] || [80, 443, 22, 53] : [80, 443, 53];
      const dstPort = targetParsed.port ?? ports[Math.floor(Math.random() * ports.length)];
      const srcIp = randomizeIp
        ? isAtt
          ? `10.0.5.${2 + Math.floor(Math.random() * 48)}`
          : `192.168.1.${10 + Math.floor(Math.random() * 190)}`
        : isAtt
          ? '10.0.5.42'
          : '192.168.1.50';
      const dstIp = targetParsed.ip ?? `172.16.0.${1 + Math.floor(Math.random() * 20)}`;
      const srcPort = 1024 + Math.floor(Math.random() * 64000);
      const protoNum = dstPort === 53 ? 17 : 6;
      const protoStr = chosenType === 'pingofdeath' ? 'ICMP' : protoNum === 17 ? 'UDP' : 'TCP';
      const procName = isAtt ? `Simulated (${chosenType})` : 'Simulation Lab';

      const feats = synthesizeAttackFeatures(chosenType);
      const evalRes = engine.evaluateHybridFlow(
        feats,
        { src_ip: srcIp, dst_ip: dstIp, src_port: srcPort, dst_port: dstPort, protocol: protoStr, process: procName },
        isAtt ? chosenType : ''
      );

      engine.totalPackets += 1;
      let alertRec = null;
      if (evalRes.prediction === 1) {
        engine.attackCount += 1;
        if (evalRes.detection_layer === 'LAYER1_RULE') engine.layer1RuleHits += 1;
        if (evalRes.detection_layer === 'LAYER3_ZERODAY_ANOMALY') engine.zeroDayCount += 1;
        if (!engine.whitelist.has(srcIp)) {
          alertRec = engine.recordAlertFromEval(
            evalRes,
            { src_ip: srcIp, dst_ip: dstIp, src_port: srcPort, dst_port: dstPort, protocol: protoStr, process: procName },
            feats
          );
        }
      }

      engine.recordFlow({
        timestamp: Date.now() / 1000,
        flow_key: evalRes.flow_key,
        src_ip: srcIp,
        dst_ip: dstIp,
        src_port: srcPort,
        dst_port: dstPort,
        protocol: protoStr,
        duration_ms: Number((feats['Flow Duration'] || 45).toFixed(2)),
        prediction: evalRes.prediction,
        label: evalRes.label,
        attack_type: evalRes.attack_type,
        confidence: evalRes.probability,
        anomaly_score: evalRes.anomaly.anomaly_score,
        detection_layer: evalRes.detection_layer,
        latency_ms: evalRes.processing_time_ms,
        model: engine.getActiveModelLabel(),
        process: procName,
        alert_triggered: alertRec !== null,
        case_id: alertRec?.case_id,
        top_heuristics: evalRes.top_heuristics,
        shap_contributions: evalRes.shap.contributions,
        cbr_matches: evalRes.cbr_matches,
        mitre: evalRes.prediction === 1 ? evalRes.mitre : undefined,
      });

      results.push({
        id: i + 1,
        actual_type: isAtt ? 'ATTACK' : 'NORMAL',
        predicted_label: evalRes.label,
        attack_type: evalRes.attack_type,
        detection_layer: evalRes.detection_layer,
        confidence: evalRes.probability,
        anomaly_score: evalRes.anomaly.anomaly_score,
        latency_ms: evalRes.processing_time_ms,
        alert_generated: alertRec !== null,
        case_id: alertRec?.case_id,
        mitre: evalRes.mitre,
        shap_contributions: evalRes.shap.contributions,
        cbr_matches: evalRes.cbr_matches,
        flow_info: {
          src_ip: srcIp,
          dst_ip: dstIp,
          src_port: srcPort,
          dst_port: dstPort,
          protocol: protoNum,
        },
      });
    }

    res.json({
      simulated_count: count,
      attack_type: attackType,
      results,
      current_stats: engine.getStats(),
    });
  });

  router.post('/api/evaluate/adversarial', (req: Request, res: Response) => {
    const jitter = Number(req.body?.timing_jitter_pct ?? 25);
    const padding = Number(req.body?.padding_pct ?? 20);
    const samples = Math.max(10, Math.min(200, Number(req.body?.samples ?? 40)));
    res.json(engine.runAdversarialCheck(jitter, padding, samples));
  });

  router.get(['/api/probe', '/probe', '/system/probe'], strictLimiter, async (req: Request, res: Response) => {
    if (!auth.requireAuth(req, res)) return;
    const targetIp = String(req.query.ip || '').trim();
    if (!targetIp) {
      res.status(400).json({ error: "Missing required 'ip' query parameter." });
      return;
    }
    const allowLocal = ['1', 'true', 'yes'].includes(String(req.query.allow_local || '').toLowerCase());
    try {
      const data = await inspectRemoteEndpoint(
        targetIp,
        String(req.query.port || 80),
        req.query.host ? String(req.query.host) : null,
        allowLocal
      );
      res.json(data);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      res.status(msg.includes('SSRF') || msg.includes('forbidden') ? 403 : 400).json({ error: msg });
    }
  });

  router.post(['/api/probe', '/probe'], strictLimiter, async (req: Request, res: Response) => {
    if (!auth.requireAuth(req, res)) return;
    const targetIp = String(req.body?.ip || '').trim();
    if (!targetIp) {
      res.status(400).json({ error: "Missing required 'ip' parameter." });
      return;
    }
    const allowLocal = Boolean(req.body?.allow_local);
    try {
      const data = await inspectRemoteEndpoint(targetIp, req.body?.port ?? 80, req.body?.host ?? null, allowLocal);
      res.json(data);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      res.status(msg.includes('SSRF') || msg.includes('forbidden') ? 403 : 400).json({ error: msg });
    }
  });

  router.get(['/api/proxy', '/proxy'], strictLimiter, async (req: Request, res: Response) => {
    if (!auth.requireAuth(req, res)) return;
    const rawIp = String(req.query.ip || '').trim();
    if (!rawIp) {
      res.status(400).json({ error: "Missing required 'ip' query parameter." });
      return;
    }
    const allowLocal = ['1', 'true', 'yes'].includes(String(req.query.allow_local || '').toLowerCase());
    let targetIp: string;
    try {
      targetIp = validateSafeProbeTarget(rawIp, allowLocal);
    } catch (err) {
      res.status(403).json({ error: err instanceof Error ? err.message : String(err) });
      return;
    }

    const scheme = String(req.query.scheme || 'http').toLowerCase() === 'https' ? 'https' : 'http';
    let targetPort = Number(req.query.port || (scheme === 'https' ? 443 : 80));
    if (!Number.isInteger(targetPort) || targetPort <= 0 || targetPort > 65535) {
      targetPort = scheme === 'https' ? 443 : 80;
    }
    if (scheme === 'http' && targetPort === 443) targetPort = 80;
    if (scheme === 'https' && targetPort === 80) targetPort = 443;

    const urlHost = targetIp.includes(':') ? `[${targetIp}]` : targetIp;
    const targetUrl =
      targetPort === 80 || targetPort === 443
        ? `${scheme}://${urlHost}/`
        : `${scheme}://${urlHost}:${targetPort}/`;

    try {
      const upstream = await fetch(targetUrl, {
        redirect: 'manual',
        headers: { 'User-Agent': 'Mozilla/5.0 AEGIS-NIDS/3.0' },
        signal: AbortSignal.timeout(3000),
      });
      if (upstream.status >= 300 && upstream.status < 400) {
        res.status(403).json({
          error: `Automatic HTTP redirect (${upstream.status}) blocked by SSRF policy.`,
        });
        return;
      }
      const ctype = upstream.headers.get('content-type') || 'text/plain; charset=utf-8';
      const buf = Buffer.from(await upstream.arrayBuffer()).subarray(0, 262144);
      res.status(upstream.status).type(ctype).send(buf);
    } catch (err) {
      const errMsg = err instanceof Error ? err.message : String(err);
      res.status(502).json({
        target: targetUrl,
        error: `Direct ${scheme.toUpperCase()} connection failed (${errMsg})`,
      });
    }
  });

  router.get(['/api/pcap/export', '/pcap/export'], (req: Request, res: Response) => {
    const srcIp = String(req.query.src_ip || '192.168.1.100');
    const dstIp = String(req.query.dst_ip || '10.0.0.1');
    const srcPort = Number(req.query.src_port || 49152);
    const dstPort = Number(req.query.dst_port || 80);
    const proto = String(req.query.proto || 'TCP');
    const label = String(req.query.label || 'BENIGN');

    const pcap = buildFlowPcap({
      src_ip: srcIp,
      dst_ip: dstIp,
      src_port: srcPort,
      dst_port: dstPort,
      protocol: proto,
      label,
    });
    const safeIp = srcIp.replace(/[^a-zA-Z0-9_-]/g, '_');
    res.setHeader('Content-Type', 'application/vnd.tcpdump.pcap');
    res.setHeader('Content-Disposition', `attachment; filename="aegis_flow_${safeIp}_${dstPort}.pcap"`);
    res.send(pcap);
  });

  router.get(['/api/firewall/rules', '/firewall/rules'], (_req: Request, res: Response) => {
    const rules = Array.from(engine.firewallRules.values());
    res.json({ count: rules.length, dry_run_mode: engine.settings.dry_run_mode, rules });
  });

  router.get('/api/firewall/audit', (_req: Request, res: Response) => {
    res.json({ count: engine.firewallAudit.length, audit: engine.firewallAudit.slice(0, 60) });
  });

  router.post(['/api/firewall/block', '/firewall/block'], (req: Request, res: Response) => {
    if (!auth.requireAuth(req, res)) return;
    try {
      const dirRaw = String(req.body?.direction || engine.settings.default_block_direction || 'in').toLowerCase();
      const direction = (['in', 'out', 'both'].includes(dirRaw) ? dirRaw : 'in') as 'in' | 'out' | 'both';
      const rule = engine.blockIp(
        String(req.body?.ip || ''),
        String(req.body?.reason || 'Manual SOC Block'),
        direction,
        Number(req.body?.ttl_seconds || engine.settings.default_ttl_seconds || 3600),
        req.body?.dry_run !== undefined ? Boolean(req.body.dry_run) : undefined
      );
      res.json(rule);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
    }
  });

  router.post(['/api/firewall/unblock', '/firewall/unblock'], (req: Request, res: Response) => {
    if (!auth.requireAuth(req, res)) return;
    try {
      res.json(engine.unblockIp(String(req.body?.ip || '')));
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
    }
  });

  router.post(['/api/firewall/bulk-block', '/firewall/bulk-block'], (req: Request, res: Response) => {
    if (!auth.requireAuth(req, res)) return;
    const ips = req.body?.ips;
    if (!Array.isArray(ips)) {
      res.status(400).json({ error: "'ips' must be a list of IP strings." });
      return;
    }
    const reason = String(req.body?.reason || 'Bulk SOC Mitigation');
    const blocked: unknown[] = [];
    const skipped: Array<{ ip: string; reason: string }> = [];

    for (const raw of ips) {
      try {
        blocked.push(engine.blockIp(String(raw), reason));
      } catch (err) {
        skipped.push({ ip: String(raw), reason: err instanceof Error ? err.message : String(err) });
      }
    }
    res.json({ blocked_count: blocked.length, blocked, skipped });
  });

  router.get(['/api/whitelist', '/whitelist'], (_req: Request, res: Response) => {
    const ips = Array.from(engine.whitelist);
    res.json({ count: ips.length, ips });
  });

  router.post(['/api/whitelist/add', '/whitelist/add'], (req: Request, res: Response) => {
    if (!auth.requireAuth(req, res)) return;
    try {
      const ip = validateIpAddress(String(req.body?.ip || ''));
      engine.whitelist.add(ip);
      engine.firewallRules.delete(ip);
      engine.storage.deleteFirewallRule(ip);
      engine.persistWhitelist();
      res.json({ status: 'whitelisted', ip, ips: Array.from(engine.whitelist) });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
    }
  });

  router.post(['/api/whitelist/remove', '/whitelist/remove'], (req: Request, res: Response) => {
    if (!auth.requireAuth(req, res)) return;
    const ip = String(req.body?.ip || '').trim();
    engine.whitelist.delete(ip);
    engine.persistWhitelist();
    res.json({ status: 'removed', ip, ips: Array.from(engine.whitelist) });
  });

  router.get(['/api/settings', '/settings'], (req: Request, res: Response) => {
    if (!auth.requireAuth(req, res)) return;
    res.json({
      ...engine.settings,
      active_model: engine.activeModel,
      siem_delivery: engine.siemDeliveryStats,
    });
  });

  router.post(['/api/settings', '/settings'], (req: Request, res: Response) => {
    if (!auth.requireAuth(req, res)) return;
    const body = req.body || {};
    if (body.active_model && ['ensemble', 'xgboost', 'random_forest', 'extra_trees', 'decision_tree'].includes(String(body.active_model))) {
      engine.activeModel = String(body.active_model) as ActiveModelSelection;
    }
    engine.settings = {
      ...engine.settings,
      ...(body.webhook_url !== undefined ? { webhook_url: String(body.webhook_url).trim() } : {}),
      ...(body.syslog_server !== undefined ? { syslog_server: String(body.syslog_server).trim() } : {}),
      ...(body.auto_block_enabled !== undefined ? { auto_block_enabled: Boolean(body.auto_block_enabled) } : {}),
      ...(body.auto_block_threshold !== undefined
        ? { auto_block_threshold: Math.max(0.5, Math.min(1, Number(body.auto_block_threshold))) }
        : {}),
      ...(body.confidence_threshold !== undefined
        ? { confidence_threshold: Math.max(0.5, Math.min(0.99, Number(body.confidence_threshold))) }
        : {}),
      ...(body.default_ttl_seconds !== undefined
        ? { default_ttl_seconds: Math.max(60, Math.min(86400 * 7, Number(body.default_ttl_seconds))) }
        : {}),
      ...(body.default_block_direction !== undefined && ['in', 'out', 'both'].includes(String(body.default_block_direction))
        ? { default_block_direction: String(body.default_block_direction) as 'in' | 'out' | 'both' }
        : {}),
      ...(body.dry_run_mode !== undefined ? { dry_run_mode: Boolean(body.dry_run_mode) } : {}),
      ...(body.poll_rate_ms !== undefined ? { poll_rate_ms: Math.max(500, Math.min(30000, Number(body.poll_rate_ms))) } : {}),
      ...(body.capture_interface !== undefined ? { capture_interface: String(body.capture_interface).slice(0, 64) } : {}),
    };
    engine.persistSettings();
    res.json({
      ...engine.settings,
      active_model: engine.activeModel,
      siem_delivery: engine.siemDeliveryStats,
    });
  });

  router.post(['/api/settings/test-webhook', '/settings/test-webhook'], strictLimiter, async (req: Request, res: Response) => {
    if (!auth.requireAuth(req, res)) return;
    const webhookUrl = String(req.body?.webhook_url || engine.settings.webhook_url || '').trim();
    const syslogServer = String(req.body?.syslog_server || engine.settings.syslog_server || '').trim();
    const out: Record<string, unknown> = {};

    if (webhookUrl) {
      try {
        const result = await sendWebhookAlert(webhookUrl, {
          event: 'aegis_nids_test_ping',
          timestamp: new Date().toISOString(),
          content: '[AEGIS-NIDS v3] Test Alert Ping — SIEM webhook integration verified.',
          text: '[AEGIS-NIDS v3] Test Alert Ping — SIEM webhook integration verified.',
        });
        out.webhook = { success: result.delivered, status: result.status_code, detail: result.detail };
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (msg.includes('SSRF') || msg.includes('forbidden') || msg.includes('Unsupported webhook protocol')) {
          res.status(403).json({ error: msg });
          return;
        }
        out.webhook = { success: false, error: msg };
      }
    }
    if (syslogServer) {
      try {
        const sysRes = await sendSyslogRfc5424(syslogServer, {
          id: `test-${Date.now()}`,
          case_id: 'TEST-PING',
          severity: 'LOW',
          category: 'SIEM_CONNECTIVITY_TEST',
          src_ip: '0.0.0.0',
          dst_ip: '0.0.0.0',
          src_port: 0,
          dst_port: 514,
          protocol: 'UDP',
          confidence: 1.0,
          detection_layer: 'SYSTEM_TEST',
          mitre_id: 'T0000',
          model: engine.getActiveModelShortName(),
        });
        out.syslog = { success: sysRes.delivered, target: sysRes.target, detail: sysRes.detail };
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (msg.includes('SSRF') || msg.includes('forbidden')) {
          res.status(403).json({ error: msg });
          return;
        }
        out.syslog = { success: false, error: msg };
      }
    }
    if (!webhookUrl && !syslogServer) {
      res.status(400).json({ error: 'Specify webhook_url or syslog_server first.' });
      return;
    }
    res.json(out);
  });

  router.get('/api/feedback', (_req: Request, res: Response) => {
    const tp = engine.feedbackLog.filter((f) => f.analyst_verdict === 'TRUE_POSITIVE').length;
    const fp = engine.feedbackLog.filter((f) => f.analyst_verdict === 'FALSE_POSITIVE').length;
    res.json({
      count: engine.feedbackLog.length,
      true_positives: tp,
      false_positives: fp,
      entries: engine.feedbackLog.slice(0, 50),
    });
  });

  router.post('/api/feedback', (req: Request, res: Response) => {
    if (!auth.requireAuth(req, res)) return;
    const verdict = String(req.body?.analyst_verdict || '').toUpperCase().trim();
    if (!['TRUE_POSITIVE', 'FALSE_POSITIVE'].includes(verdict)) {
      res.status(400).json({ error: "analyst_verdict must be 'TRUE_POSITIVE' or 'FALSE_POSITIVE'." });
      return;
    }
    const entry = engine.recordFeedback({
      case_id: String(req.body?.case_id || 'manual'),
      src_ip: String(req.body?.src_ip || ''),
      dst_port: Number(req.body?.dst_port || 0),
      predicted_label: String(req.body?.predicted_label || 'ATTACK'),
      analyst_verdict: verdict as 'TRUE_POSITIVE' | 'FALSE_POSITIVE',
      notes: String(req.body?.notes || ''),
    });
    res.json(entry);
  });

  return router;
}
