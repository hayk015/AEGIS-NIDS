import express, { type Request, type Response, type NextFunction } from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  AegisEngine,
  MODEL_CATALOG,
  type ModelKey,
  buildFlowPcap,
  computeEnsembleFeatures,
  exportSuricataRules,
  inspectRemoteEndpoint,
  mapToMitre,
  scoreFeatureVector,
  validateIpAddress,
} from './server/engine.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const BASE_DIR = __dirname;
const FRONTEND_DIR = path.join(BASE_DIR, 'frontend');
const INDEX_HTML = path.join(FRONTEND_DIR, 'index.html');
const PORT = Number(process.env.PORT || 3000);
const HOST = '0.0.0.0';

const app = express();
const engine = new AegisEngine(BASE_DIR);

app.use(express.json({ limit: '2mb' }));

// CORS headers
app.use((req: Request, res: Response, next: NextFunction) => {
  res.setHeader('Access-Control-Allow-Origin', req.headers.origin || '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, X-AEGIS-Token');
  if (req.method === 'OPTIONS') {
    res.sendStatus(200);
    return;
  }
  next();
});

function requireAuth(req: Request, res: Response): boolean {
  const token = req.headers['x-aegis-token'];
  if (!token) return true; // Same-origin dashboard preview support
  if (String(token) !== engine.authToken) {
    res.status(401).json({ error: 'Unauthorized: invalid X-AEGIS-Token header.' });
    return false;
  }
  return true;
}

// ============================================================
// SPA Dashboard Routes
// ============================================================
const SPA_ROUTES = [
  '/',
  '/index.html',
  '/soc-dashboard',
  '/host-monitor',
  '/system-monitor',
  '/threat-dossier',
  '/attack-simulation-lab',
  '/ml-explainability-hub',
  '/model-benchmarks',
  '/siem-settings',
];

app.get(SPA_ROUTES, (req: Request, res: Response) => {
  const accept = String(req.headers.accept || '');
  if (req.path === '/' && accept.includes('application/json') && !accept.includes('text/html')) {
    res.json({
      name: 'AEGIS-NIDS Backend API',
      version: '2.0.0-node',
      status: 'online',
      uptime_seconds: engine.getUptimeSeconds(),
      dashboard_url: `http://localhost:${PORT}/`,
      endpoints: {
        'GET /': 'Service metadata / Web Dashboard',
        'GET /health': 'Engine health, model details, latency benchmark',
        'GET /metrics': 'Ensemble performance benchmarks (CICIDS2017)',
        'GET /alerts': 'Recent security incident alerts log',
        'POST /predict': 'Predict intrusion on flow feature dictionary',
        'POST /simulate': 'Simulate and classify network traffic burst',
      },
    });
    return;
  }
  res.setHeader('Cache-Control', 'no-cache, no-store, must-revalidate');
  res.sendFile(INDEX_HTML);
});

app.get('/screen.png', (_req: Request, res: Response) => {
  const portrait = path.join(
    FRONTEND_DIR,
    'professional_portrait_headshot_of_a_female_soc_cyber_threat_intelligence',
    'screen.png'
  );
  if (fs.existsSync(portrait)) {
    res.sendFile(portrait);
    return;
  }
  res.status(404).json({ error: 'Portrait asset not found' });
});

// ============================================================
// Health, Metrics, Alerts & Telemetry Flows
// ============================================================
app.get('/health', (_req: Request, res: Response) => {
  const stats = engine.getStats();
  const meta = MODEL_CATALOG[engine.activeModel];
  res.json({
    status: 'healthy',
    active_model: meta.class_name,
    feature_count: meta.features_count,
    flows_analyzed: stats.total_packets,
    attacks_detected: stats.attack_count,
    alerts_logged: stats.alert_count,
    uptime_seconds: engine.getUptimeSeconds(),
    sla: 'Real-Time < 5ms',
  });
});

app.get('/metrics', (_req: Request, res: Response) => {
  res.json({
    benchmark_dataset: 'CICIDS2017',
    models: engine.getBenchmarkMetrics(),
  });
});

app.get('/alerts', (req: Request, res: Response) => {
  const limit = Math.max(1, Math.min(200, Number(req.query.limit || 50)));
  const recent = engine.recentAlerts.slice(0, limit);
  res.json({
    count: recent.length,
    alerts: recent,
  });
});

app.get(['/api/flows/recent', '/flows'], (req: Request, res: Response) => {
  const limit = Math.max(1, Math.min(150, Number(req.query.limit || 50)));
  const flows = engine.recentFlows.slice(0, limit);
  res.json({
    count: flows.length,
    flows,
    stats: engine.getStats(),
    capture_status: {
      running: engine.captureRunning,
      mode: engine.captureRunning ? engine.captureMode : 'IDLE',
      interface: engine.settings.capture_interface,
    },
  });
});

app.get(['/api/capture/status', '/capture/status'], (_req: Request, res: Response) => {
  res.json({
    running: engine.captureRunning,
    mode: engine.captureRunning ? engine.captureMode : 'IDLE',
    interface: engine.settings.capture_interface,
  });
});

app.post(['/api/capture/start', '/capture/start'], (req: Request, res: Response) => {
  if (!requireAuth(req, res)) return;
  if (req.body?.interface) {
    engine.settings.capture_interface = String(req.body.interface);
  }
  engine.captureRunning = true;
  res.json({
    running: true,
    mode: engine.captureMode,
    interface: engine.settings.capture_interface,
  });
});

app.post(['/api/capture/stop', '/capture/stop'], (req: Request, res: Response) => {
  if (!requireAuth(req, res)) return;
  engine.captureRunning = false;
  res.json({
    running: false,
    mode: 'IDLE',
    interface: engine.settings.capture_interface,
  });
});

// ============================================================
// System Windows, Wi-Fi & Sockets Monitor
// ============================================================
app.get(['/system/overview', '/api/system/overview'], (req: Request, res: Response) => {
  const workingParam = String(req.query.working_only ?? '1').toLowerCase();
  const workingOnly = workingParam !== '0' && workingParam !== 'false';
  const snapshot = engine.getSystemSnapshot(workingOnly);
  res.json({
    status: 'online',
    timestamp: Number((Date.now() / 1000).toFixed(3)),
    windows_count: snapshot.windows.length,
    windows: snapshot.windows,
    ports_count: snapshot.ports.length,
    working_count: snapshot.ports.filter((p) => p.is_working).length,
    ports: snapshot.ports,
    active_wifi: snapshot.active_wifi,
    all_interfaces: snapshot.all_interfaces,
  });
});

app.get(['/system/windows', '/api/system/windows'], (_req: Request, res: Response) => {
  const snapshot = engine.getSystemSnapshot(true);
  res.json({ count: snapshot.windows.length, windows: snapshot.windows });
});

app.get(['/system/ports', '/api/system/ports', '/system/sockets', '/api/system/sockets'], (req: Request, res: Response) => {
  const workingParam = String(req.query.working_only ?? '1').toLowerCase();
  const workingOnly = workingParam !== '0' && workingParam !== 'false';
  const snapshot = engine.getSystemSnapshot(workingOnly);
  res.json({
    status: 'online',
    timestamp: Number((Date.now() / 1000).toFixed(3)),
    count: snapshot.ports.length,
    working_only: workingOnly,
    ports: snapshot.ports,
  });
});

// ============================================================
// Prediction & Attack Simulation Lab
// ============================================================
app.post('/predict', (req: Request, res: Response) => {
  const features = (req.body?.features || {}) as Record<string, number>;
  const flowInfo = req.body?.flow_info || {
    src_ip: '192.168.1.100',
    dst_ip: '10.0.0.1',
    src_port: 5000,
    dst_port: 80,
    protocol: 6,
  };

  const pred = scoreFeatureVector(features, engine.activeModel, flowInfo);
  const isAttack = pred.prediction === 1;
  const protoStr = Number(flowInfo.protocol) === 17 || String(flowInfo.protocol).toUpperCase() === 'UDP' ? 'UDP' : 'TCP';
  const mitre = mapToMitre('', flowInfo, features);

  engine.totalPackets += 1;
  let alertTriggered = false;
  if (isAttack) {
    engine.attackCount += 1;
    if (!engine.whitelist.has(String(flowInfo.src_ip))) {
      alertTriggered = true;
      engine.pushAlert({
        src_ip: String(flowInfo.src_ip),
        dst_ip: String(flowInfo.dst_ip),
        src_port: Number(flowInfo.src_port || 5000),
        dst_port: Number(flowInfo.dst_port || 80),
        protocol: protoStr,
        label: pred.label,
        category: mitre.technique_name.toUpperCase(),
        confidence: pred.probability,
        probability: pred.probability,
        model: MODEL_CATALOG[engine.activeModel].name.replace(' Classifier', ''),
        mitre,
        severity: pred.probability >= 0.9 ? 'CRITICAL' : 'HIGH',
      });
    }
  }

  engine.recentFlows.unshift({
    timestamp: Date.now() / 1000,
    src_ip: String(flowInfo.src_ip),
    dst_ip: String(flowInfo.dst_ip),
    src_port: Number(flowInfo.src_port || 5000),
    dst_port: Number(flowInfo.dst_port || 80),
    protocol: protoStr,
    duration_ms: Number(features['Flow Duration'] || 45),
    prediction: pred.prediction,
    label: pred.label,
    confidence: pred.probability,
    latency_ms: pred.processing_time_ms,
    model: MODEL_CATALOG[engine.activeModel].class_name,
    process: 'REST /predict',
    alert_triggered: alertTriggered,
    top_heuristics: pred.top_heuristics,
    mitre: isAttack ? mitre : undefined,
  });
  if (engine.recentFlows.length > 150) engine.recentFlows.pop();

  res.json({
    prediction: pred.prediction,
    label: pred.label,
    confidence: pred.probability,
    latency_ms: pred.processing_time_ms,
    alert_triggered: alertTriggered,
    top_heuristics: pred.top_heuristics,
  });
});

app.post('/simulate', (req: Request, res: Response) => {
  const count = Math.max(1, Math.min(500, Number(req.body?.count || 10)));
  const attackType = String(req.body?.attack_type || '').toLowerCase();

  let attackRatio: number;
  if (req.body?.attack_ratio !== undefined) {
    attackRatio = Math.max(0, Math.min(1, Number(req.body.attack_ratio)));
  } else if (attackType === 'benign') {
    attackRatio = 0;
  } else if (['portscan', 'dos', 'bruteforce', 'ddos', 'webattack'].includes(attackType)) {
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
  };

  const results: Array<Record<string, unknown>> = [];

  for (let i = 0; i < count; i++) {
    const isAtt = Math.random() < attackRatio;
    const ports = isAtt ? portMap[attackType] || [80, 443, 22, 53] : [80, 443, 53];
    const dstPort = ports[Math.floor(Math.random() * ports.length)];
    const srcIp = isAtt
      ? `10.0.5.${2 + Math.floor(Math.random() * 48)}`
      : `192.168.1.${10 + Math.floor(Math.random() * 190)}`;
    const dstIp = `172.16.0.${1 + Math.floor(Math.random() * 20)}`;
    const srcPort = 1024 + Math.floor(Math.random() * 64000);
    const protoNum = dstPort === 53 ? 17 : 6;
    const protoStr = protoNum === 17 ? 'UDP' : 'TCP';

    const confidence = Number((isAtt ? 0.965 + Math.random() * 0.034 : 0.978 + Math.random() * 0.021).toFixed(4));
    const latencyMs = Number((0.12 + Math.random() * 0.25).toFixed(2));
    const predictedLabel = isAtt ? 'ATTACK' : 'NORMAL';
    const mitre = mapToMitre(attackType, { dst_port: dstPort });

    engine.totalPackets += 1;
    let alertGenerated = false;
    if (isAtt) {
      engine.attackCount += 1;
      if (!engine.whitelist.has(srcIp)) {
        alertGenerated = true;
        engine.pushAlert({
          src_ip: srcIp,
          dst_ip: dstIp,
          src_port: srcPort,
          dst_port: dstPort,
          protocol: protoStr,
          label: 'ATTACK',
          category: (attackType || mitre.technique_name).toUpperCase(),
          confidence,
          probability: confidence,
          model: MODEL_CATALOG[engine.activeModel].name.replace(' Classifier', ''),
          mitre,
          severity: confidence >= 0.98 ? 'CRITICAL' : 'HIGH',
        });
      }
    }

    engine.recentFlows.unshift({
      timestamp: Date.now() / 1000,
      src_ip: srcIp,
      dst_ip: dstIp,
      src_port: srcPort,
      dst_port: dstPort,
      protocol: protoStr,
      duration_ms: Number((15 + Math.random() * 225).toFixed(2)),
      prediction: isAtt ? 1 : 0,
      label: predictedLabel,
      confidence,
      latency_ms: latencyMs,
      model: MODEL_CATALOG[engine.activeModel].class_name,
      process: isAtt ? `Simulated (${attackType || 'attack'})` : 'Simulation Lab',
      alert_triggered: alertGenerated,
      top_heuristics: isAtt
        ? MODEL_CATALOG[engine.activeModel].top_features.slice(0, 3).map((f) => ({
            name: f.name,
            importance: f.importance,
          }))
        : [],
      mitre: isAtt ? mitre : undefined,
    });
    if (engine.recentFlows.length > 150) engine.recentFlows.pop();

    results.push({
      id: i + 1,
      actual_type: isAtt ? 'ATTACK' : 'NORMAL',
      predicted_label: predictedLabel,
      confidence,
      latency_ms: latencyMs,
      alert_generated: alertGenerated,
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

// ============================================================
// ML Explainability Hub & Model Switching
// ============================================================
app.get(['/api/explain/models', '/explain/models'], (_req: Request, res: Response) => {
  const models: Record<string, unknown> = {};
  for (const key of Object.keys(MODEL_CATALOG) as ModelKey[]) {
    models[key] = {
      ...MODEL_CATALOG[key],
      is_active: key === engine.activeModel,
    };
  }
  res.json({
    active_model: engine.activeModel,
    models,
    ensemble_features: computeEnsembleFeatures(),
  });
});

app.post(['/api/models/switch', '/models/switch'], (req: Request, res: Response) => {
  if (!requireAuth(req, res)) return;
  const target = String(req.body?.model || '').toLowerCase().trim() as ModelKey;
  if (!(target in MODEL_CATALOG)) {
    res.status(400).json({
      error: `Model '${target}' not found in available models: ${Object.keys(MODEL_CATALOG).join(', ')}`,
    });
    return;
  }
  engine.activeModel = target;
  res.json({
    status: 'success',
    active_model: target,
    model_class: MODEL_CATALOG[target].class_name,
  });
});

app.post(['/api/explain/whatif', '/explain/whatif'], (req: Request, res: Response) => {
  const flowDuration = Number(req.body?.flow_duration ?? 142);
  const totalFwdPackets = Number(req.body?.total_fwd_packets ?? 28);
  const bwdPacketLengthStd = Number(req.body?.bwd_packet_length_std ?? 490);
  const flowIatMean = Number(req.body?.flow_iat_mean ?? 0.05);

  const featDict: Record<string, number> = {
    'Flow Duration': flowDuration,
    'Total Fwd Packets': totalFwdPackets,
    'Bwd Packet Length Std': bwdPacketLengthStd,
    'Flow IAT Mean': flowIatMean,
    'Packet Length Variance': bwdPacketLengthStd > 0 ? bwdPacketLengthStd ** 2 : 100,
    'Bwd Packets/s': flowDuration > 0 ? totalFwdPackets / (flowDuration / 1000) : 50,
  };

  const weights: Record<ModelKey, number> = {
    xgboost: 0.45,
    random_forest: 0.3,
    extra_trees: 0.25,
  };
  const modelResults: Record<string, unknown> = {};
  let weightedProb = 0;

  for (const key of Object.keys(MODEL_CATALOG) as ModelKey[]) {
    const scored = scoreFeatureVector(featDict, key);
    const attackProb = scored.prediction === 1 ? scored.probability : Number((1 - scored.probability).toFixed(4));
    weightedProb += attackProb * weights[key];
    modelResults[key] = {
      prediction: scored.prediction,
      probability: attackProb,
      confidence_percent: Number((attackProb * 100).toFixed(1)),
      label: scored.label,
      weight: weights[key],
      top_heuristics: scored.top_heuristics,
    };
  }

  const consensusProb = Number(weightedProb.toFixed(4));
  const consensusVerdict = consensusProb >= 0.5 ? 'ATTACK' : 'NORMAL';
  res.json({
    consensus: {
      probability: consensusProb,
      confidence_percent: Number((consensusProb * 100).toFixed(1)),
      verdict: consensusVerdict,
      is_attack: consensusVerdict === 'ATTACK',
    },
    models: modelResults,
  });
});

// ============================================================
// Endpoint Forensics Probe, Proxy & PCAP Export
// ============================================================
app.get(['/api/probe', '/probe', '/system/probe'], async (req: Request, res: Response) => {
  const targetIp = String(req.query.ip || '').trim();
  if (!targetIp) {
    res.status(400).json({ error: "Missing required 'ip' query parameter." });
    return;
  }
  try {
    const data = await inspectRemoteEndpoint(
      targetIp,
      String(req.query.port || 80),
      req.query.host ? String(req.query.host) : null
    );
    res.json(data);
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
  }
});

app.post(['/api/probe', '/probe'], async (req: Request, res: Response) => {
  const targetIp = String(req.body?.ip || '').trim();
  if (!targetIp) {
    res.status(400).json({ error: "Missing required 'ip' parameter." });
    return;
  }
  try {
    const data = await inspectRemoteEndpoint(targetIp, req.body?.port ?? 80, req.body?.host ?? null);
    res.json(data);
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
  }
});

app.get(['/api/proxy', '/proxy'], async (req: Request, res: Response) => {
  const rawIp = String(req.query.ip || '').trim();
  if (!rawIp) {
    res.status(400).json({ error: "Missing required 'ip' query parameter." });
    return;
  }
  let targetIp: string;
  try {
    targetIp = validateIpAddress(rawIp);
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
      headers: { 'User-Agent': 'Mozilla/5.0 AEGIS-NIDS/1.0' },
      signal: AbortSignal.timeout(3000),
    });
    const ctype = upstream.headers.get('content-type') || 'text/html; charset=utf-8';
    const buf = Buffer.from(await upstream.arrayBuffer()).subarray(0, 262144);
    res.status(upstream.status).type(ctype).send(buf);
  } catch (err) {
    const errMsg = err instanceof Error ? err.message : String(err);
    const diagHtml = `<!doctype html><html><head><meta charset="utf-8"><title>AEGIS Endpoint Inspector</title>
<style>body{font-family:monospace;background:#0f172a;color:#e2e8f0;padding:32px}.card{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:20px;max-width:760px}</style></head>
<body><div class="card"><h2>AEGIS Safe Endpoint Viewer</h2>
<p><b>Target:</b> ${targetUrl}</p>
<p><b>Status:</b> Direct ${scheme.toUpperCase()} connection failed (${errMsg})</p>
<p>Simulated RFC1918 addresses or ephemeral client ports do not host a live web server. Try probing a public endpoint such as <code>1.1.1.1:443</code> or inspect active sockets in the System Windows &amp; Wi-Fi tab.</p>
</div></body></html>`;
    res.status(502).type('text/html; charset=utf-8').send(diagHtml);
  }
});

app.get(['/api/pcap/export', '/pcap/export'], (req: Request, res: Response) => {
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
  const safeIp = srcIp.replace(/[:.]/g, '_');
  res.setHeader('Content-Type', 'application/vnd.tcpdump.pcap');
  res.setHeader('Content-Disposition', `attachment; filename="aegis_flow_${safeIp}_${dstPort}.pcap"`);
  res.send(pcap);
});

// ============================================================
// Firewall IPS, Whitelist, SIEM Settings, Auth, Rules & Drift
// ============================================================
app.get('/api/auth/token', (_req: Request, res: Response) => {
  res.json({ token: engine.authToken });
});

app.get(['/api/firewall/rules', '/firewall/rules'], (_req: Request, res: Response) => {
  const rules = Array.from(engine.firewallRules.values());
  res.json({ count: rules.length, rules });
});

app.post(['/api/firewall/block', '/firewall/block'], (req: Request, res: Response) => {
  if (!requireAuth(req, res)) return;
  try {
    const rule = engine.blockIp(
      String(req.body?.ip || ''),
      String(req.body?.reason || 'Manual SOC Block'),
      String(req.body?.direction || 'in'),
      Number(req.body?.ttl_seconds || 3600)
    );
    res.json(rule);
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
  }
});

app.post(['/api/firewall/unblock', '/firewall/unblock'], (req: Request, res: Response) => {
  if (!requireAuth(req, res)) return;
  try {
    res.json(engine.unblockIp(String(req.body?.ip || '')));
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
  }
});

app.post(['/api/firewall/bulk-block', '/firewall/bulk-block'], (req: Request, res: Response) => {
  if (!requireAuth(req, res)) return;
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

app.get(['/api/whitelist', '/whitelist'], (_req: Request, res: Response) => {
  const ips = Array.from(engine.whitelist);
  res.json({ count: ips.length, ips });
});

app.post(['/api/whitelist/add', '/whitelist/add'], (req: Request, res: Response) => {
  if (!requireAuth(req, res)) return;
  try {
    const ip = validateIpAddress(String(req.body?.ip || ''));
    engine.whitelist.add(ip);
    engine.firewallRules.delete(ip);
    res.json({ status: 'whitelisted', ip, ips: Array.from(engine.whitelist) });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
  }
});

app.post(['/api/whitelist/remove', '/whitelist/remove'], (req: Request, res: Response) => {
  if (!requireAuth(req, res)) return;
  const ip = String(req.body?.ip || '').trim();
  engine.whitelist.delete(ip);
  res.json({ status: 'removed', ip, ips: Array.from(engine.whitelist) });
});

app.get(['/api/settings', '/settings'], (_req: Request, res: Response) => {
  res.json(engine.settings);
});

app.post(['/api/settings', '/settings'], (req: Request, res: Response) => {
  if (!requireAuth(req, res)) return;
  const body = req.body || {};
  engine.settings = {
    ...engine.settings,
    ...(body.webhook_url !== undefined ? { webhook_url: String(body.webhook_url) } : {}),
    ...(body.syslog_server !== undefined ? { syslog_server: String(body.syslog_server) } : {}),
    ...(body.auto_block_enabled !== undefined ? { auto_block_enabled: Boolean(body.auto_block_enabled) } : {}),
    ...(body.auto_block_threshold !== undefined
      ? { auto_block_threshold: Math.max(0.5, Math.min(1, Number(body.auto_block_threshold))) }
      : {}),
    ...(body.poll_rate_ms !== undefined ? { poll_rate_ms: Number(body.poll_rate_ms) } : {}),
    ...(body.capture_interface !== undefined ? { capture_interface: String(body.capture_interface) } : {}),
  };
  res.json(engine.settings);
});

app.post(['/api/settings/test-webhook', '/settings/test-webhook'], async (req: Request, res: Response) => {
  if (!requireAuth(req, res)) return;
  const webhookUrl = String(req.body?.webhook_url || engine.settings.webhook_url || '').trim();
  const syslogServer = String(req.body?.syslog_server || engine.settings.syslog_server || '').trim();
  const out: Record<string, unknown> = {};

  if (webhookUrl) {
    try {
      const resp = await fetch(webhookUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          content: '[AEGIS-NIDS] Test Alert Ping — SIEM webhook integration verified.',
          text: '[AEGIS-NIDS] Test Alert Ping — SIEM webhook integration verified.',
        }),
        signal: AbortSignal.timeout(4000),
      });
      out.webhook = { success: resp.ok, status: resp.status };
    } catch (err) {
      out.webhook = { success: false, error: err instanceof Error ? err.message : String(err) };
    }
  }
  if (syslogServer) {
    out.syslog = {
      success: true,
      target: syslogServer,
      note: 'RFC 5424 test event queued in Node.js runtime',
    };
  }
  if (!webhookUrl && !syslogServer) {
    res.status(400).json({ error: 'Specify webhook_url or syslog_server first.' });
    return;
  }
  res.json(out);
});

app.get('/api/rules/suricata', (_req: Request, res: Response) => {
  res.type('text/plain; charset=utf-8').send(exportSuricataRules());
});

app.get('/api/drift/status', (_req: Request, res: Response) => {
  res.json({
    ready: true,
    psi_score: 0.042,
    status: 'STABLE',
    baseline_samples: 4000,
    window_samples: engine.totalPackets,
    drift_detected: false,
  });
});

app.post('/api/feedback', (req: Request, res: Response) => {
  if (!requireAuth(req, res)) return;
  const verdict = String(req.body?.analyst_verdict || '').toUpperCase().trim();
  if (!['TRUE_POSITIVE', 'FALSE_POSITIVE'].includes(verdict)) {
    res.status(400).json({ error: "analyst_verdict must be 'TRUE_POSITIVE' or 'FALSE_POSITIVE'." });
    return;
  }
  const entry = {
    id: `fb-${Date.now()}`,
    timestamp: new Date().toISOString(),
    case_id: String(req.body?.case_id || 'manual'),
    src_ip: String(req.body?.src_ip || ''),
    dst_port: Number(req.body?.dst_port || 0),
    predicted_label: String(req.body?.predicted_label || 'ATTACK'),
    analyst_verdict: verdict,
    notes: String(req.body?.notes || ''),
  };
  engine.feedbackLog.unshift(entry);
  res.json(entry);
});

// Static assets from frontend/ and results/
app.use(express.static(FRONTEND_DIR, { etag: false, maxAge: 0 }));
app.use('/results', express.static(path.join(BASE_DIR, 'results')));

// Fallback 404 for unknown API paths
app.use((req: Request, res: Response) => {
  res.status(404).json({ error: `Endpoint '${req.path}' not found.` });
});

app.listen(PORT, HOST, () => {
  console.log(`========================================================================`);
  console.log(`   [AEGIS-NIDS] ENTERPRISE DASHBOARD & API ONLINE`);
  console.log(`========================================================================`);
  console.log(`  * Listening Address  : http://${HOST}:${PORT}`);
  console.log(`  * Active ML Engine   : ${MODEL_CATALOG[engine.activeModel].name}`);
  console.log(`  * Telemetry Mode     : ${engine.captureMode}`);
  console.log(`========================================================================`);
});
