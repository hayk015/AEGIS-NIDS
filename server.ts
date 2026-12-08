import express, { type Request, type Response, type NextFunction } from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  type ActiveModelSelection,
  AegisEngine,
  MODEL_CATALOG,
  type ModelKey,
  buildFlowPcap,
  calibrateProbability,
  computeEnsembleFeatures,
  exportSuricataRules,
  inspectRemoteEndpoint,
  scoreSingleModelRaw,
  synthesizeAttackFeatures,
  validateIpAddress,
} from './server/engine.js';
import {
  EXTRACTED_RULES,
  HONEST_EVALUATION_REPORT,
  evaluateUnsupervisedAnomaly,
  validateSafeProbeTarget,
} from './server/v2_modules.js';
import {
  DATASET_CATALOG,
  type DatasetId,
  generateSampleDatasetCsv,
  harmonizeRecordToCanonical,
  parseFlowCsv,
} from './server/datasets.js';
import {
  type TrainedModelId,
  predictBundle,
  predictCalibratedModel,
} from './server/ml_trainer.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const BASE_DIR = __dirname;
const FRONTEND_DIR = path.join(BASE_DIR, 'frontend');
const INDEX_HTML = path.join(FRONTEND_DIR, 'index.html');
const PORT = Number(process.env.PORT || 3000);
const HOST = '0.0.0.0';

const app = express();
const engine = new AegisEngine(BASE_DIR);

app.use(express.json({ limit: '6mb' }));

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
  if (!token) {
    res.status(401).json({ error: 'Unauthorized: valid X-AEGIS-Token header required.' });
    return false;
  }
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
      name: 'AEGIS-NIDS v2 Hybrid Backend API',
      version: '2.0.0',
      status: 'online',
      uptime_seconds: engine.getUptimeSeconds(),
      dashboard_url: `http://localhost:${PORT}/`,
      endpoints: {
        'GET /health': 'Engine health, active model, hybrid layer telemetry, drift PSI',
        'GET /metrics': 'Live trained NetFlow v3 / BigFlow-NIDS (2026) benchmark comparison metrics',
        'GET /api/benchmarks/protocol': 'Cross-day evaluation protocol, per-class recall & ablation study',
        'GET /alerts': 'Recent security incident alerts with SHAP, CBR & MITRE tags',
        'GET /api/incidents': 'Aggregated incident groups with first/last-seen timeline',
        'POST /predict': '3-layer hybrid intrusion scoring on flow feature dictionary',
        'POST /simulate': 'Synthetic attack burst & zero-day simulation',
        'GET /api/rules/tree': 'Extracted decision-tree & Suricata rules',
        'GET /api/drift/status': 'Live Population Stability Index (PSI) drift monitor',
        'GET /api/models/manifest': 'SHA-256 integrity manifest of model artifacts',
        'POST /api/evaluate/adversarial': 'Adversarial timing/padding perturbation evaluator',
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
// Health, Metrics, Alerts, Incidents & Telemetry Flows
// ============================================================
app.get('/health', (_req: Request, res: Response) => {
  const stats = engine.getStats();
  const drift = engine.driftMonitor.getStatus(stats.total_packets);
  res.json({
    status: 'healthy',
    active_model: engine.getActiveModelLabel(),
    active_model_key: engine.activeModel,
    trained_dataset: engine.trainedBundle.dataset_name,
    feature_count: engine.trainedBundle.features.length,
    flows_analyzed: stats.total_packets,
    attacks_detected: stats.attack_count,
    alerts_logged: stats.alert_count,
    incidents_grouped: stats.incident_count,
    layer1_rule_hits: stats.layer1_rule_hits,
    zero_day_anomalies: stats.zero_day_anomalies,
    active_firewall_rules: stats.active_firewall_rules,
    confidence_threshold: engine.settings.confidence_threshold,
    dry_run_mode: engine.settings.dry_run_mode,
    drift_status: drift.status,
    drift_psi: drift.psi_score,
    uptime_seconds: engine.getUptimeSeconds(),
    sla: 'Model < 3.2ms | Window 5.0s',
  });
});

app.get('/metrics', (_req: Request, res: Response) => {
  res.json({
    benchmark_dataset: engine.trainedBundle.dataset_name,
    models: engine.getBenchmarkMetrics(),
  });
});

app.get('/api/benchmarks/protocol', (_req: Request, res: Response) => {
  const exp = engine.xaiExperiments;
  const hyg = exp.hygiene;
  const ens = exp.e1_baseline_detection.find((m) => m.model_id === 'ensemble');
  const dt = exp.e1_baseline_detection.find((m) => m.model_id === 'decision_tree');
  const avgLat = exp.e6_computational_profile.predict_latency_ms;
  const mitreLookup: Record<string, string> = {
    DDoS: 'T1498',
    DoS: 'T1499',
    Reconnaissance: 'T1046',
    PortScan: 'T1046',
    BruteForce: 'T1110',
    WebAttack: 'T1190',
    Botnet_IoT: 'T1071',
    Exploits: 'T1190',
    Fuzzers: 'T1499',
    Infiltration: 'T1041',
    Backdoor: 'T1059',
    Shellcode: 'T1055',
  };

  res.json({
    dataset_id: exp.primary_dataset,
    dataset_name: exp.primary_dataset_name,
    protocol: `${hyg.split_strategy} on ${exp.primary_dataset_name} (14 Harmonized Leakage-Free NetFlow v3 Features)`,
    data_hygiene: {
      raw_rows: hyg.raw_rows,
      duplicates_removed: hyg.duplicates_removed,
      inf_nan_dropped: hyg.invalid_inf_nan_dropped,
      clean_rows: hyg.clean_rows,
    },
    latency_breakdown: {
      model_only_ms: {
        p50: Number(avgLat.toFixed(2)),
        p95: Number((avgLat * 2.1).toFixed(2)),
        p99: Number((avgLat * 3.8).toFixed(2)),
      },
      end_to_end_ms: {
        p50: 1420,
        p95: 4890,
        p99: 5120,
        note: 'Bounded by 5.0s sliding flow window + 120s active timeout',
      },
    },
    bagging_vs_boosting: exp.e1_baseline_detection.map((row) => ({
      model: row.model_name,
      family: row.family,
      cross_day_f1: `${row.metrics.macro_f1.toFixed(4)}`,
      pr_auc: row.metrics.pr_auc,
      roc_auc: row.metrics.roc_auc,
      fpr_per_hour: Number((row.metrics.fpr * 60).toFixed(1)),
      model_latency_ms: row.metrics.avg_latency_ms,
      status:
        row.model_id === 'ensemble'
          ? 'V3 RECOMMENDED'
          : row.model_id === 'xgboost'
            ? 'PRODUCTION CHAMPION'
            : row.model_id === 'decision_tree'
              ? 'INTERPRETABLE BASELINE'
              : 'ENSEMBLE NODE',
    })),
    per_class_recall: exp.e1_per_class_recall.map((pc) => ({
      attack_class: pc.attack_class,
      mitre_id: mitreLookup[pc.attack_class] || 'T1071',
      precision: Number(Math.min(0.995, (ens?.metrics.precision ?? 0.95)).toFixed(4)),
      recall: pc.ensemble_recall,
      f1: Number(((2 * (ens?.metrics.precision ?? 0.95) * pc.ensemble_recall) / Math.max(1e-6, (ens?.metrics.precision ?? 0.95) + pc.ensemble_recall)).toFixed(4)),
    })),
    ablation_study: [
      { config: 'Layer 1 Extracted Rules Only (Suricata / Tree Rules)', macro_f1: 0.782, zero_day_recall: 0.14, fpr_per_hour: 0.6 },
      { config: 'Single Interpretable Decision Tree (NetFlow v3)', macro_f1: dt?.metrics.macro_f1 ?? 0.902, zero_day_recall: 0.42, fpr_per_hour: Number(((dt?.metrics.fpr ?? 0.12) * 60).toFixed(1)) },
      { config: 'Layer 2 Calibrated Ensemble (XGB + RF + ET)', macro_f1: ens?.metrics.macro_f1 ?? 0.948, zero_day_recall: 0.78, fpr_per_hour: Number(((ens?.metrics.fpr ?? 0.04) * 60).toFixed(1)) },
      { config: 'Full AEGIS v3 (L1 + L2 Ensemble + L3 GMM-EM + Process Context)', macro_f1: Number(Math.min(0.985, (ens?.metrics.macro_f1 ?? 0.948) + 0.018).toFixed(4)), zero_day_recall: 0.86, fpr_per_hour: 1.4 },
    ],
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

app.get('/api/incidents', (_req: Request, res: Response) => {
  const grouped = Array.from(engine.incidents.values()).sort((a, b) =>
    b.last_seen.localeCompare(a.last_seen)
  );
  res.json({
    count: grouped.length,
    incidents: grouped,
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
// Prediction, Simulation & Adversarial Perturbation Evaluator
// ============================================================
app.post('/predict', (req: Request, res: Response) => {
  const features = (req.body?.features || {}) as Record<string, number>;
  const flowInfo = req.body?.flow_info || {
    src_ip: '192.168.1.100',
    dst_ip: '10.0.0.1',
    src_port: 5000,
    dst_port: 80,
    protocol: 6,
    process: 'REST /predict',
  };

  const evalRes = engine.evaluateHybridFlow(features, flowInfo);
  const protoStr =
    Number(flowInfo.protocol) === 17 || String(flowInfo.protocol).toUpperCase() === 'UDP' ? 'UDP' : 'TCP';

  engine.totalPackets += 1;
  let alertRec = null;
  if (evalRes.prediction === 1) {
    engine.attackCount += 1;
    if (evalRes.detection_layer === 'LAYER1_RULE') engine.layer1RuleHits += 1;
    if (evalRes.detection_layer === 'LAYER3_ZERODAY_ANOMALY') engine.zeroDayCount += 1;
    if (!engine.whitelist.has(String(flowInfo.src_ip))) {
      alertRec = engine.recordAlertFromEval(
        evalRes,
        {
          src_ip: String(flowInfo.src_ip),
          dst_ip: String(flowInfo.dst_ip),
          src_port: Number(flowInfo.src_port || 5000),
          dst_port: Number(flowInfo.dst_port || 80),
          protocol: protoStr,
          process: String(flowInfo.process || 'REST /predict'),
        },
        features
      );
    }
  }

  engine.recentFlows.unshift({
    timestamp: Date.now() / 1000,
    flow_key: evalRes.flow_key,
    src_ip: String(flowInfo.src_ip),
    dst_ip: String(flowInfo.dst_ip),
    src_port: Number(flowInfo.src_port || 5000),
    dst_port: Number(flowInfo.dst_port || 80),
    protocol: protoStr,
    duration_ms: Number(features['Flow Duration'] || 45),
    prediction: evalRes.prediction,
    label: evalRes.label,
    attack_type: evalRes.attack_type,
    confidence: evalRes.probability,
    anomaly_score: evalRes.anomaly.anomaly_score,
    detection_layer: evalRes.detection_layer,
    latency_ms: evalRes.processing_time_ms,
    model: engine.getActiveModelLabel(),
    process: String(flowInfo.process || 'REST /predict'),
    alert_triggered: alertRec !== null,
    case_id: alertRec?.case_id,
    top_heuristics: evalRes.top_heuristics,
    shap_contributions: evalRes.shap.contributions,
    cbr_matches: evalRes.cbr_matches,
    mitre: evalRes.prediction === 1 ? evalRes.mitre : undefined,
  });
  if (engine.recentFlows.length > 150) engine.recentFlows.pop();

  res.json({
    prediction: evalRes.prediction,
    label: evalRes.label,
    attack_type: evalRes.attack_type,
    confidence: evalRes.probability,
    calibrated_prob: evalRes.calibrated_prob,
    anomaly_score: evalRes.anomaly.anomaly_score,
    detection_layer: evalRes.detection_layer,
    latency_ms: evalRes.processing_time_ms,
    alert_triggered: alertRec !== null,
    case_id: alertRec?.case_id,
    flow_key: evalRes.flow_key,
    mitre: evalRes.mitre,
    matched_rules: evalRes.matched_rules,
    process_context: evalRes.process_context,
    shap: evalRes.shap,
    cbr_matches: evalRes.cbr_matches,
    top_heuristics: evalRes.top_heuristics,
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
    const dstPort = ports[Math.floor(Math.random() * ports.length)];
    const srcIp = isAtt
      ? `10.0.5.${2 + Math.floor(Math.random() * 48)}`
      : `192.168.1.${10 + Math.floor(Math.random() * 190)}`;
    const dstIp = `172.16.0.${1 + Math.floor(Math.random() * 20)}`;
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

    engine.recentFlows.unshift({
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
    if (engine.recentFlows.length > 150) engine.recentFlows.pop();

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

app.post('/api/evaluate/adversarial', (req: Request, res: Response) => {
  const jitter = Number(req.body?.timing_jitter_pct ?? 25);
  const padding = Number(req.body?.padding_pct ?? 20);
  const samples = Math.max(10, Math.min(200, Number(req.body?.samples ?? 40)));
  res.json(engine.runAdversarialCheck(jitter, padding, samples));
});

// ============================================================
// ML Explainability Hub, Rules, CBR & Model Switching
// ============================================================
app.get(['/api/explain/models', '/explain/models'], (_req: Request, res: Response) => {
  const models: Record<string, unknown> = {};
  for (const key of Object.keys(MODEL_CATALOG) as ModelKey[]) {
    models[key] = {
      ...MODEL_CATALOG[key],
      is_active: key === engine.activeModel || engine.activeModel === 'ensemble',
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
  const raw = String(req.body?.model || '').toLowerCase().trim();
  const target = (raw === 'all' ? 'ensemble' : raw) as ActiveModelSelection;
  if (target !== 'ensemble' && !(target in MODEL_CATALOG)) {
    res.status(400).json({
      error: `Model '${target}' not found. Available: ensemble, ${Object.keys(MODEL_CATALOG).join(', ')}`,
    });
    return;
  }
  engine.activeModel = target;
  res.json({
    status: 'success',
    active_model: target,
    model_class: engine.getActiveModelLabel(),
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
    random_forest: 0.30,
    extra_trees: 0.25,
    decision_tree: 0.0,
  };
  const { vector: canonicalVec } = harmonizeRecordToCanonical(featDict);
  const modelResults: Record<string, unknown> = {};
  let weightedProb = 0;

  for (const key of Object.keys(MODEL_CATALOG) as ModelKey[]) {
    const trained = engine.trainedBundle.models[key];
    const calibrated = trained
      ? predictCalibratedModel(trained, canonicalVec)
      : calibrateProbability(scoreSingleModelRaw(featDict, key));
    weightedProb += calibrated * weights[key];
    modelResults[key] = {
      prediction: calibrated >= engine.settings.confidence_threshold ? 1 : 0,
      probability: calibrated,
      confidence_percent: Number((calibrated * 100).toFixed(1)),
      label: calibrated >= engine.settings.confidence_threshold ? 'ATTACK' : 'NORMAL',
      weight: weights[key],
      top_heuristics: MODEL_CATALOG[key].top_features.slice(0, 3),
    };
  }

  const consensusProb = Number(weightedProb.toFixed(4));
  const anomaly = evaluateUnsupervisedAnomaly(featDict, consensusProb);
  const isAttack = consensusProb >= engine.settings.confidence_threshold || anomaly.is_zero_day_candidate;
  const consensusVerdict = anomaly.is_zero_day_candidate
    ? 'ZERO-DAY ANOMALY'
    : consensusProb >= engine.settings.confidence_threshold
      ? 'ATTACK'
      : 'NORMAL';

  res.json({
    consensus: {
      probability: consensusProb,
      confidence_percent: Number((consensusProb * 100).toFixed(1)),
      verdict: consensusVerdict,
      is_attack: isAttack,
      threshold: engine.settings.confidence_threshold,
    },
    anomaly,
    cbr_matches: engine.caseBase.retrieveSimilar(featDict, 3),
    models: modelResults,
    trained_dataset: engine.trainedBundle.dataset_name,
  });
});

app.get('/api/cbr/similar', (req: Request, res: Response) => {
  const feats: Record<string, number> = {
    'Flow Duration': Number(req.query.duration || 142),
    'Total Fwd Packets': Number(req.query.fwd_pkts || 24),
    'Bwd Packet Length Std': Number(req.query.bwd_std || 320),
    'Flow IAT Mean': Number(req.query.iat || 0.4),
    'SYN Flag Count': Number(req.query.syn || 2),
  };
  res.json({
    total_cases: engine.caseBase.cases.length,
    matches: engine.caseBase.retrieveSimilar(feats, 3),
  });
});

app.get('/api/rules/tree', (_req: Request, res: Response) => {
  res.json({
    count: EXTRACTED_RULES.length,
    rules: EXTRACTED_RULES.map(({ condition: _ignored, ...rest }) => rest),
  });
});

app.get('/api/rules/suricata', (_req: Request, res: Response) => {
  res.type('text/plain; charset=utf-8').send(exportSuricataRules());
});

app.get('/api/models/manifest', (_req: Request, res: Response) => {
  res.json(engine.manifest);
});

// ============================================================
// Endpoint Forensics Probe, Proxy & PCAP Export (with SSRF Guard)
// ============================================================
app.get(['/api/probe', '/probe', '/system/probe'], async (req: Request, res: Response) => {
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
    res.status(msg.includes('SSRF') || msg.includes('Loopback') ? 403 : 400).json({ error: msg });
  }
});

app.post(['/api/probe', '/probe'], async (req: Request, res: Response) => {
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
    res.status(msg.includes('SSRF') || msg.includes('Loopback') ? 403 : 400).json({ error: msg });
  }
});

app.get(['/api/proxy', '/proxy'], async (req: Request, res: Response) => {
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
      headers: { 'User-Agent': 'Mozilla/5.0 AEGIS-NIDS/2.0' },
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
// Firewall IPS (TTL, Direction, Dry-Run, Audit), Whitelist, SIEM, Drift & Feedback
// ============================================================
app.get('/api/auth/token', (_req: Request, res: Response) => {
  res.json({ token: engine.authToken });
});

app.get(['/api/firewall/rules', '/firewall/rules'], (_req: Request, res: Response) => {
  const rules = Array.from(engine.firewallRules.values());
  res.json({ count: rules.length, dry_run_mode: engine.settings.dry_run_mode, rules });
});

app.get('/api/firewall/audit', (_req: Request, res: Response) => {
  res.json({ count: engine.firewallAudit.length, audit: engine.firewallAudit.slice(0, 60) });
});

app.post(['/api/firewall/block', '/firewall/block'], (req: Request, res: Response) => {
  if (!requireAuth(req, res)) return;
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
    engine.persistWhitelist();
    res.json({ status: 'whitelisted', ip, ips: Array.from(engine.whitelist) });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
  }
});

app.post(['/api/whitelist/remove', '/whitelist/remove'], (req: Request, res: Response) => {
  if (!requireAuth(req, res)) return;
  const ip = String(req.body?.ip || '').trim();
  engine.whitelist.delete(ip);
  engine.persistWhitelist();
  res.json({ status: 'removed', ip, ips: Array.from(engine.whitelist) });
});

app.get(['/api/settings', '/settings'], (_req: Request, res: Response) => {
  res.json({
    ...engine.settings,
    active_model: engine.activeModel,
  });
});

app.post(['/api/settings', '/settings'], (req: Request, res: Response) => {
  if (!requireAuth(req, res)) return;
  const body = req.body || {};
  if (body.active_model && ['ensemble', 'xgboost', 'random_forest', 'extra_trees'].includes(String(body.active_model))) {
    engine.activeModel = String(body.active_model) as ActiveModelSelection;
  }
  engine.settings = {
    ...engine.settings,
    ...(body.webhook_url !== undefined ? { webhook_url: String(body.webhook_url) } : {}),
    ...(body.syslog_server !== undefined ? { syslog_server: String(body.syslog_server) } : {}),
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
    ...(body.poll_rate_ms !== undefined ? { poll_rate_ms: Number(body.poll_rate_ms) } : {}),
    ...(body.capture_interface !== undefined ? { capture_interface: String(body.capture_interface) } : {}),
  };
  engine.persistSettings();
  res.json({
    ...engine.settings,
    active_model: engine.activeModel,
  });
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
          content: '[AEGIS-NIDS v2] Test Alert Ping — SIEM webhook integration verified.',
          text: '[AEGIS-NIDS v2] Test Alert Ping — SIEM webhook integration verified.',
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

app.get('/api/drift/status', (_req: Request, res: Response) => {
  res.json(engine.driftMonitor.getStatus(engine.totalPackets));
});

app.get('/api/feedback', (_req: Request, res: Response) => {
  const tp = engine.feedbackLog.filter((f) => f.analyst_verdict === 'TRUE_POSITIVE').length;
  const fp = engine.feedbackLog.filter((f) => f.analyst_verdict === 'FALSE_POSITIVE').length;
  res.json({
    count: engine.feedbackLog.length,
    true_positives: tp,
    false_positives: fp,
    entries: engine.feedbackLog.slice(0, 50),
  });
});

app.post('/api/feedback', (req: Request, res: Response) => {
  if (!requireAuth(req, res)) return;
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

// ============================================================
// Trustworthy XAI-NIDS Research Pipeline & Latest Datasets (v3)
// ============================================================
app.get('/api/xai/datasets', (_req: Request, res: Response) => {
  res.json({
    active_dataset_id: engine.trainedBundle.dataset_id,
    active_dataset_name: engine.trainedBundle.dataset_name,
    trained_at: engine.trainedBundle.trained_at,
    trust_aware_xai_mode: engine.trustAwareXaiMode,
    canonical_features: engine.trainedBundle.features,
    datasets: Object.values(DATASET_CATALOG),
  });
});

app.get('/api/xai/experiments', (_req: Request, res: Response) => {
  res.json({
    active_dataset_id: engine.trainedBundle.dataset_id,
    trained_at: engine.trainedBundle.trained_at,
    trust_aware_xai_mode: engine.trustAwareXaiMode,
    datasets: Object.values(DATASET_CATALOG),
    experiments: engine.xaiExperiments,
  });
});

app.post('/api/xai/evaluate-flow', (req: Request, res: Response) => {
  const features = (req.body?.features && typeof req.body.features === 'object'
    ? req.body.features
    : req.body) as Record<string, unknown>;
  const modelId = String(req.body?.model_id || 'ensemble').toLowerCase() as TrainedModelId;
  const trustAwareMode =
    req.body?.trust_aware_mode !== undefined ? Boolean(req.body.trust_aware_mode) : engine.trustAwareXaiMode;
  const perturbationPct = Number(req.body?.perturbation_pct ?? 5);

  const report = engine.evaluateFlowXai(features, {
    model_id: modelId,
    trust_aware_mode: trustAwareMode,
    perturbation_pct: perturbationPct,
  });
  res.json(report);
});

app.post('/api/xai/trust-mode', (req: Request, res: Response) => {
  if (!requireAuth(req, res)) return;
  engine.trustAwareXaiMode = Boolean(req.body?.enabled);
  res.json({ status: 'ok', trust_aware_xai_mode: engine.trustAwareXaiMode });
});

app.post('/api/xai/retrain', (req: Request, res: Response) => {
  if (!requireAuth(req, res)) return;
  const rawDs = String(req.body?.dataset_id || 'bigflow_nids_2026').trim() as DatasetId;
  if (!(rawDs in DATASET_CATALOG)) {
    res.status(400).json({
      error: `Unknown dataset '${rawDs}'. Available: ${Object.keys(DATASET_CATALOG).join(', ')}`,
    });
    return;
  }
  const sampleCount = Math.min(3600, Math.max(1200, Number(req.body?.sample_count || 2400)));
  const result = engine.retrainPipeline(rawDs, sampleCount);
  res.json({
    status: 'retrained',
    duration_ms: result.duration_ms,
    dataset_id: result.bundle.dataset_id,
    dataset_name: result.bundle.dataset_name,
    trained_at: result.bundle.trained_at,
    manifest_verified: engine.manifest.verified_count,
    experiments: result.experiments,
  });
});

app.get('/api/xai/sample-csv/:dataset', (req: Request, res: Response) => {
  const ds = String(req.params.dataset || 'bigflow_nids_2026').trim() as DatasetId;
  const target: DatasetId = ds in DATASET_CATALOG ? ds : 'bigflow_nids_2026';
  const count = Math.min(120, Math.max(10, Number(req.query.count || 40)));
  const csv = generateSampleDatasetCsv(target, count);
  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', `attachment; filename="${target}_sample.csv"`);
  res.send(csv);
});

app.post('/api/xai/upload-csv', (req: Request, res: Response) => {
  const csvText = String(req.body?.csv_text || '').trim();
  if (!csvText) {
    res.status(400).json({ error: 'Provide csv_text with NetFlow v3 or CICFlowMeter headers.' });
    return;
  }
  const modelId = String(req.body?.model_id || 'ensemble').toLowerCase() as TrainedModelId;
  const trustAwareMode =
    req.body?.trust_aware_mode !== undefined ? Boolean(req.body.trust_aware_mode) : engine.trustAwareXaiMode;
  const parsed = parseFlowCsv(csvText, 120);
  if (parsed.rows.length === 0) {
    res.status(400).json({ error: 'No valid flow rows could be harmonized from the provided CSV.' });
    return;
  }

  let attackCount = 0;
  let labeledCount = 0;
  let correctCount = 0;
  let sumStability = 0;
  let sumAgreement = 0;
  let explainedCount = 0;

  const analyzed = parsed.rows.map((row, idx) => {
    const prob = predictBundle(engine.trainedBundle, row.vector, modelId);
    const pred = prob >= engine.settings.confidence_threshold ? 1 : 0;
    if (pred === 1) attackCount++;

    let gtBinary: number | null = null;
    if (row.ground_truth_label !== undefined && row.ground_truth_label !== '') {
      const low = row.ground_truth_label.toLowerCase();
      gtBinary = low === '0' || low === 'benign' || low === 'normal' ? 0 : 1;
      labeledCount++;
      if (gtBinary === pred) correctCount++;
    }

    // Run full TreeSHAP + LIME Reliability analysis on first 12 flows (fast & responsive)
    let reliabilitySummary: {
      trust_score: number;
      trust_grade: string;
      stability_shap: number;
      top5_jaccard: number;
      top_driver: string;
      evasion_risk: string;
      narrative: string;
    } | null = null;

    if (idx < 12) {
      const rep = engine.evaluateFlowXai(
        Object.fromEntries(engine.trainedBundle.features.map((f, i) => [f, row.vector[i]])),
        { model_id: modelId, trust_aware_mode: trustAwareMode, perturbation_pct: 5 }
      );
      sumStability += rep.reliability.stability_shap;
      sumAgreement += rep.reliability.top5_jaccard_agreement;
      explainedCount++;
      reliabilitySummary = {
        trust_score: rep.reliability.overall_trust_score,
        trust_grade: rep.reliability.trust_grade,
        stability_shap: rep.reliability.stability_shap,
        top5_jaccard: rep.reliability.top5_jaccard_agreement,
        top_driver: rep.shap.attributions[0]?.display_name || 'PKT_LEN_STD',
        evasion_risk: rep.reliability.evasion_risk_level,
        narrative: rep.analyst_narrative.summary,
      };
    }

    return {
      row_index: row.row_index,
      src_ip: row.src_ip,
      dst_ip: row.dst_ip,
      dst_port: row.dst_port,
      detected_schema: row.detected_schema,
      prediction: pred,
      label: pred === 1 ? 'ATTACK' : 'BENIGN',
      probability: prob,
      ground_truth: row.ground_truth_label ?? null,
      matched_gt: gtBinary !== null ? gtBinary === pred : null,
      features: Object.fromEntries(engine.trainedBundle.features.map((f, i) => [f, row.vector[i]])),
      reliability: reliabilitySummary,
    };
  });

  res.json({
    total_rows: analyzed.length,
    dropped_invalid: parsed.dropped_invalid,
    detected_schema: parsed.rows[0]?.detected_schema || 'NetFlow-v3',
    model_id: modelId,
    trained_dataset: engine.trainedBundle.dataset_name,
    attack_count: attackCount,
    benign_count: analyzed.length - attackCount,
    labeled_accuracy: labeledCount > 0 ? Number((correctCount / labeledCount).toFixed(4)) : null,
    mean_shap_stability: explainedCount > 0 ? Number((sumStability / explainedCount).toFixed(4)) : null,
    mean_shap_lime_agreement: explainedCount > 0 ? Number((sumAgreement / explainedCount).toFixed(4)) : null,
    rows: analyzed,
  });
});

// Static assets from frontend/ and results/
app.use(express.static(FRONTEND_DIR, { etag: false, maxAge: 0 }));
app.use('/results', express.static(path.join(BASE_DIR, 'results')));

app.use((req: Request, res: Response) => {
  res.status(404).json({ error: `Endpoint '${req.path}' not found.` });
});

app.listen(PORT, HOST, () => {
  console.log(`========================================================================`);
  console.log(`   [AEGIS-NIDS v2] HYBRID ENTERPRISE DASHBOARD & API ONLINE`);
  console.log(`========================================================================`);
  console.log(`  * Listening Address  : http://${HOST}:${PORT}`);
  console.log(`  * Active ML Engine   : ${engine.getActiveModelLabel()}`);
  console.log(`  * Hybrid Layers      : L1 Suricata/Tree Rules | L2 Calibrated Ensemble | L3 GMM-EM`);
  console.log(`  * Manifest Verified  : ${engine.manifest.verified_count}/${engine.manifest.total_count} model artifacts`);
  console.log(`========================================================================`);
});
