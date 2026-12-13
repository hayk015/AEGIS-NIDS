import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { getNetworkInterfacesInfo, canonicalFlowKey } from './core/network.js';
import { NEVER_BLOCK_IPS } from './core/security.js';
import {
  CANONICAL_FEATURES,
  DATASET_CATALOG,
  type DatasetId,
  FEATURE_DISPLAY_LABELS,
  harmonizeRecordToCanonical,
} from './ml/datasets.js';
import {
  type TrainedModelBundle,
  type TrainedModelId,
  computeRealTreeShap,
  predictBundle,
  predictCalibratedModel,
  predictRawModel,
} from './ml/trainer.js';
import {
  type ExperimentReportE1toE6,
  type FlowReliabilityReport,
  evaluateFlowExplanationReliability,
  loadOrTrainBundle,
  runFullTrainingAndExperiments,
  saveTrainedArtifacts,
} from './ml/explainability.js';
import { evaluateLayer1Rules } from './ml/rules.js';
import {
  type AnomalyResult,
  type CbrMatch,
  CaseBaseStore,
  DriftMonitor,
  type ShapContribution,
  evaluateProcessContext,
  evaluateUnsupervisedAnomaly,
} from './ml/anomaly.js';
import {
  type ActiveModelSelection,
  MODEL_CATALOG,
  type MitreInfo,
  loadBenchmarkMetricsFromCsv,
  mapToMitre,
  syncModelCatalogFromTrained,
} from './ml/catalog.js';
import { buildModelManifest } from './ml/manifest.js';
import { FirewallManager, type FirewallRule } from './actions/firewall.js';
import { appendRotatedCsv } from './actions/logs.js';
import { sendSyslogRfc5424, sendWebhookAlert } from './actions/siem.js';
import { synthesizeAttackFeatures } from './actions/simulation.js';
import {
  type CapturedFlowEvent,
  PacketSensor,
  collectRealSystemSockets,
} from './sensor/packet_sensor.js';
import { AegisStorage } from './storage/sqlite.js';

export interface FlowInfo {
  src_ip: string;
  dst_ip: string;
  src_port: number;
  dst_port: number;
  protocol: number | string;
  process?: string;
}

export interface HybridEvaluation {
  prediction: number;
  label: string;
  attack_type: string;
  probability: number;
  raw_supervised_prob: number;
  calibrated_prob: number;
  fusion_risk_score: number;
  processing_time_ms: number;
  detection_layer: 'LAYER1_RULE' | 'LAYER2_SUPERVISED' | 'LAYER3_ZERODAY_ANOMALY' | 'BENIGN';
  matched_rules: Array<{ id: string; name: string; mitre_id: string; severity: string }>;
  anomaly: AnomalyResult;
  process_context: { process: string; risk_delta: number; note: string };
  shap: { base_value: number; contributions: ShapContribution[] };
  cbr_matches: CbrMatch[];
  mitre: MitreInfo;
  top_heuristics: Array<{ name: string; importance: number }>;
  flow_key: string;
}

export interface AlertRecord {
  id: string;
  case_id: string;
  flow_key: string;
  timestamp: string;
  src_ip: string;
  dst_ip: string;
  src_port: number;
  dst_port: number;
  protocol: string;
  label: string;
  category: string;
  confidence: number;
  probability: number;
  anomaly_score: number;
  detection_layer: string;
  model: string;
  process: string;
  mitre: MitreInfo;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  analyst_verdict: 'UNVERIFIED' | 'TRUE_POSITIVE' | 'FALSE_POSITIVE';
  shap_contributions: ShapContribution[];
  cbr_matches: CbrMatch[];
}

export interface IncidentGroup {
  incident_id: string;
  key: string;
  src_ip: string;
  dst_ip: string;
  dst_port: number;
  protocol: string;
  category: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  mitre: MitreInfo;
  detection_layer: string;
  model: string;
  count: number;
  first_seen: string;
  last_seen: string;
  max_confidence: number;
  case_id: string;
  analyst_verdict: 'UNVERIFIED' | 'TRUE_POSITIVE' | 'FALSE_POSITIVE';
  shap_contributions: ShapContribution[];
  cbr_matches: CbrMatch[];
}

export interface FlowRecord {
  timestamp: number;
  flow_key: string;
  src_ip: string;
  dst_ip: string;
  src_port: number;
  dst_port: number;
  protocol: string;
  duration_ms: number;
  prediction: number;
  label: string;
  attack_type: string;
  confidence: number;
  anomaly_score: number;
  detection_layer: string;
  latency_ms: number;
  model: string;
  process: string;
  alert_triggered: boolean;
  case_id?: string;
  top_heuristics: Array<{ name: string; importance: number }>;
  shap_contributions: ShapContribution[];
  cbr_matches: CbrMatch[];
  mitre?: MitreInfo;
}

export interface SiemSettings {
  active_model?: ActiveModelSelection;
  webhook_url: string;
  syslog_server: string;
  auto_block_enabled: boolean;
  auto_block_threshold: number;
  confidence_threshold: number;
  default_ttl_seconds: number;
  default_block_direction: 'in' | 'out' | 'both';
  dry_run_mode: boolean;
  poll_rate_ms: number;
  capture_interface: string;
}

export interface SystemSocket {
  socket_id: string;
  protocol: string;
  local_ip: string;
  local_port: number;
  local_address: string;
  remote_ip: string;
  remote_port: number;
  remote_address: string;
  status: string;
  pid: number;
  process: string;
  app_name: string;
  window: string;
  is_working: boolean;
  network_scope: string;
}

export interface SystemWindow {
  pid: number;
  pids: number[];
  process: string;
  app_name: string;
  window_title: string;
  memory_mb: number;
  socket_count: number;
  status: string;
  is_visible: boolean;
}

export class AegisEngine {
  public readonly startTime = Date.now();
  public readonly isServerless = Boolean(process.env.VERCEL || process.env.AWS_LAMBDA_FUNCTION_NAME);
  public readonly authToken = process.env.AEGIS_API_TOKEN || crypto.randomBytes(24).toString('hex');
  public readonly storage: AegisStorage;
  public readonly firewall: FirewallManager;

  public activeModel: ActiveModelSelection = 'xgboost';
  public captureRunning = true;
  public captureMode = 'OS_SOCKET_FLOW';
  public captureDetail = 'Initializing real OS network sensor';
  public totalPackets = 0;
  public attackCount = 0;
  public zeroDayCount = 0;
  public layer1RuleHits = 0;
  public recentFlows: FlowRecord[] = [];
  public recentAlerts: AlertRecord[] = [];
  public incidents = new Map<string, IncidentGroup>();
  public whitelist = new Set<string>(['127.0.0.1', '::1', '1.1.1.1', '8.8.8.8']);
  public feedbackLog: Array<Record<string, unknown>> = [];
  public caseBase = new CaseBaseStore();
  public driftMonitor = new DriftMonitor();
  public manifest: ReturnType<typeof buildModelManifest>;
  public trainedBundle: TrainedModelBundle;
  public xaiExperiments: ExperimentReportE1toE6;
  public trustAwareXaiMode = false;
  public siemDeliveryStats = { webhook_sent: 0, webhook_errors: 0, syslog_sent: 0, syslog_errors: 0, last_error: '' };

  public settings: SiemSettings = {
    webhook_url: '',
    syslog_server: '',
    auto_block_enabled: false,
    auto_block_threshold: 0.9,
    confidence_threshold: 0.55,
    default_ttl_seconds: 3600,
    default_block_direction: 'in',
    dry_run_mode: process.env.AEGIS_DRY_RUN === '1',
    poll_rate_ms: 1000,
    capture_interface: process.env.AEGIS_CAPTURE_INTERFACE || 'any',
  };

  private metricsCache: Array<Record<string, unknown>> | null = null;
  private maintenanceTimer: NodeJS.Timeout | null = null;
  private sensor: PacketSensor;
  private baseDir: string;
  private logsDir: string;

  constructor(baseDir: string) {
    this.baseDir = baseDir;
    const preferredLogsDir =
      process.env.AEGIS_DATA_DIR?.trim() ||
      (this.isServerless ? path.join(os.tmpdir(), 'aegis-nids-logs') : path.join(baseDir, 'logs'));
    this.logsDir = this.ensureWritableLogsDir(preferredLogsDir);
    this.storage = new AegisStorage(this.logsDir);
    this.firewall = new FirewallManager(this.storage);

    const loaded = loadOrTrainBundle(baseDir);
    this.trainedBundle = loaded.bundle;
    this.xaiExperiments = loaded.experiments;
    syncModelCatalogFromTrained(this.trainedBundle, this.xaiExperiments);
    this.manifest = buildModelManifest(baseDir);
    this.loadPersistedState();

    this.sensor = new PacketSensor(this.settings.capture_interface, (ev) => this.handleRealCapturedFlow(ev));
    if (this.isServerless) {
      this.captureRunning = false;
      this.captureMode = 'CLOUD_SERVERLESS';
      this.captureDetail = 'Vercel Serverless XAI & API Mode — set API Base URL in Settings to connect a live host sensor';
      this.settings.dry_run_mode = true;
    } else {
      this.startRealCapture();
    }
  }

  public get firewallRules() {
    return this.firewall.rules;
  }

  public get firewallAudit() {
    return this.firewall.audit;
  }

  public retrainPipeline(datasetId: DatasetId, sampleCount = 2400, csvPath?: string): {
    bundle: TrainedModelBundle;
    experiments: ExperimentReportE1toE6;
    duration_ms: number;
  } {
    const t0 = performance.now();
    const target: DatasetId = datasetId in DATASET_CATALOG ? datasetId : 'bigflow_nids_2026';
    const trained = runFullTrainingAndExperiments(target, Math.min(4000, Math.max(1200, sampleCount)), csvPath);
    saveTrainedArtifacts(this.baseDir, trained.bundle, trained.experiments);
    this.trainedBundle = trained.bundle;
    this.xaiExperiments = trained.experiments;
    syncModelCatalogFromTrained(this.trainedBundle, this.xaiExperiments);
    this.metricsCache = null;
    this.manifest = buildModelManifest(this.baseDir);
    return {
      bundle: this.trainedBundle,
      experiments: this.xaiExperiments,
      duration_ms: Number((performance.now() - t0).toFixed(1)),
    };
  }

  public evaluateFlowXai(
    features: Record<string, unknown>,
    options: {
      model_id?: TrainedModelId;
      trust_aware_mode?: boolean;
      perturbation_pct?: number;
    } = {}
  ): FlowReliabilityReport & {
    detected_schema: string;
    canonical_vector: Record<string, number>;
  } {
    const { vector, detected_schema } = harmonizeRecordToCanonical(features);
    const modelId: TrainedModelId =
      options.model_id && ['decision_tree', 'random_forest', 'xgboost', 'extra_trees', 'ensemble'].includes(options.model_id)
        ? options.model_id
        : (this.activeModel as TrainedModelId);
    const report = evaluateFlowExplanationReliability(this.trainedBundle, vector, modelId, {
      trustAwareMode: options.trust_aware_mode ?? this.trustAwareXaiMode,
      perturbationPct: options.perturbation_pct ?? 5,
      limeSamples: 84,
      seed: Math.round(vector[0] * 13 + vector[10] * 7) || 4242,
    });
    const canonicalMap: Record<string, number> = {};
    CANONICAL_FEATURES.forEach((f, idx) => {
      canonicalMap[FEATURE_DISPLAY_LABELS[f]] = vector[idx];
    });
    return {
      ...report,
      detected_schema,
      canonical_vector: canonicalMap,
    };
  }

  private ensureWritableLogsDir(preferredDir: string): string {
    try {
      fs.mkdirSync(preferredDir, { recursive: true });
      fs.accessSync(preferredDir, fs.constants.W_OK);
      return preferredDir;
    } catch {
      const tmpLogs = path.join(os.tmpdir(), 'aegis-nids-logs');
      fs.mkdirSync(tmpLogs, { recursive: true });
      return tmpLogs;
    }
  }

  private loadPersistedState(): void {
    try {
      const savedSettings = this.storage.getSetting<Partial<SiemSettings>>('siem_settings');
      if (savedSettings) {
        this.settings = { ...this.settings, ...savedSettings };
        if (
          savedSettings.active_model &&
          ['ensemble', 'xgboost', 'random_forest', 'extra_trees', 'decision_tree'].includes(savedSettings.active_model)
        ) {
          this.activeModel = savedSettings.active_model;
        }
      }

      const dbWhitelist = this.storage.loadWhitelist();
      if (dbWhitelist.length > 0) {
        dbWhitelist.forEach((ip) => this.whitelist.add(ip));
      } else {
        this.storage.replaceWhitelist(Array.from(this.whitelist));
      }

      this.firewall.loadPersisted();
      this.recentFlows = this.storage.loadRecentFlows<FlowRecord>(150);
      this.recentAlerts = this.storage.loadRecentAlerts<AlertRecord>(200);
      this.feedbackLog = this.storage.loadFeedback<Record<string, unknown>>(200);

      const savedIncidents = this.storage.loadIncidents<IncidentGroup>(200);
      for (const item of savedIncidents) {
        this.incidents.set(item.key, item.record);
      }

      const savedCbr = this.storage.loadCbrCases(200);
      if (savedCbr.length > 0) {
        this.caseBase.cases = savedCbr;
        this.caseBase.syncCaseCounter(savedCbr);
      } else {
        for (const seedCase of this.caseBase.cases) {
          this.storage.upsertCbrCase(seedCase);
        }
      }

      const counts = this.storage.getRowCounts();
      this.totalPackets = Math.max(this.recentFlows.length, counts.flows || 0);
      this.attackCount = Math.max(this.recentAlerts.length, counts.alerts || 0);
      this.layer1RuleHits = this.recentAlerts.filter((a) => a.detection_layer === 'LAYER1_RULE').length;
      this.zeroDayCount = this.recentAlerts.filter((a) => a.detection_layer === 'LAYER3_ZERODAY_ANOMALY').length;
    } catch {
      // Non-fatal
    }
  }

  private formatClock(date = new Date()): string {
    return date.toTimeString().split(' ')[0];
  }

  public getActiveModelLabel(): string {
    if (this.activeModel === 'ensemble') return 'SoftVotingEnsemble(XGB+RF+ET)';
    return MODEL_CATALOG[this.activeModel].class_name;
  }

  public getActiveModelShortName(): string {
    if (this.activeModel === 'ensemble') return 'Ensemble (XGB+RF+ET)';
    return MODEL_CATALOG[this.activeModel].name.replace(' Classifier', '');
  }

  public evaluateHybridFlow(
    features: Record<string, number>,
    flowInfo: Partial<FlowInfo> = {},
    attackHint = ''
  ): HybridEvaluation {
    const t0 = performance.now();
    this.driftMonitor.record(features);

    const flowKey = canonicalFlowKey(
      flowInfo.src_ip || '192.168.1.100',
      Number(flowInfo.src_port || 5000),
      flowInfo.dst_ip || '10.0.0.1',
      Number(flowInfo.dst_port || 80),
      flowInfo.protocol || 'TCP'
    );

    const l1 = evaluateLayer1Rules(features, { dst_port: Number(flowInfo.dst_port || 80) });
    const { vector: canonicalVec } = harmonizeRecordToCanonical(features);
    let rawSupervised: number;
    let calibratedProb: number;
    let modelLatency: number;

    if (this.activeModel === 'ensemble') {
      const pXgb = predictRawModel(this.trainedBundle.models.xgboost, canonicalVec);
      const pRf = predictRawModel(this.trainedBundle.models.random_forest, canonicalVec);
      const pEt = predictRawModel(this.trainedBundle.models.extra_trees, canonicalVec);
      rawSupervised = Number((0.45 * pXgb + 0.30 * pRf + 0.25 * pEt).toFixed(4));
      calibratedProb = predictBundle(this.trainedBundle, canonicalVec, 'ensemble');
      modelLatency = 0.24;
    } else {
      const trainedModel = this.trainedBundle.models[this.activeModel];
      rawSupervised = Number(predictRawModel(trainedModel, canonicalVec).toFixed(4));
      calibratedProb = predictCalibratedModel(trainedModel, canonicalVec);
      modelLatency = MODEL_CATALOG[this.activeModel].latency_ms;
    }

    const anomaly = evaluateUnsupervisedAnomaly(features, calibratedProb);
    const procCtx = evaluateProcessContext(flowInfo.process || 'Host Process', Number(flowInfo.dst_port || 80));

    const threshold = this.settings.confidence_threshold ?? 0.55;
    let fusionScore = Math.min(0.996, Math.max(0.01, calibratedProb + procCtx.risk_delta));
    let detectionLayer: HybridEvaluation['detection_layer'] = 'BENIGN';
    let inferredAttackType = attackHint.toLowerCase();

    if (l1.matched) {
      fusionScore = Math.max(fusionScore, 0.96);
      detectionLayer = 'LAYER1_RULE';
      if (!inferredAttackType) inferredAttackType = l1.rules[0].attack_type;
    } else if (fusionScore >= threshold) {
      detectionLayer = 'LAYER2_SUPERVISED';
    } else if (anomaly.is_zero_day_candidate) {
      fusionScore = Math.max(fusionScore, anomaly.anomaly_score);
      detectionLayer = 'LAYER3_ZERODAY_ANOMALY';
      inferredAttackType = 'zeroday';
    }

    const isAttack = detectionLayer !== 'BENIGN';
    const mitre = mapToMitre(inferredAttackType, flowInfo, features);
    const attackLabel = isAttack
      ? inferredAttackType === 'zeroday'
        ? 'ZERO-DAY ANOMALY'
        : inferredAttackType
          ? inferredAttackType.toUpperCase()
          : mitre.technique_name.toUpperCase()
      : 'BENIGN';

    const realShap = computeRealTreeShap(this.trainedBundle, canonicalVec, this.activeModel as TrainedModelId);
    const shap = {
      base_value: realShap.base_value,
      contributions: realShap.attributions.slice(0, 6).map((a) => ({
        feature: a.display_name,
        value: a.value,
        shap_value: a.weight,
        direction: a.direction,
      })),
    };
    const cbrMatches = this.caseBase.retrieveSimilar(features, 3);
    const elapsed = Math.max(0.12, Number((performance.now() - t0 + modelLatency).toFixed(2)));
    const topHeuristics = shap.contributions.slice(0, 3).map((c) => ({
      name: c.feature,
      importance: Math.abs(c.shap_value),
    }));

    return {
      prediction: isAttack ? 1 : 0,
      label: isAttack ? 'ATTACK' : 'NORMAL',
      attack_type: attackLabel,
      probability: Number((isAttack ? fusionScore : 1 - fusionScore).toFixed(4)),
      raw_supervised_prob: rawSupervised,
      calibrated_prob: calibratedProb,
      fusion_risk_score: Number(fusionScore.toFixed(4)),
      processing_time_ms: elapsed,
      detection_layer: detectionLayer,
      matched_rules: l1.rules.map((r) => ({
        id: r.id,
        name: r.name,
        mitre_id: r.mitre_id,
        severity: r.severity,
      })),
      anomaly,
      process_context: procCtx,
      shap,
      cbr_matches: cbrMatches,
      mitre,
      top_heuristics: topHeuristics,
      flow_key: flowKey,
    };
  }

  private handleRealCapturedFlow(ev: CapturedFlowEvent): void {
    if (!this.captureRunning) return;
    const evalRes = this.evaluateHybridFlow(ev.features, {
      src_ip: ev.src_ip,
      dst_ip: ev.dst_ip,
      src_port: ev.src_port,
      dst_port: ev.dst_port,
      protocol: ev.protocol,
      process: ev.process,
    });

    this.totalPackets += 1;
    let alertRec: AlertRecord | null = null;
    if (evalRes.prediction === 1) {
      this.attackCount += 1;
      if (evalRes.detection_layer === 'LAYER1_RULE') this.layer1RuleHits += 1;
      if (evalRes.detection_layer === 'LAYER3_ZERODAY_ANOMALY') this.zeroDayCount += 1;
      if (!this.whitelist.has(ev.src_ip)) {
        alertRec = this.recordAlertFromEval(
          evalRes,
          {
            src_ip: ev.src_ip,
            dst_ip: ev.dst_ip,
            src_port: ev.src_port,
            dst_port: ev.dst_port,
            protocol: ev.protocol,
            process: ev.process,
          },
          ev.features
        );
      }
    }

    this.recordFlow({
      timestamp: Date.now() / 1000,
      flow_key: evalRes.flow_key,
      src_ip: ev.src_ip,
      dst_ip: ev.dst_ip,
      src_port: ev.src_port,
      dst_port: ev.dst_port,
      protocol: ev.protocol,
      duration_ms: Number((ev.features['Flow Duration'] || ev.features.flow_duration_ms || 10).toFixed(2)),
      prediction: evalRes.prediction,
      label: evalRes.label,
      attack_type: evalRes.attack_type,
      confidence: evalRes.probability,
      anomaly_score: evalRes.anomaly.anomaly_score,
      detection_layer: evalRes.detection_layer,
      latency_ms: evalRes.processing_time_ms,
      model: this.getActiveModelLabel(),
      process: ev.process,
      alert_triggered: alertRec !== null,
      case_id: alertRec?.case_id,
      top_heuristics: evalRes.top_heuristics,
      shap_contributions: evalRes.shap.contributions,
      cbr_matches: evalRes.cbr_matches,
      mitre: evalRes.prediction === 1 ? evalRes.mitre : undefined,
    });
  }

  public recordFlow(flowRec: FlowRecord): void {
    this.recentFlows.unshift(flowRec);
    if (this.recentFlows.length > 150) this.recentFlows.pop();
    try {
      this.storage.insertFlow(flowRec.timestamp, flowRec.flow_key, flowRec.prediction, flowRec);
    } catch {
      // Non-fatal persistence error
    }
  }

  public recordAlertFromEval(
    evalRes: HybridEvaluation,
    flow: { src_ip: string; dst_ip: string; src_port: number; dst_port: number; protocol: string; process: string },
    features: Record<string, number>,
    modelOverride?: string,
    clockOverride?: string
  ): AlertRecord {
    const severity: AlertRecord['severity'] =
      evalRes.detection_layer === 'LAYER1_RULE' || evalRes.fusion_risk_score >= 0.94
        ? 'CRITICAL'
        : evalRes.fusion_risk_score >= 0.78 || evalRes.detection_layer === 'LAYER3_ZERODAY_ANOMALY'
          ? 'HIGH'
          : 'MEDIUM';

    const cbrCase = this.caseBase.addCase({
      timestamp: new Date().toISOString(),
      src_ip: flow.src_ip,
      dst_port: flow.dst_port,
      attack_type: evalRes.attack_type,
      mitre_id: evalRes.mitre.technique_id,
      analyst_verdict: 'UNVERIFIED',
      notes: `${evalRes.detection_layer} detection (${(evalRes.probability * 100).toFixed(1)}%)`,
      vector: this.caseBase.toVector(features),
    });
    this.storage.upsertCbrCase(cbrCase);

    const ts = clockOverride || this.formatClock();
    const rec: AlertRecord = {
      id: `alert-${Date.now()}-${Math.floor(Math.random() * 10000)}`,
      case_id: cbrCase.case_id,
      flow_key: evalRes.flow_key,
      timestamp: ts,
      src_ip: flow.src_ip,
      dst_ip: flow.dst_ip,
      src_port: flow.src_port,
      dst_port: flow.dst_port,
      protocol: flow.protocol,
      label: 'ATTACK',
      category: evalRes.attack_type,
      confidence: evalRes.probability,
      probability: evalRes.probability,
      anomaly_score: evalRes.anomaly.anomaly_score,
      detection_layer: evalRes.detection_layer,
      model: modelOverride || this.getActiveModelShortName(),
      process: flow.process,
      mitre: evalRes.mitre,
      severity,
      analyst_verdict: 'UNVERIFIED',
      shap_contributions: evalRes.shap.contributions,
      cbr_matches: evalRes.cbr_matches,
    };

    this.recentAlerts.unshift(rec);
    if (this.recentAlerts.length > 200) this.recentAlerts.pop();
    this.storage.upsertAlert(rec.id, Date.now(), rec.case_id, rec.src_ip, rec);

    const groupKey = `${rec.src_ip}|${rec.category}|${rec.dst_ip}`;
    const existing = this.incidents.get(groupKey);
    if (existing) {
      existing.count += 1;
      existing.last_seen = ts;
      existing.max_confidence = Math.max(existing.max_confidence, rec.confidence);
      existing.shap_contributions = rec.shap_contributions;
      existing.cbr_matches = rec.cbr_matches;
      this.storage.upsertIncident(groupKey, Date.now(), existing);
    } else {
      const inc: IncidentGroup = {
        incident_id: `INC-${1000 + this.incidents.size + 1}`,
        key: groupKey,
        src_ip: rec.src_ip,
        dst_ip: rec.dst_ip,
        dst_port: rec.dst_port,
        protocol: rec.protocol,
        category: rec.category,
        severity: rec.severity,
        mitre: rec.mitre,
        detection_layer: rec.detection_layer,
        model: rec.model,
        count: 1,
        first_seen: ts,
        last_seen: ts,
        max_confidence: rec.confidence,
        case_id: rec.case_id,
        analyst_verdict: 'UNVERIFIED',
        shap_contributions: rec.shap_contributions,
        cbr_matches: rec.cbr_matches,
      };
      this.incidents.set(groupKey, inc);
      this.storage.upsertIncident(groupKey, Date.now(), inc);
    }

    appendRotatedCsv(
      this.logsDir,
      'alerts.csv',
      ['timestamp', 'case_id', 'src_ip', 'dst_ip', 'src_port', 'dst_port', 'protocol', 'category', 'mitre_id', 'layer', 'confidence', 'model'],
      [ts, rec.case_id, rec.src_ip, rec.dst_ip, rec.src_port, rec.dst_port, rec.protocol, rec.category, rec.mitre.technique_id, rec.detection_layer, rec.confidence, rec.model]
    );

    this.dispatchSiemAlertAsync(rec);

    if (
      this.settings.auto_block_enabled &&
      rec.probability >= this.settings.auto_block_threshold &&
      rec.src_ip &&
      !this.whitelist.has(rec.src_ip) &&
      !NEVER_BLOCK_IPS.has(rec.src_ip)
    ) {
      try {
        this.blockIp(
          rec.src_ip,
          `Auto-IPS (${rec.category} / ${rec.mitre.technique_id} @ ${(rec.probability * 100).toFixed(1)}%)`,
          this.settings.default_block_direction,
          this.settings.default_ttl_seconds
        );
      } catch {
        // Ignore auto-block rejections
      }
    }

    return rec;
  }

  private dispatchSiemAlertAsync(rec: AlertRecord): void {
    const webhookUrl = this.settings.webhook_url?.trim();
    if (webhookUrl) {
      void sendWebhookAlert(webhookUrl, {
        event: 'aegis_nids_alert',
        timestamp: new Date().toISOString(),
        alert: {
          id: rec.id,
          case_id: rec.case_id,
          severity: rec.severity,
          category: rec.category,
          src_ip: rec.src_ip,
          dst_ip: rec.dst_ip,
          src_port: rec.src_port,
          dst_port: rec.dst_port,
          protocol: rec.protocol,
          confidence: rec.confidence,
          detection_layer: rec.detection_layer,
          mitre: rec.mitre,
          model: rec.model,
        },
      })
        .then((res) => {
          if (res.delivered) this.siemDeliveryStats.webhook_sent += 1;
          else {
            this.siemDeliveryStats.webhook_errors += 1;
            this.siemDeliveryStats.last_error = res.detail;
          }
        })
        .catch((err) => {
          this.siemDeliveryStats.webhook_errors += 1;
          this.siemDeliveryStats.last_error = err instanceof Error ? err.message : String(err);
        });
    }

    const syslogServer = this.settings.syslog_server?.trim();
    if (syslogServer) {
      void sendSyslogRfc5424(syslogServer, {
        id: rec.id,
        case_id: rec.case_id,
        severity: rec.severity,
        category: rec.category,
        src_ip: rec.src_ip,
        dst_ip: rec.dst_ip,
        src_port: rec.src_port,
        dst_port: rec.dst_port,
        protocol: rec.protocol,
        confidence: rec.confidence,
        detection_layer: rec.detection_layer,
        mitre_id: rec.mitre.technique_id,
        model: rec.model,
      })
        .then(() => {
          this.siemDeliveryStats.syslog_sent += 1;
        })
        .catch((err) => {
          this.siemDeliveryStats.syslog_errors += 1;
          this.siemDeliveryStats.last_error = err instanceof Error ? err.message : String(err);
        });
    }
  }

  private startRealCapture(): void {
    if (this.captureRunning) {
      this.sensor.start();
      this.captureMode = this.sensor.mode;
      this.captureDetail = this.sensor.detail;
    }
    this.maintenanceTimer = setInterval(() => {
      this.firewall.purgeExpired();
      this.captureMode = this.sensor.mode;
      this.captureDetail = this.sensor.detail;
    }, 5000);
    this.maintenanceTimer.unref();
  }

  public setCaptureRunning(run: boolean): void {
    if (this.isServerless) {
      this.captureRunning = false;
      this.captureMode = 'CLOUD_SERVERLESS';
      this.captureDetail = 'Vercel Serverless XAI & API Mode — set API Base URL in Settings to connect a live host sensor';
      return;
    }
    this.captureRunning = run;
    if (run) {
      this.sensor.start();
    } else {
      this.sensor.stop();
    }
    this.captureMode = this.sensor.mode;
    this.captureDetail = this.sensor.detail;
  }

  public shutdown(): void {
    this.sensor.stop();
    if (this.maintenanceTimer) {
      clearInterval(this.maintenanceTimer);
      this.maintenanceTimer = null;
    }
    this.storage.close();
  }

  public getStats() {
    return {
      total_packets: this.totalPackets,
      attack_count: this.attackCount,
      alert_count: this.recentAlerts.length,
      incident_count: this.incidents.size,
      layer1_rule_hits: this.layer1RuleHits,
      zero_day_anomalies: this.zeroDayCount,
      active_firewall_rules: this.firewall.rules.size,
    };
  }

  public getUptimeSeconds(): number {
    return Number(((Date.now() - this.startTime) / 1000).toFixed(1));
  }

  public getBenchmarkMetrics(): Array<Record<string, unknown>> {
    if (this.metricsCache) return this.metricsCache;
    this.metricsCache = loadBenchmarkMetricsFromCsv(this.baseDir);
    return this.metricsCache;
  }

  public blockIp(
    ip: string,
    reason = 'Manual SOC Block',
    direction: 'in' | 'out' | 'both' = this.settings.default_block_direction || 'in',
    ttlSeconds = this.settings.default_ttl_seconds || 3600,
    dryRunOverride?: boolean
  ): FirewallRule {
    const dryRun = dryRunOverride !== undefined ? dryRunOverride : this.settings.dry_run_mode;
    return this.firewall.blockIp(ip, this.whitelist, reason, direction, ttlSeconds, dryRun);
  }

  public unblockIp(ip: string) {
    return this.firewall.unblockIp(ip);
  }

  public recordFeedback(input: {
    case_id: string;
    src_ip: string;
    dst_port: number;
    predicted_label: string;
    analyst_verdict: 'TRUE_POSITIVE' | 'FALSE_POSITIVE';
    notes?: string;
  }) {
    const entry = {
      id: `fb-${Date.now()}`,
      timestamp: new Date().toISOString(),
      ...input,
      notes: input.notes || '',
    };
    this.feedbackLog.unshift(entry);
    if (this.feedbackLog.length > 200) this.feedbackLog.pop();
    this.storage.insertFeedback(entry.id, Date.now(), entry);

    if (input.case_id && input.case_id !== 'manual') {
      const updated = this.caseBase.updateVerdict(input.case_id, input.analyst_verdict, input.notes || '');
      if (updated) this.storage.upsertCbrCase(updated);
    }

    for (const a of this.recentAlerts) {
      if ((input.case_id && a.case_id === input.case_id) || (input.src_ip && a.src_ip === input.src_ip)) {
        a.analyst_verdict = input.analyst_verdict;
        this.storage.upsertAlert(a.id, Date.now(), a.case_id, a.src_ip, a);
      }
    }
    for (const [k, inc] of this.incidents.entries()) {
      if ((input.case_id && inc.case_id === input.case_id) || (input.src_ip && inc.src_ip === input.src_ip)) {
        inc.analyst_verdict = input.analyst_verdict;
        this.storage.upsertIncident(k, Date.now(), inc);
      }
    }

    appendRotatedCsv(
      this.logsDir,
      'feedback.csv',
      ['timestamp', 'case_id', 'src_ip', 'dst_port', 'predicted_label', 'analyst_verdict', 'notes'],
      [entry.timestamp, entry.case_id, entry.src_ip, entry.dst_port, entry.predicted_label, entry.analyst_verdict, entry.notes]
    );

    return entry;
  }

  public runAdversarialCheck(timingJitterPct = 25, paddingPct = 20, sampleCount = 40) {
    const attackTypes = ['portscan', 'dos', 'bruteforce', 'webattack'];
    let cleanSup = 0;
    let pertSup = 0;
    let cleanHybrid = 0;
    let pertHybrid = 0;

    const jitterFactor = 1 + Math.max(0, Math.min(200, timingJitterPct)) / 100;
    const padFactor = 1 - Math.max(0, Math.min(80, paddingPct)) / 100;

    for (let i = 0; i < sampleCount; i++) {
      const aType = attackTypes[i % attackTypes.length];
      const baseFeats = synthesizeAttackFeatures(aType);
      const dport = aType === 'bruteforce' ? 22 : 80;
      const cleanEval = this.evaluateHybridFlow(baseFeats, { dst_port: dport }, aType);
      if (cleanEval.calibrated_prob >= this.settings.confidence_threshold) cleanSup += 1;
      if (cleanEval.prediction === 1) cleanHybrid += 1;

      const pertFeats: Record<string, number> = {
        ...baseFeats,
        'Flow IAT Mean': Number((baseFeats['Flow IAT Mean'] * jitterFactor * 2.4).toFixed(3)),
        'Flow Duration': Number((baseFeats['Flow Duration'] * jitterFactor * 1.8).toFixed(2)),
        'Bwd Packet Length Std': Number((baseFeats['Bwd Packet Length Std'] * padFactor).toFixed(2)),
        'Flow Packets/s': Number((baseFeats['Flow Packets/s'] / jitterFactor).toFixed(2)),
      };
      const pertEval = this.evaluateHybridFlow(pertFeats, { dst_port: dport }, aType);
      if (pertEval.calibrated_prob >= this.settings.confidence_threshold) pertSup += 1;
      if (pertEval.prediction === 1) pertHybrid += 1;
    }

    const cleanSupRate = Number(((cleanSup / sampleCount) * 100).toFixed(1));
    const pertSupRate = Number(((pertSup / sampleCount) * 100).toFixed(1));
    const cleanHybridRate = Number(((cleanHybrid / sampleCount) * 100).toFixed(1));
    const pertHybridRate = Number(((pertHybrid / sampleCount) * 100).toFixed(1));

    return {
      samples_tested: sampleCount,
      timing_jitter_pct: timingJitterPct,
      padding_pct: paddingPct,
      supervised_only: {
        clean_detection_pct: cleanSupRate,
        perturbed_detection_pct: pertSupRate,
        evasion_drop_pct: Number(Math.max(0, cleanSupRate - pertSupRate).toFixed(1)),
      },
      hybrid_v2: {
        clean_detection_pct: cleanHybridRate,
        perturbed_detection_pct: pertHybridRate,
        evasion_drop_pct: Number(Math.max(0, cleanHybridRate - pertHybridRate).toFixed(1)),
      },
    };
  }

  public persistSettings(): void {
    this.settings.active_model = this.activeModel;
    this.storage.saveSetting('siem_settings', this.settings);
  }

  public persistWhitelist(): void {
    this.storage.replaceWhitelist(Array.from(this.whitelist));
  }

  public getSystemSnapshot(workingOnly = true): {
    windows: SystemWindow[];
    ports: SystemSocket[];
    active_wifi: Record<string, unknown>;
    all_interfaces: Array<Record<string, unknown>>;
  } {
    const netInfo = getNetworkInterfacesInfo();
    if (this.isServerless) {
      return {
        windows: [],
        ports: [],
        active_wifi: netInfo.active_wifi,
        all_interfaces: netInfo.all_interfaces,
      };
    }
    const { sockets, windows } = collectRealSystemSockets(workingOnly);
    return {
      windows,
      ports: sockets,
      active_wifi: netInfo.active_wifi,
      all_interfaces: netInfo.all_interfaces,
    };
  }
}

export { canonicalFlowKey };
