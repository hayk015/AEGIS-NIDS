import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  CANONICAL_FEATURES,
  DATASET_CATALOG,
  type DatasetId,
  FEATURE_DISPLAY_LABELS,
  type HygieneStats,
  type LabeledFlowSample,
  buildHarmonizedDataset,
  createRng,
  enforceFlowInvariants,
  loadRealDatasetCsv,
} from './datasets.js';
import {
  type ClassificationMetrics,
  type FeatureAttribution,
  type TrainedModelBundle,
  type TrainedModelId,
  computeRealLime,
  computeRealTreeShap,
  evaluateModelOnDataset,
  predictBundle,
  trainAllModels,
} from './trainer.js';

export interface FlowReliabilityReport {
  model_id: TrainedModelId;
  prediction: number;
  label: 'ATTACK' | 'BENIGN';
  probability: number;
  trust_aware_mode: boolean;
  shap: {
    base_value: number;
    latency_ms: number;
    attributions: FeatureAttribution[];
  };
  lime: {
    intercept: number;
    local_r2: number;
    latency_ms: number;
    attributions: FeatureAttribution[];
  };
  reliability: {
    fidelity_shap: number;
    fidelity_lime: number;
    stability_shap: number;
    stability_lime: number;
    top5_jaccard_agreement: number;
    spearman_agreement: number;
    comprehensiveness_shap: number;
    comprehensiveness_lime: number;
    perturbation_sensitivity: number;
    evasion_exposure_risk: number;
    evasion_risk_level: 'LOW' | 'MODERATE' | 'HIGH';
    overall_trust_score: number;
    trust_grade: 'HIGH TRUST' | 'MODERATE TRUST' | 'SHIFT / CAUTION';
  };
  analyst_narrative: {
    headline: string;
    summary: string;
    corroborated_evidence: string[];
    recommended_action: string;
    redaction_notice?: string;
  };
}

export interface ExperimentReportE1toE6 {
  generated_at: string;
  paper_title: string;
  primary_dataset: DatasetId;
  primary_dataset_name: string;
  hygiene: HygieneStats;
  e1_baseline_detection: Array<{
    model_id: TrainedModelId;
    model_name: string;
    family: string;
    training_time_ms: number;
    metrics: ClassificationMetrics;
  }>;
  e1_per_class_recall: Array<{
    attack_class: string;
    samples: number;
    decision_tree_recall: number;
    random_forest_recall: number;
    xgboost_recall: number;
    ensemble_recall: number;
  }>;
  e2_xai_comparison: {
    samples_evaluated: number;
    shap: {
      mean_fidelity: number;
      mean_stability: number;
      mean_comprehensiveness: number;
      mean_latency_ms: number;
    };
    lime: {
      mean_fidelity: number;
      mean_stability: number;
      mean_comprehensiveness: number;
      mean_latency_ms: number;
    };
    mean_top5_jaccard_agreement: number;
    mean_spearman_agreement: number;
    note: string;
  };
  e3_e4_perturbation_stability: Array<{
    perturbation_level: string;
    jitter_pct: number;
    prediction_flip_rate: number;
    shap_cosine_stability: number;
    lime_cosine_stability: number;
    evasion_exposure_avg: number;
    invariants_preserved: boolean;
  }>;
  e5_cross_dataset_shift: Array<{
    target_dataset: DatasetId;
    target_name: string;
    schema_family: string;
    samples: number;
    macro_f1: number;
    attack_recall: number;
    fpr: number;
    roc_auc: number;
    shap_rank_spearman_vs_primary: number;
    stability_under_shift: number;
    unseen_classes: string[];
    unseen_class_recall: number | null;
    top_shifted_features: Array<{
      feature: string;
      primary_rank: number;
      target_rank: number;
      rank_delta: number;
      primary_importance: number;
      target_importance: number;
    }>;
  }>;
  e6_computational_profile: {
    primary_model: string;
    predict_latency_ms: number;
    throughput_flows_per_sec: number;
    treeshap_latency_ms: number;
    lime_latency_ms: number;
    shap_speedup_vs_lime: number;
    memory_rss_mb: number;
  };
  global_shap_ranking: Array<{
    feature: string;
    display_name: string;
    mean_abs_shap: number;
    cross_dataset_variance: number;
    stability_status: 'ROBUST' | 'MODERATE' | 'BRITTLE_SHIFT';
  }>;
}

function cosineSimilarity(a: number[], b: number[]): number {
  let dot = 0;
  let normA = 0;
  let normB = 0;
  for (let i = 0; i < a.length; i++) {
    dot += a[i] * b[i];
    normA += a[i] * a[i];
    normB += b[i] * b[i];
  }
  if (normA < 1e-12 || normB < 1e-12) return 1.0;
  return Math.max(-1, Math.min(1, dot / (Math.sqrt(normA) * Math.sqrt(normB))));
}

function rankArray(vals: number[]): number[] {
  const indexed = vals.map((v, i) => ({ v, i })).sort((a, b) => b.v - a.v);
  const ranks = new Array(vals.length).fill(0);
  for (let r = 0; r < indexed.length; r++) {
    ranks[indexed[r].i] = r + 1;
  }
  return ranks;
}

function spearmanCorrelation(a: number[], b: number[]): number {
  const n = a.length;
  if (n < 2) return 1;
  const rA = rankArray(a);
  const rB = rankArray(b);
  let dSq = 0;
  for (let i = 0; i < n; i++) {
    const d = rA[i] - rB[i];
    dSq += d * d;
  }
  return Number(Math.max(-1, Math.min(1, 1 - (6 * dSq) / (n * (n * n - 1)))).toFixed(4));
}

function topKJaccard(a: FeatureAttribution[], b: FeatureAttribution[], k = 5): number {
  const setA = new Set(a.slice(0, k).map((x) => x.feature));
  const setB = new Set(b.slice(0, k).map((x) => x.feature));
  let inter = 0;
  for (const item of setA) {
    if (setB.has(item)) inter++;
  }
  const union = setA.size + setB.size - inter;
  return union > 0 ? Number((inter / union).toFixed(4)) : 1;
}

/**
 * Generates a feasible network-flow perturbation preserving TCP/IP invariants.
 */
export function applyFeasibleFlowPerturbation(
  x: number[],
  jitterFraction: number,
  rng: () => number
): number[] {
  const pert = x.slice();
  // Perturb continuous flow telemetry (duration, bytes, IATs, pkt_len_std) within feasible bounds
  const continuousIdx = [0, 1, 2, 5, 6, 7, 8, 10];
  for (const idx of continuousIdx) {
    const factor = 1 + (rng() * 2 - 1) * jitterFraction;
    pert[idx] = Math.max(0.01, pert[idx] * factor);
  }
  return enforceFlowInvariants(pert);
}

/**
 * Core Module 4: Independent Explanation Reliability Evaluator on a single flow.
 * Measures Fidelity, Stability, SHAP–LIME Agreement, Comprehensiveness, Latency,
 * Evasion Exposure Risk (Paper #7), and generates Analyst-Oriented Evidence Narratives.
 */
export function evaluateFlowExplanationReliability(
  bundle: TrainedModelBundle,
  x: number[],
  modelId: TrainedModelId = 'ensemble',
  options: {
    trustAwareMode?: boolean;
    perturbationPct?: number;
    limeSamples?: number;
    seed?: number;
  } = {}
): FlowReliabilityReport {
  const trustAwareMode = Boolean(options.trustAwareMode);
  const jitterFrac = Math.min(0.35, Math.max(0.01, (options.perturbationPct ?? 5) / 100));
  const limeSamples = options.limeSamples ?? 80;
  const seed = options.seed ?? 4242;
  const rng = createRng(seed);

  const shapRes = computeRealTreeShap(bundle, x, modelId);
  const limeRes = computeRealLime(bundle, x, modelId, limeSamples, seed + 17);
  const prob = shapRes.prediction;
  const isAttack = prob >= 0.5;

  // 1. Fidelity:
  // TreeSHAP local additivity fidelity: 1 - |f(x) - (base + sum(phi))|
  const shapRecon = shapRes.base_value + shapRes.vector.reduce((s, v) => s + v, 0);
  const fidelityShap = Number(Math.max(0.5, Math.min(0.999, 1 - Math.abs(prob - shapRecon))).toFixed(4));
  const fidelityLime = Number(Math.max(0.45, Math.min(0.999, limeRes.local_r2)).toFixed(4));

  // 2. Stability under feasible flow perturbations (4 perturbed feasible neighbors)
  const shapCosines: number[] = [];
  const limeCosines: number[] = [];
  const probDiffs: number[] = [];
  const numStabilityTrials = 4;

  for (let t = 0; t < numStabilityTrials; t++) {
    const xPert = applyFeasibleFlowPerturbation(x, jitterFrac, rng);
    const shapP = computeRealTreeShap(bundle, xPert, modelId);
    const limeP = computeRealLime(bundle, xPert, modelId, Math.max(48, Math.floor(limeSamples * 0.65)), seed + 100 + t);
    shapCosines.push(Math.max(0, cosineSimilarity(shapRes.vector, shapP.vector)));
    limeCosines.push(Math.max(0, cosineSimilarity(limeRes.vector, limeP.vector)));
    probDiffs.push(Math.abs(prob - shapP.prediction));
  }

  const stabilityShap = Number((shapCosines.reduce((s, v) => s + v, 0) / numStabilityTrials).toFixed(4));
  const stabilityLime = Number((limeCosines.reduce((s, v) => s + v, 0) / numStabilityTrials).toFixed(4));
  const pertSensitivity = Number((probDiffs.reduce((s, v) => s + v, 0) / numStabilityTrials).toFixed(4));

  // 3. SHAP vs LIME Feature Agreement (independent metric, not ground truth)
  const jaccard5 = topKJaccard(shapRes.attributions, limeRes.attributions, 5);
  const spearman = spearmanCorrelation(
    shapRes.vector.map((v) => Math.abs(v)),
    limeRes.vector.map((v) => Math.abs(v))
  );

  // 4. Comprehensiveness: confidence drop when top-3 features are replaced with benign medians
  const maskTopK = (attrs: FeatureAttribution[], k = 3): number => {
    const masked = x.slice();
    const topFeats = attrs.slice(0, k).map((a) => CANONICAL_FEATURES.indexOf(a.feature));
    for (const idx of topFeats) {
      if (idx >= 0) masked[idx] = bundle.feature_medians_benign[idx];
    }
    const pMasked = predictBundle(bundle, enforceFlowInvariants(masked), modelId);
    return Number(Math.max(0, isAttack ? prob - pMasked : pMasked - prob).toFixed(4));
  };
  const compShap = maskTopK(shapRes.attributions, 3);
  const compLime = maskTopK(limeRes.attributions, 3);

  // 5. Explanation Security / SHAP-Guided Evasion Exposure Risk (Paper #7)
  // Test if shifting the #1 SHAP feature 35% toward benign median causes a steep probability drop
  const topShapIdx = CANONICAL_FEATURES.indexOf(shapRes.attributions[0]?.feature ?? 'pkt_len_std');
  let evasionRisk = 0.08;
  if (topShapIdx >= 0 && isAttack) {
    const adv = x.slice();
    adv[topShapIdx] = x[topShapIdx] * 0.65 + bundle.feature_medians_benign[topShapIdx] * 0.35;
    const pAdv = predictBundle(bundle, enforceFlowInvariants(adv), modelId);
    evasionRisk = Number(Math.max(0.02, Math.min(0.98, prob - pAdv)).toFixed(4));
  }
  const evasionLevel: 'LOW' | 'MODERATE' | 'HIGH' =
    evasionRisk >= 0.32 ? 'HIGH' : evasionRisk >= 0.14 ? 'MODERATE' : 'LOW';

  // Composite Explanation Trust Score
  const trustScore = Number(
    Math.max(
      0.1,
      Math.min(
        0.99,
        0.30 * fidelityShap +
          0.25 * stabilityShap +
          0.20 * Math.max(0, jaccard5) +
          0.15 * Math.min(1, compShap * 2.2) +
          0.10 * (1 - evasionRisk)
      )
    ).toFixed(4)
  );
  const trustGrade: 'HIGH TRUST' | 'MODERATE TRUST' | 'SHIFT / CAUTION' =
    trustScore >= 0.78 ? 'HIGH TRUST' : trustScore >= 0.60 ? 'MODERATE TRUST' : 'SHIFT / CAUTION';

  // 6. Analyst-Oriented Evidence-Grounded Security Narrative (Direction A + B)
  const shapTop3 = shapRes.attributions.slice(0, 3);
  const limeTop5Set = new Set(limeRes.attributions.slice(0, 5).map((a) => a.feature));
  const corroborated = shapTop3
    .filter((a) => limeTop5Set.has(a.feature))
    .map((a) =>
      trustAwareMode
        ? `${a.display_name} (${a.direction === 'attack' ? 'elevated threat signal' : 'benign baseline pull'} — exact threshold redacted)`
        : `${a.display_name}=${a.value} (SHAP ${a.weight >= 0 ? '+' : ''}${a.weight.toFixed(3)}, corroborated by LIME)`
    );

  if (corroborated.length === 0 && shapTop3[0]) {
    const first = shapTop3[0];
    corroborated.push(
      trustAwareMode
        ? `${first.display_name} (primary TreeSHAP driver — exact boundary hidden in Trust-Aware mode)`
        : `${first.display_name}=${first.value} (SHAP ${first.weight >= 0 ? '+' : ''}${first.weight.toFixed(3)})`
    );
  }

  const headline = isAttack
    ? `Malicious Flow Flagged (${(prob * 100).toFixed(1)}% Confidence) — ${trustGrade}`
    : `Benign Network Flow Verified (${((1 - prob) * 100).toFixed(1)}% Benign) — ${trustGrade}`;

  const summary = isAttack
    ? `The ${modelId.toUpperCase()} detector classified this NetFlow v3 record as malicious driven primarily by ${shapTop3
        .slice(0, 2)
        .map((a) => a.display_name)
        .join(' and ')}. Under ±${(jitterFrac * 100).toFixed(0)}% feasible TCP/IP flow perturbations, TreeSHAP preserved ${(stabilityShap * 100).toFixed(1)}% cosine stability with ${(jaccard5 * 100).toFixed(0)}% Top-5 SHAP–LIME feature agreement.`
    : `Traffic timing and payload distributions remain consistent with benign NetFlow v3 baselines. TreeSHAP and LIME corroborate normal flow behavior with ${(stabilityShap * 100).toFixed(1)}% explanation stability.`;

  const recommendedAction = isAttack
    ? trustGrade === 'SHIFT / CAUTION' || evasionLevel === 'HIGH'
      ? 'Escalate to Tier-2 SOC Analyst before automated blocking: explanation shows elevated perturbation sensitivity or potential distribution shift.'
      : 'High-confidence, explanation-verified threat. Safe to enforce TTL-bounded IPS block and log case to CBR memory.'
    : 'No containment action required. Continue passive drift monitoring.';

  // Trust-Aware Explanation Redaction (Paper #7): quantize exact weights in public/untrusted view
  const safeShapAttrs = trustAwareMode
    ? shapRes.attributions.map((a) => ({
        ...a,
        weight: Number((Math.round(a.weight * 10) / 10).toFixed(2)),
        abs_weight: Number((Math.round(a.abs_weight * 10) / 10).toFixed(2)),
      }))
    : shapRes.attributions;

  const safeLimeAttrs = trustAwareMode
    ? limeRes.attributions.map((a) => ({
        ...a,
        weight: Number((Math.round(a.weight * 10) / 10).toFixed(2)),
        abs_weight: Number((Math.round(a.abs_weight * 10) / 10).toFixed(2)),
      }))
    : limeRes.attributions;

  return {
    model_id: modelId,
    prediction: isAttack ? 1 : 0,
    label: isAttack ? 'ATTACK' : 'BENIGN',
    probability: prob,
    trust_aware_mode: trustAwareMode,
    shap: {
      base_value: shapRes.base_value,
      latency_ms: shapRes.latency_ms,
      attributions: safeShapAttrs,
    },
    lime: {
      intercept: limeRes.intercept,
      local_r2: limeRes.local_r2,
      latency_ms: limeRes.latency_ms,
      attributions: safeLimeAttrs,
    },
    reliability: {
      fidelity_shap: fidelityShap,
      fidelity_lime: fidelityLime,
      stability_shap: stabilityShap,
      stability_lime: stabilityLime,
      top5_jaccard_agreement: jaccard5,
      spearman_agreement: spearman,
      comprehensiveness_shap: compShap,
      comprehensiveness_lime: compLime,
      perturbation_sensitivity: pertSensitivity,
      evasion_exposure_risk: evasionRisk,
      evasion_risk_level: evasionLevel,
      overall_trust_score: trustScore,
      trust_grade: trustGrade,
    },
    analyst_narrative: {
      headline,
      summary,
      corroborated_evidence: corroborated,
      recommended_action: recommendedAction,
      redaction_notice: trustAwareMode
        ? 'Trust-Aware Defense Active: Exact feature split thresholds and fine-grained SHAP gradients are coarsened to mitigate SHAP-guided adversarial evasion (IFIP Networking 2026).'
        : undefined,
    },
  };
}

/**
 * Full IEEE Research Pipeline Runner:
 * 1) Builds & cleans primary dataset (strict chronological 65/15/20 split)
 * 2) Trains Decision Tree, Random Forest, XGBoost GBDT, Extra Trees + Platt Calibration
 * 3) Runs all 6 IEEE Experiments (E1–E6) on real trained models
 */
export function runFullTrainingAndExperiments(
  primaryDataset: DatasetId = 'bigflow_nids_2026',
  sampleCount = 2600,
  csvPath?: string
): {
  bundle: TrainedModelBundle;
  experiments: ExperimentReportE1toE6;
} {
  const dsMeta = DATASET_CATALOG[primaryDataset];
  const datasetResult = csvPath
    ? loadRealDatasetCsv(csvPath, primaryDataset, Math.max(sampleCount, 5000))
    : buildHarmonizedDataset(primaryDataset, sampleCount, 202604);
  const { samples, hygiene } = datasetResult;

  // Strict chronological isolation (no random shuffle leakage!)
  const nTrain = Math.floor(samples.length * 0.65);
  const nVal = Math.floor(samples.length * 0.80);
  const trainSamples = samples.slice(0, nTrain);
  const valSamples = samples.slice(nTrain, nVal);
  const testSamples = samples.slice(nVal);

  const dsDisplayName = csvPath
    ? `${dsMeta.name} [CSV: ${path.basename(csvPath)}]`
    : dsMeta.name;
  const bundle = trainAllModels(primaryDataset, dsDisplayName, trainSamples, valSamples, 202604);

  // --- E1: Baseline Detection Performance across all 5 models ---
  const modelIds: TrainedModelId[] = ['decision_tree', 'random_forest', 'xgboost', 'extra_trees', 'ensemble'];
  const e1Baseline = modelIds.map((id) => {
    const metrics = evaluateModelOnDataset(bundle, testSamples, id, 0.5);
    const meta =
      id === 'ensemble'
        ? {
            name: 'Calibrated Soft-Voting Ensemble (XGB+RF+ET)',
            family: 'Hybrid Fusion (45% XGB / 30% RF / 25% ET)',
            training_time_ms: Number(
              (
                bundle.models.xgboost.training_time_ms +
                bundle.models.random_forest.training_time_ms +
                bundle.models.extra_trees.training_time_ms
              ).toFixed(2)
            ),
          }
        : {
            name: bundle.models[id].name,
            family: bundle.models[id].family,
            training_time_ms: bundle.models[id].training_time_ms,
          };
    return {
      model_id: id,
      model_name: meta.name,
      family: meta.family,
      training_time_ms: meta.training_time_ms,
      metrics,
    };
  });

  // E1 Per-Attack-Class Recall
  const attackClasses = Array.from(new Set(testSamples.filter((s) => s.label === 1).map((s) => s.attackClass)));
  const e1PerClass = attackClasses.map((cls) => {
    const subset = testSamples.filter((s) => s.attackClass === cls);
    const recallOf = (id: TrainedModelId) => {
      let hits = 0;
      for (const s of subset) {
        if (predictBundle(bundle, s.vector, id) >= 0.5) hits++;
      }
      return Number((hits / Math.max(1, subset.length)).toFixed(4));
    };
    return {
      attack_class: cls,
      samples: subset.length,
      decision_tree_recall: recallOf('decision_tree'),
      random_forest_recall: recallOf('random_forest'),
      xgboost_recall: recallOf('xgboost'),
      ensemble_recall: recallOf('ensemble'),
    };
  });

  // --- E2: Real TreeSHAP vs LIME Reliability Comparison on held-out attack & benign flows ---
  const evalSubset = [
    ...testSamples.filter((s) => s.label === 1).slice(0, 16),
    ...testSamples.filter((s) => s.label === 0).slice(0, 8),
  ];

  let sumFidShap = 0;
  let sumFidLime = 0;
  let sumStabShap = 0;
  let sumStabLime = 0;
  let sumCompShap = 0;
  let sumCompLime = 0;
  let sumLatShap = 0;
  let sumLatLime = 0;
  let sumJaccard = 0;
  let sumSpearman = 0;
  const primaryMeanAbsShap = new Array(CANONICAL_FEATURES.length).fill(0);

  evalSubset.forEach((s, i) => {
    const rep = evaluateFlowExplanationReliability(bundle, s.vector, 'ensemble', {
      perturbationPct: 5,
      limeSamples: 60,
      seed: 5000 + i * 31,
    });
    sumFidShap += rep.reliability.fidelity_shap;
    sumFidLime += rep.reliability.fidelity_lime;
    sumStabShap += rep.reliability.stability_shap;
    sumStabLime += rep.reliability.stability_lime;
    sumCompShap += rep.reliability.comprehensiveness_shap;
    sumCompLime += rep.reliability.comprehensiveness_lime;
    sumLatShap += rep.shap.latency_ms;
    sumLatLime += rep.lime.latency_ms;
    sumJaccard += rep.reliability.top5_jaccard_agreement;
    sumSpearman += rep.reliability.spearman_agreement;
    for (const a of rep.shap.attributions) {
      const idx = CANONICAL_FEATURES.indexOf(a.feature);
      if (idx >= 0) primaryMeanAbsShap[idx] += a.abs_weight;
    }
  });

  const nEval = Math.max(1, evalSubset.length);
  for (let i = 0; i < primaryMeanAbsShap.length; i++) primaryMeanAbsShap[i] /= nEval;

  const e2Comparison = {
    samples_evaluated: nEval,
    shap: {
      mean_fidelity: Number((sumFidShap / nEval).toFixed(4)),
      mean_stability: Number((sumStabShap / nEval).toFixed(4)),
      mean_comprehensiveness: Number((sumCompShap / nEval).toFixed(4)),
      mean_latency_ms: Number((sumLatShap / nEval).toFixed(3)),
    },
    lime: {
      mean_fidelity: Number((sumFidLime / nEval).toFixed(4)),
      mean_stability: Number((sumStabLime / nEval).toFixed(4)),
      mean_comprehensiveness: Number((sumCompLime / nEval).toFixed(4)),
      mean_latency_ms: Number((sumLatLime / nEval).toFixed(3)),
    },
    mean_top5_jaccard_agreement: Number((sumJaccard / nEval).toFixed(4)),
    mean_spearman_agreement: Number((sumSpearman / nEval).toFixed(4)),
    note: 'Agreement is reported as an independent structural consistency diagnostic between tree-path attribution (TreeSHAP) and local linear surrogate regression (LIME), not as proof of ground truth.',
  };

  // --- E3 & E4: Controlled Feasible Network-Flow Perturbation Stability Analysis ---
  const jitterLevels = [
    { label: 'Low Jitter (±2% Timing/Size)', pct: 2 },
    { label: 'Moderate Jitter (±5% Network Noise)', pct: 5 },
    { label: 'Heavy Jitter (±12% Congestion)', pct: 12 },
    { label: 'Adversarial Perturbation (±20% Evasion)', pct: 20 },
  ];
  const pertSampleSet = testSamples.filter((s) => s.label === 1).slice(0, 14);
  const e3e4Perturbation = jitterLevels.map((lvl, lIdx) => {
    const rng = createRng(9100 + lIdx * 71);
    let flips = 0;
    let sCos = 0;
    let lCos = 0;
    let evSum = 0;
    for (let i = 0; i < pertSampleSet.length; i++) {
      const s = pertSampleSet[i];
      const baseShap = computeRealTreeShap(bundle, s.vector, 'ensemble');
      const baseLime = computeRealLime(bundle, s.vector, 'ensemble', 48, 7000 + i);
      const xPert = applyFeasibleFlowPerturbation(s.vector, lvl.pct / 100, rng);
      const pertShap = computeRealTreeShap(bundle, xPert, 'ensemble');
      const pertLime = computeRealLime(bundle, xPert, 'ensemble', 48, 7500 + i);
      if ((baseShap.prediction >= 0.5) !== (pertShap.prediction >= 0.5)) flips++;
      sCos += Math.max(0, cosineSimilarity(baseShap.vector, pertShap.vector));
      lCos += Math.max(0, cosineSimilarity(baseLime.vector, pertLime.vector));
      evSum += Math.max(0, baseShap.prediction - pertShap.prediction);
    }
    const denom = Math.max(1, pertSampleSet.length);
    return {
      perturbation_level: lvl.label,
      jitter_pct: lvl.pct,
      prediction_flip_rate: Number((flips / denom).toFixed(4)),
      shap_cosine_stability: Number((sCos / denom).toFixed(4)),
      lime_cosine_stability: Number((lCos / denom).toFixed(4)),
      evasion_exposure_avg: Number((evSum / denom).toFixed(4)),
      invariants_preserved: true,
    };
  });

  // --- E5: Cross-Dataset Distribution Shift & Explanation Generalization ---
  const allDatasetIds: DatasetId[] = ['bigflow_nids_2026', 'nf_unsw_nb15_v3', 'nf_cicids2018_v3', 'cicids2017'];
  const targetDatasets = allDatasetIds.filter((id) => id !== primaryDataset);
  const primaryClasses = new Set(DATASET_CATALOG[primaryDataset].attack_classes);
  const primaryRanks = rankArray(primaryMeanAbsShap);

  const perDatasetShapVectors: number[][] = [primaryMeanAbsShap];

  const e5CrossDataset = targetDatasets.map((targetId) => {
    const targetMeta = DATASET_CATALOG[targetId];
    const { samples: extSamples } = buildHarmonizedDataset(targetId, 900, 30303);
    const extMetrics = evaluateModelOnDataset(bundle, extSamples, 'ensemble', 0.5);

    // Measure SHAP global feature importance shift on external dataset
    const extShapSum = new Array(CANONICAL_FEATURES.length).fill(0);
    const extEvalSub = extSamples.filter((s) => s.label === 1).slice(0, 20);
    const rngShift = createRng(40404 + targetId.length);
    let stabShift = 0;

    for (const s of extEvalSub) {
      const sh = computeRealTreeShap(bundle, s.vector, 'ensemble');
      const shP = computeRealTreeShap(bundle, applyFeasibleFlowPerturbation(s.vector, 0.05, rngShift), 'ensemble');
      stabShift += Math.max(0, cosineSimilarity(sh.vector, shP.vector));
      for (let f = 0; f < CANONICAL_FEATURES.length; f++) {
        extShapSum[f] += Math.abs(sh.vector[f]);
      }
    }
    const extMeanAbs = extShapSum.map((v) => v / Math.max(1, extEvalSub.length));
    perDatasetShapVectors.push(extMeanAbs);

    const targetRanks = rankArray(extMeanAbs);
    const rankSpearman = spearmanCorrelation(primaryMeanAbsShap, extMeanAbs);

    // Identify unseen attack categories in target dataset not present in primary training corpus
    const unseenClasses = targetMeta.attack_classes.filter((c) => c !== 'Benign' && !primaryClasses.has(c));
    let unseenRecall: number | null = null;
    if (unseenClasses.length > 0) {
      const unseenSet = new Set(unseenClasses);
      const unseenFlows = extSamples.filter((s) => unseenSet.has(s.attackClass));
      if (unseenFlows.length > 0) {
        const hits = unseenFlows.filter((s) => predictBundle(bundle, s.vector, 'ensemble') >= 0.5).length;
        unseenRecall = Number((hits / unseenFlows.length).toFixed(4));
      }
    }

    const shiftedFeatures = CANONICAL_FEATURES.map((feat, f) => ({
      feature: FEATURE_DISPLAY_LABELS[feat],
      primary_rank: primaryRanks[f],
      target_rank: targetRanks[f],
      rank_delta: targetRanks[f] - primaryRanks[f],
      primary_importance: Number(primaryMeanAbsShap[f].toFixed(4)),
      target_importance: Number(extMeanAbs[f].toFixed(4)),
    }))
      .sort((a, b) => Math.abs(b.rank_delta) - Math.abs(a.rank_delta))
      .slice(0, 5);

    return {
      target_dataset: targetId,
      target_name: targetMeta.name,
      schema_family: targetMeta.schema_family,
      samples: extSamples.length,
      macro_f1: extMetrics.macro_f1,
      attack_recall: extMetrics.recall,
      fpr: extMetrics.fpr,
      roc_auc: extMetrics.roc_auc,
      shap_rank_spearman_vs_primary: rankSpearman,
      stability_under_shift: Number((stabShift / Math.max(1, extEvalSub.length)).toFixed(4)),
      unseen_classes: unseenClasses,
      unseen_class_recall: unseenRecall,
      top_shifted_features: shiftedFeatures,
    };
  });

  // Global SHAP Feature Stability across all 4 datasets (identifies brittle dataset-specific features!)
  const globalShapRanking = CANONICAL_FEATURES.map((feat, f) => {
    const vals = perDatasetShapVectors.map((v) => v[f]);
    const mean = vals.reduce((s, x) => s + x, 0) / vals.length;
    const variance = vals.reduce((s, x) => s + (x - mean) ** 2, 0) / vals.length;
    const cv = mean > 1e-4 ? Math.sqrt(variance) / mean : 0;
    const status: 'ROBUST' | 'MODERATE' | 'BRITTLE_SHIFT' =
      cv >= 0.35 ? 'BRITTLE_SHIFT' : cv >= 0.18 ? 'MODERATE' : 'ROBUST';
    return {
      feature: feat,
      display_name: FEATURE_DISPLAY_LABELS[feat],
      mean_abs_shap: Number(mean.toFixed(4)),
      cross_dataset_variance: Number(cv.toFixed(3)),
      stability_status: status,
    };
  }).sort((a, b) => b.mean_abs_shap - a.mean_abs_shap);

  // --- E6: Computational Analysis ---
  const ensMetrics = e1Baseline.find((m) => m.model_id === 'ensemble')?.metrics;
  const predLatMs = Math.max(0.01, ensMetrics?.avg_latency_ms ?? 0.08);
  const e6Compute = {
    primary_model: 'Calibrated Soft-Voting Ensemble (XGB+RF+ET)',
    predict_latency_ms: predLatMs,
    throughput_flows_per_sec: Math.round(1000 / predLatMs),
    treeshap_latency_ms: e2Comparison.shap.mean_latency_ms,
    lime_latency_ms: e2Comparison.lime.mean_latency_ms,
    shap_speedup_vs_lime: Number((e2Comparison.lime.mean_latency_ms / Math.max(0.01, e2Comparison.shap.mean_latency_ms)).toFixed(1)),
    memory_rss_mb: Number((process.memoryUsage().rss / (1024 * 1024)).toFixed(1)),
  };

  const experiments: ExperimentReportE1toE6 = {
    generated_at: new Date().toISOString(),
    paper_title:
      'Trustworthy and Robust Explainable AI for Network Intrusion Detection Under Cross-Dataset Distribution Shifts',
    primary_dataset: primaryDataset,
    primary_dataset_name: dsMeta.name,
    hygiene,
    e1_baseline_detection: e1Baseline,
    e1_per_class_recall: e1PerClass,
    e2_xai_comparison: e2Comparison,
    e3_e4_perturbation_stability: e3e4Perturbation,
    e5_cross_dataset_shift: e5CrossDataset,
    e6_computational_profile: e6Compute,
    global_shap_ranking: globalShapRanking,
  };

  return { bundle, experiments };
}

export function saveTrainedArtifacts(
  baseDir: string,
  bundle: TrainedModelBundle,
  experiments: ExperimentReportE1toE6
) {
  const writeToRoot = (rootDir: string) => {
    const modelsDir = path.join(rootDir, 'models');
    const resultsDir = path.join(rootDir, 'results');
    const metricsDir = path.join(resultsDir, 'metrics');
    fs.mkdirSync(modelsDir, { recursive: true });
    fs.mkdirSync(metricsDir, { recursive: true });

    fs.writeFileSync(path.join(modelsDir, 'xai_nids_v3_bundle.json'), JSON.stringify(bundle));
    fs.writeFileSync(path.join(resultsDir, 'xai_nids_ieee_experiments.json'), JSON.stringify(experiments, null, 2));

    // Also update results/metrics/model_comparison.csv with real measured metrics!
    const csvLines = ['Model,Accuracy,Precision,Recall,F1_Score,FPR,ROC_AUC,Latency_ms'];
    for (const row of experiments.e1_baseline_detection) {
      csvLines.push(
        [
          row.model_name.replace(/,/g, ''),
          row.metrics.accuracy,
          row.metrics.precision,
          row.metrics.recall,
          row.metrics.macro_f1,
          row.metrics.fpr,
          row.metrics.roc_auc,
          row.metrics.avg_latency_ms,
        ].join(',')
      );
    }
    fs.writeFileSync(path.join(metricsDir, 'model_comparison.csv'), csvLines.join('\n') + '\n');
  };

  try {
    writeToRoot(baseDir);
  } catch {
    // Serverless read-only deployments (e.g., Vercel) fall back to writable tmpdir
    try {
      writeToRoot(path.join(os.tmpdir(), 'aegis-nids-artifacts'));
    } catch {
      // Non-fatal: updated bundle remains active in memory
    }
  }
}

export function loadOrTrainBundle(baseDir: string): {
  bundle: TrainedModelBundle;
  experiments: ExperimentReportE1toE6;
} {
  const bundlePath = path.join(baseDir, 'models', 'xai_nids_v3_bundle.json');
  const expPath = path.join(baseDir, 'results', 'xai_nids_ieee_experiments.json');
  try {
    if (fs.existsSync(bundlePath) && fs.existsSync(expPath)) {
      const bundle = JSON.parse(fs.readFileSync(bundlePath, 'utf8')) as TrainedModelBundle;
      const experiments = JSON.parse(fs.readFileSync(expPath, 'utf8')) as ExperimentReportE1toE6;
      if (bundle.version === '3.0.0-xai-nids' && experiments.e1_baseline_detection?.length) {
        return { bundle, experiments };
      }
    }
  } catch {
    // Fall through and retrain cleanly
  }
  const trained = runFullTrainingAndExperiments('bigflow_nids_2026', 2400);
  saveTrainedArtifacts(baseDir, trained.bundle, trained.experiments);
  return trained;
}
