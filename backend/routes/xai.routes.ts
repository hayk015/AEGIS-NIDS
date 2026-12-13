import { Router, type Request, type Response } from 'express';
import type { AuthService } from '../core/auth.js';
import { strictLimiter } from '../core/middleware.js';
import type { AegisEngine } from '../engine.js';
import {
  DATASET_CATALOG,
  type DatasetId,
  generateSampleDatasetCsv,
  parseFlowCsv,
} from '../ml/datasets.js';
import { type TrainedModelId, predictBundle } from '../ml/trainer.js';

export function createXaiRouter(engine: AegisEngine, auth: AuthService): Router {
  const router = Router();

  router.get('/api/xai/datasets', (_req: Request, res: Response) => {
    res.json({
      active_dataset_id: engine.trainedBundle.dataset_id,
      active_dataset_name: engine.trainedBundle.dataset_name,
      trained_at: engine.trainedBundle.trained_at,
      trust_aware_xai_mode: engine.trustAwareXaiMode,
      canonical_features: engine.trainedBundle.features,
      datasets: Object.values(DATASET_CATALOG),
    });
  });

  router.get('/api/xai/experiments', (_req: Request, res: Response) => {
    res.json({
      active_dataset_id: engine.trainedBundle.dataset_id,
      trained_at: engine.trainedBundle.trained_at,
      trust_aware_xai_mode: engine.trustAwareXaiMode,
      datasets: Object.values(DATASET_CATALOG),
      experiments: engine.xaiExperiments,
    });
  });

  router.post('/api/xai/evaluate-flow', (req: Request, res: Response) => {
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

  router.post('/api/xai/trust-mode', (req: Request, res: Response) => {
    if (!auth.requireAuth(req, res)) return;
    engine.trustAwareXaiMode = Boolean(req.body?.enabled);
    res.json({ status: 'ok', trust_aware_xai_mode: engine.trustAwareXaiMode });
  });

  router.post('/api/xai/retrain', strictLimiter, (req: Request, res: Response) => {
    if (!auth.requireAuth(req, res)) return;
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

  router.get('/api/xai/sample-csv/:dataset', (req: Request, res: Response) => {
    const ds = String(req.params.dataset || 'bigflow_nids_2026').trim() as DatasetId;
    const target: DatasetId = ds in DATASET_CATALOG ? ds : 'bigflow_nids_2026';
    const count = Math.min(120, Math.max(10, Number(req.query.count || 40)));
    const csv = generateSampleDatasetCsv(target, count);
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="${target}_sample.csv"`);
    res.send(csv);
  });

  router.post('/api/xai/upload-csv', (req: Request, res: Response) => {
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

  return router;
}
