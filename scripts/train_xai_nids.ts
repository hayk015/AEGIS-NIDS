import path from 'node:path';
import { DATASET_CATALOG, type DatasetId, writeSampleCsvFiles } from '../server/datasets.js';
import { buildModelManifest } from '../server/v2_modules.js';
import { runFullTrainingAndExperiments, saveTrainedArtifacts } from '../server/xai_reliability.js';

const baseDir = process.cwd();
const argDataset = (process.argv[2] as DatasetId) || 'bigflow_nids_2026';
const datasetId: DatasetId = argDataset in DATASET_CATALOG ? argDataset : 'bigflow_nids_2026';

console.log(`[AEGIS XAI-NIDS Trainer] Starting leakage-free training pipeline on: ${DATASET_CATALOG[datasetId].name}`);
const t0 = Date.now();
const { bundle, experiments } = runFullTrainingAndExperiments(datasetId, 2600);
saveTrainedArtifacts(baseDir, bundle, experiments);
const sampleCsvs = writeSampleCsvFiles(baseDir);
const manifest = buildModelManifest(baseDir);

console.log(`[AEGIS XAI-NIDS Trainer] Completed in ${Date.now() - t0}ms`);
console.log('[E1] Baseline Detection Results:');
for (const m of experiments.e1_baseline_detection) {
  console.log(
    `  - ${m.model_name}: Acc=${(m.metrics.accuracy * 100).toFixed(2)}% Macro-F1=${(m.metrics.macro_f1 * 100).toFixed(2)}% FPR=${(m.metrics.fpr * 100).toFixed(2)}% ROC-AUC=${m.metrics.roc_auc}`
  );
}
console.log('[E2] XAI Comparison (TreeSHAP vs LIME):', {
  shap_fidelity: experiments.e2_xai_comparison.shap.mean_fidelity,
  lime_fidelity: experiments.e2_xai_comparison.lime.mean_fidelity,
  shap_stability: experiments.e2_xai_comparison.shap.mean_stability,
  lime_stability: experiments.e2_xai_comparison.lime.mean_stability,
  top5_agreement: experiments.e2_xai_comparison.mean_top5_jaccard_agreement,
  shap_speedup: `${experiments.e6_computational_profile.shap_speedup_vs_lime}x`,
});
console.log('[E5] Cross-Dataset Shift:');
for (const row of experiments.e5_cross_dataset_shift) {
  console.log(
    `  - ${row.target_dataset}: Macro-F1=${(row.macro_f1 * 100).toFixed(2)}% SHAP-Rank-Spearman=${row.shap_rank_spearman_vs_primary} UnseenRecall=${row.unseen_class_recall ?? 'N/A'}`
  );
}
console.log(`[Artifacts] Wrote ${sampleCsvs.length} sample CSVs in data/ and verified ${manifest.verified_count} SHA-256 model artifacts in ${path.join('models', 'manifest.json')}`);
