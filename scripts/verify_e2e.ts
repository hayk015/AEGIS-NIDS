import assert from 'node:assert/strict';
import {
  enforceFlowInvariants,
  harmonizeRecordToCanonical,
} from '../server/datasets.js';
import { computeRealLime, computeRealTreeShap } from '../server/ml_trainer.js';
import {
  canonicalFlowKey,
  validateSafeProbeTarget,
} from '../server/v2_modules.js';
import { loadOrTrainBundle } from '../server/xai_reliability.js';

const BASE = process.env.AEGIS_TEST_URL || 'http://127.0.0.1:3000';

let passed = 0;
async function test(name: string, fn: () => Promise<void> | void) {
  try {
    await fn();
    passed++;
    console.log(`  [PASS] ${name}`);
  } catch (err) {
    console.error(`  [FAIL] ${name}:`, err instanceof Error ? err.message : err);
    process.exitCode = 1;
    throw err;
  }
}

async function fetchJson(path: string, opts: RequestInit = {}, expectedStatus = 200) {
  const res = await fetch(BASE + path, opts);
  const ct = res.headers.get('content-type') || '';
  const body = ct.includes('application/json') ? await res.json() : await res.text();
  assert.equal(res.status, expectedStatus, `${path} expected HTTP ${expectedStatus}, got ${res.status}`);
  return body;
}

(async () => {
  console.log('=== 1. Unit & ML Pipeline Invariant Tests ===');

  await test('canonicalFlowKey preserves (ip, port) pairing symmetrically', () => {
    const k1 = canonicalFlowKey('10.0.0.5', 54321, '192.168.1.10', 443, 'TCP');
    const k2 = canonicalFlowKey('192.168.1.10', 443, '10.0.0.5', 54321, 'TCP');
    assert.equal(k1, k2);
    assert.equal(k1, '10.0.0.5:54321<->192.168.1.10:443|TCP');
  });

  await test('enforceFlowInvariants prevents physically impossible packets', () => {
    const fixed = enforceFlowInvariants([0, 10, 5, 10, 2, 0, -1, 0, -2, 9999, 9999, 50, 50, -5]);
    assert.ok(fixed[0] >= 1, 'duration >= 1ms');
    assert.ok(fixed[1] >= fixed[3] * 40, 'in_bytes >= in_pkts * 40');
    assert.ok(fixed[9] >= 40 && fixed[9] <= 1500, 'avg_pkt_size within Ethernet MTU');
    assert.ok(fixed[11] <= fixed[3], 'syn_count <= in_pkts');
  });

  await test('harmonizeRecordToCanonical maps both NetFlow v3 and CICFlowMeter', () => {
    const nf3 = harmonizeRecordToCanonical({
      FLOW_DURATION_MS: 80,
      IN_BYTES: 12000,
      OUT_BYTES: 800,
      IN_PKTS: 25,
      OUT_PKTS: 4,
      SRC_TO_DST_IAT_MEAN: 0.4,
      PKT_LEN_STD: 410,
      TCP_SYN_COUNT: 6,
    });
    assert.equal(nf3.detected_schema, 'NetFlow-v3');
    assert.equal(nf3.vector.length, 14);

    const cic = harmonizeRecordToCanonical({
      'Flow Duration': 120,
      'Total Fwd Packets': 30,
      'Bwd Packet Length Std': 480,
      'Flow IAT Mean': 0.2,
      'SYN Flag Count': 7,
    });
    assert.equal(cic.detected_schema, 'CICFlowMeter');
    assert.equal(cic.vector.length, 14);
  });

  await test('validateSafeProbeTarget blocks cloud metadata SSRF & unauthorized loopback', () => {
    assert.throws(() => validateSafeProbeTarget('169.254.169.254', true));
    assert.throws(() => validateSafeProbeTarget('fe80::1', true));
    assert.throws(() => validateSafeProbeTarget('127.0.0.1', false));
    assert.equal(validateSafeProbeTarget('127.0.0.1', true), '127.0.0.1');
  });

  await test('Trained NetFlow v3 bundle passes TreeSHAP additivity & LIME fidelity', () => {
    const { bundle } = loadOrTrainBundle(process.cwd());
    assert.equal(bundle.features.length, 14);
    const sampleVec = enforceFlowInvariants([75, 24000, 1500, 50, 5, 0.35, 0.15, 1.2, 0.5, 463, 470, 9, 2, 733]);
    const shap = computeRealTreeShap(bundle, sampleVec, 'ensemble');
    const sumPhi = shap.vector.reduce((s, v) => s + v, 0);
    assert.ok(Math.abs(shap.prediction - (shap.base_value + sumPhi)) < 0.03, 'TreeSHAP additivity holds');
    const lime = computeRealLime(bundle, sampleVec, 'ensemble', 64, 777);
    assert.ok(lime.local_r2 >= 0.25 && lime.attributions.length === 14);
  });

  console.log('\n=== 2. Live HTTP API & Security Controls Tests ===');

  await test('GET / serves dashboard HTML without stale CICIDS2017 primary header', async () => {
    const html = (await fetchJson('/')) as string;
    assert.ok(html.includes('BigFlow-NIDS (2026)'));
    assert.ok(!html.includes('Dataset: CICIDS2017 (45 Feature Vector)'));
  });

  await test('GET /health reports 14 NetFlow v3 features and BigFlow-NIDS 2026 dataset', async () => {
    const h = await fetchJson('/health');
    assert.equal(h.status, 'healthy');
    assert.equal(h.feature_count, 14);
    assert.ok(String(h.trained_dataset).includes('BigFlow-NIDS'));
  });

  await test('GET /api/benchmarks/protocol & /api/xai/experiments return live E1-E6 metrics', async () => {
    const proto = await fetchJson('/api/benchmarks/protocol');
    assert.ok(String(proto.dataset_name).includes('BigFlow-NIDS'));
    assert.ok(proto.bagging_vs_boosting.length >= 4);

    const exp = await fetchJson('/api/xai/experiments');
    assert.equal(exp.experiments.e1_baseline_detection.length, 5);
    assert.equal(exp.experiments.e5_cross_dataset_shift.length, 3);
  });

  await test('POST /api/xai/evaluate-flow returns real TreeSHAP vs LIME & reliability report', async () => {
    const rep = await fetchJson('/api/xai/evaluate-flow', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        model_id: 'ensemble',
        perturbation_pct: 5,
        features: { flow_duration_ms: 68, in_bytes: 28400, out_bytes: 1920, in_pkts: 58, out_pkts: 6, src_to_dst_iat_mean: 0.34, pkt_len_std: 485, tcp_syn_count: 10, pkts_per_sec: 941 },
      }),
    });
    assert.equal(rep.label, 'ATTACK');
    assert.ok(rep.reliability.fidelity_shap > 0.9);
    assert.ok(rep.analyst_narrative.corroborated_evidence.length >= 1);
  });

  await test('CSV sample download & POST /api/xai/upload-csv harmonize & classify batch', async () => {
    const csv = (await fetchJson('/api/xai/sample-csv/bigflow_nids_2026?count=16')) as string;
    const batch = await fetchJson('/api/xai/upload-csv', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ csv_text: csv, model_id: 'ensemble' }),
    });
    assert.equal(batch.total_rows, 16);
    assert.equal(batch.detected_schema, 'NetFlow-v3');
    assert.ok(batch.labeled_accuracy >= 0.75);
  });

  await test('Security: unauth mutations return 401, SSRF returns 403, protected IP rejected', async () => {
    await fetchJson('/api/firewall/block', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ip: '10.0.5.99' }),
    }, 401);

    await fetchJson('/api/xai/retrain', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ dataset_id: 'bigflow_nids_2026' }),
    }, 401);

    await fetchJson('/api/probe?ip=169.254.169.254', {}, 403);

    const { token } = await fetchJson('/api/auth/token');
    const blockProtected = await fetch(BASE + '/api/firewall/block', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-AEGIS-Token': token },
      body: JSON.stringify({ ip: '1.1.1.1', reason: 'should-be-rejected' }),
    });
    assert.ok([400, 403].includes(blockProtected.status), `Protected IP should be rejected, got ${blockProtected.status}`);

    // Authenticated block + audit + clean unblock
    await fetchJson('/api/firewall/block', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-AEGIS-Token': token },
      body: JSON.stringify({ ip: '10.0.5.99', reason: 'e2e-test', direction: 'both', ttl_seconds: 300 }),
    });
    await fetchJson('/api/firewall/unblock', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-AEGIS-Token': token },
      body: JSON.stringify({ ip: '10.0.5.99' }),
    });
  });

  console.log(`\nALL ${passed} AUTOMATED TESTS PASSED.`);
})().catch(() => {
  process.exit(1);
});
