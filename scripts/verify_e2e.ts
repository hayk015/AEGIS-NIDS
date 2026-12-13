import assert from 'node:assert/strict';
import path from 'node:path';
import {
  enforceFlowInvariants,
  formatCsvRow,
  harmonizeRecordToCanonical,
  loadRealDatasetCsv,
  parseCsvLine,
  sanitizeCsvCell,
} from '../backend/ml/datasets.js';
import { computeRealLime, computeRealTreeShap } from '../backend/ml/trainer.js';
import { CaseBaseStore } from '../backend/ml/anomaly.js';
import { evaluateLayer1Rules } from '../backend/ml/rules.js';
import { formatRfc5424Syslog, parseSyslogTarget } from '../backend/actions/siem.js';
import { canonicalFlowKey } from '../backend/core/network.js';
import {
  validateSafeProbeTarget,
  validateSafeWebhookUrl,
} from '../backend/core/security.js';
import { loadOrTrainBundle } from '../backend/ml/explainability.js';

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

async function fetchJson<T = any>(pathStr: string, opts: RequestInit = {}, expectedStatus = 200): Promise<T> {
  const res = await fetch(BASE + pathStr, opts);
  const ct = res.headers.get('content-type') || '';
  const body = ct.includes('application/json') ? await res.json() : await res.text();
  assert.equal(res.status, expectedStatus, `${pathStr} expected HTTP ${expectedStatus}, got ${res.status}`);
  return body as T;
}

(async () => {
  console.log('=== 1. Unit, CSV, SSRF, SIEM & ML Pipeline Invariant Tests ===');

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

  await test('RFC 4180 CSV parser, formula-injection sanitizer & real CSV dataset loader', () => {
    const parsed = parseCsvLine('10.0.0.1,"Port, Scan ""SYN""",=CMD|calc,-12.5,BENIGN');
    assert.deepEqual(parsed, ['10.0.0.1', 'Port, Scan "SYN"', '=CMD|calc', '-12.5', 'BENIGN']);

    assert.equal(sanitizeCsvCell('=HYPERLINK("http://evil")'), `"'=HYPERLINK(""http://evil"")"`);
    assert.equal(sanitizeCsvCell('+1+1'), `'+1+1`);
    assert.equal(sanitizeCsvCell('@SUM(A1:A2)'), `'@SUM(A1:A2)`);
    assert.equal(sanitizeCsvCell('-42.5'), '-42.5');
    assert.equal(formatCsvRow(['=bad', 'a,b', 42]), `'=bad,"a,b",42`);

    const samplePath = path.join(process.cwd(), 'data', 'bigflow_nids_2026_sample.csv');
    const loaded = loadRealDatasetCsv(samplePath);
    assert.ok(loaded.samples.length >= 20, 'should parse real dataset rows');
    assert.equal(loaded.samples[0].vector.length, 14);
    assert.ok(loaded.hygiene.split_strategy.includes('Real CSV Ingestion'));
  });

  await test('Hardened SSRF validator blocks RFC1918, loopback, metadata, :: and ::ffff:*', async () => {
    const blockedIps = [
      '169.254.169.254',
      '10.0.0.1',
      '172.16.0.1',
      '192.168.1.1',
      '127.0.0.1',
      '127.0.0.2',
      '0.0.0.0',
      '::',
      '::1',
      'fe80::1',
      'fc00::1',
      '::ffff:127.0.0.1',
      '::ffff:10.0.0.1',
      '::ffff:7f00:1',
    ];
    for (const ip of blockedIps) {
      assert.throws(() => validateSafeProbeTarget(ip), `Expected ${ip} to be blocked`);
    }
    assert.equal(validateSafeProbeTarget('93.184.216.34'), '93.184.216.34');

    const blockedUrls = [
      'http://127.0.0.1:3000/health',
      'http://localhost:3000/api/settings',
      'http://169.254.169.254/latest/meta-data/',
      'http://192.168.1.1/webhook',
      'http://10.0.0.5/hook',
      'file:///etc/passwd',
    ];
    for (const url of blockedUrls) {
      let rejected = false;
      try {
        await validateSafeWebhookUrl(url);
      } catch {
        rejected = true;
      }
      assert.ok(rejected, `Expected webhook URL ${url} to be blocked`);
    }
  });

  await test('RFC 5424 syslog formatter & target parser handle UDP and TCP targets', () => {
    assert.deepEqual(parseSyslogTarget('198.51.100.10:514'), { transport: 'udp', host: '198.51.100.10', port: 514 });
    assert.deepEqual(parseSyslogTarget('tcp://198.51.100.10:6514'), { transport: 'tcp', host: '198.51.100.10', port: 6514 });
    const msg = formatRfc5424Syslog({
      id: 'alt-1',
      case_id: 'AEGIS-2026-0001',
      severity: 'CRITICAL',
      category: 'DDoS / SYN Flood',
      src_ip: '203.0.113.42',
      dst_ip: '198.51.100.5',
      src_port: 54321,
      dst_port: 443,
      protocol: 'TCP',
      confidence: 0.97,
      detection_layer: 'ML_ENSEMBLE',
      mitre_id: 'T1498',
      model: 'ensemble',
    });
    assert.ok(msg.startsWith('<82>1 '));
    assert.ok(msg.includes('AEGIS-NIDS'));
    assert.ok(msg.includes('src="203.0.113.42"'));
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

  await test('Layer 1 rules match canonical snake_case keys & CBR IDs stay monotonic past 200', () => {
    const l1Canonical = evaluateLayer1Rules({ tcp_syn_count: 10, pkts_per_sec: 1500 });
    assert.equal(l1Canonical.matched, true, 'Layer 1 should match canonical snake_case SYN flood keys');
    assert.equal(l1Canonical.rules[0].id, 'AEGIS-R001');

    const cbr = new CaseBaseStore();
    const seen = new Set<string>();
    for (let i = 0; i < 210; i++) {
      const added = cbr.addCase({
        timestamp: new Date().toISOString(),
        src_ip: '10.0.5.9',
        dst_port: 80,
        attack_type: 'DOS',
        mitre_id: 'T1499',
        analyst_verdict: 'UNVERIFIED',
        notes: 'test',
        vector: [50, 20, 400, 0.2, 5],
      });
      assert.equal(seen.has(added.case_id), false, `Duplicate case ID generated: ${added.case_id}`);
      seen.add(added.case_id);
    }
    assert.equal(cbr.cases.length, 200);
  });

  console.log('\n=== 2. Live HTTP API, Offline Bundle, SQLite, Real Sensor & Security Tests ===');

  await test('GET / serves offline-ready dashboard with local CSS/icons and zero CDN links', async () => {
    const html = (await fetchJson('/')) as string;
    assert.ok(html.includes('BigFlow-NIDS (2026)'));
    assert.ok(!html.includes('Dataset: CICIDS2017 (45 Feature Vector)'));
    assert.ok(html.includes('/assets/aegis.css'), 'should link local compiled Tailwind CSS');
    assert.ok(html.includes('/assets/icons.js'), 'should link local SVG icon bundle');
    assert.ok(!html.includes('cdn.tailwindcss.com'), 'must not load Tailwind CDN');
    assert.ok(!html.includes('fonts.googleapis.com'), 'must not load Google Fonts CDN');

    const css = (await fetchJson('/assets/aegis.css')) as string;
    assert.ok(css.length > 5000, 'local Tailwind bundle should be populated');
    const iconsJs = (await fetchJson('/assets/icons.js')) as string;
    assert.ok(iconsJs.includes('material-symbols-outlined'));
  });

  await test('GET /health reports SQLite storage, real capture mode & rate-limit headers', async () => {
    const h = await fetchJson('/health');
    assert.equal(h.status, 'healthy');
    assert.equal(h.feature_count, 14);
    assert.ok(String(h.trained_dataset).includes('BigFlow-NIDS'));
    assert.ok(String(h.storage_backend).includes('sqlite'), `expected sqlite storage, got ${h.storage_backend}`);
    assert.ok(['OS_SOCKET_FLOW', 'TSHARK_PCAP', 'SURICATA_EVE', 'ZEEK_CONN'].includes(h.capture_mode));

    const flowsRes = await fetch(BASE + '/api/flows/recent');
    assert.equal(flowsRes.status, 200);
    assert.ok(flowsRes.headers.get('x-ratelimit-limit'), 'rate limit header should be present');
  });

  await test('GET /system/overview returns real OS sockets without hardcoded Chrome/systemd mocks', async () => {
    const sys = await fetchJson('/system/overview');
    assert.ok(Array.isArray(sys.ports));
    assert.ok(Array.isArray(sys.windows));
    const hasFakeChrome = sys.ports.some(
      (p: any) => p.pid === 2048 && String(p.process).toLowerCase() === 'chrome' && p.remote_ip === '142.250.190.46',
    );
    assert.equal(hasFakeChrome, false, 'hardcoded fake Chrome mock entry must be removed');
  });

  await test('CORS allowlist blocks untrusted origins and allows loopback origin', async () => {
    const evilPreflight = await fetch(BASE + '/api/flows/recent', {
      method: 'OPTIONS',
      headers: { Origin: 'https://evil.example' },
    });
    assert.equal(evilPreflight.status, 403);
    assert.equal(evilPreflight.headers.get('access-control-allow-origin'), null);

    const localReq = await fetch(BASE + '/api/flows/recent', {
      headers: { Origin: 'http://127.0.0.1:3000' },
    });
    assert.equal(localReq.status, 200);
    assert.equal(localReq.headers.get('access-control-allow-origin'), 'http://127.0.0.1:3000');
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

  await test('Security: token loopback guard, route auth lockdown, SSRF & firewall enforcement', async () => {
    // 1. Auth status endpoint works without mutating admin credentials
    const authStatus = await fetchJson('/api/auth/status');
    assert.equal(typeof authStatus.configured, 'boolean');
    assert.equal(typeof authStatus.needs_bootstrap, 'boolean');

    // 2. Spoofed forwarded header on /api/auth/token is rejected (403)
    await fetchJson('/api/auth/token', {
      headers: { 'X-Forwarded-For': '203.0.113.5' },
    }, 403);

    // 3. Unauthenticated sensitive routes & mutations MUST return 401
    await fetchJson('/api/settings', {}, 401);
    await fetchJson('/api/probe?ip=93.184.216.34', {}, 401);
    await fetchJson('/api/proxy?url=https://example.com', {}, 401);
    await fetchJson('/predict', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ src_ip: '203.0.113.9', features: {} }),
    }, 401);
    await fetchJson('/simulate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ type: 'SYN Flood' }),
    }, 401);
    await fetchJson('/api/firewall/block', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ip: '198.51.100.99' }),
    }, 401);
    await fetchJson('/api/xai/retrain', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ dataset_id: 'bigflow_nids_2026' }),
    }, 401);

    // 4. Loopback token works via Authorization: Bearer
    const { token } = await fetchJson('/api/auth/token');
    const authHeaders = {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${token}`,
    };

    // 5. Authenticated sensitive routes succeed
    const settings = await fetchJson('/api/settings', { headers: { Authorization: `Bearer ${token}` } });
    assert.equal(typeof settings.dry_run_mode, 'boolean');

    const sim = await fetchJson('/simulate', {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ count: 3, attack_type: 'ddos' }),
    });
    assert.equal(sim.simulated_count, 3);
    assert.equal(sim.results.length, 3);

    const simTargeted = await fetchJson('/simulate', {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ count: 2, attack_type: 'dos', target_ip: '10.10.20.30:8443', randomize_ip: false }),
    });
    assert.equal(simTargeted.results[0].flow_info.dst_ip, '10.10.20.30');
    assert.equal(simTargeted.results[0].flow_info.dst_port, 8443);
    assert.equal(simTargeted.results[0].flow_info.src_ip, '10.0.5.42');

    const adv = await fetchJson('/api/evaluate/adversarial', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ timing_jitter_pct: 25, padding_pct: 20, samples: 12 }),
    });
    assert.equal(typeof adv.hybrid_v2.clean_detection_pct, 'number');
    assert.equal(typeof adv.hybrid_v2.perturbed_detection_pct, 'number');
    assert.ok(!Number.isNaN(adv.hybrid_v2.clean_detection_pct));

    const prevModel = settings.active_model || 'xgboost';
    await fetchJson('/api/models/switch', {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ model: 'ensemble' }),
    });
    const settingsAfterSwitch = await fetchJson('/api/settings', { headers: { Authorization: `Bearer ${token}` } });
    assert.equal(settingsAfterSwitch.active_model, 'ensemble');
    await fetchJson('/api/models/switch', {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ model: prevModel }),
    });

    // 6. Authenticated SSRF attempts on /api/probe & /api/settings/test-webhook return 403
    for (const ssrfIp of ['169.254.169.254', '10.0.0.1', '192.168.1.1', '127.0.0.2', '::ffff:127.0.0.1']) {
      await fetchJson(`/api/probe?ip=${encodeURIComponent(ssrfIp)}`, {
        headers: { Authorization: `Bearer ${token}` },
      }, 403);
    }

    for (const badHook of ['http://127.0.0.1:3000/health', 'http://169.254.169.254/latest/meta-data/', 'http://192.168.1.1/hook']) {
      await fetchJson('/api/settings/test-webhook', {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({ webhook_url: badHook }),
      }, 403);
    }

    // 7. Protected IP rejection & authenticated block + clean unblock persisted in SQLite
    const blockProtected = await fetch(BASE + '/api/firewall/block', {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ ip: '1.1.1.1', reason: 'should-be-rejected' }),
    });
    assert.ok([400, 403].includes(blockProtected.status), `Protected IP should be rejected, got ${blockProtected.status}`);

    await fetchJson('/api/firewall/block', {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ ip: '198.51.100.99', reason: 'e2e-test', direction: 'both', ttl_seconds: 300 }),
    });
    await fetchJson('/api/firewall/unblock', {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ ip: '198.51.100.99' }),
    });
  });

  console.log(`\nALL ${passed} AUTOMATED TESTS PASSED.`);
})().catch(() => {
  process.exit(1);
});
