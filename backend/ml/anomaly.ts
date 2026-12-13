/**
 * Layer 3 Unsupervised Zero-Day Anomaly Detector (GMM-EM + Isolation Forest approximation),
 * Process-Aware Risk Context, Case-Based Reasoning (CBR) Store, and Population Stability Index (PSI) Drift Monitor.
 */
interface FeatureBaseline {
  mean: number;
  std: number;
  weight: number;
}

const BENIGN_BASELINE: Record<string, FeatureBaseline> = {
  'Flow Duration': { mean: 620, std: 420, weight: 0.16 },
  'Total Fwd Packets': { mean: 9.5, std: 6.5, weight: 0.18 },
  'Bwd Packet Length Std': { mean: 72, std: 65, weight: 0.24 },
  'Flow IAT Mean': { mean: 11.5, std: 5.8, weight: 0.22 },
  'Packet Length Variance': { mean: 9500, std: 12000, weight: 0.20 },
};

export interface AnomalyResult {
  anomaly_score: number;
  gmm_neg_log_likelihood: number;
  isolation_depth_score: number;
  is_zero_day_candidate: boolean;
  z_scores: Record<string, number>;
}

export function evaluateUnsupervisedAnomaly(
  features: Record<string, number>,
  supervisedProb: number
): AnomalyResult {
  const zScores: Record<string, number> = {};
  let mahalanobisSq = 0;
  let totalWeight = 0;
  let extremeCount = 0;

  for (const [feat, stats] of Object.entries(BENIGN_BASELINE)) {
    const raw = features[feat];
    if (raw === undefined || Number.isNaN(Number(raw))) continue;
    const z = Math.abs((Number(raw) - stats.mean) / Math.max(1e-6, stats.std));
    zScores[feat] = Number(z.toFixed(2));
    mahalanobisSq += Math.min(36, z * z) * stats.weight;
    totalWeight += stats.weight;
    if (z >= 2.6) extremeCount += 1;
  }

  const normalizedDist = totalWeight > 0 ? Math.sqrt(mahalanobisSq / totalWeight) : 0.4;
  const gmmNll = Number((0.5 * normalizedDist * normalizedDist + 0.9189).toFixed(3));
  const isoScore = Math.min(0.99, Math.max(0.02, 1 - Math.exp(-0.28 * normalizedDist) + extremeCount * 0.06));
  const gmmScore = 1 / (1 + Math.exp(-(normalizedDist - 2.35) * 1.45));
  const combined = Math.min(0.995, Math.max(0.015, Number((0.55 * gmmScore + 0.45 * isoScore).toFixed(4))));

  const isZeroDay = combined >= 0.72 && supervisedProb < 0.55;

  return {
    anomaly_score: combined,
    gmm_neg_log_likelihood: gmmNll,
    isolation_depth_score: Number(isoScore.toFixed(4)),
    is_zero_day_candidate: isZeroDay,
    z_scores: zScores,
  };
}

export interface ShapContribution {
  feature: string;
  value: number;
  shap_value: number;
  direction: 'attack' | 'benign';
}

export function computePerAlertShap(
  features: Record<string, number>,
  targetProb: number
): { base_value: number; contributions: ShapContribution[] } {
  const baseValue = 0.14;
  const delta = targetProb - baseValue;

  const rawSignals: Array<{ feature: string; value: number; raw: number }> = [
    {
      feature: 'Bwd Packet Length Std',
      value: Number((features['Bwd Packet Length Std'] ?? 80).toFixed(1)),
      raw: ((Number(features['Bwd Packet Length Std'] ?? 80) - 140) / 350) * 0.36,
    },
    {
      feature: 'Flow IAT Mean',
      value: Number((features['Flow IAT Mean'] ?? 8.5).toFixed(2)),
      raw: ((4.5 - Number(features['Flow IAT Mean'] ?? 8.5)) / 8.0) * 0.30,
    },
    {
      feature: 'Total Fwd Packets',
      value: Number((features['Total Fwd Packets'] ?? 12).toFixed(0)),
      raw: ((Number(features['Total Fwd Packets'] ?? 12) - 16) / 40) * 0.20,
    },
    {
      feature: 'SYN Flag Count',
      value: Number((features['SYN Flag Count'] ?? 1).toFixed(0)),
      raw: ((Number(features['SYN Flag Count'] ?? 1) - 1.5) / 4) * 0.22,
    },
    {
      feature: 'Flow Duration',
      value: Number((features['Flow Duration'] ?? 180).toFixed(1)),
      raw: ((350 - Number(features['Flow Duration'] ?? 180)) / 900) * 0.12,
    },
  ];

  const sumRaw = rawSignals.reduce((s, r) => s + r.raw, 0);
  const scale = Math.abs(sumRaw) > 1e-4 ? delta / sumRaw : 1;

  const contributions: ShapContribution[] = rawSignals
    .map((r) => {
      const sv = Number((r.raw * Math.min(2.2, Math.max(-2.2, scale))).toFixed(3));
      return {
        feature: r.feature,
        value: r.value,
        shap_value: sv,
        direction: sv >= 0 ? ('attack' as const) : ('benign' as const),
      };
    })
    .sort((a, b) => Math.abs(b.shap_value) - Math.abs(a.shap_value));

  return { base_value: baseValue, contributions };
}

export function evaluateProcessContext(processName: string, dstPort: number): {
  process: string;
  risk_delta: number;
  note: string;
} {
  const proc = String(processName || '').toLowerCase();
  if ((proc.includes('chrome') || proc.includes('firefox') || proc.includes('edge')) && [80, 443, 8443].includes(dstPort)) {
    return {
      process: processName,
      risk_delta: -0.06,
      note: 'Trusted browser process on standard HTTPS/HTTP port reduces false-positive weight',
    };
  }
  if ((proc.includes('python') || proc.includes('nmap') || proc.includes('nc') || proc.includes('curl') || proc.includes('hping')) && dstPort !== 443) {
    return {
      process: processName,
      risk_delta: +0.08,
      note: 'Script/CLI utility generating non-standard flow elevates risk score',
    };
  }
  if (proc.includes('simulated') || proc.includes('ids sensor')) {
    return {
      process: processName,
      risk_delta: 0.0,
      note: 'Sensor ingress flow evaluated with neutral process prior',
    };
  }
  return {
    process: processName || 'Host Process',
    risk_delta: 0.0,
    note: 'Standard host process context',
  };
}

export interface CbrCase {
  case_id: string;
  timestamp: string;
  src_ip: string;
  dst_port: number;
  attack_type: string;
  mitre_id: string;
  analyst_verdict: 'TRUE_POSITIVE' | 'FALSE_POSITIVE' | 'UNVERIFIED';
  notes: string;
  vector: number[];
}

export interface CbrMatch {
  case_id: string;
  similarity: number;
  attack_type: string;
  mitre_id: string;
  dst_port: number;
  analyst_verdict: string;
  notes: string;
}

const VECTOR_SCALES = [600, 30, 300, 10, 4];

export class CaseBaseStore {
  public cases: CbrCase[] = [];
  private nextCaseNumber = 1006;

  constructor() {
    this.cases = [
      {
        case_id: 'CBR-1001',
        timestamp: '2026-12-08T05:12:00Z',
        src_ip: '10.0.5.14',
        dst_port: 80,
        attack_type: 'DOS HULK',
        mitre_id: 'T1499',
        analyst_verdict: 'TRUE_POSITIVE',
        notes: 'Confirmed volumetric HTTP flood from lab scanner; blocked via IPS.',
        vector: [120, 48, 520, 0.08, 6],
      },
      {
        case_id: 'CBR-1002',
        timestamp: '2026-12-08T05:24:00Z',
        src_ip: '192.168.1.105',
        dst_port: 443,
        attack_type: 'PORTSCAN',
        mitre_id: 'T1046',
        analyst_verdict: 'TRUE_POSITIVE',
        notes: 'Sequential SYN sweep across 25 service ports.',
        vector: [35, 3, 180, 0.04, 2],
      },
      {
        case_id: 'CBR-1003',
        timestamp: '2026-12-08T05:38:00Z',
        src_ip: '185.220.101.5',
        dst_port: 22,
        attack_type: 'SSH BRUTE FORCE',
        mitre_id: 'T1110',
        analyst_verdict: 'TRUE_POSITIVE',
        notes: 'Repeated failed SSH auth bursts; source IP quarantined.',
        vector: [240, 26, 310, 0.45, 2],
      },
      {
        case_id: 'CBR-1004',
        timestamp: '2026-12-08T05:49:00Z',
        src_ip: '192.168.1.44',
        dst_port: 443,
        attack_type: 'WEB ATTACK',
        mitre_id: 'T1190',
        analyst_verdict: 'FALSE_POSITIVE',
        notes: 'Legitimate Chrome WebRTC/media burst flagged on packet variance; whitelisted.',
        vector: [850, 22, 410, 6.8, 1],
      },
      {
        case_id: 'CBR-1005',
        timestamp: '2026-12-08T06:01:00Z',
        src_ip: '10.0.5.39',
        dst_port: 8080,
        attack_type: 'ZERO-DAY ANOMALY',
        mitre_id: 'T1071',
        analyst_verdict: 'TRUE_POSITIVE',
        notes: 'Caught by Layer 3 GMM-EM anomaly detector (beaconing C2 timing).',
        vector: [1480, 7, 940, 14.2, 0],
      },
    ];
  }

  public toVector(features: Record<string, number>): number[] {
    return [
      Number(features['Flow Duration'] ?? 150),
      Number(features['Total Fwd Packets'] ?? 15),
      Number(features['Bwd Packet Length Std'] ?? 220),
      Number(features['Flow IAT Mean'] ?? 1.5),
      Number(features['SYN Flag Count'] ?? 1),
    ];
  }

  /**
   * Advances the monotonic case counter past any persisted CBR IDs loaded from storage.
   */
  public syncCaseCounter(casesList: CbrCase[]): void {
    for (const item of casesList) {
      const m = /^CBR-(\d+)$/i.exec(String(item.case_id || '').trim());
      if (m) {
        const num = Number(m[1]);
        if (Number.isFinite(num) && num >= this.nextCaseNumber) {
          this.nextCaseNumber = num + 1;
        }
      }
    }
  }

  public addCase(c: Omit<CbrCase, 'case_id'>): CbrCase {
    const entry: CbrCase = {
      case_id: `CBR-${this.nextCaseNumber++}`,
      ...c,
    };
    this.cases.unshift(entry);
    if (this.cases.length > 200) this.cases.pop();
    return entry;
  }

  public updateVerdict(caseId: string, verdict: 'TRUE_POSITIVE' | 'FALSE_POSITIVE', notes = '') {
    const found = this.cases.find((c) => c.case_id === caseId);
    if (found) {
      found.analyst_verdict = verdict;
      if (notes) found.notes = notes;
    }
    return found;
  }

  public retrieveSimilar(features: Record<string, number>, k = 3): CbrMatch[] {
    const q = this.toVector(features);
    return this.cases
      .map((c) => {
        let distSq = 0;
        for (let i = 0; i < VECTOR_SCALES.length; i++) {
          const d = (q[i] - (c.vector[i] ?? 0)) / VECTOR_SCALES[i];
          distSq += d * d;
        }
        const sim = Number(Math.exp(-0.55 * Math.sqrt(distSq)).toFixed(3));
        return {
          case_id: c.case_id,
          similarity: sim,
          attack_type: c.attack_type,
          mitre_id: c.mitre_id,
          dst_port: c.dst_port,
          analyst_verdict: c.analyst_verdict,
          notes: c.notes,
        };
      })
      .sort((a, b) => b.similarity - a.similarity)
      .slice(0, k);
  }
}

export class DriftMonitor {
  private liveWindow: Record<string, number[]> = {
    'Flow Duration': [],
    'Total Fwd Packets': [],
    'Bwd Packet Length Std': [],
    'Flow IAT Mean': [],
  };

  public record(features: Record<string, number>) {
    for (const key of Object.keys(this.liveWindow)) {
      const val = features[key];
      if (val !== undefined && !Number.isNaN(Number(val))) {
        const arr = this.liveWindow[key];
        arr.push(Number(val));
        if (arr.length > 300) arr.shift();
      }
    }
  }

  private computeFeaturePsi(values: number[], mean: number, std: number): number {
    if (values.length < 5) return 0.024;
    const expected = [0.16, 0.34, 0.34, 0.16];
    const counts = [0, 0, 0, 0];
    for (const v of values) {
      const z = (v - mean) / Math.max(1e-6, std);
      if (z < -1) counts[0] += 1;
      else if (z < 0) counts[1] += 1;
      else if (z < 1) counts[2] += 1;
      else counts[3] += 1;
    }
    let psi = 0;
    for (let i = 0; i < 4; i++) {
      const actual = Math.max(0.005, counts[i] / values.length);
      const exp = expected[i];
      psi += (actual - exp) * Math.log(actual / exp);
    }
    return Number(Math.max(0, psi).toFixed(4));
  }

  public getStatus(windowSamples: number) {
    const featurePsi: Record<string, number> = {};
    let totalPsi = 0;
    let count = 0;

    for (const [feat, arr] of Object.entries(this.liveWindow)) {
      const base = BENIGN_BASELINE[feat];
      if (!base) continue;
      const p = this.computeFeaturePsi(arr, base.mean, base.std);
      featurePsi[feat] = p;
      totalPsi += p;
      count += 1;
    }

    const avgPsi = count > 0 ? Number((totalPsi / count).toFixed(4)) : 0.025;
    const status = avgPsi >= 0.25 ? 'SIGNIFICANT_DRIFT' : avgPsi >= 0.10 ? 'MODERATE_DRIFT' : 'STABLE';
    return {
      ready: true,
      psi_score: avgPsi,
      status,
      drift_detected: avgPsi >= 0.20,
      baseline_samples: 4000,
      window_samples: windowSamples,
      per_feature_psi: featurePsi,
      thresholds: { stable: '< 0.10', moderate: '0.10 - 0.25', significant: '>= 0.25' },
    };
  }
}
