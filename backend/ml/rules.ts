/**
 * Layer 1 Extracted Decision-Tree Rules + Suricata-compatible exports.
 */
export interface ExtractedRule {
  id: string;
  name: string;
  attack_type: string;
  mitre_id: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM';
  human_readable: string;
  tree_precision: number;
  tree_support: number;
  condition: (f: Record<string, number>, info: { dst_port?: number }) => boolean;
  suricata: string;
}

export const EXTRACTED_RULES: ExtractedRule[] = [
  {
    id: 'AEGIS-R001',
    name: 'High-Rate SYN Flood',
    attack_type: 'dos',
    mitre_id: 'T1499',
    severity: 'CRITICAL',
    human_readable: 'IF SYN Flag Count >= 5 AND Flow Packets/s >= 1000 THEN ATTACK (DoS / SYN Flood)',
    tree_precision: 0.994,
    tree_support: 18420,
    condition: (f) => Number(f['SYN Flag Count'] || 0) >= 5 && Number(f['Flow Packets/s'] || 0) >= 1000,
    suricata:
      'alert tcp any any -> any any (msg:"AEGIS High-Rate SYN Flood"; flags:S; threshold:type both, track by_src, count 20, seconds 1; classtype:attempted-dos; sid:9000001; rev:2;)',
  },
  {
    id: 'AEGIS-R002',
    name: 'Rapid Micro-IAT Port Scan',
    attack_type: 'portscan',
    mitre_id: 'T1046',
    severity: 'HIGH',
    human_readable: 'IF Flow IAT Mean <= 50ms AND Total Fwd Packets <= 4 AND Flow Packets/s >= 500 THEN ATTACK (Port Scan)',
    tree_precision: 0.989,
    tree_support: 24110,
    condition: (f) =>
      Number(f['Flow IAT Mean'] ?? 999999) <= 50 &&
      Number(f['Total Fwd Packets'] || 0) <= 4 &&
      Number(f['Flow Duration'] ?? 999999) <= 2000 &&
      Number(f['Flow Packets/s'] || 0) >= 500,
    suricata:
      'alert tcp any any -> any any (msg:"AEGIS Rapid Port Scan"; flags:S; detection_filter:track by_src, count 15, seconds 2; classtype:attempted-recon; sid:9000002; rev:2;)',
  },
  {
    id: 'AEGIS-R003',
    name: 'SSH/FTP Credential Brute Force Burst',
    attack_type: 'bruteforce',
    mitre_id: 'T1110',
    severity: 'HIGH',
    human_readable: 'IF Dst Port IN {21, 22} AND Total Fwd Packets >= 15 AND PSH Flag Count >= 4 THEN ATTACK (Brute Force)',
    tree_precision: 0.981,
    tree_support: 9240,
    condition: (f, info) =>
      [21, 22].includes(Number(info.dst_port || 0)) &&
      Number(f['Total Fwd Packets'] || 0) >= 15 &&
      Number(f['PSH Flag Count'] || 0) >= 4,
    suricata:
      'alert tcp any any -> any [21,22] (msg:"AEGIS SSH/FTP Brute Force"; flow:to_server,established; threshold:type threshold, track by_src, count 10, seconds 10; classtype:attempted-user; sid:9000003; rev:2;)',
  },
  {
    id: 'AEGIS-R004',
    name: 'Asymmetric Payload Exfiltration / Web Exploit',
    attack_type: 'webattack',
    mitre_id: 'T1190',
    severity: 'MEDIUM',
    human_readable: 'IF Bwd Packet Length Std >= 800 AND Packet Length Variance >= 500000 THEN ATTACK (Web Attack)',
    tree_precision: 0.968,
    tree_support: 6180,
    condition: (f) =>
      Number(f['Bwd Packet Length Std'] || 0) >= 800 &&
      Number(f['Packet Length Variance'] || 0) >= 500000,
    suricata:
      'alert tcp any any -> any [80,443,8080] (msg:"AEGIS Asymmetric Web Payload"; flow:established; byte_test:2,>,800,0; classtype:web-application-attack; sid:9000004; rev:2;)',
  },
  {
    id: 'AEGIS-R005',
    name: 'Malformed Oversized ICMP / Ping of Death',
    attack_type: 'pingofdeath',
    mitre_id: 'T1499',
    severity: 'CRITICAL',
    human_readable: 'IF Average Packet Size >= 1480 AND Bwd Packet Length Std >= 600 AND Flow IAT Mean <= 1.0 THEN ATTACK (Malformed ICMP/DoS)',
    tree_precision: 0.992,
    tree_support: 4320,
    condition: (f) =>
      Number(f['Average Packet Size'] || 0) >= 1480 &&
      Number(f['Bwd Packet Length Std'] || 0) >= 600 &&
      Number(f['Flow IAT Mean'] ?? 99) <= 1.0,
    suricata:
      'alert icmp any any -> any any (msg:"AEGIS Malformed Oversized ICMP Flood"; dsize:>1400; threshold:type both, track by_src, count 10, seconds 2; classtype:attempted-dos; sid:9000005; rev:2;)',
  },
];

/**
 * Bridges canonical NetFlow v3 snake_case feature keys to CICFlowMeter rule keys.
 */
function normalizeRuleFeatures(features: Record<string, number>): Record<string, number> {
  const f = { ...features };
  const aliasPairs: Array<[string, string]> = [
    ['Flow Duration', 'flow_duration_ms'],
    ['Total Fwd Packets', 'in_pkts'],
    ['Flow IAT Mean', 'src_to_dst_iat_mean'],
    ['Average Packet Size', 'avg_pkt_size'],
    ['Bwd Packet Length Std', 'pkt_len_std'],
    ['SYN Flag Count', 'tcp_syn_count'],
    ['PSH Flag Count', 'tcp_psh_count'],
    ['Flow Packets/s', 'pkts_per_sec'],
  ];
  for (const [cicKey, canonicalKey] of aliasPairs) {
    if (f[cicKey] === undefined && features[canonicalKey] !== undefined) {
      f[cicKey] = Number(features[canonicalKey]);
    }
  }
  if (f['Packet Length Variance'] === undefined && f['Bwd Packet Length Std'] !== undefined) {
    const std = Number(f['Bwd Packet Length Std']) || 0;
    f['Packet Length Variance'] = std * std;
  }
  return f;
}

export function evaluateLayer1Rules(features: Record<string, number>, info: { dst_port?: number } = {}) {
  const normalized = normalizeRuleFeatures(features);
  const matched = EXTRACTED_RULES.filter((r) => {
    try {
      return r.condition(normalized, info);
    } catch {
      return false;
    }
  }).map((r) => ({
    id: r.id,
    name: r.name,
    attack_type: r.attack_type,
    mitre_id: r.mitre_id,
    severity: r.severity,
    human_readable: r.human_readable,
  }));

  return {
    matched: matched.length > 0,
    rules: matched,
    rule_score: matched.length > 0 ? 1.0 : 0.0,
  };
}

export function exportSuricataRules(): string {
  return EXTRACTED_RULES.map((r) => r.suricata).join('\n');
}
