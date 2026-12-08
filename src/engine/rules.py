"""
Layer 1 Signature & Extracted Tree-Rule Engine for AEGIS-NIDS (v2).
Provides fast deterministic threshold rules and Suricata-compatible rule export.
"""


RULES = [
    {
        "id": "AEGIS-R001",
        "name": "High-Rate SYN Flood",
        "attack_type": "dos",
        "mitre_id": "T1499",
        "severity": "CRITICAL",
        "condition": lambda f, info: float(f.get("SYN Flag Count", 0) or 0) >= 5 and float(f.get("Flow Packets/s", 0) or 0) >= 1000,
        "suricata": 'alert tcp any any -> any any (msg:"AEGIS High-Rate SYN Flood"; flags:S; threshold:type both, track by_src, count 20, seconds 1; classtype:attempted-dos; sid:9000001; rev:1;)',
    },
    {
        "id": "AEGIS-R002",
        "name": "Rapid Micro-IAT Port Scan",
        "attack_type": "portscan",
        "mitre_id": "T1046",
        "severity": "HIGH",
        "condition": lambda f, info: float(f.get("Flow IAT Mean", 999999) or 999999) <= 50.0 and float(f.get("Total Fwd Packets", 0) or 0) <= 4 and float(f.get("Flow Duration", 999999) or 999999) <= 2000.0 and float(f.get("Flow Packets/s", 0) or 0) >= 500,
        "suricata": 'alert tcp any any -> any any (msg:"AEGIS Rapid Port Scan"; flags:S; detection_filter:track by_src, count 15, seconds 2; classtype:attempted-recon; sid:9000002; rev:1;)',
    },
    {
        "id": "AEGIS-R003",
        "name": "SSH/FTP Credential Brute Force Burst",
        "attack_type": "bruteforce",
        "mitre_id": "T1110",
        "severity": "HIGH",
        "condition": lambda f, info: int((info or {}).get("dst_port", 0) or 0) in (21, 22) and float(f.get("Total Fwd Packets", 0) or 0) >= 15 and float(f.get("PSH Flag Count", 0) or 0) >= 4,
        "suricata": 'alert tcp any any -> any [21,22] (msg:"AEGIS SSH/FTP Brute Force"; flow:to_server,established; threshold:type threshold, track by_src, count 10, seconds 10; classtype:attempted-user; sid:9000003; rev:1;)',
    },
    {
        "id": "AEGIS-R004",
        "name": "Asymmetric Payload Exfiltration / Web Exploit",
        "attack_type": "webattack",
        "mitre_id": "T1190",
        "severity": "MEDIUM",
        "condition": lambda f, info: float(f.get("Bwd Packet Length Std", 0) or 0) >= 800.0 and float(f.get("Packet Length Variance", 0) or 0) >= 500000.0,
        "suricata": 'alert tcp any any -> any [80,443,8080] (msg:"AEGIS Asymmetric Web Payload"; flow:established; byte_test:2,>,800,0; classtype:web-application-attack; sid:9000004; rev:1;)',
    },
]


def evaluate_rules(features: dict, flow_info: dict = None) -> dict:
    """Evaluates Layer 1 deterministic rules against a flow feature dictionary."""
    matched = []
    for rule in RULES:
        try:
            if rule["condition"](features or {}, flow_info or {}):
                matched.append({
                    "id": rule["id"],
                    "name": rule["name"],
                    "attack_type": rule["attack_type"],
                    "mitre_id": rule["mitre_id"],
                    "severity": rule["severity"],
                })
        except Exception:
            continue

    return {
        "matched": len(matched) > 0,
        "rules": matched,
        "rule_score": 1.0 if matched else 0.0,
    }


def export_suricata_rules() -> str:
    """Exports all deterministic rules in Suricata-compatible format."""
    return "\n".join(r["suricata"] for r in RULES)
