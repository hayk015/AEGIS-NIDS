"""
MITRE ATT&CK Technique Mapper for AEGIS-NIDS (v2).
Maps detected attack categories and flow heuristics to MITRE ATT&CK tactics & techniques.
"""

MITRE_MAP = {
    "portscan": {
        "technique_id": "T1046",
        "technique_name": "Network Service Discovery",
        "tactic": "Discovery",
        "url": "https://attack.mitre.org/techniques/T1046/",
    },
    "dos": {
        "technique_id": "T1499",
        "technique_name": "Endpoint Denial of Service",
        "tactic": "Impact",
        "url": "https://attack.mitre.org/techniques/T1499/",
    },
    "ddos": {
        "technique_id": "T1498",
        "technique_name": "Network Denial of Service",
        "tactic": "Impact",
        "url": "https://attack.mitre.org/techniques/T1498/",
    },
    "bruteforce": {
        "technique_id": "T1110",
        "technique_name": "Brute Force",
        "tactic": "Credential Access",
        "url": "https://attack.mitre.org/techniques/T1110/",
    },
    "webattack": {
        "technique_id": "T1190",
        "technique_name": "Exploit Public-Facing Application",
        "tactic": "Initial Access",
        "url": "https://attack.mitre.org/techniques/T1190/",
    },
    "botnet": {
        "technique_id": "T1071",
        "technique_name": "Application Layer Protocol (C2)",
        "tactic": "Command and Control",
        "url": "https://attack.mitre.org/techniques/T1071/",
    },
    "infiltration": {
        "technique_id": "T1041",
        "technique_name": "Exfiltration Over C2 Channel",
        "tactic": "Exfiltration",
        "url": "https://attack.mitre.org/techniques/T1041/",
    },
    "anomaly": {
        "technique_id": "T1071",
        "technique_name": "Suspicious Behavioral Anomaly (Potential Zero-Day)",
        "tactic": "Command and Control",
        "url": "https://attack.mitre.org/techniques/T1071/",
    },
}


def map_to_mitre(attack_type: str = "", flow_info: dict = None, features: dict = None) -> dict:
    """Infers the closest MITRE ATT&CK technique from attack_type, port, and flow features."""
    key = str(attack_type or "").lower().strip()
    if key in MITRE_MAP:
        return dict(MITRE_MAP[key])

    flow_info = flow_info or {}
    features = features or {}
    dport = int(flow_info.get("dst_port", 0) or 0)
    syn_cnt = float(features.get("SYN Flag Count", 0) or 0)
    pkt_rate = float(features.get("Flow Packets/s", 0) or 0)

    if dport in (21, 22, 23, 3389):
        return dict(MITRE_MAP["bruteforce"])
    if syn_cnt >= 5 or pkt_rate >= 5000:
        return dict(MITRE_MAP["dos"])
    if dport in (80, 443, 8080, 8443) and float(features.get("Bwd Packet Length Std", 0) or 0) > 400:
        return dict(MITRE_MAP["webattack"])
    return dict(MITRE_MAP["portscan"])
