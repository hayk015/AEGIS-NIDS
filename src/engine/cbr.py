"""
Case-Based Reasoning (CBR) Engine for AEGIS-NIDS (v2).
Stores past alert feature signatures and retrieves the top-k most similar historical cases
with their analyst verdicts (TRUE_POSITIVE / FALSE_POSITIVE).
"""
import json
import os
import threading
import time
import numpy as np


class CaseBase:
    """Persistent nearest-neighbor case memory for SOC alerts."""

    def __init__(self, log_dir=None, max_cases=300):
        if log_dir is None:
            cur = os.path.dirname(os.path.abspath(__file__))
            while cur and cur != os.path.dirname(cur):
                if os.path.exists(os.path.join(cur, "models", "scaler.pkl")) or os.path.exists(os.path.join(cur, "requirements.txt")):
                    break
                cur = os.path.dirname(cur)
            log_dir = os.path.join(cur, "logs")
        self.log_dir = log_dir
        os.makedirs(self.log_dir, exist_ok=True)
        self.cases_file = os.path.join(self.log_dir, "cases.json")
        self.max_cases = max_cases
        self._lock = threading.Lock()
        self.cases = self._load()

    def _load(self):
        if os.path.exists(self.cases_file):
            try:
                with open(self.cases_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    if isinstance(data, list):
                        return data
            except Exception:
                pass
        return []

    def _save(self):
        try:
            with open(self.cases_file, "w", encoding="utf-8") as f:
                json.dump(self.cases[:self.max_cases], f, indent=2)
        except Exception:
            pass

    def add_case(self, case_id: str, vector: list, label: str, src_ip: str, dst_port: int, mitre_id: str = "", analyst_verdict: str = "UNREVIEWED"):
        entry = {
            "case_id": case_id,
            "timestamp": time.time(),
            "vector": [round(float(x), 4) for x in vector],
            "label": label,
            "src_ip": src_ip,
            "dst_port": int(dst_port or 0),
            "mitre_id": mitre_id,
            "analyst_verdict": analyst_verdict,
        }
        with self._lock:
            self.cases.insert(0, entry)
            self.cases = self.cases[:self.max_cases]
            self._save()
        return entry

    def update_verdict(self, case_id: str, analyst_verdict: str):
        with self._lock:
            for c in self.cases:
                if c.get("case_id") == case_id:
                    c["analyst_verdict"] = analyst_verdict
                    self._save()
                    return c
        return None

    def retrieve_similar(self, query_vector: list, k: int = 3) -> list:
        q = np.asarray(query_vector, dtype=np.float32)
        q_norm = float(np.linalg.norm(q)) + 1e-8
        with self._lock:
            snapshot = list(self.cases)

        scored = []
        for c in snapshot:
            v = np.asarray(c.get("vector", []), dtype=np.float32)
            if v.shape != q.shape:
                continue
            sim = float(np.dot(q, v) / (q_norm * (float(np.linalg.norm(v)) + 1e-8)))
            scored.append({
                "case_id": c["case_id"],
                "similarity": round(max(0.0, sim), 4),
                "label": c["label"],
                "src_ip": c["src_ip"],
                "dst_port": c["dst_port"],
                "mitre_id": c.get("mitre_id", ""),
                "analyst_verdict": c.get("analyst_verdict", "UNREVIEWED"),
            })
        scored.sort(key=lambda x: x["similarity"], reverse=True)
        return scored[:k]
