"""
Feature Drift Monitor (PSI) & Analyst Feedback Loop for AEGIS-NIDS (v2).
Tracks Population Stability Index (PSI) on live feature distributions and logs
analyst True/False Positive feedback to logs/feedback.csv.
"""
from collections import deque
import csv
import os
import threading
import time
import numpy as np


class DriftMonitor:
    """Computes Population Stability Index (PSI) between training baseline and live flows."""

    def __init__(self, baseline_vectors: np.ndarray = None, window_size: int = 200):
        self.window_size = window_size
        self.live_buffer = deque(maxlen=window_size)
        self._lock = threading.Lock()
        self.baseline_bins = None
        self.baseline_props = None
        if baseline_vectors is not None and len(baseline_vectors) >= 50:
            self.set_baseline(baseline_vectors)

    def set_baseline(self, X_baseline: np.ndarray):
        """Precomputes 10-bin histogram on the first 5 principal features for fast PSI."""
        arr = np.asarray(X_baseline, dtype=np.float32)
        cols = min(5, arr.shape[1])
        bins_list = []
        props_list = []
        for j in range(cols):
            col_vals = arr[:, j]
            edges = np.quantile(col_vals, np.linspace(0, 1, 11))
            edges[0] = -np.inf
            edges[-1] = np.inf
            counts, _ = np.histogram(col_vals, bins=edges)
            props = np.clip(counts / max(1, len(col_vals)), 1e-4, 1.0)
            bins_list.append(edges)
            props_list.append(props)
        with self._lock:
            self.baseline_bins = bins_list
            self.baseline_props = props_list

    def record_vector(self, vec: np.ndarray):
        with self._lock:
            self.live_buffer.append(np.asarray(vec, dtype=np.float32).ravel())

    def get_drift_status(self) -> dict:
        with self._lock:
            if not self.baseline_bins or len(self.live_buffer) < 20:
                return {
                    "ready": False,
                    "samples_buffered": len(self.live_buffer),
                    "psi": 0.0,
                    "status": "COLLECTING_BASELINE",
                }
            live = np.vstack(list(self.live_buffer))
            psi_vals = []
            for j, (edges, base_p) in enumerate(zip(self.baseline_bins, self.baseline_props)):
                if j >= live.shape[1]:
                    break
                counts, _ = np.histogram(live[:, j], bins=edges)
                live_p = np.clip(counts / max(1, len(live)), 1e-4, 1.0)
                psi = float(np.sum((live_p - base_p) * np.log(live_p / base_p)))
                psi_vals.append(psi)

        avg_psi = round(float(np.mean(psi_vals)) if psi_vals else 0.0, 4)
        status = "DRIFT_DETECTED" if avg_psi >= 0.25 else ("SLIGHT_SHIFT" if avg_psi >= 0.10 else "STABLE")
        return {
            "ready": True,
            "samples_buffered": len(live),
            "psi": avg_psi,
            "status": status,
        }


class FeedbackStore:
    """Persists analyst True Positive / False Positive labels to logs/feedback.csv."""

    def __init__(self, log_dir=None):
        if log_dir is None:
            cur = os.path.dirname(os.path.abspath(__file__))
            while cur and cur != os.path.dirname(cur):
                if os.path.exists(os.path.join(cur, "models", "scaler.pkl")) or os.path.exists(os.path.join(cur, "requirements.txt")):
                    break
                cur = os.path.dirname(cur)
            log_dir = os.path.join(cur, "logs")
        self.log_dir = log_dir
        os.makedirs(self.log_dir, exist_ok=True)
        self.feedback_file = os.path.join(self.log_dir, "feedback.csv")
        self._lock = threading.Lock()

    def _ensure_header(self):
        if not os.path.exists(self.feedback_file):
            with open(self.feedback_file, "w", newline="", encoding="utf-8") as f:
                csv.writer(f).writerow(["timestamp", "case_id", "src_ip", "dst_port", "predicted_label", "analyst_verdict", "notes"])

    def record_feedback(self, case_id: str, src_ip: str, dst_port: int, predicted_label: str, analyst_verdict: str, notes: str = ""):
        verdict = str(analyst_verdict or "").upper().strip()
        if verdict not in ("TRUE_POSITIVE", "FALSE_POSITIVE"):
            raise ValueError("analyst_verdict must be TRUE_POSITIVE or FALSE_POSITIVE.")
        ts = time.time()
        with self._lock:
            self._ensure_header()
            with open(self.feedback_file, "a", newline="", encoding="utf-8") as f:
                csv.writer(f).writerow([ts, case_id, src_ip, dst_port, predicted_label, verdict, notes])
        return {"timestamp": ts, "case_id": case_id, "analyst_verdict": verdict}
