import tempfile
import time
import unittest
import numpy as np

from src.pipeline.flow_builder import FlowBuilder
from src.engine.auth import AuthManager, validate_probe_target
from src.engine.firewall_manager import FirewallManager
from src.engine.rules import evaluate_rules, export_suricata_rules
from src.engine.mitre import map_to_mitre
from src.engine.anomaly import UnsupervisedAnomalyDetector
from src.engine.cbr import CaseBase
from src.engine.drift import DriftMonitor, FeedbackStore


class TestV2Architecture(unittest.TestCase):
    def test_flow_builder_swapped_ports_and_active_timeout(self):
        fb = FlowBuilder(time_window=5.0, active_timeout=10.0)
        k1, _ = fb._get_flow_key({"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "src_port": 5000, "dst_port": 80, "protocol": 6})
        k2, _ = fb._get_flow_key({"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "src_port": 80, "dst_port": 5000, "protocol": 6})
        self.assertNotEqual(k1, k2, "Swapped ports on same IP pair must produce distinct canonical keys")

        # Active timeout test
        fb.add_packet({"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "src_port": 1234, "dst_port": 443, "protocol": 6, "timestamp": 100.0})
        fb.add_packet({"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "src_port": 1234, "dst_port": 443, "protocol": 6, "timestamp": 112.0})
        expired = fb.get_expired_flows(current_time=112.5)
        self.assertEqual(len(expired), 1)

    def test_ssrf_guard_and_auth_token(self):
        with self.assertRaises(ValueError):
            validate_probe_target("169.254.169.254", allow_local=True)
        with self.assertRaises(ValueError):
            validate_probe_target("127.0.0.1", allow_local=False)
        self.assertEqual(validate_probe_target("127.0.0.1", allow_local=True), "127.0.0.1")

        with tempfile.TemporaryDirectory() as tmpdir:
            auth = AuthManager(log_dir=tmpdir)
            self.assertTrue(auth.is_authorized({"X-AEGIS-Token": auth.token}))
            self.assertFalse(auth.is_authorized({"X-AEGIS-Token": "wrong-token"}))

    def test_firewall_ttl_and_whitelist_guard(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            fw = FirewallManager(log_dir=tmpdir)
            with self.assertRaises(ValueError):
                fw.block_ip("198.51.100.5", dry_run=True, whitelist_ips={"198.51.100.5"})

            res = fw.block_ip("198.51.100.9", dry_run=True, direction="both", ttl_seconds=1)
            self.assertEqual(res["direction"], "both")
            self.assertTrue(fw.is_blocked("198.51.100.9"))
            time.sleep(1.1)
            self.assertFalse(fw.is_blocked("198.51.100.9"))

    def test_rules_mitre_anomaly_cbr_and_drift(self):
        rule_res = evaluate_rules({"SYN Flag Count": 10, "Flow Packets/s": 3000}, {"dst_port": 80})
        self.assertTrue(rule_res["matched"])
        self.assertIn("alert tcp", export_suricata_rules())

        mitre = map_to_mitre("portscan")
        self.assertEqual(mitre["technique_id"], "T1046")

        rng = np.random.default_rng(42)
        X_benign = rng.normal(0.0, 0.5, size=(200, 10)).astype(np.float32)
        det = UnsupervisedAnomalyDetector()
        self.assertTrue(det.fit(X_benign))
        anom = det.score(np.ones(10, dtype=np.float32) * 8.0)
        self.assertTrue(anom["is_anomaly"])

        drift = DriftMonitor(baseline_vectors=X_benign)
        for _ in range(200):
            drift.record_vector(rng.normal(0.0, 0.5, size=10))
        self.assertEqual(drift.get_drift_status()["status"], "STABLE")

        with tempfile.TemporaryDirectory() as tmpdir:
            cb = CaseBase(log_dir=tmpdir)
            cb.add_case("c1", [1.0, 0.0, 0.0], "ATTACK", "10.0.5.9", 80, "T1499", "TRUE_POSITIVE")
            sim = cb.retrieve_similar([0.9, 0.1, 0.0], k=1)
            self.assertEqual(sim[0]["case_id"], "c1")

            fb_store = FeedbackStore(log_dir=tmpdir)
            fb_res = fb_store.record_feedback("c1", "10.0.5.9", 80, "ATTACK", "TRUE_POSITIVE")
            self.assertEqual(fb_res["analyst_verdict"], "TRUE_POSITIVE")


if __name__ == "__main__":
    unittest.main()
