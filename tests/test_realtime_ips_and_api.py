import json
import os
import struct
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

from backend.backend import NIDSAPIHandler, ThreadedHTTPServer
from src.engine.alert_manager import AlertManager
from src.engine.firewall_manager import FirewallManager
from src.engine.live_engine import LiveCaptureEngine
from src.engine.pcap_exporter import build_flow_pcap
from src.engine.siem_forwarder import SIEMForwarder
from src.predictor import Predictor


class TestRealtimeIPSAndAPI(unittest.TestCase):
    def test_firewall_manager_validation_and_persistence(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            fw = FirewallManager(log_dir=tmpdir)
            with self.assertRaises(ValueError):
                fw.block_ip("127.0.0.1", dry_run=True)
            with self.assertRaises(ValueError):
                fw.block_ip("not-an-ip", dry_run=True)

            res = fw.block_ip("203.0.113.45", reason="Unit test", dry_run=True)
            self.assertEqual(res["ip"], "203.0.113.45")
            self.assertTrue(fw.is_blocked("203.0.113.45"))

            # Reload from disk
            fw2 = FirewallManager(log_dir=tmpdir)
            self.assertTrue(fw2.is_blocked("203.0.113.45"))

            bulk = fw2.bulk_block(["198.51.100.10", "127.0.0.1"], dry_run=True)
            self.assertEqual(bulk["blocked_count"], 1)
            self.assertEqual(len(bulk["skipped"]), 1)

            unb = fw2.unblock_ip("203.0.113.45", dry_run=True)
            self.assertTrue(unb["unblocked"])
            self.assertFalse(fw2.is_blocked("203.0.113.45"))

    def test_alert_manager_whitelist_and_callback(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            triggered = []
            mgr = AlertManager(log_dir=tmpdir, on_alert=lambda a: triggered.append(a))
            mgr.add_whitelist("10.10.10.10")
            self.assertTrue(mgr.is_whitelisted("10.10.10.10"))

            pred = {"label": "ATTACK", "probability": 0.99, "prediction": 1}
            res1 = mgr.process_prediction(pred, {"src_ip": "10.10.10.10", "dst_ip": "10.0.0.1", "dst_port": 80})
            self.assertIsNone(res1)
            self.assertEqual(len(triggered), 0)

            res2 = mgr.process_prediction(pred, {"src_ip": "198.51.100.77", "dst_ip": "10.0.0.1", "dst_port": 80})
            self.assertIsNotNone(res2)
            self.assertEqual(len(triggered), 1)

    def test_siem_forwarder_settings_persistence(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            siem = SIEMForwarder(log_dir=tmpdir)
            updated = siem.update_settings({
                "webhook_url": "https://example.com/hook",
                "auto_block_enabled": True,
                "auto_block_threshold": 0.95,
            })
            self.assertTrue(updated["auto_block_enabled"])
            siem2 = SIEMForwarder(log_dir=tmpdir)
            self.assertEqual(siem2.get_settings()["webhook_url"], "https://example.com/hook")
            self.assertAlmostEqual(siem2.get_settings()["auto_block_threshold"], 0.95)

    def test_pcap_exporter_valid_libpcap_header(self):
        tcp_pcap = build_flow_pcap("192.168.1.50", "10.0.0.5", 51234, 443, "TCP", "ATTACK", packet_count=2)
        magic, v_maj, v_min, _, _, snaplen, linktype = struct.unpack("<IHHIIII", tcp_pcap[:24])
        self.assertEqual(magic, 0xA1B2C3D4)
        self.assertEqual((v_maj, v_min), (2, 4))
        self.assertEqual(linktype, 1)
        self.assertGreater(len(tcp_pcap), 80)

        udp_pcap = build_flow_pcap("192.168.1.50", "8.8.8.8", 51234, 53, "UDP", "BENIGN", packet_count=1)
        self.assertGreater(len(udp_pcap), 60)

    def test_live_engine_record_prediction(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            pred = Predictor()
            mgr = AlertManager(log_dir=tmpdir)
            engine = LiveCaptureEngine(pred, mgr)
            rec = engine.record_prediction(
                {"Flow Duration": 1000.0, "Destination Port": 443.0},
                {"src_ip": "192.168.1.25", "dst_ip": "10.0.0.1", "src_port": 50000, "dst_port": 443, "protocol": 6},
                duration_ms=1.0,
            )
            self.assertIsNotNone(rec)
            self.assertIn(rec["label"], ("NORMAL", "ATTACK"))
            self.assertEqual(len(engine.get_recent_flows(10)), 1)
            self.assertEqual(engine.get_status()["buffered_flows"], 1)

    def test_backend_http_endpoints(self):
        NIDSAPIHandler.initialize_engine(start_capture=False)
        server = ThreadedHTTPServer(("127.0.0.1", 0), NIDSAPIHandler)
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        base = f"http://127.0.0.1:{port}"
        try:
            # 1. GET /health
            with urllib.request.urlopen(f"{base}/health", timeout=3) as resp:
                self.assertEqual(resp.status, 200)
                health = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(health["status"], "healthy")

            # 2. POST /predict & GET /api/flows/recent
            req = urllib.request.Request(
                f"{base}/predict",
                data=json.dumps({
                    "features": {"Flow Duration": 1000.0, "Destination Port": 80.0},
                    "flow_info": {"src_ip": "192.168.1.88", "dst_ip": "10.0.0.2", "src_port": 5555, "dst_port": 80, "protocol": 6},
                }).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=3) as resp:
                self.assertEqual(resp.status, 200)
                pred_data = json.loads(resp.read().decode("utf-8"))
                self.assertIn("label", pred_data)

            with urllib.request.urlopen(f"{base}/api/flows/recent?limit=5", timeout=3) as resp:
                self.assertEqual(resp.status, 200)
                flows_data = json.loads(resp.read().decode("utf-8"))
                self.assertGreaterEqual(flows_data["count"], 1)

            # 3. GET /api/pcap/export
            with urllib.request.urlopen(f"{base}/api/pcap/export?src_ip=192.168.1.88&dst_port=80", timeout=3) as resp:
                self.assertEqual(resp.status, 200)
                raw = resp.read()
                self.assertEqual(struct.unpack("<I", raw[:4])[0], 0xA1B2C3D4)

            # 4. POST /api/firewall/block without token returns 401; with token & loopback returns 400
            req_fw_unauth = urllib.request.Request(
                f"{base}/api/firewall/block",
                data=json.dumps({"ip": "127.0.0.1"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx_unauth:
                urllib.request.urlopen(req_fw_unauth, timeout=3)
            self.assertEqual(ctx_unauth.exception.code, 401)

            with urllib.request.urlopen(f"{base}/api/auth/token", timeout=3) as resp:
                token = json.loads(resp.read().decode("utf-8"))["token"]

            req_fw = urllib.request.Request(
                f"{base}/api/firewall/block",
                data=json.dumps({"ip": "127.0.0.1"}).encode("utf-8"),
                headers={"Content-Type": "application/json", "X-AEGIS-Token": token},
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(req_fw, timeout=3)
            self.assertEqual(ctx.exception.code, 400)

            # 5. GET /api/settings
            with urllib.request.urlopen(f"{base}/api/settings", timeout=3) as resp:
                self.assertEqual(resp.status, 200)
                cfg = json.loads(resp.read().decode("utf-8"))
                self.assertIn("auto_block_threshold", cfg)

            # 6. POST /api/probe validation (400 on missing ip, 403 on SSRF loopback without allow_local)
            req_probe = urllib.request.Request(
                f"{base}/api/probe",
                data=json.dumps({}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx2:
                urllib.request.urlopen(req_probe, timeout=3)
            self.assertEqual(ctx2.exception.code, 400)

            with self.assertRaises(urllib.error.HTTPError) as ctx_ssrf:
                urllib.request.urlopen(f"{base}/api/probe?ip=169.254.169.254&port=80", timeout=3)
            self.assertEqual(ctx_ssrf.exception.code, 403)

            # 7. GET /api/probe & GET /api/proxy against live local server port (with allow_local=1)
            with urllib.request.urlopen(f"{base}/api/probe?ip=127.0.0.1&port={port}&allow_local=1", timeout=3) as resp:
                self.assertEqual(resp.status, 200)
                probe_data = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(probe_data["tcp_open"])
                self.assertIsNotNone(probe_data.get("http"))

            with urllib.request.urlopen(f"{base}/api/proxy?ip=127.0.0.1&port={port}&scheme=http&allow_local=1", timeout=3) as resp:
                self.assertEqual(resp.status, 200)
                proxy_body = resp.read()
                self.assertGreater(len(proxy_body), 10)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
