"""
Unit tests for AlertManager.
"""
import os
import shutil
import tempfile
import unittest
from src.alert_manager import AlertManager

class TestAlertManager(unittest.TestCase):
    
    def setUp(self):
        self.test_dir = tempfile.mkdtemp()
        self.alert_mgr = AlertManager(log_dir=self.test_dir)
        self.alert_mgr.rate_limit_seconds = 1.0 # short rate limit for test
        
    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_normal_traffic_no_alert(self):
        pred_res = {'prediction': 0, 'probability': 0.05, 'label': 'NORMAL'}
        flow_info = {'src_ip': '1.1.1.1', 'dst_ip': '2.2.2.2', 'dst_port': 80}
        alert = self.alert_mgr.process_prediction(pred_res, flow_info)
        self.assertIsNone(alert)
        self.assertEqual(self.alert_mgr.stats['normal_count'], 1)
        self.assertEqual(self.alert_mgr.stats['alert_count'], 0)

    def test_attack_alert_generated_and_logged(self):
        pred_res = {'prediction': 1, 'probability': 0.98, 'label': 'ATTACK'}
        flow_info = {'src_ip': '10.0.0.99', 'dst_ip': '192.168.1.1', 'dst_port': 22}
        alert = self.alert_mgr.process_prediction(pred_res, flow_info)
        
        self.assertIsNotNone(alert)
        self.assertEqual(alert['src_ip'], '10.0.0.99')
        self.assertEqual(alert['label'], 'ATTACK')
        self.assertEqual(self.alert_mgr.stats['attack_count'], 1)
        self.assertEqual(self.alert_mgr.stats['alert_count'], 1)
        
        # Verify CSV log file exists and contains row
        self.assertTrue(os.path.exists(self.alert_mgr.alert_file))
        with open(self.alert_mgr.alert_file, 'r') as f:
            content = f.read()
            self.assertIn('10.0.0.99', content)

    def test_rate_limiting(self):
        pred_res = {'prediction': 1, 'probability': 0.99, 'label': 'ATTACK'}
        flow_info = {'src_ip': '10.0.0.50', 'dst_ip': '192.168.1.1', 'dst_port': 80}
        
        # First alert allowed
        alert1 = self.alert_mgr.process_prediction(pred_res, flow_info)
        self.assertIsNotNone(alert1)
        
        # Immediate second alert from same IP should be suppressed
        alert2 = self.alert_mgr.process_prediction(pred_res, flow_info)
        self.assertIsNone(alert2)
        self.assertEqual(self.alert_mgr.stats['alert_count'], 1)
        self.assertEqual(self.alert_mgr.stats['attack_count'], 2)

if __name__ == "__main__":
    unittest.main()
