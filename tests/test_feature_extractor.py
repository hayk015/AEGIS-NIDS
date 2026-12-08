"""
Unit tests for FeatureExtractor.
"""
import unittest
from src.flow_builder import Flow
from src.feature_extractor import FeatureExtractor

class TestFeatureExtractor(unittest.TestCase):
    
    def setUp(self):
        self.extractor = FeatureExtractor()
        
    def test_feature_count_and_keys(self):
        flow = Flow(('192.168.1.1', '10.0.0.1', 5000, 80, 6))
        flow.fwd_packets.append({
            'timestamp': 1000.0,
            'length': 100,
            'protocol': 6,
            'tcp_flags': 'S'
        })
        flow.bwd_packets.append({
            'timestamp': 1000.1,
            'length': 200,
            'protocol': 6,
            'tcp_flags': 'SA'
        })
        
        feats = self.extractor.extract_features(flow)
        
        # Verify feature existence
        self.assertIn('Protocol', feats)
        self.assertEqual(feats['Protocol'], 6)
        self.assertIn('Total Fwd Packets', feats)
        self.assertEqual(feats['Total Fwd Packets'], 1)
        self.assertEqual(feats['Total Backward Packets'], 1)
        self.assertEqual(feats['Fwd Packets Length Total'], 100)
        self.assertEqual(feats['Bwd Packets Length Total'], 200)
        self.assertEqual(feats['SYN Flag Count'], 2) # both had S
        self.assertEqual(feats['ACK Flag Count'], 1) # second had A
        self.assertEqual(feats['Down/Up Ratio'], 1.0)
        self.assertGreater(feats['Flow Duration'], 0)

    def test_empty_flow_handling(self):
        flow = Flow(('1.1.1.1', '2.2.2.2', 10, 20, 6))
        feats = self.extractor.extract_features(flow)
        self.assertIsInstance(feats, dict)
        self.assertEqual(feats['Total Fwd Packets'], 0.0)

if __name__ == "__main__":
    unittest.main()
