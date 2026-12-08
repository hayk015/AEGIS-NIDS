"""
End-to-end integration tests for the NIDS pipeline:
Packet -> FlowBuilder -> FeatureExtractor -> Predictor -> AlertManager
"""
import unittest
from src.flow_builder import FlowBuilder
from src.feature_extractor import FeatureExtractor
from src.predictor import Predictor
from src.alert_manager import AlertManager
from src.traffic_simulator import TrafficSimulator

class TestEndToEndPipeline(unittest.TestCase):
    
    def setUp(self):
        self.flow_builder = FlowBuilder(time_window=0.0)
        self.extractor = FeatureExtractor()
        self.predictor = Predictor()
        self.alert_mgr = AlertManager()
        self.simulator = TrafficSimulator()

    def test_benign_traffic_lifecycle(self):
        # 1. Generate packets
        packets = self.simulator.generate_benign_packets(count=5)
        
        # 2. Add to flow builder
        for pkt in packets:
            self.flow_builder.add_packet(pkt)
            
        # 3. Flush flows
        flows = self.flow_builder.flush_all()
        self.assertGreater(len(flows), 0)
        
        # 4. Extract features & predict
        for flow in flows:
            feats = self.extractor.extract_features(flow)
            pred = self.predictor.predict(feats, is_scaled=False)
            
            flow_info = {
                'src_ip': flow.tuple_key[0],
                'dst_ip': flow.tuple_key[1],
                'src_port': flow.tuple_key[2],
                'dst_port': flow.tuple_key[3],
                'protocol': flow.tuple_key[4]
            }
            alert = self.alert_mgr.process_prediction(pred, flow_info)
            self.assertIn(pred['label'], ['NORMAL', 'ATTACK'])

    def test_predictor_latency_benchmark(self):
        dummy_sample = {col: 10.0 for col in self.predictor.feature_columns}
        latencies = []
        for _ in range(50):
            res = self.predictor.predict(dummy_sample, is_scaled=False)
            latencies.append(res['processing_time_ms'])
            
        avg_latency = sum(latencies) / len(latencies)
        # Latency should comfortably be under 50ms per flow for real-time viability
        self.assertLess(avg_latency, 50.0, f"Average latency too high: {avg_latency:.2f}ms")

if __name__ == "__main__":
    unittest.main()
