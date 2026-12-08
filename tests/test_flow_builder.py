"""
Unit tests for FlowBuilder and Flow classes.
"""
import time
import unittest
from src.flow_builder import Flow, FlowBuilder

class TestFlowBuilder(unittest.TestCase):
    
    def setUp(self):
        self.fb = FlowBuilder(time_window=2.0)
        
    def test_flow_grouping_by_5tuple(self):
        pkt1 = {
            'timestamp': 1000.0,
            'src_ip': '192.168.1.10',
            'dst_ip': '10.0.0.1',
            'src_port': 54321,
            'dst_port': 80,
            'protocol': 6,
            'length': 60
        }
        pkt2 = {
            'timestamp': 1000.5,
            'src_ip': '10.0.0.1',
            'dst_ip': '192.168.1.10',
            'src_port': 80,
            'dst_port': 54321,
            'protocol': 6,
            'length': 120
        }
        
        self.fb.add_packet(pkt1)
        self.fb.add_packet(pkt2)
        
        # Both packets belong to the same bidirectional flow
        self.assertEqual(len(self.fb.flows), 1)
        flow = list(self.fb.flows.values())[0]
        self.assertEqual(len(flow.fwd_packets) + len(flow.bwd_packets), 2)
        
    def test_flow_expiration(self):
        pkt = {
            'timestamp': 1000.0,
            'src_ip': '1.1.1.1',
            'dst_ip': '2.2.2.2',
            'src_port': 1234,
            'dst_port': 80,
            'protocol': 6,
            'length': 50
        }
        self.fb.add_packet(pkt)
        
        # After 1 second (window is 2s), should not expire
        expired = self.fb.get_expired_flows(current_time=1001.0)
        self.assertEqual(len(expired), 0)
        self.assertEqual(len(self.fb.flows), 1)
        
        # After 3 seconds, should expire
        expired = self.fb.get_expired_flows(current_time=1003.0)
        self.assertEqual(len(expired), 1)
        self.assertEqual(len(self.fb.flows), 0)

    def test_flush_all(self):
        pkt1 = {'timestamp': 1000.0, 'src_ip': '1.1.1.1', 'dst_ip': '2.2.2.2', 'src_port': 100, 'dst_port': 80, 'protocol': 6, 'length': 50}
        pkt2 = {'timestamp': 1000.0, 'src_ip': '3.3.3.3', 'dst_ip': '4.4.4.4', 'src_port': 200, 'dst_port': 443, 'protocol': 6, 'length': 70}
        self.fb.add_packet(pkt1)
        self.fb.add_packet(pkt2)
        
        flushed = self.fb.flush_all()
        self.assertEqual(len(flushed), 2)
        self.assertEqual(len(self.fb.flows), 0)

if __name__ == "__main__":
    unittest.main()
