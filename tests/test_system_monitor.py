import unittest
from src.system_monitor import (
    get_open_system_windows,
    get_active_system_ports,
    get_network_interfaces_info,
    get_scapy_wifi_interfaces
)

class TestSystemMonitor(unittest.TestCase):
    def test_open_windows_enumeration(self):
        windows = get_open_system_windows(force_refresh=True)
        self.assertIsInstance(windows, list)
        for w in windows:
            self.assertIn('pid', w)
            self.assertIn('process', w)
            self.assertIn('window_title', w)
            self.assertIn('memory_mb', w)
            self.assertIn('status', w)

    def test_active_ports_inspection(self):
        ports = get_active_system_ports(limit=50, force_refresh=True)
        self.assertIsInstance(ports, list)
        self.assertGreater(len(ports), 0, "Expected at least some active network ports or sockets")
        first = ports[0]
        self.assertIn('process', first)
        self.assertIn('local_address', first)
        self.assertIn('protocol', first)
        self.assertIn('status', first)
        self.assertIn('network_scope', first)
        self.assertIn('socket_id', first)
        self.assertIn('is_working', first)

    def test_working_only_ports_filtering(self):
        ports = get_active_system_ports(limit=50, force_refresh=True, working_only=True)
        self.assertIsInstance(ports, list)
        for p in ports:
            self.assertTrue(p['is_working'], f"Socket {p['socket_id']} should have is_working=True")

    def test_network_interfaces_detection(self):
        info = get_network_interfaces_info()
        self.assertIn('active_wifi', info)
        self.assertIn('all_interfaces', info)
        self.assertGreater(len(info['all_interfaces']), 0)
        
    def test_scapy_wifi_interfaces(self):
        ifaces = get_scapy_wifi_interfaces()
        self.assertIsInstance(ifaces, list)
        self.assertGreater(len(ifaces), 0)

if __name__ == '__main__':
    unittest.main()
