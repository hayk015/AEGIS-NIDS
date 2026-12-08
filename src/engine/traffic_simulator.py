"""
Traffic Simulation Module for NIDS.
Generates realistic benign traffic and various cyber attack patterns (Portscan, DoS, Brute Force)
to evaluate real-time flow formation, detection, and alerting.
"""
import time
import random
import logging

logger = logging.getLogger(__name__)

class TrafficSimulator:
    """Simulates realistic network traffic flows for testing and live demonstration."""
    
    def __init__(self):
        self.attack_types = ["Portscan", "DoS", "Brute Force", "DDoS"]
        self.benign_services = [
            {"service": "HTTP", "port": 80, "proto": 6},
            {"service": "HTTPS", "port": 443, "proto": 6},
            {"service": "DNS", "port": 53, "proto": 17},
            {"service": "NTP", "port": 123, "proto": 17},
        ]

    def generate_benign_packets(self, src_ip=None, dst_ip=None, count=15):
        """Generates a realistic benign network interaction (e.g., HTTP/HTTPS exchange)."""
        if src_ip is None:
            src_ip = f"192.168.1.{random.randint(10, 200)}"
        if dst_ip is None:
            dst_ip = f"10.0.0.{random.randint(1, 50)}"
            
        service = random.choice(self.benign_services)
        src_port = random.randint(1024, 65535)
        dst_port = service["port"]
        proto = service["proto"]
        
        base_time = time.time()
        packets = []
        
        # 1. Forward SYN (if TCP)
        if proto == 6:
            packets.append({
                'timestamp': base_time,
                'src_ip': src_ip, 'dst_ip': dst_ip,
                'src_port': src_port, 'dst_port': dst_port,
                'protocol': proto, 'length': 64, 'tcp_flags': 'S'
            })
            base_time += random.uniform(0.005, 0.02)
            # 2. Backward SYN-ACK
            packets.append({
                'timestamp': base_time,
                'src_ip': dst_ip, 'dst_ip': src_ip,
                'src_port': dst_port, 'dst_port': src_port,
                'protocol': proto, 'length': 64, 'tcp_flags': 'SA'
            })
            base_time += random.uniform(0.002, 0.01)
            # 3. Forward ACK
            packets.append({
                'timestamp': base_time,
                'src_ip': src_ip, 'dst_ip': dst_ip,
                'src_port': src_port, 'dst_port': dst_port,
                'protocol': proto, 'length': 54, 'tcp_flags': 'A'
            })

        # Data exchange
        for i in range(count):
            base_time += random.uniform(0.01, 0.05)
            # Client request / data
            packets.append({
                'timestamp': base_time,
                'src_ip': src_ip, 'dst_ip': dst_ip,
                'src_port': src_port, 'dst_port': dst_port,
                'protocol': proto,
                'length': random.randint(120, 1460),
                'tcp_flags': 'PA' if proto == 6 else None
            })
            # Server response
            base_time += random.uniform(0.005, 0.03)
            packets.append({
                'timestamp': base_time,
                'src_ip': dst_ip, 'dst_ip': src_ip,
                'src_port': dst_port, 'dst_port': src_port,
                'protocol': proto,
                'length': random.randint(500, 1500),
                'tcp_flags': 'A' if proto == 6 else None
            })
            
        return packets

    def generate_portscan_packets(self, attacker_ip=None, target_ip=None, num_ports=10):
        """Simulates a fast horizontal/vertical TCP port scan (SYN packets to various ports)."""
        if attacker_ip is None:
            attacker_ip = f"172.16.0.{random.randint(100, 250)}"
        if target_ip is None:
            target_ip = "192.168.1.50"
            
        base_time = time.time()
        packets = []
        target_ports = random.sample(range(20, 1000), num_ports)
        
        for port in target_ports:
            src_port = random.randint(30000, 60000)
            base_time += random.uniform(0.001, 0.008)
            # SYN probe
            packets.append({
                'timestamp': base_time,
                'src_ip': attacker_ip, 'dst_ip': target_ip,
                'src_port': src_port, 'dst_port': port,
                'protocol': 6,
                'length': 44,
                'tcp_flags': 'S'
            })
            # Most scanned ports are closed -> RST response
            base_time += random.uniform(0.001, 0.004)
            packets.append({
                'timestamp': base_time,
                'src_ip': target_ip, 'dst_ip': attacker_ip,
                'src_port': port, 'dst_port': src_port,
                'protocol': 6,
                'length': 40,
                'tcp_flags': 'R'
            })
            
        return packets

    def generate_dos_packets(self, attacker_ip=None, target_ip=None, packet_count=60):
        """Simulates a high-rate DoS / SYN flood packet storm."""
        if attacker_ip is None:
            attacker_ip = f"198.51.100.{random.randint(2, 254)}"
        if target_ip is None:
            target_ip = "192.168.1.10"
            
        target_port = 80
        base_time = time.time()
        packets = []
        
        for _ in range(packet_count):
            base_time += random.uniform(0.0001, 0.001)  # very rapid bursts
            src_port = random.randint(1024, 65535)
            packets.append({
                'timestamp': base_time,
                'src_ip': attacker_ip, 'dst_ip': target_ip,
                'src_port': src_port, 'dst_port': target_port,
                'protocol': 6,
                'length': 54,
                'tcp_flags': 'S'
            })
            
        return packets

    def generate_bruteforce_packets(self, attacker_ip=None, target_ip=None, attempts=8):
        """Simulates SSH/FTP brute force authentication attempts."""
        if attacker_ip is None:
            attacker_ip = f"203.0.113.{random.randint(5, 100)}"
        if target_ip is None:
            target_ip = "192.168.1.22"
            
        target_port = 22  # SSH
        base_time = time.time()
        packets = []
        
        for _ in range(attempts):
            src_port = random.randint(40000, 50000)
            # Handshake
            packets.append({'timestamp': base_time, 'src_ip': attacker_ip, 'dst_ip': target_ip, 'src_port': src_port, 'dst_port': target_port, 'protocol': 6, 'length': 64, 'tcp_flags': 'S'})
            base_time += 0.005
            packets.append({'timestamp': base_time, 'src_ip': target_ip, 'dst_ip': attacker_ip, 'src_port': target_port, 'dst_port': src_port, 'protocol': 6, 'length': 64, 'tcp_flags': 'SA'})
            base_time += 0.005
            # Auth payload
            packets.append({'timestamp': base_time, 'src_ip': attacker_ip, 'dst_ip': target_ip, 'src_port': src_port, 'dst_port': target_port, 'protocol': 6, 'length': 320, 'tcp_flags': 'PA'})
            base_time += 0.010
            # Disconnect / rejection
            packets.append({'timestamp': base_time, 'src_ip': target_ip, 'dst_ip': attacker_ip, 'src_port': target_port, 'dst_port': src_port, 'protocol': 6, 'length': 60, 'tcp_flags': 'FA'})
            base_time += 0.150  # wait before next try
            
        return packets
