import threading
import logging
import time
import warnings

# Suppress cryptography finite fields deprecation warning from Scapy TLS
warnings.filterwarnings("ignore", message=".*Diffie-Hellman.*")
warnings.filterwarnings("ignore", category=DeprecationWarning)

from scapy.all import sniff, IP, TCP, UDP

logger = logging.getLogger(__name__)

class PacketCapture:
    """Live packet capture using Scapy."""
    def __init__(self, filter_str="tcp or udp"):
        self.filter_str = filter_str
        self._stop_event = threading.Event()
        self._thread = None
        self.callback = None

    def start(self, interface, callback):
        """Starts the packet capture in a background thread."""
        self.callback = callback
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._capture_loop, args=(interface,), daemon=True)
        self._thread.start()
        logger.info(f"Packet capture started on interface {interface}")

    def _capture_loop(self, interface):
        try:
            sniff(
                iface=interface, 
                filter=self.filter_str, 
                prn=self._process_packet, 
                stop_filter=lambda p: self._stop_event.is_set(), 
                store=False
            )
        except Exception as e:
            logger.error(f"Error in packet capture: {e}")

    def _process_packet(self, packet):
        if not self.callback:
            return
        
        try:
            packet_dict = {
                'timestamp': time.time(),
                'length': len(packet),
                'src_ip': None,
                'dst_ip': None,
                'src_port': None,
                'dst_port': None,
                'protocol': None,
                'tcp_flags': None
            }
            
            if IP in packet:
                packet_dict['src_ip'] = packet[IP].src
                packet_dict['dst_ip'] = packet[IP].dst
                packet_dict['protocol'] = packet[IP].proto
                
            if TCP in packet:
                packet_dict['src_port'] = packet[TCP].sport
                packet_dict['dst_port'] = packet[TCP].dport
                packet_dict['tcp_flags'] = str(packet[TCP].flags)
            elif UDP in packet:
                packet_dict['src_port'] = packet[UDP].sport
                packet_dict['dst_port'] = packet[UDP].dport
                
            if packet_dict['src_ip'] and packet_dict['dst_ip'] and packet_dict['src_port'] and packet_dict['dst_port']:
                self.callback(packet_dict)
        except Exception as e:
            logger.error(f"Error processing packet: {e}")

    def stop(self):
        """Stops the packet capture."""
        self._stop_event.set()
        if self._thread:
            self._thread.join(timeout=2.0)
        logger.info("Packet capture stopped")
