import time
import logging

logger = logging.getLogger(__name__)

class Flow:
    def __init__(self, tuple_key, start_time=None):
        self.tuple_key = tuple_key
        self.fwd_packets = []
        self.bwd_packets = []
        self.start_time = start_time if start_time is not None else time.time()
        self.last_time = self.start_time

class FlowBuilder:
    """Groups packets into network flows based on canonical 5-tuple."""
    def __init__(self, time_window=5.0, active_timeout=120.0):
        self.time_window = time_window
        self.active_timeout = active_timeout
        self.flows = {}
    
    def _get_flow_key(self, packet_dict):
        src_ip = str(packet_dict['src_ip'])
        dst_ip = str(packet_dict['dst_ip'])
        src_port = int(packet_dict['src_port'])
        dst_port = int(packet_dict['dst_port'])
        protocol = int(packet_dict['protocol'])
        
        a = (src_ip, src_port)
        b = (dst_ip, dst_port)
        if a <= b:
            return (src_ip, dst_ip, src_port, dst_port, protocol), True
        else:
            return (dst_ip, src_ip, dst_port, src_port, protocol), False

    def add_packet(self, packet_dict):
        """Adds a packet to its corresponding flow."""
        try:
            key, is_forward = self._get_flow_key(packet_dict)
            pkt_time = packet_dict.get('timestamp', time.time())
            
            if key not in self.flows:
                self.flows[key] = Flow(key, start_time=pkt_time)
                
            flow = self.flows[key]
            if is_forward:
                flow.fwd_packets.append(packet_dict)
            else:
                flow.bwd_packets.append(packet_dict)
                
            flow.last_time = pkt_time
            flags = str(packet_dict.get('tcp_flags') or '')
            if 'F' in flags or 'R' in flags:
                flow.closed = True
        except Exception as e:
            logger.error(f"Error adding packet to flow: {e}")

    def get_expired_flows(self, current_time=None):
        """Returns and removes flows exceeding idle window, active timeout, or TCP FIN/RST."""
        if current_time is None:
            current_time = time.time()
        expired = []
        active_flows = {}
        
        for key, flow in self.flows.items():
            idle_expired = (current_time - flow.last_time) > self.time_window
            active_expired = (current_time - flow.start_time) > self.active_timeout
            is_closed = getattr(flow, 'closed', False)
            if idle_expired or active_expired or is_closed:
                expired.append(flow)
            else:
                active_flows[key] = flow
                
        self.flows = active_flows
        return expired

    def flush_all(self):
        """Returns and clears all current flows."""
        all_flows = list(self.flows.values())
        self.flows = {}
        return all_flows
