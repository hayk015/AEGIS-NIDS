import os
import json
import time
import csv
import logging
import threading

logger = logging.getLogger(__name__)

class AlertManager:
    """Manages alerts, IP whitelisting, and aggregations for the NIDS."""
    def __init__(self, log_dir=None, on_alert=None):
        if log_dir is None:
            cur = os.path.dirname(os.path.abspath(__file__))
            while cur and cur != os.path.dirname(cur):
                if os.path.exists(os.path.join(cur, "models", "scaler.pkl")) or os.path.exists(os.path.join(cur, "requirements.txt")):
                    break
                cur = os.path.dirname(cur)
            self.log_dir = os.path.join(cur, "logs")
        else:
            self.log_dir = log_dir
        self.alert_file = os.path.join(self.log_dir, "alerts.csv")
        self.whitelist_file = os.path.join(self.log_dir, "whitelist.json")
        self.recent_alerts = []
        self.alert_history = {}
        self.rate_limit_seconds = 30
        self.on_alert = on_alert
        self._lock = threading.Lock()
        
        self.stats = {
            'total_packets': 0,
            'normal_count': 0,
            'attack_count': 0,
            'alert_count': 0
        }
        
        os.makedirs(self.log_dir, exist_ok=True)
        self.whitelist = self._load_whitelist()
        self._init_alert_log()

    def _load_whitelist(self):
        if os.path.exists(self.whitelist_file):
            try:
                with open(self.whitelist_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    if isinstance(data, list):
                        return set(str(x).strip() for x in data if x)
            except Exception as e:
                logger.warning(f"Failed to load whitelist.json: {e}")
        return set()

    def _save_whitelist(self):
        try:
            with open(self.whitelist_file, "w", encoding="utf-8") as f:
                json.dump(sorted(self.whitelist), f, indent=2)
        except Exception as e:
            logger.error(f"Failed to save whitelist.json: {e}")

    def add_whitelist(self, ip_str):
        ip_clean = str(ip_str).strip()
        if not ip_clean:
            raise ValueError("IP address cannot be empty.")
        with self._lock:
            self.whitelist.add(ip_clean)
            self._save_whitelist()
        return sorted(self.whitelist)

    def remove_whitelist(self, ip_str):
        ip_clean = str(ip_str).strip()
        with self._lock:
            self.whitelist.discard(ip_clean)
            self._save_whitelist()
        return sorted(self.whitelist)

    def get_whitelist(self):
        with self._lock:
            return sorted(self.whitelist)

    def is_whitelisted(self, ip_str):
        with self._lock:
            return str(ip_str).strip() in self.whitelist

    def _init_alert_log(self):
        if not os.path.exists(self.alert_file):
            with open(self.alert_file, "w", newline='') as f:
                writer = csv.writer(f)
                writer.writerow(["timestamp", "src_ip", "dst_ip", "dst_port", "probability", "label"])

    def process_prediction(self, prediction_result, flow_info):
        """Processes a prediction and generates an alert if necessary."""
        src_ip = flow_info.get('src_ip')
        with self._lock:
            self.stats['total_packets'] += 1
            
            if prediction_result['label'] == 'NORMAL' or (src_ip and src_ip in self.whitelist):
                self.stats['normal_count'] += 1
                return None
                
            self.stats['attack_count'] += 1
            
            current_time = time.time()
            
            # Rate limiting
            if src_ip in self.alert_history:
                if current_time - self.alert_history[src_ip] < self.rate_limit_seconds:
                    return None
                    
            self.alert_history[src_ip] = current_time
            self.stats['alert_count'] += 1
            
            alert = {
                'timestamp': current_time,
                'src_ip': src_ip,
                'dst_ip': flow_info.get('dst_ip'),
                'src_port': flow_info.get('src_port', 0),
                'dst_port': flow_info.get('dst_port', 0),
                'protocol': flow_info.get('protocol', 6),
                'probability': prediction_result.get('probability', 1.0),
                'label': prediction_result['label']
            }
            
            self.recent_alerts.insert(0, alert)
            self.recent_alerts = self.recent_alerts[:100] # keep last 100 in memory
            
            self._log_alert(alert)

        if self.on_alert:
            try:
                self.on_alert(alert)
            except Exception as e:
                logger.warning(f"on_alert hook failed: {e}")

        return alert

    def _log_alert(self, alert):
        try:
            with open(self.alert_file, "a", newline='') as f:
                writer = csv.writer(f)
                writer.writerow([
                    alert['timestamp'], alert['src_ip'], alert['dst_ip'],
                    alert['dst_port'], alert['probability'], alert['label']
                ])
        except Exception as e:
            logger.error(f"Error logging alert: {e}")

    def get_stats(self):
        return self.stats.copy()
        
    def get_recent_alerts(self, n=10):
        return self.recent_alerts[:n]
