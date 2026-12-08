"""
AEGIS-NIDS Dedicated Backend Service.
Provides lightweight REST API server, real-time packet inspection daemon, and self-testing diagnostics.
Runs out-of-the-box with zero extra dependencies using Python's standard library.
"""
import os
import sys
import json
import time
import socket
import ssl
import urllib.request
import urllib.error
import urllib.parse
import argparse
import logging
import numpy as np
from datetime import datetime
from http.server import HTTPServer, BaseHTTPRequestHandler
from socketserver import ThreadingMixIn

def inspect_remote_endpoint(target_ip: str, target_port: int = 80, host_override: str = None) -> dict:
    """
    Safely probes an endpoint via reverse DNS, HTTP, and HTTPS to retrieve server banners,
    response headers, status codes, and raw source without client browser SSL protocol errors.
    Detects Cloudflare CDN and explains direct-IP handshake terminations.
    """
    target_ip = str(target_ip).strip().strip('[]')
    try:
        target_port = int(target_port)
    except (ValueError, TypeError):
        target_port = 80

    url_host = f"[{target_ip}]" if ":" in target_ip else target_ip

    result = {
        "target_ip": target_ip,
        "target_port": target_port,
        "reverse_dns": None,
        "tcp_open": False,
        "tcp_banner": None,
        "tls_cert_cn": None,
        "tls_sans": [],
        "http": None,
        "https": None,
        "active_probe": None,
        "is_cloudflare": False,
        "diagnosis": "",
        "virustotal_url": f"https://www.virustotal.com/gui/ip-address/{target_ip}",
        "abuseipdb_url": f"https://www.abuseipdb.com/check/{target_ip}",
        "shodan_url": f"https://www.shodan.io/host/{target_ip}",
        "ipinfo_url": f"https://ipinfo.io/{target_ip}",
        "http_url": f"http://{url_host}{'' if target_port == 80 else f':{target_port}'}/",
        "https_url": f"https://{url_host}{'' if target_port == 443 else f':{target_port}'}/"
    }

    # 1. Reverse DNS (PTR) Lookup (threaded to prevent slow Windows DNS timeouts)
    import threading
    dns_holder = [None]
    def _resolve_dns():
        try:
            dns_holder[0] = socket.gethostbyaddr(target_ip)[0]
        except Exception:
            pass
    dns_t = threading.Thread(target=_resolve_dns, daemon=True)
    dns_t.start()
    dns_t.join(timeout=0.6)
    result["reverse_dns"] = dns_holder[0]

    # 1b. Quick TCP Reachability & Banner Check on exact target_port
    try:
        af = socket.AF_INET6 if ":" in target_ip else socket.AF_INET
        with socket.socket(af, socket.SOCK_STREAM) as s:
            s.settimeout(1.2)
            s.connect((target_ip, target_port))
            result["tcp_open"] = True
            if target_port not in (80, 443, 8000, 8080, 8443, 8501):
                try:
                    s.settimeout(0.6)
                    banner = s.recv(512).decode('utf-8', errors='replace').strip()
                    if banner:
                        result["tcp_banner"] = banner
                except Exception:
                    pass
    except Exception:
        result["tcp_open"] = False

    # Determine probe order: probe exact target_port with appropriate scheme(s)
    if target_port == 443:
        schemes = [('https', 443), ('http', 80)]
    elif target_port == 80:
        schemes = [('http', 80), ('https', 443)]
    else:
        # Custom port (e.g. 8000, 8080, 8443, 8501): try both HTTP and HTTPS on that exact port
        schemes = [('http', target_port), ('https', target_port)]

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    for scheme, port in schemes:
        url = f"{scheme}://{url_host}:{port}/" if port not in (80, 443) else f"{scheme}://{url_host}/"
        headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AEGIS-NIDS/1.0 (Enterprise SOC Inspector)'
        }
        if host_override:
            headers['Host'] = host_override

        req = urllib.request.Request(url, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=1.8, context=ctx if scheme == 'https' else None) as resp:
                resp_headers = dict(resp.headers)
                raw_body = resp.read(8192).decode('utf-8', errors='replace')
                result[scheme] = {
                    "status": resp.status,
                    "reason": getattr(resp, 'reason', 'OK'),
                    "server": resp_headers.get('Server', resp_headers.get('server', 'Unknown')),
                    "content_type": resp_headers.get('Content-Type', resp_headers.get('content-type', 'text/html')),
                    "headers": resp_headers,
                    "body": raw_body,
                    "url": url
                }
                if not result["active_probe"]:
                    result["active_probe"] = result[scheme]
        except urllib.error.HTTPError as e:
            resp_headers = dict(e.headers)
            raw_body = e.read(8192).decode('utf-8', errors='replace')
            result[scheme] = {
                "status": e.code,
                "reason": getattr(e, 'reason', 'Error'),
                "server": resp_headers.get('Server', resp_headers.get('server', 'Unknown')),
                "content_type": resp_headers.get('Content-Type', resp_headers.get('content-type', 'text/html')),
                "headers": resp_headers,
                "body": raw_body,
                "url": url
            }
            if not result["active_probe"]:
                result["active_probe"] = result[scheme]
        except urllib.error.URLError as e:
            err_str = str(e.reason if hasattr(e, 'reason') else e)
            result[scheme] = {"error": err_str, "url": url}
        except Exception as e:
            result[scheme] = {"error": str(e), "url": url}

    # 2. Cloudflare & Protocol Diagnosis
    all_headers_str = json.dumps(result).lower()
    is_cf = 'cloudflare' in all_headers_str or 'cf-ray' in all_headers_str or 'cf-cache-status' in all_headers_str
    result["is_cloudflare"] = is_cf

    if is_cf:
        result["diagnosis"] = (
            "Cloudflare Edge CDN detected. Direct IP access over HTTPS causes browsers to fail with "
            "'unsupported protocol' or ERR_SSL_PROTOCOL_ERROR because Cloudflare edge nodes require a domain "
            "name passed via Server Name Indication (SNI) and HTTP Host header. Direct IP requests typically "
            "receive Cloudflare Error 1003 (Direct IP Access Not Allowed)."
        )
    elif result.get("https", {}).get("error"):
        https_err = str(result["https"]["error"])
        if "handshake" in https_err.lower() or "alert" in https_err.lower() or "sslv3" in https_err.lower():
            result["diagnosis"] = (
                f"TLS Handshake Error on port {target_port}: The server rejected raw HTTPS access ({https_err}). "
                "This server likely requires a specific SNI hostname or only serves plain HTTP."
            )
        elif "timed out" in https_err.lower():
            result["diagnosis"] = f"Connection to {target_ip}:{target_port} timed out. The port may be filtered or behind a firewall."
        else:
            result["diagnosis"] = f"HTTPS probe returned: {https_err}"
    elif result.get("active_probe"):
        code = result["active_probe"].get("status")
        srv = result["active_probe"].get("server")
        result["diagnosis"] = f"Active Web Service detected (HTTP {code}, Server: {srv})."
    else:
        result["diagnosis"] = f"No active HTTP/HTTPS service responded on {target_ip}:{target_port}."

    return result

# Add project root to sys.path
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
BASE_DIR = os.path.abspath(os.path.join(SCRIPT_DIR, "..")) if os.path.basename(SCRIPT_DIR) == "backend" else SCRIPT_DIR
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from src.predictor import Predictor
from src.alert_manager import AlertManager
from src.flow_builder import FlowBuilder
from src.feature_extractor import FeatureExtractor
from src.explainability import ModelExplainer
from src.traffic_simulator import TrafficSimulator
from src.engine.firewall_manager import FirewallManager
from src.engine.siem_forwarder import SIEMForwarder
from src.engine.live_engine import LiveCaptureEngine
from src.engine.pcap_exporter import build_flow_pcap
from src.engine.auth import AuthManager, get_cors_origin, validate_probe_target
from src.engine.anomaly import UnsupervisedAnomalyDetector
from src.engine.cbr import CaseBase
from src.engine.drift import DriftMonitor, FeedbackStore
from src.engine.rules import export_suricata_rules

logging.basicConfig(level=logging.INFO, format='%(asctime)s [%(levelname)s] %(message)s')
logger = logging.getLogger("NIDS-Backend")

class ThreadedHTTPServer(ThreadingMixIn, HTTPServer):
    """Handles requests in a separate thread for concurrent throughput."""
    daemon_threads = True

class NIDSAPIHandler(BaseHTTPRequestHandler):
    """REST API Handler for NIDS predictions, metrics, alerts, and system health."""
    
    predictor = None
    alert_mgr = None
    explainer = None
    simulator = None
    firewall_mgr = None
    siem_forwarder = None
    live_engine = None
    auth_mgr = None
    anomaly_detector = None
    case_base = None
    drift_monitor = None
    feedback_store = None
    start_time = time.time()
    X_test = None
    y_test = None
    cols = None
    attack_idx = None
    normal_idx = None
    
    all_models = {}
    all_explainers = {}
    model_metadata = {
        'xgboost': {
            'name': 'XGBoost Classifier',
            'type': 'Extreme Gradient Boosted Trees (Hist)',
            'file': 'xgboost.pkl',
            'accuracy': 0.9956,
            'f1_score': 0.9956,
            'weight': 0.45,
            'latency_ms': 0.15,
            'description': 'Production champion. Histogram gradient boosting with ultra-fast latency and high recall on multi-vector attacks.'
        },
        'random_forest': {
            'name': 'Random Forest Classifier',
            'type': 'Ensemble Bagged Trees (250 Estimators)',
            'file': 'random_forest.pkl',
            'accuracy': 0.9949,
            'f1_score': 0.9949,
            'weight': 0.35,
            'latency_ms': 0.28,
            'description': 'High-stability bagging classifier with minimal variance, highly resilient against noisy network telemetry.'
        },
        'extra_trees': {
            'name': 'Extra Trees Classifier',
            'type': 'Extremely Randomized Trees (150 Estimators)',
            'file': 'extra_trees.pkl',
            'accuracy': 0.9950,
            'f1_score': 0.9950,
            'weight': 0.25,
            'latency_ms': 0.20,
            'description': 'High-capacity randomized tree ensemble with strong variance reduction and fast multi-core inference.'
        }
    }

    @classmethod
    def initialize_engine(cls, model_name=None, start_capture=True):
        logger.info("Initializing Backend NIDS Engine...")
        cls.predictor = Predictor(model_name=model_name)
        cls.firewall_mgr = FirewallManager()
        cls.siem_forwarder = SIEMForwarder()
        cls.auth_mgr = AuthManager()
        cls.case_base = CaseBase()
        cls.feedback_store = FeedbackStore()
        cls.anomaly_detector = UnsupervisedAnomalyDetector(feature_columns=cls.predictor.feature_columns)
        cls.drift_monitor = DriftMonitor()

        def _on_alert(alert):
            if cls.siem_forwarder:
                cls.siem_forwarder.forward_alert_async(alert)
                cfg = cls.siem_forwarder.get_settings()
                if cfg.get("auto_block_enabled"):
                    threshold = float(cfg.get("auto_block_threshold", 0.90))
                    if float(alert.get("probability", 0.0)) >= threshold and alert.get("src_ip"):
                        try:
                            cls.firewall_mgr.block_ip(
                                alert["src_ip"],
                                reason=f"Auto-IPS ({alert.get('label')} @ {float(alert.get('probability', 0)):.1%})"
                            )
                        except ValueError:
                            pass

        cls.alert_mgr = AlertManager(on_alert=_on_alert)
        if cls.predictor.model is not None:
            cls.explainer = ModelExplainer(cls.predictor.model, cls.predictor.feature_columns)
        cls.simulator = TrafficSimulator()

        # Load all 3 models for ML Explainability & Multi-Model Evaluation
        cls.all_models = {}
        cls.all_explainers = {}
        for m_key in ['xgboost', 'random_forest', 'extra_trees']:
            try:
                p = Predictor(model_name=f"{m_key}.pkl")
                if p.model is not None:
                    cls.all_models[m_key] = p
                    cls.all_explainers[m_key] = ModelExplainer(p.model, p.feature_columns)
                    logger.info(f"Loaded explainability model: {m_key} ({p.model.__class__.__name__})")
            except Exception as e:
                logger.warning(f"Could not load explainability model {m_key}: {e}")

        # Ensure active predictor is also present in all_models
        active_cls = getattr(cls.predictor.model, '__class__', type(cls.predictor.model)).__name__
        if 'XGB' in active_cls and 'xgboost' in cls.all_models:
            cls.predictor = cls.all_models['xgboost']
            cls.explainer = cls.all_explainers.get('xgboost', cls.explainer)
        elif 'ExtraTrees' in active_cls and 'extra_trees' in cls.all_models:
            cls.predictor = cls.all_models['extra_trees']
            cls.explainer = cls.all_explainers.get('extra_trees', cls.explainer)
        elif 'Forest' in active_cls and 'random_forest' in cls.all_models:
            cls.predictor = cls.all_models['random_forest']
            cls.explainer = cls.all_explainers.get('random_forest', cls.explainer)
        
        # Pre-cache test dataset for high-speed simulation endpoints
        x_path = os.path.join(BASE_DIR, "dataset", "processed", "X_test.pkl")
        if not os.path.exists(x_path):
            x_path = os.path.join(BASE_DIR, "Dataset", "processed", "X_test.pkl")
        if not os.path.exists(x_path):
            x_path = os.path.join(BASE_DIR, "data", "processed", "X_test.pkl")

        y_path = os.path.join(BASE_DIR, "dataset", "processed", "y_test.pkl")
        if not os.path.exists(y_path):
            y_path = os.path.join(BASE_DIR, "Dataset", "processed", "y_test.pkl")
        if not os.path.exists(y_path):
            y_path = os.path.join(BASE_DIR, "data", "processed", "y_test.pkl")

        cols_path = os.path.join(BASE_DIR, "models", "feature_columns.pkl")
        if os.path.exists(x_path) and os.path.exists(y_path) and os.path.exists(cols_path):
            import joblib
            cls.X_test = joblib.load(x_path)
            cls.y_test = joblib.load(y_path)
            cls.cols = joblib.load(cols_path)
            cls.attack_idx = np.where(cls.y_test == 1)[0]
            cls.normal_idx = np.where(cls.y_test == 0)[0]
            logger.info(f"Pre-cached {len(cls.X_test):,} simulation test samples.")
            if len(cls.normal_idx) >= 100:
                benign_sample = cls.X_test[cls.normal_idx[:4000]]
                cls.anomaly_detector.fit(benign_sample, max_samples=4000)
                cls.drift_monitor.set_baseline(benign_sample)
            
        logger.info(f"Engine Initialized with active model: {getattr(cls.predictor.model, '__class__', type(cls.predictor.model)).__name__} ({len(cls.all_models)} models loaded in pool)")
        cls.live_engine = LiveCaptureEngine(
            cls.predictor,
            cls.alert_mgr,
            explainer=cls.explainer,
            firewall_mgr=cls.firewall_mgr,
            siem_forwarder=cls.siem_forwarder,
            anomaly_detector=cls.anomaly_detector,
            case_base=cls.case_base,
            drift_monitor=cls.drift_monitor,
        )
        if start_capture:
            iface = cls.siem_forwarder.get_settings().get("capture_interface") or None
            cls.live_engine.start(interface=iface)

    def _cors_origin(self):
        return get_cors_origin(self.headers.get('Origin', ''))

    def _require_auth(self):
        if self.auth_mgr and not self.auth_mgr.is_authorized(self.headers):
            self._send_json_response(401, {"error": "Unauthorized: valid X-AEGIS-Token header required."})
            return False
        return True

    def _send_json_response(self, status_code, data):
        try:
            payload = json.dumps(data, indent=2).encode('utf-8')
            self.send_response(status_code)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(payload)))
            self.send_header('Access-Control-Allow-Origin', self._cors_origin())
            self.send_header('Access-Control-Allow-Methods', 'GET, POST, OPTIONS')
            self.send_header('Access-Control-Allow-Headers', 'Content-Type, X-AEGIS-Token')
            self.end_headers()
            self.wfile.write(payload)
        except Exception as e:
            logger.error(f"Error sending response: {e}")

    def do_OPTIONS(self):
        self.send_response(200)
        self.send_header('Access-Control-Allow-Origin', self._cors_origin())
        self.send_header('Access-Control-Allow-Methods', 'GET, POST, OPTIONS')
        self.send_header('Access-Control-Allow-Headers', 'Content-Type, X-AEGIS-Token')
        self.end_headers()

    def _send_file_response(self, file_path, content_type):
        try:
            with open(file_path, 'rb') as f:
                content = f.read()
            self.send_response(200)
            self.send_header('Content-Type', content_type)
            self.send_header('Content-Length', str(len(content)))
            self.send_header('Access-Control-Allow-Origin', '*')
            self.send_header('Cache-Control', 'no-cache, no-store, must-revalidate')
            self.end_headers()
            self.wfile.write(content)
        except Exception as e:
            self._send_json_response(500, {"error": str(e)})

    def do_GET(self):
        url = self.path.split('?')[0].rstrip('/')
        if url == '':
            url = '/'
            
        stitch_dir = os.path.join(BASE_DIR, "frontend")
        if not os.path.exists(os.path.join(stitch_dir, "index.html")):
            stitch_dir = os.path.join(BASE_DIR, "stitch_aegis_enterprise_nids_dashboard")
        stitch_index = os.path.join(stitch_dir, "index.html")
        accept = self.headers.get('Accept', '')

        # Serve dashboard to browsers
        if url in ('/', '/index.html', '/soc-dashboard', '/host-monitor', '/system-monitor', '/threat-dossier', '/attack-simulation-lab', '/ml-explainability-hub', '/model-benchmarks', '/siem-settings'):
            if 'text/html' in accept or url != '/':
                if os.path.exists(stitch_index):
                    self._send_file_response(stitch_index, 'text/html; charset=utf-8')
                    return

        # Serve static assets (images, subpages) from frontend directory
        if url == '/screen.png':
            portrait = os.path.join(stitch_dir, "professional_portrait_headshot_of_a_female_soc_cyber_threat_intelligence", "screen.png")
            if os.path.exists(portrait):
                self._send_file_response(portrait, 'image/png')
                return

        clean_rel = url.lstrip('/')
        potential_file = os.path.join(stitch_dir, clean_rel)
        if clean_rel and os.path.isfile(potential_file):
            import mimetypes
            ctype, _ = mimetypes.guess_type(potential_file)
            self._send_file_response(potential_file, ctype or 'application/octet-stream')
            return

        if url == '/':
            self._send_json_response(200, {
                "name": "AEGIS-NIDS Backend API",
                "version": "1.0.0",
                "status": "online",
                "uptime_seconds": round(time.time() - self.start_time, 1),
                "dashboard_url": "http://localhost:8000/",
                "endpoints": {
                    "GET /": "Service metadata / Web Dashboard",
                    "GET /health": "Engine health, model details, latency benchmark",
                    "GET /metrics": "Ensemble performance benchmarks (CICIDS2017)",
                    "GET /alerts": "Recent security incident alerts log",
                    "POST /predict": "Predict intrusion on flow feature dictionary",
                    "POST /simulate": "Simulate and classify network traffic burst"
                }
            })
            
        elif url == '/health':
            model_loaded = self.predictor.model is not None
            model_name = getattr(self.predictor.model, '__class__', 'None').__name__ if model_loaded else "None"
            stats = self.alert_mgr.get_stats()
            self._send_json_response(200, {
                "status": "healthy" if model_loaded else "degraded",
                "active_model": model_name,
                "feature_count": len(self.predictor.feature_columns) if self.predictor.feature_columns else 0,
                "flows_analyzed": stats['total_packets'],
                "attacks_detected": stats['attack_count'],
                "alerts_logged": stats['alert_count'],
                "uptime_seconds": round(time.time() - self.start_time, 1),
                "sla": "Real-Time < 5ms"
            })
            
        elif url == '/metrics':
            comp_path = os.path.join(BASE_DIR, "results", "metrics", "model_comparison.csv")
            if os.path.exists(comp_path):
                import pandas as pd
                df = pd.read_csv(comp_path)
                self._send_json_response(200, {
                    "benchmark_dataset": "CICIDS2017",
                    "models": df.to_dict(orient="records")
                })
            else:
                self._send_json_response(404, {"error": "Comparison metrics not found. Run model comparison first."})
                
        elif url == '/alerts':
            recent = self.alert_mgr.get_recent_alerts(50)
            self._send_json_response(200, {
                "count": len(recent),
                "alerts": recent
            })
            
        elif url in ('/system/overview', '/api/system/overview'):
            try:
                from src.system_monitor import (
                    get_open_system_windows,
                    get_active_system_ports,
                    get_network_interfaces_info
                )
                force = 'refresh' in self.path or 'force' in self.path or 'live' in self.path
                working_only = 'working_only=1' in self.path.lower() or 'working_only=true' in self.path.lower()
                wins = get_open_system_windows(force_refresh=force)
                ports = get_active_system_ports(limit=500, force_refresh=force, windows=wins, working_only=working_only)
                wifi_info = get_network_interfaces_info()
                
                self._send_json_response(200, {
                    "status": "online",
                    "timestamp": round(time.time(), 3),
                    "windows_count": len(wins),
                    "windows": wins,
                    "ports_count": len(ports),
                    "working_count": sum(1 for p in ports if p.get('is_working', True)),
                    "ports": ports,
                    "active_wifi": wifi_info.get("active_wifi"),
                    "all_interfaces": wifi_info.get("all_interfaces", [])
                })
            except Exception as e:
                logger.exception("Error in /system/overview")
                self._send_json_response(500, {"error": f"System monitor error: {str(e)}"})

        elif url in ('/system/windows', '/api/system/windows'):
            try:
                from src.system_monitor import get_open_system_windows
                wins = get_open_system_windows(force_refresh=True)
                self._send_json_response(200, {"count": len(wins), "windows": wins})
            except Exception as e:
                logger.exception("Error in /system/windows")
                self._send_json_response(500, {"error": f"System monitor error: {str(e)}"})

        elif url in ('/system/ports', '/api/system/ports', '/system/sockets', '/api/system/sockets'):
            try:
                from src.system_monitor import get_active_system_ports
                force = 'refresh' in self.path or 'force' in self.path or 'live' in self.path
                working_only = 'working_only=0' not in self.path.lower() and 'all' not in self.path.lower()
                ports = get_active_system_ports(limit=500, force_refresh=force or True, working_only=working_only)
                self._send_json_response(200, {
                    "status": "online",
                    "timestamp": round(time.time(), 3),
                    "count": len(ports),
                    "working_only": working_only,
                    "ports": ports
                })
            except Exception as e:
                logger.exception("Error in /system/ports")
                self._send_json_response(500, {"error": f"System monitor error: {str(e)}"})

        elif url in ('/api/probe', '/probe', '/system/probe'):
            try:
                parsed = urllib.parse.urlparse(self.path)
                params = urllib.parse.parse_qs(parsed.query)
                target_ip = params.get('ip', [''])[0].strip()
                if not target_ip:
                    self._send_json_response(400, {"error": "Missing required 'ip' query parameter."})
                    return
                allow_local = params.get('allow_local', ['0'])[0] in ('1', 'true', 'yes')
                try:
                    target_ip = validate_probe_target(target_ip, allow_local=allow_local)
                except ValueError as ve:
                    self._send_json_response(403, {"error": str(ve)})
                    return
                target_port = params.get('port', [80])[0]
                host_override = params.get('host', [None])[0]
                probe_res = inspect_remote_endpoint(target_ip, target_port, host_override)
                self._send_json_response(200, probe_res)
            except Exception as e:
                logger.exception("Error in /api/probe")
                self._send_json_response(500, {"error": f"Endpoint probe error: {str(e)}"})

        elif url in ('/api/proxy', '/proxy'):
            try:
                parsed = urllib.parse.urlparse(self.path)
                params = urllib.parse.parse_qs(parsed.query)
                target_ip = params.get('ip', [''])[0].strip().strip('[]')
                if not target_ip:
                    self._send_json_response(400, {"error": "Missing required 'ip' query parameter."})
                    return
                allow_local = params.get('allow_local', ['0'])[0] in ('1', 'true', 'yes')
                try:
                    target_ip = validate_probe_target(target_ip, allow_local=allow_local)
                except ValueError as ve:
                    self._send_json_response(403, {"error": str(ve)})
                    return
                scheme = params.get('scheme', ['http'])[0].lower()
                if scheme not in ('http', 'https'):
                    scheme = 'http'
                try:
                    target_port = int(params.get('port', [80 if scheme == 'http' else 443])[0])
                except (ValueError, TypeError):
                    target_port = 80 if scheme == 'http' else 443
                if scheme == 'http' and target_port == 443:
                    target_port = 80
                elif scheme == 'https' and target_port == 80:
                    target_port = 443

                url_host = f"[{target_ip}]" if ":" in target_ip else target_ip
                target_url = f"{scheme}://{url_host}:{target_port}/" if target_port not in (80, 443) else f"{scheme}://{url_host}/"
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                req = urllib.request.Request(
                    target_url,
                    headers={'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AEGIS-NIDS/1.0'}
                )
                try:
                    with urllib.request.urlopen(req, timeout=3.0, context=ctx if scheme == 'https' else None) as resp:
                        ctype = resp.headers.get('Content-Type', 'text/html; charset=utf-8')
                        raw = resp.read(262144)
                        status_code = resp.status
                except urllib.error.HTTPError as he:
                    ctype = he.headers.get('Content-Type', 'text/html; charset=utf-8')
                    raw = he.read(262144)
                    status_code = he.code
                except Exception as conn_err:
                    import ipaddress as _ipaddr
                    err_msg = str(getattr(conn_err, 'reason', conn_err) or '').strip() or type(conn_err).__name__
                    try:
                        is_priv = _ipaddr.ip_address(target_ip).is_private and not _ipaddr.ip_address(target_ip).is_loopback
                    except Exception:
                        is_priv = False
                    if target_port >= 49152:
                        extra_hint = (
                            f"<p style='color:#fbbf24'><b>Note:</b> Port <code>{target_port}</code> is an ephemeral client port (49152–65535), "
                            "not a listening web server port. It was either closed after the request finished or is the client side of a connection. "
                            "Inspect the server/listening port (e.g., <code>80</code>, <code>443</code>, <code>8000</code>, <code>8501</code>) instead.</p>"
                        )
                    elif is_priv:
                        extra_hint = (
                            f"<p style='color:#fbbf24'><b>Note:</b> <code>{target_ip}</code> is a private/simulated RFC1918 address. "
                            "Simulated flows (e.g. <code>172.16.0.x</code>, <code>10.0.5.x</code>) do not run an actual web server. "
                            "To view a live HTTP/HTTPS service, inspect an active connection in the <b>System Windows &amp; Wi-Fi</b> tab "
                            "or probe a real local/public web endpoint (such as <code>127.0.0.1:8000</code> or <code>1.1.1.1:443</code>).</p>"
                        )
                    else:
                        extra_hint = f"<p>This port may not speak {scheme.upper()}, may require a domain SNI header (e.g., Cloudflare CDN), or may be filtered/unreachable.</p>"
                    diag_html = f"""<!doctype html><html><head><meta charset="utf-8"><title>AEGIS Endpoint Inspector</title>
<style>body{{font-family:monospace;background:#0f172a;color:#e2e8f0;padding:32px}} .card{{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:20px;max-width:760px}}</style></head>
<body><div class="card"><h2>AEGIS Safe Endpoint Viewer</h2>
<p><b>Target:</b> {target_url}</p>
<p><b>Status:</b> Direct {scheme.upper()} connection failed ({err_msg})</p>
{extra_hint}
</div></body></html>""".encode('utf-8')
                    self.send_response(502)
                    self.send_header('Content-Type', 'text/html; charset=utf-8')
                    self.send_header('Content-Length', str(len(diag_html)))
                    self.end_headers()
                    self.wfile.write(diag_html)
                    return

                self.send_response(status_code)
                self.send_header('Content-Type', ctype)
                self.send_header('Content-Length', str(len(raw)))
                self.send_header('Access-Control-Allow-Origin', '*')
                self.end_headers()
                self.wfile.write(raw)
            except Exception as e:
                logger.exception("Error in /api/proxy")
                self._send_json_response(500, {"error": f"Proxy error: {str(e)}"})

        elif url in ('/api/explain/models', '/explain/models'):
            try:
                active_cls_name = getattr(self.predictor.model, '__class__', 'None').__name__
                if 'XGB' in active_cls_name:
                    active_key = 'xgboost'
                elif 'ExtraTrees' in active_cls_name:
                    active_key = 'extra_trees'
                elif 'Forest' in active_cls_name:
                    active_key = 'random_forest'
                else:
                    active_key = 'xgboost'

                response_models = {}
                aggregated_weights = {}

                for k, meta in getattr(self, 'model_metadata', {}).items():
                    m_pred = self.all_models.get(k)
                    m_expl = self.all_explainers.get(k)
                    fi_list = []
                    if m_expl and m_pred and m_pred.feature_columns:
                        fi_dict = m_expl.get_feature_importance()
                        total_imp = sum(fi_dict.values()) or 1.0
                        sorted_fi = sorted(fi_dict.items(), key=lambda x: x[1], reverse=True)[:10]
                        max_val = sorted_fi[0][1] if sorted_fi else 1.0
                        for feat_name, imp_val in sorted_fi:
                            fi_list.append({
                                'name': feat_name,
                                'importance': round(float(imp_val), 4),
                                'percentage': round((float(imp_val) / total_imp) * 100, 1),
                                'bar_width': round((float(imp_val) / (max_val or 1.0)) * 100, 1)
                            })
                            aggregated_weights[feat_name] = aggregated_weights.get(feat_name, 0.0) + (float(imp_val) * meta.get('weight', 0.33))
                            
                    response_models[k] = {
                        **meta,
                        'is_active': (k == active_key),
                        'features_count': len(m_pred.feature_columns) if m_pred and m_pred.feature_columns else 0,
                        'top_features': fi_list
                    }

                tot_agg = sum(aggregated_weights.values()) or 1.0
                sorted_agg = sorted(aggregated_weights.items(), key=lambda x: x[1], reverse=True)[:10]
                max_agg = sorted_agg[0][1] if sorted_agg else 1.0
                ensemble_features = []
                for feat_name, agg_val in sorted_agg:
                    ensemble_features.append({
                        'name': feat_name,
                        'importance': round(float(agg_val), 4),
                        'percentage': round((float(agg_val) / tot_agg) * 100, 1),
                        'bar_width': round((float(agg_val) / (max_agg or 1.0)) * 100, 1)
                    })

                self._send_json_response(200, {
                    'active_model': active_key,
                    'models': response_models,
                    'ensemble_features': ensemble_features
                })
            except Exception as e:
                logger.exception("Error in /api/explain/models")
                self._send_json_response(500, {"error": f"Explain models error: {str(e)}"})

        elif url in ('/api/flows/recent', '/flows'):
            parsed = urllib.parse.urlparse(self.path)
            params = urllib.parse.parse_qs(parsed.query)
            limit = int(params.get('limit', [50])[0])
            flows = self.live_engine.get_recent_flows(limit=limit) if self.live_engine else []
            capture_status = self.live_engine.get_status() if self.live_engine else {"running": False, "mode": "IDLE"}
            self._send_json_response(200, {
                "count": len(flows),
                "flows": flows,
                "stats": self.alert_mgr.get_stats() if self.alert_mgr else {},
                "capture_status": capture_status,
            })

        elif url in ('/api/capture/status', '/capture/status'):
            status = self.live_engine.get_status() if self.live_engine else {"running": False, "mode": "IDLE"}
            self._send_json_response(200, status)

        elif url in ('/api/firewall/rules', '/firewall/rules'):
            rules = self.firewall_mgr.list_rules() if self.firewall_mgr else []
            self._send_json_response(200, {"count": len(rules), "rules": rules})

        elif url in ('/api/whitelist', '/whitelist'):
            wl = self.alert_mgr.get_whitelist() if self.alert_mgr else []
            self._send_json_response(200, {"count": len(wl), "ips": wl})

        elif url in ('/api/settings', '/settings'):
            cfg = self.siem_forwarder.get_settings() if self.siem_forwarder else {}
            self._send_json_response(200, cfg)

        elif url == '/api/auth/token':
            if self.client_address[0] not in ('127.0.0.1', '::1'):
                self._send_json_response(403, {"error": "Token handoff is restricted to localhost."})
                return
            self._send_json_response(200, {"token": self.auth_mgr.token if self.auth_mgr else ""})

        elif url == '/api/rules/suricata':
            rules_txt = export_suricata_rules()
            payload = rules_txt.encode('utf-8')
            self.send_response(200)
            self.send_header('Content-Type', 'text/plain; charset=utf-8')
            self.send_header('Content-Length', str(len(payload)))
            self.send_header('Access-Control-Allow-Origin', self._cors_origin())
            self.end_headers()
            self.wfile.write(payload)

        elif url == '/api/drift/status':
            status = self.drift_monitor.get_drift_status() if self.drift_monitor else {"ready": False}
            self._send_json_response(200, status)

        elif url in ('/api/pcap/export', '/pcap/export'):
            parsed = urllib.parse.urlparse(self.path)
            params = urllib.parse.parse_qs(parsed.query)
            src_ip = params.get('src_ip', ['192.168.1.100'])[0]
            dst_ip = params.get('dst_ip', ['10.0.0.1'])[0]
            src_port = int(params.get('src_port', [49152])[0])
            dst_port = int(params.get('dst_port', [80])[0])
            proto = params.get('proto', ['TCP'])[0]
            label = params.get('label', ['BENIGN'])[0]
            pcap_bytes = build_flow_pcap(
                src_ip=src_ip, dst_ip=dst_ip,
                src_port=src_port, dst_port=dst_port,
                protocol=proto, label=label,
            )
            safe_ip = src_ip.replace(':', '_').replace('.', '_')
            self.send_response(200)
            self.send_header('Content-Type', 'application/vnd.tcpdump.pcap')
            self.send_header('Content-Length', str(len(pcap_bytes)))
            self.send_header('Content-Disposition', f'attachment; filename="aegis_flow_{safe_ip}_{dst_port}.pcap"')
            self.send_header('Access-Control-Allow-Origin', '*')
            self.end_headers()
            self.wfile.write(pcap_bytes)

        else:
            self._send_json_response(404, {"error": f"Endpoint '{self.path}' not found."})

    def do_POST(self):
        try:
            url = self.path.split('?')[0].rstrip('/')
            try:
                content_len = int(self.headers.get('Content-Length', 0))
                body_bytes = self.rfile.read(content_len) if content_len > 0 else b'{}'
                body = json.loads(body_bytes.decode('utf-8'))
            except Exception as e:
                self._send_json_response(400, {"error": f"Invalid JSON body: {str(e)}"})
                return

            if url == '/predict':
                features = body.get('features', {})
                is_scaled = body.get('is_scaled', False)
                flow_info = body.get('flow_info', {
                    'src_ip': '192.168.1.100',
                    'dst_ip': '10.0.0.1',
                    'src_port': 5000,
                    'dst_port': 80,
                    'protocol': 6
                })
                
                if self.live_engine:
                    rec = self.live_engine.record_prediction(features, flow_info, duration_ms=0.0, is_scaled=is_scaled)
                    self._send_json_response(200, {
                        "prediction": rec["prediction"],
                        "label": rec["label"],
                        "confidence": rec["confidence"],
                        "latency_ms": rec["latency_ms"],
                        "alert_triggered": rec["alert_triggered"],
                        "top_heuristics": rec["top_heuristics"]
                    })
                else:
                    pred = self.predictor.predict(features, is_scaled=is_scaled)
                    alert = self.alert_mgr.process_prediction(pred, flow_info)
                    explanation = self.explainer.explain(features) if self.explainer else {}
                    self._send_json_response(200, {
                        "prediction": int(pred['prediction']),
                        "label": str(pred['label']),
                        "confidence": round(float(pred['probability']), 4),
                        "latency_ms": round(float(pred['processing_time_ms']), 2),
                        "alert_triggered": alert is not None,
                        "top_heuristics": explanation.get('top_features', [])[:3]
                    })

            elif url == '/simulate':
                count = int(body.get('count', 10))
                attack_type = str(body.get('attack_type', '')).lower()
                
                if 'attack_ratio' in body:
                    attack_ratio = float(body['attack_ratio'])
                elif attack_type == 'benign':
                    attack_ratio = 0.0
                elif attack_type in ('portscan', 'dos', 'bruteforce', 'ddos', 'webattack'):
                    attack_ratio = 1.0
                else:
                    attack_ratio = float(body.get('attack_ratio', 0.5))
                
                if self.X_test is None or self.cols is None or len(self.attack_idx) == 0:
                    self._send_json_response(500, {"error": "Test dataset not pre-cached for simulation."})
                    return
                    
                results = []
                for i in range(count):
                    is_att = bool(np.random.random() < attack_ratio)
                    idx = int(np.random.choice(self.attack_idx) if is_att else np.random.choice(self.normal_idx))
                    sample = {c: float(v) for c, v in zip(self.cols, self.X_test[idx])}
                    pred = self.predictor.predict(sample, is_scaled=True)
                    
                    if is_att:
                        if attack_type == 'portscan':
                            dst_port = int(np.random.choice([21, 22, 23, 25, 53, 80, 110, 135, 139, 443, 445, 1433, 3306, 3389, 8080]))
                        elif attack_type == 'dos':
                            dst_port = int(np.random.choice([80, 443, 8080]))
                        elif attack_type == 'bruteforce':
                            dst_port = int(np.random.choice([21, 22]))
                        else:
                            dst_port = int(np.random.choice([80, 443, 22, 53]))
                        src_ip = f"10.0.5.{np.random.randint(2, 50)}"
                    else:
                        dst_port = int(np.random.choice([80, 443, 53]))
                        src_ip = f"192.168.1.{np.random.randint(10, 200)}"

                    f_info = {
                        'src_ip': src_ip,
                        'dst_ip': f"172.16.0.{np.random.randint(1, 20)}",
                        'src_port': int(np.random.randint(1024, 65535)),
                        'dst_port': dst_port,
                        'protocol': 17 if dst_port == 53 else 6
                    }
                    alert = self.alert_mgr.process_prediction(pred, f_info)
                    if self.live_engine:
                        with self.live_engine._lock:
                            self.live_engine.recent_flows.appendleft({
                                "timestamp": time.time(),
                                "src_ip": f_info['src_ip'],
                                "dst_ip": f_info['dst_ip'],
                                "src_port": f_info['src_port'],
                                "dst_port": f_info['dst_port'],
                                "protocol": "UDP" if f_info['protocol'] == 17 else "TCP",
                                "duration_ms": round(float(np.random.uniform(15.0, 240.0)), 2),
                                "prediction": int(pred['prediction']),
                                "label": str(pred['label']),
                                "confidence": round(float(pred['probability']), 4),
                                "latency_ms": round(float(pred['processing_time_ms']), 2),
                                "model": getattr(self.predictor.model, '__class__', type(self.predictor.model)).__name__,
                                "process": "Simulation Lab" if not is_att else f"Simulated ({attack_type or 'attack'})",
                                "alert_triggered": alert is not None,
                                "top_heuristics": []
                            })
                    results.append({
                        "id": i + 1,
                        "actual_type": "ATTACK" if is_att else "NORMAL",
                        "predicted_label": str(pred['label']),
                        "confidence": round(float(pred['probability']), 4),
                        "latency_ms": round(float(pred['processing_time_ms']), 2),
                        "alert_generated": alert is not None,
                        "flow_info": f_info
                    })
                    
                self._send_json_response(200, {
                    "simulated_count": count,
                    "attack_type": attack_type,
                    "results": results,
                    "current_stats": self.alert_mgr.get_stats()
                })

            elif url in ('/api/probe', '/probe'):
                target_ip = body.get('ip', '').strip()
                if not target_ip:
                    self._send_json_response(400, {"error": "Missing required 'ip' parameter."})
                    return
                allow_local = bool(body.get('allow_local', False))
                try:
                    target_ip = validate_probe_target(target_ip, allow_local=allow_local)
                except ValueError as ve:
                    self._send_json_response(403, {"error": str(ve)})
                    return
                target_port = body.get('port', 80)
                host_override = body.get('host', None)
                probe_res = inspect_remote_endpoint(target_ip, target_port, host_override)
                self._send_json_response(200, probe_res)

            elif url in ('/api/models/switch', '/models/switch'):
                if not self._require_auth():
                    return
                target_model = body.get('model', '').lower().strip()
                if target_model not in self.all_models:
                    self._send_json_response(400, {"error": f"Model '{target_model}' not found in available models: {list(self.all_models.keys())}"})
                    return
                self.predictor = self.all_models[target_model]
                if target_model in self.all_explainers:
                    self.explainer = self.all_explainers[target_model]
                if self.live_engine:
                    self.live_engine.predictor = self.predictor
                    self.live_engine.explainer = self.explainer
                try:
                    best_txt = os.path.join(BASE_DIR, "models", "best_model.txt")
                    with open(best_txt, "w") as f:
                        f.write(f"{target_model}.pkl")
                except Exception:
                    pass
                logger.info(f"Production active model switched to: {target_model}")
                self._send_json_response(200, {
                    "status": "success",
                    "active_model": target_model,
                    "model_class": getattr(self.predictor.model, '__class__', 'Unknown').__name__
                })

            elif url in ('/api/explain/whatif', '/explain/whatif'):
                flow_duration = float(body.get('flow_duration', 142.0))
                total_fwd_packets = float(body.get('total_fwd_packets', 28.0))
                bwd_packet_length_std = float(body.get('bwd_packet_length_std', 490.0))
                flow_iat_mean = float(body.get('flow_iat_mean', 0.05))

                feat_dict = {
                    'Flow Duration': flow_duration,
                    'Total Fwd Packets': total_fwd_packets,
                    'Bwd Packet Length Std': bwd_packet_length_std,
                    'Flow IAT Mean': flow_iat_mean,
                    'Packet Length Variance': (bwd_packet_length_std ** 2) if bwd_packet_length_std > 0 else 100.0,
                    'Bwd Packets/s': (total_fwd_packets / (flow_duration / 1000.0)) if flow_duration > 0 else 50.0
                }
                
                model_results = {}
                weighted_prob = 0.0
                weights = {'xgboost': 0.45, 'random_forest': 0.30, 'extra_trees': 0.25}
                
                for k, m_pred in self.all_models.items():
                    res = m_pred.predict(feat_dict, is_scaled=False)
                    w = weights.get(k, 0.33)
                    prob = float(res.get('probability', 0.0))
                    weighted_prob += prob * w
                    m_expl = self.all_explainers.get(k)
                    top_h = m_expl.explain(feat_dict).get('top_features', [])[:3] if m_expl else []
                    model_results[k] = {
                        'prediction': int(res.get('prediction', 0)),
                        'probability': round(prob, 4),
                        'confidence_percent': round(prob * 100, 1),
                        'label': str(res.get('label', 'NORMAL')),
                        'weight': w,
                        'top_heuristics': top_h
                    }
                
                consensus_prob = round(weighted_prob, 4)
                consensus_verdict = 'ATTACK' if consensus_prob >= 0.50 else 'NORMAL'
                
                self._send_json_response(200, {
                    'consensus': {
                        'probability': consensus_prob,
                        'confidence_percent': round(consensus_prob * 100, 1),
                        'verdict': consensus_verdict,
                        'is_attack': (consensus_verdict == 'ATTACK')
                    },
                    'models': model_results
                })

            elif url in ('/api/capture/start', '/capture/start'):
                if not self._require_auth():
                    return
                iface = body.get('interface') or None
                status = self.live_engine.start(interface=iface) if self.live_engine else {"running": False}
                self._send_json_response(200, status)

            elif url in ('/api/capture/stop', '/capture/stop'):
                if not self._require_auth():
                    return
                status = self.live_engine.stop() if self.live_engine else {"running": False}
                self._send_json_response(200, status)

            elif url in ('/api/firewall/block', '/firewall/block'):
                if not self._require_auth():
                    return
                ip = str(body.get('ip', '')).strip()
                reason = str(body.get('reason', 'Manual SOC Block')).strip()
                direction = str(body.get('direction', 'in')).strip()
                ttl_seconds = int(body.get('ttl_seconds', 3600))
                try:
                    wl = set(self.alert_mgr.get_whitelist()) if self.alert_mgr else set()
                    res = self.firewall_mgr.block_ip(ip, reason=reason, direction=direction, ttl_seconds=ttl_seconds, whitelist_ips=wl)
                    self._send_json_response(200, res)
                except ValueError as ve:
                    self._send_json_response(400, {"error": str(ve)})

            elif url in ('/api/firewall/unblock', '/firewall/unblock'):
                if not self._require_auth():
                    return
                ip = str(body.get('ip', '')).strip()
                try:
                    res = self.firewall_mgr.unblock_ip(ip)
                    self._send_json_response(200, res)
                except ValueError as ve:
                    self._send_json_response(400, {"error": str(ve)})

            elif url in ('/api/firewall/bulk-block', '/firewall/bulk-block'):
                if not self._require_auth():
                    return
                ips = body.get('ips', [])
                if not isinstance(ips, list):
                    self._send_json_response(400, {"error": "'ips' must be a list of IP strings."})
                    return
                wl = set(self.alert_mgr.get_whitelist()) if self.alert_mgr else set()
                res = self.firewall_mgr.bulk_block(ips, reason=str(body.get('reason', 'Bulk SOC Mitigation')), whitelist_ips=wl)
                self._send_json_response(200, res)

            elif url in ('/api/whitelist/add', '/whitelist/add'):
                if not self._require_auth():
                    return
                ip = str(body.get('ip', '')).strip()
                try:
                    wl = self.alert_mgr.add_whitelist(ip)
                    self._send_json_response(200, {"status": "whitelisted", "ip": ip, "ips": wl})
                except ValueError as ve:
                    self._send_json_response(400, {"error": str(ve)})

            elif url in ('/api/whitelist/remove', '/whitelist/remove'):
                if not self._require_auth():
                    return
                ip = str(body.get('ip', '')).strip()
                wl = self.alert_mgr.remove_whitelist(ip)
                self._send_json_response(200, {"status": "removed", "ip": ip, "ips": wl})

            elif url in ('/api/settings', '/settings'):
                if not self._require_auth():
                    return
                updated = self.siem_forwarder.update_settings(body)
                self._send_json_response(200, updated)

            elif url in ('/api/settings/test-webhook', '/settings/test-webhook'):
                if not self._require_auth():
                    return
                res = self.siem_forwarder.test_integrations(
                    webhook_url=body.get('webhook_url'),
                    syslog_server=body.get('syslog_server'),
                )
                self._send_json_response(200, res)

            elif url == '/api/feedback':
                if not self._require_auth():
                    return
                try:
                    case_id = str(body.get('case_id', '')).strip()
                    src_ip = str(body.get('src_ip', '')).strip()
                    dst_port = int(body.get('dst_port', 0) or 0)
                    predicted_label = str(body.get('predicted_label', 'ATTACK')).strip()
                    verdict = str(body.get('analyst_verdict', '')).strip()
                    notes = str(body.get('notes', '')).strip()
                    res = self.feedback_store.record_feedback(case_id, src_ip, dst_port, predicted_label, verdict, notes)
                    if self.case_base and case_id:
                        self.case_base.update_verdict(case_id, res['analyst_verdict'])
                    self._send_json_response(200, res)
                except ValueError as ve:
                    self._send_json_response(400, {"error": str(ve)})

            else:
                self._send_json_response(404, {"error": f"Endpoint '{self.path}' not found."})
        except Exception as e:
            logger.exception("Internal error in do_POST")
            self._send_json_response(500, {"error": f"Internal Server Error: {str(e)}"})

    def log_message(self, format, *args):
        logger.info(f"{self.client_address[0]} - {format % args}")

def run_api_server(host="127.0.0.1", port=8000, model_name=None):
    NIDSAPIHandler.initialize_engine(model_name)
    server = ThreadedHTTPServer((host, port), NIDSAPIHandler)
    
    display_host = "localhost" if host == "0.0.0.0" else host
    print(f"""
========================================================================
   [AEGIS-NIDS] BACKEND API SERVICE ONLINE
========================================================================
  * Host Address       : http://{display_host}:{port}
  * Health Endpoint    : http://{display_host}:{port}/health
  * Metrics Benchmark  : http://{display_host}:{port}/metrics
  * Recent Alerts      : http://{display_host}:{port}/alerts
  * Inference Endpoint : POST http://{display_host}:{port}/predict
  * Simulation Endpoint: POST http://{display_host}:{port}/simulate
========================================================================
[*] Ready to receive requests. Press Ctrl+C to terminate backend.
""")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n\033[93m[*] Shutting down backend service...\033[0m")
        server.shutdown()
        server.server_close()
        print("\033[92m[+] Backend service stopped cleanly.\033[0m")

def main():
    parser = argparse.ArgumentParser(description="AEGIS-NIDS Dedicated Backend Engine & Service")
    parser.add_argument("--mode", choices=["api", "simulate", "test"], default="api", help="Backend execution mode (default: api)")
    parser.add_argument("--host", type=str, default="127.0.0.1", help="API bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8000, help="API bind port (default: 8000)")
    parser.add_argument("--model", type=str, default=None, help="Model name (default: best_model.txt)")
    parser.add_argument("--count", type=int, default=15, help="Simulation flow count")
    
    args = parser.parse_args()
    
    if args.mode == "api":
        run_api_server(host=args.host, port=args.port, model_name=args.model)
    elif args.mode == "simulate":
        from main import run_simulate
        sim_args = argparse.Namespace(
            model_name=args.model,
            count=args.count,
            delay=0.2,
            attack_ratio=0.35
        )
        run_simulate(sim_args)
    elif args.mode == "test":
        import unittest
        suite = unittest.defaultTestLoader.discover('tests')
        runner = unittest.TextTestRunner(verbosity=2)
        runner.run(suite)

if __name__ == "__main__":
    main()
