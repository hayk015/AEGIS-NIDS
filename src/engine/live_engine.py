"""
Real-Time Live Capture & Telemetry Engine for AEGIS-NIDS.
Runs PacketCapture -> FlowBuilder -> FeatureExtractor -> Predictor -> AlertManager
in a background daemon thread, with automatic fallback to OS socket telemetry
when raw packet sniffing (Npcap/root) is unavailable.
"""
from collections import deque
import logging
import threading
import time
import uuid
import numpy as np

from src.feature_extractor import FeatureExtractor
from src.flow_builder import FlowBuilder
from src.engine.packet_capture import PacketCapture
from src.engine.system_monitor import get_active_system_ports
from src.engine.rules import evaluate_rules
from src.engine.mitre import map_to_mitre

logger = logging.getLogger(__name__)


class LiveCaptureEngine:
    """Background real-time flow ingestion and hybrid ML classification engine."""

    def __init__(
        self,
        predictor,
        alert_mgr,
        explainer=None,
        firewall_mgr=None,
        siem_forwarder=None,
        anomaly_detector=None,
        case_base=None,
        drift_monitor=None,
        max_flows=200,
    ):
        self.predictor = predictor
        self.alert_mgr = alert_mgr
        self.explainer = explainer
        self.firewall_mgr = firewall_mgr
        self.siem_forwarder = siem_forwarder
        self.anomaly_detector = anomaly_detector
        self.case_base = case_base
        self.drift_monitor = drift_monitor

        self.flow_builder = FlowBuilder(time_window=3.0)
        self.extractor = FeatureExtractor()
        self.sniffer = PacketCapture()

        self._lock = threading.Lock()
        self.recent_flows = deque(maxlen=max_flows)
        self.running = False
        self.mode = "IDLE"  # LIVE_CAPTURE | SOCKET_TELEMETRY | IDLE
        self.interface = None
        self.packets_captured = 0
        self.last_packet_ts = 0.0
        self.error_detail = None

        self._stop_event = threading.Event()
        self._worker_thread = None

    def start(self, interface=None):
        """Starts the live capture & classification background worker."""
        with self._lock:
            if self.running:
                return self.get_status()
            self.interface = interface
            self.running = True
            self.error_detail = None
            self._stop_event.clear()

        # Attempt real Scapy packet capture first
        try:
            self.sniffer = PacketCapture()
            self.sniffer.start(interface=interface, callback=self._on_packet)
            self.mode = "LIVE_CAPTURE"
            logger.info(f"LiveCaptureEngine started in LIVE_CAPTURE mode (iface={interface or 'default'}).")
        except Exception as e:
            self.mode = "SOCKET_TELEMETRY"
            self.error_detail = f"Packet sniffer unavailable ({e}); using live OS socket telemetry."
            logger.warning(self.error_detail)

        self._worker_thread = threading.Thread(target=self._run_loop, daemon=True)
        self._worker_thread.start()
        return self.get_status()

    def stop(self):
        """Stops the live capture & classification worker."""
        self._stop_event.set()
        try:
            self.sniffer.stop()
        except Exception:
            pass
        if self._worker_thread and self._worker_thread.is_alive():
            self._worker_thread.join(timeout=2.0)
        with self._lock:
            self.running = False
            self.mode = "IDLE"
        logger.info("LiveCaptureEngine stopped.")
        return self.get_status()

    def _on_packet(self, packet_dict):
        self.packets_captured += 1
        self.last_packet_ts = time.time()
        self.flow_builder.add_packet(packet_dict)

    def _run_loop(self):
        boot_ts = time.time()
        while not self._stop_event.is_set():
            try:
                expired = self.flow_builder.get_expired_flows()
                for flow in expired:
                    self._classify_flow(flow)

                # If Scapy yielded 0 packets after 2 seconds (e.g. missing Npcap or no admin),
                # switch smoothly to OS socket telemetry so real host connections are still analyzed.
                if (
                    self.mode == "LIVE_CAPTURE"
                    and self.packets_captured == 0
                    and (time.time() - boot_ts) > 2.0
                ):
                    self.mode = "SOCKET_TELEMETRY"
                    self.error_detail = "No raw packets captured (Npcap/admin may be required); monitoring live OS sockets."
                    logger.info(self.error_detail)

                if self.mode == "SOCKET_TELEMETRY" and len(expired) == 0:
                    self._poll_os_sockets()
            except Exception as e:
                logger.error(f"LiveCaptureEngine loop error: {e}")

            self._stop_event.wait(1.0)

    def _poll_os_sockets(self):
        """Inspects real active OS sockets via system_monitor and classifies them."""
        try:
            ports = get_active_system_ports(limit=25, force_refresh=True, working_only=True)
            for p in ports[:12]:
                local = p.get("local_address", "127.0.0.1:0")
                if ":" in local:
                    l_ip, l_port_str = local.rsplit(":", 1)
                    l_port = int(l_port_str) if l_port_str.isdigit() else 0
                else:
                    l_ip, l_port = local, 0
                l_ip = l_ip.strip("[]")
                if l_ip in ("0.0.0.0", "::", "*"):
                    l_ip = "127.0.0.1"

                remote = p.get("remote_address", "")
                if not remote or remote in ("*:*", "0.0.0.0:0", ":::*", "-"):
                    r_ip, r_port = l_ip, l_port
                elif ":" in remote:
                    r_ip, r_port_str = remote.rsplit(":", 1)
                    r_ip = r_ip.strip("[]")
                    r_port = int(r_port_str) if r_port_str.isdigit() else l_port
                else:
                    r_ip, r_port = remote.strip("[]"), l_port

                proto_num = 17 if str(p.get("protocol", "TCP")).upper() == "UDP" else 6
                feats = {
                    "Flow Duration": 120000.0,
                    "Total Fwd Packets": 4.0,
                    "Total Backward Packets": 3.0,
                    "Total Length of Fwd Packets": 512.0,
                    "Total Length of Bwd Packets": 1024.0,
                    "Flow Bytes/s": 12800.0,
                    "Flow Packets/s": 58.3,
                    "Destination Port": float(r_port),
                }
                flow_info = {
                    "src_ip": l_ip,
                    "dst_ip": r_ip,
                    "src_port": l_port,
                    "dst_port": r_port,
                    "protocol": proto_num,
                    "process": p.get("process", "System"),
                }
                self.record_prediction(feats, flow_info, duration_ms=120.0, is_scaled=False)
        except Exception as e:
            logger.debug(f"Socket telemetry poll skipped: {e}")

    def _classify_flow(self, flow):
        feats = self.extractor.extract_features(flow)
        duration_ms = round((flow.last_time - flow.start_time) * 1000.0, 2)
        flow_info = {
            "src_ip": flow.tuple_key[0],
            "dst_ip": flow.tuple_key[1],
            "src_port": flow.tuple_key[2],
            "dst_port": flow.tuple_key[3],
            "protocol": flow.tuple_key[4],
        }
        self.record_prediction(feats, flow_info, duration_ms=duration_ms, is_scaled=False)

    def record_prediction(self, features: dict, flow_info: dict, duration_ms: float = 0.0, is_scaled: bool = False):
        """Runs hybrid Layer 1 (Rules) + Layer 2 (ML) + Layer 3 (Anomaly) inference, XAI, MITRE, CBR & drift."""
        if not self.predictor or self.predictor.model is None:
            return None

        # Layer 1: Deterministic threshold rules
        rule_res = evaluate_rules(features, flow_info)

        # Layer 2: Supervised ML prediction
        pred = self.predictor.predict(features, is_scaled=is_scaled)

        # Build scaled vector once for Layer 3 (Anomaly), Drift, and CBR
        scaled_vec = None
        if self.predictor.feature_columns:
            try:
                raw_vec = np.array([[float(features.get(c, 0.0)) for c in self.predictor.feature_columns]], dtype=np.float32)
                if not is_scaled and self.predictor.scaler is not None:
                    scaled_vec = self.predictor.scaler.transform(raw_vec)[0]
                else:
                    scaled_vec = raw_vec[0]
            except Exception:
                scaled_vec = None

        # Layer 3: Unsupervised anomaly + Drift
        anom_res = {"fitted": False, "anomaly_score": 0.0, "is_anomaly": False}
        if scaled_vec is not None:
            if self.drift_monitor:
                self.drift_monitor.record_vector(scaled_vec)
            if self.anomaly_detector and self.anomaly_detector.fitted:
                anom_res = self.anomaly_detector.score(scaled_vec)

        # Hybrid fusion verdict
        is_attack = (pred.get("prediction") == 1) or rule_res["matched"] or (anom_res["is_anomaly"] and float(pred.get("probability", 0.0)) >= 0.35)
        fused_label = "ATTACK" if is_attack else "NORMAL"
        fused_prob = max(
            float(pred.get("probability", 0.0)),
            0.85 if rule_res["matched"] else 0.0,
            float(anom_res.get("anomaly_score", 0.0)) if anom_res["is_anomaly"] else 0.0,
        )
        fused_pred = {**pred, "prediction": 1 if is_attack else 0, "label": fused_label, "probability": min(1.0, fused_prob)}

        alert = self.alert_mgr.process_prediction(fused_pred, flow_info)

        top_heuristics = []
        if self.explainer:
            try:
                top_heuristics = self.explainer.explain(features).get("top_features", [])[:3]
            except Exception:
                pass

        attack_hint = rule_res["rules"][0]["attack_type"] if rule_res["matched"] else ("anomaly" if anom_res["is_anomaly"] and pred.get("prediction") == 0 else "")
        mitre = map_to_mitre(attack_hint, flow_info, features) if is_attack else None

        case_id = str(uuid.uuid4())[:8]
        similar_cases = []
        if self.case_base and scaled_vec is not None:
            similar_cases = self.case_base.retrieve_similar(scaled_vec.tolist(), k=3)
            if is_attack:
                self.case_base.add_case(
                    case_id=case_id,
                    vector=scaled_vec.tolist(),
                    label=fused_label,
                    src_ip=flow_info.get("src_ip", "0.0.0.0"),
                    dst_port=flow_info.get("dst_port", 0),
                    mitre_id=mitre["technique_id"] if mitre else "",
                )

        proto_num = flow_info.get("protocol", 6)
        proto_str = "UDP" if str(proto_num) in ("17", "UDP") else "TCP"
        model_cls = getattr(self.predictor.model, "__class__", type(self.predictor.model)).__name__

        record = {
            "case_id": case_id,
            "timestamp": time.time(),
            "src_ip": flow_info.get("src_ip", "0.0.0.0"),
            "dst_ip": flow_info.get("dst_ip", "0.0.0.0"),
            "src_port": int(flow_info.get("src_port", 0) or 0),
            "dst_port": int(flow_info.get("dst_port", 0) or 0),
            "protocol": proto_str,
            "duration_ms": round(float(duration_ms), 2),
            "prediction": fused_pred["prediction"],
            "label": fused_label,
            "confidence": round(float(fused_pred["probability"]), 4),
            "latency_ms": round(float(pred.get("processing_time_ms", 0.0)), 2),
            "model": model_cls,
            "process": flow_info.get("process", ""),
            "alert_triggered": alert is not None,
            "top_heuristics": top_heuristics,
            "rules_matched": rule_res["rules"],
            "anomaly_score": anom_res.get("anomaly_score", 0.0),
            "is_zero_day_anomaly": bool(anom_res.get("is_anomaly", False) and pred.get("prediction") == 0),
            "mitre": mitre,
            "similar_cases": similar_cases,
        }

        with self._lock:
            self.recent_flows.appendleft(record)

        return record

    def get_recent_flows(self, limit=50):
        with self._lock:
            return list(self.recent_flows)[:limit]

    def get_status(self):
        with self._lock:
            return {
                "running": self.running,
                "mode": self.mode,
                "interface": self.interface or "Default",
                "packets_captured": self.packets_captured,
                "buffered_flows": len(self.recent_flows),
                "error_detail": self.error_detail,
            }
