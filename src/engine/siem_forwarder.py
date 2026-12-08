"""
SIEM Integration & Settings Controller for AEGIS-NIDS.
Manages persistent system settings (logs/settings.json) and dispatches real-time
alert notifications via Discord/Slack Webhooks and RFC 5424 UDP Syslog.
"""
import json
import logging
import os
import socket
import threading
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone

logger = logging.getLogger(__name__)

DEFAULT_SETTINGS = {
    "webhook_url": "",
    "syslog_server": "",
    "auto_block_enabled": False,
    "auto_block_threshold": 0.90,
    "capture_interface": "",
    "poll_rate_ms": 1000,
}


class SIEMForwarder:
    """Handles persistent SIEM settings and asynchronous webhook/syslog dispatch."""

    def __init__(self, log_dir=None):
        if log_dir is None:
            cur = os.path.dirname(os.path.abspath(__file__))
            while cur and cur != os.path.dirname(cur):
                if os.path.exists(os.path.join(cur, "models", "scaler.pkl")) or os.path.exists(os.path.join(cur, "requirements.txt")):
                    break
                cur = os.path.dirname(cur)
            log_dir = os.path.join(cur, "logs")

        self.log_dir = log_dir
        os.makedirs(self.log_dir, exist_ok=True)
        self.settings_file = os.path.join(self.log_dir, "settings.json")
        self._lock = threading.Lock()
        self.settings = self._load_settings()

    def _load_settings(self):
        cfg = dict(DEFAULT_SETTINGS)
        if os.path.exists(self.settings_file):
            try:
                with open(self.settings_file, "r", encoding="utf-8") as f:
                    loaded = json.load(f)
                    if isinstance(loaded, dict):
                        cfg.update(loaded)
            except Exception as e:
                logger.warning(f"Could not load settings.json: {e}")
        return cfg

    def get_settings(self):
        with self._lock:
            return dict(self.settings)

    def update_settings(self, updates: dict):
        with self._lock:
            for k in DEFAULT_SETTINGS:
                if k in updates:
                    self.settings[k] = updates[k]
            try:
                with open(self.settings_file, "w", encoding="utf-8") as f:
                    json.dump(self.settings, f, indent=2)
            except Exception as e:
                logger.error(f"Failed to save settings.json: {e}")
            return dict(self.settings)

    def forward_alert_async(self, alert: dict):
        """Dispatches configured webhook and syslog notifications in a background thread."""
        cfg = self.get_settings()
        if not cfg.get("webhook_url") and not cfg.get("syslog_server"):
            return
        t = threading.Thread(target=self._dispatch_all, args=(alert, cfg), daemon=True)
        t.start()

    def _dispatch_all(self, alert: dict, cfg: dict):
        if cfg.get("webhook_url"):
            try:
                self.send_webhook(cfg["webhook_url"], alert)
            except Exception as e:
                logger.warning(f"Webhook dispatch failed: {e}")
        if cfg.get("syslog_server"):
            try:
                self.send_syslog(cfg["syslog_server"], alert)
            except Exception as e:
                logger.warning(f"Syslog dispatch failed: {e}")

    @staticmethod
    def send_webhook(webhook_url: str, alert: dict, timeout: float = 3.0):
        """Sends a JSON alert payload compatible with Discord and Slack webhooks."""
        url = str(webhook_url).strip()
        if not url.startswith(("http://", "https://")):
            raise ValueError("Webhook URL must start with http:// or https://")

        conf_pct = round(float(alert.get("probability", 1.0)) * 100, 1)
        summary = (
            f"[AEGIS-NIDS ALERT] {alert.get('label', 'ATTACK')} detected | "
            f"Source: {alert.get('src_ip')} -> {alert.get('dst_ip')}:{alert.get('dst_port')} | "
            f"Confidence: {conf_pct}%"
        )
        payload = json.dumps({
            "content": summary,
            "text": summary,
            "username": "AEGIS-NIDS Guard",
            "alert": alert,
        }).encode("utf-8")

        req = urllib.request.Request(
            url,
            data=payload,
            headers={
                "Content-Type": "application/json",
                "User-Agent": "AEGIS-NIDS/1.0",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return {"status": resp.status, "ok": 200 <= resp.status < 300}

    @staticmethod
    def send_syslog(syslog_server: str, alert: dict):
        """Sends an RFC 5424 UDP Syslog message to udp://host:port or host:port."""
        raw = str(syslog_server).strip()
        if "://" not in raw:
            raw = f"udp://{raw}"
        parsed = urllib.parse.urlparse(raw)
        host = parsed.hostname
        port = parsed.port or 514
        if not host:
            raise ValueError("Invalid syslog server address.")

        ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        conf_pct = round(float(alert.get("probability", 1.0)) * 100, 1)
        msg = (
            f"<34>1 {ts} aegis-nids AEGIS - ID47 - "
            f"src={alert.get('src_ip')} dst={alert.get('dst_ip')} dpt={alert.get('dst_port')} "
            f"label={alert.get('label')} conf={conf_pct}%"
        ).encode("utf-8")

        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.settimeout(1.5)
            sock.sendto(msg, (host, port))
        finally:
            sock.close()
        return {"host": host, "port": port, "sent_bytes": len(msg)}

    def test_integrations(self, webhook_url=None, syslog_server=None):
        """Synchronously tests webhook and/or syslog connectivity."""
        cfg = self.get_settings()
        wh = webhook_url if webhook_url is not None else cfg.get("webhook_url", "")
        sl = syslog_server if syslog_server is not None else cfg.get("syslog_server", "")
        sample_alert = {
            "timestamp": time.time(),
            "src_ip": "192.0.2.99",
            "dst_ip": "10.0.0.1",
            "dst_port": 443,
            "probability": 0.992,
            "label": "TEST_PING",
        }
        results = {}
        if wh:
            try:
                results["webhook"] = {"success": True, **self.send_webhook(wh, sample_alert)}
            except Exception as e:
                results["webhook"] = {"success": False, "error": str(e)}
        if sl:
            try:
                results["syslog"] = {"success": True, **self.send_syslog(sl, sample_alert)}
            except Exception as e:
                results["syslog"] = {"success": False, "error": str(e)}
        if not wh and not sl:
            results["error"] = "No webhook URL or syslog server configured."
        return results
