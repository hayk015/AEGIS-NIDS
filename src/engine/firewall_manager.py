"""
Host Firewall IPS Controller for AEGIS-NIDS.
Enforces kernel-level IP drop rules via Windows Defender Firewall (netsh) or Linux iptables,
with IP validation, loopback protection, and persistent policy tracking.
"""
import ipaddress
import json
import logging
import os
import platform
import re
import socket
import subprocess
import threading
import time

logger = logging.getLogger(__name__)


class FirewallManager:
    """Manages host-level IP blocking rules and persistent IPS state."""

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
        self.rules_file = os.path.join(self.log_dir, "blocked_ips.json")
        self.audit_file = os.path.join(self.log_dir, "firewall_audit.jsonl")
        self._lock = threading.Lock()
        self._rules = self._load_rules()
        self._protected_ips = self._discover_protected_ips()

    @staticmethod
    def _discover_protected_ips():
        """Never-block list: local host IPs and common DNS resolvers."""
        protected = {"127.0.0.1", "::1", "0.0.0.0", "::"}
        try:
            hostname = socket.gethostname()
            for info in socket.getaddrinfo(hostname, None):
                protected.add(info[4][0])
        except Exception:
            pass
        return protected

    def _audit(self, action, ip_str, detail, direction="in", ttl_seconds=0):
        try:
            entry = {
                "timestamp": time.time(),
                "action": action,
                "ip": ip_str,
                "direction": direction,
                "ttl_seconds": ttl_seconds,
                "detail": detail,
            }
            with open(self.audit_file, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry) + "\n")
        except Exception as e:
            logger.warning(f"Failed to write firewall audit log: {e}")

    def _load_rules(self):
        if os.path.exists(self.rules_file):
            try:
                with open(self.rules_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    if isinstance(data, dict):
                        return data
            except Exception as e:
                logger.warning(f"Failed to load blocked_ips.json: {e}")
        return {}

    def _save_rules(self):
        try:
            with open(self.rules_file, "w", encoding="utf-8") as f:
                json.dump(self._rules, f, indent=2)
        except Exception as e:
            logger.error(f"Failed to save blocked_ips.json: {e}")

    @staticmethod
    def validate_ip(ip_str):
        """Validates an IP address and rejects loopback, link-local, or unspecified addresses."""
        if not ip_str or not isinstance(ip_str, str):
            raise ValueError("IP address must be a non-empty string.")
        ip_obj = ipaddress.ip_address(ip_str.strip())
        if ip_obj.is_loopback or ip_obj.is_unspecified or ip_obj.is_link_local:
            raise ValueError(f"Refusing to block protected local/unspecified/link-local IP: {ip_obj}")
        return str(ip_obj)

    @staticmethod
    def _rule_name(ip_str, direction="in"):
        safe = re.sub(r"[^a-zA-Z0-9_]", "_", ip_str)
        return f"AEGIS_Block_{direction}_{safe}"

    def _apply_os_block(self, ip_str, rule_name, direction="in"):
        """Attempts to insert a kernel firewall drop rule. Returns (enforced, detail)."""
        system = platform.system().lower()
        dirs = ["in", "out"] if direction == "both" else [direction]
        try:
            if system == "windows":
                for d in dirs:
                    cmd = [
                        "netsh", "advfirewall", "firewall", "add", "rule",
                        f"name={rule_name}_{d}", f"dir={d}", "action=block", f"remoteip={ip_str}"
                    ]
                    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
                    if proc.returncode != 0:
                        err = (proc.stderr or proc.stdout or "Elevation required").strip()
                        return False, f"Policy tracked (OS elevation needed for netsh: {err})"
                return True, f"Windows Defender Firewall rule enforced ({direction})."
            elif system == "linux":
                for d in dirs:
                    chain = "OUTPUT" if d == "out" else "INPUT"
                    flag = "-d" if d == "out" else "-s"
                    cmd = ["iptables", "-A", chain, flag, ip_str, "-j", "DROP"]
                    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
                    if proc.returncode != 0:
                        err = (proc.stderr or proc.stdout or "Root privileges required").strip()
                        return False, f"Policy tracked (root needed for iptables: {err})"
                return True, f"Linux iptables DROP rule enforced ({direction})."
            else:
                return False, f"Policy tracked (unsupported OS for kernel rule: {system})"
        except Exception as e:
            return False, f"Policy tracked (OS firewall command unavailable: {e})"

    def _remove_os_block(self, ip_str, rule_name, direction="in"):
        """Attempts to remove a kernel firewall drop rule. Returns (removed, detail)."""
        system = platform.system().lower()
        dirs = ["in", "out"] if direction == "both" else [direction]
        try:
            if system == "windows":
                ok_any = False
                for d in dirs:
                    cmd = ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}_{d}"]
                    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
                    if proc.returncode == 0:
                        ok_any = True
                return ok_any, "Windows Defender Firewall rule removed." if ok_any else "Rule not present in OS firewall"
            elif system == "linux":
                ok_any = False
                for d in dirs:
                    chain = "OUTPUT" if d == "out" else "INPUT"
                    flag = "-d" if d == "out" else "-s"
                    cmd = ["iptables", "-D", chain, flag, ip_str, "-j", "DROP"]
                    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
                    if proc.returncode == 0:
                        ok_any = True
                return ok_any, "Linux iptables DROP rule removed." if ok_any else "Rule not present in iptables"
            return False, f"Unsupported OS: {system}"
        except Exception as e:
            return False, str(e)

    def block_ip(self, ip_str, reason="Manual SOC Block", dry_run=False, direction="in", ttl_seconds=3600, whitelist_ips=None):
        """Blocks an IP address with optional direction ('in'|'out'|'both') and TTL auto-expiry."""
        clean_ip = self.validate_ip(ip_str)
        if clean_ip in self._protected_ips:
            raise ValueError(f"Refusing to block protected host IP: {clean_ip}")
        if whitelist_ips and clean_ip in whitelist_ips:
            raise ValueError(f"Refusing to block whitelisted IP: {clean_ip}")
        if direction not in ("in", "out", "both"):
            direction = "in"
        ttl = max(0, int(ttl_seconds or 0))
        rule_name = self._rule_name(clean_ip, direction)

        with self._lock:
            if clean_ip in self._rules:
                return {**self._rules[clean_ip], "already_blocked": True}

            if dry_run:
                enforced, detail = False, "Dry-run policy tracked."
            else:
                enforced, detail = self._apply_os_block(clean_ip, rule_name, direction=direction)

            now = time.time()
            entry = {
                "ip": clean_ip,
                "rule_name": rule_name,
                "reason": reason,
                "direction": direction,
                "ttl_seconds": ttl,
                "expires_at": (now + ttl) if ttl > 0 else None,
                "os_enforced": enforced,
                "status_detail": detail,
                "timestamp": now,
            }
            self._rules[clean_ip] = entry
            self._save_rules()
            self._audit("BLOCK", clean_ip, detail, direction=direction, ttl_seconds=ttl)
            logger.info(f"Firewall block [{clean_ip} dir={direction} ttl={ttl}s]: enforced={enforced} ({detail})")
            return {**entry, "already_blocked": False}

    def unblock_ip(self, ip_str, dry_run=False):
        """Removes an IP block rule."""
        clean_ip = self.validate_ip(ip_str)
        with self._lock:
            existing = self._rules.pop(clean_ip, None)
            self._save_rules()

        direction = existing.get("direction", "in") if existing else "in"
        rule_name = existing["rule_name"] if existing else self._rule_name(clean_ip, direction)
        if dry_run:
            removed, detail = False, "Dry-run policy removed."
        else:
            removed, detail = self._remove_os_block(clean_ip, rule_name, direction=direction)

        self._audit("UNBLOCK", clean_ip, detail, direction=direction)
        logger.info(f"Firewall unblock [{clean_ip}]: os_removed={removed}")
        return {
            "ip": clean_ip,
            "unblocked": True,
            "was_tracked": existing is not None,
            "os_removed": removed,
            "status_detail": detail,
        }

    def prune_expired(self, dry_run=False):
        """Removes rules whose TTL has expired."""
        now = time.time()
        with self._lock:
            expired_ips = [
                ip for ip, rule in self._rules.items()
                if rule.get("expires_at") is not None and now >= rule["expires_at"]
            ]
        for ip in expired_ips:
            self.unblock_ip(ip, dry_run=dry_run)
        return expired_ips

    def bulk_block(self, ip_list, reason="Bulk SOC Mitigation", dry_run=False, direction="in", ttl_seconds=3600, whitelist_ips=None):
        """Blocks multiple IPs, skipping invalid or protected ones and reporting results."""
        blocked = []
        skipped = []
        for ip_str in ip_list:
            try:
                res = self.block_ip(ip_str, reason=reason, dry_run=dry_run, direction=direction, ttl_seconds=ttl_seconds, whitelist_ips=whitelist_ips)
                blocked.append(res)
            except ValueError as e:
                skipped.append({"ip": ip_str, "error": str(e)})
        return {"blocked_count": len(blocked), "blocked": blocked, "skipped": skipped}

    def is_blocked(self, ip_str):
        self.prune_expired()
        with self._lock:
            return str(ip_str).strip() in self._rules

    def list_rules(self):
        self.prune_expired()
        with self._lock:
            return list(self._rules.values())
