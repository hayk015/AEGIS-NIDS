"""
API Security Hardening for AEGIS-NIDS (v2).
Provides token-based authentication for state-changing endpoints, CORS origin validation,
and SSRF protection for /api/probe and /api/proxy.
"""
import hmac
import ipaddress
import os
import secrets
import socket

ALLOWED_ORIGINS = {
    "http://localhost:8501",
    "http://127.0.0.1:8501",
    "http://localhost:8000",
    "http://127.0.0.1:8000",
}

METADATA_IPS = {"169.254.169.254", "fd00:ec2::254"}


def _get_log_dir():
    cur = os.path.dirname(os.path.abspath(__file__))
    while cur and cur != os.path.dirname(cur):
        if os.path.exists(os.path.join(cur, "models", "scaler.pkl")) or os.path.exists(os.path.join(cur, "requirements.txt")):
            break
        cur = os.path.dirname(cur)
    return os.path.join(cur, "logs")


class AuthManager:
    """Manages the local API token for state-changing REST routes."""

    def __init__(self, log_dir=None):
        self.log_dir = log_dir or _get_log_dir()
        os.makedirs(self.log_dir, exist_ok=True)
        self.token_file = os.path.join(self.log_dir, "api_token.txt")
        self.token = self._load_or_create_token()

    def _load_or_create_token(self):
        env_tok = os.environ.get("AEGIS_API_TOKEN", "").strip()
        if env_tok:
            return env_tok
        if os.path.exists(self.token_file):
            try:
                with open(self.token_file, "r", encoding="utf-8") as f:
                    tok = f.read().strip()
                    if tok:
                        return tok
            except Exception:
                pass
        tok = secrets.token_urlsafe(24)
        try:
            with open(self.token_file, "w", encoding="utf-8") as f:
                f.write(tok)
        except Exception:
            pass
        return tok

    def is_authorized(self, headers, query_params=None):
        """Checks X-AEGIS-Token header or ?token= query param."""
        candidate = ""
        if headers:
            candidate = (headers.get("X-AEGIS-Token") or headers.get("x-aegis-token") or "").strip()
        if not candidate and query_params:
            tok_list = query_params.get("token", [])
            if tok_list:
                candidate = str(tok_list[0]).strip()
        if not candidate:
            return False
        return hmac.compare_digest(candidate, self.token)


def get_cors_origin(request_origin: str) -> str:
    """Returns allowed origin or defaults to http://localhost:8501."""
    if request_origin and request_origin.strip() in ALLOWED_ORIGINS:
        return request_origin.strip()
    return "http://localhost:8501"


def validate_probe_target(target_ip: str, allow_local: bool = False) -> str:
    """
    SSRF guard for /api/probe and /api/proxy.
    Resolves target and blocks cloud metadata, link-local, unspecified, and (unless allow_local=True) loopback.
    """
    clean = str(target_ip or "").strip().strip("[]")
    if not clean:
        raise ValueError("Target IP/host cannot be empty.")

    try:
        infos = socket.getaddrinfo(clean, None)
        resolved_ips = [info[4][0] for info in infos]
    except Exception:
        # If it's a literal IP that failed getaddrinfo, parse directly
        ip_obj = ipaddress.ip_address(clean)
        resolved_ips = [str(ip_obj)]

    for rip in resolved_ips:
        if rip in METADATA_IPS:
            raise ValueError(f"SSRF Guard: Cloud metadata address {rip} is blocked.")
        ip_obj = ipaddress.ip_address(rip.split("%")[0])
        if ip_obj.is_unspecified or ip_obj.is_link_local or ip_obj.is_multicast:
            raise ValueError(f"SSRF Guard: Address {ip_obj} is blocked.")
        if ip_obj.is_loopback and not allow_local:
            raise ValueError(f"SSRF Guard: Loopback address {ip_obj} is blocked (pass allow_local=1 to inspect local services).")

    return clean
