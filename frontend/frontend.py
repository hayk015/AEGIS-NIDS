"""
Dedicated Frontend Server for AEGIS-NIDS Enterprise Dashboard.
Serves the modern SOC Dashboard on port 8501 with zero extra dependencies.

Usage:
    python frontend/frontend.py
    python frontend/frontend.py --port 8501
    python frontend/frontend.py --headless
"""
import os
import sys
import socket
import argparse
import webbrowser
import threading
from http.server import HTTPServer, SimpleHTTPRequestHandler
from socketserver import ThreadingMixIn

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if os.path.exists(os.path.join(SCRIPT_DIR, "index.html")):
    STITCH_DIR = SCRIPT_DIR
else:
    STITCH_DIR = os.path.join(SCRIPT_DIR, "stitch_aegis_enterprise_nids_dashboard")

class ThreadedHTTPServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True

class StitchDashboardHandler(SimpleHTTPRequestHandler):
    """Serves the Enterprise Dashboard with SPA routing and proper MIME types."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=STITCH_DIR, **kwargs)

    def do_GET(self):
        # Support clean SPA routes
        clean_path = self.path.split('?')[0].rstrip('/')
        if clean_path in ('', '/', '/soc-dashboard', '/threat-dossier', '/attack-simulation-lab', '/ml-explainability-hub', '/model-benchmarks', '/siem-settings', '/host-monitor', '/system-monitor'):
            self.path = '/index.html'
        elif clean_path == '/screen.png':
            self.path = '/professional_portrait_headshot_of_a_female_soc_cyber_threat_intelligence/screen.png'
        return super().do_GET()

    def end_headers(self):
        # Send CORS headers so frontend can communicate across ports seamlessly
        self.send_header('Access-Control-Allow-Origin', '*')
        self.send_header('Access-Control-Allow-Methods', 'GET, POST, OPTIONS')
        self.send_header('Access-Control-Allow-Headers', 'Content-Type')
        self.send_header('Cache-Control', 'no-cache, no-store, must-revalidate')
        super().end_headers()

    def log_message(self, format, *args):
        pass

def is_port_in_use(port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        return s.connect_ex(('127.0.0.1', port)) == 0

def find_available_port(start_port=8501, max_attempts=20):
    port = start_port
    while is_port_in_use(port) and port < start_port + max_attempts:
        port += 1
    return port

def main():
    parser = argparse.ArgumentParser(description="AEGIS-NIDS Dedicated Frontend Dashboard Launcher")
    parser.add_argument("--port", type=int, default=8501, help="Frontend port (default: 8501)")
    parser.add_argument("--host", type=str, default="localhost", help="Frontend host (default: localhost)")
    parser.add_argument("--headless", action="store_true", help="Run without auto-opening browser")
    args = parser.parse_args()

    port = args.port
    if is_port_in_use(port):
        new_port = find_available_port(port + 1)
        print(f"[*] Port {port} is in use. Switching to port {new_port}...")
        port = new_port

    if not os.path.exists(STITCH_DIR):
        print(f"[!] Error: Dashboard directory not found at: {STITCH_DIR}")
        sys.exit(1)

    server_host = "0.0.0.0" if args.host == "localhost" else args.host
    server = ThreadedHTTPServer((server_host, port), StitchDashboardHandler)
    url = f"http://{args.host}:{port}"

    print("=" * 72)
    print("   [AEGIS-NIDS] ENTERPRISE DASHBOARD ONLINE")
    print("=" * 72)
    print(f"  * Dashboard Address : {url}")
    print(f"  * Engine Backend    : http://localhost:8000")
    print(f"  * UI Design System  : High-Contrast SOC Theme")
    print(f"  * Active Views      : SOC Telemetry | System Windows & Wi-Fi | Threat Dossier | Attack Lab | XAI")
    print("=" * 72)
    print("[*] Telemetry stream active. Press Ctrl+C in this terminal to shut down.\n")

    if not args.headless:
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[+] Frontend dashboard stopped cleanly.")
    finally:
        server.server_close()

if __name__ == "__main__":
    main()
