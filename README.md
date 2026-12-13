# AEGIS-NIDS v3 — Explainable & Trust-Aware Network Intrusion Detection System

AEGIS-NIDS v3 is a full-stack **Node.js 22 + TypeScript + Express** Network Intrusion Detection & Prevention System (NIDS/IPS) featuring a 3-layer hybrid detection engine, real-time TreeSHAP/LIME explainability reliability scoring, NetFlow v3 dataset harmonization, persistent SQLite storage (`node:sqlite`), real OS network capture & firewall enforcement, and an offline-capable SOC dashboard.

## Architecture Overview

- **Backend Runtime (`backend/`)**: Node.js 22 (`backend/server.ts` + `backend/app.ts`, port `3000`) with Express, modular routes (`backend/routes/`), built-in `node:sqlite` WAL database (`backend/storage/sqlite.ts`), sliding-window rate limiting, timing-safe auth (`backend/core/`), explicit CORS allowlist, SSRF protection, optional native TLS, and graceful shutdown.
- **ML & XAI Engine (`backend/ml/`)**:
  - **Layer 1 (`rules.ts`)**: Deterministic extracted decision-tree & Suricata-compatible rules.
  - **Layer 2 (`trainer.ts`, `catalog.ts`, `datasets.ts`)**: Calibrated supervised ensemble (Decision Tree, Random Forest, XGBoost Hist-GBDT, Extra Trees) trained on the 14 leakage-free canonical NetFlow v3 features.
  - **Layer 3 (`anomaly.ts`, `explainability.ts`)**: Unsupervised GMM-EM + Isolation Forest zero-day anomaly detector, process-aware risk context, Case-Based Reasoning (CBR) memory, Population Stability Index (PSI) drift monitor, and real TreeSHAP/LIME reliability scoring.
- **Real Network Flow Capture (`backend/sensor/packet_sensor.ts`)**:
  - Live **Suricata `eve.json`** or **Zeek `conn.log`** tailing via `AEGIS_FLOW_LOG_PATH`.
  - Live packet capture via **`tshark`** (Linux libpcap / Windows Npcap) aggregated into bidirectional 5-tuple flows.
  - Real cross-platform OS socket telemetry (`ss -tunapi` on Linux, `netstat -ano` + `tasklist` on Windows) when raw packet capture is unavailable.
- **Operational Actions & SIEM (`backend/actions/`)**:
  - Active OS IPS enforcement (`firewall.ts`: `iptables`/`ip6tables` or `netsh advfirewall` via `execFileSync` with TTL auto-expiry and rollback audit trail).
  - Real JSON webhooks and RFC 5424 UDP/TCP syslog dispatch (`siem.ts`), endpoint forensic probing & PCAP export (`forensics.ts`), and attack/adversarial simulation (`simulation.ts`).
- **Air-Gapped Offline Dashboard (`frontend/index.html`)**:
  - Bundles local Tailwind CSS (`frontend/assets/aegis.css`) and local inline SVG icons (`frontend/assets/icons.js`) with zero external CDN dependencies.

## Quick Start

```bash
# 1. Install dependencies
npm install

# 2. Build local offline Tailwind CSS bundle
npm run build:css

# 3. (Optional) Train models on built-in harmonized NetFlow v3 benchmark or a real CSV file
npm run train
# Or train on your own real NetFlow v3 / CICIDS CSV dataset:
npm run train -- --csv /path/to/NF-UNSW-NB15-v3.csv

# 4. Start the server (port 3000)
npm start

# 5. Run the automated end-to-end verification suite
npm test
```

Open `http://localhost:3000/` in your browser.

## Security & Authentication

- **Loopback Token Protection**: `GET /api/auth/token` only serves the API token to direct loopback clients (`127.0.0.1` / `::1`) unless `AEGIS_ALLOW_REMOTE_TOKEN=1` is explicitly configured.
- **Remote Operator Login**: Set `AEGIS_ADMIN_PASSCODE` in `.env` (or claim the one-time first-run setup form in the dashboard, hashed with `crypto.scrypt` in SQLite). Sessions use timing-safe Bearer tokens stored only in browser memory.
- **Protected Endpoints**: `/api/settings`, `/api/probe`, `/api/proxy`, `/predict`, `/simulate`, `/api/firewall/*`, `/api/whitelist/*`, `/api/feedback`, `/api/models/switch`, `/api/capture/*`, and `/api/xai/retrain` enforce authentication.
- **SSRF Protection**: `/api/probe`, `/api/proxy`, and webhook delivery block RFC1918 private networks (`10/8`, `172.16/12`, `192.168/16`), `127.0.0.0/8`, `0.0.0.0/8`, `169.254.0.0/16` cloud metadata, IPv6 private/link-local/unspecified (`::`, `::1`, `fc00::/7`, `fe80::/10`), IPv4-mapped IPv6 (`::ffff:...`), DNS rebinding to private IPs, and automatic HTTP redirects.

## Production Deployment

### Docker / Docker Compose
```bash
cp .env.example .env
# Edit .env and set AEGIS_ADMIN_PASSCODE & AEGIS_ALLOWED_ORIGINS
docker compose up -d --build
```

### Linux systemd + Nginx TLS Reverse Proxy
- Copy `deploy/aegis-nids.service` to `/etc/systemd/system/aegis-nids.service` and enable with `systemctl enable --now aegis-nids`.
- Configure TLS termination with `deploy/nginx-tls.conf` (or set `AEGIS_TLS_CERT` and `AEGIS_TLS_KEY` for native Node.js HTTPS).

### Vercel Deployment & Hybrid Host Mode
- Ready for Vercel via `vercel.json`, `.vercelignore`, and `api/index.ts` (runs in `CLOUD_SERVERLESS` mode for XAI Lab, CSV analysis, simulations, and API endpoints).
- Set `AEGIS_ADMIN_PASSCODE` in Vercel Environment Variables for persistent remote sign-in across serverless invocations.
- To monitor/protect a live Windows or Linux host from Vercel, expose your host's port `3000` over HTTPS with `AEGIS_ALLOWED_ORIGINS=https://your-app.vercel.app` and enter its URL under **Settings -> API Base URL -> Connect & Test**.

## Documentation & Learning Guide

- See **[docs/MANUAL_AND_LEARNING_GUIDE.md](docs/MANUAL_AND_LEARNING_GUIDE.md)** for the complete architecture reference, API manual, operations handbook, 10-day study roadmap, and viva/interview Q&A.

## Configuration Reference

See `.env.example` for all supported environment variables (`PORT`, `AEGIS_ALLOWED_ORIGINS`, `AEGIS_ADMIN_PASSCODE`, `AEGIS_API_TOKEN`, `AEGIS_FLOW_LOG_PATH`, `AEGIS_CAPTURE_INTERFACE`, `AEGIS_DRY_RUN`, `AEGIS_TLS_CERT`, `AEGIS_TLS_KEY`, `AEGIS_TRAIN_CSV`).
