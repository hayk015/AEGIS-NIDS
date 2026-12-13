# AEGIS-NIDS v3 — Complete Project Manual, Operations Handbook & Learning Guide

> **Adaptive Ensemble Guard & Intrusion System (AEGIS-NIDS v3)**  
> **Stack:** Node.js 22+ · TypeScript · Express · Built-in `node:sqlite` · Real TreeSHAP & LIME · Offline Tailwind CSS v4 · Vercel Serverless + Docker/Host IPS

---

## Table of Contents

1. [What AEGIS-NIDS v3 Does](#1-what-aegis-nids-v3-does)
2. [System Architecture & End-to-End Pipeline](#2-system-architecture--end-to-end-pipeline)
3. [Project Structure & File Reference](#3-project-structure--file-reference)
4. [Setup & Operations Manual (Local, Docker, Linux, Vercel)](#4-setup--operations-manual)
5. [Environment Variables Reference](#5-environment-variables-reference)
6. [REST API Reference](#6-rest-api-reference)
7. [SOC Dashboard User Guide](#7-soc-dashboard-user-guide)
8. [Security Controls Built Into AEGIS](#8-security-controls-built-in)
9. [What to Learn & Study Roadmap (Concepts Mapped to Code)](#9-what-to-learn--study-roadmap)
10. [Viva & Technical Interview Questions](#10-viva--technical-interview-questions)
11. [Troubleshooting](#11-troubleshooting)

---

## 1. What AEGIS-NIDS v3 Does

AEGIS-NIDS v3 is a hybrid Network Intrusion Detection and Prevention System (NIDS/IPS) combined with a **Trustworthy & Cross-Domain Explainable AI (XAI)** evaluation workbench:

- **3-Layer Hybrid Intrusion Detection (`backend/engine.ts` & `backend/ml/`):**
  - **Layer 1 (Deterministic Rules):** Fast tree-extracted rules (`AEGIS-R001` through `AEGIS-R005` in `backend/ml/rules.ts`) with Suricata rule export (`GET /api/rules/suricata`).
  - **Layer 2 (Calibrated Supervised ML Ensemble):** Decision Tree, Random Forest, XGBoost Histogram GBDT, Extra Trees, and Soft-Voting Ensemble (`45% XGB + 30% RF + 25% ET`) calibrated with **Platt scaling** on **14 leakage-free canonical NetFlow v3 features** (`backend/ml/trainer.ts`).
  - **Layer 3 (Zero-Day Anomaly + Context + Memory):** Unsupervised GMM-EM + Isolation Forest anomaly detector (`evaluateUnsupervisedAnomaly`), process-aware risk weighting (`evaluateProcessContext`), Case-Based Reasoning nearest-neighbor memory (`CaseBaseStore`), MITRE ATT&CK mapping, and Population Stability Index (`DriftMonitor`) in `backend/ml/anomaly.ts`.
- **Real Network Flow Sensors (`backend/sensor/packet_sensor.ts`):**
  1. **Suricata `eve.json` / Zeek `conn.log` tailing** via `AEGIS_FLOW_LOG_PATH`
  2. **Live packet sniffing via `tshark`** (Linux `libpcap` / Windows `Npcap`) aggregated into bidirectional 5-tuple flows
  3. **Cross-platform OS socket telemetry** (`ss -tunapi` on Linux, `netstat -ano` + `tasklist` on Windows)
  4. **Cloud Serverless mode (`CLOUD_SERVERLESS`)** when deployed to Vercel
- **Explainable AI & Reliability Auditing (`backend/ml/trainer.ts` & `backend/ml/explainability.ts`):**
  - Real path-weighted **TreeSHAP** (satisfies local additivity `base_value + sum(phi) ≈ f(x)`)
  - Real **LIME** (feasible perturbed neighborhood + weighted Ridge regression)
  - Computes **Fidelity**, **Cosine Stability**, **Top-5 Jaccard & Spearman Agreement**, **Comprehensiveness**, **Evasion Exposure Risk**, and optional **Trust-Aware Explanation Redaction**
  - Runs reproducible **E1–E6 IEEE experiments** across 4 schemas/domains (`BigFlow-NIDS 2026`, `NF-UNSW-NB15-v3`, `NF-CSE-CIC-IDS2018-v3`, `CICIDS2017`)
- **Active Host IPS & SIEM Dispatch (`backend/actions/` & `backend/storage/sqlite.ts`):**
  - Executes kernel firewall drops via `execFileSync` (`iptables`/`ip6tables` on Linux, `netsh advfirewall` on Windows in `backend/actions/firewall.ts`) with TTL auto-expiry, dry-run mode, Never-Block infrastructure guard, and rollback audit log
  - Sends SSRF-validated JSON webhooks and RFC 5424 UDP/TCP syslog messages (`backend/actions/siem.ts`)
  - Persists flows, alerts, incidents, firewall rules, whitelist, CBR cases, and scrypt-hashed admin credentials in `node:sqlite` (`logs/aegis.sqlite`)

---

## 2. System Architecture & End-to-End Pipeline

```mermaid
flowchart TD
    subgraph Sensors ["1. Ingestion & Sensor Layer (backend/sensor/packet_sensor.ts)"]
        LOG["Suricata eve.json / Zeek conn.log"] --> NORM["Schema Harmonizer (14 NetFlow v3 Features)"]
        TSHARK["tshark 5-Tuple Flow Aggregator"] --> NORM
        OSSOCK["OS Sockets (ss / netstat + tasklist)"] --> NORM
        APIIN["REST /predict, /simulate, /api/xai/upload-csv"] --> NORM
    end

    subgraph Hybrid ["2. 3-Layer Hybrid Detection Engine (backend/engine.ts)"]
        NORM --> INV["enforceFlowInvariants()"]
        INV --> L1["Layer 1: Deterministic Tree / Suricata Rules"]
        INV --> L2["Layer 2: Calibrated Ensemble (XGB + RF + ET + DT)"]
        INV --> L3["Layer 3: GMM-EM + Isolation Forest + Process Context"]
        L1 --> FUSE{"Risk Fusion + Threshold"}
        L2 --> FUSE
        L3 --> FUSE
    end

    subgraph XAI ["3. XAI, Memory & Drift (backend/ml/)"]
        FUSE --> SHAP["Real TreeSHAP + LIME Reliability"]
        FUSE --> CBR["CaseBaseStore (k-NN Past Incidents)"]
        FUSE --> PSI["DriftMonitor (PSI)"]
        FUSE --> MITRE["MITRE ATT&CK Mapper"]
    end

    subgraph Action ["4. Persistence, IPS & SIEM (backend/storage/ & backend/actions/)"]
        FUSE -->|ATTACK| DB[("SQLite WAL + Rotated CSVs")]
        FUSE -->|Auto-IPS| FW["OS Firewall (iptables / netsh) + TTL"]
        FUSE -->|Alert| SIEM["SSRF-Safe Webhook & RFC 5424 Syslog"]
    end

    subgraph UI ["5. Offline SOC Dashboard (frontend/index.html)"]
        DB --> API["Express Server (backend/app.ts / api/index.ts)"]
        SHAP --> API
        API --> SPA["8-Tab Offline Tailwind Dashboard"]
    end
```

### The 14 Leakage-Free Canonical Features (`CANONICAL_FEATURES` in `backend/ml/datasets.ts`)

IPs, Flow IDs, raw L4 ports, and timestamps are excluded from the ML feature vector so models do not memorize testbed host IP addresses:

| # | Canonical Feature | Meaning |
|---|---|---|
| 1 | `flow_duration_ms` | Bidirectional flow duration in milliseconds (`>= 1`) |
| 2 | `in_bytes` | Forward (source → destination) byte count |
| 3 | `out_bytes` | Backward (destination → source) byte count |
| 4 | `in_pkts` | Forward packet count (`>= 1`) |
| 5 | `out_pkts` | Backward packet count (`>= 0`) |
| 6 | `src_to_dst_iat_mean` | Mean inter-arrival time (ms) in forward direction |
| 7 | `src_to_dst_iat_std` | Std dev of forward inter-arrival times |
| 8 | `dst_to_src_iat_mean` | Mean inter-arrival time (ms) in backward direction |
| 9 | `dst_to_src_iat_std` | Std dev of backward inter-arrival times |
| 10 | `avg_pkt_size` | Mean packet size in bytes (bounded `40..1500` Ethernet MTU) |
| 11 | `pkt_len_std` | Standard deviation of packet lengths (`0..740`) |
| 12 | `tcp_syn_count` | TCP SYN flag count (`<= in_pkts`) |
| 13 | `tcp_psh_count` | TCP PSH flag count (`<= in_pkts + out_pkts`) |
| 14 | `pkts_per_sec` | Total packets per second (`(in_pkts + out_pkts) / (duration_ms / 1000)`) |

`harmonizeRecordToCanonical()` automatically converts both **NetFlow v3** (`IN_BYTES`, `SRC_TO_DST_IAT_MEAN`, `TCP_FLAGS`, etc.) and **CICFlowMeter** (`Flow Duration`, `Total Fwd Packets`, `Bwd Packet Length Std`, etc.) column names into this 14-feature vector.

---

## 3. Project Structure & File Reference

```text
D:\projects\NIDS\
├── backend/                       # Dedicated Backend Directory
│   ├── server.ts                  # Standalone HTTP/HTTPS entrypoint (`npm start`) & graceful shutdown
│   ├── app.ts                     # Express app factory, SPA fallback, middleware & router mounting
│   ├── engine.ts                  # AegisEngine orchestrator wiring ml/, actions/, sensor/, storage/
│   ├── core/
│   │   ├── config.ts              # .env loader, project root, port & serverless flags
│   │   ├── auth.ts                # Timing-safe Bearer auth, scrypt hashing, HMAC sessions, loopback guard
│   │   ├── middleware.ts          # Security headers (CSP/nosniff), CORS allowlist, rate limiters
│   │   ├── security.ts            # Hardened SSRF guards & Never-Block protected IPs
│   │   └── network.ts             # Canonical 5-tuple flow key & OS network interface discovery
│   ├── ml/                        # ML Algorithms, Models, Rules & XAI
│   │   ├── catalog.ts             # MODEL_CATALOG, MITRE ATT&CK map, CSV benchmark loader
│   │   ├── datasets.ts            # 14-feature schema harmonizer, physical invariants, RFC 4180 CSV parser
│   │   ├── trainer.ts             # CART, Random Forest, XGBoost Hist-GBDT, Extra Trees, Platt, TreeSHAP, LIME
│   │   ├── explainability.ts      # E1-E6 experiment runner, fidelity/stability/evasion/trust-score evaluator
│   │   ├── rules.ts               # Layer 1 deterministic tree & Suricata rules
│   │   ├── anomaly.ts             # Layer 3 GMM-EM/IForest anomaly, Process Context, CBR & PSI Drift
│   │   └── manifest.ts            # SHA-256 model artifact manifest verifier/generator
│   ├── actions/                   # Operational Enforcement, Forensics & Alert Actions
│   │   ├── firewall.ts            # OS firewall IPS (netsh/iptables), TTL auto-expiry, audit trail
│   │   ├── siem.ts                # SSRF-safe webhook & RFC 5424 UDP/TCP syslog dispatcher
│   │   ├── forensics.ts           # SSRF-safe remote endpoint probe & PCAP binary exporter
│   │   ├── simulation.ts          # Attack preset feature synthesizer
│   │   └── logs.ts                # 5MB rotated CSV logger for alerts & feedback
│   ├── sensor/
│   │   └── packet_sensor.ts       # Suricata/Zeek tailer, tshark 5-tuple aggregator, OS socket monitor
│   ├── storage/
│   │   ├── sqlite.ts              # Node 22+ node:sqlite WAL persistence layer
│   │   └── node-sqlite.d.ts       # TypeScript declarations for built-in node:sqlite
│   └── routes/
│       ├── auth.routes.ts         # /api/auth/* routes
│       ├── telemetry.routes.ts    # /health, /alerts, /api/incidents, /api/flows/*, /api/capture/*, /system/*
│       ├── ml.routes.ts           # /metrics, /predict, /api/benchmarks/*, /api/explain/*, /api/rules/*, /api/drift/*
│       ├── xai.routes.ts          # /api/xai/* research lab & CSV analysis routes
│       └── actions.routes.ts      # /simulate, /api/probe, /api/proxy, /api/pcap/export, /api/firewall/*, /api/settings*
├── api/
│   └── index.ts                   # Vercel serverless function entrypoint (exports Express app)
├── scripts/
│   ├── train_xai_nids.ts          # CLI trainer (`npm run train [--csv path]`)
│   └── verify_e2e.ts              # 15 automated unit, ML, SSRF, SQLite & HTTP E2E tests (`npm test`)
├── frontend/
│   ├── index.html                 # 8-tab SOC & XAI single-page dashboard
│   ├── src/input.css              # Tailwind CSS v4 source
│   ├── assets/aegis.css           # Compiled offline Tailwind CSS bundle (`npm run build:css`)
│   └── assets/icons.js            # Offline inline SVG replacements for Material Symbols
├── data/                          # Sample NetFlow v3 & CICFlowMeter CSV files for XAI lab & tests
├── models/
│   ├── xai_nids_v3_bundle.json    # Pre-trained calibrated JSON ensemble + feature baselines
│   └── manifest.json              # SHA-256 integrity manifest of model artifacts
├── results/
│   ├── xai_nids_ieee_experiments.json # E1-E6 benchmark and cross-dataset shift report
│   ├── metrics/model_comparison.csv   # Model comparison metrics table
│   ├── graphs/model_comparison.png    # Benchmark visual chart
│   └── confusion_matrices/*.png       # Confusion matrix plots rendered in Benchmarks tab
├── docs/
│   ├── MANUAL_AND_LEARNING_GUIDE.md   # This complete manual and study guide
│   ├── AEGIS_NIDS_2Day_Learning_Guide.docx
│   └── AEGIS_NIDS_Project_Report.docx
├── deploy/
│   ├── aegis-nids.service         # Linux systemd unit with CAP_NET_RAW & CAP_NET_ADMIN
│   └── nginx-tls.conf             # Nginx HTTPS reverse-proxy configuration
├── Dockerfile & docker-compose.yml # Container build & compose deployment
├── vercel.json & .vercelignore    # Vercel serverless build & routing configuration
├── .env.example & .env            # Environment configuration template & local config (gitignored)
├── package.json & tsconfig.json   # npm scripts & strict TypeScript config
└── README.md                      # Quick-start project overview
```

*(Note: raw offline dataset archives in `Dataset/` are excluded from Vercel/Git deploys via `.gitignore` and `.vercelignore` and are not executed by the Node.js runtime.)*

---

## 4. Setup & Operations Manual

### A. Prerequisites
- **Node.js 22.x or 24.x** (provides built-in `node:sqlite` used by `backend/storage/sqlite.ts`).
- **Optional for live raw packet capture:** `tshark` (Wireshark/Npcap on Windows, `tshark` + `libpcap` on Linux) or Suricata (`eve.json`) / Zeek (`conn.log`).
- **Optional for OS firewall enforcement:** Administrator privileges (Windows `netsh advfirewall`) or `root` / `CAP_NET_ADMIN` (Linux `iptables`/`ip6tables`).

### B. Local Development & Live Demo

```powershell
# 1. Install dependencies
npm install

# 2. Build offline CSS and verify TypeScript types
npm run build

# 3. (Optional) Re-train models & refresh sample CSVs in data/
npm run train
# Or train from a real NetFlow v3 / CICIDS CSV:
# npm run train -- --csv D:\path\to\NF-UNSW-NB15-v3.csv --max-rows 4000

# 4. Start the server (auto-loads .env if present)
npm start
```

Open **`http://localhost:3000/`** in your browser.

To run the automated test suite while the server is running on port `3000`:
```powershell
npm test
```

### C. Docker Deployment (Linux Host)
```bash
cp .env.example .env
# Set AEGIS_ADMIN_PASSCODE and AEGIS_ALLOWED_ORIGINS in .env
docker compose up -d --build
```
To capture real host network traffic and enforce `iptables` from Docker on Linux, uncomment `network_mode: host` and `cap_add: [NET_ADMIN, NET_RAW]` in `docker-compose.yml`.

### D. Linux `systemd` + Nginx TLS
1. Copy project to `/opt/aegis-nids`, create `/opt/aegis-nids/.env`, run `npm install && npm run build`.
2. Copy `deploy/aegis-nids.service` to `/etc/systemd/system/aegis-nids.service` and run:
   ```bash
   sudo systemctl daemon-reload
   sudo systemctl enable --now aegis-nids
   ```
3. Configure TLS reverse proxy with `deploy/nginx-tls.conf` (or set `AEGIS_TLS_CERT` and `AEGIS_TLS_KEY` for native Node.js HTTPS).

### E. Vercel Deployment & Connecting to a Respective Host System
1. Push the repository (including `vercel.json`, `.vercelignore`, `api/index.ts`, `package.json`) to GitHub.
2. Import the repository in Vercel (`Build Command`: `npm run build`, Node.js `22.x`).
3. In **Vercel Project Settings → Environment Variables**, set:
   - `AEGIS_ADMIN_PASSCODE` = your chosen 8+ character password (required for stateless multi-instance login)
   - `AEGIS_DRY_RUN` = `1`
   - `AEGIS_API_TOKEN` = optional static bearer token
4. **How Vercel mode behaves:**
   - Runs XAI Research Lab, TreeSHAP/LIME reliability evaluation, CSV upload & harmonization, What-If analyzer, Simulation Lab, Benchmarks, Suricata/PCAP export, and public Endpoint Probe cleanly in serverless mode (`CLOUD_SERVERLESS`).
   - Does **not** capture packets on your personal laptop or alter your laptop's firewall from the cloud.
5. **To monitor/control a specific Windows or Linux machine from your Vercel URL:**
   - Run AEGIS locally/on the target machine (`npm start` or Docker) with `AEGIS_ALLOWED_ORIGINS=https://your-app.vercel.app` (or `https://*.vercel.app`) and `AEGIS_ADMIN_PASSCODE` set in its `.env`.
   - Expose port `3000` over HTTPS (e.g., Cloudflare Tunnel or Nginx TLS).
   - Open your Vercel dashboard → **Settings → API Base URL** (or open `https://your-app.vercel.app/?apiBase=https://your-host.example.com`) → click **Connect & Test** → sign in with your host's admin passcode.

---

## 5. Environment Variables Reference

| Variable | Default | Purpose |
|---|---|---|
| `PORT` | `3000` | HTTP/HTTPS listen port |
| `AEGIS_ADMIN_PASSCODE` | *(empty)* | Remote operator login passcode (min 8 chars). If unset locally, first-run `/api/auth/bootstrap` lets you claim one in SQLite |
| `AEGIS_API_TOKEN` | *(random hex)* | Static Bearer / `X-AEGIS-Token` secret for CI & headless clients |
| `AEGIS_ALLOWED_ORIGINS` | *(loopback only)* | Comma-separated CORS allowlist (supports exact origins and subdomain wildcards like `https://*.vercel.app`) |
| `AEGIS_ALLOW_REMOTE_TOKEN` | `0` | Keep `0` in production so `GET /api/auth/token` only serves loopback (`127.0.0.1` / `::1`) |
| `AEGIS_FLOW_LOG_PATH` | *(empty)* | Path to live Suricata `eve.json` or Zeek `conn.log` to tail |
| `AEGIS_CAPTURE_INTERFACE` | `any` (`1` on Win) | Capture interface passed to `tshark -i` |
| `AEGIS_ENABLE_PCAP` | `1` | Set `0` to disable `tshark` and use OS socket telemetry (`ss`/`netstat`) only |
| `AEGIS_DRY_RUN` | `0` | Set `1` to simulate firewall rules in audit log without touching OS `iptables`/`netsh` |
| `AEGIS_ALLOW_LOCAL_SYSLOG` | `0` | Set `1` only if forwarding RFC 5424 syslog to `127.0.0.1` / `::1` |
| `AEGIS_TRAIN_CSV` | *(empty)* | Path to real NetFlow v3 / CICIDS CSV used by `npm run train` |
| `AEGIS_TLS_CERT` / `AEGIS_TLS_KEY` | *(empty)* | Paths to PEM cert & key for native HTTPS (`backend/server.ts`) |
| `AEGIS_DATA_DIR` | `logs/` (`/tmp` on Vercel) | Override directory for SQLite DB and rotated CSV logs |
| `AEGIS_TEST_URL` | `http://127.0.0.1:3000` | Target URL used by `npm test` |

---

## 6. REST API Reference

### Authentication & Status
- `GET /api/auth/status` — Returns auth mode (`env_passcode`, `scrypt_db`, `first_run_unclaimed`), `needs_bootstrap`, `is_loopback`, `authenticated`
- `GET /api/auth/token` — Loopback-only (`127.0.0.1`/`::1`) token handoff unless `AEGIS_ALLOW_REMOTE_TOKEN=1`
- `POST /api/auth/bootstrap` — One-time first-run passcode setup (only when `AEGIS_ADMIN_PASSCODE` is unset and DB is empty)
- `POST /api/auth/login` — Exchanges admin passcode for an 8-hour HMAC-signed Bearer session token
- `POST /api/auth/logout` — Revokes current session token

### Telemetry, Detection & Forensics
- `GET /health` — Engine status, `serverless` flag, `capture_mode`, SQLite row counts, PSI drift, SIEM stats
- `GET /api/flows/recent?limit=50` — Recent classified flows with TreeSHAP, CBR, and MITRE metadata
- `GET /alerts?limit=50` & `GET /api/incidents` — Recent alerts & grouped incident timelines
- `GET /system/overview?working_only=1` (`& /system/windows`, `/system/ports`) — Live OS sockets & processes
- `POST /predict` *(Auth)* — 3-layer hybrid scoring on a flow feature dictionary
- `POST /simulate` *(Auth)* — Synthetic attack burst (`portscan`, `dos`, `ddos`, `bruteforce`, `webattack`, `pingofdeath`, `zeroday`, `benign`, `mixed`)
- `POST /api/evaluate/adversarial` — Measures timing-jitter & packet-padding evasion impact (Supervised vs Hybrid)
- `GET /api/probe` / `POST /api/probe` *(Auth + SSRF guard)* — Reverse DNS, HTTP/HTTPS headers, Cloudflare detection
- `GET /api/proxy` *(Auth + SSRF guard)* — Safe server-side HTTP/HTTPS previewer (redirects disabled)
- `GET /api/pcap/export` — Downloads a Wireshark-compatible `.pcap` capture for a flow 5-tuple

### Explainable AI (XAI) & Research Pipeline
- `GET /metrics` & `GET /api/benchmarks/protocol` — Model benchmarks, latency percentiles, per-class recall, ablation study
- `GET /api/explain/models` & `POST /api/explain/whatif` — Per-model feature importances & interactive What-If scoring
- `GET /api/xai/datasets` & `GET /api/xai/experiments` — Dataset catalog and live E1–E6 experiment results
- `POST /api/xai/evaluate-flow` — Single-flow TreeSHAP vs LIME + fidelity/stability/evasion/trust report
- `GET /api/xai/sample-csv/:dataset` — Downloads sample NetFlow v3 CSV (`bigflow_nids_2026`, `nf_unsw_nb15_v3`, `nf_cicids2018_v3`, `cicids2017`)
- `POST /api/xai/upload-csv` — Batch-harmonizes and classifies up to 120 CSV rows + XAI reliability summary
- `POST /api/xai/trust-mode` *(Auth)* — Toggles Trust-Aware Explanation Redaction
- `POST /api/xai/retrain` *(Auth)* — Retrains models & refreshes E1–E6 metrics

### IPS, Rules, Drift, SIEM & Settings
- `POST /api/capture/start` & `POST /api/capture/stop` *(Auth)*
- `GET /api/firewall/rules`, `GET /api/firewall/audit`
- `POST /api/firewall/block`, `POST /api/firewall/unblock`, `POST /api/firewall/bulk-block` *(Auth)*
- `GET /api/whitelist`, `POST /api/whitelist/add`, `POST /api/whitelist/remove` *(Auth)*
- `GET /api/settings` *(Auth)*, `POST /api/settings` *(Auth)*, `POST /api/settings/test-webhook` *(Auth)*
- `GET /api/rules/tree`, `GET /api/rules/suricata`, `GET /api/drift/status`, `GET /api/models/manifest`, `GET /api/feedback`, `POST /api/feedback` *(Auth)*

---

## 7. SOC Dashboard User Guide

1. **SOC Live Detection (`#soc-dashboard`):** Real-time flow feed, KPI cards, Layer 1/Layer 3 counters, pause/resume stream, flow inspection modal (5-tuple, TreeSHAP breakdown, CBR matches, analyst feedback, PCAP export, IPS block).
2. **Host Monitor (`#host-monitor`):** Live OS TCP/UDP sockets, PID-to-process mapping, active Wi-Fi/NIC card, and differential `[+] NEW` / `[-] CLOSED` socket lifecycle log (paused automatically when tab is hidden).
3. **Threat Dossier (`#threat-dossier`):** Incident groups (`src_ip | category | dst_ip`), severity filters, MITRE ATT&CK links, bulk IPS mitigation.
4. **Simulation Lab (`#attack-simulation-lab`):** Attack preset simulator + Adversarial Perturbation Robustness tester.
5. **Explainability Hub (`#ml-explainability-hub`):** Compare XGBoost, Random Forest, Extra Trees, Decision Tree, and Soft-Voting Ensemble; run live What-If sliders; inspect Layer 1 rules & PSI drift status.
6. **XAI Research Lab (`#xai-research-lab`):** Inspect E1–E6 experiments, evaluate TreeSHAP vs LIME stability/evasion on any flow, toggle Trust-Aware mode, download/upload NetFlow v3 or CICFlowMeter CSVs, and retrain live.
7. **Benchmarks (`#model-benchmarks`):** Cross-day F1, PR-AUC, ROC-AUC, FPR/hour, latency breakdown, ablation study, and confusion matrix plots.
8. **Settings (`#siem-settings`):** Switch active model, adjust confidence threshold, toggle Dry-Run IPS, switch **API Base URL** (for connecting Vercel UI to a live host), configure webhooks & RFC 5424 syslog, manage firewall rules & whitelist, and verify `models/manifest.json` SHA-256 digests.

---

## 8. Security Controls Built In

- **Loopback Token Guard & Scrypt Auth (`backend/core/auth.ts` & `backend/routes/auth.routes.ts`):** `/api/auth/token` rejects non-loopback sockets and spoofed `X-Forwarded-For` headers; remote sessions use `crypto.scryptSync` password verification, `crypto.timingSafeEqual` comparisons, and HMAC-SHA256 signed Bearer tokens.
- **Explicit CORS & CSP (`backend/core/middleware.ts`):** Never reflects arbitrary `Origin` headers; rejects disallowed CORS preflights (`403`); strips `x-powered-by`; enforces strict CSP (`script-src 'self' 'unsafe-inline'`, `object-src 'none'`).
- **Hardened SSRF Defense (`backend/core/security.ts`):** Blocks `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, `127.0.0.0/8`, `0.0.0.0/8`, `169.254.0.0/16` (cloud metadata), `::`, `::1`, `fc00::/7`, `fe80::/10`, IPv4-mapped IPv6 (`::ffff:127.0.0.1`, hex `::ffff:7f00:1`), internal hostnames (`.local`, `.internal`, `metadata.google.internal`), DNS resolution to private IPs, and `redirect: 'manual'` on upstream fetches.
- **No Shell Injection (`backend/actions/firewall.ts` & `backend/sensor/packet_sensor.ts`):** Uses `execFileSync` / `spawn` with argument arrays (`['netsh', ...]`, `['iptables', ...]`, `['tshark', ...]`) and validated IPs (`net.isIP`).
- **CSV Formula-Injection Protection (`backend/ml/datasets.ts`):** Prefixes cells starting with `=`, `+`, `-`, `@`, `\t`, `\r` (unless strictly numeric) with `'`, and parses quoted RFC 4180 CSVs cleanly.
- **Parameterized SQLite Queries (`backend/storage/sqlite.ts`):** Uses prepared `?` placeholders across all tables and WAL mode.
- **Sliding-Window Rate Limiter (`backend/core/middleware.ts`):** `300 req/min` on `/api/*` and `40 req/min` on auth/login/bootstrap endpoints with `X-RateLimit-*` and `Retry-After` headers.

---

## 9. What to Learn & Study Roadmap

Use this project as a hands-on syllabus across 5 engineering tracks. Open the referenced files and trace each concept in code:

### Track 1: Network Traffic & Flow Engineering (Days 1–2)
- **Concepts to learn:**
  - Packet vs. Flow: why NIDS ML models classify **bidirectional 5-tuple flows** `(src_ip, src_port, dst_ip, dst_port, proto)` instead of raw packet payloads (works even on encrypted TLS traffic).
  - Flow statistics: Inter-Arrival Times (IAT mean/std), packet-length variance, TCP flag ratios (`SYN` floods vs `PSH` interactive sessions), Ethernet MTU bounds (`40..1500` bytes).
  - **Data Leakage in NIDS:** why including IP addresses, Flow IDs, timestamps, or raw ephemeral ports causes models to overfit a lab topology and fail on new networks.
  - Tools: `tshark`, `Npcap`/`libpcap`, Suricata (`eve.json`), Zeek (`conn.log`), Linux `ss`, Windows `netstat`.
- **Inspect in code:** [backend/sensor/packet_sensor.ts](file:///D:/projects/NIDS/backend/sensor/packet_sensor.ts), `canonicalFlowKey()` in [backend/core/network.ts](file:///D:/projects/NIDS/backend/core/network.ts), `CANONICAL_FEATURES` & `enforceFlowInvariants()` in [backend/ml/datasets.ts](file:///D:/projects/NIDS/backend/ml/datasets.ts).

### Track 2: Applied ML & Hybrid Intrusion Detection (Days 3–4)
- **Concepts to learn:**
  - **CART Decision Trees** (Gini impurity splitting) vs. **Bagging** (**Random Forest**, **Extra Trees** — parallel variance reduction) vs. **Gradient Boosting** (**XGBoost Histogram GBDT** — sequential second-order `g/h` log-odds residual optimization with L2 regularization).
  - **Probability Calibration (Platt Scaling):** fitting logistic sigmoid parameters `(a, b)` on a held-out calibration split so tree scores reflect true probabilities.
  - **Chronological 65/15/20 Splits & Cross-Dataset Shift:** evaluating generalization across unseen attack classes (`NF-UNSW-NB15-v3`, `NF-CSE-CIC-IDS2018-v3`, `CICIDS2017`).
  - **Unsupervised Zero-Day Detection & Drift:** Gaussian Mixture / Mahalanobis Z-score log-likelihood + Isolation Forest proxy + Population Stability Index (`PSI >= 0.25` alert threshold).
- **Inspect in code:** [backend/ml/trainer.ts](file:///D:/projects/NIDS/backend/ml/trainer.ts), `evaluateUnsupervisedAnomaly()` & `DriftMonitor` in [backend/ml/anomaly.ts](file:///D:/projects/NIDS/backend/ml/anomaly.ts), `evaluateHybridFlow()` in [backend/engine.ts](file:///D:/projects/NIDS/backend/engine.ts).

### Track 3: Trustworthy Explainable AI (XAI) & Adversarial ML (Days 5–6)
- **Concepts to learn:**
  - **TreeSHAP (path-weighted attribution):** exact additive decomposition (`base_value + sum(phi_i) == f(x)`).
  - **LIME:** local surrogate weighted Ridge Regression (`(X^T W X + λI)^-1 X^T W y`) around feasible perturbed neighbors.
  - **Why XAI needs Reliability Auditing:**
    - *Fidelity* (additivity error / local `R²`)
    - *Stability* (cosine similarity under ±5% feasible timing/size jitter)
    - *Agreement* (Top-5 Jaccard & Spearman rank correlation between TreeSHAP and LIME — structural diagnostic, not proof of correctness)
    - *Comprehensiveness* (confidence drop when masking top-3 features to benign medians)
    - *Evasion Exposure & Trust-Aware Defense:* why publishing exact feature thresholds lets attackers craft evasion flows, and how coarsening/redacting weights mitigates SHAP-guided evasion.
- **Inspect in code:** `computeRealTreeShap()` & `computeRealLime()` in [backend/ml/trainer.ts](file:///D:/projects/NIDS/backend/ml/trainer.ts), `evaluateFlowExplanationReliability()` & `runFullTrainingAndExperiments()` in [backend/ml/explainability.ts](file:///D:/projects/NIDS/backend/ml/explainability.ts).

### Track 4: Application & Defensive Systems Security (Days 7–8)
- **Concepts to learn:**
  - **Authentication & Cryptography:** `scrypt` salted password hashing, `crypto.timingSafeEqual` (preventing timing side-channels), stateless HMAC-SHA256 tokens, loopback trust boundaries.
  - **SSRF Prevention:** blocking RFC1918, loopback `127.0.0.0/8`, metadata `169.254.169.254`, IPv4-mapped IPv6 (`::ffff:127.0.0.1` / hex forms), DNS rebinding checks, and HTTP redirect disabling.
  - **Web & Data Security:** explicit CORS allowlists, Content-Security-Policy (CSP), sliding-window rate limiting, command-injection avoidance (`execFileSync` arrays vs shell strings), CSV formula-injection neutralization, parameterized SQL queries.
- **Inspect in code:** [backend/app.ts](file:///D:/projects/NIDS/backend/app.ts), `validateSafeProbeTarget()` & `validateSafeWebhookUrl()` in [backend/core/security.ts](file:///D:/projects/NIDS/backend/core/security.ts), `sanitizeCsvCell()` in [backend/ml/datasets.ts](file:///D:/projects/NIDS/backend/ml/datasets.ts), [backend/storage/sqlite.ts](file:///D:/projects/NIDS/backend/storage/sqlite.ts).

### Track 5: Production Deployment & Observability (Days 9–10)
- **Concepts to learn:**
  - Node 22+ built-in APIs (`node:sqlite`, `node:dgram`, `node:net`, `node:crypto`, `node:https`) with minimal external dependencies.
  - Offline frontend asset bundling (`@tailwindcss/cli` v4 + local SVG sprite/icon mapping for air-gapped SOCs).
  - Linux capabilities (`CAP_NET_RAW`, `CAP_NET_ADMIN` instead of full root in `systemd`/Docker), Nginx TLS termination, RFC 5424 structured syslog, and stateful host vs stateless serverless (`Vercel`) architecture tradeoffs.
- **Inspect in code:** [Dockerfile](file:///D:/projects/NIDS/Dockerfile), [docker-compose.yml](file:///D:/projects/NIDS/docker-compose.yml), [deploy/aegis-nids.service](file:///D:/projects/NIDS/deploy/aegis-nids.service), [deploy/nginx-tls.conf](file:///D:/projects/NIDS/deploy/nginx-tls.conf), [vercel.json](file:///D:/projects/NIDS/vercel.json), [api/index.ts](file:///D:/projects/NIDS/api/index.ts).

---

## 10. Viva & Technical Interview Questions

1. **Why harmonize to 14 canonical features instead of using all 78 CICFlowMeter features?**  
   NetFlow v3 (`NF-UNSW-NB15-v3`, `BigFlow-NIDS`) and CICFlowMeter (`CICIDS2017`) have different feature sets. Mapping to 14 shared directional byte, packet, IAT, size, and TCP flag features—while excluding IPs, ports, and timestamps—prevents dataset topology leakage and enables cross-dataset generalization.
2. **Why combine Rules (Layer 1) + Supervised Ensemble (Layer 2) + Unsupervised Anomaly (Layer 3)?**  
   Layer 1 catches obvious high-rate signatures deterministically at microsecond cost; Layer 2 handles complex multi-feature decision boundaries; Layer 3 catches novel/zero-day or timing-evaded flows where supervised confidence drops below threshold.
3. **Why does TreeSHAP outperform LIME in speed and fidelity here?**  
   `computeRealTreeShap` traverses only the active decision path of the trained trees (deterministic, satisfies additivity, ~12× faster), whereas `computeRealLime` must generate and score dozens of perturbed neighbors and fit a local Ridge surrogate.
4. **How do you prevent SSRF in the Endpoint Probe and Webhook tester?**  
   `validateSafeProbeTarget` and `validateSafeWebhookUrl` reject private/RFC1918, loopback, link-local/cloud metadata (`169.254.169.254`), unspecified, multicast, and IPv4-mapped IPv6 (`::ffff:*`) addresses, resolve DNS before connecting, and fetch with `redirect: 'manual'`.
5. **Why can't Vercel serverless alone sniff host packets or block host firewall traffic?**  
   Serverless functions run in short-lived isolated cloud containers without access to your workstation/LAN NIC (`Npcap`/`libpcap`) or OS kernel firewall. AEGIS handles this via `CLOUD_SERVERLESS` mode for cloud XAI/API work plus an `API Base URL` switcher in Settings to connect securely over CORS + Bearer auth to a host sensor.

---

## 11. Troubleshooting

- **`npm test` fails with connection refused:** Start `npm start` first (or test against a custom port with `AEGIS_TEST_URL=http://127.0.0.1:3099 npm test`).
- **`Capture Sensor` shows `OS_SOCKET_FLOW` instead of `TSHARK_PCAP` on Windows:** Install Wireshark/tshark with Npcap, ensure `tshark` is on `PATH`, set `AEGIS_CAPTURE_INTERFACE` to your interface index (from `tshark -D`), and run with capture permissions.
- **`Firewall block` says `Requires CAP_NET_ADMIN / root privileges` or `Policy Enforced`:** Run Node/Docker with Administrator (Windows) or `CAP_NET_ADMIN` (Linux) and ensure `AEGIS_DRY_RUN=0`.
- **`401 Unauthorized` when opening remotely or on Vercel:** Set `AEGIS_ADMIN_PASSCODE` (min 8 chars) in `.env` / Vercel Environment Variables and sign in via the operator modal.
- **Vercel dashboard cannot connect to your local host backend:** Set `AEGIS_ALLOWED_ORIGINS=https://your-app.vercel.app` in your local `.env`, expose port `3000` over HTTPS (e.g., Cloudflare Tunnel or Nginx TLS), and click **Connect & Test** in Settings.
