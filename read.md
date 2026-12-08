# AEGIS Enterprise NIDS & IPS — System Reference Manual (v2)

> **Adaptive Ensemble Guard & Intrusion System (AEGIS)**
> Host-centric hybrid Network Intrusion Detection & Prevention System
> Ensemble ML • Process-level socket telemetry • Explainable AI • Host firewall response

**Document status:** v2 — revises the original manual. Section 12 lists every correction made to v1. Section 13 compares AEGIS with existing solutions. Section 14 is the development plan.

## Table of Contents

1. [Executive Overview](#1-executive-overview)
2. [Architecture (Current and Target)](#2-architecture-current-and-target)
3. [The Pipeline, Phase by Phase](#3-the-pipeline-phase-by-phase)
4. [Why `.pkl` Files, and Their Risks](#4-why-pkl-files-and-their-risks)
5. [Project Structure](#5-project-structure)
6. [Launcher & CLI Reference](#6-launcher--cli-reference)
7. [REST API Reference](#7-rest-api-reference)
8. [SOC Dashboard Reference](#8-soc-dashboard-reference)
9. [What "Block in Firewall" Does (NIDS vs IPS)](#9-what-block-in-firewall-does-nids-vs-ips)
10. [Requirements](#10-requirements)
11. [Troubleshooting & FAQ](#11-troubleshooting--faq)
12. [Corrections to v1](#12-corrections-to-v1)
13. [AEGIS vs Existing Solutions](#13-aegis-vs-existing-solutions)
14. [Improvement Plan & Roadmap](#14-improvement-plan--roadmap)
15. [Evaluation Protocol](#15-evaluation-protocol)
16. [Coursework Mapping](#16-coursework-mapping)

---

## 1. Executive Overview

**AEGIS-NIDS** detects malicious network flows with an ensemble of **XGBoost**, **Random Forest** and **Extra Trees** trained on **CICIDS2017**, links each flow to the local process that owns the socket, explains each alert, and can respond by injecting drop rules into the host firewall (Windows `netsh advfirewall`, Linux `iptables`).

### What it does today
* **Flow classification** on the CICIDS2017 feature space (78 features). Model inference latency is typically 0.8–3.2 ms per flow. This is *model* latency; end-to-end latency (capture → flow completion → features → verdict) is bounded by the flow window (default 5 s) and should be reported separately.
* **Process-to-socket mapping**: ties IP/port tuples to applications (Chrome, Edge, Firefox, Python, VS Code).
* **Socket lifecycle tracking**: separates active (`ESTABLISHED`, `LISTEN`) from lingering (`TIME_WAIT`, `CLOSE_WAIT`) sockets.
* **Active response (IPS)**: kernel-level block/unblock of an IP, persisted in `logs/blocked_ips.json`.
* **Deep Flow Forensics modal**: 5-tuple, process, confidence meter, top features, firewall toggle.
* **Integrations**: PCAP export (Wireshark), Discord/Slack webhooks, RFC 5424 Syslog, persistent whitelist.

### What it is *not* (be honest in the report)
* Not a line-rate sensor. Suricata/Snort/Zeek handle multi-gigabit traffic; AEGIS is a single-host tool.
* The headline accuracy (>99.6%) comes from CICIDS2017 test splits. That dataset has known labeling errors and heavy duplication, and live-captured features differ from CICFlowMeter's. Real-world accuracy must be measured separately (Section 15).

---

## 2. Architecture (Current and Target)

### 2.1 Current

```mermaid
flowchart TD
    subgraph Capture ["1. Ingestion"]
        NIC["NIC"] --> Scapy["Scapy sniffer"]
        Sim["Traffic simulator / replay"] --> FlowQ["Flow queue"]
        Scapy --> FlowQ
    end
    subgraph Flow ["2. Flow formation & features"]
        FlowQ --> FB["FlowBuilder"]
        FB --> FE["FeatureExtractor (78 features)"]
    end
    subgraph ML ["3. Ensemble"]
        FE --> Scaler["scaler.pkl"]
        Scaler --> XGB["XGBoost"]
        Scaler --> RF["Random Forest"]
        Scaler --> ET["Extra Trees"]
        XGB --> Verdict{"Verdict"}
        RF --> Verdict
        ET --> Verdict
    end
    subgraph Response ["4. Alerting & IPS"]
        Verdict -->|0| Log["Normal flow log"]
        Verdict -->|1| AM["AlertManager"]
        AM --> XAI["ModelExplainer"]
        AM --> FW["Firewall controller"]
    end
    subgraph UI ["5. API & Dashboard"]
        SysMon["System monitor"] --> API["REST API :8000"]
        Verdict --> API
        AM --> API
        API --> Dash["Web dashboard :8501"]
    end
```

### 2.2 Target (v2 design)

```mermaid
flowchart TD
    A["Capture (Scapy / NFStream)"] --> B["Flow builder (correct canonical key)"]
    B --> C["Feature extractor (validated vs CICFlowMeter)"]
    C --> D1["Layer 1: Signature / rule layer (extracted tree rules, Suricata-style)"]
    C --> D2["Layer 2: Supervised ensemble (calibrated)"]
    C --> D3["Layer 3: Unsupervised anomaly (Isolation Forest / GMM-EM) for zero-day"]
    D1 --> F["Fusion & triage (risk score)"]
    D2 --> F
    D3 --> F
    F --> G["Explain: SHAP + similar past cases (CBR) + MITRE ATT&CK tag"]
    G --> H["Response policy: alert → quarantine → timed block (TTL), whitelist-protected"]
    H --> I["Authenticated API + dashboard + SIEM"]
    J["Process/socket context (psutil)"] --> F
    K["Drift monitor + analyst feedback loop"] --> D2
    I --> K
```

---

## 3. The Pipeline, Phase by Phase

### Phase 1 — Capture & ingestion
* Packets are captured with `scapy.all.sniff` (Npcap on Windows, `PF_PACKET` on Linux). Requires Administrator/root.
* The **Traffic Simulator** replays `Dataset/processed/X_test.pkl` for testing without elevated privileges.

### Phase 2 — Bidirectional flow formation
A flow is identified by a canonical 5-tuple. **Sort the two endpoints as `(ip, port)` pairs**, do not take min/max of IPs and ports independently:

```python
a, b = (src_ip, src_port), (dst_ip, dst_port)
key = (min(a, b), max(a, b), protocol)   # endpoints stay paired
```

Taking `min(IP)` and `min(port)` separately can pair an IP with the *other* host's port and merge or split flows incorrectly (see Section 12).

* The first packet's direction defines "forward" (client → server).
* A flow ends on `FIN`/`RST`, or after an idle timeout (default 5.0 s sliding window). Also enforce an **active timeout** (e.g. 120 s) so long-lived flows are classified while still in progress.

### Phase 3 — Feature extraction (CICIDS2017 vector)
Computes the CICIDS2017 statistics: flow duration and rates; forward/backward packet length min/mean/max/std; inter-arrival times (flow, fwd, bwd); TCP flag counts (`SYN`, `ACK`, `FIN`, `RST`, `PSH`, `URG`); header lengths; sub-flow, active and idle statistics.

**Validation requirement:** CICIDS2017 was produced by CICFlowMeter, which has known quirks. Live features from AEGIS's own extractor must be compared against CICFlowMeter (or NFStream) on the same PCAP. Any systematic difference is *domain shift* and will reduce live accuracy below benchmark accuracy.

### Phase 4 — Ensemble classification
1. Vector is ordered by `models/feature_columns.pkl`.
2. Normalized by `models/scaler.pkl`, z = (x − μ) / σ.
3. Classified by the active model: XGBoost (boosted trees), Random Forest (100 bagged trees), Extra Trees (randomized splits).
4. Output: `prediction` (0/1), `probability`, `processing_time_ms`.

**v2 change:** combine the three models by soft voting or stacking, and **calibrate** probabilities (isotonic/Platt) so that "99% confidence" means 99% in practice and the threshold slider is meaningful.

### Phase 5 — Explainable AI
`ModelExplainer` reports the top 3 contributing features per alert, for example `Bwd Packet Length Std`, `Flow IAT Min`, `SYN Flag Count`. Tree feature importance is *global*. For true per-alert attribution use **SHAP TreeExplainer** (Section 14).

### Phase 6 — Alert aggregation & suppression
`AlertManager` suppresses repeat alerts from the same source IP for 30 s (counting them instead), honors the whitelist, and logs to `logs/alerts.csv`. **v2 change:** aggregate by (source, attack type, target) and keep a count and first/last-seen so a flood becomes one incident, not one per IP-window.

### Phase 7 — Active host firewall defense (IPS)
On **Block IP**:
* Windows: `netsh advfirewall firewall add rule name="AEGIS_Block_<IP>" dir=in action=block remoteip=<IP>`
* Linux: `iptables -A INPUT -s <IP> -j DROP`

Safety requirements (v2): validate the IP with `ipaddress.ip_address()` and pass arguments as a list (never a shell string); never block the gateway, DNS, loopback or whitelisted hosts; block with a **TTL** and auto-expire; add an `OUTPUT`/`dir=out` rule when blocking a compromised destination.

### Phase 8 — Socket & window lifecycle tracker
Queries the OS socket table (`psutil.net_connections`), maps PIDs to processes/windows, and classifies sockets as **Working** (`ESTABLISHED`, `LISTEN`, active UDP) or **Closing** (`TIME_WAIT`, `CLOSE_WAIT`, `FIN_WAIT`). Closed tabs disappear from the working view.

---

## 4. Why `.pkl` Files, and Their Risks

`.pkl` files store *trained state* (tree split thresholds, scaler means/stds, column order), not logic. Training on ~2.8 M records takes 15–45 minutes; loading a `.pkl` takes about 0.05 s.

| File | Contents |
| :--- | :--- |
| `models/xgboost.pkl` | Trained XGBoost ensemble |
| `models/random_forest.pkl` | scikit-learn RandomForest (100 trees) |
| `models/extra_trees.pkl` | scikit-learn ExtraTrees |
| `models/scaler.pkl` | Fitted `StandardScaler` (`mean_`, `scale_` for 78 features) |
| `models/feature_columns.pkl` | Ordered feature-name list; guarantees column alignment |
| `Dataset/processed/X_test.pkl`, `y_test.pkl` | Pre-scaled test arrays for simulation replay |

**Security warning:** unpickling a file executes arbitrary code. Only load `.pkl` files you trained yourself. v2 plan: store XGBoost as native JSON/UBJ, export sklearn models to ONNX or `skops`, and record a SHA-256 of each artifact in `models/manifest.json`, verified at startup.

---

## 5. Project Structure

```text
D:\projects\NIDS\
├── run.py                    # Unified launcher
├── main.py                   # CLI: preprocess, train, compare, capture, simulate
├── backend.py / frontend.py  # Root launcher aliases
├── requirements.txt
├── design.md
├── read.md                   # This manual
├── backend/backend.py        # Threaded REST API (port 8000)
├── frontend/                 # SOC dashboard (index.html, frontend.py on 8501)
├── stitch_aegis_enterprise_nids_dashboard/index.html   # synced copy of dashboard
├── src/
│   ├── engine/    alert_manager, explainability, firewall_manager, live_engine,
│   │              packet_capture, pcap_exporter, predictor, siem_forwarder,
│   │              system_monitor, traffic_simulator
│   ├── models/    compare_models, train_extra_trees, train_random_forest, train_xgboost
│   └── pipeline/  feature_extractor, feature_selection, flow_builder, preprocessing
├── models/        # .pkl artifacts + best_model.txt
├── Dataset/       # raw/ (CICIDS2017 CSVs) and processed/ (X/y train/test)
├── results/       # metrics/ and confusion_matrices/
├── logs/          # alerts.csv, blocked_ips.json, whitelist.json, settings.json
└── tests/         # 7 test modules (18 tests)
```

**Planned additions (v2):** `src/engine/anomaly.py` (unsupervised layer), `src/engine/rules.py` (extracted rules), `src/engine/cbr.py` (case retrieval), `src/engine/drift.py`, `src/engine/mitre.py`, `src/engine/auth.py`, `notebooks/` (Jupyter experiments), `report/` (written report), `models/manifest.json`.

---

## 6. Launcher & CLI Reference

### `run.py`
```bash
python run.py                      # interactive menu
python run.py --both               # backend + frontend (recommended)
python run.py --backend [--port 8000]
python run.py --frontend [--port 8501]
python run.py --simulate           # console simulation
python run.py --test               # 18 unit tests
python run.py --train              # train RF, ET, XGBoost
python run.py --compare            # benchmark all models
```

### `main.py`
```bash
python main.py preprocess
python main.py train --model all        # rf | et | xgb | all
python main.py compare
python main.py capture [--interface "Wi-Fi"] [--window 5.0] [--model-name xgboost.pkl]
python main.py simulate [--count 50] [--delay 0.2] [--attack-ratio 0.4] [--model-name xgboost.pkl]
python main.py dashboard
```

| Flag | Why it exists |
| :--- | :--- |
| `--both` | One-click start; starts the API, waits 2 s, starts the UI |
| `--backend` | Headless / server / container mode |
| `--frontend` | Run the UI separately against a remote backend |
| `--simulate` | Test the full ML + alert pipeline without admin rights |
| `--test` | Regression tests (sockets, inference, flows, API) |
| `--model` | Retrain one algorithm only |
| `--interface` | Pick the NIC on multi-homed machines |
| `--window` | Latency vs completeness (1 s faster, 10 s richer statistics) |
| `--attack-ratio` | Tune the benign/attack mix to check false positives and detection rate |
| `--port` | Resolve port conflicts |

---

## 7. REST API Reference

Multi-threaded HTTP server on `http://localhost:8000`.

| Method | Path | Description |
| :--- | :--- | :--- |
| GET | `/health` | Engine health, active model, uptime, flows analyzed |
| GET | `/metrics` | Benchmark comparison metrics |
| GET | `/alerts` | Recent incidents (up to 50) |
| GET | `/api/flows/recent?limit=` | Live classified flows |
| GET/POST | `/api/capture/status`, `/start`, `/stop` | Control live capture (`interface`) |
| GET | `/system/overview?working_only=1&force=1` | Windows, sockets, Wi-Fi details |
| GET | `/system/windows`, `/system/ports` | Windows/PIDs; sockets and owners |
| GET/POST | `/api/probe` | Reverse DNS, banner, TLS/HTTP inspector |
| GET | `/api/proxy` | Server-side HTTP/HTTPS viewer |
| GET | `/api/pcap/export` | `.pcap` for a 5-tuple |
| GET/POST | `/api/firewall/rules`, `/block`, `/unblock`, `/bulk-block` | IPS rule management |
| GET/POST | `/api/whitelist`, `/add`, `/remove` | Trusted hosts |
| GET/POST | `/api/settings`, `/test-webhook` | SIEM, Syslog, Auto-IPS |
| GET/POST | `/api/explain/models`, `/whatif` | Multi-model XAI and what-if |
| POST | `/api/models/switch` | Hot-swap model |
| POST | `/predict` | Classify one feature vector |
| POST | `/simulate` | Burst simulation (`count`, `attack_type`) |

### Security hardening required (v2)
The v1 API has CORS enabled and no authentication. On a LAN, any host could call `/api/firewall/block` or use `/api/probe` and `/api/proxy` as an SSRF tool. Minimum fixes:
1. Bind to `127.0.0.1` by default; require an API token (header `X-AEGIS-Token`) for every state-changing route.
2. Restrict CORS to the dashboard origin.
3. In `/api/probe` and `/api/proxy`, resolve the target and reject loopback, link-local and cloud-metadata addresses unless explicitly allowed; apply timeouts and size limits.
4. Validate all IP/port inputs; never build shell strings.

### Example: `POST /predict`
Request:
```json
{
  "features": {"Flow Duration": 124500, "Total Fwd Packets": 12, "Bwd Packet Length Std": 245.8,
               "Flow IAT Min": 18.2, "SYN Flag Count": 1},
  "is_scaled": false,
  "flow_info": {"src_ip": "192.168.1.150", "dst_ip": "10.0.0.1", "src_port": 50123, "dst_port": 80, "protocol": 6}
}
```
Response:
```json
{
  "prediction": 1, "label": "ATTACK", "confidence": 0.9984, "latency_ms": 1.42,
  "alert_triggered": true,
  "top_heuristics": [
    {"name": "Bwd Packet Length Std", "importance": 0.384},
    {"name": "Flow IAT Min", "importance": 0.241},
    {"name": "SYN Flag Count", "importance": 0.189}
  ]
}
```

---

## 8. SOC Dashboard Reference

Four tabs (Tailwind CSS, vanilla JS, Material Symbols).

**Tab 1 — SOC Live Detection:** metric cards (flow rate, malicious count, sockets monitored, inference latency); real-time stream with `BENIGN`/`MALICIOUS` badges, **Inspect** and **Block IP** buttons; pause/resume; PCAP download.

**Tab 2 — System Windows & Wi-Fi:** adapter card (interface, IP, netmask, gateway, MAC); process/window tracker; socket lifecycle console with *Working Sockets Only* checkbox, differential `[+] NEW` / `[-] REMOVED` event log, and a Test Tab probe; polling pauses on `visibilitychange`.

**Tab 3 — Attack Simulation Lab:** Port Scan (SYN probe), DDoS SYN Flood, Brute Force (SSH/FTP), Ping of Death / malformed ICMP.

**Tab 4 — Settings:** backend URL, poll rate (1.0 / 1.5 / 3.0 s), active model (**XGBoost, Random Forest, Extra Trees**), confidence threshold slider (50–99%).

**Deep Flow Forensics modal:** 5-tuple + process + scope; AI verdict with animated confidence bar and model/latency; extracted features; firewall status, the exact command run, and a Block/Unblock toggle.

---

## 9. What "Block in Firewall" Does (NIDS vs IPS)

* **NIDS (passive):** logs and displays; the attacker keeps sending.
* **IPS (active):** a kernel rule drops matching packets before they reach application sockets.
* **Reversible:** **Unblock IP** removes the rule.

```mermaid
sequenceDiagram
    actor Attacker
    participant Kernel
    participant AEGIS
    participant App
    Attacker->>Kernel: SYN (before block)
    Kernel->>App: delivered
    AEGIS->>AEGIS: detect + alert
    AEGIS->>Kernel: netsh / iptables DROP rule
    Attacker->>Kernel: attack packet (after block)
    Kernel--xKernel: dropped, never reaches app
```

Limits to document: a block on a spoofed source IP blocks an innocent party; blocking requires admin/root; inbound-only rules do not stop outbound C2 from a compromised local process (needs an outbound rule or process-level isolation).

---

## 10. Requirements

* **OS:** Windows 10/11/Server 2016+ (`netsh advfirewall`), Linux (iptables/nftables), macOS (detection and simulation only).
* **Python:** 3.8–3.12+.
* **Runtime:** the HTTP server uses only the standard library, but **inference needs `numpy`, `scikit-learn` and `xgboost`** to load the models, and socket/process tracking needs `psutil`. v1's "zero external dependencies" claim applied to the server layer only.
* **Packages:**
```text
scikit-learn>=1.0.0
xgboost>=1.5.0
scapy>=2.4.5
psutil>=5.8.0
numpy>=1.20.0
pandas>=1.3.0
joblib>=1.1.0
```
* Pin exact versions for the pickled models (scikit-learn pickles are version-sensitive).

---

## 11. Troubleshooting & FAQ

**Q1. "Inspect Flow" only shows a toast.** Cached `index.html`. Hard refresh with `Ctrl+F5`.

**Q2. Why `TIME_WAIT`/`CLOSE_WAIT` sockets?** TCP keeps closed sockets for 30–120 s. Keep *Working Sockets Only* checked.

**Q3. `main.py capture` says permission denied.** Raw sniffing needs Administrator/root. Windows: elevated shell + Npcap (WinPcap-compatible mode). Linux: `sudo`. Alternative: `python run.py --simulate`.

**Q4. Was the Windows firewall rule applied?** In elevated PowerShell:
```powershell
Get-NetFirewallRule -DisplayName "AEGIS_Block_*"
Remove-NetFirewallRule -DisplayName "AEGIS_Block_*"
```

**Q5. How do I run tests?** `python run.py --test` or `python -m unittest discover tests -v` (18 tests should pass).

**Q6. DLL load errors importing pandas/scikit-learn on Windows.** Windows Smart App Control can block compiled packages. Turning it off resolved this on the development laptop; alternatively reinstall packages inside the project `.venv`.

**Q7. Model loads but predictions look wrong.** Check scikit-learn/xgboost versions match training, and that `feature_columns.pkl` order matches the live extractor output.

---

## 12. Corrections to v1

| # | v1 statement | Problem | v2 fix |
| :-- | :--- | :--- | :--- |
| 1 | Flow key = (min IP, max IP, min port, max port, proto) | Min/max taken separately can pair an IP with the wrong port | Sort `(ip, port)` endpoint pairs |
| 2 | "Zero external dependencies for runtime" | Inference requires numpy, scikit-learn, xgboost; sockets need psutil | State: server layer is stdlib-only; engine needs ML packages |
| 3 | Settings lists **AdaBoost** | Models shipped are XGBoost, Random Forest, Extra Trees; API switch lists the same three | List Extra Trees (add AdaBoost only if actually trained) |
| 4 | "Inference SLA under 3.5 ms" | Measures model call only | Report end-to-end latency separately |
| 5 | ">99.6% accuracy" | CICIDS2017 duplicates/mislabels and random splits inflate scores | Cross-day split, dedupe, report PR-AUC and per-class recall (Section 15) |
| 6 | Block rule `INPUT`/`dir=in` only | Outbound traffic to a malicious host is not stopped | Add outbound rule option, TTL |
| 7 | API open with CORS | Remote firewall control and SSRF risk | Auth token, localhost bind, SSRF guards |
| 8 | `.pkl` described only as convenient | Pickle can execute code | Manifest hashes, safer formats |
| 9 | Binary BENIGN/ATTACK only | Analysts need the attack *type* | Multiclass head + MITRE mapping |
| 10 | Phase 5 "SHAP/tree heuristics" | Tree importances are global, not per alert | Per-alert SHAP |

---

## 13. AEGIS vs Existing Solutions

### 13.1 Where existing tools stand

| Tool | Strength | Weakness AEGIS can exploit |
| :--- | :--- | :--- |
| **Snort / Suricata** | Mature, line-rate, huge signature sets | Signature-based: misses novel attacks; no per-alert ML explanation; no process context |
| **Zeek** | Rich protocol logs, scripting | Produces logs, not verdicts; analyst effort high |
| **Typical academic ML-NIDS** (CICIDS2017 notebooks) | High benchmark scores | Offline only; random split leakage; no live capture, response or UI |
| **Kitsune and similar online anomaly detectors** | Unsupervised, online | Weak explanations; no response layer; research code |
| **Commercial NDR/EDR** | Full-featured, managed | Costly, opaque, cloud-dependent |

### 13.2 What can make AEGIS genuinely better

Claims below are *targets* to be proven with the evaluation in Section 15, not features that exist today.

| # | Differentiator | Why it beats the status quo | Status |
| :-- | :--- | :--- | :--- |
| 1 | **Process-aware detection**: a flow is scored together with the owning process (a browser on 443 vs `python.exe` scanning) | Network sensors cannot see processes; this cuts false positives and shows *which app* is compromised | Partly built (socket mapping) |
| 2 | **Hybrid layers**: rules + supervised ensemble + unsupervised anomaly | Rules catch known, ML generalizes, anomaly catches zero-day | Planned |
| 3 | **Rule extraction from trees** → human-readable and Suricata-style rules | Gives analysts auditable logic; bridges ML and signature tools | Planned (coursework topic) |
| 4 | **Per-alert explanations (SHAP) plus similar past cases (CBR)** | "Why flagged" and "seen before, analyst said X" | Planned (coursework topic) |
| 5 | **Safe automated response**: whitelist, TTL, dry-run, rollback, audit log | Most academic IDS stops at alerts; most auto-blockers are dangerous | Partly built; needs TTL and guards |
| 6 | **Live-vs-benchmark validation**: features checked against CICFlowMeter, cross-day evaluation | Closes the biggest gap in student projects: benchmark accuracy that collapses live | Planned |
| 7 | **Drift detection and analyst feedback loop** | Models decay; feedback labels enable retraining | Planned |
| 8 | **Calibrated confidence and cost-aware threshold** | Threshold reflects the cost of false blocks vs missed attacks | Planned |
| 9 | **Lightweight single-host deployment** (stdlib server, ~ms inference) | Runs on a laptop, no cluster | Built |

**Positioning statement:** AEGIS is not a replacement for Suricata at line rate. It is an *explainable, process-aware ML layer for host and small-network defense* with safe automated response.

---

## 14. Improvement Plan & Roadmap

### Phase A — Make the current system trustworthy (week 1–2)
1. Fix flow key (Section 3, Phase 2); add unit tests with a swapped-port case.
2. Add active timeout; handle long flows.
3. Auth token, localhost bind, SSRF guards, input validation (Section 7).
4. Firewall: IP validation, never-block list, TTL auto-expiry, outbound option, audit log.
5. Correct docs/UI mismatches (AdaBoost, dependency claim).

### Phase B — Honest evaluation (week 2–4)
1. Deduplicate CICIDS2017; fix known label issues; use **cross-day** train/test (train Mon–Wed, test Thu–Fri).
2. Stratified k-fold cross-validation with resampling for class imbalance (SMOTE or class weights); report mean ± std.
3. Metrics: precision, recall, F1, PR-AUC, false-positive rate per hour of benign traffic, per-attack-class recall.
4. Validate live extractor against CICFlowMeter on the same PCAP; quantify feature differences.
5. Replay public PCAPs and your own lab attacks (nmap, hping3 in an isolated VM network) as a live test set.

### Phase C — Intelligence upgrades (week 4–7)
1. **Ensemble fusion:** soft voting/stacking of XGB + RF + ET; add AdaBoost for the Bagging-vs-Boosting comparison.
2. **Calibration** and threshold chosen by cost.
3. **Multiclass** attack-type output; map to MITRE ATT&CK techniques (e.g. port scan → T1046).
4. **Unsupervised layer:** Isolation Forest and a Gaussian Mixture Model fit with the **EM algorithm** on benign traffic; high anomaly score with a low supervised score marks a possible zero-day.
5. **SHAP** per-alert attribution replacing global importances.
6. **Rule extraction:** distill the forest into a shallow decision tree or rule list; export top rules in readable and Suricata-style form.
7. **Case-Based Reasoning:** store labeled alerts as cases; retrieve k nearest cases (on scaled features) and show their analyst outcomes beside each new alert.

### Phase D — Operations (week 7–9)
1. Drift monitor (population stability index on key features); alert when live distribution diverges.
2. Analyst feedback buttons (true/false positive) saved to `logs/feedback.csv`; scheduled retraining.
3. Incident view that groups flows into incidents with a timeline.
4. Model manifest with hashes; move off raw pickle where feasible.
5. Adversarial check: perturb attack features (timing, padding) and report detection drop.

### Phase E — Deliverables (week 9–10)
1. Jupyter notebooks for each experiment and a written report (Methods, Results, Limitations).
2. Demo script: live scan from a second VM → detection → explanation → block → verify drop.
3. Final README and this manual refreshed.

### Success criteria
* Cross-day macro-F1 and per-class recall reported with confidence intervals.
* False positives per hour on a benign capture below an agreed target (set after Phase B).
* Live detection of at least port scan, SYN flood and brute force in the lab.
* Every alert shows top features, MITRE tag and similar cases.
* No unauthenticated state-changing endpoint.

---

## 15. Evaluation Protocol

| Item | Protocol |
| :--- | :--- |
| Data hygiene | Remove duplicate rows, drop inf/NaN, check label noise, keep the raw file untouched |
| Splits | Cross-day split (primary); stratified 5-fold CV (secondary); fit scaler on train only |
| Imbalance | Class weights and resampling compared; report effect |
| Metrics | Precision, recall, F1, PR-AUC, ROC-AUC, FPR, per-class recall, confusion matrix |
| Statistics | Mean ± std across folds; paired test between models |
| Latency | Model-only and end-to-end (p50/p95/p99) |
| Live test | Isolated lab VMs with scripted attacks and normal browsing |
| Robustness | Feature perturbation and unseen-attack hold-out (train without one class, test on it) |
| Ablation | Rules only vs ML only vs hybrid; with and without process context |

---

## 16. Coursework Mapping

| Course topic | Where it appears in AEGIS |
| :--- | :--- |
| Bagging | Random Forest, Extra Trees |
| Boosting / AdaBoost | XGBoost; AdaBoost comparison model |
| Rule extraction from trees | Phase C.6: readable and Suricata-style rules |
| Case-Based Reasoning | Phase C.7: similar past alerts |
| EM algorithm | Phase C.4: GMM on benign traffic for anomaly scoring |
| Strategy of experimentation | Section 15 ablations and design |
| Cross-validation and resampling | Phase B.2 |
| Model evaluation/optimization | Calibration, cost-aware threshold, hyperparameter search |

---

**AEGIS-NIDS Reference Manual v2** • deployment, onboarding and operations reference
