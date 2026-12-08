# AEGIS Enterprise NIDS & IPS — Complete System Reference Manual

> **Adaptive Ensemble Guard & Intrusion System (AEGIS)**  
> High-Performance Hybrid Network Intrusion Detection & Prevention System  
> Machine Learning &bull; Real-Time Socket Telemetry &bull; Explainable AI (XAI) &bull; Host Kernel Firewall IPS

---

## Table of Contents

1. [Executive Overview](#1-executive-overview)
2. [End-to-End System Architecture](#2-end-to-end-system-architecture)
3. [How the System Works (The Complete Pipeline)](#3-how-the-system-works-the-complete-pipeline)
   - [Phase 1: Packet Capture & Ingestion](#phase-1-packet-capture--ingestion)
   - [Phase 2: Bidirectional Flow Formation](#phase-2-bidirectional-flow-formation)
   - [Phase 3: Live Feature Extraction (CICIDS2017 Vector)](#phase-3-live-feature-extraction-cicids2017-vector)
   - [Phase 4: Ensemble Machine Learning Classification](#phase-4-ensemble-machine-learning-classification)
   - [Phase 5: Explainable AI (XAI) Heuristic Attribution](#phase-5-explainable-ai-xai-heuristic-attribution)
   - [Phase 6: Alert Aggregation & Exponential Suppression](#phase-6-alert-aggregation--exponential-suppression)
   - [Phase 7: Active Host Firewall Defense (IPS Mode)](#phase-7-active-host-firewall-defense-ips-mode)
   - [Phase 8: Real-Time System Sockets & Tab Lifecycle Tracker](#phase-8-real-time-system-sockets--tab-lifecycle-tracker)
4. [Why `.pkl` Files Exist Everywhere Instead of `.py` Files](#4-why-pkl-files-exist-everywhere-instead-of-py-files)
5. [Project Directory & File Structure Reference](#5-project-directory--file-structure-reference)
6. [Master Launcher & CLI Options Reference (`run.py` & `main.py`)](#6-master-launcher--cli-options-reference-runpy--mainpy)
   - [`run.py` — Unified Launcher](#runpy--unified-launcher)
   - [`main.py` — Engine Subcommands](#mainpy--engine-subcommands)
   - [Why Each Option Exists](#why-each-cli-option-exists)
7. [REST API Endpoints Reference (`backend/backend.py`)](#7-rest-api-endpoints-reference-backendbackendpy)
8. [Enterprise SOC Dashboard Reference (`frontend/index.html`)](#8-enterprise-soc-dashboard-reference-frontendindexhtml)
   - [Tab 1: SOC Live Detection & Threat Feed](#tab-1-soc-live-detection--threat-feed)
   - [Tab 2: System Windows & Wi-Fi Monitor](#tab-2-system-windows--wi-fi-monitor)
   - [Tab 3: AI Attack Simulation Lab](#tab-3-ai-attack-simulation-lab)
   - [Tab 4: Settings & Configuration](#tab-4-settings--configuration)
   - [Deep Flow Forensics & Firewall Inspector Modal](#deep-flow-forensics--firewall-inspector-modal)
9. [What "Block in Firewall" Actually Does (NIDS vs IPS)](#9-what-block-in-firewall-actually-does-nids-vs-ips)
10. [Hardware, OS & Dependency Requirements](#10-hardware-os--dependency-requirements)
11. [Troubleshooting & Frequently Asked Questions](#11-troubleshooting--frequently-asked-questions)

---

## 1. Executive Overview

**AEGIS-NIDS** is an enterprise-grade Network Intrusion Detection and Prevention System (NIDS/IPS) combining ensemble machine learning algorithms (**XGBoost**, **Random Forest**, and **AdaBoost**) with sub-millisecond network telemetry, process-level socket tracing, and operating system kernel firewall enforcement.

### Key Capabilities:
* **Real-Time Flow Classification**: Analyzes network flows against the standard **CICIDS2017** feature space with an inference SLA under **3.5 ms**.
* **Zero External Dependencies for Runtime**: The backend and web dashboard run exclusively on Python's built-in standard library (`http.server`, `socket`, `subprocess`, `urllib`).
* **Process-to-Socket Mapping**: Correlates live IP/port tuples directly with running operating system applications (e.g. Google Chrome, Microsoft Edge, Firefox, Python, VS Code).
* **Dynamic Tab & Socket Lifecycle**: Detects active (`ESTABLISHED`, `LISTEN`) connections versus closed/lingering (`TIME_WAIT`, `CLOSE_WAIT`) sockets, automatically purging closed browser tabs from the monitoring feed.
* **Active Firewall Prevention (IPS)**: Transitions from passive monitoring to active mitigation by injecting drop rules directly into **Windows Defender Firewall** (`netsh advfirewall`) or **Linux Netfilter** (`iptables`).
* **Deep Flow Forensics Modal**: Centered visual inspector displaying 5-tuples, process linkage, animated confidence risk meters, CICIDS2017 heuristics vectors, and instant firewall toggling.

---

## 2. End-to-End System Architecture

```mermaid
flowchart TD
    subgraph DataPlane ["1. Ingestion & Capture Layer"]
        NIC["Physical / Wi-Fi NIC"] -->|Raw Packets| Scapy["Scapy Packet Sniffer"]
        Sim["Traffic Simulator / Replay"] -->|Replayed Vectors| FlowQ["Flow Ingestion Queue"]
        Scapy --> FlowQ
    end

    subgraph FlowEngine ["2. Flow Formation & Extraction"]
        FlowQ --> FB["FlowBuilder<br>(5-Tuple Hash + Window TTL)"]
        FB --> FE["FeatureExtractor<br>(78 CICIDS2017 Features)"]
    end

    subgraph MLEngine ["3. AI Ensemble Decision Engine"]
        FE --> Scaler["StandardScaler (scaler.pkl)"]
        Scaler --> Predictor["Predictor Engine"]
        Predictor -->|Ensemble Model| XGB["XGBoost (xgboost.pkl)"]
        Predictor -->|Ensemble Model| RF["Random Forest (random_forest.pkl)"]
        Predictor -->|Ensemble Model| ADA["AdaBoost (adaboost.pkl)"]
        XGB --> Verdict{"AI Verdict"}
        RF --> Verdict
        ADA --> Verdict
    end

    subgraph ResponseEngine ["4. Alerting & IPS Mitigation"]
        Verdict -->|BENIGN (0)| NormalLog["Flow Log (Normal)"]
        Verdict -->|ATTACK (1)| AlertMgr["AlertManager (Rate Limiter)"]
        AlertMgr --> XAI["ModelExplainer (SHAP/Tree Heuristics)"]
        AlertMgr --> Firewall["Host Firewall IPS Controller"]
        Firewall -->|Windows| WinFW["netsh advfirewall (Drop Remote IP)"]
        Firewall -->|Linux| LinFW["iptables -A INPUT -s IP -j DROP"]
    end

    subgraph Presentation ["5. SOC Dashboard & REST API"]
        SysMon["System Monitor<br>(Active Sockets & Windows)"] --> API["Threaded Backend REST API<br>(Port 8000)"]
        Verdict --> API
        AlertMgr --> API
        API --> UI["Stitch Enterprise Web Dashboard<br>(Port 8501 / Port 8000)"]
    end
```

---

## 3. How the System Works (The Complete Pipeline)

### Phase 1: Packet Capture & Ingestion
* Packets are captured promiscuously from the active network adapter using `scapy.all.sniff`.
* On Windows, Scapy interacts with the **Npcap / WinPcap** driver. On Linux, it binds to `PF_PACKET` raw sockets.
* Alternatively, the built-in **Traffic Simulator** can replay processed test flows (`Dataset/processed/X_test.pkl`) to test the system at high speeds without requiring root or admin privileges.

### Phase 2: Bidirectional Flow Formation
Individual network packets do not tell the full story. For machine learning, packets must be grouped into **bidirectional flows**:
* A flow is defined by the canonical **5-tuple key**:
  $$\text{Key} = (\min(\text{IP}_A, \text{IP}_B), \max(\text{IP}_A, \text{IP}_B), \min(\text{Port}_A, \text{Port}_B), \max(\text{Port}_A, \text{Port}_B), \text{Protocol})$$
* Forward packets travel from client to server; backward packets travel from server to client.
* Sockets remain in a sliding time window (default: $5.0$ seconds). If no packet is received within this window, or if a `FIN`/`RST` flag is encountered, the flow is marked complete and forwarded to feature extraction.

### Phase 3: Live Feature Extraction (CICIDS2017 Vector)
The `FeatureExtractor` calculates statistical metrics identical to the CICIDS2017 benchmark dataset:
1. **Flow Duration & Rates**: Total duration (microseconds), `Flow Bytes/s`, `Flow Packets/s`.
2. **Packet Length Statistics**: Min, Mean, Max, and Standard Deviation of forward and backward packet lengths.
3. **Inter-Arrival Times (IAT)**: Mean, Std, Min, Max of time elapsed between consecutive packets (`Flow IAT`, `Fwd IAT`, `Bwd IAT`).
4. **TCP Flag Counts**: Number of `SYN`, `ACK`, `FIN`, `RST`, `PSH`, `URG` flags.
5. **Header & Sub-flow Densities**: Header length, average packet size, active/idle time distribution.

### Phase 4: Ensemble Machine Learning Classification
The extracted feature dictionary is transformed into a fixed-width vector ordered strictly according to `models/feature_columns.pkl`.
1. The vector is normalized using `models/scaler.pkl` ($z = \frac{x - \mu}{\sigma}$).
2. The active classifier evaluates the sample:
   * **XGBoost**: Gradient-boosted decision trees computing leaf residuals with sigmoid log-odds output.
   * **Random Forest**: 100 bagging decision trees voting in parallel to minimize variance.
   * **AdaBoost**: Sequentially weighted decision stumps focusing on hard-to-classify boundary vectors.
3. The model returns:
   * `prediction`: `0` (Normal/Benign) or `1` (Malicious/Attack).
   * `probability`: Confidence score ($0.00\%$ to $100.0\%$).
   * `processing_time_ms`: Inference execution time (typically $0.8 \text{ ms} - 3.2 \text{ ms}$).

### Phase 5: Explainable AI (XAI) Heuristic Attribution
For every detected anomaly, `ModelExplainer` inspects tree leaf paths and feature contributions to determine *why* the traffic was flagged. It extracts the top 3 contributing factors, such as:
* `Bwd Packet Length Std`: High variance indicating data exfiltration or asymmetric payloads.
* `Flow IAT Min`: Sub-millisecond intervals indicating automated port scanning or volumetric flooding.
* `SYN Flag Count`: Abnormal ratio of connection attempts without handshake completion.

### Phase 6: Alert Aggregation & Exponential Suppression
In high-throughput environments, a single attack (e.g., a SYN flood) can generate 10,000 packets per second. Creating 10,000 separate alerts would cause **alert fatigue** and crash monitoring consoles.
* `AlertManager` applies **source IP rate limiting**: Once an alert is logged for an IP, subsequent alerts for the same source within 30 seconds are suppressed and tracked as count increments rather than generating duplicate notifications.
* All alerts are logged to `logs/alerts.csv`.

### Phase 7: Active Host Firewall Defense (IPS Mode)
When an administrator clicks **"Block IP in Firewall"** in the UI:
1. The system determines the host OS.
2. An operating system kernel rule is dispatched:
   * **Windows**: `netsh advfirewall firewall add rule name="AEGIS_Block_<IP>" dir=in action=block remoteip=<IP>`
   * **Linux**: `iptables -A INPUT -s <IP> -j DROP`
3. Packets from the attacker IP are discarded by the kernel before application sockets receive them.

### Phase 8: Real-Time System Sockets & Tab Lifecycle Tracker
In the **System Windows & Wi-Fi** module:
1. The engine queries the OS socket table (`psutil.net_connections` or native Windows API).
2. It discovers all listening and connected TCP/UDP sockets.
3. It associates the PID with top-level desktop windows and processes (e.g., `chrome.exe`, `msedge.exe`, `firefox.exe`, `code.exe`).
4. It categorizes sockets into **Working** (`ESTABLISHED`, `LISTEN`, active UDP) vs **Closing/Lingering** (`TIME_WAIT`, `CLOSE_WAIT`, `FIN_WAIT`).
5. Closed browser tabs drop their sockets immediately, which are removed from the working view in the dashboard.

---

## 4. Why `.pkl` Files Exist Everywhere Instead of `.py` Files

You will see `.pkl` files throughout the `models/` and `Dataset/processed/` directories:
* `models/xgboost.pkl`
* `models/random_forest.pkl`
* `models/adaboost.pkl`
* `models/scaler.pkl`
* `models/feature_columns.pkl`
* `Dataset/processed/X_test.pkl`
* `Dataset/processed/y_test.pkl`

### Why are they `.pkl` and not `.py`?

| Property | Python Code (`.py`) | Serialized Pickle (`.pkl`) |
| :--- | :--- | :--- |
| **What it contains** | Human-readable logic, algorithms, functions, and formulas. | Binary frozen state of trained numerical matrices, weights, and split nodes. |
| **Execution Requirement** | Must be executed and computed from scratch. | Loaded directly into RAM in milliseconds without training. |
| **Training time** | Training an XGBoost or Random Forest model on 2.8 million records takes **15 to 45 minutes**. | Loading the `.pkl` takes **0.05 seconds**. |
| **Mathematical Nature** | You cannot write millions of tree leaf split values by hand in Python syntax. | A `.pkl` preserves floating-point matrices, splits, and decision thresholds exactly as computed. |

### Breakdown of Each `.pkl` File in AEGIS:

1. **`models/xgboost.pkl`**:
   Contains the serialized C++ binary gradient boosting tree ensemble from `xgboost.XGBClassifier`. It holds thousands of split decision thresholds computed during offline training.
2. **`models/random_forest.pkl`**:
   Contains the scikit-learn `RandomForestClassifier` object with 100 decision trees, leaf samples, and class probabilities.
3. **`models/adaboost.pkl`**:
   Contains the scikit-learn `AdaBoostClassifier` object with sequential weak learner weights ($\alpha$).
4. **`models/scaler.pkl`**:
   Contains the fitted `StandardScaler` containing two mathematical arrays:
   * `mean_`: The mean $\mu$ for all 78 CICIDS2017 features.
   * `scale_`: The standard deviation $\sigma$ for all 78 features.
   Every incoming live flow must be normalized with $(x - \mu) / \sigma$ using these exact parameters.
5. **`models/feature_columns.pkl`**:
   Contains the ordered Python list of feature names (`['Flow Duration', 'Total Fwd Packets', ...]`). Machine learning models expect inputs in an exact column order; this file guarantees feature alignment.
6. **`Dataset/processed/X_test.pkl` & `y_test.pkl`**:
   Pre-split, pre-scaled numerical test sets saved as NumPy binary arrays for instant simulation replay without needing to parse multi-gigabyte raw CSV files.

---

## 5. Project Directory & File Structure Reference

```text
D:\projects\NIDS\
│
├── run.py                                # Master unified launcher (starts frontend, backend, or both)
├── main.py                               # CLI entrypoint for preprocessing, training, and sniffing
├── backend.py                            # Root backend launcher alias
├── frontend.py                           # Root frontend launcher alias
├── requirements.txt                      # Project Python dependencies
├── design.md                             # Architectural design specifications
├── read.md                               # Complete system reference manual (this document)
│
├── backend/                              # Dedicated Backend REST API Service
│   └── backend.py                        # Lightweight, zero-dependency multi-threaded HTTP server
│
├── frontend/                             # Enterprise SOC Web Dashboard
│   ├── index.html                        # Single-Page Application (Tailwind CSS, Vanilla JS, Material Symbols)
│   └── frontend.py                       # Local HTTP server serving the dashboard on port 8501
│
├── stitch_aegis_enterprise_nids_dashboard/
│   └── index.html                        # Synced copy/hardlink of frontend dashboard
│
├── src/                                  # Core NIDS Engine Source Code
│   ├── alert_manager.py                  # Alert filtering, rate limiting, and CSV logging
│   ├── compare_models.py                 # Statistical comparison of RF, AdaBoost, and XGBoost
│   ├── explainability.py                 # ModelExplainer for feature importance heuristics
│   ├── feature_extractor.py              # Computes 78 CICIDS2017 metrics from raw flows
│   ├── flow_builder.py                   # Reassembles packets into bidirectional 5-tuple flows
│   ├── packet_capture.py                 # Scapy packet sniffer thread wrapper
│   ├── predictor.py                      # Preprocessing & inference pipeline for ML models
│   ├── preprocessing.py                  # Dataset cleaning, inf/nan handling, and scaling
│   ├── system_monitor.py                 # OS socket discovery, process linking, and window tracking
│   ├── traffic_simulator.py              # Generates synthetic normal and attack flows
│   ├── train_adaboost.py                 # AdaBoost training script
│   ├── train_random_forest.py            # Random Forest training script
│   └── train_xgboost.py                  # XGBoost training script
│
├── models/                               # Serialized Trained Model Artifacts
│   ├── xgboost.pkl                       # Trained XGBoost classifier
│   ├── random_forest.pkl                 # Trained Random Forest classifier
│   ├── adaboost.pkl                      # Trained AdaBoost classifier
│   ├── scaler.pkl                        # Fitted StandardScaler object
│   ├── feature_columns.pkl               # Frozen feature column sequence list
│   └── best_model.txt                    # Plain text pointing to active champion model
│
├── Dataset/                              # Network Traffic Datasets
│   ├── raw/                              # Original CICIDS2017 CSV files
│   └── processed/                        # Processed training and test splits
│       ├── X_train.pkl                   # Training feature matrix
│       ├── X_test.pkl                    # Test feature matrix
│       ├── y_train.pkl                   # Training ground truth labels
│       └── y_test.pkl                    # Test ground truth labels
│
├── results/                              # Evaluation Metrics & Artifacts
│   ├── metrics/                          # Benchmark CSVs (Accuracy, Precision, Recall, F1)
│   └── confusion_matrices/               # Confusion matrix visual plots
│
├── logs/                                 # Runtime Security Logs
│   └── alerts.csv                        # Persistent record of triggered security incidents
│
└── tests/                                # Automated Unit & Integration Tests
    ├── test_alert_manager.py
    ├── test_backend.py
    ├── test_feature_extractor.py
    ├── test_flow_builder.py
    ├── test_packet_capture.py
    ├── test_predictor.py
    └── test_system_monitor.py
```

---

## 6. Master Launcher & CLI Options Reference (`run.py` & `main.py`)

### `run.py` — Unified Launcher

`run.py` provides a single command to operate any component of the system.

```bash
# Launch interactive numbered menu
python run.py

# Launch both Backend and Frontend concurrently (Recommended)
python run.py --both

# Launch only the Frontend web dashboard (Port 8501)
python run.py --frontend [--port 8501]

# Launch only the Backend REST API (Port 8000)
python run.py --backend [--port 8000]

# Run console-based traffic simulation
python run.py --simulate

# Run full automated test suite (18 unit tests)
python run.py --test

# Train all ensemble models (RF, AdaBoost, XGBoost)
python run.py --train

# Run comparative benchmark across all models
python run.py --compare
```

---

### `main.py` — Engine Subcommands

`main.py` provides access to the underlying pipeline operations:

```bash
# 1. Dataset Preprocessing
python main.py preprocess

# 2. Train Models (options: rf, ada, xgb, all)
python main.py train --model all
python main.py train --model xgb

# 3. Model Comparison Benchmark
python main.py compare

# 4. Live Real-Time Packet Sniffing
python main.py capture [--interface "Wi-Fi"] [--window 5.0] [--model-name xgboost.pkl]

# 5. High-Throughput Flow Simulation
python main.py simulate [--count 50] [--delay 0.2] [--attack-ratio 0.4] [--model-name xgboost.pkl]

# 6. Dashboard Server Launch
python main.py dashboard
```

---

### Why Each CLI Option Exists

| Option / Flag | Command | Why It Is There |
| :--- | :--- | :--- |
| `--both` | `run.py` | **One-Click Startup**: Eliminates the need to open two separate terminal windows for backend and frontend. Spawns the API server, waits 2 seconds for initialization, then starts the UI server. |
| `--backend` | `run.py` | **Headless / Production Mode**: Runs the lightweight REST API on a server or Docker container without requiring a local browser UI. |
| `--frontend` | `run.py` | **Decoupled Architecture**: Allows running the web dashboard independently (e.g. connecting to a remote backend server). |
| `--simulate` | `run.py` / `main.py` | **Permission-Free Testing**: Sniffing live raw network traffic with Scapy requires Administrator/Root privileges. Simulation mode allows full testing of the ML and alerting pipelines on non-admin environments. |
| `--test` | `run.py` | **CI/CD Quality Assurance**: Runs all 18 unit tests across `psutil` socket scanning, model inference, flow building, and API routing. |
| `--model [rf\|ada\|xgb\|all]` | `main.py train` | **Granular Retraining**: Allows training a specific algorithm without having to wait for the entire ensemble to retrain. |
| `--interface <name>` | `main.py capture` | **Multi-Homed Support**: On systems with multiple network interfaces (Ethernet, Wi-Fi, VPNs, Loopback), allows binding packet capture to a specific NIC. |
| `--window <seconds>` | `main.py capture` | **Latency vs Accuracy Tuning**: Controls the flow formation window. Smaller windows (e.g. 1.0s) yield faster detection; larger windows (e.g. 10.0s) allow more complete flow statistics. |
| `--attack-ratio <float>` | `main.py simulate` | **Evaluation Tuning**: Configures the ratio of malicious vs benign traffic in simulation to verify false-positive and detection rates. |
| `--port <number>` | `run.py` | **Port Conflict Resolution**: Allows running the servers on custom ports if default ports 8000 or 8501 are already in use. |

---

## 7. REST API Endpoints Reference (`backend/backend.py`)

The backend is a multi-threaded HTTP server running on `http://localhost:8000` with CORS support enabled.

### Endpoint Catalog:

| Method | Path | Description | Query Parameters |
| :--- | :--- | :--- | :--- |
| `GET` | `/` | Web Dashboard / API metadata | None |
| `GET` | `/health` | Engine health, active model, uptime, flows analyzed | None |
| `GET` | `/metrics` | Model comparison metrics from CICIDS2017 benchmarks | None |
| `GET` | `/alerts` | Recent security incident log (up to 50 entries) | None |
| `GET` | `/system/overview` | Full host state: open windows, active sockets, Wi-Fi details | `working_only=1`, `force=1` |
| `GET` | `/system/windows` | Running desktop application windows and PIDs | None |
| `GET` | `/system/ports` | Active host network sockets and process ownership | `working_only=1` |
| `POST` | `/predict` | Evaluates a single flow feature vector | JSON body |
| `POST` | `/simulate` | Runs a burst simulation and returns classified flows | `count`, `attack_type` |

---

### Detailed Endpoint Specifications:

#### 1. `GET /system/overview?working_only=1`
Returns host system network state, filtering out lingering or closed sockets.
```json
{
  "status": "online",
  "timestamp": 1727673200.412,
  "windows_count": 8,
  "windows": [
    { "pid": 14212, "title": "Google Chrome", "app_name": "Google Chrome", "is_browser": true }
  ],
  "ports_count": 24,
  "working_count": 24,
  "ports": [
    {
      "socket_id": "TCP_192.168.1.100:54210->142.250.190.46:443_14212",
      "proto": "TCP",
      "laddr": "192.168.1.100:54210",
      "raddr": "142.250.190.46:443",
      "status": "ESTABLISHED",
      "pid": 14212,
      "app": "Google Chrome",
      "is_working": true,
      "scope": "External WAN"
    }
  ],
  "active_wifi": {
    "interface": "Wi-Fi",
    "ip": "192.168.1.100",
    "netmask": "255.255.255.0",
    "mac": "3C-7C-3F-XX-XX-XX",
    "gateway": "192.168.1.1"
  }
}
```

#### 2. `POST /predict`
Submits a raw or scaled flow feature vector for real-time classification.
* **Request Body:**
```json
{
  "features": {
    "Flow Duration": 124500,
    "Total Fwd Packets": 12,
    "Total Backward Packets": 8,
    "Fwd Packet Length Max": 1460,
    "Bwd Packet Length Std": 245.8,
    "Flow IAT Min": 18.2,
    "SYN Flag Count": 1
  },
  "is_scaled": false,
  "flow_info": {
    "src_ip": "192.168.1.150",
    "dst_ip": "10.0.0.1",
    "src_port": 50123,
    "dst_port": 80,
    "protocol": 6
  }
}
```
* **Response Body:**
```json
{
  "prediction": 1,
  "label": "ATTACK",
  "confidence": 0.9984,
  "latency_ms": 1.42,
  "alert_triggered": true,
  "top_heuristics": [
    { "name": "Bwd Packet Length Std", "importance": 0.384 },
    { "name": "Flow IAT Min", "importance": 0.241 },
    { "name": "SYN Flag Count", "importance": 0.189 }
  ]
}
```

---

## 8. Enterprise SOC Dashboard Reference (`frontend/index.html`)

The frontend is an enterprise dashboard designed with Tailwind CSS and Material Symbols. It includes four dedicated operational tabs:

```text
+---------------------------------------------------------------------------------------------------------+
| [AEGIS-NIDS]  [SOC Live Detection]  [System Windows & Wi-Fi]  [Attack Lab]  [Settings]   (Status: ONLINE) |
+---------------------------------------------------------------------------------------------------------+
```

---

### Tab 1: SOC Live Detection & Threat Feed
* **Telemetry Metric Cards**:
  * **Flow Ingestion Rate**: Displays processed flows/sec.
  * **Malicious Detections**: Total attack flows identified with percentage breakdown.
  * **Host Sockets Monitored**: Active connections monitored across the host.
  * **Inference SLA Latency**: Real-time response time (typically $< 3.5 \text{ ms}$).
* **Real-Time Attack Stream**:
  * Displays real-time flow classifications with color-coded badges (`BENIGN` green vs `MALICIOUS` red).
  * Direct action buttons on each row: **Inspect** (opens Deep Forensics Modal) and **Block IP** (kernel drop).
* **Live Ingestion Control**:
  * Pause/Resume live ingestion stream.
  * "Download PCAP" export button for Wireshark inspection.

---

### Tab 2: System Windows & Wi-Fi Monitor
* **Wi-Fi & Network Adapter Card**:
  * Displays active adapter interface name, local IP address, subnet mask, gateway, and MAC address.
* **Process & Window Tracker**:
  * Identifies desktop processes owning network sockets (e.g. Chrome, Firefox, Edge, IDEs).
* **Live Socket Lifecycle Debugger Console**:
  * **Working Sockets Only Checkbox**: Enabled by default. Hides lingering `TIME_WAIT` and `CLOSE_WAIT` connections. When you close a tab or program, its socket is dropped from the list.
  * **Differential Event Log**: Logs connection state changes in real time:
    * `[+] NEW WORKING SOCKET: TCP 192.168.1.100:54210 -> 142.250.190.46:443 (Google Chrome)`
    * `[-] REMOVED (CLOSED): TCP 192.168.1.100:54209 -> ... (Google Chrome)`
  * **Test Tab / Socket Probe**: Simulates opening a new socket connection and closing it after 3 seconds to verify socket detection and cleanup logic.
  * **Tab Visibility Lifecycle**: The dashboard listens to browser `visibilitychange` and `beforeunload` events to pause polling when minimized, preventing resource waste.

---

### Tab 3: AI Attack Simulation Lab
Allows safe, controlled testing of the intrusion detection engine using pre-configured attack vectors:
1. **Port Scan (SYN Probe)**: Simulates sequential scanning across destination ports with short inter-arrival times.
2. **DDoS SYN Flood**: Simulates high-rate SYN packets with spoofed source IPs and incomplete handshakes.
3. **Brute Force (SSH/FTP)**: Simulates rapid, repeated authorization attempts on ports 22 and 21.
4. **Ping of Death / Malformed ICMP**: Simulates out-of-spec packet sizes and anomalous flag structures.

---

### Tab 4: Settings & Configuration
* **Backend API Base**: Change target endpoint (`http://localhost:8000`).
* **Telemetry Poll Rate**: Select poll frequency (`1.0s`, `1.5s`, or `3.0s`).
* **Active Ensemble Model**: Switch inference engine between **XGBoost (Recommended)**, **Random Forest**, and **AdaBoost**.
* **Detection Confidence Threshold**: Slider ($50\%$ to $99\%$) adjusting classification sensitivity.

---

### Deep Flow Forensics & Firewall Inspector Modal

Clicking **"Inspect Flow"** opens a centered forensics dialog:

1. **5-Tuple Network Header Details**:
   * Source IP, Source Port, Destination IP, Destination Port, and Protocol.
   * Process name and network scope (`Localhost Loopback`, `Wi-Fi / LAN`, or `External WAN`).
2. **AI Intrusion Verdict & Confidence**:
   * Animated risk bar showing percentage confidence.
   * Model architecture identification and inference latency.
3. **Extracted Flow Heuristics (CICIDS2017 Vector)**:
   * Displays extracted features: `Bwd Pkt Len Std`, `Flow IAT Min`, `Total Fwd Pkts`, `SYN Flag Count`.
4. **Host Firewall Defense Status & IPS Controls**:
   * Displays status: `TRAFFIC ALLOWED` or `🔴 BLOCKED IN FIREWALL (PACKETS DROPPED)`.
   * Displays the exact system command executed on Windows (`netsh advfirewall`) or Linux (`iptables`).
   * Provides an interactive **Block / Unblock** button to toggle kernel rules.

---

## 9. What "Block in Firewall" Actually Does (NIDS vs IPS)

```mermaid
sequenceDiagram
    autonumber
    actor Attacker as Malicious Host (192.168.1.100)
    participant Kernel as Host OS Network Stack (Kernel)
    participant AEGIS as AEGIS-NIDS Engine
    participant App as Browser / Web Server

    Note over Attacker,App: Normal Flow (Before Block)
    Attacker->>Kernel: Inbound SYN Packet
    Kernel->>App: Delivers packet to Socket
    App-->>Kernel: SYN-ACK
    Kernel-->>Attacker: Handshake Complete
    AEGIS->>AEGIS: Detects Malicious Pattern & Alerts Administrator

    Note over AEGIS,Kernel: Admin clicks "Block IP in Firewall"
    AEGIS->>Kernel: netsh advfirewall / iptables (Rule: DROP 192.168.1.100)

    Note over Attacker,App: Subsequent Traffic (After Block)
    Attacker->>Kernel: Inbound Attack Packet
    Kernel--xKernel: ❌ KERNEL DROPS PACKET IMMEDIATELY
    Note over Kernel,App: Packet never reaches application or socket layer
```

* **Passive Detection (NIDS)**:
  Logs alerts and displays statistics. The attacker can continue transmitting packets to your applications.
* **Active Prevention (IPS)**:
  Clicking **"Block in Firewall"** applies a kernel-level rule. The operating system kernel drops matching incoming packets before they consume CPU cycles or reach application sockets.
* **Reversibility**:
  Clicking **"Unblock IP"** removes the firewall rule and restores normal communication.

---

## 10. Hardware, OS & Dependency Requirements

### Operating Systems:
* **Windows**: Fully supported (Windows 10, 11, Server 2016+). Uses Windows Defender Firewall via `netsh advfirewall`.
* **Linux**: Fully supported (Ubuntu 20.04+, Debian, RHEL). Uses `iptables` / `nftables`.
* **macOS**: Supported for detection and simulation.

### Python Runtime:
* **Python 3.8 to 3.12+**.
* Zero external pip dependencies required to run the core backend and dashboard.

### Optional Packages (for model training & live sniffing):
```text
scikit-learn>=1.0.0
xgboost>=1.5.0
scapy>=2.4.5
psutil>=5.8.0
numpy>=1.20.0
pandas>=1.3.0
joblib>=1.1.0
```

---

## 11. Troubleshooting & Frequently Asked Questions

### Q1: I clicked "Inspect Flow" and only saw a toast message pop up. Where is the modal?
**Answer**:
Your browser is displaying a cached version of `index.html`.
* **Solution**: Press **`Ctrl + F5`** (or **`Ctrl + Shift + R`**) in your browser tab to perform a hard refresh and reload the updated scripts and styling.

### Q2: Why are some sockets showing status `TIME_WAIT` or `CLOSE_WAIT`?
**Answer**:
In TCP, when a connection or browser tab is closed, the operating system keeps the socket in `TIME_WAIT` for 30 to 120 seconds to catch delayed in-flight packets.
* **Solution**: Keep **"Working Sockets Only"** checked in the System tab. AEGIS will automatically filter out lingering sockets and display only active (`ESTABLISHED`, `LISTEN`) connections.

### Q3: Why does live packet capture (`main.py capture`) say permission denied?
**Answer**:
Raw socket packet sniffing requires administrative privileges.
* **Windows**: Run Command Prompt or PowerShell as **Administrator**, and ensure [Npcap](https://npcap.com/) is installed with "WinPcap API-compatible mode" enabled.
* **Linux**: Run with `sudo python main.py capture`.
* **Non-admin alternative**: Use `python run.py --simulate` to test the system using replay simulation without requiring elevated privileges.

### Q4: How do I know if the firewall rule was actually applied on Windows?
**Answer**:
Open PowerShell as Administrator and run:
```powershell
Get-NetFirewallRule -DisplayName "AEGIS_Block_*"
```
To remove rules manually via PowerShell:
```powershell
Remove-NetFirewallRule -DisplayName "AEGIS_Block_*"
```

### Q5: How do I verify that all tests pass?
**Answer**:
Run:
```bash
python run.py --test
# or
python -m unittest discover tests -v
```
All 18 tests should complete with `OK`.

---

**AEGIS-NIDS Enterprise Reference Manual** &bull; Created for deployment, technical onboarding, and operational management.
