# AEGIS-NIDS Design Specification Document (`design.md`)

> **System**: Real-Time Network Intrusion Detection System (NIDS)  
> **Target Audience**: Security Operations Center (SOC) Analysts, Incident Responders, ML Engineers  
> **Dataset & Models**: CICIDS2017 Dataset | XGBoost, Random Forest, AdaBoost Ensemble  
> **Backend Service**: Python Multi-threaded REST API (`http://localhost:8000`)

---

## 1. Product Vision & Design Principles

### 1.1 Purpose
AEGIS-NIDS is an enterprise-grade web application designed to monitor live network traffic, visualize ML-driven intrusion predictions in real time, inspect threat explainability (XAI), trigger on-demand attack simulations, and configure SIEM integrations.

### 1.2 Core Design Principles
1. **High Data Density with Low Cognitive Load**: Maximize the visibility of critical security telemetry (IPs, ports, protocols, attack classifications) without clutter.
2. **Defensive Color Semantics**: Color is used purposefully. Green indicates verified benign behavior; Amber denotes suspicious anomaly; Red indicates confirmed malicious exploit.
3. **Instant Actionability**: Every detected attack features direct 1-click remediation triggers (Firewall Rule Insertion, IP Whitelisting, PCAP Export).
4. **Monospace Accuracy**: Technical networking tokens (IPv4/IPv6, MAC addresses, port numbers, hex payload snippets, latency numbers) always render in clear monospace typography.
5. **Resilient Offline Architecture**: If the local backend server is temporarily unreachable, the frontend gracefully degrades to simulated mock telemetry with a clear status warning badge.

---

## 2. Design System & Design Tokens

### 2.1 Comprehensive Color Palette & Design Tokens

The color system is purpose-built for high-contrast SOC enterprise environments. It eliminates harsh eye strain while guaranteeing WCAG 2.1 AA accessibility standards (contrast ratios >= 4.5:1 for standard text and >= 3:1 for large graphical metrics).

#### A. Canvas, Surfaces & Neutral Tokens
| Token Name | Hex Code | Tailwind Equivalent | Role & Placement |
| :--- | :--- | :--- | :--- |
| `--bg-app` | `#F8FAFC` | `bg-slate-50` | Main canvas / application background |
| `--bg-surface` | `#FFFFFF` | `bg-white` | Cards, panels, modals, dropdowns |
| `--bg-muted` | `#F1F5F9` | `bg-slate-100` | Table alternating zebra rows, tag containers |
| `--border-default` | `#E2E8F0` | `border-slate-200` | Subtle card borders, dividers, table rules |
| `--border-active` | `#CBD5E1` | `border-slate-300` | Input focus rings, selected card outlines |

#### B. Text & Typography Tokens
| Token Name | Hex Code | Tailwind Equivalent | Contrast Ratio | Usage |
| :--- | :--- | :--- | :--- | :--- |
| `--text-main` | `#0F172A` | `text-slate-900` | 15.8:1 (AAA) | High-impact headings, primary KPI numbers |
| `--text-body` | `#334155` | `text-slate-700` | 9.4:1 (AAA) | Table rows, general body copy, labels |
| `--text-muted` | `#64748B` | `text-slate-500` | 4.9:1 (AA) | Helper captions, timestamps, protocol subtext |
| `--text-inverse` | `#FFFFFF` | `text-white` | 21:1 (AAA) | Text on dark buttons, critical red badges |

#### C. Brand & Interactive Accents
| Token Name | Hex Code | Tailwind Equivalent | Usage |
| :--- | :--- | :--- | :--- |
| `--brand-primary` | `#4F46E5` | `bg-indigo-600` | Active navigation tabs, primary CTA buttons |
| `--brand-hover` | `#4338CA` | `hover:bg-indigo-700` | Hover state for interactive brand elements |
| `--brand-light` | `#EEF2FF` | `bg-indigo-50` | Active navigation background tint, soft focus |

#### D. Threat & Security Status Semantics
| Security State | Base Accent | Surface Tint (Badge BG) | Border Accent | Where It Appears |
| :--- | :--- | :--- | :--- | :--- |
| **Normal / Benign** | `#10B981` (`emerald-500`) | `#ECFDF5` (`emerald-50`) | `#A7F3D0` (`emerald-200`) | Verified safe flows, DEFCON 5, engine healthy |
| **Critical / Attack** | `#EF4444` (`rose-500`) | `#FEF2F2` (`rose-50`) | `#FECACA` (`rose-200`) | Active attack banner, malicious flows, alerts |
| **Warning / Suspicious** | `#F59E0B` (`amber-500`) | `#FFFBEB` (`amber-50`) | `#FDE68A` (`amber-200`) | Borderline confidence (50-70%), DEFCON 3 |
| **Informational** | `#0284C7` (`sky-600`) | `#F0F9FF` (`sky-50`) | `#BAE6FD` (`sky-200`) | Latency tags, TCP/UDP protocol indicators |

#### E. Data Visualization Category Tokens (Recharts / Plotly)
| Flow Category | Hex Color | Visual Role in Charts |
| :--- | :--- | :--- |
| **Benign Stream** | `#10B981` | Real-time area chart baseline fill & donut segment |
| **Attack Burst** | `#EF4444` | Real-time area chart burst spikes |
| **Portscan Attack** | `#F97316` | Donut chart slice & attack table badge |
| **DoS / Slowloris** | `#DC2626` | Donut chart slice & attack table badge |
| **Brute Force** | `#8B5CF6` | Donut chart slice & attack table badge |
| **Web Attack** | `#EC4899` | Donut chart slice & attack table badge |

#### F. Ready-to-Copy CSS Variables (`globals.css`)
```css
:root {
  /* Surfaces & Backgrounds */
  --bg-app: #f8fafc;
  --bg-surface: #ffffff;
  --bg-muted: #f1f5f9;
  --border-default: #e2e8f0;
  --border-active: #cbd5e1;

  /* Typography */
  --text-main: #0f172a;
  --text-body: #334155;
  --text-muted: #64748b;
  --text-inverse: #ffffff;

  /* Brand Accents */
  --brand-primary: #4f46e5;
  --brand-primary-hover: #4338ca;
  --brand-primary-subdued: #eef2ff;

  /* Threat Semantics */
  --status-benign: #10b981;
  --status-benign-bg: #ecfdf5;
  --status-critical: #ef4444;
  --status-critical-bg: #fef2f2;
  --status-warning: #f59e0b;
  --status-warning-bg: #fffbeb;
  --status-info: #0284c7;
  --status-info-bg: #f0f9ff;

  /* Chart Series */
  --chart-benign: #10b981;
  --chart-attack: #ef4444;
  --chart-portscan: #f97316;
  --chart-dos: #dc2626;
  --chart-bruteforce: #8b5cf6;
  --chart-web: #ec4899;
}
```

---

### 2.2 Typography Scale

- **UI Font Family**: `'Plus Jakarta Sans', -apple-system, BlinkMacSystemFont, 'Inter', sans-serif`
- **Telemetry / Code Font Family**: `'JetBrains Mono', 'Fira Code', 'Courier New', monospace`

| Token | Size | Weight | Line Height | Usage |
| :--- | :--- | :--- | :--- | :--- |
| `display-xl` | 32px | 700 (Bold) | 40px | SOC Hero Numbers, DEFCON banner |
| `heading-lg` | 24px | 700 (Bold) | 32px | Page titles, Modal headers |
| `heading-md` | 18px | 600 (SemiBold) | 26px | Card titles, Section headers |
| `heading-sm` | 14px | 600 (SemiBold) | 20px | Subheaders, Table column headers |
| `body-md` | 14px | 400 (Regular) | 22px | Standard paragraph text, logs |
| `body-sm` | 12px | 400 (Regular) | 18px | Captions, timestamps, badges |
| `mono-code` | 13px | 500 (Medium) | 18px | IPs, Ports, Model Confidence, JSON |

---

### 2.3 Layout, Spacing & Elevation

- **Grid Base**: 4px / 8px incremental scale (`p-1` = 4px, `p-2` = 8px, `p-4` = 16px, `p-6` = 24px).
- **Max Canvas Width**: `1600px` (fluid with `mx-auto` and horizontal gutters `px-6`).
- **Card Border Radius**: `rounded-xl` (12px) for cards; `rounded-lg` (8px) for buttons and inputs.
- **Card Shadow**: `box-shadow: 0 1px 3px 0 rgba(0, 0, 0, 0.05), 0 1px 2px -1px rgba(0, 0, 0, 0.05);` (Subtle, non-distracting elevation).
- **Card Border**: `border border-slate-200/80`.

---

## 3. Component Specifications

### 3.1 Global Navigation Header
```
+---------------------------------------------------------------------------------------------------------+
| [SHIELD ICON] AEGIS-NIDS  |  ● Engine Online (11ms)  |  [Dashboard] [Dossier] [Simulator] [Models] [Settings] |  [Simulate Attack] [Start/Stop]  [O] |
+---------------------------------------------------------------------------------------------------------+
```
- **Height**: `64px`, sticky top with background blur (`backdrop-blur-md bg-white/90`).
- **Engine Status Indicator**:
  - Healthy: Pulsing green dot (`bg-emerald-500 animate-ping`) + text `"Engine Online (11ms)"`.
  - Disconnected: Solid red dot (`bg-rose-500`) + text `"Backend Disconnected - Mocking Telemetry"`.
- **Primary CTA Buttons**:
  - `🚨 Simulate Attack Burst`: Triggers a 25-flow synthetic attack batch.
  - `▶ Start / ⏸ Pause Ingestion`: Toggles live stream polling.

---

### 3.2 SOC Telemetry KPI Ribbon
Four metric cards arranged in a responsive grid (`grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4`):
1. **Total Flows Inspected**:
   - Number format: Comma-separated (e.g. `1,284,930`).
   - Micro-badge: `+120 / sec` (Emerald pill badge).
2. **Flagged Malicious Threats**:
   - Number format: Red bold text (e.g. `42`).
   - Micro-badge: `3.3% threat ratio`.
3. **Current Ingestion Rate**:
   - Number format: `1,420 pkts/s`.
   - Sparkline: Mini 10-point line showing recent packet rate.
4. **Active Defense Readiness**:
   - Status badge: `"DEFCON 4 - GUARDED"` (Yellow badge) or `"DEFCON 5 - NORMAL"` (Green badge).
   - Subtext: `"XGBoost (Active Model)"`.

---

### 3.3 Dynamic Threat Status Banner
A full-width alert component positioned directly below the KPI ribbon:
- **Default State (Normal)**:
  - Green border and background (`bg-emerald-50/50 border-emerald-200`).
  - Text: `[✓ Normal Telemetry] All ingress traffic matches standard enterprise baselines. Zero critical signatures detected.`
- **Alert State (Active Threat)**:
  - Crimson border and background (`bg-rose-50 border-rose-300`).
  - Pulsing warning triangle icon (`text-rose-600`).
  - Content: `[CRITICAL ANOMALY DETECTED] High-volume SYN flood flagged from 192.168.1.105:49152 -> Target 10.0.0.1:80. Model Confidence: 99.8% [XGBoost].`
  - Action button: `[Inspect Incident Details]` (opens drawer).

---

### 3.4 Live Telemetry Charts Grid (70/30 Split)

```
+-------------------------------------------------------------+------------------------------------+
|  REAL-TIME FLOW STREAM (Last 60 Seconds)                    |  ATTACK BREAKDOWN (Donut)          |
|  [ Area Chart: Green = Benign, Red = Attack Burst ]        |  ● Benign: 96.6%                   |
|                                                             |  ● Portscan: 2.1%                  |
|                                                             |  ● DoS: 1.3%                       |
+-------------------------------------------------------------+------------------------------------+
```

- **Left (70%) - Streaming Flow Area Chart**:
  - Library: Recharts `AreaChart` or Tremor `AreaChart`.
  - Stacked areas with smooth cubic interpolation (`type="monotone"`).
  - X-Axis: Rolling timestamp (`HH:mm:ss`, last 60 seconds).
  - Y-Axis: Flow count per second (`0` to `100+`).
  - Tooltip: Shows exact breakdown on hover.
- **Right (30%) - Threat Classification Donut Chart**:
  - Library: Recharts `PieChart` (Donut with inner radius 60%, outer radius 85%).
  - Center label: Displays total classified threats count.
  - Interactive legend with color dots and percentages.

---

### 3.5 Live Flow Ingestion Table
- **Features**: Real-time virtualized or auto-scrolling 20-row table.
- **Columns**:
  1. `Time`: `HH:mm:ss.SSS` (JetBrains Mono).
  2. `Source`: `192.168.1.105:49152` (Clickable for IP filtering).
  3. `Destination`: `10.0.0.1:80` (JetBrains Mono).
  4. `Proto`: `TCP` / `UDP` (Gray badge).
  5. `Duration`: `1.42s`.
  6. `Classification`: Emerald badge `BENIGN` or Crimson badge `MALICIOUS`.
  7. `Confidence`: `99.6%` progress bar.
  8. `Actions`: `[Inspect]` icon button.

---

### 3.6 Incident Slide-Over Drawer (Inspection View)
Triggered by clicking any row or threat banner:
- Width: `480px` slide-in panel from the right.
- Sections:
  1. **5-Tuple Header**: Large monospace IP cards with directional arrow (`192.168.1.105` ➔ `10.0.0.1`).
  2. **Model Verdict**: Active model name, inference time (`0.15ms`), soft-voting score (`99.8%`).
  3. **Explainability Breakdown (Top 5 Influential Features)**:
     - Horizontal mini progress bars showing feature contribution:
       * `Bwd Packet Length Std`: `+0.42`
       * `Flow IAT Min`: `+0.31`
       * `Fwd Header Length`: `+0.18`
       * `Average Packet Size`: `-0.05`
  4. **Action Triggers**:
     - `[Block IP on Firewall]` (Executes mock rule addition).
     - `[Export Flow PCAP]` (Downloads `.pcap`).
     - `[Whitelist IP]`.

---

## 4. Full Website Page Hierarchy

```
/
├── /dashboard        -> Live SOC Telemetry & Real-Time Stream
├── /dossier          -> Incident Logs, Search, Filters, Full Threat Table
├── /simulator        -> Attack Burst Generator & PCAP Replay Lab
├── /explainability   -> ML Ensemble Architecture & Feature Importance Hub
├── /benchmarks       -> Comparative Model Validation (XGBoost, RF, AdaBoost)
└── /settings         -> REST API host, Network Card selection, Webhooks
```

### 4.1 Page 2: Threat Dossier & Incident Center
- Filter by: `Severity (All, Critical, High, Low)`, `Attack Category`, `Source IP Regex`, `Time Range`.
- Batch actions: `Select All -> Export to CSV / JSON SIEM format`.

### 4.2 Page 3: Attack Simulation Lab
- Interactive sliders:
  - `Flow Count`: `10` to `1,000` flows.
  - `Burst Speed`: `Instant (0ms delay)`, `Normal (50ms)`, `Slow (200ms)`.
- Attack types: `Portscan (SYN Burst)`, `DoS (Slowloris/Hulk)`, `FTP Brute Force`, `Benign Normal Mixed`.
- Live Console: Embedded dark terminal window (`bg-slate-900 text-emerald-400 font-mono text-xs p-4`) displaying raw REST POST and response payload.

### 4.3 Page 4: ML Explainability & Model Architecture
- Interactive Flowchart:
  `Raw Packets` ➔ `5-Tuple Aggregation` ➔ `45-Feature Extractor` ➔ `StandardScaler` ➔ `[XGBoost 99.56% | RF 99.49% | AdaBoost 95.07%]` ➔ `Ensemble Soft Voter` ➔ `Alert Engine`.
- Global Feature Importance Chart:
  - Top 15 features from `results/metrics/feature_importance.csv` rendered as horizontal bar chart.

### 4.4 Page 5: Benchmarks & Model Evaluation Matrix
- Side-by-side metric comparison table:
  | Model | Accuracy | Precision | Recall | F1-Score | Prediction Latency |
  | :--- | :--- | :--- | :--- | :--- | :--- |
  | **XGBoost (Active)** | 99.56% | 99.48% | 99.64% | **0.9956** | **0.15s / 10k flows** |
  | Random Forest | 99.49% | 99.38% | 99.60% | 0.9949 | 0.48s / 10k flows |
  | AdaBoost | 95.07% | 94.12% | 96.05% | 0.9507 | 0.32s / 10k flows |
- Interactive Confusion Matrix Heatmap (True Positive, True Negative, False Positive, False Negative).

---

## 5. Backend REST API Integration Specs

| Method | Endpoint | Purpose | Request Body | Sample Response |
| :--- | :--- | :--- | :--- | :--- |
| `GET` | `/health` | Heartbeat & ping | None | `{"status": "ok", "service": "NIDS-Backend-API"}` |
| `GET` | `/metrics` | Telemetry & totals | None | `{"total_flows": 1250, "total_attacks": 42, "threat_ratio_percent": 3.36, "benign_flows": 1208, "attack_flows": 42}` |
| `GET` | `/alerts` | Incident history | `?limit=50` | `[{"timestamp": "...", "src_ip": "192.168.1.105", "dst_ip": "10.0.0.1", "confidence": 0.998, "model": "xgboost"}]` |
| `POST` | `/simulate` | Trigger attack | `{"attack_type": "portscan", "count": 25}` | `{"status": "success", "flows_generated": 25, "attacks_flagged": 25}` |
| `POST` | `/predict` | Custom flow score | `{"features": [45 floats]}` | `{"prediction": 1, "is_attack": true, "confidence": 0.994, "model": "xgboost"}` |

---

## 6. Edge Cases & Error States

1. **Backend Offline**:
   - Header shows orange/red warning badge.
   - TanStack Query retry set to 3 attempts with exponential backoff.
   - Automatically falls back to internal mock generator to keep charts animating smoothly.
2. **Network Traffic Burst**:
   - If incoming rate exceeds 2,000 flows/second, stream charts throttle rendering to 1-second rolling averages to prevent UI frame drops.
3. **Empty Alert Log**:
   - Displays clean empty state illustration with text `"No threats detected in the last observation window. Network perimeter secure."`
