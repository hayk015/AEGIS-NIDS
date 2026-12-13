# AEGIS-NIDS v3 — Expert Concepts, Architecture & Complete Website Option Guide

> **Purpose of this document:** A complete, code-grounded study and engineering manual for **AEGIS-NIDS v3**. Every concept, formula, security defense, ML algorithm, and website button/option is mapped directly to the live implementation in `D:\projects\NIDS`, explaining **what it does**, **how it works under the hood**, **why it works**, and **why/when it fails or stops**.

---

## Table of Contents

- [Part I: Core Concepts & First Principles](#part-i-core-concepts--first-principles)
  - [1. Network Traffic, Flows, & OS Telemetry](#1-network-traffic-flows--os-telemetry)
  - [2. Full-Stack Web Architecture & Node.js 22 Runtime](#2-full-stack-web-architecture--nodejs-22-runtime)
  - [3. Defensive Application & Systems Security](#3-defensive-application--systems-security)
  - [4. Ensemble ML, 3-Layer Hybrid Detection & Trustworthy XAI](#4-ensemble-ml-3-layer-hybrid-detection--trustworthy-xai)
- [Part II: Complete Website Option-by-Option Manual](#part-ii-complete-website-option-by-option-manual)
  - [Global Navigation, Header & Auth Modal](#global-navigation-header--auth-modal)
  - [View 1: SOC Dashboard (`#soc-dashboard`)](#view-1-soc-dashboard-soc-dashboard)
  - [Shared Modal: Deep Flow Forensics & IPS Inspector](#shared-modal-deep-flow-forensics--ips-inspector)
  - [View 2: System Windows & Wi-Fi (`#host-monitor`)](#view-2-system-windows--wi-fi-host-monitor)
  - [View 3: Threat Dossier (`#threat-dossier`)](#view-3-threat-dossier-threat-dossier)
  - [View 4: Attack Simulation Lab (`#attack-simulation-lab`)](#view-4-attack-simulation-lab-attack-simulation-lab)
  - [View 5: ML Explainability Hub (`#ml-explainability-hub`)](#view-5-ml-explainability-hub-ml-explainability-hub)
  - [View 6: XAI Reliability & Datasets (`#xai-research-lab`)](#view-6-xai-reliability--datasets-xai-research-lab)
  - [View 7: Model Benchmarks (`#model-benchmarks`)](#view-7-model-benchmarks-model-benchmarks)
  - [View 8: SIEM & System Settings (`#siem-settings`)](#view-8-siem--system-settings-siem-settings)
  - [Catalog of Known Bugs, Gaps & Non-Obvious Traps](#catalog-of-known-bugs-gaps--non-obvious-traps)
- [Part III: Developer Playbook — How to Work On & Extend This Website](#part-iii-developer-playbook--how-to-work-on--extend-this-website)

---

## Part I: Core Concepts & First Principles

### 1. Network Traffic, Flows, & OS Telemetry

#### 1.1 Packets vs. Bidirectional 5-Tuple Flows
A single **packet** is one Ethernet/IP frame (`60`–`1500` bytes). Classifying individual packets is fragile because:
- Most modern web traffic is encrypted (TLS/HTTPS), hiding payloads.
- A single packet rarely distinguishes a normal HTTP GET from a slow brute-force or DDoS flood.

Instead, modern ML-NIDS systems group packets into **bidirectional 5-tuple flows** identified by:
`(src_ip, src_port, dst_ip, dst_port, protocol)`

**How AEGIS builds symmetric flow keys ([backend/core/network.ts](file:///D:/projects/NIDS/backend/core/network.ts#L7-L21)):**
If client `10.0.0.5:54321` talks to server `192.168.1.10:443`, reply packets come from `192.168.1.10:443` to `10.0.0.5:54321`. Both directions belong to the **same session**. `canonicalFlowKey()` pairs each IP with its own port (`[srcIp, srcPort]` and `[dstIp, dstPort]`), compares `"ip:port"` lexicographically, and always outputs:
`10.0.0.5:54321<->192.168.1.10:443|TCP`

Sorting the `(ip, port)` tuples together prevents accidentally pairing host A's IP with host B's port.

#### 1.2 Why Feature Engineering & Data Leakage Prevention Matter
Raw NIDS datasets (such as NetFlow v3 or CICFlowMeter CSVs) include topology metadata:
- `IPV4_SRC_ADDR`, `IPV4_DST_ADDR`
- `L4_SRC_PORT`, `L4_DST_PORT`
- `FLOW_START_MILLISECONDS`, `FLOW_END_MILLISECONDS`

**What is Data Leakage in NIDS?**
If a training dataset puts all attacks from `10.0.5.x` and all benign flows from `192.168.1.x`, a Decision Tree immediately learns `IF src_ip == 10.0.5.* THEN ATTACK`. It achieves ~100% accuracy in lab benchmarks and **completely fails on real networks** where IP addresses differ.

AEGIS strictly drops those 6 columns (`hygiene.leakage_columns_dropped` in [backend/ml/datasets.ts](file:///D:/projects/NIDS/backend/ml/datasets.ts#L676)) and trains exclusively on **14 leakage-free canonical NetFlow v3 behavioral features (`CANONICAL_FEATURES`)**:

| Index | Canonical Key | Display Label | Network Meaning |
|---:|---|---|---|
| 0 | `flow_duration_ms` | `FLOW_DURATION_MS` | Total flow duration in milliseconds (`>= 1`) |
| 1 | `in_bytes` | `IN_BYTES` | Forward (client → server) bytes |
| 2 | `out_bytes` | `OUT_BYTES` | Backward (server → client) bytes |
| 3 | `in_pkts` | `IN_PKTS` | Forward packet count (`>= 1`) |
| 4 | `out_pkts` | `OUT_PKTS` | Backward packet count (`>= 0`) |
| 5 | `src_to_dst_iat_mean` | `SRC_TO_DST_IAT_MEAN` | Mean Inter-Arrival Time (ms) in forward direction |
| 6 | `src_to_dst_iat_std` | `SRC_TO_DST_IAT_STD` | Std dev of forward IAT (low = automated beacon/flood) |
| 7 | `dst_to_src_iat_mean` | `DST_TO_SRC_IAT_MEAN` | Mean IAT (ms) in backward direction |
| 8 | `dst_to_src_iat_std` | `DST_TO_SRC_IAT_STD` | Std dev of backward IAT |
| 9 | `avg_pkt_size` | `AVG_PKT_SIZE` | Mean packet length `(in_bytes + out_bytes) / total_pkts` (`40..1500` B) |
| 10 | `pkt_len_std` | `PKT_LEN_STD` | Standard deviation of packet sizes (`0..740` B) |
| 11 | `tcp_syn_count` | `TCP_SYN_COUNT` | TCP SYN flag count (`<= in_pkts`, spikes in SYN floods/scans) |
| 12 | `tcp_psh_count` | `TCP_PSH_COUNT` | TCP PSH flag count (`<= total_pkts`, interactive/auth bursts) |
| 13 | `pkts_per_sec` | `FLOW_PKTS_PER_SEC` | Packet rate `(in_pkts + out_pkts) / (flow_duration_ms / 1000)` |

#### 1.3 Schema Harmonization & Physical Flow Invariants
Different tools export different column names and units:
- **CICFlowMeter** uses spaces/Title Case (`Flow Duration`, `Total Fwd Packets`, `Bwd Packet Length Std`, `Flow IAT Mean`) and often logs durations/IATs in **microseconds** instead of milliseconds.
- **NetFlow v3** uses uppercase snake_case (`IN_BYTES`, `SRC_TO_DST_IAT_MEAN`) and packs TCP flags into a single bitmask (`TCP_FLAGS`: `SYN = 2`, `PSH = 8`).

`harmonizeRecordToCanonical()` ([backend/ml/datasets.ts](file:///D:/projects/NIDS/backend/ml/datasets.ts#L179-L288)) automatically detects the schema (`NetFlow-v3`, `CICFlowMeter`, or `Canonical-NF3`), converts microseconds (`> 120000` for duration, `> 5000` for IAT) into milliseconds, decodes `TCP_FLAGS` bitmasks, and runs `enforceFlowInvariants()` ([L153-L173](file:///D:/projects/NIDS/backend/ml/datasets.ts#L153-L173)) so no flow violates TCP/IP physics:
- Minimum IPv4 + TCP header = `40` bytes/packet; standard Ethernet MTU = `1500` bytes/packet (`40 * pkts <= bytes <= 1500 * pkts`, `40 <= avg_pkt_size <= 1500`).
- `tcp_syn_count <= in_pkts`, `tcp_psh_count <= in_pkts + out_pkts`.
- `pkts_per_sec` stays consistent with packet counts and duration.

#### 1.4 How AEGIS Collects Real Traffic (`PacketSensor`)
[backend/sensor/packet_sensor.ts](file:///D:/projects/NIDS/backend/sensor/packet_sensor.ts#L451-L1053) chooses one live ingestion mode at startup in strict fallback order:

1. **Suricata `eve.json` or Zeek `conn.log` (`SURICATA_EVE` / `ZEEK_CONN`):**
   If `AEGIS_FLOW_LOG_PATH` points to an existing file, `startFlowLogTailer()` tracks `logFileOffset`, polls every `2000ms` (up to `128 KB` per tick), resets to `0` on log rotation, and parses `event_type === 'flow'` JSON lines or TSV Zeek connection columns.
2. **Live Packet Sniffing via `tshark` (`TSHARK_PCAP`):**
   If `AEGIS_ENABLE_PCAP !== '0'` and `tshark` exists on `PATH`, `tryStartTshark()` spawns `tshark -i <iface> -l -n -T fields ...` extracting 10 fields (`frame.time_epoch`, `ip.src`, `ip.dst`, TCP/UDP ports, `frame.len`, `tcp.flags.syn`, `tcp.flags.push`). Packets are grouped into `flowBuckets` by `canonicalFlowKey` (the first packet sets the forward direction) and flushed every `3000ms` once idle `>= 1500ms` or `>= 12` packets.
3. **OS Socket Telemetry (`OS_SOCKET_FLOW`):**
   When neither flow logs nor `tshark` are available, `startOsSocketFlowMonitor()` polls `collectRealSystemSockets(true)` every `3000ms`:
   - **On Linux:** Runs `ss -tunapiH` (falling back to `/proc/net/tcp`). `ss -i` reports kernel TCP counters (`bytes_sent`, `bytes_received`, `segs_out`, `segs_in`), enabling real 3-second traffic-delta calculation.
   - **On Windows:** Runs `netstat -ano` + `tasklist /FO CSV /NH`. **Crucial limitation:** Windows `netstat -ano` has **no byte or segment counters**. Therefore:
     - When an `ESTABLISHED` socket first appears, AEGIS emits 1 flow with starter defaults (`inPkts=1, outPkts=1, inBytes=220, outBytes=240, durMs=24`).
     - While that socket remains open, deltas stay `0`, so no subsequent updates emit for steady Windows sockets.
     - If `tasklist` fails (e.g., restricted Windows tokens printing `ERROR: The user name or password is incorrect.`), non-self processes fall back to `pid-<pid>`.

#### 1.5 Binary `.pcap` Export & RFC 5424 Syslog
- **libpcap Binary Structure ([backend/actions/forensics.ts](file:///D:/projects/NIDS/backend/actions/forensics.ts#L60-L149)):**
  `buildFlowPcap()` constructs a genuine binary capture readable by Wireshark/tcpdump:
  - 24-byte Global Header (`0xa1b2c3d4` magic, version `2.4`, snaplen `65535`, linktype `1` = Ethernet)
  - Per-packet 16-byte Packet Header (`ts_sec`, `ts_usec`, `incl_len`, `orig_len`)
  - 14-byte Ethernet Header (`0x0800` IPv4) + 20-byte IPv4 Header (with real `ipv4Checksum()`) + 20-byte TCP (`SYN` → `PSH+ACK` → `FIN+ACK`) or 8-byte UDP Header + ASCII forensic payload (`AEGIS-NIDS FLOW EXPORT | idx=... | verdict=...`).
  *(Note: it reconstructs a synthetic 3-packet slice from the flow's 5-tuple metadata rather than saving raw captured wire payloads.)*
- **RFC 5424 Syslog ([backend/actions/siem.ts](file:///D:/projects/NIDS/backend/actions/siem.ts#L33-L173)):**
  Computes `PRI = facility(10) * 8 + severity` (e.g., `CRITICAL` = `10*8 + 2 = 82` → `<82>1 ...`), attaches structured data `[aegis@32473 src="..." dst="..." mitre="..." conf="..."]`, and sends either raw UDP (`node:dgram`) or RFC 6587 octet-counted TCP (`"<byte_length> <msg>"` over `node:net`).

---

### 2. Full-Stack Web Architecture & Node.js 22 Runtime

#### 2.1 TypeScript & Express Runtime Structure
Configured in [tsconfig.json](file:///D:/projects/NIDS/tsconfig.json) (`target: ES2022`, `module: ESNext`, `moduleResolution: bundler`, `strict: true`, `noEmit: true`) and executed directly with `tsx` ([package.json](file:///D:/projects/NIDS/package.json)):
- **Runtime Entry:** [backend/server.ts](file:///D:/projects/NIDS/backend/server.ts) (standalone HTTP/HTTPS + graceful shutdown) or [api/index.ts](file:///D:/projects/NIDS/api/index.ts) (Vercel serverless wrapper).
- **App Assembly:** [backend/app.ts](file:///D:/projects/NIDS/backend/app.ts) creates the singleton `AegisEngine`, attaches security/CORS/rate-limit middleware, mounts 5 route modules (`auth`, `telemetry`, `ml`, `xai`, `actions`), serves static files (`frontend/` and `/results`), and handles SPA routes.
- **Zero-Dependency Built-in Modules:** Uses Node 22+ built-ins instead of heavy npm native addons: `node:sqlite`, `node:crypto`, `node:dgram`, `node:net`, `node:dns/promises`, `node:child_process`, `node:http`/`node:https`.

#### 2.2 Persistent Storage (`node:sqlite` in WAL Mode)
[backend/storage/sqlite.ts](file:///D:/projects/NIDS/backend/storage/sqlite.ts) (typed by [node-sqlite.d.ts](file:///D:/projects/NIDS/backend/storage/node-sqlite.d.ts)) opens `logs/aegis.sqlite` with:
- `PRAGMA journal_mode = WAL` (Write-Ahead Logging: allows fast concurrent reads while writing).
- `PRAGMA synchronous = NORMAL`.
- **9 tables:** `settings`, `whitelist`, `firewall_rules`, `firewall_audit`, `flows`, `alerts`, `incidents`, `feedback`, `cbr_cases`, `auth_credentials`.
- **Parameterized Queries Only:** Every SQL query uses `.prepare('... ? ...').run(...)` — zero string interpolation, eliminating SQL injection.
- **Automatic Pruning:** Every `50` writes (`maybePrune()`), caps `flows` at `5000`, `alerts` at `5000`, and `firewall_audit` at `2000` rows so the DB never grows unboundedly.

#### 2.3 Frontend SPA Design & Air-Gapped Assets
[frontend/index.html](file:///D:/projects/NIDS/frontend/index.html) is a single-page application using:
- **Hash Routing (`navigate(tabId)`):** Hides all `.view-panel` divs and reveals `#view-<tabId>`, syncing `window.location.hash` and triggering tab-specific API fetches + stopping/starting the Host Monitor interval.
- **Tailwind CSS v4 (`@theme`):** Design tokens (`--color-brand-primary`, `--color-status-critical`, etc.) live in [frontend/src/input.css](file:///D:/projects/NIDS/frontend/src/input.css) and compile via `npm run build:css` into `frontend/assets/aegis.css`.
- **Offline Icon Polyfill ([frontend/assets/icons.js](file:///D:/projects/NIDS/frontend/assets/icons.js)):** Avoids `fonts.googleapis.com` completely by mapping ~65 icon ligature names (`shield`, `radar`, `science`, etc.) to inline `<svg>` strings via a DOM `MutationObserver`.
- **Sandboxed HTML Preview:** When inspecting HTTP endpoints via `View HTTP` / `View HTTPS`, the response renders inside `<iframe id="probe-html-preview" sandbox="" referrerpolicy="no-referrer">`, disabling scripts, forms, and same-origin access.

#### 2.4 Local Host vs. Vercel Serverless (`CLOUD_SERVERLESS`)
In [backend/core/config.ts](file:///D:/projects/NIDS/backend/core/config.ts#L51) and [backend/engine.ts](file:///D:/projects/NIDS/backend/engine.ts#L254-L276):
- Locally, `AegisEngine` writes to `logs/`, runs `PacketSensor`, and can execute `netsh`/`iptables` if `AEGIS_DRY_RUN=0`.
- On Vercel (`VERCEL=1`), `IS_SERVERLESS` switches to `CLOUD_SERVERLESS`: `PacketSensor` never starts, `dry_run_mode` is forced `true`, SQLite moves to `/tmp`, and retraining writes to `/tmp` (warm container memory only).
- **Bridging Vercel UI to a Local Host:** Set `AEGIS_ALLOWED_ORIGINS=https://your-app.vercel.app` and `AEGIS_ADMIN_PASSCODE` on your host, expose port `3000` over HTTPS (Nginx TLS or tunnel), and configure **Settings → API Base URL** (or `?apiBase=https://...`).

---

### 3. Defensive Application & Systems Security

#### 3.1 Authentication, Salted `scrypt`, HMAC & Timing Attacks ([backend/core/auth.ts](file:///D:/projects/NIDS/backend/core/auth.ts))
- **Why `crypto.scryptSync` instead of SHA-256 for passcodes?** SHA-256 is fast on GPUs (billions of guesses/sec). `scrypt` is memory-hard and deliberately slow, combined with a 16-byte random per-account salt (`crypto.randomBytes(16).toString('hex')`) stored in `auth_credentials`.
- **Why `crypto.timingSafeEqual` (`safeStringEqual`)?** Normal `a === b` stops at the first unequal character; attackers can statistically infer matching prefixes via microsecond latency differences. `timingSafeEqual` compares equal-length buffers in constant time.
- **Why `isDirectLoopback` checks `X-Forwarded-For`?** When Nginx/Cloudflare sits in front of Express on the same host, `req.socket.remoteAddress` is `127.0.0.1`, even though the real client is remote. Checking `X-Forwarded-For` prevents a remote browser from calling `GET /api/auth/token` and grabbing `engine.authToken` (unless `AEGIS_ALLOW_REMOTE_TOKEN=1` is deliberately set for dev).
- **Stateless + Stateful Bearer Tokens:** `issueSessionToken()` creates `v3.<exp>.<nonce>.<HMAC-SHA256>` valid for 8 hours (`SESSION_TTL_MS`). Keeping the token only in JS variable `AEGIS_API_TOKEN` (not `localStorage`) protects against persistent XSS token theft.

#### 3.2 Hardened SSRF Defense ([backend/core/security.ts](file:///D:/projects/NIDS/backend/core/security.ts#L31-L197))
**What is SSRF?** Server-Side Request Forgery tricks a server into connecting to internal infrastructure (e.g., AWS/GCP metadata `169.254.169.254`, localhost admin APIs `127.0.0.1`, or internal LAN hosts `192.168.1.1`).

AEGIS hardens `/api/probe`, `/api/proxy`, `/api/settings/test-webhook`, and async SIEM alerts with 5 layers:
1. **IPv4 Classification (`classifyIpv4`):** Blocks `127.0.0.0/8` (loopback), `169.254.0.0/16` (cloud metadata/link-local), `10/8`, `172.16/12`, `192.168/16` (RFC 1918), `100.64/10` (CGNAT), `0.0.0.0/8`, reserved test blocks (`192.0.2/24`, `198.18/15`, `198.51.100/24`, `203.0.113/24`), and `>= 224` (multicast).
2. **IPv6 & IPv4-Mapped Bypass Prevention (`extractMappedIpv4FromIpv6`):** Blocks `::`, `::1`, `fe80::/10`, `fc00::/7`, `ff00::/8`, and decodes both dotted (`::ffff:127.0.0.1`) and hex-encoded (`::ffff:7f00:1`) IPv4-mapped IPv6 addresses through `classifyIpv4()`.
3. **DNS Lookup Validation (`validateSafeWebhookUrl`):** Resolves hostnames via `dns.lookup(hostname, { all: true })` and validates *every* resolved IP before making an HTTP request (preventing domain-to-`127.0.0.1` bypasses). Also rejects `http/https` URLs with embedded credentials, `localhost`, `.local`, `.internal`, and `metadata.google.internal`.
4. **`redirect: 'manual'`:** Every `fetch()` refuses `301`/`302`/`307`/`308` redirects (`403`) so an external attacker cannot redirect a safe public URL onto `169.254.169.254`.
5. **Controlled `allow_local=1` Exception:** The Flow Inspector passes `allow_local=1`, permitting *only* explicit `127.0.0.1`, `::1`, or IPs owned by the host’s own network interfaces (`isOwnHostInterfaceIp()`).

#### 3.3 CORS, CSP, Rate Limiting, Command Injection & CSV Injection
- **CORS ([middleware.ts](file:///D:/projects/NIDS/backend/core/middleware.ts#L22-L74)):** Allows `localhost`, `127.0.0.1`, same-`Host`, and `AEGIS_ALLOWED_ORIGINS` (including `*.` subdomains). Rejects unlisted `OPTIONS` preflights with `403`.
- **CSP ([middleware.ts](file:///D:/projects/NIDS/backend/core/middleware.ts#L45-L54)):** Blocks Flash/plugins (`object-src 'none'`), restricts `base-uri 'self'`, and allows inline scripts/styles needed by the single-file SPA.
- **Rate Limiter:** Fixed-window per-IP buckets returning standard `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Reset`, and `Retry-After` (`429`) headers.
- **Command Injection Prevention:** All OS commands (`netsh`, `iptables`, `ip6tables`, `tshark`, `netstat`, `tasklist`, `ss`) invoke `execFileSync(bin, argsArray)` or `spawn(bin, argsArray)` — never `exec()` with a shell string — after validating IPs with `net.isIP()`.
- **CSV Formula Injection Neutralization (`sanitizeCsvCell` in [datasets.ts](file:///D:/projects/NIDS/backend/ml/datasets.ts#L724-L738)):** If someone exports a CSV containing malicious payloads starting with `=`, `+`, `-`, `@`, `\t`, or `\r` (e.g. `=HYPERLINK(...)`), Excel can execute commands when opened. `sanitizeCsvCell` prefixes non-numeric dangerous cells with `'` and applies RFC 4180 double-quote escaping.

---

## 4. Ensemble ML, 3-Layer Hybrid Detection & Trustworthy XAI

### 4.1 Chronological Splits & Data Hygiene
Why does [explainability.ts](file:///D:/projects/NIDS/backend/ml/explainability.ts#L441-L446) split **chronologically (`65% Train / 15% Validation / 20% Test`)** instead of randomly shuffling?
In real SOC operations, you train on past days and predict future traffic. Random shuffling leaks nearly identical flows from the same attack burst into both train and test sets, artificially inflating F1 scores.

Before splitting, `buildHarmonizedDataset()` and `loadRealDatasetCsv()` ([datasets.ts](file:///D:/projects/NIDS/backend/ml/datasets.ts#L648-L682)) filter out `NaN`/`Infinity` rows, deduplicate exact feature+label signatures (`duplicates_removed`), and drop the 6 IP/port/timestamp leakage columns.

### 4.2 The 4 Supervised Tree Architectures ([backend/ml/trainer.ts](file:///D:/projects/NIDS/backend/ml/trainer.ts))
All 4 models are implemented from scratch in TypeScript without Python or native C++ bindings:

1. **Decision Tree (`decision_tree`):**
   Single CART tree (`maxDepth=7`, `minSamplesLeaf=10`, all 14 features evaluated per split). Evaluates 14 quantile candidate thresholds per feature and picks the split maximizing Gini impurity reduction:
   $$\text{Gini}(p) = 1 - p^2 - (1-p)^2 = 2p(1-p)$$
   Fast (`0.0058 ms/flow` in `results/xai_nids_ieee_experiments.json`) and directly readable, but higher variance/FPR (`12.68%` FPR baseline).

2. **Random Forest (`random_forest`):**
   **Bagging** (`28` bootstrap-sampled CART trees, `maxDepth=7`, `minSamplesLeaf=8`). Each split considers only $\lfloor \sqrt{14} \rceil = 4$ random features, forcing trees to learn diverse indicators and averaging away variance (`2.54%` FPR, `0.9574` Macro-F1 in E1).

3. **Extra Trees (`extra_trees`):**
   `24` trees (`maxDepth=8`, `minSamplesLeaf=6`, `5` random features/split) that draw `4` **uniformly random thresholds** in $[\min, \max]$ instead of searching sorted quantiles. Fast training (`166.92 ms`) and strong regularization against noisy splits.

4. **XGBoost Histogram GBDT (`xgboost`):**
   **Gradient Boosting** (`34` sequential additive trees, `learningRate=0.16`, `maxDepth=5`, `lambdaL2=1.5`, `gamma=0.12`, `minChildWeight=2.0`, 82% row subsample, 80% column subsample). Starting from `baseLogOdds = logit(posRate)`, each round fits a tree to the second-order Taylor expansion of binary log-loss:
   - First-order gradient: $g_i = p_i - y_i$, where $p_i = \sigma(\text{margin}_i)$
   - Second-order Hessian: $h_i = \max(10^{-4},\; p_i(1 - p_i))$
   - Regularized leaf weight: $w^* = -\frac{\sum g_i}{\sum h_i + \lambda}$
   - Split gain: $\text{Gain} = \frac{1}{2}\left(\frac{G_L^2}{H_L + \lambda} + \frac{G_R^2}{H_R + \lambda} - \frac{G^2}{H + \lambda}\right) - \gamma$
   Notice that splits with gain $\le \gamma$ are pruned automatically!

### 4.3 Platt Sigmoid Calibration & Ensemble Voting
Tree leaf fractions and boosted margins aren't guaranteed to match true posterior probabilities. On the held-out `15%` validation split, `fitPlattCalibrator()` ([trainer.ts](file:///D:/projects/NIDS/backend/ml/trainer.ts#L382-L404)) optimizes $(a, b)$ over 120 gradient descent steps (with an L2 prior pulling toward identity $a=1, b=0$):
$$P_{\text{cal}}(x) = \sigma\bigl(a \cdot \text{logit}(p_{\text{raw}}(x)) + b\bigr)$$
When `ensemble` is active, `predictBundle()` combines calibrated predictions as:
$$P_{\text{ens}} = 0.45\,P_{\text{xgb}} + 0.30\,P_{\text{rf}} + 0.25\,P_{\text{et}}$$

### 4.4 The 3-Layer Hybrid Fusion Logic ([backend/engine.ts](file:///D:/projects/NIDS/backend/engine.ts#L410-L517))
Why combine 3 layers? Each catches what the others miss:

```text
Incoming Flow
   ├──► Layer 1 (rules.ts): 5 exact tree/Suricata predicates
   │       └─ Match? ──► ATTACK (LAYER1_RULE, score >= 0.96)
   │
   ├──► Layer 2 (trainer.ts + anomaly.ts process prior):
   │       score = clamp(calibratedProb + processContext.risk_delta, 0.01, 0.996)
   │       └─ score >= confidence_threshold (default 0.55)? ──► ATTACK (LAYER2_SUPERVISED)
   │
   └──► Layer 3 (anomaly.ts GMM-EM + Isolation Forest proxy):
           Compare 5 features vs BENIGN_BASELINE z-scores
           └─ anomaly_score >= 0.72 AND supervisedProb < 0.55? ──► ATTACK (LAYER3_ZERODAY_ANOMALY)
           └─ Otherwise ──► BENIGN
```

- **Process Context (`evaluateProcessContext`):** Reduces score by `-0.06` if a trusted browser (`chrome`/`firefox`/`edge`) talks on port `80/443/8443`; adds `+0.08` if CLI tools (`python`/`nmap`/`nc`/`curl`/`hping`) open non-`443` sockets.
- **Layer 3 Anomaly (`evaluateUnsupervisedAnomaly`):** Measures weighted Mahalanobis distance $d$ against `BENIGN_BASELINE` (`Flow Duration`, `Total Fwd Packets`, `Bwd Packet Length Std`, `Flow IAT Mean`, `Packet Length Variance`), combining:
  $$\text{gmmScore} = \sigma(1.45(d - 2.35)), \quad \text{isoScore} = \min(0.99, 1 - e^{-0.28d} + 0.06 \cdot \text{extremeCount})$$
  $$\text{anomaly\_score} = 0.55 \cdot \text{gmmScore} + 0.45 \cdot \text{isoScore}$$
- **Concept Drift (`DriftMonitor`):** Computes Population Stability Index across 4 z-score bins (`<-1`, `-1..0`, `0..1`, `>1`) over the latest `300` flows per feature. $\text{PSI} \ge 0.25$ signals significant distribution shift requiring retraining.
- **Case-Based Reasoning (`CaseBaseStore`):** Stores past incidents as 5D vectors (`[Duration, FwdPkts, BwdStd, IAT, SYN]`) scaled by `[600, 30, 300, 10, 4]` and ranks similarity via $\exp(-0.55 \sqrt{\sum d_i^2})$.

### 4.5 Real TreeSHAP vs. Feasible LIME & Reliability Auditing
Why implement **both** TreeSHAP and LIME? Because they measure explanations differently, allowing independent cross-auditing:

1. **Exact Path-Weighted TreeSHAP (`computeRealTreeShap` in [trainer.ts](file:///D:/projects/NIDS/backend/ml/trainer.ts#L599-L688)):**
   Walks each tree's active root-to-leaf path and credits each split feature with `(child.value - parent.value) * scale`. By linearly projecting log-odds/logit deltas onto probability space, it obeys **local additivity**:
   $$\text{base\_value} + \sum_{i=1}^{14} \phi_i \approx f(x)$$
   In `results/xai_nids_ieee_experiments.json` (E2/E6), TreeSHAP achieves **0.9989 fidelity** and **0.9966 cosine stability** at **0.212 ms** (`15.5x` faster than LIME).

2. **Feasible-Neighborhood LIME (`computeRealLime` in [trainer.ts](file:///D:/projects/NIDS/backend/ml/trainer.ts#L720-L848)):**
   Generates $N$ neighbors (`84` by default in evaluator) via Gaussian perturbations, passes every neighbor through **`enforceFlowInvariants()`** (so LIME stays inside feasible TCP/IP packet space), computes proximity weights $w_i = \exp(-d_i^2 / (2 (\sqrt{14}\cdot 0.75)^2))$, and fits exact weighted Ridge Regression:
   $$\beta = (Z^T W Z + 1.25 I)^{-1} Z^T W y$$
   Returns local surrogate fidelity $R^2$ (`0.653` mean in E2 at `3.276 ms`).

3. **The 5 Reliability Metrics (`evaluateFlowExplanationReliability` in [explainability.ts](file:///D:/projects/NIDS/backend/ml/explainability.ts#L226-L419)):**
   - **Fidelity:** TreeSHAP additivity `1 - |f(x) - (base + sum(phi))|` vs. LIME local $R^2$.
   - **Cosine Stability:** Mean cosine similarity of explanation vectors across `4` feasible `±jitter%` flow perturbations.
   - **SHAP–LIME Agreement:** Top-5 Jaccard overlap + Spearman rank correlation $\rho$ (structural consistency diagnostic, *not* ground truth).
   - **Comprehensiveness:** Drop in predicted attack confidence $\Delta P$ when replacing the top-3 attributed features with benign medians.
   - **Evasion Exposure & Trust-Aware Defense:** Tests if moving the #1 SHAP feature 35% toward its benign median drops confidence sharply ($\ge 0.32$ = `HIGH` evasion risk). Enabling **Trust-Aware Redaction** rounds attributions to `0.1` steps and hides exact feature thresholds in the narrative so attackers cannot use XAI outputs to craft adversarial evasion flows.
   - **Composite Trust Score:** `0.30*fidelity + 0.25*stability + 0.20*jaccard5 + 0.15*min(1, comp*2.2) + 0.10*(1 - evasion_risk)` (`>= 0.78` = `HIGH TRUST`, `>= 0.60` = `MODERATE TRUST`, else `SHIFT / CAUTION`).

---

## Part II: Complete Website Option-by-Option Manual

Every interactive control in [frontend/index.html](file:///D:/projects/NIDS/frontend/index.html) is documented below with its backing API/logic and real behavior.

### Global Navigation, Header & Auth Modal

| Control / Element | Action / Endpoint | How It Works, Why It Works, & Caveats |
|---|---|---|
| **Brand Logo & 8 Nav Tabs** (`#main-nav`) | `navigate(tabId)` | Switches `.view-panel` visibility and updates `#hash`. **Caveats:** `#main-nav` is `hidden lg:flex` (disappears on screens `< 1024px` with no mobile menu). Also `navigate()` overwrites `a.className` ([L2536-L2541](file:///D:/projects/NIDS/frontend/index.html#L2536-L2541)), removing `flex items-center` from the 2 icon tabs so icons stack vertically after clicking. |
| **Status Pill** (`#engine-status-pill`) | `GET /health` + `GET /api/flows/recent` | Polls every `STATE.pollIntervalMs` (`1000ms`), displays capture mode (`OS Sockets`, `tshark PCAP`, `Suricata EVE`, `Zeek Conn`, `Cloud Serverless`) + round-trip ms. Shows `Backend Offline` if timeout (`1500ms`) hits. |
| **Simulate Attack** button | `triggerQuickAttack()` | Navigates to Attack Simulation Lab and triggers `executeAttackSimulation()` after `300ms`. Requires valid Bearer auth. |
| **Live Ingestion Active / Paused** | `toggleIngestion()` | Pauses/resumes **browser polling (`STATE.isIngesting`) only**. **Does NOT call `POST /api/capture/stop`** — the backend sensor keeps running and inserting into SQLite. |
| **Alert Bell** + Badge | `navigate('threat-dossier')` | Shows `min(99, incidentsGrouped || threatCount)` and jumps to Threat Dossier. |
| **Profile Badge (`SOC Tier 3 Lead`)** | `navigate('siem-settings')` | Jumps to Settings. **Note:** Subtitle `"XGBoost Active"` ([L162](file:///D:/projects/NIDS/frontend/index.html#L162)) is hardcoded static text and never updates when switching models. |
| **Sub-bar Strip** | Live UTC clock + Poll label | Displays `CLUSTER: AEGIS-SOC-NODE01` and `Dataset: BigFlow-NIDS...` (updated by Benchmarks). **Note:** `"Ingress: eth0 [10GbE SFP+]"` ([L183](file:///D:/projects/NIDS/frontend/index.html#L183)) is hardcoded static text. |
| **Operator Auth Modal** (`#aegis-auth-modal`) | `GET /api/auth/token`, `/status`, `POST /api/auth/login`, `/bootstrap` | Opens automatically when remote/protected calls return `401` or `/api/auth/token` returns `403`. Stores Bearer token in JS memory (`AEGIS_API_TOKEN`) only. |

---

### View 1: SOC Dashboard (`#soc-dashboard`)

| Option / Element | Action / Source | How It Works, Why It Works, & Caveats |
|---|---|---|
| **4 Top KPI Cards** | `GET /health` via `updateKpis()` | Updates total flows, threats, benign count, alerts logged, round-trip latency, active model, uptime, and DEFCON (`>5%` ratio = DEFCON 1, `>1%` = DEFCON 3, else DEFCON 5). **Caveats:** `+1,420/s`, `Drop: 0.00%`, and `99.56% F1` ([L213, L256, L273](file:///D:/projects/NIDS/frontend/index.html#L213-L273)) are static HTML placeholders. |
| **6 Hybrid Telemetry Strip Cards** | `GET /health` | Shows `L1 Tree Rules`, `L3 Zero-Day GMM`, `Grouped Incidents`, `Active IPS Rules`, `Decision Cutoff` (+ `DRY-RUN` badge), and `Live Drift (PSI)`. **Caveat:** `layer1_rule_hits` & `zero_day_anomalies` count only the latest `200` alerts in memory ([engine.ts](file:///D:/projects/NIDS/backend/engine.ts#L389-L390)), not all historical SQLite rows. |
| **Threat Status Banner** + **Inspect Threat** / **Sandbox Replay** | `flashThreatBanner()` | Turns red when a streaming row has `isAttack === true`, revealing `Inspect Threat` (opens Forensics Modal for that threat). |
| **Real-Time Ingress Flow Velocity (`streamChartCanvas`) & Threat Distribution (`donutChartCanvas`)** | `renderCanvasCharts()` ([L4983-L5066](file:///D:/projects/NIDS/frontend/index.html#L4983-L5066)) | **Currently synthetic/static.** The area chart draws `Math.sin(...)` with fixed spikes at `i === 14 || 18`, and the donut chart draws hardcoded slices (`96.5% / 2% / 1% / 0.5%`) and hardcoded `'99.6% F1'` / `'XGBoost Ensemble'` text. |
| **Live Flow Stream Table + Search + Protocol Filter** | `GET /api/flows/recent?limit=20` (fallback `/system/ports`) | Streams up to `35` visible rows, caches `150` flow objects in `STATE.flowDetailsCache`, filters client-side by substring + `ALL/TCP/UDP/ICMP`. |
| **Flow Feature Inspector Drawer** (`Inspect Modal`, `Block IP`, `Export PCAP`, `Whitelist`) | Populated by `inspectRow()` | Previews the selected flow’s 5-tuple, confidence, Layer/MITRE badge, and top 3 SHAP bars, with direct IPS/PCAP/Whitelist actions. |

---

### Shared Modal: Deep Flow Forensics & IPS Inspector

| Option | Endpoint | How It Works, Why It Works, & Where It Stops |
|---|---|---|
| **5-Tuple, AI Verdict, Layer, L3 Anomaly & SHAP Bars** | `CURRENT_INSPECTED_FLOW` | Shows signed TreeSHAP impact bars (`+` red = pushes attack, `-` green = pushes benign). **Caveat:** Unclassified sockets from `/system/ports` fallback show placeholder SHAP values ([L3053-L3058](file:///D:/projects/NIDS/frontend/index.html#L3053-L3058)). |
| **Similar Past Cases (CBR k-NN)** | `GET /api/cbr/similar` | Retrieves top-3 nearest past incidents. **Bug:** Once `CaseBaseStore.cases` hits `200`, all new alerts get duplicate `CBR-1201` ([anomaly.ts](file:///D:/projects/NIDS/backend/ml/anomaly.ts#L254-L262)). |
| **View HTTP / View HTTPS** | `GET /api/proxy` (Auth + SSRF) | Backend fetches target with `redirect: 'manual'` and renders HTML inside `<iframe sandbox="">`. **Why it stops:** (1) Rejects private/simulated IPs (`10.0.5.x`, `172.16.0.x`) with `403 SSRF`. (2) Rejects `301`/`302` redirects (`403`) and automatically falls back to `/api/probe`. |
| **View Source** | `GET /api/probe` (Auth + SSRF) | Runs reverse DNS (`dns.reverse` 700ms timeout), HTTP + HTTPS fetch (`2000ms`), raw TCP socket banner grab (`900ms`), and Cloudflare SNI diagnostics. **Why it stops:** Blocked (`403 SSRF`) on simulated RFC 1918 IPs; works on public IPs or `127.0.0.1`/own host IP. |
| **VirusTotal / AbuseIPDB** | External browser links | Opens OSINT pages for `targetIp`. Useful only for public IPs when online. |
| **Copy PowerShell Probe** | Clipboard | Copies `Test-NetConnection -ComputerName <ip> -Port <port>` for local Windows diagnostics. |
| **Block Direction (`in`/`both`/`out`), TTL, Block/Unblock IP** | `POST /api/firewall/block`, `/unblock` (Auth) | Calls `FirewallManager`. **Why it simulates vs enforces:** Blocked on `NEVER_BLOCK_IPS` & whitelist (`400`); with `AEGIS_DRY_RUN=1` it only simulates (`DRY_RUN_BLOCK`); with `0` on Windows/Linux without Admin/`CAP_NET_ADMIN`, `netsh`/`iptables` fails (`active: false`) yet still writes to `firewall_rules`! |
| **True Positive / False Positive Feedback** | `POST /api/feedback` (Auth) | Persists verdict to SQLite (`feedback`, `cbr_cases`, `alerts`, `incidents`) and `logs/feedback.csv`. |
| **Export PCAP Slice** | `GET /api/pcap/export` | Downloads a valid synthetic 3-packet `.pcap` built from 5-tuple metadata. |
| **Add to Whitelist** | `POST /api/whitelist/add` (Auth) | Whitelists `srcIp` in SQLite, deletes any active firewall rule for that IP, and suppresses future alerts from it. |

---

### View 2: System Windows & Wi-Fi (`#host-monitor`)

| Option | Endpoint / Logic | How It Works, Why It Works, & Caveats |
|---|---|---|
| **Dynamic Sync: ON/Paused** & **Rate (`1.0s`/`1.5s`/`3.0s`)** | `startHostMonitorLiveSync()` | Polls `GET /system/overview?refresh=1&working_only=...` only while `#host-monitor` is active and browser tab is visible (`visibilitychange` pauses it when hidden). |
| **Working Sockets Only** toggle | `working_only=1` vs `0` | Filters to `ESTABLISHED` and `LISTEN` sockets (hiding `TIME_WAIT`/`CLOSE_WAIT`). |
| **Debug Stream** + **Live Socket Lifecycle Debugger** | Client-side map diffing | Compares current `socket_id`s against `HOST_STATE.prevSocketMap`, logging `NEW WORKING SOCKET` and `REMOVED (TAB CLOSED)`. **Caveat:** Browser tabs often keep HTTP/2 or QUIC sockets open for 30–120s after closing a tab, so removal fires only when the OS closes the socket. |
| **Test Tab / Socket** | `fetch('/health?probe=...')` | Fires a local fetch to test lifecycle detection. **Caveat:** Browser HTTP keep-alive often reuses an existing socket on `127.0.0.1:3000`, so no new socket appears/disappears. |
| **4 KPI Cards** (Windows, Wi-Fi, Established, Listen) | `collectRealSystemSockets()` + `getNetworkInterfacesInfo()` | **Caveats:** (1) `active_wifi` selects the first non-internal IPv4 NIC (might be Ethernet or WSL/Docker vEthernet) and hardcodes `speed_mbps: 1000` (with fallback `WiFi 3 / 192.168.29.207 / 866 Mbps`). |
| **Open Desktop Application Windows** table + `Inspect Sockets` | `SystemWindow[]` | **Does NOT list GUI windows or tab titles.** It groups processes that currently have network sockets (`netstat -ano` + `tasklist` / `ss`) with synthetic window titles. Apps without sockets are hidden; if `tasklist` fails, names show as `pid-<pid>`. |
| **Opened Network Ports & Active Sockets** table + filters + `VT`/`Abuse`/`Source`/`Inspect` | `SystemSocket[]` | Filters by app, search text, TCP/UDP, and state. Notice `<option>` values in `#host-ports-app-filter` lack `escapeHtml()` ([L5438](file:///D:/projects/NIDS/frontend/index.html#L5438)). |

---

### View 3: Threat Dossier (`#threat-dossier`)

| Option | Endpoint / Logic | How It Works, Why It Works, & Caveats |
|---|---|---|
| **Grouped Incidents vs Raw Alert Stream** | `GET /api/incidents`, `GET /alerts` | Groups alerts by `${src_ip}|${category}|${dst_ip}` showing `count` and `first_seen → last_seen` timeline, or lists individual alerts. |
| **Severity Pills (`All`/`Critical`/`High`/`Medium`) & Search & Sync** | `renderCurrentDossierView()` | Filters loaded incidents/alerts client-side by severity and substring across IP/MITRE/layer/category/verdict. |
| **Export SIEM JSON / Export CSV** | Client-side `Blob` download | Exports `STATE.recentAlerts`. **Caveat:** Client-side `exportCsvLog()` does not call formula sanitization (`sanitizeCsvCell` is backend-only) and exports alerts even if currently in `Grouped Incidents` mode. |
| **Bulk Firewall Block** | `POST /api/firewall/bulk-block` (Auth) | **Caveat:** Blocks *all* unique `src_ip`s in `STATE.recentAlerts`, ignoring active severity/search filters. |
| **Row `Inspect` / `Block` / `Source`** | Modal + IPS/Probe helpers | **Caveat:** Row `Block` calls `toggleFirewallBlockForCurrentFlow()`, which **unblocks** an IP if it is already blocked while opening the modal. `Source` appears only in Raw Alert Stream mode. |

---

### View 4: Attack Simulation Lab (`#attack-simulation-lab`)

| Option | Endpoint / Logic | How It Works, Why It Works, & Bugs |
|---|---|---|
| **6 Preset Cards (`portscan`, `dos`, `bruteforce`, `pingofdeath`, `zeroday`, `benign`)** | `selectPreset()` | Selects `STATE.currentPreset` mapped to realistic feature distributions in [simulation.ts](file:///D:/projects/NIDS/backend/actions/simulation.ts). |
| **Burst Size Slider (`5–250`)** | `#flow-slider` | Sent as `count` to `POST /simulate` (backend caps at `500`). |
| **Target Ingress Endpoint (`#sim-target-ip`) & Randomize Attacker IPs (`#sim-random-ip`)** | UI inputs ([L741-L747](file:///D:/projects/NIDS/frontend/index.html#L741-L747)) | **Disconnected bug:** `executeAttackSimulation()` ([L3876](file:///D:/projects/NIDS/frontend/index.html#L3876)) never sends these two fields in `POST /simulate`; the backend always generates random `10.0.5.x -> 172.16.0.x` flows. |
| **Launch Synthetic Attack Burst** | `POST /simulate` (Auth + `strictLimiter`) | Evaluates flows through L1/L2/L3, updates SQLite + alerts + live table + dark console. **Caveat:** If `/simulate` fails with a non-401 HTTP error or network failure, `fallbackSimulate()` fabricates fake 99.8% client-side rows. |
| **Replay BigFlow-NIDS Mixed** | `POST /simulate` (`count: 100, attack_ratio: 0.5, attack_type: 'mixed'`) | Runs 100 mixed flows (50% benign, 50% cycling across 5 attack vectors) and prints recall + avg latency in the console. |
| **Adversarial Robustness Perturbation Check** (`JIT`/`Padding` sliders + button) | `POST /api/evaluate/adversarial` | **REAL BUG — Displays `NaN%` for `Hybrid Clean` and `Hybrid Perturbed`!** Backend returns `clean_detection_pct` & `perturbed_detection_pct` ([engine.ts](file:///D:/projects/NIDS/backend/engine.ts#L940-L944)), while frontend reads `clean_detection_rate * 100` & `perturbed_detection_rate * 100` ([index.html](file:///D:/projects/NIDS/frontend/index.html#L3955-L3956)). Only the two `evasion_drop_pct` numbers render cleanly. |

---

### View 5: ML Explainability Hub (`#ml-explainability-hub`)

| Option | Endpoint / Logic | How It Works, Why It Works, & Caveats |
|---|---|---|
| **Model Tabs (`All Models`, `XGBoost`, `Random Forest`, `Extra Trees`) & Topology Cards** | `GET /api/explain/models` | Loads live learned `top_features` and `ensemble_features` into the horizontal bar chart. **Caveats:** Accuracy/F1 numbers in `DEFAULT_XAI_PROFILES` and the topology diagram (`03. 45 Feats`, `Threshold > 0.85`, `99.56%`) are hardcoded legacy v2 strings (`loadXaiModelsData()` doesn't overwrite `.acc`/`.f1`). `decision_tree` is omitted from this tab's switcher. |
| **Set as Production Model** | `POST /api/models/switch` (Auth) | Switches `engine.activeModel` live in memory (`ensemble`, `xgboost`, `random_forest`, `extra_trees`). **Caveat:** Not saved to `siem_settings`—resets to `'xgboost'` on server restart. |
| **What-If Sliders + Export Vector JSON + Reset Defaults** | `POST /api/explain/whatif` | Shows instant client preview, then updates with real calibrated model scores + Layer 3 GMM anomaly after `120ms` debounce. Notice when `CURRENT_XAI_MODEL === 'all'`, consensus weights are `45% XGB + 30% RF + 25% ET`; selecting a specific model highlights that model's calibrated score. |
| **Layer 1 Rules & Export Suricata `.rules`** | `GET /api/rules/tree`, `/api/rules/suricata` | Lists the 5 extracted rules with precision/support and downloads a valid Suricata `.rules` file. |
| **Live Concept & Feature Drift (PSI)** | `GET /api/drift/status` | Shows overall PSI, baseline (`4,000`), live window count, and per-feature PSI bars (`Flow Duration`, `Total Fwd Packets`, `Bwd Packet Length Std`, `Flow IAT Mean`). |

---

### View 6: XAI Reliability & Datasets (`#xai-research-lab`)

| Option | Endpoint / Logic | How It Works, Why It Works, & Caveats |
|---|---|---|
| **Dataset Selector + Train Models Live** | `POST /api/xai/retrain` (Auth + `strictLimiter`) | Retrains DT, RF, XGBoost, Extra Trees + Platt calibrators on `2,400` flows from the chosen dataset profile and recomputes E1–E6. **Caveats:** Uses synthetic domain-shifted profiles (`buildHarmonizedDataset`); real CSV training requires CLI `npm run train -- --csv ...`. On Vercel, updates live only in `/tmp` / warm instance memory. |
| **Trust-Aware Redaction** checkbox | `POST /api/xai/trust-mode` (Auth) | Toggles `engine.trustAwareXaiMode`: quantizes SHAP/LIME weights to `0.1` steps and removes exact split thresholds from narratives. Resets on server restart. |
| **Export E1–E6 JSON** | Client `Blob` download | Downloads `XAI_LAB_EXPERIMENTS` JSON cleanly. |
| **Module 4 Reliability Evaluator** (5 presets, 5 models incl. `decision_tree`, Jitter `±2–20%`, `Re-Evaluate`) | `POST /api/xai/evaluate-flow` | Runs real TreeSHAP + LIME + 4 feasible perturbations + comprehensiveness + evasion test and displays the 6 scorecards, attribution bars, and Analyst Narrative. **Works end-to-end.** |
| **E1–E5 Tables & Global SHAP Stability** | `GET /api/xai/experiments` | Renders live metrics from `xai_nids_ieee_experiments.json`. **Works.** |
| **Phase 6 CSV Upload, Sample Analyzers, Download Sample CSV, `Audit XAI`** | `POST /api/xai/upload-csv`, `GET /api/xai/sample-csv/:ds` | Accepts any NetFlow v3 or CICFlowMeter CSV. **Caps:** `parseFlowCsv` parses max `120` rows; computes full TreeSHAP/LIME upfront for the first `12` rows (others show `ON-DEMAND` until clicking `Audit XAI`); UI table displays only the first `30` rows (`slice(0, 30)`). |

---

### View 7: Model Benchmarks (`#model-benchmarks`)

| Option | Endpoint / Source | How It Works, Why It Works, & Caveats |
|---|---|---|
| **Refresh Benchmarks + Hygiene/Latency Cards + Tables 01–04** | `GET /metrics`, `GET /api/benchmarks/protocol` | Table 01 reads `results/metrics/model_comparison.csv`; Hygiene, Latency, Bagging vs Boosting (02), Per-Class Recall (03), and Ablation (04) read live `xaiExperiments`. **Caveat:** Ablation row 1 (`0.782`) and row 4 (`+0.018` L3 bonus) in [ml.routes.ts](file:///D:/projects/NIDS/backend/routes/ml.routes.ts#L102-L105) are reference constants around the live DT and Ensemble metrics. |
| **Section 05 Confusion Matrices & Plots** | Static files under `/results/` | Loads archived PNGs (`model_comparison.png`, `xgboost_cm.png`, `random_forest_cm.png`, `adaboost_cm.png`). **Caveat:** Not regenerated by `npm run train` or `Train Models Live` (still shows legacy `adaboost_cm.png`). |

---

### View 8: SIEM & System Settings (`#siem-settings`)

| Option | Endpoint / Logic | How It Works, Why It Works, & Caveats |
|---|---|---|
| **Active Model, Poll Rate, Confidence Cutoff (`50–99%`), Block Dir, TTL, Dry-Run, Webhook, Syslog, Auto-Block** | `GET /api/settings`, `POST /api/settings` (Auth) | Persists `siem_settings` into SQLite. **Caveats:** (1) `loadSiemSettings()` never restores `#cfg-poll-rate` (`poll_rate_ms`) or `STATE.pollIntervalMs` on page reload. (2) `active_model` is not persisted across server restarts (`engine.activeModel` defaults back to `'xgboost'`). (3) HTML slider defaults to `50%` while backend defaults to `0.55` (`55%`). |
| **API Base URL (`Connect & Test` / `Origin`)** | `switchBackendApiBase()` | Saves URL in `localStorage.aegis_api_base`, clears previous token, re-authenticates, and refreshes all views. Enables Vercel UI → local host HTTPS control. |
| **Dispatch Test Alert Ping** | `POST /api/settings/test-webhook` (Auth + SSRF) | Sends test JSON to webhook or test RFC 5424 message to syslog. **Why it stops:** Private/local webhook URLs return `403 SSRF`; localhost syslog (`127.0.0.1`/`::1`) returns `403` unless `AEGIS_ALLOW_LOCAL_SYSLOG=1`. |
| **Active IPS Rules (`Refresh`/`Rollback`), Audit Log, Whitelist (`Add`/`Remove`), SHA-256 Manifest** | `/api/firewall/*`, `/api/whitelist/*`, `/api/models/manifest` | **Works** end-to-end against SQLite and `models/manifest.json`. Note `renderFirewallRulesPanel` shows `DRY-RUN` badge when `r.dry_run` is true, but does not warn if `r.active === false` (OS command failed due to missing Admin/root). |

---

### Catalog of Known Bugs, Gaps & Non-Obvious Traps

1. **Adversarial Robustness `NaN%` ([index.html](file:///D:/projects/NIDS/frontend/index.html#L3955-L3956) vs [engine.ts](file:///D:/projects/NIDS/backend/engine.ts#L940-L944)):** Frontend multiplies `clean_detection_rate * 100` instead of reading `clean_detection_pct` / `perturbed_detection_pct`.
2. **Repeated `CBR-1201` Case IDs ([anomaly.ts](file:///D:/projects/NIDS/backend/ml/anomaly.ts#L254-L262)):** `CBR-${1000 + this.cases.length + 1}` combined with capping `cases.length <= 200` repeats `CBR-1201` on every alert after #200, overwriting the same SQLite row.
3. **Static Canvas Charts ([index.html](file:///D:/projects/NIDS/frontend/index.html#L4983-L5066)):** `streamChartCanvas` plots a `Math.sin` wave and `donutChartCanvas` plots hardcoded `96.5%/2%/1%/0.5%` slices.
4. **Disconnected Simulation Inputs ([index.html](file:///D:/projects/NIDS/frontend/index.html#L3876)):** `#sim-target-ip` and `#sim-random-ip` are never passed to `POST /simulate`.
5. **Client-Only Ingestion Toggle ([index.html](file:///D:/projects/NIDS/frontend/index.html#L3831-L3848)):** Pausing ingestion pauses browser polling without calling `/api/capture/stop`.
6. **Silent Non-Admin Firewall Persistence ([firewall.ts](file:///D:/projects/NIDS/backend/actions/firewall.ts#L192-L215)):** When `netsh`/`iptables` fails due to missing privileges (`active: false`), the rule still saves to SQLite and renders as blocked in the UI.
7. **State Persistence & UI Polish Gaps:** `activeModel` and `poll_rate_ms` aren't restored across restarts/reloads; `navigate()` overwrites `flex` classes on icon nav tabs; `<1024px` screens have no nav menu; Dossier row `Block` unblocks already-blocked IPs; `/predict` with canonical snake_case keys bypasses Layer 1 rules (which expect CIC-style keys); archived PNG plots still include `adaboost_cm.png`; legacy v2 labels (`45 Feats`, `Threshold > 0.85`, `+1,420/s`, `XGBoost Active`) remain in HTML.

---

## Part III: Developer Playbook — How to Work On & Extend This Website

### 1. Essential Commands
```powershell
npm install          # Install express, tsx, typescript, tailwindcss
npm run lint         # Type-check backend/, api/, scripts/ (tsc --noEmit)
npm run build:css    # Recompile frontend/src/input.css -> frontend/assets/aegis.css
npm run build        # Compile CSS + type-check TypeScript
npm run train        # Retrain DT/RF/XGB/ET, refresh E1-E6, sample CSVs & manifest.json
npm run train -- --csv D:\path\to\real.csv --max-rows 4000
npm start            # Start Express server on http://localhost:3000/
npm test             # Run 15 unit, ML, SSRF, SQLite & HTTP E2E tests (while server is running)
```

### 2. How to Add a New Website Option (Full-Stack Pattern)
Whenever you add a control to the website, follow this 4-step path:
1. **Engine / ML / Action Logic:** Implement the capability cleanly in `backend/ml/`, `backend/actions/`, or `backend/engine.ts` (if it executes OS commands, use `execFileSync` arrays; if it fetches URLs/IPs, pass through `backend/core/security.ts`).
2. **Express Route (`backend/routes/*.routes.ts`):** Add the endpoint; call `if (!auth.requireAuth(req, res)) return;` on any state-mutating, probe, or config route, and add `strictLimiter` if expensive.
3. **Frontend Control (`frontend/index.html`):** Add HTML using tokens from `frontend/src/input.css` (run `npm run build:css` if adding brand-new Tailwind utility classes), escape any interpolated text with `escapeHtml()`, call `await ensureApiToken(true)` + `headers: authHeaders()` for protected routes, and handle `401`/`403` cleanly.
4. **Verify:** Run `npm run lint` and add an assertion in `scripts/verify_e2e.ts`, then run `npm test`.

### 3. How to Add a Custom Layer 1 Rule
Edit `EXTRACTED_RULES` in [backend/ml/rules.ts](file:///D:/projects/NIDS/backend/ml/rules.ts#L17-L95):
- Add an entry with unique `id` (`AEGIS-R006`), `attack_type`, `mitre_id`, `severity`, `condition: (f, info) => ...`, and matching `suricata` string.
- Note: check both CIC-style (`f['SYN Flag Count']`) and canonical (`f.tcp_syn_count`) keys in `condition` if external callers invoke `POST /predict` with snake_case keys.

### 4. How to Enable Real Packet Capture (`tshark`) & Real Windows IPS Enforcement
1. **Real Packet Capture on Windows:**
   - Install **Wireshark** with **Npcap** (enable "WinPcap API-compatible Mode" during Npcap setup if needed) and ensure `tshark.exe` is on your system `PATH`.
   - Run `tshark -D` to find your active Wi-Fi/Ethernet interface index (e.g., `4`).
   - Set `AEGIS_CAPTURE_INTERFACE=4` and `AEGIS_ENABLE_PCAP=1` in `.env`, then restart `npm start`. `/health` should report `capture_mode: "TSHARK_PCAP"`.
2. **Real OS Firewall Blocking on Windows:**
   - Set `AEGIS_DRY_RUN=0` in `.env`.
   - Start your terminal **As Administrator** (`netsh advfirewall` fails with standard user permissions) and run `npm start`.
   - Never test blocking your own gateway or loopback (`NEVER_BLOCK_IPS` guards `127.0.0.1`, `192.168.1.1`, `10.0.0.1`, `1.1.1.1`, `8.8.8.8`). Keep `TTL` short (`300s`) during tests and verify rollback in Settings or `netsh advfirewall firewall show rule name=all`.

### 5. Exact Recipes for Fixing the Top Bugs (When You're Ready to Code)
1. **Fix `NaN%` in Adversarial Check ([frontend/index.html](file:///D:/projects/NIDS/frontend/index.html#L3955-L3956)):**
   Replace `data.hybrid_v2.clean_detection_rate * 100` with `Number(data.hybrid_v2.clean_detection_pct ?? 0)` (and same for `perturbed_detection_pct`).
2. **Fix `CBR-1201` Duplicate Case IDs ([backend/ml/anomaly.ts](file:///D:/projects/NIDS/backend/ml/anomaly.ts#L254-L262)):**
   Track a monotonic counter (initialized from `Math.max(1005, ...existingNumericIds)` on boot) instead of `1000 + this.cases.length + 1` so popping old cases never freezes the ID counter at `1201`.
3. **Make SOC Dashboard Charts Live ([frontend/index.html](file:///D:/projects/NIDS/frontend/index.html#L4983-L5066)):**
   Push `{ ts, benignDelta, attackDelta }` snapshots into `STATE.streamHistory` on each `pollBackend()` tick and draw `streamChartCanvas` from `STATE.streamHistory`, and compute `donutChartCanvas` angles directly from `STATE.benignCount`, `STATE.threatCount`, `STATE.layer1Hits`, and `STATE.zeroDayHits` (or attack categories from `STATE.recentAlerts`).
4. **Persist `activeModel` & Restore `poll_rate_ms`:**
   Save `active_model` inside `siem_settings` (or a `settings` key) in [backend/engine.ts](file:///D:/projects/NIDS/backend/engine.ts), and restore `STATE.pollIntervalMs` + `#cfg-poll-rate` inside `loadSiemSettings()` in [frontend/index.html](file:///D:/projects/NIDS/frontend/index.html#L5837-L5863).
