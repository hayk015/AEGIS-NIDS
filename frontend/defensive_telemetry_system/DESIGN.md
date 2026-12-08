---
name: Defensive Telemetry System
colors:
  surface: '#f8f9ff'
  surface-dim: '#cbdbf5'
  surface-bright: '#f8f9ff'
  surface-container-lowest: '#ffffff'
  surface-container-low: '#eff4ff'
  surface-container: '#e5eeff'
  surface-container-high: '#dce9ff'
  surface-container-highest: '#d3e4fe'
  on-surface: '#0b1c30'
  on-surface-variant: '#464555'
  inverse-surface: '#213145'
  inverse-on-surface: '#eaf1ff'
  outline: '#777587'
  outline-variant: '#c7c4d8'
  surface-tint: '#4d44e3'
  primary: '#3525cd'
  on-primary: '#ffffff'
  primary-container: '#4f46e5'
  on-primary-container: '#dad7ff'
  inverse-primary: '#c3c0ff'
  secondary: '#006398'
  on-secondary: '#ffffff'
  secondary-container: '#5bb8fe'
  on-secondary-container: '#00476e'
  tertiary: '#005338'
  on-tertiary: '#ffffff'
  tertiary-container: '#006e4b'
  on-tertiary-container: '#67f4b7'
  error: '#ba1a1a'
  on-error: '#ffffff'
  error-container: '#ffdad6'
  on-error-container: '#93000a'
  primary-fixed: '#e2dfff'
  primary-fixed-dim: '#c3c0ff'
  on-primary-fixed: '#0f0069'
  on-primary-fixed-variant: '#3323cc'
  secondary-fixed: '#cce5ff'
  secondary-fixed-dim: '#93ccff'
  on-secondary-fixed: '#001d31'
  on-secondary-fixed-variant: '#004b73'
  tertiary-fixed: '#6ffbbe'
  tertiary-fixed-dim: '#4edea3'
  on-tertiary-fixed: '#002113'
  on-tertiary-fixed-variant: '#005236'
  background: '#f8f9ff'
  on-background: '#0b1c30'
  surface-variant: '#d3e4fe'
  bg-app: '#F8FAFC'
  bg-surface: '#FFFFFF'
  bg-muted: '#F1F5F9'
  border-default: '#E2E8F0'
  border-active: '#CBD5E1'
  text-main: '#0F172A'
  text-body: '#334155'
  text-muted: '#64748B'
  text-inverse: '#FFFFFF'
  brand-hover: '#4338CA'
  brand-light: '#EEF2FF'
  status-benign: '#10B981'
  status-benign-bg: '#ECFDF5'
  status-benign-border: '#A7F3D0'
  status-critical: '#EF4444'
  status-critical-bg: '#FEF2F2'
  status-critical-border: '#FECACA'
  status-warning: '#F59E0B'
  status-warning-bg: '#FFFBEB'
  status-warning-border: '#FDE68A'
  status-info: '#0284C7'
  status-info-bg: '#F0F9FF'
  status-info-border: '#BAE6FD'
typography:
  headline-xl:
    fontFamily: Geist
    fontSize: 32px
    fontWeight: '700'
    lineHeight: 40px
    letterSpacing: -0.02em
  headline-xl-mobile:
    fontFamily: Geist
    fontSize: 26px
    fontWeight: '700'
    lineHeight: 34px
    letterSpacing: -0.015em
  headline-lg:
    fontFamily: Geist
    fontSize: 24px
    fontWeight: '600'
    lineHeight: 32px
    letterSpacing: -0.015em
  headline-md:
    fontFamily: Geist
    fontSize: 20px
    fontWeight: '600'
    lineHeight: 28px
    letterSpacing: -0.01em
  headline-sm:
    fontFamily: Geist
    fontSize: 16px
    fontWeight: '600'
    lineHeight: 24px
  body-lg:
    fontFamily: Geist
    fontSize: 15px
    fontWeight: '400'
    lineHeight: 22px
  body-md:
    fontFamily: Geist
    fontSize: 14px
    fontWeight: '400'
    lineHeight: 20px
  body-sm:
    fontFamily: Geist
    fontSize: 13px
    fontWeight: '400'
    lineHeight: 18px
  mono-lg:
    fontFamily: JetBrains Mono
    fontSize: 14px
    fontWeight: '500'
    lineHeight: 20px
  mono-md:
    fontFamily: JetBrains Mono
    fontSize: 13px
    fontWeight: '500'
    lineHeight: 18px
  mono-sm:
    fontFamily: JetBrains Mono
    fontSize: 12px
    fontWeight: '500'
    lineHeight: 16px
  label-md:
    fontFamily: Geist
    fontSize: 13px
    fontWeight: '500'
    lineHeight: 16px
    letterSpacing: 0.01em
  label-sm:
    fontFamily: Geist
    fontSize: 11px
    fontWeight: '600'
    lineHeight: 14px
    letterSpacing: 0.04em
  caption:
    fontFamily: Geist
    fontSize: 12px
    fontWeight: '400'
    lineHeight: 16px
rounded:
  sm: 0.125rem
  DEFAULT: 0.25rem
  md: 0.375rem
  lg: 0.5rem
  xl: 0.75rem
  full: 9999px
spacing:
  gutter: 1rem
  gutter-desktop: 1.25rem
  margin: 1rem
  margin-desktop: 1.5rem
  space-xs: 0.25rem
  space-sm: 0.5rem
  space-md: 0.75rem
  space-lg: 1.25rem
  space-xl: 1.75rem
---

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
