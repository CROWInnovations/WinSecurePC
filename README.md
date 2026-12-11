<p align="center">
  <img src="assets/winsecurepc_banner.png" alt="WinSecurePC - Kernel WFP Firewall, Live Socket Telemetry & Post-Quantum Forensics" width="100%">
</p>

# WinSecurePC 🛡️ (`v1.4.2`)
### Enterprise-Grade Windows Kernel WFP Firewall, Live Socket Telemetry & Post-Quantum Endpoint Forensics Suite

[![Engine](https://img.shields.io/badge/Engine-Native%20x64%20C%23%20%7C%20WPF%20%7C%20WFP-blue.svg)](build.ps1)
[![Platform](https://img.shields.io/badge/Platform-Windows%2010%20%7C%2011%20%7C%20Server-lightgrey.svg)](https://microsoft.com/windows)
[![PQC](https://img.shields.io/badge/CNSA%202.0%20PQC-ML--KEM--1024%20%7C%20ML--DSA--87%20%7C%20SLH--DSA--256f-00a86b.svg)](#core-capabilities--enforcement-matrix)
[![Offline](https://img.shields.io/badge/GeoIP%20%26%20Forensics-100%25%20Local%20Offline-brightgreen.svg)](#core-capabilities--enforcement-matrix)
[![License: Free Non-Commercial](https://img.shields.io/badge/License-Free%20Non--Commercial-red.svg)](LICENSE)

**WinSecurePC** (`v1.4.2`) is a standalone, zero-cloud-dependency kernel firewall, real-time TCP/UDP socket telemetry monitor, multi-engine host access topology mapper, and CNSA 2.0 Post-Quantum vault-hardened forensics suite for **Windows 11, 10, and Windows Server (2019/2022/2025)**. It enforces FVEY-aware regional and TLD perimeter blocking via Windows Filtering Platform (`fwpuclnt.dll`) while giving Blue Team defenders instant right-click forensic pivoting across active sockets, Windows services, X.509 certificates, host logon/elevation vectors, and interactive process execution graphs.

> **Non-Commercial Use Only:** Provided free of charge strictly for personal, educational, academic research, and internal non-commercial defensive operations under the [CROW INNOVATIONS Non-Commercial Software License](LICENSE). Commercial use, paid consulting, MSSP deployment, or commercial redistribution is prohibited without prior written approval.

---

## 🛡️ Core Capabilities & Enforcement Matrix

| Subsystem | Function | What It Monitors & Enforces | Operational Mode |
| :--- | :--- | :--- | :--- |
| **Kernel WFP & GeoIP Perimeter** | Firewall & Anti-Lockout | `143,841` IPv4 & `69,539` IPv6 offline RIR spans across `239` countries/territories + high-risk TLDs, symmetric LAN/VPN/VM permits, and `RDP 3389` / `SSH 22` anti-lockout guards | Kernel `fwpuclnt.dll` + Defender Firewall (`HNetCfg.FwPolicy2`) |
| **Live Socket, LAN & TLS Inspector** | TCP/UDP & Peer Telemetry | Real-time dual-stack TCP & UDP (`QUIC`, `RDP Shortpath`, `WireGuard`, `DNS`) PID attribution, dedicated `Local Network` ARP/NDP peer view, `Ignored` noise muting, and local OpenSSL / `X509Chain` handshakes | Flicker-Free Sortable Deck + Quick Block (`IP`, `CIDR`, `Range`, `Domain`) + KPI Drill-Down |
| **Traffic Analysis & Forensic Pivoting** | Endpoint & Lineage Triage | Universal right-click pivot from any table/card into `PID`/`PPID` trees, Windows services, Authenticode, SHA-256, Prefetch/UserAssist runs, registry persistence, and browser ad-frame triggers | **`⇄ Tiered Flow`**, **`⇣ Waterfall`** & **`◎ Host Core Orbit`** Maps + `↺ Reset Default` + Unlocked Full Screen Canvas + VirusTotal Triage |
| **Multi-Engine Access Logging** | Host Access & Elevation | Correlates `Security` (`4624`/`4625`/`4648`/`4672`), `TerminalServices` RDP, `OpenSSH/Operational`, and live `WTS` sessions across remote IPs, physical/KVM console logons, and admin split-token elevations | **`⇄ Tiered Flow`**, **`⇣ Waterfall`** & **`◎ Host Core Orbit`** Maps + Stacked 7d/24h Timelines & Attribution Ledgers |
| **Settings, GZip Logs & Scanner** | High-Throughput Audit | 7 persistent buffered software log streams with loopback chatter suppression, configurable size/day rollover (`.1.gz` GZip archives), and transparent search across active + `.gz` history | Live Stream Inspector + Pinnable Multi-Criteria Blue Team Filter Bar + CSV Export |
| **CNSA 2.0 Post-Quantum Vault** | Tamper-Proof Integrity | Hybrid `ML-KEM-1024` (FIPS 203) + Windows DPAPI master key wrapping, `AES-256-CBC + HMAC-SHA512` sealed policy envelopes with `.bak` self-healing, and dual `ML-DSA-87` (FIPS 204) + `SLH-DSA-SHA2-256f` (FIPS 205) SHA-512 hash-chained checkpoints | Coalesced Background Sealing + On-Demand Vault & Chain Verifier + `CredUI` Admin SID Gate |
| **Minimized Desktop HUD Banner** | Live Alert Beacon | Always-on-Top movable bar (`FW`, `Active`, `Out`, `In`) + single System Tray shield icon with `✓ Ack Alerts` watermark | Flashes **Crimson** on unacknowledged outbound blocks & **Amber** on inbound blocks |

---

## 🖥️ Console Preview (`v1.4.2`)

### Live Connections, Tactical Sub-Toolbar & Local Network Discovery
<p align="center">
  <img src="screenshots/02-expanded-live-connections.png" alt="WinSecurePC v1.4.2 Live Connections & Telemetry Console" width="100%">
</p>

<p align="center">
  <img src="screenshots/17-expanded-local-lan.png" alt="WinSecurePC v1.4.2 Local Network & Virtual Switch Peer Discovery" width="100%">
</p>

### Traffic Analysis — `Tiered Flow`, `Waterfall` & `Host Core Orbit` Process Lineage Maps
<p align="center">
  <img src="screenshots/11-expanded-forensics.png" alt="WinSecurePC v1.4.2 Traffic Analysis - Tiered Flow Process Lineage Graph" width="100%">
</p>

<p align="center">
  <img src="screenshots/24-forensics-waterfall.png" alt="WinSecurePC v1.4.2 Traffic Analysis - Waterfall Causal View" width="49%">
  <img src="screenshots/25-forensics-host-core-orbit.png" alt="WinSecurePC v1.4.2 Traffic Analysis - Host Core Orbit View" width="49%">
</p>

### Multi-Engine Access Logging & Interactive Full Screen Topology Canvas
<p align="center">
  <img src="screenshots/19-access-tiered-flow.png" alt="WinSecurePC v1.4.2 Access Logging - Tiered Flow Topology & Attribution Ledgers" width="100%">
</p>

<p align="center">
  <img src="screenshots/22-live-map-popout-window.png" alt="WinSecurePC v1.4.2 Unlocked Full Screen Interactive Topology Map" width="100%">
</p>

### Software Log Retention Policy (`Settings`) & CNSA 2.0 Post-Quantum `About` Overview
<p align="center">
  <img src="screenshots/23-expanded-settings-logs.png" alt="WinSecurePC v1.4.2 Settings - Software Logs, Loopback Suppression & GZip Retention" width="100%">
</p>

<p align="center">
  <img src="screenshots/12-expanded-about-crow.png" alt="WinSecurePC v1.4.2 About - CNSA 2.0 Post-Quantum Cryptography & Core Defense Architecture" width="100%">
</p>

<p align="center">
  <img src="screenshots/01-compact-securepc-banner.png" alt="Minimized Always-on-Top Desktop HUD Banner" width="46%">
</p>

---

## ⚡ Quick Start

```powershell
# 1. Compile native x64 Core DLL, Windows Service, WPF Desktop Console & Self-Tests
.\build.ps1

# 2. Run offline unit, WFP, forensic, log-rollover & CNSA 2.0 PQC self-tests
.\bin\WinSecurePC.Tests.exe

# 3. (Optional · Administrator PowerShell) Install auto-start WFP background service & tray guard
.\scripts\install-service.ps1

# 4. Launch WinSecurePC Console
.\bin\WinSecurePC.exe
```

---

## 🔒 Enterprise Stability & Post-Quantum Security Guarantees

* **CNSA 2.0 Post-Quantum Cryptography:** Security policies, master vault keys, and SHA-512 audit checkpoints are protected locally using hybrid `ML-KEM-1024` + Windows DPAPI wrapping and dual `ML-DSA-87` + `SLH-DSA-SHA2-256f` signatures, with automatic `.bak` shadow self-healing on startup.
* **100% Local Offline Engine:** Bundled binary RIR GeoIP database (`data/geoip.bin`), Windows Event Log topology correlation, and process forensic analyzers run locally with zero cloud telemetry (GitHub release checks and VirusTotal queries execute strictly on explicit operator click over TLS 1.2+).
* **Core OS, LAN & Remote Management Continuity:** Symmetric local/LAN/VPN/virtual-switch WFP rules and built-in `RDP (3389)` / `SSH (22)` anti-lockout guards keep cumulative Windows Updates, local subnets, and active administrative sessions uninterrupted.
* **Privilege-Separated Operations & Fail-Safe Rollback:** Standard users retain read-only visibility into sockets, logs, and forensics while policy changes require Windows Administrator verification. Supports 15-minute temporary exemptions, monitor-only windows, and clean service/filter removal via `.\scripts\uninstall-service.ps1`.

---

## 📄 License & Non-Commercial Terms

Licensed under the **[CROW INNOVATIONS Non-Commercial Software License](LICENSE)**:
* **Permitted (Free Non-Commercial Applications):** Personal endpoint defense, educational use, academic/security research, and internal non-commercial defensive or forensic operations.
* **Prohibited Without Written Approval:** Commercial products/services, paid consulting engagements, Managed Security Service Provider (MSSP) offerings, fee-based training, resale, or commercial redistribution.

For commercial licensing inquiries, visit [CROW Innovations](https://crowinnovations.com). Maintained by [CROW Innovations](https://github.com/CROWInnovations).
