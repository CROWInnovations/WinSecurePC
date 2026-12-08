<p align="center">
  <img src="assets/winsecurepc_banner.png" alt="WinSecurePC - Kernel WFP Firewall, Live Socket Telemetry & Process Forensics" width="100%">
</p>

# WinSecurePC 🛡️
### Enterprise-Grade Windows Kernel WFP Firewall, Live Socket Telemetry & Endpoint Process Forensics Suite

[![Engine](https://img.shields.io/badge/Engine-Native%20x64%20C%23%20%7C%20WPF%20%7C%20WFP-blue.svg)](build.ps1)
[![Platform](https://img.shields.io/badge/Platform-Windows%2010%20%7C%2011%20%7C%20Server-lightgrey.svg)](https://microsoft.com/windows)
[![Offline](https://img.shields.io/badge/GeoIP%20%26%20Forensics-100%25%20Local%20Offline-brightgreen.svg)](#core-capabilities--enforcement-matrix)
[![License: Free Non-Commercial](https://img.shields.io/badge/License-Free%20Non--Commercial-red.svg)](LICENSE)
[![Status: Production](https://img.shields.io/badge/Status-Production%20Ready-brightgreen.svg)]()

**WinSecurePC** (`v1.2.9`) is a standalone, zero-cloud-dependency kernel firewall, real-time socket telemetry monitor, and endpoint process forensics suite for **Windows 11, 10, and Windows Server (2019/2022/2025)**. It enforces FVEY-aware regional and TLD perimeter blocking via Windows Filtering Platform (`fwpuclnt.dll`) while giving defenders read-only visibility into active sockets, TLS X.509 certificates, Blue Team flow logs, and interactive process execution graphs.

> **Non-Commercial Use Only:** Provided free of charge strictly for personal, educational, academic research, and internal non-commercial defensive operations under the [CROW INNOVATIONS Non-Commercial Software License](LICENSE). Commercial use, paid consulting, MSSP deployment, or commercial redistribution is prohibited without prior written approval.

---

## 🛡️ Core Capabilities & Enforcement Matrix

| Subsystem | Function | What It Monitors & Enforces | Operational Mode |
| :--- | :--- | :--- | :--- |
| **Kernel WFP & GeoIP Engine** | Perimeter Firewall | `143,841` IPv4 & `69,539` IPv6 offline RIR spans across `239` countries/territories + high-risk TLDs | Kernel `fwpuclnt.dll` + Defender Firewall (`HNetCfg.FwPolicy2`) |
| **Live Socket & TLS Inspector** | Active Flow Telemetry | Real-time TCP/UDP PID attribution, interface RX/TX rates, local OpenSSL / `X509Chain` handshakes | Flicker-Free Sortable Deck + Quick Block (`IP`, `CIDR`, `Range`, `Domain`) |
| **Process Forensics & Flow Graph** | Endpoint Triage | `PID`/`PPID` lineage, Authenticode, SHA-256, Prefetch/UserAssist runs, registry & browser ad-frame attribution | Collapsible/Resizable Flow Graph + VirusTotal Hash/Upload Triage |
| **Blue Team Log Scanner** | Historical Audit | Date/time windows, services (`HTTPS`, `DNS`, `SSH`, `SMB`, `RDP`), destination CIDRs, domains, verdicts | Pinnable Multi-Criteria Filter Bar + CSV Audit Export |
| **Minimized Desktop HUD Banner** | Live Alert Beacon | Always-on-Top movable bar (`FW`, `Active`, `Out`, `In`) + single System Tray shield icon | Flashes **Crimson** on outbound blocks & **Amber** on inbound blocks |
| **Admin Privilege Guard** | Access Control | Open read-only telemetry and forensics for standard accounts; `CredUI` / split-token Admin SID gate | Required for Policy Changes, Rule Edits, Log Clearing & Guard Exit |

---

## 🖥️ Console Preview

<p align="center">
  <img src="screenshots/02-expanded-live-connections.png" alt="WinSecurePC Live Connections & Telemetry Console" width="100%">
</p>

<p align="center">
  <img src="screenshots/11-expanded-forensics.png" alt="WinSecurePC Endpoint Process Forensics & Execution Flow Graph" width="100%">
</p>

<p align="center">
  <img src="screenshots/12-expanded-about-crow.png" alt="WinSecurePC About & Architecture Overview" width="100%">
</p>

<p align="center">
  <img src="screenshots/01-compact-securepc-banner.png" alt="Minimized Always-on-Top Desktop HUD Banner" width="46%">
</p>

---

## ⚡ Quick Start

```powershell
# 1. Compile native x64 Core DLL, Windows Service, WPF Desktop Console & Self-Tests
.\build.ps1

# 2. (Optional · Administrator PowerShell) Install auto-start WFP background service & tray guard
.\scripts\install-service.ps1

# 3. Launch WinSecurePC Console
.\bin\WinSecurePC.exe
```

---

## 🔒 Enterprise Stability & Security Guarantees

* **100% Local Offline Engine:** Bundled binary RIR GeoIP database (`data/geoip.bin`) and forensic analyzers run locally with zero cloud dependencies or external telemetry.
* **Core OS & FVEY Continuity:** Cumulative Windows Updates, local LAN (`RFC1918`), and FVEY / US Territory services remain operational without false-positive disruption.
* **Privilege-Separated Operations:** Standard users retain full read-only visibility into sockets, logs, and forensics while policy changes require Windows Administrator verification.
* **Clean Fail-Safe & Rollback:** Supports 15-minute temporary allowlist exemptions, monitor-only windows, and complete service/filter removal via `.\scripts\uninstall-service.ps1`.

---

## 📄 License & Non-Commercial Terms

Licensed under the **[CROW INNOVATIONS Non-Commercial Software License](LICENSE)**:
* **Permitted (Free Non-Commercial Applications):** Personal endpoint defense, educational use, academic/security research, and internal non-commercial defensive or forensic operations.
* **Prohibited Without Written Approval:** Commercial products/services, paid consulting engagements, Managed Security Service Provider (MSSP) offerings, fee-based training, resale, or commercial redistribution.

For commercial licensing inquiries, visit [CROW Innovations](https://crowinnovations.com). Maintained by [CROW Innovations](https://github.com/CROWInnovations).
