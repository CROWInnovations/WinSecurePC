<div align="center">

<a href="https://crowinnovations.com/tools.html" target="_blank" rel="noopener noreferrer">
  <img src="assets/CROW_Logo-NoWords_Transparent_Glow-NoBackground.png" alt="CROW Innovations Logo" width="220" />
</a>

# 🛡️ CROW INNOVATIONS WinSecurePC — Endpoint Firewall & Process Forensics Suite

**Developed by [CROW INNOVATIONS](https://crowinnovations.com) — Cyber Research in Offensive Warfare | [Community Tools](https://crowinnovations.com/tools.html)**

<img src="assets/winsecurepc_banner.png" alt="CROW INNOVATIONS WinSecurePC Firewall & Forensics Banner" width="100%" />

<br />

[![Platform](https://img.shields.io/badge/Platform-Windows%2010%20%7C%2011%20%7C%20Server-0284c7?style=for-the-badge&logo=windows)](https://microsoft.com)
[![Engine](https://img.shields.io/badge/Engine-Native%20x64%20WPF%20%2B%20Kernel%20WFP-0d9488?style=for-the-badge)](#capabilities-for-threat-hunters--defenders)
[![Posture](https://img.shields.io/badge/GeoIP%20%26%20Forensics-100%25%20Local%20Offline-059669?style=for-the-badge)](#capabilities-for-threat-hunters--defenders)
[![License](https://img.shields.io/badge/License-Free%20Non--Commercial%20(CROW%20INNOVATIONS)-ff2a3d?style=for-the-badge)](LICENSE)

</div>

---

**CROW INNOVATIONS WinSecurePC** (`v1.2.5`) is a standalone, zero-cloud-dependency Windows kernel firewall, real-time socket telemetry monitor, and endpoint process forensics workstation for Windows 10, Windows 11, and Windows Server. Powered natively by 64-bit C# / WPF, Windows Filtering Platform (`fwpuclnt.dll`), Windows Defender Firewall (`HNetCfg.FwPolicy2`), and a bundled offline RIR GeoIP engine (`143,841` IPv4 and `69,539` IPv6 supernet intervals across `239` countries and territories), it enforces FVEY-aware regional and TLD perimeter blocking while giving Threat Hunters and Blue Teams open read-only visibility into live connections, TLS X.509 certificate chains, historical flow logs, and interactive process-to-network forensic flow graphs. Built by **[CROW INNOVATIONS](https://crowinnovations.com)** (*Cyber Research in Offensive Warfare*). **Free for non-commercial use; commercial use is prohibited without prior written approval from CROW INNOVATIONS.**

---

## 🖥️ Interactive Firewall & Forensic Console

<div align="center">
  <img src="screenshots/02-expanded-live-connections.png" alt="WinSecurePC Live Connections & Telemetry Console" width="100%" />
</div>

<br />

<div align="center">
  <img src="screenshots/11-expanded-forensics.png" alt="WinSecurePC Endpoint Process Forensics & Execution Flow Graph" width="100%" />
</div>

<br />

<div align="center">
  <img src="screenshots/15-flowgraph-collapsed-leg-photo.png" alt="Focused Collapsible & Resizable Forensic Flow Graph Export" width="84%" />
  <br /><br />
  <img src="screenshots/01-compact-securepc-banner.png" alt="Minimal Always-on-Top Single-Row Desktop HUD Banner" width="72%" />
</div>

---

## 🎯 Capabilities for Threat Hunters & Defenders

- **Kernel WFP & Defender Firewall GeoIP / TLD Enforcement:** Compiles coalesced IPv4/IPv6 supernet filters directly into Windows Filtering Platform (`WinSecurePCService`) with default blocking for high-risk regions and disallowed TLDs while tracking FVEY & US Territory traffic without false-positive disruption. Supports custom country/TLD policies, one-click **Quick Block** (`IP`, `IP Range`, `IPv4/IPv6 CIDR`, `Domain`), and 15-minute temporary exemptions.
- **Privilege-Separated Operations (Read-Only Viewing + Admin-Gated Policy Changes):** Standard users can inspect live sockets, blocked perimeter drops, TLS certificates, Blue Team logs, and endpoint forensics without elevation; any rule mutation, log clearing, or guard shutdown requires Windows Administrator credential verification (`CredUI` / split-token Administrator SID validation).
- **Card-Deck Traffic Console & Pinnable Blue Team Log Scanner:** Organizes **Live Connections**, **Blocked**, and **Logging** in a flicker-free, sortable card deck with auto-sizing columns and multi-criteria forensic log filtering across date/time windows, services (`HTTPS`, `DNS`, `SSH`, `SMB`, `RDP`), destination CIDRs, domains, PIDs, verdicts, and CSV export.
- **Interactive Process Forensics & Collapsible Execution Flow Graph:** Automatically correlates any active or blocked process (`PID` / `PPID`), binary path, command line, Authenticode signature, SHA-256 digest, install provenance (date, time, installing account), Windows Prefetch/UserAssist run counts, registry persistence, and browser URL / ad-iframe attribution (`crid`, impression/sync IDs, SafeFrame containers). Includes movable magnetic-snap workspace cards, resizable graph nodes, per-leg chain collapse (`−`) with right-click parent expansion, full-detail card popups, and single-click **Save Photo** graph export.
- **Live TLS X.509 Certificate Inspector & VirusTotal Binary Triage:** Validates remote TLS endpoints via local OpenSSL / `X509Chain` handshake inspection (issuer CA, validity window, SANs, SHA-256 fingerprint) and provides integrated **VirusTotal Analyze** SHA-256 lookup and binary upload reporting.
- **Minimal Single-Row Always-on-Top HUD Banner:** Collapses on demand into a compact, draggable single-row desktop banner displaying the shield status icon, `Active` / `OUT` / `IN` counters, active network interface with local IP and real-time `↓ RX` / `↑ TX` throughput, and instant `Expand` restoration.

---

## ⚡ Quick Start

```powershell
# 1. Compile native x64 Core DLL, Windows Service, WPF Desktop Console & Self-Tests
.\build.ps1

# 2. (Optional · Administrator PowerShell) Install auto-start WFP background service & tray launcher
.\scripts\install-service.ps1

# 3. Launch Desktop Console (or pass --banner to start in minimal single-row HUD mode)
.\bin\WinSecurePC.exe
```

---

## 📜 License & Commercial Use Policy

Released under the **[CROW INNOVATIONS Non-Commercial Software License](LICENSE)**.  
This software is provided **free of charge** for personal, educational, research, and internal defensive/threat-hunting use. **Commercial use, resale, paid consulting distribution, Managed Security Service Provider (MSSP) deployment, or integration into commercial products/services is strictly prohibited without prior written approval from [CROW INNOVATIONS](https://crowinnovations.com).**
