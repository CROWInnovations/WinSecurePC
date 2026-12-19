# WinSecurePC (`v6.6.11`) — Deep-Dive Technical & Architecture Guide

This document specifies the internal engineering, kernel enforcement pipelines, Post-Quantum `ML-DSA-87` hardware-bound 3-tier commercial licensing, Dual-Database PQC Authentication & Zero-Credential-Manager Windows Hello SSO, `LIVE` default magnetic-snap 3D-Globe Executive Dashboard (with `4,588` states/provinces, `1,248` cities/capitals, 4K NASA sky, `Lon/Lat` grid, clutter toggles & real-world right-click GPS), 3-Section Independent Sidebar Studio & Divider Line Geometry, Admin Panel PQC + Perfect Forward Secrecy Log Governance, Recursive Subtree-Aware Tiered Flow Map Layout Engine, offline sanitized 252-country flag renderer, universal persisted 28-table column manager, 3-layer RDAP/Authoritative NS/Hosting-CDN resolver, deterministic binary trust gates, System/Bootsector/UEFI ESP integrity baseline, multi-profile stealth Trip Wire deception & isolated Virtual Honeypot Sandbox, unique-password PQC Malware Quarantine Vault, 5-Layer CPU Blue-Team Logic Gates, Always-Ready 7-layer non-admin local LLM sandbox, WARMACHINE hardware telemetry engine, 54-surface WPF visual architecture, and CNSA 2.0 Post-Quantum Cryptographic (PQC) vault powering **WinSecurePC `v6.6.11`**.

> [!IMPORTANT]
> All network examples in this specification use RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), RFC 7042 (`00:53:00:...`), and RFC 2606 (`.example`) documentation blocks. Zero live host telemetry is stored in documentation or tests.

---

## Table of Contents
1. [System Architecture & Privilege Separation](#1-system-architecture--privilege-separation)
2. [Kernel WFP Supernet Compiler, Emergency Lockdown & Outbound Port Tripwire](#2-kernel-wfp-supernet-compiler-emergency-lockdown--outbound-port-tripwire)
3. [Dual-Stack Socket Telemetry, Multi-Profile QUIC Attribution & WAN Quorum](#3-dual-stack-socket-telemetry-multi-profile-quic-attribution--wan-quorum)
4. [Deterministic Binary Forensics, `svchost` Unmasking & `0x00020000` Anti-Clone Root Pinning](#4-deterministic-binary-forensics-svchost-unmasking--0x00020000-anti-clone-root-pinning)
5. [4-Mode Sub-National Forensic Heatmaps & Binary Atlas Formats](#5-4-mode-sub-national-forensic-heatmaps--binary-atlas-formats)
6. [5-Layer CPU Logic Gates, Always-Ready 7-Layer `llama.cpp` Sandbox & WARMACHINE Hardware Telemetry](#6-5-layer-cpu-logic-gates-always-ready-7-layer-llamacpp-sandbox--warmachine-hardware-telemetry)
7. [CNSA 2.0 Post-Quantum Cryptography, `CryptProtectMemory` & Holistic OS Event DB](#7-cnsa-20-post-quantum-cryptography-cryptprotectmemory--holistic-os-event-db)
8. [Encrypted Alerting, Private Discord Bridge & Multi-Map OpenXML Report Engine](#8-encrypted-alerting-private-discord-bridge--multi-map-openxml-report-engine)
9. [Input Hardening, Unmanaged Windows Hello `CredUI` & 78-Suite Verification Matrix](#9-input-hardening-unmanaged-windows-hello-credui--78-suite-verification-matrix)
10. [Threat Vault: System/Boot/UEFI ESP Baseline, Multi-Profile Stealth Deception, Decoy Sandboxes & Unique-Password PQC Malware Vault](#10-threat-vault-systembootuefi-esp-baseline-multi-profile-stealth-deception-decoy-sandboxes--unique-password-pqc-malware-vault)

---

## 1. System Architecture & Privilege Separation

WinSecurePC splits execution across three strictly isolated privilege tiers communicating over bounded local-only Named Pipes and localhost loopback bearer channels:

```mermaid
flowchart TB
    subgraph USER["Tier 1: Interactive Desktop User Token (Medium Integrity)"]
        UI["WinSecurePC.exe (WPF Console + Threat Vault + WARMACHINE Resource Bar + Tray Shield)"]
    end

    subgraph SERVICE["Tier 2: WinSecurePCService.exe (NT AUTHORITY\SYSTEM · Session 0)"]
        IPC["LocalIpcServer (Named Pipe · 6 Acceptors / 16 Pool · 128 KiB Cap · SMB Remote Denied)"]
        WFP["WfpFirewallManager (fwpuclnt.dll + Scoped Decoy Firewall Sync)"]
        TRACK["ConnectionTrackerEngine + BrowserSessionAccountTracker"]
        TVAULT["ThreatVaultCoordinatorEngine (System/Boot/ESP Baseline + Multi-Profile Trip Wires + Decoy Port Sandboxes + Unique-Password Malware Vault)"]
        GATES["BlueTeamLogicGateEngine (<5 ms 5-Layer CPU Gates) + HardwareResourceTelemetryEngine"]
        INGEST["WindowsTelemetryIngestor (9 OS Channels + Opt-In 4688/4663 -> AES-256-GCM DB)"]
        PQC["PqcVaultEngine + SecureMemoryVault (VirtualLock + CryptProtectMemory)"]
        LLMDIR["LlmDefenseEngine (Always-Ready Director + 4 Sub-Agents + <50% Official GGUF Provisioner)"]
        COMMS["EmergencyAlertDispatcher (TLS SMTP + SMS/Voice + Opt-In WhitePaper Gate) + DiscordBotBridge"]
    end

    subgraph SANDBOX["Tier 3: De-Elevated Non-Admin Sandbox (SAFER_NORMALUSER · Low Integrity S-1-16-4096)"]
        RECON["GgufReconScanner (Static GGUF v2/v3 + Jinja2 AST + Lossless CDR)"]
        LLAMA["llama-server.exe (Job ActiveProcessLimit=1 · WFP 127.0.0.1 Air-Gap)"]
    end

    UI <-->|"JSON IPC (Admin Ticket / CredUI Gate on Mutations & Password Reveal)"| IPC
    IPC --> WFP
    IPC --> TRACK
    IPC --> TVAULT
    IPC --> GATES
    IPC --> INGEST
    IPC --> PQC
    IPC --> LLMDIR
    IPC --> COMMS
    TVAULT -->|"Breach / Drift Signal"| GATES
    GATES -->|"80/20 Escalation"| LLMDIR
    LLMDIR -->|"Pre-Load Static Audit + FileShare.Read Lock"| RECON
    RECON -->|"Verified CLEAN"| LLAMA
    LLMDIR <-->|"127.0.0.1:<ephemeral> + 256-bit Wiped Bearer"| LLAMA
```

### Core Binary Targets (`build.ps1`)
| Artifact | Target Type | Responsibility |
| :--- | :--- | :--- |
| `bin/WinSecurePC.Core.dll` | `x64` Class Library | Firewall compiler, socket/QUIC tracker, PQC vault, CNG `AES-256-GCM`, System/Boot/UEFI ESP baseline, multi-profile Trip Wire & isolated Decoy Port Sandbox engine, unique-password Malware Vault & Cross-PC `.wspc-pqc` archiver, 5-Layer CPU Blue-Team Logic Gates (`BlueTeamLogicGateEngine`), `< 50%` official GGUF provisioner, `HardwareResourceTelemetryEngine`, multi-shard `gguf-recon`, non-admin sandbox launcher, dynamic SSH tunnel, heatmaps, alerts, Discord bridge, and `.docx`/`.html`/WhitePaper report engines. |
| `bin/WinSecurePC.Service.exe` | `x64` Windows Service | Persistent boot-time enforcement daemon, Named Pipe IPC host, holistic Windows Event Log ingestor (`4688`/`4663`), System/Boot/ESP baseline & multi-profile Trip Wire monitor, Always-Ready automatic `Auto` LLM scheduler, and `UserSessionTrayWatchdog`. |
| `bin/WinSecurePC.exe` | `x64` WPF `winexe` | Interactive desktop console, 3-tier webpage/notebook folder tabs + 51-surface HSV Color Wheel studio (`SurfaceThemePalette`), universal 6-section right-click `ForensicContextMenuBuilder`, Threat Vault workspace, WARMACHINE bottom hardware resource banner (`Dark/Light`, `°C/°F`, 30-day power history), movable Always-on-Top HUD banner, System Tray shield, Session-1 capture host, Full-Screen pop-out map windows, and isolated `--verify-ui` verifier. |
| `bin/WinSecurePC.Tests.exe` | `x64` Verification CLI | Offline 78-suite unit, P/Invoke memory-safety, PQC tamper, PQC+PFS log governance, 5-layer logic gates, Always-Ready targeted preemption, `LocalSystem` export LPE guard, multi-profile deception, `NtSuspendProcess`/`NtResumeProcess` containment, Cross-PC PQC archive, 3D globe/GPS & 3-section sidebar layout, multi-shard GGUF lock, and live kernel Low-Integrity sandbox test runner. |

---

## 2. Kernel WFP Supernet Compiler, Emergency Lockdown & Outbound Port Tripwire

### 2.1 Coalesced RIR Supernet Compilation (`WfpFirewallManager` + `GeoIpDatabase`)
Installing hundreds of thousands of raw RIR prefixes individually into Windows Filtering Platform degrades packet classification latency. WinSecurePC compiles `143,841` IPv4 and `69,539` IPv6 RIR allocations across `239` countries (`data/geoip.bin`, format `WSPGEO01`) into minimal contiguous `[Low, High]` integer intervals in **`~4 ms`**, reducing active kernel filter spans to `21,111` IPv4 and `19,810` IPv6 ranges.

```mermaid
flowchart LR
    RAW["143,841 IPv4 + 69,539 IPv6 RIR Spans\n(data/geoip.bin · WSPGEO01)"] --> CANARY["SupplyChainTrustGate\nSHA-512 Manifest + Anti-Poisoning Canaries"]
    CANARY --> MERGE["4 ms Radix/Interval Coalescer\n(21,111 IPv4 + 19,810 IPv6 Spans)"]
    MERGE --> EXEMPT["Anti-Lockout Permit Layer\nLoopback · RFC1918/ULA LAN · Active SSH/RDP"]
    EXEMPT --> KERNEL["fwpuclnt.dll Sublayer\nALE Auth Connect v4/v6 + Recv/Accept v4/v6"]
```

### 2.2 `< 500 ms` Reboot-Persistent `BLOCK` Emergency Lockdown
Engaging the top-banner **`BLOCK`** octagon commits two atomic actions:
1. Installs highest-weight kernel WFP and Windows Defender Firewall outbound/inbound block rules across all non-loopback interfaces while preserving `127.0.0.1` / `::1` Named Pipe IPC so the desktop console never loses service control.
2. Seals `EmergencyLockdownActive = true` inside the CNSA 2.0 PQC policy envelope (`policy.json.pqc.json`) so the machine boots directly into lockdown across power cycles until an authenticated Administrator clicks **`RESUME TRAFFIC`** (or runs `WinSecurePC.exe --unlock-firewall`).

<p align="center">
  <img src="../screenshots/27-emergency-stop-lockdown-active.png" alt="Kernel Emergency Network Lockdown State" width="85%">
</p>

### 2.3 High-Risk Outbound Public-Port Tripwire (`20, 21, 22, 23, 3389, 666`)
Modern unauthorized exfiltration and lateral C2 frequently abuse direct outbound FTP (`20, 21`), SSH (`22`), Telnet (`23`), RDP (`3389`), or backdoor (`666`) channels—while legitimate defenders routinely use SSH/RDP inside their own private LAN:
* **Public IP / External Domain Immediate Containment:** Outbound connections on `{20, 21, 22, 23, 3389, 666}` targeting any global routable IPv4/IPv6 address or external domain (not explicitly listed in the Admin PQC port allowlist) are **immediately blocked** at the firewall layer and trigger high-priority **Encrypted Gmail + SMS / Automated Voice Call + Private Discord** alerts (governed by a configurable anti-flood cooldown).
* **Private LAN Exemption (Logged-Only):** Connections targeting loopback (`127.0.0.0/8`, `::1`), RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), RFC 6598 CGNAT/Tailscale (`100.64.0.0/10`), link-local (`169.254.0.0/16`, `fe80::/10`), or IPv6 ULA (`fc00::/7`) are **permitted without interruption** and recorded in `private-lan.log` and the PQC telemetry database.

### 2.4 Default-Enabled Ad & Tracker Domain Policy & Reversible WFP Dynamic Pruning
* **Exact Dot-Boundary `109`-Network Catalog (`CountryCatalog.DefaultBlockedAdDomains`):** Enabled by default (`SecurityPolicyConfig.BlockAdDomains = true`, with automatic migration when `"BlockAdDomains"` is absent in legacy `policy.json`), matching `109` major ad-exchange, RTB, and malvertising domains (`doubleclick.net`, `googlesyndication.com`, `googleadservices.com`, `criteo.com`, `adnxs.com`, `rubiconproject.com`, `pubmatic.com`, `taboola.com`, `outbrain.com`, `adsrvr.org`, `amazon-adsystem.com`, etc.) in `O(1)` domain-label suffix steps while allowing more specific operator `Allowlist` subdomains to override broader parent `Blocklist` domains.
* **Reversible Domain-Tagged IPv4/IPv6 Pruning & Never-Cleared Essential IP Guard:** `WfpFirewallManager` tags dynamic IPv4 and IPv6 blocks to their originating domain reasons (`_dynamicDomainReasonsV4` / `_dynamicDomainReasonsV6`) so unchecking `Block Ad & Tracker Domains` or clicking right-click **`✓ Allow Website`** on any Forensic Map node immediately prunes stale IP filters without touching manual IP blocks, while `_essentialProtectedIps` (primed strictly from local OS DNS cache with zero unsolicited outbound packets) prevents shared CDN/API IPs serving first-party Google, Microsoft, Discord, VirusTotal, Hugging Face, or GitHub services from ever being collateral-blocked.

---

## 3. Dual-Stack Socket Telemetry, Multi-Profile QUIC Attribution & WAN Quorum

### 3.1 Kernel TCP EStats & Multi-NIC Attribution (`ConnectionTrackerEngine` + `ForensicTransferStore`)
* Polls `GetExtendedTcpTable` (`TCP_TABLE_OWNER_PID_ALL`) and `GetExtendedUdpTable` (`UDP_TABLE_OWNER_PID`) across IPv4 and IPv6, unwrapping IPv4-mapped IPv6 sockets (`::ffff:a.b.c.d`).
* Reads per-socket kernel byte counters via `GetPerTcpConnectionEStats` / `GetPerTcp6ConnectionEStats` (`TcpConnectionEstatsData`) to measure real `BytesReceived`, `BytesSent`, `AvgBytesPerSec`, and `PeakBytesPerSec`, correlating each local socket endpoint against `NetworkProfileInspector` hardware MAC, link speed, and ARP/NDP gateway neighbor tables (`GetIpNetTable2`). Stateless UDP flows without kernel EStats report `UDP (No EStats)` honestly rather than estimating byte counts.

<p align="center">
  <img src="../screenshots/26-forensic-data-transfer-history.png" alt="Deduplicated Kernel TCP EStats Data Tracker" width="100%">
</p>

### 3.2 Multi-Profile Browser QUIC (`UDP/443`) & Account Attribution (`BrowserSessionAccountTracker`)
Modern Chromium and Firefox browsers multiplex web traffic over **`UDP/443` QUIC (`HTTP/3`)**, where OS UDP socket tables often show transient or unconnected wildcard endpoints, and multiple browser windows signed into different accounts share the same `chrome.exe` NetworkService process. `BrowserSessionAccountTracker` resolves this deterministically:
1. **Cross-Privilege Profile Discovery:** Enumerates all browser profiles (`Default`, `Profile 1..N`, Firefox profiles) across Chrome, Edge, Brave, Vivaldi, and Firefox whether running under `LocalSystem` (`WinSecurePCService`) or an interactive user token.
2. **Account Identity Extraction:** Parses Chromium `Local State` (`profile.info_cache`), per-profile `Preferences` (`account_info`), Firefox `signedInUser.json`, and URL-level Google MultiLogin slot indices (`/u/0/`, `/u/1/`, `authuser=N`) to attribute exact signed-in email/account labels per browser profile.
3. **Hot-Journal Locked SQLite WAL Snapshotting & `h3` State Correlation:** Copies locked browser `History` SQLite databases together with active `-wal` write-ahead log frames into a disposable temp snapshot (zero lock contention against running browsers) and correlates `Network Persistent State` `alternative_service` (`h3` QUIC hosts) + `DnsCacheResolver` IP mappings to emit attributed `QUIC/HTTPS (443)` `ConnectionRecord` flows and render the 6-tier **`🌐 All Browsers & Chrome Accounts`** Unified Flow Map:

<p align="center">
  <img src="../screenshots/31-forensics-unified-all-browsers-map.png" alt="6-Tier Unified All-Browsers & Chrome Accounts Flow Map" width="100%">
</p>

### 3.3 Multi-Provider HTTPS WAN Quorum & Offline City/State Attribution (`SupplyChainTrustGate`)
To display the host's public WAN IP and location (`City, State (Country)`) without trusting any single external responder or rendering untrusted remote strings:
* Queries three independent HTTPS infrastructures (`checkip.amazonaws.com`, `api.ipify.org`, `1.1.1.1/cdn-cgi/trace`) with strict `512`-byte stream ceilings, `AllowAutoRedirect = false`, blocked-CA X.509 rejection, and private/bogon IP rejection.
* Requires `>= 2/3` cryptographic IP consensus, then resolves `Country`, `Region/State` (with US/Canada 2-letter postal normalization), and `City` **100% offline** against `data/geoip.bin` (`239` countries) and `data/geoip-city.bin.gz` (`3,398,343` IPv4/IPv6 city ranges).

---

## 4. Deterministic Binary Forensics, `svchost` Unmasking & `0x00020000` Anti-Clone Root Pinning

Windows executes dozens of independent services inside shared `C:\Windows\System32\svchost.exe` host processes, and sophisticated malware frequently pads binaries or attaches cloned/self-signed Authenticode certificates claiming `"Microsoft Corporation"`. WinSecurePC performs deterministic, zero-LLM verification across four checks (`BinaryTrustVerifier` + `ProcessForensicsAnalyzer`):

```mermaid
sequenceDiagram
    participant FA as ProcessForensicsAnalyzer
    participant SCM as SCM & Registry (Per-PID Service Map)
    participant CAT as WinTrust .cat Catalog Engine
    participant ROOT as CertVerifyCertificateChainPolicy
    participant VT as VirusTotal v3 API (Optional)

    FA->>SCM: Query EnumServicesStatusEx (PID -> Hosted Service Name)
    SCM-->>FA: Exact Service Role + Parameters\ServiceDll (e.g., PhoneService.dll)
    FA->>CAT: CryptCATAdminCalcHashFromFileHandle2 (SHA-256)
    CAT-->>FA: Official Microsoft .cat Catalog Match (OS-Authentic vs Unlisted)
    FA->>ROOT: Verify CERT_CHAIN_POLICY_MICROSOFT_ROOT + WinVerifyTrust
    ROOT-->>FA: Pinned Microsoft Production Root OK vs Forged/Cloned Root REJECTED
    FA->>FA: Enumerate Process Loaded Modules (Detect Unsigned Injected DLLs)
    opt VirusTotal Enabled
        FA->>VT: Query SHA-256 Digest (TLS 1.3 · virustotal.com:443 Only)
        VT-->>FA: Multi-Engine Reputation Score
    end
```

1. **Per-PID Shared-Host Unmasking:** Isolates process network history and service registry keys strictly to the exact `PID` (never cross-contaminating unrelated `svchost.exe` instances) and unmasks the backing `HKLM\SYSTEM\CurrentControlSet\Services\<Svc>\Parameters\ServiceDll` payload, install timestamp, and `TrustedInstaller` ownership.
2. **Official Microsoft `.cat` Security Catalog Hash Lookup:** Computes the PE Authenticode digest via `CryptCATAdminCalcHashFromFileHandle2` and searches Windows `CatRoot` via `CryptCATAdminEnumCatalogFromHash`—proving whether a binary matches Microsoft's signed OS manifest byte-for-byte even when detached from embedded PKCS#7 signatures.
3. **Anti-Clone Root Pinning (`CERT_CHAIN_POLICY_MICROSOFT_ROOT` + `0x00020000`):** Validates the X.509 signer chain directly against Microsoft's hardcoded root public key policy, checking both the primary Microsoft Production Root and the official Microsoft Root Certificate Authority 2011 Application Root (`MICROSOFT_ROOT_CERT_CHAIN_POLICY_CHECK_APPLICATION_ROOT_FLAG = 0x00020000`) so genuine Microsoft inbox/WSL/WebView2 binaries verify cleanly while cloned or rogue-CA certificates spoofing Microsoft publisher names fail closed.
4. **In-Memory Module Integrity Audit:** Scans loaded DLL modules inside the target process to surface unsigned side-loaded or injected DLLs inside otherwise signed executables.

<p align="center">
  <img src="../screenshots/11-expanded-forensics.png" alt="Process Lineage, Ad-Iframe Attribution & Dossier Canvas" width="49%">
  <img src="../screenshots/14-forensic-node-expanded-popup.png" alt="Expanded Forensic Graph Node Inspection Popup" width="49%">
</p>

---

## 5. 4-Mode Sub-National Forensic Heatmaps & Binary Atlas Formats

`ForensicHeatmapEngine` and `ForensicHeatmapsWorkspaceControl` project measured `ForensicTransferStore` and `EventLogStore` telemetry across four interactive analytical surfaces—each equipped with right-click process-flow pivoting, cross-map actor filtering, `⧉ Full Screen` pop-out support, and 1-click `📷 Screenshot` PNG auto-save (`NativeExplorerFolderPicker` using Win32 `IFileOpenDialog` `FOS_PICKFOLDERS`):

| Offline Binary Asset | Magic / Compression | Contents & Scale |
| :--- | :--- | :--- |
| `data/world-countries.bin` | `WSPMAP01` | Natural Earth `1:50m` sovereign boundaries (`241` countries, `1,353` polygon rings, `27,538` vertices). |
| `data/world-admin1.bin.gz` | `WSPADM01` (GZip) | Sub-national level-1 boundaries (`4,588` states, provinces, and prefectures worldwide). |
| `data/world-cities.bin` | `WSPCIT01` | Geodesic coordinates & country/region bindings for `1,248` major world cities. |
| `data/geoip-city.bin.gz` | `WSPCTY01` (GZip) | `3,398,343` sorted IPv4/IPv6 CIDR spans mapped to City, State/Region, Latitude, and Longitude (`O(log N)` binary search). |

<p align="center">
  <img src="../screenshots/32-forensics-heatmap-world-cities.png" alt="World Country & Sub-National City Heatmap" width="49%">
  <img src="../screenshots/33-forensics-heatmap-calendar-hourly.png" alt="Calendar Daily & 24-Hour Hourly Usage Heatmap" width="49%">
</p>

<p align="center">
  <img src="../screenshots/34-forensics-heatmap-services-processes.png" alt="Services & Processes Usage Heatmap" width="49%">
  <img src="../screenshots/35-forensics-heatmap-blueteam-matrix.png" alt="Blue-Team 8-Vector Exposure Matrix" width="49%">
</p>

---

## 6. 5-Layer CPU Logic Gates, Always-Ready 7-Layer `llama.cpp` Sandbox & WARMACHINE Hardware Telemetry

### 6.0 Always-On 5-Layer CPU Blue-Team Logic & Reasoning Gates (`BlueTeamLogicGateEngine`)
WinSecurePC evaluates every active process, service, and network flow through five deterministic CPU logic gates in **`< 5 ms` (`0 MB` GPU VRAM)**:
1. **Layer 1 — Cryptographic OS Fast-Path:** Verifies `.cat` catalog SHA-256, `0x00020000` Microsoft Root pin, canonical `System32` path, and clean loaded DLLs.
2. **Layer 2 — Process Lineage & Shared-Host `svchost` Conflict Gate:** Detects parent-child anomalies (e.g., Office/Browser/Services spawning shells from user-writable directories) and unmasks anomalous `svchost.exe` hosted DLLs.
3. **Layer 3 — LOLBin Network & Execution Intent Gate:** Audits `powershell`, `rundll32`, `regsvr32`, `mshta`, `certutil`, `bitsadmin`, `wmic`, `cscript`, and `vssadmin` against external network sockets and encoded command lines.
4. **Layer 4 — Network, QUIC, Geo & Tripwire Anomaly Gate:** Accumulates high-risk outbound ports (`20, 21, 22, 23, 3389, 666`), non-FVEY/blocked GeoIP callouts, malvertising/RTB ad chains, and unverified TLS peers.
5. **Layer 5 — Monotonic Multi-Signal Evidence Accumulator & 80/20 Smart Escalation:** Monotonically stacks independent weak signals (`0..100` risk score) so multi-stage attacks cannot dilute suspicion with benign noise—auto-containing critical threats via `LlmActionSafetyGate` and escalating only ambiguous actors (`Score >= 30`) to the optional neural LLM.

### 6.0b Calm-Baseline `< 50%` Official GGUF Auto-Provisioner & WARMACHINE Resource Banner
* **`OfficialGgufModelProvisioner`:** Measures WinSecurePC's calm idle footprint (`~0.3–0.6%` CPU) separately from normal `100%` GPU/CPU bursts during active LLM queries or installations, verifies Disk/GPU VRAM/CPU/RAM headroom `< 50%` for curated `3B–4B` and `8B–9B` GGUF tiers, validates official Hugging Face LFS `SHA-256` digests before staging, and enforces `GgufReconScanner` verification.
* **`HardwareResourceTelemetryEngine` & `WarmachineBottomResourceBannerControl`:** Exposes live per-core CPU load/caches, SMBIOS physical DIMM slot topology, NVMe/logical volume health, NVIDIA SMI + 64-bit registry/WMI GPU VRAM/thermals, `°C/°F` toggle, `Dark/Light` mode, and a persistent 30-day (`power-history.jsonl`) wattage time-series card in a pin/hideable bottom bar visible exclusively when `Activate LLM` is enabled.

<p align="center">
  <img src="../screenshots/42-llm-page-warmachine-bottom-banner.png" alt="LLM Director & WARMACHINE Hardware Resource Banner" width="49%">
  <img src="../screenshots/43-llm-page-warmachine-mem-card.png" alt="Expanded SMBIOS Physical Memory DIMM Card" width="49%">
</p>

### 6.1 Seven-Layer Embedded `llama.cpp` Containment (`EmbeddedLlamaRuntime`)
To run local `.gguf` neural models on the host's GPU while guaranteeing the model runtime **cannot delete files, modify user/system data, spawn shells/installers, or exfiltrate over the network**, WinSecurePC enforces seven independent OS barriers:

```mermaid
flowchart LR
    DL["Official ggml-org/llama.cpp\nTLS 1.3 + Full ZIP SHA-256 Gate"] --> ACL["Layer 2: Immutable Engine Dir\nNon-Admin = ReadAndExecute Only"]
    GGUF["Local .gguf Model"] --> G1["Layer 1: GgufReconScanner\nTensor Bounds + EOF Polyglot +\nJinja2 AST + FileShare.Read Lock"]
    G1 --> TOK["Layer 3: De-Elevated Token\nSAFER_LEVELID_NORMALUSER +\nLow Integrity (S-1-16-4096)\n(IsSystem=False, IsAdmin=False)"]
    ACL --> TOK
    TOK --> JOB["Layer 4: Kernel Job Object\nActiveProcessLimit = 1\nUILIMIT_ALL + KILL_ON_CLOSE"]
    JOB --> AIR["Layer 5-6: WFP 127.0.0.1 Air-Gap\n+ Ephemeral Port + Wiped Bearer"]
    AIR --> GATE["Layer 7: LlmActionSafetyGate\n5 Containment Verbs Only\n(Zero File Delete / Zero Start)"]
```

1. **Pre-Load Multi-Shard `GgufReconScanner` Malware Gate + TOCTOU Read Locks:** Discovers all split GGUF shards (`-00001-of-0000N.gguf` .. `-0000N-of-0000N.gguf`), verifies shard completeness, statically parses GGUF v2/v3 headers across every shard, enforces allocation caps, rejects duplicate shadow keys, verifies tensor bounds, scans slack/EOF regions for embedded `MZ`/`ELF`/`PK`/pickle/script payloads, audits `tokenizer.chat_template` ASTs against Jinja2 SSTI (`__subclasses__`, `__globals__`, `popen`) and prompt-hijack directives, offers **Lossless CDR** (`.clean.gguf`), and holds simultaneous open `FileShare.Read` handles on **all shards** while `llama-server.exe` runs.
2. **Immutable Binary & Non-Executable Cache ACLs:** `engine\llama\` grants `ReadAndExecute` only to non-admin tokens (preventing self-modification), while `data\llm-sandbox\cache\` carries Low Mandatory Label `S:(ML;OICI;NW;;;LW)` plus an explicit **NTFS `Deny ExecuteFile` ACE** for `Everyone`.
3. **Strictly Out-of-Admin & Out-of-`SYSTEM` Token (`SAFER_LEVELID_NORMALUSER` + `S-1-16-4096` + Session-0 Alignment):** Mints a de-elevated user/LUA token, aligns `TokenSessionId` to the caller's session via `SeTcbPrivilege` alongside `CREATE_BREAKAWAY_FROM_JOB` so Session-0 `AssignProcessToJobObject` succeeds without weakening user-SID read access or integrity isolation, applies Windows **Low Mandatory Integrity (`S-1-16-4096`)**, empirically audits `IsSystem == false && IsAdmin == false && Integrity == S-1-16-4096` prior to thread resume, and **never** falls back to unrestricted `CreateProcess`.
4. **Windows Kernel Job Object (`ActiveProcessLimit = 1`, `BelowNormal` Scheduling) + Adaptive `/health` Watchdog:** Assigned while `CREATE_SUSPENDED` at `BELOW_NORMAL_PRIORITY_CLASS` (guaranteeing crisp WPF desktop input and fast-lane Named Pipe responsiveness without imposing an artificial 50% CPU ceiling on inference); blocks `cmd.exe`, `powershell.exe`, or child installer creation inside `ntoskrnl.exe`, isolates clipboard/UI handles (`JOB_OBJECT_UILIMIT_ALL`), fails fast if the process exits prematurely while allowing up to 240s during `HTTP 503 Loading model`, throttles redundant `nvidia-smi`/WMI probes during active sweeps, maintains a 30s health watchdog with exponential backoff, and persists `PreferredOperatingMode == "Auto"` across service restarts.
5. **Kernel WFP App-ID Loopback Air-Gap:** Installs a kernel WFP block filter tied to the `llama-server.exe` application ID dropping 100% of non-`127.0.0.1` IPv4 and IPv6 packets before launch.
6. **Wiped Per-Session 256-bit Bearer Authentication:** Generates a 256-bit CSPRNG key into `SecureMemoryVault`, passes it via a short-lived `--api-key-file` overwritten and deleted immediately after `/health` readiness, and disables `--webui`.
7. **Deterministic `LlmActionSafetyGate` & `LlmOutboundEgressGuard`:** Parses LLM output strictly as data against an allowlist of containment verbs (`BLOCK_DOMAIN`, `BLOCK_IP`, `BLOCK_PORT`, `STOP_SERVICE`, `KILL_PROCESS`, `FLAG_SUSPICIOUS`), validating **both** IP and correlated domain together before any network block. Critical OS processes, Microsoft-catalog-verified binaries, active `SSH`/`RDP` management services, loopback/LAN gateways, essential first-party cloud API domains, and path-verified `bin\WinSecurePC.Service.exe` / `bin\WinSecurePC.exe` binaries (rejecting spoofed copies in `%TEMP%`) are permanently protected; no verb exists to delete files or start any process/service.

### 6.2 Always-Ready Multi-Agent Defensive Forensics Orchestrator & Targeted Preemption (`LlmDefenseEngine`)
Whenever `Activate LLM` is enabled (`ActivateLlm == true`), `LlmDefenseEngine` automatically pre-warms Embedded `llama-server.exe` or Managed SSH Tunnel endpoints, keeps the runtime warm while active, schedules recurring `Auto` sweeps, and allows any operator-initiated targeted investigation (`RequestTargetedInvestigation`) to atomically preempt an in-flight routine background sweep via generation token cancellation (`_cancelGen` / `_activeSweepGen`). Sweeps fan out across four domain-specialized sub-agents before synthesis by the Director Agent:
* **`Web & Network Agent`:** Audits WAN/QUIC flows, malvertising/RTB ad-exchange domains, non-FVEY callouts, and TLS certificate anomalies.
* **`Service & Process Agent`:** Audits parent-child process trees (`PPID`), unmasked `svchost.exe` service DLLs, and unusual execution paths.
* **`Binary & Catalog Agent`:** Synthesizes deterministic `.cat` catalog hashes, anti-clone Authenticode root checks, loaded module scans, and VirusTotal reputation.
* **`Local IP & Port Agent`:** Monitors listening ports, ARP/NDP LAN neighbors, virtual switches, and outbound tripwire events (`20, 21, 22, 23, 3389, 666`).
* **`Director Agent`:** Cross-correlates all four sub-agent reports with sealed Windows Event Log records to issue high-confidence containment actions, executive briefings, and interactive **Forensic Discovery Maps**.

<p align="center">
  <img src="../screenshots/36-llm-director-and-subagents.png" alt="Multi-Agent LLM Director & Sub-Agents Status Deck" width="49%">
  <img src="../screenshots/38-settings-llm-gguf-sandbox.png" alt="Sandboxed llama.cpp Auto-Installer & gguf-recon Settings" width="49%">
</p>

---

## 7. CNSA 2.0 Post-Quantum Cryptography, `CryptProtectMemory` & Holistic OS Event DB

WinSecurePC implements NIST FIPS 203/204/205 and CNSA 2.0 quantum-resistant cryptography across configuration vaults, API credentials, audit checkpoints, and ingested Windows Event Log segments:

```mermaid
flowchart TB
    KEYGEN["Hybrid Master Key Envelope\nFIPS 203 ML-KEM-1024 + Machine DPAPI\n-> HKDF-SHA-512 (256-bit Master DEK)"] --> MEM["SecureMemoryVault\nVirtualAlloc + VirtualLock (Non-Paged)\n+ CryptProtectMemory (SAME_PROCESS)"]
    MEM -->|"Per-Segment Subkey (HKDF-SHA-512)"| GCM["Windows CNG bcrypt.dll\nAES-256-GCM (96-bit Nonce + 128-bit Tag + AAD)"]
    INGEST["9 Windows Event Log Channels\nSecurity · System · App · PowerShell · Defender\nCodeIntegrity · OpenSSH · RDP · Sysmon"] --> GCM
    GCM --> CHAIN["SHA-512 Hash-Chained Segments\nDual Signed: FIPS 204 ML-DSA-87 +\nFIPS 205 SLH-DSA-SHA2-256f"]
```

* **Quantum-Safe Primitives:**
  * **Key Encapsulation:** Hybrid **FIPS 203 `ML-KEM-1024`** combined with Windows DPAPI via domain-separated **`HKDF-SHA-512`**.
  * **Authenticated Encryption at Rest:** Native Windows CNG (`bcrypt.dll`) **`AES-256-GCM`** with unique 96-bit nonces, 128-bit authentication tags (1-bit ciphertext or AAD tamper fails closed), and `.bak` shadow envelope self-healing.
  * **Dual Post-Quantum Digital Signatures:** **FIPS 204 `ML-DSA-87`** primary lattice signatures paired with **FIPS 205 `SLH-DSA-SHA2-256f`** stateless hash-based signatures across `SHA-512` hash-chained audit checkpoints.
* **Non-Paged In-Memory Secret Isolation (`SecureMemoryVault`):** Gmail App Tokens, Discord Bot Tokens, Telephony Auth Tokens, Cloud LLM API Keys, and active DEKs are locked into non-paged physical pages (`VirtualAlloc` + `VirtualLock` preventing `pagefile.sys` swap leakage) encrypted continuously via `CryptProtectMemory`, decrypted into short-lived working buffers only during active TLS/crypto calls, and wiped via `RtlZeroMemory`.
* **Holistic Windows Event Log Ingestion (`WindowsTelemetryIngestor`):** Continuously bookmarks and seals high-value defensive events from `Security` (`4624, 4625, 4648, 4672, 4688, 4697, 4698, 4720, 4732, 1102`), `System` (`7045, 7036, 7040`), `Application` (`1000, 1002`), `PowerShell/Operational` (`4104`), `Windows Defender/Operational` (`1116, 1117, 5001`), `CodeIntegrity/Operational` (`3076, 3077, 3089`), `OpenSSH/Operational`, `TerminalServices`, and `Sysmon/Operational` (when present), with explicit Admin opt-in for Process Creation Event `4688`.

---

## 8. Encrypted Alerting, Private Discord Bridge & Multi-Map OpenXML Report Engine

* **Encrypted SMTP (`EmergencyAlertDispatcher`):** Enforces mandatory TLS (`587 STARTTLS` or `465 Implicit TLS`) using 16-character Google App Token IDs; plaintext unencrypted SMTP is permanently blocked in code.
* **SMS & Automated Voice Call Preset Call List:** Dispatches HTTPS REST alerts to preset phone lists (`Twilio` / `Telnyx` / `Pushover` / `ntfy`), supporting verified **Google Voice** numbers as outbound Caller ID on automated emergency voice calls (`Twiml` TTS readout of the blocked port, process, PID, and remote IP).
* **Private Discord Channel Bot Bridge & Session-1 Capture Engine (`DiscordBotBridge` + `SessionCaptureBridge` + `SystemStatsCollector`):** Outbound-only TLS 1.3 REST polling against a single operator-pinned private channel Snowflake ID (`after=<watermark>` seeded on startup so historical chat never replays), enforcing bot-loop rejection, numeric Discord User ID allowlisting on remote mutations, `HTTP 429` `Retry-After` backoff, live LLM Q&A, and deterministic SOC analyst commands (`dashboard`, `dashboard all` 2×2 4-Screen Overview, `dashboard <view>`, DPI-aware multi-monitor `desktop`, privacy-switch-gated Media Foundation RGB `webcam`, `systemstats`, `top`, `listeners`, `services`, `logins`, `llm`, `lockdown`, `block`, `allow`, `report`).
* **Native OpenXML Multi-Map Report Generator (`ForensicReportGenerator`):** Builds standards-compliant `.docx` packages (`System.IO.Packaging` WordprocessingML, zero Microsoft Office dependency) alongside standalone `.html` (and `.pdf` via print-to-PDF when available) reports embedding Process Flow, World Heatmap, and Exposure Matrix PNG visuals plus an `ML-DSA-87` PQC verification block.

<p align="center">
  <img src="../screenshots/39-settings-alerts-discord-pqc.png" alt="Encrypted Alerts, Private Discord Bridge & PQC Event Database Settings" width="100%">
</p>

---

## 9. Input Hardening, Unmanaged Windows Hello `CredUI` & 78-Suite Verification Matrix

* **Centralized `InputSecurityGuard`, `LocalSystem` Export-Path LPE Guard & Dynamic `ManagedSshTunnelRuntime`:** Enforces `128 KiB` Named Pipe request caps and chunk-buffered `ReadBoundedLineUtf8Buffered` / `ReadBoundedUtf8Stream` readers across all Named Pipe and HTTP responses, blocks `LocalSystem` export writes inside `%SystemRoot%`, `Boot`/`EFI`/`Recovery`, `Program Files`, Windows `Startup` autorun folders, and WinSecurePC's `bin`/`data`/`src` trees, strips NUL/C0/C1/BiDi-override (`U+202A..U+202E`, `U+2066..U+2069`) spoofing characters, blocks leading-dash CLI/OpenSSH argument injection (`-oProxyCommand`, `-oLocalCommand`), dynamically binds user-configured `LocalBaseUrl` + `LocalPort` without hardcoded endpoints, rejects DOS device names (`CON`, `NUL`, `COM1`), UNC paths, and NTFS Alternate Data Streams, neutralizes CSV formula prefixes (`=`, `+`, `-`, `@`), and normalizes octal/hex/IPv4-mapped IP encodings.
* **Two-Pass Unmanaged Windows Hello PIN / Smartcard `CredUI` & Zero Windows Credential Manager Storage (`AdminPrivilegeGuard` + `PqcSplitAccountVault` + `SubscriptionAuthorizationEngine`):**
  * **Zero Windows Credential Manager Exposure:** WinSecurePC makes **zero** calls to `CredWrite`, `CredRead`, `VaultCli`, or Windows `PasswordVault`. Platform passwords, MFA secrets, and session tokens are never stored in Windows Credential Manager—eliminating the entire class of local Credential Manager scraping and vault-harvesting attacks.
  * **Split Independently-Seeded PQC Databases & One-Way Verifiers:** User account metadata (`users.pqc.db`) and authentication verifiers (`passwords.pqc.db`) are isolated in two separate Post-Quantum encrypted databases (`ML-KEM-1024` + `AES-256-GCM` + `ML-DSA-87`), each keyed with its own independent cryptographic random seed. Passwords are stored strictly as one-way salted `600,000`-iteration `PBKDF2-HMAC-SHA-512` verifier hashes—never plaintext or reversible ciphertext.
  * **Read-Only Windows SID Token Handshake for OS SSO:** Windows Hello PIN / Smartcard Single Sign-On uses two-pass unmanaged size probing on `CredUnPackAuthenticationBufferW` (`8,192`-char marshaled NGC credential support with `RtlZeroMemory` cleanup) followed by a strictly read-only `LogonUser` verification that extracts only the caller's verified kernel `WindowsIdentity.User` Security Identifier (`S-1-5-21-...`) and matches it against `LinkedWindowsSid` without reading, storing, or modifying either Windows credentials or platform passwords.
* **Automated 78-Suite Self-Test Harness (`WinSecurePC.Tests.exe`):** Exercises offline GeoIP/City/World-Atlas lookups, 4 ms WFP supernet compilation, anti-lockout guards, OpenSSL X.509 validation, multi-profile locked SQLite WAL QUIC browser attribution, shared `svchost.exe` unmasking, `.cat` catalog & `0x00020000` anti-clone root verification, `CNG AES-256-GCM` 1-bit tamper rejection, `CryptProtectMemory` wiping, 5-layer CPU Logic Gate monotonic stacking, Always-Ready automatic LLM & targeted preemption, 51-surface color wheel fast-path refresh, `LocalSystem` export LPE & bounded stream caps, `< 50%` official GGUF provisioning, WARMACHINE hardware telemetry, System/Boot/UEFI ESP baseline, multi-profile Trip Wire anti-honeypot diversity, zero-log-flood `Event 4663` watch, post-read ransomware tamper re-alert, `NtSuspendProcess`/`NtResumeProcess` PID+StartTime lifecycle, isolated Decoy Port Sandboxes, unique-password Malware Vault & Cross-PC `.wspc-pqc` archive restore, and a live Windows kernel Low-Integrity (`S-1-16-4096`) process write-denial proof.

---

## 10. Threat Vault: System/Boot/UEFI ESP Baseline, Multi-Profile Stealth Deception, Decoy Sandboxes & Unique-Password PQC Malware Vault

```mermaid
flowchart LR
    subgraph BASE["1. System, Persistence & Boot/ESP Baseline"]
        BIN["System32 Binaries + .sys Drivers\n+ Startup Procs + Services"]
        PERS["Registry Run/IFEO + WMI root\\subscription\n+ Scheduled Tasks"]
        BOOT["\\\\.\\PhysicalDrive0 MBR/GPT/VBR +\n\\\\?\\GLOBALROOT\\...\\EFI\\Microsoft\\Boot\\bootmgfw.efi"]
    end

    subgraph DECEP["2. Stealth Multi-Profile Deception"]
        TW["All Real User Profiles + Public + System\nUnique Filenames · Per-User SID Owner\nStaggered -21..-145d Timestamps"]
        WATCH["Event 4663 SACL + Zero-Flood FileInfo Watch\n+ LastObservedDiskState Re-Alert"]
        SANDBOX["Zero-Host-Access Decoy Port Sandboxes\n2222 SSH · 2323 Telnet · 8088 HTTP · 4445 SMB"]
    end

    subgraph VAULT["3. Containment, Malware Vault & 5W1H WhitePapers"]
        FREEZE["0s NtSuspendProcess Circuit-Breaker\n+ Admin Resume / Terminate (PID+StartTime)"]
        ENC["Unique 24-Char PQC-DB-Only Password\nAES-256-GCM + PBKDF2-SHA512 (600k) + ML-DSA-87"]
        ARC[".wspc-pqc Remote Cold Archive\nML-KEM-1024 + Cross-PC Passphrase Envelope"]
        WP["ML-DSA-87 5W1H WhitePaper & IOCs\n(Opt-In Email / Discord Gate · Zero Popups)"]
    end

    BIN -->|"SHA-384 + ML-DSA-87\nAuto-Sync TrustedInstaller Updates"| WP
    PERS --> WP
    BOOT --> WP
    TW --> WATCH --> FREEZE --> ENC --> ARC
    SANDBOX -->|"Canary Credential Cross-Link\n(Remote IPs Logged, Not Auto-Blocked)"| ENC
    FREEZE --> WP
    SANDBOX --> WP
```

### 10.1 System, Fileless Persistence, Bootsector & Hidden FAT32 UEFI ESP Baseline (`SystemBootBaselineEngine`)
* **Read-Only Raw Sector & Hidden FAT32 ESP Hashing:** Reads `\\.\PhysicalDrive0` Sector 0 (Protective/Legacy MBR, `512 B`), LBA 1..33 (Primary GPT Header & Partition Array), and the active boot partition's Volume Boot Record (`VBR`), and directly probes `\\?\GLOBALROOT\Device\HarddiskVolume1..12\EFI\Microsoft\Boot\bootmgfw.efi` and `EFI\Boot\bootx64.efi` via Win32 `CreateFileW(GENERIC_READ)` without mounting a drive letter—catching MBR, VBR, and hidden FAT32 UEFI System Partition bootkits (`BlackLotus`, `ESPecter`).
* **FAT32-Safe Verified OS Update Reconciliation:** When a baselined NTFS system binary changes, WinSecurePC verifies `NT SERVICE\TrustedInstaller` (or `SYSTEM`) ownership + Microsoft Root CA (`0x00020000`) Authenticode trust before rolling the `SHA-384` baseline forward (`OS_UPDATED`). On ownerless FAT32 EFI partitions (where NTFS `GetAccessControl` is unsupported), WinSecurePC verifies Microsoft Root PE Authenticode trust **plus** exact `SHA-384` parity against the NTFS `TrustedInstaller`-owned staging bootloader `C:\Windows\Boot\EFI\bootmgfw.efi`.

### 10.2 Multi-Profile Stealth Trip Wires, Zero-Log-Flood `4663` Watch & `NtSuspendProcess` Circuit-Breaker (`TripwireAndSandboxEngine`)
* **All-Profile Discovery & Anti-Honeypot-Tell Hardening:** Enumerates `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList` (`S-1-5-21-*` and Entra `S-1-12-1-*`) + `C:\Users` while excluding ephemeral Windows accounts (`WsiAccount`, `WDAGUtilityAccount`, `defaultuser*`, `CodexSandbox*`). Each profile receives deterministic per-profile rotated filenames, explicit per-user SID Read ACLs, authentic per-user file ownership (`SeRestorePrivilege` + `SetOwner`), `FileAttributes.NotContentIndexed`, Kernel Audit SACLs, and deterministic timestamps backdated `21..145` days.
* **Zero-Log-Flood Metadata Watch & `LastObservedDiskState` State Machine:** When Windows Security `Event 4663` auditing is enabled, the 8-second integrity watcher checks `FileInfo` directory metadata (`Exists`, `Length`, `LastWriteTimeUtc`—which opens zero `FILE_READ_DATA` handles and generates `0` Event 4663 log entries) and opens `FileStream` for `SHA-384` hashing only on metadata drift or a 30-minute anti-timestomp sweep. `LastObservedDiskState` tracks on-disk tampering independently of `Status == "TRIPPED"`, ensuring follow-up ransomware encryption or deletion of a previously-read decoy fires a fresh `0-second` alert once without looping.
* **PID-Reuse-Safe Freeze, Resume & Terminate:** Freezes unsigned/destructive culprit processes in RAM via `NtSuspendProcess` (`0s` immediately on modification, deletion, or `>= 2` decoy sweeps; or upon recon countdown expiration) and exposes Admin-gated `RESUME_FROZEN_PROCESS` (`NtResumeProcess`) and `TERMINATE_FROZEN_PROCESS`, enforcing `PID + Process.StartTime` verification within `2.0s` and blocking critical OS / `WinSecurePC` processes fail-closed.

### 10.3 Zero-Host-Access Decoy Port Sandboxes & Unique-Password PQC Malware Vault (`ThreatVaultCoordinatorEngine`)
* **In-Memory Virtual Personas & Scoped Firewall Sync:** Decoy listeners emulate interactive SSH, Telnet, HTTP Vault, and SMB/RPC sessions completely in managed memory with bounded stream caps (`MaxConcurrentSandboxClients = 16`), cross-linking stolen Trip Wire Canary usernames/tokens while never executing attacker input on the host OS, logging remote IPs/domains as IOCs without auto-blocking shared cloud/CDN infrastructure, and tearing down the scoped `"WinSecurePC Decoy Port Sandboxes"` Windows Firewall rule cleanly on service stop.
* **Unique PQC-DB-Only Specimen Passwords & Dual-Envelope Cross-PC `.wspc-pqc` Archives:** Each quarantined payload is compressed, defanged, and encrypted with its own 24-character CSPRNG password (`PBKDF2-HMAC-SHA-512` 600,000 iterations -> `AES-256-GCM` + `ML-DSA-87`) stored solely inside `threat-vault-state-index` in the PQC Vault (never included in `GET_THREAT_VAULT_OVERVIEW`, exported `.wspc-specimen.enc` files, or outbound reports). Cold-storage `.wspc-pqc` archives seal the bundle under `ML-KEM-1024 + DPAPI` (zero-passphrase same-PC restore) plus an optional `PBKDF2-HMAC-SHA-512 (600k) + AES-256-GCM` Cross-PC Recovery Passphrase envelope for restoration on separate forensic workstations.

<p align="center">
  <img src="../screenshots/47-threat-vault-system-boot-baseline.png" alt="Threat Vault System, Boot & Hidden UEFI ESP Baseline" width="49%">
  <img src="../screenshots/48-threat-vault-tripwires-and-port-traps.png" alt="Multi-Profile Stealth Trip Wires, Frozen Process Controls & Decoy Sandboxes" width="49%">
</p>
