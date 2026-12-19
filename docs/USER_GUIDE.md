# WinSecurePC (`v6.6.11`) — Basic User Guide: Installation, Configuration & Daily Operations

This guide walks through installing **WinSecurePC** (via `WinSecurePC-Setup.exe` or source `build.ps1`), activating your Post-Quantum commercial license, using the **`LIVE` Default Magnetic-Snap Main Dashboard**, customizing visible columns on any of the platform's 28 tables via **`⊞ Edit Columns`**, inspecting 3-Layer Domain Registration (`WHOIS/RDAP`), Authoritative DNS (`NS`), and Web Hosting/CDN attribution, monitoring the **Simulated Virtual Honeypot Sandbox** and **Threat Vault**, investigating processes across the Forensics maps, configuring 5-Layer CPU Logic Gates + Always-Ready LLM triage (with optional Enterprise Matrix AI Avatar dock), and customizing all 54 UI surfaces in `Settings → Page & Menu Colors`.

> [!NOTE]
> For internal cryptographic designs, kernel WFP supernet algorithms, binary schemas, and 7-layer sandbox internals, see the **[Deep-Dive Technical & Architecture Guide](TECHNICAL_GUIDE.md)**.

---

## Table of Contents
1. [System Requirements & Installation](#1-system-requirements--installation)
2. [Console Layout: Header, Tabs, Footer & Minimized HUD](#2-console-layout-header-tabs-footer--minimized-hud)
3. [Live Network Defense, Quick Block & Emergency `BLOCK` Lockdown](#3-live-network-defense-quick-block--emergency-block-lockdown)
4. [Threat Vault: System/Boot/ESP Baseline, Multi-Profile Trip Wires, Decoy Sandboxes & Malware Vault](#4-threat-vault-systembootesp-baseline-multi-profile-trip-wires-decoy-sandboxes--malware-vault)
5. [Forensics Suite: 4 Sub-Pages, Heatmaps, Right-Click Pivots & PNG Screenshots](#5-forensics-suite-4-sub-pages-heatmaps-right-click-pivots--png-screenshots)
6. [5-Layer CPU Logic Gates, Always-Ready Multi-Agent LLM Sandbox & WARMACHINE Resource Banner](#6-5-layer-cpu-logic-gates-always-ready-multi-agent-llm-sandbox--warmachine-resource-banner)
7. [Emergency Alerts (Encrypted Gmail, SMS/Voice, Port Tripwire) & Private Discord Bot](#7-emergency-alerts-encrypted-gmail-smsvoice-port-tripwire--private-discord-bot)
8. [Display Ergonomics, 51-Surface HSV Color Wheel Studio & Multi-Map Report Export](#8-display-ergonomics-51-surface-hsv-color-wheel-studio--multi-map-report-export)
9. [Account Authentication, Windows Hello PIN SSO & Zero Windows Credential Manager Storage](#9-account-authentication-windows-hello-pin-sso--zero-windows-credential-manager-storage)

---

## 1. System Requirements & Installation

### Supported Platforms
* **Operating System:** Windows 11, Windows 10 (x64), or Windows Server 2019 / 2022 / 2025 (x64).
* **Prerequisites:** None to install manually—uses the built-in Windows `.NET Framework 4.x` runtime, Windows Filtering Platform (`fwpuclnt.dll`), and Windows CNG (`bcrypt.dll`).
* **Optional Hardware:** Any Vulkan-capable GPU (NVIDIA, AMD, or Intel) if using the built-in non-admin `llama.cpp` local `.gguf` sandbox (automatically falls back to CPU if no GPU is present).

### Four-Step Setup
Open **PowerShell as Administrator** inside the `WinSecurePC` folder and run:

```powershell
# Step 1: Compile all binaries (Core DLL, Windows Service, WPF Desktop Console & Tests)
.\build.ps1

# Step 2: Verify your system passes all 78 security, firewall, PQC, licensing, logic-gate, deception, globe/GPS, sidebar, and sandbox checks
.\bin\WinSecurePC.Tests.exe

# Step 3: Register & start WinSecurePCService (auto-starts at boot + keeps Tray Icon alive)
.\scripts\install-service.ps1

# Step 4: Open the desktop console
.\bin\WinSecurePC.exe
```

### Uninstalling the Service
If you ever want to remove the background Windows Service and clear all WinSecurePC firewall filters cleanly:
```powershell
.\scripts\uninstall-service.ps1
```

---

## 2. Console Layout: Header, Tabs, Footer & Minimized HUD

<p align="center">
  <img src="../screenshots/02-expanded-live-connections.png" alt="WinSecurePC v6.6.11 Main Console Overview" width="100%">
</p>

### Top Header Bar
* **Clickable WinSecurePC Brand Shield & Title (Top-Left):** Click the **WinSecurePC** icon or title at any time to jump directly to the **About** & Network Adapter Inventory page.
* **NIC Selector & WAN City/State Quorum Badge:** Shows your active network interface (`Ethernet`, `Wi-Fi`, `VPN`, `WSL/Container`) and your multi-provider verified public WAN IP with **City, State, and Country** (`Washington, DC (US)`). Click the `NIC` button to inspect every adapter's MAC address, IP, link speed, and live throughput:

<p align="center">
  <img src="../screenshots/28-header-interfaces-dropdown.png" alt="Multi-NIC MAC, IP & Throughput Header Dropdown" width="65%">
</p>

* **3-Tier Webpage / Notebook Folder Tabs:** Every Main Page, Sub-Page, and Sub-Sub-Page uses rounded-top notebook folder tabs seated on high-visibility Sky-Aqua (`#9EFFF8`) tab banners, where each tab's colored outline and shaded fill match its selected workspace surface.
* **Status KPI Pills (`Live`, `LAN`, `Blocked`, `Logged`) & `BLOCK` Octagon (Top-Right):** Click any KPI counter pill to jump directly to that filtered table (multiple connections to the same blocked domain consolidate cleanly, and **`ACK`** clearsunread counters immediately). Click the red **`BLOCK`** octagon for `< 500 ms` total network lockdown.

### Bottom Status Footer
* Displays real-time **Kernel WFP Enforcement Status**, **Active Interface Download (`↓`) / Upload (`↑`) Speeds**, and **CNSA 2.0 Post-Quantum Vault health** (`ML-KEM-1024 · ML-DSA-87 · AES-256-GCM`) on the bottom bar so the top workspace stays uncluttered.

### Minimized Always-on-Top HUD Banner & System Tray
* Click **`—` (Minimize to Banner)** to collapse the window into a sleek movable desktop HUD pill (`PROFILE · Live · LAN · Blocked · Logged`). It flashes **Crimson** on new outbound blocks and **Amber** on inbound blocks. Double-click the HUD pill to expand back.
* Click **`✕` (Close)** to send WinSecurePC quietly to the **System Tray shield icon** while background kernel WFP protection continues uninterrupted.

<p align="center">
  <img src="../screenshots/01-compact-securepc-banner.png" alt="Minimized Always-on-Top Desktop HUD Pill" width="45%">
</p>

---

## 3. Live Network Defense, Quick Block & Emergency `BLOCK` Lockdown

* **Live Connections (`Tab 1`) & Blocked (`Tab 2`):** Inspect every active TCP and UDP (including browser `UDP/443` QUIC) connection in real time with its owning `PID`, service/browser account tag, remote IP, resolved domain, TLS X.509 certificate trust badge, country/region, and `WHOIS` button.
* **Stacked `Pause Row Updates` Toggle:** Click **`Pause Row Updates`** on the toolbar whenever you want to freeze live table scrolling while copying cells (`Ctrl+C`) or inspecting rows.
* **Inline Quick Block & Universal 6-Section Right-Click Forensic Menu:** Double-click any row on **Live Connections** to jump straight into its Process & Service Forensic Flow Map, or right-click any connection, process, service, or map node anywhere in WinSecurePC to open the color-shaded 6-section Forensic Context Menu (`Investigate Process & Service Flow`, `Local System Access Topology`, `World / Calendar / Exposure Heatmap Pivots`, `Verify TLS X.509 Certificate (OpenSSL)`, `Check VirusTotal SHA-256`, `Run Complete LLM Analysis` when `Activate LLM` is ON, and `Block / Allow / Ignore`).
* **GeoIP & Regions (`Tab 4`), Built-In Ad & Tracker Policy & Allowlist (`Tab 5`):** Toggle sovereign country and high-risk TLD blocks (`.ru`, `.cn`, `.ir`, `.kp`, `.su`, `.xyz`, etc.) plus the default-enabled **`Block Ad & Tracker Domains`** policy (`109` ad/RTB/malvertising networks including `doubleclick.net`, `googlesyndication.com`, `googleadservices.com`, `criteo.com`, `adnxs.com`, `taboola.com`, `outbrain.com`, `adsrvr.org`, and `amazon-adsystem.com`) while keeping Five Eyes (`FVEY`), first-party services, and local LAN/VPN traffic moving smoothly. Unchecking `Block Ad & Tracker Domains` or adding a site to `Allowlist` immediately removes its dynamic firewall rules.

<p align="center">
  <img src="../screenshots/06-expanded-fvey-region-policy.png" alt="GeoIP & Sovereign Region Policy Deck" width="49%">
  <img src="../screenshots/27-emergency-stop-lockdown-active.png" alt="Emergency Network Lockdown Engaged" width="49%">
</p>

* **Emergency `BLOCK` Lockdown:** Clicking the **`BLOCK`** octagon drops non-loopback network traffic in under `500 ms` (persisting across reboots until you click **`RESUME TRAFFIC`**).

---

## 4. Threat Vault: System/Boot/ESP Baseline, Multi-Profile Trip Wires, Decoy Sandboxes & Malware Vault

Open **`Threat Vault`** on the main navigation bar to manage proactive host integrity, multi-profile deception traps, password-encrypted malware quarantine, and 5W1H threat reports across four sub-pages:

### 4.1 `🛡 System & Boot Baseline` (Including Hidden FAT32 UEFI Boot Partition)
* Records your calm idle CPU/RAM baseline, startup processes, running Windows Services, WMI/Registry/Scheduled-Task persistence entries, `SHA-384` digests of critical Windows binaries and kernel `.sys` drivers, `PhysicalDrive0` MBR/GPT/VBR boot sectors, **and unmounted hidden FAT32 UEFI System Partition bootloaders (`bootmgfw.efi` / `bootx64.efi`)**—all sealed under CNSA 2.0 `ML-DSA-87`.
* **Automatic Windows Update Sync:** When Windows Update legitimately patches a system binary or UEFI bootloader, WinSecurePC verifies Microsoft's Root CA (`0x00020000`) and `TrustedInstaller` ownership before marking it `OS_UPDATED` and updating the baseline—while alerting immediately (`DRIFT_TAMPER`) on any unsigned or unauthorized change. Click **`🛡 Rebuild Baseline`** anytime to re-seal a fresh baseline.

<p align="center">
  <img src="../screenshots/47-threat-vault-system-boot-baseline.png" alt="System, Persistence, Bootsector & Hidden UEFI ESP Baseline" width="100%">
</p>

### 4.2 `◈ Trip Wires & Port Traps` (Stealth Multi-Profile Honeytokens + Frozen Process Controls)
* **Multi-Profile Trip Wire Decoys:** Automatically plants realistic synthetic SSH keys, Cloud IAM configs, PKI certificates, Kubernetes configs, DB failover vaults, Shared NAS credentials, and Break-Glass escrow files across **all real Windows user profiles** (`Public` and `System` included, while skipping ephemeral OS sandbox accounts). Each profile receives **unique filenames**, **real per-user file ownership**, and **staggered timestamps 21–145 days in the past** so decoys blend seamlessly into normal workstations.
* **Locations, Hashes & `↻ Regenerate`:** Inspect every decoy's exact folder path, Canary ID, fake username, `SHA-384` hash, and SACL/metadata status. Click **`↻ Regenerate`** on any row (or **`↻ Regenerate Selected`**, **`↻ Regenerate Profile`**, or **`↻ Regenerate All Profiles`**) to rotate filenames and mint fresh synthetic credentials and certificates.
* **Stealth Silent Containment & `FROZEN` `▶ Resume` / `⏹ Terminate`:** When a decoy is touched, WinSecurePC suppresses all desktop popups and sounds (so attacker desktop screenshots reveal nothing), engages an instant **`0-second` memory freeze (`NtSuspendProcess`)** on any file modification/deletion or multi-file ransomware sweep, and lists any frozen culprit process in the **`FROZEN`** bar above the Incidents table—where an authenticated Administrator can **`▶ Resume`** a false-positive script or **`⏹ Terminate`** the frozen malware after triage.
* **Isolated Inbound Decoy Port Sandboxes (`2222, 2323, 8088, 4445`):** Emulates zero-host-access virtual SSH, Telnet, HTTP Vault, and SMB/RPC traps (automatically skipping any port already used by your PC and managing a tightly scoped Windows Firewall rule). Remote attacker IPs and domains are logged as IOCs without auto-blocking legitimate cloud/CDN relays.

<p align="center">
  <img src="../screenshots/48-threat-vault-tripwires-and-port-traps.png" alt="Multi-Profile Trip Wires, Frozen Process Resume/Terminate & Decoy Port Sandboxes" width="100%">
</p>

### 4.3 `🔐 Encrypted Malware Vault` (Dashboard-Only Unique Password + `.wspc-pqc` Archive/Restore)
* **Unique PQC-DB-Only Decryption Password:** Every captured attacker tool or manually quarantined file (`+ Quarantine File...`) is defanged and encrypted under `AES-256-GCM + PBKDF2-SHA512 (600,000 iterations) + ML-DSA-87` with its own **unique 24-character random password stored exclusively inside WinSecurePC's PQC-sealed database**.
* Select any specimen row and click **`👁 Reveal Password`** or **`📋 Copy Password`** (Admin-authenticated) to view its password inside the dashboard, or **`⬇ Download Encrypted`** to export a password-protected `.wspc-specimen.enc` package (which never embeds the password).
* **Low Disk Usage Maintenance (`📦 PQC Archive` / `📂 Restore PQC Archive` / `🗑 Delete Zero-Wipe`):** Archive specimens off to a post-quantum `.wspc-pqc` cold-storage bundle (optionally checking **`Purge local after verified PQC archive`** to keep disk usage near zero), restore `.wspc-pqc` archives on the same PC or a separate forensic lab PC (using your optional **Cross-PC Archive Passphrase**), or permanently **`🗑 Delete`** specimens via 3-pass zero-wipe.

<p align="center">
  <img src="../screenshots/49-threat-vault-encrypted-malware-vault.png" alt="Password-Encrypted Malware Quarantine Vault & PQC Remote Archive" width="100%">
</p>

### 4.4 `📄 5W1H WhitePaper & IOCs` & Outbound Approval Checkboxes
* Every deception or baseline incident automatically generates an `ML-DSA-87`-signed **5W1H Threat Intelligence WhitePaper** (`WHO`, `WHAT`, `WHERE`, `WHEN`, `WHY`, and `HOW` + MITRE ATT&CK chain + observed IOCs) ready for **`⬇ Export WhitePaper (.md)`** or **`📋 Copy Markdown`**.
* Under **`Settings -> 🛡 Threat Vault, Trip Wires & Port Traps`**, you can enable **Kernel File-Read Audit (`Event 4663`)** in one click, set an optional **Cross-PC Archive Passphrase**, and control explicit **opt-in approval checkboxes** before any breach report or WhitePaper is sent to Encrypted Email or Private Discord:

<p align="center">
  <img src="../screenshots/50-threat-vault-5w1h-whitepaper-iocs.png" alt="5W1H Threat Intelligence WhitePaper & IOC Ledger" width="49%">
  <img src="../screenshots/51-settings-threat-vault-and-approvals.png" alt="Threat Vault Settings, Event 4663 Opt-In & Email/Discord Report Approvals" width="49%">
</p>

---

## 5. Forensics Suite: 4 Sub-Pages, Heatmaps, Right-Click Pivots & PNG Screenshots

Open **`Forensics`** to access four specialized red-accented sub-pages sharing a unified Zulu/Local timeframe bar:

### 5.1 `Network Traffic Analysis` & `🌐 All Browsers` Unified Account Map
* Trace the full parent-to-child execution lineage (`PPID -> Process / Unmasked svchost Service DLL -> Registry / Websites / Ad Iframes -> Allowed & Blocked Network Destinations`) across three interactive layouts: **`⇄ Tiered Flow`**, **`⇣ Waterfall`**, and **`◎ Orbiting`**.
* Click **`🌐 All Browsers`** on the toolbar (or select `🌐 All Browsers & Chrome Accounts (Unified Map)` in the target dropdown) to render every active Chrome, Edge, Brave, Vivaldi, and Firefox window on a single map—separating each profile and signed-in Google account (`/u/0/`, `/u/1/`) so you can see exactly which browser account generated each QUIC or HTTPS callout.
* **Right-Click `⛔ Block Website` / `✓ Allow Website` Directly on the Map:** Right-click any `Website Visited`, `Ad Frame`, or `Network Destination` card on the Forensics Map (in normal view, **`⧉ Full Screen`** pop-out view, the Websites Dossier table, or an LLM Discovery Map) to block or allow that website or IP immediately in place without losing your zoom position:

<p align="center">
  <img src="../screenshots/11-expanded-forensics.png" alt="Process & Ad-Frame Network Traffic Analysis" width="49%">
  <img src="../screenshots/31-forensics-unified-all-browsers-map.png" alt="Unified All-Browsers & Chrome Accounts 6-Tier Flow Map" width="49%">
</p>

### 5.2 `Local System Analysis`
* Correlates Windows Security logon (`4624`), failed logon (`4625`), `RunAs` (`4648`), UAC elevation (`4672`), RDP (`TermService`), and OpenSSH authentication vectors into interactive 4-tier access topology graphs:

<p align="center">
  <img src="../screenshots/19-access-tiered-flow.png" alt="Local System Access Topology Tiered Flow" width="100%">
</p>

### 5.3 `Data Tracker`
* Tracks real per-connection kernel TCP EStats downloaded/uploaded bytes, transfer speeds, hardware MACs, and per-interface totals with deduplicated columns. Drag any column border to resize manually, or **double-click any column header divider** to auto-size to fit its contents:

<p align="center">
  <img src="../screenshots/26-forensic-data-transfer-history.png" alt="Forensics Data Tracker Sub-Page" width="100%">
</p>

### 5.4 `Forensic Heatmaps` (4 Interactive Modes + Right-Click Pivots + `📷 Screenshot`)
1. **`🌍 World Country Callouts`:** Real Natural Earth world map with `241` countries, `4,588` states/prefectures, and `1,248` cities. **Click any country** (or use the mouse wheel) to zoom smoothly into sub-national state borders and city-level IP/domain callout pins.
2. **`📅 Calendar & Hourly Usage`:** Monthly calendar shaded by daily outbound or total data transferred—**click any day** to view its 24-hour hourly breakdown bar/heat strip.
3. **`⚙ Services & Processes`:** Ranks top data-consuming actors with **`[✓] Services`** and **`[✓] Processes`** checkboxes—**right-click any service or process** to pivot straight to its filtered **World Map**, **Calendar Usage**, **Blue-Team Exposure Matrix**, or **Network Traffic Analysis** flow graph.
4. **`🛡 Blue-Team Exposure Matrix`:** Cross-references your top active services and processes against 8 defensive risk vectors (Outbound Volume, Blocked Attempts, Foreign Non-FVEY Geo, Unverified/Expired TLS, High-Risk Ports, Ad/Tracker Domains, Unsigned Binaries, and Off-Hours Activity).

<p align="center">
  <img src="../screenshots/32-forensics-heatmap-world-cities.png" alt="World Country & City Callouts Heatmap" width="49%">
  <img src="../screenshots/33-forensics-heatmap-calendar-hourly.png" alt="Calendar & 24-Hour Hourly Usage Heatmap" width="49%">
</p>

<p align="center">
  <img src="../screenshots/34-forensics-heatmap-services-processes.png" alt="Services & Processes Data Usage Heatmap" width="49%">
  <img src="../screenshots/35-forensics-heatmap-blueteam-matrix.png" alt="Blue-Team 8-Vector Exposure Matrix" width="49%">
</p>

* **Right-Click Cross-Map Investigation:** Right-click any country, city endpoint, calendar day/hour, service, process, or matrix cell to jump straight into **Network Traffic Analysis** and inspect the exact process lineage that initiated that traffic.
* **1-Click `📷 Screenshot` Auto-Save (Normal & `⧉ Full Screen`):** Every Forensic map and Full-Screen pop-out window includes a **`📷 Screenshot`** button. On first click, a native Windows Explorer folder tree lets you pick your save folder; subsequent clicks auto-save crisp timestamped `.png` maps there (right-click `📷 Screenshot` anytime to change folders).

---

## 6. 5-Layer CPU Logic Gates, Always-Ready Multi-Agent LLM Sandbox & WARMACHINE Resource Banner

WinSecurePC runs **always-on `< 5 ms` 5-Layer CPU Blue-Team Logic & Reasoning Gates (`0 MB` VRAM)** out of the box—accumulating binary catalog trust, `svchost` lineage, LOLBin behavior, and network/tripwire anomalies deterministically without requiring a GPU or LLM. When you also want neural multi-agent triage, open **Settings -> `◈ LLM Engine & Local GGUF`**:

<p align="center">
  <img src="../screenshots/38-settings-llm-gguf-sandbox.png" alt="5-Layer CPU Logic Gates, <50% Official 3B-4B/8B-9B Auto-Provisioner & Sandboxed Local GGUF Configuration" width="100%">
</p>

### Official `< 50%` System-Impact `3B-4B` & `8B-9B` GGUF Auto-Downloader
* Check **`Auto-Download & Malware-Scan Official 3B–4B GGUF`** or **`8B–9B GGUF`** to have WinSecurePC measure your calm daily idle baseline, verify that your Disk, GPU VRAM, CPU, and RAM can run the model within the `< 50%` normal operational impact budget (while recognizing temporary `100%` GPU/CPU bursts during installs or active queries as completely normal), verify the official SHA-256 digest, and run `gguf-recon` before staging (with an optional **`Override Hardware / Advisory Scan Gate`** checkbox for special lab cases).

### Three Supported Connection Modes
1. **`Embedded Local GGUF (llama.cpp)` — Recommended Zero-Cloud GPU Sandbox:**
   * Click **`⬇ Auto-Install llama.cpp (GPU)`** (or enable **`Activate LLM`** and save). WinSecurePC downloads, **SHA-256 verifies**, and installs official `ggml-org/llama.cpp` (`Vulkan GPU x64`) into `engine\llama\` and locks it to run **strictly outside Admin and outside `SYSTEM`** at Windows **Low Mandatory Integrity (`S-1-16-4096`)** with a `127.0.0.1` kernel firewall air-gap.
   * **`gguf-recon`** statically scans and read-locks every shard for tensor corruption, hidden EOF polyglots, and Jinja2 template hijacks before `llama-server.exe` opens it, offering 1-click **`✨ Lossless CDR Clean Copy`** when needed.
2. **`Local / LAN LLM Server (URL + Port) + Optional Managed SSH Tunnel Keepalive:`** Connect to any local, LAN, or SSH-tunneled `Ollama`, `LM Studio`, `llama.cpp`, or `vLLM` endpoint using your configured `URL` and `Port` (zero hardcoded IPs/ports), with optional **Managed SSH Tunnel Keepalive** and **`TLS Pin`**.
3. **`Cloud LLM API (TLS 1.3)`:** Connect via PQC-sealed API key to **OpenAI (ChatGPT)**, **Anthropic (Claude)**, **Google Gemini**, **xAI (Grok)**, **Mistral**, **Groq**, or **OpenRouter**.

<p align="center">
  <img src="../screenshots/40-settings-llm-ssh-tunnel.png" alt="Dynamic Managed SSH Tunnel Keepalive & Optional TLS Certificate Pinning" width="100%">
</p>

### Always-Ready `LLM Defense` Workspace & WARMACHINE Bottom Resource Banner
Once **`Activate LLM`** is checked and saved:
* **Automatic Always-Ready Operation & Operator Overrides (`Allow` / `Block` / `Ignore`):** No manual Play, Stop, or Auto buttons are needed—whenever `Activate LLM` is enabled, WinSecurePC automatically pre-warms your configured LLM endpoint, runs periodic multi-agent defensive sweeps across the **Director Agent** and 4 specialist sub-agents (`● READY · AUTO`), and immediately preempts routine background sweeps whenever you right-click any target for **`Run Complete LLM Analysis`** or **`Analyze Target & Build Map`**. Override any decision on **`Traffic & Threat Decisions`** (`Allow`, `Block`, `Ignore`) or inspect generated **Forensic Discovery Maps**.
* **WARMACHINE Bottom Hardware & LLM Resource Banner (Shown Exclusively When LLM Is Enabled):** Sits cleanly at the very bottom of the window below all panels and maps, featuring interactive buttons that expand detailed hardware cards for **`CPU`**, **`MEM`** (installed DDR/DIMM slots), **`DISK`**, **`GPU`**, **`°C / °F`** live temperature toggle, **`PWR`** (current wattage + `1h / 24h / 1w / 1m` historical power report chart), **`Dark / Light`** theme mode toggle, **`LLM READY` + Context Window (`CTX`)**, and a **`📌` Pin/Hide** toggle:

<p align="center">
  <img src="../screenshots/42-llm-page-warmachine-bottom-banner.png" alt="LLM Director & WARMACHINE Bottom Hardware Telemetry Banner" width="49%">
  <img src="../screenshots/44-llm-page-warmachine-power-history-card.png" alt="Expanded Historical Power Report Card on Bottom Telemetry Banner" width="49%">
</p>

---

## 7. Emergency Alerts (Encrypted Gmail, SMS/Voice, Port Tripwire) & Private Discord Bot

Open **Settings -> `🚨 Emergency Alerts, Discord Bot & OS Logs`** to configure automated containment alerts and remote chat/monitoring:

<p align="center">
  <img src="../screenshots/39-settings-alerts-discord-pqc.png" alt="Emergency Alerts, Public-Port Tripwire & Private Discord Channel Bot" width="100%">
</p>

1. **Encrypted Gmail / SMTP Alerts (`TLS 587 / 465 Mandatory`):**
   * Follow the built-in copyable setup box (`https://myaccount.google.com/apppasswords`) to create a 16-character **Google App Token ID**, enter your Gmail sender & recipient address(es), click **Save Alerts & Discord Settings**, and click **`✉ Test Encrypted Email`**. Saved tokens stay sealed (`••••••••` + `✓ Sealed`) inside the CNSA 2.0 PQC Vault.
2. **Outbound Public-Port Tripwire (`20, 21, 22, 23, 3389, 666`) + SMS & Automated Voice Call List:**
   * Immediately blocks and alerts on any process attempting outbound connections on ports **`20, 21, 22, 23, 3389, or 666`** to a **public IP or external domain**, while **permitting and logging** your own private LAN (`10.x`, `172.16-31.x`, `192.168.x`) SSH/RDP sessions without false alarms.
   * Supports HTTPS SMS delivery and automated voice calls to a **Preset Call List** (including showing your verified **Google Voice** number as Caller ID on automated emergency voice calls).
3. **Private Discord Channel Bot Bridge (Hermes-Style SOC & Analyst Console):**
   * Follow the inline 5-step Discord setup box to connect a private Discord bot to your restricted channel.
   * **Privacy-Gated Webcam Capture Switch:** Check **`Allow Discord Webcam Capture (webcam)`** (OFF by default) only when you want to permit remote `webcam` photo snapshots from your private Discord channel.
   * **Full Dashboard, Multi-Screen, Desktop, Webcam & Analyst Commands (Work With or Without an LLM):**
     * `dashboard` (`screenshot`) — Full-window PNG screenshot of the active WinSecurePC Dashboard (even while minimized to tray or HUD banner).
     * `dashboard all` (`allscreens`) — High-resolution 2×2 **4-Screen Full Dashboard Overview** (`Live Connections`, `Blocked`, `World Heatmap`, and `LLM Defense / Allowlist`).
     * `dashboard <view>` — Full-window PNG screenshot of any named workspace (`live`, `blocked`, `logging`, `policies`, `allowlist`, `forensics`, `local`, `datatracker`, `worldmap`, `calendar`, `heatmap`, `lan`, `llm`, `settings`, `about`).
     * `desktop` (`--desktop`) — Full physical multi-monitor Windows Desktop screenshot.
     * `webcam` (`--webcam`) — Live RGB webcam photo upload (when the Settings switch is enabled).
     * `systemstats` (`stats`) — Real measured CPU load, GPU load/64-bit VRAM/temp, RAM, fixed Disk free/total space, uptime, and Top 3 CPU & Memory processes with PIDs.
     * `top [N]` / `processes`, `listeners` (`openports`), `services`, `logins` (`sessions`), `connections`, `blocks`, `ports`, `gates`, `llm [status|start|stop|auto]`, `lockdown [status|on|off]`, `block <ip|domain>`, `allow <ip|domain>`, `report`, and `help`.
   * **With LLM Active:** Ask any natural-language defensive question in your private Discord channel to query the active LLM enriched with live host & network telemetry.

---

## 8. Display Ergonomics, 51-Surface HSV Color Wheel Studio & Multi-Map Report Export

* **Eye-Comfort Fonts, 3-Column Brightness Grid, Dark/Light Theme & Timezone (`Settings -> ⚙ Display & Software Logs`):**
  * Scale entire **App Font** (`A−` / `A+`) and **Page Tab Font** at true `1:1` pixel scale, switch between **Zulu (UTC)** and **Local Time** across 7 date formats, fine-tune independent zone and accent color brightness sliders organized cleanly in a balanced 3-column grid, toggle **Dark / Light Mode**, and inspect all 7 `.gz`-rotated diagnostic & firewall logs (including detailed LLM/service connection error logs in `winsecurepc-app.log`).
* **51-Surface Page, Sub-Page, Tab Banner & Context-Menu Color Wheel Studio (`Settings -> 🎨 Page & Menu Colors`):**
  * Customize the exact HSV Hue/Saturation color wheel, Shade (`15%–175%`), Opacity (`3%–48%`), and Per-Page Brightness (`50%–180%`) for all `3` Tab Button Banners (with optional 1-click `Sync All 3 Tab Button Banners Together`), `12` Main Pages, `16` Sub-Pages, `14` Sub-Sub-Pages, and `6` Right-Click Context Menu sections at 60 FPS:

<p align="center">
  <img src="../screenshots/23-expanded-settings-logs.png" alt="Display Preferences & 7-Stream GZip Software Log Manager" width="49%">
  <img src="../screenshots/52-settings-page-subpage-menu-color-wheel.png" alt="51-Surface HSV Color Wheel, Shade, Opacity & Per-Page Brightness Studio" width="49%">
</p>

* **Multi-Map Forensic Report Export (`📄 Export Multi-Map Report`):**
  * Click **`📄 Export Multi-Map Report (.docx/.html)`** in Settings (or type `report` in your private Discord channel) to generate an executive + technical Blue-Team assessment bundle (`.docx`, `.html`, and `.pdf` when print-to-PDF is enabled) complete with embedded Process Flow, World Heatmap, and Exposure Matrix PNG visuals and an `ML-DSA-87` PQC integrity signature.

---

## 9. Account Authentication, Windows Hello PIN SSO & Zero Windows Credential Manager Storage

> [!IMPORTANT]
> **WinSecurePC passwords are NEVER stored in Windows Credential Manager.** Common credential-scraping and vault-dumping utilities that harvest passwords from Windows Credential Manager (`Windows Vault`) cannot retrieve any WinSecurePC credential because nothing is ever written there.

* **Separate Post-Quantum User & Password Databases:** Account profiles and password verifiers live in **two separate, independently seeded Post-Quantum encrypted databases** (`ML-KEM-1024` + `AES-256-GCM` + `ML-DSA-87`). Even inside the password database, your actual password is never stored—only a one-way salted `600,000`-round `PBKDF2-HMAC-SHA-512` hash.
* **How Windows Hello PIN Single Sign-On (SSO) Works Without Sharing Passwords:**
  * Your Windows PIN and your WinSecurePC password never touch each other.
  * When you link Windows SSO to your WinSecurePC account, WinSecurePC stores only your Windows account's public OS Security Identifier (**Windows SID**).
  * When you sign in with your Windows PIN, Windows verifies the PIN natively against your PC's TPM hardware and hands WinSecurePC a read-only verified OS token confirming your Windows SID—never exposing your PIN or your WinSecurePC password.
* **Separate Step-2 MFA Verification & Lock-on-Minimize:**
  * When Multifactor Authentication (Google Authenticator, Microsoft Authenticator, Verified Email, or Verified Phone) is enabled on an account, primary login transitions to a dedicated **Step-2 MFA Verification** page; accounts without MFA sign straight into the **Dashboard** in one step.
  * Minimizing the console automatically locks the session so restoring the window requires signing back in.
