using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Management;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;

namespace WinSecurePC.Core
{
    /// <summary>
    /// Non-bypassable outbound network sandbox for the LLM Defense Engine.
    /// Restricts all HTTP/HTTPS egress strictly to:
    /// 1. The operator's actively configured Local or Cloud LLM endpoint,
    /// 2. Official Microsoft verification domains (*.microsoft.com, *.msocsp.com, *.windowsupdate.com),
    /// 3. Official VirusTotal API domains (www.virustotal.com / virustotal.com).
    /// All other external websites, IPs, redirects, and protocols are hard-blocked.
    /// </summary>
    public static class LlmOutboundEgressGuard
    {
        private static readonly string[] AllowedMicrosoftSuffixes = new string[]
        {
            "microsoft.com",
            "msocsp.com",
            "windowsupdate.com"
        };

        private static readonly string[] AllowedVirusTotalHosts = new string[]
        {
            "www.virustotal.com",
            "virustotal.com"
        };

        public static bool ValidateOutboundUrl(string rawUrl, LlmSettingsConfig cfg, out Uri safeUri, out string denyReason)
        {
            safeUri = null;
            denyReason = null;

            if (string.IsNullOrWhiteSpace(rawUrl) || rawUrl.Length > 2048)
            {
                denyReason = "Outbound URL is empty or exceeds 2048-character security limit.";
                return false;
            }

            string ctrlErr;
            if (InputSecurityGuard.ContainsDangerousControlOrBidi(rawUrl, false, out ctrlErr))
            {
                denyReason = "Outbound URL contains illegal control characters: " + ctrlErr;
                return false;
            }

            Uri uri;
            if (!Uri.TryCreate(rawUrl.Trim(), UriKind.Absolute, out uri) || string.IsNullOrEmpty(uri.Host))
            {
                denyReason = "Malformed outbound URL.";
                return false;
            }

            if (!string.IsNullOrEmpty(uri.UserInfo))
            {
                denyReason = "Embedded URL credentials (UserInfo) are prohibited.";
                return false;
            }

            bool isHttps = string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase);
            bool isHttp = string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase);
            if (!isHttps && !isHttp)
            {
                denyReason = "Disallowed URI scheme '" + uri.Scheme + "' (only HTTP/HTTPS permitted).";
                return false;
            }

            string hostLower = uri.Host.Trim().Trim('[', ']').ToLowerInvariant();

            // 1. Official VirusTotal API (HTTPS :443 only)
            for (int i = 0; i < AllowedVirusTotalHosts.Length; i++)
            {
                if (string.Equals(hostLower, AllowedVirusTotalHosts[i], StringComparison.OrdinalIgnoreCase))
                {
                    if (!isHttps || uri.Port != 443)
                    {
                        denyReason = "VirusTotal egress requires HTTPS on port 443.";
                        return false;
                    }
                    safeUri = uri;
                    return true;
                }
            }

            // 2. Official Microsoft Verification / CRL / OCSP Domains
            for (int i = 0; i < AllowedMicrosoftSuffixes.Length; i++)
            {
                string sfx = AllowedMicrosoftSuffixes[i];
                if (string.Equals(hostLower, sfx, StringComparison.OrdinalIgnoreCase) ||
                    hostLower.EndsWith("." + sfx, StringComparison.OrdinalIgnoreCase))
                {
                    if ((isHttps && uri.Port == 443) || (isHttp && uri.Port == 80))
                    {
                        safeUri = uri;
                        return true;
                    }
                    denyReason = "Microsoft verification egress requires standard port 443 (HTTPS) or 80 (CRL).";
                    return false;
                }
            }

            // 3. Operator-Configured Active LLM Endpoint ONLY
            if (cfg == null)
            {
                denyReason = "Outbound connection blocked: destination '" + hostLower + "' is outside Microsoft and VirusTotal verification domains, and no LLM config is active.";
                return false;
            }

            if (string.Equals(cfg.ConnectionType, "Local", StringComparison.OrdinalIgnoreCase))
            {
                Uri cfgBase;
                if (!Uri.TryCreate(cfg.LocalBaseUrl ?? "", UriKind.Absolute, out cfgBase) || string.IsNullOrEmpty(cfgBase.Host))
                {
                    denyReason = "Configured Local LLM URL is invalid.";
                    return false;
                }

                string cfgHost = cfgBase.Host.Trim().Trim('[', ']').ToLowerInvariant();
                int expectedPort = cfg.LocalPort > 0 ? cfg.LocalPort : (cfgBase.IsDefaultPort ? 11434 : cfgBase.Port);
                if (!string.Equals(hostLower, cfgHost, StringComparison.OrdinalIgnoreCase) || uri.Port != expectedPort)
                {
                    denyReason = string.Format("Outbound egress sandbox blocked '{0}:{1}' (only configured Local LLM '{2}:{3}', Microsoft, and VirusTotal are permitted).",
                        hostLower, uri.Port, cfgHost, expectedPort);
                    return false;
                }

                if (isHttp && !IsLoopbackOrPrivateLanHost(cfgHost))
                {
                    denyReason = "Plaintext HTTP is permitted only for loopback (127.0.0.1/localhost) or private RFC1918 LAN LLM servers; use HTTPS for remote hosts.";
                    return false;
                }

                safeUri = uri;
                return true;
            }
            else
            {
                string allowedCloudHost = LlmSettingsConfig.GetOfficialCloudHost(cfg.CloudProvider);
                if (!isHttps || uri.Port != 443 || !string.Equals(hostLower, allowedCloudHost, StringComparison.OrdinalIgnoreCase))
                {
                    denyReason = string.Format("Outbound egress sandbox blocked '{0}://{1}:{2}' (only active provider '{3}:443', Microsoft, and VirusTotal are permitted).",
                        uri.Scheme, hostLower, uri.Port, allowedCloudHost);
                    return false;
                }
                safeUri = uri;
                return true;
            }
        }

        public static bool IsLoopbackOrPrivateLanHost(string host)
        {
            if (string.IsNullOrWhiteSpace(host)) return false;
            string h = host.Trim().Trim('[', ']').ToLowerInvariant();
            if (h == "localhost") return true;

            IPAddress ip;
            if (IPAddress.TryParse(h, out ip) && ip != null)
            {
                return IsLoopbackOrPrivateLanIp(ip);
            }

            // Allow local LAN / mDNS hostnames (e.g. ollama.local, llm-host.example) over HTTP ONLY when every resolved IP is strictly private/loopback
            try
            {
                IPAddress[] resolved = Dns.GetHostAddresses(h);
                if (resolved == null || resolved.Length == 0) return false;
                for (int i = 0; i < resolved.Length; i++)
                {
                    if (!IsLoopbackOrPrivateLanIp(resolved[i])) return false;
                }
                return true;
            }
            catch
            {
                return false;
            }
        }

        private static bool IsLoopbackOrPrivateLanIp(IPAddress ip)
        {
            if (ip == null) return false;
            ip = GeoIpDatabase.UnwrapIpv4Mapped(ip);
            if (IPAddress.IsLoopback(ip)) return true;

            if (ip.AddressFamily == AddressFamily.InterNetwork)
            {
                byte[] b = ip.GetAddressBytes();
                if (b[0] == 10) return true;
                if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return true;
                if (b[0] == 192 && b[1] == 168) return true;
                if (b[0] == 100 && b[1] >= 64 && b[1] <= 127) return true; // RFC 6598 CGNAT / Tailscale / WireGuard
                if (b[0] == 127) return true;
            }
            else if (ip.AddressFamily == AddressFamily.InterNetworkV6)
            {
                byte[] b6 = ip.GetAddressBytes();
                if ((b6[0] & 0xFE) == 0xFC) return true; // fc00::/7 ULA
                if (ip.IsIPv6LinkLocal) return true;
            }
            return false;
        }
    }

    /// <summary>
    /// Deterministic C# Safety Gate governing every action proposed by the LLM Director.
    /// Permanently prevents killing critical Windows/session/remote-access/Microsoft-verified processes,
    /// permanently prevents stopping core OS/firewall/RDP/SSH/WinSecurePC services,
    /// permanently prevents blocking loopback/LAN/LLM/Microsoft/VirusTotal endpoints,
    /// and enforces a zero-start policy (no process or service creation exists).
    /// </summary>
    public static class LlmActionSafetyGate
    {
        private static readonly HashSet<string> ProtectedProcessNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "system", "idle", "registry", "memcompression",
            "smss.exe", "csrss.exe", "wininit.exe", "services.exe", "lsass.exe", "lsaiso.exe", "lsm.exe",
            "svchost.exe", "fontdrvhost.exe", "dwm.exe", "winlogon.exe", "logonui.exe",
            "sihost.exe", "taskhostw.exe", "taskhost.exe", "explorer.exe", "ctfmon.exe",
            "spoolsv.exe", "conhost.exe", "wmiprvse.exe", "dllhost.exe",
            "sshd.exe", "rdpclip.exe", "mstsc.exe",
            "msmpeng.exe", "nissrv.exe", "securityhealthservice.exe", "securityhealthsystray.exe",
            "trustedinstaller.exe", "tiworker.exe", "wuauclt.exe",
            "winsecurepc.exe", "winsecurepc.service.exe", "winsecurepc.tests.exe",
            "ollama.exe", "ollama_llama_server.exe", "llama-server.exe", "lm studio.exe"
        };

        private static readonly HashSet<string> ProtectedServiceNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "WinSecurePCService",
            "RpcSs", "RpcEptMapper", "DcomLaunch", "LSM", "SamSs", "BrokerInfrastructure", "SystemEventsBroker",
            "LanmanWorkstation", "LanmanServer", "Dnscache", "Dhcp", "Nsi", "netprofm", "NlaSvc", "Wcmsvc",
            "BFE", "mpssvc", "WinDefend", "WdNisSvc", "MDCoreSvc", "SecurityHealthService", "wscsvc",
            "EventLog", "PlugPlay", "Power", "ProfSvc", "Schedule", "UserManager", "StateRepository",
            "TermService", "UmRdpService", "SessionEnv", "sshd", "ssh-agent",
            "Winmgmt", "CryptSvc", "KeyIso", "VaultSvc", "TrustedInstaller", "wuauserv", "BITS",
            "AudioSrv", "AudioEndpointBuilder", "WlanSvc", "dot3svc", "CoreMessagingRegistrar", "Appinfo"
        };

        public static bool CanTerminateProcess(
            int pid,
            string processName,
            string exePath,
            BinaryTrustVerdict binaryTrust,
            ProcessModuleIntegrityReport moduleReport,
            out string denyReason)
        {
            denyReason = null;
            if (pid <= 4)
            {
                denyReason = "Protected NT Kernel / System PID (" + pid + ").";
                return false;
            }

            try
            {
                if (pid == Process.GetCurrentProcess().Id)
                {
                    denyReason = "Cannot terminate active WinSecurePC process.";
                    return false;
                }
            }
            catch { }

            string leaf = !string.IsNullOrEmpty(exePath) ? Path.GetFileName(exePath) : "";
            if (string.IsNullOrEmpty(leaf)) leaf = (processName ?? "").Trim();
            int brk = leaf.IndexOf('[');
            if (brk > 0) leaf = leaf.Substring(0, brk).Trim();
            if (!string.IsNullOrEmpty(leaf) && !leaf.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            {
                leaf = leaf + ".exe";
            }

            if (ProtectedProcessNames.Contains(leaf))
            {
                denyReason = "Protected Windows / Session / Security host binary (" + leaf + ") cannot be killed by LLM.";
                return false;
            }

            if (binaryTrust != null &&
                binaryTrust.IsTrustedSignature &&
                binaryTrust.IsMicrosoftRootVerified &&
                !binaryTrust.IsSignatureForgedOrTampered)
            {
                bool hasBadInjectedModule = moduleReport != null &&
                    (moduleReport.ForgedOrTamperedCount > 0 || moduleReport.UserWritableModuleCount > 0);
                if (!hasBadInjectedModule)
                {
                    denyReason = "Verified genuine Microsoft-signed binary (" + binaryTrust.TrustBadge + ") with clean loaded modules.";
                    return false;
                }
            }

            return true;
        }

        public static bool CanStopService(
            string serviceName,
            BinaryTrustVerdict payloadOrExeTrust,
            out string denyReason)
        {
            denyReason = null;
            string clean = (serviceName ?? "").Trim();
            if (string.IsNullOrEmpty(clean))
            {
                denyReason = "Service name is empty.";
                return false;
            }

            if (ProtectedServiceNames.Contains(clean))
            {
                denyReason = "Protected Windows / Firewall / Remote-Access service '" + clean + "' cannot be stopped by LLM.";
                return false;
            }

            if (payloadOrExeTrust != null &&
                payloadOrExeTrust.IsTrustedSignature &&
                payloadOrExeTrust.IsMicrosoftRootVerified &&
                !payloadOrExeTrust.IsSignatureForgedOrTampered)
            {
                denyReason = "Service '" + clean + "' is backed by a verified genuine Microsoft Root binary (" + payloadOrExeTrust.TrustBadge + ").";
                return false;
            }

            return true;
        }

        public static string StripLlmDirectorPrefixes(string processLabel)
        {
            string s = (processLabel ?? "").Trim();
            while (s.StartsWith("LLM-Director:", StringComparison.OrdinalIgnoreCase) ||
                   s.StartsWith("LogicGate:", StringComparison.OrdinalIgnoreCase))
            {
                if (s.StartsWith("LLM-Director:", StringComparison.OrdinalIgnoreCase))
                    s = s.Substring("LLM-Director:".Length).Trim();
                else
                    s = s.Substring("LogicGate:".Length).Trim();
            }
            return s;
        }

        /// <summary>
        /// Verifies that a process is genuinely one of WinSecurePC's own binaries located inside the protected
        /// installation bin directory (preventing %TEMP%\WinSecurePC.Service.exe name-spoofing by malware).
        /// </summary>
        public static bool IsTrustedSelfWinSecurePcBinary(int pid, string processName, string binaryPath)
        {
            try
            {
                if (pid > 4 && pid == Process.GetCurrentProcess().Id) return true;
            }
            catch { }

            string cleanProc = StripLlmDirectorPrefixes(processName);
            int brk = cleanProc.IndexOf('[');
            if (brk > 0) cleanProc = cleanProc.Substring(0, brk).Trim();
            string leaf = !string.IsNullOrEmpty(binaryPath) ? Path.GetFileName(binaryPath) : cleanProc;
            if (string.IsNullOrEmpty(leaf)) return false;
            if (!leaf.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) leaf = leaf + ".exe";

            if (!string.Equals(leaf, "WinSecurePC.Service.exe", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(leaf, "WinSecurePC.exe", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(leaf, "WinSecurePC.Tests.exe", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(leaf, "Uninstall.exe", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            if (string.IsNullOrWhiteSpace(binaryPath)) return false;
            try
            {
                string normExeDir = Path.GetFullPath(Path.GetDirectoryName(BinaryTrustVerifier.NormalizeWin32FilePath(binaryPath)) ?? "").TrimEnd('\\', '/');
                string appBaseDir = Path.GetFullPath(AppDomain.CurrentDomain.BaseDirectory ?? "").TrimEnd('\\', '/');
                if (string.IsNullOrEmpty(normExeDir) || string.IsNullOrEmpty(appBaseDir)) return false;
                if (string.Equals(normExeDir, appBaseDir, StringComparison.OrdinalIgnoreCase)) return true;
                string binSub = Path.Combine(appBaseDir, "bin").TrimEnd('\\', '/');
                if (string.Equals(normExeDir, binSub, StringComparison.OrdinalIgnoreCase)) return true;
            }
            catch { }
            return false;
        }

        public static bool IsProtectedInfrastructureDomain(string rawDomain, LlmSettingsConfig cfg, out string matchedProtectedDomain)
        {
            matchedProtectedDomain = null;
            if (string.IsNullOrWhiteSpace(rawDomain)) return false;
            string domLow = rawDomain.Trim().TrimEnd('.').ToLowerInvariant();
            if (domLow.Length < 4 || domLow == "—") return false;

            if (CountryCatalog.IsEssentialNonAdGuardDomain(domLow) ||
                domLow == "twilio.com" || domLow.EndsWith(".twilio.com", StringComparison.Ordinal) ||
                domLow == "telnyx.com" || domLow.EndsWith(".telnyx.com", StringComparison.Ordinal) ||
                domLow == "smtp.gmail.com")
            {
                matchedProtectedDomain = domLow;
                return true;
            }

            if (cfg != null)
            {
                string activeLlmHost = string.Equals(cfg.ConnectionType, "Cloud", StringComparison.OrdinalIgnoreCase)
                    ? LlmSettingsConfig.GetOfficialCloudHost(cfg.CloudProvider)
                    : ExtractHostSafe(cfg.LocalBaseUrl);
                if (!string.IsNullOrEmpty(activeLlmHost) &&
                    (string.Equals(domLow, activeLlmHost, StringComparison.OrdinalIgnoreCase) ||
                     domLow.EndsWith("." + activeLlmHost.ToLowerInvariant(), StringComparison.Ordinal)))
                {
                    matchedProtectedDomain = activeLlmHost;
                    return true;
                }
            }
            return false;
        }

        public static bool CanBlockNetworkTarget(
            string ipOrDomain,
            LlmSettingsConfig cfg,
            HashSet<string> userAllowedOverrides,
            out string normalizedTarget,
            out string denyReason)
        {
            return CanBlockNetworkTarget(ipOrDomain, "", 0, "", "", cfg, userAllowedOverrides, out normalizedTarget, out denyReason);
        }

        public static bool CanBlockNetworkTarget(
            string ipOrPrimaryTarget,
            string associatedDomain,
            int actorPid,
            string actorProcessName,
            string actorBinaryPath,
            LlmSettingsConfig cfg,
            HashSet<string> userAllowedOverrides,
            out string normalizedTarget,
            out string denyReason)
        {
            normalizedTarget = null;
            denyReason = null;

            if (IsTrustedSelfWinSecurePcBinary(actorPid, actorProcessName, actorBinaryPath))
            {
                denyReason = "Self-protection guard: refusing autonomous LLM firewall block against verified WinSecurePC platform service/console.";
                return false;
            }

            string raw = !string.IsNullOrWhiteSpace(ipOrPrimaryTarget) ? ipOrPrimaryTarget.Trim() : (associatedDomain ?? "").Trim();
            if (string.IsNullOrEmpty(raw) || raw == "—")
            {
                denyReason = "Empty network target.";
                return false;
            }

            string kind;
            string norm;
            string parseErr;
            if (!NetworkRuleMatcher.ClassifyQuickBlockInput(raw, out kind, out norm, out parseErr))
            {
                denyReason = parseErr ?? "Invalid IP or domain target.";
                return false;
            }

            string cleanAssocDom = (associatedDomain ?? "").Trim().TrimEnd('.').ToLowerInvariant();
            if (userAllowedOverrides != null &&
                (userAllowedOverrides.Contains(norm) ||
                 (!string.IsNullOrEmpty(cleanAssocDom) && userAllowedOverrides.Contains(cleanAssocDom))))
            {
                denyReason = "Operator explicitly ALLOWED '" + (!string.IsNullOrEmpty(cleanAssocDom) ? cleanAssocDom : norm) + "' (User Override takes precedence over LLM).";
                return false;
            }

            // Always inspect BOTH associated domain AND primary domain so passing a raw IP (e.g. 172.217.112.4 for www.googleapis.com)
            // never bypasses essential infrastructure domain protection!
            string protectedHit;
            if (!string.IsNullOrEmpty(cleanAssocDom) && IsProtectedInfrastructureDomain(cleanAssocDom, cfg, out protectedHit))
            {
                denyReason = "Protected essential / verification / alert infrastructure domain (" + protectedHit + ") cannot be blocked autonomously by LLM.";
                return false;
            }

            // Never block private LAN, loopback, link-local, or CGNAT addresses via autonomous LLM sweeps
            IPAddress parsedIp;
            if (IPAddress.TryParse(norm, out parsedIp) && parsedIp != null)
            {
                parsedIp = GeoIpDatabase.UnwrapIpv4Mapped(parsedIp);
                if (InputSecurityGuard.IsLoopbackLinkLocalOrUnspecifiedIp(parsedIp) ||
                    LlmOutboundEgressGuard.IsLoopbackOrPrivateLanHost(parsedIp.ToString()))
                {
                    denyReason = "Anti-lockout guard: refusing autonomous LLM block on local/LAN address " + norm + ".";
                    return false;
                }
            }
            else
            {
                if (IsProtectedInfrastructureDomain(norm, cfg, out protectedHit))
                {
                    denyReason = "Protected essential / verification / alert infrastructure domain (" + protectedHit + ") cannot be blocked autonomously by LLM.";
                    return false;
                }
            }

            normalizedTarget = norm;
            return true;
        }

        private static string ExtractHostSafe(string url)
        {
            Uri u;
            if (!string.IsNullOrEmpty(url) && Uri.TryCreate(url, UriKind.Absolute, out u))
            {
                return u.Host;
            }
            return "";
        }
    }

    /// <summary>
    /// Multi-Agent Defensive Forensics LLM Engine:
    /// - Director Agent + 4 Specialist Sub-Agents (Web Traffic, Services & Processes, Binary Catalog/Signature/VT, Local IP & Ports)
    /// - Start / Stop / Auto periodic execution state machine (strictly inactive & UI-hidden when ActivateLlm == false)
    /// - Post-Quantum Vault (data/llm-config.pqc.json) + DPAPI secret storage
    /// - Full user Allow / Block / Ignore / Unignore override ledger and Forensic Discovery Map generator.
    /// </summary>
    public sealed class LlmDefenseEngine : IDisposable
    {
        private const string PqcArtifactName = "llm-config";
        private const uint SC_MANAGER_CONNECT = 0x0001;
        private const uint SERVICE_STOP = 0x0020;
        private const uint SERVICE_QUERY_STATUS = 0x0004;
        private const uint SERVICE_CONTROL_STOP = 0x00000001;

        [StructLayout(LayoutKind.Sequential)]
        private struct SERVICE_STATUS
        {
            public uint dwServiceType;
            public uint dwCurrentState;
            public uint dwControlsAccepted;
            public uint dwWin32ExitCode;
            public uint dwServiceSpecificExitCode;
            public uint dwCheckPoint;
            public uint dwWaitHint;
        }

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern IntPtr OpenSCManager(string machineName, string databaseName, uint dwAccess);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern IntPtr OpenService(IntPtr hSCManager, string lpServiceName, uint dwDesiredAccess);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool ControlService(IntPtr hService, uint dwControl, out SERVICE_STATUS lpServiceStatus);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool CloseServiceHandle(IntPtr hSCObject);

        private sealed class PersistedLlmStateFile
        {
            public string ExecutiveSummary { get; set; }
            public string LastSweepUtcIso { get; set; }
            public List<LlmAgentStatusCard> Agents { get; set; }
            public List<LlmDecisionRecord> Decisions { get; set; }
            public List<LlmBinaryVerificationRow> BinaryAudits { get; set; }
            public List<LlmIgnoreEntry> IgnoredRules { get; set; }
            public List<LlmDiscoveryMapEntry> DiscoveryMaps { get; set; }
            public List<string> UserAllowedTargets { get; set; }
        }

        private sealed class SubAgentParsedFinding
        {
            public string Severity;
            public string Category;
            public string Decision;
            public string ProcessName;
            public int Pid;
            public string ServiceName;
            public string BinaryPath;
            public string TargetIp;
            public string TargetDomain;
            public int TargetPort;
            public string Evidence;
        }

        /// <summary>
        /// Optional test transport hook allowing deterministic unit tests to validate the full
        /// Director + 4 Sub-Agent pipeline offline without opening external sockets.
        /// Signature: Func(url, requestBodyJson, settings) -> rawResponseJson
        /// </summary>
        public static Func<string, string, LlmSettingsConfig, string> TestTransportOverride { get; set; }

        /// <summary>
        /// Optional live snapshot delegate used during rolling-upgrade fallback before an elevated service restart.
        /// </summary>
        public Func<TelemetrySnapshot> ExternalSnapshotProvider { get; set; }

        private static readonly byte[] LocalDpapiEntropy = Encoding.ASCII.GetBytes("WinSecurePC.LlmVault.v1.6");

        private readonly string _baseDir;
        private readonly string _dataDir;
        private readonly ConnectionTrackerEngine _engine;
        private readonly PqcVaultEngine _pqcVault;
        private readonly EventLogStore _logStore;
        private readonly EmbeddedLlamaRuntime _embeddedLlama;
        private readonly ManagedSshTunnelRuntime _sshTunnel;
        private readonly BlueTeamLogicGateEngine _logicGates;
        private readonly OfficialGgufModelProvisioner _modelProvisioner;
        private readonly object _sync = new object();

        private LlmSettingsConfig _settings;
        private string _operatingMode = "Stopped"; // "Stopped", "ManualSweep", "Auto"
        private int _sweepInFlight;
        private int _cancelGen = 1;
        private int _activeSweepGen;
        private bool _activeSweepIsTargeted;
        private string _activeAgentName = "Idle";
        private string _statusHeadline = "LLM Defense Disabled";
        private string _executiveSummary = "Toggle 'Activate LLM' ON in Settings to enable Always-Ready automatic multi-agent defensive analysis and on-demand forensic discovery maps.";
        private string _lastErrorDetail = "";
        private string _lastSweepUtcIso = "";
        private DateTime _nextAutoSweepUtc = DateTime.MinValue;
        private Timer _autoTimer;
        private Timer _logicGatesAlwaysOnTimer;
        private int _logicGatesEvalInFlight;
        private volatile bool _disposing;

        // Live Context Window & Engine Reachability State for WARMACHINE Bottom Telemetry Banner
        private int _lastPromptTokens;
        private int _lastCompletionTokens;
        private int _activeContextUsedTokens;
        private int _completedQueriesCount;
        private DateTime _lastLocalReachabilityProbeUtc = DateTime.MinValue;
        private bool _cachedLocalSocketReachable;
        private string _cachedLocalProbeKey = "";
        private string _lastAutoSweepOfflineSignature = "";

        private readonly List<LlmAgentStatusCard> _agents = new List<LlmAgentStatusCard>();
        private readonly List<LlmDecisionRecord> _decisions = new List<LlmDecisionRecord>();
        private readonly List<LlmBinaryVerificationRow> _binaryAudits = new List<LlmBinaryVerificationRow>();
        private readonly List<LlmIgnoreEntry> _ignoredRules = new List<LlmIgnoreEntry>();
        private readonly List<LlmDiscoveryMapEntry> _discoveryMaps = new List<LlmDiscoveryMapEntry>();
        private readonly HashSet<string> _userAllowedTargets = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        public LlmDefenseEngine(string baseDir, ConnectionTrackerEngine engine, PqcVaultEngine pqcVault, EventLogStore logStore)
        {
            _baseDir = string.IsNullOrEmpty(baseDir) ? AppDomain.CurrentDomain.BaseDirectory : baseDir;
            _dataDir = Path.Combine(_baseDir, "data");
            _engine = engine;
            _pqcVault = pqcVault;
            _logStore = logStore;
            _embeddedLlama = new EmbeddedLlamaRuntime(_dataDir, _pqcVault, _logStore);
            _sshTunnel = new ManagedSshTunnelRuntime(_logStore);
            _logicGates = new BlueTeamLogicGateEngine();
            _modelProvisioner = new OfficialGgufModelProvisioner(_dataDir, _pqcVault, _logStore);
            _modelProvisioner.SetLlmSweepActiveProbe(delegate
            {
                return Interlocked.CompareExchange(ref _sweepInFlight, 0, 0) > 0;
            });

            InitializeDefaultAgentCardsLocked();
            _settings = LoadSettingsEncrypted();
            LoadPersistedState();

            bool autoResumeOnBoot = false;
            int autoMins = 5;
            lock (_sync)
            {
                if (_settings.ActivateLlm)
                {
                    _operatingMode = "Auto";
                    _settings.PreferredOperatingMode = "Auto";
                    autoMins = _settings.AutoIntervalMinutes;
                    _nextAutoSweepUtc = DateTime.UtcNow.AddSeconds(12);
                    autoResumeOnBoot = true;
                }
                UpdateStatusHeadlineLocked();
            }

            // Launch managed SSH tunnel & pre-warm active LLM endpoint asynchronously so service startup never blocks
            LlmSettingsConfig bootCfg = _settings;
            ThreadPool.QueueUserWorkItem(delegate
            {
                try { _sshTunnel.SyncConfiguration(bootCfg); } catch { }
            });
            if (autoResumeOnBoot)
            {
                WarmLlmEndpointAsync(bootCfg);
                RearmAutoTimerWithInitialDelay(autoMins, 12000);
                LogAppEvent("llm-mode", "Always-Ready LLM Defense active on startup (Auto interval " + autoMins + " min).");
            }

            // Always-on 0 MB VRAM 5-Layer CPU Blue-Team Logic Gate sweep + Calm Idle Daily-Ops Baseline Monitor (every 10s)
            if (_engine != null)
            {
                _logicGatesAlwaysOnTimer = new Timer(delegate
                {
                    if (_disposing) return;
                    if (Interlocked.CompareExchange(ref _logicGatesEvalInFlight, 1, 0) != 0) return;
                    try
                    {
                        bool busyWithBurst = (Volatile.Read(ref _sweepInFlight) != 0) ||
                                             _modelProvisioner.IsBusy ||
                                             _embeddedLlama.IsInstalling;
                        _modelProvisioner.RecordCalmIdleDailyOpsSample(busyWithBurst);
                        EvaluateLogicGatesNow();
                    }
                    catch { }
                    finally
                    {
                        Interlocked.Exchange(ref _logicGatesEvalInFlight, 0);
                    }
                }, null, 3500, 10000);
            }
        }

        private void WarmLlmEndpointAsync(LlmSettingsConfig cfg)
        {
            if (cfg == null || !cfg.ActivateLlm || _disposing) return;
            if (_engine == null && TestTransportOverride != null) return;

            ThreadPool.QueueUserWorkItem(delegate
            {
                if (_disposing) return;
                try
                {
                    if (string.Equals(cfg.ConnectionType, "Embedded", StringComparison.OrdinalIgnoreCase))
                    {
                        if (_embeddedLlama != null &&
                            !string.IsNullOrWhiteSpace(cfg.EmbeddedGgufModelPath) &&
                            File.Exists(cfg.EmbeddedGgufModelPath) &&
                            !string.IsNullOrEmpty(_embeddedLlama.ResolveLlamaServerBinary(cfg.EmbeddedLlamaServerExePath)))
                        {
                            int boundPort;
                            string warmErr;
                            Action<string> regWfp = _engine != null
                                ? new Action<string>(_engine.RegisterSandboxedLlamaExeForWfpAirGap)
                                : null;
                            _embeddedLlama.EnsureStarted(
                                cfg.EmbeddedLlamaServerExePath,
                                cfg.EmbeddedGgufModelPath,
                                cfg.EmbeddedGpuLayers,
                                cfg.EmbeddedContextSize,
                                !cfg.OverrideHardwareAndAdvisoryGate,
                                regWfp,
                                out boundPort,
                                out warmErr);
                        }
                    }
                    else if (string.Equals(cfg.ConnectionType, "Local", StringComparison.OrdinalIgnoreCase))
                    {
                        if (cfg.EnableManagedSshTunnel && _sshTunnel != null)
                        {
                            string tunnelErr;
                            _sshTunnel.EnsureTunnelHealthy(cfg, out tunnelErr);
                        }
                        ProbeLocalEndpointReachableCached(cfg);
                    }
                }
                catch { }
            });
        }

        private void InitializeDefaultAgentCardsLocked()
        {
            _agents.Clear();
            _agents.Add(new LlmAgentStatusCard
            {
                AgentId = "director",
                AgentName = "1. Defensive Forensics Director",
                Specialty = "Orchestrates sub-agents, cross-verifies OS proofs, gates actions & compiles Discovery Maps",
                State = "Idle",
                ThreatLevel = "UNRATED",
                SummaryText = "Always-ready when Activate LLM is ON — runs scheduled sweeps and immediate on-demand investigations."
            });
            _agents.Add(new LlmAgentStatusCard
            {
                AgentId = "sub_web",
                AgentName = "2. Web & External Traffic Agent",
                Specialty = "Outbound/inbound web sockets, DNS/TLS anomalies, Non-FVEY flows & C2 beaconing",
                State = "Idle",
                ThreatLevel = "UNRATED",
                SummaryText = "Ready to inspect live & blocked external endpoints."
            });
            _agents.Add(new LlmAgentStatusCard
            {
                AgentId = "sub_proc",
                AgentName = "3. Services & Processes Agent",
                Specialty = "Windows SCM services, PID/PPID lineage, start triggers & persistence keys",
                State = "Idle",
                ThreatLevel = "UNRATED",
                SummaryText = "Ready to audit running services and process ancestry."
            });
            _agents.Add(new LlmAgentStatusCard
            {
                AgentId = "sub_binary",
                AgentName = "4. Binary Hash & Signature Agent",
                Specialty = "Microsoft .cat SHA-256 hash check, anti-cloning Root CA check, DLLs & VirusTotal",
                State = "Idle",
                ThreatLevel = "UNRATED",
                SummaryText = "Ready to verify binary catalog hashes, Authenticode roots, and VirusTotal."
            });
            _agents.Add(new LlmAgentStatusCard
            {
                AgentId = "sub_lan",
                AgentName = "5. Local IP & Port Traffic Agent",
                Specialty = "Local LAN/Virtual-Switch ARP peers, listening TCP/UDP ports & lateral movement",
                State = "Idle",
                ThreatLevel = "UNRATED",
                SummaryText = "Ready to audit local network peers and listening sockets."
            });
        }

        public LlmStatusSummaryInfo GetStatusSummary()
        {
            lock (_sync)
            {
                return BuildStatusSummaryLocked();
            }
        }

        private LlmStatusSummaryInfo BuildStatusSummaryLocked()
        {
            int suspCnt = 0;
            int blkCnt = 0;
            int allowCnt = 0;
            int igCnt = _ignoredRules.Count;

            for (int i = 0; i < _decisions.Count; i++)
            {
                LlmDecisionRecord d = _decisions[i];
                if (d == null) continue;
                if (d.IsIgnored) continue;
                if (d.Decision == "SUSPICIOUS") suspCnt++;
                else if (d.Decision == "BLOCKED" || d.Decision == "USER_BLOCKED" || d.Decision == "PROCESS_KILLED" || d.Decision == "SERVICE_STOPPED") blkCnt++;
                else if (d.Decision == "ALLOWED" || d.Decision == "USER_ALLOWED") allowCnt++;
            }

            int nextSec = 0;
            if (_operatingMode == "Auto" && _nextAutoSweepUtc > DateTime.UtcNow)
            {
                nextSec = Math.Max(1, (int)Math.Round((_nextAutoSweepUtc - DateTime.UtcNow).TotalSeconds));
            }

            string provDisp = string.Equals(_settings.ConnectionType, "Cloud", StringComparison.OrdinalIgnoreCase)
                ? _settings.CloudProvider
                : (string.Equals(_settings.ConnectionType, "Embedded", StringComparison.OrdinalIgnoreCase)
                    ? "Sandboxed llama.cpp"
                    : (_settings.LocalBaseUrl + ":" + _settings.LocalPort));
            string modDisp = string.Equals(_settings.ConnectionType, "Cloud", StringComparison.OrdinalIgnoreCase)
                ? _settings.CloudModelName
                : (string.Equals(_settings.ConnectionType, "Embedded", StringComparison.OrdinalIgnoreCase)
                    ? (!string.IsNullOrEmpty(_settings.EmbeddedGgufModelPath) ? Path.GetFileName(_settings.EmbeddedGgufModelPath) : "local.gguf")
                    : _settings.LocalModelName);

            return new LlmStatusSummaryInfo
            {
                ActivateLlm = _settings.ActivateLlm,
                OperatingMode = _settings.ActivateLlm ? _operatingMode : "Stopped",
                SweepInProgress = IsActiveUncancelledSweepRunning(),
                ActiveAgentName = _activeAgentName,
                AutoIntervalMinutes = _settings.AutoIntervalMinutes,
                NextAutoSweepSeconds = nextSec,
                ProviderDisplay = provDisp,
                ModelDisplay = modDisp,
                SuspiciousActiveCount = suspCnt,
                BlockedByLlmCount = blkCnt,
                AllowedByLlmCount = allowCnt,
                IgnoredDecisionsCount = igCnt,
                LastSweepUtcIso = _lastSweepUtcIso,
                StatusHeadline = _statusHeadline
            };
        }

        public LlmOverviewReport GetOverviewReport()
        {
            lock (_sync)
            {
                LlmOverviewReport rep = new LlmOverviewReport
                {
                    Settings = _settings.ToSafeClientCopy(),
                    Status = BuildStatusSummaryLocked(),
                    ExecutiveSummary = _executiveSummary,
                    LastErrorDetail = _lastErrorDetail,
                    LogicGateReport = _logicGates != null ? _logicGates.GetLatestReport() : new LogicGateSweepReport(),
                    ModelProvisionStatus = _modelProvisioner != null ? _modelProvisioner.GetStatus(false) : new OfficialGgufProvisionStatus()
                };

                for (int i = 0; i < _agents.Count; i++)
                {
                    LlmAgentStatusCard a = _agents[i];
                    rep.Agents.Add(new LlmAgentStatusCard
                    {
                        AgentId = a.AgentId,
                        AgentName = a.AgentName,
                        Specialty = a.Specialty,
                        State = a.State,
                        ThreatLevel = a.ThreatLevel,
                        FindingsCount = a.FindingsCount,
                        DurationMs = a.DurationMs,
                        LastUpdatedUtcIso = a.LastUpdatedUtcIso,
                        SummaryText = a.SummaryText
                    });
                }

                for (int i = 0; i < _decisions.Count; i++)
                {
                    rep.Decisions.Add(_decisions[i]);
                }
                for (int i = 0; i < _binaryAudits.Count; i++)
                {
                    rep.BinaryAudits.Add(_binaryAudits[i]);
                }
                for (int i = 0; i < _ignoredRules.Count; i++)
                {
                    rep.IgnoredRules.Add(_ignoredRules[i]);
                }
                for (int i = 0; i < _discoveryMaps.Count; i++)
                {
                    rep.DiscoveryMaps.Add(_discoveryMaps[i]);
                }
                return rep;
            }
        }

        public bool SaveSettings(LlmSettingsConfig incoming, out string statusMessage)
        {
            if (incoming == null)
            {
                statusMessage = "Invalid LLM settings payload.";
                return false;
            }

            bool stopRequired = false;
            bool restartAutoTimer = false;
            int autoMins = 5;

            lock (_sync)
            {
                LlmSettingsConfig merged = new LlmSettingsConfig
                {
                    ActivateLlm = incoming.ActivateLlm,
                    ConnectionType = incoming.ConnectionType,
                    EmbeddedGgufModelPath = incoming.EmbeddedGgufModelPath,
                    EmbeddedLlamaServerExePath = incoming.EmbeddedLlamaServerExePath,
                    EmbeddedGpuLayers = incoming.EmbeddedGpuLayers,
                    EmbeddedContextSize = incoming.EmbeddedContextSize,
                    AutoDownload3B4BGguf = incoming.AutoDownload3B4BGguf,
                    AutoDownload8B9BGguf = incoming.AutoDownload8B9BGguf,
                    OverrideHardwareAndAdvisoryGate = incoming.OverrideHardwareAndAdvisoryGate,
                    EnableBlueTeamLogicGates = incoming.EnableBlueTeamLogicGates,
                    LogicGateAutoContainHighConfidence = incoming.LogicGateAutoContainHighConfidence,
                    LogicGateSmart8020EscalationOnly = incoming.LogicGateSmart8020EscalationOnly,
                    LocalBaseUrl = incoming.LocalBaseUrl,
                    LocalPort = incoming.LocalPort,
                    LocalModelName = incoming.LocalModelName,
                    LocalAuthToken = (incoming.LocalAuthToken == LlmSettingsConfig.SecretKeepPlaceholder)
                        ? _settings.LocalAuthToken
                        : (incoming.LocalAuthToken ?? ""),
                    PinnedTlsCertThumbprint = incoming.PinnedTlsCertThumbprint,
                    EnableManagedSshTunnel = incoming.EnableManagedSshTunnel,
                    SshTunnelHost = incoming.SshTunnelHost,
                    SshTunnelPort = incoming.SshTunnelPort,
                    SshTunnelUser = incoming.SshTunnelUser,
                    SshTunnelKeyPath = incoming.SshTunnelKeyPath,
                    SshTunnelRemoteTargetHost = incoming.SshTunnelRemoteTargetHost,
                    SshTunnelRemoteTargetPort = incoming.SshTunnelRemoteTargetPort,
                    CloudProvider = incoming.CloudProvider,
                    CloudModelName = incoming.CloudModelName,
                    CloudApiKey = (incoming.CloudApiKey == LlmSettingsConfig.SecretKeepPlaceholder)
                        ? _settings.CloudApiKey
                        : (incoming.CloudApiKey ?? ""),
                    PreferredOperatingMode = incoming.ActivateLlm ? "Auto" : "Stopped",
                    AutoIntervalMinutes = incoming.AutoIntervalMinutes,
                    RequestTimeoutSeconds = incoming.RequestTimeoutSeconds,
                    AutoBlockMaliciousTraffic = incoming.AutoBlockMaliciousTraffic,
                    AutoStopKillMaliciousProcesses = incoming.AutoStopKillMaliciousProcesses,
                    EnableVirusTotalVerification = incoming.EnableVirusTotalVerification,
                    EnableVirusTotalAutoUpload = incoming.EnableVirusTotalAutoUpload,
                    VirusTotalApiKey = (incoming.VirusTotalApiKey == LlmSettingsConfig.SecretKeepPlaceholder)
                        ? _settings.VirusTotalApiKey
                        : (incoming.VirusTotalApiKey ?? ""),
                    EnableMicrosoftCatalogHashChecks = incoming.EnableMicrosoftCatalogHashChecks
                };
                merged.ClampAndSanitize();
                _settings = merged;

                if (!string.IsNullOrEmpty(merged.VirusTotalApiKey))
                {
                    VirusTotalClient.SaveApiKey(merged.VirusTotalApiKey);
                }

                if (!_settings.ActivateLlm)
                {
                    stopRequired = true;
                }
                else
                {
                    _operatingMode = "Auto";
                    _settings.PreferredOperatingMode = "Auto";
                    restartAutoTimer = true;
                    autoMins = _settings.AutoIntervalMinutes;
                    _nextAutoSweepUtc = DateTime.UtcNow.AddSeconds(8);
                }

                UpdateStatusHeadlineLocked();
                PersistSettingsEncrypted(_settings);
            }

            if (stopRequired)
            {
                if (_sshTunnel != null) _sshTunnel.SyncConfiguration(_settings);
                SetOperatingMode("Stop", out statusMessage);
                statusMessage = "LLM Defense deactivated — LLM page hidden until Activate LLM is enabled.";
                return true;
            }

            if (_sshTunnel != null)
            {
                LlmSettingsConfig tunnelCfg = _settings;
                ThreadPool.QueueUserWorkItem(delegate
                {
                    try { _sshTunnel.SyncConfiguration(tunnelCfg); } catch { }
                });
            }

            WarmLlmEndpointAsync(_settings);

            if (restartAutoTimer)
            {
                RearmAutoTimerWithInitialDelay(autoMins, 8000);
            }

            // If operator checked Auto-Download & Malware-Scan for Official 3B-4B and/or 8B-9B GGUF, trigger verified provisioning automatically!
            string autoDlNote = "";
            if (_modelProvisioner != null && (_settings.AutoDownload3B4BGguf || _settings.AutoDownload8B9BGguf))
            {
                OfficialGgufProvisionStatus pSt = _modelProvisioner.GetStatus(false);
                bool need4B = _settings.AutoDownload3B4BGguf && !pSt.Model3B4BInstalled;
                bool need8B = _settings.AutoDownload8B9BGguf && !pSt.Model8B9BInstalled;
                if (need4B || need8B)
                {
                    string dlMsg;
                    BeginProvisionOfficialGgufModels(need4B, need8B, _settings.OverrideHardwareAndAdvisoryGate, out dlMsg);
                    autoDlNote = " · " + dlMsg;
                }
                else if (string.IsNullOrWhiteSpace(_settings.EmbeddedGgufModelPath))
                {
                    string readyModel = (_settings.AutoDownload8B9BGguf && pSt.Model8B9BInstalled)
                        ? pSt.Model8B9BPath
                        : pSt.Model3B4BPath;
                    if (!string.IsNullOrEmpty(readyModel))
                    {
                        lock (_sync)
                        {
                            _settings.EmbeddedGgufModelPath = readyModel;
                            PersistSettingsEncrypted(_settings);
                        }
                    }
                }
            }

            lock (_sync)
            {
                _lastAutoSweepOfflineSignature = "";
            }
            LogAppEvent("llm-settings", string.Format("Saved LLM Defense settings (Active={0}, Mode={1}, AutoEvery={2}m, LogicGates={3})",
                _settings.ActivateLlm, _settings.ConnectionType, _settings.AutoIntervalMinutes, _settings.EnableBlueTeamLogicGates));

            string modeLabel = string.Equals(_settings.ConnectionType, "Cloud", StringComparison.OrdinalIgnoreCase)
                ? (_settings.CloudProvider + " / " + _settings.CloudModelName)
                : (string.Equals(_settings.ConnectionType, "Embedded", StringComparison.OrdinalIgnoreCase)
                    ? ("Embedded Non-Admin Sandboxed llama.cpp / " + (!string.IsNullOrEmpty(_settings.EmbeddedGgufModelPath) ? Path.GetFileName(_settings.EmbeddedGgufModelPath) : "local.gguf"))
                    : (_settings.LocalBaseUrl + ":" + _settings.LocalPort + " / " + _settings.LocalModelName));

            statusMessage = (_settings.ActivateLlm
                ? string.Format("LLM Settings saved & Always-Ready Defense active ({0} · Auto interval {1}m).",
                    modeLabel,
                    _settings.AutoIntervalMinutes)
                : "LLM Settings saved (5-Layer CPU Logic Gates=" + (_settings.EnableBlueTeamLogicGates ? "ON" : "OFF") + " · LLM page hidden while Activate LLM is OFF).") + autoDlNote;
            return true;
        }

        public bool BeginAutoInstallEmbeddedLlama(string preferredBackend, out string statusMessage)
        {
            if (_embeddedLlama == null)
            {
                statusMessage = "Embedded llama.cpp sandbox runtime is unavailable.";
                return false;
            }
            Action<string> regWfp = _engine != null
                ? new Action<string>(_engine.RegisterSandboxedLlamaExeForWfpAirGap)
                : null;
            Action<string> onInstalled = delegate(string installedExePath)
            {
                lock (_sync)
                {
                    if (string.IsNullOrWhiteSpace(_settings.EmbeddedLlamaServerExePath) ||
                        !File.Exists(_settings.EmbeddedLlamaServerExePath))
                    {
                        _settings.EmbeddedLlamaServerExePath = installedExePath;
                        PersistSettingsEncrypted(_settings);
                    }
                }
            };
            return _embeddedLlama.BeginProvisionOfficialLlamaServerAsync(preferredBackend, regWfp, onInstalled, out statusMessage);
        }

        public bool TestConnection(LlmSettingsConfig candidateOptional, out string resultMessage)
        {
            LlmSettingsConfig cfg;
            lock (_sync)
            {
                if (candidateOptional != null)
                {
                    LlmSettingsConfig normalizedCandidate = new LlmSettingsConfig
                    {
                        ConnectionType = candidateOptional.ConnectionType,
                        EmbeddedGgufModelPath = candidateOptional.EmbeddedGgufModelPath,
                        EmbeddedLlamaServerExePath = candidateOptional.EmbeddedLlamaServerExePath,
                        EmbeddedGpuLayers = candidateOptional.EmbeddedGpuLayers,
                        EmbeddedContextSize = candidateOptional.EmbeddedContextSize,
                        LocalBaseUrl = candidateOptional.LocalBaseUrl,
                        LocalPort = candidateOptional.LocalPort,
                        LocalModelName = candidateOptional.LocalModelName,
                        PinnedTlsCertThumbprint = candidateOptional.PinnedTlsCertThumbprint,
                        EnableManagedSshTunnel = candidateOptional.EnableManagedSshTunnel,
                        SshTunnelHost = candidateOptional.SshTunnelHost,
                        SshTunnelPort = candidateOptional.SshTunnelPort,
                        SshTunnelUser = candidateOptional.SshTunnelUser,
                        SshTunnelKeyPath = candidateOptional.SshTunnelKeyPath,
                        SshTunnelRemoteTargetHost = candidateOptional.SshTunnelRemoteTargetHost,
                        SshTunnelRemoteTargetPort = candidateOptional.SshTunnelRemoteTargetPort,
                        CloudProvider = candidateOptional.CloudProvider,
                        CloudModelName = candidateOptional.CloudModelName,
                        RequestTimeoutSeconds = Math.Min(90, Math.Max(15, candidateOptional.RequestTimeoutSeconds))
                    };
                    normalizedCandidate.ClampAndSanitize();

                    bool sameLocalEndpoint = string.Equals(normalizedCandidate.LocalBaseUrl, _settings.LocalBaseUrl, StringComparison.OrdinalIgnoreCase) &&
                                             normalizedCandidate.LocalPort == _settings.LocalPort;
                    bool sameCloudProvider = string.Equals(normalizedCandidate.CloudProvider, _settings.CloudProvider, StringComparison.OrdinalIgnoreCase);

                    cfg = new LlmSettingsConfig
                    {
                        ActivateLlm = true,
                        ConnectionType = normalizedCandidate.ConnectionType,
                        EmbeddedGgufModelPath = normalizedCandidate.EmbeddedGgufModelPath,
                        EmbeddedLlamaServerExePath = normalizedCandidate.EmbeddedLlamaServerExePath,
                        EmbeddedGpuLayers = normalizedCandidate.EmbeddedGpuLayers,
                        EmbeddedContextSize = normalizedCandidate.EmbeddedContextSize,
                        LocalBaseUrl = normalizedCandidate.LocalBaseUrl,
                        LocalPort = normalizedCandidate.LocalPort,
                        LocalModelName = normalizedCandidate.LocalModelName,
                        LocalAuthToken = (candidateOptional.LocalAuthToken == LlmSettingsConfig.SecretKeepPlaceholder)
                            ? (sameLocalEndpoint ? _settings.LocalAuthToken : "")
                            : candidateOptional.LocalAuthToken,
                        PinnedTlsCertThumbprint = normalizedCandidate.PinnedTlsCertThumbprint,
                        EnableManagedSshTunnel = normalizedCandidate.EnableManagedSshTunnel,
                        SshTunnelHost = normalizedCandidate.SshTunnelHost,
                        SshTunnelPort = normalizedCandidate.SshTunnelPort,
                        SshTunnelUser = normalizedCandidate.SshTunnelUser,
                        SshTunnelKeyPath = normalizedCandidate.SshTunnelKeyPath,
                        SshTunnelRemoteTargetHost = normalizedCandidate.SshTunnelRemoteTargetHost,
                        SshTunnelRemoteTargetPort = normalizedCandidate.SshTunnelRemoteTargetPort,
                        CloudProvider = normalizedCandidate.CloudProvider,
                        CloudModelName = normalizedCandidate.CloudModelName,
                        CloudApiKey = (candidateOptional.CloudApiKey == LlmSettingsConfig.SecretKeepPlaceholder)
                            ? (sameCloudProvider ? _settings.CloudApiKey : "")
                            : candidateOptional.CloudApiKey,
                        RequestTimeoutSeconds = normalizedCandidate.RequestTimeoutSeconds
                    };
                    cfg.ClampAndSanitize();
                }
                else
                {
                    cfg = _settings;
                }
            }

            if (string.Equals(cfg.ConnectionType, "Embedded", StringComparison.OrdinalIgnoreCase) &&
                _embeddedLlama != null &&
                string.IsNullOrEmpty(_embeddedLlama.ResolveLlamaServerBinary(cfg.EmbeddedLlamaServerExePath)))
            {
                string autoMsg;
                BeginAutoInstallEmbeddedLlama(cfg.EmbeddedGpuLayers == 0 ? "cpu" : "auto", out autoMsg);
                resultMessage = autoMsg + " Watch the install progress badge below (~10s), then click Test again.";
                return false;
            }

            Stopwatch sw = Stopwatch.StartNew();
            string reply;
            string err;
            bool ok = TryInvokeLlmChat(
                cfg,
                "You are WinSecurePC's Defensive Forensics Director connectivity check. Reply strictly with JSON: {\"status\":\"READY\"}",
                "Connectivity check ping.",
                192,
                out reply,
                out err);
            sw.Stop();

            string targetLabel = string.Equals(cfg.ConnectionType, "Cloud", StringComparison.OrdinalIgnoreCase)
                ? (cfg.CloudProvider + " · " + cfg.CloudModelName)
                : (string.Equals(cfg.ConnectionType, "Embedded", StringComparison.OrdinalIgnoreCase)
                    ? ("Sandboxed llama.cpp · " + Path.GetFileName(cfg.EmbeddedGgufModelPath ?? "model.gguf"))
                    : (cfg.LocalBaseUrl + ":" + cfg.LocalPort + " · " + cfg.LocalModelName));

            // When Activate LLM is OFF (one-shot test in Settings before enabling), unload test sandbox immediately so idle footprint stays zero;
            // when Activate LLM is ON, keep Embedded llama-server warm so Always-Ready queries respond instantaneously.
            bool unloadAfterOneShotTest = false;
            lock (_sync)
            {
                unloadAfterOneShotTest = (!_settings.ActivateLlm && _sweepInFlight == 0);
            }
            if (unloadAfterOneShotTest && _embeddedLlama != null &&
                string.Equals(cfg.ConnectionType, "Embedded", StringComparison.OrdinalIgnoreCase))
            {
                _embeddedLlama.StopAndUnloadVram();
            }

            if (!ok)
            {
                string detail = err ?? "No response from endpoint.";
                resultMessage = "LLM Connection Failed: " + detail;
                LogAppEvent("ERROR", "llm-connect", string.Format(
                    "Test Connection FAILED -> {0} ({1} ms): {2}",
                    targetLabel,
                    sw.ElapsedMilliseconds,
                    detail));
                lock (_sync)
                {
                    _lastErrorDetail = detail;
                    UpdateStatusHeadlineLocked();
                }
                return false;
            }

            resultMessage = string.Format("LLM Connection Verified ({0}) in {1} ms — Director & Sub-Agents Ready.", targetLabel, sw.ElapsedMilliseconds);
            LogAppEvent("INFO", "llm-connect", string.Format(
                "Test Connection VERIFIED -> {0} ({1} ms)",
                targetLabel,
                sw.ElapsedMilliseconds));
            lock (_sync)
            {
                _lastErrorDetail = "";
                UpdateStatusHeadlineLocked();
            }
            return true;
        }

        public bool SetOperatingMode(string requestedAction, out string statusMessage)
        {
            string act = (requestedAction ?? "").Trim();

            // ToggleAuto: turns Auto OFF if currently Auto, else turns Auto ON
            if (string.Equals(act, "ToggleAuto", StringComparison.OrdinalIgnoreCase))
            {
                bool currentlyAuto;
                lock (_sync)
                {
                    currentlyAuto = string.Equals(_operatingMode, "Auto", StringComparison.OrdinalIgnoreCase);
                }
                act = currentlyAuto ? "Stop" : "Auto";
            }

            // CancelSweep: aborts the currently running sweep immediately while preserving Auto schedule if Auto is ON
            if (string.Equals(act, "CancelSweep", StringComparison.OrdinalIgnoreCase))
            {
                Interlocked.Increment(ref _cancelGen);
                Interlocked.Exchange(ref _activeSweepGen, 0);
                bool keepAuto;
                lock (_sync)
                {
                    keepAuto = string.Equals(_operatingMode, "Auto", StringComparison.OrdinalIgnoreCase);
                    if (!keepAuto)
                    {
                        _operatingMode = "Stopped";
                        _settings.PreferredOperatingMode = "Stopped";
                        _nextAutoSweepUtc = DateTime.MinValue;
                    }
                    _activeAgentName = "Idle";
                    for (int i = 0; i < _agents.Count; i++)
                    {
                        if (_agents[i].State == "Analyzing")
                        {
                            _agents[i].State = "Idle";
                            _agents[i].SummaryText = "Sweep stopped by operator.";
                        }
                    }
                    UpdateStatusHeadlineLocked();
                    if (!keepAuto)
                    {
                        PersistSettingsEncrypted(_settings);
                    }
                }
                if (!keepAuto)
                {
                    DisposeAutoTimer();
                }
                if (_embeddedLlama != null)
                {
                    _embeddedLlama.StopAndUnloadVram();
                }
                LogAppEvent("llm-mode", keepAuto
                    ? "Active LLM sweep cancelled by operator (AUTO schedule remains active)."
                    : "Active manual LLM sweep stopped by operator.");
                statusMessage = keepAuto
                    ? "Stopped current LLM sweep (AUTO periodic schedule remains ON)."
                    : "LLM Analysis sweep stopped.";
                return true;
            }

            if (string.Equals(act, "Stop", StringComparison.OrdinalIgnoreCase))
            {
                Interlocked.Increment(ref _cancelGen);
                Interlocked.Exchange(ref _activeSweepGen, 0);
                DisposeAutoTimer();
                if (_embeddedLlama != null)
                {
                    _embeddedLlama.StopAndUnloadVram();
                }
                lock (_sync)
                {
                    _operatingMode = "Stopped";
                    _settings.PreferredOperatingMode = "Stopped";
                    _activeAgentName = "Idle";
                    _nextAutoSweepUtc = DateTime.MinValue;
                    for (int i = 0; i < _agents.Count; i++)
                    {
                        if (_agents[i].State == "Analyzing")
                        {
                            _agents[i].State = "Idle";
                            _agents[i].SummaryText = "Stopped by operator.";
                        }
                    }
                    UpdateStatusHeadlineLocked();
                    PersistSettingsEncrypted(_settings);
                }
                LogAppEvent("llm-mode", "LLM Analysis stopped by operator.");
                statusMessage = "LLM Analysis stopped.";
                return true;
            }

            lock (_sync)
            {
                if (!_settings.ActivateLlm)
                {
                    statusMessage = "Toggle 'Activate LLM' ON in Settings first.";
                    return false;
                }
            }

            if (string.Equals(act, "Auto", StringComparison.OrdinalIgnoreCase))
            {
                int mins;
                lock (_sync)
                {
                    _operatingMode = "Auto";
                    _settings.PreferredOperatingMode = "Auto";
                    mins = _settings.AutoIntervalMinutes;
                    _nextAutoSweepUtc = DateTime.UtcNow.AddMinutes(mins);
                    UpdateStatusHeadlineLocked();
                    PersistSettingsEncrypted(_settings);
                }
                RearmAutoTimer(mins, true);
                LogAppEvent("llm-mode", "LLM Analysis switched to AUTO mode (every " + mins + " min).");
                statusMessage = string.Format("LLM Auto-Defense active — running initial sweep now and repeating every {0} minute{1}.", mins, mins == 1 ? "" : "s");
                return true;
            }

            if (!string.IsNullOrEmpty(act) && !string.Equals(act, "Start", StringComparison.OrdinalIgnoreCase))
            {
                statusMessage = "Unsupported LLM operating mode action. Use Start, Stop, or Auto.";
                return false;
            }

            // "Start" (immediate multi-agent sweep)
            lock (_sync)
            {
                if (_operatingMode != "Auto")
                {
                    _operatingMode = "ManualSweep";
                }
                UpdateStatusHeadlineLocked();
            }

            bool started = StartSweepBackground(0, null, null, null, null, false);
            statusMessage = started
                ? "LLM Director & 4 Sub-Agents started full system, binary catalog, service, and network analysis..."
                : "An LLM multi-agent analysis sweep is already in progress.";
            return true;
        }

        public bool RequestTargetedInvestigation(
            int targetPid,
            string processOrService,
            string remoteEndpointOrIp,
            string domain,
            string operatorQuestion,
            bool waitForCompletionForTests,
            out string statusMessage)
        {
            lock (_sync)
            {
                if (!_settings.ActivateLlm)
                {
                    statusMessage = "Enable 'Activate LLM' in Settings before requesting LLM forensic assistance.";
                    return false;
                }
            }

            if (waitForCompletionForTests)
            {
                int gen = Interlocked.CompareExchange(ref _cancelGen, 0, 0);
                ExecuteSweepSynchronous(gen, targetPid, processOrService, remoteEndpointOrIp, domain, operatorQuestion);
                statusMessage = "Targeted LLM forensic analysis & Discovery Map completed.";
                return true;
            }

            bool queued = StartSweepBackground(targetPid, processOrService, remoteEndpointOrIp, domain, operatorQuestion, true);
            statusMessage = queued
                ? "LLM Director & Sub-Agents analyzing target and building Forensic Discovery Map..."
                : "A targeted LLM investigation is already running — please wait a few seconds for it to complete.";
            return queued;
        }

        public bool ApplyUserOverride(string decisionIdOrIgnoreKey, string overrideAction, out string statusMessage)
        {
            string act = (overrideAction ?? "").Trim().ToUpperInvariant();
            if (string.IsNullOrEmpty(decisionIdOrIgnoreKey))
            {
                statusMessage = "No decision row selected.";
                return false;
            }

            LlmDecisionRecord targetRec = null;
            LlmSettingsConfig cfgSnap;
            lock (_sync)
            {
                cfgSnap = _settings;
                for (int i = 0; i < _decisions.Count; i++)
                {
                    if (_decisions[i] != null &&
                        (string.Equals(_decisions[i].Id, decisionIdOrIgnoreKey, StringComparison.OrdinalIgnoreCase) ||
                         string.Equals(_decisions[i].IgnoreKey, decisionIdOrIgnoreKey, StringComparison.OrdinalIgnoreCase)))
                    {
                        targetRec = _decisions[i];
                        break;
                    }
                }
            }

            if (act == "UNIGNORE")
            {
                int removed = 0;
                lock (_sync)
                {
                    removed = _ignoredRules.RemoveAll(delegate(LlmIgnoreEntry x)
                    {
                        return x != null && string.Equals(x.IgnoreKey, decisionIdOrIgnoreKey, StringComparison.OrdinalIgnoreCase);
                    });
                    for (int i = 0; i < _decisions.Count; i++)
                    {
                        if (_decisions[i] != null &&
                            (string.Equals(_decisions[i].Id, decisionIdOrIgnoreKey, StringComparison.OrdinalIgnoreCase) ||
                             string.Equals(_decisions[i].IgnoreKey, decisionIdOrIgnoreKey, StringComparison.OrdinalIgnoreCase)))
                        {
                            _decisions[i].IsIgnored = false;
                            string ik = _decisions[i].IgnoreKey;
                            removed += _ignoredRules.RemoveAll(delegate(LlmIgnoreEntry x)
                            {
                                return x != null && string.Equals(x.IgnoreKey, ik, StringComparison.OrdinalIgnoreCase);
                            });
                        }
                    }
                    PersistStateLocked();
                }
                statusMessage = removed > 0
                    ? "Restored notification — LLM alerts for this item are active again."
                    : "Unignored selected LLM decision.";
                return true;
            }

            if (targetRec == null)
            {
                statusMessage = "Selected LLM decision record was not found.";
                return false;
            }

            if (act == "IGNORE")
            {
                lock (_sync)
                {
                    string ik = !string.IsNullOrEmpty(targetRec.IgnoreKey)
                        ? targetRec.IgnoreKey
                        : BuildIgnoreKey(targetRec.Category, targetRec.ProcessName, targetRec.TargetDisplay);
                    targetRec.IgnoreKey = ik;
                    targetRec.IsIgnored = true;

                    bool exists = false;
                    for (int i = 0; i < _ignoredRules.Count; i++)
                    {
                        if (string.Equals(_ignoredRules[i].IgnoreKey, ik, StringComparison.OrdinalIgnoreCase))
                        {
                            exists = true;
                            break;
                        }
                    }
                    if (!exists)
                    {
                        _ignoredRules.Insert(0, new LlmIgnoreEntry
                        {
                            IgnoreKey = ik,
                            CreatedUtcIso = DateTime.UtcNow.ToString("o"),
                            ProcessName = targetRec.ProcessName ?? "System",
                            TargetDisplay = targetRec.TargetDisplay ?? "—",
                            Category = targetRec.Category ?? "General",
                            Note = "Ignored by operator in LLM Decisions"
                        });
                    }

                    for (int i = 0; i < _decisions.Count; i++)
                    {
                        if (_decisions[i] != null && string.Equals(_decisions[i].IgnoreKey, ik, StringComparison.OrdinalIgnoreCase))
                        {
                            _decisions[i].IsIgnored = true;
                        }
                    }
                    PersistStateLocked();
                }
                statusMessage = "Ignored repeating LLM notifications for " + (targetRec.TargetDisplay ?? targetRec.ProcessName) + ".";
                return true;
            }

            if (act == "ALLOW")
            {
                string netIp = CleanTargetToken(targetRec.TargetIp);
                string netDom = CleanTargetToken(targetRec.TargetDomain);
                if (string.IsNullOrEmpty(netIp) && string.IsNullOrEmpty(netDom))
                {
                    statusMessage = "This finding does not reference an IP or domain to allow in the firewall (use Ignore to mute process/binary alerts).";
                    return false;
                }

                bool needsElev = false;
                string fwMsg = "Allowed by operator.";
                if (_engine != null)
                {
                    if (!string.IsNullOrEmpty(netIp))
                    {
                        _engine.SetConnectionFirewallRule(netIp, netDom, targetRec.ProcessName ?? "LLM-Override", false, out needsElev, out fwMsg);
                    }
                    if (!string.IsNullOrEmpty(netDom))
                    {
                        string normKind, normVal, allowErr;
                        if (NetworkRuleMatcher.ValidateAllowlistEntryInput("Domain", netDom, out normKind, out normVal, out allowErr))
                        {
                            _engine.UpdatePolicy(delegate(SecurityPolicyConfig p)
                            {
                                p.Blocklist.RemoveAll(delegate(AllowlistEntry x)
                                {
                                    return x != null && string.Equals(x.Kind, "Domain", StringComparison.OrdinalIgnoreCase) &&
                                           string.Equals(x.Value, normVal, StringComparison.OrdinalIgnoreCase);
                                });
                                p.Allowlist.RemoveAll(delegate(AllowlistEntry x)
                                {
                                    return x != null && string.Equals(x.Kind, "Domain", StringComparison.OrdinalIgnoreCase) &&
                                           string.Equals(x.Value, normVal, StringComparison.OrdinalIgnoreCase);
                                });
                                p.Allowlist.Add(new AllowlistEntry
                                {
                                    Id = Guid.NewGuid().ToString("N").Substring(0, 8),
                                    Kind = "Domain",
                                    Value = normVal,
                                    Note = "Operator ALLOWED override in LLM Defense"
                                });
                            });
                        }
                    }
                }

                lock (_sync)
                {
                    if (!string.IsNullOrEmpty(netIp)) _userAllowedTargets.Add(netIp);
                    if (!string.IsNullOrEmpty(netDom)) _userAllowedTargets.Add(netDom);
                    targetRec.Decision = "USER_ALLOWED";
                    targetRec.UserOverrideState = "ALLOW";
                    targetRec.ActionTaken = "Operator Override -> ALLOWED in Firewall & Allowlist";
                    PersistStateLocked();
                }

                LogAppEvent("llm-override-allow", "Operator ALLOWED traffic: " + (targetRec.TargetDisplay ?? netIp));
                statusMessage = "Operator Override applied — ALLOWED " + (!string.IsNullOrEmpty(netDom) ? (netDom + " (" + netIp + ")") : netIp) + ".";
                return true;
            }

            if (act == "BLOCK")
            {
                string netIp = CleanTargetToken(targetRec.TargetIp);
                string netDom = CleanTargetToken(targetRec.TargetDomain);
                string candidate = !string.IsNullOrEmpty(netIp) ? netIp : netDom;
                if (string.IsNullOrEmpty(candidate))
                {
                    statusMessage = "This finding has no IP or domain target to block in the firewall.";
                    return false;
                }

                string normTarget;
                string safetyErr;
                if (!LlmActionSafetyGate.CanBlockNetworkTarget(candidate, netDom, 0, "", "", cfgSnap, null, out normTarget, out safetyErr))
                {
                    statusMessage = "Block rejected by safety guard: " + safetyErr;
                    return false;
                }

                bool needsElev = false;
                string fwMsg = "Blocked by operator.";
                bool ok = true;
                if (_engine != null)
                {
                    if (!string.IsNullOrEmpty(netIp))
                    {
                        string cleanOvActor = LlmActionSafetyGate.StripLlmDirectorPrefixes(targetRec.ProcessName ?? "LLM-Override");
                        ok = _engine.SetConnectionFirewallRule(netIp, netDom, cleanOvActor, true, out needsElev, out fwMsg);
                    }
                    else
                    {
                        ok = _engine.AddQuickBlockRule(normTarget, 0, out needsElev, out fwMsg);
                    }
                }

                if (!ok && !needsElev)
                {
                    statusMessage = fwMsg;
                    return false;
                }

                lock (_sync)
                {
                    if (!string.IsNullOrEmpty(netIp)) _userAllowedTargets.Remove(netIp);
                    if (!string.IsNullOrEmpty(netDom)) _userAllowedTargets.Remove(netDom);
                    targetRec.Decision = "USER_BLOCKED";
                    targetRec.UserOverrideState = "BLOCK";
                    targetRec.ActionTaken = "Operator Override -> BLOCKED in Kernel WFP & Firewall";
                    PersistStateLocked();
                }

                LogAppEvent("llm-override-block", "Operator BLOCKED traffic: " + normTarget);
                statusMessage = "Operator Override applied — BLOCKED " + normTarget + ".";
                return true;
            }

            statusMessage = "Unsupported override action: " + act;
            return false;
        }

        private void RearmAutoTimer(int intervalMinutes, bool fireImmediately)
        {
            RearmAutoTimerWithInitialDelay(intervalMinutes, fireImmediately ? 150 : -1);
        }

        private void RearmAutoTimerWithInitialDelay(int intervalMinutes, int customDueMs)
        {
            DisposeAutoTimer();
            int clampedMins = Math.Max(1, Math.Min(120, intervalMinutes));
            int periodMs = clampedMins * 60 * 1000;
            int dueMs = customDueMs >= 0 ? customDueMs : periodMs;

            _autoTimer = new Timer(delegate
            {
                if (_disposing) return;
                bool stillAuto;
                int minsNow;
                lock (_sync)
                {
                    stillAuto = _settings.ActivateLlm && _operatingMode == "Auto";
                    minsNow = _settings.AutoIntervalMinutes;
                    if (stillAuto)
                    {
                        _nextAutoSweepUtc = DateTime.UtcNow.AddMinutes(minsNow);
                        UpdateStatusHeadlineLocked();
                    }
                }
                if (stillAuto)
                {
                    bool smartGateOnly;
                    lock (_sync) { smartGateOnly = _settings.EnableBlueTeamLogicGates && _settings.LogicGateSmart8020EscalationOnly; }
                    if (smartGateOnly)
                    {
                        LogicGateSweepReport gateCheck = EvaluateLogicGatesNow();
                        if (gateCheck != null && !gateCheck.ShouldWakeLlm8020Gate && gateCheck.HighConfidenceAttackCount == 0)
                        {
                            // 80/20 Pareto Fast-Path: 5-Layer CPU Logic Gates verified clean host in <15ms (0 MB VRAM); skip waking heavy LLM this cycle
                            return;
                        }
                    }
                    StartSweepBackground(0, null, null, null, null, false);
                }
            }, null, dueMs, periodMs);
        }

        private void DisposeAutoTimer()
        {
            Timer t = _autoTimer;
            _autoTimer = null;
            if (t != null)
            {
                try { t.Dispose(); } catch { }
            }
        }

        private bool IsActiveUncancelledSweepRunning()
        {
            int curCancel = Interlocked.CompareExchange(ref _cancelGen, 0, 0);
            int curActive = Interlocked.CompareExchange(ref _activeSweepGen, 0, 0);
            return curActive != 0 && curActive == curCancel;
        }

        private bool StartSweepBackground(
            int focusPid,
            string focusProc,
            string focusEndpoint,
            string focusDomain,
            string focusQuestion,
            bool isTargeted)
        {
            int gen;
            lock (_sync)
            {
                int curCancel = Interlocked.CompareExchange(ref _cancelGen, 0, 0);
                int curActive = Interlocked.CompareExchange(ref _activeSweepGen, 0, 0);
                if (curActive != 0 && curActive == curCancel)
                {
                    // Always-Ready Preemption: operator-requested targeted analysis immediately preempts any routine periodic background sweep!
                    if (isTargeted && !_activeSweepIsTargeted)
                    {
                        curCancel = Interlocked.Increment(ref _cancelGen);
                    }
                    else
                    {
                        return false;
                    }
                }
                gen = curCancel;
                _activeSweepIsTargeted = isTargeted;
                Interlocked.Exchange(ref _activeSweepGen, gen);
            }

            Interlocked.Increment(ref _sweepInFlight);
            ThreadPool.QueueUserWorkItem(delegate
            {
                try
                {
                    ExecuteSweepCore(gen, focusPid, focusProc, focusEndpoint, focusDomain, focusQuestion, isTargeted);
                }
                finally
                {
                    Interlocked.Decrement(ref _sweepInFlight);
                    bool wasCurrent = Interlocked.CompareExchange(ref _activeSweepGen, 0, gen) == gen;
                    if (wasCurrent)
                    {
                        bool unloadAfterManualSweep = false;
                        lock (_sync)
                        {
                            _activeSweepIsTargeted = false;
                            if (!_settings.ActivateLlm)
                            {
                                _operatingMode = "Stopped";
                                unloadAfterManualSweep = true;
                            }
                            else if (_operatingMode == "ManualSweep")
                            {
                                _operatingMode = "Auto";
                            }
                            else if (_operatingMode == "Stopped")
                            {
                                unloadAfterManualSweep = true;
                            }
                            _activeAgentName = "Idle";
                            UpdateStatusHeadlineLocked();
                        }
                        if (unloadAfterManualSweep && _embeddedLlama != null)
                        {
                            try { _embeddedLlama.StopAndUnloadVram(); } catch { }
                        }
                    }
                }
            });
            return true;
        }

        public void ExecuteSweepSynchronous(
            int cancelToken,
            int focusPid,
            string focusProc,
            string focusEndpoint,
            string focusDomain,
            string focusQuestion)
        {
            bool isTargeted = focusPid > 0 || !string.IsNullOrEmpty(focusProc) || !string.IsNullOrEmpty(focusEndpoint) || !string.IsNullOrEmpty(focusDomain);
            int gen;
            lock (_sync)
            {
                int curCancel = cancelToken != 0 ? cancelToken : Interlocked.CompareExchange(ref _cancelGen, 0, 0);
                int curActive = Interlocked.CompareExchange(ref _activeSweepGen, 0, 0);
                if (curActive != 0 && curActive == curCancel)
                {
                    if (isTargeted && !_activeSweepIsTargeted)
                    {
                        curCancel = Interlocked.Increment(ref _cancelGen);
                    }
                    else
                    {
                        return;
                    }
                }
                gen = curCancel;
                _activeSweepIsTargeted = isTargeted;
                Interlocked.Exchange(ref _activeSweepGen, gen);
            }

            Interlocked.Increment(ref _sweepInFlight);
            try
            {
                ExecuteSweepCore(gen, focusPid, focusProc, focusEndpoint, focusDomain, focusQuestion, isTargeted);
            }
            finally
            {
                Interlocked.Decrement(ref _sweepInFlight);
                bool wasCurrent = Interlocked.CompareExchange(ref _activeSweepGen, 0, gen) == gen;
                if (wasCurrent)
                {
                    bool unloadAfterManualSweep = false;
                    lock (_sync)
                    {
                        _activeSweepIsTargeted = false;
                        if (!_settings.ActivateLlm)
                        {
                            _operatingMode = "Stopped";
                            unloadAfterManualSweep = true;
                        }
                        else if (_operatingMode == "ManualSweep")
                        {
                            _operatingMode = "Auto";
                        }
                        else if (_operatingMode == "Stopped")
                        {
                            unloadAfterManualSweep = true;
                        }
                        _activeAgentName = "Idle";
                        UpdateStatusHeadlineLocked();
                    }
                    if (unloadAfterManualSweep && _embeddedLlama != null)
                    {
                        try { _embeddedLlama.StopAndUnloadVram(); } catch { }
                    }
                }
            }
        }

        private bool IsCancelled(int startGen)
        {
            return _disposing || Interlocked.CompareExchange(ref _cancelGen, 0, 0) != startGen;
        }

        private void ExecuteSweepCore(
            int startGen,
            int focusPid,
            string focusProc,
            string focusEndpoint,
            string focusDomain,
            string focusQuestion,
            bool isTargeted)
        {
            LlmSettingsConfig cfg;
            HashSet<string> ignoredKeysSnap;
            HashSet<string> userAllowedSnap;
            lock (_sync)
            {
                cfg = _settings;
                ignoredKeysSnap = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                for (int i = 0; i < _ignoredRules.Count; i++) ignoredKeysSnap.Add(_ignoredRules[i].IgnoreKey);
                userAllowedSnap = new HashSet<string>(_userAllowedTargets, StringComparer.OrdinalIgnoreCase);
                _lastErrorDetail = "";
                _activeAgentName = "Collecting OS & Network Telemetry";
                UpdateStatusHeadlineLocked();
            }

            if (!cfg.ActivateLlm || IsCancelled(startGen)) return;

            TelemetrySnapshot snap = _engine != null
                ? _engine.GetSnapshot()
                : (ExternalSnapshotProvider != null ? (ExternalSnapshotProvider() ?? new TelemetrySnapshot()) : new TelemetrySnapshot());
            ProcessForensicReport targetedForensic = null;
            if (isTargeted && (focusPid > 0 || !string.IsNullOrEmpty(focusProc)))
            {
                try
                {
                    targetedForensic = ProcessForensicsAnalyzer.Analyze(focusPid, focusProc ?? "", "", _engine, _baseDir, snap);
                }
                catch { }
            }

            // -----------------------------------------------------------------
            // PHASE 1: Deterministic Binary Catalog Hash, Anti-Forgery & VT Pre-Audit
            // -----------------------------------------------------------------
            List<LlmBinaryVerificationRow> sweepBinaries = new List<LlmBinaryVerificationRow>();
            Dictionary<string, BinaryTrustVerdict> trustByPath = new Dictionary<string, BinaryTrustVerdict>(StringComparer.OrdinalIgnoreCase);
            Dictionary<int, ProcessModuleIntegrityReport> modByPid = new Dictionary<int, ProcessModuleIntegrityReport>();
            string binaryPacketText = BuildBinaryIntegrityTelemetryPacket(cfg, snap, targetedForensic, sweepBinaries, trustByPath, modByPid);

            if (IsCancelled(startGen)) return;

            string webPacketText = BuildWebTrafficTelemetryPacket(snap, focusEndpoint, focusDomain);
            string procPacketText = BuildProcessAndServiceTelemetryPacket(snap, targetedForensic, focusPid, focusProc);
            string lanPacketText = BuildLocalLanAndPortsTelemetryPacket(snap);

            string focusHeader = isTargeted
                ? string.Format("OPERATOR TARGETED FOCUS: PID={0}, Process/Service='{1}', Endpoint='{2}', Domain='{3}', Question='{4}'\n",
                    focusPid,
                    InputSecurityGuard.SanitizeBoundedText(focusProc ?? "", 96, false),
                    InputSecurityGuard.SanitizeBoundedText(focusEndpoint ?? "", 96, false),
                    InputSecurityGuard.SanitizeBoundedText(focusDomain ?? "", 120, false),
                    InputSecurityGuard.SanitizeBoundedText(focusQuestion ?? "Perform deep defensive forensic triage and build discovery map.", 240, false))
                : "SWEEP MODE: Full Autonomous Defensive Forensics Sweep across Web, Services/Processes, Binary Hashes/Signatures, and Local IP/Ports.\n";

            if (cfg.EnableBlueTeamLogicGates && _logicGates != null)
            {
                LogicGateSweepReport preGates = EvaluateLogicGatesNow();
                if (preGates != null && !string.IsNullOrEmpty(preGates.SixLineExecutiveDigest))
                {
                    focusHeader += "\n=== 5-LAYER CPU BLUE-TEAM LOGIC GATE PRE-DIGEST (DETERMINISTIC STACKED CLUES) ===\n" +
                                   preGates.SixLineExecutiveDigest + "\n\n";
                }
            }

            // -----------------------------------------------------------------
            // PHASE 2: Run 4 Specialist Sub-Agents
            // -----------------------------------------------------------------
            List<SubAgentParsedFinding> allSubFindings = new List<SubAgentParsedFinding>();
            StringBuilder subReportsForDirector = new StringBuilder(4096);
            string firstLlmError = null;

            RunSingleSubAgent(
                startGen, cfg, "sub_web", "Web Traffic",
                "You are Sub-Agent 1 (Web & External Traffic Forensics Analyst) inside WinSecurePC. Analyze active/blocked external connections, Non-FVEY endpoints, TLS cert anomalies, and C2 beaconing. Never invent fake IPs or flows; analyze ONLY measured telemetry provided. Return STRICT JSON ONLY: {\"threat_level\":\"CLEAN|LOW|MEDIUM|HIGH|CRITICAL\",\"summary\":\"concise plain-English summary\",\"findings\":[{\"severity\":\"HIGH|MEDIUM|LOW|CLEAN\",\"decision\":\"BLOCKED|SUSPICIOUS|LOGGED|ALLOWED\",\"process\":\"exe\",\"pid\":0,\"ip\":\"1.2.3.4\",\"domain\":\"host\",\"port\":443,\"evidence\":\"plain-English reason\"}]}",
                focusHeader + webPacketText,
                allSubFindings, subReportsForDirector, ref firstLlmError);

            RunSingleSubAgent(
                startGen, cfg, "sub_proc", "Process / Service",
                "You are Sub-Agent 2 (Windows Services & Running Processes Forensics Analyst) inside WinSecurePC. Analyze running services, svchost ServiceDll unmasking, start triggers, PID/PPID lineage, and persistence. Note: legitimate Microsoft services triggered by Bluetooth/OS events with Catalog-verified DLLs should be marked ALLOWED/CLEAN, whereas unsigned user-writable services or anomalous parent-child spawns should be SUSPICIOUS or STOP/KILL candidates. Return STRICT JSON ONLY: {\"threat_level\":\"CLEAN|LOW|MEDIUM|HIGH|CRITICAL\",\"summary\":\"concise plain-English summary\",\"findings\":[{\"severity\":\"HIGH|MEDIUM|LOW|CLEAN\",\"decision\":\"SUSPICIOUS|SERVICE_STOPPED|PROCESS_KILLED|ALLOWED|LOGGED\",\"process\":\"exe\",\"pid\":0,\"service\":\"svc\",\"binary_path\":\"path\",\"evidence\":\"plain-English reason\"}]}",
                focusHeader + procPacketText,
                allSubFindings, subReportsForDirector, ref firstLlmError);

            RunSingleSubAgent(
                startGen, cfg, "sub_binary", "Binary / Signature",
                "You are Sub-Agent 3 (Binary Cryptographic Hash, Microsoft Catalog & Anti-Forgery Signature Analyst) inside WinSecurePC. Analyze Windows Security Catalog (.cat) SHA-256 hash matches, CERT_CHAIN_POLICY_MICROSOFT_ROOT anti-cloning checks, CVE-2013-3900 padding checks, in-memory loaded DLLs, and VirusTotal results. Flag any FORGED/CLONED signature, unsigned binary in Windows dirs, injected user-path DLL, or positive VirusTotal detection. Return STRICT JSON ONLY: {\"threat_level\":\"CLEAN|LOW|MEDIUM|HIGH|CRITICAL\",\"summary\":\"concise plain-English summary\",\"findings\":[{\"severity\":\"CRITICAL|HIGH|MEDIUM|LOW|CLEAN\",\"decision\":\"SUSPICIOUS|PROCESS_KILLED|ALLOWED\",\"process\":\"exe\",\"pid\":0,\"service\":\"svc\",\"binary_path\":\"path\",\"evidence\":\"plain-English cryptographic/VT proof\"}]}",
                focusHeader + binaryPacketText,
                allSubFindings, subReportsForDirector, ref firstLlmError);

            RunSingleSubAgent(
                startGen, cfg, "sub_lan", "Local IP / Port",
                "You are Sub-Agent 4 (Local Network IP, ARP Peer & Listening Port Analyst) inside WinSecurePC. Audit local LAN/Virtual-Switch peers, listening TCP/UDP ports, and lateral-movement exposure (SMB 445, RDP 3389, WinRM 5985, SSH 22, unexpected unverified listeners). Never block local LAN gateway/DNS. Return STRICT JSON ONLY: {\"threat_level\":\"CLEAN|LOW|MEDIUM|HIGH|CRITICAL\",\"summary\":\"concise plain-English summary\",\"findings\":[{\"severity\":\"HIGH|MEDIUM|LOW|CLEAN\",\"decision\":\"SUSPICIOUS|LOGGED|ALLOWED\",\"process\":\"exe\",\"pid\":0,\"ip\":\"ip\",\"port\":0,\"evidence\":\"plain-English port/LAN assessment\"}]}",
                focusHeader + lanPacketText,
                allSubFindings, subReportsForDirector, ref firstLlmError);

            if (IsCancelled(startGen)) return;

            // -----------------------------------------------------------------
            // PHASE 3: Run Defensive Forensics Director Agent
            // -----------------------------------------------------------------
            SetAgentAnalyzing("director", "Synthesizing 4 Sub-Agent reports & gating defensive actions...");
            Stopwatch swDir = Stopwatch.StartNew();
            string dirReply;
            string dirErr;
            string directorPrompt =
                "You are the Defensive Forensics Director Agent for WinSecurePC. Synthesize the 4 Specialist Sub-Agent reports and deterministic Windows Catalog/Authenticode/VirusTotal facts below.\n" +
                "STRICT RULES:\n" +
                "1. NEVER fabricate threats, hashes, or statistics. Base every conclusion strictly on the provided evidence.\n" +
                "2. Eliminate false positives: binaries passing Microsoft .cat Catalog SHA-256 + Genuine Microsoft Root CA with 0 unsigned DLLs are legitimate OS components (mark ALLOWED).\n" +
                "3. You may recommend BLOCKED (for malicious external IPs/domains), SERVICE_STOPPED / PROCESS_KILLED (ONLY for confirmed malicious/forged/VT-flagged non-OS processes), SUSPICIOUS (for anomalies needing user review), LOGGED, or ALLOWED.\n" +
                "4. You CANNOT start processes, start services, or connect to external sites.\n" +
                "Return STRICT JSON ONLY:\n" +
                "{\"threat_level\":\"CLEAN|LOW|MEDIUM|HIGH|CRITICAL\",\"executive_summary\":\"2-4 clear plain-English sentences summarizing what was analyzed and discovered\",\"decisions\":[{\"category\":\"Web Traffic|Process / Service|Binary / Signature|Local IP / Port\",\"severity\":\"CRITICAL|HIGH|MEDIUM|LOW|CLEAN\",\"decision\":\"BLOCKED|SUSPICIOUS|ALLOWED|LOGGED|SERVICE_STOPPED|PROCESS_KILLED\",\"process\":\"exe\",\"pid\":0,\"service\":\"svc\",\"binary_path\":\"path\",\"ip\":\"ip\",\"domain\":\"domain\",\"port\":0,\"evidence\":\"concise forensic proof\"}]}";

            bool dirOk = TryInvokeLlmChat(
                cfg,
                directorPrompt,
                focusHeader + "\n=== SUB-AGENT REPORTS ===\n" + subReportsForDirector.ToString() + "\n=== DETERMINISTIC BINARY & CATALOG PROOFS ===\n" + binaryPacketText,
                1400,
                out dirReply,
                out dirErr);
            swDir.Stop();

            if (IsCancelled(startGen)) return;

            string nowIso = DateTime.UtcNow.ToString("o");
            List<SubAgentParsedFinding> directorFindings = new List<SubAgentParsedFinding>();
            string dirThreat = "UNRATED";
            string execNarrative = "";

            if (dirOk && !string.IsNullOrEmpty(dirReply))
            {
                ParseAgentJsonResponse(dirReply, "decisions", out dirThreat, out execNarrative, directorFindings);
                if (string.IsNullOrEmpty(execNarrative))
                {
                    execNarrative = InputSecurityGuard.SanitizeBoundedText(dirReply, 700, true);
                }
                CompleteAgentCard("director", dirThreat == "HIGH" || dirThreat == "CRITICAL" ? "Alert" : "Completed",
                    dirThreat, directorFindings.Count, (int)swDir.ElapsedMilliseconds, execNarrative);
            }
            else
            {
                string errCombined = dirErr ?? firstLlmError ?? "LLM endpoint unreachable.";
                CompleteAgentCard("director", "Error", "UNRATED", 0, (int)swDir.ElapsedMilliseconds,
                    "LLM Director unreachable (" + errCombined + "). Deterministic OS Catalog & Signature checks still completed below.");
                execNarrative = "STATUS: LLM_UNREACHABLE — " + errCombined +
                    " (No LLM findings were synthesized; deterministic local Microsoft Catalog SHA-256 & Authenticode anti-forgery audits remain available in the Binary Verification table.)";
            }

            // Use Director's synthesized decisions if present; otherwise fall back to any valid Sub-Agent findings (plus deterministic forged-signature alerts!)
            List<SubAgentParsedFinding> candidateFindings = directorFindings.Count > 0 ? directorFindings : allSubFindings;

            // Always surface deterministic forged/tampered signature alerts even if the LLM missed them or was offline!
            foreach (KeyValuePair<string, BinaryTrustVerdict> kv in trustByPath)
            {
                if (kv.Value != null && kv.Value.IsSignatureForgedOrTampered)
                {
                    candidateFindings.Insert(0, new SubAgentParsedFinding
                    {
                        Category = "Binary / Signature",
                        Severity = "CRITICAL",
                        Decision = "SUSPICIOUS",
                        ProcessName = kv.Value.FileName,
                        BinaryPath = kv.Value.FilePath,
                        Evidence = "[Deterministic Anti-Forgery Gate] " + kv.Value.SummaryLine
                    });
                }
            }

            // -----------------------------------------------------------------
            // PHASE 4: Apply C# Safety Gate, Execute Permitted Actions & Build Discovery Map
            // -----------------------------------------------------------------
            string mapId = "map_" + DateTime.UtcNow.ToString("yyyyMMddHHmmss") + "_" + Guid.NewGuid().ToString("N").Substring(0, 5);
            List<LlmDecisionRecord> newDecisionRows = new List<LlmDecisionRecord>();

            for (int i = 0; i < candidateFindings.Count && newDecisionRows.Count < 40; i++)
            {
                SubAgentParsedFinding f = candidateFindings[i];
                if (f == null) continue;

                LlmDecisionRecord rec = EvaluateAndEnforceFinding(f, cfg, userAllowedSnap, ignoredKeysSnap, trustByPath, modByPid, nowIso, mapId);
                if (rec != null)
                {
                    newDecisionRows.Add(rec);
                }
            }

            LlmDiscoveryMapEntry mapEntry = BuildForensicDiscoveryMap(
                mapId,
                nowIso,
                isTargeted,
                focusPid,
                focusProc,
                focusEndpoint,
                focusDomain,
                dirOk ? dirThreat : "DETERMINISTIC",
                execNarrative,
                targetedForensic,
                sweepBinaries,
                newDecisionRows,
                snap);

            lock (_sync)
            {
                if (IsCancelled(startGen)) return;
                _lastSweepUtcIso = nowIso;
                _executiveSummary = execNarrative;
                _lastErrorDetail = dirOk ? "" : (dirErr ?? firstLlmError ?? "");

                // Replace latest binary audit snapshot & prepend newest decisions / discovery map
                _binaryAudits.Clear();
                for (int i = 0; i < sweepBinaries.Count && _binaryAudits.Count < 150; i++)
                {
                    _binaryAudits.Add(sweepBinaries[i]);
                }

                for (int i = newDecisionRows.Count - 1; i >= 0; i--)
                {
                    UpsertDecisionLocked(newDecisionRows[i]);
                }
                while (_decisions.Count > 400)
                {
                    _decisions.RemoveAt(_decisions.Count - 1);
                }

                if (mapEntry != null)
                {
                    _discoveryMaps.Insert(0, mapEntry);
                    while (_discoveryMaps.Count > 25)
                    {
                        _discoveryMaps.RemoveAt(_discoveryMaps.Count - 1);
                    }
                }

                UpdateStatusHeadlineLocked();
                PersistStateLocked();
            }

            string sweepErrNote = !dirOk ? (dirErr ?? firstLlmError ?? "LLM endpoint unreachable") : "";
            if (!dirOk)
            {
                string epLabel = string.Equals(cfg.ConnectionType, "Cloud", StringComparison.OrdinalIgnoreCase)
                    ? (cfg.CloudProvider + " / " + cfg.CloudModelName)
                    : (cfg.LocalBaseUrl + ":" + cfg.LocalPort + " / " + cfg.LocalModelName);
                if (isTargeted)
                {
                    LogAppEvent("ERROR", "llm-sweep", string.Format(
                        "LLM Targeted Investigation connection/synthesis failed ({0}): {1} — completed deterministic fallback ({2} binaries audited, {3} decisions).",
                        epLabel,
                        sweepErrNote,
                        sweepBinaries.Count,
                        newDecisionRows.Count));
                }
                else
                {
                    string sig = epLabel + "|" + sweepErrNote;
                    bool shouldLogNotice = false;
                    lock (_sync)
                    {
                        if (!string.Equals(_lastAutoSweepOfflineSignature, sig, StringComparison.Ordinal))
                        {
                            _lastAutoSweepOfflineSignature = sig;
                            shouldLogNotice = true;
                        }
                    }
                    if (shouldLogNotice)
                    {
                        LogAppEvent("WARN", "llm-sweep", string.Format(
                            "LLM Auto System Sweep endpoint offline ({0}): {1} — 5-Layer CPU deterministic fallback active ({2} binaries audited, {3} decisions; suppressing duplicate offline notices until endpoint state changes).",
                            epLabel,
                            sweepErrNote,
                            sweepBinaries.Count,
                            newDecisionRows.Count));
                    }
                }
            }
            else
            {
                lock (_sync)
                {
                    _lastAutoSweepOfflineSignature = "";
                }
                LogAppEvent("INFO", "llm-sweep", string.Format(
                    "Completed LLM Multi-Agent {0} (DirectorOk=True, Decisions={1}, BinariesAudited={2})",
                    isTargeted ? "Targeted Investigation" : "System Sweep",
                    newDecisionRows.Count,
                    sweepBinaries.Count));
            }
        }

        private LlmDecisionRecord EvaluateAndEnforceFinding(
            SubAgentParsedFinding f,
            LlmSettingsConfig cfg,
            HashSet<string> userAllowedSnap,
            HashSet<string> ignoredKeysSnap,
            Dictionary<string, BinaryTrustVerdict> trustByPath,
            Dictionary<int, ProcessModuleIntegrityReport> modByPid,
            string nowIso,
            string mapId)
        {
            string cat = string.IsNullOrEmpty(f.Category) ? "General" : f.Category;
            string sev = NormalizeSeverity(f.Severity);
            string dec = NormalizeDecision(f.Decision);
            string proc = InputSecurityGuard.SanitizeBoundedText(f.ProcessName ?? "", 96, false);
            string svc = InputSecurityGuard.SanitizeBoundedText(f.ServiceName ?? "", 80, false);
            string binPath = BinaryTrustVerifier.NormalizeWin32FilePath(f.BinaryPath ?? "");
            string ip = CleanTargetToken(f.TargetIp);
            string dom = CleanTargetToken(f.TargetDomain);
            int port = (f.TargetPort >= 1 && f.TargetPort <= 65535) ? f.TargetPort : 0;

            string targetDisp;
            if (!string.IsNullOrEmpty(dom) && !string.IsNullOrEmpty(ip))
                targetDisp = dom + " (" + ip + (port > 0 ? (":" + port) : "") + ")";
            else if (!string.IsNullOrEmpty(dom))
                targetDisp = dom + (port > 0 ? (":" + port) : "");
            else if (!string.IsNullOrEmpty(ip))
                targetDisp = ip + (port > 0 ? (":" + port) : "");
            else if (!string.IsNullOrEmpty(binPath))
                targetDisp = binPath;
            else if (!string.IsNullOrEmpty(svc))
                targetDisp = "Service: " + svc;
            else if (!string.IsNullOrEmpty(proc))
                targetDisp = proc + (f.Pid > 0 ? (" (PID " + f.Pid + ")") : "");
            else
                return null;

            string ignoreKey = BuildIgnoreKey(cat, proc, targetDisp);
            bool isIgnored = ignoredKeysSnap != null && ignoredKeysSnap.Contains(ignoreKey);
            string actionNote = "Recorded in LLM Forensic Ledger";

            // 1. Check user ALLOW override precedence first
            if ((!string.IsNullOrEmpty(ip) && userAllowedSnap.Contains(ip)) ||
                (!string.IsNullOrEmpty(dom) && userAllowedSnap.Contains(dom)))
            {
                dec = "USER_ALLOWED";
                actionNote = "Preserved Operator ALLOW Override (LLM block skipped)";
            }
            // 2. Network Block Execution Gate
            else if (dec == "BLOCKED")
            {
                string blockCand = !string.IsNullOrEmpty(ip) ? ip : dom;
                string normTarget;
                string gateDeny;
                if (!cfg.AutoBlockMaliciousTraffic)
                {
                    dec = "SUSPICIOUS";
                    actionNote = "Flagged SUSPICIOUS (Auto-Block disabled in LLM Settings — click Block to enforce)";
                }
                else if (!LlmActionSafetyGate.CanBlockNetworkTarget(blockCand, dom, f.Pid, proc, binPath, cfg, userAllowedSnap, out normTarget, out gateDeny))
                {
                    dec = "SUSPICIOUS";
                    actionNote = "Safety Gate prevented block: " + gateDeny;
                }
                else if (_engine != null)
                {
                    if (_engine.IsTargetAlreadyBlockedByPolicy(ip, dom))
                    {
                        actionNote = "Confirmed blocked in Kernel WFP & Firewall (" + normTarget + ")";
                    }
                    else
                    {
                        bool needsElev;
                        string fwMsg;
                        string cleanActor = LlmActionSafetyGate.StripLlmDirectorPrefixes(proc);
                        bool blockedOk = !string.IsNullOrEmpty(ip)
                            ? _engine.SetConnectionFirewallRule(ip, dom, "LLM-Director:" + cleanActor, true, out needsElev, out fwMsg)
                            : _engine.AddQuickBlockRule(normTarget, 0, out needsElev, out fwMsg);
                        if (blockedOk)
                        {
                            actionNote = "Blocked by LLM Director in Kernel WFP & Firewall (" + normTarget + ")";
                        }
                        else
                        {
                            dec = "SUSPICIOUS";
                            actionNote = "Flagged SUSPICIOUS (Firewall rule pending elevation: " + fwMsg + ")";
                        }
                    }
                }
            }
            // 3. Service Stop Execution Gate (NEVER starts any service!)
            else if (dec == "SERVICE_STOPPED")
            {
                BinaryTrustVerdict pv = (!string.IsNullOrEmpty(binPath) && trustByPath.ContainsKey(binPath))
                    ? trustByPath[binPath]
                    : (!string.IsNullOrEmpty(binPath) ? BinaryTrustVerifier.VerifyFile(binPath, false) : null);
                string svcDeny;
                if (!cfg.AutoStopKillMaliciousProcesses)
                {
                    dec = "SUSPICIOUS";
                    actionNote = "Flagged SUSPICIOUS Service (Auto-Stop/Kill disabled in LLM Settings)";
                }
                else if (!LlmActionSafetyGate.CanStopService(svc, pv, out svcDeny))
                {
                    dec = pv != null && pv.IsMicrosoftRootVerified && !pv.IsSignatureForgedOrTampered ? "ALLOWED" : "SUSPICIOUS";
                    actionNote = "Safety Gate protected service: " + svcDeny;
                }
                else
                {
                    string stopErr;
                    if (TryStopWindowsServiceSafe(svc, out stopErr))
                    {
                        actionNote = "Stopped unverified service '" + svc + "' via SCM";
                    }
                    else
                    {
                        dec = "SUSPICIOUS";
                        actionNote = "Flagged SUSPICIOUS (SCM stop denied/failed: " + stopErr + ")";
                    }
                }
            }
            // 4. Process Kill Execution Gate (NEVER spawns any process!)
            else if (dec == "PROCESS_KILLED")
            {
                BinaryTrustVerdict bv = (!string.IsNullOrEmpty(binPath) && trustByPath.ContainsKey(binPath))
                    ? trustByPath[binPath]
                    : (!string.IsNullOrEmpty(binPath) ? BinaryTrustVerifier.VerifyFile(binPath, false) : null);
                ProcessModuleIntegrityReport mr = (f.Pid > 4 && modByPid.ContainsKey(f.Pid)) ? modByPid[f.Pid] : null;

                string killDeny;
                if (!cfg.AutoStopKillMaliciousProcesses)
                {
                    dec = "SUSPICIOUS";
                    actionNote = "Flagged SUSPICIOUS Process (Auto-Stop/Kill disabled in LLM Settings)";
                }
                else if (!LlmActionSafetyGate.CanTerminateProcess(f.Pid, proc, binPath, bv, mr, out killDeny))
                {
                    dec = (bv != null && bv.IsMicrosoftRootVerified && !bv.IsSignatureForgedOrTampered) ? "ALLOWED" : "SUSPICIOUS";
                    actionNote = "Safety Gate protected process: " + killDeny;
                }
                else
                {
                    try
                    {
                        using (Process p = Process.GetProcessById(f.Pid))
                        {
                            p.Kill();
                        }
                        actionNote = string.Format("Terminated malicious/unverified process {0} (PID {1})", proc, f.Pid);
                    }
                    catch (Exception ex)
                    {
                        dec = "SUSPICIOUS";
                        actionNote = "Flagged SUSPICIOUS (Terminate failed: " + ex.Message + ")";
                    }
                }
            }
            else if (dec == "ALLOWED")
            {
                actionNote = "Verified Clean / Permitted";
            }
            else if (dec == "SUSPICIOUS")
            {
                actionNote = isIgnored ? "Muted by Operator Ignore Rule" : "Flagged Suspicious for Operator Triage";
            }

            return new LlmDecisionRecord
            {
                Id = "dec_" + Guid.NewGuid().ToString("N").Substring(0, 10),
                TimestampUtcIso = nowIso,
                SourceAgent = "Director Agent",
                Decision = dec,
                Category = cat,
                Severity = sev,
                ProcessName = string.IsNullOrEmpty(proc) ? "System" : proc,
                Pid = f.Pid,
                ServiceName = svc,
                BinaryPath = binPath,
                TargetIp = ip,
                TargetDomain = dom,
                TargetPort = port,
                TargetDisplay = targetDisp,
                ActionTaken = actionNote,
                EvidenceSummary = InputSecurityGuard.SanitizeBoundedText(f.Evidence ?? "Analyzed by LLM Forensics Engine.", 420, false),
                UserOverrideState = dec == "USER_ALLOWED" ? "ALLOW" : "",
                IsIgnored = isIgnored,
                IgnoreKey = ignoreKey,
                MapId = mapId
            };
        }

        private static bool TryStopWindowsServiceSafe(string serviceName, out string errorMsg)
        {
            errorMsg = null;
            IntPtr scm = OpenSCManager(null, null, SC_MANAGER_CONNECT);
            if (scm == IntPtr.Zero)
            {
                errorMsg = "SCM access requires Administrator elevation.";
                return false;
            }
            try
            {
                IntPtr svc = OpenService(scm, serviceName, SERVICE_STOP | SERVICE_QUERY_STATUS);
                if (svc == IntPtr.Zero)
                {
                    errorMsg = "Unable to open service '" + serviceName + "' for stop control (Win32 " + Marshal.GetLastWin32Error() + ").";
                    return false;
                }
                try
                {
                    SERVICE_STATUS st;
                    if (!ControlService(svc, SERVICE_CONTROL_STOP, out st))
                    {
                        int err = Marshal.GetLastWin32Error();
                        if (err == 1062) // ERROR_SERVICE_NOT_ACTIVE
                        {
                            return true;
                        }
                        errorMsg = "ControlService(STOP) returned Win32 error " + err + ".";
                        return false;
                    }
                    return true;
                }
                finally
                {
                    CloseServiceHandle(svc);
                }
            }
            finally
            {
                CloseServiceHandle(scm);
            }
        }

        private void RunSingleSubAgent(
            int startGen,
            LlmSettingsConfig cfg,
            string agentId,
            string defaultCategory,
            string systemPrompt,
            string telemetryPacket,
            List<SubAgentParsedFinding> findingsSink,
            StringBuilder directorSummarySink,
            ref string firstError)
        {
            if (IsCancelled(startGen)) return;

            SetAgentAnalyzing(agentId, "Analyzing domain telemetry...");

            Stopwatch sw = Stopwatch.StartNew();
            string reply;
            string err;
            bool ok = TryInvokeLlmChat(cfg, systemPrompt, telemetryPacket, 950, out reply, out err);
            sw.Stop();

            if (IsCancelled(startGen)) return;

            if (!ok || string.IsNullOrEmpty(reply))
            {
                if (firstError == null) firstError = err ?? "Endpoint unreachable";
                CompleteAgentCard(agentId, "Error", "UNRATED", 0, (int)sw.ElapsedMilliseconds,
                    "Connection failed: " + (err ?? "No response"));
                directorSummarySink.AppendLine("[" + agentId + "] ERROR: " + (err ?? "unreachable"));
                return;
            }

            List<SubAgentParsedFinding> localFindings = new List<SubAgentParsedFinding>();
            string threat;
            string summary;
            ParseAgentJsonResponse(reply, "findings", out threat, out summary, localFindings);
            if (string.IsNullOrEmpty(summary))
            {
                summary = InputSecurityGuard.SanitizeBoundedText(reply, 320, false);
            }

            for (int i = 0; i < localFindings.Count; i++)
            {
                if (string.IsNullOrEmpty(localFindings[i].Category))
                {
                    localFindings[i].Category = defaultCategory;
                }
                findingsSink.Add(localFindings[i]);
            }

            string cardState = (threat == "HIGH" || threat == "CRITICAL") ? "Alert" : "Completed";
            CompleteAgentCard(agentId, cardState, threat, localFindings.Count, (int)sw.ElapsedMilliseconds, summary);

            directorSummarySink.AppendLine(string.Format("[{0}] Threat={1} | Findings={2} | Summary: {3}",
                agentId, threat, localFindings.Count, summary));
            for (int i = 0; i < localFindings.Count && i < 10; i++)
            {
                SubAgentParsedFinding f = localFindings[i];
                directorSummarySink.AppendLine(string.Format("  - [{0}/{1}] Proc={2}(PID {3}) Svc={4} IP={5} Dom={6} Port={7} :: {8}",
                    f.Severity, f.Decision, f.ProcessName, f.Pid, f.ServiceName, f.TargetIp, f.TargetDomain, f.TargetPort, f.Evidence));
            }
        }

        // =====================================================================
        // TELEMETRY PACKET BUILDERS (BOUNDED, SANITIZED, ZERO FAKE DATA)
        // =====================================================================
        private string BuildWebTrafficTelemetryPacket(TelemetrySnapshot snap, string focusEp, string focusDom)
        {
            StringBuilder sb = new StringBuilder(2048);
            sb.AppendLine("=== ACTIVE & RECENT WEB / EXTERNAL NETWORK FLOWS ===");
            if (!string.IsNullOrEmpty(focusEp) || !string.IsNullOrEmpty(focusDom))
            {
                sb.AppendLine(string.Format("Focus Endpoint: {0} | Focus Domain: {1}", focusEp ?? "—", focusDom ?? "—"));
            }

            List<ConnectionRecord> conns = snap != null && snap.ActiveConnections != null ? snap.ActiveConnections : new List<ConnectionRecord>();
            int extAdded = 0;
            for (int i = 0; i < conns.Count && extAdded < 28; i++)
            {
                ConnectionRecord c = conns[i];
                if (c == null || c.CountryCode == "LAN") continue;
                extAdded++;
                sb.AppendLine(string.Format("LIVE {0} {1} | Proc={2} (PID {3}, Sig={4}) | DST={5} | Dom={6} | CC={7} | TLS={8} | Verdict={9} ({10})",
                    c.Direction,
                    c.Protocol,
                    InputSecurityGuard.SanitizeBoundedText(c.ProcessDisplay ?? "", 64, false),
                    c.ProcessId,
                    c.SignatureBadge ?? "—",
                    c.DestinationEndpoint ?? c.RemoteIp,
                    InputSecurityGuard.SanitizeBoundedText(c.Domain ?? "—", 96, false),
                    c.CountryCode ?? "--",
                    InputSecurityGuard.SanitizeBoundedText(c.TlsCertBadge ?? c.CertStatus ?? "—", 48, false),
                    c.Verdict,
                    InputSecurityGuard.SanitizeBoundedText(c.Reason ?? "", 64, false)));
            }

            List<FirewallEventRecord> blks = snap != null && snap.RecentBlockedEvents != null ? snap.RecentBlockedEvents : new List<FirewallEventRecord>();
            int blkAdded = 0;
            for (int i = 0; i < blks.Count && blkAdded < 14; i++)
            {
                FirewallEventRecord b = blks[i];
                if (b == null) continue;
                blkAdded++;
                sb.AppendLine(string.Format("BLOCKED {0} {1} | Proc={2} (PID {3}) | DST={4} | Dom={5} | CC={6} | Reason={7}",
                    b.Direction,
                    b.Protocol,
                    InputSecurityGuard.SanitizeBoundedText(b.ProcessDisplay ?? "", 64, false),
                    b.ProcessId,
                    b.DestinationEndpoint ?? b.RemoteIp,
                    InputSecurityGuard.SanitizeBoundedText(b.Domain ?? "—", 96, false),
                    b.CountryCode ?? "--",
                    InputSecurityGuard.SanitizeBoundedText(b.Reason ?? "", 72, false)));
            }

            if (extAdded == 0 && blkAdded == 0)
            {
                sb.AppendLine("No active external web sockets or recent blocked firewall events at this timestamp.");
            }
            return sb.ToString();
        }

        private string BuildProcessAndServiceTelemetryPacket(TelemetrySnapshot snap, ProcessForensicReport targeted, int focusPid, string focusProc)
        {
            StringBuilder sb = new StringBuilder(2048);
            sb.AppendLine("=== RUNNING WINDOWS SERVICES & ACTIVE PROCESSES ===");

            if (targeted != null)
            {
                sb.AppendLine(string.Format("TARGET DOSSIER: {0} (PID {1}, PPID {2}) | Exe={3} | Svc={4} | HostedPayload={5} | Trigger={6} | Hardware={7} | Modules={8} | NetFlows={9}",
                    InputSecurityGuard.SanitizeBoundedText(targeted.ProcessName, 72, false),
                    targeted.ProcessId,
                    targeted.ParentProcessId,
                    InputSecurityGuard.SanitizeBoundedText(targeted.ExecutablePath, 140, false),
                    InputSecurityGuard.SanitizeBoundedText(targeted.AssociatedService, 110, false),
                    InputSecurityGuard.SanitizeBoundedText(targeted.HostedPayloadPath ?? "None", 120, false),
                    InputSecurityGuard.SanitizeBoundedText(targeted.StartTriggerSummary ?? "—", 140, false),
                    InputSecurityGuard.SanitizeBoundedText(targeted.HardwareCorrelationSummary ?? "—", 120, false),
                    InputSecurityGuard.SanitizeBoundedText(targeted.LoadedModulesSummary ?? "—", 120, false),
                    targeted.NetworkSessionsLogged));
            }

            // Sample active Windows services (prioritizing non-System32 paths or manual/triggered active services)
            try
            {
                int svcCount = 0;
                using (ManagementObjectSearcher searcher = new ManagementObjectSearcher(
                    "SELECT Name, DisplayName, State, StartMode, StartName, PathName, ProcessId FROM Win32_Service WHERE State = 'Running'"))
                using (ManagementObjectCollection cols = searcher.Get())
                {
                    foreach (ManagementObject mo in cols)
                    {
                        using (mo)
                        {
                            string sName = mo["Name"] != null ? mo["Name"].ToString() : "";
                            string pathName = mo["PathName"] != null ? mo["PathName"].ToString() : "";
                            int sPid = 0;
                            if (mo["ProcessId"] != null) int.TryParse(mo["ProcessId"].ToString(), out sPid);
                            string mode = mo["StartMode"] != null ? mo["StartMode"].ToString() : "";

                            bool isNonWin = pathName.IndexOf(@"\Windows\", StringComparison.OrdinalIgnoreCase) < 0;
                            bool isFocus = (focusPid > 0 && sPid == focusPid) ||
                                           (!string.IsNullOrEmpty(focusProc) && sName.IndexOf(focusProc, StringComparison.OrdinalIgnoreCase) >= 0);

                            if (isFocus || isNonWin || svcCount < 18)
                            {
                                svcCount++;
                                sb.AppendLine(string.Format("SERVICE {0} (PID {1}, Mode={2}) | Path={3}",
                                    InputSecurityGuard.SanitizeBoundedText(sName, 48, false),
                                    sPid,
                                    mode,
                                    InputSecurityGuard.SanitizeBoundedText(pathName, 130, false)));
                                if (svcCount >= 26) break;
                            }
                        }
                    }
                }
            }
            catch { }

            return sb.ToString();
        }

        private string BuildBinaryIntegrityTelemetryPacket(
            LlmSettingsConfig cfg,
            TelemetrySnapshot snap,
            ProcessForensicReport targeted,
            List<LlmBinaryVerificationRow> rowsSink,
            Dictionary<string, BinaryTrustVerdict> trustByPath,
            Dictionary<int, ProcessModuleIntegrityReport> modByPid)
        {
            StringBuilder sb = new StringBuilder(2560);
            sb.AppendLine("=== MICROSOFT CATALOG SHA-256, ANTI-FORGERY SIGNATURE & VIRUSTOTAL AUDIT ===");
            string nowIso = DateTime.UtcNow.ToString("o");
            string vtKey = !string.IsNullOrEmpty(cfg.VirusTotalApiKey)
                ? cfg.VirusTotalApiKey
                : VirusTotalClient.LoadConfiguredApiKey();
            int vtQueriesUsed = 0;

            HashSet<string> candidateKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            List<ConnectionRecord> conns = snap != null && snap.ActiveConnections != null ? snap.ActiveConnections : new List<ConnectionRecord>();

            if (targeted != null && targeted.ExecutableExists && !string.IsNullOrEmpty(targeted.ExecutablePath))
            {
                AuditSingleBinaryForSweep(
                    cfg, nowIso, targeted.ProcessName, targeted.ProcessId, targeted.AssociatedService,
                    targeted.ExecutablePath, vtKey, ref vtQueriesUsed, candidateKeys, rowsSink, trustByPath, modByPid, sb);

                if (!string.IsNullOrEmpty(targeted.HostedPayloadPath) && File.Exists(targeted.HostedPayloadPath))
                {
                    AuditSingleBinaryForSweep(
                        cfg, nowIso, Path.GetFileName(targeted.HostedPayloadPath), targeted.ProcessId, targeted.AssociatedService,
                        targeted.HostedPayloadPath, vtKey, ref vtQueriesUsed, candidateKeys, rowsSink, trustByPath, modByPid, sb);
                }
            }

            ProcessInspector inspector = new ProcessInspector();
            for (int i = 0; i < conns.Count && rowsSink.Count < 18; i++)
            {
                ConnectionRecord c = conns[i];
                if (c == null || c.ProcessId <= 4) continue;
                ProcessIdentity id = inspector.Resolve(c.ProcessId);
                string fullExe = BinaryTrustVerifier.NormalizeWin32FilePath(c.ProcessPath);
                if (string.IsNullOrEmpty(fullExe) || fullExe.StartsWith("%USERPROFILE%", StringComparison.OrdinalIgnoreCase))
                {
                    fullExe = BinaryTrustVerifier.NormalizeWin32FilePath(
                        (c.ProcessPath ?? "").Replace("%USERPROFILE%", Environment.GetFolderPath(Environment.SpecialFolder.UserProfile) ?? ""));
                }
                if (string.IsNullOrEmpty(fullExe) || !File.Exists(fullExe)) continue;

                AuditSingleBinaryForSweep(
                    cfg, nowIso, id.Name ?? c.ProcessDisplay, c.ProcessId, id.ServiceTag ?? "",
                    fullExe, vtKey, ref vtQueriesUsed, candidateKeys, rowsSink, trustByPath, modByPid, sb);
            }

            if (rowsSink.Count == 0)
            {
                // Always verify core svchost.exe as baseline proof if no active user-mode sockets exist
                string svchost = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "svchost.exe");
                if (File.Exists(svchost))
                {
                    AuditSingleBinaryForSweep(cfg, nowIso, "svchost.exe", 0, "Host Baseline", svchost, vtKey, ref vtQueriesUsed, candidateKeys, rowsSink, trustByPath, modByPid, sb);
                }
            }

            return sb.ToString();
        }

        private static void AuditSingleBinaryForSweep(
            LlmSettingsConfig cfg,
            string nowIso,
            string procName,
            int pid,
            string svcName,
            string exePath,
            string vtKey,
            ref int vtQueriesUsed,
            HashSet<string> seenPaths,
            List<LlmBinaryVerificationRow> rowsSink,
            Dictionary<string, BinaryTrustVerdict> trustByPath,
            Dictionary<int, ProcessModuleIntegrityReport> modByPid,
            StringBuilder packetSb)
        {
            string norm = BinaryTrustVerifier.NormalizeWin32FilePath(exePath);
            if (string.IsNullOrEmpty(norm) || !File.Exists(norm) || !seenPaths.Add(norm)) return;

            BinaryTrustVerdict v = cfg.EnableMicrosoftCatalogHashChecks
                ? BinaryTrustVerifier.VerifyFile(norm, false)
                : BinaryTrustVerifier.VerifyFile(norm, false);
            trustByPath[norm] = v;

            string modStatus = "—";
            bool hasModAlert = false;
            if (pid > 4 && ( !v.IsMicrosoftRootVerified || v.IsSignatureForgedOrTampered || rowsSink.Count < 4))
            {
                ProcessModuleIntegrityReport mr;
                if (!modByPid.TryGetValue(pid, out mr))
                {
                    mr = BinaryTrustVerifier.InspectProcessModules(pid);
                    modByPid[pid] = mr;
                }
                modStatus = mr.SummaryLine;
                hasModAlert = mr.ForgedOrTamperedCount > 0 || mr.UnsignedCount > 0;
            }

            string vtStatus = "Skipped (Verified MS Root/Catalog)";
            bool vtMalicious = false;
            bool needsVt = !v.IsTrustedSignature || v.IsSignatureForgedOrTampered || v.IsUserWritablePath || hasModAlert;

            if (needsVt && cfg.EnableVirusTotalVerification)
            {
                if (!string.IsNullOrEmpty(vtKey) && vtQueriesUsed < 3)
                {
                    vtQueriesUsed++;
                    bool canAutoUpload = cfg.EnableVirusTotalAutoUpload &&
                                         !v.IsInWindowsSystemDirectory &&
                                         v.FileSizeBytes > 0 &&
                                         v.FileSizeBytes <= 25L * 1024L * 1024L;
                    VirusTotalReport vtRep = VirusTotalClient.QueryOrUploadBinary(norm, vtKey, canAutoUpload, false);
                    if (vtRep != null && vtRep.TotalEngines > 0)
                    {
                        int hits = vtRep.MaliciousCount + vtRep.SuspiciousCount;
                        vtMalicious = hits > 0;
                        vtStatus = hits > 0
                            ? string.Format("ALERT: {0}/{1} VT Engines Flagged ({2})", hits, vtRep.TotalEngines, vtRep.ThreatLabel ?? "Malicious")
                            : string.Format("CLEAN: 0/{0} VT Engines Flagged", vtRep.TotalEngines);
                    }
                    else if (vtRep != null && vtRep.UploadedForAnalysis)
                    {
                        vtStatus = "Uploaded to VirusTotal (Scan Queued)";
                    }
                    else
                    {
                        vtStatus = vtRep != null && !string.IsNullOrEmpty(vtRep.StatusMessage)
                            ? InputSecurityGuard.SanitizeBoundedText(vtRep.StatusMessage, 72, false)
                            : "Unindexed on VirusTotal";
                    }
                }
                else if (string.IsNullOrEmpty(vtKey))
                {
                    vtStatus = "Local SHA-256 Computed (Add VT API Key for cloud AV scan)";
                }
            }
            else if (!v.IsMicrosoftRootVerified && v.IsTrustedSignature)
            {
                vtStatus = "Skipped (Trusted 3rd-Party Authenticode)";
            }

            string catText = v.IsCatalogSigned
                ? ("Catalog SHA-256 OK (" + v.CatalogFileName + ")")
                : (v.IsEmbeddedSigned ? "Embedded PE Signature" : "Not in OS Catalog");

            string sigRootText = v.IsSignatureForgedOrTampered
                ? ("FORGED/TAMPERED: " + v.ForgeryAlertReason)
                : (v.IsMicrosoftRootVerified
                    ? "Genuine Microsoft Root CA"
                    : (v.IsTrustedSignature ? ("Signed · " + v.SignerSubject) : "UNSIGNED (" + v.WinVerifyTrustHex + ")"));

            string overall = (v.IsSignatureForgedOrTampered || vtMalicious)
                ? "FORGED / MALICIOUS"
                : (!v.IsTrustedSignature || hasModAlert
                    ? "SUSPICIOUS"
                    : (v.IsMicrosoftRootVerified ? "VERIFIED MICROSOFT" : "SIGNED 3RD-PARTY"));

            rowsSink.Add(new LlmBinaryVerificationRow
            {
                TimestampUtcIso = nowIso,
                ProcessName = InputSecurityGuard.SanitizeBoundedText(procName ?? v.FileName, 64, false),
                Pid = pid,
                ServiceName = InputSecurityGuard.SanitizeBoundedText(svcName ?? "", 48, false),
                FilePath = norm,
                Sha256Hex = v.Sha256Hex,
                CatalogStatus = catText,
                SignatureAndRootStatus = sigRootText,
                LoadedModulesStatus = modStatus,
                VirusTotalStatus = vtStatus,
                OverallVerdict = overall
            });

            packetSb.AppendLine(string.Format("BINARY {0} (PID {1}, Svc={2}) | Path={3} | SHA256={4} | Catalog={5} | SigRoot={6} | PaddingAnomaly={7} | Modules={8} | VT={9} | Verdict={10}",
                InputSecurityGuard.SanitizeBoundedText(procName ?? v.FileName, 48, false),
                pid,
                InputSecurityGuard.SanitizeBoundedText(svcName ?? "—", 32, false),
                InputSecurityGuard.SanitizeBoundedText(norm, 120, false),
                v.Sha256Hex,
                catText,
                InputSecurityGuard.SanitizeBoundedText(sigRootText, 80, false),
                v.HasCertPaddingAnomaly ? "YES" : "NO",
                InputSecurityGuard.SanitizeBoundedText(modStatus, 80, false),
                InputSecurityGuard.SanitizeBoundedText(vtStatus, 72, false),
                overall));
        }

        private string BuildLocalLanAndPortsTelemetryPacket(TelemetrySnapshot snap)
        {
            StringBuilder sb = new StringBuilder(1536);
            sb.AppendLine("=== LOCAL NETWORK (LAN / VIRTUAL SWITCH) PEERS & LISTENING PORTS ===");

            List<LanPeerRecord> peers = snap != null && snap.ActiveLanPeers != null ? snap.ActiveLanPeers : new List<LanPeerRecord>();
            for (int i = 0; i < peers.Count && i < 16; i++)
            {
                LanPeerRecord p = peers[i];
                if (p == null) continue;
                sb.AppendLine(string.Format("LAN_PEER IP={0} | Scope={1} | State={2} | Services={3} | Processes={4} | NIC={5}",
                    p.PeerIp,
                    p.ScopeBadge ?? "LAN",
                    p.NeighborState ?? "—",
                    InputSecurityGuard.SanitizeBoundedText(p.ActiveServices ?? "—", 64, false),
                    InputSecurityGuard.SanitizeBoundedText(p.ProcessSummary ?? "—", 72, false),
                    InputSecurityGuard.SanitizeBoundedText(p.InterfaceName ?? "—", 40, false)));
            }

            List<ConnectionRecord> conns = snap != null && snap.ActiveConnections != null ? snap.ActiveConnections : new List<ConnectionRecord>();
            int listenCnt = 0;
            for (int i = 0; i < conns.Count && listenCnt < 20; i++)
            {
                ConnectionRecord c = conns[i];
                if (c == null) continue;
                if (string.Equals(c.State, "LISTEN", StringComparison.OrdinalIgnoreCase) || c.CountryCode == "LAN")
                {
                    listenCnt++;
                    sb.AppendLine(string.Format("LOCAL_SOCKET {0} {1} | State={2} | Local={3} | Remote={4} | Proc={5} (PID {6}, Sig={7})",
                        c.Direction,
                        c.Protocol,
                        c.State ?? "ACTIVE",
                        c.LocalEndpoint ?? c.SourceEndpoint,
                        c.DestinationEndpoint ?? "—",
                        InputSecurityGuard.SanitizeBoundedText(c.ProcessDisplay ?? "", 64, false),
                        c.ProcessId,
                        c.SignatureBadge ?? "—"));
                }
            }

            if (peers.Count == 0 && listenCnt == 0)
            {
                sb.AppendLine("No active LAN peers or local sockets enumerated.");
            }
            return sb.ToString();
        }

        // =====================================================================
        // FORENSIC DISCOVERY MAP BUILDER (ForensicsWorkspaceControl PARITY)
        // =====================================================================
        private static LlmDiscoveryMapEntry BuildForensicDiscoveryMap(
            string mapId,
            string createdUtcIso,
            bool isTargeted,
            int focusPid,
            string focusProc,
            string focusEndpoint,
            string focusDomain,
            string threatLevel,
            string executiveNarrative,
            ProcessForensicReport baseTargetedForensic,
            List<LlmBinaryVerificationRow> auditedBinaries,
            List<LlmDecisionRecord> decisions,
            TelemetrySnapshot snap)
        {
            string title = isTargeted
                ? ("Targeted LLM Discovery: " + (!string.IsNullOrEmpty(focusProc) ? focusProc : (!string.IsNullOrEmpty(focusDomain) ? focusDomain : (focusEndpoint ?? ("PID " + focusPid)))))
                : string.Format("Multi-Agent Host Discovery Sweep ({0} Findings · {1} Binaries Verified)", decisions.Count, auditedBinaries.Count);

            ProcessForensicReport graphRep;
            if (isTargeted && baseTargetedForensic != null && baseTargetedForensic.GraphNodes != null && baseTargetedForensic.GraphNodes.Count > 0)
            {
                // Enrich the authentic ProcessForensicsAnalyzer graph with the LLM Director Assessment node!
                graphRep = baseTargetedForensic;
                string dirNodeId = "llm_director_0";
                string dirFull = "=== DEFENSIVE FORENSICS DIRECTOR REPORT ===\n" +
                                 "Threat Rating:   " + (threatLevel ?? "UNRATED") + "\n" +
                                 "Generated UTC:   " + createdUtcIso + "\n\n" +
                                 "Executive Findings:\n" + (executiveNarrative ?? "") + "\n";

                graphRep.GraphNodes.Insert(0, new ForensicGraphNode
                {
                    Id = dirNodeId,
                    Kind = (threatLevel == "HIGH" || threatLevel == "CRITICAL") ? "NetBlocked" : "Ancestor",
                    Tier = 0,
                    Pid = 0,
                    Title = "LLM Director Verdict: " + (threatLevel ?? "ANALYZED"),
                    Subtitle = "Director + 4 Sub-Agents Correlated Assessment",
                    DetailLine1 = TruncateText(executiveNarrative, 56),
                    DetailLine2 = string.Format("Decisions: {0}  ·  Binaries Checked: {1}", decisions.Count, auditedBinaries.Count),
                    DetailLine3 = "Click card for full multi-agent narrative",
                    Callout = "MULTI-AGENT LLM DIRECTOR",
                    Tooltip = dirFull,
                    FullDetailsText = dirFull
                });

                string heroId = "target_" + Math.Max(0, graphRep.ProcessId);
                for (int i = 0; i < graphRep.GraphNodes.Count; i++)
                {
                    if (graphRep.GraphNodes[i].Kind == "Target")
                    {
                        heroId = graphRep.GraphNodes[i].Id;
                        break;
                    }
                }
                graphRep.GraphEdges.Add(new ForensicGraphEdge
                {
                    FromId = dirNodeId,
                    ToId = heroId,
                    Label = "DirectorAssessed",
                    IsSpine = true
                });
            }
            else
            {
                // Build a clean multi-tier System Discovery Map from Director + Sub-Agents + Binary Audits + Traffic Decisions!
                graphRep = new ProcessForensicReport
                {
                    ProcessId = focusPid,
                    ParentProcessId = 0,
                    ParentProcessDisplay = "Multi-Agent Defensive Sweep",
                    ProcessName = title,
                    ProcessStatus = "Analyzed",
                    CommandLine = "Director + 4 Sub-Agents (Web, Services/Processes, Binary Catalog/VT, Local IP/Ports)",
                    ExecutablePath = snap != null && !string.IsNullOrEmpty(snap.ActiveInterfaceName) ? ("Host NIC: " + snap.ActiveInterfaceName + " (" + (snap.ActiveInterfaceIp ?? "Active") + ")") : "Local Host",
                    ExecutableExists = false,
                    SignatureSummary = "Threat Rating: " + (threatLevel ?? "UNRATED"),
                    BinaryTrustSummary = string.Format("{0} binaries verified via Windows Security Catalog & Microsoft Root CA", auditedBinaries.Count),
                    AssociatedService = string.Format("{0} Decisions ({1} Binaries Audited)", decisions.Count, auditedBinaries.Count),
                    ServiceDescription = executiveNarrative,
                    RunCountTotal = auditedBinaries.Count,
                    NetworkSessionsLogged = decisions.Count,
                    RunCountSummary = string.Format("{0} LLM decisions · {1} binary hash/signature audits", decisions.Count, auditedBinaries.Count),
                    InstallDate = UserDisplaySettings.Current.FormatDate(DateTime.UtcNow),
                    InstallTime = UserDisplaySettings.Current.FormatTime(DateTime.UtcNow),
                    InstalledByAccount = "WinSecurePC LLM Director",
                    LastExecutedLocal = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"),
                    InvestigatedAtLocal = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss")
                };

                string hubId = "target_hub";
                string hubFull = "=== MULTI-AGENT FORENSIC DISCOVERY REPORT ===\n" +
                                 "Threat Level:    " + (threatLevel ?? "UNRATED") + "\n" +
                                 "Timestamp:       " + createdUtcIso + "\n" +
                                 "Decisions:       " + decisions.Count + "\n" +
                                 "Binaries Checked:" + auditedBinaries.Count + "\n\n" +
                                 "Director Executive Summary:\n" + (executiveNarrative ?? "");

                // Tier 0: Sub-Agent Telemetry Sources
                string subSrcId = "parent_agents";
                graphRep.GraphNodes.Add(new ForensicGraphNode
                {
                    Id = subSrcId,
                    Kind = "Ancestor",
                    Tier = 0,
                    Pid = 0,
                    Title = "4 Specialist Sub-Agents",
                    Subtitle = "Web · Services/Processes · Binary Hash/VT · Local LAN/Ports",
                    DetailLine1 = string.Format("Audited {0} binaries & live host sockets", auditedBinaries.Count),
                    DetailLine2 = "Microsoft .cat SHA-256 + Root Anti-Clone Active",
                    DetailLine3 = "Zero Arbitrary Egress · C# Safety Gate Enforced",
                    Callout = "SUB-AGENT TELEMETRY CORRELATION",
                    Tooltip = hubFull,
                    FullDetailsText = hubFull
                });

                // Tier 1: Director Synthesis Hero Hub
                graphRep.GraphNodes.Add(new ForensicGraphNode
                {
                    Id = hubId,
                    Kind = "Target",
                    Tier = 1,
                    Pid = 0,
                    Title = "Defensive Forensics Director  [" + (threatLevel ?? "REPORT") + "]",
                    Subtitle = TruncateText(executiveNarrative, 60),
                    DetailLine1 = string.Format("Decisions Issued: {0}  ·  Binaries Verified: {1}", decisions.Count, auditedBinaries.Count),
                    DetailLine2 = snap != null ? string.Format("Live Flows: {0}  ·  LAN Peers: {1}", snap.ActiveAllowedConnections, snap.ActiveLanPeers != null ? snap.ActiveLanPeers.Count : 0) : "",
                    DetailLine3 = "Click any node card to inspect full forensic evidence",
                    Callout = "LLM DIRECTOR DISCOVERY HUB",
                    Tooltip = hubFull,
                    FullDetailsText = hubFull
                });
                graphRep.GraphEdges.Add(new ForensicGraphEdge
                {
                    FromId = subSrcId,
                    ToId = hubId,
                    Label = "SynthesizedReports",
                    IsSpine = true
                });

                // Tier 2: Audited Process / Service / Binary Nodes (up to 6 most significant)
                Dictionary<string, string> procNodeByKey = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                for (int i = 0; i < auditedBinaries.Count && i < 6; i++)
                {
                    LlmBinaryVerificationRow b = auditedBinaries[i];
                    string bId = "bin_" + i;
                    bool bBad = b.OverallVerdict == "FORGED / MALICIOUS" || b.OverallVerdict == "SUSPICIOUS";
                    string bFull = string.Format(
                        "Process / Binary:     {0}\n" +
                        "File Path:            {1}\n" +
                        "SHA-256 Digest:       {2}\n" +
                        "Microsoft Catalog:    {3}\n" +
                        "Signature & Root CA:  {4}\n" +
                        "Loaded DLLs:          {5}\n" +
                        "VirusTotal Status:    {6}\n" +
                        "Overall Verdict:      {7}",
                        b.ProcessAndPidDisplay, b.FilePath, b.Sha256Hex, b.CatalogStatus,
                        b.SignatureAndRootStatus, b.LoadedModulesStatus, b.VirusTotalStatus, b.OverallVerdict);

                    graphRep.GraphNodes.Add(new ForensicGraphNode
                    {
                        Id = bId,
                        Kind = bBad ? "Child" : "Website",
                        Tier = 2,
                        Pid = b.Pid,
                        Title = b.ProcessAndPidDisplay,
                        Subtitle = b.OverallVerdict + " · " + TruncateText(b.CatalogStatus, 34),
                        DetailLine1 = "Sig: " + TruncateText(b.SignatureAndRootStatus, 48),
                        DetailLine2 = "SHA256: " + (!string.IsNullOrEmpty(b.Sha256Hex) && b.Sha256Hex.Length >= 20 ? (b.Sha256Hex.Substring(0, 20) + "…") : "—"),
                        DetailLine3 = "VT: " + TruncateText(b.VirusTotalStatus, 48),
                        Callout = bBad ? "FLAGGED BINARY / PROCESS" : "VERIFIED HOST BINARY",
                        Tooltip = bFull,
                        FullDetailsText = bFull
                    });
                    graphRep.GraphEdges.Add(new ForensicGraphEdge
                    {
                        FromId = hubId,
                        ToId = bId,
                        Label = bBad ? "BinaryAlert" : "CatalogVerified",
                        IsBlocked = bBad
                    });

                    if (!string.IsNullOrEmpty(b.ProcessName) && !procNodeByKey.ContainsKey(b.ProcessName))
                    {
                        procNodeByKey[b.ProcessName] = bId;
                    }
                }

                // Tier 3/4: Decision & Network Traffic Nodes (up to 8)
                for (int i = 0; i < decisions.Count && i < 8; i++)
                {
                    LlmDecisionRecord d = decisions[i];
                    string dId = "dec_node_" + i;
                    bool isBad = d.Decision == "BLOCKED" || d.Decision == "USER_BLOCKED" || d.Decision == "SUSPICIOUS" ||
                                 d.Decision == "PROCESS_KILLED" || d.Decision == "SERVICE_STOPPED";
                    string dFull = string.Format(
                        "Decision:             {0} ({1})\n" +
                        "Category:             {2}\n" +
                        "Process / Service:    {3}\n" +
                        "Target:               {4}\n" +
                        "Action Taken:         {5}\n\n" +
                        "Forensic Evidence:\n{6}",
                        d.Decision, d.Severity, d.Category, d.ProcessServiceDisplay,
                        d.TargetDisplay, d.ActionTaken, d.EvidenceSummary);

                    string parentId = hubId;
                    if (!string.IsNullOrEmpty(d.ProcessName) && procNodeByKey.ContainsKey(d.ProcessName))
                    {
                        parentId = procNodeByKey[d.ProcessName];
                    }

                    graphRep.GraphNodes.Add(new ForensicGraphNode
                    {
                        Id = dId,
                        Kind = isBad ? "NetBlocked" : "NetAllowed",
                        Tier = parentId == hubId ? 2 : 4,
                        Pid = d.Pid,
                        Title = "[" + d.Decision + "] " + TruncateText(d.TargetDisplay, 38),
                        Subtitle = d.Category + " · " + d.ProcessServiceDisplay,
                        DetailLine1 = TruncateText(d.ActionTaken, 50),
                        DetailLine2 = TruncateText(d.EvidenceSummary, 50),
                        DetailLine3 = d.DisplayDateTime,
                        Callout = "LLM " + d.Decision + " (" + d.Severity + ")",
                        Tooltip = dFull,
                        FullDetailsText = dFull,
                        TargetDomain = d.TargetDomain ?? "",
                        TargetIp = d.TargetIp ?? ""
                    });
                    graphRep.GraphEdges.Add(new ForensicGraphEdge
                    {
                        FromId = parentId,
                        ToId = dId,
                        Label = d.Decision,
                        IsBlocked = isBad
                    });

                    graphRep.ExecutionHistory.Add(new ForensicHistoryEntry
                    {
                        TimestampLocal = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"),
                        Source = d.Decision + " (" + d.Category + ")",
                        Detail = d.TargetDisplay + " — " + d.EvidenceSummary
                    });
                }
            }

            return new LlmDiscoveryMapEntry
            {
                MapId = mapId,
                CreatedUtcIso = createdUtcIso,
                Title = title,
                TargetSummary = isTargeted ? (focusProc ?? focusDomain ?? focusEndpoint ?? ("PID " + focusPid)) : "Full System Multi-Agent Sweep",
                ThreatLevel = string.IsNullOrEmpty(threatLevel) ? "REPORT" : threatLevel,
                ExecutiveNarrative = executiveNarrative,
                MapReport = graphRep
            };
        }

        // =====================================================================
        // MULTI-PROVIDER BOUNDED HTTP JSON CLIENT (STRICT EGRESS GUARDED)
        // =====================================================================
        public EmbeddedLlamaRuntime EmbeddedRuntime
        {
            get { return _embeddedLlama; }
        }

        public BlueTeamLogicGateEngine LogicGates
        {
            get { return _logicGates; }
        }

        public OfficialGgufModelProvisioner ModelProvisioner
        {
            get { return _modelProvisioner; }
        }

        public bool BeginProvisionOfficialGgufModels(bool want3B4B, bool want8B9B, bool overrideGate, out string statusMessage)
        {
            if (_modelProvisioner == null)
            {
                statusMessage = "Official GGUF model provisioner unavailable.";
                return false;
            }
            return _modelProvisioner.BeginAutoProvisionSelectedTiersAsync(
                want3B4B,
                want8B9B,
                overrideGate,
                delegate(string installedPath, int recommendedNgl)
                {
                    lock (_sync)
                    {
                        _settings.EmbeddedGgufModelPath = installedPath;
                        _settings.EmbeddedGpuLayers = recommendedNgl;
                        PersistSettingsEncrypted(_settings);
                    }
                    if (_embeddedLlama != null)
                    {
                        try { _embeddedLlama.ScanModelOnly(installedPath); } catch { }
                    }
                },
                out statusMessage);
        }

        public LogicGateSweepReport EvaluateLogicGatesNow()
        {
            if (_logicGates == null) return new LogicGateSweepReport();

            LlmSettingsConfig cfgSnap;
            HashSet<string> allowedSnap;
            HashSet<string> ignoredSnap;
            lock (_sync)
            {
                if (!_settings.EnableBlueTeamLogicGates)
                {
                    return _logicGates.GetLatestReport();
                }
                cfgSnap = _settings;
                allowedSnap = new HashSet<string>(_userAllowedTargets, StringComparer.OrdinalIgnoreCase);
                ignoredSnap = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                for (int i = 0; i < _ignoredRules.Count; i++) ignoredSnap.Add(_ignoredRules[i].IgnoreKey);
            }

            TelemetrySnapshot snap = _engine != null
                ? _engine.GetSnapshot()
                : (ExternalSnapshotProvider != null ? (ExternalSnapshotProvider() ?? new TelemetrySnapshot()) : new TelemetrySnapshot());
            IList<IngestedWindowsEventRecord> osEvents = (_engine != null && _engine.TelemetryDb != null)
                ? _engine.TelemetryDb.QueryRecentEvents(160, null, null)
                : null;

            LogicGateSweepReport rep = _logicGates.EvaluateLiveSystem(
                snap,
                osEvents,
                cfgSnap,
                allowedSnap,
                delegate(string ip, string dom, string proc)
                {
                    if (_engine == null) return false;
                    if (_engine.IsTargetAlreadyBlockedByPolicy(ip, dom)) return true;
                    bool needsElev;
                    string fwMsg;
                    string cleanActor = LlmActionSafetyGate.StripLlmDirectorPrefixes(proc ?? "");
                    if (!string.IsNullOrEmpty(ip))
                    {
                        return _engine.SetConnectionFirewallRule(ip, dom ?? "", "LogicGate:" + cleanActor, true, out needsElev, out fwMsg);
                    }
                    if (!string.IsNullOrEmpty(dom))
                    {
                        return _engine.AddQuickBlockRule(dom, 0, out needsElev, out fwMsg);
                    }
                    return false;
                });

            // Mirror high-signal (>= 50 pts) stacked Logic Gate detections into the Decisions Ledger so the user can review/Allow/Block/Ignore
            if (rep != null && rep.TopAssessments != null && rep.TopAssessments.Count > 0)
            {
                string nowIso = DateTime.UtcNow.ToString("o");
                bool changed = false;
                lock (_sync)
                {
                    for (int i = 0; i < rep.TopAssessments.Count && i < 6; i++)
                    {
                        LogicGateActorAssessment a = rep.TopAssessments[i];
                        if (a == null || a.RuleGateScore < 50) continue;

                        string tDisp = !string.IsNullOrEmpty(a.PrimaryRemoteDomain)
                            ? (a.PrimaryRemoteDomain + (!string.IsNullOrEmpty(a.PrimaryRemoteIp) ? (" (" + a.PrimaryRemoteIp + ")") : ""))
                            : (!string.IsNullOrEmpty(a.PrimaryRemoteIp) ? (a.PrimaryRemoteIp + ":" + a.PrimaryRemotePort) : a.ProcessName);
                        string igKey = BuildIgnoreKey("Logic Gate", a.ProcessName, tDisp);
                        bool isIg = ignoredSnap.Contains(igKey);

                        StringBuilder evSb = new StringBuilder();
                        evSb.AppendFormat(CultureInfo.InvariantCulture, "[5-Layer Logic Gate · Score {0}/100] ", a.RuleGateScore);
                        for (int c = 0; c < a.Indicators.Count; c++)
                        {
                            if (c > 0) evSb.Append(" | ");
                            evSb.Append(a.Indicators[c].Evidence);
                        }

                        UpsertDecisionLocked(new LlmDecisionRecord
                        {
                            Id = "gate_" + Guid.NewGuid().ToString("N").Substring(0, 8),
                            TimestampUtcIso = nowIso,
                            SourceAgent = "5-Layer Logic Gate",
                            Decision = a.RecommendedDecision,
                            Category = "Logic Gate",
                            Severity = a.ThreatLevel,
                            ProcessName = a.ProcessName,
                            Pid = a.Pid,
                            ServiceName = a.ServiceName,
                            BinaryPath = a.BinaryPath,
                            TargetIp = a.PrimaryRemoteIp,
                            TargetDomain = a.PrimaryRemoteDomain,
                            TargetPort = a.PrimaryRemotePort,
                            TargetDisplay = tDisp,
                            ActionTaken = a.RecommendedDecision == "BLOCKED" && cfgSnap.LogicGateAutoContainHighConfidence
                                ? "Auto-Contained by 5-Layer Logic Gate (>=75 pts stacked clues)"
                                : "Flagged by 5-Layer CPU Logic Gate (0 MB VRAM)",
                            EvidenceSummary = evSb.ToString(),
                            IsIgnored = isIg,
                            IgnoreKey = igKey
                        });
                        changed = true;
                    }
                    if (changed) PersistStateLocked();
                }
            }

            // If 80/20 Smart Auto mode is active and the 5-Layer Logic Gate crossed an escalation threshold, trigger immediate LLM sweep!
            if (rep != null && rep.ShouldWakeLlm8020Gate)
            {
                bool shouldWakeNow;
                lock (_sync)
                {
                    shouldWakeNow = _settings.ActivateLlm && _operatingMode == "Auto" && _settings.LogicGateSmart8020EscalationOnly;
                }
                if (shouldWakeNow)
                {
                    StartSweepBackground(0, null, null, null, null, false);
                }
            }

            return rep;
        }

        public bool TryAnswerReadOnlyForensicChat(string operatorQuestion, string liveContext, out string answerText)
        {
            answerText = null;
            LlmSettingsConfig cfg;
            lock (_sync)
            {
                if (!_settings.ActivateLlm) return false;
                cfg = _settings;
            }

            string boundary = Guid.NewGuid().ToString("N").Substring(0, 12);
            string sysPrompt =
                "You are WinSecurePC's Air-Gapped Blue-Team Defensive Forensics Analyst responding over the operator's authenticated private Discord channel. " +
                "STRICT SECURITY INVARIANTS: You have ZERO ability to delete files, modify the OS, run commands, or install software. " +
                "Never invent or fabricate statistics, IPs, or findings — analyze ONLY the real measured telemetry below in concise, plain English.";
            string usrMsg =
                "<MEASURED_HOST_TELEMETRY_" + boundary + ">\n" +
                (liveContext ?? "") +
                "\n</MEASURED_HOST_TELEMETRY_" + boundary + ">\n\n" +
                "<OPERATOR_QUERY_" + boundary + ">\n" +
                InputSecurityGuard.SanitizeBoundedText(operatorQuestion ?? "", 800, true) +
                "\n</OPERATOR_QUERY_" + boundary + ">";

            string err;
            return TryInvokeLlmChat(cfg, sysPrompt, usrMsg, 550, out answerText, out err);
        }

        private bool TryInvokeLlmChat(
            LlmSettingsConfig cfg,
            string systemPrompt,
            string userMessage,
            int maxTokens,
            out string assistantText,
            out string errorMessage)
        {
            if (cfg != null && string.Equals(cfg.ConnectionType, "Embedded", StringComparison.OrdinalIgnoreCase))
            {
                assistantText = null;
                if (_embeddedLlama == null)
                {
                    errorMessage = "Embedded llama.cpp sandbox runtime is unavailable.";
                    return false;
                }
                int boundPort;
                Action<string> regWfp = _engine != null
                    ? new Action<string>(_engine.RegisterSandboxedLlamaExeForWfpAirGap)
                    : null;
                if (!_embeddedLlama.EnsureStarted(
                        cfg.EmbeddedLlamaServerExePath,
                        cfg.EmbeddedGgufModelPath,
                        cfg.EmbeddedGpuLayers,
                        cfg.EmbeddedContextSize,
                        !cfg.OverrideHardwareAndAdvisoryGate,
                        regWfp,
                        out boundPort,
                        out errorMessage))
                {
                    return false;
                }

                LlmSettingsConfig sandboxLocalCfg = new LlmSettingsConfig
                {
                    ActivateLlm = true,
                    ConnectionType = "Local",
                    LocalBaseUrl = "http://127.0.0.1",
                    LocalPort = boundPort,
                    LocalModelName = !string.IsNullOrEmpty(cfg.EmbeddedGgufModelPath)
                        ? Path.GetFileNameWithoutExtension(cfg.EmbeddedGgufModelPath)
                        : "local-gguf",
                    LocalAuthToken = _embeddedLlama.ReadSessionBearerToken(),
                    RequestTimeoutSeconds = Math.Max(30, cfg.RequestTimeoutSeconds)
                };
                return TryInvokeLlmChatStatic(sandboxLocalCfg, systemPrompt, userMessage, maxTokens, this, out assistantText, out errorMessage);
            }

            if (cfg != null &&
                string.Equals(cfg.ConnectionType, "Local", StringComparison.OrdinalIgnoreCase) &&
                cfg.EnableManagedSshTunnel &&
                _sshTunnel != null)
            {
                string tunnelErr;
                if (!_sshTunnel.EnsureTunnelHealthy(cfg, out tunnelErr))
                {
                    assistantText = null;
                    errorMessage = "Managed SSH tunnel check failed: " + (tunnelErr ?? "unable to open configured local port.");
                    return false;
                }
            }

            return TryInvokeLlmChatStatic(cfg, systemPrompt, userMessage, maxTokens, this, out assistantText, out errorMessage);
        }

        private void RecordMeasuredTokenUsage(int promptTokens, int completionTokens)
        {
            if (promptTokens <= 0 && completionTokens <= 0)
            {
                Interlocked.Increment(ref _completedQueriesCount);
                return;
            }
            int p = Math.Max(0, promptTokens);
            int c = Math.Max(0, completionTokens);
            lock (_sync)
            {
                _lastPromptTokens = p;
                _lastCompletionTokens = c;
                _activeContextUsedTokens = p + c;
                _completedQueriesCount++;
            }
        }

        public void ResetSessionContextCounter()
        {
            lock (_sync)
            {
                _lastPromptTokens = 0;
                _lastCompletionTokens = 0;
                _activeContextUsedTokens = 0;
            }
        }

        public void BuildBannerEngineAndContextStatus(
            out LlmBannerEngineStatusDto engineDto,
            out LlmBannerContextStatusDto contextDto)
        {
            LlmSettingsConfig cfg;
            string opMode;
            string activeAgent;
            string lastErr;
            int usedTok;
            int pTok;
            int cTok;
            int completedCnt;
            lock (_sync)
            {
                cfg = _settings != null ? _settings.ToSafeClientCopy() : new LlmSettingsConfig();
                if (_settings != null)
                {
                    cfg.HasCloudApiKey = !string.IsNullOrEmpty(_settings.CloudApiKey);
                    cfg.HasLocalAuthToken = !string.IsNullOrEmpty(_settings.LocalAuthToken);
                }
                opMode = _operatingMode;
                activeAgent = _activeAgentName;
                lastErr = _lastErrorDetail;
                usedTok = _activeContextUsedTokens;
                pTok = _lastPromptTokens;
                cTok = _lastCompletionTokens;
                completedCnt = _completedQueriesCount;
            }

            bool sweeping = IsActiveUncancelledSweepRunning();
            bool provisioning = (_modelProvisioner != null && _modelProvisioner.IsBusy) ||
                                (_embeddedLlama != null && _embeddedLlama.IsInstalling);

            string connType = (cfg.ConnectionType ?? "Local").Trim();
            int maxCtx = ResolveConfiguredMaxContextTokens(cfg);
            string rawModelName = ResolveActiveModelLabel(cfg);
            string shortWithCtx = FormatShortModelWithContext(rawModelName, maxCtx);

            engineDto = new LlmBannerEngineStatusDto();
            if (provisioning)
            {
                engineDto.State = "loading";
                engineDto.BadgeLabel = "SWAPPING";
                engineDto.ModelShort = "PROVISIONING...";
                engineDto.IsSwappingOrActive = true;
            }
            else if (sweeping)
            {
                engineDto.State = "analyzing";
                engineDto.BadgeLabel = "ANALYZING";
                engineDto.ModelShort = shortWithCtx;
                engineDto.IsSwappingOrActive = true;
            }
            else if (string.Equals(connType, "Cloud", StringComparison.OrdinalIgnoreCase))
            {
                if (cfg.HasCloudApiKey)
                {
                    engineDto.State = "loaded";
                    engineDto.BadgeLabel = "☁ CLOUD API";
                    engineDto.ModelShort = shortWithCtx;
                    engineDto.IsCloudEgress = true;
                }
                else
                {
                    engineDto.State = "offline";
                    engineDto.BadgeLabel = "OFFLINE";
                    engineDto.ModelShort = "API KEY REQUIRED";
                }
            }
            else if (string.Equals(connType, "Embedded", StringComparison.OrdinalIgnoreCase))
            {
                GgufModelRuntimeStatus rt = _embeddedLlama != null ? _embeddedLlama.GetRuntimeStatus(cfg) : null;
                bool hasModel = !string.IsNullOrWhiteSpace(cfg.EmbeddedGgufModelPath) && File.Exists(cfg.EmbeddedGgufModelPath);
                bool hasServer = rt != null && rt.LlamaServerInstalled;
                if ((rt != null && rt.RuntimeRunning) || (hasModel && hasServer && string.IsNullOrEmpty(lastErr)))
                {
                    engineDto.State = "loaded";
                    engineDto.BadgeLabel = "READY";
                    engineDto.ModelShort = shortWithCtx;
                }
                else if (hasModel && hasServer)
                {
                    engineDto.State = "standby";
                    engineDto.BadgeLabel = "STANDBY";
                    engineDto.ModelShort = shortWithCtx;
                }
                else
                {
                    engineDto.State = "offline";
                    engineDto.BadgeLabel = "OFFLINE";
                    engineDto.ModelShort = !hasModel ? "NO .GGUF SELECTED" : "LLAMA.CPP NEEDED";
                }
            }
            else
            {
                bool reachable = ProbeLocalEndpointReachableCached(cfg);
                if (reachable)
                {
                    engineDto.State = "loaded";
                    engineDto.BadgeLabel = "READY";
                    engineDto.ModelShort = shortWithCtx;
                }
                else
                {
                    engineDto.State = "offline";
                    engineDto.BadgeLabel = "OFFLINE";
                    engineDto.ModelShort = shortWithCtx;
                }
            }

            if (usedTok > maxCtx && maxCtx > 0) maxCtx = usedTok;
            double pct = maxCtx > 0 ? Math.Round((usedTok * 100.0) / maxCtx, 1) : 0.0;
            contextDto = new LlmBannerContextStatusDto
            {
                UsedTokens = usedTok,
                MaxTokens = maxCtx,
                UsedPct = pct,
                LastPromptTokens = pTok,
                LastCompletionTokens = cTok,
                IsProcessing = sweeping,
                EngineDisplay = string.Format(CultureInfo.InvariantCulture, "{0} ({1} · {2})",
                    string.IsNullOrEmpty(rawModelName) ? "Standby" : rawModelName,
                    connType,
                    opMode),
                VaultStatusDisplay = _pqcVault != null ? "CNSA 2.0 Dual-PQC Sealed" : "DPAPI Sealed",
                ActiveActivityText = sweeping && !string.IsNullOrEmpty(activeAgent) ? activeAgent : "",
                CompletedSweepsCount = completedCnt
            };
        }

        private bool ProbeLocalEndpointReachableCached(LlmSettingsConfig cfg)
        {
            if (TestTransportOverride != null) return true;
            string host = cfg != null ? cfg.ExtractConfiguredLocalHost() : "127.0.0.1";
            int port = cfg != null && cfg.LocalPort > 0 ? cfg.LocalPort : 11434;
            string key = host + ":" + port;

            lock (_sync)
            {
                if (string.Equals(_cachedLocalProbeKey, key, StringComparison.OrdinalIgnoreCase) &&
                    (DateTime.UtcNow - _lastLocalReachabilityProbeUtc).TotalSeconds < 6.0)
                {
                    return _cachedLocalSocketReachable;
                }
            }

            bool ok = false;
            try
            {
                using (System.Net.Sockets.TcpClient tcp = new System.Net.Sockets.TcpClient())
                {
                    IAsyncResult ar = tcp.BeginConnect(host, port, null, null);
                    if (ar.AsyncWaitHandle.WaitOne(320))
                    {
                        tcp.EndConnect(ar);
                        ok = tcp.Connected;
                    }
                }
            }
            catch { ok = false; }

            lock (_sync)
            {
                _cachedLocalProbeKey = key;
                _cachedLocalSocketReachable = ok;
                _lastLocalReachabilityProbeUtc = DateTime.UtcNow;
            }
            return ok;
        }

        private static int ResolveConfiguredMaxContextTokens(LlmSettingsConfig cfg)
        {
            if (cfg == null) return 8192;
            string ct = (cfg.ConnectionType ?? "Local").Trim();
            if (string.Equals(ct, "Cloud", StringComparison.OrdinalIgnoreCase))
            {
                string prov = (cfg.CloudProvider ?? "").ToUpperInvariant();
                if (prov.Contains("ANTHROPIC") || prov.Contains("CLAUDE")) return 200000;
                if (prov.Contains("GEMINI") || prov.Contains("GOOGLE")) return 1048576;
                return 128000;
            }
            if (cfg.EmbeddedContextSize >= 2048) return cfg.EmbeddedContextSize;
            return 8192;
        }

        private static string ResolveActiveModelLabel(LlmSettingsConfig cfg)
        {
            if (cfg == null) return "Standby";
            string ct = (cfg.ConnectionType ?? "Local").Trim();
            if (string.Equals(ct, "Embedded", StringComparison.OrdinalIgnoreCase))
            {
                if (!string.IsNullOrWhiteSpace(cfg.EmbeddedGgufModelPath))
                {
                    return Path.GetFileNameWithoutExtension(cfg.EmbeddedGgufModelPath);
                }
                return "Sandboxed-GGUF";
            }
            if (string.Equals(ct, "Cloud", StringComparison.OrdinalIgnoreCase))
            {
                return !string.IsNullOrWhiteSpace(cfg.CloudModelName) ? cfg.CloudModelName.Trim() : (cfg.CloudProvider ?? "Cloud-LLM");
            }
            return !string.IsNullOrWhiteSpace(cfg.LocalModelName) ? cfg.LocalModelName.Trim() : "Local-LLM";
        }

        private static string FormatShortModelWithContext(string modelId, int maxCtx)
        {
            string clean = (modelId ?? "Standby").Trim();
            if (clean.EndsWith(".gguf", StringComparison.OrdinalIgnoreCase))
            {
                clean = clean.Substring(0, clean.Length - 5);
            }
            if (clean.Length > 24)
            {
                clean = clean.Substring(0, 22) + "..";
            }
            if (maxCtx <= 0) return clean;
            double k = maxCtx / 1024.0;
            string badge = k >= 1000.0
                ? string.Format(CultureInfo.InvariantCulture, "{0:0}M", k / 1024.0)
                : (Math.Abs(k - Math.Round(k)) < 0.05
                    ? string.Format(CultureInfo.InvariantCulture, "{0:0}K", Math.Round(k))
                    : string.Format(CultureInfo.InvariantCulture, "{0:0.0}K", k));
            return string.Format(CultureInfo.InvariantCulture, "{0} ({1})", clean, badge);
        }

        private static bool TryInvokeLlmChatStatic(
            LlmSettingsConfig cfg,
            string systemPrompt,
            string userMessage,
            int maxTokens,
            out string assistantText,
            out string errorMessage)
        {
            return TryInvokeLlmChatStatic(cfg, systemPrompt, userMessage, maxTokens, null, out assistantText, out errorMessage);
        }

        private static bool TryInvokeLlmChatStatic(
            LlmSettingsConfig cfg,
            string systemPrompt,
            string userMessage,
            int maxTokens,
            LlmDefenseEngine usageSink,
            out string assistantText,
            out string errorMessage)
        {
            assistantText = null;
            errorMessage = null;

            if (cfg == null)
            {
                errorMessage = "LLM configuration is missing.";
                return false;
            }

            try
            {
                ServicePointManager.SecurityProtocol |= (SecurityProtocolType)3072; // TLS 1.2
                ServicePointManager.SecurityProtocol |= (SecurityProtocolType)0x3000; // TLS 1.3 when supported
            }
            catch { }

            JavaScriptSerializer ser = new JavaScriptSerializer { MaxJsonLength = 4 * 1024 * 1024 };

            if (string.Equals(cfg.ConnectionType, "Local", StringComparison.OrdinalIgnoreCase))
            {
                string baseClean = (cfg.LocalBaseUrl ?? "http://127.0.0.1").TrimEnd('/');
                string openAiCompatUrl = baseClean + ":" + cfg.LocalPort + "/v1/chat/completions";
                Dictionary<string, object> oaiPayload = BuildOpenAiChatPayload(cfg.LocalModelName, systemPrompt, userMessage, maxTokens);
                string reqJson = ser.Serialize(oaiPayload);

                int status;
                string rawResp;
                string err;
                bool okPost = SendSandboxedJsonPost(openAiCompatUrl, cfg, "Bearer", cfg.LocalAuthToken, null, reqJson, out status, out rawResp, out err);

                // Loopback-only protocol resilience: if operator entered https:// on strict loopback (127.0.0.1 / localhost / ::1)
                // where a local or SSH-tunneled LLM server speaks plaintext HTTP on loopback, retry http:// on the exact configured loopback host:port!
                if (!okPost && status == 0 && baseClean.StartsWith("https://", StringComparison.OrdinalIgnoreCase) &&
                    IsStrictLoopbackHost(cfg.ExtractConfiguredLocalHost()) &&
                    !string.IsNullOrEmpty(err) &&
                    (err.IndexOf("SecureChannelFailure", StringComparison.OrdinalIgnoreCase) >= 0 ||
                     err.IndexOf("SSL", StringComparison.OrdinalIgnoreCase) >= 0 ||
                     err.IndexOf("TLS", StringComparison.OrdinalIgnoreCase) >= 0))
                {
                    string loopbackHttpBase = "http://" + baseClean.Substring("https://".Length);
                    LlmSettingsConfig loopbackHttpCfg = cfg.ToSafeClientCopy();
                    loopbackHttpCfg.LocalBaseUrl = loopbackHttpBase;
                    loopbackHttpCfg.LocalAuthToken = cfg.LocalAuthToken;
                    string retryUrl = loopbackHttpBase + ":" + cfg.LocalPort + "/v1/chat/completions";
                    if (SendSandboxedJsonPost(retryUrl, loopbackHttpCfg, "Bearer", cfg.LocalAuthToken, null, reqJson, out status, out rawResp, out err))
                    {
                        baseClean = loopbackHttpBase;
                        cfg = loopbackHttpCfg;
                        openAiCompatUrl = retryUrl;
                        okPost = true;
                    }
                }

                if (okPost)
                {
                    int pTok;
                    int cTok;
                    if (TryExtractOpenAiAssistantText(ser, rawResp, out assistantText, out pTok, out cTok))
                    {
                        if (usageSink != null) usageSink.RecordMeasuredTokenUsage(pTok, cTok);
                        return true;
                    }
                    err = string.Format("Endpoint {0} returned HTTP {1} but response was not valid OpenAI chat JSON (body: {2})",
                        openAiCompatUrl, status, TruncateText(rawResp ?? "", 140));
                }

                // Automatic fallback to native Ollama /api/chat when /v1/chat/completions returns 404 or 405
                if (status == 404 || status == 405)
                {
                    string firstErr = err;
                    string ollamaUrl = baseClean + ":" + cfg.LocalPort + "/api/chat";
                    Dictionary<string, object> ollamaPayload = new Dictionary<string, object>();
                    ollamaPayload["model"] = cfg.LocalModelName;
                    ollamaPayload["stream"] = false;
                    ollamaPayload["messages"] = new object[]
                    {
                        new Dictionary<string, object> { { "role", "system" }, { "content", systemPrompt } },
                        new Dictionary<string, object> { { "role", "user" }, { "content", userMessage } }
                    };

                    int olStatus;
                    string olRaw;
                    string olErr;
                    if (SendSandboxedJsonPost(ollamaUrl, cfg, "Bearer", cfg.LocalAuthToken, null, ser.Serialize(ollamaPayload), out olStatus, out olRaw, out olErr))
                    {
                        int olP;
                        int olC;
                        if (TryExtractOllamaAssistantText(ser, olRaw, out assistantText, out olP, out olC))
                        {
                            if (usageSink != null) usageSink.RecordMeasuredTokenUsage(olP, olC);
                            return true;
                        }
                        olErr = string.Format("Ollama {0} returned HTTP {1} with unexpected payload ({2})",
                            ollamaUrl, olStatus, TruncateText(olRaw ?? "", 140));
                    }
                    errorMessage = string.Format("Primary {0} failed ({1}); Ollama fallback {2} failed ({3})",
                        openAiCompatUrl, firstErr ?? ("HTTP " + status), ollamaUrl, olErr ?? ("HTTP " + olStatus));
                    return false;
                }

                errorMessage = err ?? ("Local LLM HTTP " + status + " at " + openAiCompatUrl);
                return false;
            }

            // Cloud LLM Providers
            if (string.IsNullOrWhiteSpace(cfg.CloudApiKey))
            {
                errorMessage = "Enter an API Key for " + cfg.CloudProvider + " in Settings -> LLM.";
                return false;
            }

            string provider = cfg.CloudProvider ?? "OpenAI (ChatGPT)";

            // A. Anthropic Claude (/v1/messages)
            if (provider.IndexOf("Anthropic", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                string url = "https://api.anthropic.com/v1/messages";
                Dictionary<string, object> body = new Dictionary<string, object>();
                body["model"] = cfg.CloudModelName;
                body["max_tokens"] = maxTokens;
                body["temperature"] = 0.1;
                body["system"] = systemPrompt;
                body["messages"] = new object[]
                {
                    new Dictionary<string, object> { { "role", "user" }, { "content", userMessage } }
                };
                Dictionary<string, string> extraHeaders = new Dictionary<string, string>();
                extraHeaders["anthropic-version"] = "2023-06-01";

                int code;
                string raw;
                string err;
                if (SendSandboxedJsonPost(url, cfg, "x-api-key", cfg.CloudApiKey, extraHeaders, ser.Serialize(body), out code, out raw, out err))
                {
                    int anP;
                    int anC;
                    if (TryExtractAnthropicAssistantText(ser, raw, out assistantText, out anP, out anC))
                    {
                        if (usageSink != null) usageSink.RecordMeasuredTokenUsage(anP, anC);
                        return true;
                    }
                }
                errorMessage = err ?? ("Anthropic API HTTP " + code);
                return false;
            }

            // B. Google Gemini (/v1beta/models/{model}:generateContent using x-goog-api-key header — never leaks key in URL!)
            if (provider.IndexOf("Gemini", StringComparison.OrdinalIgnoreCase) >= 0 ||
                provider.IndexOf("Google", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                string safeModel = Uri.EscapeDataString((cfg.CloudModelName ?? "gemini-2.5-pro").Trim());
                string url = "https://generativelanguage.googleapis.com/v1beta/models/" + safeModel + ":generateContent";
                Dictionary<string, object> body = new Dictionary<string, object>();
                body["systemInstruction"] = new Dictionary<string, object>
                {
                    { "parts", new object[] { new Dictionary<string, object> { { "text", systemPrompt } } } }
                };
                body["contents"] = new object[]
                {
                    new Dictionary<string, object>
                    {
                        { "role", "user" },
                        { "parts", new object[] { new Dictionary<string, object> { { "text", userMessage } } } }
                    }
                };
                body["generationConfig"] = new Dictionary<string, object>
                {
                    { "temperature", 0.1 },
                    { "maxOutputTokens", maxTokens }
                };

                int code;
                string raw;
                string err;
                if (SendSandboxedJsonPost(url, cfg, "x-goog-api-key", cfg.CloudApiKey, null, ser.Serialize(body), out code, out raw, out err))
                {
                    int gmP;
                    int gmC;
                    if (TryExtractGeminiAssistantText(ser, raw, out assistantText, out gmP, out gmC))
                    {
                        if (usageSink != null) usageSink.RecordMeasuredTokenUsage(gmP, gmC);
                        return true;
                    }
                }
                errorMessage = err ?? ("Gemini API HTTP " + code);
                return false;
            }

            // C. OpenAI-Compatible Cloud APIs (ChatGPT, xAI Grok, Mistral, Groq, OpenRouter)
            string endpointUrl;
            if (provider.IndexOf("xAI", StringComparison.OrdinalIgnoreCase) >= 0 || provider.IndexOf("Grok", StringComparison.OrdinalIgnoreCase) >= 0)
                endpointUrl = "https://api.x.ai/v1/chat/completions";
            else if (provider.IndexOf("Mistral", StringComparison.OrdinalIgnoreCase) >= 0)
                endpointUrl = "https://api.mistral.ai/v1/chat/completions";
            else if (provider.IndexOf("Groq", StringComparison.OrdinalIgnoreCase) >= 0)
                endpointUrl = "https://api.groq.com/openai/v1/chat/completions";
            else if (provider.IndexOf("OpenRouter", StringComparison.OrdinalIgnoreCase) >= 0)
                endpointUrl = "https://openrouter.ai/api/v1/chat/completions";
            else
                endpointUrl = "https://api.openai.com/v1/chat/completions";

            Dictionary<string, object> cloudPayload = BuildOpenAiChatPayload(cfg.CloudModelName, systemPrompt, userMessage, maxTokens);
            int cCode;
            string cRaw;
            string cErr;
            if (SendSandboxedJsonPost(endpointUrl, cfg, "Bearer", cfg.CloudApiKey, null, ser.Serialize(cloudPayload), out cCode, out cRaw, out cErr))
            {
                int clP;
                int clC;
                if (TryExtractOpenAiAssistantText(ser, cRaw, out assistantText, out clP, out clC))
                {
                    if (usageSink != null) usageSink.RecordMeasuredTokenUsage(clP, clC);
                    return true;
                }
            }
            errorMessage = cErr ?? (provider + " HTTP " + cCode);
            return false;
        }

        private static Dictionary<string, object> BuildOpenAiChatPayload(string model, string sys, string usr, int maxTokens)
        {
            Dictionary<string, object> d = new Dictionary<string, object>();
            d["model"] = model;
            d["temperature"] = 0.1;
            d["max_tokens"] = maxTokens;
            d["messages"] = new object[]
            {
                new Dictionary<string, object> { { "role", "system" }, { "content", sys } },
                new Dictionary<string, object> { { "role", "user" }, { "content", usr } }
            };
            return d;
        }

        private static bool SendSandboxedJsonPost(
            string rawUrl,
            LlmSettingsConfig cfg,
            string authMode,
            string secretKey,
            Dictionary<string, string> extraHeaders,
            string jsonBody,
            out int httpStatus,
            out string responseBody,
            out string errorMsg)
        {
            httpStatus = 0;
            responseBody = null;
            errorMsg = null;

            Uri safeUri;
            string denyReason;
            if (!LlmOutboundEgressGuard.ValidateOutboundUrl(rawUrl, cfg, out safeUri, out denyReason))
            {
                errorMsg = denyReason;
                return false;
            }

            Func<string, string, LlmSettingsConfig, string> mockHook = TestTransportOverride;
            if (mockHook != null)
            {
                try
                {
                    responseBody = mockHook(safeUri.ToString(), jsonBody, cfg);
                    httpStatus = 200;
                    return !string.IsNullOrEmpty(responseBody);
                }
                catch (Exception ex)
                {
                    errorMsg = ex.Message;
                    return false;
                }
            }

            try
            {
                HttpWebRequest req = (HttpWebRequest)WebRequest.Create(safeUri);
                req.Method = "POST";
                req.AllowAutoRedirect = false; // Prevent HTTP 301/302 open-redirect egress escapes!
                req.ContentType = "application/json; charset=utf-8";
                req.Accept = "application/json";
                req.UserAgent = "WinSecurePC-Forensics/" + AppConstants.Version;
                int timeoutMs = Math.Max(10, Math.Min(180, cfg.RequestTimeoutSeconds)) * 1000;
                req.Timeout = timeoutMs;
                req.ReadWriteTimeout = timeoutMs;

                // Per-request optional certificate thumbprint pinning for private self-signed HTTPS Local/LAN LLM servers
                // (never modifies global ServicePointManager TLS verification!)
                if (string.Equals(cfg.ConnectionType, "Local", StringComparison.OrdinalIgnoreCase) &&
                    string.Equals(safeUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) &&
                    !string.IsNullOrEmpty(cfg.PinnedTlsCertThumbprint))
                {
                    string expectedPin = cfg.PinnedTlsCertThumbprint;
                    req.ServerCertificateValidationCallback = delegate(
                        object sender,
                        System.Security.Cryptography.X509Certificates.X509Certificate cert,
                        System.Security.Cryptography.X509Certificates.X509Chain chain,
                        System.Net.Security.SslPolicyErrors sslErrors)
                    {
                        if (sslErrors == System.Net.Security.SslPolicyErrors.None) return true;
                        if (cert == null) return false;
                        try
                        {
                            byte[] rawCert = cert.GetRawCertData();
                            if (rawCert == null || rawCert.Length == 0) return false;
                            string actualHex;
                            if (expectedPin.Length == 64)
                            {
                                using (SHA256 sha256 = SHA256.Create())
                                {
                                    actualHex = BytesToUpperHex(sha256.ComputeHash(rawCert));
                                }
                            }
                            else
                            {
                                actualHex = (cert.GetCertHashString() ?? "").ToUpperInvariant();
                            }
                            return ConstantTimeAsciiEquals(actualHex, expectedPin);
                        }
                        catch
                        {
                            return false;
                        }
                    };
                }

                if (!string.IsNullOrEmpty(secretKey))
                {
                    if (authMode == "Bearer")
                        req.Headers["Authorization"] = "Bearer " + secretKey.Trim();
                    else if (!string.IsNullOrEmpty(authMode))
                        req.Headers[authMode] = secretKey.Trim();
                }

                if (extraHeaders != null)
                {
                    foreach (KeyValuePair<string, string> kv in extraHeaders)
                    {
                        req.Headers[kv.Key] = kv.Value;
                    }
                }

                byte[] payloadBytes = Encoding.UTF8.GetBytes(jsonBody ?? "{}");
                req.ContentLength = payloadBytes.Length;
                using (Stream rs = req.GetRequestStream())
                {
                    rs.Write(payloadBytes, 0, payloadBytes.Length);
                }

                using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                {
                    httpStatus = (int)resp.StatusCode;
                    responseBody = ReadBoundedUtf8Stream(resp.GetResponseStream(), 2 * 1024 * 1024);
                    return httpStatus >= 200 && httpStatus < 300;
                }
            }
            catch (WebException wex)
            {
                HttpWebResponse errResp = wex.Response as HttpWebResponse;
                if (errResp != null)
                {
                    httpStatus = (int)errResp.StatusCode;
                    string errTxt = ReadBoundedUtf8Stream(errResp.GetResponseStream(), 65536);
                    errorMsg = string.Format("HTTP {0} ({1}) from {2}{3}",
                        httpStatus,
                        errResp.StatusDescription ?? "",
                        safeUri.ToString(),
                        !string.IsNullOrEmpty(errTxt) ? (": " + TruncateText(errTxt, 220)) : "");
                }
                else
                {
                    SocketException sockEx = FindInnerSocketException(wex);
                    string sockPart = sockEx != null
                        ? string.Format(" / Socket={0} ({1})", sockEx.SocketErrorCode, (int)sockEx.SocketErrorCode)
                        : "";
                    string innerMsg = (wex.InnerException != null && !string.IsNullOrEmpty(wex.InnerException.Message))
                        ? (" -> " + wex.InnerException.Message)
                        : "";
                    errorMsg = InputSecurityGuard.SanitizeBoundedText(
                        string.Format("Cannot reach {0} [WebStatus={1}{2}]: {3}{4}",
                            safeUri.ToString(),
                            wex.Status,
                            sockPart,
                            wex.Message ?? "",
                            innerMsg),
                        380,
                        false);
                }
                return false;
            }
            catch (Exception ex)
            {
                errorMsg = InputSecurityGuard.SanitizeBoundedText(
                    string.Format("Request to {0} threw {1}: {2}", safeUri.ToString(), ex.GetType().Name, ex.Message ?? ""),
                    340,
                    false);
                return false;
            }
        }

        private static SocketException FindInnerSocketException(Exception ex)
        {
            Exception cur = ex;
            int depth = 0;
            while (cur != null && depth < 6)
            {
                SocketException sx = cur as SocketException;
                if (sx != null) return sx;
                cur = cur.InnerException;
                depth++;
            }
            return null;
        }

        private static string ReadBoundedUtf8Stream(Stream s, int maxBytes)
        {
            if (s == null) return "";
            using (MemoryStream ms = new MemoryStream())
            {
                byte[] buf = new byte[8192];
                int read;
                while ((read = s.Read(buf, 0, buf.Length)) > 0)
                {
                    int keep = Math.Min(read, maxBytes - (int)ms.Length);
                    if (keep > 0) ms.Write(buf, 0, keep);
                    if (ms.Length >= maxBytes) break;
                }
                return Encoding.UTF8.GetString(ms.ToArray());
            }
        }

        private static string StripOptionalThinkTags(string raw)
        {
            if (string.IsNullOrEmpty(raw)) return "";
            string s = raw;
            int endThink = s.LastIndexOf("</think>", StringComparison.OrdinalIgnoreCase);
            if (endThink >= 0)
            {
                string after = s.Substring(endThink + 8).Trim();
                if (!string.IsNullOrEmpty(after)) return after;
            }
            return s.Trim();
        }

        private static int ReadDictInt(Dictionary<string, object> d, string key)
        {
            if (d == null || !d.ContainsKey(key) || d[key] == null) return 0;
            int v;
            if (int.TryParse(d[key].ToString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out v) && v > 0) return v;
            return 0;
        }

        private static bool TryExtractOpenAiAssistantText(JavaScriptSerializer ser, string json, out string text, out int promptTokens, out int completionTokens)
        {
            text = null;
            promptTokens = 0;
            completionTokens = 0;
            if (string.IsNullOrEmpty(json)) return false;
            try
            {
                Dictionary<string, object> root = ser.Deserialize<Dictionary<string, object>>(json);
                if (root != null && root.ContainsKey("usage"))
                {
                    Dictionary<string, object> usage = root["usage"] as Dictionary<string, object>;
                    promptTokens = ReadDictInt(usage, "prompt_tokens");
                    completionTokens = ReadDictInt(usage, "completion_tokens");
                }
                ArrayList choices = root != null && root.ContainsKey("choices") ? root["choices"] as ArrayList : null;
                if (choices != null && choices.Count > 0)
                {
                    Dictionary<string, object> c0 = choices[0] as Dictionary<string, object>;
                    Dictionary<string, object> msg = c0 != null && c0.ContainsKey("message") ? c0["message"] as Dictionary<string, object> : null;
                    if (msg != null)
                    {
                        string contentStr = (msg.ContainsKey("content") && msg["content"] != null) ? msg["content"].ToString() : "";
                        contentStr = StripOptionalThinkTags(contentStr);
                        if (!string.IsNullOrEmpty(contentStr))
                        {
                            text = contentStr;
                            return true;
                        }
                        if (msg.ContainsKey("reasoning_content") && msg["reasoning_content"] != null)
                        {
                            string rc = msg["reasoning_content"].ToString().Trim();
                            if (!string.IsNullOrEmpty(rc))
                            {
                                text = rc;
                                return true;
                            }
                        }
                    }
                }
            }
            catch { }
            return false;
        }

        private static bool TryExtractOllamaAssistantText(JavaScriptSerializer ser, string json, out string text, out int promptTokens, out int completionTokens)
        {
            text = null;
            promptTokens = 0;
            completionTokens = 0;
            if (string.IsNullOrEmpty(json)) return false;
            try
            {
                Dictionary<string, object> root = ser.Deserialize<Dictionary<string, object>>(json);
                promptTokens = ReadDictInt(root, "prompt_eval_count");
                completionTokens = ReadDictInt(root, "eval_count");
                Dictionary<string, object> msg = root != null && root.ContainsKey("message") ? root["message"] as Dictionary<string, object> : null;
                if (msg != null)
                {
                    string contentStr = (msg.ContainsKey("content") && msg["content"] != null) ? msg["content"].ToString() : "";
                    contentStr = StripOptionalThinkTags(contentStr);
                    if (!string.IsNullOrEmpty(contentStr))
                    {
                        text = contentStr;
                        return true;
                    }
                }
            }
            catch { }
            return false;
        }

        private static bool TryExtractAnthropicAssistantText(JavaScriptSerializer ser, string json, out string text, out int promptTokens, out int completionTokens)
        {
            text = null;
            promptTokens = 0;
            completionTokens = 0;
            if (string.IsNullOrEmpty(json)) return false;
            try
            {
                Dictionary<string, object> root = ser.Deserialize<Dictionary<string, object>>(json);
                if (root != null && root.ContainsKey("usage"))
                {
                    Dictionary<string, object> usage = root["usage"] as Dictionary<string, object>;
                    promptTokens = ReadDictInt(usage, "input_tokens");
                    completionTokens = ReadDictInt(usage, "output_tokens");
                }
                ArrayList content = root != null && root.ContainsKey("content") ? root["content"] as ArrayList : null;
                if (content != null && content.Count > 0)
                {
                    StringBuilder sb = new StringBuilder();
                    for (int i = 0; i < content.Count; i++)
                    {
                        Dictionary<string, object> blk = content[i] as Dictionary<string, object>;
                        if (blk != null && blk.ContainsKey("text") && blk["text"] != null)
                        {
                            sb.Append(blk["text"].ToString());
                        }
                    }
                    text = sb.ToString();
                    return !string.IsNullOrEmpty(text);
                }
            }
            catch { }
            return false;
        }

        private static bool TryExtractGeminiAssistantText(JavaScriptSerializer ser, string json, out string text, out int promptTokens, out int completionTokens)
        {
            text = null;
            promptTokens = 0;
            completionTokens = 0;
            if (string.IsNullOrEmpty(json)) return false;
            try
            {
                Dictionary<string, object> root = ser.Deserialize<Dictionary<string, object>>(json);
                if (root != null && root.ContainsKey("usageMetadata"))
                {
                    Dictionary<string, object> um = root["usageMetadata"] as Dictionary<string, object>;
                    promptTokens = ReadDictInt(um, "promptTokenCount");
                    completionTokens = ReadDictInt(um, "candidatesTokenCount");
                }
                ArrayList cands = root != null && root.ContainsKey("candidates") ? root["candidates"] as ArrayList : null;
                if (cands != null && cands.Count > 0)
                {
                    Dictionary<string, object> c0 = cands[0] as Dictionary<string, object>;
                    Dictionary<string, object> cont = c0 != null && c0.ContainsKey("content") ? c0["content"] as Dictionary<string, object> : null;
                    ArrayList parts = cont != null && cont.ContainsKey("parts") ? cont["parts"] as ArrayList : null;
                    if (parts != null && parts.Count > 0)
                    {
                        Dictionary<string, object> p0 = parts[0] as Dictionary<string, object>;
                        if (p0 != null && p0.ContainsKey("text") && p0["text"] != null)
                        {
                            text = p0["text"].ToString();
                            return !string.IsNullOrEmpty(text);
                        }
                    }
                }
            }
            catch { }
            return false;
        }

        private static void ParseAgentJsonResponse(
            string rawText,
            string arrayKey,
            out string threatLevel,
            out string summaryText,
            List<SubAgentParsedFinding> findingsSink)
        {
            threatLevel = "CLEAN";
            summaryText = "";

            if (string.IsNullOrWhiteSpace(rawText)) return;
            string jsonSlice = ExtractJsonObjectSubstring(rawText);
            if (string.IsNullOrEmpty(jsonSlice)) return;

            try
            {
                JavaScriptSerializer ser = new JavaScriptSerializer { MaxJsonLength = 2 * 1024 * 1024 };
                Dictionary<string, object> root = ser.Deserialize<Dictionary<string, object>>(jsonSlice);
                if (root == null) return;

                threatLevel = NormalizeThreatLevel(ReadDictString(root, "threat_level"));
                summaryText = ReadDictString(root, "executive_summary");
                if (string.IsNullOrEmpty(summaryText))
                {
                    summaryText = ReadDictString(root, "summary");
                }

                ArrayList arr = null;
                bool fromSuspiciousFlags = false;
                if (root.ContainsKey(arrayKey)) arr = root[arrayKey] as ArrayList;
                else if (root.ContainsKey("decisions")) arr = root["decisions"] as ArrayList;
                else if (root.ContainsKey("findings")) arr = root["findings"] as ArrayList;
                else if (root.ContainsKey("suspicious_flags"))
                {
                    arr = root["suspicious_flags"] as ArrayList;
                    fromSuspiciousFlags = true;
                }

                if (arr != null)
                {
                    for (int i = 0; i < arr.Count && findingsSink.Count < 32; i++)
                    {
                        Dictionary<string, object> item = arr[i] as Dictionary<string, object>;
                        if (item == null) continue;
                        int pid = 0;
                        int.TryParse(ReadDictString(item, "pid"), out pid);
                        int port = 0;
                        int.TryParse(ReadDictString(item, "port"), out port);
                        string decVal = ReadDictString(item, "decision");
                        if (string.IsNullOrEmpty(decVal) && fromSuspiciousFlags) decVal = "SUSPICIOUS";
                        string evVal = ReadDictString(item, "evidence");
                        if (string.IsNullOrEmpty(evVal)) evVal = ReadDictString(item, "reason");

                        findingsSink.Add(new SubAgentParsedFinding
                        {
                            Category = ReadDictString(item, "category"),
                            Severity = ReadDictString(item, "severity"),
                            Decision = decVal,
                            ProcessName = ReadDictString(item, "process"),
                            Pid = pid,
                            ServiceName = ReadDictString(item, "service"),
                            BinaryPath = ReadDictString(item, "binary_path"),
                            TargetIp = ReadDictString(item, "ip"),
                            TargetDomain = ReadDictString(item, "domain"),
                            TargetPort = port,
                            Evidence = evVal
                        });
                    }
                }
            }
            catch
            {
            }
        }

        private static string ExtractJsonObjectSubstring(string raw)
        {
            if (string.IsNullOrEmpty(raw)) return null;
            int firstBrace = raw.IndexOf('{');
            int lastBrace = raw.LastIndexOf('}');
            if (firstBrace >= 0 && lastBrace > firstBrace)
            {
                return raw.Substring(firstBrace, lastBrace - firstBrace + 1);
            }
            return null;
        }

        private static string ReadDictString(Dictionary<string, object> d, string key)
        {
            if (d == null) return "";
            foreach (KeyValuePair<string, object> kv in d)
            {
                if (string.Equals(kv.Key, key, StringComparison.OrdinalIgnoreCase) && kv.Value != null)
                {
                    return kv.Value.ToString().Trim();
                }
            }
            return "";
        }

        // =====================================================================
        // PQC VAULT + DPAPI ENCRYPTED STORAGE & STATE HELPERS
        // =====================================================================
        private LlmSettingsConfig LoadSettingsEncrypted()
        {
            JavaScriptSerializer ser = new JavaScriptSerializer();
            try
            {
                if (_pqcVault != null)
                {
                    string json;
                    if (_pqcVault.TryUnsealArtifact(PqcArtifactName, out json) && !string.IsNullOrWhiteSpace(json))
                    {
                        LlmSettingsConfig parsed = ser.Deserialize<LlmSettingsConfig>(json);
                        if (parsed != null)
                        {
                            parsed.ClampAndSanitize();
                            return parsed;
                        }
                    }
                }
            }
            catch { }

            try
            {
                string dpapiPath = GetUserLocalFallbackPath("llm-config.dpapi");
                if (File.Exists(dpapiPath))
                {
                    byte[] enc = File.ReadAllBytes(dpapiPath);
                    byte[] plain = ProtectedData.Unprotect(enc, LocalDpapiEntropy, DataProtectionScope.CurrentUser);
                    LlmSettingsConfig parsed = ser.Deserialize<LlmSettingsConfig>(Encoding.UTF8.GetString(plain));
                    if (parsed != null)
                    {
                        parsed.ClampAndSanitize();
                        return parsed;
                    }
                }
            }
            catch { }

            LlmSettingsConfig fresh = new LlmSettingsConfig();
            fresh.ClampAndSanitize();
            return fresh;
        }

        private void PersistSettingsEncrypted(LlmSettingsConfig cfg)
        {
            if (cfg == null) return;
            JavaScriptSerializer ser = new JavaScriptSerializer();
            string json = ser.Serialize(cfg);

            bool sealedInPqc = false;
            try
            {
                if (_pqcVault != null)
                {
                    sealedInPqc = _pqcVault.SealArtifactAndRecordCheckpoint(PqcArtifactName, json, "llm:save-config", false);
                }
            }
            catch { }

            if (!sealedInPqc)
            {
                try
                {
                    string dpapiPath = GetUserLocalFallbackPath("llm-config.dpapi");
                    string dir = Path.GetDirectoryName(dpapiPath);
                    if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir)) Directory.CreateDirectory(dir);
                    byte[] enc = ProtectedData.Protect(Encoding.UTF8.GetBytes(json), LocalDpapiEntropy, DataProtectionScope.CurrentUser);
                    string tmp = dpapiPath + ".tmp";
                    File.WriteAllBytes(tmp, enc);
                    if (File.Exists(dpapiPath)) File.Delete(dpapiPath);
                    File.Move(tmp, dpapiPath);
                }
                catch { }
            }
        }

        private void LoadPersistedState()
        {
            string primaryPath = Path.Combine(_dataDir, "llm-state.json");
            string fallbackPath = GetUserLocalFallbackPath("llm-state.json");
            string usePath = File.Exists(primaryPath) ? primaryPath : (File.Exists(fallbackPath) ? fallbackPath : null);
            if (string.IsNullOrEmpty(usePath)) return;

            try
            {
                JavaScriptSerializer ser = new JavaScriptSerializer { MaxJsonLength = 8 * 1024 * 1024 };
                PersistedLlmStateFile st = ser.Deserialize<PersistedLlmStateFile>(File.ReadAllText(usePath, Encoding.UTF8));
                if (st == null) return;

                if (!string.IsNullOrEmpty(st.ExecutiveSummary)) _executiveSummary = st.ExecutiveSummary;
                if (!string.IsNullOrEmpty(st.LastSweepUtcIso)) _lastSweepUtcIso = st.LastSweepUtcIso;
                if (st.Decisions != null) _decisions.AddRange(st.Decisions);
                if (st.BinaryAudits != null) _binaryAudits.AddRange(st.BinaryAudits);
                if (st.IgnoredRules != null) _ignoredRules.AddRange(st.IgnoredRules);
                if (st.DiscoveryMaps != null) _discoveryMaps.AddRange(st.DiscoveryMaps);
                if (st.UserAllowedTargets != null)
                {
                    for (int i = 0; i < st.UserAllowedTargets.Count; i++)
                    {
                        if (!string.IsNullOrEmpty(st.UserAllowedTargets[i])) _userAllowedTargets.Add(st.UserAllowedTargets[i]);
                    }
                }
                if (st.Agents != null && st.Agents.Count == _agents.Count)
                {
                    for (int i = 0; i < st.Agents.Count; i++)
                    {
                        _agents[i].ThreatLevel = st.Agents[i].ThreatLevel ?? "UNRATED";
                        _agents[i].FindingsCount = st.Agents[i].FindingsCount;
                        _agents[i].DurationMs = st.Agents[i].DurationMs;
                        _agents[i].LastUpdatedUtcIso = st.Agents[i].LastUpdatedUtcIso ?? "";
                        if (!string.IsNullOrEmpty(st.Agents[i].SummaryText))
                        {
                            _agents[i].SummaryText = st.Agents[i].SummaryText;
                        }
                    }
                }
            }
            catch { }
        }

        private void PersistStateLocked()
        {
            PersistedLlmStateFile st = new PersistedLlmStateFile
            {
                ExecutiveSummary = _executiveSummary,
                LastSweepUtcIso = _lastSweepUtcIso,
                Agents = new List<LlmAgentStatusCard>(_agents),
                Decisions = new List<LlmDecisionRecord>(_decisions),
                BinaryAudits = new List<LlmBinaryVerificationRow>(_binaryAudits),
                IgnoredRules = new List<LlmIgnoreEntry>(_ignoredRules),
                DiscoveryMaps = new List<LlmDiscoveryMapEntry>(_discoveryMaps),
                UserAllowedTargets = new List<string>(_userAllowedTargets)
            };

            JavaScriptSerializer ser = new JavaScriptSerializer { MaxJsonLength = 8 * 1024 * 1024 };
            string json = ser.Serialize(st);

            string primaryPath = Path.Combine(_dataDir, "llm-state.json");
            if (!TryWriteAtomicUtf8(primaryPath, json))
            {
                TryWriteAtomicUtf8(GetUserLocalFallbackPath("llm-state.json"), json);
            }
        }

        private static bool TryWriteAtomicUtf8(string path, string content)
        {
            try
            {
                string dir = Path.GetDirectoryName(path);
                if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir)) Directory.CreateDirectory(dir);
                string tmp = path + ".tmp";
                File.WriteAllText(tmp, content, new UTF8Encoding(false));
                if (File.Exists(path)) File.Delete(path);
                File.Move(tmp, path);
                return true;
            }
            catch
            {
                return false;
            }
        }

        private static string GetUserLocalFallbackPath(string leafName)
        {
            string localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (string.IsNullOrEmpty(localApp)) localApp = Path.GetTempPath();
            return Path.Combine(localApp, "WinSecurePC", leafName);
        }

        private void UpsertDecisionLocked(LlmDecisionRecord rec)
        {
            if (rec == null) return;
            for (int i = 0; i < _decisions.Count; i++)
            {
                LlmDecisionRecord cur = _decisions[i];
                if (cur != null && string.Equals(cur.IgnoreKey, rec.IgnoreKey, StringComparison.OrdinalIgnoreCase))
                {
                    // Preserve explicit operator ALLOW / BLOCK / IGNORE state across automatic sweeps
                    if (cur.UserOverrideState == "ALLOW")
                    {
                        rec.Decision = "USER_ALLOWED";
                        rec.UserOverrideState = "ALLOW";
                        rec.ActionTaken = cur.ActionTaken;
                    }
                    else if (cur.UserOverrideState == "BLOCK")
                    {
                        rec.Decision = "USER_BLOCKED";
                        rec.UserOverrideState = "BLOCK";
                        rec.ActionTaken = cur.ActionTaken;
                    }
                    if (cur.IsIgnored)
                    {
                        rec.IsIgnored = true;
                    }
                    _decisions.RemoveAt(i);
                    break;
                }
            }
            _decisions.Insert(0, rec);
        }

        private void SetAgentAnalyzing(string agentId, string note)
        {
            lock (_sync)
            {
                for (int i = 0; i < _agents.Count; i++)
                {
                    if (_agents[i].AgentId == agentId)
                    {
                        _agents[i].State = "Analyzing";
                        _agents[i].SummaryText = note;
                        _activeAgentName = _agents[i].AgentName;
                        break;
                    }
                }
                UpdateStatusHeadlineLocked();
            }
        }

        private void CompleteAgentCard(string agentId, string state, string threat, int count, int ms, string summary)
        {
            lock (_sync)
            {
                for (int i = 0; i < _agents.Count; i++)
                {
                    if (_agents[i].AgentId == agentId)
                    {
                        _agents[i].State = state;
                        _agents[i].ThreatLevel = threat;
                        _agents[i].FindingsCount = count;
                        _agents[i].DurationMs = ms;
                        _agents[i].LastUpdatedUtcIso = DateTime.UtcNow.ToString("o");
                        _agents[i].SummaryText = summary;
                        break;
                    }
                }
                UpdateStatusHeadlineLocked();
            }
        }

        private void UpdateStatusHeadlineLocked()
        {
            if (!_settings.ActivateLlm)
            {
                _statusHeadline = "LLM Defense Disabled (Activate in Settings)";
                return;
            }
            if (IsActiveUncancelledSweepRunning())
            {
                _statusHeadline = "Analyzing · " + (_activeAgentName ?? "Multi-Agent Sweep");
                return;
            }
            string epDesc = string.Equals(_settings.ConnectionType, "Cloud", StringComparison.OrdinalIgnoreCase)
                ? (_settings.CloudProvider + " / " + _settings.CloudModelName)
                : (string.Equals(_settings.ConnectionType, "Embedded", StringComparison.OrdinalIgnoreCase)
                    ? ("Sandboxed GGUF · " + (!string.IsNullOrEmpty(_settings.EmbeddedGgufModelPath) ? Path.GetFileName(_settings.EmbeddedGgufModelPath) : "llama.cpp"))
                    : (_settings.LocalBaseUrl + ":" + _settings.LocalPort));

            if (_operatingMode == "Auto")
            {
                _statusHeadline = string.Format("READY · AUTO ({0}m · {1})",
                    _settings.AutoIntervalMinutes,
                    epDesc);
                return;
            }
            _statusHeadline = "READY · " + epDesc;
        }

        private static bool IsStrictLoopbackHost(string host)
        {
            if (string.IsNullOrWhiteSpace(host)) return false;
            string h = host.Trim().Trim('[', ']').ToLowerInvariant();
            if (h == "localhost") return true;
            IPAddress ip;
            return IPAddress.TryParse(h, out ip) && ip != null && IPAddress.IsLoopback(GeoIpDatabase.UnwrapIpv4Mapped(ip));
        }

        private static string BytesToUpperHex(byte[] data)
        {
            if (data == null) return "";
            StringBuilder sb = new StringBuilder(data.Length * 2);
            for (int i = 0; i < data.Length; i++) sb.Append(data[i].ToString("X2", CultureInfo.InvariantCulture));
            return sb.ToString();
        }

        private static bool ConstantTimeAsciiEquals(string a, string b)
        {
            if (a == null || b == null || a.Length != b.Length) return false;
            int diff = 0;
            for (int i = 0; i < a.Length; i++) diff |= (a[i] ^ b[i]);
            return diff == 0;
        }

        private void LogAppEvent(string category, string detail)
        {
            LogAppEvent("INFO", category, detail);
        }

        private void LogAppEvent(string level, string category, string detail)
        {
            if (_logStore != null)
            {
                try { _logStore.AppendAppLog(level, category, detail); } catch { }
            }
        }

        private static string BuildIgnoreKey(string cat, string proc, string target)
        {
            return ((cat ?? "") + "|" + (proc ?? "") + "|" + (target ?? "")).ToLowerInvariant();
        }

        private static string CleanTargetToken(string s)
        {
            if (string.IsNullOrWhiteSpace(s)) return "";
            string t = s.Trim();
            if (t == "—" || t == "null" || t == "none" || t == "0.0.0.0") return "";
            return InputSecurityGuard.SanitizeBoundedText(t, 253, false);
        }

        private static string NormalizeSeverity(string raw)
        {
            string u = (raw ?? "").Trim().ToUpperInvariant();
            if (u == "CRITICAL" || u == "HIGH" || u == "MEDIUM" || u == "LOW" || u == "CLEAN") return u;
            return "MEDIUM";
        }

        private static string NormalizeThreatLevel(string raw)
        {
            string u = (raw ?? "").Trim().ToUpperInvariant();
            if (u == "CRITICAL" || u == "HIGH" || u == "MEDIUM" || u == "LOW" || u == "CLEAN") return u;
            return "CLEAN";
        }

        private static string NormalizeDecision(string raw)
        {
            string u = (raw ?? "").Trim().ToUpperInvariant();
            if (u == "BLOCK" || u == "BLOCKED") return "BLOCKED";
            if (u == "KILL" || u == "PROCESS_KILLED" || u == "KILL_PROCESS") return "PROCESS_KILLED";
            if (u == "STOP" || u == "SERVICE_STOPPED" || u == "STOP_SERVICE") return "SERVICE_STOPPED";
            if (u == "ALLOW" || u == "ALLOWED" || u == "CLEAN") return "ALLOWED";
            if (u == "LOG" || u == "LOGGED" || u == "INFO") return "LOGGED";
            return "SUSPICIOUS";
        }

        private static string TruncateText(string s, int maxLen)
        {
            if (string.IsNullOrEmpty(s)) return "";
            string oneLine = s.Replace("\r", " ").Replace("\n", " ").Trim();
            return oneLine.Length <= maxLen ? oneLine : (oneLine.Substring(0, maxLen - 1) + "…");
        }

        public void Dispose()
        {
            _disposing = true;
            Interlocked.Increment(ref _cancelGen);
            DisposeAutoTimer();
            if (_logicGatesAlwaysOnTimer != null)
            {
                try { _logicGatesAlwaysOnTimer.Dispose(); } catch { }
                _logicGatesAlwaysOnTimer = null;
            }
            if (_embeddedLlama != null)
            {
                try { _embeddedLlama.Dispose(); } catch { }
            }
            if (_sshTunnel != null)
            {
                try { _sshTunnel.Dispose(); } catch { }
            }
        }
    }
}
