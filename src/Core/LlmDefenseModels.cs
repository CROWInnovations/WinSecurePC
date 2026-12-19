using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Web.Script.Serialization;

namespace WinSecurePC.Core
{
    public sealed class LlmSettingsConfig
    {
        public const string SecretKeepPlaceholder = "__KEEP__";

        public bool ActivateLlm { get; set; }
        public string ConnectionType { get; set; } // "Local", "Embedded", or "Cloud"

        // Embedded Sandboxed Local GGUF Runtime (llama.cpp + gguf-recon Pre-Load Malware Gate)
        public string EmbeddedGgufModelPath { get; set; }
        public string EmbeddedLlamaServerExePath { get; set; }
        public int EmbeddedGpuLayers { get; set; }
        public int EmbeddedContextSize { get; set; }
        public bool AutoDownload3B4BGguf { get; set; }
        public bool AutoDownload8B9BGguf { get; set; }
        public bool OverrideHardwareAndAdvisoryGate { get; set; }

        // Always-On C# 5-Layer Blue-Team Deterministic Logic & Reasoning Gates (0 MB VRAM)
        public bool EnableBlueTeamLogicGates { get; set; }
        public bool LogicGateAutoContainHighConfidence { get; set; }
        public bool LogicGateSmart8020EscalationOnly { get; set; }

        // Local LLM Connection (Ollama, LM Studio, llama.cpp, vLLM, OpenWebUI, LocalAI)
        public string LocalBaseUrl { get; set; }
        public int LocalPort { get; set; }
        public string LocalModelName { get; set; }
        public string LocalAuthToken { get; set; }
        public bool HasLocalAuthToken { get; set; }
        public string PinnedTlsCertThumbprint { get; set; }

        // Optional Dynamic Managed SSH Tunnel Keepalive (Strictly reads user's LocalBaseUrl & LocalPort — zero hardcoded endpoints)
        public bool EnableManagedSshTunnel { get; set; }
        public string SshTunnelHost { get; set; }
        public int SshTunnelPort { get; set; }
        public string SshTunnelUser { get; set; }
        public string SshTunnelKeyPath { get; set; }
        public string SshTunnelRemoteTargetHost { get; set; }
        public int SshTunnelRemoteTargetPort { get; set; } // 0 = dynamically inherit configured LocalPort

        // Cloud LLM Connection (ChatGPT, Claude, Gemini, Grok, Mistral, Groq, OpenRouter)
        public string CloudProvider { get; set; }
        public string CloudModelName { get; set; }
        public string CloudApiKey { get; set; }
        public bool HasCloudApiKey { get; set; }
        public string MaskedCloudApiKey { get; set; }

        // Autonomous Sweep & Defensive Enforcement Policy
        public string PreferredOperatingMode { get; set; } // "Stopped" or "Auto" (persisted across service restarts)
        public int AutoIntervalMinutes { get; set; }
        public int RequestTimeoutSeconds { get; set; }
        public bool AutoBlockMaliciousTraffic { get; set; }
        public bool AutoStopKillMaliciousProcesses { get; set; }
        public bool EnableVirusTotalVerification { get; set; }
        public bool EnableVirusTotalAutoUpload { get; set; }
        public string VirusTotalApiKey { get; set; }
        public bool HasVirusTotalApiKey { get; set; }
        public string MaskedVirusTotalApiKey { get; set; }
        public bool EnableMicrosoftCatalogHashChecks { get; set; }

        public LlmSettingsConfig()
        {
            ActivateLlm = false;
            ConnectionType = "Local";
            EmbeddedGgufModelPath = "";
            EmbeddedLlamaServerExePath = "";
            EmbeddedGpuLayers = 99;
            EmbeddedContextSize = 8192;
            AutoDownload3B4BGguf = false;
            AutoDownload8B9BGguf = false;
            OverrideHardwareAndAdvisoryGate = false;
            EnableBlueTeamLogicGates = true;
            LogicGateAutoContainHighConfidence = true;
            LogicGateSmart8020EscalationOnly = false;
            LocalBaseUrl = "http://127.0.0.1";
            LocalPort = 11434;
            LocalModelName = "llama3.1:8b";
            LocalAuthToken = "";
            PinnedTlsCertThumbprint = "";
            EnableManagedSshTunnel = false;
            SshTunnelHost = "";
            SshTunnelPort = 22;
            SshTunnelUser = "";
            SshTunnelKeyPath = "";
            SshTunnelRemoteTargetHost = "127.0.0.1";
            SshTunnelRemoteTargetPort = 0;
            CloudProvider = "OpenAI (ChatGPT)";
            CloudModelName = "gpt-4o";
            CloudApiKey = "";
            MaskedCloudApiKey = "";
            PreferredOperatingMode = "Stopped";
            AutoIntervalMinutes = 5;
            RequestTimeoutSeconds = 45;
            AutoBlockMaliciousTraffic = true;
            AutoStopKillMaliciousProcesses = false;
            EnableVirusTotalVerification = true;
            EnableVirusTotalAutoUpload = true;
            VirusTotalApiKey = "";
            MaskedVirusTotalApiKey = "";
            EnableMicrosoftCatalogHashChecks = true;
        }

        public static string[] GetSupportedCloudProviders()
        {
            return new string[]
            {
                "OpenAI (ChatGPT)",
                "Anthropic (Claude)",
                "Google (Gemini)",
                "xAI (Grok)",
                "Mistral AI",
                "Groq",
                "OpenRouter"
            };
        }

        public static string GetDefaultModelForProvider(string provider)
        {
            string p = (provider ?? "").Trim();
            if (p.IndexOf("Anthropic", StringComparison.OrdinalIgnoreCase) >= 0) return "claude-sonnet-4-20250514";
            if (p.IndexOf("Gemini", StringComparison.OrdinalIgnoreCase) >= 0 || p.IndexOf("Google", StringComparison.OrdinalIgnoreCase) >= 0) return "gemini-2.5-pro";
            if (p.IndexOf("xAI", StringComparison.OrdinalIgnoreCase) >= 0 || p.IndexOf("Grok", StringComparison.OrdinalIgnoreCase) >= 0) return "grok-2-latest";
            if (p.IndexOf("Mistral", StringComparison.OrdinalIgnoreCase) >= 0) return "mistral-large-latest";
            if (p.IndexOf("Groq", StringComparison.OrdinalIgnoreCase) >= 0) return "llama-3.3-70b-versatile";
            if (p.IndexOf("OpenRouter", StringComparison.OrdinalIgnoreCase) >= 0) return "openai/gpt-4o";
            return "gpt-4o";
        }

        public static string GetOfficialCloudHost(string provider)
        {
            string p = (provider ?? "").Trim();
            if (p.IndexOf("Anthropic", StringComparison.OrdinalIgnoreCase) >= 0) return "api.anthropic.com";
            if (p.IndexOf("Gemini", StringComparison.OrdinalIgnoreCase) >= 0 || p.IndexOf("Google", StringComparison.OrdinalIgnoreCase) >= 0) return "generativelanguage.googleapis.com";
            if (p.IndexOf("xAI", StringComparison.OrdinalIgnoreCase) >= 0 || p.IndexOf("Grok", StringComparison.OrdinalIgnoreCase) >= 0) return "api.x.ai";
            if (p.IndexOf("Mistral", StringComparison.OrdinalIgnoreCase) >= 0) return "api.mistral.ai";
            if (p.IndexOf("Groq", StringComparison.OrdinalIgnoreCase) >= 0) return "api.groq.com";
            if (p.IndexOf("OpenRouter", StringComparison.OrdinalIgnoreCase) >= 0) return "openrouter.ai";
            return "api.openai.com";
        }

        public void ClampAndSanitize()
        {
            string ct = (ConnectionType ?? "").Trim();
            if (string.Equals(ct, "Cloud", StringComparison.OrdinalIgnoreCase))
                ConnectionType = "Cloud";
            else if (string.Equals(ct, "Embedded", StringComparison.OrdinalIgnoreCase))
                ConnectionType = "Embedded";
            else
                ConnectionType = "Local";

            EmbeddedGgufModelPath = InputSecurityGuard.SanitizeBoundedText((EmbeddedGgufModelPath ?? "").Trim(), 512, false);
            EmbeddedLlamaServerExePath = InputSecurityGuard.SanitizeBoundedText((EmbeddedLlamaServerExePath ?? "").Trim(), 512, false);
            if (EmbeddedGpuLayers < 0) EmbeddedGpuLayers = 0;
            if (EmbeddedGpuLayers > 256) EmbeddedGpuLayers = 256;
            if (EmbeddedContextSize < 1024) EmbeddedContextSize = 4096;
            if (EmbeddedContextSize > 32768) EmbeddedContextSize = 32768;

            LocalBaseUrl = InputSecurityGuard.SanitizeBoundedText((LocalBaseUrl ?? "").Trim(), 256, false);
            if (string.IsNullOrEmpty(LocalBaseUrl))
            {
                LocalBaseUrl = "http://127.0.0.1";
            }
            if (!LocalBaseUrl.StartsWith("http://", StringComparison.OrdinalIgnoreCase) &&
                !LocalBaseUrl.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            {
                LocalBaseUrl = "http://" + LocalBaseUrl;
            }

            // If user pasted port inside LocalBaseUrl (e.g. http://127.0.0.1:1234), extract clean scheme://host and port
            Uri parsedLocal;
            if (Uri.TryCreate(LocalBaseUrl, UriKind.Absolute, out parsedLocal) && !string.IsNullOrEmpty(parsedLocal.Host))
            {
                if (!parsedLocal.IsDefaultPort && parsedLocal.Port >= 1 && parsedLocal.Port <= 65535)
                {
                    if (LocalPort <= 0 || LocalPort == 11434)
                    {
                        LocalPort = parsedLocal.Port;
                    }
                }
                string hostPart = parsedLocal.Host.Contains(":") && !parsedLocal.Host.StartsWith("[", StringComparison.Ordinal)
                    ? ("[" + parsedLocal.Host + "]")
                    : parsedLocal.Host;
                LocalBaseUrl = parsedLocal.Scheme.ToLowerInvariant() + "://" + hostPart;
            }

            if (LocalPort < 1 || LocalPort > 65535) LocalPort = 11434;
            LocalModelName = InputSecurityGuard.SanitizeBoundedText((LocalModelName ?? "").Trim(), 128, false);
            if (string.IsNullOrEmpty(LocalModelName)) LocalModelName = "llama3.1:8b";

            string[] supported = GetSupportedCloudProviders();
            bool validProvider = false;
            for (int i = 0; i < supported.Length; i++)
            {
                if (string.Equals(supported[i], (CloudProvider ?? "").Trim(), StringComparison.OrdinalIgnoreCase))
                {
                    CloudProvider = supported[i];
                    validProvider = true;
                    break;
                }
            }
            if (!validProvider) CloudProvider = "OpenAI (ChatGPT)";

            CloudModelName = InputSecurityGuard.SanitizeBoundedText((CloudModelName ?? "").Trim(), 128, false);
            if (string.IsNullOrEmpty(CloudModelName))
            {
                CloudModelName = GetDefaultModelForProvider(CloudProvider);
            }

            LocalAuthToken = InputSecurityGuard.SanitizeBoundedText((LocalAuthToken ?? "").Trim(), 512, false);
            PinnedTlsCertThumbprint = SanitizeHexThumbprintOrEmpty(PinnedTlsCertThumbprint);

            SshTunnelHost = InputSecurityGuard.SanitizeBoundedText((SshTunnelHost ?? "").Trim(), 253, false);
            if (SshTunnelHost.StartsWith("-", StringComparison.Ordinal)) SshTunnelHost = "";
            if (SshTunnelPort < 1 || SshTunnelPort > 65535) SshTunnelPort = 22;
            SshTunnelUser = InputSecurityGuard.SanitizeBoundedText((SshTunnelUser ?? "").Trim(), 64, false);
            if (SshTunnelUser.StartsWith("-", StringComparison.Ordinal)) SshTunnelUser = "";
            SshTunnelKeyPath = InputSecurityGuard.SanitizeBoundedText((SshTunnelKeyPath ?? "").Trim(), 512, false);
            if (SshTunnelKeyPath.StartsWith("-", StringComparison.Ordinal)) SshTunnelKeyPath = "";
            SshTunnelRemoteTargetHost = InputSecurityGuard.SanitizeBoundedText((SshTunnelRemoteTargetHost ?? "").Trim(), 253, false);
            if (string.IsNullOrEmpty(SshTunnelRemoteTargetHost) || SshTunnelRemoteTargetHost.StartsWith("-", StringComparison.Ordinal))
            {
                SshTunnelRemoteTargetHost = "127.0.0.1";
            }
            if (SshTunnelRemoteTargetPort < 0 || SshTunnelRemoteTargetPort > 65535) SshTunnelRemoteTargetPort = 0;

            PreferredOperatingMode = string.Equals((PreferredOperatingMode ?? "").Trim(), "Auto", StringComparison.OrdinalIgnoreCase)
                ? "Auto"
                : "Stopped";

            CloudApiKey = InputSecurityGuard.SanitizeBoundedText((CloudApiKey ?? "").Trim(), 512, false);
            VirusTotalApiKey = InputSecurityGuard.SanitizeBoundedText((VirusTotalApiKey ?? "").Trim(), 160, false);

            if (AutoIntervalMinutes < 1) AutoIntervalMinutes = 1;
            if (AutoIntervalMinutes > 120) AutoIntervalMinutes = 120;
            if (RequestTimeoutSeconds < 10) RequestTimeoutSeconds = 10;
            if (RequestTimeoutSeconds > 180) RequestTimeoutSeconds = 180;

            HasLocalAuthToken = !string.IsNullOrEmpty(LocalAuthToken) && LocalAuthToken != SecretKeepPlaceholder;
            HasCloudApiKey = !string.IsNullOrEmpty(CloudApiKey) && CloudApiKey != SecretKeepPlaceholder;
            MaskedCloudApiKey = MaskSecret(CloudApiKey);

            string effectiveVt = !string.IsNullOrEmpty(VirusTotalApiKey) && VirusTotalApiKey != SecretKeepPlaceholder
                ? VirusTotalApiKey
                : VirusTotalClient.LoadConfiguredApiKey();
            HasVirusTotalApiKey = !string.IsNullOrEmpty(effectiveVt);
            MaskedVirusTotalApiKey = MaskSecret(effectiveVt);
        }

        public string ExtractConfiguredLocalHost()
        {
            Uri u;
            string raw = (LocalBaseUrl ?? "").Trim();
            if (!string.IsNullOrEmpty(raw))
            {
                if (!raw.StartsWith("http://", StringComparison.OrdinalIgnoreCase) &&
                    !raw.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
                {
                    raw = "http://" + raw;
                }
                if (Uri.TryCreate(raw, UriKind.Absolute, out u) && !string.IsNullOrEmpty(u.Host))
                {
                    return u.Host.Trim().Trim('[', ']');
                }
            }
            return "";
        }

        private static string SanitizeHexThumbprintOrEmpty(string raw)
        {
            if (string.IsNullOrWhiteSpace(raw)) return "";
            System.Text.StringBuilder sb = new System.Text.StringBuilder(64);
            for (int i = 0; i < raw.Length; i++)
            {
                char c = raw[i];
                if (c == ':' || c == '-' || char.IsWhiteSpace(c)) continue;
                bool isHex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
                if (!isHex) return "";
                sb.Append(char.ToUpperInvariant(c));
                if (sb.Length > 64) return "";
            }
            return (sb.Length == 40 || sb.Length == 64) ? sb.ToString() : "";
        }

        public LlmSettingsConfig ToSafeClientCopy()
        {
            ClampAndSanitize();
            string effVt = !string.IsNullOrEmpty(VirusTotalApiKey) ? VirusTotalApiKey : VirusTotalClient.LoadConfiguredApiKey();
            return new LlmSettingsConfig
            {
                ActivateLlm = this.ActivateLlm,
                ConnectionType = this.ConnectionType,
                EmbeddedGgufModelPath = this.EmbeddedGgufModelPath,
                EmbeddedLlamaServerExePath = this.EmbeddedLlamaServerExePath,
                EmbeddedGpuLayers = this.EmbeddedGpuLayers,
                EmbeddedContextSize = this.EmbeddedContextSize,
                AutoDownload3B4BGguf = this.AutoDownload3B4BGguf,
                AutoDownload8B9BGguf = this.AutoDownload8B9BGguf,
                OverrideHardwareAndAdvisoryGate = this.OverrideHardwareAndAdvisoryGate,
                EnableBlueTeamLogicGates = this.EnableBlueTeamLogicGates,
                LogicGateAutoContainHighConfidence = this.LogicGateAutoContainHighConfidence,
                LogicGateSmart8020EscalationOnly = this.LogicGateSmart8020EscalationOnly,
                LocalBaseUrl = this.LocalBaseUrl,
                LocalPort = this.LocalPort,
                LocalModelName = this.LocalModelName,
                LocalAuthToken = "",
                HasLocalAuthToken = !string.IsNullOrEmpty(this.LocalAuthToken),
                PinnedTlsCertThumbprint = this.PinnedTlsCertThumbprint,
                EnableManagedSshTunnel = this.EnableManagedSshTunnel,
                SshTunnelHost = this.SshTunnelHost,
                SshTunnelPort = this.SshTunnelPort,
                SshTunnelUser = this.SshTunnelUser,
                SshTunnelKeyPath = this.SshTunnelKeyPath,
                SshTunnelRemoteTargetHost = this.SshTunnelRemoteTargetHost,
                SshTunnelRemoteTargetPort = this.SshTunnelRemoteTargetPort,
                CloudProvider = this.CloudProvider,
                CloudModelName = this.CloudModelName,
                CloudApiKey = "",
                HasCloudApiKey = !string.IsNullOrEmpty(this.CloudApiKey),
                MaskedCloudApiKey = MaskSecret(this.CloudApiKey),
                PreferredOperatingMode = this.PreferredOperatingMode,
                AutoIntervalMinutes = this.AutoIntervalMinutes,
                RequestTimeoutSeconds = this.RequestTimeoutSeconds,
                AutoBlockMaliciousTraffic = this.AutoBlockMaliciousTraffic,
                AutoStopKillMaliciousProcesses = this.AutoStopKillMaliciousProcesses,
                EnableVirusTotalVerification = this.EnableVirusTotalVerification,
                EnableVirusTotalAutoUpload = this.EnableVirusTotalAutoUpload,
                VirusTotalApiKey = "",
                HasVirusTotalApiKey = !string.IsNullOrEmpty(effVt),
                MaskedVirusTotalApiKey = MaskSecret(effVt),
                EnableMicrosoftCatalogHashChecks = this.EnableMicrosoftCatalogHashChecks
            };
        }

        public static string MaskSecret(string secret)
        {
            if (string.IsNullOrEmpty(secret) || secret == SecretKeepPlaceholder) return "";
            if (secret.Length <= 8) return "••••••••";
            return secret.Substring(0, 3) + "••••••" + secret.Substring(secret.Length - 4);
        }
    }

    public sealed class LlmAgentStatusCard
    {
        public string AgentId { get; set; }
        public string AgentName { get; set; }
        public string Specialty { get; set; }
        public string State { get; set; }       // "Idle", "Analyzing", "Completed", "Alert", "Error"
        public string ThreatLevel { get; set; } // "CLEAN", "LOW", "MEDIUM", "HIGH", "CRITICAL", "UNRATED"
        public int FindingsCount { get; set; }
        public int DurationMs { get; set; }
        public string LastUpdatedUtcIso { get; set; }
        public string SummaryText { get; set; }

        [ScriptIgnore]
        public string DisplayUpdated
        {
            get
            {
                if (string.IsNullOrEmpty(LastUpdatedUtcIso)) return "Never";
                return UserDisplaySettings.Current.FormatRecordTime(LastUpdatedUtcIso, null, null);
            }
        }

        public LlmAgentStatusCard()
        {
            AgentId = "";
            AgentName = "";
            Specialty = "";
            State = "Idle";
            ThreatLevel = "UNRATED";
            LastUpdatedUtcIso = "";
            SummaryText = "Waiting for sweep.";
        }
    }

    public sealed class LlmBinaryVerificationRow
    {
        public string TimestampUtcIso { get; set; }
        public string ProcessName { get; set; }
        public int Pid { get; set; }
        public string ServiceName { get; set; }
        public string FilePath { get; set; }
        public string Sha256Hex { get; set; }
        public string CatalogStatus { get; set; }
        public string SignatureAndRootStatus { get; set; }
        public string LoadedModulesStatus { get; set; }
        public string VirusTotalStatus { get; set; }
        public string OverallVerdict { get; set; }

        [ScriptIgnore]
        public string DisplayTime
        {
            get { return UserDisplaySettings.Current.FormatRecordTime(TimestampUtcIso, null, null); }
        }

        [ScriptIgnore]
        public string ProcessAndPidDisplay
        {
            get
            {
                string svc = !string.IsNullOrEmpty(ServiceName) ? (" [" + ServiceName + "]") : "";
                return Pid > 0
                    ? string.Format("{0}{1} (PID {2})", ProcessName ?? "Binary", svc, Pid)
                    : ((ProcessName ?? "Binary") + svc);
            }
        }
    }

    public sealed class LlmDecisionRecord : INotifyPropertyChanged
    {
        private bool _isRowChecked;

        public event PropertyChangedEventHandler PropertyChanged;

        private void Notify(string prop)
        {
            PropertyChangedEventHandler h = PropertyChanged;
            if (h != null) h(this, new PropertyChangedEventArgs(prop));
        }

        [ScriptIgnore]
        public bool IsRowChecked
        {
            get { return _isRowChecked; }
            set { if (_isRowChecked != value) { _isRowChecked = value; Notify("IsRowChecked"); } }
        }

        public string Id { get; set; }
        public string TimestampUtcIso { get; set; }
        public string SourceAgent { get; set; }
        public string Decision { get; set; } // "BLOCKED", "SUSPICIOUS", "ALLOWED", "LOGGED", "SERVICE_STOPPED", "PROCESS_KILLED", "USER_ALLOWED", "USER_BLOCKED"
        public string Category { get; set; } // "Web Traffic", "Local IP / Port", "Process / Service", "Binary / Signature", "VirusTotal"
        public string Severity { get; set; } // "CRITICAL", "HIGH", "MEDIUM", "LOW", "CLEAN"
        public string ProcessName { get; set; }
        public int Pid { get; set; }
        public string ServiceName { get; set; }
        public string BinaryPath { get; set; }
        public string TargetIp { get; set; }
        public string TargetDomain { get; set; }
        public int TargetPort { get; set; }
        public string TargetDisplay { get; set; }
        public string ActionTaken { get; set; }
        public string EvidenceSummary { get; set; }
        public string UserOverrideState { get; set; } // "", "ALLOW", "BLOCK"
        public bool IsIgnored { get; set; }
        public string IgnoreKey { get; set; }
        public string MapId { get; set; }

        [ScriptIgnore]
        public string DisplayDateTime
        {
            get { return UserDisplaySettings.Current.FormatRecordDateTime(TimestampUtcIso, null, null); }
        }

        [ScriptIgnore]
        public string ProcessServiceDisplay
        {
            get
            {
                string p = !string.IsNullOrEmpty(ProcessName) ? ProcessName : "System";
                if (!string.IsNullOrEmpty(ServiceName)) p += " [" + ServiceName + "]";
                if (Pid > 0) p += " (" + Pid + ")";
                return p;
            }
        }

        [ScriptIgnore]
        public bool HasNetworkTarget
        {
            get
            {
                return (!string.IsNullOrEmpty(TargetIp) && TargetIp != "—" && TargetIp != "127.0.0.1" && TargetIp != "::1") ||
                       (!string.IsNullOrEmpty(TargetDomain) && TargetDomain != "—" && TargetDomain != "localhost");
            }
        }

        [ScriptIgnore]
        public string IgnoreActionLabel
        {
            get { return IsIgnored ? "Unignore" : "Ignore"; }
        }

        [ScriptIgnore]
        public string DomainRegistrationSummary
        {
            get { return DomainInfrastructureResolver.GetFastOrQueueAsync(TargetDomain, TargetIp).RegistrationSummary; }
        }

        [ScriptIgnore]
        public string AuthoritativeDnsSummary
        {
            get { return DomainInfrastructureResolver.GetFastOrQueueAsync(TargetDomain, TargetIp).AuthoritativeDnsSummary; }
        }

        [ScriptIgnore]
        public string WebHostingSummary
        {
            get { return DomainInfrastructureResolver.GetFastOrQueueAsync(TargetDomain, TargetIp).WebHostingSummary; }
        }

        [ScriptIgnore]
        public string DomainInfraTooltip
        {
            get { return DomainInfrastructureResolver.GetFastOrQueueAsync(TargetDomain, TargetIp).BuildFullThreeLayerReportText(); }
        }
    }

    public sealed class LlmIgnoreEntry
    {
        public string IgnoreKey { get; set; }
        public string CreatedUtcIso { get; set; }
        public string ProcessName { get; set; }
        public string TargetDisplay { get; set; }
        public string Category { get; set; }
        public string Note { get; set; }

        [ScriptIgnore]
        public string DisplayCreated
        {
            get { return UserDisplaySettings.Current.FormatRecordDateTime(CreatedUtcIso, null, null); }
        }
    }

    public sealed class LlmDiscoveryMapEntry
    {
        public string MapId { get; set; }
        public string CreatedUtcIso { get; set; }
        public string Title { get; set; }
        public string TargetSummary { get; set; }
        public string ThreatLevel { get; set; }
        public string ExecutiveNarrative { get; set; }
        public ProcessForensicReport MapReport { get; set; }

        [ScriptIgnore]
        public string DisplaySelectorLabel
        {
            get
            {
                string t = UserDisplaySettings.Current.FormatRecordDateTime(CreatedUtcIso, null, null);
                return string.Format("[{0}] {1} — {2}", ThreatLevel ?? "REPORT", Title ?? "Discovery Map", t);
            }
        }

        public override string ToString()
        {
            return DisplaySelectorLabel;
        }
    }

    public sealed class LlmOverviewReport
    {
        public LlmSettingsConfig Settings { get; set; }
        public LlmStatusSummaryInfo Status { get; set; }
        public string ExecutiveSummary { get; set; }
        public string LastErrorDetail { get; set; }
        public LogicGateSweepReport LogicGateReport { get; set; }
        public OfficialGgufProvisionStatus ModelProvisionStatus { get; set; }
        public List<LlmAgentStatusCard> Agents { get; set; }
        public List<LlmDecisionRecord> Decisions { get; set; }
        public List<LlmBinaryVerificationRow> BinaryAudits { get; set; }
        public List<LlmIgnoreEntry> IgnoredRules { get; set; }
        public List<LlmDiscoveryMapEntry> DiscoveryMaps { get; set; }

        public LlmOverviewReport()
        {
            Settings = new LlmSettingsConfig();
            Status = new LlmStatusSummaryInfo();
            ExecutiveSummary = "No LLM sweep has been executed in this session.";
            LastErrorDetail = "";
            Agents = new List<LlmAgentStatusCard>();
            Decisions = new List<LlmDecisionRecord>();
            BinaryAudits = new List<LlmBinaryVerificationRow>();
            IgnoredRules = new List<LlmIgnoreEntry>();
            DiscoveryMaps = new List<LlmDiscoveryMapEntry>();
        }
    }
}
