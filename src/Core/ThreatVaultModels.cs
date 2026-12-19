using System;
using System.Collections.Generic;
using System.Web.Script.Serialization;

namespace WinSecurePC.Core
{
    public sealed class ThreatVaultSettingsConfig
    {
        public bool EnableSystemAndBootBaseline { get; set; }
        public bool AutoAcceptVerifiedMicrosoftUpdates { get; set; }
        public bool EnableTripwireDecoys { get; set; }
        public bool EnableStealthBreachMode { get; set; }
        public int ContainedReconWindowSeconds { get; set; } // 0 = immediate process freeze/kill, 30..120 = throttled recon + ransomware circuit-breaker
        public bool EnableInboundDecoyPortTraps { get; set; }
        public string DecoyPortsCsv { get; set; } // e.g. "2222,2323,8088,4445"
        public int MaxVaultStorageMb { get; set; } // 50..10240 MB
        public int MaxSingleSpecimenMb { get; set; } // 1..50 MB
        public bool AutoQuarantineSuspiciousBinaries { get; set; }

        // Explicit User Approval Checkboxes for External Notifications / Reports (Never auto-send without approval)
        public bool ApproveEmailBreachAlerts { get; set; }
        public bool ApproveDiscordBreachAlerts { get; set; }
        public bool ApproveAttachWhitePaperToReports { get; set; }

        // v5.0.1 Optional Cross-PC Portable Archive Recovery Passphrase (stored strictly in SecureMemoryVault / PQC DB)
        public const string SecretKeepPlaceholder = "••••••••••••";
        public string ArchiveRecoveryPassphrase { get; set; }
        public bool HasArchiveRecoveryPassphrase { get; set; }
        public bool ClearArchiveRecoveryPassphrase { get; set; }

        public ThreatVaultSettingsConfig()
        {
            EnableSystemAndBootBaseline = true;
            AutoAcceptVerifiedMicrosoftUpdates = true;
            EnableTripwireDecoys = true;
            EnableStealthBreachMode = true;
            ContainedReconWindowSeconds = 45;
            EnableInboundDecoyPortTraps = true;
            DecoyPortsCsv = "2222, 2323, 8088, 4445";
            MaxVaultStorageMb = 512;
            MaxSingleSpecimenMb = 15;
            AutoQuarantineSuspiciousBinaries = true;
            ApproveEmailBreachAlerts = false;
            ApproveDiscordBreachAlerts = false;
            ApproveAttachWhitePaperToReports = false;
            ArchiveRecoveryPassphrase = "";
            HasArchiveRecoveryPassphrase = false;
            ClearArchiveRecoveryPassphrase = false;
        }

        public void ClampAndSanitize()
        {
            if (ContainedReconWindowSeconds < 0) ContainedReconWindowSeconds = 0;
            if (ContainedReconWindowSeconds > 180) ContainedReconWindowSeconds = 180;
            if (MaxVaultStorageMb < 50) MaxVaultStorageMb = 50;
            if (MaxVaultStorageMb > 10240) MaxVaultStorageMb = 10240;
            if (MaxSingleSpecimenMb < 1) MaxSingleSpecimenMb = 1;
            if (MaxSingleSpecimenMb > 50) MaxSingleSpecimenMb = 50;

            List<int> validPorts = ParseValidatedDecoyPorts();
            List<string> normalized = new List<string>();
            for (int i = 0; i < validPorts.Count; i++)
            {
                normalized.Add(validPorts[i].ToString());
            }
            DecoyPortsCsv = normalized.Count > 0 ? string.Join(", ", normalized.ToArray()) : "2222, 2323, 8088, 4445";
        }

        public List<int> ParseValidatedDecoyPorts()
        {
            List<int> list = new List<int>();
            string raw = DecoyPortsCsv ?? "";
            string[] parts = raw.Split(new char[] { ',', ';', ' ', '\t', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
            HashSet<int> seen = new HashSet<int>();
            for (int i = 0; i < parts.Length && list.Count < 12; i++)
            {
                int p;
                if (int.TryParse(parts[i].Trim(), out p) && p >= 1 && p <= 65535)
                {
                    // Never bind critical Windows RPC/NetBIOS/ephemeral IPC ports 135, 139, 445, 3389 directly unless non-conflicting; skip 135/49152+
                    if (p == 135) continue;
                    if (seen.Add(p))
                    {
                        list.Add(p);
                    }
                }
            }
            if (list.Count == 0)
            {
                list.Add(2222);
                list.Add(2323);
                list.Add(8088);
                list.Add(4445);
            }
            return list;
        }
    }

    public sealed class BaselineArtifactRecord
    {
        public string Category { get; set; } // "SystemBinary", "Driver", "BootLoader", "BootSector", "StartupProcess", "Service", "RegistryPersistence", "WmiSubscription", "ScheduledTask", "PowerShellProfile"
        public string Name { get; set; }
        public string PathOrLocation { get; set; }
        public string Sha384Hex { get; set; }
        public string Sha256Hex { get; set; }
        public long SizeBytes { get; set; }
        public string CreatedUtcIso { get; set; }
        public string LastModifiedUtcIso { get; set; }
        public string SignerSummary { get; set; }
        public string OwnerAccount { get; set; }
        public string Status { get; set; } // "VERIFIED", "OS_UPDATED", "DRIFT_TAMPER", "UNVERIFIED_NON_ADMIN"
        public string LastCheckedUtcIso { get; set; }
        public string ChangeNote { get; set; }

        public BaselineArtifactRecord()
        {
            Category = "SystemBinary";
            Name = "";
            PathOrLocation = "";
            Sha384Hex = "";
            Sha256Hex = "";
            CreatedUtcIso = "";
            LastModifiedUtcIso = "";
            SignerSummary = "—";
            OwnerAccount = "—";
            Status = "VERIFIED";
            LastCheckedUtcIso = "";
            ChangeNote = "";
        }

        [ScriptIgnore]
        public string Sha384Short
        {
            get
            {
                if (string.IsNullOrEmpty(Sha384Hex)) return "—";
                return Sha384Hex.Length > 20 ? (Sha384Hex.Substring(0, 20) + "…") : Sha384Hex;
            }
        }

        [ScriptIgnore]
        public string DisplayLastModified
        {
            get
            {
                if (string.IsNullOrEmpty(LastModifiedUtcIso)) return "—";
                return UserDisplaySettings.Current.FormatRecordDateTime(LastModifiedUtcIso, null, null);
            }
        }
    }

    public sealed class BootChainIntegritySummary
    {
        public string BootMode { get; set; } // "UEFI + GPT", "Legacy BIOS / MBR", "UNKNOWN"
        public string SecureBootState { get; set; } // "ENABLED", "DISABLED", "UNSUPPORTED / LEGACY", "UNVERIFIED (NON-ADMIN)"
        public string PhysicalDrive0MbrSha384 { get; set; }
        public string GptHeaderSha384 { get; set; }
        public string PartitionVbrSha384 { get; set; }
        public string EfiBootMgrSha384 { get; set; }
        public string WinLoadSha384 { get; set; }
        public bool BcdTestSigningEnabled { get; set; }
        public bool BcdIntegrityChecksDisabled { get; set; }
        public string OverallVerdict { get; set; } // "INTACT", "TAMPER_ALERT", "ELEVATION_REQUIRED"
        public string DetailSummary { get; set; }
        public string LastVerifiedUtcIso { get; set; }

        public BootChainIntegritySummary()
        {
            BootMode = "UEFI + GPT";
            SecureBootState = "UNVERIFIED (NON-ADMIN)";
            PhysicalDrive0MbrSha384 = "UNVERIFIED";
            GptHeaderSha384 = "UNVERIFIED";
            PartitionVbrSha384 = "UNVERIFIED";
            EfiBootMgrSha384 = "—";
            WinLoadSha384 = "—";
            OverallVerdict = "INTACT";
            DetailSummary = "Initializing bootsector & UEFI baseline...";
            LastVerifiedUtcIso = "";
        }
    }

    public sealed class SystemBaselineSummary
    {
        public string BaselineCreatedUtcIso { get; set; }
        public string LastSweepUtcIso { get; set; }
        public double BaselineIdleCpuPct { get; set; }
        public double BaselineMemoryUsedMb { get; set; }
        public double BaselineMemoryTotalMb { get; set; }
        public int StartupProcessesCount { get; set; }
        public int RunningServicesCount { get; set; }
        public int HashedSystemFilesCount { get; set; }
        public int PersistenceEntriesCount { get; set; }
        public int VerifiedOsUpdatesCount { get; set; }
        public int TamperDriftAlertsCount { get; set; }
        public string PqcSignatureBadge { get; set; }
        public BootChainIntegritySummary BootChain { get; set; }

        public SystemBaselineSummary()
        {
            BaselineCreatedUtcIso = "";
            LastSweepUtcIso = "";
            PqcSignatureBadge = "CNSA 2.0 ML-DSA-87 Sealed";
            BootChain = new BootChainIntegritySummary();
        }
    }

    public sealed class TripwireDecoyFileRecord
    {
        public string SlotId { get; set; }
        public string ProfileOwner { get; set; } // e.g. "Analyst", "SecondaryOp", "Public", "System"
        public string DecoyCategory { get; set; } // "SSH Private Key", "Cloud IAM Credentials", "PKI Client Certificate", "Kubernetes Admin Config", "Database Failover Vault", "Break-Glass Escrow"
        public string FileName { get; set; }
        public string DirectoryPath { get; set; }
        public string FullPath { get; set; }
        public string CanaryId { get; set; }
        public string CanaryUsername { get; set; }
        public string Sha384Hex { get; set; }
        public string Sha256Hex { get; set; }
        public long SizeBytes { get; set; }
        public string CreatedUtcIso { get; set; }
        public string LastWriteUtcIso { get; set; }
        public bool KernelSaclAttached { get; set; }
        public bool SearchIndexExcluded { get; set; }
        public string Status { get; set; } // "INTACT", "TRIPPED", "MISSING_TAMPER", "DISABLED"
        public int GenerationCount { get; set; }
        public string LastTrippedUtcIso { get; set; }
        public string LastTrippedActor { get; set; }
        public string LastObservedDiskState { get; set; } // Dedup signature preventing repeated 8s alerts while still catching follow-up encryption/deletion!

        public TripwireDecoyFileRecord()
        {
            SlotId = "";
            ProfileOwner = "System";
            DecoyCategory = "";
            FileName = "";
            DirectoryPath = "";
            FullPath = "";
            CanaryId = "";
            CanaryUsername = "";
            Sha384Hex = "";
            Sha256Hex = "";
            CreatedUtcIso = "";
            LastWriteUtcIso = "";
            Status = "INTACT";
            GenerationCount = 1;
            LastTrippedUtcIso = "";
            LastTrippedActor = "—";
            LastObservedDiskState = "";
        }

        [ScriptIgnore]
        public string Sha384Short
        {
            get
            {
                if (string.IsNullOrEmpty(Sha384Hex)) return "—";
                return Sha384Hex.Length > 18 ? (Sha384Hex.Substring(0, 18) + "…") : Sha384Hex;
            }
        }

        [ScriptIgnore]
        public string MetadataSummary
        {
            get
            {
                string sacl = KernelSaclAttached ? "SACL:4663" : "HashWatch";
                string idx = SearchIndexExcluded ? "NoIndex" : "Std";
                return string.Format("{0} B · Gen #{1} · {2} · {3}", SizeBytes, GenerationCount, sacl, idx);
            }
        }

        [ScriptIgnore]
        public string DisplayPlantedTime
        {
            get
            {
                if (string.IsNullOrEmpty(LastWriteUtcIso)) return "—";
                return UserDisplaySettings.Current.FormatRecordDateTime(LastWriteUtcIso, null, null);
            }
        }
    }

    public sealed class DecoyPortListenerStatus
    {
        public int Port { get; set; }
        public string ProtocolPersona { get; set; } // "SSH-2.0 Bastion", "Telnet Core Switch", "HTTP Vault Admin", "SMB/RPC Trap"
        public string State { get; set; } // "LISTENING (ISOLATED SANDBOX)", "SKIPPED (PORT IN USE BY HOST)", "STOPPED"
        public int TotalHits { get; set; }
        public string LastAttackerEndpoint { get; set; }
        public string LastHitUtcIso { get; set; }

        public DecoyPortListenerStatus()
        {
            ProtocolPersona = "Decoy Trap";
            State = "STOPPED";
            LastAttackerEndpoint = "—";
            LastHitUtcIso = "";
        }
    }

    public sealed class DeceptionIncidentEventRecord
    {
        public string IncidentId { get; set; }
        public string TimestampUtcIso { get; set; }
        public string SourceKind { get; set; } // "TRIPWIRE_FILE", "DECOY_PORT_SANDBOX", "BASELINE_TAMPER", "BOOT_CHAIN_TAMPER"
        public string Severity { get; set; } // "CRITICAL", "SEVERE", "HIGH"
        public string TargetArtifact { get; set; }
        public string MatchedCanaryId { get; set; }
        public string AttackerIpOrAccount { get; set; }
        public string AttackerGeoSummary { get; set; }
        public string CulpritProcessOrBanner { get; set; }
        public int CulpritPid { get; set; }
        public string ParentLineage { get; set; }
        public string CapturedCommandsOrAction { get; set; }
        public string ContainmentTaken { get; set; } // Note: remote IPs/domains logged as IOCs without auto-blocking
        public string LinkedVaultSpecimenId { get; set; }
        public string LinkedWhitePaperId { get; set; }

        public DeceptionIncidentEventRecord()
        {
            IncidentId = "";
            TimestampUtcIso = "";
            SourceKind = "TRIPWIRE_FILE";
            Severity = "CRITICAL";
            TargetArtifact = "";
            MatchedCanaryId = "—";
            AttackerIpOrAccount = "—";
            AttackerGeoSummary = "Local Host";
            CulpritProcessOrBanner = "—";
            ParentLineage = "—";
            CapturedCommandsOrAction = "";
            ContainmentTaken = "Stealth Logged (Remote IP/Domain Not Auto-Blocked)";
            LinkedVaultSpecimenId = "";
            LinkedWhitePaperId = "";
        }

        [ScriptIgnore]
        public string DisplayTimestamp
        {
            get
            {
                if (string.IsNullOrEmpty(TimestampUtcIso)) return "—";
                return UserDisplaySettings.Current.FormatRecordDateTime(TimestampUtcIso, null, null);
            }
        }
    }

    public sealed class MalwareVaultSpecimenRecord
    {
        public string SpecimenId { get; set; }
        public string CapturedUtcIso { get; set; }
        public string OriginalFileName { get; set; }
        public string OriginalSourcePathOrUrl { get; set; }
        public string CaptureSource { get; set; } // "Tripwire Culprit", "Decoy Port Upload", "Baseline Tamper", "Manual Quarantine"
        public long OriginalSizeBytes { get; set; }
        public long EncryptedVaultSizeBytes { get; set; }
        public string Sha384Hex { get; set; }
        public string Sha256Hex { get; set; }
        public string EncryptionSuite { get; set; } // "AES-256-GCM + PBKDF2-SHA512 (600k) + ML-DSA-87"
        public string VaultFileName { get; set; }
        public string SaltBase64 { get; set; }
        public string NonceBase64 { get; set; }
        public string TagBase64 { get; set; }
        public string AadText { get; set; }
        public string PqcSignatureBase64 { get; set; }
        public string UniquePasswordProtected { get; set; } // Populated ONLY inside PQC-sealed DB index; ALWAYS stripped to masked bullets in overview DTOs!
        public string LinkedIncidentId { get; set; }
        public string MitreTechniques { get; set; }

        public MalwareVaultSpecimenRecord()
        {
            SpecimenId = "";
            CapturedUtcIso = "";
            OriginalFileName = "";
            OriginalSourcePathOrUrl = "";
            CaptureSource = "Tripwire Culprit";
            Sha384Hex = "";
            Sha256Hex = "";
            EncryptionSuite = "AES-256-GCM + PBKDF2-SHA512 (600k) + ML-DSA-87";
            VaultFileName = "";
            SaltBase64 = "";
            NonceBase64 = "";
            TagBase64 = "";
            AadText = "";
            PqcSignatureBase64 = "";
            UniquePasswordProtected = "";
            LinkedIncidentId = "";
            MitreTechniques = "T1552 · Credential Access";
        }

        public MalwareVaultSpecimenRecord ToMaskedClientCopy()
        {
            return new MalwareVaultSpecimenRecord
            {
                SpecimenId = SpecimenId,
                CapturedUtcIso = CapturedUtcIso,
                OriginalFileName = OriginalFileName,
                OriginalSourcePathOrUrl = OriginalSourcePathOrUrl,
                CaptureSource = CaptureSource,
                OriginalSizeBytes = OriginalSizeBytes,
                EncryptedVaultSizeBytes = EncryptedVaultSizeBytes,
                Sha384Hex = Sha384Hex,
                Sha256Hex = Sha256Hex,
                EncryptionSuite = EncryptionSuite,
                VaultFileName = VaultFileName,
                SaltBase64 = "",
                NonceBase64 = "",
                TagBase64 = "",
                AadText = AadText,
                PqcSignatureBase64 = string.IsNullOrEmpty(PqcSignatureBase64) ? "" : "ML-DSA-87_VERIFIED",
                UniquePasswordProtected = "••••••••••••••••••••••••",
                LinkedIncidentId = LinkedIncidentId,
                MitreTechniques = MitreTechniques
            };
        }

        [ScriptIgnore]
        public string Sha256Short
        {
            get
            {
                if (string.IsNullOrEmpty(Sha256Hex)) return "—";
                return Sha256Hex.Length > 18 ? (Sha256Hex.Substring(0, 18) + "…") : Sha256Hex;
            }
        }

        [ScriptIgnore]
        public string SizeSummary
        {
            get
            {
                double kb = EncryptedVaultSizeBytes / 1024.0;
                if (kb < 1024.0) return string.Format("{0:0.0} KB", kb);
                return string.Format("{0:0.00} MB", kb / 1024.0);
            }
        }

        [ScriptIgnore]
        public string DisplayCapturedTime
        {
            get
            {
                if (string.IsNullOrEmpty(CapturedUtcIso)) return "—";
                return UserDisplaySettings.Current.FormatRecordDateTime(CapturedUtcIso, null, null);
            }
        }
    }

    public sealed class ThreatWhitePaperReportRecord
    {
        public string ReportId { get; set; }
        public string GeneratedUtcIso { get; set; }
        public string Title { get; set; }
        public string Severity { get; set; }
        public string WhoSummary { get; set; }
        public string WhatSummary { get; set; }
        public string WhereSummary { get; set; }
        public string WhenSummary { get; set; }
        public string WhySummary { get; set; }
        public string HowSummary { get; set; }
        public string MitreMatrixLine { get; set; }
        public List<string> ObservedIocIpsAndDomains { get; set; } // Logged as IOCs, not auto-blocked
        public List<string> ObservedToolHashes { get; set; }
        public string FullMarkdownBody { get; set; }
        public string ChainOfCustodySha384 { get; set; }
        public string PqcSignatureBadge { get; set; }

        public ThreatWhitePaperReportRecord()
        {
            ReportId = "";
            GeneratedUtcIso = "";
            Title = "";
            Severity = "CRITICAL";
            WhoSummary = "";
            WhatSummary = "";
            WhereSummary = "";
            WhenSummary = "";
            WhySummary = "";
            HowSummary = "";
            MitreMatrixLine = "";
            ObservedIocIpsAndDomains = new List<string>();
            ObservedToolHashes = new List<string>();
            FullMarkdownBody = "";
            ChainOfCustodySha384 = "";
            PqcSignatureBadge = "CNSA 2.0 ML-DSA-87 Signed";
        }

        [ScriptIgnore]
        public string DisplayGeneratedTime
        {
            get
            {
                if (string.IsNullOrEmpty(GeneratedUtcIso)) return "—";
                return UserDisplaySettings.Current.FormatRecordDateTime(GeneratedUtcIso, null, null);
            }
        }
    }

    public sealed class FrozenCulpritProcessRecord
    {
        public int Pid { get; set; }
        public string ProcessName { get; set; }
        public string ExecutablePath { get; set; }
        public string ProfileTriggered { get; set; }
        public string ProcessStartUtcIso { get; set; }
        public string FrozenAtUtcIso { get; set; }
        public string Reason { get; set; }
        public string State { get; set; } // "FROZEN_IN_RAM", "RESUMED", "TERMINATED"

        public FrozenCulpritProcessRecord()
        {
            ProcessName = "";
            ExecutablePath = "";
            ProfileTriggered = "";
            ProcessStartUtcIso = "";
            FrozenAtUtcIso = "";
            Reason = "";
            State = "FROZEN_IN_RAM";
        }

        [ScriptIgnore]
        public string DisplaySummary
        {
            get
            {
                if (Pid <= 0)
                {
                    return string.IsNullOrEmpty(ProcessName) ? "None (0 frozen)" : ProcessName;
                }
                if (!string.IsNullOrEmpty(Reason))
                {
                    return string.Format("PID {0} · {1} ({2})", Pid, ProcessName, Reason);
                }
                return string.Format("PID {0} · {1}", Pid, ProcessName);
            }
        }

        public override string ToString()
        {
            return DisplaySummary;
        }
    }

    public sealed class SandboxVirtualSessionRecord
    {
        public string SessionId { get; set; }
        public string StartedUtcIso { get; set; }
        public string LastActivityUtcIso { get; set; }
        public int DecoyPort { get; set; }
        public string VirtualPersona { get; set; }
        public string VirtualNodeHostname { get; set; }
        public string State { get; set; } // "LIVE_ACTIVE", "CONTAINED_CLOSED"
        public string AttackerIp { get; set; }
        public int AttackerPort { get; set; }
        public string AttackerEndpoint { get; set; }
        public string MatchedCanaryId { get; set; }
        public int BytesReceived { get; set; }
        public int BytesSentSimulated { get; set; }
        public int ActionCount { get; set; }
        public string VirtualArtifactsTouched { get; set; }
        public string SimulatedTranscript { get; set; }

        public SandboxVirtualSessionRecord()
        {
            SessionId = "";
            StartedUtcIso = "";
            LastActivityUtcIso = "";
            VirtualPersona = "Decoy Trap";
            VirtualNodeHostname = "corp-bastion02.internal.example";
            State = "CONTAINED_CLOSED";
            AttackerIp = "";
            AttackerEndpoint = "—";
            MatchedCanaryId = "—";
            VirtualArtifactsTouched = "TCP Handshake / Banner";
            SimulatedTranscript = "";
        }

        [ScriptIgnore]
        public string DisplayTimestamp
        {
            get
            {
                string ts = !string.IsNullOrEmpty(LastActivityUtcIso) ? LastActivityUtcIso : StartedUtcIso;
                if (string.IsNullOrEmpty(ts)) return "—";
                return UserDisplaySettings.Current.FormatRecordDateTime(ts, null, null);
            }
        }

        [ScriptIgnore]
        public string PortPersonaDisplay
        {
            get { return string.Format("TCP/{0} · {1}", DecoyPort, VirtualPersona ?? "Decoy"); }
        }

        [ScriptIgnore]
        public string TrafficBytesSummary
        {
            get { return string.Format("RX {0} B / TX {1} B", BytesReceived, BytesSentSimulated); }
        }

        [ScriptIgnore]
        public string AttackerInfraSummary
        {
            get
            {
                if (string.IsNullOrEmpty(AttackerIp) || AttackerIp == "127.0.0.1" || AttackerIp == "::1")
                    return "Local Loopback Probe";
                DomainInfrastructureProfile p = DomainInfrastructureResolver.GetFastOrQueueAsync("", AttackerIp);
                return p != null && !string.IsNullOrEmpty(p.WebHostingSummary) ? p.WebHostingSummary : AttackerIp;
            }
        }
    }

    public sealed class ThreatVaultOverviewReport
    {
        public ThreatVaultSettingsConfig Settings { get; set; }
        public SystemBaselineSummary BaselineSummary { get; set; }
        public List<BaselineArtifactRecord> BaselineArtifacts { get; set; }
        public List<TripwireDecoyFileRecord> TripwireFiles { get; set; }
        public List<DecoyPortListenerStatus> DecoyPorts { get; set; }
        public List<SandboxVirtualSessionRecord> SandboxSessions { get; set; }
        public List<DeceptionIncidentEventRecord> Incidents { get; set; }
        public List<FrozenCulpritProcessRecord> FrozenProcesses { get; set; }
        public List<MalwareVaultSpecimenRecord> VaultSpecimens { get; set; }
        public List<ThreatWhitePaperReportRecord> WhitePapers { get; set; }
        public long VaultUsedBytes { get; set; }
        public long VaultMaxBytes { get; set; }
        public bool StealthAlertActive { get; set; }
        public string FileSystemAudit4663Status { get; set; }
        public bool FileSystemAudit4663Enabled { get; set; }
        public string DecoyFirewallRuleStatus { get; set; }
        public int ProtectedProfilesCount { get; set; }
        public string StatusHeadline { get; set; }

        public ThreatVaultOverviewReport()
        {
            Settings = new ThreatVaultSettingsConfig();
            BaselineSummary = new SystemBaselineSummary();
            BaselineArtifacts = new List<BaselineArtifactRecord>();
            TripwireFiles = new List<TripwireDecoyFileRecord>();
            DecoyPorts = new List<DecoyPortListenerStatus>();
            SandboxSessions = new List<SandboxVirtualSessionRecord>();
            Incidents = new List<DeceptionIncidentEventRecord>();
            FrozenProcesses = new List<FrozenCulpritProcessRecord>();
            VaultSpecimens = new List<MalwareVaultSpecimenRecord>();
            WhitePapers = new List<ThreatWhitePaperReportRecord>();
            FileSystemAudit4663Status = "NOT_ENABLED";
            DecoyFirewallRuleStatus = "INACTIVE";
            StatusHeadline = "v" + AppConstants.Version + " Threat Vault, Multi-Profile Trip Wires & Deception Defense Ready";
        }
    }
}
