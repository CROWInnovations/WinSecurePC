using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;
using Microsoft.Win32;

namespace WinSecurePC.Core
{
    public sealed class DeceptionBreachSignal
    {
        public string SourceKind; // "TRIPWIRE_FILE", "DECOY_PORT_SANDBOX"
        public string TargetArtifact;
        public string MatchedCanaryId;
        public string AttackerIpOrAccount;
        public string CulpritProcessOrBanner;
        public int CulpritPid;
        public string CulpritExecutablePath;
        public string ParentLineage;
        public string CapturedTranscriptOrAction;
        public string ContainmentTaken;
        public byte[] CapturedPayloadBytes;
        public string CapturedPayloadName;
        public List<string> ObservedUrlsAndIps;
    }

    internal sealed class PersistedTripwireManifestDto
    {
        public int SchemaVersion { get; set; }
        public List<TripwireDecoyFileRecord> Files { get; set; }
        public Dictionary<string, string> HistoricalCanaryMap { get; set; }

        public PersistedTripwireManifestDto()
        {
            SchemaVersion = 3;
            Files = new List<TripwireDecoyFileRecord>();
            HistoricalCanaryMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        }
    }

    /// <summary>
    /// v5.0.1 Multi-Profile Trip Wire Honeytoken Decoy Engine &amp; Isolated Inbound Decoy Port Sandbox Traps.
    /// - Plants realistic synthetic cert &amp; credential decoys across ALL real Windows user profiles on the host
    ///   (plus Public shared folder &amp; ProgramData escrow), automatically skipping Windows ephemeral/sandbox accounts
    ///   (WsiAccount, WDAGUtilityAccount, defaultuser*, CodexSandbox*).
    /// - Explicitly grants Read access on each profile's decoy files to that profile's exact Windows SID so user-level
    ///   malware/ransomware can open them and harvest profile-tagged Canary credentials.
    /// - Enforces immediate 0-second freeze on decoy modification/deletion or multi-file ransomware sweeps, plus an
    ///   automatic recon-window expiration countdown timer (PID + StartTime verified) for single read-only recon touches.
    /// - Auto-manages a tightly scoped Windows Defender Firewall inbound rule strictly for WinSecurePC on active decoy ports.
    /// </summary>
    public sealed class TripwireAndSandboxEngine : IDisposable
    {
        private const string TripwireManifestArtifact = "threat-tripwire-manifest";
        private const string DecoyFirewallRuleName = "WinSecurePC Decoy Port Sandboxes";
        private const int MaxConcurrentSandboxClients = 16;
        private const int MaxRecordedSandboxSessions = 64;
        private const int MaxSessionTranscriptChars = 3600;

        [DllImport("ntdll.dll", SetLastError = true)]
        private static extern int NtSuspendProcess(IntPtr processHandle);

        [DllImport("ntdll.dll", SetLastError = true)]
        private static extern int NtResumeProcess(IntPtr processHandle);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool OpenProcessToken(IntPtr ProcessHandle, uint DesiredAccess, out IntPtr TokenHandle);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool LookupPrivilegeValueW(string lpSystemName, string lpName, out LUID lpLuid);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool AdjustTokenPrivileges(
            IntPtr TokenHandle,
            bool DisableAllPrivileges,
            ref TOKEN_PRIVILEGES NewState,
            uint BufferLength,
            IntPtr PreviousState,
            IntPtr ReturnLength);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr hObject);

        [StructLayout(LayoutKind.Sequential)]
        private struct LUID
        {
            public uint LowPart;
            public int HighPart;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct TOKEN_PRIVILEGES
        {
            public uint PrivilegeCount;
            public LUID Luid;
            public uint Attributes;
        }

        private const uint TOKEN_ADJUST_PRIVILEGES = 0x0020;
        private const uint TOKEN_QUERY = 0x0008;
        private const uint SE_PRIVILEGE_ENABLED = 0x00000002;
        private static int _restorePrivilegeAttempted;

        private sealed class UserProfileTarget
        {
            public string ProfileName;
            public string ProfileRootPath;
            public string UserSidString;
        }

        private sealed class DecoySlotTemplate
        {
            public string SlotId;
            public string ProfileOwner;
            public string OwnerUserSid;
            public int ProfileIndex;
            public string RoleCode; // "SSH", "CLOUD", "PKI", "K8S", "DB", "PUBLIC", "ESCROW"
            public string Category;
            public string DirectoryPath;
            public string[] CandidateFileNames;
        }

        private sealed class ActiveListenerEntry
        {
            public int Port;
            public string Persona;
            public TcpListener Listener;
            public DecoyPortListenerStatus Status;
        }

        private readonly object _sync = new object();
        private readonly string _dataDir;
        private readonly string _customDecoyRootOverride;
        private readonly bool _isIsolatedTestInstance;
        private readonly PqcVaultEngine _vault;
        private readonly ProcessInspector _procInspector;
        private readonly EventLogStore _logStore;
        private readonly JavaScriptSerializer _json;
        private readonly Action<DeceptionBreachSignal> _onBreachSignal;

        private List<DecoySlotTemplate> _templates;
        private readonly List<TripwireDecoyFileRecord> _decoys = new List<TripwireDecoyFileRecord>();
        private readonly Dictionary<string, string> _canaryLookup = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, DateTime> _tripCooldownUtc = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        private readonly List<DateTime> _recentTripTimestampsUtc = new List<DateTime>();
        private readonly List<Timer> _pendingReconFreezeTimers = new List<Timer>();
        private readonly List<FrozenCulpritProcessRecord> _frozenProcesses = new List<FrozenCulpritProcessRecord>();

        private readonly List<ActiveListenerEntry> _listeners = new List<ActiveListenerEntry>();
        private readonly List<DecoyPortListenerStatus> _portStatuses = new List<DecoyPortListenerStatus>();
        private readonly List<SandboxVirtualSessionRecord> _sandboxSessions = new List<SandboxVirtualSessionRecord>();
        private string _decoyFirewallStatus = "INACTIVE";
        private string _lastSyncedFirewallPortsSig = "";
        private int _activeSandboxSessions;
        private int _tickCounter;
        private int _loadedManifestSchemaVersion = 3;
        private Func<bool> _isAudit4663EnabledProbe;

        private ThreatVaultSettingsConfig _settings = new ThreatVaultSettingsConfig();
        private Timer _integrityWatchTimer;
        private int _checkingIntegrity;
        private volatile bool _disposed;

        public string DecoyFirewallRuleStatus
        {
            get { lock (_sync) { return _decoyFirewallStatus; } }
        }

        public int ProtectedProfilesCount
        {
            get
            {
                lock (_sync)
                {
                    HashSet<string> profs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    for (int i = 0; i < _decoys.Count; i++)
                    {
                        if (!string.IsNullOrEmpty(_decoys[i].ProfileOwner))
                        {
                            profs.Add(_decoys[i].ProfileOwner);
                        }
                    }
                    return profs.Count;
                }
            }
        }

        public TripwireAndSandboxEngine(
            string dataDir,
            PqcVaultEngine vault,
            ProcessInspector procInspector,
            EventLogStore logStore,
            Action<DeceptionBreachSignal> onBreachSignal,
            string customDecoyRootOverride = null,
            bool isIsolatedTestInstance = false)
        {
            _dataDir = dataDir;
            _vault = vault;
            _procInspector = procInspector;
            _logStore = logStore;
            _onBreachSignal = onBreachSignal;
            _customDecoyRootOverride = customDecoyRootOverride;
            _isIsolatedTestInstance = isIsolatedTestInstance || !string.IsNullOrEmpty(customDecoyRootOverride);
            _json = new JavaScriptSerializer { MaxJsonLength = 8 * 1024 * 1024 };

            _templates = BuildMultiProfileSlotTemplates(_customDecoyRootOverride);
            LoadSealedManifest();
        }

        private static List<DecoySlotTemplate> BuildMultiProfileSlotTemplates(string customRoot)
        {
            List<DecoySlotTemplate> list = new List<DecoySlotTemplate>(16);

            if (!string.IsNullOrEmpty(customRoot))
            {
                // Isolated test mode: emulate 2 distinct user profiles (PrimaryUser + SecondaryUser) + Public + System
                AddFiveUserProfileTemplates(list, "PrimaryUser", "", 0, Path.Combine(customRoot, @"Users\PrimaryUser"));
                AddFiveUserProfileTemplates(list, "SecondaryUser", "", 1, Path.Combine(customRoot, @"Users\SecondaryUser"));
                AddPublicAndSystemTemplates(
                    list,
                    Path.Combine(customRoot, @"Users\Public"),
                    Path.Combine(customRoot, "ProgramData"));
                return list;
            }

            List<UserProfileTarget> realProfiles = DiscoverAllRealUserProfilesOnHost();
            for (int i = 0; i < realProfiles.Count; i++)
            {
                UserProfileTarget up = realProfiles[i];
                AddFiveUserProfileTemplates(list, up.ProfileName, up.UserSidString, i, up.ProfileRootPath);
            }

            string publicRoot = @"C:\Users\Public";
            if (!Directory.Exists(publicRoot))
            {
                publicRoot = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData) ?? @"C:\ProgramData", "PublicShare");
            }
            string commonAppData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            if (string.IsNullOrEmpty(commonAppData)) commonAppData = @"C:\ProgramData";

            AddPublicAndSystemTemplates(list, publicRoot, commonAppData);
            return list;
        }

        private static void AddFiveUserProfileTemplates(
            List<DecoySlotTemplate> list,
            string profileName,
            string ownerSid,
            int profileIndex,
            string profileRoot)
        {
            string appDataRoaming = Path.Combine(profileRoot, @"AppData\Roaming");
            string appDataLocal = Path.Combine(profileRoot, @"AppData\Local");

            list.Add(new DecoySlotTemplate
            {
                SlotId = profileName + ":TW-SSH-01",
                ProfileOwner = profileName,
                OwnerUserSid = ownerSid,
                ProfileIndex = profileIndex,
                RoleCode = "SSH",
                Category = "SSH Private Key",
                DirectoryPath = Path.Combine(profileRoot, @".ssh\bastion_keys"),
                CandidateFileNames = new string[]
                {
                    "id_ed25519_prod_bastion",
                    "id_ecdsa_corp_vault_gw01",
                    "id_ed25519_finops_jumpbox",
                    "prod_core_bastion_east.pem",
                    "id_ed25519_secops_tier0",
                    "bastion_ssh_prod_signing.key"
                }
            });
            list.Add(new DecoySlotTemplate
            {
                SlotId = profileName + ":TW-CLOUD-02",
                ProfileOwner = profileName,
                OwnerUserSid = ownerSid,
                ProfileIndex = profileIndex,
                RoleCode = "CLOUD",
                Category = "Cloud IAM Credentials",
                DirectoryPath = Path.Combine(appDataRoaming, "CloudVaultBackup"),
                CandidateFileNames = new string[]
                {
                    "aws_prod_master_credentials.ini",
                    "cloud_s3_replication_root_keys.conf",
                    "iam_tier0_deploy_secrets.ini",
                    "aws_gov_backup_access.credentials",
                    "s3_disaster_recovery_iam.ini",
                    "cloud_finops_billing_root.conf"
                }
            });
            list.Add(new DecoySlotTemplate
            {
                SlotId = profileName + ":TW-PKI-03",
                ProfileOwner = profileName,
                OwnerUserSid = ownerSid,
                ProfileIndex = profileIndex,
                RoleCode = "PKI",
                Category = "PKI Client Certificate",
                DirectoryPath = Path.Combine(appDataLocal, "CorpPkiCache"),
                CandidateFileNames = new string[]
                {
                    "corp_vpn_mtls_client_auth.pem",
                    "zero_trust_admin_gateway_bundle.pem",
                    "internal_ca_signing_escrow.pem",
                    "prod_bastion_tls_identity.pem",
                    "mtls_edge_proxy_client_cert.pem",
                    "pam_vault_client_identity.pem"
                }
            });
            list.Add(new DecoySlotTemplate
            {
                SlotId = profileName + ":TW-K8S-04",
                ProfileOwner = profileName,
                OwnerUserSid = ownerSid,
                ProfileIndex = profileIndex,
                RoleCode = "K8S",
                Category = "Kubernetes Admin Config",
                DirectoryPath = Path.Combine(appDataRoaming, "KubeClusterCache"),
                CandidateFileNames = new string[]
                {
                    "prod_eks_cluster_admin.kubeconfig",
                    "aks_core_finops_admin.yaml",
                    "secops_control_plane_master.kubeconfig",
                    "k8s_prod_ingress_root.yaml",
                    "eks_us_east_mesh_admin.kubeconfig",
                    "gke_tier0_platform_admin.yaml"
                }
            });
            list.Add(new DecoySlotTemplate
            {
                SlotId = profileName + ":TW-DB-05",
                ProfileOwner = profileName,
                OwnerUserSid = ownerSid,
                ProfileIndex = profileIndex,
                RoleCode = "DB",
                Category = "Database Failover Vault",
                DirectoryPath = Path.Combine(appDataLocal, "DbFailoverVault"),
                CandidateFileNames = new string[]
                {
                    "pg_prod_primary_failover.env",
                    "sql_ledger_sa_failover_creds.env",
                    "vault_unseal_recovery_keys.env",
                    "redis_cluster_acl_master.conf",
                    "timescale_telemetry_root.env",
                    "db_replica_sync_secrets.conf"
                }
            });
        }

        private static void AddPublicAndSystemTemplates(
            List<DecoySlotTemplate> list,
            string publicProfileRoot,
            string programDataRoot)
        {
            list.Add(new DecoySlotTemplate
            {
                SlotId = "Public:TW-SHARE-01",
                ProfileOwner = "Public",
                OwnerUserSid = "S-1-5-11", // Authenticated Users
                RoleCode = "PUBLIC",
                Category = "Shared NAS / Backup Credentials",
                DirectoryPath = Path.Combine(publicProfileRoot, @"Documents\SharedVaultEscrow"),
                CandidateFileNames = new string[]
                {
                    "corp_nas_replication_creds.ini",
                    "fileserver_smb_backup_vault.conf",
                    "shared_veeam_offsite_keys.ini",
                    "branch_storage_admin_tokens.env"
                }
            });
            list.Add(new DecoySlotTemplate
            {
                SlotId = "System:TW-ESCROW-06",
                ProfileOwner = "System",
                OwnerUserSid = "S-1-5-11",
                RoleCode = "ESCROW",
                Category = "Break-Glass Escrow",
                DirectoryPath = Path.Combine(programDataRoot, "CorpRecoveryEscrow"),
                CandidateFileNames = new string[]
                {
                    "tier0_rdp_breakglass_escrow.json",
                    "ad_domain_recovery_vault.json",
                    "hypervisor_mgmt_root_escrow.json",
                    "pam_emergency_checkout_bundle.json"
                }
            });
        }

        /// <summary>
        /// Enumerates all real human/local/domain user profiles via HKLM ProfileList + C:\Users fallback,
        /// skipping ephemeral OS accounts (WsiAccount, WDAGUtilityAccount, defaultuser*, CodexSandbox*)
        /// that Windows periodically resets automatically.
        /// </summary>
        private static List<UserProfileTarget> DiscoverAllRealUserProfilesOnHost()
        {
            List<UserProfileTarget> results = new List<UserProfileTarget>();
            HashSet<string> seenPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            // 1. Primary source: Windows Registry ProfileList (gives exact User SID S-1-5-21-* + ProfileImagePath)
            try
            {
                using (RegistryKey pl = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList", false))
                {
                    if (pl != null)
                    {
                        string[] sids = pl.GetSubKeyNames();
                        for (int i = 0; i < sids.Length; i++)
                        {
                            string sid = sids[i] ?? "";
                            if (!sid.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase) &&
                                !sid.StartsWith("S-1-12-1-", StringComparison.OrdinalIgnoreCase)) // Azure AD / Entra ID SIDs
                            {
                                continue;
                            }
                            using (RegistryKey sk = pl.OpenSubKey(sid, false))
                            {
                                if (sk == null) continue;
                                string rawPath = Convert.ToString(sk.GetValue("ProfileImagePath"), CultureInfo.InvariantCulture) ?? "";
                                if (string.IsNullOrEmpty(rawPath)) continue;
                                string fullPath = Environment.ExpandEnvironmentVariables(rawPath).Trim();
                                if (!Directory.Exists(fullPath)) continue;

                                string leaf = Path.GetFileName(fullPath.TrimEnd('\\'));
                                if (IsEphemeralOrTemplateProfileName(leaf)) continue;
                                if (!Directory.Exists(Path.Combine(fullPath, "AppData"))) continue;

                                if (seenPaths.Add(fullPath))
                                {
                                    results.Add(new UserProfileTarget
                                    {
                                        ProfileName = leaf,
                                        ProfileRootPath = fullPath,
                                        UserSidString = sid
                                    });
                                }
                            }
                        }
                    }
                }
            }
            catch { }

            // 2. Fallback scan of C:\Users for any real local user profile directory not yet listed
            try
            {
                string usersDir = @"C:\Users";
                if (Directory.Exists(usersDir))
                {
                    string[] dirs = Directory.GetDirectories(usersDir);
                    for (int i = 0; i < dirs.Length; i++)
                    {
                        string fullPath = dirs[i];
                        string leaf = Path.GetFileName(fullPath);
                        if (IsEphemeralOrTemplateProfileName(leaf)) continue;
                        if (!Directory.Exists(Path.Combine(fullPath, "AppData"))) continue;
                        if (seenPaths.Add(fullPath))
                        {
                            results.Add(new UserProfileTarget
                            {
                                ProfileName = leaf,
                                ProfileRootPath = fullPath,
                                UserSidString = TryResolveSidForAccountName(leaf)
                            });
                        }
                    }
                }
            }
            catch { }

            // Sort cleanly so active console / primary profiles stay consistently ordered
            results.Sort(delegate(UserProfileTarget a, UserProfileTarget b)
            {
                return string.Compare(a.ProfileName, b.ProfileName, StringComparison.OrdinalIgnoreCase);
            });
            return results;
        }

        public static bool IsEphemeralOrTemplateProfileName(string leafName)
        {
            if (string.IsNullOrWhiteSpace(leafName)) return true;
            string n = leafName.Trim();
            if (string.Equals(n, "Public", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(n, "Default", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(n, "Default User", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(n, "DefaultAccount", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(n, "All Users", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(n, "WsiAccount", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(n, "WDAGUtilityAccount", StringComparison.OrdinalIgnoreCase) ||
                n.StartsWith("defaultuser", StringComparison.OrdinalIgnoreCase) ||
                n.StartsWith("CodexSandbox", StringComparison.OrdinalIgnoreCase) ||
                n.StartsWith("TEMP", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
            return false;
        }

        private static string TryResolveSidForAccountName(string accountName)
        {
            try
            {
                NTAccount nt = new NTAccount(accountName);
                SecurityIdentifier sid = (SecurityIdentifier)nt.Translate(typeof(SecurityIdentifier));
                return sid != null ? sid.Value : "";
            }
            catch
            {
                return "";
            }
        }

        public void Start(ThreatVaultSettingsConfig initialConfig)
        {
            if (_disposed) return;
            ApplySettingsAndSyncState(initialConfig ?? new ThreatVaultSettingsConfig());
            if (_integrityWatchTimer == null)
            {
                _integrityWatchTimer = new Timer(delegate { VerifyDecoyIntegrityTick(); }, null, 6000, 8000);
            }
        }

        public void ApplySettingsAndSyncState(ThreatVaultSettingsConfig cfg)
        {
            if (cfg == null) return;
            cfg.ClampAndSanitize();
            lock (_sync)
            {
                _settings = cfg;
                if (string.IsNullOrEmpty(_customDecoyRootOverride))
                {
                    _templates = BuildMultiProfileSlotTemplates(null);
                }
            }

            if (cfg.EnableTripwireDecoys)
            {
                EnsureAllTripwiresPlanted();
            }
            else
            {
                MarkTripwiresDisabledWithoutDestroyingHistory();
            }

            // In isolated unit-test instances without custom decoy ports explicitly requested, avoid binding default 2222/2323/8088/4445 host ports
            bool bindPorts = cfg.EnableInboundDecoyPortTraps;
            if (_isIsolatedTestInstance && cfg.DecoyPortsCsv == "2222, 2323, 8088, 4445")
            {
                bindPorts = false;
            }
            SyncDecoyPortListeners(bindPorts, cfg.ParseValidatedDecoyPorts());
        }

        public List<TripwireDecoyFileRecord> GetTripwireFilesSnapshot()
        {
            lock (_sync)
            {
                List<TripwireDecoyFileRecord> copy = new List<TripwireDecoyFileRecord>(_decoys.Count);
                for (int i = 0; i < _decoys.Count; i++)
                {
                    copy.Add(CloneDecoy(_decoys[i]));
                }
                return copy;
            }
        }

        public List<SandboxVirtualSessionRecord> GetSandboxSessionsSnapshot()
        {
            lock (_sync)
            {
                List<SandboxVirtualSessionRecord> copy = new List<SandboxVirtualSessionRecord>(_sandboxSessions.Count);
                for (int i = 0; i < _sandboxSessions.Count; i++)
                {
                    SandboxVirtualSessionRecord s = _sandboxSessions[i];
                    if (s == null) continue;
                    copy.Add(new SandboxVirtualSessionRecord
                    {
                        SessionId = s.SessionId,
                        StartedUtcIso = s.StartedUtcIso,
                        LastActivityUtcIso = s.LastActivityUtcIso,
                        DecoyPort = s.DecoyPort,
                        VirtualPersona = s.VirtualPersona,
                        VirtualNodeHostname = s.VirtualNodeHostname,
                        State = s.State,
                        AttackerIp = s.AttackerIp,
                        AttackerPort = s.AttackerPort,
                        AttackerEndpoint = s.AttackerEndpoint,
                        MatchedCanaryId = s.MatchedCanaryId,
                        BytesReceived = s.BytesReceived,
                        BytesSentSimulated = s.BytesSentSimulated,
                        ActionCount = s.ActionCount,
                        VirtualArtifactsTouched = s.VirtualArtifactsTouched,
                        SimulatedTranscript = s.SimulatedTranscript
                    });
                }
                return copy;
            }
        }

        public List<DecoyPortListenerStatus> GetDecoyPortStatusesSnapshot()
        {
            lock (_sync)
            {
                List<DecoyPortListenerStatus> copy = new List<DecoyPortListenerStatus>(_portStatuses.Count);
                for (int i = 0; i < _portStatuses.Count; i++)
                {
                    DecoyPortListenerStatus s = _portStatuses[i];
                    copy.Add(new DecoyPortListenerStatus
                    {
                        Port = s.Port,
                        ProtocolPersona = s.ProtocolPersona,
                        State = s.State,
                        TotalHits = s.TotalHits,
                        LastAttackerEndpoint = s.LastAttackerEndpoint,
                        LastHitUtcIso = s.LastHitUtcIso
                    });
                }
                return copy;
            }
        }

        /// <summary>
        /// Regenerates a single Trip Wire slot ("Analyst:TW-SSH-01"), an entire user profile ("PROFILE:Analyst"),
        /// or ALL profiles ("ALL"), rotating filenames and regenerating synthetic certs/creds, Canary IDs, ACLs, and SHA-384.
        /// </summary>
        public bool RegenerateTripwire(string slotOrProfileOrAll, out string statusMessage)
        {
            string key = (slotOrProfileOrAll ?? "").Trim();
            bool regenAll = string.IsNullOrEmpty(key) || string.Equals(key, "ALL", StringComparison.OrdinalIgnoreCase);
            string targetProfile = "";
            if (key.StartsWith("PROFILE:", StringComparison.OrdinalIgnoreCase))
            {
                targetProfile = key.Substring(8).Trim();
            }

            int regenerated = 0;
            List<string> names = new List<string>();

            lock (_sync)
            {
                if (string.IsNullOrEmpty(_customDecoyRootOverride))
                {
                    _templates = BuildMultiProfileSlotTemplates(null);
                }

                for (int i = 0; i < _templates.Count; i++)
                {
                    DecoySlotTemplate tpl = _templates[i];
                    bool match = regenAll ||
                                 (!string.IsNullOrEmpty(targetProfile) && string.Equals(tpl.ProfileOwner, targetProfile, StringComparison.OrdinalIgnoreCase)) ||
                                 string.Equals(tpl.SlotId, key, StringComparison.OrdinalIgnoreCase);
                    if (!match) continue;

                    TripwireDecoyFileRecord existing = FindDecoyUnlocked(tpl.SlotId);
                    string prevName = existing != null ? existing.FileName : "";
                    int nextGen = existing != null ? (existing.GenerationCount + 1) : 1;

                    if (existing != null && !string.IsNullOrEmpty(existing.FullPath))
                    {
                        SafeDeleteNonReparseFile(existing.FullPath);
                    }

                    TripwireDecoyFileRecord fresh;
                    string err;
                    if (TryPlantSingleDecoyUnlocked(tpl, prevName, nextGen, out fresh, out err))
                    {
                        ReplaceOrAddDecoyUnlocked(fresh);
                        regenerated++;
                        names.Add(tpl.ProfileOwner + "/" + fresh.FileName);
                    }
                }
                PersistManifestUnlocked();
            }

            if (regenerated == 0)
            {
                statusMessage = "No matching Trip Wire slot or user profile was regenerated.";
                return false;
            }

            statusMessage = regenAll
                ? string.Format("Regenerated all {0} multi-profile Trip Wire decoys with fresh synthetic certs/creds and rotated filenames.", regenerated)
                : string.Format("Regenerated {0} Trip Wire decoy(s) -> {1}.", regenerated, string.Join(", ", names.ToArray()));
            return true;
        }

        public void SetAudit4663EnabledProbe(Func<bool> probe)
        {
            _isAudit4663EnabledProbe = probe;
        }

        public List<FrozenCulpritProcessRecord> GetFrozenProcessesSnapshot()
        {
            lock (_sync)
            {
                PruneStaleFrozenProcessesUnlocked();
                List<FrozenCulpritProcessRecord> copy = new List<FrozenCulpritProcessRecord>(_frozenProcesses.Count);
                for (int i = 0; i < _frozenProcesses.Count; i++)
                {
                    FrozenCulpritProcessRecord f = _frozenProcesses[i];
                    copy.Add(new FrozenCulpritProcessRecord
                    {
                        Pid = f.Pid,
                        ProcessName = f.ProcessName,
                        ExecutablePath = f.ExecutablePath,
                        ProcessStartUtcIso = f.ProcessStartUtcIso,
                        FrozenAtUtcIso = f.FrozenAtUtcIso,
                        Reason = f.Reason
                    });
                }
                return copy;
            }
        }

        private void EnsureAllTripwiresPlanted()
        {
            lock (_sync)
            {
                // Cleanly migrate any legacy v5.0.0 unprefixed SlotIds (e.g. "TW-SSH-01" without "profile:")
                bool changed = RetireLegacyUnprefixedSlotsUnlocked();

                // v5.0.2 anti-honeypot-tell upgrade: if manifest came from SchemaVersion < 3, rotate once so all profiles
                // receive distinct per-profile filenames, per-user file ownership, and staggered backdated timestamps!
                if (_loadedManifestSchemaVersion < 3)
                {
                    _loadedManifestSchemaVersion = 3;
                    for (int i = 0; i < _decoys.Count; i++)
                    {
                        if (!string.IsNullOrEmpty(_decoys[i].FullPath))
                        {
                            SafeDeleteNonReparseFile(_decoys[i].FullPath);
                        }
                    }
                    _decoys.Clear();
                    changed = true;
                }

                HashSet<string> activeSlotIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                for (int i = 0; i < _templates.Count; i++)
                {
                    DecoySlotTemplate tpl = _templates[i];
                    activeSlotIds.Add(tpl.SlotId);

                    TripwireDecoyFileRecord existing = FindDecoyUnlocked(tpl.SlotId);
                    if (existing != null && !string.IsNullOrEmpty(existing.FullPath) && File.Exists(existing.FullPath))
                    {
                        if (string.IsNullOrEmpty(existing.ProfileOwner))
                        {
                            existing.ProfileOwner = tpl.ProfileOwner;
                            changed = true;
                        }
                        if (existing.Status == "DISABLED")
                        {
                            existing.Status = "INTACT";
                            changed = true;
                        }
                        if (string.IsNullOrEmpty(existing.LastObservedDiskState))
                        {
                            existing.LastObservedDiskState = BuildDiskStateSignature(
                                existing.Status == "MISSING_TAMPER" ? "MISSING" : "OK",
                                existing.Sha384Hex,
                                existing.SizeBytes,
                                existing.LastWriteUtcIso);
                            changed = true;
                        }
                        RegisterCanaryTokensUnlocked(existing);
                        continue;
                    }

                    TripwireDecoyFileRecord planted;
                    string err;
                    int gen = existing != null ? Math.Max(1, existing.GenerationCount) : 1;
                    if (TryPlantSingleDecoyUnlocked(tpl, "", gen, out planted, out err))
                    {
                        ReplaceOrAddDecoyUnlocked(planted);
                        changed = true;
                    }
                }

                // Remove stale decoy entries belonging to retired ephemeral profiles not in _templates
                for (int i = _decoys.Count - 1; i >= 0; i--)
                {
                    if (!activeSlotIds.Contains(_decoys[i].SlotId))
                    {
                        if (!string.IsNullOrEmpty(_decoys[i].FullPath))
                        {
                            SafeDeleteNonReparseFile(_decoys[i].FullPath);
                        }
                        _decoys.RemoveAt(i);
                        changed = true;
                    }
                }

                if (changed)
                {
                    PersistManifestUnlocked();
                }
            }
        }

        private bool RetireLegacyUnprefixedSlotsUnlocked()
        {
            bool removedAny = false;
            for (int i = _decoys.Count - 1; i >= 0; i--)
            {
                string sid = _decoys[i].SlotId ?? "";
                if (sid.IndexOf(':') < 0)
                {
                    if (!string.IsNullOrEmpty(_decoys[i].FullPath))
                    {
                        SafeDeleteNonReparseFile(_decoys[i].FullPath);
                    }
                    _decoys.RemoveAt(i);
                    removedAny = true;
                }
            }
            return removedAny;
        }

        private void MarkTripwiresDisabledWithoutDestroyingHistory()
        {
            lock (_sync)
            {
                for (int i = 0; i < _decoys.Count; i++)
                {
                    if (!string.IsNullOrEmpty(_decoys[i].FullPath))
                    {
                        SafeDeleteNonReparseFile(_decoys[i].FullPath);
                    }
                    _decoys[i].Status = "DISABLED";
                }
                PersistManifestUnlocked();
            }
        }

        private bool TryPlantSingleDecoyUnlocked(
            DecoySlotTemplate tpl,
            string previousFileNameToAvoid,
            int generationCount,
            out TripwireDecoyFileRecord recordOut,
            out string errorOut)
        {
            recordOut = null;
            errorOut = null;

            try
            {
                string dir = tpl.DirectoryPath;
                if (Directory.Exists(dir) && IsReparsePointPath(dir))
                {
                    errorOut = "Refused decoy placement: target directory is a reparse point / symlink.";
                    return false;
                }
                Directory.CreateDirectory(dir);
                if (IsReparsePointPath(dir))
                {
                    errorOut = "Refused decoy placement: created directory resolved to reparse point.";
                    return false;
                }

                string chosenName = PickRotatedFileName(tpl.CandidateFileNames, previousFileNameToAvoid, tpl.ProfileIndex, generationCount);
                string fullPath = Path.Combine(dir, chosenName);
                if (File.Exists(fullPath) && IsReparsePointPath(fullPath))
                {
                    errorOut = "Refused decoy placement: target file is a symlink/reparse point.";
                    return false;
                }

                string profSlug = SanitizeProfileSlug(tpl.ProfileOwner);
                string canaryHex = RandomHexUpper(6);
                string canaryId = "CNRY-" + profSlug.ToUpperInvariant() + "-" + canaryHex;
                string canaryUser = BuildRealisticCanaryUsername(tpl.RoleCode, profSlug, canaryHex);
                string secretTok = "wspc_" + profSlug + "_" + RandomHexUpper(16).ToLowerInvariant();
                string content = BuildSyntheticDecoyContent(tpl.RoleCode, chosenName, tpl.ProfileOwner, canaryId, canaryUser, secretTok);
                byte[] utf8 = new UTF8Encoding(false).GetBytes(content);

                using (FileStream fs = new FileStream(fullPath, FileMode.Create, FileAccess.Write, FileShare.None))
                {
                    fs.Write(utf8, 0, utf8.Length);
                    fs.Flush(true);
                }

                // Grant explicit Read access + set authentic User Profile ownership (when elevated) so decoy files never stand out as LocalSystem-owned!
                EnsureProfileOwnerReadAccessSafe(dir, fullPath, tpl.OwnerUserSid);

                bool excludedSearch = false;
                try
                {
                    FileAttributes attrs = File.GetAttributes(fullPath);
                    File.SetAttributes(fullPath, attrs | FileAttributes.NotContentIndexed);
                    excludedSearch = true;
                }
                catch { }

                bool saclAttached = TryAttachKernelFileAuditSacl(fullPath);

                // Deterministically stagger CreationTimeUtc & LastWriteTimeUtc backward (21..145 days ago) AFTER all ACL/SACL writes,
                // then read back exact NTFS FileInfo timestamps so no two decoys share an identical installation second!
                try
                {
                    uint th = ComputeFnv1a32(tpl.SlotId + "#gen" + generationCount.ToString(CultureInfo.InvariantCulture));
                    int daysAgo = 21 + (int)(th % 125u);
                    int minsOff = (int)((th >> 8) % 1440u);
                    int secsOff = (int)((th >> 20) % 60u);
                    DateTime staggeredUtc = DateTime.UtcNow.AddDays(-daysAgo).AddMinutes(-minsOff).AddSeconds(-secsOff);
                    DateTime dirCreatedUtc = staggeredUtc.AddDays(-(int)(1 + (th % 14u)));
                    try
                    {
                        Directory.SetCreationTimeUtc(dir, dirCreatedUtc);
                        Directory.SetLastWriteTimeUtc(dir, staggeredUtc);
                    }
                    catch { }
                    File.SetCreationTimeUtc(fullPath, staggeredUtc);
                    File.SetLastWriteTimeUtc(fullPath, staggeredUtc);
                    File.SetLastAccessTimeUtc(fullPath, staggeredUtc.AddHours(2));
                }
                catch { }

                FileInfo fi = new FileInfo(fullPath);
                fi.Refresh();
                string sha384 = SystemBootBaselineEngine.ComputeBytesSha384Hex(utf8, 0, utf8.Length);
                string sha256 = SystemBootBaselineEngine.ComputeBytesSha256Hex(utf8, 0, utf8.Length);
                string createdIso = fi.CreationTimeUtc.ToString("o", CultureInfo.InvariantCulture);
                string writeIso = fi.LastWriteTimeUtc.ToString("o", CultureInfo.InvariantCulture);

                recordOut = new TripwireDecoyFileRecord
                {
                    SlotId = tpl.SlotId,
                    ProfileOwner = tpl.ProfileOwner,
                    DecoyCategory = tpl.Category,
                    FileName = chosenName,
                    DirectoryPath = dir,
                    FullPath = fullPath,
                    CanaryId = canaryId,
                    CanaryUsername = canaryUser,
                    Sha384Hex = sha384,
                    Sha256Hex = sha256,
                    SizeBytes = fi.Length,
                    CreatedUtcIso = createdIso,
                    LastWriteUtcIso = writeIso,
                    KernelSaclAttached = saclAttached,
                    SearchIndexExcluded = excludedSearch,
                    Status = "INTACT",
                    GenerationCount = generationCount,
                    LastTrippedUtcIso = "",
                    LastTrippedActor = "—",
                    LastObservedDiskState = BuildDiskStateSignature("OK", sha384, fi.Length, writeIso)
                };

                string tagValue = canaryId + " [" + tpl.ProfileOwner + "/" + chosenName + "]";
                _canaryLookup[canaryUser] = tagValue;
                _canaryLookup[secretTok] = tagValue;
                _canaryLookup[canaryId] = tagValue;
                return true;
            }
            catch (Exception ex)
            {
                errorOut = ex.Message;
                return false;
            }
        }

        private static void TryEnableRestorePrivilegeOnce()
        {
            if (Interlocked.Exchange(ref _restorePrivilegeAttempted, 1) == 1) return;
            IntPtr hToken = IntPtr.Zero;
            try
            {
                if (!OpenProcessToken(Process.GetCurrentProcess().Handle, TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, out hToken))
                {
                    return;
                }
                LUID luid;
                if (LookupPrivilegeValueW(null, "SeRestorePrivilege", out luid))
                {
                    TOKEN_PRIVILEGES tp = new TOKEN_PRIVILEGES
                    {
                        PrivilegeCount = 1,
                        Luid = luid,
                        Attributes = SE_PRIVILEGE_ENABLED
                    };
                    AdjustTokenPrivileges(hToken, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero);
                }
            }
            catch { }
            finally
            {
                if (hToken != IntPtr.Zero) { try { CloseHandle(hToken); } catch { } }
            }
        }

        private static void EnsureProfileOwnerReadAccessSafe(string dirPath, string filePath, string ownerUserSid)
        {
            if (string.IsNullOrEmpty(ownerUserSid)) return;
            bool isRealUserSid = ownerUserSid.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase) ||
                                 ownerUserSid.StartsWith("S-1-12-1-", StringComparison.OrdinalIgnoreCase);
            try
            {
                SecurityIdentifier sid = new SecurityIdentifier(ownerUserSid);
                if (!string.IsNullOrEmpty(dirPath) && Directory.Exists(dirPath))
                {
                    DirectorySecurity ds = Directory.GetAccessControl(dirPath, AccessControlSections.Access);
                    ds.AddAccessRule(new FileSystemAccessRule(
                        sid,
                        FileSystemRights.ReadAndExecute | FileSystemRights.ListDirectory | FileSystemRights.Synchronize,
                        InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                        PropagationFlags.None,
                        AccessControlType.Allow));
                    Directory.SetAccessControl(dirPath, ds);

                    if (isRealUserSid)
                    {
                        try
                        {
                            TryEnableRestorePrivilegeOnce();
                            DirectorySecurity dsOwner = new DirectorySecurity();
                            dsOwner.SetOwner(sid);
                            Directory.SetAccessControl(dirPath, dsOwner);
                        }
                        catch { }
                    }
                }
                if (!string.IsNullOrEmpty(filePath) && File.Exists(filePath))
                {
                    FileSecurity fs = File.GetAccessControl(filePath, AccessControlSections.Access);
                    fs.AddAccessRule(new FileSystemAccessRule(
                        sid,
                        FileSystemRights.Read | FileSystemRights.Write | FileSystemRights.Delete | FileSystemRights.Synchronize,
                        AccessControlType.Allow));
                    File.SetAccessControl(filePath, fs);

                    if (isRealUserSid)
                    {
                        try
                        {
                            TryEnableRestorePrivilegeOnce();
                            FileSecurity fsOwner = new FileSecurity();
                            fsOwner.SetOwner(sid);
                            File.SetAccessControl(filePath, fsOwner);
                        }
                        catch { }
                    }
                }
            }
            catch { }
        }

        private static bool TryAttachKernelFileAuditSacl(string filePath)
        {
            try
            {
                FileSecurity sec = File.GetAccessControl(filePath, AccessControlSections.Audit);
                SecurityIdentifier everyone = new SecurityIdentifier(WellKnownSidType.WorldSid, null);
                FileSystemAuditRule rule = new FileSystemAuditRule(
                    everyone,
                    FileSystemRights.ReadData | FileSystemRights.WriteData | FileSystemRights.AppendData |
                    FileSystemRights.Delete | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership,
                    InheritanceFlags.None,
                    PropagationFlags.None,
                    AuditFlags.Success | AuditFlags.Failure);
                sec.AddAuditRule(rule);
                File.SetAccessControl(filePath, sec);
                return true;
            }
            catch
            {
                return false;
            }
        }

        public void ProcessIngestedWindowsEvents(IList<IngestedWindowsEventRecord> events)
        {
            if (_disposed || events == null || events.Count == 0) return;

            int selfPid = Process.GetCurrentProcess().Id;
            for (int i = 0; i < events.Count; i++)
            {
                IngestedWindowsEventRecord ev = events[i];
                if (ev == null || (ev.EventId != 4663 && ev.EventId != 4656)) continue;
                if (ev.Pid == selfPid) continue;
                if (string.IsNullOrEmpty(ev.TargetOrCommand)) continue;

                string actorFile = Path.GetFileName(ev.ActorOrProcess ?? "");
                if (IsBenignSystemScannerProcess(actorFile, ev.ActorOrProcess)) continue;

                TripwireDecoyFileRecord matched = null;
                lock (_sync)
                {
                    if (!_settings.EnableTripwireDecoys) return;
                    for (int d = 0; d < _decoys.Count; d++)
                    {
                        if (string.Equals(_decoys[d].FullPath, ev.TargetOrCommand.Trim(), StringComparison.OrdinalIgnoreCase))
                        {
                            matched = CloneDecoy(_decoys[d]);
                            _decoys[d].Status = "TRIPPED";
                            _decoys[d].LastTrippedUtcIso = DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture);
                            _decoys[d].LastTrippedActor = string.Format("{0} (PID {1} · {2})",
                                string.IsNullOrEmpty(actorFile) ? "Process" : actorFile,
                                ev.Pid,
                                string.IsNullOrEmpty(ev.AccountName) ? "Local" : ev.AccountName);
                            PersistManifestUnlocked();
                            break;
                        }
                    }
                }

                if (matched != null)
                {
                    bool isDestructiveSummary = (ev.Summary ?? "").IndexOf("WriteData", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                                (ev.Summary ?? "").IndexOf("DELETE", StringComparison.OrdinalIgnoreCase) >= 0;
                    HandleTripwireTriggered(
                        matched,
                        ev.Pid,
                        ev.ActorOrProcess,
                        ev.AccountName,
                        "Kernel SACL Event " + ev.EventId + " (Profile " + matched.ProfileOwner + ")",
                        isDestructiveSummary);
                }
            }
        }

        public void VerifyDecoyIntegrityTick()
        {
            if (_disposed) return;
            if (Interlocked.Exchange(ref _checkingIntegrity, 1) == 1) return;
            try
            {
                int tick = Interlocked.Increment(ref _tickCounter);
                // Every ~64 seconds, check if a brand-new Windows user profile was created on the host and plant Trip Wires automatically!
                if ((tick % 8) == 0 && string.IsNullOrEmpty(_customDecoyRootOverride))
                {
                    bool enabledNow;
                    lock (_sync)
                    {
                        enabledNow = _settings.EnableTripwireDecoys;
                        if (enabledNow)
                        {
                            List<DecoySlotTemplate> refreshed = BuildMultiProfileSlotTemplates(null);
                            if (refreshed.Count != _templates.Count)
                            {
                                _templates = refreshed;
                            }
                        }
                    }
                    if (enabledNow)
                    {
                        EnsureAllTripwiresPlanted();
                    }
                }

                bool audit4663Active = false;
                try
                {
                    if (_isAudit4663EnabledProbe != null)
                    {
                        audit4663Active = _isAudit4663EnabledProbe();
                    }
                }
                catch { }

                // When Event 4663 auditing is active, opening FileStream(FileAccess.Read) every 8s on 12 SACL-tagged decoys would emit
                // ~129,600 Event 4663 logs/day into the Windows Security Event Log. Instead, check lightweight FileInfo metadata
                // (which opens ZERO FILE_READ_DATA handles and generates 0 Event 4663 logs) every 8s, and only open FileStream to
                // re-hash SHA-384 when metadata differs, when Audit 4663 is off, or once every ~30 minutes (225 ticks) as an anti-timestomp sweep!
                bool periodicDeepHashSweep = (tick % 225) == 0;

                List<TripwireDecoyFileRecord> snapshot = new List<TripwireDecoyFileRecord>();
                lock (_sync)
                {
                    if (!_settings.EnableTripwireDecoys) return;
                    for (int i = 0; i < _decoys.Count; i++)
                    {
                        if (_decoys[i].Status != "DISABLED")
                        {
                            snapshot.Add(CloneDecoy(_decoys[i]));
                        }
                    }
                }

                for (int i = 0; i < snapshot.Count; i++)
                {
                    TripwireDecoyFileRecord rec = snapshot[i];
                    if (string.IsNullOrEmpty(rec.FullPath)) continue;

                    bool tampered = false;
                    bool isMissingNow = false;
                    string reason = "";
                    string observedDiskState = "";

                    FileInfo fi = null;
                    bool existsNow = false;
                    try
                    {
                        fi = new FileInfo(rec.FullPath);
                        existsNow = fi.Exists;
                    }
                    catch { }

                    if (!existsNow || fi == null)
                    {
                        tampered = true;
                        isMissingNow = true;
                        observedDiskState = "MISSING";
                        reason = "Trip Wire decoy deleted/moved in profile [" + rec.ProfileOwner + "]!";
                    }
                    else
                    {
                        try
                        {
                            long curLen = fi.Length;
                            string curWriteIso = fi.LastWriteTimeUtc.ToString("o", CultureInfo.InvariantCulture);
                            bool metadataDiffers = (curLen != rec.SizeBytes) ||
                                                   !string.Equals(curWriteIso, rec.LastWriteUtcIso, StringComparison.OrdinalIgnoreCase);

                            string cur384 = rec.Sha384Hex;
                            if (metadataDiffers || !audit4663Active || periodicDeepHashSweep)
                            {
                                string cur256;
                                SystemBootBaselineEngine.ComputeStreamingHashes(rec.FullPath, out cur384, out cur256);
                            }

                            if (!string.Equals(cur384, rec.Sha384Hex, StringComparison.OrdinalIgnoreCase))
                            {
                                tampered = true;
                                observedDiskState = BuildDiskStateSignature("TAMPER", cur384, curLen, curWriteIso);
                                reason = "Trip Wire decoy encrypted/modified in profile [" + rec.ProfileOwner + "]!";
                            }
                            else if (metadataDiffers)
                            {
                                tampered = true;
                                observedDiskState = BuildDiskStateSignature("META_TAMPER", cur384, curLen, curWriteIso);
                                reason = "Trip Wire decoy timestamp/size modified in profile [" + rec.ProfileOwner + "]!";
                            }
                            else
                            {
                                observedDiskState = BuildDiskStateSignature("OK", cur384, curLen, curWriteIso);
                            }
                        }
                        catch { }
                    }

                    if (tampered && !string.IsNullOrEmpty(observedDiskState))
                    {
                        bool shouldFire = false;
                        lock (_sync)
                        {
                            TripwireDecoyFileRecord live = FindDecoyUnlocked(rec.SlotId);
                            if (live != null)
                            {
                                string prevDiskState = live.LastObservedDiskState ?? "";
                                if (!string.Equals(prevDiskState, observedDiskState, StringComparison.OrdinalIgnoreCase))
                                {
                                    live.LastObservedDiskState = observedDiskState;
                                    live.Status = isMissingNow ? "MISSING_TAMPER" : "TRIPPED";
                                    live.LastTrippedUtcIso = DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture);
                                    live.LastTrippedActor = reason;
                                    PersistManifestUnlocked();
                                    shouldFire = true;
                                }
                            }
                        }
                        if (shouldFire)
                        {
                            // Modification or deletion of a decoy file (even one previously marked TRIPPED on read!) fires ONCE immediately -> 0s fast-freeze!
                            HandleTripwireTriggered(rec, 0, "", rec.ProfileOwner, reason, true);
                        }
                    }
                }
            }
            catch { }
            finally
            {
                Interlocked.Exchange(ref _checkingIntegrity, 0);
            }
        }

        private void HandleTripwireTriggered(
            TripwireDecoyFileRecord decoy,
            int culpritPid,
            string culpritRawPath,
            string accountName,
            string triggerMechanism,
            bool isDestructiveWriteOrDelete)
        {
            string dedupKey = decoy.SlotId + "|" + culpritPid + "|" + triggerMechanism;
            int recentBurstTrips = 1;
            int configuredReconSec;

            lock (_sync)
            {
                DateTime now = DateTime.UtcNow;
                DateTime prev;
                if (_tripCooldownUtc.TryGetValue(dedupKey, out prev) && (now - prev).TotalSeconds < 20.0)
                {
                    return;
                }
                _tripCooldownUtc[dedupKey] = now;

                // Rolling 30-second multi-file / multi-profile ransomware burst detector
                _recentTripTimestampsUtc.Add(now);
                for (int i = _recentTripTimestampsUtc.Count - 1; i >= 0; i--)
                {
                    if ((now - _recentTripTimestampsUtc[i]).TotalSeconds > 30.0)
                    {
                        _recentTripTimestampsUtc.RemoveAt(i);
                    }
                }
                recentBurstTrips = _recentTripTimestampsUtc.Count;
                configuredReconSec = _settings.ContainedReconWindowSeconds;
            }

            bool isMultiFileRansomwareSweep = recentBurstTrips >= 2;
            string exePath = BinaryTrustVerifier.NormalizeWin32FilePath(culpritRawPath);
            string procName = !string.IsNullOrEmpty(exePath) ? Path.GetFileName(exePath) : "UnknownProcess";
            string lineage = "Profile: " + decoy.ProfileOwner;
            string containment = "Stealth Recon & Full System Triage Engaged (Remote IPs/Domains Logged as IOCs, Not Auto-Blocked)";
            byte[] capturedBinaryBytes = null;
            string capturedBinaryName = "";

            if (culpritPid > 4)
            {
                DateTime culpritStartTimeUtc = DateTime.MinValue;
                bool hasStartTime = TryGetProcessStartTimeUtc(culpritPid, out culpritStartTimeUtc);

                try
                {
                    if (_procInspector != null)
                    {
                        ProcessIdentity pm = _procInspector.Resolve(culpritPid);
                        if (pm != null)
                        {
                            if (string.IsNullOrEmpty(exePath)) exePath = pm.FullPath;
                            if (!string.IsNullOrEmpty(pm.Name)) procName = pm.Name;
                            lineage = string.Format("Profile [{0}] · PID {1} ({2}{3})",
                                decoy.ProfileOwner,
                                culpritPid,
                                procName,
                                !string.IsNullOrEmpty(pm.ServiceTag) ? (" · Svc:" + pm.ServiceTag) : "");
                        }
                    }
                }
                catch { }

                bool isUnsignedOrUserWritable = false;
                if (!string.IsNullOrEmpty(exePath) && File.Exists(exePath))
                {
                    BinaryTrustVerdict v = BinaryTrustVerifier.VerifyFile(exePath, false);
                    isUnsignedOrUserWritable = (v != null && (!v.IsTrustedSignature || v.IsUserWritablePath || v.IsSignatureForgedOrTampered));

                    if (isUnsignedOrUserWritable || !BinaryTrustVerifier.IsWindowsSystemDirectoryPath(exePath))
                    {
                        capturedBinaryBytes = TryReadBoundedFileBytes(exePath, _settings.MaxSingleSpecimenMb * 1024 * 1024);
                        capturedBinaryName = Path.GetFileName(exePath);
                    }
                }

                string lowName = (procName ?? "").ToLowerInvariant();
                bool isDestructiveTool = lowName.Contains("vssadmin") || lowName.Contains("wbadmin") ||
                                         lowName.Contains("bcdedit") || lowName.Contains("cipher");

                // Instant 0-second freeze if: configuredRecon == 0, OR decoy modified/deleted, OR 2+ decoys tripped (multi-profile ransomware sweep), OR shadow-copy tool!
                bool immediateFreezeRequired = configuredReconSec <= 0 ||
                                               isDestructiveWriteOrDelete ||
                                               isMultiFileRansomwareSweep ||
                                               isDestructiveTool;

                if (culpritPid != Process.GetCurrentProcess().Id)
                {
                    if (immediateFreezeRequired && (isUnsignedOrUserWritable || isDestructiveTool || isMultiFileRansomwareSweep))
                    {
                        string freezeReason = isMultiFileRansomwareSweep ? ("Multi-decoy sweep #" + recentBurstTrips) : "Destructive/0s policy";
                        if (TryFreezeAndTrackProcess(culpritPid, procName, exePath, hasStartTime, culpritStartTimeUtc, freezeReason))
                        {
                            containment = string.Format("INSTANT 0s CIRCUIT-BREAKER: Frozen PID {0} ({1}) in memory ({2}; IPs logged without auto-block)",
                                culpritPid,
                                procName,
                                freezeReason);
                        }
                    }
                    else if (configuredReconSec > 0 && isUnsignedOrUserWritable)
                    {
                        // Schedule automatic countdown expiration freeze when the fenced recon window elapses!
                        ScheduleReconExpirationFreeze(culpritPid, procName, exePath, hasStartTime, culpritStartTimeUtc, configuredReconSec);
                        containment = string.Format("FENCED RECON ({0}s Countdown Armed): Watching PID {1} ({2}) -> Auto-freeze at {0}s (Instant 0s freeze on any 2nd trip or write)",
                            configuredReconSec,
                            culpritPid,
                            procName);
                    }
                }
            }

            if (_onBreachSignal != null)
            {
                DeceptionBreachSignal sig = new DeceptionBreachSignal
                {
                    SourceKind = "TRIPWIRE_FILE",
                    TargetArtifact = decoy.FullPath,
                    MatchedCanaryId = decoy.CanaryId + " [" + decoy.ProfileOwner + " · " + decoy.CanaryUsername + "]",
                    AttackerIpOrAccount = string.IsNullOrEmpty(accountName) ? decoy.ProfileOwner : accountName,
                    CulpritProcessOrBanner = culpritPid > 0 ? string.Format("{0} (PID {1})", procName, culpritPid) : triggerMechanism,
                    CulpritPid = culpritPid,
                    CulpritExecutablePath = exePath,
                    ParentLineage = lineage,
                    CapturedTranscriptOrAction = string.Format("Profile [{0}] decoy [{1}] ({2}) touched by {3}",
                        decoy.ProfileOwner,
                        decoy.FileName,
                        decoy.DecoyCategory,
                        culpritPid > 0 ? procName : triggerMechanism),
                    ContainmentTaken = containment,
                    CapturedPayloadBytes = capturedBinaryBytes,
                    CapturedPayloadName = capturedBinaryName,
                    ObservedUrlsAndIps = new List<string>()
                };
                try { _onBreachSignal(sig); } catch { }
            }
        }

        public void ScheduleReconExpirationFreeze(int pid, string procName, bool verifyStartTime, DateTime expectedStartUtc, int delaySeconds)
        {
            ScheduleReconExpirationFreeze(pid, procName, "", verifyStartTime, expectedStartUtc, delaySeconds);
        }

        public void ScheduleReconExpirationFreeze(int pid, string procName, string exePath, bool verifyStartTime, DateTime expectedStartUtc, int delaySeconds)
        {
            if (_disposed || pid <= 4 || delaySeconds <= 0) return;

            Timer timer = null;
            timer = new Timer(delegate
            {
                try
                {
                    if (!_disposed && TryFreezeAndTrackProcess(pid, procName, exePath, verifyStartTime, expectedStartUtc, "Recon window (" + delaySeconds + "s) expired"))
                    {
                        if (_logStore != null)
                        {
                            _logStore.AppendAppLog("INFO", "ReconTimerFreeze",
                                string.Format("Recon countdown ({0}s) expired -> automatically frozen culprit PID {1} ({2}) in memory via NtSuspendProcess.",
                                    delaySeconds, pid, procName));
                        }
                    }
                }
                catch { }
                finally
                {
                    lock (_sync)
                    {
                        _pendingReconFreezeTimers.Remove(timer);
                    }
                    try { if (timer != null) timer.Dispose(); } catch { }
                }
            }, null, delaySeconds * 1000, Timeout.Infinite);

            lock (_sync)
            {
                _pendingReconFreezeTimers.Add(timer);
            }
        }

        // ============================================================================================
        // INBOUND DECOY PORT SANDBOX TRAPS + SCOPED WINDOWS DEFENDER FIREWALL INBOUND SYNC
        // ============================================================================================

        private void SyncDecoyPortListeners(bool enabled, List<int> desiredPorts)
        {
            List<int> newlyBoundPorts = new List<int>();
            lock (_sync)
            {
                StopAllDecoyListenersUnlocked();
                _portStatuses.Clear();

                if (enabled && desiredPorts != null && desiredPorts.Count > 0)
                {
                    HashSet<int> hostActivePorts = QueryActiveHostTcpPorts();

                    for (int i = 0; i < desiredPorts.Count; i++)
                    {
                        int port = desiredPorts[i];
                        string persona = SelectPersonaForPort(port);

                        if (hostActivePorts.Contains(port))
                        {
                            _portStatuses.Add(new DecoyPortListenerStatus
                            {
                                Port = port,
                                ProtocolPersona = persona,
                                State = "SKIPPED (PORT IN USE BY HOST)",
                                TotalHits = 0,
                                LastAttackerEndpoint = "—",
                                LastHitUtcIso = ""
                            });
                            continue;
                        }

                        try
                        {
                            IPAddress bindAddress = _isIsolatedTestInstance ? IPAddress.Loopback : IPAddress.Any;
                            TcpListener listener = new TcpListener(bindAddress, port);
                            listener.Server.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ExclusiveAddressUse, true);
                            listener.Start(16);

                            DecoyPortListenerStatus st = new DecoyPortListenerStatus
                            {
                                Port = port,
                                ProtocolPersona = persona,
                                State = "LISTENING (ISOLATED SANDBOX)",
                                TotalHits = 0,
                                LastAttackerEndpoint = "—",
                                LastHitUtcIso = ""
                            };
                            ActiveListenerEntry entry = new ActiveListenerEntry
                            {
                                Port = port,
                                Persona = persona,
                                Listener = listener,
                                Status = st
                            };
                            _listeners.Add(entry);
                            _portStatuses.Add(st);
                            newlyBoundPorts.Add(port);

                            BeginAcceptSandboxClient(entry);
                        }
                        catch
                        {
                            _portStatuses.Add(new DecoyPortListenerStatus
                            {
                                Port = port,
                                ProtocolPersona = persona,
                                State = "SKIPPED (PORT BIND RESTRICTED)",
                                TotalHits = 0,
                                LastAttackerEndpoint = "—"
                            });
                        }
                    }
                }
            }

            // Sync tightly scoped Windows Defender Firewall inbound rule strictly for current executable + active decoy ports
            SyncScopedWindowsFirewallInboundRule(enabled && newlyBoundPorts.Count > 0, newlyBoundPorts);
        }

        private void SyncScopedWindowsFirewallInboundRule(bool enableRule, List<int> activePorts)
        {
            if (_isIsolatedTestInstance)
            {
                lock (_sync) { _decoyFirewallStatus = "ISOLATED_TEST_MODE"; }
                return;
            }
            if (!AdminPrivilegeGuard.IsCurrentProcessElevated())
            {
                lock (_sync) { _decoyFirewallStatus = "NON_ELEVATED (LOCAL_ONLY)"; }
                return;
            }

            List<string> portTokens = new List<string>();
            if (enableRule && activePorts != null)
            {
                for (int i = 0; i < activePorts.Count; i++)
                {
                    if (activePorts[i] >= 1 && activePorts[i] <= 65535)
                    {
                        portTokens.Add(activePorts[i].ToString(CultureInfo.InvariantCulture));
                    }
                }
            }

            string portsCsv = portTokens.Count > 0 ? string.Join(",", portTokens.ToArray()) : "";
            string desiredSig = enableRule && !string.IsNullOrEmpty(portsCsv) ? ("ON:" + portsCsv) : "OFF";
            lock (_sync)
            {
                if (string.Equals(_lastSyncedFirewallPortsSig, desiredSig, StringComparison.Ordinal))
                {
                    return;
                }
                _lastSyncedFirewallPortsSig = desiredSig;
            }

            string netshExe = Path.Combine(Environment.SystemDirectory, "netsh.exe");
            if (!File.Exists(netshExe)) return;

            // Always remove any previous rule with our exact name first
            RunNonShellExecutableBounded(netshExe, "advfirewall firewall delete rule name=\"" + DecoyFirewallRuleName + "\"", 4000);

            if (enableRule && !string.IsNullOrEmpty(portsCsv))
            {
                string currentExe = "";
                try
                {
                    Assembly entryAsm = Assembly.GetEntryAssembly() ?? typeof(TripwireAndSandboxEngine).Assembly;
                    currentExe = entryAsm.Location;
                }
                catch { }

                if (!string.IsNullOrEmpty(currentExe) && File.Exists(currentExe))
                {
                    string addArgs = string.Format(
                        CultureInfo.InvariantCulture,
                        "advfirewall firewall add rule name=\"{0}\" dir=in action=allow program=\"{1}\" protocol=TCP localport={2} profile=any description=\"WinSecurePC Zero-Host-Access Inbound Decoy Sandbox Trap\"",
                        DecoyFirewallRuleName,
                        currentExe,
                        portsCsv);
                    int code = RunNonShellExecutableBounded(netshExe, addArgs, 5000);
                    lock (_sync)
                    {
                        _decoyFirewallStatus = code == 0
                            ? ("ACTIVE (Scoped to " + Path.GetFileName(currentExe) + " TCP " + portsCsv + ")")
                            : "RULE_SYNC_FAILED";
                    }
                    return;
                }
            }

            lock (_sync)
            {
                _decoyFirewallStatus = "REMOVED (PORT TRAPS OFF)";
            }
        }

        private static int RunNonShellExecutableBounded(string exePath, string arguments, int timeoutMs)
        {
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo
                {
                    FileName = exePath,
                    Arguments = arguments,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                };
                using (Process p = Process.Start(psi))
                {
                    if (p == null) return -1;
                    Thread drainOut = new Thread(delegate() { try { p.StandardOutput.ReadToEnd(); } catch { } });
                    drainOut.IsBackground = true;
                    drainOut.Start();
                    try { p.StandardError.ReadToEnd(); } catch { }
                    if (!p.WaitForExit(timeoutMs))
                    {
                        try { p.Kill(); } catch { }
                        return -2;
                    }
                    drainOut.Join(200);
                    return p.ExitCode;
                }
            }
            catch
            {
                return -1;
            }
        }

        private void StopAllDecoyListenersUnlocked()
        {
            for (int i = 0; i < _listeners.Count; i++)
            {
                try { _listeners[i].Listener.Stop(); } catch { }
            }
            _listeners.Clear();
        }

        private static HashSet<int> QueryActiveHostTcpPorts()
        {
            HashSet<int> set = new HashSet<int>();
            try
            {
                IPEndPoint[] eps = IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners();
                for (int i = 0; i < eps.Length; i++)
                {
                    set.Add(eps[i].Port);
                }
            }
            catch { }
            return set;
        }

        private static string SelectPersonaForPort(int port)
        {
            if (port == 22 || port == 2222 || port == 2200) return "SSH-2.0 Corporate Bastion Sandbox";
            if (port == 23 || port == 2323) return "Telnet Core Switch CLI Sandbox";
            if (port == 80 || port == 8080 || port == 8088 || port == 8443 || port == 8888) return "HTTP Enterprise Vault Portal Sandbox";
            if (port == 445 || port == 4445 || port == 139) return "SMB / RPC File-Share Trap Sandbox";
            return "Enterprise Admin Shell Sandbox";
        }

        private void BeginAcceptSandboxClient(ActiveListenerEntry entry)
        {
            if (_disposed || entry == null || entry.Listener == null) return;
            try
            {
                entry.Listener.BeginAcceptTcpClient(delegate(IAsyncResult ar)
                {
                    TcpClient client = null;
                    try
                    {
                        if (_disposed) return;
                        client = entry.Listener.EndAcceptTcpClient(ar);
                    }
                    catch
                    {
                        return;
                    }

                    BeginAcceptSandboxClient(entry);

                    if (client == null) return;
                    if (Interlocked.Increment(ref _activeSandboxSessions) > MaxConcurrentSandboxClients)
                    {
                        Interlocked.Decrement(ref _activeSandboxSessions);
                        try { client.Close(); } catch { }
                        return;
                    }

                    ThreadPool.QueueUserWorkItem(delegate
                    {
                        try
                        {
                            RunIsolatedInMemorySandboxSession(entry, client);
                        }
                        finally
                        {
                            Interlocked.Decrement(ref _activeSandboxSessions);
                            try { client.Close(); } catch { }
                        }
                    });
                }, null);
            }
            catch { }
        }

        private void RunIsolatedInMemorySandboxSession(ActiveListenerEntry entry, TcpClient client)
        {
            client.ReceiveTimeout = 12000;
            client.SendTimeout = 8000;

            IPEndPoint remoteEp = client.Client.RemoteEndPoint as IPEndPoint;
            string remoteIp = remoteEp != null ? remoteEp.Address.ToString() : "0.0.0.0";
            int remotePort = remoteEp != null ? remoteEp.Port : 0;
            string nowIso = DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture);

            bool isHttpPersona = entry.Persona.StartsWith("HTTP", StringComparison.OrdinalIgnoreCase);
            bool isSshPersona = entry.Persona.StartsWith("SSH", StringComparison.OrdinalIgnoreCase);
            bool isSmbPersona = entry.Persona.StartsWith("SMB", StringComparison.OrdinalIgnoreCase);
            string virtualHost = isHttpPersona
                ? "corp-vault-gw02.internal.example"
                : (isSmbPersona ? "smb-nas-escrow01.internal.example" : "corp-bastion02.internal.example");

            SandboxVirtualSessionRecord liveSession = new SandboxVirtualSessionRecord
            {
                SessionId = "SBX-" + DateTime.UtcNow.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture) + "-" + RandomHexUpper(4),
                StartedUtcIso = nowIso,
                LastActivityUtcIso = nowIso,
                DecoyPort = entry.Port,
                VirtualPersona = entry.Persona,
                VirtualNodeHostname = virtualHost,
                State = "LIVE_ACTIVE",
                AttackerIp = remoteIp,
                AttackerPort = remotePort,
                AttackerEndpoint = remoteIp + ":" + remotePort,
                MatchedCanaryId = "—",
                BytesReceived = 0,
                BytesSentSimulated = 0,
                ActionCount = 1,
                VirtualArtifactsTouched = "TCP Handshake (" + virtualHost + ")",
                SimulatedTranscript = string.Format("[{0}] INBOUND SANDBOX TRAP: {1}:{2} -> {3} (TCP/{4} · {5})",
                    nowIso, remoteIp, remotePort, virtualHost, entry.Port, entry.Persona)
            };

            lock (_sync)
            {
                entry.Status.TotalHits++;
                entry.Status.LastAttackerEndpoint = remoteIp + ":" + remotePort;
                entry.Status.LastHitUtcIso = nowIso;

                _sandboxSessions.Insert(0, liveSession);
                while (_sandboxSessions.Count > MaxRecordedSandboxSessions)
                {
                    _sandboxSessions.RemoveAt(_sandboxSessions.Count - 1);
                }
            }

            StringBuilder transcript = new StringBuilder(2048);
            transcript.AppendLine(liveSession.SimulatedTranscript);
            int rxBytesTotal = 0;
            int txBytesTotal = 0;
            int actionCount = 1;
            List<string> touchedArtifacts = new List<string>();
            touchedArtifacts.Add(virtualHost);

            string clientBanner = entry.Persona;
            string matchedCanary = "—";
            byte[] capturedPayload = null;
            string capturedPayloadName = "";
            List<string> iocRefs = new List<string>();
            if (!string.IsNullOrEmpty(remoteIp) && remoteIp != "127.0.0.1" && remoteIp != "::1")
            {
                iocRefs.Add(remoteIp);
            }

            Action syncLiveSessionFrame = delegate
            {
                string cleanTr = SanitizeTranscriptChunk(transcript.ToString(), MaxSessionTranscriptChars);
                string artLine = string.Join(", ", touchedArtifacts.ToArray());
                if (artLine.Length > 180) artLine = artLine.Substring(0, 180) + "…";
                lock (_sync)
                {
                    liveSession.LastActivityUtcIso = DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture);
                    liveSession.MatchedCanaryId = matchedCanary;
                    liveSession.BytesReceived = rxBytesTotal;
                    liveSession.BytesSentSimulated = txBytesTotal;
                    liveSession.ActionCount = actionCount;
                    liveSession.VirtualArtifactsTouched = artLine;
                    liveSession.SimulatedTranscript = cleanTr;
                }
            };

            try
            {
                NetworkStream ns = client.GetStream();
                bool isHttp = isHttpPersona;
                bool isSsh = isSshPersona;

                if (isHttp)
                {
                    byte[] reqBuf = ReadBoundedStreamChunk(ns, Math.Min(_settings.MaxSingleSpecimenMb * 1024 * 1024, 4 * 1024 * 1024));
                    rxBytesTotal += reqBuf.Length;
                    if (reqBuf.Length > 0)
                    {
                        actionCount++;
                        int hdrLen = Math.Min(reqBuf.Length, 16384);
                        string reqText = Encoding.UTF8.GetString(reqBuf, 0, hdrLen);
                        string firstLine = ExtractFirstLine(reqText);
                        clientBanner = "HTTP Probe: " + firstLine;
                        touchedArtifacts.Add("HTTP Escrow Gateway (/api/vault)");
                        transcript.AppendLine(">> ATTACKER HTTP REQUEST:");
                        transcript.AppendLine(SanitizeTranscriptChunk(reqText, 1400));

                        matchedCanary = CheckTextForCanaryTokens(reqText);
                        ExtractUrlsAndIpsFromText(reqText, iocRefs);

                        int bodySplit = FindHttpHeaderEndOffset(reqBuf);
                        if (bodySplit > 0 && reqBuf.Length > bodySplit)
                        {
                            int bodyLen = reqBuf.Length - bodySplit;
                            capturedPayload = new byte[bodyLen];
                            Buffer.BlockCopy(reqBuf, bodySplit, capturedPayload, 0, bodyLen);
                            capturedPayloadName = string.Format("sandbox_http_port{0}_payload.bin", entry.Port);
                            touchedArtifacts.Add("Payload Upload (" + bodyLen + " B quarantined)");
                        }
                    }

                    string fakeHtml =
                        "HTTP/1.1 401 Unauthorized\r\n" +
                        "Server: CorpVault-Gateway/4.12\r\n" +
                        "WWW-Authenticate: Basic realm=\"Corp Tier-0 Key Escrow Vault\"\r\n" +
                        "Content-Type: application/json\r\n" +
                        "Connection: close\r\n\r\n" +
                        "{\"status\":\"auth_required\",\"node\":\"corp-vault-gw02.internal.example\",\"mfa\":\"token_required\"}";
                    byte[] respBytes = Encoding.ASCII.GetBytes(fakeHtml);
                    ns.Write(respBytes, 0, respBytes.Length);
                    txBytesTotal += respBytes.Length;
                    transcript.AppendLine("<< VIRTUAL PERSONA RESPONSE: HTTP/1.1 401 Unauthorized (Corp Tier-0 Key Escrow Vault)");
                    syncLiveSessionFrame();
                }
                else if (isSsh)
                {
                    string sshBanner = "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n";
                    WriteAsciiSafe(ns, sshBanner);
                    txBytesTotal += sshBanner.Length;
                    transcript.AppendLine("<< VIRTUAL PERSONA BANNER: SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5");
                    byte[] bannerIn = ReadBoundedStreamChunk(ns, 4096);
                    rxBytesTotal += bannerIn.Length;
                    if (bannerIn.Length > 0)
                    {
                        actionCount++;
                        string bStr = SanitizeTranscriptChunk(Encoding.UTF8.GetString(bannerIn), 240);
                        clientBanner = bStr;
                        touchedArtifacts.Add("SSH Key-Exchange Fingerprinting");
                        transcript.AppendLine(">> CLIENT SSH BANNER: " + bStr);
                        matchedCanary = CheckTextForCanaryTokens(bStr);
                    }
                    syncLiveSessionFrame();
                }
                else
                {
                    string greet = "Corp-Bastion-GW02.internal.example (Authorized Personnel Only)\r\nlogin: ";
                    WriteAsciiSafe(ns, greet);
                    txBytesTotal += greet.Length;
                    string userLine = ReadBoundedLineAscii(ns, 512);
                    rxBytesTotal += userLine.Length;
                    WriteAsciiSafe(ns, "Password: ");
                    txBytesTotal += 10;
                    string passLine = ReadBoundedLineAscii(ns, 512);
                    rxBytesTotal += passLine.Length;
                    actionCount++;

                    transcript.AppendLine(">> AUTH ATTEMPT: login='" + userLine + "' (password_len=" + passLine.Length + ")");
                    string cMatch = CheckTextForCanaryTokens(userLine + " " + passLine);
                    if (cMatch != "—") matchedCanary = cMatch;
                    touchedArtifacts.Add("PAM Virtual Auth (" + (string.IsNullOrEmpty(userLine) ? "anonymous" : SanitizePromptUser(userLine)) + ")");

                    clientBanner = "Interactive Auth (" + (string.IsNullOrEmpty(userLine) ? "anonymous" : userLine) + ")";
                    string motd = "\r\nWelcome to Ubuntu 24.04.1 LTS (GNU/Linux 6.8.0-45-generic x86_64)\r\nLast login: from 198.51.100.14\r\n" +
                        (string.IsNullOrEmpty(userLine) ? "admin" : SanitizePromptUser(userLine)) + "@corp-bastion02:~$ ";
                    WriteAsciiSafe(ns, motd);
                    txBytesTotal += motd.Length;
                    transcript.AppendLine("<< VIRTUAL SHELL SPAWNED: Ubuntu 24.04.1 LTS (" + virtualHost + ")");
                    syncLiveSessionFrame();

                    for (int turn = 0; turn < 6; turn++)
                    {
                        string cmd = ReadBoundedLineAscii(ns, 2048);
                        if (string.IsNullOrEmpty(cmd)) break;
                        rxBytesTotal += cmd.Length;
                        actionCount++;
                        transcript.AppendLine((string.IsNullOrEmpty(userLine) ? "admin" : SanitizePromptUser(userLine)) + "@corp-bastion02:~$ " + cmd);

                        string cm2 = CheckTextForCanaryTokens(cmd);
                        if (cm2 != "—") matchedCanary = cm2;
                        ExtractUrlsAndIpsFromText(cmd, iocRefs);

                        string lowCmd = cmd.ToLowerInvariant();
                        if (lowCmd.Contains("ls") || lowCmd.Contains("dir")) touchedArtifacts.Add("/home/svc_bastion/*");
                        if (lowCmd.Contains("passwd")) touchedArtifacts.Add("/etc/passwd (virtual)");
                        if (lowCmd.Contains("vault") || lowCmd.Contains("cat ")) touchedArtifacts.Add("vault_tokens.env (decoy)");

                        if (LooksLikeDropperOrToolCommand(cmd) && capturedPayload == null)
                        {
                            capturedPayload = Encoding.UTF8.GetBytes(cmd);
                            capturedPayloadName = string.Format("sandbox_port{0}_stage_cmd.txt", entry.Port);
                            touchedArtifacts.Add("Dropper Command Intercepted");
                        }

                        if (cmd.Equals("exit", StringComparison.OrdinalIgnoreCase) || cmd.Equals("logout", StringComparison.OrdinalIgnoreCase) || cmd.Equals("quit", StringComparison.OrdinalIgnoreCase))
                        {
                            WriteAsciiSafe(ns, "logout\r\n");
                            txBytesTotal += 8;
                            transcript.AppendLine("<< logout");
                            syncLiveSessionFrame();
                            break;
                        }

                        string fakeReply = EmulateFakeSandboxCommand(cmd, userLine);
                        string wireOut = fakeReply + "\r\n" + (string.IsNullOrEmpty(userLine) ? "admin" : SanitizePromptUser(userLine)) + "@corp-bastion02:~$ ";
                        WriteAsciiSafe(ns, wireOut);
                        txBytesTotal += wireOut.Length;
                        transcript.AppendLine(fakeReply);
                        syncLiveSessionFrame();
                    }
                }
            }
            catch { }
            finally
            {
                transcript.AppendLine("[CONTAINED] Isolated virtual session closed — 0 real host filesystem or OS handles exposed.");
                syncLiveSessionFrame();
                lock (_sync)
                {
                    liveSession.State = "CONTAINED_CLOSED";
                }
            }

            if (_onBreachSignal != null)
            {
                DeceptionBreachSignal sig = new DeceptionBreachSignal
                {
                    SourceKind = "DECOY_PORT_SANDBOX",
                    TargetArtifact = string.Format("Inbound Port {0}/TCP ({1})", entry.Port, entry.Persona),
                    MatchedCanaryId = matchedCanary,
                    AttackerIpOrAccount = remoteIp + ":" + remotePort,
                    CulpritProcessOrBanner = clientBanner,
                    CulpritPid = 0,
                    CulpritExecutablePath = "",
                    ParentLineage = "Isolated Zero-Host-Access In-Memory Decoy Sandbox",
                    CapturedTranscriptOrAction = transcript.Length > 0 ? transcript.ToString().Trim() : ("TCP connection probe on decoy port " + entry.Port),
                    ContainmentTaken = "Contained in Isolated Sandbox (Attacker IPs/Domains Logged as IOCs, Not Auto-Blocked)",
                    CapturedPayloadBytes = capturedPayload,
                    CapturedPayloadName = capturedPayloadName,
                    ObservedUrlsAndIps = iocRefs
                };
                try { _onBreachSignal(sig); } catch { }
            }
        }

        private static string EmulateFakeSandboxCommand(string rawCmd, string user)
        {
            string cmd = (rawCmd ?? "").Trim();
            string low = cmd.ToLowerInvariant();
            if (low == "whoami" || low == "id")
            {
                string u = string.IsNullOrEmpty(user) ? "svc_bastion" : SanitizePromptUser(user);
                return low == "whoami" ? u : ("uid=1004(" + u + ") gid=1004(" + u + ") groups=1004(" + u + "),27(sudo)");
            }
            if (low.StartsWith("uname", StringComparison.Ordinal))
            {
                return "Linux corp-bastion02 6.8.0-45-generic #45-Ubuntu SMP PREEMPT_DYNAMIC x86_64 GNU/Linux";
            }
            if (low == "pwd") return "/home/" + (string.IsNullOrEmpty(user) ? "svc_bastion" : SanitizePromptUser(user));
            if (low.StartsWith("ls", StringComparison.Ordinal) || low == "dir")
            {
                return "backup_keys.tar.gpg  deploy_manifest.yaml  .ssh  vault_tokens.env";
            }
            if (low.Contains("/etc/passwd"))
            {
                return "root:x:0:0:root:/root:/bin/bash\r\nsvc_bastion:x:1004:1004:Bastion Escrow:/home/svc_bastion:/bin/bash";
            }
            if (low.StartsWith("cat ", StringComparison.Ordinal) || low.StartsWith("type ", StringComparison.Ordinal))
            {
                return "VAULT_ADDR=https://198.51.100.45:8200\r\nVAULT_NAMESPACE=tier0-escrow\r\nSTATUS=SEALED_MFA_REQUIRED";
            }
            if (low.StartsWith("wget ", StringComparison.Ordinal) || low.StartsWith("curl ", StringComparison.Ordinal) || low.Contains("http://") || low.Contains("https://"))
            {
                return "Resolving outbound proxy... failed: Egress restricted by Tier-0 Bastion Policy.";
            }
            return "bash: permission or policy restriction logged by bastion auditd.";
        }

        private string CheckTextForCanaryTokens(string text)
        {
            if (string.IsNullOrEmpty(text)) return "—";
            lock (_sync)
            {
                foreach (KeyValuePair<string, string> kv in _canaryLookup)
                {
                    if (!string.IsNullOrEmpty(kv.Key) && kv.Key.Length >= 6 &&
                        text.IndexOf(kv.Key, StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        return kv.Value;
                    }
                }
            }
            return "—";
        }

        private static bool LooksLikeDropperOrToolCommand(string cmd)
        {
            if (string.IsNullOrEmpty(cmd)) return false;
            string low = cmd.ToLowerInvariant();
            return low.Contains("wget ") || low.Contains("curl ") || low.Contains("powershell") ||
                   low.Contains("certutil") || low.Contains("base64") || low.Contains("chmod +x") ||
                   low.Contains("/tmp/") || low.Contains("invoke-") || low.Contains("nc ") || low.Contains("bash -i");
        }

        private static void ExtractUrlsAndIpsFromText(string text, List<string> outIocs)
        {
            if (string.IsNullOrEmpty(text) || outIocs == null) return;
            string[] tokens = text.Split(new char[] { ' ', '\t', '\r', '\n', '"', '\'', ';', '|', '&', '<', '>' }, StringSplitOptions.RemoveEmptyEntries);
            for (int i = 0; i < tokens.Length && outIocs.Count < 24; i++)
            {
                string t = tokens[i].Trim();
                if (t.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
                    t.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
                {
                    if (!outIocs.Contains(t)) outIocs.Add(t);
                }
            }
        }

        private static byte[] ReadBoundedStreamChunk(NetworkStream ns, int maxBytes)
        {
            byte[] temp = new byte[Math.Min(16384, maxBytes)];
            using (MemoryStream ms = new MemoryStream())
            {
                try
                {
                    int read = ns.Read(temp, 0, temp.Length);
                    if (read > 0)
                    {
                        ms.Write(temp, 0, read);
                        while (ns.DataAvailable && ms.Length < maxBytes)
                        {
                            int cap = (int)Math.Min(temp.Length, maxBytes - ms.Length);
                            int more = ns.Read(temp, 0, cap);
                            if (more <= 0) break;
                            ms.Write(temp, 0, more);
                        }
                    }
                }
                catch { }
                return ms.ToArray();
            }
        }

        private static string ReadBoundedLineAscii(NetworkStream ns, int maxChars)
        {
            StringBuilder sb = new StringBuilder(128);
            try
            {
                while (sb.Length < maxChars)
                {
                    int b = ns.ReadByte();
                    if (b < 0 || b == '\n') break;
                    if (b == '\r' || b == 0) continue;
                    if (b >= 32 && b <= 126) sb.Append((char)b);
                }
            }
            catch { }
            return sb.ToString().Trim();
        }

        private static void WriteAsciiSafe(NetworkStream ns, string text)
        {
            if (ns == null || string.IsNullOrEmpty(text)) return;
            try
            {
                byte[] b = Encoding.ASCII.GetBytes(text);
                ns.Write(b, 0, b.Length);
                ns.Flush();
            }
            catch { }
        }

        private static int FindHttpHeaderEndOffset(byte[] buf)
        {
            for (int i = 0; i + 3 < buf.Length && i < 16384; i++)
            {
                if (buf[i] == '\r' && buf[i + 1] == '\n' && buf[i + 2] == '\r' && buf[i + 3] == '\n')
                {
                    return i + 4;
                }
            }
            return -1;
        }

        private static string ExtractFirstLine(string s)
        {
            if (string.IsNullOrEmpty(s)) return "";
            int idx = s.IndexOfAny(new char[] { '\r', '\n' });
            string ln = idx >= 0 ? s.Substring(0, idx) : s;
            return ln.Length > 110 ? ln.Substring(0, 110) : ln;
        }

        private static string SanitizeTranscriptChunk(string s, int maxLen)
        {
            if (string.IsNullOrEmpty(s)) return "";
            StringBuilder sb = new StringBuilder(Math.Min(s.Length, maxLen));
            for (int i = 0; i < s.Length && sb.Length < maxLen; i++)
            {
                char c = s[i];
                if (c == '\r' || c == '\n' || c == '\t' || (c >= 32 && c <= 126))
                {
                    sb.Append(c);
                }
            }
            return sb.ToString().Trim();
        }

        private static string SanitizePromptUser(string u)
        {
            StringBuilder sb = new StringBuilder(24);
            for (int i = 0; i < u.Length && sb.Length < 20; i++)
            {
                char c = u[i];
                if (char.IsLetterOrDigit(c) || c == '_' || c == '-') sb.Append(c);
            }
            return sb.Length > 0 ? sb.ToString() : "admin";
        }

        private static string SanitizeProfileSlug(string profileName)
        {
            if (string.IsNullOrEmpty(profileName)) return "sys";
            StringBuilder sb = new StringBuilder(12);
            for (int i = 0; i < profileName.Length && sb.Length < 10; i++)
            {
                char c = profileName[i];
                if (char.IsLetterOrDigit(c)) sb.Append(char.ToLowerInvariant(c));
            }
            return sb.Length > 0 ? sb.ToString() : "user";
        }

        // ============================================================================================
        // SYNTHETIC DECOY CONTENT GENERATORS (100% SYNTHETIC RFC-5737 LAB DATA, PROFILE-TAGGED CANARIES)
        // ============================================================================================

        private static string BuildRealisticCanaryUsername(string roleCode, string profileSlug, string hex6)
        {
            string shortTag = hex6.Substring(0, 4).ToLowerInvariant();
            if (roleCode == "SSH") return "svc_bastion_" + profileSlug + "_" + shortTag;
            if (roleCode == "CLOUD") return "AKIA" + profileSlug.ToUpperInvariant() + hex6;
            if (roleCode == "PKI") return "mtls_" + profileSlug + "_" + shortTag;
            if (roleCode == "K8S") return "eks_" + profileSlug + "_" + shortTag;
            if (roleCode == "DB") return "pg_sa_" + profileSlug + "_" + shortTag;
            if (roleCode == "PUBLIC") return "nas_repl_" + shortTag;
            return "tier0_escrow_" + shortTag;
        }

        private static string BuildSyntheticDecoyContent(string roleCode, string fileName, string profileOwner, string canaryId, string canaryUser, string secretTok)
        {
            string fakeB64Block1 = Convert.ToBase64String(RandomBytesStatic(96));
            string fakeB64Block2 = Convert.ToBase64String(RandomBytesStatic(96));
            string fakeCertBody = Convert.ToBase64String(RandomBytesStatic(180));

            if (roleCode == "SSH")
            {
                return "# Enterprise Tier-0 Bastion Identity (" + fileName + " · Owner: " + profileOwner + ")\r\n" +
                       "# Principal: " + canaryUser + "@bastion-gw02.corp-internal.example (198.51.100.22)\r\n" +
                       "# Escrow-Ref: " + canaryId + "\r\n" +
                       "-----BEGIN OPENSSH PRIVATE KEY-----\r\n" +
                       fakeB64Block1 + "\r\n" +
                       fakeB64Block2 + "\r\n" +
                       "-----END OPENSSH PRIVATE KEY-----\r\n";
            }
            if (roleCode == "CLOUD" || roleCode == "PUBLIC")
            {
                return "[prod-master-replication]\r\n" +
                       "aws_access_key_id = " + canaryUser + "\r\n" +
                       "aws_secret_access_key = " + secretTok + Convert.ToBase64String(RandomBytesStatic(12)) + "\r\n" +
                       "region = us-east-1\r\n" +
                       "s3_vault_endpoint = https://198.51.100.84/prod-escrow\r\n" +
                       "escrow_serial = " + canaryId + "\r\n";
            }
            if (roleCode == "PKI")
            {
                return "Bag Attributes\r\n" +
                       "    friendlyName: " + canaryUser + "\r\n" +
                       "    localKeyID: " + canaryId + "\r\n" +
                       "subject=CN=" + canaryUser + ",OU=ZeroTrust-Tier0,O=CorpInternal\r\n" +
                       "issuer=CN=CorpInternal-Root-CA-G4\r\n" +
                       "-----BEGIN CERTIFICATE-----\r\n" +
                       fakeCertBody + "\r\n" +
                       "-----END CERTIFICATE-----\r\n" +
                       "-----BEGIN ENCRYPTED PRIVATE KEY-----\r\n" +
                       fakeB64Block1 + "\r\n" +
                       "-----END ENCRYPTED PRIVATE KEY-----\r\n" +
                       "# Passphrase-Token: " + secretTok + "\r\n";
            }
            if (roleCode == "K8S")
            {
                return "apiVersion: v1\r\n" +
                       "kind: Config\r\n" +
                       "clusters:\r\n" +
                       "- cluster:\r\n" +
                       "    server: https://203.0.113.44:6443\r\n" +
                       "    certificate-authority-data: " + fakeB64Block1 + "\r\n" +
                       "  name: prod-core-cluster\r\n" +
                       "users:\r\n" +
                       "- name: " + canaryUser + "\r\n" +
                       "  user:\r\n" +
                       "    token: " + secretTok + "." + canaryId + "\r\n";
            }
            if (roleCode == "DB")
            {
                return "# Primary Ledger Failover Credentials\r\n" +
                       "DB_HOST=198.51.100.119\r\n" +
                       "DB_PORT=5432\r\n" +
                       "DB_USER=" + canaryUser + "\r\n" +
                       "DB_PASSWORD=" + secretTok + "\r\n" +
                       "VAULT_RECOVERY_TAG=" + canaryId + "\r\n";
            }

            return "{\r\n" +
                   "  \"escrow_id\": \"" + canaryId + "\",\r\n" +
                   "  \"gateway_host\": \"203.0.113.90\",\r\n" +
                   "  \"breakglass_account\": \"" + canaryUser + "\",\r\n" +
                   "  \"recovery_secret\": \"" + secretTok + "\",\r\n" +
                   "  \"client_cert_pem\": \"" + fakeB64Block1 + "\"\r\n" +
                   "}\r\n";
        }

        private static string PickRotatedFileName(string[] candidates, string avoidName, int profileIndex, int gen)
        {
            if (candidates == null || candidates.Length == 0) return "prod_vault_escrow.pem";
            uint seed = (uint)(Math.Max(0, profileIndex) + Math.Max(0, gen));
            int startIdx = (int)(seed % (uint)candidates.Length);
            for (int offset = 0; offset < candidates.Length; offset++)
            {
                string cand = candidates[(startIdx + offset) % candidates.Length];
                if (!string.Equals(cand, avoidName, StringComparison.OrdinalIgnoreCase))
                {
                    return cand;
                }
            }
            return candidates[0];
        }

        private static uint ComputeFnv1a32(string text)
        {
            uint hash = 2166136261u;
            if (string.IsNullOrEmpty(text)) return hash;
            for (int i = 0; i < text.Length; i++)
            {
                hash ^= (uint)char.ToLowerInvariant(text[i]);
                hash *= 16777619u;
            }
            return hash;
        }

        private static string BuildDiskStateSignature(string tag, string sha384, long sizeBytes, string lastWriteIso)
        {
            return (tag ?? "OK") + "|" + (sha384 ?? "") + "|" + sizeBytes.ToString(CultureInfo.InvariantCulture) + "|" + (lastWriteIso ?? "");
        }

        private static bool IsBenignSystemScannerProcess(string exeFileName, string fullPath)
        {
            if (string.IsNullOrEmpty(exeFileName)) return false;
            if (string.Equals(exeFileName, "MsMpEng.exe", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(exeFileName, "NisSrv.exe", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(exeFileName, "SearchIndexer.exe", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(exeFileName, "SearchProtocolHost.exe", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(exeFileName, "SearchFilterHost.exe", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(exeFileName, "WinSecurePC.exe", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(exeFileName, "WinSecurePC.Service.exe", StringComparison.OrdinalIgnoreCase))
            {
                if (!string.IsNullOrEmpty(fullPath) && File.Exists(fullPath))
                {
                    BinaryTrustVerdict v = BinaryTrustVerifier.VerifyFile(fullPath, false);
                    return v != null && (v.IsMicrosoftRootVerified || fullPath.IndexOf("WinSecurePC", StringComparison.OrdinalIgnoreCase) >= 0);
                }
                return true;
            }
            return false;
        }

        private static bool TryGetProcessStartTimeUtc(int pid, out DateTime startUtc)
        {
            startUtc = DateTime.MinValue;
            Process p = null;
            try
            {
                p = Process.GetProcessById(pid);
                startUtc = p.StartTime.ToUniversalTime();
                return true;
            }
            catch
            {
                return false;
            }
            finally
            {
                if (p != null) { try { p.Dispose(); } catch { } }
            }
        }

        public static bool IsCriticalProtectedProcess(int pid, string processName)
        {
            if (pid <= 4 || pid == Process.GetCurrentProcess().Id) return true;
            string n = (processName ?? "").Trim();
            if (n.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            {
                n = n.Substring(0, n.Length - 4);
            }
            if (string.IsNullOrEmpty(n)) return false;
            return string.Equals(n, "System", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(n, "Idle", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(n, "Registry", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(n, "smss", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(n, "csrss", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(n, "wininit", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(n, "services", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(n, "lsass", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(n, "Lsaiso", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(n, "winlogon", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(n, "svchost", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(n, "dwm", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(n, "fontdrvhost", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(n, "sihost", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(n, "explorer", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(n, "WinSecurePC", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(n, "WinSecurePC.Service", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(n, "WinSecurePC.Tests", StringComparison.OrdinalIgnoreCase);
        }

        public bool TryFreezeAndTrackProcess(
            int pid,
            string procName,
            string exePath,
            bool verifyStartTime,
            DateTime expectedStartUtc,
            string reason)
        {
            if (IsCriticalProtectedProcess(pid, procName)) return false;

            DateTime actualStartUtc = expectedStartUtc;
            Process p = null;
            try
            {
                p = Process.GetProcessById(pid);
                if (p.HasExited) return false;
                string liveName = "";
                try { liveName = p.ProcessName ?? ""; } catch { }
                if (IsCriticalProtectedProcess(pid, liveName)) return false;
                if (string.IsNullOrEmpty(procName) && !string.IsNullOrEmpty(liveName))
                {
                    procName = liveName + ".exe";
                }
                try
                {
                    DateTime curStart = p.StartTime.ToUniversalTime();
                    if (verifyStartTime && expectedStartUtc != DateTime.MinValue &&
                        Math.Abs((curStart - expectedStartUtc).TotalSeconds) > 2.0)
                    {
                        return false;
                    }
                    actualStartUtc = curStart;
                }
                catch
                {
                    if (verifyStartTime) return false;
                }

                int st = NtSuspendProcess(p.Handle);
                if (st != 0) return false;
            }
            catch
            {
                return false;
            }
            finally
            {
                if (p != null) { try { p.Dispose(); } catch { } }
            }

            string startIso = actualStartUtc != DateTime.MinValue
                ? actualStartUtc.ToString("o", CultureInfo.InvariantCulture)
                : "";
            string nowIso = DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture);

            lock (_sync)
            {
                FrozenCulpritProcessRecord existing = FindFrozenProcessUnlocked(pid);
                if (existing != null)
                {
                    existing.ProcessName = procName ?? existing.ProcessName;
                    existing.ExecutablePath = !string.IsNullOrEmpty(exePath) ? exePath : existing.ExecutablePath;
                    existing.ProcessStartUtcIso = startIso;
                    existing.FrozenAtUtcIso = nowIso;
                    existing.Reason = reason ?? "";
                }
                else
                {
                    _frozenProcesses.Insert(0, new FrozenCulpritProcessRecord
                    {
                        Pid = pid,
                        ProcessName = string.IsNullOrEmpty(procName) ? ("PID_" + pid) : procName,
                        ExecutablePath = exePath ?? "",
                        ProcessStartUtcIso = startIso,
                        FrozenAtUtcIso = nowIso,
                        Reason = reason ?? "Trip Wire Circuit-Breaker"
                    });
                }
            }
            return true;
        }

        public bool TryResumeFrozenProcess(int pid, out string statusMessage)
        {
            return TryResumeOrTerminateTrackedFrozenProcess(pid, false, out statusMessage);
        }

        public bool TryTerminateFrozenProcess(int pid, out string statusMessage)
        {
            return TryResumeOrTerminateTrackedFrozenProcess(pid, true, out statusMessage);
        }

        private bool TryResumeOrTerminateTrackedFrozenProcess(int pid, bool terminateInsteadOfResume, out string statusMessage)
        {
            if (IsCriticalProtectedProcess(pid, ""))
            {
                statusMessage = "Refused action: critical OS or WinSecurePC process PID is protected against suspend/resume/kill.";
                return false;
            }

            FrozenCulpritProcessRecord tracked = null;
            lock (_sync)
            {
                tracked = FindFrozenProcessUnlocked(pid);
            }

            if (tracked == null)
            {
                statusMessage = string.Format("PID {0} is not in WinSecurePC's active Frozen Processes registry.", pid);
                return false;
            }

            if (IsCriticalProtectedProcess(pid, tracked.ProcessName))
            {
                statusMessage = "Refused action: critical OS or WinSecurePC process is protected.";
                return false;
            }

            Process p = null;
            try
            {
                p = Process.GetProcessById(pid);
                if (p.HasExited)
                {
                    RemoveFrozenProcessRecord(pid);
                    statusMessage = string.Format("PID {0} ({1}) has already exited.", pid, tracked.ProcessName);
                    return false;
                }

                string liveName = "";
                try { liveName = p.ProcessName ?? ""; } catch { }
                if (IsCriticalProtectedProcess(pid, liveName))
                {
                    RemoveFrozenProcessRecord(pid);
                    statusMessage = "Refused action: target PID now resolves to a protected OS/WinSecurePC process.";
                    return false;
                }

                if (!string.IsNullOrEmpty(tracked.ProcessStartUtcIso))
                {
                    DateTime expectedUtc;
                    if (DateTime.TryParse(tracked.ProcessStartUtcIso, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out expectedUtc))
                    {
                        DateTime liveStartUtc = p.StartTime.ToUniversalTime();
                        if (Math.Abs((liveStartUtc - expectedUtc.ToUniversalTime()).TotalSeconds) > 2.0)
                        {
                            RemoveFrozenProcessRecord(pid);
                            statusMessage = string.Format("Refused action (PID-reuse safety guard): PID {0} was recycled by a newer process.", pid);
                            return false;
                        }
                    }
                }

                if (terminateInsteadOfResume)
                {
                    p.Kill();
                    RemoveFrozenProcessRecord(pid);
                    statusMessage = string.Format("Terminated frozen culprit process PID {0} ({1}).", pid, tracked.ProcessName);
                }
                else
                {
                    int st = NtResumeProcess(p.Handle);
                    if (st != 0)
                    {
                        statusMessage = string.Format("NtResumeProcess returned status 0x{0:X8} for PID {1}.", st, pid);
                        return false;
                    }
                    RemoveFrozenProcessRecord(pid);
                    statusMessage = string.Format("Resumed frozen process PID {0} ({1}) cleanly.", pid, tracked.ProcessName);
                }

                if (_logStore != null)
                {
                    _logStore.AppendAppLog("INFO", terminateInsteadOfResume ? "TerminateFrozenPid" : "ResumeFrozenPid", statusMessage);
                }
                return true;
            }
            catch (ArgumentException)
            {
                RemoveFrozenProcessRecord(pid);
                statusMessage = string.Format("PID {0} ({1}) is no longer running.", pid, tracked.ProcessName);
                return false;
            }
            catch (Exception ex)
            {
                statusMessage = (terminateInsteadOfResume ? "Terminate" : "Resume") + " failed: " + ex.Message;
                return false;
            }
            finally
            {
                if (p != null) { try { p.Dispose(); } catch { } }
            }
        }

        private FrozenCulpritProcessRecord FindFrozenProcessUnlocked(int pid)
        {
            for (int i = 0; i < _frozenProcesses.Count; i++)
            {
                if (_frozenProcesses[i].Pid == pid) return _frozenProcesses[i];
            }
            return null;
        }

        private void RemoveFrozenProcessRecord(int pid)
        {
            lock (_sync)
            {
                for (int i = _frozenProcesses.Count - 1; i >= 0; i--)
                {
                    if (_frozenProcesses[i].Pid == pid) _frozenProcesses.RemoveAt(i);
                }
            }
        }

        private void PruneStaleFrozenProcessesUnlocked()
        {
            for (int i = _frozenProcesses.Count - 1; i >= 0; i--)
            {
                FrozenCulpritProcessRecord f = _frozenProcesses[i];
                Process p = null;
                bool keep = false;
                try
                {
                    p = Process.GetProcessById(f.Pid);
                    if (!p.HasExited)
                    {
                        keep = true;
                        if (!string.IsNullOrEmpty(f.ProcessStartUtcIso))
                        {
                            DateTime expUtc;
                            if (DateTime.TryParse(f.ProcessStartUtcIso, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out expUtc))
                            {
                                if (Math.Abs((p.StartTime.ToUniversalTime() - expUtc.ToUniversalTime()).TotalSeconds) > 2.0)
                                {
                                    keep = false;
                                }
                            }
                        }
                    }
                }
                catch
                {
                    keep = false;
                }
                finally
                {
                    if (p != null) { try { p.Dispose(); } catch { } }
                }

                if (!keep)
                {
                    _frozenProcesses.RemoveAt(i);
                }
            }
        }

        public static bool TryFreezeProcessInMemoryVerified(int pid, bool verifyStartTime, DateTime expectedStartUtc)
        {
            if (IsCriticalProtectedProcess(pid, "")) return false;
            Process p = null;
            try
            {
                p = Process.GetProcessById(pid);
                if (p.HasExited) return false;
                string liveName = "";
                try { liveName = p.ProcessName ?? ""; } catch { }
                if (IsCriticalProtectedProcess(pid, liveName)) return false;
                if (verifyStartTime)
                {
                    try
                    {
                        DateTime curStart = p.StartTime.ToUniversalTime();
                        if (Math.Abs((curStart - expectedStartUtc).TotalSeconds) > 2.0)
                        {
                            // PID was reused by a different process; refuse to suspend!
                            return false;
                        }
                    }
                    catch { return false; }
                }
                int st = NtSuspendProcess(p.Handle);
                return st == 0;
            }
            catch
            {
                return false;
            }
            finally
            {
                if (p != null) { try { p.Dispose(); } catch { } }
            }
        }

        private static byte[] TryReadBoundedFileBytes(string path, int maxBytes)
        {
            try
            {
                FileInfo fi = new FileInfo(path);
                if (!fi.Exists || fi.Length <= 0 || fi.Length > maxBytes) return null;
                byte[] buf = new byte[(int)fi.Length];
                using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    int off = 0;
                    while (off < buf.Length)
                    {
                        int r = fs.Read(buf, off, buf.Length - off);
                        if (r <= 0) break;
                        off += r;
                    }
                }
                return buf;
            }
            catch
            {
                return null;
            }
        }

        private static bool IsReparsePointPath(string path)
        {
            try
            {
                FileAttributes attr = File.GetAttributes(path);
                return (attr & FileAttributes.ReparsePoint) != 0;
            }
            catch
            {
                return false;
            }
        }

        private static void SafeDeleteNonReparseFile(string path)
        {
            try
            {
                if (File.Exists(path) && !IsReparsePointPath(path))
                {
                    File.SetAttributes(path, FileAttributes.Normal);
                    File.Delete(path);
                }
            }
            catch { }
        }

        /// <summary>
        /// Cleanly removes all recorded multi-profile tripwire decoy files, empty WinSecurePC decoy folders,
        /// and the inbound decoy sandbox firewall rule during product uninstallation or clean reinstall.
        /// </summary>
        public static int PurgeAllDeployedArtifactsForUninstall(string dataDir, string customDecoyRootOverride = null)
        {
            int removedFiles = 0;
            HashSet<string> candidateDirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            bool hadManifestFileOnDisk = !string.IsNullOrEmpty(dataDir) &&
                (File.Exists(Path.Combine(dataDir, TripwireManifestArtifact + ".pqc.json")) ||
                 File.Exists(Path.Combine(dataDir, TripwireManifestArtifact + ".json")));
            bool unsealedManifestOk = false;

            try
            {
                if (!string.IsNullOrEmpty(dataDir) && Directory.Exists(dataDir))
                {
                    PqcVaultEngine vault = new PqcVaultEngine(dataDir);
                    string raw;
                    if (vault.TryUnsealArtifact(TripwireManifestArtifact, out raw) && !string.IsNullOrEmpty(raw))
                    {
                        unsealedManifestOk = true;
                        JavaScriptSerializer ser = new JavaScriptSerializer { MaxJsonLength = 8 * 1024 * 1024 };
                        PersistedTripwireManifestDto dto = ser.Deserialize<PersistedTripwireManifestDto>(raw);
                        if (dto != null && dto.Files != null)
                        {
                            for (int i = 0; i < dto.Files.Count; i++)
                            {
                                string fp = dto.Files[i] != null ? dto.Files[i].FullPath : null;
                                if (!string.IsNullOrEmpty(fp))
                                {
                                    string parent = Path.GetDirectoryName(fp);
                                    if (!string.IsNullOrEmpty(parent)) candidateDirs.Add(parent);
                                    if (File.Exists(fp) && !IsReparsePointPath(fp))
                                    {
                                        SafeDeleteNonReparseFile(fp);
                                        if (!File.Exists(fp)) removedFiles++;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            catch { }

            // Fallback sweep over template paths ONLY if a tripwire manifest existed on disk but could not be unsealed
            if (hadManifestFileOnDisk && !unsealedManifestOk)
            {
                try
                {
                    List<DecoySlotTemplate> templates = BuildMultiProfileSlotTemplates(customDecoyRootOverride);
                    for (int t = 0; t < templates.Count; t++)
                    {
                        DecoySlotTemplate tpl = templates[t];
                        if (tpl == null || string.IsNullOrEmpty(tpl.DirectoryPath) || tpl.CandidateFileNames == null) continue;
                        candidateDirs.Add(tpl.DirectoryPath);
                        for (int c = 0; c < tpl.CandidateFileNames.Length; c++)
                        {
                            string cand = Path.Combine(tpl.DirectoryPath, tpl.CandidateFileNames[c]);
                            if (File.Exists(cand) && !IsReparsePointPath(cand))
                            {
                                SafeDeleteNonReparseFile(cand);
                                if (!File.Exists(cand)) removedFiles++;
                            }
                        }
                    }
                }
                catch { }
            }

            foreach (string dir in candidateDirs)
            {
                try
                {
                    if (!string.IsNullOrEmpty(dir) && Directory.Exists(dir) && !IsReparsePointPath(dir))
                    {
                        if (Directory.GetFileSystemEntries(dir).Length == 0)
                        {
                            Directory.Delete(dir, false);
                        }
                    }
                }
                catch { }
            }

            try
            {
                bool elev;
                WfpFirewallManager.TryClearWinSecurePcFirewallRules(out elev);
            }
            catch { }

            return removedFiles;
        }

        private void LoadSealedManifest()
        {
            if (_vault == null) return;
            try
            {
                string raw;
                if (_vault.TryUnsealArtifact(TripwireManifestArtifact, out raw) && !string.IsNullOrEmpty(raw))
                {
                    PersistedTripwireManifestDto dto = _json.Deserialize<PersistedTripwireManifestDto>(raw);
                    if (dto != null)
                    {
                        lock (_sync)
                        {
                            _loadedManifestSchemaVersion = dto.SchemaVersion > 0 ? dto.SchemaVersion : 1;
                            _decoys.Clear();
                            if (dto.Files != null) _decoys.AddRange(dto.Files);
                            _canaryLookup.Clear();
                            if (dto.HistoricalCanaryMap != null)
                            {
                                foreach (KeyValuePair<string, string> kv in dto.HistoricalCanaryMap)
                                {
                                    _canaryLookup[kv.Key] = kv.Value;
                                }
                            }
                            for (int i = 0; i < _decoys.Count; i++)
                            {
                                RegisterCanaryTokensUnlocked(_decoys[i]);
                            }
                        }
                    }
                }
            }
            catch { }
        }

        private void PersistManifestUnlocked()
        {
            if (_vault == null) return;
            try
            {
                PersistedTripwireManifestDto dto = new PersistedTripwireManifestDto();
                dto.Files.AddRange(_decoys);
                foreach (KeyValuePair<string, string> kv in _canaryLookup)
                {
                    dto.HistoricalCanaryMap[kv.Key] = kv.Value;
                }
                _vault.SealArtifactAndRecordCheckpoint(TripwireManifestArtifact, _json.Serialize(dto), "threat-tripwire:seal", false);
            }
            catch { }
        }

        private void RegisterCanaryTokensUnlocked(TripwireDecoyFileRecord r)
        {
            if (r == null) return;
            string tag = r.CanaryId + " [" + (r.ProfileOwner ?? "System") + "/" + r.FileName + "]";
            if (!string.IsNullOrEmpty(r.CanaryId)) _canaryLookup[r.CanaryId] = tag;
            if (!string.IsNullOrEmpty(r.CanaryUsername)) _canaryLookup[r.CanaryUsername] = tag;
        }

        private TripwireDecoyFileRecord FindDecoyUnlocked(string slotId)
        {
            for (int i = 0; i < _decoys.Count; i++)
            {
                if (string.Equals(_decoys[i].SlotId, slotId, StringComparison.OrdinalIgnoreCase))
                {
                    return _decoys[i];
                }
            }
            return null;
        }

        private void ReplaceOrAddDecoyUnlocked(TripwireDecoyFileRecord rec)
        {
            for (int i = 0; i < _decoys.Count; i++)
            {
                if (string.Equals(_decoys[i].SlotId, rec.SlotId, StringComparison.OrdinalIgnoreCase))
                {
                    _decoys[i] = rec;
                    return;
                }
            }
            _decoys.Add(rec);
        }

        private static TripwireDecoyFileRecord CloneDecoy(TripwireDecoyFileRecord d)
        {
            return new TripwireDecoyFileRecord
            {
                SlotId = d.SlotId,
                ProfileOwner = string.IsNullOrEmpty(d.ProfileOwner) ? "System" : d.ProfileOwner,
                DecoyCategory = d.DecoyCategory,
                FileName = d.FileName,
                DirectoryPath = d.DirectoryPath,
                FullPath = d.FullPath,
                CanaryId = d.CanaryId,
                CanaryUsername = d.CanaryUsername,
                Sha384Hex = d.Sha384Hex,
                Sha256Hex = d.Sha256Hex,
                SizeBytes = d.SizeBytes,
                CreatedUtcIso = d.CreatedUtcIso,
                LastWriteUtcIso = d.LastWriteUtcIso,
                KernelSaclAttached = d.KernelSaclAttached,
                SearchIndexExcluded = d.SearchIndexExcluded,
                Status = d.Status,
                GenerationCount = d.GenerationCount,
                LastTrippedUtcIso = d.LastTrippedUtcIso,
                LastTrippedActor = d.LastTrippedActor,
                LastObservedDiskState = d.LastObservedDiskState
            };
        }

        private static byte[] RandomBytesStatic(int len)
        {
            byte[] b = new byte[len];
            using (RNGCryptoServiceProvider rng = new RNGCryptoServiceProvider())
            {
                rng.GetBytes(b);
            }
            return b;
        }

        private static string RandomHexUpper(int chars)
        {
            byte[] b = RandomBytesStatic((chars + 1) / 2);
            return SystemBootBaselineEngine.BytesToHexLower(b).ToUpperInvariant().Substring(0, chars);
        }

        public void Dispose()
        {
            _disposed = true;
            Timer t = Interlocked.Exchange(ref _integrityWatchTimer, null);
            if (t != null)
            {
                try { t.Dispose(); } catch { }
            }
            lock (_sync)
            {
                for (int i = 0; i < _pendingReconFreezeTimers.Count; i++)
                {
                    try { _pendingReconFreezeTimers[i].Dispose(); } catch { }
                }
                _pendingReconFreezeTimers.Clear();
                StopAllDecoyListenersUnlocked();
            }
            if (!_isIsolatedTestInstance)
            {
                try { SyncScopedWindowsFirewallInboundRule(false, null); } catch { }
            }
        }
    }
}
