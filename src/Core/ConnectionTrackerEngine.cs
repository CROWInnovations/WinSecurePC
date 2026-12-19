using System;
using System.Collections.Generic;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.Net;
using System.Runtime.InteropServices;
using System.Threading;

namespace WinSecurePC.Core
{
    public sealed class ConnectionTrackerEngine : IDisposable
    {
        private const int AF_INET = 2;
        private const int AF_INET6 = 23;
        private const int TCP_TABLE_OWNER_PID_ALL = 5;
        private const int UDP_TABLE_OWNER_PID = 1;

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern uint GetExtendedTcpTable(
            IntPtr pTcpTable,
            ref int dwOutBufLen,
            bool sort,
            int ipVersion,
            int tblClass,
            uint reserved);

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern uint GetExtendedUdpTable(
            IntPtr pUdpTable,
            ref int dwOutBufLen,
            bool sort,
            int ipVersion,
            int tblClass,
            uint reserved);

        [StructLayout(LayoutKind.Sequential)]
        private struct MIB_TCPROW_OWNER_PID
        {
            public uint state;
            public uint localAddr;
            public uint localPort;
            public uint remoteAddr;
            public uint remotePort;
            public uint owningPid;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct MIB_TCP6ROW_OWNER_PID
        {
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
            public byte[] localAddr;
            public uint localScopeId;
            public uint localPort;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
            public byte[] remoteAddr;
            public uint remoteScopeId;
            public uint remotePort;
            public uint state;
            public uint owningPid;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct MIB_UDPROW_OWNER_PID
        {
            public uint localAddr;
            public uint localPort;
            public uint owningPid;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct MIB_UDP6ROW_OWNER_PID
        {
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
            public byte[] localAddr;
            public uint localScopeId;
            public uint localPort;
            public uint owningPid;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct WTS_SESSION_INFO
        {
            public int SessionId;
            public IntPtr pWinStationName;
            public int State; // 0 = WTSActive
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct WTS_CLIENT_ADDRESS
        {
            public uint AddressFamily;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 20)]
            public byte[] Address;
        }

        [DllImport("wtsapi32.dll", SetLastError = true)]
        private static extern bool WTSEnumerateSessions(
            IntPtr hServer,
            int Reserved,
            int Version,
            out IntPtr ppSessionInfo,
            out int pCount);

        [DllImport("wtsapi32.dll", SetLastError = true)]
        private static extern bool WTSQuerySessionInformation(
            IntPtr hServer,
            int sessionId,
            int wtsInfoClass,
            out IntPtr ppBuffer,
            out uint pBytesReturned);

        [DllImport("wtsapi32.dll")]
        private static extern void WTSFreeMemory(IntPtr pMemory);

        private readonly string _baseDir;
        private readonly string _dataDir;
        private readonly string _policyPath;
        private readonly PqcVaultEngine _pqcVault;
        private readonly object _pqcSyncLock = new object();
        private readonly object _pqcQueueLock = new object();
        private int _pqcDirtyVersion;
        private int _pqcSealedVersion;
        private string _pendingPqcAction = "policy:update";
        private bool _pendingPqcIncludeSlh;
        private bool _pqcWorkerActive;
        private volatile bool _disposing;
        private readonly GeoIpDatabase _geoDb;
        private readonly ProcessInspector _procInspector;
        private readonly DnsCacheResolver _dnsResolver;
        private readonly TlsCertificateVerifier _tlsVerifier;
        private readonly WfpFirewallManager _wfp;
        private readonly NetworkProfileInspector _netInspector;
        private readonly EventLogStore _logStore;
        private readonly ForensicTransferStore _forensicTransferStore;
        private readonly AccessTopologyEngine _accessEngine;
        private readonly PqcSecureTelemetryDb _telemetryDb;
        private readonly WindowsTelemetryIngestor _telemetryIngestor;
        private readonly EmergencyAlertDispatcher _emergencyAlerts;
        private readonly DiscordBotBridge _discordBot;
        private readonly LlmDefenseEngine _llmEngine;
        private readonly BrowserSessionAccountTracker _browserTracker;
        private readonly HardwareResourceTelemetryEngine _hardwareTelemetry;
        private readonly ThreatVaultCoordinatorEngine _threatVault;
        private readonly HostPowerAndLockMonitor _powerAndLockMonitor;
        private readonly PqcLicenseManager _licenseManager;
        private readonly SubscriptionAuthorizationEngine _authorizationEngine;
        private readonly PqcPfsLogForwarder _pqcLogForwarder;
        private readonly object _licenseEngineSync = new object();
        private bool _engineStarted;
        private bool _coreFirewallStarted;
        private bool _proForensicsStarted;
        private bool _enterpriseSystemsStarted;
        private int _licenseHeartbeatCounter;

        private readonly object _stateLock = new object();
        private SecurityPolicyConfig _policy;
        private List<ConnectionRecord> _latestConnections = new List<ConnectionRecord>();
        private readonly LinkedList<FirewallEventRecord> _recentBlocked = new LinkedList<FirewallEventRecord>();
        private readonly HashSet<string> _seenSessions = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, DateTime> _sessionFirstSeenUtc = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, DateTime> _recentBlockDedup = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _mockProtectedManagementIps = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private DateTime _lastWtsProbeUtc = DateTime.MinValue;
        private List<string> _cachedWtsRemoteClientIps = new List<string>();

        private readonly int[] _allowedSparkline = new int[30];
        private readonly int[] _blockedSparkline = new int[30];
        private int _currentTickBlocked;

        private long _seqCounter;
        private long _totalTrackedSession;
        private long _totalBlockedInbound;
        private long _totalBlockedOutbound;
        private long _blockedChina;
        private long _blockedRussia;
        private long _blockedIran;
        private long _blockedMiddleEast;
        private long _blockedAsiaPacific;
        private long _blockedDomains;
        private bool _wasMonitorOnly;

        private EventLogWatcher _wfpDropWatcher;
        private Timer _pollTimer;
        private int _polling;
        private UserSessionTrayWatchdog _trayWatchdog;

        private PublicIpConsensusResult _cachedPublicIpConsensus;
        private DateTime _lastPublicIpProbeUtc = DateTime.MinValue;
        private string _lastPublicIpLocalBindSignature = "";
        private int _publicIpProbeInFlight;
        private readonly bool _isTempTestEngine;

        private void SchedulePublicIpConsensusProbe(string bindSignature, SecurityPolicyConfig policySnapshot)
        {
            if (Interlocked.Exchange(ref _publicIpProbeInFlight, 1) == 1) return;
            _lastPublicIpProbeUtc = DateTime.UtcNow;
            _lastPublicIpLocalBindSignature = bindSignature ?? "";

            ThreadPool.QueueUserWorkItem(delegate
            {
                try
                {
                    if (_disposing) return;
                    PublicIpConsensusResult res = SupplyChainTrustGate.ResolvePublicIpWithSupplyChainGate(_geoDb, policySnapshot);
                    if (res != null)
                    {
                        if (res.Ok || _cachedPublicIpConsensus == null || ! _cachedPublicIpConsensus.Ok)
                        {
                            _cachedPublicIpConsensus = res;
                        }
                        else if (res.AnomalyDetected)
                        {
                            // Preserve previously verified Public IP while recording anomaly badge in audit detail!
                            _cachedPublicIpConsensus.GateAuditDetail = "Kept last verified IP after anomaly: " + res.GateAuditDetail;
                        }
                    }
                }
                catch { }
                finally
                {
                    Interlocked.Exchange(ref _publicIpProbeInFlight, 0);
                }
            });
        }

        public string BaseDir { get { return _baseDir; } }
        public EventLogStore LogStore { get { return _logStore; } }
        public ForensicTransferStore TransferStore { get { return _forensicTransferStore; } }
        public GeoIpDatabase GeoDb { get { return _geoDb; } }
        public DnsCacheResolver DnsResolver { get { return _dnsResolver; } }
        public BrowserSessionAccountTracker BrowserTracker { get { return _browserTracker; } }
        public TlsCertificateVerifier TlsVerifier { get { return _tlsVerifier; } }
        public AccessTopologyEngine AccessEngine { get { return _accessEngine; } }
        public PqcVaultEngine PqcVault { get { return _pqcVault; } }
        public PqcSecureTelemetryDb TelemetryDb { get { return _telemetryDb; } }
        public WindowsTelemetryIngestor TelemetryIngestor { get { return _telemetryIngestor; } }
        public EmergencyAlertDispatcher EmergencyAlerts { get { return _emergencyAlerts; } }
        public DiscordBotBridge DiscordBot { get { return _discordBot; } }
        public LlmDefenseEngine LlmEngine { get { return _llmEngine; } }
        public HardwareResourceTelemetryEngine HardwareTelemetry { get { return _hardwareTelemetry; } }
        public ThreatVaultCoordinatorEngine ThreatVault { get { return _threatVault; } }
        public PqcLicenseManager LicenseManager { get { return _licenseManager; } }
        public SubscriptionAuthorizationEngine AuthorizationEngine { get { return _authorizationEngine; } }
        public PqcPfsLogForwarder PqcLogForwarder { get { return _pqcLogForwarder; } }

        private static string _cachedHostOsDisplay;
        private static string _cachedHostBuildBase;

        static ConnectionTrackerEngine()
        {
            int minWorker, minIo;
            ThreadPool.GetMinThreads(out minWorker, out minIo);
            if (minWorker < 32 || minIo < 32)
            {
                ThreadPool.SetMinThreads(Math.Max(minWorker, 32), Math.Max(minIo, 32));
            }
        }

        public ConnectionTrackerEngine(string baseDir)
        {
            _baseDir = baseDir;
            string dataDir = Path.Combine(baseDir, "data");
            _dataDir = dataDir;
            string logDir = Path.Combine(baseDir, "logs");
            if (!Directory.Exists(dataDir)) { try { Directory.CreateDirectory(dataDir); } catch { } }
            AdminPrivilegeGuard.EnforceReadOnlyForStandardUsers(dataDir);
            AdminPrivilegeGuard.EnforceReadOnlyForStandardUsers(logDir);
            _policyPath = Path.Combine(dataDir, "policy.json");

            _pqcVault = new PqcVaultEngine(dataDir);
            _geoDb = GeoIpDatabase.Load(Path.Combine(dataDir, "geoip.bin"));
            _procInspector = new ProcessInspector();
            _dnsResolver = new DnsCacheResolver(dataDir);
            _tlsVerifier = new TlsCertificateVerifier();
            _wfp = new WfpFirewallManager();
            _netInspector = new NetworkProfileInspector();
            _logStore = new EventLogStore(logDir, dataDir);
            _forensicTransferStore = new ForensicTransferStore(logDir);
            _policy = LoadOrSelfHealPolicyWithPqc();
            _accessEngine = new AccessTopologyEngine(dataDir, logDir, _geoDb, GetLiveConnectionsCopy, _logStore);
            _telemetryDb = new PqcSecureTelemetryDb(dataDir, _pqcVault);
            _telemetryIngestor = new WindowsTelemetryIngestor(dataDir, _pqcVault, _telemetryDb);
            _emergencyAlerts = new EmergencyAlertDispatcher(_pqcVault, _logStore);
            _browserTracker = new BrowserSessionAccountTracker();
            _hardwareTelemetry = new HardwareResourceTelemetryEngine(baseDir);
            _llmEngine = new LlmDefenseEngine(baseDir, this, _pqcVault, _logStore);
            _discordBot = new DiscordBotBridge(
                this,
                _emergencyAlerts,
                delegate(string viewKey)
                {
                    byte[] livePng;
                    string capLabel;
                    string capErr;
                    if (SessionCaptureClient.TryCaptureFromInteractiveSession("DASHBOARD", viewKey, _baseDir, 12000, out livePng, out capLabel, out capErr) &&
                        livePng != null && livePng.Length > 256)
                    {
                        return livePng;
                    }
                    return null;
                },
                delegate(string reqTitle)
                {
                    string repDir = Path.Combine(_baseDir, "reports");
                    ForensicGeneratedReportBundle b = ForensicReportGenerator.GenerateReport(this, reqTitle, repDir, null);
                    return new Tuple<string, byte[]>(Path.GetFileName(b.DocxFilePath), b.DocxBytes);
                });
            _emergencyAlerts.SetDiscordAlertForwarder(_discordBot.ForwardEmergencyAlertToChannel);
            _emergencyAlerts.SetDiscordHostStatusForwarder(_discordBot.PostHostStatusNotificationToChannel);
            SyncTripwirePolicyFromCommsConfigLocked(_emergencyAlerts.GetSafeClientConfig());

            string sysTemp = Path.GetTempPath();
            bool isTempTestEngine = !string.IsNullOrEmpty(sysTemp) &&
                                    !string.IsNullOrEmpty(baseDir) &&
                                    Path.GetFullPath(baseDir).StartsWith(Path.GetFullPath(sysTemp), StringComparison.OrdinalIgnoreCase);
            _isTempTestEngine = isTempTestEngine;
            string decoyRootOverride = isTempTestEngine ? Path.Combine(dataDir, "isolated-decoys") : null;

            _pqcLogForwarder = new PqcPfsLogForwarder(dataDir);
            _logStore.ConfigureRemoteAndArchiveCallbacks(_pqcLogForwarder.EnqueueLiveLogLine, _pqcLogForwarder.EnqueueRotatedArchive);
            SoftwareLogPolicyConfig bootLogPol = _logStore.GetLogPolicySnapshot();
            string ignoreBootPolErr;
            _pqcLogForwarder.ValidateAndApplyPolicy(bootLogPol, _isTempTestEngine, out ignoreBootPolErr);
            _pqcVault.ConfigureCheckpointRotationPolicy(bootLogPol, _pqcLogForwarder.EnqueueRotatedArchive);

            _powerAndLockMonitor = new HostPowerAndLockMonitor(
                delegate
                {
                    return _emergencyAlerts != null ? _emergencyAlerts.GetSafeClientConfig() : new CommsAndAlertsConfig();
                },
                delegate(string category, string headline, string body)
                {
                    if (_emergencyAlerts != null)
                    {
                        _emergencyAlerts.NotifyHostStatusChange(category, headline, body);
                    }
                },
                _logStore,
                !isTempTestEngine);

            _threatVault = new ThreatVaultCoordinatorEngine(
                dataDir,
                _pqcVault,
                _hardwareTelemetry,
                _procInspector,
                _geoDb,
                _emergencyAlerts,
                _logStore,
                GetLiveConnectionsCopy,
                delegate(int culpritPid, string targetLabel, string questionText)
                {
                    try
                    {
                        if (_llmEngine != null)
                        {
                            LlmOverviewReport lrep = _llmEngine.GetOverviewReport();
                            if (lrep != null && lrep.Settings != null && lrep.Settings.ActivateLlm)
                            {
                                string unusedMsg;
                                _llmEngine.RequestTargetedInvestigation(culpritPid, targetLabel, "", "", questionText, true, out unusedMsg);
                            }
                        }
                    }
                    catch { }
                },
                decoyRootOverride,
                _telemetryIngestor,
                isTempTestEngine);
            _telemetryIngestor.SetBatchIngestedCallback(_threatVault.TripwireAndSandbox.ProcessIngestedWindowsEvents);
            _licenseManager = new PqcLicenseManager(dataDir, _pqcVault, isTempTestEngine);
            _authorizationEngine = new SubscriptionAuthorizationEngine(dataDir, _pqcVault, _licenseManager, isTempTestEngine, _emergencyAlerts, _discordBot);

            List<FirewallEventRecord> persisted = _logStore.LoadRecentBlockedEvents(250);
            for (int i = persisted.Count - 1; i >= 0; i--)
            {
                FirewallEventRecord pev = persisted[i];
                if (pev == null) continue;
                if (pev.Sequence > _seqCounter) _seqCounter = pev.Sequence;
                IgnoreRuleEntry matchedIg;
                bool isIgnoredPersisted = _policy.MatchesIgnoredRule(pev.ProcessId, pev.ProcessDisplay, pev.RemoteIp, pev.RemotePort, pev.Domain, out matchedIg);
                pev.IsIgnoredNoise = isIgnoredPersisted;
                if (matchedIg != null) matchedIg.SuppressedCount++;
                if (!isIgnoredPersisted)
                {
                    if (pev.IsOutboundBlock || string.Equals(pev.Direction, "OUT", StringComparison.OrdinalIgnoreCase))
                        _totalBlockedOutbound++;
                    else
                        _totalBlockedInbound++;
                }
                UpsertConsolidatedBlockedEventLocked(pev);
            }
        }

        private SecurityPolicyConfig LoadOrSelfHealPolicyWithPqc()
        {
            SecurityPolicyConfig loaded;
            if (SecurityPolicyConfig.TryLoadExisting(_policyPath, out loaded) && loaded != null)
            {
                string sealedEnv = Path.Combine(_dataDir, "policy.json.pqc.json");
                if (!File.Exists(sealedEnv) || _pqcVault.GetStatus().CheckpointsCount == 0)
                {
                    _pqcVault.SealArtifactAndRecordCheckpoint("policy.json", loaded.ToJson(), "pqc-vault:baseline", true);
                }
                return loaded;
            }

            string recoveredJson;
            SecurityPolicyConfig recoveredPolicy;
            if (_pqcVault.TryUnsealArtifact("policy.json", out recoveredJson) &&
                SecurityPolicyConfig.TryDeserializeJson(recoveredJson, out recoveredPolicy) &&
                recoveredPolicy != null)
            {
                try { recoveredPolicy.Save(_policyPath); } catch { }
                _logStore.AppendAppLog("pqc-self-heal", "Recovered corrupted/missing policy.json from verified CNSA 2.0 PQC Vault envelope.");
                _pqcVault.RecordAuditCheckpoint("pqc-vault:self-heal-policy", "Restored policy.json from verified PQC envelope", true);
                return recoveredPolicy;
            }

            SecurityPolicyConfig fresh = SecurityPolicyConfig.LoadOrCreate(_policyPath);
            _pqcVault.SealArtifactAndRecordCheckpoint("policy.json", fresh.ToJson(), "pqc-vault:genesis-policy", true);
            return fresh;
        }

        private void QueueCoalescedPolicySeal(string eventAction, bool includeSecondarySlhRoot)
        {
            if (_disposing) return;
            bool shouldSpawn = false;
            lock (_pqcQueueLock)
            {
                _pqcDirtyVersion++;
                if (!string.IsNullOrEmpty(eventAction)) _pendingPqcAction = eventAction;
                if (includeSecondarySlhRoot) _pendingPqcIncludeSlh = true;
                if (!_pqcWorkerActive)
                {
                    _pqcWorkerActive = true;
                    shouldSpawn = true;
                }
            }
            if (shouldSpawn)
            {
                ThreadPool.QueueUserWorkItem(delegate
                {
                    DrainPendingPolicySeals();
                });
            }
        }

        private void DrainPendingPolicySeals()
        {
            try
            {
                while (true)
                {
                    int targetVer;
                    string action;
                    bool useSlh;
                    lock (_pqcQueueLock)
                    {
                        if (_pqcSealedVersion >= _pqcDirtyVersion)
                        {
                            _pqcWorkerActive = false;
                            return;
                        }
                        targetVer = _pqcDirtyVersion;
                        action = _pendingPqcAction;
                        useSlh = _pendingPqcIncludeSlh;
                        _pendingPqcIncludeSlh = false;
                    }

                    lock (_pqcSyncLock)
                    {
                        if (_pqcSealedVersion < targetVer)
                        {
                            string latestJson;
                            lock (_stateLock)
                            {
                                latestJson = _policy.ToJson();
                            }
                            _pqcVault.SealArtifactAndRecordCheckpoint("policy.json", latestJson, action, useSlh);
                            lock (_pqcQueueLock)
                            {
                                if (targetVer > _pqcSealedVersion) _pqcSealedVersion = targetVer;
                            }
                        }
                    }
                }
            }
            catch
            {
                lock (_pqcQueueLock)
                {
                    _pqcWorkerActive = false;
                }
            }
        }

        public void FlushPendingPolicySeals()
        {
            // Synchronously drain & wait for any in-flight PQC seal worker to finish
            for (int guard = 0; guard < 4; guard++)
            {
                int dirtyNow;
                int sealedNow;
                lock (_pqcQueueLock)
                {
                    dirtyNow = _pqcDirtyVersion;
                    sealedNow = _pqcSealedVersion;
                }
                if (sealedNow >= dirtyNow)
                {
                    lock (_pqcSyncLock) { }
                    lock (_pqcQueueLock)
                    {
                        if (_pqcSealedVersion >= _pqcDirtyVersion) break;
                    }
                }

                string action;
                bool useSlh;
                int targetVer;
                lock (_pqcQueueLock)
                {
                    targetVer = _pqcDirtyVersion;
                    action = _pendingPqcAction;
                    useSlh = _pendingPqcIncludeSlh;
                    _pendingPqcIncludeSlh = false;
                }
                lock (_pqcSyncLock)
                {
                    if (_pqcSealedVersion < targetVer)
                    {
                        string latestJson;
                        lock (_stateLock)
                        {
                            latestJson = _policy.ToJson();
                        }
                        _pqcVault.SealArtifactAndRecordCheckpoint("policy.json", latestJson, action, useSlh);
                        lock (_pqcQueueLock)
                        {
                            if (targetVer > _pqcSealedVersion) _pqcSealedVersion = targetVer;
                        }
                    }
                }
            }
        }

        public bool VerifyPqcVaultNow(out string reportMessage)
        {
            FlushPendingPolicySeals();
            bool ok = _pqcVault.VerifyVaultAndChainIntegrity(out reportMessage);
            if (_authorizationEngine != null)
            {
                string splitMsg;
                bool splitOk = _authorizationEngine.VerifySplitPqcDatabasesIntegrity(out splitMsg);
                ok = ok && splitOk;
                reportMessage = (reportMessage ?? "") + " | " + splitMsg;
            }
            _logStore.AppendAppLog("pqc-verify", reportMessage);
            return ok;
        }

        public void Start()
        {
            _engineStarted = true;
            _netInspector.SampleNow();
            SyncLicensedEngineSubsystems();

            LicenseStatusSnapshotDto lic = _licenseManager.GetStatusSnapshot();
            _logStore.AppendAppLog("service", string.Format("WinSecurePC engine v{0} started (PID={1}, License={2}/{3}, WFP={4}, Countries={5}, PQC={6})",
                AppConstants.Version,
                System.Diagnostics.Process.GetCurrentProcess().Id,
                lic.StatusCode,
                lic.TierName,
                _wfp.IsKernelActive ? "Enforcing" : "Locked/Standby",
                _geoDb.CountriesCount,
                _pqcVault.GetStatus().PqcTier));

            if (_licenseManager.IsLicensed)
            {
                PollOnce();
                if (!_isTempTestEngine)
                {
                    _dnsResolver.PrimeEssentialGuardsFromLocalCacheOnly();
                }
            }
            _pollTimer = new Timer(OnTimerTick, null, 1500, 1500);
        }

        public bool TryActivateCommercialLicense(
            string customerId,
            string tier,
            string expirationUtc,
            string licenseKeyOrBundle,
            out LicenseStatusSnapshotDto updatedStatus,
            out string message)
        {
            bool ok = _licenseManager.TryActivateLicense(customerId, tier, expirationUtc, licenseKeyOrBundle, out updatedStatus, out message);
            if (ok)
            {
                if (_authorizationEngine != null)
                {
                    _authorizationEngine.SyncWithActiveLicense(updatedStatus);
                }
                _logStore.AppendAppLog("license", string.Format("Commercial PQC license activated (Tier={0}, Expires={1}).",
                    updatedStatus != null ? updatedStatus.TierName : "?",
                    updatedStatus != null ? updatedStatus.ExpirationUtcDate : "?"));
                if (_engineStarted)
                {
                    SyncLicensedEngineSubsystems();
                    QueueBackgroundPoll();
                }
            }
            return ok;
        }

        private void SyncLicensedEngineSubsystems()
        {
            lock (_licenseEngineSync)
            {
                _licenseManager.ReevaluateExpirationHeartbeat();
                if (!_licenseManager.IsLicensed)
                {
                    if (_coreFirewallStarted && _wfp.IsKernelActive)
                    {
                        // Suspend active WFP block filters immediately when an annual license expires
                        SecurityPolicyConfig suspended = ClonePolicy(_policy);
                        suspended.EnforcementEnabled = false;
                        suspended.MonitorOnlyUntilUtcIso = DateTime.UtcNow.AddYears(10).ToString("o");
                        _wfp.QueueApplyPolicy(_geoDb, suspended);
                    }
                    return;
                }

                if (!_coreFirewallStarted)
                {
                    _wfp.InitializeEngine();
                    _wasMonitorOnly = _policy.IsMonitorOnlyActive(DateTime.UtcNow);
                    _wfp.QueueApplyPolicy(_geoDb, ClonePolicy(_policy));
                    TryStartSecurityEventDropWatcher();
                    _coreFirewallStarted = true;
                }
                else
                {
                    _wfp.QueueApplyPolicy(_geoDb, ClonePolicy(_policy));
                }

                if (_licenseManager.IsTierAllowed(2) && !_proForensicsStarted)
                {
                    _accessEngine.Start();
                    _telemetryIngestor.Start(20);
                    _proForensicsStarted = true;
                }

                if (_licenseManager.IsTierAllowed(3) && !_enterpriseSystemsStarted)
                {
                    if (_threatVault != null) _threatVault.Start();
                    _discordBot.SyncTimerState();
                    _enterpriseSystemsStarted = true;
                }
            }
        }

        private void QueueBackgroundPoll()
        {
            if (Interlocked.CompareExchange(ref _polling, 0, 0) == 1) return;
            ThreadPool.QueueUserWorkItem(delegate { OnTimerTick(null); });
        }

        private void TryStartSecurityEventDropWatcher()
        {
            try
            {
                // Event ID 5157 = The Windows Filtering Platform has blocked a connection (available when elevated).
                EventLogQuery query = new EventLogQuery("Security", PathType.LogName, "*[System[(EventID=5157)]]");
                _wfpDropWatcher = new EventLogWatcher(query);
                _wfpDropWatcher.EventRecordWritten += OnWfpSecurityDropEvent;
                _wfpDropWatcher.Enabled = true;
            }
            catch
            {
                _wfpDropWatcher = null;
            }
        }

        private void OnWfpSecurityDropEvent(object sender, EventRecordWrittenEventArgs e)
        {
            if (e == null || e.EventRecord == null) return;
            try
            {
                IList<EventProperty> props = e.EventRecord.Properties;
                if (props == null || props.Count < 8) return;

                // Event 5157 property layout:
                // [0] ProcessID, [1] Application Name, [2] Direction (%%14592=Inbound, %%14593=Outbound),
                // [3] SourceAddress, [4] SourcePort, [5] DestAddress, [6] DestPort, [7] Protocol
                int pid = Convert.ToInt32(props[0].Value);
                string dirCode = Convert.ToString(props[2].Value) ?? "";
                bool outbound = dirCode.IndexOf("14593", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                dirCode.IndexOf("Out", StringComparison.OrdinalIgnoreCase) >= 0;
                string srcAddr = Convert.ToString(props[3].Value) ?? "";
                string srcPort = Convert.ToString(props[4].Value) ?? "0";
                string dstAddr = Convert.ToString(props[5].Value) ?? "";
                string dstPort = Convert.ToString(props[6].Value) ?? "0";
                string srcEp = FormatEndpoint(srcAddr, srcPort);
                string dstEp = FormatEndpoint(dstAddr, dstPort);

                string remoteIp = outbound ? dstAddr : srcAddr;
                int remotePort = 0;
                int.TryParse(outbound ? dstPort : srcPort, out remotePort);
                string protoNum = Convert.ToString(props[7].Value);
                string proto = protoNum == "6" ? "TCP" : (protoNum == "17" ? "UDP" : "IP");

                if (string.IsNullOrEmpty(remoteIp)) return;
                GeoLookupResult geo = _geoDb.Lookup(remoteIp);
                if (geo.IsLocalOrPrivate) return;

                string domain = _dnsResolver.LookupOrScheduleDomain(remoteIp, false);
                bool blockedCountry = _policy.IsCountryBlocked(geo.CountryCode);
                string blockedTld = _policy.MatchEffectiveBlockedTld(domain);
                bool explicitBlock = _policy.IsExplicitlyBlocked("", "", remoteIp, domain, DateTime.UtcNow);
                bool publicPortTripwire = outbound &&
                    _policy.EnableHighRiskPublicPortTripwire &&
                    WfpFirewallManager.IsHighRiskOutboundTripwirePort(remotePort) &&
                    WfpFirewallManager.IsPublicNonLanDestination(remoteIp) &&
                    !WfpFirewallManager.IsPublicHostPortAllowlisted(_policy, remoteIp, domain, remotePort);
                if (!blockedCountry && blockedTld == null && !explicitBlock && !publicPortTripwire) return;

                ProcessIdentity proc = _procInspector.Resolve(pid);
                string reason = publicPortTripwire
                    ? ("Outbound High-Risk Port Tripwire (Port " + remotePort + " -> Public IP/Domain)")
                    : (explicitBlock
                        ? "Operator Firewall Block (" + remoteIp + ")"
                        : (blockedTld != null
                            ? SecurityPolicyConfig.FormatDomainPolicyReason(blockedTld, false)
                            : "WFP GeoIP Block (" + geo.CountryCode + ")"));

                RecordBlockEvent(
                    outbound ? "OUT" : "IN",
                    proto,
                    srcEp,
                    dstEp,
                    remoteIp,
                    remotePort,
                    domain,
                    geo,
                    proc,
                    "BLOCKED",
                    reason,
                    blockedTld != null || publicPortTripwire);

                if (publicPortTripwire && _emergencyAlerts != null)
                {
                    _emergencyAlerts.NotifyPublicPortTripwireBlock(proc.DisplayName, pid, remoteIp, domain, remotePort, geo.CountryCode);
                }
            }
            catch
            {
            }
        }

        private void OnTimerTick(object state)
        {
            if (Interlocked.Exchange(ref _polling, 1) == 1) return;
            try
            {
                PollOnce();
            }
            catch
            {
            }
            finally
            {
                Interlocked.Exchange(ref _polling, 0);
            }
        }

        public void PollOnce()
        {
            if (_licenseManager != null)
            {
                int tick = Interlocked.Increment(ref _licenseHeartbeatCounter);
                if ((tick % 20) == 0)
                {
                    SyncLicensedEngineSubsystems();
                }
                if (!_licenseManager.IsLicensed)
                {
                    return;
                }
            }

            DateTime nowUtc = DateTime.UtcNow;
            _netInspector.SampleNow();
            SecurityPolicyConfig policySnapshot;
            lock (_stateLock)
            {
                // Auto-rearm WFP enforcement if temporary Monitor-Only timer or temporary Allowlist/Blocklist entry just expired!
                bool monitorNow = _policy.IsMonitorOnlyActive(nowUtc);
                bool expiredPruned = _policy.PruneExpiredRules(nowUtc);
                if ((_wasMonitorOnly && !monitorNow && _policy.EnforcementEnabled) || expiredPruned)
                {
                    if (_wasMonitorOnly && !monitorNow) _policy.MonitorOnlyUntilUtcIso = null;
                    try { _policy.Save(_policyPath); } catch { }
                    _wasMonitorOnly = monitorNow;
                    _wfp.QueueApplyPolicy(_geoDb, ClonePolicy(_policy));
                    QueueCoalescedPolicySeal("policy:auto-expiry-rearm", false);
                }
                else
                {
                    _wasMonitorOnly = monitorNow;
                }
                policySnapshot = ClonePolicy(_policy);
            }

            // 1. Poll local DNS cache for IP->Domain labels and disallowed TLD / Ad-Policy / blocked-domain resolutions
            if (!_isTempTestEngine)
            {
                _dnsResolver.PrimeEssentialGuardsFromLocalCacheOnly();
            }
            List<BlockedDomainSighting> dnsBlocks = _dnsResolver.RefreshFromSystemCache(policySnapshot);
            for (int i = 0; i < dnsBlocks.Count; i++)
            {
                BlockedDomainSighting ds = dnsBlocks[i];
                if (policySnapshot.IsAllowlisted("", "", ds.ResolvedIp, ds.Domain, nowUtc)) continue;
                if (_dnsResolver.IsIpSharedWithUnblockedDomain(ds.ResolvedIp, policySnapshot, nowUtc)) continue;
                bool newlyBlocked = _wfp.RegisterDynamicBlockedDomainIp(ds.ResolvedIp, ds.Domain, policySnapshot);
                if (newlyBlocked)
                {
                    if (!policySnapshot.IsMonitorOnlyActive(nowUtc))
                    {
                        IPAddress killIp;
                        if (IPAddress.TryParse(ds.ResolvedIp, out killIp))
                        {
                            WfpFirewallManager.TerminateEstablishedTcpSocketsToIp(killIp);
                        }
                    }
                    GeoLookupResult dgeo = _geoDb.Lookup(ds.ResolvedIp);
                    ProcessIdentity dnsProc = new ProcessIdentity
                    {
                        Pid = 0,
                        Name = "Dnscache",
                        DisplayName = "DNS Sinkhole Guard",
                        FullPath = "",
                        SignatureBadge = "OS-Signed"
                    };
                    string act = policySnapshot.IsMonitorOnlyActive(nowUtc) ? "MONITOR-ALERT" : "BLOCKED";
                    RecordBlockEvent("OUT", "DNS", "LocalHost:DNS", FormatEndpoint(ds.ResolvedIp, "53"), ds.ResolvedIp, 53, ds.Domain, dgeo, dnsProc, act, SecurityPolicyConfig.FormatDomainPolicyReason(ds.MatchedTld, true), true);
                }
            }

            // 2. Snapshot active TCPv4 + TCPv6 + UDP (including UDP/3389 RDP Shortpath & QUIC/HTTP3 Browser Account sessions)
            List<ConnectionRecord> active = new List<ConnectionRecord>(128);
            HashSet<int> unifiedTcpListenPorts = CollectUnifiedTcpListenPorts();
            Dictionary<int, int> boundUdpPortByPid = new Dictionary<int, int>();
            CollectTcpV4(active, unifiedTcpListenPorts, policySnapshot, nowUtc);
            CollectTcpV6(active, unifiedTcpListenPorts, policySnapshot, nowUtc);
            CollectActiveUdpEndpoints(active, policySnapshot, nowUtc, boundUdpPortByPid);

            if (_browserTracker != null)
            {
                try
                {
                    _browserTracker.CollectAndEnrichLiveBrowserFlows(
                        active,
                        boundUdpPortByPid,
                        _procInspector,
                        _dnsResolver,
                        _geoDb,
                        _netInspector,
                        policySnapshot,
                        _wfp.IsKernelActive,
                        nowUtc,
                        delegate(ConnectionRecord quicRec)
                        {
                            RegisterAndLogBrowserQuicSession(quicRec, policySnapshot, nowUtc);
                        });
                }
                catch { }
            }

            // Sort deterministically: BLOCKED/MONITOR first, external public IPs before LAN, then process + DST + SRC + Key
            active.Sort(CompareConnections);

            // Sample real per-connection TCP EStats & persist forensic data transfer history
            try
            {
                _forensicTransferStore.UpdateFromLiveConnections(active, _netInspector, nowUtc);
            }
            catch { }

            lock (_stateLock)
            {
                if (_sessionFirstSeenUtc.Count > 4096)
                {
                    HashSet<string> liveKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    for (int i = 0; i < active.Count; i++) liveKeys.Add(active[i].Key);
                    List<string> stale = new List<string>();
                    foreach (KeyValuePair<string, DateTime> kv in _sessionFirstSeenUtc)
                    {
                        if (!liveKeys.Contains(kv.Key)) stale.Add(kv.Key);
                    }
                    for (int i = 0; i < stale.Count; i++) _sessionFirstSeenUtc.Remove(stale[i]);
                }

                _latestConnections = active;
                int allowedCount = 0;
                for (int i = 0; i < active.Count; i++)
                {
                    if (!active[i].IsIgnoredNoise && !string.Equals(active[i].Verdict, "BLOCKED", StringComparison.OrdinalIgnoreCase))
                        allowedCount++;
                }

                ShiftSparkline(_allowedSparkline, allowedCount);
                ShiftSparkline(_blockedSparkline, _currentTickBlocked);
                _currentTickBlocked = 0;
            }
        }

        private static int CompareConnections(ConnectionRecord a, ConnectionRecord b)
        {
            int va = a.Verdict == "BLOCKED" ? 0 : ((a.Verdict == "LOGGED" || a.Verdict == "MONITOR") ? 1 : 2);
            int vb = b.Verdict == "BLOCKED" ? 0 : ((b.Verdict == "LOGGED" || b.Verdict == "MONITOR") ? 1 : 2);
            if (va != vb) return va.CompareTo(vb);

            int la = a.CountryCode == "LAN" ? 1 : 0;
            int lb = b.CountryCode == "LAN" ? 1 : 0;
            if (la != lb) return la.CompareTo(lb);

            int cmpProc = string.Compare(a.ProcessDisplay, b.ProcessDisplay, StringComparison.OrdinalIgnoreCase);
            if (cmpProc != 0) return cmpProc;

            int cmpDst = string.Compare(a.DestinationEndpoint, b.DestinationEndpoint, StringComparison.OrdinalIgnoreCase);
            if (cmpDst != 0) return cmpDst;

            int cmpSrc = string.Compare(a.SourceEndpoint, b.SourceEndpoint, StringComparison.OrdinalIgnoreCase);
            if (cmpSrc != 0) return cmpSrc;

            return string.Compare(a.Key, b.Key, StringComparison.OrdinalIgnoreCase);
        }

        private HashSet<int> CollectUnifiedTcpListenPorts()
        {
            HashSet<int> listenPorts = new HashSet<int>();

            // TCPv4 LISTEN ports
            int len4 = 0;
            GetExtendedTcpTable(IntPtr.Zero, ref len4, false, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
            if (len4 > 0)
            {
                IntPtr buf4 = Marshal.AllocHGlobal(len4);
                try
                {
                    if (GetExtendedTcpTable(buf4, ref len4, false, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) == 0)
                    {
                        int count = Marshal.ReadInt32(buf4);
                        IntPtr ptr = IntPtr.Add(buf4, 4);
                        int rowSize = Marshal.SizeOf(typeof(MIB_TCPROW_OWNER_PID));
                        for (int i = 0; i < count; i++)
                        {
                            MIB_TCPROW_OWNER_PID r = (MIB_TCPROW_OWNER_PID)Marshal.PtrToStructure(ptr, typeof(MIB_TCPROW_OWNER_PID));
                            ptr = IntPtr.Add(ptr, rowSize);
                            if (r.state == 2) listenPorts.Add(NetworkPortToHost(r.localPort));
                        }
                    }
                }
                finally { Marshal.FreeHGlobal(buf4); }
            }

            // TCPv6 LISTEN ports (dual-stack [::]:3389 / [::]:22 listeners accept IPv4-mapped clients too)
            int len6 = 0;
            GetExtendedTcpTable(IntPtr.Zero, ref len6, false, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0);
            if (len6 > 0)
            {
                IntPtr buf6 = Marshal.AllocHGlobal(len6);
                try
                {
                    if (GetExtendedTcpTable(buf6, ref len6, false, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0) == 0)
                    {
                        int count = Marshal.ReadInt32(buf6);
                        IntPtr ptr = IntPtr.Add(buf6, 4);
                        int rowSize = Marshal.SizeOf(typeof(MIB_TCP6ROW_OWNER_PID));
                        for (int i = 0; i < count; i++)
                        {
                            MIB_TCP6ROW_OWNER_PID r = (MIB_TCP6ROW_OWNER_PID)Marshal.PtrToStructure(ptr, typeof(MIB_TCP6ROW_OWNER_PID));
                            ptr = IntPtr.Add(ptr, rowSize);
                            if (r.state == 2) listenPorts.Add(NetworkPortToHost(r.localPort));
                        }
                    }
                }
                finally { Marshal.FreeHGlobal(buf6); }
            }

            return listenPorts;
        }

        private void CollectTcpV4(List<ConnectionRecord> sink, HashSet<int> listenPorts, SecurityPolicyConfig policy, DateTime nowUtc)
        {
            int bufLen = 0;
            GetExtendedTcpTable(IntPtr.Zero, ref bufLen, false, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
            if (bufLen <= 0) return;

            IntPtr buf = Marshal.AllocHGlobal(bufLen);
            try
            {
                if (GetExtendedTcpTable(buf, ref bufLen, false, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) != 0)
                    return;

                int count = Marshal.ReadInt32(buf);
                IntPtr firstRowPtr = IntPtr.Add(buf, 4);
                int rowSize = Marshal.SizeOf(typeof(MIB_TCPROW_OWNER_PID));

                IntPtr rowPtr = firstRowPtr;
                for (int i = 0; i < count; i++)
                {
                    MIB_TCPROW_OWNER_PID row = (MIB_TCPROW_OWNER_PID)Marshal.PtrToStructure(rowPtr, typeof(MIB_TCPROW_OWNER_PID));
                    rowPtr = IntPtr.Add(rowPtr, rowSize);

                    // Skip pure LISTEN (2), closed TIME_WAIT (11), and DELETE_TCB (12) entries so Live Connections shows active sockets without 2MSL ghost rows
                    if (row.state == 2 || row.state == 11 || row.state == 12 || row.remoteAddr == 0) continue;

                    IPAddress localIp = new IPAddress(BitConverter.GetBytes(row.localAddr));
                    IPAddress remoteIp = new IPAddress(BitConverter.GetBytes(row.remoteAddr));
                    int localPort = NetworkPortToHost(row.localPort);
                    int remotePort = NetworkPortToHost(row.remotePort);

                    // Skip internal loopback IPC noise (127.0.0.1 <-> 127.0.0.1) so HUD focuses on real network traffic
                    if (IPAddress.IsLoopback(remoteIp)) continue;

                    bool isInbound = listenPorts.Contains(localPort) && localPort != remotePort;
                    EvaluateAndRecordSocket("TCP", localIp.ToString(), localIp.ToString() + ":" + localPort, remoteIp, remotePort, localPort, isInbound, (int)row.owningPid, TcpStateLabel(row.state), sink, policy, nowUtc);
                }
            }
            finally
            {
                Marshal.FreeHGlobal(buf);
            }
        }

        private void CollectTcpV6(List<ConnectionRecord> sink, HashSet<int> listenPorts, SecurityPolicyConfig policy, DateTime nowUtc)
        {
            int bufLen = 0;
            GetExtendedTcpTable(IntPtr.Zero, ref bufLen, false, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0);
            if (bufLen <= 0) return;

            IntPtr buf = Marshal.AllocHGlobal(bufLen);
            try
            {
                if (GetExtendedTcpTable(buf, ref bufLen, false, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0) != 0)
                    return;

                int count = Marshal.ReadInt32(buf);
                IntPtr firstRowPtr = IntPtr.Add(buf, 4);
                int rowSize = Marshal.SizeOf(typeof(MIB_TCP6ROW_OWNER_PID));

                IntPtr rowPtr = firstRowPtr;
                for (int i = 0; i < count; i++)
                {
                    MIB_TCP6ROW_OWNER_PID row = (MIB_TCP6ROW_OWNER_PID)Marshal.PtrToStructure(rowPtr, typeof(MIB_TCP6ROW_OWNER_PID));
                    rowPtr = IntPtr.Add(rowPtr, rowSize);

                    if (row.state == 2 || row.state == 11 || row.state == 12 || row.remoteAddr == null) continue;
                    IPAddress remoteIp = GeoIpDatabase.UnwrapIpv4Mapped(new IPAddress(row.remoteAddr));
                    if (IPAddress.IsLoopback(remoteIp) || remoteIp.Equals(IPAddress.IPv6Any) || remoteIp.Equals(IPAddress.Any)) continue;

                    IPAddress localIp = GeoIpDatabase.UnwrapIpv4Mapped(new IPAddress(row.localAddr));
                    int localPort = NetworkPortToHost(row.localPort);
                    int remotePort = NetworkPortToHost(row.remotePort);
                    bool isInbound = listenPorts.Contains(localPort) && localPort != remotePort;

                    string protoLabel = remoteIp.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? "TCP" : "TCP6";
                    string localEpFormatted = FormatEndpoint(localIp.ToString(), localPort.ToString());
                    EvaluateAndRecordSocket(protoLabel, localIp.ToString(), localEpFormatted, remoteIp, remotePort, localPort, isInbound, (int)row.owningPid, TcpStateLabel(row.state), sink, policy, nowUtc);
                }
            }
            finally
            {
                Marshal.FreeHGlobal(buf);
            }
        }

        private List<string> GetActiveWtsRemoteClientIps(DateTime nowUtc)
        {
            lock (_stateLock)
            {
                if ((nowUtc - _lastWtsProbeUtc).TotalSeconds < 2.5)
                {
                    return new List<string>(_cachedWtsRemoteClientIps);
                }
            }

            List<string> discovered = new List<string>();
            IntPtr pSessions = IntPtr.Zero;
            int sessionCount = 0;
            try
            {
                if (WTSEnumerateSessions(IntPtr.Zero, 0, 1, out pSessions, out sessionCount) && pSessions != IntPtr.Zero)
                {
                    int rowSize = Marshal.SizeOf(typeof(WTS_SESSION_INFO));
                    for (int i = 0; i < sessionCount; i++)
                    {
                        IntPtr itemPtr = IntPtr.Add(pSessions, i * rowSize);
                        WTS_SESSION_INFO si = (WTS_SESSION_INFO)Marshal.PtrToStructure(itemPtr, typeof(WTS_SESSION_INFO));
                        // 0 = WTSActive, 1 = WTSConnected
                        if (si.State != 0 && si.State != 1) continue;

                        IntPtr addrBuf = IntPtr.Zero;
                        uint bytesRet = 0;
                        try
                        {
                            // WTSClientAddress = 14
                            if (WTSQuerySessionInformation(IntPtr.Zero, si.SessionId, 14, out addrBuf, out bytesRet) &&
                                addrBuf != IntPtr.Zero && bytesRet >= Marshal.SizeOf(typeof(WTS_CLIENT_ADDRESS)))
                            {
                                WTS_CLIENT_ADDRESS ca = (WTS_CLIENT_ADDRESS)Marshal.PtrToStructure(addrBuf, typeof(WTS_CLIENT_ADDRESS));
                                if (ca.AddressFamily == AF_INET && ca.Address != null && ca.Address.Length >= 6)
                                {
                                    // Per MSDN WTS_CLIENT_ADDRESS spec, IPv4 bytes are at offset 2..5
                                    byte[] v4Bytes = new byte[] { ca.Address[2], ca.Address[3], ca.Address[4], ca.Address[5] };
                                    if (v4Bytes[0] != 0 || v4Bytes[1] != 0 || v4Bytes[2] != 0 || v4Bytes[3] != 0)
                                    {
                                        IPAddress clientV4 = new IPAddress(v4Bytes);
                                        if (!IPAddress.IsLoopback(clientV4))
                                        {
                                            string s4 = clientV4.ToString();
                                            if (!discovered.Contains(s4)) discovered.Add(s4);
                                        }
                                    }
                                }
                                else if (ca.AddressFamily == AF_INET6 && ca.Address != null && ca.Address.Length >= 18)
                                {
                                    byte[] v6Bytes = new byte[16];
                                    Array.Copy(ca.Address, 2, v6Bytes, 0, 16);
                                    IPAddress clientV6 = GeoIpDatabase.UnwrapIpv4Mapped(new IPAddress(v6Bytes));
                                    if (!IPAddress.IsLoopback(clientV6) && !clientV6.Equals(IPAddress.IPv6Any) && !clientV6.Equals(IPAddress.Any))
                                    {
                                        string s6 = clientV6.ToString();
                                        if (!discovered.Contains(s6)) discovered.Add(s6);
                                    }
                                }
                            }
                        }
                        finally
                        {
                            if (addrBuf != IntPtr.Zero) WTSFreeMemory(addrBuf);
                        }
                    }
                }
            }
            catch
            {
            }
            finally
            {
                if (pSessions != IntPtr.Zero) WTSFreeMemory(pSessions);
            }

            lock (_stateLock)
            {
                _lastWtsProbeUtc = nowUtc;
                _cachedWtsRemoteClientIps = new List<string>(discovered);
            }
            return discovered;
        }

        private void CollectActiveUdpEndpoints(List<ConnectionRecord> sink, SecurityPolicyConfig policy, DateTime nowUtc, Dictionary<int, int> boundUdpPortByPid)
        {
            // Collect bound local UDP/3389 (RDP Shortpath) owning PID + local IP across UDPv4 and UDPv6,
            // plus bound ephemeral UDP ports (>= 1024) per PID for QUIC/HTTP3 browser socket attribution.
            int rdpUdpPid = 0;
            string rdpLocalIp = "";

            int len4 = 0;
            GetExtendedUdpTable(IntPtr.Zero, ref len4, false, AF_INET, UDP_TABLE_OWNER_PID, 0);
            if (len4 > 0)
            {
                IntPtr buf4 = Marshal.AllocHGlobal(len4);
                try
                {
                    if (GetExtendedUdpTable(buf4, ref len4, false, AF_INET, UDP_TABLE_OWNER_PID, 0) == 0)
                    {
                        int count = Marshal.ReadInt32(buf4);
                        IntPtr ptr = IntPtr.Add(buf4, 4);
                        int rowSize = Marshal.SizeOf(typeof(MIB_UDPROW_OWNER_PID));
                        for (int i = 0; i < count; i++)
                        {
                            MIB_UDPROW_OWNER_PID r = (MIB_UDPROW_OWNER_PID)Marshal.PtrToStructure(ptr, typeof(MIB_UDPROW_OWNER_PID));
                            ptr = IntPtr.Add(ptr, rowSize);
                            int lport = NetworkPortToHost(r.localPort);
                            int opid = (int)r.owningPid;
                            if (boundUdpPortByPid != null && opid > 4 && lport >= 1024 && lport != 5353 && lport != 1900 && !boundUdpPortByPid.ContainsKey(opid))
                            {
                                boundUdpPortByPid[opid] = lport;
                            }
                            if (lport == 3389 && rdpUdpPid == 0)
                            {
                                rdpUdpPid = opid;
                                IPAddress lip = new IPAddress(BitConverter.GetBytes(r.localAddr));
                                if (!lip.Equals(IPAddress.Any) && !IPAddress.IsLoopback(lip))
                                {
                                    rdpLocalIp = lip.ToString();
                                }
                            }
                        }
                    }
                }
                finally { Marshal.FreeHGlobal(buf4); }
            }

            int len6 = 0;
            GetExtendedUdpTable(IntPtr.Zero, ref len6, false, AF_INET6, UDP_TABLE_OWNER_PID, 0);
            if (len6 > 0)
            {
                IntPtr buf6 = Marshal.AllocHGlobal(len6);
                try
                {
                    if (GetExtendedUdpTable(buf6, ref len6, false, AF_INET6, UDP_TABLE_OWNER_PID, 0) == 0)
                    {
                        int count = Marshal.ReadInt32(buf6);
                        IntPtr ptr = IntPtr.Add(buf6, 4);
                        int rowSize = Marshal.SizeOf(typeof(MIB_UDP6ROW_OWNER_PID));
                        for (int i = 0; i < count; i++)
                        {
                            MIB_UDP6ROW_OWNER_PID r = (MIB_UDP6ROW_OWNER_PID)Marshal.PtrToStructure(ptr, typeof(MIB_UDP6ROW_OWNER_PID));
                            ptr = IntPtr.Add(ptr, rowSize);
                            int lport = NetworkPortToHost(r.localPort);
                            int opid = (int)r.owningPid;
                            if (boundUdpPortByPid != null && opid > 4 && lport >= 1024 && lport != 5353 && lport != 1900 && !boundUdpPortByPid.ContainsKey(opid))
                            {
                                boundUdpPortByPid[opid] = lport;
                            }
                            if (lport == 3389 && rdpUdpPid == 0)
                            {
                                rdpUdpPid = opid;
                                if (r.localAddr != null && r.localAddr.Length == 16)
                                {
                                    IPAddress lip6 = GeoIpDatabase.UnwrapIpv4Mapped(new IPAddress(r.localAddr));
                                    if (!lip6.Equals(IPAddress.IPv6Any) && !lip6.Equals(IPAddress.Any) && !IPAddress.IsLoopback(lip6))
                                    {
                                        rdpLocalIp = lip6.ToString();
                                    }
                                }
                            }
                        }
                    }
                }
                finally { Marshal.FreeHGlobal(buf6); }
            }

            if (rdpUdpPid <= 0) return;

            // Correlate bound UDP/3389 Shortpath listener with active remote RDP peers (WTS active remote clients + live TCP/3389 peers)
            HashSet<string> activeRdpPeers = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            List<string> wtsClients = GetActiveWtsRemoteClientIps(nowUtc);
            for (int i = 0; i < wtsClients.Count; i++) activeRdpPeers.Add(wtsClients[i]);

            string tcp3389LocalIp = "";
            for (int i = 0; i < sink.Count; i++)
            {
                ConnectionRecord c = sink[i];
                if (c != null && string.Equals(c.Direction, "IN", StringComparison.OrdinalIgnoreCase) &&
                    c.LocalEndpoint != null && c.LocalEndpoint.EndsWith(":3389", StringComparison.Ordinal))
                {
                    if (!string.IsNullOrEmpty(c.RemoteIp)) activeRdpPeers.Add(c.RemoteIp);
                    if (string.IsNullOrEmpty(tcp3389LocalIp)) tcp3389LocalIp = ExtractIpFromEndpoint(c.LocalEndpoint);
                }
            }

            if (activeRdpPeers.Count == 0) return;

            string effectiveLocalIp = !string.IsNullOrEmpty(rdpLocalIp)
                ? rdpLocalIp
                : (!string.IsNullOrEmpty(tcp3389LocalIp) ? tcp3389LocalIp : (_netInspector.GetLatestSummary().ActiveInterfaceIp ?? "0.0.0.0"));
            if (string.IsNullOrEmpty(effectiveLocalIp)) effectiveLocalIp = "0.0.0.0";
            string localEp = FormatEndpoint(effectiveLocalIp, "3389");

            foreach (string peerStr in activeRdpPeers)
            {
                IPAddress peerIp;
                if (!IPAddress.TryParse(peerStr, out peerIp)) continue;
                peerIp = GeoIpDatabase.UnwrapIpv4Mapped(peerIp);
                if (IPAddress.IsLoopback(peerIp)) continue;
                string proto = peerIp.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? "UDP6" : "UDP";
                EvaluateAndRecordSocket(proto, effectiveLocalIp, localEp, peerIp, 3389, 3389, true, rdpUdpPid, "SHORTPATH", sink, policy, nowUtc);
            }
        }

        private void RegisterAndLogBrowserQuicSession(ConnectionRecord rec, SecurityPolicyConfig policy, DateTime nowUtc)
        {
            if (rec == null || string.IsNullOrEmpty(rec.Key)) return;

            bool isNew;
            lock (_stateLock)
            {
                if (!_sessionFirstSeenUtc.ContainsKey(rec.Key))
                {
                    DateTime parsedFirst;
                    if (!string.IsNullOrEmpty(rec.TimestampUtcIso) &&
                        DateTime.TryParse(rec.TimestampUtcIso, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.RoundtripKind, out parsedFirst))
                    {
                        _sessionFirstSeenUtc[rec.Key] = parsedFirst.ToUniversalTime();
                    }
                    else
                    {
                        _sessionFirstSeenUtc[rec.Key] = nowUtc;
                    }
                }
                if (_seenSessions.Count > 20000) _seenSessions.Clear();
                isNew = _seenSessions.Add(rec.Key);
                if (isNew) _totalTrackedSession++;
            }

            if (isNew && _logStore != null)
            {
                _logStore.AppendTrackedConnection(rec);
            }

            if (string.Equals(rec.Verdict, "BLOCKED", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(rec.Verdict, "MONITOR", StringComparison.OrdinalIgnoreCase))
            {
                GeoLookupResult geo = _geoDb.Lookup(rec.RemoteIp ?? "");
                ProcessIdentity proc = new ProcessIdentity
                {
                    Pid = rec.ProcessId,
                    Name = rec.ProcessDisplay ?? "Browser",
                    DisplayName = rec.ProcessDisplay ?? "Browser",
                    FullPath = rec.ProcessPath ?? "",
                    SignatureBadge = rec.SignatureBadge ?? "Signed"
                };
                string actLabel = string.Equals(rec.Verdict, "BLOCKED", StringComparison.OrdinalIgnoreCase) ? "BLOCKED" : "WOULD-BLOCK";
                bool isDomBlk = rec.Reason != null &&
                                (rec.Reason.IndexOf("TLD", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                 rec.Reason.IndexOf("Ad Domain Policy", StringComparison.OrdinalIgnoreCase) >= 0);
                if (isDomBlk &&
                    !string.IsNullOrEmpty(rec.RemoteIp) &&
                    policy != null &&
                    !policy.IsAllowlisted("", "", rec.RemoteIp, rec.Domain, nowUtc) &&
                    !_dnsResolver.IsIpSharedWithUnblockedDomain(rec.RemoteIp, policy, nowUtc))
                {
                    _wfp.RegisterDynamicBlockedDomainIp(rec.RemoteIp, rec.Domain, policy);
                }
                RecordBlockEvent(rec.Direction, rec.Protocol, rec.SourceEndpoint, rec.DestinationEndpoint, rec.RemoteIp, rec.RemotePort, rec.Domain, geo, proc, actLabel, rec.Reason, isDomBlk);
            }
        }

        private void EvaluateAndRecordSocket(
            string proto,
            string localIpOnly,
            string localEp,
            IPAddress remoteIpObj,
            int remotePort,
            int localPort,
            bool isInbound,
            int pid,
            string stateLabel,
            List<ConnectionRecord> sink,
            SecurityPolicyConfig policy,
            DateTime nowUtc)
        {
            remoteIpObj = GeoIpDatabase.UnwrapIpv4Mapped(remoteIpObj);
            if (IPAddress.IsLoopback(remoteIpObj)) return;

            string remoteIp = remoteIpObj.ToString();
            string remoteEp = FormatEndpoint(remoteIp, remotePort.ToString());
            string direction = isInbound ? "IN" : "OUT";
            string srcEp = isInbound ? remoteEp : localEp;
            string dstEp = isInbound ? localEp : remoteEp;
            int servicePort = isInbound ? localPort : remotePort;
            AdapterEndpointMeta nicMeta = _netInspector.ResolveLocalIp(localIpOnly);

            GeoLookupResult geo = _geoDb.Lookup(remoteIpObj);
            ProcessIdentity proc = _procInspector.Resolve(pid);
            if (string.Equals(proc.Name, "openssl.exe", StringComparison.OrdinalIgnoreCase)) return;

            bool preGeoBlocked = !geo.IsLocalOrPrivate && policy.IsCountryBlocked(geo.CountryCode);
            string domain = _dnsResolver.LookupOrScheduleDomain(remoteIp, !preGeoBlocked);

            bool explicitlyBlocked = policy.IsExplicitlyBlocked(proc.FullPath, proc.Name, remoteIp, domain, nowUtc);
            bool allowlisted = !explicitlyBlocked && policy.IsAllowlisted(proc.FullPath, proc.Name, remoteIp, domain, nowUtc);
            string matchedTld = !allowlisted ? policy.MatchEffectiveBlockedTld(domain) : null;
            bool geoBlocked = !allowlisted && preGeoBlocked;
            bool lockdownNow = policy.EmergencyLockdownActive;

            bool isOutboundTripwirePort = !isInbound && WfpFirewallManager.IsHighRiskOutboundTripwirePort(remotePort);
            bool isPublicNonLanTarget = !geo.IsLocalOrPrivate && WfpFirewallManager.IsPublicNonLanDestination(remoteIp);
            bool publicPortTripwireHit = isOutboundTripwirePort &&
                isPublicNonLanTarget &&
                policy.EnableHighRiskPublicPortTripwire &&
                !allowlisted &&
                !WfpFirewallManager.IsPublicHostPortAllowlisted(policy, remoteIp, domain, remotePort);

            bool shouldBlock = lockdownNow || explicitlyBlocked || publicPortTripwireHit || geoBlocked || matchedTld != null;
            bool monitorOnly = !lockdownNow && policy.IsMonitorOnlyActive(nowUtc);

            // Verify domain X.509 certificate asynchronously via OpenSSL / Schannel AND discover peer CN/SAN domains (TCP only!)
            bool isUdpProto = proto.StartsWith("UDP", StringComparison.OrdinalIgnoreCase);
            TlsCertInspectionReport tlsRes = isUdpProto ? null : _tlsVerifier.GetOrSchedule(
                domain,
                proc.Name,
                geo.ProviderOrg,
                remoteIp,
                servicePort,
                shouldBlock || geo.IsLocalOrPrivate,
                policy,
                _dnsResolver.RecordLearnedDomain);

            if ((string.IsNullOrEmpty(domain) || (tlsRes != null && tlsRes.IsValid && !string.IsNullOrEmpty(tlsRes.DiscoveredDomain) && !string.Equals(domain, tlsRes.DiscoveredDomain, StringComparison.OrdinalIgnoreCase))) &&
                tlsRes != null && !string.IsNullOrEmpty(tlsRes.DiscoveredDomain))
            {
                domain = tlsRes.DiscoveredDomain;
                _dnsResolver.RecordLearnedDomain(remoteIp, domain);
            }

            // Build clean non-empty Domain + OpenSSL status label for the Domain column
            bool tlsCapable = !isUdpProto && TlsCertificateVerifier.IsTlsPort(servicePort) && !shouldBlock && !geo.IsLocalOrPrivate;
            string effectiveHost = !string.IsNullOrEmpty(domain)
                ? domain
                : (geo.IsLocalOrPrivate ? "local-lan.internal" : BuildProviderFallbackHost(geo.ProviderOrg, remoteIp));

            string certBadge = tlsRes != null && !string.IsNullOrEmpty(tlsRes.Badge) ? tlsRes.Badge : "—";
            string certShortStatus = ClassifyCertShortStatus(tlsCapable, tlsRes, certBadge);
            string domainColDisplay = effectiveHost;

            string verdict = "ALLOWED";
            string domNonFveyCc = (!geo.IsLocalOrPrivate && !allowlisted) ? CountryCatalog.ExtractNonFveyDomainCountry(effectiveHost) : "";
            bool isNonFveyIp = !geo.IsLocalOrPrivate && !allowlisted && !CountryCatalog.IsTrustedUsOrFveyCountry(geo.CountryCode);
            string reason = geo.IsLocalOrPrivate
                ? "Local Network"
                : (allowlisted ? "Operator Allowlist" : (geo.Group == RegionGroup.FveyAlly ? "FVEY Ally (Trusted)" : "Non-FVEY Medium Threat (" + geo.CountryCode + ")"));

            if (shouldBlock)
            {
                if (lockdownNow)
                {
                    reason = "Emergency STOP Sign Lockdown";
                    verdict = "BLOCKED";
                }
                else if (explicitlyBlocked)
                {
                    reason = "Firewall Block Rule (" + remoteIp + ")";
                    verdict = monitorOnly ? "MONITOR" : "BLOCKED";
                }
                else if (publicPortTripwireHit)
                {
                    reason = "Outbound High-Risk Port Tripwire (Port " + remotePort + " -> Public IP/Domain)";
                    verdict = monitorOnly ? "MONITOR" : "BLOCKED";
                }
                else
                {
                    if (matchedTld != null &&
                        !geo.IsLocalOrPrivate &&
                        !_dnsResolver.IsIpSharedWithUnblockedDomain(remoteIp, policy, nowUtc))
                    {
                        _wfp.RegisterDynamicBlockedDomainIp(remoteIp, domain, policy);
                        if (!monitorOnly && !isUdpProto)
                        {
                            WfpFirewallManager.TerminateEstablishedTcpSocketsToIp(remoteIpObj);
                        }
                    }
                    reason = matchedTld != null
                        ? SecurityPolicyConfig.FormatDomainPolicyReason(matchedTld, false)
                        : "Blocked Region (" + geo.CountryCode + " · " + CountryCatalog.GroupShortLabel(geo.Group) + ")";
                    verdict = (monitorOnly || !_wfp.IsKernelActive) ? "MONITOR" : "BLOCKED";
                }
            }
            else if (isOutboundTripwirePort && geo.IsLocalOrPrivate)
            {
                // Private LAN SSH/RDP/FTP/Telnet traffic is NEVER blocked, but ALWAYS logged for audit visibility!
                verdict = "LOGGED";
                reason = "Local LAN Port " + remotePort + " (Logged-Only)";
            }
            else if (tlsRes != null && tlsRes.IsHighRiskCa)
            {
                verdict = "LOGGED";
                reason = "Untrusted CA Jurisdiction (" + tlsRes.IssuerCountry + ")";
            }
            else if (isNonFveyIp || !string.IsNullOrEmpty(domNonFveyCc))
            {
                verdict = "LOGGED";
                reason = isNonFveyIp
                    ? ("Non-FVEY Medium Threat (" + geo.CountryCode + ")")
                    : ("Non-FVEY Domain (." + domNonFveyCc.ToLowerInvariant() + ")");
            }

            string sessionKey = string.Format("{0}|{1}|{2}|{3}|{4}", proto, srcEp, dstEp, pid, direction);
            DateTime firstSeenUtc;
            lock (_stateLock)
            {
                if (!_sessionFirstSeenUtc.TryGetValue(sessionKey, out firstSeenUtc))
                {
                    firstSeenUtc = nowUtc;
                    _sessionFirstSeenUtc[sessionKey] = firstSeenUtc;
                }
            }
            DateTime firstLocal = firstSeenUtc.ToLocalTime();

            bool isIgnoredRow = policy.IsIgnored(pid, proc.DisplayName, remoteIp, servicePort, effectiveHost);
            string zoneLabel = geo.IsLocalOrPrivate && !string.IsNullOrEmpty(nicMeta.AdapterCategory) && nicMeta.AdapterCategory != "LAN"
                ? nicMeta.AdapterCategory
                : CountryCatalog.GroupShortLabel(geo.Group);

            ConnectionRecord rec = new ConnectionRecord
            {
                Key = sessionKey,
                TimestampUtcIso = firstSeenUtc.ToString("o"),
                TimestampLocal = firstLocal.ToString("HH:mm:ss"),
                DateTimeLocal = firstLocal.ToString("yyyy-MM-dd HH:mm:ss"),
                Direction = direction,
                Protocol = proto,
                ServiceLabel = CountryCatalog.FormatServiceName(proto, servicePort),
                LocalEndpoint = localEp,
                SourceEndpoint = srcEp,
                DestinationEndpoint = dstEp,
                RemoteIp = remoteIp,
                RemotePort = servicePort,
                Domain = effectiveHost,
                DomainDisplay = domainColDisplay,
                CanViewCert = !isUdpProto && TlsCertificateVerifier.IsTlsPort(servicePort) && !shouldBlock && !geo.IsLocalOrPrivate,
                CertStatus = certShortStatus,
                TlsCertBadge = certBadge,
                TlsCertDetail = tlsRes != null && !string.IsNullOrEmpty(tlsRes.VerifyStatusLine) ? (certBadge + " — " + tlsRes.VerifyStatusLine) : certBadge,
                CountryCode = geo.CountryCode,
                CountryName = geo.CountryName,
                RegionBadge = zoneLabel,
                ProviderOrg = geo.ProviderOrg,
                ProcessId = pid,
                ProcessDisplay = proc.DisplayName,
                ProcessPath = proc.FullPath,
                SignatureBadge = proc.SignatureBadge,
                State = stateLabel,
                InterfaceName = nicMeta.AdapterName,
                AdapterCategory = nicMeta.AdapterCategory ?? "LAN",
                FirewallProfile = nicMeta.FirewallProfile,
                InterfaceTooltip = nicMeta.BuildTooltip(),
                IsIgnoredNoise = isIgnoredRow,
                Verdict = verdict,
                Reason = reason,
                ShowBlockButton = !string.Equals(verdict, "BLOCKED", StringComparison.OrdinalIgnoreCase),
                ShowAllowButton = string.Equals(verdict, "BLOCKED", StringComparison.OrdinalIgnoreCase)
            };

            sink.Add(rec);

            bool isNewSession;
            lock (_stateLock)
            {
                if (_seenSessions.Count > 20000) _seenSessions.Clear();
                isNewSession = _seenSessions.Add(sessionKey);
                if (isNewSession) _totalTrackedSession++;
            }

            if (isNewSession)
            {
                _logStore.AppendTrackedConnection(rec);
                if (isOutboundTripwirePort && geo.IsLocalOrPrivate && _telemetryDb != null)
                {
                    _telemetryDb.AppendEvents(new IngestedWindowsEventRecord[]
                    {
                        new IngestedWindowsEventRecord
                        {
                            RecordId = 0,
                            Channel = "WinSecurePC-LAN",
                            EventId = remotePort,
                            LevelText = "INFO",
                            ProviderName = "WinSecurePC.LanPortAudit",
                            TimestampUtcIso = nowUtc.ToString("o"),
                            Category = "LAN-Port-Audit",
                            ActorOrProcess = proc.DisplayName,
                            Pid = pid,
                            AccountName = "",
                            TargetOrCommand = remoteEp,
                            Summary = "Permitted & logged Private LAN outbound port " + remotePort + " session to " + remoteEp + " (" + effectiveHost + ")"
                        }
                    }, false);
                }
            }

            if (shouldBlock)
            {
                if (publicPortTripwireHit && !monitorOnly && remoteIpObj.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
                {
                    uint ipU = GeoIpDatabase.Ipv4ToUint(remoteIpObj);
                    try { WfpFirewallManager.TerminateEstablishedTcpSocketsInIpv4Span(ipU, ipU); } catch { }
                }
                string actionLabel = (_wfp.IsKernelActive || publicPortTripwireHit) && !monitorOnly ? "BLOCKED" : "WOULD-BLOCK";
                RecordBlockEvent(direction, proto, srcEp, dstEp, remoteIp, remotePort, domain, geo, proc, actionLabel, reason, matchedTld != null || publicPortTripwireHit);
                if (publicPortTripwireHit && !monitorOnly && _emergencyAlerts != null)
                {
                    _emergencyAlerts.NotifyPublicPortTripwireBlock(proc.DisplayName, pid, remoteIp, effectiveHost, remotePort, geo.CountryCode);
                }
            }
        }

        private static string FormatEndpoint(string ipStr, string portStr)
        {
            if (string.IsNullOrEmpty(ipStr)) return "0.0.0.0:" + portStr;
            if (ipStr.Contains(":") && !ipStr.StartsWith("["))
            {
                return "[" + ipStr + "]:" + portStr;
            }
            return ipStr + ":" + portStr;
        }

        public void RecordBlockEvent(
            string direction,
            string protocol,
            string srcEndpoint,
            string dstEndpoint,
            string remoteIp,
            int remotePort,
            string domain,
            GeoLookupResult geo,
            ProcessIdentity proc,
            string actionLabel,
            string reason,
            bool isDomainBlock)
        {
            DateTime nowUtc = DateTime.UtcNow;
            string dedupKey = string.Format("{0}|{1}|{2}|{3}", direction, remoteIp, remotePort, proc != null ? proc.Pid : 0);

            string localIpGuess = ExtractIpFromEndpoint(string.Equals(direction, "IN", StringComparison.OrdinalIgnoreCase) ? dstEndpoint : srcEndpoint);
            AdapterEndpointMeta evNicMeta = _netInspector.ResolveLocalIp(localIpGuess);

            FirewallEventRecord ev = null;
            lock (_stateLock)
            {
                DateTime lastSeen;
                if (_recentBlockDedup.TryGetValue(dedupKey, out lastSeen) && (nowUtc - lastSeen).TotalSeconds < 5)
                {
                    return;
                }
                if (_recentBlockDedup.Count > 4096) _recentBlockDedup.Clear();
                _recentBlockDedup[dedupKey] = nowUtc;

                _seqCounter++;
                bool isOut = string.Equals(direction, "OUT", StringComparison.OrdinalIgnoreCase);
                string pDisp = proc != null ? proc.DisplayName : "System";
                int pId = proc != null ? proc.Pid : 0;
                IgnoreRuleEntry matchedIgnore;
                bool isIgnoredEv = _policy.MatchesIgnoredRule(pId, pDisp, remoteIp, remotePort, domain, out matchedIgnore);
                if (matchedIgnore != null) matchedIgnore.SuppressedCount++;

                if (!isIgnoredEv)
                {
                    _currentTickBlocked++;
                    if (isOut) _totalBlockedOutbound++;
                    else _totalBlockedInbound++;

                    if (isDomainBlock) _blockedDomains++;
                    switch (geo.Group)
                    {
                        case RegionGroup.China: _blockedChina++; break;
                        case RegionGroup.Russia: _blockedRussia++; break;
                        case RegionGroup.Iran: _blockedIran++; break;
                        case RegionGroup.MiddleEast: _blockedMiddleEast++; break;
                        case RegionGroup.AsiaPacific: _blockedAsiaPacific++; break;
                    }
                }

                string evZone = geo.IsLocalOrPrivate && !string.IsNullOrEmpty(evNicMeta.AdapterCategory) && evNicMeta.AdapterCategory != "LAN"
                    ? evNicMeta.AdapterCategory
                    : CountryCatalog.GroupShortLabel(geo.Group);

                ev = new FirewallEventRecord
                {
                    Sequence = _seqCounter,
                    TimestampUtcIso = nowUtc.ToString("o"),
                    TimestampLocal = DateTime.Now.ToString("HH:mm:ss"),
                    Direction = direction,
                    Protocol = protocol,
                    SourceEndpoint = string.IsNullOrEmpty(srcEndpoint) ? (isOut ? "LocalHost" : FormatEndpoint(remoteIp, remotePort.ToString())) : srcEndpoint,
                    DestinationEndpoint = string.IsNullOrEmpty(dstEndpoint) ? (isOut ? FormatEndpoint(remoteIp, remotePort.ToString()) : "LocalHost") : dstEndpoint,
                    RemoteIp = remoteIp,
                    RemotePort = remotePort,
                    Domain = string.IsNullOrEmpty(domain) ? "—" : domain,
                    CertStatus = "N/A",
                    TlsCertBadge = "Blocked (Skipped)",
                    CountryCode = geo.CountryCode,
                    CountryName = geo.CountryName,
                    RegionBadge = evZone,
                    ProcessId = pId,
                    ProcessDisplay = pDisp,
                    ProcessPath = proc != null ? proc.FullPath : "",
                    SignatureBadge = proc != null ? proc.SignatureBadge : "System",
                    InterfaceName = evNicMeta.AdapterName,
                    AdapterCategory = evNicMeta.AdapterCategory ?? "LAN",
                    FirewallProfile = evNicMeta.FirewallProfile,
                    InterfaceTooltip = evNicMeta.BuildTooltip(),
                    IsIgnoredNoise = isIgnoredEv,
                    Action = actionLabel,
                    Reason = reason,
                    IsOutboundBlock = isOut,
                    HitCount = 1,
                    ShowBlockButton = false,
                    ShowAllowButton = true
                };

                UpsertConsolidatedBlockedEventLocked(ev.Clone());
            }

            if (ev != null)
            {
                _logStore.AppendFirewallEvent(ev);
            }
        }

        private void UpsertConsolidatedBlockedEventLocked(FirewallEventRecord incoming)
        {
            if (incoming == null) return;
            if (incoming.HitCount < 1) incoming.HitCount = 1;
            string incomingKey = FirewallEventRecord.BuildConsolidationKey(incoming.Direction, incoming.Domain, incoming.RemoteIp);

            LinkedListNode<FirewallEventRecord> node = _recentBlocked.First;
            while (node != null)
            {
                FirewallEventRecord ex = node.Value;
                if (ex != null)
                {
                    string exKey = FirewallEventRecord.BuildConsolidationKey(ex.Direction, ex.Domain, ex.RemoteIp);
                    if (string.Equals(incomingKey, exKey, StringComparison.Ordinal))
                    {
                        int combinedHits = Math.Max(1, ex.HitCount) + Math.Max(1, incoming.HitCount);
                        ex.HitCount = combinedHits;
                        if (incoming.Sequence >= ex.Sequence)
                        {
                            ex.Sequence = incoming.Sequence;
                            ex.TimestampUtcIso = incoming.TimestampUtcIso;
                            ex.TimestampLocal = incoming.TimestampLocal;
                            if (!string.IsNullOrEmpty(incoming.RemoteIp) && incoming.RemoteIp != "0.0.0.0")
                            {
                                ex.RemoteIp = incoming.RemoteIp;
                                ex.RemotePort = incoming.RemotePort;
                                ex.DestinationEndpoint = incoming.DestinationEndpoint;
                                ex.SourceEndpoint = incoming.SourceEndpoint;
                                if (!string.IsNullOrEmpty(incoming.CountryCode) && incoming.CountryCode != "--")
                                {
                                    ex.CountryCode = incoming.CountryCode;
                                    ex.CountryName = incoming.CountryName;
                                    ex.RegionBadge = incoming.RegionBadge;
                                }
                            }
                            if (!string.IsNullOrEmpty(incoming.ProcessDisplay) &&
                                !string.Equals(incoming.ProcessDisplay, "Operator Quick Block", StringComparison.OrdinalIgnoreCase) &&
                                !string.Equals(incoming.ProcessDisplay, "Operator Rule", StringComparison.OrdinalIgnoreCase) &&
                                !string.Equals(incoming.ProcessDisplay, "DNS Sinkhole Guard", StringComparison.OrdinalIgnoreCase))
                            {
                                ex.ProcessId = incoming.ProcessId;
                                ex.ProcessDisplay = incoming.ProcessDisplay;
                                ex.ProcessPath = incoming.ProcessPath;
                                ex.SignatureBadge = incoming.SignatureBadge;
                            }
                            string baseReason = FirewallEventRecord.StripTrailingHitCountSuffix(
                                !string.IsNullOrEmpty(incoming.Reason) ? incoming.Reason : ex.Reason);
                            ex.Reason = FirewallEventRecord.FormatReasonWithHitCount(baseReason, combinedHits);
                            ex.Action = incoming.Action;
                            ex.IsIgnoredNoise = incoming.IsIgnoredNoise;
                        }
                        else
                        {
                            ex.Reason = FirewallEventRecord.FormatReasonWithHitCount(ex.Reason, combinedHits);
                        }

                        if (node != _recentBlocked.First)
                        {
                            _recentBlocked.Remove(node);
                            _recentBlocked.AddFirst(ex);
                        }
                        return;
                    }
                }
                node = node.Next;
            }

            incoming.Reason = FirewallEventRecord.FormatReasonWithHitCount(incoming.Reason, incoming.HitCount);
            _recentBlocked.AddFirst(incoming);
            while (_recentBlocked.Count > 250)
            {
                _recentBlocked.RemoveLast();
            }
        }

        public bool IsTargetAlreadyBlockedByPolicy(string remoteIp, string domain)
        {
            string cleanIp = (remoteIp ?? "").Trim();
            string cleanDom = (domain ?? "").Trim();
            if (cleanDom == "—") cleanDom = "";
            DateTime nowUtc = DateTime.UtcNow;
            lock (_stateLock)
            {
                if (_policy.IsExplicitlyBlocked("", "", cleanIp, cleanDom, nowUtc))
                {
                    return true;
                }
                if (_policy.IsAllowlisted("", "", cleanIp, cleanDom, nowUtc))
                {
                    return false;
                }
                if (!string.IsNullOrEmpty(cleanDom) && _policy.MatchEffectiveBlockedTld(cleanDom) != null)
                {
                    return true;
                }
                if (!string.IsNullOrEmpty(cleanIp))
                {
                    GeoLookupResult geo = _geoDb.Lookup(cleanIp);
                    if (!geo.IsLocalOrPrivate && _policy.IsCountryBlocked(geo.CountryCode))
                    {
                        return true;
                    }
                }
            }
            return false;
        }

        public static string ClassifyCertShortStatus(bool tlsCapable, TlsCertInspectionReport tlsRes, string badge)
        {
            if (!tlsCapable || tlsRes == null) return "N/A";
            if (tlsRes.IsValid && !tlsRes.IsHighRiskCa) return "OK";
            if (tlsRes.IsHighRiskCa) return "BAD";
            return ClassifyCertFromBadge(badge);
        }

        public static string ClassifyCertFromBadge(string badge)
        {
            if (string.IsNullOrEmpty(badge)) return "N/A";
            if (badge.StartsWith("OK", StringComparison.OrdinalIgnoreCase)) return "OK";
            if (badge.StartsWith("FAIL", StringComparison.OrdinalIgnoreCase) ||
                badge.StartsWith("WARN", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(badge, "BAD", StringComparison.OrdinalIgnoreCase))
            {
                return "BAD";
            }
            return "N/A";
        }

        private static string ExtractIpFromEndpoint(string endpoint)
        {
            if (string.IsNullOrEmpty(endpoint)) return "";
            if (endpoint.StartsWith("["))
            {
                int close = endpoint.IndexOf(']');
                return close > 1 ? endpoint.Substring(1, close - 1) : "";
            }
            int colon = endpoint.LastIndexOf(':');
            return colon > 0 ? endpoint.Substring(0, colon) : endpoint;
        }

        public TelemetrySnapshot GetPreAuthRedactedSnapshot()
        {
            // Build real aggregate posture, counter, and alert metrics so the minimized HUD banner, System Tray shield,
            // and Login-page top status header continue displaying live connection/block counts and threat flashes while locked,
            // while strictly redacting all detailed connection rows, IPs, domains, LAN peer records, and policy rule lists!
            TelemetrySnapshot full = GetSnapshot();
            if (full == null)
            {
                LicenseStatusSnapshotDto licSnap = _licenseManager != null ? _licenseManager.GetStatusSnapshot() : new LicenseStatusSnapshotDto();
                return new TelemetrySnapshot
                {
                    ServerVersion = AppConstants.Version,
                    EngineMode = _wfp.IsKernelActive ? "ENFORCING (SIGN-IN REQUIRED)" : "SIGN-IN REQUIRED",
                    WfpKernelActive = _wfp.IsKernelActive,
                    WfpStatusDetail = "Authentication required to view telemetry and controls.",
                    LicenseStatus = licSnap,
                    ActiveConnections = new List<ConnectionRecord>(),
                    IgnoredConnections = new List<ConnectionRecord>(),
                    RecentBlockedEvents = new List<FirewallEventRecord>(),
                    IgnoredBlockedEvents = new List<FirewallEventRecord>(),
                    ActiveLanPeers = new List<LanPeerRecord>(),
                    NetworkInterfaces = new List<NetworkInterfaceDetailInfo>(),
                    Policy = new SecurityPolicyConfig(),
                    PqcStatus = _pqcVault.GetStatus(),
                    LlmStatus = new LlmStatusSummaryInfo()
                };
            }

            bool isMonitorActive = full.MonitorRemainingSeconds > 0 ||
                (full.Policy != null && full.Policy.IsMonitorOnlyActive(DateTime.UtcNow)) ||
                (!string.IsNullOrEmpty(full.EngineMode) && full.EngineMode.StartsWith("MONITOR", StringComparison.OrdinalIgnoreCase));

            if (_licenseManager == null || _licenseManager.IsLicensed)
            {
                if (full.EmergencyLockdownActive)
                {
                    full.EngineMode = "EMERGENCY LOCKDOWN (SIGN-IN REQUIRED)";
                }
                else if (isMonitorActive)
                {
                    full.EngineMode = "MONITOR-ONLY (SIGN-IN REQUIRED)";
                }
                else
                {
                    full.EngineMode = full.WfpKernelActive ? "ENFORCING (SIGN-IN REQUIRED)" : "TRACKING (SIGN-IN REQUIRED)";
                }
                full.WfpStatusDetail = "Authentication required to view detailed telemetry and controls.";
            }

            full.ActiveLanPeerCount = full.ActiveLanPeers != null ? full.ActiveLanPeers.Count : full.ActiveLanPeerCount;
            full.ConsolidatedBlockedRowCount = full.RecentBlockedEvents != null ? full.RecentBlockedEvents.Count : full.ConsolidatedBlockedRowCount;
            string preserveMonitorUntilIso = full.Policy != null ? full.Policy.MonitorOnlyUntilUtcIso : null;

            // Redact all detailed socket, domain, IP, LAN peer, interface-list, and policy-rule collections prior to login
            full.ActiveConnections = new List<ConnectionRecord>();
            full.IgnoredConnections = new List<ConnectionRecord>();
            full.RecentBlockedEvents = new List<FirewallEventRecord>();
            full.IgnoredBlockedEvents = new List<FirewallEventRecord>();
            full.ActiveLanPeers = new List<LanPeerRecord>();
            full.NetworkInterfaces = new List<NetworkInterfaceDetailInfo>();
            full.Policy = new SecurityPolicyConfig
            {
                MonitorOnlyUntilUtcIso = preserveMonitorUntilIso,
                EmergencyLockdownActive = full.EmergencyLockdownActive,
                EmergencyLockdownSinceUtcIso = full.EmergencyLockdownSinceUtcIso,
                LastAckUtcIso = full.LastAckUtcIso
            };
            full.LlmStatus = new LlmStatusSummaryInfo();
            return full;
        }

        public TelemetrySnapshot GetSnapshot()
        {
            LicenseStatusSnapshotDto licSnap = _licenseManager != null ? _licenseManager.GetStatusSnapshot() : new LicenseStatusSnapshotDto();
            if (_licenseManager != null && !_licenseManager.IsLicensed)
            {
                return new TelemetrySnapshot
                {
                    ServerVersion = AppConstants.Version,
                    EngineMode = licSnap.IsExpired ? "LICENSE EXPIRED" : "LICENSE REQUIRED",
                    WfpKernelActive = false,
                    WfpStatusDetail = licSnap.StatusSummary,
                    LicenseStatus = licSnap,
                    ActiveConnections = new List<ConnectionRecord>(),
                    IgnoredConnections = new List<ConnectionRecord>(),
                    RecentBlockedEvents = new List<FirewallEventRecord>(),
                    IgnoredBlockedEvents = new List<FirewallEventRecord>(),
                    ActiveLanPeers = new List<LanPeerRecord>(),
                    NetworkInterfaces = new List<NetworkInterfaceDetailInfo>(),
                    Policy = new SecurityPolicyConfig(),
                    PqcStatus = _pqcVault.GetStatus(),
                    LlmStatus = new LlmStatusSummaryInfo()
                };
            }

            DateTime nowUtc = DateTime.UtcNow;
            LiveNetworkSummary net = _netInspector.GetLatestSummary();
            List<ConnectionRecord> allConnsForLan;
            lock (_stateLock)
            {
                allConnsForLan = new List<ConnectionRecord>(_latestConnections);
            }
            List<LanPeerRecord> lanPeers = _netInspector.GetActiveLanAndContainerPeers(allConnsForLan);

            lock (_stateLock)
            {
                bool lockdown = _policy.EmergencyLockdownActive;
                bool monitor = !lockdown && _policy.IsMonitorOnlyActive(nowUtc);
                string mode = lockdown
                    ? "EMERGENCY LOCKDOWN"
                    : (monitor
                        ? "MONITOR-ONLY"
                        : (_wfp.IsKernelActive ? "ENFORCING" : "TRACKING"));

                DateTime? lastAckUtc = _policy.GetLastAckUtc();
                List<ConnectionRecord> visibleActive = new List<ConnectionRecord>(_latestConnections.Count);
                List<ConnectionRecord> ignoredActive = new List<ConnectionRecord>();
                int allowedActive = 0;

                for (int i = 0; i < _latestConnections.Count; i++)
                {
                    ConnectionRecord c = _latestConnections[i];
                    if (c == null) continue;
                    bool ignoredNow = _policy.IsIgnored(c.ProcessId, c.ProcessDisplay, c.RemoteIp, c.RemotePort, c.Domain);
                    c.IsIgnoredNoise = ignoredNow;
                    if (ignoredNow)
                    {
                        ignoredActive.Add(c);
                    }
                    else
                    {
                        visibleActive.Add(c);
                        if (!string.Equals(c.Verdict, "BLOCKED", StringComparison.OrdinalIgnoreCase)) allowedActive++;
                    }
                }

                List<FirewallEventRecord> blockedSnap = new List<FirewallEventRecord>(_recentBlocked.Count);
                List<FirewallEventRecord> ignoredBlockedSnap = new List<FirewallEventRecord>();
                int unackedOut = 0;
                int unackedIn = 0;

                foreach (FirewallEventRecord rawEv in _recentBlocked)
                {
                    if (string.IsNullOrEmpty(rawEv.FirewallProfile))
                    {
                        rawEv.FirewallProfile = net.ActiveFirewallProfile;
                        rawEv.InterfaceName = net.ActiveInterfaceName;
                    }
                    if (string.IsNullOrEmpty(rawEv.CertStatus))
                    {
                        rawEv.CertStatus = ClassifyCertFromBadge(rawEv.TlsCertBadge);
                    }
                    bool evExplicitBlock = _policy.IsExplicitlyBlocked(rawEv.ProcessPath, "", rawEv.RemoteIp, rawEv.Domain, nowUtc);
                    bool evAllowedNow = !evExplicitBlock && _policy.IsAllowlisted(rawEv.ProcessPath, "", rawEv.RemoteIp, rawEv.Domain, nowUtc);
                    rawEv.Action = evAllowedNow ? "ALLOWED" : (rawEv.Action == "ALLOWED" ? "BLOCKED" : rawEv.Action);
                    rawEv.ShowBlockButton = evAllowedNow;
                    rawEv.ShowAllowButton = !evAllowedNow;

                    bool isAcked = false;
                    if (lastAckUtc.HasValue && !string.IsNullOrEmpty(rawEv.TimestampUtcIso))
                    {
                        DateTime evUtc;
                        if (DateTime.TryParse(rawEv.TimestampUtcIso, null, System.Globalization.DateTimeStyles.RoundtripKind, out evUtc))
                        {
                            isAcked = evUtc.ToUniversalTime() <= lastAckUtc.Value;
                        }
                    }
                    rawEv.IsAcked = isAcked;

                    bool evIgnored = _policy.IsIgnored(rawEv.ProcessId, rawEv.ProcessDisplay, rawEv.RemoteIp, rawEv.RemotePort, rawEv.Domain);
                    rawEv.IsIgnoredNoise = evIgnored;
                    if (evIgnored)
                    {
                        ignoredBlockedSnap.Add(rawEv.Clone());
                    }
                    else
                    {
                        blockedSnap.Add(rawEv.Clone());
                        if (!isAcked)
                        {
                            if (rawEv.IsOutboundBlock || string.Equals(rawEv.Direction, "OUT", StringComparison.OrdinalIgnoreCase))
                                unackedOut++;
                            else
                                unackedIn++;
                        }
                    }
                }

                List<LanPeerRecord> visibleLanPeers = new List<LanPeerRecord>(lanPeers != null ? lanPeers.Count : 0);
                int ignoredLanCount = 0;
                if (lanPeers != null)
                {
                    for (int li = 0; li < lanPeers.Count; li++)
                    {
                        LanPeerRecord lp = lanPeers[li];
                        if (lp == null) continue;
                        string cleanProcSummary = (lp.ProcessSummary == "—") ? "" : (lp.ProcessSummary ?? "");
                        bool lanIgnored = _policy.IsIgnored(0, cleanProcSummary, lp.PeerIp, 0, "");
                        lp.IsIgnoredNoise = lanIgnored;
                        if (lanIgnored)
                        {
                            ignoredLanCount++;
                            continue;
                        }
                        if (_policy.EmergencyLockdownActive ||
                            _policy.IsExplicitlyBlocked("", cleanProcSummary, lp.PeerIp, "", nowUtc))
                        {
                            lp.Verdict = "BLOCKED";
                        }
                        else
                        {
                            lp.Verdict = "ALLOWED";
                        }
                        visibleLanPeers.Add(lp);
                    }
                }

                string bindSig = (net.ActiveInterfaceIp ?? "") + "|" + (net.VpnDetected ? (net.VpnAdapterName ?? "VPN") : "NOVPN");
                if (_pollTimer != null && !_disposing && !_policy.EmergencyLockdownActive)
                {
                    bool bindChanged = !string.Equals(bindSig, _lastPublicIpLocalBindSignature, StringComparison.OrdinalIgnoreCase);
                    double minsSinceProbe = (nowUtc - _lastPublicIpProbeUtc).TotalMinutes;
                    if ((bindChanged && minsSinceProbe >= 0.15) || minsSinceProbe >= 5.0 || (_cachedPublicIpConsensus == null && minsSinceProbe >= 0.03))
                    {
                        SchedulePublicIpConsensusProbe(bindSig, ClonePolicy(_policy));
                    }
                }

                PublicIpConsensusResult pubSnap = _cachedPublicIpConsensus;

                TelemetrySnapshot snap = new TelemetrySnapshot
                {
                    ServerVersion = AppConstants.Version,
                    EngineMode = mode,
                    EmergencyLockdownActive = _policy.EmergencyLockdownActive,
                    EmergencyLockdownSinceUtcIso = _policy.EmergencyLockdownSinceUtcIso,
                    WfpKernelActive = _wfp.IsKernelActive,
                    WfpStatusDetail = _wfp.StatusDetail,
                    FirewallProfiles = net.FirewallProfilesSummary,
                    ActiveInterfaceName = net.ActiveInterfaceName,
                    ActiveInterfaceDescription = net.ActiveInterfaceDescription,
                    ActiveConnectionType = net.ActiveConnectionType,
                    ActiveInterfaceMac = net.ActiveInterfaceMac,
                    ActiveInterfaceLinkSpeed = net.ActiveInterfaceLinkSpeed,
                    ActiveInterfaceIp = net.ActiveInterfaceIp,
                    ActiveFirewallProfile = net.ActiveFirewallProfile,
                    ActiveProfileFirewallOn = net.ActiveProfileFirewallOn,
                    DataRateRxText = net.RxRateText,
                    DataRateTxText = net.TxRateText,
                    DataSpeedSummary = net.CombinedSpeedText,
                    ActiveInterfaceRxBytes = net.ActiveInterfaceRxBytes,
                    ActiveInterfaceTxBytes = net.ActiveInterfaceTxBytes,
                    ActiveInterfaceTotalBytes = net.ActiveInterfaceTotalBytes,
                    ActiveInterfaceTotalText = net.ActiveInterfaceTotalText,
                    NetworkInterfaces = net.Interfaces != null ? new List<NetworkInterfaceDetailInfo>(net.Interfaces) : new List<NetworkInterfaceDetailInfo>(),
                    SocketEstatsActive = _forensicTransferStore.IsSocketEstatsAvailable,
                    VpnTunnelDetected = net.VpnDetected,
                    VpnAdapterName = net.VpnAdapterName,
                    PublicIp = (_policy.EmergencyLockdownActive) ? "LOCKED" : (pubSnap != null && pubSnap.Ok ? pubSnap.PublicIp : ""),
                    PublicCity = (_policy.EmergencyLockdownActive) ? "" : (pubSnap != null && pubSnap.Ok ? (pubSnap.City ?? "") : ""),
                    PublicRegion = (_policy.EmergencyLockdownActive) ? "" : (pubSnap != null && pubSnap.Ok ? (pubSnap.RegionState ?? "") : ""),
                    PublicRegionCode = (_policy.EmergencyLockdownActive) ? "" : (pubSnap != null && pubSnap.Ok ? (pubSnap.RegionCode ?? "") : ""),
                    PublicCountryCode = (_policy.EmergencyLockdownActive) ? "STOP" : (pubSnap != null && pubSnap.Ok ? pubSnap.CountryCode : ""),
                    PublicCountryName = (_policy.EmergencyLockdownActive) ? "Traffic Stopped" : (pubSnap != null && pubSnap.Ok ? pubSnap.CountryName : ""),
                    PublicProviderOrg = pubSnap != null && pubSnap.Ok ? pubSnap.ProviderOrg : "",
                    PublicIpTrustBadge = (_policy.EmergencyLockdownActive) ? "LOCKED" : (pubSnap != null ? pubSnap.TrustBadge : "RESOLVING"),
                    PublicIpTrustDetail = pubSnap != null ? pubSnap.GateAuditDetail : "Querying multi-provider HTTPS quorum...",
                    GeoIpSupplyChainStatus = _geoDb.SupplyChainGateStatus,
                    GeoIpBuiltUtc = _geoDb.BuiltUtc.ToString("yyyy-MM-dd"),
                    GeoIpCountriesCount = _geoDb.CountriesCount,
                    WfpIpv4RangesInstalled = _wfp.Ipv4RangesInstalled,
                    WfpIpv6RangesInstalled = _wfp.Ipv6RangesInstalled,
                    WfpDynamicDomainIpsBlocked = _wfp.DynamicDomainIpsBlocked,
                    TlsEngineSummary = _tlsVerifier.EngineSummary,
                    TlsVerifiedDomainsCount = _tlsVerifier.CachedCount,
                    MonitorRemainingSeconds = (int)Math.Ceiling(_policy.GetMonitorRemaining(nowUtc).TotalSeconds),
                    ActiveAllowedConnections = allowedActive,
                    ActiveLanPeerCount = visibleLanPeers.Count,
                    ConsolidatedBlockedRowCount = blockedSnap.Count,
                    TotalTrackedSession = _totalTrackedSession,
                    TotalFlaggedNonFvey = _logStore.GetFlaggedNonFveyCount(visibleActive, _policy),
                    TotalBlockedInbound = _totalBlockedInbound,
                    TotalBlockedOutbound = _totalBlockedOutbound,
                    UnackedBlockedInbound = unackedIn,
                    UnackedBlockedOutbound = unackedOut,
                    IgnoredActiveConnectionsCount = ignoredActive.Count + ignoredLanCount,
                    IgnoredBlockedEventsCount = ignoredBlockedSnap.Count,
                    LastAckUtcIso = _policy.LastAckUtcIso,
                    BlockedChina = _blockedChina,
                    BlockedRussia = _blockedRussia,
                    BlockedIran = _blockedIran,
                    BlockedMiddleEast = _blockedMiddleEast,
                    BlockedAsiaPacific = _blockedAsiaPacific,
                    BlockedDomains = _blockedDomains,
                    AllowedSparkline = (int[])_allowedSparkline.Clone(),
                    BlockedSparkline = (int[])_blockedSparkline.Clone(),
                    ActiveConnections = visibleActive,
                    IgnoredConnections = ignoredActive,
                    RecentBlockedEvents = blockedSnap,
                    IgnoredBlockedEvents = ignoredBlockedSnap,
                    ActiveLanPeers = visibleLanPeers,
                    Policy = ClonePolicy(_policy),
                    PqcStatus = _pqcVault.GetStatus(),
                    AboutMeta = BuildAboutSystemMetaUnlocked(_wfp.IsKernelActive, _wfp.Ipv4RangesInstalled + _wfp.Ipv6RangesInstalled),
                    LlmStatus = _llmEngine != null ? _llmEngine.GetStatusSummary() : new LlmStatusSummaryInfo(),
                    LicenseStatus = licSnap
                };
                return snap;
            }
        }

        private AboutSystemMetaInfo BuildAboutSystemMetaUnlocked(bool wfpActive, int totalWfpRanges)
        {
            string logsSize;
            string logsDetail;
            _logStore.GetCompactStorageStats(out logsSize, out logsDetail);

            DateTime installLocal = DateTime.Now;
            try
            {
                string dekPath = Path.Combine(_dataDir, "keys", "vault-dek.pqc.json");
                if (File.Exists(_policyPath))
                {
                    DateTime polCreated = File.GetCreationTime(_policyPath);
                    if (polCreated.Year >= 2020) installLocal = polCreated;
                }
                else if (File.Exists(dekPath))
                {
                    DateTime dekCreated = File.GetCreationTime(dekPath);
                    if (dekCreated.Year >= 2020) installLocal = dekCreated;
                }
            }
            catch { }

            DateTime updateLocal = DateTime.Now;
            try
            {
                string asmPath = typeof(ConnectionTrackerEngine).Assembly.Location;
                if (!string.IsNullOrEmpty(asmPath) && File.Exists(asmPath))
                {
                    updateLocal = File.GetLastWriteTime(asmPath);
                }
            }
            catch { }

            EnsureCachedHostOsStrings();
            string buildLine = string.Format("{0} · {1}",
                _cachedHostBuildBase,
                wfpActive ? ("WFP Active (" + totalWfpRanges.ToString("N0", System.Globalization.CultureInfo.InvariantCulture) + " spans)") : "Monitor Mode");

            return new AboutSystemMetaInfo
            {
                LogsSizeFormatted = logsSize,
                LogsDetailText = logsDetail,
                InstallDateShort = installLocal.ToString("MMM dd, yyyy", System.Globalization.CultureInfo.InvariantCulture),
                InstallDateDetail = installLocal.ToString("yyyy-MM-dd HH:mm", System.Globalization.CultureInfo.InvariantCulture) + " Local",
                LastUpdateShort = updateLocal.ToString("MMM dd, yyyy", System.Globalization.CultureInfo.InvariantCulture),
                LastUpdateDetail = string.Format("v{0} · {1}", AppConstants.Version, updateLocal.ToString("yyyy-MM-dd HH:mm", System.Globalization.CultureInfo.InvariantCulture)),
                HostOsDisplay = _cachedHostOsDisplay,
                HostBuildDetail = buildLine
            };
        }

        private static void EnsureCachedHostOsStrings()
        {
            if (!string.IsNullOrEmpty(_cachedHostOsDisplay) && !string.IsNullOrEmpty(_cachedHostBuildBase)) return;
            string prod = "Windows (x64)";
            string buildNum = Environment.OSVersion.Version.Build.ToString(System.Globalization.CultureInfo.InvariantCulture);
            try
            {
                using (Microsoft.Win32.RegistryKey rk = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion"))
                {
                    if (rk != null)
                    {
                        string regProd = Convert.ToString(rk.GetValue("ProductName")) ?? "";
                        string regBuild = Convert.ToString(rk.GetValue("CurrentBuildNumber")) ?? "";
                        if (!string.IsNullOrEmpty(regBuild)) buildNum = regBuild.Trim();
                        int parsedBuild;
                        if (int.TryParse(buildNum, out parsedBuild) && parsedBuild >= 22000 && regProd.IndexOf("Windows 10", StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            regProd = "Windows 11" + regProd.Substring("Windows 10".Length);
                        }
                        if (!string.IsNullOrEmpty(regProd))
                        {
                            prod = regProd.Trim() + (Environment.Is64BitOperatingSystem ? " (x64)" : " (x86)");
                        }
                    }
                }
            }
            catch { }
            _cachedHostOsDisplay = prod;
            _cachedHostBuildBase = "Build " + buildNum;
        }

        public void UpdatePolicy(Action<SecurityPolicyConfig> mutator)
        {
            if (mutator == null) return;
            SecurityPolicyConfig updated;
            DateTime nowUtc = DateTime.UtcNow;
            lock (_stateLock)
            {
                mutator(_policy);
                _policy.Save(_policyPath);
                _wasMonitorOnly = _policy.IsMonitorOnlyActive(nowUtc);
                ReevaluateCachedConnectionsLocked(nowUtc);
                updated = ClonePolicy(_policy);
            }
            QueueCoalescedPolicySeal("policy:update", true);
            _wfp.QueueApplyPolicy(_geoDb, updated);
            QueueBackgroundPoll();
        }

        private void ReevaluateCachedConnectionsLocked(DateTime nowUtc)
        {
            bool lockdown = _policy.EmergencyLockdownActive;
            bool monitorOnly = !lockdown && _policy.IsMonitorOnlyActive(nowUtc);
            for (int i = 0; i < _latestConnections.Count; i++)
            {
                ConnectionRecord c = _latestConnections[i];
                if (c == null) continue;
                bool isLan = string.Equals(c.CountryCode, "LAN", StringComparison.OrdinalIgnoreCase);
                bool expBlock = _policy.IsExplicitlyBlocked(c.ProcessPath, "", c.RemoteIp, c.Domain, nowUtc);
                bool allow = !expBlock && _policy.IsAllowlisted(c.ProcessPath, "", c.RemoteIp, c.Domain, nowUtc);
                bool geoBlock = !allow && !isLan && _policy.IsCountryBlocked(c.CountryCode);
                string tld = !allow ? _policy.MatchEffectiveBlockedTld(c.Domain) : null;
                bool shouldBlock = lockdown || expBlock || geoBlock || tld != null;

                if (lockdown)
                {
                    c.Verdict = "BLOCKED";
                    c.Reason = "Emergency STOP Sign Lockdown";
                }
                else if (shouldBlock)
                {
                    c.Verdict = (monitorOnly || (!_wfp.IsKernelActive && !expBlock)) ? "MONITOR" : "BLOCKED";
                    if (!expBlock && tld != null)
                    {
                        c.Reason = SecurityPolicyConfig.FormatDomainPolicyReason(tld, false);
                    }
                }
                else if (!isLan && !allow && CountryCatalog.IsMediumThreatNonFveyFlow(c.CountryCode, c.Domain, "ALLOWED"))
                {
                    c.Verdict = "LOGGED";
                }
                else
                {
                    c.Verdict = "ALLOWED";
                }
                bool isBlk = string.Equals(c.Verdict, "BLOCKED", StringComparison.OrdinalIgnoreCase);
                c.ShowBlockButton = !isBlk;
                c.ShowAllowButton = isBlk;
            }
        }

        public string ExportLogsCsv(string customPath)
        {
            List<ConnectionRecord> active;
            List<FirewallEventRecord> blocked;
            lock (_stateLock)
            {
                active = new List<ConnectionRecord>(_latestConnections);
                blocked = new List<FirewallEventRecord>(_recentBlocked);
            }
            return _logStore.ExportSnapshotCsv(active, blocked, customPath);
        }

        private static SecurityPolicyConfig ClonePolicy(SecurityPolicyConfig src)
        {
            SecurityPolicyConfig dst = new SecurityPolicyConfig
            {
                EnforcementEnabled = src.EnforcementEnabled,
                EmergencyLockdownActive = src.EmergencyLockdownActive,
                EmergencyLockdownSinceUtcIso = src.EmergencyLockdownSinceUtcIso,
                MonitorOnlyUntilUtcIso = src.MonitorOnlyUntilUtcIso,
                LastAckUtcIso = src.LastAckUtcIso,
                BlockChina = src.BlockChina,
                BlockRussia = src.BlockRussia,
                BlockIran = src.BlockIran,
                BlockMiddleEast = src.BlockMiddleEast,
                BlockAsiaPacific = src.BlockAsiaPacific,
                BlockDisallowedDomains = src.BlockDisallowedDomains,
                BlockAdDomains = src.BlockAdDomains,
                EnableHighRiskPublicPortTripwire = src.EnableHighRiskPublicPortTripwire,
                SandboxedLlamaExePath = src.SandboxedLlamaExePath
            };
            if (src.HighRiskPublicPortAllowlist != null)
            {
                for (int i = 0; i < src.HighRiskPublicPortAllowlist.Count; i++)
                {
                    dst.HighRiskPublicPortAllowlist.Add(src.HighRiskPublicPortAllowlist[i]);
                }
            }
            if (src.CountryOverrides != null)
            {
                foreach (KeyValuePair<string, bool> kv in src.CountryOverrides)
                {
                    dst.CountryOverrides[kv.Key] = kv.Value;
                }
            }
            if (src.CustomRegions != null)
            {
                for (int i = 0; i < src.CustomRegions.Count; i++)
                {
                    CustomRegionPolicy cr = src.CustomRegions[i];
                    if (cr == null) continue;
                    dst.CustomRegions.Add(new CustomRegionPolicy
                    {
                        Id = cr.Id,
                        Kind = cr.Kind,
                        Code = cr.Code,
                        Name = cr.Name,
                        Enabled = cr.Enabled
                    });
                }
            }
            if (src.Allowlist != null)
            {
                for (int i = 0; i < src.Allowlist.Count; i++)
                {
                    AllowlistEntry e = src.Allowlist[i];
                    dst.Allowlist.Add(new AllowlistEntry
                    {
                        Id = e.Id,
                        Kind = e.Kind,
                        Value = e.Value,
                        Note = e.Note,
                        ExpiresUtcIso = e.ExpiresUtcIso
                    });
                }
            }
            if (src.Blocklist != null)
            {
                for (int i = 0; i < src.Blocklist.Count; i++)
                {
                    AllowlistEntry b = src.Blocklist[i];
                    dst.Blocklist.Add(new AllowlistEntry
                    {
                        Id = b.Id,
                        Kind = b.Kind,
                        Value = b.Value,
                        Note = b.Note,
                        ExpiresUtcIso = b.ExpiresUtcIso
                    });
                }
            }
            if (src.IgnoredRules != null)
            {
                for (int i = 0; i < src.IgnoredRules.Count; i++)
                {
                    IgnoreRuleEntry ir = src.IgnoredRules[i];
                    if (ir == null) continue;
                    dst.IgnoredRules.Add(new IgnoreRuleEntry
                    {
                        Id = ir.Id,
                        Scope = ir.Scope,
                        ProcessName = ir.ProcessName,
                        TargetValue = ir.TargetValue,
                        CreatedLocal = ir.CreatedLocal,
                        Note = ir.Note,
                        SuppressedCount = ir.SuppressedCount
                    });
                }
            }
            return dst;
        }

        public void SetMockProtectedManagementPeerForTests(string remoteIp, bool active)
        {
            if (string.IsNullOrWhiteSpace(remoteIp)) return;
            lock (_stateLock)
            {
                if (active) _mockProtectedManagementIps.Add(remoteIp.Trim());
                else _mockProtectedManagementIps.Remove(remoteIp.Trim());
            }
        }

        public List<string> GetActiveInboundManagementPeerIps()
        {
            HashSet<string> peers = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            List<string> wts = GetActiveWtsRemoteClientIps(DateTime.UtcNow);
            for (int i = 0; i < wts.Count; i++) peers.Add(wts[i]);

            lock (_stateLock)
            {
                foreach (string m in _mockProtectedManagementIps) peers.Add(m);
                for (int i = 0; i < _latestConnections.Count; i++)
                {
                    ConnectionRecord c = _latestConnections[i];
                    if (c == null || string.IsNullOrEmpty(c.RemoteIp)) continue;
                    if (!string.Equals(c.Direction, "IN", StringComparison.OrdinalIgnoreCase)) continue;
                    if (!string.IsNullOrEmpty(c.LocalEndpoint) &&
                        (c.LocalEndpoint.EndsWith(":3389", StringComparison.Ordinal) ||
                         c.LocalEndpoint.EndsWith(":22", StringComparison.Ordinal)))
                    {
                        peers.Add(c.RemoteIp);
                    }
                }
            }
            return new List<string>(peers);
        }

        public bool CheckOperatorBlockAntiLockout(string kind, string normalizedValue, out string errorMessage)
        {
            List<string> hostAndGwIps = _netInspector.GetProtectedLocalAndGatewayIps();
            List<string> mgmtPeerIps = GetActiveInboundManagementPeerIps();
            return NetworkRuleMatcher.CheckAntiLockoutConflict(kind, normalizedValue, hostAndGwIps, mgmtPeerIps, out errorMessage);
        }

        public string AckUnreadAlerts()
        {
            DateTime ackUtc = DateTime.UtcNow;
            string iso;
            lock (_stateLock)
            {
                foreach (FirewallEventRecord ev in _recentBlocked)
                {
                    if (ev == null) continue;
                    if (!string.IsNullOrEmpty(ev.TimestampUtcIso))
                    {
                        DateTime evUtc;
                        if (DateTime.TryParse(ev.TimestampUtcIso, null, System.Globalization.DateTimeStyles.RoundtripKind, out evUtc))
                        {
                            DateTime u = evUtc.ToUniversalTime();
                            if (u > ackUtc) ackUtc = u;
                        }
                    }
                    ev.IsAcked = true;
                }
                iso = ackUtc.ToString("o");
                _policy.LastAckUtcIso = iso;
                _policy.Save(_policyPath);
            }
            QueueCoalescedPolicySeal("alerts:ack", false);
            return iso;
        }

        public bool AddIgnoreNoiseRule(
            int pid,
            string processDisplay,
            string remoteIp,
            int remotePort,
            string domain,
            string requestedScope,
            out string statusMessage)
        {
            IgnoreRuleEntry candidate = SecurityPolicyConfig.BuildIgnoreRuleForRow(pid, processDisplay, remoteIp, remotePort, domain, requestedScope);
            if (candidate == null)
            {
                statusMessage = "Selected row has no target domain or IP endpoint to ignore.";
                return false;
            }

            lock (_stateLock)
            {
                if (_policy.IgnoredRules == null) _policy.IgnoredRules = new List<IgnoreRuleEntry>();
                for (int i = 0; i < _policy.IgnoredRules.Count; i++)
                {
                    IgnoreRuleEntry ex = _policy.IgnoredRules[i];
                    if (ex != null &&
                        string.Equals(ex.Scope, candidate.Scope, StringComparison.OrdinalIgnoreCase) &&
                        string.Equals(ex.ProcessName ?? "*", candidate.ProcessName ?? "*", StringComparison.OrdinalIgnoreCase) &&
                        string.Equals(ex.TargetValue, candidate.TargetValue, StringComparison.OrdinalIgnoreCase))
                    {
                        statusMessage = string.Format("Already ignoring {0} ({1}). Kernel WFP & disk audit logging remain active.", candidate.TargetValue, candidate.Scope);
                        return true;
                    }
                }
                _policy.IgnoredRules.Add(candidate);
                _policy.Save(_policyPath);
            }
            QueueCoalescedPolicySeal("policy:add-ignore", false);

            statusMessage = string.Format("Ignored UI noise [{0}]: {1}{2} (Kernel WFP & disk audit logs remain 100% active).",
                candidate.Scope,
                candidate.ProcessName != "*" ? (candidate.ProcessName + " -> ") : "",
                candidate.TargetValue);
            return true;
        }

        public bool RemoveIgnoreNoiseRule(string id, out string statusMessage)
        {
            int removed = 0;
            lock (_stateLock)
            {
                if (_policy.IgnoredRules != null)
                {
                    removed = _policy.IgnoredRules.RemoveAll(delegate(IgnoreRuleEntry x)
                    {
                        return x != null && (x.Id == id || string.Equals(x.TargetValue, id, StringComparison.OrdinalIgnoreCase));
                    });
                    if (removed > 0) _policy.Save(_policyPath);
                }
            }
            if (removed > 0)
            {
                QueueCoalescedPolicySeal("policy:remove-ignore", false);
            }
            statusMessage = removed > 0
                ? "Restored ignored rule to Live / Blocked views."
                : "Ignore rule not found.";
            return removed > 0;
        }

        private static void ShiftSparkline(int[] arr, int newest)
        {
            Array.Copy(arr, 1, arr, 0, arr.Length - 1);
            arr[arr.Length - 1] = newest;
        }

        private static int NetworkPortToHost(uint rawPort)
        {
            byte[] b = BitConverter.GetBytes(rawPort);
            return (b[0] << 8) | b[1];
        }

        private static string TcpStateLabel(uint state)
        {
            switch (state)
            {
                case 1: return "CLOSED";
                case 2: return "LISTEN";
                case 3: return "SYN_SENT";
                case 4: return "SYN_RCVD";
                case 5: return "ESTABLISHED";
                case 6: return "FIN_WAIT1";
                case 7: return "FIN_WAIT2";
                case 8: return "CLOSE_WAIT";
                case 9: return "CLOSING";
                case 10: return "LAST_ACK";
                case 11: return "TIME_WAIT";
                case 12: return "DELETE_TCB";
                default: return "ACTIVE";
            }
        }

        private static string BuildProviderFallbackHost(string providerOrg, string remoteIp)
        {
            if (string.IsNullOrEmpty(providerOrg) || providerOrg == "Unknown")
                return remoteIp;
            string slug = providerOrg.ToLowerInvariant()
                .Replace(" / ", "-")
                .Replace(" ", "-")
                .Replace(".", "");
            return slug + " [" + remoteIp + "]";
        }

        public TlsCertInspectionReport InspectDomainCertificateNow(string domain, string processName, string providerOrg, string remoteIp, int remotePort)
        {
            SecurityPolicyConfig pol;
            lock (_stateLock)
            {
                pol = ClonePolicy(_policy);
            }
            string hint = (domain ?? "").Contains("[") ? "" : domain;
            TlsCertInspectionReport rep = _tlsVerifier.InspectEndpointNow(hint, processName, providerOrg, remoteIp, remotePort, pol);
            if (rep != null && !string.IsNullOrEmpty(rep.DiscoveredDomain))
            {
                string ipKey = !string.IsNullOrEmpty(rep.RemoteIp) ? rep.RemoteIp : remoteIp;
                IPAddress parsedLearnedIp;
                if (!string.IsNullOrEmpty(ipKey) && IPAddress.TryParse(ipKey, out parsedLearnedIp))
                {
                    _dnsResolver.RecordLearnedDomain(parsedLearnedIp.ToString(), rep.DiscoveredDomain);
                }
            }
            QueueBackgroundPoll();
            return rep;
        }

        public ForensicTransferQueryReport QueryForensicTransfers(string startUtcIso, string endUtcIso, string searchQuery, int maxResults, string interfaceFilter = null)
        {
            LiveNetworkSummary net = _netInspector.GetLatestSummary();
            return _forensicTransferStore.QueryHistory(startUtcIso, endUtcIso, searchQuery, maxResults, net, interfaceFilter);
        }

        public bool SetEmergencyLockdown(bool engageLockdown, bool applyOsFirewallRules, out bool needsElevation, out string statusMessage)
        {
            DateTime nowUtc = DateTime.UtcNow;
            SecurityPolicyConfig updated;
            lock (_stateLock)
            {
                _policy.EmergencyLockdownActive = engageLockdown;
                _policy.EmergencyLockdownSinceUtcIso = engageLockdown ? nowUtc.ToString("o") : null;
                if (engageLockdown)
                {
                    _policy.MonitorOnlyUntilUtcIso = null;
                    _policy.EnforcementEnabled = true;
                }
                _policy.Save(_policyPath);
                ReevaluateCachedConnectionsLocked(nowUtc);
                updated = ClonePolicy(_policy);
            }

            QueueCoalescedPolicySeal(engageLockdown ? "policy:emergency-lockdown-on" : "policy:emergency-lockdown-off", true);
            _wfp.ApplyEmergencyLockdownTransition(_geoDb, updated);
            _logStore.AppendAppLog(
                engageLockdown ? "emergency-lockdown-on" : "emergency-lockdown-off",
                engageLockdown
                    ? "EMERGENCY NETWORK LOCKDOWN ENGAGED — blocking all external & LAN firewall traffic."
                    : "Emergency Network Lockdown released — normal firewall policy restored.");

            needsElevation = false;
            if (!applyOsFirewallRules)
            {
                statusMessage = engageLockdown
                    ? "EMERGENCY NETWORK LOCKDOWN ACTIVE — All WFP network traffic blocked."
                    : "Emergency Lockdown released — normal firewall policy restored.";
                QueueBackgroundPoll();
                return true;
            }

            int closedCount;
            bool fwOk = WfpFirewallManager.TrySetWindowsFirewallEmergencyLockdown(
                engageLockdown,
                out needsElevation,
                out closedCount,
                out statusMessage);
            QueueBackgroundPoll();
            return fwOk;
        }

        public bool SetConnectionFirewallRule(
            string remoteIp,
            string domain,
            string processDisplay,
            bool blockConnection,
            out bool needsElevation,
            out string statusMessage)
        {
            needsElevation = false;
            string cleanIp = (remoteIp ?? "").Trim();
            if (string.IsNullOrEmpty(cleanIp))
            {
                statusMessage = "Connection has no remote IP address.";
                return false;
            }

            IPAddress parsedIp;
            if (!IPAddress.TryParse(cleanIp, out parsedIp))
            {
                statusMessage = "Cannot modify firewall rule for invalid or loopback address: " + cleanIp;
                return false;
            }
            parsedIp = GeoIpDatabase.UnwrapIpv4Mapped(parsedIp);
            if (IPAddress.IsLoopback(parsedIp))
            {
                statusMessage = "Cannot modify firewall rule for invalid or loopback address: " + cleanIp;
                return false;
            }
            cleanIp = parsedIp.ToString();
            if (blockConnection)
            {
                string lockoutErr;
                if (CheckOperatorBlockAntiLockout("Ip", cleanIp, out lockoutErr))
                {
                    statusMessage = lockoutErr;
                    return false;
                }
            }
            string cleanDomain = (domain ?? "").Trim();
            if (cleanDomain == "—" || cleanDomain.Contains("[") || cleanDomain == "local-lan.internal")
                cleanDomain = "";

            SecurityPolicyConfig updated;
            lock (_stateLock)
            {
                _policy.Allowlist.RemoveAll(delegate(AllowlistEntry x)
                {
                    return x != null && string.Equals(x.Kind, "Ip", StringComparison.OrdinalIgnoreCase) &&
                           string.Equals((x.Value ?? "").Trim(), cleanIp, StringComparison.OrdinalIgnoreCase);
                });
                _policy.Blocklist.RemoveAll(delegate(AllowlistEntry x)
                {
                    return x != null && string.Equals(x.Kind, "Ip", StringComparison.OrdinalIgnoreCase) &&
                           string.Equals((x.Value ?? "").Trim(), cleanIp, StringComparison.OrdinalIgnoreCase);
                });

                if (!string.IsNullOrEmpty(cleanDomain))
                {
                    if (blockConnection)
                    {
                        _policy.Allowlist.RemoveAll(delegate(AllowlistEntry x)
                        {
                            return x != null && string.Equals(x.Kind, "Domain", StringComparison.OrdinalIgnoreCase) &&
                                   string.Equals((x.Value ?? "").Trim(), cleanDomain, StringComparison.OrdinalIgnoreCase);
                        });
                    }
                    else
                    {
                        _policy.Blocklist.RemoveAll(delegate(AllowlistEntry x)
                        {
                            return x != null && string.Equals(x.Kind, "Domain", StringComparison.OrdinalIgnoreCase) &&
                                   string.Equals((x.Value ?? "").Trim(), cleanDomain, StringComparison.OrdinalIgnoreCase);
                        });
                        if (CountryCatalog.MatchBlockedTld(cleanDomain) != null ||
                            CountryCatalog.MatchBlockedAdDomain(cleanDomain) != null)
                        {
                            _policy.Allowlist.Add(new AllowlistEntry
                            {
                                Id = Guid.NewGuid().ToString("N").Substring(0, 8),
                                Kind = "Domain",
                                Value = cleanDomain,
                                Note = "Allowed via Connection Firewall button"
                            });
                        }
                    }
                }

                AllowlistEntry ruleEntry = new AllowlistEntry
                {
                    Id = Guid.NewGuid().ToString("N").Substring(0, 8),
                    Kind = "Ip",
                    Value = cleanIp,
                    Note = string.Format("{0} via Firewall button{1}",
                        blockConnection ? "Blocked" : "Allowed",
                        !string.IsNullOrEmpty(cleanDomain) ? (" (" + cleanDomain + ")") : "")
                };

                if (blockConnection)
                    _policy.Blocklist.Add(ruleEntry);
                else
                    _policy.Allowlist.Add(ruleEntry);

                _policy.Save(_policyPath);
                ReevaluateCachedConnectionsLocked(DateTime.UtcNow);
                updated = ClonePolicy(_policy);
            }

            QueueCoalescedPolicySeal(blockConnection ? "firewall:block-ip" : "firewall:allow-ip", true);
            // 1. Queue kernel WFP dynamic sublayer update asynchronously (never blocks caller!)
            _wfp.QueueApplyPolicy(_geoDb, updated);

            // 2. Sync Inbound + Outbound rule directly into Windows Defender Firewall + terminate active TCP sockets on Block
            bool fwSynced = WfpFirewallManager.TrySyncWindowsFirewallRule(
                cleanIp,
                blockConnection,
                cleanDomain,
                processDisplay,
                out needsElevation,
                out statusMessage);

            if (blockConnection)
            {
                GeoLookupResult geo = _geoDb.Lookup(parsedIp);
                ProcessIdentity proc = new ProcessIdentity
                {
                    Pid = 0,
                    Name = processDisplay ?? "Connection",
                    DisplayName = !string.IsNullOrEmpty(processDisplay) ? processDisplay : "Operator Rule",
                    FullPath = "",
                    SignatureBadge = "Rule"
                };
                RecordBlockEvent("OUT", "TCP", "LocalHost", FormatEndpoint(cleanIp, "443"), cleanIp, 443, cleanDomain, geo, proc, "BLOCKED", "Operator Firewall Block (" + cleanIp + ")", false);
            }

            QueueBackgroundPoll();
            if (!fwSynced && _wfp.IsKernelActive)
            {
                needsElevation = false;
                statusMessage = string.Format("Kernel WFP {0} {1}{2}.",
                    blockConnection ? "BLOCKED" : "ALLOWED",
                    cleanIp,
                    !string.IsNullOrEmpty(cleanDomain) ? (" [" + cleanDomain + "]") : "");
                return true;
            }
            return fwSynced;
        }

        public bool AddQuickBlockRule(
            string rawTarget,
            int minutes,
            out bool needsElevation,
            out string statusMessage)
        {
            needsElevation = false;
            string kind;
            string cleanVal;
            if (!NetworkRuleMatcher.ClassifyQuickBlockInput(rawTarget, out kind, out cleanVal, out statusMessage))
            {
                return false;
            }

            string lockoutErr;
            if (CheckOperatorBlockAntiLockout(kind, cleanVal, out lockoutErr))
            {
                statusMessage = lockoutErr;
                return false;
            }

            string expIso = minutes > 0 ? DateTime.UtcNow.AddMinutes(minutes).ToString("o") : null;
            SecurityPolicyConfig updated;
            lock (_stateLock)
            {
                _policy.Allowlist.RemoveAll(delegate(AllowlistEntry x)
                {
                    return x != null && string.Equals(x.Kind, kind, StringComparison.OrdinalIgnoreCase) &&
                           string.Equals((x.Value ?? "").Trim(), cleanVal, StringComparison.OrdinalIgnoreCase);
                });
                _policy.Blocklist.RemoveAll(delegate(AllowlistEntry x)
                {
                    return x != null && string.Equals(x.Kind, kind, StringComparison.OrdinalIgnoreCase) &&
                           string.Equals((x.Value ?? "").Trim(), cleanVal, StringComparison.OrdinalIgnoreCase);
                });

                _policy.Blocklist.Add(new AllowlistEntry
                {
                    Id = Guid.NewGuid().ToString("N").Substring(0, 8),
                    Kind = kind,
                    Value = cleanVal,
                    Note = "Quick Block (" + kind + ")",
                    ExpiresUtcIso = expIso
                });
                _policy.Save(_policyPath);
                ReevaluateCachedConnectionsLocked(DateTime.UtcNow);
                updated = ClonePolicy(_policy);
            }

            QueueCoalescedPolicySeal("firewall:quick-block:" + kind, true);
            _wfp.QueueApplyPolicy(_geoDb, updated);

            if (string.Equals(kind, "Domain", StringComparison.OrdinalIgnoreCase))
            {
                List<string> resolvedIps = _dnsResolver.FindKnownIpsMatchingDomain(cleanVal);
                int closedDom = 0;
                for (int i = 0; i < resolvedIps.Count; i++)
                {
                    _wfp.RegisterDynamicBlockedDomainIp(resolvedIps[i], cleanVal, updated);
                    IPAddress dip;
                    if (IPAddress.TryParse(resolvedIps[i], out dip))
                    {
                        closedDom += WfpFirewallManager.TerminateEstablishedTcpSocketsToIp(dip);
                    }
                }
                string sampleDomIp = resolvedIps.Count > 0 ? resolvedIps[0] : "0.0.0.0";
                GeoLookupResult domGeo = resolvedIps.Count > 0 ? _geoDb.Lookup(sampleDomIp) : new GeoLookupResult { CountryCode = "--", CountryName = "Domain Rule", Group = RegionGroup.RestOfWorld };
                ProcessIdentity domRuleProc = new ProcessIdentity { Pid = 0, Name = "QuickBlock", DisplayName = "Operator Quick Block", FullPath = "", SignatureBadge = "Rule" };
                RecordBlockEvent("OUT", "DNS/TCP", "LocalHost", cleanVal, sampleDomIp, 443, cleanVal, domGeo, domRuleProc, "BLOCKED", "Quick Block Domain (" + cleanVal + ")", true);
                QueueBackgroundPoll();
                statusMessage = string.Format("Blocked Domain {0} ({1} cached IP(s) sinkholed, {2} active socket(s) closed).", cleanVal, resolvedIps.Count, closedDom);
                return true;
            }

            bool fwSynced = WfpFirewallManager.TrySyncWindowsFirewallRule(
                cleanVal,
                true,
                "",
                "QuickBlock",
                out needsElevation,
                out statusMessage);

            // Extract representative IP from single IP / CIDR / Range so GeoIP & Blocked tab display the new rule immediately
            string repIp = cleanVal;
            if (repIp.Contains("/")) repIp = repIp.Substring(0, repIp.IndexOf('/'));
            else if (repIp.Contains("-")) repIp = repIp.Substring(0, repIp.IndexOf('-'));
            GeoLookupResult qbGeo = _geoDb.Lookup(repIp);
            ProcessIdentity qbProc = new ProcessIdentity { Pid = 0, Name = "QuickBlock", DisplayName = "Operator Quick Block", FullPath = "", SignatureBadge = "Rule" };
            RecordBlockEvent("OUT", "IP/TCP", "LocalHost", cleanVal, cleanVal, 0, "—", qbGeo, qbProc, "BLOCKED", string.Format("Quick Block {0} ({1})", kind, cleanVal), false);

            QueueBackgroundPoll();
            if (!fwSynced && _wfp.IsKernelActive)
            {
                needsElevation = false;
                statusMessage = string.Format("Kernel WFP BLOCKED {0} ({1}).", cleanVal, kind);
                return true;
            }
            return fwSynced;
        }

        public bool PauseBlockFor15Minutes(
            string remoteIp,
            string domain,
            string processDisplay,
            out bool needsElevation,
            out string statusMessage)
        {
            needsElevation = false;
            string cleanIp = (remoteIp ?? "").Trim();
            string cleanDom = (domain ?? "").Trim();
            if (cleanDom == "—" || cleanDom.Contains("[") || cleanDom == "local-lan.internal")
                cleanDom = "";

            if (string.IsNullOrEmpty(cleanIp) && string.IsNullOrEmpty(cleanDom))
            {
                statusMessage = "Selected blocked event has no valid IP or domain.";
                return false;
            }

            string expIso = DateTime.UtcNow.AddMinutes(15).ToString("o");
            SecurityPolicyConfig updated;
            lock (_stateLock)
            {
                if (!string.IsNullOrEmpty(cleanIp))
                {
                    _policy.Blocklist.RemoveAll(delegate(AllowlistEntry x)
                    {
                        return x != null && string.Equals(x.Kind, "Ip", StringComparison.OrdinalIgnoreCase) &&
                               string.Equals((x.Value ?? "").Trim(), cleanIp, StringComparison.OrdinalIgnoreCase);
                    });
                    _policy.Allowlist.RemoveAll(delegate(AllowlistEntry x)
                    {
                        return x != null && string.Equals(x.Kind, "Ip", StringComparison.OrdinalIgnoreCase) &&
                               string.Equals((x.Value ?? "").Trim(), cleanIp, StringComparison.OrdinalIgnoreCase);
                    });
                    _policy.Allowlist.Add(new AllowlistEntry
                    {
                        Id = Guid.NewGuid().ToString("N").Substring(0, 8),
                        Kind = "Ip",
                        Value = cleanIp,
                        Note = "Paused Block 15m" + (!string.IsNullOrEmpty(cleanDom) ? (" (" + cleanDom + ")") : ""),
                        ExpiresUtcIso = expIso
                    });
                }

                if (!string.IsNullOrEmpty(cleanDom))
                {
                    _policy.Blocklist.RemoveAll(delegate(AllowlistEntry x)
                    {
                        return x != null && string.Equals(x.Kind, "Domain", StringComparison.OrdinalIgnoreCase) &&
                               string.Equals((x.Value ?? "").Trim(), cleanDom, StringComparison.OrdinalIgnoreCase);
                    });
                    _policy.Allowlist.RemoveAll(delegate(AllowlistEntry x)
                    {
                        return x != null && string.Equals(x.Kind, "Domain", StringComparison.OrdinalIgnoreCase) &&
                               string.Equals((x.Value ?? "").Trim(), cleanDom, StringComparison.OrdinalIgnoreCase);
                    });
                    _policy.Allowlist.Add(new AllowlistEntry
                    {
                        Id = Guid.NewGuid().ToString("N").Substring(0, 8),
                        Kind = "Domain",
                        Value = cleanDom,
                        Note = "Paused Block 15m",
                        ExpiresUtcIso = expIso
                    });
                }

                _policy.Save(_policyPath);
                ReevaluateCachedConnectionsLocked(DateTime.UtcNow);
                updated = ClonePolicy(_policy);
            }

            QueueCoalescedPolicySeal("firewall:pause-15m", false);
            _wfp.QueueApplyPolicy(_geoDb, updated);
            if (!string.IsNullOrEmpty(cleanIp))
            {
                WfpFirewallManager.TryRemoveWindowsFirewallRuleForIp(cleanIp, out needsElevation);
            }
            QueueBackgroundPoll();
            statusMessage = string.Format("Paused block for 15 minutes: {0}{1}",
                !string.IsNullOrEmpty(cleanIp) ? cleanIp : cleanDom,
                (!string.IsNullOrEmpty(cleanIp) && !string.IsNullOrEmpty(cleanDom)) ? (" [" + cleanDom + "]") : "");
            return true;
        }

        public void ClearAllLogs()
        {
            lock (_stateLock)
            {
                _recentBlocked.Clear();
                _recentBlockDedup.Clear();
                _seenSessions.Clear();
            }
            _logStore.ClearAllLogs();
            _pqcVault.RecordAuditCheckpoint("admin:clear-logs", "Operator cleared connection & blocked event logs", true);
        }

        public List<ConnectionRecord> SearchConnections(string processFilter, DateTime? startLocal, DateTime? endLocal, string verdictFilter, int maxResults)
        {
            return SearchConnections(new LogSearchCriteria
            {
                ProcessOrQuery = processFilter,
                StartLocalInclusive = startLocal,
                EndLocalInclusive = endLocal,
                VerdictFilter = verdictFilter,
                MaxResults = maxResults
            });
        }

        public List<ConnectionRecord> SearchConnections(LogSearchCriteria criteria)
        {
            List<ConnectionRecord> liveSnap;
            SecurityPolicyConfig polSnap;
            lock (_stateLock)
            {
                liveSnap = new List<ConnectionRecord>(_latestConnections);
                polSnap = ClonePolicy(_policy);
            }
            return _logStore.SearchConnectionHistory(liveSnap, polSnap, criteria);
        }

        private List<ConnectionRecord> GetLiveConnectionsCopy()
        {
            lock (_stateLock)
            {
                return new List<ConnectionRecord>(_latestConnections);
            }
        }

        public AccessTopologyReport GetAccessTopology(string windowPreset, string startLocal, string endLocal, bool forceSyncNow)
        {
            if (forceSyncNow && _accessEngine != null)
            {
                try { _accessEngine.RunIncrementalEventLogIngestOnce(); } catch { }
            }
            return _accessEngine.QueryTopology(windowPreset, startLocal, endLocal);
        }

        public SoftwareLogsOverviewReport GetSoftwareLogsOverview(string streamFileName, int maxLines)
        {
            SoftwareLogsOverviewReport rep = _logStore.GetSoftwareLogsReport(streamFileName, maxLines);
            if (rep != null)
            {
                if (_pqcVault != null)
                {
                    rep.PqcCheckpointStream = _pqcVault.GetCheckpointStreamInfo();
                }
                if (_pqcLogForwarder != null)
                {
                    rep.RemoteStatus = _pqcLogForwarder.GetStatusSnapshot();
                }
            }
            return rep;
        }

        public SoftwareLogsOverviewReport SaveSoftwareLogPolicy(SoftwareLogPolicyConfig nextPolicy, string selectedStreamFile)
        {
            string err;
            SoftwareLogsOverviewReport rep;
            TrySaveSoftwareLogPolicyValidated(nextPolicy, selectedStreamFile, out rep, out err);
            return rep;
        }

        public bool TrySaveSoftwareLogPolicyValidated(
            SoftwareLogPolicyConfig nextPolicy,
            string selectedStreamFile,
            out SoftwareLogsOverviewReport report,
            out string statusMessage)
        {
            if (nextPolicy == null) nextPolicy = new SoftwareLogPolicyConfig();
            SoftwareLogPolicyConfig candidate = nextPolicy.Clone();

            if (_pqcLogForwarder != null)
            {
                string valErr;
                if (!_pqcLogForwarder.ValidateAndApplyPolicy(candidate, _isTempTestEngine, out valErr))
                {
                    statusMessage = valErr;
                    report = GetSoftwareLogsOverview(selectedStreamFile, 300);
                    return false;
                }
            }
            else if (candidate.LocalArchiveEnabled)
            {
                string canonicalDir;
                string dirErr;
                if (!InputSecurityGuard.TryValidateSafeLocalArchiveDirectory(candidate.LocalArchiveDirectory, out canonicalDir, out dirErr))
                {
                    statusMessage = dirErr;
                    report = GetSoftwareLogsOverview(selectedStreamFile, 300);
                    return false;
                }
                candidate.LocalArchiveDirectory = canonicalDir;
            }

            if (candidate.LocalArchiveEnabled && !string.IsNullOrEmpty(candidate.LocalArchiveDirectory))
            {
                string canonicalDir2;
                string dirErr2;
                if (InputSecurityGuard.TryValidateSafeLocalArchiveDirectory(candidate.LocalArchiveDirectory, out canonicalDir2, out dirErr2))
                {
                    candidate.LocalArchiveDirectory = canonicalDir2;
                    try
                    {
                        if (!Directory.Exists(canonicalDir2)) Directory.CreateDirectory(canonicalDir2);
                    }
                    catch (Exception ex)
                    {
                        statusMessage = "Unable to create local archive directory: " + ex.Message;
                        report = GetSoftwareLogsOverview(selectedStreamFile, 300);
                        return false;
                    }
                }
            }

            _logStore.UpdateLogPolicy(candidate);
            if (_pqcVault != null)
            {
                _pqcVault.ConfigureCheckpointRotationPolicy(
                    candidate,
                    _pqcLogForwarder != null ? (Action<string, string>)_pqcLogForwarder.EnqueueRotatedArchive : null);
            }

            try
            {
                string logPolPath = Path.Combine(_dataDir, "log-policy.json");
                if (File.Exists(logPolPath))
                {
                    _pqcVault.SealArtifactAndRecordCheckpoint("log-policy.json", File.ReadAllText(logPolPath), "admin:save-log-policy", true);
                }
            }
            catch { }

            report = GetSoftwareLogsOverview(selectedStreamFile, 300);
            statusMessage = string.Format(
                "Saved Logging & PQC Archiving Policy ({0} MB max · {1}d retention · {2} archives · Local Archive: {3} · Remote PQC+PFS: {4}).",
                candidate.MaxSizeMb,
                candidate.RetentionDays,
                candidate.MaxRotations,
                candidate.LocalArchiveEnabled ? "ON" : "OFF",
                (candidate.RemoteLoggingEnabled || candidate.RemoteArchiveEnabled) ? "ON" : "OFF");
            return true;
        }

        public SoftwareLogsOverviewReport RotateSoftwareLogsNow(string selectedStreamFile, out string summaryMessage)
        {
            string logSum = _logStore.RotateAndPruneNow(true);
            SoftwareLogPolicyConfig pol = _logStore.GetLogPolicySnapshot();
            string ckptSum = "";
            if (_pqcVault != null && pol != null && pol.RotatePqcCheckpoints)
            {
                string cs;
                if (_pqcVault.RotateAndPruneCheckpoints(true, out cs) && !string.IsNullOrEmpty(cs))
                {
                    ckptSum = " " + cs;
                }
            }
            summaryMessage = logSum + ckptSum;
            _pqcVault.RecordAuditCheckpoint("admin:rotate-logs", summaryMessage, false);
            return GetSoftwareLogsOverview(selectedStreamFile, 300);
        }

        public void StartServiceTrayWatchdog(string serviceBinDir)
        {
            if (_disposing || _trayWatchdog != null) return;
            _trayWatchdog = new UserSessionTrayWatchdog(serviceBinDir, _logStore);
            _trayWatchdog.Start();
        }

        public void SetTrayWatchdogAdminPaused(int sessionId, bool paused, int exitingPid)
        {
            if (_trayWatchdog != null)
            {
                _trayWatchdog.SetSessionAdminPaused(sessionId, paused, exitingPid);
            }
        }

        private void SyncTripwirePolicyFromCommsConfigLocked(CommsAndAlertsConfig cfg)
        {
            if (cfg == null || _policy == null) return;
            _policy.EnableHighRiskPublicPortTripwire = cfg.EnablePublicPortTripwire;
            _policy.HighRiskPublicPortAllowlist = cfg.ParsePublicPortAllowlistEntries();
        }

        public void RegisterSandboxedLlamaExeForWfpAirGap(string exePath)
        {
            if (string.IsNullOrWhiteSpace(exePath)) return;
            SecurityPolicyConfig snap;
            lock (_stateLock)
            {
                if (string.Equals(_policy.SandboxedLlamaExePath, exePath, StringComparison.OrdinalIgnoreCase))
                {
                    return;
                }
                _policy.SandboxedLlamaExePath = exePath;
                snap = ClonePolicy(_policy);
            }
            _wfp.QueueApplyPolicy(_geoDb, snap);
        }

        public CommsAndAlertsStatusSummary GetCommsAndAlertsStatus()
        {
            LlmSettingsConfig llmCfg = _llmEngine != null ? _llmEngine.GetOverviewReport().Settings : null;
            GgufModelRuntimeStatus embStatus = (_llmEngine != null && _llmEngine.EmbeddedRuntime != null)
                ? _llmEngine.EmbeddedRuntime.GetRuntimeStatus(llmCfg)
                : new GgufModelRuntimeStatus();
            OfficialGgufProvisionStatus provStatus = (_llmEngine != null && _llmEngine.ModelProvisioner != null)
                ? _llmEngine.ModelProvisioner.GetStatus(false)
                : new OfficialGgufProvisionStatus();
            LogicGateSweepReport gateRep = (_llmEngine != null && _llmEngine.LogicGates != null)
                ? _llmEngine.LogicGates.GetLatestReport()
                : new LogicGateSweepReport();
            HostPowerAndLockSnapshot hostPwr = _powerAndLockMonitor != null
                ? (_powerAndLockMonitor.GetLatestSnapshot() ?? HostPowerAndLockMonitor.QueryLiveHostState())
                : HostPowerAndLockMonitor.QueryLiveHostState();
            WebcamWatchStatusInfo camWatch = (_discordBot != null && _discordBot.WebcamWatch != null)
                ? _discordBot.WebcamWatch.GetStatus()
                : new WebcamWatchStatusInfo();

            return new CommsAndAlertsStatusSummary
            {
                Config = _emergencyAlerts != null ? _emergencyAlerts.GetSafeClientConfig() : new CommsAndAlertsConfig(),
                DiscordBotState = _discordBot != null ? _discordBot.State : "DISABLED",
                DiscordBotDetail = _discordBot != null ? _discordBot.Detail : "Unavailable",
                DiscordMessagesHandled = _discordBot != null ? _discordBot.MessagesHandled : 0,
                EmergencyAlertsSent = _emergencyAlerts != null ? _emergencyAlerts.EmergencyAlertsSentCount : 0,
                TripwireBlocksCount = _emergencyAlerts != null ? _emergencyAlerts.TripwireBlocksCount : 0,
                LastAlertSummary = _emergencyAlerts != null ? _emergencyAlerts.LastAlertSummary : "",
                HostScreenPowerSummary = hostPwr != null ? hostPwr.FormatCompactStatusLine() : "Screen: UNKNOWN · Power: UNKNOWN",
                WebcamWatchActive = camWatch != null && camWatch.IsActive,
                WebcamWatchSummary = camWatch != null ? camWatch.FormatSummaryLine() : "Idle",
                TelemetryStatus = _telemetryIngestor != null ? _telemetryIngestor.GetStatus() : new WindowsTelemetryIngestionStatus(),
                EmbeddedLlmStatus = embStatus,
                OfficialModelStatus = provStatus,
                LogicGateReport = gateRep
            };
        }

        public bool ControlWebcamWatch(bool start, int intervalSeconds, int durationMinutes, out string statusMessage)
        {
            if (_discordBot == null || _discordBot.WebcamWatch == null)
            {
                statusMessage = "Timed Webcam Watch controller unavailable.";
                return false;
            }
            if (!start)
            {
                return _discordBot.WebcamWatch.StopWatch(true, out statusMessage);
            }
            return _discordBot.WebcamWatch.StartWatch(intervalSeconds, durationMinutes, true, out statusMessage);
        }

        public bool SaveCommsAndAlertsConfig(CommsAndAlertsConfig incoming, out string statusMessage)
        {
            if (_emergencyAlerts == null)
            {
                statusMessage = "Emergency Alert Dispatcher unavailable.";
                return false;
            }
            bool ok = _emergencyAlerts.SaveConfig(incoming, out statusMessage);
            SecurityPolicyConfig updatedPol;
            lock (_stateLock)
            {
                SyncTripwirePolicyFromCommsConfigLocked(_emergencyAlerts.GetSafeClientConfig());
                try { _policy.Save(_policyPath); } catch { }
                ReevaluateCachedConnectionsLocked(DateTime.UtcNow);
                updatedPol = ClonePolicy(_policy);
            }
            QueueCoalescedPolicySeal("comms:update-tripwire", false);
            _wfp.QueueApplyPolicy(_geoDb, updatedPol);
            if (_discordBot != null)
            {
                _discordBot.SyncTimerState();
                if (_discordBot.WebcamWatch != null)
                {
                    CommsAndAlertsConfig safeNow = _emergencyAlerts.GetSafeClientConfig();
                    if (!safeNow.EnableDiscordWebcamCapture || !safeNow.EnableDiscordBot)
                    {
                        string stopNote;
                        _discordBot.WebcamWatch.StopWatch(false, out stopNote);
                    }
                }
            }
            return ok;
        }

        public WarmachineBannerTelemetrySnapshot GetWarmachineBannerTelemetry(
            string powerRangeKey,
            long zoomStartTs,
            long zoomEndTs,
            int customPsuWatts,
            bool ensureInventorySyncForDetails)
        {
            LlmBannerEngineStatusDto engDto = null;
            LlmBannerContextStatusDto ctxDto = null;
            if (_llmEngine != null)
            {
                _llmEngine.BuildBannerEngineAndContextStatus(out engDto, out ctxDto);
            }
            if (_hardwareTelemetry == null)
            {
                return new WarmachineBannerTelemetrySnapshot
                {
                    Engine = engDto ?? new LlmBannerEngineStatusDto(),
                    Context = ctxDto ?? new LlmBannerContextStatusDto()
                };
            }
            return _hardwareTelemetry.CollectSnapshot(
                engDto,
                ctxDto,
                powerRangeKey,
                zoomStartTs,
                zoomEndTs,
                customPsuWatts,
                ensureInventorySyncForDetails);
        }

        public void Dispose()
        {
            _disposing = true;
            if (_powerAndLockMonitor != null)
            {
                try { _powerAndLockMonitor.Dispose(); } catch { }
            }
            if (_discordBot != null)
            {
                try { _discordBot.Dispose(); } catch { }
            }
            if (_threatVault != null)
            {
                try { _threatVault.Dispose(); } catch { }
            }
            if (_telemetryIngestor != null)
            {
                try { _telemetryIngestor.Dispose(); } catch { }
            }
            if (_trayWatchdog != null)
            {
                try { _trayWatchdog.Dispose(); } catch { }
                _trayWatchdog = null;
            }
            if (_pollTimer != null)
            {
                _pollTimer.Dispose();
                _pollTimer = null;
            }
            try { FlushPendingPolicySeals(); } catch { }
            if (_wfpDropWatcher != null)
            {
                try { _wfpDropWatcher.Enabled = false; _wfpDropWatcher.Dispose(); } catch { }
                _wfpDropWatcher = null;
            }
            if (_llmEngine != null)
            {
                try { _llmEngine.Dispose(); } catch { }
            }
            if (_accessEngine != null)
            {
                _accessEngine.Dispose();
            }
            if (_pqcLogForwarder != null)
            {
                try { _pqcLogForwarder.Dispose(); } catch { }
            }
            if (_logStore != null)
            {
                _logStore.Dispose();
            }
            _tlsVerifier.Dispose();
            _wfp.Dispose();
        }
    }
}
