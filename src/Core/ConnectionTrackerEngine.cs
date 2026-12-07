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

        private readonly string _policyPath;
        private readonly GeoIpDatabase _geoDb;
        private readonly ProcessInspector _procInspector;
        private readonly DnsCacheResolver _dnsResolver;
        private readonly TlsCertificateVerifier _tlsVerifier;
        private readonly WfpFirewallManager _wfp;
        private readonly NetworkProfileInspector _netInspector;
        private readonly EventLogStore _logStore;

        private readonly object _stateLock = new object();
        private SecurityPolicyConfig _policy;
        private List<ConnectionRecord> _latestConnections = new List<ConnectionRecord>();
        private readonly LinkedList<FirewallEventRecord> _recentBlocked = new LinkedList<FirewallEventRecord>();
        private readonly HashSet<string> _seenSessions = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, DateTime> _sessionFirstSeenUtc = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, DateTime> _recentBlockDedup = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);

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

        public EventLogStore LogStore { get { return _logStore; } }
        public GeoIpDatabase GeoDb { get { return _geoDb; } }
        public TlsCertificateVerifier TlsVerifier { get { return _tlsVerifier; } }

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
            string dataDir = Path.Combine(baseDir, "data");
            string logDir = Path.Combine(baseDir, "logs");
            if (!Directory.Exists(dataDir)) { try { Directory.CreateDirectory(dataDir); } catch { } }
            AdminPrivilegeGuard.EnforceReadOnlyForStandardUsers(dataDir);
            AdminPrivilegeGuard.EnforceReadOnlyForStandardUsers(logDir);
            _policyPath = Path.Combine(dataDir, "policy.json");

            _geoDb = GeoIpDatabase.Load(Path.Combine(dataDir, "geoip.bin"));
            _procInspector = new ProcessInspector();
            _dnsResolver = new DnsCacheResolver(dataDir);
            _tlsVerifier = new TlsCertificateVerifier();
            _wfp = new WfpFirewallManager();
            _netInspector = new NetworkProfileInspector();
            _logStore = new EventLogStore(logDir);
            _policy = SecurityPolicyConfig.LoadOrCreate(_policyPath);

            List<FirewallEventRecord> persisted = _logStore.LoadRecentBlockedEvents(150);
            for (int i = persisted.Count - 1; i >= 0; i--)
            {
                _recentBlocked.AddFirst(persisted[i]);
                if (persisted[i].Sequence > _seqCounter) _seqCounter = persisted[i].Sequence;
            }
        }

        public void Start()
        {
            _wfp.InitializeEngine();
            _wasMonitorOnly = _policy.IsMonitorOnlyActive(DateTime.UtcNow);
            _wfp.QueueApplyPolicy(_geoDb, ClonePolicy(_policy));
            TryStartSecurityEventDropWatcher();
            _netInspector.SampleNow();

            PollOnce();
            _pollTimer = new Timer(OnTimerTick, null, 1500, 1500);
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
                if (!blockedCountry && blockedTld == null && !explicitBlock) return;

                ProcessIdentity proc = _procInspector.Resolve(pid);
                string reason = explicitBlock
                    ? "Operator Firewall Block (" + remoteIp + ")"
                    : (blockedTld != null ? "Blocked TLD (" + blockedTld + ")" : "WFP GeoIP Block (" + geo.CountryCode + ")");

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
                    blockedTld != null);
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
                }
                else
                {
                    _wasMonitorOnly = monitorNow;
                }
                policySnapshot = ClonePolicy(_policy);
            }

            // 1. Poll local DNS cache for IP->Domain labels and disallowed TLD / blocked-domain resolutions
            List<BlockedDomainSighting> dnsBlocks = _dnsResolver.RefreshFromSystemCache(policySnapshot);
            for (int i = 0; i < dnsBlocks.Count; i++)
            {
                BlockedDomainSighting ds = dnsBlocks[i];
                if (policySnapshot.IsAllowlisted("", "", ds.ResolvedIp, ds.Domain, nowUtc)) continue;
                bool newlyBlocked = _wfp.RegisterDynamicBlockedDomainIp(ds.ResolvedIp, policySnapshot);
                if (newlyBlocked)
                {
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
                    RecordBlockEvent("OUT", "DNS", "LocalHost:DNS", FormatEndpoint(ds.ResolvedIp, "53"), ds.ResolvedIp, 53, ds.Domain, dgeo, dnsProc, act, "Disallowed TLD (" + ds.MatchedTld + ")", true);
                }
            }

            // 2. Snapshot active TCPv4 + TCPv6 connections
            List<ConnectionRecord> active = new List<ConnectionRecord>(128);
            CollectTcpV4(active, policySnapshot, nowUtc);
            CollectTcpV6(active, policySnapshot, nowUtc);

            // Sort deterministically: BLOCKED/MONITOR first, external public IPs before LAN, then process + DST + SRC + Key
            active.Sort(CompareConnections);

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
                    if (active[i].Verdict == "ALLOWED") allowedCount++;
                }

                ShiftSparkline(_allowedSparkline, allowedCount);
                ShiftSparkline(_blockedSparkline, _currentTickBlocked);
                _currentTickBlocked = 0;
            }
        }

        private static int CompareConnections(ConnectionRecord a, ConnectionRecord b)
        {
            int va = a.Verdict == "BLOCKED" ? 0 : (a.Verdict == "MONITOR" ? 1 : 2);
            int vb = b.Verdict == "BLOCKED" ? 0 : (b.Verdict == "MONITOR" ? 1 : 2);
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

        private void CollectTcpV4(List<ConnectionRecord> sink, SecurityPolicyConfig policy, DateTime nowUtc)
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

                // Pass 1: record local LISTEN ports so inbound server sockets vs outbound client sockets have exact SRC/DST
                HashSet<int> listenPorts = new HashSet<int>();
                IntPtr scanPtr = firstRowPtr;
                for (int i = 0; i < count; i++)
                {
                    MIB_TCPROW_OWNER_PID r = (MIB_TCPROW_OWNER_PID)Marshal.PtrToStructure(scanPtr, typeof(MIB_TCPROW_OWNER_PID));
                    scanPtr = IntPtr.Add(scanPtr, rowSize);
                    if (r.state == 2)
                    {
                        listenPorts.Add(NetworkPortToHost(r.localPort));
                    }
                }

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
                    EvaluateAndRecordSocket("TCP", localIp.ToString(), localIp.ToString() + ":" + localPort, remoteIp, remotePort, isInbound, (int)row.owningPid, TcpStateLabel(row.state), sink, policy, nowUtc);
                }
            }
            finally
            {
                Marshal.FreeHGlobal(buf);
            }
        }

        private void CollectTcpV6(List<ConnectionRecord> sink, SecurityPolicyConfig policy, DateTime nowUtc)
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

                HashSet<int> listenPorts = new HashSet<int>();
                IntPtr scanPtr = firstRowPtr;
                for (int i = 0; i < count; i++)
                {
                    MIB_TCP6ROW_OWNER_PID r = (MIB_TCP6ROW_OWNER_PID)Marshal.PtrToStructure(scanPtr, typeof(MIB_TCP6ROW_OWNER_PID));
                    scanPtr = IntPtr.Add(scanPtr, rowSize);
                    if (r.state == 2)
                    {
                        listenPorts.Add(NetworkPortToHost(r.localPort));
                    }
                }

                IntPtr rowPtr = firstRowPtr;
                for (int i = 0; i < count; i++)
                {
                    MIB_TCP6ROW_OWNER_PID row = (MIB_TCP6ROW_OWNER_PID)Marshal.PtrToStructure(rowPtr, typeof(MIB_TCP6ROW_OWNER_PID));
                    rowPtr = IntPtr.Add(rowPtr, rowSize);

                    if (row.state == 2 || row.state == 11 || row.state == 12 || row.remoteAddr == null) continue;
                    IPAddress remoteIp = new IPAddress(row.remoteAddr);
                    if (IPAddress.IsLoopback(remoteIp) || remoteIp.Equals(IPAddress.IPv6Any)) continue;

                    IPAddress localIp = new IPAddress(row.localAddr);
                    int localPort = NetworkPortToHost(row.localPort);
                    int remotePort = NetworkPortToHost(row.remotePort);
                    bool isInbound = listenPorts.Contains(localPort) && localPort != remotePort;

                    EvaluateAndRecordSocket("TCP6", localIp.ToString(), "[" + localIp + "]:" + localPort, remoteIp, remotePort, isInbound, (int)row.owningPid, TcpStateLabel(row.state), sink, policy, nowUtc);
                }
            }
            finally
            {
                Marshal.FreeHGlobal(buf);
            }
        }

        private void EvaluateAndRecordSocket(
            string proto,
            string localIpOnly,
            string localEp,
            IPAddress remoteIpObj,
            int remotePort,
            bool isInbound,
            int pid,
            string stateLabel,
            List<ConnectionRecord> sink,
            SecurityPolicyConfig policy,
            DateTime nowUtc)
        {
            string remoteIp = remoteIpObj.ToString();
            string remoteEp = FormatEndpoint(remoteIp, remotePort.ToString());
            string direction = isInbound ? "IN" : "OUT";
            string srcEp = isInbound ? remoteEp : localEp;
            string dstEp = isInbound ? localEp : remoteEp;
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

            bool shouldBlock = explicitlyBlocked || geoBlocked || matchedTld != null;
            bool monitorOnly = policy.IsMonitorOnlyActive(nowUtc);

            // Verify domain X.509 certificate asynchronously via OpenSSL / Schannel AND discover peer CN/SAN domains!
            TlsCertInspectionReport tlsRes = _tlsVerifier.GetOrSchedule(
                domain,
                proc.Name,
                geo.ProviderOrg,
                remoteIp,
                remotePort,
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
            bool tlsCapable = TlsCertificateVerifier.IsTlsPort(remotePort) && !shouldBlock && !geo.IsLocalOrPrivate;
            string effectiveHost = !string.IsNullOrEmpty(domain)
                ? domain
                : (geo.IsLocalOrPrivate ? "local-lan.internal" : BuildProviderFallbackHost(geo.ProviderOrg, remoteIp));

            string certBadge = tlsRes != null && !string.IsNullOrEmpty(tlsRes.Badge) ? tlsRes.Badge : "—";
            string certShortStatus = ClassifyCertShortStatus(tlsCapable, tlsRes, certBadge);
            string domainColDisplay = effectiveHost;

            string verdict = "ALLOWED";
            string reason = geo.IsLocalOrPrivate
                ? "Local Network"
                : (allowlisted ? "Operator Allowlist" : (geo.Group == RegionGroup.FveyAlly ? "FVEY Ally (Tracked)" : "Tracked Region"));

            if (shouldBlock)
            {
                if (explicitlyBlocked)
                {
                    reason = "Firewall Block Rule (" + remoteIp + ")";
                    verdict = monitorOnly ? "MONITOR" : "BLOCKED";
                }
                else
                {
                    reason = matchedTld != null
                        ? "Blocked TLD (" + matchedTld + ")"
                        : "Blocked Region (" + geo.CountryCode + " · " + CountryCatalog.GroupShortLabel(geo.Group) + ")";
                    verdict = (monitorOnly || !_wfp.IsKernelActive) ? "MONITOR" : "BLOCKED";
                }
            }
            else if (tlsRes != null && tlsRes.IsHighRiskCa)
            {
                verdict = "MONITOR";
                reason = "Untrusted CA Jurisdiction (" + tlsRes.IssuerCountry + ")";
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

            ConnectionRecord rec = new ConnectionRecord
            {
                Key = sessionKey,
                TimestampUtcIso = firstSeenUtc.ToString("o"),
                TimestampLocal = firstLocal.ToString("HH:mm:ss"),
                DateTimeLocal = firstLocal.ToString("yyyy-MM-dd HH:mm:ss"),
                Direction = direction,
                Protocol = proto,
                ServiceLabel = CountryCatalog.FormatServiceName(proto, remotePort),
                LocalEndpoint = localEp,
                SourceEndpoint = srcEp,
                DestinationEndpoint = dstEp,
                RemoteIp = remoteIp,
                RemotePort = remotePort,
                Domain = effectiveHost,
                DomainDisplay = domainColDisplay,
                CanViewCert = TlsCertificateVerifier.IsTlsPort(remotePort) && !shouldBlock && !geo.IsLocalOrPrivate,
                CertStatus = certShortStatus,
                TlsCertBadge = certBadge,
                TlsCertDetail = tlsRes != null && !string.IsNullOrEmpty(tlsRes.VerifyStatusLine) ? (certBadge + " — " + tlsRes.VerifyStatusLine) : certBadge,
                CountryCode = geo.CountryCode,
                CountryName = geo.CountryName,
                RegionBadge = CountryCatalog.GroupShortLabel(geo.Group),
                ProviderOrg = geo.ProviderOrg,
                ProcessId = pid,
                ProcessDisplay = proc.DisplayName,
                ProcessPath = proc.FullPath,
                SignatureBadge = proc.SignatureBadge,
                State = stateLabel,
                InterfaceName = nicMeta.AdapterName,
                FirewallProfile = nicMeta.FirewallProfile,
                InterfaceTooltip = nicMeta.BuildTooltip(),
                Verdict = verdict,
                Reason = reason,
                ShowBlockButton = (verdict == "ALLOWED"),
                ShowAllowButton = (verdict != "ALLOWED")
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
            }

            if (shouldBlock)
            {
                string actionLabel = _wfp.IsKernelActive && !monitorOnly ? "BLOCKED" : "WOULD-BLOCK";
                RecordBlockEvent(direction, proto, srcEp, dstEp, remoteIp, remotePort, domain, geo, proc, actionLabel, reason, matchedTld != null);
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
                if (_recentBlockDedup.TryGetValue(dedupKey, out lastSeen) && (nowUtc - lastSeen).TotalSeconds < 15)
                {
                    return;
                }
                if (_recentBlockDedup.Count > 4096) _recentBlockDedup.Clear();
                _recentBlockDedup[dedupKey] = nowUtc;

                _seqCounter++;
                _currentTickBlocked++;
                bool isOut = string.Equals(direction, "OUT", StringComparison.OrdinalIgnoreCase);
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
                    RegionBadge = CountryCatalog.GroupShortLabel(geo.Group),
                    ProcessId = proc != null ? proc.Pid : 0,
                    ProcessDisplay = proc != null ? proc.DisplayName : "System",
                    ProcessPath = proc != null ? proc.FullPath : "",
                    SignatureBadge = proc != null ? proc.SignatureBadge : "System",
                    InterfaceName = evNicMeta.AdapterName,
                    FirewallProfile = evNicMeta.FirewallProfile,
                    InterfaceTooltip = evNicMeta.BuildTooltip(),
                    Action = actionLabel,
                    Reason = reason,
                    IsOutboundBlock = isOut,
                    ShowBlockButton = false,
                    ShowAllowButton = true
                };

                _recentBlocked.AddFirst(ev);
                while (_recentBlocked.Count > 250)
                {
                    _recentBlocked.RemoveLast();
                }
            }

            if (ev != null)
            {
                _logStore.AppendFirewallEvent(ev);
            }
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

        public TelemetrySnapshot GetSnapshot()
        {
            DateTime nowUtc = DateTime.UtcNow;
            LiveNetworkSummary net = _netInspector.GetLatestSummary();

            lock (_stateLock)
            {
                bool monitor = _policy.IsMonitorOnlyActive(nowUtc);
                string mode = monitor
                    ? "MONITOR-ONLY"
                    : (_wfp.IsKernelActive ? "ENFORCING" : "TRACKING");

                int allowedActive = 0;
                for (int i = 0; i < _latestConnections.Count; i++)
                {
                    if (_latestConnections[i].Verdict == "ALLOWED") allowedActive++;
                }

                List<FirewallEventRecord> blockedSnap = new List<FirewallEventRecord>(_recentBlocked.Count);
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
                    blockedSnap.Add(rawEv);
                }

                TelemetrySnapshot snap = new TelemetrySnapshot
                {
                    ServerVersion = AppConstants.Version,
                    EngineMode = mode,
                    WfpKernelActive = _wfp.IsKernelActive,
                    WfpStatusDetail = _wfp.StatusDetail,
                    FirewallProfiles = net.FirewallProfilesSummary,
                    ActiveInterfaceName = net.ActiveInterfaceName,
                    ActiveInterfaceDescription = net.ActiveInterfaceDescription,
                    ActiveInterfaceLinkSpeed = net.ActiveInterfaceLinkSpeed,
                    ActiveInterfaceIp = net.ActiveInterfaceIp,
                    ActiveFirewallProfile = net.ActiveFirewallProfile,
                    ActiveProfileFirewallOn = net.ActiveProfileFirewallOn,
                    DataRateRxText = net.RxRateText,
                    DataRateTxText = net.TxRateText,
                    DataSpeedSummary = net.CombinedSpeedText,
                    VpnTunnelDetected = net.VpnDetected,
                    VpnAdapterName = net.VpnAdapterName,
                    GeoIpBuiltUtc = _geoDb.BuiltUtc.ToString("yyyy-MM-dd"),
                    GeoIpCountriesCount = _geoDb.CountriesCount,
                    WfpIpv4RangesInstalled = _wfp.Ipv4RangesInstalled,
                    WfpIpv6RangesInstalled = _wfp.Ipv6RangesInstalled,
                    WfpDynamicDomainIpsBlocked = _wfp.DynamicDomainIpsBlocked,
                    TlsEngineSummary = _tlsVerifier.EngineSummary,
                    TlsVerifiedDomainsCount = _tlsVerifier.CachedCount,
                    MonitorRemainingSeconds = (int)Math.Ceiling(_policy.GetMonitorRemaining(nowUtc).TotalSeconds),
                    ActiveAllowedConnections = allowedActive,
                    TotalTrackedSession = _totalTrackedSession,
                    TotalBlockedInbound = _totalBlockedInbound,
                    TotalBlockedOutbound = _totalBlockedOutbound,
                    BlockedChina = _blockedChina,
                    BlockedRussia = _blockedRussia,
                    BlockedIran = _blockedIran,
                    BlockedMiddleEast = _blockedMiddleEast,
                    BlockedAsiaPacific = _blockedAsiaPacific,
                    BlockedDomains = _blockedDomains,
                    AllowedSparkline = (int[])_allowedSparkline.Clone(),
                    BlockedSparkline = (int[])_blockedSparkline.Clone(),
                    ActiveConnections = new List<ConnectionRecord>(_latestConnections),
                    RecentBlockedEvents = blockedSnap,
                    Policy = ClonePolicy(_policy)
                };
                return snap;
            }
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
            _wfp.QueueApplyPolicy(_geoDb, updated);
            QueueBackgroundPoll();
        }

        private void ReevaluateCachedConnectionsLocked(DateTime nowUtc)
        {
            bool monitorOnly = _policy.IsMonitorOnlyActive(nowUtc);
            for (int i = 0; i < _latestConnections.Count; i++)
            {
                ConnectionRecord c = _latestConnections[i];
                if (c == null) continue;
                bool isLan = string.Equals(c.CountryCode, "LAN", StringComparison.OrdinalIgnoreCase);
                bool expBlock = _policy.IsExplicitlyBlocked(c.ProcessPath, "", c.RemoteIp, c.Domain, nowUtc);
                bool allow = !expBlock && _policy.IsAllowlisted(c.ProcessPath, "", c.RemoteIp, c.Domain, nowUtc);
                bool geoBlock = !allow && !isLan && _policy.IsCountryBlocked(c.CountryCode);
                string tld = !allow ? _policy.MatchEffectiveBlockedTld(c.Domain) : null;
                bool shouldBlock = expBlock || geoBlock || tld != null;

                if (shouldBlock)
                {
                    c.Verdict = (monitorOnly || (!_wfp.IsKernelActive && !expBlock)) ? "MONITOR" : "BLOCKED";
                }
                else
                {
                    c.Verdict = "ALLOWED";
                }
                c.ShowBlockButton = (c.Verdict == "ALLOWED");
                c.ShowAllowButton = (c.Verdict != "ALLOWED");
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
                MonitorOnlyUntilUtcIso = src.MonitorOnlyUntilUtcIso,
                BlockChina = src.BlockChina,
                BlockRussia = src.BlockRussia,
                BlockIran = src.BlockIran,
                BlockMiddleEast = src.BlockMiddleEast,
                BlockAsiaPacific = src.BlockAsiaPacific,
                BlockDisallowedDomains = src.BlockDisallowedDomains
            };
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
            return dst;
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
                _dnsResolver.RecordLearnedDomain(remoteIp, rep.DiscoveredDomain);
            }
            QueueBackgroundPoll();
            return rep;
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
            if (!IPAddress.TryParse(cleanIp, out parsedIp) || IPAddress.IsLoopback(parsedIp))
            {
                statusMessage = "Cannot modify firewall rule for invalid or loopback address: " + cleanIp;
                return false;
            }
            cleanIp = parsedIp.ToString();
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
                        if (CountryCatalog.MatchBlockedTld(cleanDomain) != null)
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

            _wfp.QueueApplyPolicy(_geoDb, updated);

            if (string.Equals(kind, "Domain", StringComparison.OrdinalIgnoreCase))
            {
                List<string> resolvedIps = _dnsResolver.FindKnownIpsMatchingDomain(cleanVal);
                int closedDom = 0;
                for (int i = 0; i < resolvedIps.Count; i++)
                {
                    _wfp.RegisterDynamicBlockedDomainIp(resolvedIps[i], updated);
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

        public void Dispose()
        {
            if (_pollTimer != null)
            {
                _pollTimer.Dispose();
                _pollTimer = null;
            }
            if (_wfpDropWatcher != null)
            {
                try { _wfpDropWatcher.Enabled = false; _wfpDropWatcher.Dispose(); } catch { }
                _wfpDropWatcher = null;
            }
            _tlsVerifier.Dispose();
            _wfp.Dispose();
        }
    }
}
