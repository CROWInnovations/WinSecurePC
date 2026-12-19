using System;
using System.Collections.Generic;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.IO;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Web.Script.Serialization;

namespace WinSecurePC.Core
{
    public sealed class AccessTopologyReport
    {
        public string GeneratedUtcIso { get; set; }
        public string StartLocalDisplay { get; set; }
        public string EndLocalDisplay { get; set; }
        public string WindowLabel { get; set; }
        public bool HourlyGranularity { get; set; }
        public string HostMachineLabel { get; set; }
        public bool SecurityLogAccessible { get; set; }
        public string StatusNote { get; set; }

        public int LiveSessionsCount { get; set; }
        public int TotalRdpEvents { get; set; }
        public int TotalSshEvents { get; set; }
        public int TotalConsoleEvents { get; set; }
        public int TotalElevationEvents { get; set; }
        public int TotalFailedProbes { get; set; }

        public List<AccessGraphNode> GraphNodes { get; set; }
        public List<AccessGraphEdge> GraphEdges { get; set; }
        public List<AccessTimelineBucket> TimelineBuckets { get; set; }
        public List<AccessAttributionBar> SourceIpBars { get; set; }
        public List<AccessAttributionBar> AccountBars { get; set; }
        public List<AccessIpSummaryRow> IpSummaryRows { get; set; }
        public List<AccessLedgerEventRow> EventLedgerRows { get; set; }

        public AccessTopologyReport()
        {
            GraphNodes = new List<AccessGraphNode>();
            GraphEdges = new List<AccessGraphEdge>();
            TimelineBuckets = new List<AccessTimelineBucket>();
            SourceIpBars = new List<AccessAttributionBar>();
            AccountBars = new List<AccessAttributionBar>();
            IpSummaryRows = new List<AccessIpSummaryRow>();
            EventLedgerRows = new List<AccessLedgerEventRow>();
        }
    }

    public sealed class AccessGraphNode
    {
        public string Id { get; set; }
        public int Tier { get; set; } // 0=Source IP/Console, 1=Entry Vector, 2=Account, 3=Privilege Switch/Elevation
        public string Kind { get; set; } // SourceRdp, SourceSsh, SourceConsole, SourceFailed, VectorRdp, VectorSsh, VectorConsole, Account, PrivAdmin
        public string Callout { get; set; }
        public string Title { get; set; }
        public string Subtitle { get; set; }
        public string DetailLine1 { get; set; }
        public string DetailLine2 { get; set; }
        public string DetailLine3 { get; set; }
        public string FullDetailsText { get; set; }
        public bool IsLive { get; set; }
        public bool IsFailed { get; set; }
        public int EventCount { get; set; }
        public string SourceIp { get; set; }
        public string AccountName { get; set; }
        public int CallerPid { get; set; }
        public string CallerProcessName { get; set; }
        public string CallerProcessPath { get; set; }
        public string AssociatedService { get; set; }
        public string CountryCode { get; set; }
        public string CountryName { get; set; }
        public string CityOrRegion { get; set; }
    }

    public sealed class AccessGraphEdge
    {
        public string FromId { get; set; }
        public string ToId { get; set; }
        public string Label { get; set; }
        public string VectorKind { get; set; } // RDP, SSH, Console, Elevation, Failed
        public bool IsLive { get; set; }
        public bool IsFailed { get; set; }
        public int EventCount { get; set; }
    }

    public sealed class AccessTimelineBucket
    {
        public string BucketKey { get; set; }
        public string ShortLabel { get; set; }
        public string DayFilterDate { get; set; } // yyyy-MM-dd for click-to-zoom into 24h breakdown
        public int RdpCount { get; set; }
        public int SshCount { get; set; }
        public int ConsoleCount { get; set; }
        public int ElevationCount { get; set; }
        public int FailedCount { get; set; }

        public int TotalCount
        {
            get { return RdpCount + SshCount + ConsoleCount + ElevationCount + FailedCount; }
        }
    }

    public sealed class AccessAttributionBar
    {
        public string Label { get; set; }
        public string SubLabel { get; set; }
        public int RdpCount { get; set; }
        public int SshCount { get; set; }
        public int ConsoleCount { get; set; }
        public int ElevationCount { get; set; }
        public int FailedCount { get; set; }
        public bool IsLive { get; set; }

        public int TotalCount
        {
            get { return RdpCount + SshCount + ConsoleCount + ElevationCount + FailedCount; }
        }
    }

    public sealed class AccessIpSummaryRow
    {
        public string SourceDisplay { get; set; }
        public string HostnameOrGeo { get; set; }
        public string LiveBadge { get; set; }
        public string VectorsSummary { get; set; }
        public string AccountsSummary { get; set; }
        public int AuthCount { get; set; }
        public int ElevationCount { get; set; }
        public int FailedCount { get; set; }
        public string FirstSeenLocal { get; set; }
        public string LastSeenLocal { get; set; }
        public int CallerPid { get; set; }
        public string CallerProcessName { get; set; }
        public string CallerProcessPath { get; set; }

        [System.Web.Script.Serialization.ScriptIgnore]
        public string DisplayLastSeen
        {
            get { return UserDisplaySettings.Current.FormatRecordDateTime(null, LastSeenLocal, null); }
        }
    }

    public sealed class AccessLedgerEventRow
    {
        public string RecordKey { get; set; }
        public string TimestampUtcIso { get; set; }
        public string TimestampLocal { get; set; }

        [System.Web.Script.Serialization.ScriptIgnore]
        public string DisplayTimestamp
        {
            get { return UserDisplaySettings.Current.FormatRecordDateTime(TimestampUtcIso, TimestampLocal, null); }
        }
        public string VectorKind { get; set; } // RDP, SSH, Console, Elevation, Failed
        public string EventCodeDisplay { get; set; }
        public string SourceIp { get; set; }
        public string Hostname { get; set; }
        public string AccountDisplay { get; set; }
        public string PrivilegeDisplay { get; set; }
        public string StatusBadge { get; set; }
        public string Detail { get; set; }
        public bool IsLive { get; set; }
        public int CallerPid { get; set; }
        public string CallerProcessName { get; set; }
        public string CallerProcessPath { get; set; }
        public string AssociatedService { get; set; }
        public string FailureReason { get; set; }
    }

    public sealed class AccessSavedNodeCoord
    {
        public string Viewpoint { get; set; }
        public string NodeId { get; set; }
        public double X { get; set; }
        public double Y { get; set; }
        public double Width { get; set; }
        public double Height { get; set; }
    }

    public sealed class AccessSavedCollapsedEntry
    {
        public string Viewpoint { get; set; }
        public string NodeId { get; set; }
    }

    public sealed class AccessLayoutConfigDto
    {
        public int LayoutSchemaVersion { get; set; }
        public string ActiveViewpoint { get; set; }
        public double DockWidth { get; set; }
        public bool DockVisible { get; set; }
        public List<AccessSavedNodeCoord> SavedCoords { get; set; }
        public List<AccessSavedCollapsedEntry> CollapsedNodes { get; set; }

        public AccessLayoutConfigDto()
        {
            ActiveViewpoint = "TieredFlow";
            DockWidth = 415.0;
            DockVisible = true;
            SavedCoords = new List<AccessSavedNodeCoord>();
            CollapsedNodes = new List<AccessSavedCollapsedEntry>();
        }
    }

    public static class AccessViewLayoutStore
    {
        private static readonly object FileLock = new object();

        public static string GetDefaultUserLayoutPath()
        {
            string localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (string.IsNullOrEmpty(localApp)) localApp = Path.GetTempPath();
            return Path.Combine(localApp, "WinSecurePC", "access-flow-layout.json");
        }

        public static AccessLayoutConfigDto Load(string filePath)
        {
            lock (FileLock)
            {
                string fallbackPath = GetDefaultUserLayoutPath();
                string chosenPath = filePath;
                try
                {
                    if (!string.IsNullOrEmpty(fallbackPath) && File.Exists(fallbackPath))
                    {
                        if (string.IsNullOrEmpty(filePath) || !File.Exists(filePath) ||
                            File.GetLastWriteTimeUtc(fallbackPath) >= File.GetLastWriteTimeUtc(filePath))
                        {
                            chosenPath = fallbackPath;
                        }
                    }
                }
                catch { }

                if (string.IsNullOrEmpty(chosenPath)) return new AccessLayoutConfigDto();
                try
                {
                    if (!File.Exists(chosenPath)) return new AccessLayoutConfigDto();
                    string json = File.ReadAllText(chosenPath, Encoding.UTF8);
                    if (string.IsNullOrEmpty(json)) return new AccessLayoutConfigDto();
                    JavaScriptSerializer ser = new JavaScriptSerializer();
                    ser.MaxJsonLength = 2 * 1024 * 1024;
                    AccessLayoutConfigDto dto = ser.Deserialize<AccessLayoutConfigDto>(json);
                    if (dto == null) return new AccessLayoutConfigDto { LayoutSchemaVersion = 2 };
                    if (dto.SavedCoords == null) dto.SavedCoords = new List<AccessSavedNodeCoord>();
                    if (dto.CollapsedNodes == null) dto.CollapsedNodes = new List<AccessSavedCollapsedEntry>();
                    if (dto.LayoutSchemaVersion < 2)
                    {
                        // One-time upgrade migration to v6.3.1 organized auto-height Tiered Flow layout
                        dto.SavedCoords.Clear();
                        dto.LayoutSchemaVersion = 2;
                    }
                    return dto;
                }
                catch
                {
                    return new AccessLayoutConfigDto();
                }
            }
        }

        public static bool Save(AccessLayoutConfigDto dto, string filePath)
        {
            if (dto == null || string.IsNullOrEmpty(filePath)) return false;
            dto.LayoutSchemaVersion = 2;
            lock (FileLock)
            {
                if (TryWriteLayoutAtomic(dto, filePath)) return true;
                string fallback = GetDefaultUserLayoutPath();
                if (!string.IsNullOrEmpty(fallback) && !string.Equals(fallback, filePath, StringComparison.OrdinalIgnoreCase))
                {
                    return TryWriteLayoutAtomic(dto, fallback);
                }
                return false;
            }
        }

        private static bool TryWriteLayoutAtomic(AccessLayoutConfigDto dto, string targetPath)
        {
            string tmp = null;
            try
            {
                string dir = Path.GetDirectoryName(targetPath);
                if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
                {
                    Directory.CreateDirectory(dir);
                }
                JavaScriptSerializer ser = new JavaScriptSerializer();
                ser.MaxJsonLength = 2 * 1024 * 1024;
                string json = ser.Serialize(dto);
                tmp = targetPath + ".tmp";
                File.WriteAllText(tmp, json, new UTF8Encoding(false));
                if (File.Exists(targetPath))
                {
                    File.Delete(targetPath);
                }
                File.Move(tmp, targetPath);
                return true;
            }
            catch
            {
                if (!string.IsNullOrEmpty(tmp))
                {
                    try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
                }
                return false;
            }
        }
    }

    public sealed class AccessCursorStateDto
    {
        public int SchemaVersion { get; set; }
        public long SecurityRecordId { get; set; }
        public long RdpLsmRecordId { get; set; }
        public long OpenSshRecordId { get; set; }
    }

    /// <summary>
    /// Decoupled 5-stage Access Logging & Multi-Viewpoint Topology Engine (SecurePC v2.4 Issue #1.2.A parity):
    /// 1. Incremental Windows Event Log Bookmark Ingest Engine (Security 4624/4625/4648/4672, TerminalServices-LSM 21-25, OpenSSH/Operational)
    /// 2. Live Active Session Probe Engine (2.5s cached WTS session + live TCP/UDP 3389 & TCP/22 socket correlation)
    /// 3. 4-Tier Topology Graph Synthesis Engine (Source IPs -> Entry Vectors -> Accounts -> Privilege Elevation)
    /// 4. Daily / Hourly Stacked Timeline Engine
    /// 5. Source IP & Account Attribution Matrix Engine
    /// </summary>
    public sealed class AccessTopologyEngine : IDisposable
    {
        [StructLayout(LayoutKind.Sequential)]
        private struct WTS_SESSION_INFO
        {
            public int SessionId;
            public IntPtr pWinStationName;
            public int State;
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

        private const int WTSUserName = 5;
        private const int WTSWinStationName = 6;
        private const int WTSDomainName = 7;
        private const int WTSConnectState = 8;
        private const int WTSClientAddress = 14;
        private const int WTSActive = 0;
        private const int WTSConnected = 1;

        private const int MaxInMemoryEvents = 12000;
        private const int RetentionDays = 90;

        private static readonly Regex OpenSshSuccessRegex = new Regex(
            @"Accepted\s+(?<method>\S+)\s+for\s+(?<user>\S+)\s+from\s+(?<ip>[0-9a-fA-F\.:]+)\s+port\s+(?<port>\d+)",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);

        private static readonly Regex OpenSshFailRegex = new Regex(
            @"(?:Failed|Invalid user)\s+(?:password\s+for\s+(?:invalid\s+user\s+)?)?(?<user>\S+)\s+from\s+(?<ip>[0-9a-fA-F\.:]+)",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);

        private readonly string _cursorsPath;
        private readonly string _ledgerPath;
        private readonly GeoIpDatabase _geoDb;
        private readonly Func<List<ConnectionRecord>> _getLiveConnections;
        private readonly EventLogStore _logStore;

        private readonly object _ledgerLock = new object();
        private readonly List<AccessLedgerEventRow> _ledgerEvents = new List<AccessLedgerEventRow>();
        private readonly HashSet<string> _seenRecordKeys = new HashSet<string>(StringComparer.Ordinal);
        private AccessCursorStateDto _cursors = new AccessCursorStateDto();
        private bool _securityLogAccessible;

        private readonly object _liveCacheLock = new object();
        private DateTime _lastLiveProbeUtc = DateTime.MinValue;
        private List<AccessLedgerEventRow> _cachedLiveSessions = new List<AccessLedgerEventRow>();

        private volatile bool _disposed;
        private Thread _workerThread;
        private readonly AutoResetEvent _wakeEvent = new AutoResetEvent(false);

        public AccessTopologyEngine(
            string dataDir,
            string logDir,
            GeoIpDatabase geoDb,
            Func<List<ConnectionRecord>> getLiveConnections)
            : this(dataDir, logDir, geoDb, getLiveConnections, null)
        {
        }

        public AccessTopologyEngine(
            string dataDir,
            string logDir,
            GeoIpDatabase geoDb,
            Func<List<ConnectionRecord>> getLiveConnections,
            EventLogStore logStore)
        {
            if (!Directory.Exists(dataDir)) { try { Directory.CreateDirectory(dataDir); } catch { } }
            if (!Directory.Exists(logDir)) { try { Directory.CreateDirectory(logDir); } catch { } }

            _cursorsPath = Path.Combine(dataDir, "access-cursors.json");
            _ledgerPath = Path.Combine(logDir, "access-ledger.jsonl");
            _geoDb = geoDb;
            _getLiveConnections = getLiveConnections;
            _logStore = logStore;

            LoadPersistedCursorsAndLedger();
        }

        public void Start()
        {
            if (_workerThread != null) return;
            _workerThread = new Thread(BackgroundIngestLoop);
            _workerThread.IsBackground = true;
            _workerThread.Priority = ThreadPriority.BelowNormal;
            _workerThread.Name = "WinSecurePC.AccessTopologyIngest";
            _workerThread.Start();
        }

        private void BackgroundIngestLoop()
        {
            while (!_disposed)
            {
                try
                {
                    RunIncrementalEventLogIngestOnce();
                }
                catch
                {
                }

                if (_disposed) break;
                _wakeEvent.WaitOne(12000);
            }
        }

        private void LoadPersistedCursorsAndLedger()
        {
            bool upgradeReingestNeeded = false;
            try
            {
                if (File.Exists(_cursorsPath))
                {
                    string cJson = File.ReadAllText(_cursorsPath, Encoding.UTF8);
                    if (!string.IsNullOrEmpty(cJson))
                    {
                        JavaScriptSerializer ser = new JavaScriptSerializer();
                        AccessCursorStateDto loaded = ser.Deserialize<AccessCursorStateDto>(cJson);
                        if (loaded != null)
                        {
                            if (loaded.SchemaVersion < 2)
                            {
                                upgradeReingestNeeded = true;
                                _cursors = new AccessCursorStateDto { SchemaVersion = 2 };
                            }
                            else
                            {
                                _cursors = loaded;
                            }
                        }
                    }
                }
                else
                {
                    _cursors = new AccessCursorStateDto { SchemaVersion = 2 };
                }
            }
            catch
            {
                _cursors = new AccessCursorStateDto { SchemaVersion = 2 };
            }

            if (upgradeReingestNeeded)
            {
                try { if (File.Exists(_ledgerPath)) File.Delete(_ledgerPath); } catch { }
                SaveCursors();
                return;
            }

            if (!File.Exists(_ledgerPath)) return;
            DateTime cutoffUtc = DateTime.UtcNow.AddDays(-RetentionDays);
            JavaScriptSerializer rowSer = new JavaScriptSerializer();
            List<string> keptLines = new List<string>();
            int totalLines = 0;

            try
            {
                using (FileStream fs = new FileStream(_ledgerPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                using (StreamReader sr = new StreamReader(fs, Encoding.UTF8))
                {
                    string line;
                    while ((line = sr.ReadLine()) != null)
                    {
                        totalLines++;
                        if (string.IsNullOrEmpty(line)) continue;
                        try
                        {
                            AccessLedgerEventRow row = rowSer.Deserialize<AccessLedgerEventRow>(line);
                            if (row == null || string.IsNullOrEmpty(row.TimestampUtcIso)) continue;
                            DateTime tsUtc;
                            if (!DateTime.TryParse(row.TimestampUtcIso, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out tsUtc))
                            {
                                continue;
                            }
                            if (tsUtc < cutoffUtc) continue;

                            lock (_ledgerLock)
                            {
                                if (!string.IsNullOrEmpty(row.RecordKey))
                                {
                                    if (!_seenRecordKeys.Add(row.RecordKey)) continue;
                                }
                                _ledgerEvents.Add(row);
                            }
                            keptLines.Add(line);
                        }
                        catch
                        {
                        }
                    }
                }

                lock (_ledgerLock)
                {
                    if (_ledgerEvents.Count > MaxInMemoryEvents)
                    {
                        int drop = _ledgerEvents.Count - MaxInMemoryEvents;
                        _ledgerEvents.RemoveRange(0, drop);
                    }
                }

                // Compact ledger file if expired lines were pruned
                if (totalLines > keptLines.Count + 200)
                {
                    string tmp = _ledgerPath + ".tmp";
                    File.WriteAllLines(tmp, keptLines.ToArray(), new UTF8Encoding(false));
                    File.Delete(_ledgerPath);
                    File.Move(tmp, _ledgerPath);
                }
            }
            catch
            {
            }
        }

        private void SaveCursors()
        {
            try
            {
                _cursors.SchemaVersion = 2;
                JavaScriptSerializer ser = new JavaScriptSerializer();
                string json = ser.Serialize(_cursors);
                string tmp = _cursorsPath + ".tmp";
                File.WriteAllText(tmp, json, new UTF8Encoding(false));
                if (File.Exists(_cursorsPath)) File.Delete(_cursorsPath);
                File.Move(tmp, _cursorsPath);
            }
            catch
            {
            }
        }

        public void RunIncrementalEventLogIngestOnce()
        {
            List<AccessLedgerEventRow> newlyIngested = new List<AccessLedgerEventRow>();
            bool cursorChanged = false;

            // 1. Windows Security Channel (4624, 4625, 4648, 4672)
            long nextSecId;
            bool secOk = TryIngestSecurityChannel(_cursors.SecurityRecordId, newlyIngested, out nextSecId);
            _securityLogAccessible = secOk;
            if (nextSecId > _cursors.SecurityRecordId)
            {
                _cursors.SecurityRecordId = nextSecId;
                cursorChanged = true;
            }

            // 2. TerminalServices-LocalSessionManager/Operational (21, 22, 24, 25)
            long nextRdpId;
            TryIngestRdpSessionChannel(_cursors.RdpLsmRecordId, newlyIngested, out nextRdpId);
            if (nextRdpId > _cursors.RdpLsmRecordId)
            {
                _cursors.RdpLsmRecordId = nextRdpId;
                cursorChanged = true;
            }

            // 3. OpenSSH/Operational (if installed)
            long nextSshId;
            TryIngestOpenSshChannel(_cursors.OpenSshRecordId, newlyIngested, out nextSshId);
            if (nextSshId > _cursors.OpenSshRecordId)
            {
                _cursors.OpenSshRecordId = nextSshId;
                cursorChanged = true;
            }

            if (newlyIngested.Count > 0)
            {
                JavaScriptSerializer ser = new JavaScriptSerializer();
                StringBuilder appendBuf = new StringBuilder();
                lock (_ledgerLock)
                {
                    for (int i = 0; i < newlyIngested.Count; i++)
                    {
                        AccessLedgerEventRow r = newlyIngested[i];
                        if (!string.IsNullOrEmpty(r.RecordKey) && !_seenRecordKeys.Add(r.RecordKey))
                        {
                            continue;
                        }
                        _ledgerEvents.Add(r);
                        appendBuf.AppendLine(ser.Serialize(r));
                        if (_logStore != null)
                        {
                            string pSum = !string.IsNullOrEmpty(r.CallerProcessName)
                                ? (r.CallerProcessName + (r.CallerPid > 0 ? ("(" + r.CallerPid + ")") : ""))
                                : "System";
                            _logStore.AppendAccessAuditLine(r.VectorKind, r.StatusBadge, r.AccountDisplay, r.SourceIp, pSum, r.Detail);
                        }
                    }
                    if (_ledgerEvents.Count > MaxInMemoryEvents)
                    {
                        _ledgerEvents.RemoveRange(0, _ledgerEvents.Count - MaxInMemoryEvents);
                    }
                }

                if (appendBuf.Length > 0)
                {
                    try
                    {
                        File.AppendAllText(_ledgerPath, appendBuf.ToString(), new UTF8Encoding(false));
                    }
                    catch
                    {
                    }
                }
            }

            if (cursorChanged)
            {
                SaveCursors();
            }
        }

        private bool TryIngestSecurityChannel(long afterRecordId, List<AccessLedgerEventRow> output, out long maxSeenRecordId)
        {
            maxSeenRecordId = afterRecordId;
            try
            {
                string xpath;
                bool initialBootstrap = (afterRecordId <= 0);
                if (initialBootstrap)
                {
                    long lookbackMs = (long)RetentionDays * 86400000L;
                    xpath = string.Format(
                        CultureInfo.InvariantCulture,
                        "*[System[(EventID=4624 or EventID=4625 or EventID=4648 or EventID=4672) and TimeCreated[timediff(@SystemTime) <= {0}]]]",
                        lookbackMs);
                }
                else
                {
                    xpath = string.Format(
                        CultureInfo.InvariantCulture,
                        "*[System[(EventID=4624 or EventID=4625 or EventID=4648 or EventID=4672) and (EventRecordID > {0})]]",
                        afterRecordId);
                }

                EventLogQuery q = new EventLogQuery("Security", PathType.LogName, xpath);
                q.ReverseDirection = initialBootstrap;
                int readCount = 0;
                int cap = initialBootstrap ? 1800 : 2500;
                List<AccessLedgerEventRow> batch = new List<AccessLedgerEventRow>();

                using (EventLogReader reader = new EventLogReader(q))
                {
                    EventRecord rec;
                    while (!_disposed && readCount < cap && (rec = reader.ReadEvent()) != null)
                    {
                        using (rec)
                        {
                            readCount++;
                            long rid = rec.RecordId.HasValue ? rec.RecordId.Value : 0L;
                            if (rid > maxSeenRecordId) maxSeenRecordId = rid;

                            AccessLedgerEventRow parsed = ParseSecurityEventRecord(rec, rid);
                            if (parsed != null)
                            {
                                batch.Add(parsed);
                            }
                        }
                    }
                }

                if (initialBootstrap && batch.Count > 1)
                {
                    batch.Reverse();
                }
                output.AddRange(batch);
                return true;
            }
            catch
            {
                return false;
            }
        }

        private AccessLedgerEventRow ParseSecurityEventRecord(EventRecord rec, long rid)
        {
            int id = rec.Id;
            IList<EventProperty> props = rec.Properties;
            if (props == null) return null;

            DateTime utc = rec.TimeCreated.HasValue
                ? rec.TimeCreated.Value.ToUniversalTime()
                : DateTime.UtcNow;
            string utcIso = utc.ToString("o", CultureInfo.InvariantCulture);
            string localStr = utc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);

            if (id == 4624 && props.Count >= 19)
            {
                string targetUser = SafeProp(props, 5);
                string targetDom = SafeProp(props, 6);
                string logonTypeStr = SafeProp(props, 8);
                string logonProc = SafeProp(props, 9);
                string workstation = SafeProp(props, 11);
                int callerPid = props.Count > 16 ? ParseEventPid(SafeProp(props, 16)) : 0;
                string procPath = NormalizeProcessPath(props.Count > 17 ? SafeProp(props, 17) : "");
                string procLeaf = ExtractProcessLeaf(procPath, "winlogon.exe");
                string ipRaw = NormalizeEventIp(SafeProp(props, 18));

                if (IsNoiseSystemAccount(targetUser, targetDom)) return null;

                int logonType = 0;
                int.TryParse(logonTypeStr, out logonType);
                if (logonType != 2 && logonType != 3 && logonType != 7 && logonType != 8 && logonType != 10 && logonType != 11)
                {
                    return null;
                }

                bool isSshProc = procPath.IndexOf("sshd", StringComparison.OrdinalIgnoreCase) >= 0;
                if (logonType == 3 && !isSshProc && (string.IsNullOrEmpty(ipRaw) || IsLoopbackIp(ipRaw)))
                {
                    return null;
                }

                string vector;
                string assocSvc;
                if (isSshProc || logonType == 8)
                {
                    vector = "SSH";
                    assocSvc = "sshd (OpenSSH Server)";
                    if (string.IsNullOrEmpty(procPath)) procPath = ResolveDefaultSystemBinary("OpenSSH\\sshd.exe");
                    procLeaf = ExtractProcessLeaf(procPath, "sshd.exe");
                }
                else if (logonType == 10 || ((logonType == 7 || logonType == 3) && !string.IsNullOrEmpty(ipRaw) && !IsLoopbackIp(ipRaw)))
                {
                    vector = "RDP";
                    assocSvc = "TermService (Remote Desktop Services)";
                    if (string.IsNullOrEmpty(procPath)) procPath = ResolveDefaultSystemBinary("svchost.exe");
                    procLeaf = ExtractProcessLeaf(procPath, "svchost.exe");
                }
                else
                {
                    vector = "Console";
                    assocSvc = "Winlogon Interactive Session";
                    if (string.IsNullOrEmpty(procPath)) procPath = ResolveDefaultSystemBinary("winlogon.exe");
                    procLeaf = ExtractProcessLeaf(procPath, "winlogon.exe");
                }

                bool isLocalProgrammatic = vector == "Console" && IsProgrammaticLocalCaller(procLeaf, logonProc);
                string srcIp = vector == "Console"
                    ? (isLocalProgrammatic ? ("Local Process: " + procLeaf) : "Physical / KVM Console")
                    : (string.IsNullOrEmpty(ipRaw) ? "Local Host" : ipRaw);
                string acct = FormatAccount(targetDom, targetUser);
                string host = ResolveHostOrGeoTag(srcIp, workstation);

                return new AccessLedgerEventRow
                {
                    RecordKey = "SEC:" + rid,
                    TimestampUtcIso = utcIso,
                    TimestampLocal = localStr,
                    VectorKind = vector,
                    EventCodeDisplay = "4624 (Type " + logonType + ")",
                    SourceIp = srcIp,
                    Hostname = host,
                    AccountDisplay = acct,
                    PrivilegeDisplay = procLeaf + (callerPid > 0 ? (" · PID " + callerPid) : ""),
                    StatusBadge = "AUTHENTICATED",
                    Detail = vector + " logon (" + acct + " via " + procLeaf + ")",
                    CallerPid = callerPid,
                    CallerProcessName = procLeaf,
                    CallerProcessPath = procPath,
                    AssociatedService = assocSvc
                };
            }

            if (id == 4625 && props.Count >= 20)
            {
                string targetUser = SafeProp(props, 5);
                string targetDom = SafeProp(props, 6);
                string statusHex = SafeProp(props, 7);
                string subStatusHex = SafeProp(props, 9);
                string logonTypeStr = SafeProp(props, 10);
                string logonProc = SafeProp(props, 11);
                string workstation = SafeProp(props, 13);
                int callerPid = ParseEventPid(SafeProp(props, 17));
                string procPath = NormalizeProcessPath(SafeProp(props, 18));
                string ipRaw = NormalizeEventIp(SafeProp(props, 19));

                if (string.IsNullOrEmpty(targetUser)) targetUser = "unknown";
                if (targetUser.EndsWith("$", StringComparison.Ordinal)) return null;

                bool localOrigin = string.IsNullOrEmpty(ipRaw) || IsLoopbackIp(ipRaw);
                string defaultFailBin = localOrigin ? "winlogon.exe" : "svchost.exe";
                if (string.IsNullOrEmpty(procPath)) procPath = ResolveDefaultSystemBinary(defaultFailBin);
                string procLeaf = ExtractProcessLeaf(procPath, defaultFailBin);

                bool isLocalAppProbe = localOrigin && IsProgrammaticLocalCaller(procLeaf, logonProc);
                string srcIp = localOrigin
                    ? (isLocalAppProbe ? ("Local Process: " + procLeaf) : "Physical / KVM Console")
                    : ipRaw;
                string acct = FormatAccount(targetDom, targetUser);
                string host = isLocalAppProbe
                    ? ("LSA Caller (" + (string.IsNullOrEmpty(logonProc) ? procLeaf : logonProc) + ")")
                    : ResolveHostOrGeoTag(srcIp, workstation);
                string failReason = DescribeNtStatusFailure(statusHex, subStatusHex);

                return new AccessLedgerEventRow
                {
                    RecordKey = "SEC:" + rid,
                    TimestampUtcIso = utcIso,
                    TimestampLocal = localStr,
                    VectorKind = "Failed",
                    EventCodeDisplay = isLocalAppProbe ? ("4625 (" + logonProc + ")") : ("4625 (Type " + logonTypeStr + ")"),
                    SourceIp = srcIp,
                    Hostname = host,
                    AccountDisplay = acct,
                    PrivilegeDisplay = "DENIED · " + failReason,
                    StatusBadge = "FAILED AUTH",
                    Detail = string.Format("Denied auth by {0}{1} targeting {2} ({3})",
                        procLeaf,
                        callerPid > 0 ? (" [PID " + callerPid + "]") : "",
                        acct,
                        failReason),
                    CallerPid = callerPid,
                    CallerProcessName = procLeaf,
                    CallerProcessPath = procPath,
                    AssociatedService = isLocalAppProbe ? ("Local LSA Caller (" + logonProc + ")") : "Windows Authentication / LSA",
                    FailureReason = failReason
                };
            }

            if (id == 4648 && props.Count >= 13)
            {
                string subjUser = SafeProp(props, 1);
                string subjDom = SafeProp(props, 2);
                string targetUser = SafeProp(props, 5);
                string targetDom = SafeProp(props, 6);
                string targetServer = SafeProp(props, 8);
                int callerPid = ParseEventPid(SafeProp(props, 10));
                string procPath = NormalizeProcessPath(SafeProp(props, 11));
                string ipRaw = NormalizeEventIp(SafeProp(props, 12));

                if (IsNoiseSystemAccount(subjUser, subjDom) && IsNoiseSystemAccount(targetUser, targetDom))
                {
                    return null;
                }
                if (subjUser.EndsWith("$", StringComparison.Ordinal) || targetUser.EndsWith("$", StringComparison.Ordinal))
                {
                    return null;
                }

                if (string.IsNullOrEmpty(procPath)) procPath = ResolveDefaultSystemBinary("seclogon.dll");
                string procLeaf = ExtractProcessLeaf(procPath, "runas.exe");
                string acct = FormatAccount(targetDom, targetUser);
                string subjAcct = FormatAccount(subjDom, subjUser);
                string srcIp = (string.IsNullOrEmpty(ipRaw) || IsLoopbackIp(ipRaw)) ? "Physical / KVM Console" : ipRaw;

                return new AccessLedgerEventRow
                {
                    RecordKey = "SEC:" + rid,
                    TimestampUtcIso = utcIso,
                    TimestampLocal = localStr,
                    VectorKind = "Elevation",
                    EventCodeDisplay = "4648 (RunAs)",
                    SourceIp = srcIp,
                    Hostname = ResolveHostOrGeoTag(srcIp, targetServer),
                    AccountDisplay = acct,
                    PrivilegeDisplay = "RunAs (" + procLeaf + ")",
                    StatusBadge = "ELEVATED",
                    Detail = subjAcct + " -> " + acct + " via " + procLeaf,
                    CallerPid = callerPid,
                    CallerProcessName = procLeaf,
                    CallerProcessPath = procPath,
                    AssociatedService = "seclogon (Secondary Logon / RunAs)"
                };
            }

            if (id == 4672 && props.Count >= 3)
            {
                string subjUser = SafeProp(props, 1);
                string subjDom = SafeProp(props, 2);
                if (IsNoiseSystemAccount(subjUser, subjDom)) return null;

                string acct = FormatAccount(subjDom, subjUser);
                string lsassPath = ResolveDefaultSystemBinary("lsass.exe");
                return new AccessLedgerEventRow
                {
                    RecordKey = "SEC:" + rid,
                    TimestampUtcIso = utcIso,
                    TimestampLocal = localStr,
                    VectorKind = "Elevation",
                    EventCodeDisplay = "4672 (Admin)",
                    SourceIp = "Local Token Elevation",
                    Hostname = Environment.MachineName,
                    AccountDisplay = acct,
                    PrivilegeDisplay = "UAC Admin Split-Token (4672)",
                    StatusBadge = "ADMIN TOKEN",
                    Detail = "Special Administrator privileges assigned to " + acct,
                    CallerPid = 0,
                    CallerProcessName = "lsass.exe",
                    CallerProcessPath = lsassPath,
                    AssociatedService = "SamSs / LSA Security Authority"
                };
            }

            return null;
        }

        private void TryIngestRdpSessionChannel(long afterRecordId, List<AccessLedgerEventRow> output, out long maxSeenRecordId)
        {
            maxSeenRecordId = afterRecordId;
            try
            {
                string channel = "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational";
                string xpath;
                bool initialBootstrap = (afterRecordId <= 0);
                if (initialBootstrap)
                {
                    long lookbackMs = (long)RetentionDays * 86400000L;
                    xpath = string.Format(
                        CultureInfo.InvariantCulture,
                        "*[System[(EventID=21 or EventID=22 or EventID=24 or EventID=25) and TimeCreated[timediff(@SystemTime) <= {0}]]]",
                        lookbackMs);
                }
                else
                {
                    xpath = string.Format(
                        CultureInfo.InvariantCulture,
                        "*[System[(EventID=21 or EventID=22 or EventID=24 or EventID=25) and (EventRecordID > {0})]]",
                        afterRecordId);
                }

                EventLogQuery q = new EventLogQuery(channel, PathType.LogName, xpath);
                q.ReverseDirection = initialBootstrap;
                int count = 0;
                List<AccessLedgerEventRow> batch = new List<AccessLedgerEventRow>();

                using (EventLogReader reader = new EventLogReader(q))
                {
                    EventRecord rec;
                    while (!_disposed && count < 1000 && (rec = reader.ReadEvent()) != null)
                    {
                        using (rec)
                        {
                            count++;
                            long rid = rec.RecordId.HasValue ? rec.RecordId.Value : 0L;
                            if (rid > maxSeenRecordId) maxSeenRecordId = rid;

                            IList<EventProperty> props = rec.Properties;
                            if (props == null || props.Count < 1) continue;
                            string rawUser = SafeProp(props, 0);
                            string sessionId = props.Count > 1 ? SafeProp(props, 1) : "";
                            string rawAddr = props.Count > 2 ? NormalizeEventIp(SafeProp(props, 2)) : "";
                            if (string.IsNullOrEmpty(rawUser) || IsNoiseSystemAccount(rawUser, "")) continue;

                            bool isLocal = string.IsNullOrEmpty(rawAddr) ||
                                           rawAddr.IndexOf("LOCAL", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                           IsLoopbackIp(rawAddr);
                            string vector = isLocal ? "Console" : "RDP";
                            string srcIp = isLocal ? "Physical / KVM Console" : rawAddr;

                            DateTime utc = rec.TimeCreated.HasValue ? rec.TimeCreated.Value.ToUniversalTime() : DateTime.UtcNow;
                            string action = rec.Id == 21 ? "Session Logon"
                                : (rec.Id == 25 ? "Session Reconnect"
                                : (rec.Id == 24 ? "Session Disconnect" : "Shell Start"));

                            // Only count 21 (Logon) and 25 (Reconnect) as primary access entries so 21+22 don't double-count
                            if (rec.Id == 22 || rec.Id == 24) continue;

                            string lsmBin = isLocal ? ResolveDefaultSystemBinary("winlogon.exe") : ResolveDefaultSystemBinary("svchost.exe");
                            string lsmLeaf = isLocal ? "winlogon.exe" : "svchost.exe";
                            batch.Add(new AccessLedgerEventRow
                            {
                                RecordKey = "LSM:" + rid,
                                TimestampUtcIso = utc.ToString("o", CultureInfo.InvariantCulture),
                                TimestampLocal = utc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture),
                                VectorKind = vector,
                                EventCodeDisplay = "TS-LSM " + rec.Id,
                                SourceIp = srcIp,
                                Hostname = ResolveHostOrGeoTag(srcIp, ""),
                                AccountDisplay = rawUser,
                                PrivilegeDisplay = "Interactive Session " + sessionId,
                                StatusBadge = rec.Id == 25 ? "RECONNECTED" : "SESSION ACTIVE",
                                Detail = vector + " " + action + " (" + rawUser + " · Session " + sessionId + ")",
                                CallerProcessName = lsmLeaf,
                                CallerProcessPath = lsmBin,
                                AssociatedService = isLocal ? "Winlogon Interactive Session" : "TermService (Remote Desktop Services)"
                            });
                        }
                    }
                }

                if (initialBootstrap && batch.Count > 1) batch.Reverse();
                output.AddRange(batch);
            }
            catch
            {
            }
        }

        private void TryIngestOpenSshChannel(long afterRecordId, List<AccessLedgerEventRow> output, out long maxSeenRecordId)
        {
            maxSeenRecordId = afterRecordId;
            try
            {
                string channel = "OpenSSH/Operational";
                string xpath = afterRecordId > 0
                    ? string.Format(CultureInfo.InvariantCulture, "*[System[(EventRecordID > {0})]]", afterRecordId)
                    : string.Format(CultureInfo.InvariantCulture, "*[System[TimeCreated[timediff(@SystemTime) <= {0}]]]", (long)RetentionDays * 86400000L);

                EventLogQuery q = new EventLogQuery(channel, PathType.LogName, xpath);
                bool initialBootstrap = (afterRecordId <= 0);
                q.ReverseDirection = initialBootstrap;
                int count = 0;
                List<AccessLedgerEventRow> batch = new List<AccessLedgerEventRow>();

                using (EventLogReader reader = new EventLogReader(q))
                {
                    EventRecord rec;
                    while (!_disposed && count < 800 && (rec = reader.ReadEvent()) != null)
                    {
                        using (rec)
                        {
                            count++;
                            long rid = rec.RecordId.HasValue ? rec.RecordId.Value : 0L;
                            if (rid > maxSeenRecordId) maxSeenRecordId = rid;

                            string msg = "";
                            try { msg = rec.FormatDescription() ?? ""; } catch { }
                            if (string.IsNullOrEmpty(msg) && rec.Properties != null && rec.Properties.Count > 0)
                            {
                                msg = SafeProp(rec.Properties, 0) + " " + (rec.Properties.Count > 1 ? SafeProp(rec.Properties, 1) : "");
                            }
                            if (string.IsNullOrEmpty(msg)) continue;

                            DateTime utc = rec.TimeCreated.HasValue ? rec.TimeCreated.Value.ToUniversalTime() : DateTime.UtcNow;
                            string sshBin = ResolveDefaultSystemBinary("OpenSSH\\sshd.exe");
                            Match okMatch = OpenSshSuccessRegex.Match(msg);
                            if (okMatch.Success)
                            {
                                string user = okMatch.Groups["user"].Value;
                                string ip = NormalizeEventIp(okMatch.Groups["ip"].Value);
                                string method = okMatch.Groups["method"].Value;
                                batch.Add(new AccessLedgerEventRow
                                {
                                    RecordKey = "SSH:" + rid,
                                    TimestampUtcIso = utc.ToString("o", CultureInfo.InvariantCulture),
                                    TimestampLocal = utc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture),
                                    VectorKind = "SSH",
                                    EventCodeDisplay = "OpenSSH (" + method + ")",
                                    SourceIp = string.IsNullOrEmpty(ip) ? "Remote SSH" : ip,
                                    Hostname = ResolveHostOrGeoTag(ip, ""),
                                    AccountDisplay = user,
                                    PrivilegeDisplay = "SSH Shell (" + method + ")",
                                    StatusBadge = "SSH AUTH",
                                    Detail = "OpenSSH accepted " + method + " for " + user + " from " + ip,
                                    CallerProcessName = "sshd.exe",
                                    CallerProcessPath = sshBin,
                                    AssociatedService = "sshd (OpenSSH SSH Server)"
                                });
                                continue;
                            }

                            Match failMatch = OpenSshFailRegex.Match(msg);
                            if (failMatch.Success)
                            {
                                string user = failMatch.Groups["user"].Value;
                                string ip = NormalizeEventIp(failMatch.Groups["ip"].Value);
                                batch.Add(new AccessLedgerEventRow
                                {
                                    RecordKey = "SSH:" + rid,
                                    TimestampUtcIso = utc.ToString("o", CultureInfo.InvariantCulture),
                                    TimestampLocal = utc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture),
                                    VectorKind = "Failed",
                                    EventCodeDisplay = "OpenSSH Denied",
                                    SourceIp = string.IsNullOrEmpty(ip) ? "Remote SSH" : ip,
                                    Hostname = ResolveHostOrGeoTag(ip, ""),
                                    AccountDisplay = user,
                                    PrivilegeDisplay = "DENIED · SSH Auth Rejected",
                                    StatusBadge = "SSH FAILED",
                                    Detail = "OpenSSH rejected auth for " + user + " from " + ip,
                                    CallerProcessName = "sshd.exe",
                                    CallerProcessPath = sshBin,
                                    AssociatedService = "sshd (OpenSSH SSH Server)",
                                    FailureReason = "SSH Credential Rejected"
                                });
                            }
                        }
                    }
                }

                if (initialBootstrap && batch.Count > 1) batch.Reverse();
                output.AddRange(batch);
            }
            catch
            {
            }
        }

        // =========================================================================
        // ENGINE 2: LIVE ACTIVE SESSION PROBE ENGINE (2.5s CACHE: WTS + 3389/22 SOCKETS)
        // =========================================================================
        private List<AccessLedgerEventRow> ProbeLiveActiveSessions()
        {
            DateTime nowUtc = DateTime.UtcNow;
            lock (_liveCacheLock)
            {
                if ((nowUtc - _lastLiveProbeUtc).TotalSeconds < 2.5)
                {
                    return new List<AccessLedgerEventRow>(_cachedLiveSessions);
                }
            }

            List<AccessLedgerEventRow> live = new List<AccessLedgerEventRow>();
            string nowIso = nowUtc.ToString("o", CultureInfo.InvariantCulture);
            string nowLocal = nowUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);

            // 1. WTS Active / Connected Interactive & RDP Sessions
            IntPtr pSessions = IntPtr.Zero;
            int count = 0;
            try
            {
                if (WTSEnumerateSessions(IntPtr.Zero, 0, 1, out pSessions, out count) && pSessions != IntPtr.Zero && count > 0)
                {
                    int rowSize = Marshal.SizeOf(typeof(WTS_SESSION_INFO));
                    for (int i = 0; i < count; i++)
                    {
                        IntPtr rowPtr = new IntPtr(pSessions.ToInt64() + (long)(i * rowSize));
                        WTS_SESSION_INFO si = (WTS_SESSION_INFO)Marshal.PtrToStructure(rowPtr, typeof(WTS_SESSION_INFO));
                        if (si.State != WTSActive && si.State != WTSConnected) continue;

                        string user = QueryWtsString(si.SessionId, WTSUserName);
                        if (string.IsNullOrEmpty(user)) continue;
                        string dom = QueryWtsString(si.SessionId, WTSDomainName);
                        if (IsNoiseSystemAccount(user, dom)) continue;

                        string station = QueryWtsString(si.SessionId, WTSWinStationName);
                        string clientIp = QueryWtsClientIp(si.SessionId);

                        bool isRdp = (!string.IsNullOrEmpty(clientIp) && !IsLoopbackIp(clientIp)) ||
                                     (station != null && station.IndexOf("RDP", StringComparison.OrdinalIgnoreCase) >= 0);

                        string vector = isRdp ? "RDP" : "Console";
                        string srcIp = isRdp
                            ? (!string.IsNullOrEmpty(clientIp) ? clientIp : "RDP Active Peer")
                            : "Physical / KVM Console";
                        string acct = FormatAccount(dom, user);

                        string wtsLeaf = isRdp ? "svchost.exe" : "winlogon.exe";
                        string wtsBin = ResolveDefaultSystemBinary(wtsLeaf);
                        live.Add(new AccessLedgerEventRow
                        {
                            RecordKey = "LIVE:WTS:" + si.SessionId,
                            TimestampUtcIso = nowIso,
                            TimestampLocal = nowLocal,
                            VectorKind = vector,
                            EventCodeDisplay = "WTS Session " + si.SessionId,
                            SourceIp = srcIp,
                            Hostname = ResolveHostOrGeoTag(srcIp, station),
                            AccountDisplay = acct,
                            PrivilegeDisplay = AdminPrivilegeGuard.IsCurrentProcessElevated() ? "UAC Admin Split-Token (Live)" : "Interactive Token",
                            StatusBadge = "● LIVE",
                            Detail = "Live " + vector + " session (" + acct + " · " + (station ?? ("Session " + si.SessionId)) + ")",
                            IsLive = true,
                            CallerProcessName = wtsLeaf,
                            CallerProcessPath = wtsBin,
                            AssociatedService = isRdp ? "TermService (Remote Desktop Services)" : "Winlogon Interactive Session"
                        });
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

            // 2. Correlate live inbound TCP/UDP 3389 and TCP/22 sockets from ConnectionTrackerEngine
            if (_getLiveConnections != null)
            {
                try
                {
                    List<ConnectionRecord> conns = _getLiveConnections();
                    if (conns != null)
                    {
                        HashSet<string> seenLivePeers = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                        for (int i = 0; i < live.Count; i++)
                        {
                            if (!string.IsNullOrEmpty(live[i].SourceIp))
                            {
                                seenLivePeers.Add(live[i].VectorKind + "|" + live[i].SourceIp);
                            }
                        }

                        string fallbackAcct = GetCurrentInteractiveAccountFallback();
                        for (int i = 0; i < conns.Count; i++)
                        {
                            ConnectionRecord c = conns[i];
                            if (c == null || string.IsNullOrEmpty(c.RemoteIp)) continue;
                            if (!string.Equals(c.Direction, "IN", StringComparison.OrdinalIgnoreCase)) continue;

                            int localPort = ExtractPortFromEndpoint(c.DestinationEndpoint, c.SourceEndpoint, c.RemotePort);
                            bool isRdpSock = (localPort == 3389 || c.RemotePort == 3389 ||
                                              (c.ServiceLabel != null && c.ServiceLabel.IndexOf("RDP", StringComparison.OrdinalIgnoreCase) >= 0));
                            bool isSshSock = (localPort == 22 ||
                                              (c.ProcessDisplay != null && c.ProcessDisplay.IndexOf("sshd", StringComparison.OrdinalIgnoreCase) >= 0));

                            if (!isRdpSock && !isSshSock) continue;

                            string vec = isSshSock ? "SSH" : "RDP";
                            string peerKey = vec + "|" + c.RemoteIp;
                            if (!seenLivePeers.Add(peerKey)) continue;

                            string sockProcName = !string.IsNullOrEmpty(c.ProcessDisplay)
                                ? c.ProcessDisplay
                                : (isSshSock ? "sshd.exe" : "svchost.exe");
                            string sockProcPath = !string.IsNullOrEmpty(c.ProcessPath)
                                ? c.ProcessPath
                                : ResolveDefaultSystemBinary(isSshSock ? "OpenSSH\\sshd.exe" : "svchost.exe");

                            live.Add(new AccessLedgerEventRow
                            {
                                RecordKey = "LIVE:SOCK:" + peerKey,
                                TimestampUtcIso = nowIso,
                                TimestampLocal = nowLocal,
                                VectorKind = vec,
                                EventCodeDisplay = vec + " (" + (c.Protocol ?? "TCP") + "/" + (isSshSock ? "22" : "3389") + ")",
                                SourceIp = c.RemoteIp,
                                Hostname = !string.IsNullOrEmpty(c.Domain) ? c.Domain : ResolveHostOrGeoTag(c.RemoteIp, c.CountryName),
                                AccountDisplay = fallbackAcct,
                                PrivilegeDisplay = sockProcName + (c.ProcessId > 0 ? (" · PID " + c.ProcessId) : ""),
                                StatusBadge = "● LIVE",
                                Detail = "Live inbound " + vec + " transport from " + c.RemoteIp + " (" + sockProcName + ")",
                                IsLive = true,
                                CallerPid = c.ProcessId,
                                CallerProcessName = sockProcName,
                                CallerProcessPath = sockProcPath,
                                AssociatedService = isSshSock ? "sshd (OpenSSH SSH Server)" : "TermService (Remote Desktop Services)"
                            });
                        }
                    }
                }
                catch
                {
                }
            }

            // Guarantee current local interactive user appears if WTS returned empty under constrained context
            if (live.Count == 0)
            {
                string curAcct = GetCurrentInteractiveAccountFallback();
                live.Add(new AccessLedgerEventRow
                {
                    RecordKey = "LIVE:SELF",
                    TimestampUtcIso = nowIso,
                    TimestampLocal = nowLocal,
                    VectorKind = "Console",
                    EventCodeDisplay = "Winlogon Live",
                    SourceIp = "Physical / KVM Console",
                    Hostname = Environment.MachineName,
                    AccountDisplay = curAcct,
                    PrivilegeDisplay = AdminPrivilegeGuard.IsCurrentProcessElevated() ? "UAC Admin Split-Token (Live)" : "Interactive Token",
                    StatusBadge = "● LIVE",
                    Detail = "Active local workstation session (" + curAcct + ")",
                    IsLive = true,
                    CallerProcessName = "winlogon.exe",
                    CallerProcessPath = ResolveDefaultSystemBinary("winlogon.exe"),
                    AssociatedService = "Winlogon Interactive Session"
                });
            }

            lock (_liveCacheLock)
            {
                _lastLiveProbeUtc = nowUtc;
                _cachedLiveSessions = new List<AccessLedgerEventRow>(live);
            }
            return live;
        }

        private static bool TryParseAccessBoundaryUtc(string rawText, out DateTime parsedUtc)
        {
            parsedUtc = DateTime.MinValue;
            if (string.IsNullOrWhiteSpace(rawText)) return false;
            string s = rawText.Trim();
            DateTime dt;
            if (s.EndsWith("Z", StringComparison.OrdinalIgnoreCase) || s.IndexOf('T') > 0)
            {
                if (DateTime.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out dt))
                {
                    parsedUtc = dt.Kind == DateTimeKind.Utc ? dt : dt.ToUniversalTime();
                    return true;
                }
            }
            if (DateTime.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.AssumeLocal, out dt) ||
                DateTime.TryParse(s, out dt))
            {
                parsedUtc = dt.Kind == DateTimeKind.Utc ? dt : dt.ToUniversalTime();
                return true;
            }
            return false;
        }

        public AccessTopologyReport QueryTopology(string windowPreset, string startLocalText, string endLocalText)
        {
            DateTime nowUtc = DateTime.UtcNow;
            DateTime startUtc;
            DateTime endUtc = nowUtc;
            string label = string.IsNullOrEmpty(windowPreset) ? "7d" : windowPreset.Trim();

            DateTime parsedStartUtc;
            DateTime parsedEndUtc;
            bool hasExplicitStart = TryParseAccessBoundaryUtc(startLocalText, out parsedStartUtc);
            bool hasExplicitEnd = TryParseAccessBoundaryUtc(endLocalText, out parsedEndUtc);

            if (hasExplicitStart || hasExplicitEnd)
            {
                endUtc = hasExplicitEnd ? parsedEndUtc : nowUtc;
                startUtc = hasExplicitStart ? parsedStartUtc : endUtc.AddDays(-90);
                if (endUtc < startUtc)
                {
                    DateTime swap = startUtc;
                    startUtc = endUtc;
                    endUtc = swap;
                }
                if (string.Equals(label, "Custom", StringComparison.OrdinalIgnoreCase) || string.IsNullOrEmpty(windowPreset))
                {
                    label = "Custom Window";
                }
            }
            else
            {
                if (string.Equals(label, "All", StringComparison.OrdinalIgnoreCase))
                {
                    startUtc = nowUtc.AddDays(-90);
                }
                else if (string.Equals(label, "1h", StringComparison.OrdinalIgnoreCase))
                {
                    startUtc = nowUtc.AddHours(-1);
                }
                else if (string.Equals(label, "6h", StringComparison.OrdinalIgnoreCase))
                {
                    startUtc = nowUtc.AddHours(-6);
                }
                else if (string.Equals(label, "12h", StringComparison.OrdinalIgnoreCase))
                {
                    startUtc = nowUtc.AddHours(-12);
                }
                else if (string.Equals(label, "Today", StringComparison.OrdinalIgnoreCase))
                {
                    startUtc = DateTime.Today.ToUniversalTime();
                }
                else if (string.Equals(label, "24h", StringComparison.OrdinalIgnoreCase))
                {
                    startUtc = nowUtc.AddHours(-24);
                }
                else if (string.Equals(label, "48h", StringComparison.OrdinalIgnoreCase))
                {
                    startUtc = nowUtc.AddHours(-48);
                }
                else if (string.Equals(label, "72h", StringComparison.OrdinalIgnoreCase))
                {
                    startUtc = nowUtc.AddHours(-72);
                }
                else if (string.Equals(label, "30d", StringComparison.OrdinalIgnoreCase))
                {
                    startUtc = DateTime.Today.AddDays(-29).ToUniversalTime();
                }
                else if (string.Equals(label, "90d", StringComparison.OrdinalIgnoreCase))
                {
                    startUtc = DateTime.Today.AddDays(-89).ToUniversalTime();
                }
                else
                {
                    label = "7d";
                    startUtc = DateTime.Today.AddDays(-6).ToUniversalTime();
                }
            }

            DateTime startLocal = startUtc.ToLocalTime();
            DateTime endLocal = endUtc.ToLocalTime();

            List<AccessLedgerEventRow> windowEvents = new List<AccessLedgerEventRow>();
            lock (_ledgerLock)
            {
                for (int i = 0; i < _ledgerEvents.Count; i++)
                {
                    AccessLedgerEventRow e = _ledgerEvents[i];
                    DateTime tsUtc;
                    if (!DateTime.TryParse(e.TimestampUtcIso, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out tsUtc))
                    {
                        continue;
                    }
                    if (tsUtc >= startUtc && tsUtc <= endUtc.AddMinutes(1))
                    {
                        windowEvents.Add(e);
                    }
                }
            }

            List<AccessLedgerEventRow> liveRows = ProbeLiveActiveSessions();
            return BuildReportFromEvents(
                windowEvents,
                liveRows,
                startLocal,
                endLocal,
                label,
                Environment.MachineName,
                _securityLogAccessible);
        }

        // =========================================================================
        // ENGINES 3, 4 & 5: 4-TIER TOPOLOGY GRAPH + TIMELINE + ATTRIBUTION MATRIX
        // =========================================================================
        public static AccessTopologyReport BuildReportFromEvents(
            List<AccessLedgerEventRow> historicalEvents,
            List<AccessLedgerEventRow> liveSessions,
            DateTime startLocal,
            DateTime endLocal,
            string windowLabel,
            string hostName,
            bool securityLogAccessible)
        {
            if (endLocal < startLocal) endLocal = startLocal.AddHours(1);
            bool hourly = (endLocal - startLocal).TotalHours <= 36.5;

            AccessTopologyReport rep = new AccessTopologyReport
            {
                GeneratedUtcIso = DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture),
                StartLocalDisplay = startLocal.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture),
                EndLocalDisplay = endLocal.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture),
                WindowLabel = string.IsNullOrEmpty(windowLabel) ? "7d" : windowLabel,
                HourlyGranularity = hourly,
                HostMachineLabel = string.IsNullOrEmpty(hostName) ? "LOCAL-HOST" : hostName,
                SecurityLogAccessible = securityLogAccessible
            };

            List<AccessLedgerEventRow> combined = new List<AccessLedgerEventRow>();
            if (historicalEvents != null) combined.AddRange(historicalEvents);

            HashSet<string> liveSourceKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            HashSet<string> liveVectorKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            HashSet<string> liveAccountKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            bool liveElevationActive = false;

            if (liveSessions != null)
            {
                rep.LiveSessionsCount = liveSessions.Count;
                for (int i = 0; i < liveSessions.Count; i++)
                {
                    AccessLedgerEventRow ls = liveSessions[i];
                    if (ls == null) continue;
                    if (!string.IsNullOrEmpty(ls.SourceIp)) liveSourceKeys.Add(ls.SourceIp);
                    if (!string.IsNullOrEmpty(ls.VectorKind)) liveVectorKeys.Add(ls.VectorKind);
                    if (!string.IsNullOrEmpty(ls.AccountDisplay)) liveAccountKeys.Add(ls.AccountDisplay);
                    if (ls.PrivilegeDisplay != null && ls.PrivilegeDisplay.IndexOf("Admin", StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        liveElevationActive = true;
                    }
                    combined.Add(ls);
                }
            }

            // Build Timeline Buckets (Engine 4)
            Dictionary<string, AccessTimelineBucket> bucketMap = new Dictionary<string, AccessTimelineBucket>(StringComparer.OrdinalIgnoreCase);
            if (hourly)
            {
                DateTime cursor = new DateTime(startLocal.Year, startLocal.Month, startLocal.Day, startLocal.Hour, 0, 0);
                int safety = 0;
                while (cursor <= endLocal && safety++ < 48)
                {
                    string key = cursor.ToString("yyyy-MM-dd HH", CultureInfo.InvariantCulture);
                    AccessTimelineBucket b = new AccessTimelineBucket
                    {
                        BucketKey = key,
                        ShortLabel = cursor.ToString("HH:00", CultureInfo.InvariantCulture),
                        DayFilterDate = cursor.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)
                    };
                    bucketMap[key] = b;
                    rep.TimelineBuckets.Add(b);
                    cursor = cursor.AddHours(1);
                }
            }
            else
            {
                DateTime dayCursor = startLocal.Date;
                DateTime endDay = endLocal.Date;
                int safety = 0;
                while (dayCursor <= endDay && safety++ < 100)
                {
                    string key = dayCursor.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
                    AccessTimelineBucket b = new AccessTimelineBucket
                    {
                        BucketKey = key,
                        ShortLabel = dayCursor.ToString("MM-dd", CultureInfo.InvariantCulture),
                        DayFilterDate = key
                    };
                    bucketMap[key] = b;
                    rep.TimelineBuckets.Add(b);
                    dayCursor = dayCursor.AddDays(1);
                }
            }

            // Aggregation maps for Graph Nodes, Edges, IP Matrix & Account Matrix
            Dictionary<string, AccessAttributionBar> ipBars = new Dictionary<string, AccessAttributionBar>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, AccessAttributionBar> acctBars = new Dictionary<string, AccessAttributionBar>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, AccessIpSummaryRow> ipSummaries = new Dictionary<string, AccessIpSummaryRow>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, HashSet<string>> ipVectors = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, HashSet<string>> ipAccounts = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);

            // Track last known source IP per account to attribute local 4672 elevation tokens back to their originating session
            Dictionary<string, string> lastSourceForAccount = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < combined.Count; i++)
            {
                AccessLedgerEventRow r = combined[i];
                if (r == null) continue;
                if (!string.IsNullOrEmpty(r.AccountDisplay) &&
                    !string.IsNullOrEmpty(r.SourceIp) &&
                    !string.Equals(r.SourceIp, "Local Token Elevation", StringComparison.OrdinalIgnoreCase))
                {
                    lastSourceForAccount[r.AccountDisplay] = r.SourceIp;
                }
            }

            Dictionary<string, AccessGraphNode> nodeMap = new Dictionary<string, AccessGraphNode>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, AccessGraphEdge> edgeMap = new Dictionary<string, AccessGraphEdge>(StringComparer.OrdinalIgnoreCase);

            for (int i = 0; i < combined.Count; i++)
            {
                AccessLedgerEventRow ev = combined[i];
                if (ev == null) continue;

                string vec = ev.VectorKind ?? "Console";
                string src = string.IsNullOrEmpty(ev.SourceIp) ? "Physical / KVM Console" : ev.SourceIp;
                string acct = string.IsNullOrEmpty(ev.AccountDisplay) ? "Unknown Account" : ev.AccountDisplay;

                if (string.IsNullOrEmpty(ev.CallerProcessName))
                {
                    if (!string.IsNullOrEmpty(ev.CallerProcessPath))
                    {
                        try { ev.CallerProcessName = Path.GetFileName(ev.CallerProcessPath); } catch { }
                    }
                    if (string.IsNullOrEmpty(ev.CallerProcessName))
                    {
                        if (string.Equals(vec, "SSH", StringComparison.OrdinalIgnoreCase))
                        {
                            ev.CallerProcessName = "sshd.exe";
                            if (string.IsNullOrEmpty(ev.CallerProcessPath)) ev.CallerProcessPath = @"C:\Windows\System32\OpenSSH\sshd.exe";
                            if (string.IsNullOrEmpty(ev.AssociatedService)) ev.AssociatedService = "sshd (OpenSSH SSH Server)";
                        }
                        else if (string.Equals(vec, "RDP", StringComparison.OrdinalIgnoreCase))
                        {
                            ev.CallerProcessName = "svchost.exe";
                            if (string.IsNullOrEmpty(ev.CallerProcessPath)) ev.CallerProcessPath = @"C:\Windows\System32\svchost.exe";
                            if (string.IsNullOrEmpty(ev.AssociatedService)) ev.AssociatedService = "TermService (Remote Desktop Services)";
                        }
                        else if (string.Equals(vec, "Console", StringComparison.OrdinalIgnoreCase))
                        {
                            ev.CallerProcessName = "winlogon.exe";
                            if (string.IsNullOrEmpty(ev.CallerProcessPath)) ev.CallerProcessPath = @"C:\Windows\System32\winlogon.exe";
                            if (string.IsNullOrEmpty(ev.AssociatedService)) ev.AssociatedService = "Windows Logon UI Host";
                        }
                        else
                        {
                            ev.CallerProcessName = "lsass.exe";
                            if (string.IsNullOrEmpty(ev.CallerProcessPath)) ev.CallerProcessPath = @"C:\Windows\System32\lsass.exe";
                            if (string.IsNullOrEmpty(ev.AssociatedService)) ev.AssociatedService = "LSA Security Subsystem";
                        }
                    }
                }

                if (string.Equals(src, "Local Token Elevation", StringComparison.OrdinalIgnoreCase))
                {
                    string mappedSrc;
                    if (lastSourceForAccount.TryGetValue(acct, out mappedSrc) && !string.IsNullOrEmpty(mappedSrc))
                    {
                        src = mappedSrc;
                    }
                    else
                    {
                        src = "Physical / KVM Console";
                    }
                }

                // KPI counters
                if (vec == "RDP") rep.TotalRdpEvents++;
                else if (vec == "SSH") rep.TotalSshEvents++;
                else if (vec == "Console") rep.TotalConsoleEvents++;
                else if (vec == "Elevation") rep.TotalElevationEvents++;
                else if (vec == "Failed") rep.TotalFailedProbes++;

                // Bucket into Timeline
                DateTime evLocal;
                if (DateTime.TryParse(ev.TimestampLocal, out evLocal))
                {
                    string bKey = hourly
                        ? evLocal.ToString("yyyy-MM-dd HH", CultureInfo.InvariantCulture)
                        : evLocal.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
                    AccessTimelineBucket bkt;
                    if (bucketMap.TryGetValue(bKey, out bkt))
                    {
                        IncrementVectorCounter(bkt, vec);
                    }
                }

                // Attribution Bars
                AccessAttributionBar ipBar;
                if (!ipBars.TryGetValue(src, out ipBar))
                {
                    ipBar = new AccessAttributionBar
                    {
                        Label = src,
                        SubLabel = ev.Hostname ?? "",
                        IsLive = liveSourceKeys.Contains(src)
                    };
                    ipBars[src] = ipBar;
                }
                if (ev.IsLive) ipBar.IsLive = true;
                IncrementBarCounter(ipBar, vec);

                AccessAttributionBar aBar;
                if (!acctBars.TryGetValue(acct, out aBar))
                {
                    aBar = new AccessAttributionBar
                    {
                        Label = acct,
                        IsLive = liveAccountKeys.Contains(acct)
                    };
                    acctBars[acct] = aBar;
                }
                if (ev.IsLive) aBar.IsLive = true;
                IncrementBarCounter(aBar, vec);

                // IP Summary Table
                AccessIpSummaryRow sum;
                if (!ipSummaries.TryGetValue(src, out sum))
                {
                    sum = new AccessIpSummaryRow
                    {
                        SourceDisplay = src,
                        HostnameOrGeo = string.IsNullOrEmpty(ev.Hostname) ? "—" : ev.Hostname,
                        LiveBadge = liveSourceKeys.Contains(src) ? "● LIVE" : "Historical",
                        FirstSeenLocal = ev.TimestampLocal,
                        LastSeenLocal = ev.TimestampLocal
                    };
                    ipSummaries[src] = sum;
                    ipVectors[src] = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    ipAccounts[src] = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                }
                if (ev.IsLive) sum.LiveBadge = "● LIVE";
                if (!string.IsNullOrEmpty(ev.CallerProcessName) && (string.IsNullOrEmpty(sum.CallerProcessName) || ev.IsLive))
                {
                    sum.CallerPid = ev.CallerPid;
                    sum.CallerProcessName = ev.CallerProcessName;
                    sum.CallerProcessPath = ev.CallerProcessPath;
                }
                if (!string.IsNullOrEmpty(ev.TimestampLocal))
                {
                    if (string.CompareOrdinal(ev.TimestampLocal, sum.FirstSeenLocal) < 0) sum.FirstSeenLocal = ev.TimestampLocal;
                    if (string.CompareOrdinal(ev.TimestampLocal, sum.LastSeenLocal) > 0) sum.LastSeenLocal = ev.TimestampLocal;
                }
                ipVectors[src].Add(vec);
                ipAccounts[src].Add(acct);
                if (vec == "Failed") sum.FailedCount++;
                else if (vec == "Elevation") sum.ElevationCount++;
                else sum.AuthCount++;

                // 4-Tier Topology Graph Synthesis (Engine 3)
                SynthesizeTopologyChain(nodeMap, edgeMap, ev, src, vec, acct, liveSourceKeys, liveVectorKeys, liveAccountKeys, liveElevationActive);
            }

            // Finalize IP Summary Strings
            foreach (KeyValuePair<string, AccessIpSummaryRow> kv in ipSummaries)
            {
                string key = kv.Key;
                AccessIpSummaryRow row = kv.Value;
                row.VectorsSummary = JoinSet(ipVectors[key]);
                row.AccountsSummary = JoinSet(ipAccounts[key]);
                rep.IpSummaryRows.Add(row);
            }
            rep.IpSummaryRows.Sort(delegate(AccessIpSummaryRow a, AccessIpSummaryRow b)
            {
                int liveCmp = (b.LiveBadge == "● LIVE" ? 1 : 0).CompareTo(a.LiveBadge == "● LIVE" ? 1 : 0);
                if (liveCmp != 0) return liveCmp;
                return (b.AuthCount + b.FailedCount + b.ElevationCount).CompareTo(a.AuthCount + a.FailedCount + a.ElevationCount);
            });

            foreach (AccessAttributionBar b in ipBars.Values) rep.SourceIpBars.Add(b);
            rep.SourceIpBars.Sort(delegate(AccessAttributionBar a, AccessAttributionBar b)
            {
                int lc = (b.IsLive ? 1 : 0).CompareTo(a.IsLive ? 1 : 0);
                if (lc != 0) return lc;
                return b.TotalCount.CompareTo(a.TotalCount);
            });

            foreach (AccessAttributionBar b in acctBars.Values) rep.AccountBars.Add(b);
            rep.AccountBars.Sort(delegate(AccessAttributionBar a, AccessAttributionBar b)
            {
                int lc = (b.IsLive ? 1 : 0).CompareTo(a.IsLive ? 1 : 0);
                if (lc != 0) return lc;
                return b.TotalCount.CompareTo(a.TotalCount);
            });

            // Sort Graph Nodes cleanly by Tier -> Live -> EventCount
            foreach (AccessGraphNode n in nodeMap.Values) rep.GraphNodes.Add(n);
            rep.GraphNodes.Sort(delegate(AccessGraphNode a, AccessGraphNode b)
            {
                int tc = a.Tier.CompareTo(b.Tier);
                if (tc != 0) return tc;
                int lc = (b.IsLive ? 1 : 0).CompareTo(a.IsLive ? 1 : 0);
                if (lc != 0) return lc;
                int fc = (a.IsFailed ? 1 : 0).CompareTo(b.IsFailed ? 1 : 0);
                if (fc != 0) return fc;
                return b.EventCount.CompareTo(a.EventCount);
            });

            foreach (AccessGraphEdge e in edgeMap.Values) rep.GraphEdges.Add(e);

            // Event Ledger Rows (newest first, capped at 500)
            combined.Sort(delegate(AccessLedgerEventRow a, AccessLedgerEventRow b)
            {
                int lc = (b.IsLive ? 1 : 0).CompareTo(a.IsLive ? 1 : 0);
                if (lc != 0) return lc;
                return string.CompareOrdinal(b.TimestampUtcIso ?? "", a.TimestampUtcIso ?? "");
            });
            int maxLedger = Math.Min(500, combined.Count);
            for (int i = 0; i < maxLedger; i++)
            {
                rep.EventLedgerRows.Add(combined[i]);
            }

            rep.StatusNote = securityLogAccessible
                ? string.Format("{0} live session(s) · {1} security/session events correlated", rep.LiveSessionsCount, combined.Count)
                : string.Format("{0} live session(s) active (TS-LSM + WTS + Sockets; run service elevated for full Security 4624/4625 history)", rep.LiveSessionsCount);

            return rep;
        }

        private static void SynthesizeTopologyChain(
            Dictionary<string, AccessGraphNode> nodeMap,
            Dictionary<string, AccessGraphEdge> edgeMap,
            AccessLedgerEventRow ev,
            string src,
            string vec,
            string acct,
            HashSet<string> liveSources,
            HashSet<string> liveVectors,
            HashSet<string> liveAccounts,
            bool liveElevationActive)
        {
            // Tier 0: Source IP, Local Process Caller, or Physical/KVM Console
            string srcId = "src_" + SanitizeId(src);
            bool isLocalProcSrc = src.StartsWith("Local Process:", StringComparison.OrdinalIgnoreCase);
            bool isConsoleSrc = src.IndexOf("Console", StringComparison.OrdinalIgnoreCase) >= 0;
            AccessGraphNode srcNode;
            if (!nodeMap.TryGetValue(srcId, out srcNode))
            {
                string srcKind = vec == "Failed" ? "SourceFailed"
                    : ((isConsoleSrc || isLocalProcSrc) ? "SourceConsole" : (vec == "SSH" ? "SourceSsh" : "SourceRdp"));
                string srcCallout = isLocalProcSrc
                    ? "LOCAL PROCESS AUTH CALLER"
                    : (vec == "Failed" ? "PRE-AUTH PROBE SOURCE" : (isConsoleSrc ? "LOCAL CONSOLE ORIGIN" : "REMOTE CLIENT SOURCE"));
                string parsedCc = "";
                if (!string.IsNullOrEmpty(ev.Hostname))
                {
                    int lp = ev.Hostname.LastIndexOf('(');
                    int rp = lp >= 0 ? ev.Hostname.IndexOf(')', lp + 1) : -1;
                    if (lp >= 0 && rp == lp + 3 && char.IsLetter(ev.Hostname[lp + 1]) && char.IsLetter(ev.Hostname[lp + 2]))
                    {
                        parsedCc = ev.Hostname.Substring(lp + 1, 2).ToUpperInvariant();
                    }
                }
                srcNode = new AccessGraphNode
                {
                    Id = srcId,
                    Tier = 0,
                    Kind = srcKind,
                    Callout = srcCallout,
                    Title = src,
                    Subtitle = !string.IsNullOrEmpty(ev.Hostname) ? ev.Hostname : "Originating Endpoint",
                    DetailLine1 = "Last seen: " + (ev.TimestampLocal ?? "—"),
                    SourceIp = src,
                    CountryCode = parsedCc,
                    CountryName = !string.IsNullOrEmpty(parsedCc) ? CountryCatalog.GetCleanFullCountryName(parsedCc, null) : "",
                    IsLive = liveSources.Contains(src) || ev.IsLive,
                    IsFailed = (vec == "Failed"),
                    CallerPid = ev.CallerPid,
                    CallerProcessName = ev.CallerProcessName,
                    CallerProcessPath = ev.CallerProcessPath,
                    AssociatedService = ev.AssociatedService
                };
                nodeMap[srcId] = srcNode;
            }
            srcNode.EventCount++;
            if (ev.IsLive) srcNode.IsLive = true;
            if (!string.IsNullOrEmpty(ev.CallerProcessName))
            {
                if (string.IsNullOrEmpty(srcNode.CallerProcessName) || ev.IsLive || ev.CallerPid > 0)
                {
                    srcNode.CallerPid = ev.CallerPid;
                    srcNode.CallerProcessName = ev.CallerProcessName;
                    srcNode.CallerProcessPath = ev.CallerProcessPath;
                    srcNode.AssociatedService = ev.AssociatedService;
                }
            }
            if (vec != "Failed")
            {
                srcNode.IsFailed = false;
                if (srcNode.Kind == "SourceFailed")
                {
                    srcNode.Kind = (isConsoleSrc || isLocalProcSrc) ? "SourceConsole" : (vec == "SSH" ? "SourceSsh" : "SourceRdp");
                    srcNode.Callout = isLocalProcSrc ? "LOCAL PROCESS AUTH CALLER" : (isConsoleSrc ? "LOCAL CONSOLE ORIGIN" : "REMOTE CLIENT SOURCE");
                }
            }
            string procTag = !string.IsNullOrEmpty(srcNode.CallerProcessName)
                ? (" · " + srcNode.CallerProcessName + (srcNode.CallerPid > 0 ? ("(" + srcNode.CallerPid + ")") : ""))
                : "";
            srcNode.DetailLine2 = string.Format("{0} event{1}{2}{3}",
                srcNode.EventCount,
                srcNode.EventCount == 1 ? "" : "s",
                procTag,
                srcNode.IsLive ? " · ● LIVE" : "");
            srcNode.FullDetailsText = string.Format(
                "Origin Source:     {0}\nHostname / Geo:    {1}\nCaller Binary:     {2}\nCaller PID:        {3}\nAssociated Svc:    {4}\nLive Status:       {5}\nTotal Events:      {6}\nLatest Activity:   {7}\nFailure / Status:  {8}\nLast Event Detail: {9}",
                srcNode.Title,
                srcNode.Subtitle,
                !string.IsNullOrEmpty(srcNode.CallerProcessPath) ? srcNode.CallerProcessPath : (srcNode.CallerProcessName ?? "—"),
                srcNode.CallerPid > 0 ? srcNode.CallerPid.ToString() : "Historical / System",
                srcNode.AssociatedService ?? "—",
                srcNode.IsLive ? "ACTIVE LIVE SESSION" : "Historical",
                srcNode.EventCount,
                ev.TimestampLocal,
                !string.IsNullOrEmpty(ev.FailureReason) ? ev.FailureReason : ev.StatusBadge,
                ev.Detail);

            // Tier 1: Entry Vector
            string effectiveVec = vec;
            if (isLocalProcSrc)
            {
                effectiveVec = "LocalLsa";
            }
            else if (vec == "Elevation")
            {
                effectiveVec = isConsoleSrc ? "Console" : "RDP";
            }
            else if (vec == "Failed")
            {
                effectiveVec = (ev.EventCodeDisplay != null && ev.EventCodeDisplay.IndexOf("SSH", StringComparison.OrdinalIgnoreCase) >= 0)
                    ? "SSH"
                    : (isConsoleSrc ? "Console" : "RDP");
            }

            string vecId = "vec_" + effectiveVec.ToLowerInvariant();
            AccessGraphNode vecNode;
            if (!nodeMap.TryGetValue(vecId, out vecNode))
            {
                string vTitle = effectiveVec == "RDP"
                    ? "Remote Desktop (3389)"
                    : (effectiveVec == "SSH"
                        ? "OpenSSH Server (22)"
                        : (effectiveVec == "LocalLsa" ? "Local LSA / API Auth" : "Local Console / Winlogon"));
                string vSub = effectiveVec == "RDP"
                    ? "TermService · TCP/UDP 3389"
                    : (effectiveVec == "SSH"
                        ? "sshd.exe · TCP/22 Shell"
                        : (effectiveVec == "LocalLsa" ? "lsass.exe · LsaLogonUser / SSPI" : "winlogon.exe · Physical / KVM"));
                string vKind = effectiveVec == "RDP" ? "VectorRdp" : (effectiveVec == "SSH" ? "VectorSsh" : "VectorConsole");
                string vDefBin = effectiveVec == "RDP" ? "svchost.exe"
                    : (effectiveVec == "SSH" ? "OpenSSH\\sshd.exe"
                    : (effectiveVec == "LocalLsa" ? "lsass.exe" : "winlogon.exe"));

                vecNode = new AccessGraphNode
                {
                    Id = vecId,
                    Tier = 1,
                    Kind = vKind,
                    Callout = "HOST ENTRY VECTOR",
                    Title = vTitle,
                    Subtitle = vSub,
                    IsLive = liveVectors.Contains(effectiveVec) || ev.IsLive,
                    CallerPid = ev.CallerPid,
                    CallerProcessName = ExtractProcessLeaf(vDefBin, "lsass.exe"),
                    CallerProcessPath = !string.IsNullOrEmpty(ev.CallerProcessPath) && !isLocalProcSrc ? ev.CallerProcessPath : ResolveDefaultSystemBinary(vDefBin),
                    AssociatedService = effectiveVec == "RDP" ? "TermService" : (effectiveVec == "SSH" ? "sshd" : "Winlogon / LSA")
                };
                nodeMap[vecId] = vecNode;
            }
            vecNode.EventCount++;
            if (ev.IsLive)
            {
                vecNode.IsLive = true;
                if (ev.CallerPid > 0) vecNode.CallerPid = ev.CallerPid;
            }
            vecNode.DetailLine1 = string.Format("{0} vector event{1} · {2}", vecNode.EventCount, vecNode.EventCount == 1 ? "" : "s", vecNode.CallerProcessName ?? "Service");
            vecNode.DetailLine2 = vecNode.IsLive ? "Status: ● LIVE TRANSPORT ACTIVE" : "Status: Monitored Entry Channel";
            if (string.IsNullOrEmpty(vecNode.DetailLine3))
            {
                string svcInst = ProcessForensicsAnalyzer.ResolveQuickServiceOrBinaryInstalledDisplay(vecNode.AssociatedService, vecNode.CallerProcessPath);
                if (!string.IsNullOrEmpty(svcInst))
                {
                    vecNode.DetailLine3 = "Installed: " + svcInst;
                }
            }
            vecNode.FullDetailsText = string.Format(
                "Entry Vector:    {0}\nTransport / Svc: {1}\nService Binary:  {2}\nInstalled:       {3}\nActive PID:      {4}\nLive State:      {5}\nCorrelated Hits: {6}",
                vecNode.Title, vecNode.Subtitle, vecNode.CallerProcessPath ?? "—", !string.IsNullOrEmpty(vecNode.DetailLine3) ? vecNode.DetailLine3.Replace("Installed: ", "") : "—", vecNode.CallerPid, vecNode.IsLive ? "LIVE ACTIVE" : "Historical", vecNode.EventCount);

            // Edge: Tier 0 -> Tier 1
            string edge01Kind = vec == "Failed" ? "Failed" : effectiveVec;
            UpsertEdge(edgeMap, srcId, vecId, edge01Kind, vec == "Failed", ev.IsLive);

            // Failed pre-auth attempts stop at the Entry Vector gate
            if (vec == "Failed")
            {
                return;
            }

            // Tier 2: Authenticated Windows Account
            string acctId = "acct_" + SanitizeId(acct);
            AccessGraphNode acctNode;
            if (!nodeMap.TryGetValue(acctId, out acctNode))
            {
                acctNode = new AccessGraphNode
                {
                    Id = acctId,
                    Tier = 2,
                    Kind = "Account",
                    Callout = "AUTHENTICATED ACCOUNT",
                    Title = acct,
                    Subtitle = "Windows Security Principal",
                    AccountName = acct,
                    IsLive = liveAccounts.Contains(acct) || ev.IsLive,
                    CallerPid = ev.CallerPid,
                    CallerProcessName = ev.CallerProcessName,
                    CallerProcessPath = ev.CallerProcessPath,
                    AssociatedService = ev.AssociatedService
                };
                nodeMap[acctId] = acctNode;
            }
            acctNode.EventCount++;
            if (ev.IsLive)
            {
                acctNode.IsLive = true;
                if (!string.IsNullOrEmpty(ev.CallerProcessName))
                {
                    acctNode.CallerPid = ev.CallerPid;
                    acctNode.CallerProcessName = ev.CallerProcessName;
                    acctNode.CallerProcessPath = ev.CallerProcessPath;
                }
            }
            acctNode.DetailLine1 = string.Format("{0} session/token event{1}", acctNode.EventCount, acctNode.EventCount == 1 ? "" : "s");
            acctNode.DetailLine2 = "Last: " + (ev.TimestampLocal ?? "—");
            acctNode.FullDetailsText = string.Format(
                "Windows Account: {0}\nSession Binary:  {1}\nLive Session:    {2}\nEvent Count:     {3}\nLatest Activity: {4}\nPrivilege Info:  {5}",
                acctNode.Title, acctNode.CallerProcessPath ?? acctNode.CallerProcessName ?? "—", acctNode.IsLive ? "ACTIVE LIVE" : "Historical", acctNode.EventCount, ev.TimestampLocal, ev.PrivilegeDisplay);

            // Edge: Tier 1 -> Tier 2
            UpsertEdge(edgeMap, vecId, acctId, effectiveVec, false, ev.IsLive);

            // Tier 3: Privilege Switch & Admin Token Elevation
            bool isElev = (vec == "Elevation") ||
                          (ev.IsLive && ev.PrivilegeDisplay != null && ev.PrivilegeDisplay.IndexOf("Admin", StringComparison.OrdinalIgnoreCase) >= 0);
            if (isElev)
            {
                bool isRunAs = ev.EventCodeDisplay != null && ev.EventCodeDisplay.IndexOf("4648", StringComparison.OrdinalIgnoreCase) >= 0;
                string privId = isRunAs ? "priv_runas_4648" : "priv_uac_admin_4672";
                AccessGraphNode privNode;
                if (!nodeMap.TryGetValue(privId, out privNode))
                {
                    string pBin = isRunAs
                        ? (!string.IsNullOrEmpty(ev.CallerProcessPath) ? ev.CallerProcessPath : ResolveDefaultSystemBinary("runas.exe"))
                        : ResolveDefaultSystemBinary("lsass.exe");
                    privNode = new AccessGraphNode
                    {
                        Id = privId,
                        Tier = 3,
                        Kind = "PrivAdmin",
                        Callout = "PRIVILEGE ELEVATION",
                        Title = isRunAs ? "RunAs Explicit Creds (4648)" : "Admin Split-Token (4672)",
                        Subtitle = isRunAs ? "Credential Switch / Lateral RunAs" : "SeDebug / High-Integrity Admin Token",
                        IsLive = liveElevationActive || ev.IsLive,
                        CallerPid = ev.CallerPid,
                        CallerProcessName = ExtractProcessLeaf(pBin, isRunAs ? "runas.exe" : "lsass.exe"),
                        CallerProcessPath = pBin,
                        AssociatedService = isRunAs ? "seclogon (Secondary Logon)" : "LSA / UAC AppInfo"
                    };
                    nodeMap[privId] = privNode;
                }
                privNode.EventCount++;
                if (ev.IsLive) privNode.IsLive = true;
                privNode.DetailLine1 = string.Format("{0} elevation grant{1} · {2}", privNode.EventCount, privNode.EventCount == 1 ? "" : "s", privNode.CallerProcessName ?? "lsass.exe");
                privNode.DetailLine2 = "Account: " + acct;
                privNode.FullDetailsText = string.Format(
                    "Privilege Tier:  {0}\nMechanism:       {1}\nAuthority Binary:{2}\nLast Account:    {3}\nTotal Grants:    {4}\nLatest Timestamp:{5}",
                    privNode.Title, privNode.Subtitle, privNode.CallerProcessPath ?? "—", acct, privNode.EventCount, ev.TimestampLocal);

                UpsertEdge(edgeMap, acctId, privId, "Elevation", false, ev.IsLive);
            }
        }

        private static void UpsertEdge(
            Dictionary<string, AccessGraphEdge> edgeMap,
            string fromId,
            string toId,
            string vectorKind,
            bool isFailed,
            bool isLive)
        {
            string key = fromId + "->" + toId + ":" + (isFailed ? "FAIL" : "OK");
            AccessGraphEdge edge;
            if (!edgeMap.TryGetValue(key, out edge))
            {
                edge = new AccessGraphEdge
                {
                    FromId = fromId,
                    ToId = toId,
                    VectorKind = vectorKind,
                    IsFailed = isFailed,
                    IsLive = isLive
                };
                edgeMap[key] = edge;
            }
            edge.EventCount++;
            if (isLive) edge.IsLive = true;

            if (isFailed)
            {
                edge.Label = string.Format("DENIED ({0})", edge.EventCount);
            }
            else if (vectorKind == "Elevation")
            {
                edge.Label = edge.IsLive ? "● ADMIN LIVE" : string.Format("Elevated ({0})", edge.EventCount);
            }
            else
            {
                edge.Label = edge.IsLive
                    ? ("● " + vectorKind + " LIVE")
                    : string.Format("{0} ({1})", vectorKind, edge.EventCount);
            }
        }

        private static void IncrementVectorCounter(AccessTimelineBucket b, string vec)
        {
            if (vec == "RDP") b.RdpCount++;
            else if (vec == "SSH") b.SshCount++;
            else if (vec == "Console") b.ConsoleCount++;
            else if (vec == "Elevation") b.ElevationCount++;
            else if (vec == "Failed") b.FailedCount++;
        }

        private static void IncrementBarCounter(AccessAttributionBar b, string vec)
        {
            if (vec == "RDP") b.RdpCount++;
            else if (vec == "SSH") b.SshCount++;
            else if (vec == "Console") b.ConsoleCount++;
            else if (vec == "Elevation") b.ElevationCount++;
            else if (vec == "Failed") b.FailedCount++;
        }

        private static string JoinSet(HashSet<string> set)
        {
            if (set == null || set.Count == 0) return "—";
            List<string> items = new List<string>(set);
            items.Sort(StringComparer.OrdinalIgnoreCase);
            return string.Join(", ", items.ToArray());
        }

        private static string SanitizeId(string raw)
        {
            if (string.IsNullOrEmpty(raw)) return "none";
            StringBuilder sb = new StringBuilder(raw.Length);
            for (int i = 0; i < raw.Length; i++)
            {
                char c = raw[i];
                if (char.IsLetterOrDigit(c)) sb.Append(char.ToLowerInvariant(c));
                else sb.Append('_');
            }
            return sb.ToString();
        }

        private static string SafeProp(IList<EventProperty> props, int idx)
        {
            if (props == null || idx < 0 || idx >= props.Count || props[idx] == null || props[idx].Value == null)
            {
                return "";
            }
            return (Convert.ToString(props[idx].Value) ?? "").Trim();
        }

        private static int ParseEventPid(string raw)
        {
            if (string.IsNullOrEmpty(raw) || raw == "-") return 0;
            string s = raw.Trim();
            int pid;
            if (s.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
            {
                if (int.TryParse(s.Substring(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out pid))
                {
                    return pid > 0 ? pid : 0;
                }
            }
            if (int.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out pid))
            {
                return pid > 0 ? pid : 0;
            }
            return 0;
        }

        private static string NormalizeProcessPath(string raw)
        {
            if (string.IsNullOrEmpty(raw) || raw == "-") return "";
            return raw.Trim().Trim('"');
        }

        private static string ExtractProcessLeaf(string pathOrName, string fallback)
        {
            if (string.IsNullOrEmpty(pathOrName) || pathOrName == "-") return fallback;
            try
            {
                string leaf = Path.GetFileName(pathOrName);
                if (!string.IsNullOrEmpty(leaf)) return leaf;
            }
            catch { }
            return fallback;
        }

        private static string ResolveDefaultSystemBinary(string relativeSys32)
        {
            try
            {
                string sys = Environment.SystemDirectory;
                if (!string.IsNullOrEmpty(sys))
                {
                    string candidate = Path.Combine(sys, relativeSys32);
                    if (File.Exists(candidate)) return candidate;
                }
            }
            catch { }
            return @"C:\Windows\System32\" + relativeSys32;
        }

        private static bool IsProgrammaticLocalCaller(string procLeaf, string logonProc)
        {
            if (!string.IsNullOrEmpty(logonProc) &&
                string.Equals(logonProc.Trim(), "WSPCAuth", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
            if (string.IsNullOrEmpty(procLeaf)) return false;
            if (string.Equals(procLeaf, "winlogon.exe", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(procLeaf, "LogonUI.exe", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(procLeaf, "lsass.exe", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(procLeaf, "svchost.exe", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
            return true;
        }

        private static string DescribeNtStatusFailure(string statusHex, string subStatusHex)
        {
            string code = (!string.IsNullOrEmpty(subStatusHex) && !string.Equals(subStatusHex, "0x0", StringComparison.OrdinalIgnoreCase) && subStatusHex != "-")
                ? subStatusHex.ToLowerInvariant()
                : (statusHex ?? "").ToLowerInvariant();
            if (string.IsNullOrEmpty(code) || code == "-") return "Rejected";

            if (code == "0xc000000d") return "0xC000000D (Invalid Auth Buffer)";
            if (code == "0xc000006a") return "0xC000006A (Bad Password)";
            if (code == "0xc0000064") return "0xC0000064 (Unknown User)";
            if (code == "0xc000006d") return "0xC000006D (Bad Username/Auth)";
            if (code == "0xc0000234") return "0xC0000234 (Account Locked Out)";
            if (code == "0xc0000072") return "0xC0000072 (Account Disabled)";
            if (code == "0xc0000193") return "0xC0000193 (Account Expired)";
            if (code == "0xc0000071") return "0xC0000071 (Password Expired)";
            return code.ToUpperInvariant();
        }

        private static string NormalizeEventIp(string raw)
        {
            if (string.IsNullOrEmpty(raw)) return "";
            string s = raw.Trim();
            if (s == "-" || s == "::" || s == "0.0.0.0") return "";
            IPAddress parsed;
            if (IPAddress.TryParse(s, out parsed))
            {
                parsed = GeoIpDatabase.UnwrapIpv4Mapped(parsed);
                return parsed.ToString();
            }
            return s;
        }

        private static bool IsLoopbackIp(string ip)
        {
            if (string.IsNullOrEmpty(ip)) return true;
            return ip == "127.0.0.1" || ip == "::1" || ip.StartsWith("127.", StringComparison.Ordinal);
        }

        private static bool IsNoiseSystemAccount(string user, string domain)
        {
            if (string.IsNullOrEmpty(user) || user == "-") return true;
            if (user.EndsWith("$", StringComparison.Ordinal)) return true;
            if (string.Equals(user, "SYSTEM", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(user, "LOCAL SERVICE", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(user, "NETWORK SERVICE", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(user, "ANONYMOUS LOGON", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
            if (user.StartsWith("DWM-", StringComparison.OrdinalIgnoreCase) ||
                user.StartsWith("UMFD-", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
            if (!string.IsNullOrEmpty(domain) &&
                (string.Equals(domain, "Window Manager", StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(domain, "Font Driver Host", StringComparison.OrdinalIgnoreCase)))
            {
                return true;
            }
            return false;
        }

        private static string FormatAccount(string domain, string user)
        {
            if (string.IsNullOrEmpty(user)) return "Unknown";
            if (string.IsNullOrEmpty(domain) || domain == "-" || string.Equals(domain, "NT AUTHORITY", StringComparison.OrdinalIgnoreCase))
            {
                return user;
            }
            return domain + "\\" + user;
        }

        private string ResolveHostOrGeoTag(string srcIp, string workstationHint)
        {
            if (!string.IsNullOrEmpty(workstationHint) && workstationHint != "-")
            {
                return workstationHint;
            }
            if (string.IsNullOrEmpty(srcIp) || srcIp.IndexOf("Console", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                return Environment.MachineName;
            }
            if (_geoDb != null)
            {
                GeoLookupResult geo = _geoDb.Lookup(srcIp);
                if (geo.IsLocalOrPrivate) return "Local / Private LAN";
                if (!string.IsNullOrEmpty(geo.CountryName))
                {
                    return geo.CountryName + " (" + geo.CountryCode + ")";
                }
            }
            return "Remote Peer";
        }

        private static string QueryWtsString(int sessionId, int infoClass)
        {
            IntPtr buf = IntPtr.Zero;
            uint bytes = 0;
            try
            {
                if (WTSQuerySessionInformation(IntPtr.Zero, sessionId, infoClass, out buf, out bytes) && buf != IntPtr.Zero && bytes > 1)
                {
                    return (Marshal.PtrToStringAnsi(buf) ?? "").Trim();
                }
            }
            catch
            {
            }
            finally
            {
                if (buf != IntPtr.Zero) WTSFreeMemory(buf);
            }
            return "";
        }

        private static string QueryWtsClientIp(int sessionId)
        {
            IntPtr addrBuf = IntPtr.Zero;
            uint addrBytes = 0;
            try
            {
                if (WTSQuerySessionInformation(IntPtr.Zero, sessionId, WTSClientAddress, out addrBuf, out addrBytes) &&
                    addrBuf != IntPtr.Zero &&
                    addrBytes >= (uint)Marshal.SizeOf(typeof(WTS_CLIENT_ADDRESS)))
                {
                    WTS_CLIENT_ADDRESS wca = (WTS_CLIENT_ADDRESS)Marshal.PtrToStructure(addrBuf, typeof(WTS_CLIENT_ADDRESS));
                    if (wca.AddressFamily == 2 && wca.Address != null && wca.Address.Length >= 6)
                    {
                        IPAddress v4 = new IPAddress(new byte[] { wca.Address[2], wca.Address[3], wca.Address[4], wca.Address[5] });
                        string s = v4.ToString();
                        if (s != "0.0.0.0" && !s.StartsWith("127.", StringComparison.Ordinal))
                        {
                            return s;
                        }
                    }
                }
            }
            catch
            {
            }
            finally
            {
                if (addrBuf != IntPtr.Zero) WTSFreeMemory(addrBuf);
            }
            return "";
        }

        private static int ExtractPortFromEndpoint(string primaryEp, string secondaryEp, int fallbackPort)
        {
            int p = ParseEndpointPort(primaryEp);
            if (p > 0) return p;
            p = ParseEndpointPort(secondaryEp);
            if (p > 0) return p;
            return fallbackPort;
        }

        private static int ParseEndpointPort(string ep)
        {
            if (string.IsNullOrEmpty(ep)) return 0;
            int colon = ep.LastIndexOf(':');
            if (colon <= 0 || colon + 1 >= ep.Length) return 0;
            int port;
            if (int.TryParse(ep.Substring(colon + 1), out port)) return port;
            return 0;
        }

        private static string GetCurrentInteractiveAccountFallback()
        {
            try
            {
                WindowsIdentity id = WindowsIdentity.GetCurrent();
                if (id != null && !string.IsNullOrEmpty(id.Name))
                {
                    return id.Name;
                }
            }
            catch
            {
            }
            return Environment.MachineName + "\\" + Environment.UserName;
        }

        public void Dispose()
        {
            _disposed = true;
            try { _wakeEvent.Set(); } catch { }
            try { _wakeEvent.Close(); } catch { }
        }
    }
}
