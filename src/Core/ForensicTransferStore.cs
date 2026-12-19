using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Web.Script.Serialization;

namespace WinSecurePC.Core
{
    public sealed class ForensicTransferRecord
    {
        public string SessionId { get; set; }
        public string FirstSeenUtcIso { get; set; }
        public string LastSeenUtcIso { get; set; }
        public string ConnectionType { get; set; }   // Ethernet, Wi-Fi, VPN, Container / VM
        public string InterfaceName { get; set; }
        public string InterfaceMac { get; set; }     // Local hardware NIC MAC for this interface
        public string InterfaceLinkSpeed { get; set; }
        public string Direction { get; set; }        // OUT or IN
        public string Protocol { get; set; }         // TCP, TCP6, UDP, UDP6
        public string LocalIp { get; set; }
        public int LocalPort { get; set; }
        public string RemoteIp { get; set; }
        public int RemotePort { get; set; }
        public string PortAndService { get; set; }   // e.g. TCP/443 (HTTPS)
        public string MacAddress { get; set; }       // LAN peer MAC or GW/NIC MAC
        public string CountryCode { get; set; }
        public string CountryName { get; set; }
        public string SiteOrDomain { get; set; }
        public int ProcessId { get; set; }
        public string ProcessName { get; set; }
        public string ProcessPath { get; set; }
        public string ActorCategory { get; set; }    // Browser, Service, Process, System
        public string ActorDisplay { get; set; }     // e.g. msedge.exe (14208) [Browser]
        public string Verdict { get; set; }

        public bool ByteTelemetryMeasured { get; set; }
        public string TelemetryNote { get; set; }    // "Kernel TCP EStats", "UDP (Unmetered)", "Admin Req"
        public long BytesReceived { get; set; }
        public long BytesSent { get; set; }
        public long TotalBytes { get; set; }
        public double AvgBytesPerSec { get; set; }
        public double PeakBytesPerSec { get; set; }
        public double LastBytesPerSec { get; set; }
        public bool IsActiveNow { get; set; }

        [ScriptIgnore]
        public string DisplayDateTime
        {
            get
            {
                return UserDisplaySettings.Current.FormatRecordDateTime(
                    !string.IsNullOrEmpty(LastSeenUtcIso) ? LastSeenUtcIso : FirstSeenUtcIso,
                    null,
                    null);
            }
        }

        [ScriptIgnore]
        public string DisplayFirstSeen
        {
            get
            {
                return UserDisplaySettings.Current.FormatRecordDateTime(FirstSeenUtcIso, null, null);
            }
        }

        [ScriptIgnore]
        public string InterfaceSummaryDisplay
        {
            get
            {
                string n = string.IsNullOrEmpty(InterfaceName) ? (ConnectionType ?? "NIC") : InterfaceName;
                if (!string.IsNullOrEmpty(InterfaceLinkSpeed) && InterfaceLinkSpeed != "—" &&
                    n.IndexOf(InterfaceLinkSpeed, StringComparison.OrdinalIgnoreCase) < 0)
                {
                    return n + " (" + InterfaceLinkSpeed + ")";
                }
                return n;
            }
        }

        [ScriptIgnore]
        public string InterfaceTooltipDisplay
        {
            get
            {
                return string.Format("{0}  [{1}]\nLocal IP: {2}\nInterface MAC: {3}",
                    InterfaceSummaryDisplay,
                    string.IsNullOrEmpty(ConnectionType) ? "Network" : ConnectionType,
                    LocalIpDisplay,
                    InterfaceMacDisplay);
            }
        }

        [ScriptIgnore]
        public string CompactActorDisplay
        {
            get
            {
                string raw = !string.IsNullOrWhiteSpace(ActorDisplay) ? ActorDisplay.Trim() : (ProcessName ?? "System");
                if (raw.EndsWith(" [Process]", StringComparison.OrdinalIgnoreCase))
                {
                    raw = raw.Substring(0, raw.Length - 10).TrimEnd();
                }
                else if (raw.EndsWith(" [Service]", StringComparison.OrdinalIgnoreCase) &&
                         raw.IndexOf('[') < raw.Length - 10)
                {
                    raw = raw.Substring(0, raw.Length - 10).TrimEnd();
                }
                return raw;
            }
        }

        [ScriptIgnore]
        public string LocalIpDisplay
        {
            get { return string.IsNullOrEmpty(LocalIp) ? "—" : LocalIp; }
        }

        [ScriptIgnore]
        public string InterfaceMacDisplay
        {
            get
            {
                if (!string.IsNullOrEmpty(InterfaceMac) && InterfaceMac != "—")
                {
                    return InterfaceMac;
                }
                if (!string.IsNullOrEmpty(MacAddress) && MacAddress.StartsWith("NIC ", StringComparison.OrdinalIgnoreCase))
                {
                    return MacAddress.Substring(4).Trim();
                }
                return "—";
            }
        }

        [ScriptIgnore]
        public string DisplaySite
        {
            get
            {
                return string.IsNullOrWhiteSpace(SiteOrDomain) ? "—" : SiteOrDomain;
            }
        }

        [ScriptIgnore]
        public string RemoteIpWithCountry
        {
            get
            {
                string ip = string.IsNullOrEmpty(RemoteIp) ? "—" : RemoteIp;
                if (!string.IsNullOrEmpty(CountryCode) && CountryCode != "--")
                {
                    return ip + " (" + CountryCode + ")";
                }
                return ip;
            }
        }

        [ScriptIgnore]
        public bool CanWhoisRemoteIp
        {
            get
            {
                string ip;
                return WhoisLookupHelper.TryExtractPublicWhoisIp(RemoteIp, null, CountryCode, out ip);
            }
        }

        [ScriptIgnore]
        public string DomainRegistrationSummary
        {
            get { return DomainInfrastructureResolver.GetFastOrQueueAsync(DisplaySite, RemoteIp).RegistrationSummary; }
        }

        [ScriptIgnore]
        public string AuthoritativeDnsSummary
        {
            get { return DomainInfrastructureResolver.GetFastOrQueueAsync(DisplaySite, RemoteIp).AuthoritativeDnsSummary; }
        }

        [ScriptIgnore]
        public string WebHostingSummary
        {
            get { return DomainInfrastructureResolver.GetFastOrQueueAsync(DisplaySite, RemoteIp).WebHostingSummary; }
        }

        [ScriptIgnore]
        public string DomainInfraTooltip
        {
            get { return DomainInfrastructureResolver.GetFastOrQueueAsync(DisplaySite, RemoteIp).BuildFullThreeLayerReportText(); }
        }

        [ScriptIgnore]
        public string DownloadedDisplay
        {
            get
            {
                if (!ByteTelemetryMeasured)
                {
                    return string.IsNullOrEmpty(TelemetryNote) ? "UNMEASURED" : TelemetryNote;
                }
                return ForensicTransferStore.FormatByteSize(BytesReceived);
            }
        }

        [ScriptIgnore]
        public string UploadedDisplay
        {
            get
            {
                if (!ByteTelemetryMeasured)
                {
                    return "—";
                }
                return ForensicTransferStore.FormatByteSize(BytesSent);
            }
        }

        [ScriptIgnore]
        public string TotalDataDisplay
        {
            get
            {
                if (!ByteTelemetryMeasured)
                {
                    return string.IsNullOrEmpty(TelemetryNote) ? "UNMEASURED" : TelemetryNote;
                }
                return ForensicTransferStore.FormatByteSize(TotalBytes);
            }
        }

        [ScriptIgnore]
        public string SpeedDisplay
        {
            get
            {
                if (!ByteTelemetryMeasured)
                {
                    return "—";
                }
                double shownAvg = IsActiveNow && LastBytesPerSec > 0 ? LastBytesPerSec : AvgBytesPerSec;
                if (PeakBytesPerSec <= 0.5 && shownAvg <= 0.5)
                {
                    return "0 B/s";
                }
                if (PeakBytesPerSec > shownAvg * 1.15 && PeakBytesPerSec >= 1024.0)
                {
                    return string.Format("{0} (pk {1})",
                        NetworkProfileInspector.FormatByteRate(shownAvg),
                        NetworkProfileInspector.FormatByteRate(PeakBytesPerSec));
                }
                return NetworkProfileInspector.FormatByteRate(Math.Max(shownAvg, PeakBytesPerSec));
            }
        }
    }

    public sealed class ForensicInterfaceBreakdownRow
    {
        public string InterfaceName { get; set; }
        public string ConnectionType { get; set; }
        public string IpAddress { get; set; }
        public string MacAddress { get; set; }
        public string LinkSpeed { get; set; }
        public bool IsUp { get; set; }
        public int MatchedSessions { get; set; }
        public int MeasuredSessions { get; set; }
        public long QueriedBytesReceived { get; set; }
        public long QueriedBytesSent { get; set; }
        public long QueriedTotalBytes { get; set; }
        public string QueriedTotalText { get; set; }
        public double PeakBytesPerSec { get; set; }
        public long OsTotalBytes { get; set; }
        public string OsTotalText { get; set; }
    }

    public sealed class ForensicTransferQueryReport
    {
        public string SelectedInterfaceFilter { get; set; }
        public string ActiveInterfaceName { get; set; }
        public string ActiveConnectionType { get; set; }
        public string ActiveInterfaceIp { get; set; }
        public string ActiveInterfaceMac { get; set; }
        public string ActiveInterfaceLinkSpeed { get; set; }
        public long ActiveInterfaceRxBytes { get; set; }
        public long ActiveInterfaceTxBytes { get; set; }
        public long ActiveInterfaceTotalBytes { get; set; }
        public string ActiveInterfaceTotalText { get; set; }
        public bool SocketEstatsActive { get; set; }
        public string TimezoneLabel { get; set; }
        public string QueryWindowSummary { get; set; }

        public int MatchedRecordsCount { get; set; }
        public int MeasuredRecordsCount { get; set; }
        public long QueriedBytesReceived { get; set; }
        public long QueriedBytesSent { get; set; }
        public long QueriedTotalBytes { get; set; }
        public double QueriedPeakBytesPerSec { get; set; }

        public List<ForensicInterfaceBreakdownRow> InterfaceBreakdowns { get; set; }
        public List<ForensicTransferRecord> Records { get; set; }

        public ForensicTransferQueryReport()
        {
            InterfaceBreakdowns = new List<ForensicInterfaceBreakdownRow>();
            Records = new List<ForensicTransferRecord>();
        }
    }

    /// <summary>
    /// Kernel-backed Per-Socket TCP Extended Statistics (GetPerTcpConnectionEStats / GetPerTcp6ConnectionEStats)
    /// and persistent forensic data transfer ledger (logs/forensic-transfers.jsonl).
    /// Strictly honors Data Integrity: only real kernel/OS measured byte counts are reported; unmeasured UDP or
    /// non-elevated sockets are explicitly marked ByteTelemetryMeasured = false rather than synthesized.
    /// </summary>
    public sealed class ForensicTransferStore
    {
        private const int TcpConnectionEstatsData = 1;
        private const int MaxInMemorySessions = 4500;
        private const long MaxTailReadBytes = 6L * 1024L * 1024L;
        private const long AutoRolloverLedgerBytes = 50L * 1024L * 1024L;

        [StructLayout(LayoutKind.Sequential)]
        private struct MIB_TCPROW_ESTATS
        {
            public uint dwState;
            public uint dwLocalAddr;
            public uint dwLocalPort;
            public uint dwRemoteAddr;
            public uint dwRemotePort;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct MIB_TCP6ROW_ESTATS
        {
            public int State;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
            public byte[] LocalAddr;
            public uint dwLocalScopeId;
            public uint dwLocalPort;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
            public byte[] RemoteAddr;
            public uint dwRemoteScopeId;
            public uint dwRemotePort;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct TCP_ESTATS_DATA_RW_v0
        {
            public byte EnableCollection;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct TCP_ESTATS_DATA_ROD_v0
        {
            public ulong DataBytesOut;
            public ulong DataSegsOut;
            public ulong DataBytesIn;
            public ulong DataSegsIn;
            public ulong SegsOut;
            public ulong SegsIn;
            public uint SoftErrors;
            public uint SoftErrorReason;
            public uint SndUna;
            public uint SndNxt;
            public uint SndMax;
            public ulong ThruBytesAcked;
            public uint RcvNxt;
            public ulong ThruBytesReceived;
        }

        [DllImport("iphlpapi.dll", ExactSpelling = true)]
        private static extern uint SetPerTcpConnectionEStats(
            ref MIB_TCPROW_ESTATS Row,
            int EstatsType,
            IntPtr Rw,
            uint RwVersion,
            uint RwSize,
            uint Offset);

        [DllImport("iphlpapi.dll", ExactSpelling = true)]
        private static extern uint GetPerTcpConnectionEStats(
            ref MIB_TCPROW_ESTATS Row,
            int EstatsType,
            IntPtr Rw,
            uint RwVersion,
            uint RwSize,
            IntPtr Ros,
            uint RosVersion,
            uint RosSize,
            IntPtr Rod,
            uint RodVersion,
            uint RodSize);

        [DllImport("iphlpapi.dll", ExactSpelling = true)]
        private static extern uint SetPerTcp6ConnectionEStats(
            ref MIB_TCP6ROW_ESTATS Row,
            int EstatsType,
            IntPtr Rw,
            uint RwVersion,
            uint RwSize,
            uint Offset);

        [DllImport("iphlpapi.dll", ExactSpelling = true)]
        private static extern uint GetPerTcp6ConnectionEStats(
            ref MIB_TCP6ROW_ESTATS Row,
            int EstatsType,
            IntPtr Rw,
            uint RwVersion,
            uint RwSize,
            IntPtr Ros,
            uint RosVersion,
            uint RosSize,
            IntPtr Rod,
            uint RodVersion,
            uint RodSize);

        private sealed class LiveSocketState
        {
            public ForensicTransferRecord Record;
            public DateTime FirstSeenUtc;
            public DateTime LastSampleUtc;
            public long PrevRx;
            public long PrevTx;
            public bool EstatsEnabled;
            public bool DirtyForDisk;
            public DateTime LastFlushedUtc;
        }

        private static readonly HashSet<string> KnownBrowsers = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe",
            "vivaldi.exe", "iexplore.exe", "arc.exe", "waterfox.exe", "tor.exe", "webview2.exe", "msedgewebview2.exe"
        };

        private static readonly HashSet<string> KnownServiceHosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "svchost.exe", "services.exe", "lsass.exe", "spoolsv.exe", "wininit.exe",
            "searchindexer.exe", "taskhostw.exe", "MsMpEng.exe", "NisSrv.exe", "WinSecurePC.Service.exe"
        };

        private readonly string _ledgerPath;
        private readonly object _sync = new object();
        private readonly Dictionary<string, LiveSocketState> _liveSockets = new Dictionary<string, LiveSocketState>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, ForensicTransferRecord> _historyById = new Dictionary<string, ForensicTransferRecord>(StringComparer.OrdinalIgnoreCase);
        private readonly List<ForensicTransferRecord> _historyOrdered = new List<ForensicTransferRecord>();
        private DateTime _lastPeriodicFlushUtc = DateTime.MinValue;
        private long _lastLoadedLedgerBytes = -1;
        private volatile bool _estatsAvailable;
        private bool _estatsAccessDeniedObserved;

        public string LedgerFilePath { get { return _ledgerPath; } }
        public bool IsSocketEstatsAvailable { get { return _estatsAvailable; } }

        public ForensicTransferStore(string logDir)
        {
            string dir = string.IsNullOrEmpty(logDir) ? Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "logs") : logDir;
            try
            {
                if (!Directory.Exists(dir)) Directory.CreateDirectory(dir);
            }
            catch { }
            _ledgerPath = Path.Combine(dir, "forensic-transfers.jsonl");
            LoadPersistedLedgerTail();
        }

        public static string FormatByteSize(long bytes)
        {
            if (bytes <= 0) return "0 B";
            if (bytes < 1024L) return bytes.ToString("N0", CultureInfo.InvariantCulture) + " B";
            double kb = bytes / 1024.0;
            if (kb < 1024.0) return kb.ToString(kb < 100.0 ? "0.0" : "0", CultureInfo.InvariantCulture) + " KB";
            double mb = kb / 1024.0;
            if (mb < 1024.0) return mb.ToString("0.00", CultureInfo.InvariantCulture) + " MB";
            double gb = mb / 1024.0;
            if (gb < 1024.0) return gb.ToString("0.00", CultureInfo.InvariantCulture) + " GB";
            double tb = gb / 1024.0;
            return tb.ToString("0.00", CultureInfo.InvariantCulture) + " TB";
        }

        public static string ClassifyActorCategory(int pid, string processName)
        {
            string p = (processName ?? "").Trim();
            int bracketIdx = p.IndexOf(" [", StringComparison.Ordinal);
            if (bracketIdx > 0)
            {
                p = p.Substring(0, bracketIdx).Trim();
            }
            if (pid <= 4 || string.Equals(p, "System", StringComparison.OrdinalIgnoreCase))
                return "System Kernel";
            if (KnownBrowsers.Contains(p))
                return "Browser";
            if (KnownServiceHosts.Contains(p) || p.EndsWith("Service.exe", StringComparison.OrdinalIgnoreCase) || p.EndsWith("svc.exe", StringComparison.OrdinalIgnoreCase))
                return "Service";
            return "Process";
        }

        private void LoadPersistedLedgerTail()
        {
            try
            {
                if (!File.Exists(_ledgerPath)) return;
                FileInfo fi = new FileInfo(_ledgerPath);
                if (fi.Length == _lastLoadedLedgerBytes) return;
                string[] lines;
                using (FileStream fs = new FileStream(_ledgerPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    long len = fs.Length;
                    bool seekedMidFile = false;
                    if (len > MaxTailReadBytes)
                    {
                        fs.Seek(len - MaxTailReadBytes, SeekOrigin.Begin);
                        seekedMidFile = true;
                    }
                    using (StreamReader sr = new StreamReader(fs, Encoding.UTF8))
                    {
                        if (seekedMidFile)
                        {
                            // Discard partial first line after mid-file byte seek so JSON parsing aligns cleanly on '\n'
                            sr.ReadLine();
                        }
                        List<string> all = new List<string>(MaxInMemorySessions + 512);
                        string ln;
                        while ((ln = sr.ReadLine()) != null)
                        {
                            all.Add(ln);
                        }
                        lines = all.ToArray();
                    }
                }
                int start = Math.Max(0, lines.Length - MaxInMemorySessions);
                JavaScriptSerializer ser = new JavaScriptSerializer();
                lock (_sync)
                {
                    _lastLoadedLedgerBytes = fi.Length;
                    for (int i = start; i < lines.Length; i++)
                    {
                        string line = (lines[i] ?? "").Trim();
                        if (line.Length < 2 || line[0] != '{') continue;
                        try
                        {
                            ForensicTransferRecord rec = ser.Deserialize<ForensicTransferRecord>(line);
                            if (rec == null || string.IsNullOrEmpty(rec.SessionId)) continue;
                            if (!_liveSockets.ContainsKey(rec.SessionId))
                            {
                                rec.IsActiveNow = false;
                                UpsertHistoryLocked(rec);
                            }
                        }
                        catch { }
                    }
                }
            }
            catch
            {
            }
        }

        private void UpsertHistoryLocked(ForensicTransferRecord rec)
        {
            ForensicTransferRecord existing;
            if (_historyById.TryGetValue(rec.SessionId, out existing))
            {
                CopyRecordFields(rec, existing);
                return;
            }

            if (_historyOrdered.Count >= MaxInMemorySessions)
            {
                ForensicTransferRecord oldest = _historyOrdered[0];
                _historyOrdered.RemoveAt(0);
                if (oldest != null && !string.IsNullOrEmpty(oldest.SessionId))
                {
                    _historyById.Remove(oldest.SessionId);
                }
            }

            ForensicTransferRecord stored = CloneRecord(rec);
            _historyById[stored.SessionId] = stored;
            _historyOrdered.Add(stored);
        }

        private static ushort HostToNetworkPort(int port)
        {
            return (ushort)(((port & 0xFF) << 8) | ((port >> 8) & 0xFF));
        }

        private bool TrySampleTcpV4SocketBytes(string localIpStr, int localPort, string remoteIpStr, int remotePort, uint tcpState, ref bool alreadyEnabled, out long bytesIn, out long bytesOut, out string note)
        {
            bytesIn = 0;
            bytesOut = 0;
            note = "UNMEASURED";

            IPAddress lip, rip;
            if (!IPAddress.TryParse(localIpStr, out lip) || lip.AddressFamily != AddressFamily.InterNetwork) return false;
            if (!IPAddress.TryParse(remoteIpStr, out rip) || rip.AddressFamily != AddressFamily.InterNetwork) return false;

            MIB_TCPROW_ESTATS row = new MIB_TCPROW_ESTATS
            {
                dwState = tcpState > 0 ? tcpState : 5u, // 5 = MIB_TCP_STATE_ESTAB
                dwLocalAddr = BitConverter.ToUInt32(lip.GetAddressBytes(), 0),
                dwLocalPort = HostToNetworkPort(localPort),
                dwRemoteAddr = BitConverter.ToUInt32(rip.GetAddressBytes(), 0),
                dwRemotePort = HostToNetworkPort(remotePort)
            };

            int rwSize = Marshal.SizeOf(typeof(TCP_ESTATS_DATA_RW_v0));
            int rodSize = Marshal.SizeOf(typeof(TCP_ESTATS_DATA_ROD_v0));
            IntPtr rwPtr = Marshal.AllocHGlobal(rwSize);
            IntPtr rodPtr = Marshal.AllocHGlobal(rodSize);
            try
            {
                if (!alreadyEnabled && !_estatsAccessDeniedObserved)
                {
                    Marshal.WriteByte(rwPtr, 1);
                    uint setRc = SetPerTcpConnectionEStats(ref row, TcpConnectionEstatsData, rwPtr, 0, (uint)rwSize, 0);
                    if (setRc == 0)
                    {
                        alreadyEnabled = true;
                        _estatsAvailable = true;
                    }
                    else if (setRc == 5) // ERROR_ACCESS_DENIED
                    {
                        _estatsAccessDeniedObserved = true;
                    }
                }

                Marshal.WriteByte(rwPtr, 0);
                uint getRc = GetPerTcpConnectionEStats(
                    ref row,
                    TcpConnectionEstatsData,
                    rwPtr, 0, (uint)rwSize,
                    IntPtr.Zero, 0, 0,
                    rodPtr, 0, (uint)rodSize);

                if (getRc != 0)
                {
                    note = _estatsAccessDeniedObserved ? "Admin/Svc Req" : "Socket Closed";
                    return false;
                }

                byte enabledFlag = Marshal.ReadByte(rwPtr);
                if (enabledFlag == 0)
                {
                    if (!_estatsAccessDeniedObserved)
                    {
                        Marshal.WriteByte(rwPtr, 1);
                        uint retryRc = SetPerTcpConnectionEStats(ref row, TcpConnectionEstatsData, rwPtr, 0, (uint)rwSize, 0);
                        if (retryRc == 0)
                        {
                            alreadyEnabled = true;
                            _estatsAvailable = true;
                            getRc = GetPerTcpConnectionEStats(
                                ref row,
                                TcpConnectionEstatsData,
                                rwPtr, 0, (uint)rwSize,
                                IntPtr.Zero, 0, 0,
                                rodPtr, 0, (uint)rodSize);
                            enabledFlag = getRc == 0 ? Marshal.ReadByte(rwPtr) : (byte)0;
                        }
                        else if (retryRc == 5)
                        {
                            _estatsAccessDeniedObserved = true;
                        }
                    }
                }

                if (enabledFlag == 0)
                {
                    note = _estatsAccessDeniedObserved ? "Admin/Svc Req" : "EStats Off";
                    return false;
                }

                TCP_ESTATS_DATA_ROD_v0 rod = (TCP_ESTATS_DATA_ROD_v0)Marshal.PtrToStructure(rodPtr, typeof(TCP_ESTATS_DATA_ROD_v0));
                bytesIn = (long)Math.Min((ulong)long.MaxValue, rod.DataBytesIn);
                bytesOut = (long)Math.Min((ulong)long.MaxValue, rod.DataBytesOut);
                alreadyEnabled = true;
                _estatsAvailable = true;
                note = "Kernel TCP EStats";
                return true;
            }
            catch
            {
                note = "EStats Unavailable";
                return false;
            }
            finally
            {
                Marshal.FreeHGlobal(rodPtr);
                Marshal.FreeHGlobal(rwPtr);
            }
        }

        private bool TrySampleTcpV6SocketBytes(byte[] localAddr16, uint localScopeId, int localPort, byte[] remoteAddr16, uint remoteScopeId, int remotePort, int tcpState, ref bool alreadyEnabled, out long bytesIn, out long bytesOut, out string note)
        {
            bytesIn = 0;
            bytesOut = 0;
            note = "UNMEASURED";
            if (localAddr16 == null || localAddr16.Length != 16 || remoteAddr16 == null || remoteAddr16.Length != 16)
                return false;

            MIB_TCP6ROW_ESTATS row6 = new MIB_TCP6ROW_ESTATS
            {
                State = tcpState > 0 ? tcpState : 5,
                LocalAddr = localAddr16,
                dwLocalScopeId = localScopeId,
                dwLocalPort = HostToNetworkPort(localPort),
                RemoteAddr = remoteAddr16,
                dwRemoteScopeId = remoteScopeId,
                dwRemotePort = HostToNetworkPort(remotePort)
            };

            int rwSize = Marshal.SizeOf(typeof(TCP_ESTATS_DATA_RW_v0));
            int rodSize = Marshal.SizeOf(typeof(TCP_ESTATS_DATA_ROD_v0));
            IntPtr rwPtr = Marshal.AllocHGlobal(rwSize);
            IntPtr rodPtr = Marshal.AllocHGlobal(rodSize);
            try
            {
                if (!alreadyEnabled && !_estatsAccessDeniedObserved)
                {
                    Marshal.WriteByte(rwPtr, 1);
                    uint setRc = SetPerTcp6ConnectionEStats(ref row6, TcpConnectionEstatsData, rwPtr, 0, (uint)rwSize, 0);
                    if (setRc == 0)
                    {
                        alreadyEnabled = true;
                        _estatsAvailable = true;
                    }
                    else if (setRc == 5)
                    {
                        _estatsAccessDeniedObserved = true;
                    }
                }

                Marshal.WriteByte(rwPtr, 0);
                uint getRc = GetPerTcp6ConnectionEStats(
                    ref row6,
                    TcpConnectionEstatsData,
                    rwPtr, 0, (uint)rwSize,
                    IntPtr.Zero, 0, 0,
                    rodPtr, 0, (uint)rodSize);
                if (getRc != 0 || Marshal.ReadByte(rwPtr) == 0)
                {
                    note = _estatsAccessDeniedObserved ? "Admin/Svc Req" : "EStats Off";
                    return false;
                }

                TCP_ESTATS_DATA_ROD_v0 rod = (TCP_ESTATS_DATA_ROD_v0)Marshal.PtrToStructure(rodPtr, typeof(TCP_ESTATS_DATA_ROD_v0));
                bytesIn = (long)Math.Min((ulong)long.MaxValue, rod.DataBytesIn);
                bytesOut = (long)Math.Min((ulong)long.MaxValue, rod.DataBytesOut);
                alreadyEnabled = true;
                _estatsAvailable = true;
                note = "Kernel TCP6 EStats";
                return true;
            }
            catch
            {
                note = "EStats Unavailable";
                return false;
            }
            finally
            {
                Marshal.FreeHGlobal(rodPtr);
                Marshal.FreeHGlobal(rwPtr);
            }
        }

        public void UpdateFromLiveConnections(
            List<ConnectionRecord> activeConnections,
            NetworkProfileInspector netInspector,
            DateTime nowUtc)
        {
            if (activeConnections == null) return;

            List<ForensicTransferRecord> toFlush = new List<ForensicTransferRecord>();
            HashSet<string> seenKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            lock (_sync)
            {
                for (int i = 0; i < activeConnections.Count; i++)
                {
                    ConnectionRecord c = activeConnections[i];
                    if (c == null || string.IsNullOrEmpty(c.Key)) continue;
                    seenKeys.Add(c.Key);

                    LiveSocketState st;
                    bool isNew = !_liveSockets.TryGetValue(c.Key, out st);

                    string localIp = ExtractHostFromEndpoint(c.LocalEndpoint);
                    int localPort = ExtractPortFromEndpoint(c.LocalEndpoint);
                    AdapterEndpointMeta nicMeta = netInspector != null
                        ? netInspector.ResolveAdapterForFlow(localIp, c.RemoteIp, c.InterfaceName)
                        : null;
                    if ((string.IsNullOrEmpty(localIp) || localIp == "0.0.0.0" || localIp == "::") &&
                        nicMeta != null && !string.IsNullOrEmpty(nicMeta.LocalIp))
                    {
                        localIp = nicMeta.LocalIp;
                    }
                    string connType = (nicMeta != null && !string.IsNullOrEmpty(nicMeta.ConnectionTypeLabel))
                        ? nicMeta.ConnectionTypeLabel
                        : (!string.IsNullOrEmpty(c.AdapterCategory) ? c.AdapterCategory : "Ethernet");
                    string ifName = (nicMeta != null && !string.IsNullOrEmpty(nicMeta.AdapterName))
                        ? nicMeta.AdapterName
                        : (!string.IsNullOrEmpty(c.InterfaceName) ? c.InterfaceName : "Active NIC");
                    string ifMac = (nicMeta != null && !string.IsNullOrEmpty(nicMeta.MacAddress))
                        ? nicMeta.MacAddress
                        : "—";
                    string ifSpeed = (nicMeta != null && !string.IsNullOrEmpty(nicMeta.LinkSpeedLabel))
                        ? nicMeta.LinkSpeedLabel
                        : "";
                    string mac = netInspector != null
                        ? netInspector.ResolveForensicMacForFlow(c.RemoteIp, localIp, string.Equals(c.CountryCode, "LAN", StringComparison.OrdinalIgnoreCase))
                        : "—";

                    if (isNew)
                    {
                        DateTime firstUtc = nowUtc;
                        DateTime parsedFirst;
                        if (!string.IsNullOrEmpty(c.TimestampUtcIso) &&
                            DateTime.TryParse(c.TimestampUtcIso, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out parsedFirst))
                        {
                            firstUtc = parsedFirst.Kind == DateTimeKind.Utc ? parsedFirst : parsedFirst.ToUniversalTime();
                        }

                        string actorCat = ClassifyActorCategory(c.ProcessId, c.ProcessDisplay);
                        string actorDisp = FormatActorDisplay(c.ProcessDisplay, c.ProcessId, actorCat);
                        string portSvc = FormatPortAndService(c.Protocol, c.RemotePort, localPort, c.Direction, c.ServiceLabel);
                        string sessId = string.Format("{0}|{1}", c.Key, firstUtc.Ticks);

                        ForensicTransferRecord rec = new ForensicTransferRecord
                        {
                            SessionId = sessId,
                            FirstSeenUtcIso = firstUtc.ToString("o", CultureInfo.InvariantCulture),
                            LastSeenUtcIso = nowUtc.ToString("o", CultureInfo.InvariantCulture),
                            ConnectionType = connType,
                            InterfaceName = ifName,
                            InterfaceMac = ifMac,
                            InterfaceLinkSpeed = ifSpeed,
                            Direction = c.Direction ?? "OUT",
                            Protocol = c.Protocol ?? "TCP",
                            LocalIp = localIp,
                            LocalPort = localPort,
                            RemoteIp = c.RemoteIp ?? "",
                            RemotePort = c.RemotePort,
                            PortAndService = portSvc,
                            MacAddress = mac,
                            CountryCode = c.CountryCode ?? "--",
                            CountryName = c.CountryName ?? "",
                            SiteOrDomain = CleanSiteDomain(c.Domain),
                            ProcessId = c.ProcessId,
                            ProcessName = c.ProcessDisplay ?? "Unknown",
                            ProcessPath = c.ProcessPath ?? "",
                            ActorCategory = actorCat,
                            ActorDisplay = actorDisp,
                            Verdict = c.Verdict ?? "ALLOWED",
                            ByteTelemetryMeasured = false,
                            TelemetryNote = (c.Protocol != null && c.Protocol.StartsWith("UDP", StringComparison.OrdinalIgnoreCase))
                                ? "UDP (No EStats)"
                                : "Pending EStats",
                            IsActiveNow = true
                        };

                        st = new LiveSocketState
                        {
                            Record = rec,
                            FirstSeenUtc = firstUtc,
                            LastSampleUtc = nowUtc,
                            PrevRx = 0,
                            PrevTx = 0,
                            EstatsEnabled = false,
                            DirtyForDisk = true,
                            LastFlushedUtc = DateTime.MinValue
                        };
                        _liveSockets[c.Key] = st;
                    }
                    else
                    {
                        st.Record.LastSeenUtcIso = nowUtc.ToString("o", CultureInfo.InvariantCulture);
                        st.Record.IsActiveNow = true;
                        st.Record.Verdict = c.Verdict ?? st.Record.Verdict;
                        if (!string.IsNullOrEmpty(ifMac) && ifMac != "—") st.Record.InterfaceMac = ifMac;
                        if (!string.IsNullOrEmpty(ifSpeed)) st.Record.InterfaceLinkSpeed = ifSpeed;
                        if (!string.IsNullOrEmpty(mac) && mac != "—") st.Record.MacAddress = mac;
                        string cleanSite = CleanSiteDomain(c.Domain);
                        if (!string.IsNullOrEmpty(cleanSite)) st.Record.SiteOrDomain = cleanSite;
                    }

                    // Sample real kernel TCP EStats if TCP/TCP6
                    string proto = c.Protocol ?? "TCP";
                    if (string.Equals(proto, "TCP", StringComparison.OrdinalIgnoreCase))
                    {
                        long rxNow, txNow;
                        string eNote;
                        uint tcpStateCode = MapTcpStateCode(c.State);
                        if (TrySampleTcpV4SocketBytes(localIp, localPort, c.RemoteIp, c.RemotePort, tcpStateCode, ref st.EstatsEnabled, out rxNow, out txNow, out eNote))
                        {
                            ApplyMeasuredBytesLocked(st, rxNow, txNow, eNote, nowUtc);
                        }
                        else if (!st.Record.ByteTelemetryMeasured)
                        {
                            st.Record.TelemetryNote = eNote;
                        }
                    }
                    else if (string.Equals(proto, "TCP6", StringComparison.OrdinalIgnoreCase))
                    {
                        IPAddress lip6, rip6;
                        if (IPAddress.TryParse(localIp, out lip6) && lip6.AddressFamily == AddressFamily.InterNetworkV6 &&
                            IPAddress.TryParse(c.RemoteIp, out rip6) && rip6.AddressFamily == AddressFamily.InterNetworkV6)
                        {
                            long rx6, tx6;
                            string eNote6;
                            if (TrySampleTcpV6SocketBytes(
                                lip6.GetAddressBytes(), (uint)lip6.ScopeId, localPort,
                                rip6.GetAddressBytes(), (uint)rip6.ScopeId, c.RemotePort,
                                (int)MapTcpStateCode(c.State), ref st.EstatsEnabled, out rx6, out tx6, out eNote6))
                            {
                                ApplyMeasuredBytesLocked(st, rx6, tx6, eNote6, nowUtc);
                            }
                            else if (!st.Record.ByteTelemetryMeasured)
                            {
                                st.Record.TelemetryNote = eNote6;
                            }
                        }
                    }
                    else
                    {
                        st.Record.TelemetryNote = "UDP (No EStats)";
                    }

                    UpsertHistoryLocked(st.Record);
                    if (st.DirtyForDisk && (nowUtc - st.LastFlushedUtc).TotalSeconds >= 15.0)
                    {
                        st.DirtyForDisk = false;
                        st.LastFlushedUtc = nowUtc;
                        toFlush.Add(CloneRecord(st.Record));
                    }
                }

                // Close sockets that disappeared since the last tick
                List<string> closedKeys = null;
                foreach (KeyValuePair<string, LiveSocketState> kv in _liveSockets)
                {
                    if (!seenKeys.Contains(kv.Key))
                    {
                        if (closedKeys == null) closedKeys = new List<string>();
                        closedKeys.Add(kv.Key);
                    }
                }

                if (closedKeys != null)
                {
                    for (int i = 0; i < closedKeys.Count; i++)
                    {
                        LiveSocketState closed = _liveSockets[closedKeys[i]];
                        _liveSockets.Remove(closedKeys[i]);
                        closed.Record.IsActiveNow = false;
                        closed.Record.LastBytesPerSec = 0;
                        UpsertHistoryLocked(closed.Record);
                        toFlush.Add(CloneRecord(closed.Record));
                    }
                }

                if ((nowUtc - _lastPeriodicFlushUtc).TotalSeconds >= 12.0)
                {
                    _lastPeriodicFlushUtc = nowUtc;
                }
            }

            if (toFlush.Count > 0)
            {
                AppendLedgerBatch(toFlush);
            }
        }

        private static void ApplyMeasuredBytesLocked(LiveSocketState st, long rxNow, long txNow, string note, DateTime nowUtc)
        {
            long prevTotal = st.PrevRx + st.PrevTx;
            long curTotal = Math.Max(0L, rxNow) + Math.Max(0L, txNow);
            double dt = (nowUtc - st.LastSampleUtc).TotalSeconds;
            if (dt >= 0.15 && prevTotal > 0 && curTotal >= prevTotal)
            {
                double instBps = (curTotal - prevTotal) / dt;
                st.Record.LastBytesPerSec = instBps;
                if (instBps > st.Record.PeakBytesPerSec)
                {
                    st.Record.PeakBytesPerSec = instBps;
                }
            }

            double totalDur = Math.Max(1.0, (nowUtc - st.FirstSeenUtc).TotalSeconds);
            st.Record.BytesReceived = Math.Max(st.Record.BytesReceived, rxNow);
            st.Record.BytesSent = Math.Max(st.Record.BytesSent, txNow);
            st.Record.TotalBytes = st.Record.BytesReceived + st.Record.BytesSent;
            st.Record.AvgBytesPerSec = st.Record.TotalBytes / totalDur;
            if (st.Record.AvgBytesPerSec > st.Record.PeakBytesPerSec)
            {
                st.Record.PeakBytesPerSec = st.Record.AvgBytesPerSec;
            }
            st.Record.ByteTelemetryMeasured = true;
            st.Record.TelemetryNote = note;

            if (curTotal != prevTotal)
            {
                st.DirtyForDisk = true;
            }
            st.PrevRx = rxNow;
            st.PrevTx = txNow;
            st.LastSampleUtc = nowUtc;
        }

        private void AppendLedgerBatch(List<ForensicTransferRecord> batch)
        {
            if (batch == null || batch.Count == 0) return;
            try
            {
                JavaScriptSerializer ser = new JavaScriptSerializer();
                StringBuilder sb = new StringBuilder(batch.Count * 380);
                for (int i = 0; i < batch.Count; i++)
                {
                    sb.AppendLine(ser.Serialize(batch[i]));
                }
                lock (_sync)
                {
                    RotateLedgerToGzipIfOversizedLocked(ser);
                    File.AppendAllText(_ledgerPath, sb.ToString(), Encoding.UTF8);
                    try { _lastLoadedLedgerBytes = new FileInfo(_ledgerPath).Length; } catch { }
                }
            }
            catch
            {
            }
        }

        private void RotateLedgerToGzipIfOversizedLocked(JavaScriptSerializer ser)
        {
            try
            {
                if (!File.Exists(_ledgerPath)) return;
                FileInfo fi = new FileInfo(_ledgerPath);
                if (fi.Length < AutoRolloverLedgerBytes) return;

                // Shift existing .1.gz .. .5.gz -> .2.gz .. .6.gz
                for (int gen = 5; gen >= 1; gen--)
                {
                    string srcGz = _ledgerPath + "." + gen.ToString(CultureInfo.InvariantCulture) + ".gz";
                    string dstGz = _ledgerPath + "." + (gen + 1).ToString(CultureInfo.InvariantCulture) + ".gz";
                    if (File.Exists(srcGz))
                    {
                        try
                        {
                            if (File.Exists(dstGz)) File.Delete(dstGz);
                            File.Move(srcGz, dstGz);
                        }
                        catch { }
                    }
                }

                string gz1Tmp = _ledgerPath + ".1.gz.tmp";
                string gz1Final = _ledgerPath + ".1.gz";
                using (FileStream inFs = new FileStream(_ledgerPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                using (FileStream outFs = new FileStream(gz1Tmp, FileMode.Create, FileAccess.Write, FileShare.None))
                using (System.IO.Compression.GZipStream gz = new System.IO.Compression.GZipStream(outFs, System.IO.Compression.CompressionMode.Compress))
                {
                    byte[] buf = new byte[65536];
                    int r;
                    while ((r = inFs.Read(buf, 0, buf.Length)) > 0)
                    {
                        gz.Write(buf, 0, r);
                    }
                }
                if (File.Exists(gz1Final)) File.Delete(gz1Final);
                File.Move(gz1Tmp, gz1Final);

                // Rewrite active ledger cleanly with current retained in-memory sessions so active window continuity is 100% preserved
                StringBuilder retained = new StringBuilder(_historyOrdered.Count * 360);
                for (int i = 0; i < _historyOrdered.Count; i++)
                {
                    if (_historyOrdered[i] != null)
                    {
                        retained.AppendLine(ser.Serialize(_historyOrdered[i]));
                    }
                }
                string freshTmp = _ledgerPath + ".tmp";
                File.WriteAllText(freshTmp, retained.ToString(), new UTF8Encoding(false));
                File.Copy(freshTmp, _ledgerPath, true);
                try { File.Delete(freshTmp); } catch { }
            }
            catch
            {
            }
        }

        public void SeedOrInjectRecordsForVerification(IEnumerable<ForensicTransferRecord> records)
        {
            if (records == null) return;
            lock (_sync)
            {
                foreach (ForensicTransferRecord r in records)
                {
                    if (r == null || string.IsNullOrEmpty(r.SessionId)) continue;
                    UpsertHistoryLocked(r);
                }
            }
        }

        public ForensicTransferQueryReport QueryHistory(
            string startUtcIso,
            string endUtcIso,
            string searchQuery,
            int maxResults,
            LiveNetworkSummary netSummary,
            string interfaceFilter = null)
        {
            LoadPersistedLedgerTail();

            DateTime? startUtc = null;
            DateTime? endUtc = null;
            DateTime tmpDt;
            if (!string.IsNullOrWhiteSpace(startUtcIso) &&
                DateTime.TryParse(startUtcIso.Trim(), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out tmpDt))
            {
                startUtc = tmpDt.Kind == DateTimeKind.Utc ? tmpDt : tmpDt.ToUniversalTime();
            }
            if (!string.IsNullOrWhiteSpace(endUtcIso) &&
                DateTime.TryParse(endUtcIso.Trim(), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out tmpDt))
            {
                endUtc = tmpDt.Kind == DateTimeKind.Utc ? tmpDt : tmpDt.ToUniversalTime();
            }

            string q = (searchQuery ?? "").Trim();
            string ifFilter = (interfaceFilter ?? "").Trim();
            if (string.Equals(ifFilter, "ALL", StringComparison.OrdinalIgnoreCase)) ifFilter = "";
            int cap = maxResults > 0 ? maxResults : 1500;

            LiveNetworkSummary ns = netSummary ?? new LiveNetworkSummary();
            Dictionary<string, NetworkInterfaceDetailInfo> liveNicByIp = new Dictionary<string, NetworkInterfaceDetailInfo>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, NetworkInterfaceDetailInfo> liveNicByName = new Dictionary<string, NetworkInterfaceDetailInfo>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, ForensicInterfaceBreakdownRow> perNicBreakdown = new Dictionary<string, ForensicInterfaceBreakdownRow>(StringComparer.OrdinalIgnoreCase);
            List<ForensicInterfaceBreakdownRow> orderedBreakdowns = new List<ForensicInterfaceBreakdownRow>();

            if (ns.Interfaces != null)
            {
                for (int ni = 0; ni < ns.Interfaces.Count; ni++)
                {
                    NetworkInterfaceDetailInfo nd = ns.Interfaces[ni];
                    if (nd == null || string.IsNullOrEmpty(nd.Name)) continue;
                    if (!string.IsNullOrEmpty(nd.IpAddress) && !liveNicByIp.ContainsKey(nd.IpAddress))
                    {
                        liveNicByIp[nd.IpAddress] = nd;
                    }
                    if (!liveNicByName.ContainsKey(nd.Name))
                    {
                        liveNicByName[nd.Name] = nd;
                    }

                    ForensicInterfaceBreakdownRow bRow = new ForensicInterfaceBreakdownRow
                    {
                        InterfaceName = nd.Name,
                        ConnectionType = nd.ConnectionType ?? "Ethernet",
                        IpAddress = nd.IpAddress ?? "",
                        MacAddress = nd.MacAddress ?? "—",
                        LinkSpeed = nd.LinkSpeed ?? "—",
                        IsUp = nd.IsUp,
                        OsTotalBytes = nd.TotalBytes,
                        OsTotalText = !string.IsNullOrEmpty(nd.TotalBytesText) ? nd.TotalBytesText : FormatByteSize(nd.TotalBytes),
                        QueriedTotalText = "0 B"
                    };
                    perNicBreakdown[nd.Name] = bRow;
                    orderedBreakdowns.Add(bRow);
                }
            }

            List<ForensicTransferRecord> matched = new List<ForensicTransferRecord>();
            long sumRx = 0;
            long sumTx = 0;
            long sumTotal = 0;
            int measuredCnt = 0;
            double peakBps = 0;

            lock (_sync)
            {
                for (int i = _historyOrdered.Count - 1; i >= 0; i--)
                {
                    ForensicTransferRecord rec = _historyOrdered[i];
                    if (rec == null) continue;

                    DateTime firstUtc, lastUtc;
                    bool hasFirst = DateTime.TryParse(rec.FirstSeenUtcIso ?? "", CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out firstUtc);
                    bool hasLast = DateTime.TryParse(rec.LastSeenUtcIso ?? "", CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out lastUtc);
                    if (hasFirst && firstUtc.Kind != DateTimeKind.Utc) firstUtc = firstUtc.ToUniversalTime();
                    if (hasLast && lastUtc.Kind != DateTimeKind.Utc) lastUtc = lastUtc.ToUniversalTime();
                    if (!hasLast && hasFirst) { lastUtc = firstUtc; hasLast = true; }
                    if (!hasFirst && hasLast) { firstUtc = lastUtc; hasFirst = true; }

                    if (startUtc.HasValue && hasLast && lastUtc < startUtc.Value) continue;
                    if (endUtc.HasValue && hasFirst && firstUtc > endUtc.Value) continue;

                    // Backfill InterfaceMac / InterfaceLinkSpeed for legacy rows using live interface inventory
                    NetworkInterfaceDetailInfo matchedNic = null;
                    if (!string.IsNullOrEmpty(rec.LocalIp)) liveNicByIp.TryGetValue(rec.LocalIp, out matchedNic);
                    if (matchedNic == null && !string.IsNullOrEmpty(rec.InterfaceName))
                    {
                        string baseIfName = rec.InterfaceName;
                        int paren = baseIfName.IndexOf('(');
                        if (paren > 0) baseIfName = baseIfName.Substring(0, paren).Trim();
                        liveNicByName.TryGetValue(baseIfName, out matchedNic);
                    }

                    string resolvedIfName = matchedNic != null
                        ? matchedNic.Name
                        : (!string.IsNullOrEmpty(rec.InterfaceName) ? rec.InterfaceName : "Active NIC");
                    string resolvedIfMac = (!string.IsNullOrEmpty(rec.InterfaceMac) && rec.InterfaceMac != "—")
                        ? rec.InterfaceMac
                        : (matchedNic != null && !string.IsNullOrEmpty(matchedNic.MacAddress) ? matchedNic.MacAddress : rec.InterfaceMacDisplay);
                    string resolvedIfSpeed = !string.IsNullOrEmpty(rec.InterfaceLinkSpeed)
                        ? rec.InterfaceLinkSpeed
                        : (matchedNic != null ? matchedNic.LinkSpeed : "");

                    if (!string.IsNullOrEmpty(q) && !MatchesForensicFilter(rec, q, resolvedIfMac))
                    {
                        continue;
                    }

                    // Always tally per-interface breakdown across the queried time & search window so all interfaces can be compared side-by-side!
                    ForensicInterfaceBreakdownRow nicSummary;
                    if (!perNicBreakdown.TryGetValue(resolvedIfName, out nicSummary))
                    {
                        nicSummary = new ForensicInterfaceBreakdownRow
                        {
                            InterfaceName = resolvedIfName,
                            ConnectionType = rec.ConnectionType ?? "Ethernet",
                            IpAddress = rec.LocalIp ?? "",
                            MacAddress = resolvedIfMac ?? "—",
                            LinkSpeed = resolvedIfSpeed ?? "—",
                            IsUp = true
                        };
                        perNicBreakdown[resolvedIfName] = nicSummary;
                        orderedBreakdowns.Add(nicSummary);
                    }
                    nicSummary.MatchedSessions++;
                    if (rec.ByteTelemetryMeasured)
                    {
                        nicSummary.MeasuredSessions++;
                        nicSummary.QueriedBytesReceived += Math.Max(0L, rec.BytesReceived);
                        nicSummary.QueriedBytesSent += Math.Max(0L, rec.BytesSent);
                        nicSummary.QueriedTotalBytes += Math.Max(0L, rec.TotalBytes);
                        if (rec.PeakBytesPerSec > nicSummary.PeakBytesPerSec) nicSummary.PeakBytesPerSec = rec.PeakBytesPerSec;
                    }

                    if (!string.IsNullOrEmpty(ifFilter) &&
                        !MatchesInterfaceFilter(rec, resolvedIfName, resolvedIfMac, ifFilter))
                    {
                        continue;
                    }

                    if (rec.ByteTelemetryMeasured)
                    {
                        measuredCnt++;
                        sumRx += Math.Max(0L, rec.BytesReceived);
                        sumTx += Math.Max(0L, rec.BytesSent);
                        sumTotal += Math.Max(0L, rec.TotalBytes);
                        if (rec.PeakBytesPerSec > peakBps) peakBps = rec.PeakBytesPerSec;
                    }

                    if (matched.Count < cap)
                    {
                        ForensicTransferRecord cloned = CloneRecord(rec);
                        if (string.IsNullOrEmpty(cloned.InterfaceMac) || cloned.InterfaceMac == "—")
                            cloned.InterfaceMac = resolvedIfMac;
                        if (string.IsNullOrEmpty(cloned.InterfaceLinkSpeed))
                            cloned.InterfaceLinkSpeed = resolvedIfSpeed;
                        matched.Add(cloned);
                    }
                }
            }

            for (int bi = 0; bi < orderedBreakdowns.Count; bi++)
            {
                orderedBreakdowns[bi].QueriedTotalText = FormatByteSize(orderedBreakdowns[bi].QueriedTotalBytes);
            }

            // Sort active & most-recent cleanly (most recent LastSeenUtcIso first)
            matched.Sort(delegate(ForensicTransferRecord a, ForensicTransferRecord b)
            {
                if (a.IsActiveNow != b.IsActiveNow) return a.IsActiveNow ? -1 : 1;
                return string.CompareOrdinal(b.LastSeenUtcIso ?? "", a.LastSeenUtcIso ?? "");
            });

            UserDisplaySettings disp = UserDisplaySettings.Current;
            string winSummary;
            if (startUtc.HasValue && endUtc.HasValue)
            {
                winSummary = disp.FormatDateTime(startUtc.Value) + "  →  " + disp.FormatDateTime(endUtc.Value);
            }
            else if (startUtc.HasValue)
            {
                winSummary = "Since " + disp.FormatDateTime(startUtc.Value);
            }
            else if (endUtc.HasValue)
            {
                winSummary = "Until " + disp.FormatDateTime(endUtc.Value);
            }
            else
            {
                winSummary = "All Recorded Sessions";
            }

            // If user filtered to a specific interface, reflect that specific interface's MAC, IP, speed, and OS byte counters in the header KPI!
            string hdrIfName = ns.ActiveInterfaceName ?? "Active NIC";
            string hdrConnType = ns.ActiveConnectionType ?? "Ethernet";
            string hdrIfIp = ns.ActiveInterfaceIp ?? "";
            string hdrIfMac = ns.ActiveInterfaceMac ?? "—";
            string hdrIfSpeed = ns.ActiveInterfaceLinkSpeed ?? "";
            long hdrIfRx = ns.ActiveInterfaceRxBytes;
            long hdrIfTx = ns.ActiveInterfaceTxBytes;
            long hdrIfTotal = ns.ActiveInterfaceTotalBytes;
            string hdrIfTotalTxt = !string.IsNullOrEmpty(ns.ActiveInterfaceTotalText)
                ? ns.ActiveInterfaceTotalText
                : FormatByteSize(ns.ActiveInterfaceTotalBytes);

            if (!string.IsNullOrEmpty(ifFilter))
            {
                NetworkInterfaceDetailInfo selNic = null;
                if (ns.Interfaces != null)
                {
                    for (int ni = 0; ni < ns.Interfaces.Count; ni++)
                    {
                        NetworkInterfaceDetailInfo cand = ns.Interfaces[ni];
                        if (cand != null &&
                            (string.Equals(cand.Name, ifFilter, StringComparison.OrdinalIgnoreCase) ||
                             string.Equals(cand.MacAddress, ifFilter, StringComparison.OrdinalIgnoreCase) ||
                             string.Equals(cand.IpAddress, ifFilter, StringComparison.OrdinalIgnoreCase)))
                        {
                            selNic = cand;
                            break;
                        }
                    }
                }
                if (selNic != null)
                {
                    hdrIfName = selNic.Name;
                    hdrConnType = selNic.ConnectionType ?? "Ethernet";
                    hdrIfIp = selNic.IpAddress ?? "";
                    hdrIfMac = selNic.MacAddress ?? "—";
                    hdrIfSpeed = selNic.LinkSpeed ?? "";
                    hdrIfRx = selNic.RxBytes;
                    hdrIfTx = selNic.TxBytes;
                    hdrIfTotal = selNic.TotalBytes;
                    hdrIfTotalTxt = !string.IsNullOrEmpty(selNic.TotalBytesText) ? selNic.TotalBytesText : FormatByteSize(selNic.TotalBytes);
                }
            }

            return new ForensicTransferQueryReport
            {
                SelectedInterfaceFilter = string.IsNullOrEmpty(ifFilter) ? "ALL" : ifFilter,
                ActiveInterfaceName = hdrIfName,
                ActiveConnectionType = hdrConnType,
                ActiveInterfaceIp = hdrIfIp,
                ActiveInterfaceMac = hdrIfMac,
                ActiveInterfaceLinkSpeed = hdrIfSpeed,
                ActiveInterfaceRxBytes = hdrIfRx,
                ActiveInterfaceTxBytes = hdrIfTx,
                ActiveInterfaceTotalBytes = hdrIfTotal,
                ActiveInterfaceTotalText = hdrIfTotalTxt,
                SocketEstatsActive = _estatsAvailable,
                TimezoneLabel = disp.TimezoneShortBadge,
                QueryWindowSummary = winSummary,
                MatchedRecordsCount = matched.Count,
                MeasuredRecordsCount = measuredCnt,
                QueriedBytesReceived = sumRx,
                QueriedBytesSent = sumTx,
                QueriedTotalBytes = sumTotal,
                QueriedPeakBytesPerSec = peakBps,
                InterfaceBreakdowns = orderedBreakdowns,
                Records = matched
            };
        }

        private static bool MatchesInterfaceFilter(ForensicTransferRecord r, string resolvedIfName, string resolvedIfMac, string ifFilter)
        {
            if (string.IsNullOrEmpty(ifFilter)) return true;
            if (string.Equals(resolvedIfName, ifFilter, StringComparison.OrdinalIgnoreCase)) return true;
            if (!string.IsNullOrEmpty(r.InterfaceName) &&
                (string.Equals(r.InterfaceName, ifFilter, StringComparison.OrdinalIgnoreCase) ||
                 r.InterfaceName.StartsWith(ifFilter + " (", StringComparison.OrdinalIgnoreCase)))
            {
                return true;
            }
            if (!string.IsNullOrEmpty(resolvedIfMac) && string.Equals(resolvedIfMac, ifFilter, StringComparison.OrdinalIgnoreCase)) return true;
            if (!string.IsNullOrEmpty(r.LocalIp) && string.Equals(r.LocalIp, ifFilter, StringComparison.OrdinalIgnoreCase)) return true;
            return false;
        }

        private static bool MatchesForensicFilter(ForensicTransferRecord r, string q, string resolvedIfMac)
        {
            return ContainsIgnoreCase(r.SiteOrDomain, q) ||
                   ContainsIgnoreCase(r.RemoteIp, q) ||
                   ContainsIgnoreCase(r.LocalIp, q) ||
                   ContainsIgnoreCase(r.MacAddress, q) ||
                   ContainsIgnoreCase(r.InterfaceMac, q) ||
                   ContainsIgnoreCase(resolvedIfMac, q) ||
                   ContainsIgnoreCase(r.ActorDisplay, q) ||
                   ContainsIgnoreCase(r.ProcessName, q) ||
                   ContainsIgnoreCase(r.ProcessPath, q) ||
                   ContainsIgnoreCase(r.PortAndService, q) ||
                   ContainsIgnoreCase(r.ConnectionType, q) ||
                   ContainsIgnoreCase(r.InterfaceName, q) ||
                   ContainsIgnoreCase(r.CountryCode, q) ||
                   ContainsIgnoreCase(r.CountryName, q) ||
                   ContainsIgnoreCase(r.Verdict, q) ||
                   ContainsIgnoreCase(r.DisplayDateTime, q) ||
                   r.RemotePort.ToString(CultureInfo.InvariantCulture) == q ||
                   r.LocalPort.ToString(CultureInfo.InvariantCulture) == q ||
                   r.ProcessId.ToString(CultureInfo.InvariantCulture) == q;
        }

        private static bool ContainsIgnoreCase(string haystack, string needle)
        {
            return !string.IsNullOrEmpty(haystack) && haystack.IndexOf(needle, StringComparison.OrdinalIgnoreCase) >= 0;
        }

        private static string CleanSiteDomain(string domain)
        {
            if (string.IsNullOrWhiteSpace(domain)) return "";
            string d = domain.Trim();
            if (d == "—" || d.StartsWith("[", StringComparison.Ordinal)) return "";
            return d;
        }

        private static string FormatActorDisplay(string procDisplay, int pid, string category)
        {
            string name = string.IsNullOrWhiteSpace(procDisplay) ? "System" : procDisplay.Trim();
            if (pid > 0 && name.IndexOf(pid.ToString(CultureInfo.InvariantCulture), StringComparison.Ordinal) < 0)
            {
                return string.Format("{0} ({1}) [{2}]", name, pid, category);
            }
            return string.Format("{0} [{1}]", name, category);
        }

        private static string FormatPortAndService(string proto, int remotePort, int localPort, string dir, string serviceLabel)
        {
            string p = string.IsNullOrEmpty(proto) ? "TCP" : proto.ToUpperInvariant();
            int port = string.Equals(dir, "IN", StringComparison.OrdinalIgnoreCase) && localPort > 0 ? localPort : remotePort;
            string svc = !string.IsNullOrEmpty(serviceLabel) ? serviceLabel : CountryCatalog.FormatServiceName(p, port);
            if (port > 0 && svc.IndexOf(port.ToString(CultureInfo.InvariantCulture), StringComparison.Ordinal) < 0)
            {
                return string.Format("{0}/{1} ({2})", p, port, svc);
            }
            return p + " · " + svc;
        }

        private static string ExtractHostFromEndpoint(string ep)
        {
            if (string.IsNullOrWhiteSpace(ep)) return "";
            string s = ep.Trim();
            if (s.StartsWith("[", StringComparison.Ordinal))
            {
                int rb = s.IndexOf(']');
                if (rb > 1) return s.Substring(1, rb - 1);
            }
            int lastColon = s.LastIndexOf(':');
            if (lastColon > 0 && s.IndexOf(':') == lastColon)
            {
                return s.Substring(0, lastColon);
            }
            return s;
        }

        private static int ExtractPortFromEndpoint(string ep)
        {
            if (string.IsNullOrWhiteSpace(ep)) return 0;
            string s = ep.Trim();
            int lastColon = s.LastIndexOf(':');
            if (lastColon > 0 && lastColon + 1 < s.Length)
            {
                int port;
                if (int.TryParse(s.Substring(lastColon + 1), out port)) return port;
            }
            return 0;
        }

        private static uint MapTcpStateCode(string stateLabel)
        {
            if (string.IsNullOrEmpty(stateLabel)) return 5u;
            switch (stateLabel.Trim().ToUpperInvariant())
            {
                case "CLOSED": return 1u;
                case "LISTEN": return 2u;
                case "SYN_SENT":
                case "SYN-SENT": return 3u;
                case "SYN_RCVD":
                case "SYN-RCVD": return 4u;
                case "ESTABLISHED":
                case "ESTAB": return 5u;
                case "FIN_WAIT1":
                case "FIN-WAIT-1": return 6u;
                case "FIN_WAIT2":
                case "FIN-WAIT-2": return 7u;
                case "CLOSE_WAIT":
                case "CLOSE-WAIT": return 8u;
                case "CLOSING": return 9u;
                case "LAST_ACK":
                case "LAST-ACK": return 10u;
                case "TIME_WAIT":
                case "TIME-WAIT": return 11u;
                default: return 5u;
            }
        }

        private static void CopyRecordFields(ForensicTransferRecord src, ForensicTransferRecord dst)
        {
            dst.FirstSeenUtcIso = src.FirstSeenUtcIso;
            dst.LastSeenUtcIso = src.LastSeenUtcIso;
            dst.ConnectionType = src.ConnectionType;
            dst.InterfaceName = src.InterfaceName;
            if (!string.IsNullOrEmpty(src.InterfaceMac) && src.InterfaceMac != "—") dst.InterfaceMac = src.InterfaceMac;
            if (!string.IsNullOrEmpty(src.InterfaceLinkSpeed)) dst.InterfaceLinkSpeed = src.InterfaceLinkSpeed;
            dst.Direction = src.Direction;
            dst.Protocol = src.Protocol;
            dst.LocalIp = src.LocalIp;
            dst.LocalPort = src.LocalPort;
            dst.RemoteIp = src.RemoteIp;
            dst.RemotePort = src.RemotePort;
            dst.PortAndService = src.PortAndService;
            dst.MacAddress = src.MacAddress;
            dst.CountryCode = src.CountryCode;
            dst.CountryName = src.CountryName;
            if (!string.IsNullOrEmpty(src.SiteOrDomain)) dst.SiteOrDomain = src.SiteOrDomain;
            dst.ProcessId = src.ProcessId;
            dst.ProcessName = src.ProcessName;
            dst.ProcessPath = src.ProcessPath;
            dst.ActorCategory = src.ActorCategory;
            dst.ActorDisplay = src.ActorDisplay;
            dst.Verdict = src.Verdict;
            if (src.ByteTelemetryMeasured || !dst.ByteTelemetryMeasured)
            {
                dst.ByteTelemetryMeasured = src.ByteTelemetryMeasured;
                dst.TelemetryNote = src.TelemetryNote;
                dst.BytesReceived = Math.Max(dst.BytesReceived, src.BytesReceived);
                dst.BytesSent = Math.Max(dst.BytesSent, src.BytesSent);
                dst.TotalBytes = dst.BytesReceived + dst.BytesSent;
                dst.AvgBytesPerSec = src.AvgBytesPerSec > 0 ? src.AvgBytesPerSec : dst.AvgBytesPerSec;
                dst.PeakBytesPerSec = Math.Max(dst.PeakBytesPerSec, src.PeakBytesPerSec);
                dst.LastBytesPerSec = src.LastBytesPerSec;
            }
            dst.IsActiveNow = src.IsActiveNow;
        }

        private static ForensicTransferRecord CloneRecord(ForensicTransferRecord r)
        {
            return new ForensicTransferRecord
            {
                SessionId = r.SessionId,
                FirstSeenUtcIso = r.FirstSeenUtcIso,
                LastSeenUtcIso = r.LastSeenUtcIso,
                ConnectionType = r.ConnectionType,
                InterfaceName = r.InterfaceName,
                InterfaceMac = r.InterfaceMac,
                InterfaceLinkSpeed = r.InterfaceLinkSpeed,
                Direction = r.Direction,
                Protocol = r.Protocol,
                LocalIp = r.LocalIp,
                LocalPort = r.LocalPort,
                RemoteIp = r.RemoteIp,
                RemotePort = r.RemotePort,
                PortAndService = r.PortAndService,
                MacAddress = r.MacAddress,
                CountryCode = r.CountryCode,
                CountryName = r.CountryName,
                SiteOrDomain = r.SiteOrDomain,
                ProcessId = r.ProcessId,
                ProcessName = r.ProcessName,
                ProcessPath = r.ProcessPath,
                ActorCategory = r.ActorCategory,
                ActorDisplay = r.ActorDisplay,
                Verdict = r.Verdict,
                ByteTelemetryMeasured = r.ByteTelemetryMeasured,
                TelemetryNote = r.TelemetryNote,
                BytesReceived = r.BytesReceived,
                BytesSent = r.BytesSent,
                TotalBytes = r.TotalBytes,
                AvgBytesPerSec = r.AvgBytesPerSec,
                PeakBytesPerSec = r.PeakBytesPerSec,
                LastBytesPerSec = r.LastBytesPerSec,
                IsActiveNow = r.IsActiveNow
            };
        }
    }
}
