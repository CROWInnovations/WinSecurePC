using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;

namespace WinSecurePC.Core
{
    public sealed class HeatmapActorRef
    {
        public string DisplayName { get; set; }
        public string ProcessName { get; set; }
        public string ServiceName { get; set; }
        public bool IsService { get; set; }
        public int SamplePid { get; set; }
        public string ExecutablePath { get; set; }

        public HeatmapActorRef()
        {
            DisplayName = "";
            ProcessName = "";
            ServiceName = "";
            ExecutablePath = "";
        }
    }

    public sealed class HeatmapCountryBucket
    {
        public string CountryCode { get; set; }
        public string CountryName { get; set; }
        public bool IsFveyOrUs { get; set; }
        public bool IsBlockedJurisdiction { get; set; }
        public long TotalBytes { get; set; }
        public long BytesSent { get; set; }
        public long BytesReceived { get; set; }
        public int CalloutCount { get; set; }
        public int BlockedCount { get; set; }
        public int UniqueIpsCount { get; set; }
        public int UniqueDomainsCount { get; set; }
        public string TopDestinationsSummary { get; set; }
        public string TopActorsSummary { get; set; }
        public List<HeatmapActorRef> TopActorRefs { get; set; }

        public HeatmapCountryBucket()
        {
            CountryCode = "";
            CountryName = "";
            TopDestinationsSummary = "";
            TopActorsSummary = "";
            TopActorRefs = new List<HeatmapActorRef>();
        }
    }

    public sealed class HeatmapCityEndpointBucket
    {
        public string CountryCode { get; set; }
        public string CountryName { get; set; }
        public string Region { get; set; }
        public string City { get; set; }
        public double Latitude { get; set; }
        public double Longitude { get; set; }
        public bool IsBlockedJurisdiction { get; set; }
        public long TotalBytes { get; set; }
        public long BytesSent { get; set; }
        public long BytesReceived { get; set; }
        public int CalloutCount { get; set; }
        public int BlockedCount { get; set; }
        public int UniqueIpsCount { get; set; }
        public int UniqueDomainsCount { get; set; }
        public string TopIpsSummary { get; set; }
        public string TopDomainsSummary { get; set; }
        public string TopActorsSummary { get; set; }
        public List<HeatmapActorRef> TopActorRefs { get; set; }

        public HeatmapCityEndpointBucket()
        {
            CountryCode = "";
            CountryName = "";
            Region = "";
            City = "";
            TopIpsSummary = "";
            TopDomainsSummary = "";
            TopActorsSummary = "";
            TopActorRefs = new List<HeatmapActorRef>();
        }

        private string ExtractPrimaryToken(string csvSummary)
        {
            if (string.IsNullOrWhiteSpace(csvSummary)) return "";
            int comma = csvSummary.IndexOf(',');
            string first = (comma >= 0 ? csvSummary.Substring(0, comma) : csvSummary).Trim();
            int paren = first.IndexOf('(');
            if (paren > 0) first = first.Substring(0, paren).Trim();
            return first;
        }

        [System.Web.Script.Serialization.ScriptIgnore]
        public string DomainRegistrationSummary
        {
            get { return DomainInfrastructureResolver.GetFastOrQueueAsync(ExtractPrimaryToken(TopDomainsSummary), ExtractPrimaryToken(TopIpsSummary)).RegistrationSummary; }
        }

        [System.Web.Script.Serialization.ScriptIgnore]
        public string AuthoritativeDnsSummary
        {
            get { return DomainInfrastructureResolver.GetFastOrQueueAsync(ExtractPrimaryToken(TopDomainsSummary), ExtractPrimaryToken(TopIpsSummary)).AuthoritativeDnsSummary; }
        }

        [System.Web.Script.Serialization.ScriptIgnore]
        public string WebHostingSummary
        {
            get { return DomainInfrastructureResolver.GetFastOrQueueAsync(ExtractPrimaryToken(TopDomainsSummary), ExtractPrimaryToken(TopIpsSummary)).WebHostingSummary; }
        }

        [System.Web.Script.Serialization.ScriptIgnore]
        public string DomainInfraTooltip
        {
            get { return DomainInfrastructureResolver.GetFastOrQueueAsync(ExtractPrimaryToken(TopDomainsSummary), ExtractPrimaryToken(TopIpsSummary)).BuildFullThreeLayerReportText(); }
        }

        public string DisplayCityState
        {
            get
            {
                if (!string.IsNullOrEmpty(City) && !string.IsNullOrEmpty(Region))
                {
                    if (string.Equals(City, Region, StringComparison.OrdinalIgnoreCase)) return City;
                    return City + ", " + Region;
                }
                if (!string.IsNullOrEmpty(City)) return City;
                return !string.IsNullOrEmpty(Region) ? Region : (CountryName ?? CountryCode);
            }
        }
    }

    public sealed class HeatmapHourBucket
    {
        public int Hour { get; set; } // 0..23
        public long TotalBytes { get; set; }
        public long BytesSent { get; set; }
        public long BytesReceived { get; set; }
        public int SessionCount { get; set; }
        public int BlockedCount { get; set; }
        public double PeakBytesPerSec { get; set; }
        public string TopActor { get; set; }
        public string TopDestination { get; set; }
        public List<HeatmapActorRef> TopActorRefs { get; set; }

        public HeatmapHourBucket()
        {
            TopActor = "";
            TopDestination = "";
            TopActorRefs = new List<HeatmapActorRef>();
        }
    }

    public sealed class HeatmapDayBucket
    {
        public string DateKey { get; set; } // yyyy-MM-dd in selected timezone (Zulu UTC or Local)
        public long TotalBytes { get; set; }
        public long BytesSent { get; set; }
        public long BytesReceived { get; set; }
        public int SessionCount { get; set; }
        public int BlockedCount { get; set; }
        public double PeakBytesPerSec { get; set; }
        public string TopActorSummary { get; set; }
        public string TopDestinationSummary { get; set; }
        public List<HeatmapActorRef> TopActorRefs { get; set; }
        public List<HeatmapHourBucket> Hours { get; set; }

        public HeatmapDayBucket()
        {
            DateKey = "";
            TopActorSummary = "";
            TopDestinationSummary = "";
            TopActorRefs = new List<HeatmapActorRef>();
            Hours = new List<HeatmapHourBucket>(24);
        }
    }

    public sealed class HeatmapActorBucket
    {
        public string ActorKey { get; set; }
        public string DisplayName { get; set; }
        public string ProcessName { get; set; }
        public string ServiceName { get; set; }
        public bool IsService { get; set; }
        public int SamplePid { get; set; }
        public string ExecutablePath { get; set; }
        public long TotalBytes { get; set; }
        public long BytesSent { get; set; }
        public long BytesReceived { get; set; }
        public int SessionCount { get; set; }
        public int BlockedCount { get; set; }
        public int UniqueCountriesCount { get; set; }
        public string TopDestinationsSummary { get; set; }

        public HeatmapActorBucket()
        {
            ActorKey = "";
            DisplayName = "";
            ProcessName = "";
            ServiceName = "";
            ExecutablePath = "";
            TopDestinationsSummary = "";
        }
    }

    public sealed class HeatmapMatrixCell
    {
        public int ColumnIndex { get; set; }
        public string ColumnTitle { get; set; }
        public long TotalBytes { get; set; }
        public long BytesSent { get; set; }
        public long BytesReceived { get; set; }
        public int EventCount { get; set; }
        public int BlockedCount { get; set; }
        public double UploadRatioPct { get; set; }
        public double Intensity01 { get; set; }
        public string EvidenceSummary { get; set; }

        public HeatmapMatrixCell()
        {
            ColumnTitle = "";
            EvidenceSummary = "";
        }
    }

    public sealed class HeatmapBlueTeamRow
    {
        public string ActorDisplay { get; set; }
        public string ProcessName { get; set; }
        public string ServiceName { get; set; }
        public bool IsService { get; set; }
        public int SamplePid { get; set; }
        public string ExecutablePath { get; set; }
        public long TotalBytes { get; set; }
        public long BytesSent { get; set; }
        public int TotalCallouts { get; set; }
        public int TotalBlocked { get; set; }
        public double RiskWeight { get; set; }
        public List<HeatmapMatrixCell> Cells { get; set; }

        public HeatmapBlueTeamRow()
        {
            ActorDisplay = "";
            ProcessName = "";
            ServiceName = "";
            ExecutablePath = "";
            Cells = new List<HeatmapMatrixCell>(8);
        }
    }

    public sealed class ForensicHeatmapReport
    {
        public string GeneratedUtcIso { get; set; }
        public bool EvaluatedInLocalTimezone { get; set; }
        public string TimezoneBadge { get; set; }
        public string WindowSummary { get; set; }
        public bool SocketEstatsActive { get; set; }
        public int TotalSessionsAnalyzed { get; set; }
        public int TotalCalloutsAnalyzed { get; set; }
        public long TotalBytesCombined { get; set; }
        public long TotalBytesSent { get; set; }
        public long TotalBytesReceived { get; set; }
        public long LocalLanBytes { get; set; }
        public int LocalLanCallouts { get; set; }
        public bool HasHostOrigin { get; set; }
        public double HostOriginLongitude { get; set; }
        public double HostOriginLatitude { get; set; }
        public string HostOriginLabel { get; set; }
        public List<HeatmapCountryBucket> Countries { get; set; }
        public List<HeatmapCityEndpointBucket> CityEndpoints { get; set; }
        public List<HeatmapDayBucket> CalendarDays { get; set; }
        public List<HeatmapActorBucket> Actors { get; set; }
        public List<HeatmapBlueTeamRow> BlueTeamMatrix { get; set; }
        public List<string> BlueTeamColumnHeaders { get; set; }

        public ForensicHeatmapReport()
        {
            GeneratedUtcIso = DateTime.UtcNow.ToString("o");
            TimezoneBadge = "ZULU (UTC)";
            WindowSummary = "All Recorded Forensic Telemetry";
            HostOriginLabel = "";
            Countries = new List<HeatmapCountryBucket>();
            CityEndpoints = new List<HeatmapCityEndpointBucket>();
            CalendarDays = new List<HeatmapDayBucket>();
            Actors = new List<HeatmapActorBucket>();
            BlueTeamMatrix = new List<HeatmapBlueTeamRow>();
            BlueTeamColumnHeaders = new List<string>(ForensicHeatmapEngine.MatrixColumnNames);
        }
    }

    /// <summary>
    /// Aggregates 100% real measured byte transfers (ForensicTransferStore) and real IP/domain
    /// callout telemetry (EventLogStore + live connections) into 4 Blue-Team Forensic Heatmaps:
    ///   1) World Country IP & Domain Callouts + Data Volume Heatmap
    ///   2) Calendar Daily Outbound/Total Usage Heatmap with 24-Hour Per-Day Drill-Down
    ///   3) Services & Processes Data Usage Heatmap (with explicit Service vs Process separation)
    ///   4) Blue-Team Exfiltration Asymmetry & Port × Trust Surface Matrix
    /// Zero synthetic or placeholder values: missing/unmeasured buckets remain 0.
    /// </summary>
    public static class ForensicHeatmapEngine
    {
        public static readonly string[] MatrixColumnNames = new string[]
        {
            "HTTPS (443)",
            "Cleartext (80/21)",
            "DNS (53/853)",
            "Remote Admin",
            "SMB / RPC",
            "High / Custom",
            "Non-FVEY Geo",
            "Outbound ↑ / Blk"
        };

        private static readonly HashSet<string> KnownServiceExecutables = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "svchost.exe", "services.exe", "lsass.exe", "spoolsv.exe", "msmpeng.exe", "nissrv.exe",
            "securityhealthservice.exe", "winsecurepc.service.exe", "searchindexer.exe", "wmiprvse.exe",
            "sshd.exe", "termservice.exe", "dns.exe", "sqlservr.exe", "httpd.exe", "nginx.exe",
            "trustedinstaller.exe", "tiworker.exe", "dashost.exe", "audiodg.exe", "wlanext.exe"
        };

        private sealed class CountryWork
        {
            public HeatmapCountryBucket Bucket = new HeatmapCountryBucket();
            public HashSet<string> UniqueIps = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            public HashSet<string> UniqueDomains = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            public Dictionary<string, long> DestScore = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
            public Dictionary<string, long> ActorScore = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        }

        private sealed class CityWork
        {
            public HeatmapCityEndpointBucket Bucket = new HeatmapCityEndpointBucket();
            public Dictionary<string, long> IpScore = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
            public Dictionary<string, long> DomainScore = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
            public Dictionary<string, long> ActorScore = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        }

        private sealed class HourWork
        {
            public HeatmapHourBucket Bucket;
            public Dictionary<string, long> ActorScore = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
            public Dictionary<string, long> DestScore = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        }

        private sealed class DayWork
        {
            public HeatmapDayBucket Bucket = new HeatmapDayBucket();
            public HourWork[] Hours = new HourWork[24];
            public Dictionary<string, long> ActorScore = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
            public Dictionary<string, long> DestScore = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);

            public DayWork(string dateKey)
            {
                Bucket.DateKey = dateKey;
                for (int h = 0; h < 24; h++)
                {
                    HeatmapHourBucket hb = new HeatmapHourBucket { Hour = h };
                    Bucket.Hours.Add(hb);
                    Hours[h] = new HourWork { Bucket = hb };
                }
            }
        }

        private sealed class ActorWork
        {
            public HeatmapActorBucket Bucket = new HeatmapActorBucket();
            public HashSet<string> Countries = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            public Dictionary<string, long> DestScore = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
            public CellWork[] MatrixCells = new CellWork[8];

            public ActorWork()
            {
                for (int c = 0; c < 8; c++)
                {
                    MatrixCells[c] = new CellWork
                    {
                        Cell = new HeatmapMatrixCell
                        {
                            ColumnIndex = c,
                            ColumnTitle = MatrixColumnNames[c]
                        }
                    };
                }
            }
        }

        private sealed class CellWork
        {
            public HeatmapMatrixCell Cell;
            public List<string> Samples = new List<string>(4);
        }

        public static ForensicHeatmapReport BuildFromEngine(
            ConnectionTrackerEngine engine,
            string startUtcIso,
            string endUtcIso,
            string filterQuery,
            bool useLocalTimezone)
        {
            if (engine == null) return new ForensicHeatmapReport();
            ForensicTransferQueryReport transferRep = engine.QueryForensicTransfers(startUtcIso, endUtcIso, filterQuery, 15000, "ALL");
            TelemetrySnapshot snap = engine.GetSnapshot();

            DateTime? sUtc = ParseUtcOptional(startUtcIso);
            DateTime? eUtc = ParseUtcOptional(endUtcIso);

            List<ConnectionRecord> historyCallouts = null;
            try
            {
                if (engine.LogStore != null)
                {
                    DateTime? sLoc = sUtc.HasValue ? (DateTime?)sUtc.Value.ToLocalTime() : null;
                    DateTime? eLoc = eUtc.HasValue ? (DateTime?)eUtc.Value.ToLocalTime() : null;
                    historyCallouts = engine.SearchConnections(new LogSearchCriteria
                    {
                        ProcessOrQuery = filterQuery,
                        StartLocalInclusive = sLoc,
                        EndLocalInclusive = eLoc,
                        MaxResults = 6000
                    });
                }
            }
            catch
            {
            }

            List<FirewallEventRecord> filteredBlocked = null;
            if (snap != null && snap.RecentBlockedEvents != null && snap.RecentBlockedEvents.Count > 0)
            {
                string fq = (filterQuery ?? "").Trim();
                bool hasFilter = fq.Length > 0;
                filteredBlocked = new List<FirewallEventRecord>();
                for (int i = 0; i < snap.RecentBlockedEvents.Count; i++)
                {
                    FirewallEventRecord ev = snap.RecentBlockedEvents[i];
                    if (ev == null) continue;
                    DateTime? evUtc = ParseUtcOptional(ev.TimestampUtcIso);
                    if (sUtc.HasValue && evUtc.HasValue && evUtc.Value < sUtc.Value) continue;
                    if (eUtc.HasValue && evUtc.HasValue && evUtc.Value > eUtc.Value) continue;
                    if (hasFilter)
                    {
                        bool hit =
                            (!string.IsNullOrEmpty(ev.ProcessDisplay) && ev.ProcessDisplay.IndexOf(fq, StringComparison.OrdinalIgnoreCase) >= 0) ||
                            (!string.IsNullOrEmpty(ev.ProcessPath) && ev.ProcessPath.IndexOf(fq, StringComparison.OrdinalIgnoreCase) >= 0) ||
                            (!string.IsNullOrEmpty(ev.RemoteIp) && ev.RemoteIp.IndexOf(fq, StringComparison.OrdinalIgnoreCase) >= 0) ||
                            (!string.IsNullOrEmpty(ev.Domain) && ev.Domain.IndexOf(fq, StringComparison.OrdinalIgnoreCase) >= 0) ||
                            (!string.IsNullOrEmpty(ev.CountryCode) && ev.CountryCode.IndexOf(fq, StringComparison.OrdinalIgnoreCase) >= 0) ||
                            (!string.IsNullOrEmpty(ev.Reason) && ev.Reason.IndexOf(fq, StringComparison.OrdinalIgnoreCase) >= 0);
                        if (!hit) continue;
                    }
                    filteredBlocked.Add(ev);
                }
            }

            ForensicHeatmapReport built = BuildFromRecords(
                transferRep,
                historyCallouts,
                filteredBlocked,
                engine.GeoDb,
                snap != null ? snap.Policy : null,
                useLocalTimezone);
            if (built != null && snap != null)
            {
                double hostLon, hostLat;
                string hostLbl;
                if (GeoIpCityDatabase.TryResolveHostOriginFromSnapshot(snap, out hostLon, out hostLat, out hostLbl))
                {
                    built.HasHostOrigin = true;
                    built.HostOriginLongitude = hostLon;
                    built.HostOriginLatitude = hostLat;
                    built.HostOriginLabel = hostLbl;
                }
            }
            return built;
        }

        public static ForensicHeatmapReport BuildFromRecords(
            ForensicTransferQueryReport transferReport,
            IList<ConnectionRecord> historicalCallouts,
            IList<FirewallEventRecord> recentBlocked,
            GeoIpDatabase geoDb,
            SecurityPolicyConfig policy,
            bool useLocalTimezone)
        {
            ForensicHeatmapReport rep = new ForensicHeatmapReport
            {
                GeneratedUtcIso = DateTime.UtcNow.ToString("o"),
                EvaluatedInLocalTimezone = useLocalTimezone,
                TimezoneBadge = useLocalTimezone ? "LOCAL TIME" : "ZULU (UTC)",
                WindowSummary = (transferReport != null && !string.IsNullOrEmpty(transferReport.QueryWindowSummary))
                    ? transferReport.QueryWindowSummary
                    : "All Recorded Forensic Telemetry",
                SocketEstatsActive = transferReport != null && transferReport.SocketEstatsActive
            };

            Dictionary<string, CountryWork> countries = new Dictionary<string, CountryWork>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, CityWork> cities = new Dictionary<string, CityWork>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, GeoCityLookupResult> ipCityCache = new Dictionary<string, GeoCityLookupResult>(StringComparer.OrdinalIgnoreCase);
            GeoIpCityDatabase cityDb = GeoIpCityDatabase.LoadDefault(null);
            Dictionary<string, DayWork> days = new Dictionary<string, DayWork>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, ActorWork> actors = new Dictionary<string, ActorWork>(StringComparer.OrdinalIgnoreCase);
            HashSet<string> transferFingerprints = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            IList<ForensicTransferRecord> transfers = (transferReport != null && transferReport.Records != null)
                ? transferReport.Records
                : (IList<ForensicTransferRecord>)new List<ForensicTransferRecord>();

            for (int i = 0; i < transfers.Count; i++)
            {
                ForensicTransferRecord tr = transfers[i];
                if (tr == null) continue;

                long rx = tr.ByteTelemetryMeasured ? Math.Max(0L, tr.BytesReceived) : 0L;
                long tx = tr.ByteTelemetryMeasured ? Math.Max(0L, tr.BytesSent) : 0L;
                long tot = tr.ByteTelemetryMeasured ? Math.Max(0L, tr.TotalBytes) : 0L;
                if (tot < rx + tx) tot = rx + tx;

                DateTime tsUtc = ResolveUtcTimestamp(tr.LastSeenUtcIso, tr.FirstSeenUtcIso);
                bool isBlocked = IsBlockedVerdict(tr.Verdict);

                string cc = ResolveCountryCode(tr.CountryCode, tr.RemoteIp, tr.SiteOrDomain, geoDb);
                bool isService;
                string procClean;
                string svcClean;
                string actorDisplay;
                string actorKey = ClassifyServiceOrProcess(
                    tr.ProcessName,
                    tr.ActorCategory,
                    tr.ActorDisplay,
                    tr.ProcessPath,
                    out isService,
                    out procClean,
                    out svcClean,
                    out actorDisplay);

                rep.TotalSessionsAnalyzed++;
                rep.TotalCalloutsAnalyzed++;
                rep.TotalBytesReceived += rx;
                rep.TotalBytesSent += tx;
                rep.TotalBytesCombined += tot;

                string fp = string.Concat(
                    tsUtc.ToString("yyyyMMddHHmm"), "|",
                    procClean, "|",
                    tr.RemoteIp ?? "", "|",
                    tr.RemotePort.ToString(CultureInfo.InvariantCulture));
                transferFingerprints.Add(fp);

                IngestEventIntoBuckets(
                    rep,
                    countries,
                    cities,
                    ipCityCache,
                    cityDb,
                    days,
                    actors,
                    tsUtc,
                    useLocalTimezone,
                    cc,
                    tr.RemoteIp,
                    tr.SiteOrDomain,
                    tr.RemotePort,
                    tr.Protocol,
                    isBlocked,
                    rx,
                    tx,
                    tot,
                    tr.PeakBytesPerSec,
                    actorKey,
                    actorDisplay,
                    isService,
                    procClean,
                    svcClean,
                    tr.ProcessId,
                    tr.ProcessPath,
                    policy);
            }

            // Merge additional non-duplicate callouts from EventLogStore (captures UDP/DNS/Blocked SYN attempts with 0 TCP EStats rows)
            if (historicalCallouts != null)
            {
                for (int i = 0; i < historicalCallouts.Count; i++)
                {
                    ConnectionRecord c = historicalCallouts[i];
                    if (c == null) continue;
                    DateTime tsUtc = ResolveConnectionUtc(c);
                    string fp = string.Concat(
                        tsUtc.ToString("yyyyMMddHHmm"), "|",
                        ExtractCleanExeName(c.ProcessDisplay), "|",
                        c.RemoteIp ?? "", "|",
                        c.RemotePort.ToString(CultureInfo.InvariantCulture));
                    if (transferFingerprints.Contains(fp)) continue;
                    transferFingerprints.Add(fp);

                    string cc = ResolveCountryCode(c.CountryCode, c.RemoteIp, c.Domain, geoDb);
                    bool isService;
                    string procClean;
                    string svcClean;
                    string actorDisplay;
                    string actorKey = ClassifyServiceOrProcess(
                        c.ProcessDisplay,
                        "",
                        c.ProcessDisplay,
                        c.ProcessPath,
                        out isService,
                        out procClean,
                        out svcClean,
                        out actorDisplay);

                    rep.TotalCalloutsAnalyzed++;
                    IngestEventIntoBuckets(
                        rep,
                        countries,
                        cities,
                        ipCityCache,
                        cityDb,
                        days,
                        actors,
                        tsUtc,
                        useLocalTimezone,
                        cc,
                        c.RemoteIp,
                        c.Domain,
                        c.RemotePort,
                        c.Protocol,
                        IsBlockedVerdict(c.Verdict),
                        0L,
                        0L,
                        0L,
                        0.0,
                        actorKey,
                        actorDisplay,
                        isService,
                        procClean,
                        svcClean,
                        c.ProcessId,
                        c.ProcessPath,
                        policy);
                }
            }

            if (recentBlocked != null)
            {
                for (int i = 0; i < recentBlocked.Count; i++)
                {
                    FirewallEventRecord b = recentBlocked[i];
                    if (b == null) continue;
                    DateTime tsUtc = ResolveBlockedUtc(b);
                    string fp = string.Concat(
                        tsUtc.ToString("yyyyMMddHHmm"), "|",
                        ExtractCleanExeName(b.ProcessDisplay), "|",
                        b.RemoteIp ?? "", "|",
                        b.RemotePort.ToString(CultureInfo.InvariantCulture));
                    if (transferFingerprints.Contains(fp)) continue;
                    transferFingerprints.Add(fp);

                    string cc = ResolveCountryCode(b.CountryCode, b.RemoteIp, b.Domain, geoDb);
                    bool isService;
                    string procClean;
                    string svcClean;
                    string actorDisplay;
                    string actorKey = ClassifyServiceOrProcess(
                        b.ProcessDisplay,
                        "",
                        b.ProcessDisplay,
                        b.ProcessPath,
                        out isService,
                        out procClean,
                        out svcClean,
                        out actorDisplay);

                    rep.TotalCalloutsAnalyzed++;
                    IngestEventIntoBuckets(
                        rep,
                        countries,
                        cities,
                        ipCityCache,
                        cityDb,
                        days,
                        actors,
                        tsUtc,
                        useLocalTimezone,
                        cc,
                        b.RemoteIp,
                        b.Domain,
                        b.RemotePort,
                        b.Protocol,
                        true,
                        0L,
                        0L,
                        0L,
                        0.0,
                        actorKey,
                        actorDisplay,
                        isService,
                        procClean,
                        svcClean,
                        b.ProcessId,
                        b.ProcessPath,
                        policy);
                }
            }

            // Build fast DisplayName -> Actor metadata lookup so Country, City, Day & Hour buckets carry exact PID/Process/Path for right-click Traffic Analysis!
            Dictionary<string, HeatmapActorBucket> actorMetaByDisplay = new Dictionary<string, HeatmapActorBucket>(StringComparer.OrdinalIgnoreCase);
            foreach (ActorWork awMeta in actors.Values)
            {
                if (awMeta != null && awMeta.Bucket != null && !string.IsNullOrEmpty(awMeta.Bucket.DisplayName))
                {
                    if (!actorMetaByDisplay.ContainsKey(awMeta.Bucket.DisplayName))
                    {
                        actorMetaByDisplay[awMeta.Bucket.DisplayName] = awMeta.Bucket;
                    }
                }
            }

            // Finalize & sort Countries (highest TotalBytes, then CalloutCount)
            foreach (KeyValuePair<string, CountryWork> kv in countries)
            {
                CountryWork cw = kv.Value;
                cw.Bucket.UniqueIpsCount = cw.UniqueIps.Count;
                cw.Bucket.UniqueDomainsCount = cw.UniqueDomains.Count;
                cw.Bucket.TopDestinationsSummary = FormatTopRankedKeys(cw.DestScore, 4);
                cw.Bucket.TopActorsSummary = FormatTopRankedKeys(cw.ActorScore, 3);
                cw.Bucket.TopActorRefs = BuildTopActorRefs(cw.ActorScore, actorMetaByDisplay, 3);
                rep.Countries.Add(cw.Bucket);
            }
            rep.Countries.Sort(delegate(HeatmapCountryBucket a, HeatmapCountryBucket b)
            {
                int c = b.TotalBytes.CompareTo(a.TotalBytes);
                if (c != 0) return c;
                return b.CalloutCount.CompareTo(a.CalloutCount);
            });

            // Finalize & sort Real City/State/IP/Domain Endpoints (top 160 cities for compact IPC framing)
            List<HeatmapCityEndpointBucket> cityList = new List<HeatmapCityEndpointBucket>(cities.Count);
            foreach (KeyValuePair<string, CityWork> kv in cities)
            {
                CityWork cwk = kv.Value;
                cwk.Bucket.UniqueIpsCount = cwk.IpScore.Count;
                cwk.Bucket.UniqueDomainsCount = cwk.DomainScore.Count;
                cwk.Bucket.TopIpsSummary = FormatTopRankedKeys(cwk.IpScore, 5);
                cwk.Bucket.TopDomainsSummary = FormatTopRankedKeys(cwk.DomainScore, 5);
                cwk.Bucket.TopActorsSummary = FormatTopRankedKeys(cwk.ActorScore, 4);
                cwk.Bucket.TopActorRefs = BuildTopActorRefs(cwk.ActorScore, actorMetaByDisplay, 3);
                cityList.Add(cwk.Bucket);
            }
            cityList.Sort(delegate(HeatmapCityEndpointBucket a, HeatmapCityEndpointBucket b)
            {
                int c = b.TotalBytes.CompareTo(a.TotalBytes);
                if (c != 0) return c;
                return b.CalloutCount.CompareTo(a.CalloutCount);
            });
            for (int ci = 0; ci < cityList.Count && ci < 160; ci++)
            {
                rep.CityEndpoints.Add(cityList[ci]);
            }

            // Finalize & sort CalendarDays chronologically
            foreach (KeyValuePair<string, DayWork> kv in days)
            {
                DayWork dw = kv.Value;
                dw.Bucket.TopActorSummary = FormatTopRankedKeys(dw.ActorScore, 2);
                dw.Bucket.TopDestinationSummary = FormatTopRankedKeys(dw.DestScore, 2);
                dw.Bucket.TopActorRefs = BuildTopActorRefs(dw.ActorScore, actorMetaByDisplay, 3);
                for (int h = 0; h < 24; h++)
                {
                    dw.Hours[h].Bucket.TopActor = FormatTopRankedKeys(dw.Hours[h].ActorScore, 1);
                    dw.Hours[h].Bucket.TopDestination = FormatTopRankedKeys(dw.Hours[h].DestScore, 1);
                    dw.Hours[h].Bucket.TopActorRefs = BuildTopActorRefs(dw.Hours[h].ActorScore, actorMetaByDisplay, 2);
                }
                rep.CalendarDays.Add(dw.Bucket);
            }
            rep.CalendarDays.Sort(delegate(HeatmapDayBucket a, HeatmapDayBucket b)
            {
                return string.CompareOrdinal(a.DateKey, b.DateKey);
            });

            // Finalize & sort Actors (highest TotalBytes, then SessionCount)
            List<ActorWork> actorWorks = new List<ActorWork>(actors.Values);
            for (int i = 0; i < actorWorks.Count; i++)
            {
                ActorWork aw = actorWorks[i];
                aw.Bucket.UniqueCountriesCount = aw.Countries.Count;
                aw.Bucket.TopDestinationsSummary = FormatTopRankedKeys(aw.DestScore, 3);
                rep.Actors.Add(aw.Bucket);
            }
            rep.Actors.Sort(delegate(HeatmapActorBucket a, HeatmapActorBucket b)
            {
                int c = b.TotalBytes.CompareTo(a.TotalBytes);
                if (c != 0) return c;
                return b.SessionCount.CompareTo(a.SessionCount);
            });

            // Finalize Blue-Team Port x Trust Exposure Matrix (top 14 risk/volume actors)
            BuildBlueTeamExposureMatrix(actorWorks, rep);

            return rep;
        }

        private static void IngestEventIntoBuckets(
            ForensicHeatmapReport rep,
            Dictionary<string, CountryWork> countries,
            Dictionary<string, CityWork> cities,
            Dictionary<string, GeoCityLookupResult> ipCityCache,
            GeoIpCityDatabase cityDb,
            Dictionary<string, DayWork> days,
            Dictionary<string, ActorWork> actors,
            DateTime tsUtc,
            bool useLocalTimezone,
            string cc,
            string remoteIp,
            string domain,
            int remotePort,
            string protocol,
            bool isBlocked,
            long rx,
            long tx,
            long tot,
            double peakBps,
            string actorKey,
            string actorDisplay,
            bool isService,
            string procClean,
            string svcClean,
            int pid,
            string procPath,
            SecurityPolicyConfig policy)
        {
            string cleanDom = CleanDomainLabel(domain);
            string cleanIp = (remoteIp ?? "").Trim();
            string destToken = !string.IsNullOrEmpty(cleanDom) ? cleanDom : (!string.IsNullOrEmpty(cleanIp) ? cleanIp : "—");
            long rankWeight = tot > 0 ? tot : 1024L;

            // 1. Country Bucket (exclude pure local/loopback LAN from world sovereign countries)
            bool isLan = string.IsNullOrEmpty(cc) || cc == "--" || cc == "??" || string.Equals(cc, "LAN", StringComparison.OrdinalIgnoreCase);
            if (isLan)
            {
                rep.LocalLanBytes += tot;
                rep.LocalLanCallouts++;
            }
            else
            {
                CountryWork cw;
                if (!countries.TryGetValue(cc, out cw))
                {
                    CountryMeta meta = CountryCatalog.Lookup(cc);
                    cw = new CountryWork();
                    cw.Bucket.CountryCode = cc;
                    cw.Bucket.CountryName = (meta != null && !string.IsNullOrEmpty(meta.Name)) ? meta.Name : cc;
                    cw.Bucket.IsFveyOrUs = CountryCatalog.IsTrustedUsOrFveyCountry(cc);
                    cw.Bucket.IsBlockedJurisdiction = policy != null
                        ? policy.IsCountryBlocked(cc)
                        : (meta != null && meta.DefaultBlocked);
                    countries[cc] = cw;
                }
                cw.Bucket.TotalBytes += tot;
                cw.Bucket.BytesSent += tx;
                cw.Bucket.BytesReceived += rx;
                cw.Bucket.CalloutCount++;
                if (isBlocked) cw.Bucket.BlockedCount++;
                if (!string.IsNullOrEmpty(cleanIp)) cw.UniqueIps.Add(cleanIp);
                if (!string.IsNullOrEmpty(cleanDom)) cw.UniqueDomains.Add(cleanDom);
                AddScore(cw.DestScore, destToken, rankWeight);
                AddScore(cw.ActorScore, actorDisplay, rankWeight);

                // 1b. Real Offline City / State / Coordinates Endpoint Bucket (DB-IP City Lite + DNS A-record fallback, zero fabricated locations)
                if (cities != null && cityDb != null && (!string.IsNullOrEmpty(cleanIp) || !string.IsNullOrEmpty(cleanDom)))
                {
                    GeoCityLookupResult cityRes = default(GeoCityLookupResult);
                    if (!string.IsNullOrEmpty(cleanIp))
                    {
                        if (!ipCityCache.TryGetValue(cleanIp, out cityRes))
                        {
                            cityRes = cityDb.Lookup(cleanIp);
                            ipCityCache[cleanIp] = cityRes;
                        }
                    }
                    if (!cityRes.Found && !string.IsNullOrEmpty(cleanDom))
                    {
                        string domKey = "DOM:" + cleanDom;
                        if (!ipCityCache.TryGetValue(domKey, out cityRes))
                        {
                            string fbDummy;
                            DomainInfrastructureResolver.TryResolveEndpointGeoCity(cleanDom, cleanIp, out cityRes, out fbDummy);
                            ipCityCache[domKey] = cityRes;
                        }
                    }
                    if (cityRes.Found && !string.IsNullOrEmpty(cityRes.CountryCode))
                    {
                        string cityKey = string.Concat(cityRes.CountryCode, "|", cityRes.Region ?? "", "|", cityRes.City ?? "");
                        CityWork cwk;
                        if (!cities.TryGetValue(cityKey, out cwk))
                        {
                            CountryMeta cMeta = CountryCatalog.Lookup(cityRes.CountryCode);
                            cwk = new CityWork();
                            cwk.Bucket.CountryCode = cityRes.CountryCode;
                            cwk.Bucket.CountryName = (cMeta != null && !string.IsNullOrEmpty(cMeta.Name)) ? cMeta.Name : cityRes.CountryCode;
                            cwk.Bucket.Region = cityRes.Region ?? "";
                            cwk.Bucket.City = cityRes.City ?? "";
                            cwk.Bucket.Latitude = cityRes.Latitude;
                            cwk.Bucket.Longitude = cityRes.Longitude;
                            cwk.Bucket.IsBlockedJurisdiction = policy != null
                                ? policy.IsCountryBlocked(cityRes.CountryCode)
                                : (cMeta != null && cMeta.DefaultBlocked);
                            cities[cityKey] = cwk;
                        }
                        cwk.Bucket.TotalBytes += tot;
                        cwk.Bucket.BytesSent += tx;
                        cwk.Bucket.BytesReceived += rx;
                        cwk.Bucket.CalloutCount++;
                        if (isBlocked) cwk.Bucket.BlockedCount++;
                        AddScore(cwk.IpScore, cleanIp, rankWeight);
                        if (!string.IsNullOrEmpty(cleanDom)) AddScore(cwk.DomainScore, cleanDom, rankWeight);
                        AddScore(cwk.ActorScore, actorDisplay, rankWeight);
                    }
                }
            }

            // 2. Calendar Day + 24-Hour Breakdown Bucket
            DateTime displayTs = useLocalTimezone ? tsUtc.ToLocalTime() : tsUtc;
            string dayKey = displayTs.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
            int hourIdx = Math.Max(0, Math.Min(23, displayTs.Hour));

            DayWork dw;
            if (!days.TryGetValue(dayKey, out dw))
            {
                dw = new DayWork(dayKey);
                days[dayKey] = dw;
            }
            dw.Bucket.TotalBytes += tot;
            dw.Bucket.BytesSent += tx;
            dw.Bucket.BytesReceived += rx;
            dw.Bucket.SessionCount++;
            if (isBlocked) dw.Bucket.BlockedCount++;
            if (peakBps > dw.Bucket.PeakBytesPerSec) dw.Bucket.PeakBytesPerSec = peakBps;
            AddScore(dw.ActorScore, actorDisplay, rankWeight);
            if (destToken != "—") AddScore(dw.DestScore, destToken, rankWeight);

            HourWork hw = dw.Hours[hourIdx];
            hw.Bucket.TotalBytes += tot;
            hw.Bucket.BytesSent += tx;
            hw.Bucket.BytesReceived += rx;
            hw.Bucket.SessionCount++;
            if (isBlocked) hw.Bucket.BlockedCount++;
            if (peakBps > hw.Bucket.PeakBytesPerSec) hw.Bucket.PeakBytesPerSec = peakBps;
            AddScore(hw.ActorScore, actorDisplay, rankWeight);
            if (destToken != "—") AddScore(hw.DestScore, destToken, rankWeight);

            // 3. Service / Process Actor Bucket + Blue-Team 8-Vector Matrix Cells
            ActorWork aw;
            if (!actors.TryGetValue(actorKey, out aw))
            {
                aw = new ActorWork();
                aw.Bucket.ActorKey = actorKey;
                aw.Bucket.DisplayName = actorDisplay;
                aw.Bucket.ProcessName = procClean;
                aw.Bucket.ServiceName = svcClean;
                aw.Bucket.IsService = isService;
                aw.Bucket.SamplePid = pid;
                aw.Bucket.ExecutablePath = procPath ?? "";
                actors[actorKey] = aw;
            }
            if (aw.Bucket.SamplePid <= 0 && pid > 0) aw.Bucket.SamplePid = pid;
            if (string.IsNullOrEmpty(aw.Bucket.ExecutablePath) && !string.IsNullOrEmpty(procPath)) aw.Bucket.ExecutablePath = procPath;

            aw.Bucket.TotalBytes += tot;
            aw.Bucket.BytesSent += tx;
            aw.Bucket.BytesReceived += rx;
            aw.Bucket.SessionCount++;
            if (isBlocked) aw.Bucket.BlockedCount++;
            if (!isLan) aw.Countries.Add(cc);
            if (destToken != "—") AddScore(aw.DestScore, destToken, rankWeight);

            int portCol = ClassifyPortColumnIndex(remotePort, protocol);
            RecordMatrixCellHit(aw.MatrixCells[portCol], rx, tx, tot, isBlocked, destToken, remotePort);

            if (!isLan && !CountryCatalog.IsTrustedUsOrFveyCountry(cc))
            {
                RecordMatrixCellHit(aw.MatrixCells[6], rx, tx, tot, isBlocked, destToken + " [" + cc + "]", remotePort);
            }

            if (tx > 0 || isBlocked)
            {
                RecordMatrixCellHit(aw.MatrixCells[7], rx, tx, tot, isBlocked, destToken, remotePort);
            }
        }

        private static void RecordMatrixCellHit(CellWork cw, long rx, long tx, long tot, bool isBlocked, string destToken, int port)
        {
            cw.Cell.TotalBytes += tot;
            cw.Cell.BytesSent += tx;
            cw.Cell.BytesReceived += rx;
            cw.Cell.EventCount++;
            if (isBlocked) cw.Cell.BlockedCount++;
            if (cw.Samples.Count < 4 && !string.IsNullOrEmpty(destToken) && destToken != "—")
            {
                string tag = port > 0 ? (destToken + ":" + port) : destToken;
                if (!cw.Samples.Contains(tag))
                {
                    cw.Samples.Add(tag);
                }
            }
        }

        private static int ClassifyPortColumnIndex(int port, string proto)
        {
            if (port == 443 || port == 8443) return 0; // HTTPS
            if (port == 80 || port == 8080 || port == 21 || port == 23 || port == 25 || port == 110) return 1; // Cleartext
            if (port == 53 || port == 853 || port == 5353) return 2; // DNS
            if (port == 22 || port == 3389 || port == 5985 || port == 5986 || port == 5900) return 3; // Remote Admin
            if (port == 135 || port == 137 || port == 138 || port == 139 || port == 445) return 4; // SMB / RPC
            if (port <= 0 && !string.IsNullOrEmpty(proto) && proto.IndexOf("UDP", StringComparison.OrdinalIgnoreCase) >= 0) return 5;
            return 5; // High / Custom Ports
        }

        private static void BuildBlueTeamExposureMatrix(List<ActorWork> actorWorks, ForensicHeatmapReport rep)
        {
            if (actorWorks == null || actorWorks.Count == 0) return;

            List<HeatmapBlueTeamRow> rows = new List<HeatmapBlueTeamRow>(actorWorks.Count);
            long globalMaxCellBytes = 1L;
            int globalMaxCellEvents = 1;

            for (int i = 0; i < actorWorks.Count; i++)
            {
                ActorWork aw = actorWorks[i];
                double riskWeight = Math.Log10(1.0 + aw.Bucket.TotalBytes) * 2.0
                    + (aw.Bucket.BlockedCount * 14.0)
                    + (aw.MatrixCells[1].Cell.EventCount * 6.0) // Cleartext
                    + (aw.MatrixCells[3].Cell.EventCount * 9.0) // Remote Admin
                    + (aw.MatrixCells[4].Cell.EventCount * 8.0) // SMB/RPC
                    + (aw.MatrixCells[5].Cell.EventCount * 3.5) // High/Custom
                    + (aw.MatrixCells[6].Cell.EventCount * 7.5) // Non-FVEY
                    + (Math.Log10(1.0 + aw.Bucket.BytesSent) * 3.0);

                HeatmapBlueTeamRow row = new HeatmapBlueTeamRow
                {
                    ActorDisplay = aw.Bucket.DisplayName,
                    ProcessName = aw.Bucket.ProcessName,
                    ServiceName = aw.Bucket.ServiceName,
                    IsService = aw.Bucket.IsService,
                    SamplePid = aw.Bucket.SamplePid,
                    ExecutablePath = aw.Bucket.ExecutablePath,
                    TotalBytes = aw.Bucket.TotalBytes,
                    BytesSent = aw.Bucket.BytesSent,
                    TotalCallouts = aw.Bucket.SessionCount,
                    TotalBlocked = aw.Bucket.BlockedCount,
                    RiskWeight = riskWeight
                };

                for (int c = 0; c < 8; c++)
                {
                    CellWork cw = aw.MatrixCells[c];
                    cw.Cell.UploadRatioPct = cw.Cell.TotalBytes > 0
                        ? Math.Round((cw.Cell.BytesSent * 100.0) / cw.Cell.TotalBytes, 1)
                        : 0.0;
                    cw.Cell.EvidenceSummary = cw.Samples.Count > 0 ? string.Join(", ", cw.Samples.ToArray()) : "No observed activity";
                    if (cw.Cell.TotalBytes > globalMaxCellBytes) globalMaxCellBytes = cw.Cell.TotalBytes;
                    if (cw.Cell.EventCount > globalMaxCellEvents) globalMaxCellEvents = cw.Cell.EventCount;
                    row.Cells.Add(cw.Cell);
                }
                rows.Add(row);
            }

            rows.Sort(delegate(HeatmapBlueTeamRow a, HeatmapBlueTeamRow b)
            {
                int cmp = b.RiskWeight.CompareTo(a.RiskWeight);
                if (cmp != 0) return cmp;
                return b.TotalBytes.CompareTo(a.TotalBytes);
            });

            double logMaxBytes = Math.Log10(1.0 + globalMaxCellBytes);
            double logMaxEvents = Math.Log10(1.0 + globalMaxCellEvents);

            int take = Math.Min(14, rows.Count);
            for (int r = 0; r < take; r++)
            {
                HeatmapBlueTeamRow row = rows[r];
                for (int c = 0; c < row.Cells.Count; c++)
                {
                    HeatmapMatrixCell cell = row.Cells[c];
                    if (cell.EventCount == 0 && cell.TotalBytes == 0)
                    {
                        cell.Intensity01 = 0.0;
                        continue;
                    }
                    double byteNorm = (cell.TotalBytes > 0 && logMaxBytes > 0.001)
                        ? (Math.Log10(1.0 + cell.TotalBytes) / logMaxBytes)
                        : 0.0;
                    double evNorm = logMaxEvents > 0.001
                        ? (Math.Log10(1.0 + cell.EventCount) / logMaxEvents)
                        : 0.25;
                    double raw = (cell.TotalBytes > 0) ? (0.68 * byteNorm + 0.32 * evNorm) : (0.55 * evNorm);
                    if (cell.BlockedCount > 0) raw = Math.Max(raw, 0.78);
                    if (c == 7 && cell.UploadRatioPct >= 60.0 && cell.BytesSent > 32768) raw = Math.Max(raw, 0.72);
                    cell.Intensity01 = Math.Max(0.08, Math.Min(1.0, raw));
                }
                rep.BlueTeamMatrix.Add(row);
            }
        }

        public static string ClassifyServiceOrProcess(
            string rawProcessName,
            string actorCategory,
            string actorDisplay,
            string exePath,
            out bool isService,
            out string cleanProcess,
            out string cleanService,
            out string displayLabel)
        {
            string raw = !string.IsNullOrWhiteSpace(rawProcessName)
                ? rawProcessName.Trim()
                : (!string.IsNullOrWhiteSpace(actorDisplay) ? actorDisplay.Trim() : "System");

            cleanService = ExtractBracketedServiceTag(raw);
            int lb = raw.IndexOf('[');
            if (lb > 0)
            {
                raw = raw.Substring(0, lb).Trim();
            }
            if (string.IsNullOrEmpty(cleanService) && !string.IsNullOrWhiteSpace(actorDisplay))
            {
                cleanService = ExtractBracketedServiceTag(actorDisplay);
            }

            int paren = raw.IndexOf('(');
            if (paren > 0) raw = raw.Substring(0, paren).Trim();

            cleanProcess = string.IsNullOrEmpty(raw) ? "System" : raw;
            string leaf = !string.IsNullOrEmpty(exePath) ? Path.GetFileName(exePath) : cleanProcess;
            if (!string.IsNullOrEmpty(leaf) && !leaf.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(leaf, "System", StringComparison.OrdinalIgnoreCase))
            {
                leaf = leaf + ".exe";
            }

            bool isKnownBrowser = BrowserSessionAccountTracker.IsSupportedBrowserExecutable(leaf) ||
                                  string.Equals(actorCategory, "Browser", StringComparison.OrdinalIgnoreCase);
            if (isKnownBrowser)
            {
                isService = false;
                string profTag = cleanService;
                cleanService = "";
                displayLabel = !string.IsNullOrEmpty(profTag)
                    ? (cleanProcess + " [" + profTag + "]")
                    : cleanProcess;
                return "PROC|" + displayLabel.ToLowerInvariant();
            }

            isService = !string.IsNullOrEmpty(cleanService) ||
                        (!string.IsNullOrEmpty(actorCategory) && actorCategory.IndexOf("Service", StringComparison.OrdinalIgnoreCase) >= 0) ||
                        KnownServiceExecutables.Contains(leaf) ||
                        cleanProcess.IndexOf("Service", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        (!string.IsNullOrEmpty(exePath) && exePath.IndexOf(@"\Services\", StringComparison.OrdinalIgnoreCase) >= 0);

            if (isService)
            {
                if (string.IsNullOrEmpty(cleanService))
                {
                    cleanService = cleanProcess.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
                        ? cleanProcess.Substring(0, cleanProcess.Length - 4)
                        : cleanProcess;
                }
                displayLabel = !string.Equals(cleanService, cleanProcess, StringComparison.OrdinalIgnoreCase) &&
                               !string.Equals(cleanService + ".exe", cleanProcess, StringComparison.OrdinalIgnoreCase)
                    ? (cleanService + " (" + cleanProcess + ")")
                    : cleanProcess;
                return "SVC|" + displayLabel.ToLowerInvariant();
            }

            displayLabel = cleanProcess;
            return "PROC|" + cleanProcess.ToLowerInvariant();
        }

        private static string ExtractBracketedServiceTag(string text)
        {
            if (string.IsNullOrWhiteSpace(text)) return "";
            int searchFrom = 0;
            while (searchFrom < text.Length)
            {
                int lb = text.IndexOf('[', searchFrom);
                if (lb < 0) break;
                int rb = text.IndexOf(']', lb + 1);
                if (rb < 0) break;
                if (rb > lb + 1)
                {
                    string tag = text.Substring(lb + 1, rb - lb - 1).Trim();
                    if (!string.IsNullOrEmpty(tag) &&
                        !string.Equals(tag, "Browser", StringComparison.OrdinalIgnoreCase) &&
                        !string.Equals(tag, "Process", StringComparison.OrdinalIgnoreCase) &&
                        !string.Equals(tag, "Service", StringComparison.OrdinalIgnoreCase) &&
                        !string.Equals(tag, "OS Service", StringComparison.OrdinalIgnoreCase) &&
                        !string.Equals(tag, "Windows Service", StringComparison.OrdinalIgnoreCase) &&
                        !string.Equals(tag, "System", StringComparison.OrdinalIgnoreCase))
                    {
                        return tag;
                    }
                }
                searchFrom = rb + 1;
            }
            return "";
        }

        private static string ResolveCountryCode(string existingCc, string remoteIp, string domain, GeoIpDatabase geoDb)
        {
            string domCc = CountryCatalog.ExtractNonFveyDomainCountry(domain);
            string cc = (existingCc ?? "").Trim().ToUpperInvariant();
            if ((string.IsNullOrEmpty(cc) || cc == "--" || cc == "??") && geoDb != null && !string.IsNullOrEmpty(remoteIp))
            {
                GeoLookupResult lk = geoDb.Lookup(remoteIp);
                if (!string.IsNullOrEmpty(lk.CountryCode)) cc = lk.CountryCode.ToUpperInvariant();
            }
            if ((string.IsNullOrEmpty(cc) || CountryCatalog.IsTrustedUsOrFveyCountry(cc)) && !string.IsNullOrEmpty(domCc))
            {
                // Attribute sovereign foreign domain callouts (e.g. .de / .cn / .ru behind US CDN) to their domain country on the callout map
                return domCc;
            }
            return cc;
        }

        private static string ExtractCleanExeName(string disp)
        {
            if (string.IsNullOrWhiteSpace(disp)) return "System";
            string s = disp.Trim();
            int sp = s.IndexOf(' ');
            if (sp > 0) s = s.Substring(0, sp).Trim();
            return s;
        }

        private static string CleanDomainLabel(string raw)
        {
            if (string.IsNullOrWhiteSpace(raw) || raw == "—") return "";
            string s = raw.Trim();
            int sp = s.IndexOf(' ');
            if (sp > 0) s = s.Substring(0, sp).Trim();
            return s.TrimEnd('.');
        }

        private static bool IsBlockedVerdict(string verdict)
        {
            if (string.IsNullOrEmpty(verdict)) return false;
            return verdict.IndexOf("BLOCK", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        private static void AddScore(Dictionary<string, long> map, string key, long delta)
        {
            if (string.IsNullOrEmpty(key)) return;
            long cur;
            map.TryGetValue(key, out cur);
            map[key] = cur + Math.Max(1L, delta);
        }

        private static string FormatTopRankedKeys(Dictionary<string, long> map, int maxCount)
        {
            if (map == null || map.Count == 0) return "—";
            List<KeyValuePair<string, long>> list = new List<KeyValuePair<string, long>>(map);
            list.Sort(delegate(KeyValuePair<string, long> a, KeyValuePair<string, long> b)
            {
                return b.Value.CompareTo(a.Value);
            });
            StringBuilder sb = new StringBuilder();
            int take = Math.Min(maxCount, list.Count);
            for (int i = 0; i < take; i++)
            {
                if (i > 0) sb.Append(", ");
                sb.Append(list[i].Key);
            }
            return sb.ToString();
        }

        private static List<HeatmapActorRef> BuildTopActorRefs(
            Dictionary<string, long> scoreMap,
            Dictionary<string, HeatmapActorBucket> actorMetaByDisplay,
            int maxItems)
        {
            List<HeatmapActorRef> result = new List<HeatmapActorRef>();
            if (scoreMap == null || scoreMap.Count == 0 || maxItems <= 0) return result;

            List<KeyValuePair<string, long>> list = new List<KeyValuePair<string, long>>(scoreMap);
            list.Sort(delegate(KeyValuePair<string, long> a, KeyValuePair<string, long> b)
            {
                int c = b.Value.CompareTo(a.Value);
                return c != 0 ? c : string.Compare(a.Key, b.Key, StringComparison.OrdinalIgnoreCase);
            });

            for (int i = 0; i < list.Count && result.Count < maxItems; i++)
            {
                string disp = list[i].Key;
                HeatmapActorBucket meta = null;
                if (actorMetaByDisplay != null) actorMetaByDisplay.TryGetValue(disp, out meta);
                result.Add(new HeatmapActorRef
                {
                    DisplayName = disp,
                    ProcessName = meta != null && !string.IsNullOrEmpty(meta.ProcessName) ? meta.ProcessName : ExtractCleanExeName(disp),
                    ServiceName = meta != null ? (meta.ServiceName ?? "") : "",
                    IsService = meta != null && meta.IsService,
                    SamplePid = meta != null ? meta.SamplePid : 0,
                    ExecutablePath = meta != null ? (meta.ExecutablePath ?? "") : ""
                });
            }
            return result;
        }

        private static DateTime? ParseUtcOptional(string rawIso)
        {
            if (string.IsNullOrWhiteSpace(rawIso)) return null;
            DateTime dt;
            if (DateTime.TryParse(rawIso.Trim(), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out dt))
            {
                return dt.Kind == DateTimeKind.Utc ? dt : dt.ToUniversalTime();
            }
            return null;
        }

        private static DateTime ResolveUtcTimestamp(string primaryIso, string secondaryIso)
        {
            DateTime? a = ParseUtcOptional(primaryIso);
            if (a.HasValue) return a.Value;
            DateTime? b = ParseUtcOptional(secondaryIso);
            if (b.HasValue) return b.Value;
            return DateTime.UtcNow;
        }

        private static DateTime ResolveConnectionUtc(ConnectionRecord c)
        {
            DateTime? a = ParseUtcOptional(c.TimestampUtcIso);
            if (a.HasValue) return a.Value;
            DateTime dt;
            if (!string.IsNullOrEmpty(c.DateTimeLocal) && DateTime.TryParse(c.DateTimeLocal, out dt))
            {
                return dt.ToUniversalTime();
            }
            return DateTime.UtcNow;
        }

        private static DateTime ResolveBlockedUtc(FirewallEventRecord b)
        {
            DateTime? a = ParseUtcOptional(b.TimestampUtcIso);
            if (a.HasValue) return a.Value;
            DateTime dt;
            if (!string.IsNullOrEmpty(b.TimestampLocal) && DateTime.TryParse(b.TimestampLocal, out dt))
            {
                return dt.ToUniversalTime();
            }
            return DateTime.UtcNow;
        }
    }
}
