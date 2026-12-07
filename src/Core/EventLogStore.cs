using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Web.Script.Serialization;

namespace WinSecurePC.Core
{
    public sealed class EventLogStore
    {
        private const long MaxLogFileBytes = 25 * 1024 * 1024; // 25 MB rotation cap
        private readonly string _logDir;
        private readonly string _eventsJsonlPath;
        private readonly string _connectionsLogPath;
        private readonly object _writeLock = new object();
        private readonly JavaScriptSerializer _serializer;

        public string LogDirectory { get { return _logDir; } }
        public string EventsLogPath { get { return _eventsJsonlPath; } }
        public string ConnectionsLogPath { get { return _connectionsLogPath; } }

        public EventLogStore(string logDir)
        {
            _logDir = logDir;
            if (!Directory.Exists(_logDir))
            {
                try { Directory.CreateDirectory(_logDir); } catch { }
            }
            AdminPrivilegeGuard.EnforceReadOnlyForStandardUsers(_logDir);
            _eventsJsonlPath = Path.Combine(_logDir, "blocked-and-alerts.jsonl");
            _connectionsLogPath = Path.Combine(_logDir, "tracked-connections.jsonl");
            _serializer = new JavaScriptSerializer();
            _serializer.MaxJsonLength = 2 * 1024 * 1024;
        }

        public void AppendFirewallEvent(FirewallEventRecord ev)
        {
            if (ev == null) return;
            lock (_writeLock)
            {
                try
                {
                    RotateIfOversized(_eventsJsonlPath);
                    string line = _serializer.Serialize(ev) + Environment.NewLine;
                    File.AppendAllText(_eventsJsonlPath, line, Encoding.UTF8);
                }
                catch
                {
                }
            }
        }

        public void AppendTrackedConnection(ConnectionRecord conn)
        {
            if (conn == null) return;
            lock (_writeLock)
            {
                try
                {
                    RotateIfOversized(_connectionsLogPath);
                    string line = _serializer.Serialize(conn) + Environment.NewLine;
                    File.AppendAllText(_connectionsLogPath, line, Encoding.UTF8);
                }
                catch
                {
                }
            }
        }

        public void ClearAllLogs()
        {
            lock (_writeLock)
            {
                if (File.Exists(_eventsJsonlPath)) File.WriteAllText(_eventsJsonlPath, "", Encoding.UTF8);
                if (File.Exists(_connectionsLogPath)) File.WriteAllText(_connectionsLogPath, "", Encoding.UTF8);
                string bak1 = _eventsJsonlPath + ".1";
                string bak2 = _connectionsLogPath + ".1";
                if (File.Exists(bak1)) File.Delete(bak1);
                if (File.Exists(bak2)) File.Delete(bak2);
            }
        }

        public List<FirewallEventRecord> LoadRecentBlockedEvents(int maxItems)
        {
            List<FirewallEventRecord> result = new List<FirewallEventRecord>();
            lock (_writeLock)
            {
                try
                {
                    if (!File.Exists(_eventsJsonlPath)) return result;
                    string[] lines = File.ReadAllLines(_eventsJsonlPath, Encoding.UTF8);
                    int start = Math.Max(0, lines.Length - maxItems);
                    for (int i = lines.Length - 1; i >= start; i--)
                    {
                        if (string.IsNullOrWhiteSpace(lines[i])) continue;
                        FirewallEventRecord item = _serializer.Deserialize<FirewallEventRecord>(lines[i]);
                        if (item != null) result.Add(item);
                    }
                }
                catch
                {
                }
            }
            return result;
        }

        public List<ConnectionRecord> SearchConnectionHistory(
            IList<ConnectionRecord> liveConnections,
            SecurityPolicyConfig policy,
            string processFilter,
            DateTime? startLocalInclusive,
            DateTime? endLocalInclusive,
            string verdictFilter,
            int maxResults)
        {
            return SearchConnectionHistory(liveConnections, policy, new LogSearchCriteria
            {
                ProcessOrQuery = processFilter,
                StartLocalInclusive = startLocalInclusive,
                EndLocalInclusive = endLocalInclusive,
                VerdictFilter = verdictFilter,
                MaxResults = maxResults
            });
        }

        public List<ConnectionRecord> SearchConnectionHistory(
            IList<ConnectionRecord> liveConnections,
            SecurityPolicyConfig policy,
            LogSearchCriteria criteria)
        {
            if (criteria == null) criteria = new LogSearchCriteria();
            int maxResults = criteria.MaxResults > 0 ? criteria.MaxResults : 1000;

            List<ConnectionRecord> combined = new List<ConnectionRecord>();
            HashSet<string> dedup = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            DateTime nowUtc = DateTime.UtcNow;

            string procQuery = (criteria.ProcessOrQuery ?? "").Trim();
            string svcQuery = (criteria.ServiceFilter ?? "").Trim();
            if (string.Equals(svcQuery, "ALL", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(svcQuery, "All Services", StringComparison.OrdinalIgnoreCase))
            {
                svcQuery = "";
            }
            string dstQuery = (criteria.DstFilter ?? "").Trim();
            string domQuery = (criteria.DomainFilter ?? "").Trim();
            string vFilter = (criteria.VerdictFilter ?? "ALL").Trim().ToUpperInvariant();
            string dFilter = (criteria.DirectionFilter ?? "ALL").Trim().ToUpperInvariant();

            // 1. Live active sockets first (most recent)
            if (liveConnections != null)
            {
                for (int i = 0; i < liveConnections.Count; i++)
                {
                    ConnectionRecord c = liveConnections[i];
                    if (c == null) continue;
                    EnsurePopulatedFields(c, policy, nowUtc);
                    DateTime tsLocal = ParseLocalRecordTime(c.TimestampUtcIso, c.DateTimeLocal, c.TimestampLocal);
                    if (string.IsNullOrEmpty(c.DateTimeLocal))
                        c.DateTimeLocal = tsLocal.ToString("yyyy-MM-dd HH:mm:ss");

                    if (!MatchesBlueTeamCriteria(c, tsLocal, procQuery, svcQuery, dstQuery, domQuery, criteria.StartLocalInclusive, criteria.EndLocalInclusive, vFilter, dFilter))
                        continue;

                    string key = string.Format("{0}|{1}|{2}|{3}", c.DateTimeLocal.Substring(0, Math.Min(16, c.DateTimeLocal.Length)), c.ProcessId, c.SourceEndpoint, c.DestinationEndpoint);
                    if (dedup.Add(key))
                    {
                        combined.Add(c);
                        if (combined.Count >= maxResults) return combined;
                    }
                }
            }

            // 2. Historical tracked connections log (newest first)
            lock (_writeLock)
            {
                try
                {
                    if (File.Exists(_connectionsLogPath))
                    {
                        string[] lines = File.ReadAllLines(_connectionsLogPath, Encoding.UTF8);
                        for (int i = lines.Length - 1; i >= 0 && combined.Count < maxResults; i--)
                        {
                            if (string.IsNullOrWhiteSpace(lines[i])) continue;
                            ConnectionRecord c = _serializer.Deserialize<ConnectionRecord>(lines[i]);
                            if (c == null) continue;
                            DateTime tsLocal = ParseLocalRecordTime(c.TimestampUtcIso, c.DateTimeLocal, c.TimestampLocal);
                            if (string.IsNullOrEmpty(c.DateTimeLocal))
                                c.DateTimeLocal = tsLocal.ToString("yyyy-MM-dd HH:mm:ss");
                            EnsurePopulatedFields(c, policy, nowUtc);

                            if (!MatchesBlueTeamCriteria(c, tsLocal, procQuery, svcQuery, dstQuery, domQuery, criteria.StartLocalInclusive, criteria.EndLocalInclusive, vFilter, dFilter))
                                continue;

                            string key = string.Format("{0}|{1}|{2}|{3}", c.DateTimeLocal.Substring(0, Math.Min(16, c.DateTimeLocal.Length)), c.ProcessId, c.SourceEndpoint, c.DestinationEndpoint);
                            if (dedup.Add(key))
                            {
                                combined.Add(c);
                            }
                        }
                    }

                    // 3. Historical blocked events log (newest first)
                    if (File.Exists(_eventsJsonlPath))
                    {
                        string[] blines = File.ReadAllLines(_eventsJsonlPath, Encoding.UTF8);
                        for (int i = blines.Length - 1; i >= 0 && combined.Count < maxResults; i--)
                        {
                            if (string.IsNullOrWhiteSpace(blines[i])) continue;
                            FirewallEventRecord b = _serializer.Deserialize<FirewallEventRecord>(blines[i]);
                            if (b == null) continue;
                            DateTime tsLocal = ParseLocalRecordTime(b.TimestampUtcIso, null, b.TimestampLocal);
                            string dtStr = tsLocal.ToString("yyyy-MM-dd HH:mm:ss");

                            ConnectionRecord bRec = new ConnectionRecord
                            {
                                TimestampUtcIso = b.TimestampUtcIso,
                                TimestampLocal = b.TimestampLocal,
                                DateTimeLocal = dtStr,
                                Direction = b.Direction,
                                Protocol = b.Protocol,
                                ServiceLabel = CountryCatalog.FormatServiceName(b.Protocol, b.RemotePort),
                                SourceEndpoint = b.SourceEndpoint,
                                DestinationEndpoint = b.DestinationEndpoint,
                                RemoteIp = b.RemoteIp,
                                RemotePort = b.RemotePort,
                                Domain = b.Domain,
                                DomainDisplay = string.IsNullOrEmpty(b.Domain) || b.Domain == "—" ? ("Blocked (" + b.CountryCode + ")") : b.Domain,
                                CanViewCert = false,
                                CertStatus = "N/A",
                                TlsCertBadge = "Blocked",
                                CountryCode = b.CountryCode,
                                CountryName = b.CountryName,
                                RegionBadge = b.RegionBadge,
                                ProviderOrg = b.Reason,
                                ProcessId = b.ProcessId,
                                ProcessDisplay = b.ProcessDisplay,
                                ProcessPath = b.ProcessPath,
                                SignatureBadge = b.SignatureBadge,
                                InterfaceName = b.InterfaceName,
                                FirewallProfile = string.IsNullOrEmpty(b.FirewallProfile) ? "Active" : b.FirewallProfile,
                                InterfaceTooltip = b.InterfaceTooltip,
                                State = "DROPPED",
                                Verdict = "BLOCKED",
                                Reason = b.Reason
                            };
                            EnsurePopulatedFields(bRec, policy, nowUtc);

                            if (!MatchesBlueTeamCriteria(bRec, tsLocal, procQuery, svcQuery, dstQuery, domQuery, criteria.StartLocalInclusive, criteria.EndLocalInclusive, vFilter, dFilter))
                                continue;

                            string key = string.Format("BLK|{0}|{1}|{2}|{3}", dtStr, b.ProcessId, b.SourceEndpoint, b.DestinationEndpoint);
                            if (dedup.Add(key))
                            {
                                combined.Add(bRec);
                            }
                        }
                    }
                }
                catch
                {
                }
            }

            // Sort newest first by default
            combined.Sort(delegate(ConnectionRecord x, ConnectionRecord y)
            {
                return string.Compare(y.DateTimeLocal, x.DateTimeLocal, StringComparison.Ordinal);
            });
            return combined;
        }

        private static void EnsurePopulatedFields(ConnectionRecord c, SecurityPolicyConfig policy, DateTime nowUtc)
        {
            if (c == null) return;
            if (string.IsNullOrEmpty(c.DomainDisplay))
                c.DomainDisplay = c.Domain;
            if (string.IsNullOrEmpty(c.FirewallProfile))
                c.FirewallProfile = "Active";
            if (string.IsNullOrEmpty(c.CertStatus))
                c.CertStatus = ConnectionTrackerEngine.ClassifyCertFromBadge(c.TlsCertBadge);
            if (string.IsNullOrEmpty(c.ServiceLabel))
                c.ServiceLabel = CountryCatalog.FormatServiceName(c.Protocol, c.RemotePort);
            if (string.IsNullOrEmpty(c.Reason))
                c.Reason = c.ProviderOrg ?? c.Verdict;
            ApplyEffectiveButtons(c, policy, nowUtc);
        }

        private static void ApplyEffectiveButtons(ConnectionRecord c, SecurityPolicyConfig policy, DateTime nowUtc)
        {
            if (c == null) return;
            if (policy != null && !string.IsNullOrEmpty(c.RemoteIp))
            {
                if (policy.IsExplicitlyBlocked(c.ProcessPath, "", c.RemoteIp, c.Domain, nowUtc))
                {
                    c.Verdict = "BLOCKED";
                }
                else if (policy.IsAllowlisted(c.ProcessPath, "", c.RemoteIp, c.Domain, nowUtc))
                {
                    c.Verdict = "ALLOWED";
                }
            }
            bool isAllowed = string.Equals(c.Verdict, "ALLOWED", StringComparison.OrdinalIgnoreCase);
            c.ShowBlockButton = isAllowed;
            c.ShowAllowButton = !isAllowed;
        }

        private static DateTime ParseLocalRecordTime(string utcIso, string dtLocal, string timeOnlyLocal)
        {
            DateTime dt;
            if (!string.IsNullOrEmpty(utcIso) &&
                DateTime.TryParse(utcIso, null, System.Globalization.DateTimeStyles.RoundtripKind, out dt))
            {
                return dt.ToLocalTime();
            }
            if (!string.IsNullOrEmpty(dtLocal) && DateTime.TryParse(dtLocal, out dt))
            {
                return dt;
            }
            if (!string.IsNullOrEmpty(timeOnlyLocal) && DateTime.TryParse(timeOnlyLocal, out dt))
            {
                return dt;
            }
            return DateTime.Now;
        }

        private static bool MatchesBlueTeamCriteria(
            ConnectionRecord c,
            DateTime tsLocal,
            string procQuery,
            string svcQuery,
            string dstQuery,
            string domQuery,
            DateTime? startLocal,
            DateTime? endLocal,
            string verdictFilter,
            string dirFilter)
        {
            if (startLocal.HasValue && tsLocal < startLocal.Value) return false;
            if (endLocal.HasValue && tsLocal > endLocal.Value) return false;

            if (verdictFilter == "ALLOWED" && !string.Equals(c.Verdict, "ALLOWED", StringComparison.OrdinalIgnoreCase))
                return false;
            if (verdictFilter == "BLOCKED" && string.Equals(c.Verdict, "ALLOWED", StringComparison.OrdinalIgnoreCase))
                return false;
            if (verdictFilter == "MONITOR" && !string.Equals(c.Verdict, "MONITOR", StringComparison.OrdinalIgnoreCase))
                return false;

            if (dirFilter == "OUT" && !string.Equals(c.Direction, "OUT", StringComparison.OrdinalIgnoreCase))
                return false;
            if (dirFilter == "IN" && !string.Equals(c.Direction, "IN", StringComparison.OrdinalIgnoreCase))
                return false;

            if (!string.IsNullOrEmpty(svcQuery))
            {
                bool svcHit = (!string.IsNullOrEmpty(c.ServiceLabel) && c.ServiceLabel.IndexOf(svcQuery, StringComparison.OrdinalIgnoreCase) >= 0) ||
                              (!string.IsNullOrEmpty(c.Protocol) && c.Protocol.IndexOf(svcQuery, StringComparison.OrdinalIgnoreCase) >= 0) ||
                              c.RemotePort.ToString() == svcQuery ||
                              (!string.IsNullOrEmpty(c.ProcessDisplay) && c.ProcessDisplay.IndexOf(svcQuery, StringComparison.OrdinalIgnoreCase) >= 0);
                if (!svcHit) return false;
            }

            if (!string.IsNullOrEmpty(dstQuery))
            {
                bool dstHit = false;
                if (!string.IsNullOrEmpty(c.DestinationEndpoint) && c.DestinationEndpoint.IndexOf(dstQuery, StringComparison.OrdinalIgnoreCase) >= 0)
                    dstHit = true;
                else if (!string.IsNullOrEmpty(c.RemoteIp) && c.RemoteIp.IndexOf(dstQuery, StringComparison.OrdinalIgnoreCase) >= 0)
                    dstHit = true;
                else if (!string.IsNullOrEmpty(c.RemoteIp) && (dstQuery.Contains("/") || dstQuery.Contains("-")))
                {
                    string qKind = dstQuery.Contains("/") ? "Cidr" : "IpRange";
                    if (NetworkRuleMatcher.MatchesIpRule(qKind, dstQuery, c.RemoteIp))
                        dstHit = true;
                }
                if (!dstHit) return false;
            }

            if (!string.IsNullOrEmpty(domQuery))
            {
                bool domHit = (!string.IsNullOrEmpty(c.Domain) && c.Domain.IndexOf(domQuery, StringComparison.OrdinalIgnoreCase) >= 0) ||
                              (!string.IsNullOrEmpty(c.DomainDisplay) && c.DomainDisplay.IndexOf(domQuery, StringComparison.OrdinalIgnoreCase) >= 0);
                if (!domHit) return false;
            }

            if (!string.IsNullOrEmpty(procQuery))
            {
                bool hit = (!string.IsNullOrEmpty(c.ProcessDisplay) && c.ProcessDisplay.IndexOf(procQuery, StringComparison.OrdinalIgnoreCase) >= 0) ||
                           c.ProcessId.ToString() == procQuery ||
                           (!string.IsNullOrEmpty(c.Domain) && c.Domain.IndexOf(procQuery, StringComparison.OrdinalIgnoreCase) >= 0) ||
                           (!string.IsNullOrEmpty(c.SourceEndpoint) && c.SourceEndpoint.IndexOf(procQuery, StringComparison.OrdinalIgnoreCase) >= 0) ||
                           (!string.IsNullOrEmpty(c.DestinationEndpoint) && c.DestinationEndpoint.IndexOf(procQuery, StringComparison.OrdinalIgnoreCase) >= 0) ||
                           (!string.IsNullOrEmpty(c.CountryCode) && string.Equals(c.CountryCode, procQuery, StringComparison.OrdinalIgnoreCase)) ||
                           (!string.IsNullOrEmpty(c.Reason) && c.Reason.IndexOf(procQuery, StringComparison.OrdinalIgnoreCase) >= 0);
                if (!hit) return false;
            }

            return true;
        }

        public string ExportSnapshotCsv(IList<ConnectionRecord> activeConnections, IList<FirewallEventRecord> blockedEvents, string customPath)
        {
            string stamp = DateTime.Now.ToString("yyyyMMdd-HHmmss");
            string fileName = "WinSecurePC-Export-" + stamp + ".csv";
            string outPath = !string.IsNullOrWhiteSpace(customPath) ? customPath : Path.Combine(_logDir, fileName);

            StringBuilder sb = new StringBuilder(16384);
            sb.AppendLine("Category,Timestamp,Direction,Protocol,Service,Process,PID,Signature,SRC,DST,Domain,TLSCert,Country,Region,ProviderOrReason,Verdict");

            if (blockedEvents != null)
            {
                for (int i = 0; i < blockedEvents.Count; i++)
                {
                    FirewallEventRecord b = blockedEvents[i];
                    sb.AppendLine(string.Join(",", new string[]
                    {
                        CsvEscape("BLOCKED_EVENT"),
                        CsvEscape(b.TimestampLocal),
                        CsvEscape(b.Direction),
                        CsvEscape(b.Protocol),
                        CsvEscape(CountryCatalog.FormatServiceName(b.Protocol, b.RemotePort)),
                        CsvEscape(b.ProcessDisplay),
                        b.ProcessId.ToString(),
                        CsvEscape(b.SignatureBadge),
                        CsvEscape(b.SourceEndpoint),
                        CsvEscape(b.DestinationEndpoint),
                        CsvEscape(b.Domain),
                        CsvEscape(b.TlsCertBadge),
                        CsvEscape(b.CountryCode + " " + b.CountryName),
                        CsvEscape(b.RegionBadge),
                        CsvEscape(b.Reason),
                        CsvEscape(b.Action)
                    }));
                }
            }

            if (activeConnections != null)
            {
                for (int i = 0; i < activeConnections.Count; i++)
                {
                    ConnectionRecord c = activeConnections[i];
                    sb.AppendLine(string.Join(",", new string[]
                    {
                        CsvEscape("CONNECTION_LOG"),
                        CsvEscape(!string.IsNullOrEmpty(c.DateTimeLocal) ? c.DateTimeLocal : c.TimestampLocal),
                        CsvEscape(c.Direction),
                        CsvEscape(c.Protocol),
                        CsvEscape(!string.IsNullOrEmpty(c.ServiceLabel) ? c.ServiceLabel : CountryCatalog.FormatServiceName(c.Protocol, c.RemotePort)),
                        CsvEscape(c.ProcessDisplay),
                        c.ProcessId.ToString(),
                        CsvEscape(c.SignatureBadge),
                        CsvEscape(c.SourceEndpoint),
                        CsvEscape(c.DestinationEndpoint),
                        CsvEscape(c.Domain),
                        CsvEscape(c.TlsCertBadge),
                        CsvEscape(c.CountryCode + " " + c.CountryName),
                        CsvEscape(c.RegionBadge),
                        CsvEscape(!string.IsNullOrEmpty(c.Reason) ? c.Reason : c.ProviderOrg),
                        CsvEscape(c.Verdict)
                    }));
                }
            }

            try
            {
                File.WriteAllText(outPath, sb.ToString(), Encoding.UTF8);
                return outPath;
            }
            catch (UnauthorizedAccessException)
            {
                string docs = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);
                string fallback = Path.Combine(string.IsNullOrEmpty(docs) ? Path.GetTempPath() : docs, fileName);
                File.WriteAllText(fallback, sb.ToString(), Encoding.UTF8);
                return fallback;
            }
        }

        private static string CsvEscape(string s)
        {
            if (string.IsNullOrEmpty(s)) return "\"\"";
            return "\"" + s.Replace("\"", "\"\"") + "\"";
        }

        private static void RotateIfOversized(string path)
        {
            if (!File.Exists(path)) return;
            FileInfo fi = new FileInfo(path);
            if (fi.Length < MaxLogFileBytes) return;
            string bak = path + ".1";
            if (File.Exists(bak)) File.Delete(bak);
            File.Move(path, bak);
        }
    }
}
