using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.IO;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;

namespace WinSecurePC.Core
{
    public sealed class TelemetryChannelHealthInfo
    {
        public string ChannelName { get; set; }
        public string ShortLabel { get; set; }
        public string State { get; set; } // "ACTIVE", "NOT_INSTALLED", "ACCESS_DENIED", "NOT_ENABLED"
        public int IngestedCount { get; set; }
        public string LastEventUtcIso { get; set; }
    }

    public sealed class WindowsTelemetryIngestionStatus
    {
        public bool Running { get; set; }
        public string ProcessCreation4688Status { get; set; } // "ENABLED", "NOT_ENABLED", "UNVERIFIED (NON-ADMIN)"
        public bool ProcessCreation4688Enabled { get; set; }
        public string FileSystem4663Status { get; set; } // "ENABLED", "NOT_ENABLED", "UNVERIFIED (NON-ADMIN)"
        public bool FileSystem4663Enabled { get; set; }
        public int TotalSessionIngested { get; set; }
        public string LastSweepUtcIso { get; set; }
        public PqcTelemetryDbStatus DatabaseStatus { get; set; }
        public List<TelemetryChannelHealthInfo> Channels { get; set; }

        public WindowsTelemetryIngestionStatus()
        {
            ProcessCreation4688Status = "UNVERIFIED (NON-ADMIN)";
            FileSystem4663Status = "UNVERIFIED (NON-ADMIN)";
            LastSweepUtcIso = "";
            DatabaseStatus = new PqcTelemetryDbStatus();
            Channels = new List<TelemetryChannelHealthInfo>();
        }
    }

    /// <summary>
    /// Bookmark-driven incremental Windows Event Log ingestor feeding PqcSecureTelemetryDb.
    /// Captures high-signal defensive events across Security, System, Application, PowerShell/Operational,
    /// Windows Defender/Operational, CodeIntegrity/Operational, OpenSSH, RDP LocalSessionManager, and Sysmon
    /// (if installed), while skipping noisy Event 5156 connection-permit floods already tracked via kernel EStats.
    /// </summary>
    public sealed class WindowsTelemetryIngestor : IDisposable
    {
        private sealed class ChannelSpec
        {
            public string ChannelName;
            public string ShortLabel;
            public string DefaultCategory;
            public string XPathFilter;
            public bool OptionalIfMissing;
        }

        private const string BookmarkArtifactName = "telemetry-bookmarks.json";
        private const int MaxEventsPerChannelPerSweep = 120;

        private readonly object _sync = new object();
        private readonly PqcVaultEngine _vault;
        private readonly PqcSecureTelemetryDb _db;
        private readonly JavaScriptSerializer _json;
        private readonly ChannelSpec[] _specs;
        private readonly Dictionary<string, long> _lastRecordIdByChannel = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, TelemetryChannelHealthInfo> _channelHealth = new Dictionary<string, TelemetryChannelHealthInfo>(StringComparer.OrdinalIgnoreCase);

        private Timer _timer;
        private int _sweeping;
        private int _totalSessionIngested;
        private string _lastSweepUtcIso = "";
        private string _audit4688Status = "UNVERIFIED (NON-ADMIN)";
        private bool _audit4688Enabled;
        private DateTime _lastAudit4688ProbeUtc = DateTime.MinValue;
        private string _audit4663Status = "UNVERIFIED (NON-ADMIN)";
        private bool _audit4663Enabled;
        private DateTime _lastAudit4663ProbeUtc = DateTime.MinValue;
        private Action<IList<IngestedWindowsEventRecord>> _onBatchIngested;
        private volatile bool _disposed;

        public PqcSecureTelemetryDb Database { get { return _db; } }

        public void SetBatchIngestedCallback(Action<IList<IngestedWindowsEventRecord>> callback)
        {
            _onBatchIngested = callback;
        }

        public WindowsTelemetryIngestor(string dataDir, PqcVaultEngine vault, PqcSecureTelemetryDb db)
        {
            if (vault == null) throw new ArgumentNullException("vault");
            if (db == null) throw new ArgumentNullException("db");

            _vault = vault;
            _db = db;
            _json = new JavaScriptSerializer { MaxJsonLength = 4 * 1024 * 1024 };
            _specs = BuildChannelSpecs();

            for (int i = 0; i < _specs.Length; i++)
            {
                ChannelSpec sp = _specs[i];
                _channelHealth[sp.ChannelName] = new TelemetryChannelHealthInfo
                {
                    ChannelName = sp.ChannelName,
                    ShortLabel = sp.ShortLabel,
                    State = "INITIALIZING",
                    IngestedCount = 0,
                    LastEventUtcIso = ""
                };
            }

            LoadPersistedBookmarks();
        }

        private static ChannelSpec[] BuildChannelSpecs()
        {
            return new ChannelSpec[]
            {
                new ChannelSpec
                {
                    ChannelName = "Security",
                    ShortLabel = "Security",
                    DefaultCategory = "Auth",
                    XPathFilter = "*[System[(EventID=1102 or EventID=4624 or EventID=4625 or EventID=4648 or EventID=4656 or EventID=4663 or EventID=4672 or EventID=4688 or EventID=4689 or EventID=4697 or (EventID >= 4698 and EventID <= 4702) or EventID=4720 or EventID=4726 or EventID=4728 or EventID=4732 or EventID=5157)]]",
                    OptionalIfMissing = false
                },
                new ChannelSpec
                {
                    ChannelName = "System",
                    ShortLabel = "System / SCM",
                    DefaultCategory = "Service",
                    XPathFilter = "*[System[(EventID=104 or EventID=7034 or EventID=7036 or EventID=7040 or EventID=7045)]]",
                    OptionalIfMissing = false
                },
                new ChannelSpec
                {
                    ChannelName = "Application",
                    ShortLabel = "Application",
                    DefaultCategory = "AppCrash",
                    XPathFilter = "*[System[(EventID=1000 or EventID=1001 or EventID=1002 or EventID=1033 or EventID=11707 or EventID=11724)]]",
                    OptionalIfMissing = false
                },
                new ChannelSpec
                {
                    ChannelName = "Microsoft-Windows-PowerShell/Operational",
                    ShortLabel = "PowerShell",
                    DefaultCategory = "PowerShell",
                    XPathFilter = "*[System[(EventID=4103 or EventID=4104)]]",
                    OptionalIfMissing = true
                },
                new ChannelSpec
                {
                    ChannelName = "Microsoft-Windows-Windows Defender/Operational",
                    ShortLabel = "Defender AV",
                    DefaultCategory = "Defender",
                    XPathFilter = "*[System[(EventID=1116 or EventID=1117 or EventID=5001 or EventID=5007)]]",
                    OptionalIfMissing = true
                },
                new ChannelSpec
                {
                    ChannelName = "Microsoft-Windows-CodeIntegrity/Operational",
                    ShortLabel = "CodeIntegrity",
                    DefaultCategory = "CodeIntegrity",
                    XPathFilter = "*[System[(EventID=3076 or EventID=3077 or EventID=3089)]]",
                    OptionalIfMissing = true
                },
                new ChannelSpec
                {
                    ChannelName = "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
                    ShortLabel = "RDP Sessions",
                    DefaultCategory = "Auth",
                    XPathFilter = "*[System[(EventID=21 or EventID=22 or EventID=24 or EventID=25)]]",
                    OptionalIfMissing = true
                },
                new ChannelSpec
                {
                    ChannelName = "OpenSSH/Operational",
                    ShortLabel = "OpenSSH",
                    DefaultCategory = "Auth",
                    XPathFilter = "*[System[(Level=1 or Level=2 or Level=3 or Level=4)]]",
                    OptionalIfMissing = true
                },
                new ChannelSpec
                {
                    ChannelName = "Microsoft-Windows-Sysmon/Operational",
                    ShortLabel = "Sysmon",
                    DefaultCategory = "Sysmon",
                    XPathFilter = "*[System[(EventID=1 or EventID=3 or EventID=7 or EventID=8 or EventID=10 or EventID=11 or EventID=13 or EventID=22)]]",
                    OptionalIfMissing = true
                }
            };
        }

        public void Start(int intervalSeconds)
        {
            int sec = intervalSeconds < 10 ? 15 : intervalSeconds;
            lock (_sync)
            {
                if (_disposed || _timer != null) return;
                _timer = new Timer(delegate { SweepNow(false); }, null, 1500, sec * 1000);
            }
        }

        public int SweepNow(bool forceFlushSegment)
        {
            if (_disposed) return 0;
            if (Interlocked.Exchange(ref _sweeping, 1) == 1) return 0;

            try
            {
                MaybeRefreshAudit4688Status();
                List<IngestedWindowsEventRecord> batch = new List<IngestedWindowsEventRecord>();
                bool bookmarksChanged = false;

                for (int i = 0; i < _specs.Length; i++)
                {
                    if (_disposed) break;
                    ChannelSpec sp = _specs[i];
                    long prevRecId = 0;
                    lock (_sync)
                    {
                        _lastRecordIdByChannel.TryGetValue(sp.ChannelName, out prevRecId);
                    }

                    long maxSeenId = prevRecId;
                    string chanState;
                    string lastIso;
                    List<IngestedWindowsEventRecord> pulled = PullChannelTail(sp, prevRecId, out maxSeenId, out chanState, out lastIso);

                    lock (_sync)
                    {
                        TelemetryChannelHealthInfo h;
                        if (_channelHealth.TryGetValue(sp.ChannelName, out h))
                        {
                            h.State = chanState;
                            if (pulled.Count > 0)
                            {
                                h.IngestedCount += pulled.Count;
                                h.LastEventUtcIso = lastIso;
                            }
                        }
                        if (maxSeenId > prevRecId)
                        {
                            _lastRecordIdByChannel[sp.ChannelName] = maxSeenId;
                            bookmarksChanged = true;
                        }
                    }

                    if (pulled.Count > 0)
                    {
                        batch.AddRange(pulled);
                    }
                }

                if (batch.Count > 0 || forceFlushSegment)
                {
                    _db.AppendEvents(batch, forceFlushSegment);
                    Interlocked.Add(ref _totalSessionIngested, batch.Count);
                    if (batch.Count > 0 && _onBatchIngested != null)
                    {
                        try { _onBatchIngested(batch); } catch { }
                    }
                }

                if (bookmarksChanged)
                {
                    SavePersistedBookmarks();
                }

                _lastSweepUtcIso = DateTime.UtcNow.ToString("o");
                return batch.Count;
            }
            catch
            {
                return 0;
            }
            finally
            {
                Interlocked.Exchange(ref _sweeping, 0);
            }
        }

        public WindowsTelemetryIngestionStatus GetStatus()
        {
            MaybeRefreshAudit4688Status();
            MaybeRefreshAudit4663Status();
            lock (_sync)
            {
                List<TelemetryChannelHealthInfo> list = new List<TelemetryChannelHealthInfo>(_specs.Length);
                for (int i = 0; i < _specs.Length; i++)
                {
                    TelemetryChannelHealthInfo h;
                    if (_channelHealth.TryGetValue(_specs[i].ChannelName, out h))
                    {
                        list.Add(new TelemetryChannelHealthInfo
                        {
                            ChannelName = h.ChannelName,
                            ShortLabel = h.ShortLabel,
                            State = h.State,
                            IngestedCount = h.IngestedCount,
                            LastEventUtcIso = h.LastEventUtcIso
                        });
                    }
                }

                return new WindowsTelemetryIngestionStatus
                {
                    Running = !_disposed && _timer != null,
                    ProcessCreation4688Status = _audit4688Status,
                    ProcessCreation4688Enabled = _audit4688Enabled,
                    FileSystem4663Status = _audit4663Status,
                    FileSystem4663Enabled = _audit4663Enabled,
                    TotalSessionIngested = _totalSessionIngested,
                    LastSweepUtcIso = _lastSweepUtcIso,
                    DatabaseStatus = _db.GetStatus(),
                    Channels = list
                };
            }
        }

        /// <summary>
        /// Explicit Administrator opt-in ONLY (never invoked automatically per Global Rule 1/3).
        /// Enables Windows Security Event 4688 Process Creation auditing via official auditpol.exe.
        /// </summary>
        public bool TryEnableProcessCreationAuditExplicitOptIn(out string statusMessage)
        {
            try
            {
                WindowsIdentity id = WindowsIdentity.GetCurrent();
                WindowsPrincipal pr = id != null ? new WindowsPrincipal(id) : null;
                if (pr == null || !pr.IsInRole(WindowsBuiltInRole.Administrator))
                {
                    statusMessage = "Administrator elevation is required to enable Windows Security Event 4688 auditing.";
                    return false;
                }

                string auditPolExe = Path.Combine(Environment.SystemDirectory, "auditpol.exe");
                if (!File.Exists(auditPolExe))
                {
                    statusMessage = "auditpol.exe was not found in System32.";
                    return false;
                }

                ProcessStartInfo psi = new ProcessStartInfo
                {
                    FileName = auditPolExe,
                    Arguments = "/set /subcategory:\"Process Creation\" /success:enable /failure:enable",
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                };
                using (Process p = Process.Start(psi))
                {
                    string stdout = p.StandardOutput.ReadToEnd();
                    p.WaitForExit(5000);
                    if (p.ExitCode != 0)
                    {
                        statusMessage = "auditpol returned exit code " + p.ExitCode + ": " + (stdout ?? "").Trim();
                        return false;
                    }
                }

                _lastAudit4688ProbeUtc = DateTime.MinValue;
                MaybeRefreshAudit4688Status();
                _vault.RecordAuditCheckpoint("telemetry:enable-4688-optin", "Operator explicitly enabled Security Event 4688 Process Creation auditing", false);
                statusMessage = "Windows Security Event 4688 (Process Creation) auditing enabled.";
                return true;
            }
            catch (Exception ex)
            {
                statusMessage = "Failed to enable Event 4688 auditing: " + ex.Message;
                return false;
            }
        }

        /// <summary>
        /// Explicit Administrator opt-in ONLY.
        /// Enables Windows Security Event 4663 / 4656 ("File System" Object Access) auditing via official auditpol.exe
        /// so read-only credential copying on planted Trip Wire decoys triggers instant kernel alerts across all user profiles.
        /// </summary>
        public bool TryEnableFileSystemAuditExplicitOptIn(out string statusMessage)
        {
            try
            {
                WindowsIdentity id = WindowsIdentity.GetCurrent();
                WindowsPrincipal pr = id != null ? new WindowsPrincipal(id) : null;
                if (pr == null || !pr.IsInRole(WindowsBuiltInRole.Administrator))
                {
                    statusMessage = "Administrator elevation is required to enable Windows Security Event 4663 File System auditing.";
                    return false;
                }

                string auditPolExe = Path.Combine(Environment.SystemDirectory, "auditpol.exe");
                if (!File.Exists(auditPolExe))
                {
                    statusMessage = "auditpol.exe was not found in System32.";
                    return false;
                }

                ProcessStartInfo psi = new ProcessStartInfo
                {
                    FileName = auditPolExe,
                    Arguments = "/set /subcategory:\"File System\" /success:enable /failure:enable",
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                };
                using (Process p = Process.Start(psi))
                {
                    string stdout = p.StandardOutput.ReadToEnd();
                    p.WaitForExit(5000);
                    if (p.ExitCode != 0)
                    {
                        statusMessage = "auditpol returned exit code " + p.ExitCode + ": " + (stdout ?? "").Trim();
                        return false;
                    }
                }

                _lastAudit4663ProbeUtc = DateTime.MinValue;
                MaybeRefreshAudit4663Status();
                _vault.RecordAuditCheckpoint("telemetry:enable-4663-optin", "Operator explicitly enabled Security Event 4663 File System auditing for Trip Wires", false);
                statusMessage = "Windows Security Event 4663 (File System Object Access) auditing enabled for Trip Wire read detection.";
                return true;
            }
            catch (Exception ex)
            {
                statusMessage = "Failed to enable Event 4663 File System auditing: " + ex.Message;
                return false;
            }
        }

        private void MaybeRefreshAudit4663Status()
        {
            if ((DateTime.UtcNow - _lastAudit4663ProbeUtc).TotalMinutes < 5.0) return;
            _lastAudit4663ProbeUtc = DateTime.UtcNow;

            try
            {
                WindowsIdentity id = WindowsIdentity.GetCurrent();
                WindowsPrincipal pr = id != null ? new WindowsPrincipal(id) : null;
                if (pr == null || !pr.IsInRole(WindowsBuiltInRole.Administrator))
                {
                    _audit4663Status = "UNVERIFIED (NON-ADMIN)";
                    _audit4663Enabled = false;
                    return;
                }

                string auditPolExe = Path.Combine(Environment.SystemDirectory, "auditpol.exe");
                if (!File.Exists(auditPolExe))
                {
                    _audit4663Status = "NOT_AVAILABLE";
                    _audit4663Enabled = false;
                    return;
                }

                ProcessStartInfo psi = new ProcessStartInfo
                {
                    FileName = auditPolExe,
                    Arguments = "/get /subcategory:\"File System\"",
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                };
                using (Process p = Process.Start(psi))
                {
                    string output = p.StandardOutput.ReadToEnd() ?? "";
                    p.WaitForExit(4000);
                    if (output.IndexOf("Success", StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        _audit4663Enabled = true;
                        _audit4663Status = "ENABLED";
                    }
                    else
                    {
                        _audit4663Enabled = false;
                        _audit4663Status = "NOT_ENABLED";
                    }
                }
            }
            catch
            {
                _audit4663Enabled = false;
                _audit4663Status = "NOT_MEASURED";
            }
        }

        private void MaybeRefreshAudit4688Status()
        {
            if ((DateTime.UtcNow - _lastAudit4688ProbeUtc).TotalMinutes < 5.0) return;
            _lastAudit4688ProbeUtc = DateTime.UtcNow;

            try
            {
                WindowsIdentity id = WindowsIdentity.GetCurrent();
                WindowsPrincipal pr = id != null ? new WindowsPrincipal(id) : null;
                if (pr == null || !pr.IsInRole(WindowsBuiltInRole.Administrator))
                {
                    _audit4688Status = "UNVERIFIED (NON-ADMIN)";
                    _audit4688Enabled = false;
                    return;
                }

                string auditPolExe = Path.Combine(Environment.SystemDirectory, "auditpol.exe");
                if (!File.Exists(auditPolExe))
                {
                    _audit4688Status = "NOT_AVAILABLE";
                    _audit4688Enabled = false;
                    return;
                }

                ProcessStartInfo psi = new ProcessStartInfo
                {
                    FileName = auditPolExe,
                    Arguments = "/get /subcategory:\"Process Creation\"",
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                };
                using (Process p = Process.Start(psi))
                {
                    string output = p.StandardOutput.ReadToEnd() ?? "";
                    p.WaitForExit(4000);
                    if (output.IndexOf("Success", StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        _audit4688Enabled = true;
                        _audit4688Status = "ENABLED";
                    }
                    else
                    {
                        _audit4688Enabled = false;
                        _audit4688Status = "NOT_ENABLED";
                    }
                }
            }
            catch
            {
                _audit4688Enabled = false;
                _audit4688Status = "NOT_MEASURED";
            }
        }

        private static List<IngestedWindowsEventRecord> PullChannelTail(
            ChannelSpec spec,
            long minRecordIdExclusive,
            out long maxRecordIdOut,
            out string stateOut,
            out string lastIsoOut)
        {
            maxRecordIdOut = minRecordIdExclusive;
            lastIsoOut = "";
            List<IngestedWindowsEventRecord> list = new List<IngestedWindowsEventRecord>();

            string xpath = spec.XPathFilter;
            if (minRecordIdExclusive > 0)
            {
                xpath = spec.XPathFilter.Substring(0, spec.XPathFilter.Length - 2) +
                    " and (EventRecordID > " + minRecordIdExclusive.ToString(CultureInfo.InvariantCulture) + ")]]";
            }
            else
            {
                // First boot without bookmark: bound initial pull to last 24 hours so we don't scan years of logs synchronously
                xpath = spec.XPathFilter.Substring(0, spec.XPathFilter.Length - 2) +
                    " and TimeCreated[timediff(@SystemTime) <= 86400000]]]";
            }

            try
            {
                EventLogQuery query = new EventLogQuery(spec.ChannelName, PathType.LogName, xpath);
                query.ReverseDirection = true;

                using (EventLogReader reader = new EventLogReader(query))
                {
                    int readCount = 0;
                    while (readCount < MaxEventsPerChannelPerSweep)
                    {
                        EventRecord ev = reader.ReadEvent();
                        if (ev == null) break;
                        using (ev)
                        {
                            readCount++;
                            long recId = ev.RecordId.HasValue ? ev.RecordId.Value : 0;
                            if (recId > 0 && minRecordIdExclusive > 0 && recId <= minRecordIdExclusive)
                            {
                                break;
                            }
                            if (recId > maxRecordIdOut) maxRecordIdOut = recId;

                            IngestedWindowsEventRecord parsed = ConvertEventRecord(spec, ev, recId);
                            list.Add(parsed);
                            if (string.IsNullOrEmpty(lastIsoOut))
                            {
                                lastIsoOut = parsed.TimestampUtcIso;
                            }
                        }
                    }
                }

                list.Reverse();
                stateOut = "ACTIVE";
                return list;
            }
            catch (EventLogNotFoundException)
            {
                stateOut = spec.OptionalIfMissing ? "NOT_INSTALLED" : "MISSING";
                return list;
            }
            catch (UnauthorizedAccessException)
            {
                stateOut = "ACCESS_DENIED";
                return list;
            }
            catch
            {
                stateOut = "UNAVAILABLE";
                return list;
            }
        }

        private static IngestedWindowsEventRecord ConvertEventRecord(ChannelSpec spec, EventRecord ev, long recId)
        {
            int eventId = ev.Id;
            DateTime utc = ev.TimeCreated.HasValue ? ev.TimeCreated.Value.ToUniversalTime() : DateTime.UtcNow;
            string iso = utc.ToString("o");
            string cat = ClassifyEventCategory(spec.DefaultCategory, eventId);
            string actor = ev.ProviderName ?? spec.ShortLabel;
            int pid = ev.ProcessId.HasValue ? ev.ProcessId.Value : 0;
            string account = "";
            string target = "";
            string desc = "";

            try
            {
                desc = ev.FormatDescription() ?? "";
            }
            catch
            {
                desc = "";
            }

            if (string.IsNullOrEmpty(desc) && ev.Properties != null && ev.Properties.Count > 0)
            {
                StringBuilder sb = new StringBuilder();
                int limit = ev.Properties.Count > 6 ? 6 : ev.Properties.Count;
                for (int i = 0; i < limit; i++)
                {
                    object val = ev.Properties[i] != null ? ev.Properties[i].Value : null;
                    if (val == null) continue;
                    if (sb.Length > 0) sb.Append(" | ");
                    sb.Append(val.ToString());
                }
                desc = sb.ToString();
            }

            desc = CollapseWhitespaceBounded(desc, 420);
            ExtractStructuredProps(spec.ChannelName, eventId, ev, ref actor, ref pid, ref account, ref target);

            return new IngestedWindowsEventRecord
            {
                RecordId = recId,
                Channel = spec.ShortLabel,
                EventId = eventId,
                LevelText = MapLevel(ev.Level),
                ProviderName = InputSecurityGuard.SanitizeBoundedText(ev.ProviderName ?? "", 96, false),
                TimestampUtcIso = iso,
                Category = cat,
                ActorOrProcess = InputSecurityGuard.SanitizeBoundedText(actor, 160, false),
                Pid = pid,
                AccountName = InputSecurityGuard.SanitizeBoundedText(account, 120, false),
                TargetOrCommand = InputSecurityGuard.SanitizeBoundedText(target, 260, false),
                Summary = InputSecurityGuard.SanitizeBoundedText(
                    string.IsNullOrEmpty(desc) ? string.Format("{0} Event {1}", spec.ShortLabel, eventId) : desc,
                    420,
                    false)
            };
        }

        private static void ExtractStructuredProps(
            string channelName,
            int eventId,
            EventRecord ev,
            ref string actor,
            ref int pid,
            ref string account,
            ref string target)
        {
            if (ev.Properties == null || ev.Properties.Count == 0) return;
            try
            {
                if (string.Equals(channelName, "Security", StringComparison.OrdinalIgnoreCase))
                {
                    if (eventId == 4688 && ev.Properties.Count >= 6)
                    {
                        account = SafeProp(ev, 1);
                        actor = Path.GetFileName(SafeProp(ev, 5));
                        if (ev.Properties.Count >= 9) target = SafeProp(ev, 8);
                    }
                    else if ((eventId == 4624 || eventId == 4625) && ev.Properties.Count >= 6)
                    {
                        account = SafeProp(ev, 5);
                        if (ev.Properties.Count >= 19) target = SafeProp(ev, 18);
                    }
                    else if (eventId == 4697 && ev.Properties.Count >= 5)
                    {
                        account = SafeProp(ev, 1);
                        actor = SafeProp(ev, 4);
                        target = SafeProp(ev, 6);
                    }
                    else if ((eventId == 4663 || eventId == 4656) && ev.Properties.Count >= 7)
                    {
                        account = SafeProp(ev, 1);
                        target = SafeProp(ev, 6);
                        int procPropIdx = (eventId == 4663) ? 11 : 15;
                        int pidPropIdx = (eventId == 4663) ? 10 : 14;
                        if (ev.Properties.Count > procPropIdx)
                        {
                            string rawProc = SafeProp(ev, procPropIdx);
                            if (!string.IsNullOrEmpty(rawProc)) actor = rawProc;
                        }
                        if (ev.Properties.Count > pidPropIdx)
                        {
                            string rawPid = SafeProp(ev, pidPropIdx).Trim();
                            int parsedPid;
                            if (rawPid.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
                            {
                                if (int.TryParse(rawPid.Substring(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out parsedPid))
                                    pid = parsedPid;
                            }
                            else if (int.TryParse(rawPid, NumberStyles.Integer, CultureInfo.InvariantCulture, out parsedPid))
                            {
                                pid = parsedPid;
                            }
                        }
                    }
                    else if (eventId == 5157 && ev.Properties.Count >= 7)
                    {
                        actor = Path.GetFileName(SafeProp(ev, 1));
                        target = SafeProp(ev, 5) + ":" + SafeProp(ev, 6);
                    }
                }
                else if (string.Equals(channelName, "System", StringComparison.OrdinalIgnoreCase) && eventId == 7045 && ev.Properties.Count >= 2)
                {
                    actor = SafeProp(ev, 0);
                    target = SafeProp(ev, 1);
                }
            }
            catch { }
        }

        private static string SafeProp(EventRecord ev, int idx)
        {
            if (ev.Properties == null || idx < 0 || idx >= ev.Properties.Count || ev.Properties[idx] == null || ev.Properties[idx].Value == null)
            {
                return "";
            }
            return ev.Properties[idx].Value.ToString() ?? "";
        }

        private static string ClassifyEventCategory(string fallback, int eventId)
        {
            if (eventId == 4688 || eventId == 4689) return "Process";
            if (eventId == 4663 || eventId == 4656) return "ObjectAccess";
            if (eventId == 4697 || eventId == 7045 || eventId == 7034 || eventId == 7036 || eventId == 7040) return "Service";
            if (eventId >= 4698 && eventId <= 4702) return "Persistence";
            if (eventId == 5157) return "Firewall";
            if (eventId == 1102 || eventId == 104) return "Tamper";
            return fallback ?? "System";
        }

        private static string MapLevel(byte? level)
        {
            if (!level.HasValue) return "INFO";
            switch (level.Value)
            {
                case 1: return "CRITICAL";
                case 2: return "ERROR";
                case 3: return "WARN";
                default: return "INFO";
            }
        }

        private static string CollapseWhitespaceBounded(string text, int maxChars)
        {
            if (string.IsNullOrEmpty(text)) return "";
            StringBuilder sb = new StringBuilder(text.Length > maxChars ? maxChars : text.Length);
            bool prevSpace = false;
            for (int i = 0; i < text.Length && sb.Length < maxChars; i++)
            {
                char c = text[i];
                if (char.IsWhiteSpace(c))
                {
                    if (!prevSpace && sb.Length > 0)
                    {
                        sb.Append(' ');
                        prevSpace = true;
                    }
                }
                else if (!char.IsControl(c))
                {
                    sb.Append(c);
                    prevSpace = false;
                }
            }
            return sb.ToString().Trim();
        }

        private void LoadPersistedBookmarks()
        {
            try
            {
                string raw;
                if (_vault.TryUnsealArtifact(BookmarkArtifactName, out raw) && !string.IsNullOrEmpty(raw))
                {
                    Dictionary<string, object> dict = _json.Deserialize<Dictionary<string, object>>(raw);
                    if (dict != null)
                    {
                        foreach (KeyValuePair<string, object> kv in dict)
                        {
                            long val;
                            if (kv.Value != null && long.TryParse(kv.Value.ToString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out val) && val > 0)
                            {
                                _lastRecordIdByChannel[kv.Key] = val;
                            }
                        }
                    }
                }
            }
            catch { }
        }

        private void SavePersistedBookmarks()
        {
            try
            {
                Dictionary<string, long> snap;
                lock (_sync)
                {
                    snap = new Dictionary<string, long>(_lastRecordIdByChannel, StringComparer.OrdinalIgnoreCase);
                }
                _vault.SealArtifactAndRecordCheckpoint(BookmarkArtifactName, _json.Serialize(snap), "telemetry:bookmarks", false);
            }
            catch { }
        }

        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            lock (_sync)
            {
                if (_timer != null)
                {
                    try { _timer.Dispose(); } catch { }
                    _timer = null;
                }
            }
            try { _db.FlushNow(); } catch { }
        }
    }
}
