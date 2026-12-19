using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Web.Script.Serialization;

namespace WinSecurePC.Core
{
    /// <summary>
    /// High-efficiency persistent-handle software log manager & structured Blue Team search store (SecurePC v2.4.3 parity):
    /// - Persistent FileShare.ReadWrite buffered StreamWriters (eliminating per-line open/close syscall churn),
    /// - Automatic localhost (127.0.0.1 / ::1) chatter filtering out of connection streams (unless BLOCKED),
    /// - 7 categorized human-readable software log streams + optional .jsonl category mirrors,
    /// - Proactive MaxSizeMb rollover with immediate GZipStream (.gz) compression (~95% reduction) & RetentionDays archive pruning.
    /// </summary>
    public sealed class EventLogStore : IDisposable
    {
        private sealed class OpenLogHandle
        {
            public FileStream Stream;
            public StreamWriter Writer;
            public long ApproximateBytes;
        }

        private sealed class StreamCatalogDef
        {
            public string FileName;
            public string Title;
            public string Description;
        }

        private static readonly StreamCatalogDef[] StreamCatalog = new StreamCatalogDef[]
        {
            new StreamCatalogDef { FileName = "winsecurepc-app.log",   Title = "App, Service & Error Log",    Description = "LLM & IPC connection errors, crash logs, daemon lifecycle, WFP & policy events" },
            new StreamCatalogDef { FileName = "blocked-alerts.log",    Title = "Firewall Blocked Alerts",       Description = "Outbound & inbound WFP / GeoIP / TLD / QuickBlock drops" },
            new StreamCatalogDef { FileName = "non-us-traffic.log",    Title = "Regional / Non-US Flags",       Description = "Tracked non-US, FVEY & regional cross-border flows" },
            new StreamCatalogDef { FileName = "outbound-internet.log", Title = "Outbound Internet Stream",      Description = "Public internet egress connections & TLS certificates" },
            new StreamCatalogDef { FileName = "private-lan.log",       Title = "Local Network (LAN) Stream",    Description = "RFC1918, APIPA, CGNAT/Tailscale & virtual switch traffic" },
            new StreamCatalogDef { FileName = "connections.log",          Title = "Master Connections Stream",     Description = "Unified non-loopback TCP & UDP connection stream" },
            new StreamCatalogDef { FileName = "access-audit.log",         Title = "Host Access & Privilege Audit", Description = "RDP 3389, OpenSSH 22, Winlogon, UAC 4672/4648 & Denied 4625" },
            new StreamCatalogDef { FileName = "forensic-transfers.jsonl", Title = "Forensic Data Transfer Ledger", Description = "Per-connection kernel TCP EStats byte counts, speeds, IPs, MACs & sites" }
        };

        private readonly string _logDir;
        private readonly string _policyPath;
        private readonly string _eventsJsonlPath;
        private readonly string _connectionsLogPath;
        private readonly object _writeLock = new object();
        private readonly JavaScriptSerializer _serializer;
        private readonly Dictionary<string, OpenLogHandle> _openHandles = new Dictionary<string, OpenLogHandle>(StringComparer.OrdinalIgnoreCase);

        private SoftwareLogPolicyConfig _logPolicy;
        private DateTime _lastStatsSampleUtc = DateTime.MinValue;
        private string _cachedStorageFormatted = "0 B";
        private string _cachedStorageDetail = "7 streams · 0 .gz archives";
        private long _cachedFlaggedNonFveyCount = -1;
        private string _cachedFlaggedPolicySig = "";
        private bool _disposed;
        private Action<string, string> _onLiveLogLine;
        private Action<string, string> _onArchiveRotated;

        private static readonly object _initDirsLock = new object();
        private static readonly HashSet<string> _initializedLogDirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        public string LogDirectory { get { return _logDir; } }

        public void ConfigureRemoteAndArchiveCallbacks(
            Action<string, string> onLiveLogLine,
            Action<string, string> onArchiveRotated)
        {
            lock (_writeLock)
            {
                _onLiveLogLine = onLiveLogLine;
                _onArchiveRotated = onArchiveRotated;
            }
        }
        public string EventsLogPath { get { return _eventsJsonlPath; } }
        public string ConnectionsLogPath { get { return _connectionsLogPath; } }

        public EventLogStore(string logDir)
            : this(logDir, null)
        {
        }

        public EventLogStore(string logDir, string dataDir)
        {
            _logDir = logDir;
            if (!Directory.Exists(_logDir))
            {
                try { Directory.CreateDirectory(_logDir); } catch { }
            }
            bool firstInitForDir = false;
            string normLogDir = _logDir ?? "";
            try { if (!string.IsNullOrEmpty(normLogDir)) normLogDir = Path.GetFullPath(normLogDir); } catch { }
            lock (_initDirsLock)
            {
                if (!string.IsNullOrEmpty(normLogDir) && _initializedLogDirs.Add(normLogDir))
                {
                    firstInitForDir = true;
                }
            }
            if (firstInitForDir)
            {
                AdminPrivilegeGuard.EnforceReadOnlyForStandardUsers(_logDir);
            }

            string resolvedDataDir = dataDir;
            if (string.IsNullOrEmpty(resolvedDataDir))
            {
                try
                {
                    DirectoryInfo parent = Directory.GetParent(_logDir);
                    if (parent != null)
                    {
                        resolvedDataDir = Path.Combine(parent.FullName, "data");
                    }
                }
                catch { }
            }
            if (string.IsNullOrEmpty(resolvedDataDir))
            {
                resolvedDataDir = _logDir;
            }
            if (!Directory.Exists(resolvedDataDir))
            {
                try { Directory.CreateDirectory(resolvedDataDir); } catch { }
            }

            _policyPath = Path.Combine(resolvedDataDir, "log-policy.json");
            _eventsJsonlPath = Path.Combine(_logDir, "blocked-and-alerts.jsonl");
            _connectionsLogPath = Path.Combine(_logDir, "tracked-connections.jsonl");
            _serializer = new JavaScriptSerializer();
            _serializer.MaxJsonLength = 4 * 1024 * 1024;

            _logPolicy = LoadOrCreatePolicy(_policyPath);

            // Ensure catalog active files exist cleanly once per directory
            if (firstInitForDir)
            {
                EnsureCatalogStreamFilesExist();
            }
        }

        private SoftwareLogPolicyConfig LoadOrCreatePolicy(string path)
        {
            try
            {
                if (File.Exists(path))
                {
                    string json = File.ReadAllText(path, Encoding.UTF8);
                    if (!string.IsNullOrEmpty(json))
                    {
                        SoftwareLogPolicyConfig loaded = _serializer.Deserialize<SoftwareLogPolicyConfig>(json);
                        if (loaded != null)
                        {
                            loaded.ClampValid();
                            return loaded;
                        }
                    }
                }
            }
            catch { }

            SoftwareLogPolicyConfig def = new SoftwareLogPolicyConfig();
            SavePolicyInternal(def, path);
            return def;
        }

        private void SavePolicyInternal(SoftwareLogPolicyConfig cfg, string path)
        {
            try
            {
                cfg.ClampValid();
                string json = _serializer.Serialize(cfg);
                string tmp = path + ".tmp";
                File.WriteAllText(tmp, json, new UTF8Encoding(false));
                if (File.Exists(path)) File.Delete(path);
                File.Move(tmp, path);
            }
            catch { }
        }

        private void EnsureCatalogStreamFilesExist()
        {
            lock (_writeLock)
            {
                for (int i = 0; i < StreamCatalog.Length; i++)
                {
                    string fp = Path.Combine(_logDir, StreamCatalog[i].FileName);
                    if (!File.Exists(fp))
                    {
                        try { File.WriteAllText(fp, "", new UTF8Encoding(false)); } catch { }
                    }
                }
            }
        }

        public SoftwareLogPolicyConfig GetLogPolicySnapshot()
        {
            lock (_writeLock)
            {
                return _logPolicy != null ? _logPolicy.Clone() : new SoftwareLogPolicyConfig();
            }
        }

        public void UpdateLogPolicy(SoftwareLogPolicyConfig nextPolicy)
        {
            if (nextPolicy == null) return;
            SoftwareLogPolicyConfig cloned = nextPolicy.Clone();
            lock (_writeLock)
            {
                _logPolicy = cloned;
                SavePolicyInternal(_logPolicy, _policyPath);
            }

            AppendAppLog("admin:log-policy", string.Format(
                "Saved WinSecurePC Software Log Policy: {0} MB max · {1}-day retention · {2} archives (gzip {3}, pqc-ckpt-rotate {4}, local-archive {5}, remote-pqc-pfs {6})",
                cloned.MaxSizeMb,
                cloned.RetentionDays,
                cloned.MaxRotations,
                cloned.CompressArchives ? "on" : "off",
                cloned.RotatePqcCheckpoints ? "on" : "off",
                cloned.LocalArchiveEnabled ? "on" : "off",
                (cloned.RemoteLoggingEnabled || cloned.RemoteArchiveEnabled) ? "on" : "off"));
        }

        public void AppendAppLog(string tag, string message)
        {
            AppendAppLog("INFO", tag, message);
        }

        public void AppendAppLog(string level, string tag, string message)
        {
            if (string.IsNullOrWhiteSpace(message)) return;
            string lvl = NormalizeDiagnosticLevel(level);
            string cleanTag = InputSecurityGuard.SanitizeBoundedText(string.IsNullOrEmpty(tag) ? "winsecurepc" : tag, 48, false);
            string cleanMsg = InputSecurityGuard.SanitizeBoundedText(message.Replace("\r", " ").Replace("\n", " | "), 900, false);
            string line = string.Format(
                CultureInfo.InvariantCulture,
                "[{0} UTC] [{1}] [{2}] {3}",
                DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture),
                lvl,
                cleanTag,
                cleanMsg);
            lock (_writeLock)
            {
                WriteBufferedLineUnlocked(Path.Combine(_logDir, "winsecurepc-app.log"), line);
            }
        }

        public void AppendAppWarning(string tag, string message)
        {
            AppendAppLog("WARN", tag, message);
        }

        public void AppendAppError(string tag, string message)
        {
            AppendAppLog("ERROR", tag, message);
        }

        public void AppendAppCrash(string tag, Exception ex, string context)
        {
            if (ex == null)
            {
                AppendAppLog("CRASH", tag ?? "crash", context ?? "Unhandled fatal exception");
                return;
            }
            string stackBrief = CompactStackSummary(ex.StackTrace, 320);
            string detail = string.Format(
                CultureInfo.InvariantCulture,
                "{0}{1}: {2}{3}",
                string.IsNullOrEmpty(context) ? "" : (context + " — "),
                ex.GetType().FullName,
                ex.Message ?? "",
                string.IsNullOrEmpty(stackBrief) ? "" : (" | stack=" + stackBrief));
            AppendAppLog("CRASH", tag ?? "crash", detail);
        }

        public static void AppendFallbackAppDiagnosticLine(string baseDir, string level, string tag, string message)
        {
            if (string.IsNullOrWhiteSpace(message)) return;
            try
            {
                string logDir = Path.Combine(
                    string.IsNullOrEmpty(baseDir) ? AppDomain.CurrentDomain.BaseDirectory : baseDir,
                    "logs");
                if (!Directory.Exists(logDir)) Directory.CreateDirectory(logDir);
                string lvl = NormalizeDiagnosticLevel(level);
                string cleanTag = InputSecurityGuard.SanitizeBoundedText(string.IsNullOrEmpty(tag) ? "winsecurepc" : tag, 48, false);
                string cleanMsg = InputSecurityGuard.SanitizeBoundedText(message.Replace("\r", " ").Replace("\n", " | "), 900, false);
                string line = string.Format(
                    CultureInfo.InvariantCulture,
                    "[{0} UTC] [{1}] [{2}] {3}{4}",
                    DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture),
                    lvl,
                    cleanTag,
                    cleanMsg,
                    Environment.NewLine);
                string appLogPath = Path.Combine(logDir, "winsecurepc-app.log");
                using (FileStream fs = new FileStream(appLogPath, FileMode.Append, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete))
                using (StreamWriter sw = new StreamWriter(fs, new UTF8Encoding(false)))
                {
                    sw.Write(line);
                    sw.Flush();
                }
            }
            catch
            {
            }
        }

        private static string NormalizeDiagnosticLevel(string level)
        {
            string u = (level ?? "INFO").Trim().ToUpperInvariant();
            if (u == "ERROR" || u == "WARN" || u == "CRASH" || u == "INFO") return u;
            if (u == "WARNING") return "WARN";
            if (u == "FATAL" || u == "CRITICAL") return "CRASH";
            return "INFO";
        }

        private static string CompactStackSummary(string stack, int maxLen)
        {
            if (string.IsNullOrWhiteSpace(stack)) return "";
            string flat = stack.Replace("\r", " ").Replace("\n", " <- ").Trim();
            while (flat.IndexOf("  ", StringComparison.Ordinal) >= 0)
            {
                flat = flat.Replace("  ", " ");
            }
            return flat.Length <= maxLen ? flat : (flat.Substring(0, maxLen - 1) + "…");
        }

        public void AppendAccessAuditLine(string vectorKind, string statusBadge, string account, string source, string procSummary, string detail)
        {
            string line = string.Format(
                CultureInfo.InvariantCulture,
                "[{0} UTC] [{1}] [{2}] acct={3} src={4} proc={5} | {6}",
                DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture),
                statusBadge ?? "EVENT",
                vectorKind ?? "ACCESS",
                account ?? "—",
                source ?? "—",
                procSummary ?? "—",
                detail ?? "");
            lock (_writeLock)
            {
                WriteBufferedLineUnlocked(Path.Combine(_logDir, "access-audit.log"), line);
            }
        }

        private static bool IsLoopbackAddress(string ip)
        {
            if (string.IsNullOrEmpty(ip)) return false;
            string s = ip.Trim();
            return s.StartsWith("127.", StringComparison.Ordinal) ||
                   string.Equals(s, "::1", StringComparison.OrdinalIgnoreCase) ||
                   s.StartsWith("::ffff:127.", StringComparison.OrdinalIgnoreCase);
        }

        public void AppendFirewallEvent(FirewallEventRecord ev)
        {
            if (ev == null) return;
            lock (_writeLock)
            {
                try
                {
                    string jsonLine = _serializer.Serialize(ev);
                    WriteBufferedLineUnlocked(_eventsJsonlPath, jsonLine);

                    string human = string.Format(
                        CultureInfo.InvariantCulture,
                        "[{0}] [BLOCKED:{1}] {2} ({3}) {4} -> {5} [{6} · {7}] domain={8} reason=\"{9}\"",
                        string.IsNullOrEmpty(ev.TimestampUtcIso) ? DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm:ss") : ev.TimestampUtcIso,
                        ev.Direction ?? "OUT",
                        ev.ProcessDisplay ?? "System",
                        ev.ProcessId,
                        ev.SourceEndpoint ?? "—",
                        ev.DestinationEndpoint ?? "—",
                        ev.CountryCode ?? "--",
                        ev.RegionBadge ?? "Policy",
                        string.IsNullOrEmpty(ev.Domain) ? "—" : ev.Domain,
                        ev.Reason ?? "Blocked");
                    WriteBufferedLineUnlocked(Path.Combine(_logDir, "blocked-alerts.log"), human);

                    if (_logPolicy.WriteJsonlMirror)
                    {
                        WriteBufferedLineUnlocked(Path.Combine(_logDir, "blocked-alerts.mirror.jsonl"), jsonLine);
                    }
                }
                catch
                {
                }
            }
        }

        public void AppendTrackedConnection(ConnectionRecord conn)
        {
            if (conn == null) return;
            bool isBlocked = string.Equals(conn.Verdict, "BLOCKED", StringComparison.OrdinalIgnoreCase);

            lock (_writeLock)
            {
                try
                {
                    if (_logPolicy.SuppressLoopbackNoise && !isBlocked && IsLoopbackAddress(conn.RemoteIp))
                    {
                        return;
                    }

                    string jsonLine = _serializer.Serialize(conn);
                    WriteBufferedLineUnlocked(_connectionsLogPath, jsonLine);

                    string human = string.Format(
                        CultureInfo.InvariantCulture,
                        "[{0}] [{1}] {2} {3} ({4}) {5} -> {6} [{7}] domain={8} cert={9}",
                        string.IsNullOrEmpty(conn.DateTimeLocal) ? DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") : conn.DateTimeLocal,
                        conn.Verdict ?? "ALLOWED",
                        conn.Direction ?? "OUT",
                        conn.ProcessDisplay ?? "Process",
                        conn.ProcessId,
                        conn.SourceEndpoint ?? "—",
                        conn.DestinationEndpoint ?? "—",
                        conn.CountryCode ?? "--",
                        string.IsNullOrEmpty(conn.Domain) ? "—" : conn.Domain,
                        string.IsNullOrEmpty(conn.TlsCertBadge) ? "—" : conn.TlsCertBadge);

                    WriteBufferedLineUnlocked(Path.Combine(_logDir, "connections.log"), human);

                    bool isLan = string.Equals(conn.CountryCode, "LAN", StringComparison.OrdinalIgnoreCase);
                    if (isLan)
                    {
                        WriteBufferedLineUnlocked(Path.Combine(_logDir, "private-lan.log"), human);
                        if (_logPolicy.WriteJsonlMirror)
                        {
                            WriteBufferedLineUnlocked(Path.Combine(_logDir, "private-lan.mirror.jsonl"), jsonLine);
                        }
                    }
                    else
                    {
                        if (string.Equals(conn.Direction, "OUT", StringComparison.OrdinalIgnoreCase))
                        {
                            WriteBufferedLineUnlocked(Path.Combine(_logDir, "outbound-internet.log"), human);
                            if (_logPolicy.WriteJsonlMirror)
                            {
                                WriteBufferedLineUnlocked(Path.Combine(_logDir, "outbound-internet.mirror.jsonl"), jsonLine);
                            }
                        }

                        if (CountryCatalog.IsMediumThreatNonFveyFlow(conn.CountryCode, conn.Domain, conn.Verdict))
                        {
                            WriteBufferedLineUnlocked(Path.Combine(_logDir, "non-us-traffic.log"), human);
                            if (_logPolicy.WriteJsonlMirror)
                            {
                                WriteBufferedLineUnlocked(Path.Combine(_logDir, "non-us-traffic.mirror.jsonl"), jsonLine);
                            }
                            _cachedFlaggedNonFveyCount = -1;
                        }
                    }
                }
                catch
                {
                }
            }
        }

        private void WriteBufferedLineUnlocked(string filePath, string line)
        {
            if (_disposed || string.IsNullOrEmpty(filePath) || line == null) return;
            long maxBytes = (long)Math.Max(5, _logPolicy.MaxSizeMb) * 1024L * 1024L;
            string rotatedArchPath = null;
            string streamName = Path.GetFileName(filePath);

            OpenLogHandle handle;
            if (_openHandles.TryGetValue(filePath, out handle))
            {
                if (handle.ApproximateBytes >= maxBytes)
                {
                    CloseSingleHandleUnlocked(filePath);
                    RotateSingleFileUnlocked(filePath, true, out rotatedArchPath);
                }
            }
            else if (File.Exists(filePath))
            {
                try
                {
                    FileInfo fi = new FileInfo(filePath);
                    if (fi.Length >= maxBytes)
                    {
                        RotateSingleFileUnlocked(filePath, true, out rotatedArchPath);
                    }
                }
                catch { }
            }

            if (!_openHandles.TryGetValue(filePath, out handle))
            {
                FileStream fs = new FileStream(filePath, FileMode.Append, FileAccess.Write, FileShare.ReadWrite, 16384);
                StreamWriter sw = new StreamWriter(fs, new UTF8Encoding(false), 16384);
                sw.AutoFlush = true;
                handle = new OpenLogHandle
                {
                    Stream = fs,
                    Writer = sw,
                    ApproximateBytes = fs.Length
                };
                _openHandles[filePath] = handle;
            }

            handle.Writer.WriteLine(line);
            handle.ApproximateBytes += Encoding.UTF8.GetByteCount(line) + 2;

            if (!string.IsNullOrEmpty(rotatedArchPath) && _onArchiveRotated != null)
            {
                try { _onArchiveRotated(rotatedArchPath, streamName); } catch { }
            }
            if (_logPolicy != null && _logPolicy.RemoteLoggingEnabled && _onLiveLogLine != null)
            {
                try { _onLiveLogLine(streamName, line); } catch { }
            }
        }

        private void CloseSingleHandleUnlocked(string filePath)
        {
            OpenLogHandle h;
            if (_openHandles.TryGetValue(filePath, out h))
            {
                _openHandles.Remove(filePath);
                try { if (h.Writer != null) { h.Writer.Flush(); h.Writer.Dispose(); } } catch { }
                try { if (h.Stream != null) h.Stream.Dispose(); } catch { }
            }
        }

        private void CloseAllHandlesUnlocked()
        {
            foreach (OpenLogHandle h in _openHandles.Values)
            {
                try { if (h.Writer != null) { h.Writer.Flush(); h.Writer.Dispose(); } } catch { }
                try { if (h.Stream != null) h.Stream.Dispose(); } catch { }
            }
            _openHandles.Clear();
        }

        public string RotateAndPruneNow(bool rotateNonEmptyActiveStreams)
        {
            int rotatedCount = 0;
            int compressedCount = 0;
            int prunedCount = 0;
            List<KeyValuePair<string, string>> rotatedArchives = new List<KeyValuePair<string, string>>();
            Action<string, string> archiveCb = null;

            lock (_writeLock)
            {
                archiveCb = _onArchiveRotated;
                CloseAllHandlesUnlocked();

                int maxRot = Math.Max(2, _logPolicy.MaxRotations);
                bool doGzip = _logPolicy.CompressArchives;
                DateTime cutoffUtc = DateTime.UtcNow.AddDays(-Math.Max(7, _logPolicy.RetentionDays));

                // 1. Rotate oversized (or explicitly requested non-empty >= 1 byte) log streams
                long thresholdBytes = rotateNonEmptyActiveStreams
                    ? 1L // Rotate all non-empty active streams on explicit operator "Rotate & Prune Now"
                    : ((long)Math.Max(5, _logPolicy.MaxSizeMb) * 1024L * 1024L);

                List<string> candidateStreams = new List<string>();
                HashSet<string> seenCandidates = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                for (int i = 0; i < StreamCatalog.Length; i++)
                {
                    string cp = Path.Combine(_logDir, StreamCatalog[i].FileName);
                    if (seenCandidates.Add(cp)) candidateStreams.Add(cp);
                }
                if (seenCandidates.Add(_eventsJsonlPath)) candidateStreams.Add(_eventsJsonlPath);
                if (seenCandidates.Add(_connectionsLogPath)) candidateStreams.Add(_connectionsLogPath);

                for (int i = 0; i < candidateStreams.Count; i++)
                {
                    string fp = candidateStreams[i];
                    if (!File.Exists(fp)) continue;
                    try
                    {
                        FileInfo fi = new FileInfo(fp);
                        if (fi.Length >= thresholdBytes)
                        {
                            string rotArch;
                            if (RotateSingleFileUnlocked(fp, false, out rotArch))
                            {
                                rotatedCount++;
                                if (doGzip) compressedCount++;
                                if (!string.IsNullOrEmpty(rotArch))
                                {
                                    rotatedArchives.Add(new KeyValuePair<string, string>(rotArch, Path.GetFileName(fp)));
                                }
                            }
                        }
                    }
                    catch { }
                }

                // 2. Compress any lingering uncompressed .1 / .2 archives if CompressArchives is enabled
                if (doGzip && Directory.Exists(_logDir))
                {
                    string[] allFiles = Directory.GetFiles(_logDir);
                    for (int i = 0; i < allFiles.Length; i++)
                    {
                        string p = allFiles[i];
                        string name = Path.GetFileName(p);
                        if (IsNumberedUncompressedArchive(name))
                        {
                            if (TryGzipFileInPlace(p, p + ".gz"))
                            {
                                compressedCount++;
                            }
                        }
                    }
                }

                // 3. Prune expired rotated archives older than RetentionDays or exceeding MaxRotations
                if (Directory.Exists(_logDir))
                {
                    string[] afterFiles = Directory.GetFiles(_logDir);
                    for (int i = 0; i < afterFiles.Length; i++)
                    {
                        string p = afterFiles[i];
                        string name = Path.GetFileName(p);
                        int genNum = ExtractArchiveGenerationNumber(name);
                        if (genNum <= 0) continue;

                        try
                        {
                            FileInfo fi = new FileInfo(p);
                            if (genNum > maxRot || fi.LastWriteTimeUtc < cutoffUtc)
                            {
                                fi.Delete();
                                prunedCount++;
                            }
                        }
                        catch { }
                    }
                }
            }

            if (archiveCb != null)
            {
                for (int i = 0; i < rotatedArchives.Count; i++)
                {
                    try { archiveCb(rotatedArchives[i].Key, rotatedArchives[i].Value); } catch { }
                }
            }

            EnsureCatalogStreamFilesExist();
            InvalidateStorageStatsCache();
            string summary = string.Format(
                "Executed WinSecurePC log maintenance: {0} stream(s) rotated, {1} archive(s) gzip-compressed, {2} expired archive(s) pruned.",
                rotatedCount, compressedCount, prunedCount);
            AppendAppLog("admin:log-rotate-now", summary);
            return summary;
        }

        private bool RotateSingleFileUnlocked(string filePath, bool onlyIfExists, out string finalArchivePath)
        {
            finalArchivePath = null;
            try
            {
                if (!File.Exists(filePath)) return false;
                FileInfo fi = new FileInfo(filePath);
                if (fi.Length == 0) return false;

                CloseSingleHandleUnlocked(filePath);
                int maxRot = Math.Max(2, _logPolicy.MaxRotations);

                // Shift existing generations: .(k) / .(k).gz -> .(k+1) / .(k+1).gz
                for (int idx = maxRot; idx >= 1; idx--)
                {
                    string plainCur = filePath + "." + idx;
                    string gzCur = plainCur + ".gz";

                    if (idx >= maxRot)
                    {
                        if (File.Exists(plainCur)) File.Delete(plainCur);
                        if (File.Exists(gzCur)) File.Delete(gzCur);
                    }
                    else
                    {
                        if (File.Exists(gzCur))
                        {
                            string gzNext = filePath + "." + (idx + 1) + ".gz";
                            if (File.Exists(gzNext)) File.Delete(gzNext);
                            File.Move(gzCur, gzNext);
                        }
                        if (File.Exists(plainCur))
                        {
                            string plainNext = filePath + "." + (idx + 1);
                            if (File.Exists(plainNext)) File.Delete(plainNext);
                            File.Move(plainCur, plainNext);
                        }
                    }
                }

                string slot1 = filePath + ".1";
                if (File.Exists(slot1)) File.Delete(slot1);
                File.Move(filePath, slot1);
                File.WriteAllText(filePath, "", new UTF8Encoding(false));

                finalArchivePath = slot1;
                if (_logPolicy.CompressArchives)
                {
                    if (TryGzipFileInPlace(slot1, slot1 + ".gz"))
                    {
                        finalArchivePath = slot1 + ".gz";
                    }
                }

                if (_logPolicy != null && _logPolicy.LocalArchiveEnabled && !string.IsNullOrWhiteSpace(_logPolicy.LocalArchiveDirectory))
                {
                    MirrorRotatedArchiveToDirectorySafe(finalArchivePath, Path.GetFileName(filePath), _logPolicy.LocalArchiveDirectory, _logPolicy.RetentionDays);
                }
                return true;
            }
            catch
            {
                return false;
            }
        }

        public static bool TryGzipFileStatic(string sourcePath, string targetGzPath)
        {
            return TryGzipFileInPlace(sourcePath, targetGzPath);
        }

        public static string FormatBytesCompactStatic(long bytes)
        {
            return FormatBytesCompact(bytes);
        }

        public static bool MirrorRotatedArchiveToDirectorySafe(
            string sourceArchivePath,
            string streamBaseName,
            string rawArchiveDir,
            int retentionDays)
        {
            if (string.IsNullOrWhiteSpace(sourceArchivePath) || !File.Exists(sourceArchivePath)) return false;

            string canonicalDir;
            string valErr;
            if (!InputSecurityGuard.TryValidateSafeLocalArchiveDirectory(rawArchiveDir, out canonicalDir, out valErr))
            {
                return false;
            }

            try
            {
                if (!Directory.Exists(canonicalDir))
                {
                    Directory.CreateDirectory(canonicalDir);
                }
                // Re-verify created directory is not an NTFS reparse point (TOCTOU symlink defense)
                FileAttributes da = File.GetAttributes(canonicalDir);
                if ((da & FileAttributes.ReparsePoint) != 0 && !InputSecurityGuard.IsBenignCloudSyncReparsePoint(canonicalDir))
                {
                    return false;
                }

                string cleanStream = (streamBaseName ?? "stream.log").Replace('\\', '_').Replace('/', '_').Replace(':', '_');
                bool srcIsGz = sourceArchivePath.EndsWith(".gz", StringComparison.OrdinalIgnoreCase);
                string stamp = DateTime.UtcNow.ToString("yyyyMMdd-HHmmss-fff", CultureInfo.InvariantCulture);
                string destFileName = string.Format(CultureInfo.InvariantCulture, "wspc-archive-{0}-{1}.gz", cleanStream, stamp);
                string destFull;
                string destErr;
                if (!InputSecurityGuard.TryValidateSafeLocalOutputFile(
                    Path.Combine(canonicalDir, destFileName),
                    canonicalDir,
                    new string[] { ".gz" },
                    out destFull,
                    out destErr))
                {
                    return false;
                }

                string tmpDest = destFull + ".tmp";
                if (srcIsGz)
                {
                    File.Copy(sourceArchivePath, tmpDest, true);
                }
                else
                {
                    using (FileStream inFs = new FileStream(sourceArchivePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 65536))
                    using (FileStream outFs = new FileStream(tmpDest, FileMode.Create, FileAccess.Write, FileShare.None, 65536))
                    using (GZipStream gz = new GZipStream(outFs, CompressionMode.Compress))
                    {
                        inFs.CopyTo(gz);
                    }
                }
                if (File.Exists(destFull)) File.Delete(destFull);
                File.Move(tmpDest, destFull);

                // Write SHA-512 integrity sidecar for offline forensic verification
                byte[] hashBytes;
                using (FileStream hfs = new FileStream(destFull, FileMode.Open, FileAccess.Read, FileShare.Read, 65536))
                using (SHA512 sha = SHA512.Create())
                {
                    hashBytes = sha.ComputeHash(hfs);
                }
                StringBuilder hexSb = new StringBuilder(128);
                for (int i = 0; i < hashBytes.Length; i++) hexSb.Append(hashBytes[i].ToString("x2", CultureInfo.InvariantCulture));
                string sidecarFull;
                string sidecarErr;
                if (InputSecurityGuard.TryValidateSafeLocalOutputFile(
                    destFull + ".sha512",
                    canonicalDir,
                    new string[] { ".sha512" },
                    out sidecarFull,
                    out sidecarErr))
                {
                    File.WriteAllText(sidecarFull, hexSb.ToString() + "  " + destFileName + Environment.NewLine, new UTF8Encoding(false));
                }

                // Prune mirrored archives older than retentionDays inside canonicalDir
                DateTime cutoffUtc = DateTime.UtcNow.AddDays(-Math.Max(7, retentionDays));
                string[] mirrored = Directory.GetFiles(canonicalDir, "wspc-archive-*");
                for (int i = 0; i < mirrored.Length; i++)
                {
                    try
                    {
                        FileInfo mfi = new FileInfo(mirrored[i]);
                        if ((mfi.Attributes & FileAttributes.ReparsePoint) != 0) continue;
                        if (mfi.LastWriteTimeUtc < cutoffUtc)
                        {
                            mfi.Delete();
                        }
                    }
                    catch { }
                }
                return true;
            }
            catch
            {
                return false;
            }
        }

        private static bool TryGzipFileInPlace(string sourcePath, string targetGzPath)
        {
            string tmpGz = targetGzPath + ".tmp";
            try
            {
                using (FileStream inFs = new FileStream(sourcePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 65536))
                {
                    if (inFs.Length == 0)
                    {
                        inFs.Close();
                        File.Delete(sourcePath);
                        return false;
                    }
                    using (FileStream outFs = new FileStream(tmpGz, FileMode.Create, FileAccess.Write, FileShare.None, 65536))
                    using (GZipStream gz = new GZipStream(outFs, CompressionMode.Compress))
                    {
                        inFs.CopyTo(gz);
                    }
                }
                if (File.Exists(targetGzPath)) File.Delete(targetGzPath);
                File.Move(tmpGz, targetGzPath);
                File.Delete(sourcePath);
                return true;
            }
            catch
            {
                try { if (File.Exists(tmpGz)) File.Delete(tmpGz); } catch { }
                return false;
            }
        }

        private static bool IsNumberedUncompressedArchive(string fileName)
        {
            if (string.IsNullOrEmpty(fileName) || fileName.EndsWith(".gz", StringComparison.OrdinalIgnoreCase) || fileName.EndsWith(".tmp", StringComparison.OrdinalIgnoreCase))
                return false;
            int dot = fileName.LastIndexOf('.');
            if (dot <= 0 || dot + 1 >= fileName.Length) return false;
            int n;
            return int.TryParse(fileName.Substring(dot + 1), out n) && n >= 1;
        }

        private static int ExtractArchiveGenerationNumber(string fileName)
        {
            if (string.IsNullOrEmpty(fileName)) return 0;
            string s = fileName;
            if (s.EndsWith(".gz", StringComparison.OrdinalIgnoreCase))
            {
                s = s.Substring(0, s.Length - 3);
            }
            int dot = s.LastIndexOf('.');
            if (dot <= 0 || dot + 1 >= s.Length) return 0;
            int gen;
            if (int.TryParse(s.Substring(dot + 1), out gen) && gen >= 1)
            {
                return gen;
            }
            return 0;
        }

        public SoftwareLogsOverviewReport GetSoftwareLogsReport(string requestedFileName, int maxTailLines)
        {
            SoftwareLogsOverviewReport rep = new SoftwareLogsOverviewReport
            {
                Policy = GetLogPolicySnapshot()
            };

            string selectedFile = StreamCatalog[0].FileName;
            string selectedTitle = StreamCatalog[0].Title;
            if (!string.IsNullOrEmpty(requestedFileName))
            {
                for (int i = 0; i < StreamCatalog.Length; i++)
                {
                    if (string.Equals(StreamCatalog[i].FileName, requestedFileName.Trim(), StringComparison.OrdinalIgnoreCase))
                    {
                        selectedFile = StreamCatalog[i].FileName;
                        selectedTitle = StreamCatalog[i].Title;
                        break;
                    }
                }
            }
            rep.SelectedFileName = selectedFile;
            rep.SelectedTitle = selectedTitle;

            string[] allFiles = Directory.Exists(_logDir) ? Directory.GetFiles(_logDir) : new string[0];

            for (int i = 0; i < StreamCatalog.Length; i++)
            {
                StreamCatalogDef def = StreamCatalog[i];
                string activePath = Path.Combine(_logDir, def.FileName);
                long activeBytes = 0;
                DateTime lastWriteLocal = DateTime.MinValue;

                if (File.Exists(activePath))
                {
                    try
                    {
                        FileInfo fi = new FileInfo(activePath);
                        activeBytes = fi.Length;
                        lastWriteLocal = fi.LastWriteTime;
                    }
                    catch { }
                }

                int archCnt = 0;
                long archBytes = 0;
                string prefix = def.FileName + ".";
                for (int f = 0; f < allFiles.Length; f++)
                {
                    string fn = Path.GetFileName(allFiles[f]);
                    if (fn.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) && ExtractArchiveGenerationNumber(fn) >= 1)
                    {
                        archCnt++;
                        try { archBytes += new FileInfo(allFiles[f]).Length; } catch { }
                    }
                }

                rep.TotalActiveBytes += activeBytes;
                rep.TotalArchiveBytes += archBytes;
                rep.TotalArchivesCount += archCnt;

                rep.Streams.Add(new SoftwareLogStreamInfo
                {
                    FileName = def.FileName,
                    Title = def.Title,
                    Description = def.Description,
                    ActiveBytes = activeBytes,
                    ActiveSizeText = FormatBytesCompact(activeBytes),
                    ArchiveCount = archCnt,
                    ArchiveBytes = archBytes,
                    ArchiveSummaryText = string.Format("{0} archive(s) ({1})", archCnt, FormatBytesCompact(archBytes)),
                    UpdatedLocalText = lastWriteLocal > DateTime.MinValue
                        ? ("Updated " + lastWriteLocal.ToString("yyyy-MM-dd HH:mm"))
                        : "Ready",
                    GovernanceBadgeText = string.Format("{0} MB cap · {1}d", rep.Policy.MaxSizeMb, rep.Policy.RetentionDays)
                });
            }

            if (rep.Policy != null && rep.Policy.LocalArchiveEnabled && !string.IsNullOrWhiteSpace(rep.Policy.LocalArchiveDirectory))
            {
                string canonicalLocalDir;
                string dirErr;
                if (InputSecurityGuard.TryValidateSafeLocalArchiveDirectory(rep.Policy.LocalArchiveDirectory, out canonicalLocalDir, out dirErr) &&
                    Directory.Exists(canonicalLocalDir))
                {
                    try
                    {
                        string[] archFiles = Directory.GetFiles(canonicalLocalDir, "wspc-archive-*.gz");
                        rep.LocalArchiveFilesCount = archFiles.Length;
                        long locBytes = 0;
                        for (int i = 0; i < archFiles.Length; i++)
                        {
                            try { locBytes += new FileInfo(archFiles[i]).Length; } catch { }
                        }
                        rep.LocalArchiveTotalBytes = locBytes;
                        rep.LocalArchiveFootprintSummary = string.Format("Local Archive ({0}): {1} file(s) · {2}",
                            canonicalLocalDir, rep.LocalArchiveFilesCount, FormatBytesCompact(locBytes));
                    }
                    catch
                    {
                        rep.LocalArchiveFootprintSummary = "Local Archive: Ready (" + canonicalLocalDir + ")";
                    }
                }
                else
                {
                    rep.LocalArchiveFootprintSummary = "Local Archive: Configured (" + rep.Policy.LocalArchiveDirectory + ")";
                }
            }
            else
            {
                rep.LocalArchiveFootprintSummary = "Local Archive: Disabled";
            }

            rep.TotalFootprintSummary = string.Format(
                "Active: {0}  ·  Compressed Archives ({1}): {2}",
                FormatBytesCompact(rep.TotalActiveBytes),
                rep.TotalArchivesCount,
                FormatBytesCompact(rep.TotalArchiveBytes));

            int cap = maxTailLines > 0 ? Math.Min(1500, maxTailLines) : 300;
            rep.TailLines = ReadLastLinesShared(Path.Combine(_logDir, selectedFile), cap);
            if (rep.TailLines.Count == 0)
            {
                rep.TailLines.Add("[" + DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm:ss") + " UTC] [INFO] Stream " + selectedFile + " initialized and monitoring.");
            }
            return rep;
        }

        private void InvalidateStorageStatsCache()
        {
            _lastStatsSampleUtc = DateTime.MinValue;
        }

        public void GetCompactStorageStats(out string formattedTotal, out string detailText)
        {
            DateTime nowUtc = DateTime.UtcNow;
            if ((nowUtc - _lastStatsSampleUtc).TotalSeconds < 4.0)
            {
                formattedTotal = _cachedStorageFormatted;
                detailText = _cachedStorageDetail;
                return;
            }

            long totalBytes = 0;
            int archCount = 0;
            try
            {
                if (Directory.Exists(_logDir))
                {
                    string[] files = Directory.GetFiles(_logDir);
                    for (int i = 0; i < files.Length; i++)
                    {
                        string fn = Path.GetFileName(files[i]);
                        if (string.IsNullOrEmpty(fn)) continue;
                        try { totalBytes += new FileInfo(files[i]).Length; } catch { }
                        if (ExtractArchiveGenerationNumber(fn) >= 1) archCount++;
                    }
                }
            }
            catch { }

            string fmt = FormatBytesCompact(totalBytes);
            string det = string.Format("{0} streams · {1} .gz archive{2}", StreamCatalog.Length, archCount, archCount == 1 ? "" : "s");
            _cachedStorageFormatted = fmt;
            _cachedStorageDetail = det;
            _lastStatsSampleUtc = nowUtc;
            formattedTotal = fmt;
            detailText = det;
        }

        private static string FormatBytesCompact(long bytes)
        {
            if (bytes <= 0) return "0 B";
            if (bytes < 1024) return bytes + " B";
            if (bytes < 1024 * 1024) return (bytes / 1024.0).ToString("0.0", CultureInfo.InvariantCulture) + " KiB";
            if (bytes < 1024L * 1024L * 1024L) return (bytes / (1024.0 * 1024.0)).ToString("0.00", CultureInfo.InvariantCulture) + " MiB";
            return (bytes / (1024.0 * 1024.0 * 1024.0)).ToString("0.00", CultureInfo.InvariantCulture) + " GiB";
        }

        private static List<string> ReadLastLinesShared(string filePath, int maxLines)
        {
            List<string> all = ReadAllLinesShared(filePath);
            if (all.Count <= maxLines) return all;
            return all.GetRange(all.Count - maxLines, maxLines);
        }

        private static List<string> ReadAllLinesShared(string filePath)
        {
            List<string> lines = new List<string>();
            if (string.IsNullOrEmpty(filePath) || !File.Exists(filePath)) return lines;
            try
            {
                using (FileStream fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 32768))
                {
                    if (filePath.EndsWith(".gz", StringComparison.OrdinalIgnoreCase))
                    {
                        using (GZipStream gz = new GZipStream(fs, CompressionMode.Decompress))
                        using (StreamReader sr = new StreamReader(gz, Encoding.UTF8))
                        {
                            string line;
                            while ((line = sr.ReadLine()) != null)
                            {
                                if (line.Length > 0) lines.Add(line);
                            }
                        }
                    }
                    else
                    {
                        using (StreamReader sr = new StreamReader(fs, Encoding.UTF8))
                        {
                            string line;
                            while ((line = sr.ReadLine()) != null)
                            {
                                if (line.Length > 0) lines.Add(line);
                            }
                        }
                    }
                }
            }
            catch
            {
            }
            return lines;
        }

        public void ClearAllLogs()
        {
            lock (_writeLock)
            {
                CloseAllHandlesUnlocked();
                if (Directory.Exists(_logDir))
                {
                    string[] files = Directory.GetFiles(_logDir);
                    for (int i = 0; i < files.Length; i++)
                    {
                        string fn = Path.GetFileName(files[i]);
                        if (string.Equals(fn, "access-ledger.jsonl", StringComparison.OrdinalIgnoreCase)) continue;
                        int gen = ExtractArchiveGenerationNumber(fn);
                        if (gen >= 1 || fn.EndsWith(".mirror.jsonl", StringComparison.OrdinalIgnoreCase))
                        {
                            try { File.Delete(files[i]); } catch { }
                        }
                        else if (fn.EndsWith(".log", StringComparison.OrdinalIgnoreCase) || fn.EndsWith(".jsonl", StringComparison.OrdinalIgnoreCase))
                        {
                            try { File.WriteAllText(files[i], "", new UTF8Encoding(false)); } catch { }
                        }
                    }
                }
            }
            EnsureCatalogStreamFilesExist();
            InvalidateStorageStatsCache();
            lock (_writeLock)
            {
                _cachedFlaggedNonFveyCount = 0;
            }
            AppendAppLog("admin:clear-logs", "Cleared local WinSecurePC connection & blocked log streams.");
        }

        private static List<string> ReadRecentLinesShared(string filePath, long maxTailBytes)
        {
            if (string.IsNullOrEmpty(filePath) || !File.Exists(filePath)) return new List<string>();
            if (filePath.EndsWith(".gz", StringComparison.OrdinalIgnoreCase))
            {
                return ReadAllLinesShared(filePath);
            }
            List<string> lines = new List<string>();
            try
            {
                using (FileStream fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    bool seekedMid = false;
                    if (maxTailBytes > 0 && fs.Length > maxTailBytes)
                    {
                        fs.Seek(-maxTailBytes, SeekOrigin.End);
                        seekedMid = true;
                    }
                    using (StreamReader sr = new StreamReader(fs, Encoding.UTF8))
                    {
                        if (seekedMid)
                        {
                            // Discard partial first line after mid-file seek
                            sr.ReadLine();
                        }
                        string line;
                        while ((line = sr.ReadLine()) != null)
                        {
                            if (line.Length > 0) lines.Add(line);
                        }
                    }
                }
            }
            catch
            {
            }
            return lines;
        }

        private static string BuildPolicyMuteSignature(SecurityPolicyConfig policy)
        {
            if (policy == null) return "";
            int ig = policy.IgnoredRules != null ? policy.IgnoredRules.Count : 0;
            int al = policy.Allowlist != null ? policy.Allowlist.Count : 0;
            int bl = policy.Blocklist != null ? policy.Blocklist.Count : 0;
            int cr = policy.CustomRegions != null ? policy.CustomRegions.Count : 0;
            return string.Format("{0}|{1}|{2}|{3}|{4}|{5}|{6}|{7}|{8}",
                ig, al, bl, cr,
                policy.BlockChina, policy.BlockRussia, policy.BlockIran, policy.BlockMiddleEast, policy.BlockAsiaPacific);
        }

        /// <summary>
        /// Fast cached count of unblocked, non-ignored medium-threat Non-US / Non-Territory / Non-FVEY logged flows.
        /// </summary>
        public long GetFlaggedNonFveyCount(IList<ConnectionRecord> liveConnections, SecurityPolicyConfig policy)
        {
            string sig = BuildPolicyMuteSignature(policy);
            lock (_writeLock)
            {
                if (_cachedFlaggedNonFveyCount >= 0 && string.Equals(_cachedFlaggedPolicySig, sig, StringComparison.Ordinal))
                {
                    return _cachedFlaggedNonFveyCount;
                }
            }

            List<ConnectionRecord> matches = SearchConnectionHistory(liveConnections, policy, new LogSearchCriteria
            {
                VerdictFilter = "MONITOR",
                MaxResults = 5000
            });
            long cnt = matches != null ? matches.Count : 0;
            lock (_writeLock)
            {
                _cachedFlaggedNonFveyCount = cnt;
                _cachedFlaggedPolicySig = sig;
            }
            return cnt;
        }

        public List<FirewallEventRecord> LoadRecentBlockedEvents(int maxItems)
        {
            List<FirewallEventRecord> result = new List<FirewallEventRecord>();
            try
            {
                List<string> lines = ReadAllLinesShared(_eventsJsonlPath);
                int start = Math.Max(0, lines.Count - maxItems);
                for (int i = lines.Count - 1; i >= start; i--)
                {
                    if (string.IsNullOrWhiteSpace(lines[i])) continue;
                    FirewallEventRecord item = _serializer.Deserialize<FirewallEventRecord>(lines[i]);
                    if (item != null) result.Add(item);
                }
            }
            catch
            {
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

            string fastRawToken = (criteria.FastRawLineMustContainToken ?? "").Trim();
            if (fastRawToken.IndexOf('\\') >= 0 || fastRawToken.IndexOf('"') >= 0)
            {
                fastRawToken = "";
            }
            string fastAltPidJsonTag = criteria.FastRawLineAltProcessId > 0
                ? ("\"ProcessId\":" + criteria.FastRawLineAltProcessId.ToString(CultureInfo.InvariantCulture))
                : "";
            bool verdictNeedsPreEval = (vFilter != "ALL" && !string.IsNullOrEmpty(vFilter));

            // 1. Live active sockets first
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

                    if (policy != null && policy.IsIgnored(c.ProcessId, c.ProcessDisplay, c.RemoteIp, c.RemotePort, c.Domain))
                        continue;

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

            // 2. Historical tracked connections log (bounded tail read keeps 30MB+ logs fast, plus .1.gz/.1 archive when time window reaches into archive)
            string[] connSources = new string[] { _connectionsLogPath, _connectionsLogPath + ".1.gz", _connectionsLogPath + ".1" };
            for (int s = 0; s < connSources.Length && combined.Count < maxResults; s++)
            {
                if (!File.Exists(connSources[s])) continue;
                if (s > 0 && criteria.StartLocalInclusive.HasValue)
                {
                    try
                    {
                        DateTime archLastWrite = File.GetLastWriteTime(connSources[s]);
                        if (archLastWrite < criteria.StartLocalInclusive.Value.AddMinutes(-5.0))
                        {
                            continue;
                        }
                    }
                    catch { }
                }
                List<string> lines = s == 0 ? ReadRecentLinesShared(connSources[s], 3 * 1024 * 1024) : ReadRecentLinesShared(connSources[s], 1536 * 1024);
                for (int i = lines.Count - 1; i >= 0 && combined.Count < maxResults; i--)
                {
                    string rawLine = lines[i];
                    if (string.IsNullOrWhiteSpace(rawLine)) continue;
                    if (!string.IsNullOrEmpty(fastRawToken))
                    {
                        bool rawHit = rawLine.IndexOf(fastRawToken, StringComparison.OrdinalIgnoreCase) >= 0 ||
                                      (!string.IsNullOrEmpty(fastAltPidJsonTag) && rawLine.IndexOf(fastAltPidJsonTag, StringComparison.Ordinal) >= 0);
                        if (!rawHit) continue;
                    }
                    try
                    {
                        ConnectionRecord c = _serializer.Deserialize<ConnectionRecord>(rawLine);
                        if (c == null) continue;
                        if (policy != null && policy.IsIgnored(c.ProcessId, c.ProcessDisplay, c.RemoteIp, c.RemotePort, c.Domain))
                            continue;
                        DateTime tsLocal = ParseLocalRecordTime(c.TimestampUtcIso, c.DateTimeLocal, c.TimestampLocal);
                        if (string.IsNullOrEmpty(c.DateTimeLocal))
                            c.DateTimeLocal = tsLocal.ToString("yyyy-MM-dd HH:mm:ss");
                        if (verdictNeedsPreEval)
                        {
                            EnsurePopulatedFields(c, policy, nowUtc);
                        }
                        else if (string.IsNullOrEmpty(c.ServiceLabel))
                        {
                            c.ServiceLabel = CountryCatalog.FormatServiceName(c.Protocol, c.RemotePort);
                        }

                        if (!MatchesBlueTeamCriteria(c, tsLocal, procQuery, svcQuery, dstQuery, domQuery, criteria.StartLocalInclusive, criteria.EndLocalInclusive, vFilter, dFilter))
                            continue;

                        if (!verdictNeedsPreEval)
                        {
                            EnsurePopulatedFields(c, policy, nowUtc);
                        }

                        string key = string.Format("{0}|{1}|{2}|{3}", c.DateTimeLocal.Substring(0, Math.Min(16, c.DateTimeLocal.Length)), c.ProcessId, c.SourceEndpoint, c.DestinationEndpoint);
                        if (dedup.Add(key))
                        {
                            combined.Add(c);
                        }
                    }
                    catch { }
                }
            }

            // 3. Historical blocked events log (bounded tail read on active + most recent rotated .1.gz/.1 archive)
            string[] blkSources = new string[] { _eventsJsonlPath, _eventsJsonlPath + ".1.gz", _eventsJsonlPath + ".1" };
            for (int s = 0; s < blkSources.Length && combined.Count < maxResults; s++)
            {
                if (!File.Exists(blkSources[s])) continue;
                List<string> blines = ReadRecentLinesShared(blkSources[s], s == 0 ? (4 * 1024 * 1024) : (2 * 1024 * 1024));
                for (int i = blines.Count - 1; i >= 0 && combined.Count < maxResults; i--)
                {
                    string rawBlkLine = blines[i];
                    if (string.IsNullOrWhiteSpace(rawBlkLine)) continue;
                    if (!string.IsNullOrEmpty(fastRawToken))
                    {
                        bool rawHit = rawBlkLine.IndexOf(fastRawToken, StringComparison.OrdinalIgnoreCase) >= 0 ||
                                      (!string.IsNullOrEmpty(fastAltPidJsonTag) && rawBlkLine.IndexOf(fastAltPidJsonTag, StringComparison.Ordinal) >= 0);
                        if (!rawHit) continue;
                    }
                    try
                    {
                        FirewallEventRecord b = _serializer.Deserialize<FirewallEventRecord>(rawBlkLine);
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
                    catch { }
                }
            }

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
            bool allowlisted = false;
            bool blockedByRule = false;
            if (policy != null && (!string.IsNullOrEmpty(c.RemoteIp) || !string.IsNullOrEmpty(c.Domain)))
            {
                if (policy.IsExplicitlyBlocked(c.ProcessPath, "", c.RemoteIp, c.Domain, nowUtc))
                {
                    c.Verdict = "BLOCKED";
                    blockedByRule = true;
                }
                else if (policy.IsAllowlisted(c.ProcessPath, "", c.RemoteIp, c.Domain, nowUtc))
                {
                    c.Verdict = "ALLOWED";
                    allowlisted = true;
                }
            }

            bool isBlocked = blockedByRule ||
                             string.Equals(c.Verdict, "BLOCKED", StringComparison.OrdinalIgnoreCase) ||
                             string.Equals(c.Verdict, "WOULD-BLOCK", StringComparison.OrdinalIgnoreCase);

            if (!isBlocked && !allowlisted)
            {
                CountryCatalog.ReconcileTrustedDomainVerdict(c);
                if (CountryCatalog.IsMediumThreatNonFveyFlow(c.CountryCode, c.Domain, c.Verdict))
                {
                    c.Verdict = "LOGGED";
                    if (string.IsNullOrEmpty(c.Reason) ||
                        string.Equals(c.Reason, "Tracked Region", StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(c.Reason, "ALLOWED", StringComparison.OrdinalIgnoreCase))
                    {
                        c.Reason = "Non-FVEY Medium Threat (" + (string.IsNullOrEmpty(c.CountryCode) ? "Foreign" : c.CountryCode) + ")";
                    }
                }
                else
                {
                    c.Verdict = "ALLOWED";
                }
            }

            c.ShowBlockButton = !isBlocked;
            c.ShowAllowButton = isBlocked;
        }

        private static DateTime ParseLocalRecordTime(string utcIso, string dtLocal, string timeOnlyLocal)
        {
            DateTime dt;
            if (!string.IsNullOrEmpty(utcIso) &&
                DateTime.TryParse(utcIso, null, DateTimeStyles.RoundtripKind, out dt))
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
            DateTime? startLocalInclusive,
            DateTime? endLocalInclusive,
            string verdictFilter,
            string dirFilter)
        {
            if (startLocalInclusive.HasValue && tsLocal < startLocalInclusive.Value)
                return false;
            if (endLocalInclusive.HasValue && tsLocal > endLocalInclusive.Value)
                return false;

            if (!string.IsNullOrEmpty(verdictFilter) && verdictFilter != "ALL")
            {
                if (verdictFilter == "MONITOR" || verdictFilter == "LOGGED")
                {
                    if (!CountryCatalog.IsMediumThreatNonFveyFlow(c.CountryCode, c.Domain, c.Verdict))
                        return false;
                }
                else if (!string.Equals(c.Verdict, verdictFilter, StringComparison.OrdinalIgnoreCase))
                {
                    return false;
                }
            }

            if (!string.IsNullOrEmpty(dirFilter) && dirFilter != "ALL")
            {
                if (!string.Equals(c.Direction ?? "OUT", dirFilter, StringComparison.OrdinalIgnoreCase))
                    return false;
            }

            if (!string.IsNullOrEmpty(svcQuery))
            {
                bool svcHit = ContainsCi(c.ServiceLabel, svcQuery) ||
                              ContainsCi(c.Protocol, svcQuery) ||
                              string.Equals(c.RemotePort.ToString(), svcQuery, StringComparison.Ordinal);
                if (!svcHit) return false;
            }

            if (!string.IsNullOrEmpty(dstQuery))
            {
                bool dstHit = NetworkRuleMatcher.MatchesIpRule("Cidr", dstQuery, c.RemoteIp) ||
                              NetworkRuleMatcher.MatchesIpRule("IpRange", dstQuery, c.RemoteIp) ||
                              NetworkRuleMatcher.MatchesIpRule("Ip", dstQuery, c.RemoteIp) ||
                              ContainsCi(c.DestinationEndpoint, dstQuery) ||
                              ContainsCi(c.SourceEndpoint, dstQuery) ||
                              ContainsCi(c.RemoteIp, dstQuery) ||
                              ContainsCi(c.CountryCode, dstQuery);
                if (!dstHit) return false;
            }

            if (!string.IsNullOrEmpty(domQuery))
            {
                bool domHit = ContainsCi(c.Domain, domQuery) ||
                              ContainsCi(c.DomainDisplay, domQuery) ||
                              ContainsCi(c.TlsCertBadge, domQuery);
                if (!domHit) return false;
            }

            if (!string.IsNullOrEmpty(procQuery))
            {
                bool hit = ContainsCi(c.ProcessDisplay, procQuery) ||
                           ContainsCi(c.ProcessPath, procQuery) ||
                           ContainsCi(c.ProcessId.ToString(), procQuery) ||
                           ContainsCi(c.ServiceLabel, procQuery) ||
                           ContainsCi(c.Domain, procQuery) ||
                           ContainsCi(c.DomainDisplay, procQuery) ||
                           ContainsCi(c.RemoteIp, procQuery) ||
                           ContainsCi(c.SourceEndpoint, procQuery) ||
                           ContainsCi(c.DestinationEndpoint, procQuery) ||
                           ContainsCi(c.CountryCode, procQuery) ||
                           ContainsCi(c.CountryName, procQuery) ||
                           ContainsCi(c.FirewallProfile, procQuery) ||
                           ContainsCi(c.InterfaceName, procQuery) ||
                           ContainsCi(c.Reason, procQuery);
                if (!hit) return false;
            }

            return true;
        }

        private static bool ContainsCi(string haystack, string needle)
        {
            if (string.IsNullOrEmpty(haystack) || string.IsNullOrEmpty(needle)) return false;
            return haystack.IndexOf(needle, StringComparison.OrdinalIgnoreCase) >= 0;
        }

        public string ExportSnapshotCsv(IList<ConnectionRecord> active, IList<FirewallEventRecord> blocked, string customPath)
        {
            string candidatePath = string.IsNullOrWhiteSpace(customPath)
                ? Path.Combine(_logDir, string.Format("winsecurepc-audit-{0}.csv", DateTime.Now.ToString("yyyyMMdd-HHmmss")))
                : customPath.Trim();

            string outPath;
            string pathErr;
            if (!InputSecurityGuard.TryValidateSafeLocalOutputFile(
                candidatePath,
                _logDir,
                new string[] { ".csv" },
                out outPath,
                out pathErr))
            {
                throw new InvalidOperationException("Rejected unsafe CSV export path: " + pathErr);
            }

            string outDir = Path.GetDirectoryName(outPath);
            if (!string.IsNullOrEmpty(outDir) && !Directory.Exists(outDir))
            {
                Directory.CreateDirectory(outDir);
            }

            StringBuilder sb = new StringBuilder();
            sb.AppendLine("Category,Timestamp,Direction,Protocol,Service,Process,PID,Source,Destination,Domain,CertStatus,Country,FirewallProfile,Verdict,Reason");

            if (active != null)
            {
                for (int i = 0; i < active.Count; i++)
                {
                    ConnectionRecord c = active[i];
                    if (c == null) continue;
                    string ts = !string.IsNullOrEmpty(c.DateTimeLocal) ? c.DateTimeLocal : (c.TimestampLocal ?? "");
                    sb.AppendLine(string.Join(",", new string[]
                    {
                        "FLOW",
                        CsvEscape(ts),
                        CsvEscape(c.Direction),
                        CsvEscape(c.Protocol),
                        CsvEscape(c.ServiceLabel),
                        CsvEscape(c.ProcessDisplay),
                        c.ProcessId.ToString(),
                        CsvEscape(c.SourceEndpoint),
                        CsvEscape(c.DestinationEndpoint),
                        CsvEscape(c.Domain),
                        CsvEscape(c.CertStatus),
                        CsvEscape(c.CountryCode),
                        CsvEscape(c.FirewallProfile),
                        CsvEscape(c.Verdict),
                        CsvEscape(c.Reason)
                    }));
                }
            }

            if (blocked != null)
            {
                for (int i = 0; i < blocked.Count; i++)
                {
                    FirewallEventRecord b = blocked[i];
                    if (b == null) continue;
                    sb.AppendLine(string.Join(",", new string[]
                    {
                        "BLOCKED",
                        CsvEscape(b.TimestampLocal),
                        CsvEscape(b.Direction),
                        CsvEscape(b.Protocol),
                        CsvEscape(CountryCatalog.FormatServiceName(b.Protocol, b.RemotePort)),
                        CsvEscape(b.ProcessDisplay),
                        b.ProcessId.ToString(),
                        CsvEscape(b.SourceEndpoint),
                        CsvEscape(b.DestinationEndpoint),
                        CsvEscape(b.Domain),
                        CsvEscape(b.CertStatus),
                        CsvEscape(b.CountryCode),
                        CsvEscape(b.FirewallProfile),
                        CsvEscape(b.Action),
                        CsvEscape(b.Reason)
                    }));
                }
            }

            File.WriteAllText(outPath, sb.ToString(), new UTF8Encoding(false));
            return outPath;
        }

        private static string CsvEscape(string s)
        {
            return InputSecurityGuard.SanitizeCsvCell(s);
        }

        public void Dispose()
        {
            lock (_writeLock)
            {
                _disposed = true;
                CloseAllHandlesUnlocked();
            }
        }
    }
}
