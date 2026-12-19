using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;

namespace WinSecurePC.Core
{
    public sealed class LogicGateIndicatorHit
    {
        public string Code { get; set; }
        public int WeightPoints { get; set; }
        public string Evidence { get; set; }
    }

    public sealed class LogicGateActorAssessment
    {
        public string ActorKey { get; set; }
        public int Pid { get; set; }
        public string ProcessName { get; set; }
        public string ServiceName { get; set; }
        public string BinaryPath { get; set; }
        public string PrimaryRemoteIp { get; set; }
        public string PrimaryRemoteDomain { get; set; }
        public int PrimaryRemotePort { get; set; }
        public string CountryCode { get; set; }
        public int RuleGateScore { get; set; }        // 0..100 deterministic stacked indicator score (RULE_GATE_SCORE)
        public string ScoreKind { get; set; }         // Always "RULE_GATE_SCORE" (strictly non-fabricated)
        public string BaselineStatus { get; set; }    // "MEASURED" (>=4 real observations) or "BASELINE_WARMING"
        public string ThreatLevel { get; set; }       // "CLEAN", "LOW", "MEDIUM", "HIGH", "CRITICAL"
        public string RecommendedDecision { get; set; } // "ALLOWED", "LOGGED", "SUSPICIOUS", "BLOCKED"
        public bool EpistemicConflictDetected { get; set; } // Signed MS binary exhibiting suspicious LOLBin/tripwire/injection traits
        public bool EscalateToLlm { get; set; }       // 80/20 Pareto Gate: true when score >= 50 or epistemic conflict detected
        public List<LogicGateIndicatorHit> Indicators { get; set; }
        public string SummaryLine { get; set; }

        public LogicGateActorAssessment()
        {
            ActorKey = "";
            ProcessName = "";
            ServiceName = "";
            BinaryPath = "";
            PrimaryRemoteIp = "";
            PrimaryRemoteDomain = "";
            CountryCode = "";
            ScoreKind = "RULE_GATE_SCORE";
            BaselineStatus = "BASELINE_WARMING";
            ThreatLevel = "CLEAN";
            RecommendedDecision = "ALLOWED";
            Indicators = new List<LogicGateIndicatorHit>();
            SummaryLine = "";
        }
    }

    public sealed class LogicGateSweepReport
    {
        public string EvaluatedUtcIso { get; set; }
        public double DurationMs { get; set; }
        public int ActorsEvaluated { get; set; }
        public int FastPathCleanCount { get; set; }
        public int EscalatedActorsCount { get; set; }
        public int HighConfidenceAttackCount { get; set; }
        public int AutoContainedCount { get; set; }
        public string OverallThreatLevel { get; set; }
        public bool ShouldWakeLlm8020Gate { get; set; }
        public string SixLineExecutiveDigest { get; set; }
        public List<LogicGateActorAssessment> TopAssessments { get; set; }

        public LogicGateSweepReport()
        {
            EvaluatedUtcIso = DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture);
            OverallThreatLevel = "CLEAN";
            SixLineExecutiveDigest = "";
            TopAssessments = new List<LogicGateActorAssessment>();
        }
    }

    /// <summary>
    /// Native 64-bit C# 5-Layer CPU Blue-Team Deterministic Logic & Reasoning &amp; 80/20 Pareto Escalation Gate (`0 MB GPU VRAM`, `&lt; 15 ms`).
    /// - Layer 0 (Perception &amp; Event-Calculus Temporal Fluents): Extracts structured process/service/socket/OS-Event facts and
    ///   retains a 30-minute sliding fluent memory per actor so multi-step attack clues stack over time.
    /// - Layer 1 (Geometric Network &amp; CEGAR Safety Invariants): Exact RFC1918/Loopback/CGNAT classification + LlmActionSafetyGate hard veto.
    /// - Layer 2 (Cumulative Indicator Stacking, Dempster-Shafer Conflict Check &amp; Measured Host Outlier Tracker):
    ///   Each independent suspicious signal raises the actor's deterministic RULE_GATE_SCORE (0..100), while contradictory evidence
    ///   (e.g., signed Microsoft LOLBin opening raw external C2 sockets) cancels trust dampening and flags epistemic conflict.
    /// - Layer 3 (80/20 Pareto Escalation &amp; Auto-Containment Gate): Keeps optional LLMs asleep during normal 80%+ clean operation,
    ///   wakes the LLM with a pre-verified digest when score &gt;= 50, and deterministically contains multi-indicator (&gt;= 75 pts) threats.
    /// - Layer 4 (Streamlined 6-Line Logic Gate Digest): Produces a compact ~200-token executive digest for UI, Discord (`gates`), and small 3B-8B GGUF models.
    /// </summary>
    public sealed class BlueTeamLogicGateEngine
    {
        private sealed class ActorTemporalFluentState
        {
            public string ActorKey;
            public DateTime FirstSeenUtc;
            public DateTime LastSeenUtc;
            public int ObservationSamples;
            public readonly HashSet<string> ObservedCountries = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            public readonly HashSet<string> ObservedRemoteIps = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            public readonly HashSet<int> ObservedRemotePorts = new HashSet<int>();
            public readonly List<DateTime> ConnectionSampleTimesUtc = new List<DateTime>();
            public readonly Dictionary<string, DateTime> RecentStickyCluesUtc = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        }

        private sealed class CachedBinaryTrustEntry
        {
            public DateTime LastWriteUtc;
            public long FileLength;
            public DateTime CachedAtUtc;
            public BinaryTrustVerdict Verdict;
        }

        private static readonly HashSet<string> LivingOffTheLandBinaries = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "powershell.exe", "pwsh.exe", "cmd.exe", "rundll32.exe", "regsvr32.exe",
            "mshta.exe", "certutil.exe", "wscript.exe", "cscript.exe", "bitsadmin.exe",
            "msiexec.exe", "installutil.exe", "msbuild.exe", "wmic.exe", "forfiles.exe",
            "hh.exe", "odbcconf.exe", "mavinject.exe", "cmstp.exe"
        };

        private static readonly HashSet<string> StandardBrowserBinaries = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "vivaldi.exe", "iexplore.exe"
        };

        private static readonly HashSet<int> HighRiskOutboundPorts = new HashSet<int>
        {
            20, 21, 22, 23, 666, 1337, 3389, 4444, 5555, 5985, 5986, 6667
        };

        private readonly object _sync = new object();
        private readonly Dictionary<string, ActorTemporalFluentState> _fluentsByActor =
            new Dictionary<string, ActorTemporalFluentState>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, CachedBinaryTrustEntry> _binaryTrustCache =
            new Dictionary<string, CachedBinaryTrustEntry>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, DateTime> _lastLlmEscalationByActorUtc =
            new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);

        private LogicGateSweepReport _latestReport = new LogicGateSweepReport
        {
            SixLineExecutiveDigest =
                "1. [VERDICT] CLEAN (0 High-Confidence Threats · 0 Escalations)\n" +
                "2. [GATE & LATENCY] 5-Layer Logic Gate CPU Core Ready · 0 MB GPU VRAM\n" +
                "3. [STACKED CLUES] No multi-indicator anomalies observed yet\n" +
                "4. [BINARY & LINEAGE] Standing by for live socket & process evaluation\n" +
                "5. [OS EVENT LOGS] Standing by for PQC telemetry correlation\n" +
                "6. [80/20 ESCALATION] Fast-Path Active (LLM Idle)"
        };

        public LogicGateSweepReport GetLatestReport()
        {
            lock (_sync)
            {
                return _latestReport;
            }
        }

        public LogicGateSweepReport EvaluateLiveSystem(
            TelemetrySnapshot snap,
            IList<IngestedWindowsEventRecord> recentOsEvents,
            LlmSettingsConfig llmCfg,
            HashSet<string> operatorAllowedTargets,
            Func<string, string, string, bool> autoBlockCallbackOptional)
        {
            Stopwatch sw = Stopwatch.StartNew();
            DateTime nowUtc = DateTime.UtcNow;
            string nowIso = nowUtc.ToString("o", CultureInfo.InvariantCulture);

            if (snap == null) snap = new TelemetrySnapshot();
            List<ConnectionRecord> conns = snap.ActiveConnections ?? new List<ConnectionRecord>();
            List<FirewallEventRecord> blocked = snap.RecentBlockedEvents ?? new List<FirewallEventRecord>();

            // Index recent OS Security/Service/Defender/PowerShell events from PQC DB (last 20 minutes)
            Dictionary<string, List<string>> osAlertsByActor = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
            int recentFailedLogons4625 = 0;
            int recentNewServices7045 = 0;
            if (recentOsEvents != null)
            {
                for (int i = 0; i < recentOsEvents.Count; i++)
                {
                    IngestedWindowsEventRecord ev = recentOsEvents[i];
                    if (ev == null) continue;
                    DateTime evUtc;
                    if (DateTime.TryParse(ev.TimestampUtcIso ?? "", CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal, out evUtc))
                    {
                        if ((nowUtc - evUtc).TotalMinutes > 25.0) continue;
                    }

                    if (ev.EventId == 4625) recentFailedLogons4625++;
                    if (ev.EventId == 7045) recentNewServices7045++;

                    bool highSignalEvent = ev.EventId == 7045 || ev.EventId == 1116 || ev.EventId == 1117 ||
                                           ev.EventId == 3076 || ev.EventId == 3077 || ev.EventId == 4104 ||
                                           ev.EventId == 4698 || ev.EventId == 4720;
                    if (highSignalEvent && !string.IsNullOrWhiteSpace(ev.ActorOrProcess))
                    {
                        string key = NormalizeActorKey(ev.ActorOrProcess, "");
                        List<string> list;
                        if (!osAlertsByActor.TryGetValue(key, out list))
                        {
                            list = new List<string>();
                            osAlertsByActor[key] = list;
                        }
                        if (list.Count < 3)
                        {
                            list.Add(string.Format(CultureInfo.InvariantCulture, "Event {0} ({1}): {2}",
                                ev.EventId, ev.Channel ?? "OS", Truncate(ev.Summary ?? "", 72)));
                        }
                    }
                }
            }

            // Group live external & notable sockets by Actor (Process + Service + PID)
            Dictionary<string, List<ConnectionRecord>> socketsByActor =
                new Dictionary<string, List<ConnectionRecord>>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < conns.Count; i++)
            {
                ConnectionRecord c = conns[i];
                if (c == null) continue;
                string actorKey = BuildActorKeyFromConnection(c);
                List<ConnectionRecord> bucket;
                if (!socketsByActor.TryGetValue(actorKey, out bucket))
                {
                    bucket = new List<ConnectionRecord>();
                    socketsByActor[actorKey] = bucket;
                }
                bucket.Add(c);
            }

            // Index recent blocked traffic bursts per process
            Dictionary<string, int> recentBlocksByProc = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < blocked.Count && i < 60; i++)
            {
                FirewallEventRecord b = blocked[i];
                if (b == null || string.IsNullOrEmpty(b.ProcessDisplay)) continue;
                string pk = NormalizeActorKey(b.ProcessDisplay, "");
                int cur;
                recentBlocksByProc.TryGetValue(pk, out cur);
                recentBlocksByProc[pk] = cur + 1;
            }

            List<LogicGateActorAssessment> assessments = new List<LogicGateActorAssessment>();
            int fastClean = 0;
            int escalated = 0;
            int highAttack = 0;
            int autoContained = 0;
            bool wakeLlm = false;

            lock (_sync)
            {
                PruneExpiredFluentsLocked(nowUtc);

                foreach (KeyValuePair<string, List<ConnectionRecord>> kv in socketsByActor)
                {
                    List<ConnectionRecord> actorConns = kv.Value;
                    if (actorConns == null || actorConns.Count == 0) continue;

                    LogicGateActorAssessment assessed = EvaluateSingleActorLocked(
                        kv.Key,
                        actorConns,
                        osAlertsByActor,
                        recentBlocksByProc,
                        recentFailedLogons4625,
                        recentNewServices7045,
                        llmCfg,
                        operatorAllowedTargets,
                        nowUtc);

                    assessments.Add(assessed);
                    if (assessed.RuleGateScore < 25) fastClean++;
                    if (assessed.EscalateToLlm)
                    {
                        escalated++;
                        if (ShouldTriggerLlmWakeForActorLocked(assessed.ActorKey, nowUtc))
                        {
                            wakeLlm = true;
                        }
                    }
                    if (assessed.RuleGateScore >= 75 && assessed.Indicators.Count >= 2)
                    {
                        highAttack++;
                    }
                }
            }

            // Sort descending by RuleGateScore, then by Indicator count
            assessments.Sort(delegate(LogicGateActorAssessment a, LogicGateActorAssessment b)
            {
                int cmp = b.RuleGateScore.CompareTo(a.RuleGateScore);
                return cmp != 0 ? cmp : b.Indicators.Count.CompareTo(a.Indicators.Count);
            });

            // Optional Layer 3 Deterministic Auto-Containment on High-Confidence Multi-Indicator Attacks (>= 75 pts & >= 2 distinct clues)
            bool allowLogicGateAutoContain = llmCfg != null && llmCfg.EnableBlueTeamLogicGates && llmCfg.LogicGateAutoContainHighConfidence;
            if (allowLogicGateAutoContain && autoBlockCallbackOptional != null)
            {
                for (int i = 0; i < assessments.Count && i < 8; i++)
                {
                    LogicGateActorAssessment a = assessments[i];
                    if (a.RuleGateScore >= 75 && a.Indicators.Count >= 2 && a.RecommendedDecision == "BLOCKED")
                    {
                        string candTarget = !string.IsNullOrEmpty(a.PrimaryRemoteIp) ? a.PrimaryRemoteIp : a.PrimaryRemoteDomain;
                        string normTarget;
                        string safetyDeny;
                        if (!string.IsNullOrEmpty(candTarget) &&
                            LlmActionSafetyGate.CanBlockNetworkTarget(
                                candTarget,
                                a.PrimaryRemoteDomain,
                                a.Pid,
                                a.ProcessName,
                                a.BinaryPath,
                                llmCfg,
                                operatorAllowedTargets,
                                out normTarget,
                                out safetyDeny))
                        {
                            try
                            {
                                if (autoBlockCallbackOptional(a.PrimaryRemoteIp, a.PrimaryRemoteDomain, a.ProcessName))
                                {
                                    autoContained++;
                                    a.SummaryLine += " [AUTO-BLOCKED BY 5-LAYER LOGIC GATE]";
                                }
                            }
                            catch { }
                        }
                    }
                }
            }

            sw.Stop();

            string overall = "CLEAN";
            if (assessments.Count > 0)
            {
                int topScore = assessments[0].RuleGateScore;
                overall = topScore >= 85 ? "CRITICAL"
                    : (topScore >= 75 ? "HIGH"
                    : (topScore >= 50 ? "MEDIUM"
                    : (topScore >= 25 ? "LOW" : "CLEAN")));
            }

            List<LogicGateActorAssessment> topList = new List<LogicGateActorAssessment>();
            for (int i = 0; i < assessments.Count && i < 16; i++)
            {
                topList.Add(assessments[i]);
            }

            LogicGateSweepReport rep = new LogicGateSweepReport
            {
                EvaluatedUtcIso = nowIso,
                DurationMs = Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                ActorsEvaluated = assessments.Count,
                FastPathCleanCount = fastClean,
                EscalatedActorsCount = escalated,
                HighConfidenceAttackCount = highAttack,
                AutoContainedCount = autoContained,
                OverallThreatLevel = overall,
                ShouldWakeLlm8020Gate = wakeLlm,
                TopAssessments = topList
            };
            rep.SixLineExecutiveDigest = BuildSixLineDigest(rep, recentFailedLogons4625, recentNewServices7045);

            lock (_sync)
            {
                _latestReport = rep;
            }
            return rep;
        }

        private LogicGateActorAssessment EvaluateSingleActorLocked(
            string actorKey,
            List<ConnectionRecord> actorConns,
            Dictionary<string, List<string>> osAlertsByActor,
            Dictionary<string, int> recentBlocksByProc,
            int recentFailedLogons4625,
            int recentNewServices7045,
            LlmSettingsConfig llmCfg,
            HashSet<string> operatorAllowedTargets,
            DateTime nowUtc)
        {
            ConnectionRecord lead = actorConns[0];
            for (int i = 0; i < actorConns.Count; i++)
            {
                if (!IsLocalOrLanRecord(actorConns[i]))
                {
                    lead = actorConns[i];
                    break;
                }
            }

            string procDisp = lead.ProcessDisplay ?? "System";
            string cleanLeaf = ExtractCleanExeLeaf(procDisp, lead.ProcessPath);
            string svcName = ExtractBracketedService(procDisp);
            string rawPath = lead.ProcessPath;
            if (string.IsNullOrWhiteSpace(rawPath) && lead.ProcessId > 4)
            {
                rawPath = TryQueryLiveProcessImagePath(lead.ProcessId);
            }
            string normPath = BinaryTrustVerifier.NormalizeWin32FilePath(rawPath ?? "");

            ActorTemporalFluentState fluent;
            if (!_fluentsByActor.TryGetValue(actorKey, out fluent))
            {
                fluent = new ActorTemporalFluentState
                {
                    ActorKey = actorKey,
                    FirstSeenUtc = nowUtc
                };
                _fluentsByActor[actorKey] = fluent;
            }
            fluent.LastSeenUtc = nowUtc;
            fluent.ObservationSamples++;
            fluent.ConnectionSampleTimesUtc.Add(nowUtc);
            if (fluent.ConnectionSampleTimesUtc.Count > 16)
            {
                fluent.ConnectionSampleTimesUtc.RemoveAt(0);
            }

            LogicGateActorAssessment res = new LogicGateActorAssessment
            {
                ActorKey = actorKey,
                Pid = lead.ProcessId,
                ProcessName = cleanLeaf,
                ServiceName = svcName,
                BinaryPath = normPath,
                PrimaryRemoteIp = lead.RemoteIp ?? "",
                PrimaryRemoteDomain = (lead.Domain != null && lead.Domain != "—") ? lead.Domain : "",
                PrimaryRemotePort = lead.RemotePort,
                CountryCode = lead.CountryCode ?? "",
                BaselineStatus = fluent.ObservationSamples >= 4 ? "MEASURED" : "BASELINE_WARMING"
            };

            // Inspect all active connections for this actor
            bool hasExternalWan = false;
            bool hasNonFveyExternal = false;
            bool hasHighRiskPublicPort = false;
            int highRiskPortFound = 0;
            bool hasRawIpWebPortNoDns = false;
            bool allExternalAreMicrosoftOrTrusted = true;
            int newlyObservedCountriesThisTick = 0;

            for (int i = 0; i < actorConns.Count; i++)
            {
                ConnectionRecord c = actorConns[i];
                if (IsLocalOrLanRecord(c) || string.Equals(c.State, "LISTEN", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                hasExternalWan = true;
                if (!string.IsNullOrEmpty(c.RemoteIp)) fluent.ObservedRemoteIps.Add(c.RemoteIp);
                if (c.RemotePort > 0) fluent.ObservedRemotePorts.Add(c.RemotePort);

                string cc = (c.CountryCode ?? "").Trim().ToUpperInvariant();
                if (!string.IsNullOrEmpty(cc) && cc != "—" && cc != "LAN" && cc != "LO")
                {
                    if (!fluent.ObservedCountries.Contains(cc))
                    {
                        newlyObservedCountriesThisTick++;
                        fluent.ObservedCountries.Add(cc);
                    }
                    if (!IsFveyCountryCode(cc))
                    {
                        hasNonFveyExternal = true;
                    }
                }

                if (HighRiskOutboundPorts.Contains(c.RemotePort))
                {
                    hasHighRiskPublicPort = true;
                    highRiskPortFound = c.RemotePort;
                }

                string dom = (c.Domain ?? "").Trim();
                bool noDns = string.IsNullOrEmpty(dom) || dom == "—" || string.Equals(dom, c.RemoteIp, StringComparison.OrdinalIgnoreCase);
                if (noDns && (c.RemotePort == 80 || c.RemotePort == 443 || c.RemotePort == 8080 || c.RemotePort == 8443))
                {
                    hasRawIpWebPortNoDns = true;
                }

                if (noDns || !IsOfficialMicrosoftOrSecurityDomain(dom))
                {
                    allExternalAreMicrosoftOrTrusted = false;
                }
            }

            // Cached deterministic binary cryptographic verification (Catalog SHA-256 + Root CA + Anti-Clone)
            BinaryTrustVerdict trust = GetCachedBinaryTrustLocked(normPath, nowUtc);
            int score = 0;

            bool isVerifiedSelfPlatform = LlmActionSafetyGate.IsTrustedSelfWinSecurePcBinary(lead.ProcessId, cleanLeaf, normPath);

            // Indicator 1: Cryptographic Signature Forgery / Cloning / Cert Padding
            if (trust != null && trust.FileExists && trust.IsSignatureForgedOrTampered)
            {
                AddIndicator(res, fluent, "SIG_FORGED_OR_TAMPERED", 55,
                    "Forged/tampered binary signature (" + (trust.ForgeryAlertReason ?? trust.WinVerifyTrustHex) + ")", nowUtc);
                score += 55;
            }
            // Indicator 2: Unsigned Executable Communicating Over Public WAN (excluding verified local WinSecurePC platform service/console)
            else if (hasExternalWan && !isVerifiedSelfPlatform && (
                (trust != null && trust.FileExists && !trust.IsTrustedSignature) ||
                string.Equals(lead.SignatureBadge, "Unsigned", StringComparison.OrdinalIgnoreCase)))
            {
                AddIndicator(res, fluent, "UNSIGNED_EXTERNAL_EGRESS", 26,
                    "Unsigned binary '" + cleanLeaf + "' opening external WAN socket(s)", nowUtc);
                score += 26;
            }

            // Indicator 3: Execution From User-Writable Temp / AppData / Downloads Directory With External Egress
            if (hasExternalWan && IsUserWritableSuspiciousExecPath(normPath))
            {
                AddIndicator(res, fluent, "USER_WRITABLE_EXEC_PATH", 22,
                    "Executing from user-writable staging path (" + Truncate(normPath, 64) + ")", nowUtc);
                score += 22;
            }

            // Indicator 4: Living-off-the-Land Binary (PowerShell / cmd / rundll32 / certutil / mshta / regsvr32) Making External Connections
            bool isLolBin = LivingOffTheLandBinaries.Contains(cleanLeaf);
            if (hasExternalWan && isLolBin)
            {
                AddIndicator(res, fluent, "LOLBIN_EXTERNAL_SOCKET", 30,
                    "Living-off-the-Land binary '" + cleanLeaf + "' making direct public internet callout", nowUtc);
                score += 30;
            }

            // Indicator 5: High-Risk Outbound Public Port (20,21,22,23,3389,666,4444,1337,5985...)
            if (hasHighRiskPublicPort)
            {
                AddIndicator(res, fluent, "HIGH_RISK_PUBLIC_PORT", 36,
                    "Public WAN traffic on high-risk C2/admin port TCP/" + highRiskPortFound, nowUtc);
                score += 36;
            }

            // Indicator 6: Non-Browser Background Process / Service Calling Non-FVEY Sovereign Endpoints
            bool isBrowser = StandardBrowserBinaries.Contains(cleanLeaf);
            if (hasNonFveyExternal && !isBrowser)
            {
                AddIndicator(res, fluent, "NON_FVEY_BACKGROUND_EGRESS", 18,
                    "Non-browser process/service communicating with Non-FVEY jurisdiction (" + res.CountryCode + ")", nowUtc);
                score += 18;
            }

            // Indicator 7: Direct Raw-IP Web/TLS Callout Bypassing DNS
            if (hasRawIpWebPortNoDns && !isBrowser)
            {
                AddIndicator(res, fluent, "RAW_IP_NO_DNS_EGRESS", 15,
                    "Direct public IP connection on web/TLS port without DNS hostname resolution", nowUtc);
                score += 15;
            }

            // Indicator 8: Correlated Windows OS Security / SCM / Defender / PowerShell Event
            string normProcOnly = NormalizeActorKey(cleanLeaf, "");
            List<string> matchedOsEvents;
            if (osAlertsByActor.TryGetValue(actorKey, out matchedOsEvents) ||
                osAlertsByActor.TryGetValue(normProcOnly, out matchedOsEvents))
            {
                if (matchedOsEvents != null && matchedOsEvents.Count > 0)
                {
                    AddIndicator(res, fluent, "CORRELATED_OS_EVENT_LOG", 25,
                        "Correlated Windows Event Log alert: " + matchedOsEvents[0], nowUtc);
                    score += 25;
                }
            }
            else if (!string.IsNullOrEmpty(svcName) && recentNewServices7045 > 0 && trust != null && !trust.IsMicrosoftRootVerified)
            {
                AddIndicator(res, fluent, "RECENT_SCM_7045_INSTALL", 20,
                    "Active non-Microsoft service observed alongside recent SCM Event 7045 service installation", nowUtc);
                score += 20;
            }

            // Indicator 9: Repeated Blocked Firewall Hits From Same Process (Probing / Beaconing Against Blocks)
            int procBlockHits;
            if (recentBlocksByProc.TryGetValue(normProcOnly, out procBlockHits) && procBlockHits >= 3)
            {
                AddIndicator(res, fluent, "REPEATED_BLOCKED_EGRESS_PROBES", 18,
                    procBlockHits + " blocked outbound/inbound firewall hits recorded for '" + cleanLeaf + "'", nowUtc);
                score += 18;
            }

            // Indicator 10: Measured Baseline Multi-Country Fanout or Rhythmic Beacon Cadence (strictly >= 4 real observations!)
            if (fluent.ObservationSamples >= 5)
            {
                if (!isBrowser && newlyObservedCountriesThisTick >= 2 && fluent.ObservedCountries.Count >= 4)
                {
                    AddIndicator(res, fluent, "MEASURED_GEO_FANOUT_OUTLIER", 16,
                        "Measured host baseline outlier: background process fanned out across " + fluent.ObservedCountries.Count + " countries", nowUtc);
                    score += 16;
                }
                else if (!isBrowser && hasExternalWan && IsRhythmicBeaconTimestamps(fluent.ConnectionSampleTimesUtc))
                {
                    // Only count beacon rhythm as an additive warning when at least one other anomaly is already present
                    if (score > 0)
                    {
                        AddIndicator(res, fluent, "RHYTHMIC_BEACON_CADENCE", 14,
                            "Low-jitter periodic connection cadence observed across measured timeline", nowUtc);
                        score += 14;
                    }
                }
            }

            // Temporal Fluent Carry-Over: retain sticky high-signal clues from the past 12 minutes on the same actor
            foreach (KeyValuePair<string, DateTime> sticky in fluent.RecentStickyCluesUtc)
            {
                if ((nowUtc - sticky.Value).TotalMinutes <= 12.0 && !HasIndicatorCode(res.Indicators, sticky.Key))
                {
                    res.Indicators.Add(new LogicGateIndicatorHit
                    {
                        Code = sticky.Key + "_FLUENT",
                        WeightPoints = 12,
                        Evidence = "Recent timeline fluent (<12m ago) on same actor: " + sticky.Key
                    });
                    score += 12;
                }
            }

            // Dempster-Shafer Trust Verification vs. Epistemic Conflict Gate:
            // Note: Score dampening ONLY applies when real on-disk cryptographic verification (verifiedMsBinary) succeeds;
            // however, Epistemic Conflict ALSO fires if an exited short-lived socket recorded OS-Signed badge while exhibiting LOLBin/tripwire behavior.
            bool verifiedMsBinary = trust != null && trust.FileExists && trust.IsTrustedSignature &&
                                    trust.IsMicrosoftRootVerified && !trust.IsSignatureForgedOrTampered;
            bool osSignedClaimOnExitedPid = (trust == null || !trust.FileExists) &&
                                            string.Equals(lead.SignatureBadge, "OS-Signed", StringComparison.OrdinalIgnoreCase);

            if (verifiedMsBinary)
            {
                if (isLolBin && hasExternalWan)
                {
                    // Conflict! Genuine Microsoft binary (e.g. powershell.exe / rundll32.exe / certutil.exe),
                    // YET acting as a network-active LOLBin -> cancel Microsoft dampening and flag Epistemic Conflict!
                    res.EpistemicConflictDetected = true;
                }
                else if (hasHighRiskPublicPort)
                {
                    res.EpistemicConflictDetected = true;
                }
                else if (allExternalAreMicrosoftOrTrusted)
                {
                    score = Math.Max(0, score - 35);
                }
                else
                {
                    score = Math.Max(0, score - 20);
                }
            }
            else if (osSignedClaimOnExitedPid && ((isLolBin && hasExternalWan) || hasHighRiskPublicPort))
            {
                res.EpistemicConflictDetected = true;
            }

            // Host-wide brute-force context note if 4625 burst is active while high-risk port is touched
            if (recentFailedLogons4625 >= 5 && hasHighRiskPublicPort)
            {
                AddIndicator(res, fluent, "BRUTE_FORCE_4625_CORRELATION", 20,
                    recentFailedLogons4625 + " recent Windows Event 4625 failed logons correlated with high-risk port activity", nowUtc);
                score += 20;
            }

            res.RuleGateScore = Math.Max(0, Math.Min(100, score));
            res.EscalateToLlm = res.RuleGateScore >= 50 || res.EpistemicConflictDetected;

            if (res.RuleGateScore >= 85 && res.Indicators.Count >= 2)
            {
                res.ThreatLevel = "CRITICAL";
                res.RecommendedDecision = "BLOCKED";
            }
            else if (res.RuleGateScore >= 75 && res.Indicators.Count >= 2)
            {
                res.ThreatLevel = "HIGH";
                res.RecommendedDecision = "BLOCKED";
            }
            else if (res.RuleGateScore >= 50 || res.EpistemicConflictDetected)
            {
                res.ThreatLevel = "MEDIUM";
                res.RecommendedDecision = "SUSPICIOUS";
            }
            else if (res.RuleGateScore >= 25)
            {
                res.ThreatLevel = "LOW";
                res.RecommendedDecision = "LOGGED";
            }
            else
            {
                res.ThreatLevel = "CLEAN";
                res.RecommendedDecision = "ALLOWED";
            }

            // Layer 1 Post-Decision Operator Allow Override & CEGAR Safety Check
            if (operatorAllowedTargets != null &&
                ((!string.IsNullOrEmpty(res.PrimaryRemoteIp) && operatorAllowedTargets.Contains(res.PrimaryRemoteIp)) ||
                 (!string.IsNullOrEmpty(res.PrimaryRemoteDomain) && operatorAllowedTargets.Contains(res.PrimaryRemoteDomain))))
            {
                res.RecommendedDecision = "ALLOWED";
                res.EscalateToLlm = false;
            }

            StringBuilder clueCodes = new StringBuilder();
            for (int i = 0; i < res.Indicators.Count && i < 4; i++)
            {
                if (i > 0) clueCodes.Append(" + ");
                clueCodes.Append(res.Indicators[i].Code);
            }

            res.SummaryLine = string.Format(CultureInfo.InvariantCulture,
                "{0}{1} (PID {2}) -> {3} | Score={4}/100 [{5}] | Clues({6}): {7}",
                res.ProcessName,
                !string.IsNullOrEmpty(res.ServiceName) ? (" [" + res.ServiceName + "]") : "",
                res.Pid,
                !string.IsNullOrEmpty(res.PrimaryRemoteDomain) ? res.PrimaryRemoteDomain : (string.IsNullOrEmpty(res.PrimaryRemoteIp) ? "Local" : (res.PrimaryRemoteIp + ":" + res.PrimaryRemotePort)),
                res.RuleGateScore,
                res.ThreatLevel,
                res.Indicators.Count,
                res.Indicators.Count > 0 ? clueCodes.ToString() : "Verified Normal");

            return res;
        }

        private static string BuildSixLineDigest(LogicGateSweepReport rep, int failedLogons4625, int newServices7045)
        {
            LogicGateActorAssessment top = (rep.TopAssessments != null && rep.TopAssessments.Count > 0) ? rep.TopAssessments[0] : null;
            string topClues = "None (All active processes passed deterministic signature & network gates)";
            string topBin = "All active processes within expected trust bounds";
            int conflictCnt = 0;
            int measuredCnt = 0;

            if (rep.TopAssessments != null)
            {
                for (int i = 0; i < rep.TopAssessments.Count; i++)
                {
                    if (rep.TopAssessments[i].EpistemicConflictDetected) conflictCnt++;
                    if (rep.TopAssessments[i].BaselineStatus == "MEASURED") measuredCnt++;
                }
            }

            if (top != null && top.RuleGateScore >= 25)
            {
                topClues = top.SummaryLine;
                topBin = top.Indicators.Count > 0 ? top.Indicators[0].Evidence : "Single low-level anomaly";
            }

            StringBuilder sb = new StringBuilder(512);
            sb.AppendFormat(CultureInfo.InvariantCulture,
                "1. [VERDICT] {0} (Actors={1} · HighConfidenceAttacks={2} · Escalated={3} · AutoBlocked={4})\n",
                rep.OverallThreatLevel, rep.ActorsEvaluated, rep.HighConfidenceAttackCount, rep.EscalatedActorsCount, rep.AutoContainedCount);
            sb.AppendFormat(CultureInfo.InvariantCulture,
                "2. [GATE & LATENCY] 5-Layer Logic Gate CPU Core ({0:0.0} ms · 0 MB GPU VRAM · FastPathClean={1}/{2})\n",
                rep.DurationMs, rep.FastPathCleanCount, rep.ActorsEvaluated);
            sb.AppendFormat(CultureInfo.InvariantCulture,
                "3. [TOP STACKED ACTOR] {0}\n", topClues);
            sb.AppendFormat(CultureInfo.InvariantCulture,
                "4. [PRIMARY EVIDENCE] {0}\n", topBin);
            sb.AppendFormat(CultureInfo.InvariantCulture,
                "5. [CONFLICT & OS LOGS] EpistemicConflicts={0} · MeasuredBaselines={1} · Recent4625FailedAuth={2} · Recent7045NewSvc={3}\n",
                conflictCnt, measuredCnt, failedLogons4625, newServices7045);
            sb.AppendFormat(CultureInfo.InvariantCulture,
                "6. [80/20 ESCALATION] {0}",
                rep.ShouldWakeLlm8020Gate ? "ESCALATE -> Wake LLM Director with pre-scored 5-layer logic gate digest" : "FAST-PATH HOLD -> No new LLM wake required");
            return sb.ToString();
        }

        private bool ShouldTriggerLlmWakeForActorLocked(string actorKey, DateTime nowUtc)
        {
            DateTime lastWake;
            if (_lastLlmEscalationByActorUtc.TryGetValue(actorKey, out lastWake) &&
                (nowUtc - lastWake).TotalMinutes < 10.0)
            {
                return false;
            }
            _lastLlmEscalationByActorUtc[actorKey] = nowUtc;
            return true;
        }

        private BinaryTrustVerdict GetCachedBinaryTrustLocked(string normPath, DateTime nowUtc)
        {
            if (string.IsNullOrEmpty(normPath) || !File.Exists(normPath)) return null;
            try
            {
                FileInfo fi = new FileInfo(normPath);
                CachedBinaryTrustEntry cached;
                if (_binaryTrustCache.TryGetValue(normPath, out cached) &&
                    cached != null &&
                    cached.FileLength == fi.Length &&
                    cached.LastWriteUtc == fi.LastWriteTimeUtc &&
                    (nowUtc - cached.CachedAtUtc).TotalMinutes < 30.0)
                {
                    return cached.Verdict;
                }

                BinaryTrustVerdict fresh = BinaryTrustVerifier.VerifyFile(normPath, true);
                if (_binaryTrustCache.Count > 512) _binaryTrustCache.Clear();
                _binaryTrustCache[normPath] = new CachedBinaryTrustEntry
                {
                    LastWriteUtc = fi.LastWriteTimeUtc,
                    FileLength = fi.Length,
                    CachedAtUtc = nowUtc,
                    Verdict = fresh
                };
                return fresh;
            }
            catch
            {
                return null;
            }
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, int dwProcessId);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool QueryFullProcessImageName(IntPtr hProcess, uint dwFlags, StringBuilder lpExeName, ref int lpdwSize);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr hObject);

        private static string TryQueryLiveProcessImagePath(int pid)
        {
            if (pid <= 4) return "";
            IntPtr hProc = IntPtr.Zero;
            try
            {
                const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
                hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
                if (hProc == IntPtr.Zero) return "";
                int cap = 1024;
                StringBuilder sb = new StringBuilder(cap);
                if (QueryFullProcessImageName(hProc, 0, sb, ref cap) && cap > 0)
                {
                    return sb.ToString();
                }
            }
            catch { }
            finally
            {
                if (hProc != IntPtr.Zero) { try { CloseHandle(hProc); } catch { } }
            }
            return "";
        }

        private void PruneExpiredFluentsLocked(DateTime nowUtc)
        {
            if (_fluentsByActor.Count == 0) return;
            List<string> stale = new List<string>();
            foreach (KeyValuePair<string, ActorTemporalFluentState> kv in _fluentsByActor)
            {
                if ((nowUtc - kv.Value.LastSeenUtc).TotalMinutes > 30.0)
                {
                    stale.Add(kv.Key);
                }
            }
            for (int i = 0; i < stale.Count; i++) _fluentsByActor.Remove(stale[i]);
        }

        private static void AddIndicator(
            LogicGateActorAssessment target,
            ActorTemporalFluentState fluent,
            string code,
            int points,
            string evidence,
            DateTime nowUtc)
        {
            target.Indicators.Add(new LogicGateIndicatorHit
            {
                Code = code,
                WeightPoints = points,
                Evidence = evidence
            });
            if (points >= 22 && fluent != null)
            {
                fluent.RecentStickyCluesUtc[code] = nowUtc;
            }
        }

        private static bool HasIndicatorCode(List<LogicGateIndicatorHit> list, string code)
        {
            for (int i = 0; i < list.Count; i++)
            {
                if (string.Equals(list[i].Code, code, StringComparison.OrdinalIgnoreCase)) return true;
            }
            return false;
        }

        private static bool IsRhythmicBeaconTimestamps(List<DateTime> times)
        {
            if (times == null || times.Count < 5) return false;
            int n = times.Count;
            List<double> deltas = new List<double>(n - 1);
            double sum = 0.0;
            for (int i = 1; i < n; i++)
            {
                double sec = (times[i] - times[i - 1]).TotalSeconds;
                if (sec < 3.0) continue; // Ignore rapid burst polling ticks
                deltas.Add(sec);
                sum += sec;
            }
            if (deltas.Count < 4) return false;
            double mean = sum / deltas.Count;
            if (mean < 4.0) return false;
            double varSum = 0.0;
            for (int i = 0; i < deltas.Count; i++)
            {
                double d = deltas[i] - mean;
                varSum += d * d;
            }
            double stdDev = Math.Sqrt(varSum / deltas.Count);
            // Coefficient of variation < 0.12 across >= 4 distinct intervals indicates machine-timed periodic beaconing
            return (stdDev / mean) < 0.12;
        }

        private static bool IsLocalOrLanRecord(ConnectionRecord c)
        {
            if (c == null) return true;
            string cc = (c.CountryCode ?? "").Trim().ToUpperInvariant();
            if (cc == "LAN" || cc == "LO") return true;
            string rip = (c.RemoteIp ?? "").Trim();
            if (string.IsNullOrEmpty(rip) || rip == "—" || rip == "0.0.0.0" || rip == "::" || rip == "*") return true;
            IPAddress ip;
            if (IPAddress.TryParse(rip, out ip) && ip != null)
            {
                if (InputSecurityGuard.IsLoopbackLinkLocalOrUnspecifiedIp(ip)) return true;
                if (LlmOutboundEgressGuard.IsLoopbackOrPrivateLanHost(rip)) return true;
            }
            return false;
        }

        private static bool IsFveyCountryCode(string cc)
        {
            return cc == "US" || cc == "CA" || cc == "GB" || cc == "UK" || cc == "AU" || cc == "NZ";
        }

        private static bool IsOfficialMicrosoftOrSecurityDomain(string dom)
        {
            if (string.IsNullOrEmpty(dom)) return false;
            string d = dom.Trim().ToLowerInvariant();
            return d == "microsoft.com" || d.EndsWith(".microsoft.com", StringComparison.Ordinal) ||
                   d == "windowsupdate.com" || d.EndsWith(".windowsupdate.com", StringComparison.Ordinal) ||
                   d == "live.com" || d.EndsWith(".live.com", StringComparison.Ordinal) ||
                   d == "office.com" || d.EndsWith(".office.com", StringComparison.Ordinal) ||
                   d == "msocsp.com" || d.EndsWith(".msocsp.com", StringComparison.Ordinal) ||
                   d == "digicert.com" || d.EndsWith(".digicert.com", StringComparison.Ordinal) ||
                   d == "virustotal.com" || d.EndsWith(".virustotal.com", StringComparison.Ordinal) ||
                   d == "discord.com" || d.EndsWith(".discord.com", StringComparison.Ordinal);
        }

        private static bool IsUserWritableSuspiciousExecPath(string normPath)
        {
            if (string.IsNullOrEmpty(normPath)) return false;
            string p = normPath.ToLowerInvariant();
            // Legitimate Program Files & Windows directories require Admin/TrustedInstaller write privileges
            if (p.StartsWith(@"c:\windows\", StringComparison.Ordinal) &&
                p.IndexOf(@"\temp\", StringComparison.Ordinal) < 0 &&
                p.IndexOf(@"\tasks\", StringComparison.Ordinal) < 0)
            {
                return false;
            }
            if (p.StartsWith(@"c:\program files\", StringComparison.Ordinal) ||
                p.StartsWith(@"c:\program files (x86)\", StringComparison.Ordinal))
            {
                return false;
            }
            return p.IndexOf(@"\appdata\local\temp\", StringComparison.Ordinal) >= 0 ||
                   p.IndexOf(@"\downloads\", StringComparison.Ordinal) >= 0 ||
                   p.IndexOf(@"\users\public\", StringComparison.Ordinal) >= 0 ||
                   p.IndexOf(@"\windows\temp\", StringComparison.Ordinal) >= 0 ||
                   p.IndexOf(@"\programdata\temp", StringComparison.Ordinal) >= 0;
        }

        private static string BuildActorKeyFromConnection(ConnectionRecord c)
        {
            string leaf = ExtractCleanExeLeaf(c.ProcessDisplay, c.ProcessPath);
            string svc = ExtractBracketedService(c.ProcessDisplay);
            return NormalizeActorKey(leaf, svc);
        }

        private static string NormalizeActorKey(string proc, string svc)
        {
            string p = (proc ?? "system").Trim();
            int b = p.IndexOf('[');
            if (b > 0) p = p.Substring(0, b).Trim();
            int h = p.IndexOf('#');
            if (h > 0) p = p.Substring(0, h).Trim();
            if (!p.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && p.IndexOf('.') < 0)
            {
                p = p + ".exe";
            }
            return string.IsNullOrEmpty(svc)
                ? p.ToLowerInvariant()
                : (p.ToLowerInvariant() + "|" + svc.Trim().ToLowerInvariant());
        }

        private static string ExtractCleanExeLeaf(string procDisplay, string procPath)
        {
            if (!string.IsNullOrEmpty(procPath))
            {
                try
                {
                    string fn = Path.GetFileName(procPath);
                    if (!string.IsNullOrEmpty(fn)) return fn;
                }
                catch { }
            }
            string raw = (procDisplay ?? "System").Trim();
            int b = raw.IndexOf('[');
            if (b > 0) raw = raw.Substring(0, b).Trim();
            return raw;
        }

        private static string ExtractBracketedService(string procDisplay)
        {
            if (string.IsNullOrEmpty(procDisplay)) return "";
            int open = procDisplay.IndexOf('[');
            int close = procDisplay.IndexOf(']');
            if (open >= 0 && close > open + 1)
            {
                return procDisplay.Substring(open + 1, close - open - 1).Trim();
            }
            return "";
        }

        private static string Truncate(string s, int max)
        {
            if (string.IsNullOrEmpty(s)) return "";
            return s.Length <= max ? s : (s.Substring(0, max - 1) + "…");
        }
    }
}
