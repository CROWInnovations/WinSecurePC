using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Media;
using Microsoft.Win32;
using WinSecurePC.Core;

namespace WinSecurePC.Widget
{
    public sealed class ForensicContextTarget
    {
        public string HeaderTitle { get; set; }
        public string HeaderSubtitle { get; set; }
        public int Pid { get; set; }
        public string ProcessOrServiceName { get; set; }
        public string ExecutablePath { get; set; }
        public string Domain { get; set; }
        public string RemoteIp { get; set; }
        public int RemotePort { get; set; }
        public string CountryCode { get; set; }
        public string FilterToken { get; set; }
        public string CurrentSurface { get; set; }
        public Window ModalOwnerWindow { get; set; }
    }

    public interface IForensicContextHost
    {
        int GetActiveLicenseTierLevelForContextMenu();
        bool IsPermissionAllowedForContextMenu(string permissionId);
        bool IsLlmActiveForContextMenu();
        TelemetrySnapshot GetLatestSnapshotForContextMenu();
        void PivotToNetworkTrafficForensics(int pid, string processOrService, string executablePath, string filterFallback, Window sourceWindow);
        void PivotToLocalSystemForensics(int pid, string processOrService, string remoteIp, Window sourceWindow);
        void PivotToDataTrackerForensics(string filterToken, string interfaceNameOptional, Window sourceWindow);
        void PivotToForensicHeatmap(int modeIndex, string filterToken, string label, string countryIsoOptional, Window sourceWindow);
        void RunOpenSslCertificateCheck(string domain, string remoteIp, int remotePort, string processName, Window modalOwner);
        void RunDomainInfrastructureCheck(string domain, string remoteIp, string countryCode, Window modalOwner);
        void RunVirusTotalBinaryCheck(string resolvedFilePath, string displayTarget, Window modalOwner);
        void RunCompleteLlmForensicAnalysis(int pid, string processOrService, string remoteIp, string domain, string binaryPath, Window sourceWindow);
    }

    public static class ForensicContextMenuBuilder
    {
        private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, int dwProcessId);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool QueryFullProcessImageNameW(IntPtr hProcess, int dwFlags, StringBuilder lpExeName, ref int lpdwSize);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr hObject);

        private static readonly ConcurrentDictionary<string, string> ServiceDllCache =
            new ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        private static IForensicContextHost _activeHost;

        public static void RegisterHost(IForensicContextHost host)
        {
            if (host != null) _activeHost = host;
        }

        public static IForensicContextHost ResolveHost(DependencyObject source)
        {
            if (source != null)
            {
                Window w = Window.GetWindow(source);
                IForensicContextHost asHost = w as IForensicContextHost;
                if (asHost != null) return asHost;
            }
            return _activeHost;
        }

        public static bool IsInteractiveButtonOrColumnHeader(DependencyObject source)
        {
            DependencyObject cur = source;
            while (cur != null)
            {
                if (cur is ButtonBase || cur is DataGridColumnHeader || cur is Thumb || cur is ScrollBar)
                {
                    return true;
                }
                cur = VisualTreeHelper.GetParent(cur);
            }
            return false;
        }

        public static ContextMenu CreateUniversalMenu(
            DependencyObject placementVisual,
            ForensicContextTarget target,
            Action<ContextMenu> appendContextSpecificItems)
        {
            ContextMenu cm = WidgetTheme.MakeBlueTeamContextMenu();
            PopulateUniversalMenu(cm, placementVisual, target, appendContextSpecificItems);
            return cm;
        }

        public static void PopulateUniversalMenu(
            ContextMenu cm,
            DependencyObject placementVisual,
            ForensicContextTarget target,
            Action<ContextMenu> appendContextSpecificItems)
        {
            if (cm == null) return;
            cm.Items.Clear();
            if (target == null) target = new ForensicContextTarget();

            IForensicContextHost host = ResolveHost(placementVisual);
            Window sourceWin = target.ModalOwnerWindow;
            if (sourceWin == null && placementVisual != null)
            {
                try { sourceWin = Window.GetWindow(placementVisual); } catch { }
            }

            TelemetrySnapshot snap = host != null ? host.GetLatestSnapshotForContextMenu() : null;
            int activeTier = host != null ? host.GetActiveLicenseTierLevelForContextMenu() : 0;
            bool canForensicsNet = (activeTier == 0 || activeTier >= 2) && (host == null || host.IsPermissionAllowedForContextMenu(PermissionCatalog.PageForensicsNetwork));
            bool canForensicsLocal = (activeTier == 0 || activeTier >= 2) && (host == null || host.IsPermissionAllowedForContextMenu(PermissionCatalog.PageForensicsLocal));
            bool canForensicsTracker = (activeTier == 0 || activeTier >= 2) && (host == null || host.IsPermissionAllowedForContextMenu(PermissionCatalog.PageForensicsTracker));
            bool canForensicsHeatmaps = (activeTier == 0 || activeTier >= 2) && (host == null || host.IsPermissionAllowedForContextMenu(PermissionCatalog.PageForensicsHeatmaps));
            bool allowProForensics = canForensicsNet || canForensicsLocal || canForensicsTracker || canForensicsHeatmaps;
            bool allowEnterpriseAi = (activeTier == 0 || activeTier >= 3) && (host == null || host.IsPermissionAllowedForContextMenu(PermissionCatalog.LlmViewAndUse));

            string cleanDom = CleanDomainToken(target.Domain);
            string cleanIp;
            int parsedPort;
            ExtractCleanIpAndPort(target.RemoteIp, target.RemotePort, out cleanIp, out parsedPort);

            string procName = (target.ProcessOrServiceName ?? "").Trim();
            if (procName == "—") procName = "";

            string bestFilter = (target.FilterToken ?? "").Trim();
            if (string.IsNullOrEmpty(bestFilter))
            {
                if (!string.IsNullOrEmpty(cleanDom)) bestFilter = cleanDom;
                else if (!string.IsNullOrEmpty(procName)) bestFilter = StripPidSuffixFromActor(procName);
                else if (!string.IsNullOrEmpty(cleanIp)) bestFilter = cleanIp;
                else if (!string.IsNullOrEmpty(target.CountryCode) && target.CountryCode != "--") bestFilter = target.CountryCode;
            }

            string hdrTitle = !string.IsNullOrWhiteSpace(target.HeaderTitle)
                ? target.HeaderTitle
                : BuildDefaultHeaderTitle(procName, target.Pid, cleanDom, cleanIp, target.CountryCode);
            string hdrSub = !string.IsNullOrWhiteSpace(target.HeaderSubtitle)
                ? target.HeaderSubtitle
                : (allowProForensics ? "FORENSIC ANALYSIS & VERIFICATION SUITE" : "SECURITY VERIFICATION & FIREWALL CONTROLS");

            cm.Items.Add(WidgetTheme.MakeBlueTeamMenuHeader(hdrTitle, hdrSub));

            int capPid = target.Pid;
            string capProc = procName;
            string capExe = target.ExecutablePath ?? "";
            string capFilter = bestFilter;
            string capCc = (target.CountryCode ?? "").Trim();
            Window capWin = sourceWin;

            if (allowProForensics)
            {
                cm.Items.Add(WidgetTheme.MakeBlueTeamSectionLabel("FORENSIC ANALYSIS"));

                string procTag = !string.IsNullOrEmpty(procName)
                    ? (" (" + TruncateShort(procName, 26) + (target.Pid > 0 && procName.IndexOf(target.Pid.ToString(), StringComparison.Ordinal) < 0 ? (" · PID " + target.Pid) : "") + ")")
                    : (!string.IsNullOrEmpty(cleanDom) ? (" (" + TruncateShort(cleanDom, 26) + ")")
                    : (!string.IsNullOrEmpty(cleanIp) ? (" (" + TruncateShort(cleanIp, 24) + ")") : ""));

                // 1. Network Traffic & Process Lineage Analysis
                if (canForensicsNet)
                {
                    cm.Items.Add(WidgetTheme.MakeBlueTeamMenuItem(
                        "❖ Network Traffic & Process Lineage" + procTag,
                        SurfaceThemePalette.Resolve("sub.forensics.network").AccentForeground,
                        host != null,
                        delegate
                        {
                            if (host != null)
                            {
                                host.PivotToNetworkTrafficForensics(capPid, capProc, capExe, capFilter, capWin);
                            }
                        }));
                }

                // 2. Local System & Access Topology Analysis
                if (canForensicsLocal)
                {
                    cm.Items.Add(WidgetTheme.MakeBlueTeamMenuItem(
                        "🛡 Local System & Access Topology",
                        SurfaceThemePalette.Resolve("sub.forensics.local").AccentForeground,
                        host != null,
                        delegate
                        {
                            if (host != null)
                            {
                                host.PivotToLocalSystemForensics(capPid, capProc, cleanIp, capWin);
                            }
                        }));
                }

                // 3. Data Tracker (Throughput & Socket History)
                if (canForensicsTracker)
                {
                    cm.Items.Add(WidgetTheme.MakeBlueTeamMenuItem(
                        "⇅ Data Tracker (Throughput & History)" + (!string.IsNullOrEmpty(capFilter) ? (" · " + TruncateShort(capFilter, 20)) : ""),
                        SurfaceThemePalette.Resolve("sub.forensics.tracker").AccentForeground,
                        host != null,
                        delegate
                        {
                            if (host != null)
                            {
                                host.PivotToDataTrackerForensics(capFilter, null, capWin);
                            }
                        }));
                }

                // 4. Forensic Heatmaps Sub-Menu (All 4 Heatmap Modes)
                if (canForensicsHeatmaps)
                {
                    MenuItem hmSub = WidgetTheme.MakeBlueTeamSubMenu(
                        "🌍 Forensic Heatmaps (4 Views)",
                        SurfaceThemePalette.Resolve("sub.forensics.heatmaps").AccentForeground);
                    hmSub.Items.Add(WidgetTheme.MakeBlueTeamMenuItem(
                        "🌍 World Country & City Callouts Map",
                        SurfaceThemePalette.Resolve("sub.heatmap.world").AccentForeground,
                        host != null,
                        delegate
                        {
                            if (host != null) host.PivotToForensicHeatmap(0, capFilter, hdrTitle, capCc, capWin);
                        }));
                    hmSub.Items.Add(WidgetTheme.MakeBlueTeamMenuItem(
                        "📅 Calendar & 24-Hour Usage Breakdown",
                        SurfaceThemePalette.Resolve("sub.heatmap.calendar").AccentForeground,
                        host != null,
                        delegate
                        {
                            if (host != null) host.PivotToForensicHeatmap(1, capFilter, hdrTitle, capCc, capWin);
                        }));
                    hmSub.Items.Add(WidgetTheme.MakeBlueTeamMenuItem(
                        "⚙ Services & Processes Usage Heatmap",
                        SurfaceThemePalette.Resolve("sub.heatmap.actors").AccentForeground,
                        host != null,
                        delegate
                        {
                            if (host != null) host.PivotToForensicHeatmap(2, capFilter, hdrTitle, capCc, capWin);
                        }));
                    hmSub.Items.Add(WidgetTheme.MakeBlueTeamMenuItem(
                        "🛡 Blue-Team 8-Vector Exposure Matrix",
                        SurfaceThemePalette.Resolve("sub.heatmap.matrix").AccentForeground,
                        host != null,
                        delegate
                        {
                            if (host != null) host.PivotToForensicHeatmap(3, capFilter, hdrTitle, capCc, capWin);
                        }));
                    cm.Items.Add(hmSub);
                }

                cm.Items.Add(WidgetTheme.MakeBlueTeamMenuSeparator());
            }

            // Section 2: Deep Verification & AI Triage (OpenSSL, VirusTotal, Active LLM Complete Analysis)
            cm.Items.Add(WidgetTheme.MakeBlueTeamSectionLabel("VERIFICATION & DEEP TRIAGE"));

            string tlsDom;
            string tlsIp;
            int tlsPort;
            bool canRunOpenSsl = TryResolveTlsTarget(cleanDom, cleanIp, parsedPort, capPid, capProc, snap, out tlsDom, out tlsIp, out tlsPort);
            string tlsLabelTarget = !string.IsNullOrEmpty(tlsDom) ? TruncateShort(tlsDom, 26) : (!string.IsNullOrEmpty(tlsIp) ? (tlsIp + ":" + tlsPort) : "No TLS Endpoint");

            bool canRunInfra = !string.IsNullOrEmpty(cleanDom) || !string.IsNullOrEmpty(cleanIp) || canRunOpenSsl;
            string infraDom = !string.IsNullOrEmpty(cleanDom) ? cleanDom : tlsDom;
            string infraIp = !string.IsNullOrEmpty(cleanIp) ? cleanIp : tlsIp;
            string infraLbl = !string.IsNullOrEmpty(infraDom) ? TruncateShort(infraDom, 26) : (!string.IsNullOrEmpty(infraIp) ? infraIp : "No Domain/IP");

            cm.Items.Add(WidgetTheme.MakeBlueTeamMenuItem(
                canRunInfra
                    ? ("🌐 3-Layer Domain, DNS (NS) & Hosting Infra (" + infraLbl + ")")
                    : "🌐 3-Layer Domain, DNS & Hosting Infra (No Remote Domain/IP)",
                WidgetTheme.BrushEmerald,
                host != null && canRunInfra,
                delegate
                {
                    if (host != null && canRunInfra)
                    {
                        host.RunDomainInfrastructureCheck(infraDom, infraIp, "", capWin);
                    }
                }));

            bool allowOpenSslPerm = host == null || host.IsPermissionAllowedForContextMenu(PermissionCatalog.CertVerifyOpenSsl);
            if (allowOpenSslPerm)
            {
                cm.Items.Add(WidgetTheme.MakeBlueTeamMenuItem(
                    canRunOpenSsl
                        ? ("🔒 OpenSSL TLS X.509 Certificate Check (" + tlsLabelTarget + ")")
                        : "🔒 OpenSSL TLS Certificate Check (No Remote Domain/IP)",
                    WidgetTheme.BrushCyan,
                    host != null && canRunOpenSsl,
                    delegate
                    {
                        if (host != null && canRunOpenSsl)
                        {
                            host.RunOpenSslCertificateCheck(tlsDom, tlsIp, tlsPort, capProc, capWin);
                        }
                    }));
            }

            string resolvedBin = ResolveExecutablePathFast(capPid, capProc, capExe, snap);
            bool hasFastBin = !string.IsNullOrEmpty(resolvedBin) && File.Exists(resolvedBin);
            string fallbackBinToken = !hasFastBin ? ExtractValidBinaryTokenCandidate(capProc) : "";
            bool canRunVt = hasFastBin || capPid > 4 || !string.IsNullOrEmpty(fallbackBinToken);
            string binShort = hasFastBin
                ? Path.GetFileName(resolvedBin)
                : (!string.IsNullOrEmpty(fallbackBinToken)
                    ? fallbackBinToken
                    : (capPid > 4 ? ("PID " + capPid) : ""));

            cm.Items.Add(WidgetTheme.MakeBlueTeamMenuItem(
                canRunVt
                    ? ("🧪 Send Binary to VirusTotal (" + TruncateShort(binShort, 26) + ")")
                    : "🧪 Send Binary to VirusTotal (No Local Binary on Item)",
                WidgetTheme.BrushCrimsonBright,
                host != null && canRunVt,
                delegate
                {
                    if (host != null && canRunVt)
                    {
                        string onClickBin = hasFastBin
                            ? resolvedBin
                            : ResolveExecutablePathOnDemand(capPid, capProc, capExe, host.GetLatestSnapshotForContextMenu());
                        host.RunVirusTotalBinaryCheck(onClickBin, !string.IsNullOrEmpty(onClickBin) ? Path.GetFileName(onClickBin) : binShort, capWin);
                    }
                }));

            if (allowEnterpriseAi && host != null && host.IsLlmActiveForContextMenu())
            {
                string llmIp = !string.IsNullOrEmpty(cleanIp) ? cleanIp : tlsIp;
                string llmDom = !string.IsNullOrEmpty(cleanDom) ? cleanDom : tlsDom;
                cm.Items.Add(WidgetTheme.MakeBlueTeamMenuItem(
                    "🤖 Complete LLM Multi-Agent Analysis & Discovery Map",
                    WidgetTheme.BrushEmerald,
                    true,
                    delegate
                    {
                        string onClickBin = hasFastBin
                            ? resolvedBin
                            : ResolveExecutablePathOnDemand(capPid, capProc, capExe, host.GetLatestSnapshotForContextMenu());
                        host.RunCompleteLlmForensicAnalysis(capPid, !string.IsNullOrEmpty(capProc) ? capProc : capFilter, llmIp, llmDom, onClickBin, capWin);
                    }));
            }

            // Section 3: Page/Map Specific Controls (Block/Allow, Collapse/Expand, Copy, Ignore, etc.)
            if (appendContextSpecificItems != null)
            {
                int countBefore = cm.Items.Count;
                MenuItem sep = WidgetTheme.MakeBlueTeamMenuSeparator();
                cm.Items.Add(sep);
                appendContextSpecificItems(cm);
                if (cm.Items.Count == countBefore + 1)
                {
                    cm.Items.RemoveAt(cm.Items.Count - 1);
                }
            }

            WidgetTheme.FinalizeContextMenuSectionShading(cm);
        }

        public static string CleanDomainToken(string rawDomain)
        {
            if (string.IsNullOrWhiteSpace(rawDomain)) return "";
            string s = rawDomain.Trim();
            if (s == "—" || s == "-" || string.Equals(s, "local-lan.internal", StringComparison.OrdinalIgnoreCase))
                return "";

            // Strip leading "[Account] " prefix if present on browser strings
            if (s.StartsWith("[", StringComparison.Ordinal))
            {
                int rb = s.IndexOf(']');
                if (rb > 0 && rb + 1 < s.Length)
                {
                    s = s.Substring(rb + 1).Trim();
                }
            }

            // Strip scheme & path if a full URL was passed
            int schemeIdx = s.IndexOf("://", StringComparison.Ordinal);
            if (schemeIdx >= 0) s = s.Substring(schemeIdx + 3);
            int slash = s.IndexOf('/');
            if (slash >= 0) s = s.Substring(0, slash);
            int qm = s.IndexOf('?');
            if (qm >= 0) s = s.Substring(0, qm);

            // Strip trailing annotation like " (US)" or " [CN]"
            int sp = s.IndexOf(' ');
            if (sp > 0) s = s.Substring(0, sp).Trim();

            // Strip :port if host:port
            int colon = s.LastIndexOf(':');
            if (colon > 0 && s.IndexOf(':') == colon)
            {
                s = s.Substring(0, colon);
            }
            s = s.Trim().TrimEnd('.');
            if (s.StartsWith("*.", StringComparison.Ordinal)) s = s.Substring(2);
            if (s.StartsWith(".", StringComparison.Ordinal)) s = s.TrimStart('.');

            IPAddress ipTest;
            if (IPAddress.TryParse(s, out ipTest)) return "";
            if (s.IndexOf('.') <= 0 || s.IndexOf('…') >= 0) return "";
            return s;
        }

        public static void ExtractCleanIpAndPort(string rawIpOrEndpoint, int explicitPort, out string cleanIp, out int port)
        {
            cleanIp = "";
            port = explicitPort > 0 && explicitPort <= 65535 ? explicitPort : 0;
            if (string.IsNullOrWhiteSpace(rawIpOrEndpoint)) return;

            string s = rawIpOrEndpoint.Trim();
            if (s == "—" || s == "-") return;
            int sp = s.IndexOf(' ');
            if (sp > 0) s = s.Substring(0, sp).Trim();

            // Strip CIDR /24 or range - if present
            int slash = s.IndexOf('/');
            if (slash > 0) s = s.Substring(0, slash).Trim();
            int dash = s.IndexOf('-');
            if (dash > 0 && s.IndexOf(':') < 0) s = s.Substring(0, dash).Trim();

            if (s.StartsWith("[", StringComparison.Ordinal))
            {
                int rb = s.IndexOf(']');
                if (rb > 1)
                {
                    string v6 = s.Substring(1, rb - 1);
                    if (rb + 2 < s.Length && s[rb + 1] == ':')
                    {
                        int p6;
                        if (port == 0 && int.TryParse(s.Substring(rb + 2), out p6) && p6 >= 1 && p6 <= 65535)
                            port = p6;
                    }
                    s = v6;
                }
            }
            else
            {
                int colon = s.LastIndexOf(':');
                if (colon > 0 && s.IndexOf(':') == colon)
                {
                    int p4;
                    if (int.TryParse(s.Substring(colon + 1), out p4) && p4 >= 1 && p4 <= 65535)
                    {
                        if (port == 0) port = p4;
                        s = s.Substring(0, colon);
                    }
                }
            }

            IPAddress parsed;
            if (IPAddress.TryParse(s, out parsed))
            {
                if (IPAddress.IsLoopback(parsed) || s == "0.0.0.0" || s == "::")
                    return;
                cleanIp = parsed.ToString();
            }
        }

        private static bool TryResolveTlsTarget(
            string domain,
            string ip,
            int port,
            int pid,
            string procName,
            TelemetrySnapshot snap,
            out string resolvedDomain,
            out string resolvedIp,
            out int resolvedPort)
        {
            resolvedDomain = domain ?? "";
            resolvedIp = ip ?? "";
            resolvedPort = NormalizeTlsPort(port);

            if (!string.IsNullOrEmpty(resolvedDomain) || !string.IsNullOrEmpty(resolvedIp))
            {
                // If we only have a domain and no IP, check snapshot for a matching resolved IP, else pass domain as host & target
                if (string.IsNullOrEmpty(resolvedIp) && !string.IsNullOrEmpty(resolvedDomain) && snap != null)
                {
                    TryFindIpForDomainInSnapshot(snap, resolvedDomain, out resolvedIp, ref resolvedPort);
                }
                if (string.IsNullOrEmpty(resolvedIp) && !string.IsNullOrEmpty(resolvedDomain))
                {
                    resolvedIp = resolvedDomain;
                }
                return true;
            }

            // If right-clicked on a Process/Service row (e.g. Services & Processes Heatmap), check if that process has an active remote endpoint in Snapshot!
            if (snap != null && (pid > 0 || !string.IsNullOrEmpty(procName)))
            {
                string actorBase = StripPidSuffixFromActor(procName);
                if (snap.ActiveConnections != null)
                {
                    for (int i = 0; i < snap.ActiveConnections.Count; i++)
                    {
                        ConnectionRecord c = snap.ActiveConnections[i];
                        if (c == null) continue;
                        bool match = (pid > 0 && c.ProcessId == pid) ||
                                     (!string.IsNullOrEmpty(actorBase) && ActorMatchesExactExecutableOrService(c.ProcessDisplay, actorBase));
                        if (!match) continue;
                        string candDom = CleanDomainToken(c.Domain);
                        string candIp;
                        int candPort;
                        ExtractCleanIpAndPort(c.RemoteIp, c.RemotePort, out candIp, out candPort);
                        if (!string.IsNullOrEmpty(candDom) || !string.IsNullOrEmpty(candIp))
                        {
                            resolvedDomain = candDom;
                            resolvedIp = !string.IsNullOrEmpty(candIp) ? candIp : candDom;
                            resolvedPort = NormalizeTlsPort(candPort);
                            return true;
                        }
                    }
                }
            }

            return false;
        }

        public static bool DomainMatchesExactOrSubdomain(string candidateRaw, string targetDomainRaw)
        {
            string cand = CleanDomainToken(candidateRaw);
            string target = CleanDomainToken(targetDomainRaw);
            if (string.IsNullOrEmpty(cand) || string.IsNullOrEmpty(target)) return false;
            if (string.Equals(cand, target, StringComparison.OrdinalIgnoreCase)) return true;
            if (cand.Length > target.Length &&
                cand.EndsWith("." + target, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
            return false;
        }

        public static bool ActorMatchesExactExecutableOrService(string candidateDisplay, string targetActor)
        {
            string candClean = StripPidSuffixFromActor(candidateDisplay);
            string targClean = StripPidSuffixFromActor(targetActor);
            if (string.IsNullOrEmpty(candClean) || string.IsNullOrEmpty(targClean)) return false;
            if (string.Equals(candClean, targClean, StringComparison.OrdinalIgnoreCase)) return true;

            string candExe = ExtractExeToken(candClean);
            string targExe = ExtractExeToken(targClean);
            if (!string.IsNullOrEmpty(candExe) && !string.IsNullOrEmpty(targExe))
            {
                string candNoExt = candExe.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? candExe.Substring(0, candExe.Length - 4) : candExe;
                string targNoExt = targExe.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? targExe.Substring(0, targExe.Length - 4) : targExe;
                if (string.Equals(candNoExt, targNoExt, StringComparison.OrdinalIgnoreCase) &&
                    !string.Equals(candNoExt, "svchost", StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }

            string candSvc = ExtractBracketedServiceToken(candClean);
            string targSvc = ExtractBracketedServiceToken(targClean);
            if (!string.IsNullOrEmpty(candSvc) && !string.IsNullOrEmpty(targSvc))
            {
                return string.Equals(candSvc, targSvc, StringComparison.OrdinalIgnoreCase);
            }
            if (!string.IsNullOrEmpty(candSvc) && string.Equals(candSvc, targClean, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
            if (!string.IsNullOrEmpty(targSvc) && string.Equals(candClean, targSvc, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
            return false;
        }

        private static string ExtractBracketedServiceToken(string display)
        {
            if (string.IsNullOrEmpty(display)) return "";
            int lb = display.IndexOf('[');
            int rb = lb >= 0 ? display.IndexOf(']', lb + 1) : -1;
            if (lb >= 0 && rb > lb + 1)
            {
                string inside = display.Substring(lb + 1, rb - lb - 1).Trim();
                int comma = inside.IndexOf(',');
                return (comma > 0 ? inside.Substring(0, comma) : inside).Trim();
            }
            return "";
        }

        private static void TryFindIpForDomainInSnapshot(TelemetrySnapshot snap, string domain, out string ip, ref int port)
        {
            ip = "";
            if (snap == null || string.IsNullOrEmpty(domain)) return;
            if (snap.ActiveConnections != null)
            {
                for (int i = 0; i < snap.ActiveConnections.Count; i++)
                {
                    ConnectionRecord c = snap.ActiveConnections[i];
                    string cip;
                    int cp;
                    if (c != null && !string.IsNullOrEmpty(c.Domain) &&
                        DomainMatchesExactOrSubdomain(c.Domain, domain))
                    {
                        ExtractCleanIpAndPort(c.RemoteIp, c.RemotePort, out cip, out cp);
                        if (!string.IsNullOrEmpty(cip))
                        {
                            ip = cip;
                            if (cp > 0) port = NormalizeTlsPort(cp);
                            return;
                        }
                    }
                }
            }
            if (snap.RecentBlockedEvents != null)
            {
                for (int i = 0; i < snap.RecentBlockedEvents.Count; i++)
                {
                    FirewallEventRecord b = snap.RecentBlockedEvents[i];
                    string bip;
                    int bp;
                    if (b != null && !string.IsNullOrEmpty(b.Domain) &&
                        DomainMatchesExactOrSubdomain(b.Domain, domain))
                    {
                        ExtractCleanIpAndPort(b.RemoteIp, b.RemotePort, out bip, out bp);
                        if (!string.IsNullOrEmpty(bip))
                        {
                            ip = bip;
                            if (bp > 0) port = NormalizeTlsPort(bp);
                            return;
                        }
                    }
                }
            }
        }

        private static int NormalizeTlsPort(int port)
        {
            if (port == 443 || port == 8443 || port == 9443 || port == 465 || port == 993 || port == 995 || port == 636 || port == 853)
            {
                return port;
            }
            return 443;
        }

        /// <summary>
        /// O(1) non-blocking binary path resolver safe for synchronous WPF right-click menu construction.
        /// Never calls Process.GetProcessesByName(...).MainModule on the UI thread!
        /// </summary>
        public static string ResolveExecutablePathFast(int pid, string processOrServiceDisplay, string explicitPath, TelemetrySnapshot snap)
        {
            // 1. Validate explicit path if provided (rejecting raw physical disk sectors / UNC shares)
            string cand = NormalizeLocalFileCandidate(explicitPath);
            if (!string.IsNullOrEmpty(cand) && File.Exists(cand))
            {
                string unmasked = TryResolveHostedServiceDll(processOrServiceDisplay);
                if (!string.IsNullOrEmpty(unmasked) && File.Exists(unmasked) &&
                    Path.GetFileName(cand).Equals("svchost.exe", StringComparison.OrdinalIgnoreCase))
                {
                    return unmasked;
                }
                return cand;
            }

            // 2. Check cached hosted Windows Service DLL or ImagePath when label contains a service name
            string svcBin = TryResolveHostedServiceDll(processOrServiceDisplay);
            if (!string.IsNullOrEmpty(svcBin) && File.Exists(svcBin))
            {
                return svcBin;
            }

            // 3. Search live TelemetrySnapshot by exact PID or exact Actor match
            string cleanActor = StripPidSuffixFromActor(processOrServiceDisplay);
            if (snap != null)
            {
                if (snap.ActiveConnections != null)
                {
                    for (int i = 0; i < snap.ActiveConnections.Count; i++)
                    {
                        ConnectionRecord c = snap.ActiveConnections[i];
                        if (c == null || string.IsNullOrEmpty(c.ProcessPath)) continue;
                        if ((pid > 4 && c.ProcessId == pid) ||
                            (!string.IsNullOrEmpty(cleanActor) && ActorMatchesExactExecutableOrService(c.ProcessDisplay, cleanActor)))
                        {
                            string sp = NormalizeLocalFileCandidate(c.ProcessPath);
                            if (!string.IsNullOrEmpty(sp) && File.Exists(sp)) return sp;
                        }
                    }
                }
                if (snap.RecentBlockedEvents != null)
                {
                    for (int i = 0; i < snap.RecentBlockedEvents.Count; i++)
                    {
                        FirewallEventRecord b = snap.RecentBlockedEvents[i];
                        if (b == null || string.IsNullOrEmpty(b.ProcessPath)) continue;
                        if ((pid > 4 && b.ProcessId == pid) ||
                            (!string.IsNullOrEmpty(cleanActor) && ActorMatchesExactExecutableOrService(b.ProcessDisplay, cleanActor)))
                        {
                            string bp = NormalizeLocalFileCandidate(b.ProcessPath);
                            if (!string.IsNullOrEmpty(bp) && File.Exists(bp)) return bp;
                        }
                    }
                }
            }

            // 4. Safe canonical System32 / drivers File.Exists check when cleanActor is a simple binary name
            string exeToken = ExtractValidBinaryTokenCandidate(cleanActor);
            if (!string.IsNullOrEmpty(exeToken))
            {
                string baseNoExt = Path.GetFileNameWithoutExtension(exeToken);
                string sysDir = Environment.SystemDirectory;
                string candExe = exeToken.IndexOf('.') > 0 ? exeToken : (exeToken + ".exe");
                string sysPath = Path.Combine(sysDir, candExe);
                if (File.Exists(sysPath)) return sysPath;
                string drvPath = Path.Combine(Path.Combine(sysDir, "drivers"), exeToken.EndsWith(".sys", StringComparison.OrdinalIgnoreCase) ? exeToken : (baseNoExt + ".sys"));
                if (File.Exists(drvPath)) return drvPath;
            }

            return "";
        }

        /// <summary>
        /// Full on-demand resolver invoked only when an analyst clicks Send Binary to VirusTotal or Complete LLM Analysis.
        /// Uses Win32 QueryFullProcessImageNameW (PROCESS_QUERY_LIMITED_INFORMATION) so elevated processes resolve without Access Denied storms.
        /// </summary>
        public static string ResolveExecutablePathOnDemand(int pid, string processOrServiceDisplay, string explicitPath, TelemetrySnapshot snap)
        {
            string fast = ResolveExecutablePathFast(pid, processOrServiceDisplay, explicitPath, snap);
            if (!string.IsNullOrEmpty(fast)) return fast;

            if (pid > 4)
            {
                string byPid = TryQueryLimitedProcessImagePath(pid);
                if (!string.IsNullOrEmpty(byPid)) return byPid;
            }

            string cleanActor = StripPidSuffixFromActor(processOrServiceDisplay);
            string exeToken = ExtractValidBinaryTokenCandidate(cleanActor);
            if (!string.IsNullOrEmpty(exeToken))
            {
                string baseNoExt = exeToken.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
                    ? exeToken.Substring(0, exeToken.Length - 4)
                    : Path.GetFileNameWithoutExtension(exeToken);
                if (!string.IsNullOrEmpty(baseNoExt))
                {
                    try
                    {
                        Process[] byName = Process.GetProcessesByName(baseNoExt);
                        try
                        {
                            for (int i = 0; i < byName.Length; i++)
                            {
                                string np = TryQueryLimitedProcessImagePath(byName[i].Id);
                                if (!string.IsNullOrEmpty(np)) return np;
                            }
                        }
                        finally
                        {
                            for (int j = 0; j < byName.Length; j++) { try { byName[j].Dispose(); } catch { } }
                        }
                    }
                    catch { }
                }
            }
            return "";
        }

        public static string ResolveExecutablePath(int pid, string processOrServiceDisplay, string explicitPath, TelemetrySnapshot snap)
        {
            return ResolveExecutablePathOnDemand(pid, processOrServiceDisplay, explicitPath, snap);
        }

        private static string TryQueryLimitedProcessImagePath(int pid)
        {
            if (pid <= 4) return "";
            IntPtr hProc = IntPtr.Zero;
            try
            {
                hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
                if (hProc == IntPtr.Zero) return "";
                int cap = 1024;
                StringBuilder sb = new StringBuilder(cap);
                int len = cap;
                if (QueryFullProcessImageNameW(hProc, 0, sb, ref len) && len > 0)
                {
                    string norm = NormalizeLocalFileCandidate(sb.ToString(0, Math.Min(len, sb.Length)));
                    if (!string.IsNullOrEmpty(norm) && File.Exists(norm)) return norm;
                }
            }
            catch { }
            finally
            {
                if (hProc != IntPtr.Zero) { try { CloseHandle(hProc); } catch { } }
            }
            return "";
        }

        private static string ExtractValidBinaryTokenCandidate(string actorRaw)
        {
            string clean = StripPidSuffixFromActor(actorRaw);
            if (string.IsNullOrEmpty(clean)) return "";
            string tok = ExtractExeToken(clean);
            if (string.IsNullOrEmpty(tok) ||
                tok.IndexOf('\\') >= 0 ||
                tok.IndexOf('/') >= 0 ||
                tok.IndexOf("..", StringComparison.Ordinal) >= 0)
            {
                return "";
            }
            if (tok.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ||
                tok.EndsWith(".dll", StringComparison.OrdinalIgnoreCase) ||
                tok.EndsWith(".sys", StringComparison.OrdinalIgnoreCase) ||
                tok.EndsWith(".efi", StringComparison.OrdinalIgnoreCase))
            {
                return tok;
            }
            return "";
        }

        public static string NormalizeLocalFileCandidate(string rawPath)
        {
            if (string.IsNullOrWhiteSpace(rawPath)) return "";
            string p = rawPath.Trim().Trim('"');
            // Map hidden UEFI GLOBALROOT bootmgfw.efi reference to NTFS TrustedInstaller staging binary for safe user-mode hashing
            if (p.StartsWith(@"\\?\GLOBALROOT\", StringComparison.OrdinalIgnoreCase))
            {
                if (p.EndsWith("bootmgfw.efi", StringComparison.OrdinalIgnoreCase) ||
                    p.EndsWith("bootx64.efi", StringComparison.OrdinalIgnoreCase))
                {
                    string staged = @"C:\Windows\Boot\EFI\bootmgfw.efi";
                    return File.Exists(staged) ? staged : "";
                }
                return "";
            }
            // Reject raw physical drive sectors (\\.\PhysicalDrive0) and remote UNC shares (\\server\share)
            if (p.StartsWith(@"\\", StringComparison.Ordinal)) return "";
            int bracket = p.IndexOf(" [", StringComparison.Ordinal);
            if (bracket > 2 && !File.Exists(p))
            {
                p = p.Substring(0, bracket).Trim();
            }
            p = Environment.ExpandEnvironmentVariables(p);
            if (p.Length >= 3 && char.IsLetter(p[0]) && p[1] == ':' && (p[2] == '\\' || p[2] == '/'))
            {
                return File.Exists(p) ? p : "";
            }
            return "";
        }

        private static string TryResolveHostedServiceDll(string display)
        {
            if (string.IsNullOrWhiteSpace(display)) return "";
            string svcCand = "";
            int lb = display.IndexOf('[');
            int rb = lb >= 0 ? display.IndexOf(']', lb + 1) : -1;
            if (lb >= 0 && rb > lb + 1)
            {
                string inside = display.Substring(lb + 1, rb - lb - 1).Trim();
                if (!string.Equals(inside, "SVC", StringComparison.OrdinalIgnoreCase) &&
                    !string.Equals(inside, "PRC", StringComparison.OrdinalIgnoreCase) &&
                    !string.Equals(inside, "Running", StringComparison.OrdinalIgnoreCase))
                {
                    int comma = inside.IndexOf(',');
                    svcCand = (comma > 0 ? inside.Substring(0, comma) : inside).Trim();
                }
            }
            if (string.IsNullOrEmpty(svcCand) && display.StartsWith("[SVC]", StringComparison.OrdinalIgnoreCase))
            {
                string rest = display.Substring(5).Trim();
                int pr = rest.IndexOf('(');
                svcCand = (pr > 0 ? rest.Substring(0, pr) : rest).Trim();
            }
            if (string.IsNullOrEmpty(svcCand))
            {
                // Also accept direct service name if it exists in HKLM\SYSTEM\CurrentControlSet\Services\<svcCand>
                string trimmed = StripPidSuffixFromActor(display);
                if (trimmed.IndexOf('\\') < 0 && trimmed.IndexOf(' ') < 0 && !trimmed.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                {
                    svcCand = trimmed;
                }
            }
            if (string.IsNullOrEmpty(svcCand) || svcCand.IndexOf('\\') >= 0 || svcCand.IndexOf('/') >= 0) return "";

            string cached;
            if (ServiceDllCache.TryGetValue(svcCand, out cached))
            {
                return cached;
            }

            string resolved = "";
            try
            {
                using (RegistryKey parm = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + svcCand + @"\Parameters"))
                {
                    if (parm != null)
                    {
                        string dll = Convert.ToString(parm.GetValue("ServiceDll")) ?? "";
                        string normDll = NormalizeLocalFileCandidate(dll);
                        if (!string.IsNullOrEmpty(normDll) && File.Exists(normDll)) resolved = normDll;
                    }
                }
                if (string.IsNullOrEmpty(resolved))
                {
                    using (RegistryKey svcKey = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + svcCand))
                    {
                        if (svcKey != null)
                        {
                            string img = Convert.ToString(svcKey.GetValue("ImagePath")) ?? "";
                            img = Environment.ExpandEnvironmentVariables(img).Trim();
                            string exeOnly = ExtractLeadingExecutableFromCommandLine(img);
                            string normExe = NormalizeLocalFileCandidate(exeOnly);
                            if (!string.IsNullOrEmpty(normExe) && File.Exists(normExe)) resolved = normExe;
                        }
                    }
                }
            }
            catch { }

            if (ServiceDllCache.Count > 512) ServiceDllCache.Clear();
            ServiceDllCache[svcCand] = resolved;
            return resolved;
        }

        private static string ExtractLeadingExecutableFromCommandLine(string cmd)
        {
            if (string.IsNullOrWhiteSpace(cmd)) return "";
            string s = cmd.Trim();
            if (s.StartsWith("\"", StringComparison.Ordinal))
            {
                int q2 = s.IndexOf('"', 1);
                if (q2 > 1) return s.Substring(1, q2 - 1);
            }
            int exeIdx = s.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
            if (exeIdx > 0) return s.Substring(0, exeIdx + 4);
            int sysIdx = s.IndexOf(".sys", StringComparison.OrdinalIgnoreCase);
            if (sysIdx > 0) return s.Substring(0, sysIdx + 4);
            int sp = s.IndexOf(' ');
            return sp > 0 ? s.Substring(0, sp) : s;
        }

        public static string StripPidSuffixFromActor(string actor)
        {
            if (string.IsNullOrWhiteSpace(actor)) return "";
            string s = LlmActionSafetyGate.StripLlmDirectorPrefixes(actor.Trim());
            if (s.StartsWith("[SVC]", StringComparison.OrdinalIgnoreCase) || s.StartsWith("[PRC]", StringComparison.OrdinalIgnoreCase))
            {
                s = s.Substring(5).Trim();
            }
            int paren = s.LastIndexOf('(');
            if (paren > 0 && s.EndsWith(")", StringComparison.Ordinal))
            {
                s = s.Substring(0, paren).Trim();
            }
            return s;
        }

        private static string ExtractExeToken(string actor)
        {
            if (string.IsNullOrWhiteSpace(actor)) return "";
            // Handle "CLI (curl.exe)" or "Dnscache (svchost.exe)" or "chrome.exe [Profile]"
            int lp = actor.IndexOf('(');
            int rp = lp >= 0 ? actor.IndexOf(')', lp + 1) : -1;
            if (lp >= 0 && rp > lp + 1)
            {
                string inside = actor.Substring(lp + 1, rp - lp - 1).Trim();
                if (inside.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) || inside.EndsWith(".sys", StringComparison.OrdinalIgnoreCase))
                    return inside;
            }
            string s = actor;
            int lb = s.IndexOf('[');
            if (lb > 0) s = s.Substring(0, lb).Trim();
            int sp = s.IndexOf(' ');
            if (sp > 0) s = s.Substring(0, sp).Trim();
            return s;
        }

        private static string BuildDefaultHeaderTitle(string proc, int pid, string domain, string ip, string cc)
        {
            List<string> parts = new List<string>(3);
            if (!string.IsNullOrEmpty(proc))
            {
                parts.Add(pid > 0 && proc.IndexOf(pid.ToString(), StringComparison.Ordinal) < 0
                    ? (proc + " (PID " + pid + ")")
                    : proc);
            }
            if (!string.IsNullOrEmpty(domain)) parts.Add(domain);
            else if (!string.IsNullOrEmpty(ip)) parts.Add(ip);
            else if (!string.IsNullOrEmpty(cc) && cc != "--") parts.Add("Country " + cc);
            return parts.Count > 0 ? string.Join(" · ", parts.ToArray()) : "System Forensic Target";
        }

        private static string TruncateShort(string s, int maxChars)
        {
            if (string.IsNullOrEmpty(s)) return "";
            if (s.Length <= maxChars) return s;
            return s.Substring(0, Math.Max(4, maxChars - 1)) + "…";
        }

        public static void SaveRenderedContextMenuPreviewPng(DependencyObject hostVisual, string filePath)
        {
            string sysCurl = Path.Combine(Environment.SystemDirectory, "curl.exe");
            ForensicContextTarget sample = new ForensicContextTarget
            {
                HeaderTitle = "curl.exe (PID 9840) · github.com",
                HeaderSubtitle = "LIVE CONNECTION · OUT TCP · 140.82.114.4:443 [US]",
                Pid = 9840,
                ProcessOrServiceName = "curl.exe",
                ExecutablePath = File.Exists(sysCurl) ? sysCurl : Path.Combine(Environment.SystemDirectory, "svchost.exe"),
                Domain = "github.com",
                RemoteIp = "140.82.114.4",
                RemotePort = 443,
                CountryCode = "US"
            };
            ContextMenu cm = CreateUniversalMenu(hostVisual, sample, delegate(ContextMenu m)
            {
                m.Items.Add(WidgetTheme.MakeBlueTeamSectionLabel("FIREWALL & CLIPBOARD ACTIONS"));
                m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("⛔ Block Endpoint Now (140.82.114.4)", WidgetTheme.BrushCrimsonBright, true, null));
                m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("⛔ Block Website / Domain (github.com)", WidgetTheme.BrushCrimson, true, null));
                m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("✓ Allow Website / Domain (github.com)", WidgetTheme.BrushEmerald, true, null));
                m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("Quick Block IP / CIDR / Domain...", WidgetTheme.BrushCrimson, true, null));
                m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("Ignore Repetitive UI Noise (Keep WFP & Audit Logs)", WidgetTheme.BrushAmberBright, true, null));
                m.Items.Add(WidgetTheme.MakeBlueTeamMenuSeparator());
                m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("📋 Copy Remote IP (140.82.114.4)", WidgetTheme.BrushTextPrimary, true, null));
                m.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("📋 Copy Full Flow & TLS Forensic Summary", WidgetTheme.BrushTextSecondary, true, null));
            });

            Border stage = new Border
            {
                Background = WidgetTheme.BrushWindowBg,
                Padding = new Thickness(18)
            };
            Border frame = new Border
            {
                Background = WidgetTheme.BrushWindowBg,
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1.2),
                CornerRadius = new CornerRadius(8),
                Padding = new Thickness(6),
                MinWidth = 345,
                MaxWidth = 445
            };
            StackPanel stack = new StackPanel();
            while (cm.Items.Count > 0)
            {
                UIElement el = cm.Items[0] as UIElement;
                cm.Items.RemoveAt(0);
                if (el != null && el.Visibility != Visibility.Collapsed) stack.Children.Add(el);
            }
            frame.Child = stack;
            stage.Child = frame;

            stage.Measure(new Size(500, 1200));
            Size desired = stage.DesiredSize;
            int w = Math.Max(320, (int)Math.Ceiling(desired.Width));
            int h = Math.Max(220, (int)Math.Ceiling(desired.Height));
            stage.Arrange(new Rect(0, 0, w, h));
            stage.UpdateLayout();

            System.Windows.Media.Imaging.RenderTargetBitmap rtb = new System.Windows.Media.Imaging.RenderTargetBitmap(
                w, h, 96, 96, PixelFormats.Pbgra32);
            rtb.Render(stage);
            System.Windows.Media.Imaging.PngBitmapEncoder enc = new System.Windows.Media.Imaging.PngBitmapEncoder();
            enc.Frames.Add(System.Windows.Media.Imaging.BitmapFrame.Create(rtb));
            string dir = Path.GetDirectoryName(filePath);
            if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir)) Directory.CreateDirectory(dir);
            using (FileStream fs = new FileStream(filePath, FileMode.Create, FileAccess.Write))
            {
                enc.Save(fs);
            }
        }
    }
}
