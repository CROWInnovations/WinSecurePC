using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.IO;
using System.Management;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32;

namespace WinSecurePC.Core
{
    /// <summary>
    /// Performs strictly read-only endpoint forensic triage for a selected process/executable:
    /// Parent Process ID (PPID), Process ID (PID), Process Name, Associated Service & Description,
    /// Registry Persistence/Service/Uninstall locations, Executable Path + SHA-256/Signature,
    /// Execution Run Count & History (Prefetch MAM/SCCA, UserAssist, BAM, Live & Network Logs),
    /// and Installation Date, Time, & Installing Windows Account.
    /// </summary>
    public static class ProcessForensicsAnalyzer
    {
        private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
        private const ushort COMPRESSION_FORMAT_XPRESS_HUFF = 4;
        private const uint TH32CS_SNAPPROCESS = 0x00000002;

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct PROCESSENTRY32W
        {
            public uint dwSize;
            public uint cntUsage;
            public uint th32ProcessID;
            public IntPtr th32DefaultHeapID;
            public uint th32ModuleID;
            public uint cntThreads;
            public uint th32ParentProcessID;
            public int pcPriClassBase;
            public uint dwFlags;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
            public string szExeFile;
        }

        private sealed class SnapProc
        {
            public int Pid;
            public int ParentPid;
            public string ExeName;
            public long CreationFileTime;
        }

        private sealed class BrowserVisitEntry
        {
            public string Url;
            public string Host;
            public string Title;
            public DateTime VisitLocal;
            public string ProfileDir;
        }

        private sealed class SiteAdFrameForensics
        {
            public bool HasAdActivity;
            public readonly List<string> AdIds = new List<string>();
            public readonly List<string> DomFrames = new List<string>();
            public readonly List<string> SubframeUrls = new List<string>();
            public readonly List<string> FullSubframeUrls = new List<string>();
            public readonly List<string> SampleAdRequests = new List<string>();

            public string FormatAdIdLine()
            {
                if (AdIds.Count == 0)
                {
                    return HasAdActivity ? "RTB / Prebid Ad-Exchange Sync (No explicit creative ID)" : "—";
                }
                return string.Join(" · ", AdIds.ToArray());
            }

            public string FormatFrameLine()
            {
                List<string> items = new List<string>();
                for (int i = 0; i < DomFrames.Count; i++) items.Add(DomFrames[i]);
                for (int i = 0; i < SubframeUrls.Count; i++) items.Add(SubframeUrls[i]);
                return items.Count > 0 ? string.Join("  +  ", items.ToArray()) : "Top-Level Document Frame";
            }

            public string BuildFullUntruncatedReport(string pageUrl, string pageTitle, string visitTime, string triggeredDest)
            {
                StringBuilder sb = new StringBuilder();
                sb.AppendLine("Originating Webpage:   " + (pageUrl ?? "—"));
                if (!string.IsNullOrEmpty(pageTitle)) sb.AppendLine("Webpage Title:         " + pageTitle);
                if (!string.IsNullOrEmpty(visitTime)) sb.AppendLine("Visited Timestamp:     " + visitTime);
                if (!string.IsNullOrEmpty(triggeredDest)) sb.AppendLine("Triggered Connection:  " + triggeredDest);

                sb.AppendLine();
                sb.AppendLine("=== DOM Ad Slot / Iframe Containers (" + DomFrames.Count + ") ===");
                if (DomFrames.Count == 0) sb.AppendLine("  (None explicitly tagged via dids=/iu_parts=)");
                else
                {
                    for (int i = 0; i < DomFrames.Count; i++) sb.AppendLine("  • " + DomFrames[i]);
                }

                sb.AppendLine();
                sb.AppendLine("=== Cross-Origin SafeFrame & RTB Cookie-Sync Subframes (" + FullSubframeUrls.Count + ") ===");
                if (FullSubframeUrls.Count == 0) sb.AppendLine("  (None cached in subframe partition)");
                else
                {
                    for (int i = 0; i < FullSubframeUrls.Count; i++) sb.AppendLine("  • " + FullSubframeUrls[i]);
                }

                sb.AppendLine();
                sb.AppendLine("=== Extracted Ad, Creative, Impression, Campaign & SSP Sync IDs (" + AdIds.Count + ") ===");
                if (AdIds.Count == 0) sb.AppendLine("  • RTB / Prebid Ad-Exchange Sync (No explicit creative ID)");
                else
                {
                    for (int i = 0; i < AdIds.Count; i++) sb.AppendLine("  • " + AdIds[i]);
                }

                if (SampleAdRequests.Count > 0)
                {
                    sb.AppendLine();
                    sb.AppendLine("=== Cached Double-Keyed Ad / Auction / Sync URLs (" + SampleAdRequests.Count + ") ===");
                    for (int i = 0; i < SampleAdRequests.Count; i++) sb.AppendLine("  • " + SampleAdRequests[i]);
                }

                return sb.ToString().TrimEnd();
            }
        }

        private const int SQLITE_OPEN_READONLY = 0x00000001;
        private const int SQLITE_ROW = 100;

        [DllImport("winsqlite3.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern int sqlite3_open_v2(byte[] filenameUtf8, out IntPtr ppDb, int flags, IntPtr zVfs);

        [DllImport("winsqlite3.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern int sqlite3_prepare_v2(IntPtr db, byte[] zSqlUtf8, int nByte, out IntPtr ppStmt, out IntPtr pzTail);

        [DllImport("winsqlite3.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern int sqlite3_step(IntPtr pStmt);

        [DllImport("winsqlite3.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern IntPtr sqlite3_column_text(IntPtr pStmt, int iCol);

        [DllImport("winsqlite3.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern long sqlite3_column_int64(IntPtr pStmt, int iCol);

        [DllImport("winsqlite3.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern int sqlite3_finalize(IntPtr pStmt);

        [DllImport("winsqlite3.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern int sqlite3_close(IntPtr db);

        [StructLayout(LayoutKind.Sequential)]
        private struct PROCESS_BASIC_INFORMATION
        {
            public IntPtr ExitStatus;
            public IntPtr PebBaseAddress;
            public IntPtr AffinityMask;
            public IntPtr BasePriority;
            public IntPtr UniqueProcessId;
            public IntPtr InheritedFromUniqueProcessId;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, int dwProcessId);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool QueryFullProcessImageName(IntPtr hProcess, uint dwFlags, StringBuilder lpExeName, ref int lpdwSize);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr hObject);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr CreateToolhelp32Snapshot(uint dwFlags, uint th32ProcessID);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool Process32FirstW(IntPtr hSnapshot, ref PROCESSENTRY32W lppe);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool Process32NextW(IntPtr hSnapshot, ref PROCESSENTRY32W lppe);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetProcessTimes(IntPtr hProcess, out long lpCreationTime, out long lpExitTime, out long lpKernelTime, out long lpUserTime);

        [DllImport("ntdll.dll")]
        private static extern int NtQueryInformationProcess(
            IntPtr processHandle,
            int processInformationClass,
            ref PROCESS_BASIC_INFORMATION processInformation,
            int processInformationLength,
            out int returnLength);

        [DllImport("ntdll.dll")]
        private static extern uint RtlGetCompressionWorkSpaceSize(
            ushort CompressionFormatAndEngine,
            out uint CompressBufferWorkSpaceSize,
            out uint CompressFragmentWorkSpaceSize);

        [DllImport("ntdll.dll")]
        private static extern uint RtlDecompressBufferEx(
            ushort CompressionFormat,
            byte[] UncompressedBuffer,
            int UncompressedBufferSize,
            byte[] CompressedBuffer,
            int CompressedBufferSize,
            out int FinalUncompressedSize,
            byte[] WorkSpace);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        private static extern int RegQueryInfoKey(
            IntPtr hKey,
            StringBuilder lpClass,
            IntPtr lpcchClass,
            IntPtr lpReserved,
            IntPtr lpcSubKeys,
            IntPtr lpcbMaxSubKeyLen,
            IntPtr lpcbMaxClassLen,
            IntPtr lpcValues,
            IntPtr lpcbMaxValueNameLen,
            IntPtr lpcbMaxValueLen,
            IntPtr lpcbSecurityDescriptor,
            out long lpftLastWriteTime);

        public static ProcessForensicReport Investigate(int pid, string processNameHint, string pathHint, ConnectionTrackerEngine engine)
        {
            return Analyze(pid, processNameHint, pathHint, engine, null, null);
        }

        public static ProcessForensicReport Analyze(
            int pid,
            string processNameHint,
            string pathHint,
            ConnectionTrackerEngine engine,
            string baseDir,
            TelemetrySnapshot liveSnapshot)
        {
            EventLogStore directLogStore = null;
            if (engine != null)
            {
                directLogStore = engine.LogStore;
            }
            else if (!string.IsNullOrEmpty(baseDir))
            {
                try { directLogStore = new EventLogStore(Path.Combine(baseDir, "logs")); } catch { }
            }

            ProcessForensicReport report = new ProcessForensicReport
            {
                ProcessId = pid,
                ParentProcessId = 0,
                ParentProcessDisplay = "Unavailable",
                ProcessName = CleanProcessName(processNameHint),
                ProcessStatus = "Historical / Exited",
                CommandLine = "—",
                ExecutablePath = NormalizeFilePath(pathHint),
                ExecutableExists = false,
                FileVersion = "—",
                Sha256Hash = "—",
                SignatureSummary = "—",
                AssociatedService = "None (Standalone Process)",
                ServiceDescription = "No Windows Service is directly associated with this process.",
                RegistryLocationSummary = "None found",
                InstallDate = "Unknown",
                InstallTime = "Unknown",
                InstalledByAccount = "Unknown",
                InstallSourceNote = "Unavailable",
                LastExecutedLocal = "Unknown",
                InvestigatedAtLocal = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss")
            };

            // 1. Special Kernel / Idle pseudo-processes (ONLY when no user-mode process name/path was specified!)
            bool explicitIdleName = string.Equals(report.ProcessName, "Idle", StringComparison.OrdinalIgnoreCase) ||
                                    string.Equals(report.ProcessName, "System Idle Process", StringComparison.OrdinalIgnoreCase);
            bool explicitKernelName = string.Equals(report.ProcessName, "NT Kernel & System", StringComparison.OrdinalIgnoreCase) ||
                                      string.Equals(report.ProcessName, "System", StringComparison.OrdinalIgnoreCase);
            if ((pid == 0 && (string.IsNullOrEmpty(report.ProcessName) && string.IsNullOrEmpty(report.ExecutablePath) || explicitIdleName)) ||
                pid == 4 ||
                explicitKernelName)
            {
                string sysRoot = Environment.GetFolderPath(Environment.SpecialFolder.System);
                string ntosPath = Path.Combine(sysRoot, "ntoskrnl.exe");
                report.ProcessId = pid == 0 ? 0 : 4;
                report.ParentProcessId = 0;
                report.ParentProcessDisplay = "0 (System Idle / Boot Loader)";
                report.ProcessName = pid == 0 ? "System Idle Process" : "System (ntoskrnl.exe)";
                report.ProcessStatus = "Running (OS Kernel)";
                report.CommandLine = "NT Kernel Executive";
                report.ExecutablePath = File.Exists(ntosPath) ? ntosPath : "System";
                report.ExecutableExists = File.Exists(ntosPath);
                report.AssociatedService = "NT Kernel & System Executive";
                report.ServiceDescription = "Windows NT Executive Kernel hosting kernel-mode networking (SMB, HTTP.sys, WFP) and system threads.";
                if (report.ExecutableExists)
                {
                    PopulateBinaryMetadata(report, ntosPath);
                    PopulateNtfsInstallFallback(report, ntosPath);
                }
                CountNetworkSessions(report, engine, directLogStore, liveSnapshot, "NT Kernel", 4);
                report.RunCountTotal = Math.Max(1, report.RunCountTotal);
                report.RunCountSummary = "OS Kernel Session (1 active boot) · " + report.NetworkSessionsLogged + " network events logged";
                PopulateProcessFlowGraph(report, engine, directLogStore, liveSnapshot, "System", 4);
                return report;
            }

            // 2. Inspect Live Process via Win32 + WMI
            DateTime? liveStartLocal = null;
            if (pid > 0)
            {
                IntPtr hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
                if (hProc != IntPtr.Zero)
                {
                    try
                    {
                        report.ProcessStatus = "Running";
                        PROCESS_BASIC_INFORMATION pbi = new PROCESS_BASIC_INFORMATION();
                        int retLen;
                        if (NtQueryInformationProcess(hProc, 0, ref pbi, Marshal.SizeOf(typeof(PROCESS_BASIC_INFORMATION)), out retLen) == 0)
                        {
                            report.ParentProcessId = (int)pbi.InheritedFromUniqueProcessId.ToInt64();
                        }

                        StringBuilder sbPath = new StringBuilder(1024);
                        int cap = sbPath.Capacity;
                        if (QueryFullProcessImageName(hProc, 0, sbPath, ref cap) && cap > 0)
                        {
                            report.ExecutablePath = sbPath.ToString(0, cap);
                        }
                    }
                    catch { }
                    finally
                    {
                        CloseHandle(hProc);
                    }
                }

                try
                {
                    using (Process p = Process.GetProcessById(pid))
                    {
                        report.ProcessStatus = "Running";
                        if (string.IsNullOrEmpty(report.ProcessName) || report.ProcessName == "Unknown")
                        {
                            report.ProcessName = p.ProcessName + ".exe";
                        }
                        try { liveStartLocal = p.StartTime; } catch { }
                    }
                }
                catch { }

                PopulateWmiProcessLineage(report, pid, ref liveStartLocal);
            }

            // If process already exited or PID wasn't supplied, try matching a running instance by name
            if (string.IsNullOrEmpty(report.ExecutablePath) && !string.IsNullOrEmpty(report.ProcessName))
            {
                string bare = StripExeSuffix(report.ProcessName);
                try
                {
                    Process[] byName = Process.GetProcessesByName(bare);
                    for (int i = 0; i < byName.Length; i++)
                    {
                        using (Process cand = byName[i])
                        {
                            if (pid <= 0)
                            {
                                pid = cand.Id;
                                report.ProcessId = pid;
                                report.ProcessStatus = "Running";
                                PopulateWmiProcessLineage(report, pid, ref liveStartLocal);
                            }
                            if (string.IsNullOrEmpty(report.ExecutablePath))
                            {
                                string pPath = TryQueryLimitedProcessPath(cand.Id);
                                if (!string.IsNullOrEmpty(pPath)) report.ExecutablePath = pPath;
                            }
                        }
                    }
                }
                catch { }
            }

            // Resolve Parent Process Display Name
            if (report.ParentProcessId > 0)
            {
                string parentName = TryResolveProcessNameOnly(report.ParentProcessId);
                report.ParentProcessDisplay = !string.IsNullOrEmpty(parentName)
                    ? string.Format("{0} ({1})", report.ParentProcessId, parentName)
                    : string.Format("{0} (Exited Parent Process)", report.ParentProcessId);
            }
            else
            {
                report.ParentProcessDisplay = report.ProcessStatus == "Running" ? "0 (System / Root)" : "Unavailable (Process Exited)";
            }

            // Resolve fallback path via App Paths / System32 if still empty
            if (string.IsNullOrEmpty(report.ExecutablePath) && !string.IsNullOrEmpty(report.ProcessName))
            {
                report.ExecutablePath = TryResolveExePathByName(report.ProcessName);
            }

            if (!string.IsNullOrEmpty(report.ExecutablePath) && string.IsNullOrEmpty(report.ProcessName))
            {
                report.ProcessName = Path.GetFileName(report.ExecutablePath);
            }
            if (string.IsNullOrEmpty(report.ProcessName))
            {
                report.ProcessName = "PID-" + pid;
            }

            string exeFileName = !string.IsNullOrEmpty(report.ExecutablePath)
                ? Path.GetFileName(report.ExecutablePath)
                : EnsureExeSuffix(report.ProcessName);

            // 3. Binary Verification (Exists, SHA-256, FileVersion, Authenticode)
            if (!string.IsNullOrEmpty(report.ExecutablePath) && File.Exists(report.ExecutablePath))
            {
                report.ExecutableExists = true;
                PopulateBinaryMetadata(report, report.ExecutablePath);
            }
            else if (string.IsNullOrEmpty(report.ExecutablePath))
            {
                report.ExecutablePath = "No on-disk executable path found";
            }

            // 4. Associated Windows Service & Service Description
            List<string> matchedServiceNames = new List<string>();
            PopulateAssociatedServices(report, pid, report.ExecutablePath, exeFileName, matchedServiceNames);

            // 5. Registry Persistence, Services, App Paths & Uninstall Locations
            string uninstallProductName = null;
            string uninstallDateRaw = null;
            DateTime? uninstallKeyWriteLocal = null;
            PopulateRegistryArtifacts(
                report,
                exeFileName,
                report.ExecutablePath,
                matchedServiceNames,
                out uninstallProductName,
                out uninstallDateRaw,
                out uninstallKeyWriteLocal);

            if (report.RegistryEntries.Count > 0)
            {
                report.RegistryLocationSummary = report.RegistryEntries[0].RegistryPath +
                    (report.RegistryEntries.Count > 1 ? string.Format("  (+{0} more)", report.RegistryEntries.Count - 1) : "");
            }
            else
            {
                report.RegistryLocationSummary = "No service or autorun registry entries found";
            }

            // 6. Execution Run Count & Forensic Run History (Prefetch + UserAssist + BAM + Live + Network Logs)
            int prefetchCount = 0;
            int userAssistCount = 0;
            DateTime latestRun = DateTime.MinValue;

            if (liveStartLocal.HasValue)
            {
                latestRun = liveStartLocal.Value;
                report.ExecutionHistory.Add(new ForensicHistoryEntry
                {
                    TimestampLocal = liveStartLocal.Value.ToString("yyyy-MM-dd HH:mm:ss"),
                    Source = "Active Process",
                    Detail = string.Format("PID {0} started ({1})", report.ProcessId, report.ProcessName)
                });
            }

            CollectPrefetchHistory(exeFileName, report.ExecutionHistory, out prefetchCount, ref latestRun);
            CollectUserAssistHistory(exeFileName, report.ExecutablePath, report.ExecutionHistory, out userAssistCount, ref latestRun);
            CountBamAndNetwork(report, exeFileName, pid, engine, directLogStore, liveSnapshot, ref latestRun);

            int liveInstances = CountLiveInstances(exeFileName);
            int bestOsCount = Math.Max(prefetchCount, userAssistCount);
            if (bestOsCount == 0 && liveInstances > 0) bestOsCount = liveInstances;
            if (bestOsCount == 0 && report.ExecutionHistory.Count > 0) bestOsCount = report.ExecutionHistory.Count;
            report.RunCountTotal = bestOsCount;

            List<string> countParts = new List<string>();
            if (prefetchCount > 0) countParts.Add("Prefetch: " + prefetchCount);
            if (userAssistCount > 0) countParts.Add("UserAssist: " + userAssistCount);
            if (liveInstances > 0) countParts.Add("Running Now: " + liveInstances);
            countParts.Add("Logged Network Flows: " + report.NetworkSessionsLogged);

            report.RunCountSummary = string.Format("{0} OS execution{1} ({2})",
                bestOsCount,
                bestOsCount == 1 ? "" : "s",
                string.Join(" · ", countParts.ToArray()));

            if (latestRun > DateTime.MinValue)
            {
                report.LastExecutedLocal = latestRun.ToString("yyyy-MM-dd HH:mm:ss");
            }
            else if (report.ExecutionHistory.Count > 0)
            {
                report.LastExecutedLocal = report.ExecutionHistory[0].TimestampLocal;
            }

            // Sort execution history newest-first and deduplicate identical second+source
            report.ExecutionHistory.Sort(delegate(ForensicHistoryEntry a, ForensicHistoryEntry b)
            {
                return string.CompareOrdinal(b.TimestampLocal ?? "", a.TimestampLocal ?? "");
            });

            // 7. Installation Date, Time & Installing Account
            PopulateInstallProvenance(
                report,
                report.ExecutableExists ? report.ExecutablePath : null,
                exeFileName,
                uninstallProductName,
                uninstallDateRaw,
                uninstallKeyWriteLocal,
                matchedServiceNames);

            // 8. Build Parentage, Child Process Tree, Browser URL/Ad/Frame History & Network Execution Flow Graph
            PopulateProcessFlowGraph(report, engine, directLogStore, liveSnapshot, exeFileName, report.ProcessId);

            return report;
        }

        private static Dictionary<int, SnapProc> CaptureProcessTableSnapshot()
        {
            Dictionary<int, SnapProc> map = new Dictionary<int, SnapProc>();
            IntPtr snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if (snap == IntPtr.Zero || snap == new IntPtr(-1)) return map;

            try
            {
                PROCESSENTRY32W pe = new PROCESSENTRY32W();
                pe.dwSize = (uint)Marshal.SizeOf(typeof(PROCESSENTRY32W));
                if (Process32FirstW(snap, ref pe))
                {
                    do
                    {
                        int p = (int)pe.th32ProcessID;
                        int pp = (int)pe.th32ParentProcessID;
                        long cTime = TryGetProcessCreateFileTime(p);
                        map[p] = new SnapProc
                        {
                            Pid = p,
                            ParentPid = pp,
                            ExeName = pe.szExeFile ?? ("PID-" + p),
                            CreationFileTime = cTime
                        };
                    }
                    while (Process32NextW(snap, ref pe));
                }
            }
            catch { }
            finally
            {
                CloseHandle(snap);
            }
            return map;
        }

        private static long TryGetProcessCreateFileTime(int pid)
        {
            if (pid <= 4) return 0;
            IntPtr h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
            if (h == IntPtr.Zero) return 0;
            try
            {
                long c, e, k, u;
                if (GetProcessTimes(h, out c, out e, out k, out u)) return c;
            }
            catch { }
            finally
            {
                CloseHandle(h);
            }
            return 0;
        }

        private static void PopulateProcessFlowGraph(
            ProcessForensicReport report,
            ConnectionTrackerEngine engine,
            EventLogStore directLogStore,
            TelemetrySnapshot liveSnapshot,
            string exeFileName,
            int targetPid)
        {
            Dictionary<int, SnapProc> procMap = CaptureProcessTableSnapshot();
            HashSet<int> visitedAncestors = new HashSet<int>();
            List<SnapProc> ancestors = new List<SnapProc>();

            long targetCreateFt = 0;
            SnapProc targetSnap;
            if (targetPid > 0 && procMap.TryGetValue(targetPid, out targetSnap))
            {
                targetCreateFt = targetSnap.CreationFileTime;
            }

            // 1. Tier 0 (TOP): Walk UP Parentage Chain (Originating / Parent Source Process at the very top!)
            int curParentPid = report.ParentProcessId;
            long childFt = targetCreateFt;
            for (int depth = 0; depth < 2 && curParentPid > 0 && !visitedAncestors.Contains(curParentPid); depth++)
            {
                visitedAncestors.Add(curParentPid);
                SnapProc pSnap;
                if (procMap.TryGetValue(curParentPid, out pSnap))
                {
                    if (childFt > 0 && pSnap.CreationFileTime > 0 && pSnap.CreationFileTime > childFt)
                    {
                        break;
                    }
                    ancestors.Insert(0, pSnap);
                    childFt = pSnap.CreationFileTime;
                    curParentPid = pSnap.ParentPid;
                }
                else
                {
                    if (depth == 0)
                    {
                        ancestors.Insert(0, new SnapProc
                        {
                            Pid = curParentPid,
                            ParentPid = 0,
                            ExeName = report.ParentProcessDisplay ?? ("PID " + curParentPid)
                        });
                    }
                    break;
                }
            }

            string directParentNodeId = null;
            if (ancestors.Count > 0)
            {
                // Show immediate Parent (with Grandparent lineage context) cleanly at Tier 0 (TOP)
                SnapProc directParent = ancestors[ancestors.Count - 1];
                string pPath = directParent.Pid > 4 ? TryQueryLimitedProcessPath(directParent.Pid) : "";
                string pCmd = directParent.Pid > 4 ? TryQueryWmiCommandLine(directParent.Pid) : "";
                string grandChain = ancestors.Count > 1
                    ? string.Format("Spawned by {0} (PID {1})", ancestors[0].ExeName, ancestors[0].Pid)
                    : "Originating Parent Process";

                string ancFull = string.Format(
                    "Role:                 Originating / Parent Source Process (PPID)\n" +
                    "Process Name:         {0}\n" +
                    "Process ID (PID):     {1}\n" +
                    "Lineage Context:      {2}\n" +
                    "Executable Path:      {3}\n" +
                    "Command Executed:     {4}",
                    directParent.ExeName,
                    directParent.Pid,
                    grandChain,
                    string.IsNullOrEmpty(pPath) ? "—" : pPath,
                    string.IsNullOrEmpty(pCmd) ? "—" : pCmd);

                directParentNodeId = "parent_" + directParent.Pid;
                report.GraphNodes.Add(new ForensicGraphNode
                {
                    Id = directParentNodeId,
                    Kind = "Ancestor",
                    Tier = 0,
                    Pid = directParent.Pid,
                    Title = string.Format("{0}  (PID {1})", directParent.ExeName, directParent.Pid),
                    Subtitle = grandChain,
                    DetailLine1 = !string.IsNullOrEmpty(pPath) ? ("Exe: " + TruncateMiddle(pPath, 54)) : "",
                    DetailLine2 = !string.IsNullOrEmpty(pCmd) ? ("Cmd: " + TruncateEnd(CompactCommandLineForNode(directParent.ExeName, pCmd), 54)) : "",
                    Callout = "SOURCE / PARENT PROCESS (PPID)",
                    Tooltip = ancFull,
                    FullDetailsText = ancFull
                });
            }

            // 2. Tier 1: Selected Process Hero Node (Exe, Command Executed, Role)
            string targetId = "target_" + Math.Max(0, targetPid);
            string targetCallout = report.SignatureSummary != null && report.SignatureSummary.StartsWith("Unsigned", StringComparison.OrdinalIgnoreCase)
                ? "UNSIGNED INVESTIGATED PROCESS"
                : (report.AssociatedService != null && !report.AssociatedService.StartsWith("None", StringComparison.OrdinalIgnoreCase) && !report.AssociatedService.StartsWith("Browser", StringComparison.OrdinalIgnoreCase)
                    ? "INVESTIGATED SERVICE PROCESS"
                    : "INVESTIGATED PROCESS");

            string cleanCmd = (report.CommandLine != null && report.CommandLine != "—")
                ? CompactCommandLineForNode(report.ProcessName, report.CommandLine)
                : report.ProcessName;

            string targetFull = string.Format(
                "Process Name:         {0}  [{1}]\n" +
                "Process ID (PID):     {2}\n" +
                "Parent PID (PPID):    {3}\n" +
                "Executable Path:      {4}\n" +
                "Command Executed:     {5}\n" +
                "Signature:            {6}\n" +
                "File Version:         {7}\n" +
                "SHA-256 Digest:       {8}\n" +
                "Service / App Role:   {9}\n" +
                "Installed Date/Time:  {10} {11}\n" +
                "Installed By Account: {12}\n" +
                "Execution History:    {13}",
                report.ProcessName,
                report.ProcessStatus,
                targetPid,
                report.ParentProcessDisplay,
                report.ExecutablePath,
                report.CommandLine,
                report.SignatureSummary,
                report.FileVersion,
                report.Sha256Hash,
                report.AssociatedService,
                report.InstallDate,
                report.InstallTime,
                report.InstalledByAccount,
                report.RunCountSummary);

            report.GraphNodes.Add(new ForensicGraphNode
            {
                Id = targetId,
                Kind = "Target",
                Tier = 1,
                Pid = targetPid,
                Title = string.Format("{0}  (PID {1} · {2})", report.ProcessName, targetPid, report.ProcessStatus),
                Subtitle = report.SignatureSummary ?? "",
                DetailLine1 = "Exe: " + TruncateMiddle(report.ExecutablePath ?? "—", 62),
                DetailLine2 = "Cmd: " + TruncateEnd(cleanCmd, 62),
                Callout = targetCallout,
                Tooltip = targetFull,
                FullDetailsText = targetFull
            });

            if (directParentNodeId != null)
            {
                report.GraphEdges.Add(new ForensicGraphEdge
                {
                    FromId = directParentNodeId,
                    ToId = targetId,
                    Label = "SpawnedProcess",
                    IsSpine = true,
                    IsDashed = false
                });
            }

            // 3. Tier 2 (Left): Registry Entry Accessed / Used (if found)
            if (report.RegistryEntries != null && report.RegistryEntries.Count > 0)
            {
                int regCount = Math.Min(report.RegistryEntries.Count, 2);
                for (int r = 0; r < regCount; r++)
                {
                    ForensicRegistryEntry re = report.RegistryEntries[r];
                    if (re == null) continue;
                    string regFull = string.Format(
                        "Registry Category:    {0}\n" +
                        "Registry Key Path:    {1}\n" +
                        "Value Name:           {2}\n" +
                        "Last Modified Local:  {3}\n\n" +
                        "Full Value / Target Data:\n{4}",
                        re.Category, re.RegistryPath, re.ValueName, re.LastModifiedLocal, re.ValueData ?? "—");

                    string regId = "reg_" + r;
                    report.GraphNodes.Add(new ForensicGraphNode
                    {
                        Id = regId,
                        Kind = "Registry",
                        Tier = 2,
                        Pid = 0,
                        Title = "Registry: " + re.Category,
                        Subtitle = TruncateMiddle(re.RegistryPath, 48),
                        DetailLine1 = "Val: " + re.ValueName,
                        DetailLine2 = !string.IsNullOrEmpty(re.ValueData) ? ("Data: " + TruncateEnd(re.ValueData, 46)) : "",
                        Callout = "REGISTRY ENTRY",
                        Tooltip = regFull,
                        FullDetailsText = regFull
                    });
                    report.GraphEdges.Add(new ForensicGraphEdge
                    {
                        FromId = targetId,
                        ToId = regId,
                        Label = "RegistryAccessed",
                        IsDashed = true
                    });
                }
            }

            // 4. Tier 2 (Right): Spawned Child Processes / Executed Binaries
            List<SnapProc> children = new List<SnapProc>();
            if (targetPid > 4)
            {
                foreach (KeyValuePair<int, SnapProc> kv in procMap)
                {
                    SnapProc cand = kv.Value;
                    if (cand.Pid == targetPid || cand.Pid <= 4) continue;
                    if (cand.ParentPid == targetPid &&
                        (targetCreateFt == 0 || cand.CreationFileTime == 0 || cand.CreationFileTime >= targetCreateFt))
                    {
                        children.Add(cand);
                    }
                }
            }
            if (children.Count == 0 && targetPid > 4)
            {
                TryCollectHistoricalChildProcesses(targetPid, exeFileName, children);
            }
            children.Sort(delegate(SnapProc a, SnapProc b) { return a.Pid.CompareTo(b.Pid); });

            int maxChildren = Math.Min(children.Count, 3);
            for (int c = 0; c < maxChildren; c++)
            {
                SnapProc ch = children[c];
                string chPath = ch.Pid > 4 ? TryQueryLimitedProcessPath(ch.Pid) : "";
                string chCmd = ch.Pid > 4 ? TryQueryWmiCommandLine(ch.Pid) : "";
                string chFull = string.Format(
                    "Child Binary Name:    {0}\n" +
                    "Child PID:            {1}\n" +
                    "Parent PID (PPID):    {2}\n" +
                    "Status:               {3}\n" +
                    "Executable Path:      {4}\n\n" +
                    "Full Command Executed:\n{5}",
                    ch.ExeName,
                    ch.Pid,
                    targetPid,
                    ch.Pid > 0 ? "Running" : "Historical Spawned Binary",
                    string.IsNullOrEmpty(chPath) ? ch.ExeName : chPath,
                    string.IsNullOrEmpty(chCmd) ? "—" : chCmd);

                string chId = "child_" + c + "_" + ch.Pid;
                report.GraphNodes.Add(new ForensicGraphNode
                {
                    Id = chId,
                    Kind = "Child",
                    Tier = 2,
                    Pid = ch.Pid,
                    Title = ch.Pid > 0 ? string.Format("{0}  (PID {1})", ch.ExeName, ch.Pid) : ch.ExeName,
                    Subtitle = ch.Pid > 0 ? "Child Process Running" : "Historical Spawned Binary",
                    DetailLine1 = !string.IsNullOrEmpty(chPath) ? ("Exe: " + TruncateMiddle(chPath, 46)) : ("Exe: " + ch.ExeName),
                    DetailLine2 = !string.IsNullOrEmpty(chCmd) ? ("Cmd: " + TruncateEnd(CompactCommandLineForNode(ch.ExeName, chCmd), 46)) : "",
                    Callout = "EXECUTED CHILD BINARY",
                    Tooltip = chFull,
                    FullDetailsText = chFull
                });
                report.GraphEdges.Add(new ForensicGraphEdge
                {
                    FromId = targetId,
                    ToId = chId,
                    Label = "ExecutedBinary",
                    IsSpine = false,
                    IsDashed = false
                });
            }

            // 5. Browser Website URL History + Chromium Double-Keyed Cache Ad/ID/Frame Attribution + Network Endpoints
            bool isBrowser = IsWebBrowserExecutable(exeFileName);
            PopulateNetworkAndWebAttributionNodes(report, engine, directLogStore, liveSnapshot, exeFileName, targetPid, targetId, isBrowser);
        }

        private static DateTime ParseFlowTimestampLocal(string utcIso, string dateTimeLocal, string timeOnlyLocal)
        {
            DateTime dt;
            if (!string.IsNullOrEmpty(utcIso) &&
                DateTime.TryParse(utcIso, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out dt))
            {
                return dt.ToLocalTime();
            }
            if (!string.IsNullOrEmpty(dateTimeLocal) &&
                DateTime.TryParse(dateTimeLocal, CultureInfo.InvariantCulture, DateTimeStyles.AssumeLocal, out dt))
            {
                return dt;
            }
            if (!string.IsNullOrEmpty(timeOnlyLocal) &&
                DateTime.TryParse(DateTime.Today.ToString("yyyy-MM-dd ") + timeOnlyLocal, CultureInfo.InvariantCulture, DateTimeStyles.AssumeLocal, out dt))
            {
                return dt;
            }
            return DateTime.Now;
        }

        private static bool IsLocalOrLoopbackHost(string hostOrIp)
        {
            if (string.IsNullOrEmpty(hostOrIp)) return false;
            string h = hostOrIp.Trim().Trim('[', ']').ToLowerInvariant();
            if (h == "localhost" || h == "127.0.0.1" || h == "::1" || h == "local-lan.internal") return true;
            if (h.StartsWith("127.", StringComparison.Ordinal) ||
                h.StartsWith("192.168.", StringComparison.Ordinal) ||
                h.StartsWith("10.", StringComparison.Ordinal))
            {
                return true;
            }
            return false;
        }

        private static void AppendBlockedCandidate(
            FirewallEventRecord b,
            int targetPid,
            string needle,
            HashSet<string> seenNet,
            List<ConnectionRecord> sink,
            int maxItems)
        {
            if (b == null || sink.Count >= maxItems) return;
            bool match = (targetPid > 0 && b.ProcessId == targetPid) ||
                         (!string.IsNullOrEmpty(needle) && b.ProcessDisplay != null && b.ProcessDisplay.IndexOf(needle, StringComparison.OrdinalIgnoreCase) >= 0);
            if (!match) return;

            string epKey = b.DestinationEndpoint ?? b.RemoteIp;
            if (string.IsNullOrEmpty(epKey) || !seenNet.Add(epKey)) return;

            DateTime exactLocal = ParseFlowTimestampLocal(b.TimestampUtcIso, null, b.TimestampLocal);
            sink.Add(new ConnectionRecord
            {
                TimestampUtcIso = b.TimestampUtcIso,
                DateTimeLocal = exactLocal.ToString("yyyy-MM-dd HH:mm:ss"),
                TimestampLocal = exactLocal.ToString("HH:mm:ss"),
                Direction = b.Direction,
                Protocol = b.Protocol,
                ServiceLabel = CountryCatalog.FormatServiceName(b.Protocol, b.RemotePort),
                SourceEndpoint = b.SourceEndpoint,
                DestinationEndpoint = epKey,
                RemoteIp = b.RemoteIp,
                RemotePort = b.RemotePort,
                Domain = b.Domain,
                CountryCode = b.CountryCode,
                CountryName = b.CountryName,
                Verdict = "BLOCKED",
                Reason = b.Reason
            });
        }

        private static void PopulateNetworkAndWebAttributionNodes(
            ProcessForensicReport report,
            ConnectionTrackerEngine engine,
            EventLogStore directLogStore,
            TelemetrySnapshot liveSnapshot,
            string exeFileName,
            int targetPid,
            string targetId,
            bool isBrowser)
        {
            HashSet<string> seenNet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            string needle = StripExeSuffix(exeFileName);
            List<ConnectionRecord> candidateFlows = new List<ConnectionRecord>();

            TelemetrySnapshot snap = liveSnapshot;
            if (snap == null && engine != null)
            {
                try { snap = engine.GetSnapshot(); } catch { }
            }

            // 1A. Blocked events from live snapshot + persisted blocked-and-alerts.jsonl
            //     IMPORTANT: When a blocked socket retries repeatedly (e.g. Sequence 1..60 on the same local port),
            //     use its EARLIEST (initiating!) timestamp so attribution matches the exact webpage that opened the socket!
            List<FirewallEventRecord> rawBlockedAll = new List<FirewallEventRecord>();
            if (snap != null && snap.RecentBlockedEvents != null)
            {
                rawBlockedAll.AddRange(snap.RecentBlockedEvents);
            }
            if (directLogStore != null)
            {
                try
                {
                    List<FirewallEventRecord> diskBlocked = directLogStore.LoadRecentBlockedEvents(600);
                    rawBlockedAll.AddRange(diskBlocked);
                }
                catch { }
            }

            Dictionary<string, FirewallEventRecord> earliestByEp = new Dictionary<string, FirewallEventRecord>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, DateTime> earliestTimeByEp = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
            List<string> orderedBlockedEps = new List<string>();

            for (int i = 0; i < rawBlockedAll.Count; i++)
            {
                FirewallEventRecord b = rawBlockedAll[i];
                if (b == null) continue;
                bool match = isBrowser
                    ? (!string.IsNullOrEmpty(needle) && b.ProcessDisplay != null && b.ProcessDisplay.IndexOf(needle, StringComparison.OrdinalIgnoreCase) >= 0)
                    : ((targetPid > 0 && b.ProcessId == targetPid) || (!string.IsNullOrEmpty(needle) && b.ProcessDisplay != null && b.ProcessDisplay.IndexOf(needle, StringComparison.OrdinalIgnoreCase) >= 0));
                if (!match) continue;

                string epKey = b.DestinationEndpoint ?? b.RemoteIp;
                if (string.IsNullOrEmpty(epKey)) continue;

                DateTime bTime = ParseFlowTimestampLocal(b.TimestampUtcIso, null, b.TimestampLocal);
                DateTime prevEarliest;
                if (!earliestTimeByEp.TryGetValue(epKey, out prevEarliest))
                {
                    earliestTimeByEp[epKey] = bTime;
                    earliestByEp[epKey] = b;
                    orderedBlockedEps.Add(epKey);
                }
                else if (bTime < prevEarliest)
                {
                    // Same socket/destination seen earlier -> keep the initiating block timestamp!
                    earliestTimeByEp[epKey] = bTime;
                    earliestByEp[epKey] = b;
                }
            }

            for (int i = 0; i < orderedBlockedEps.Count && candidateFlows.Count < 4; i++)
            {
                string epKey = orderedBlockedEps[i];
                if (!seenNet.Add(epKey)) continue;
                FirewallEventRecord b = earliestByEp[epKey];
                DateTime initLocal = earliestTimeByEp[epKey];
                candidateFlows.Add(new ConnectionRecord
                {
                    TimestampUtcIso = b.TimestampUtcIso,
                    DateTimeLocal = initLocal.ToString("yyyy-MM-dd HH:mm:ss"),
                    TimestampLocal = initLocal.ToString("HH:mm:ss"),
                    Direction = b.Direction,
                    Protocol = b.Protocol,
                    ServiceLabel = CountryCatalog.FormatServiceName(b.Protocol, b.RemotePort),
                    SourceEndpoint = b.SourceEndpoint,
                    DestinationEndpoint = epKey,
                    RemoteIp = b.RemoteIp,
                    RemotePort = b.RemotePort,
                    Domain = b.Domain,
                    CountryCode = b.CountryCode,
                    CountryName = b.CountryName,
                    Verdict = "BLOCKED",
                    Reason = b.Reason
                });
            }

            // 1B. Historical & live connection flows
            try
            {
                List<ConnectionRecord> historyFlows = null;
                if (engine != null)
                {
                    historyFlows = engine.SearchConnections(new LogSearchCriteria
                    {
                        ProcessOrQuery = needle,
                        VerdictFilter = "ALL",
                        MaxResults = 120
                    });
                }
                else if (directLogStore != null)
                {
                    IList<ConnectionRecord> liveConns = snap != null ? snap.ActiveConnections : null;
                    SecurityPolicyConfig pol = snap != null ? snap.Policy : null;
                    historyFlows = directLogStore.SearchConnectionHistory(liveConns, pol, new LogSearchCriteria
                    {
                        ProcessOrQuery = needle,
                        VerdictFilter = "ALL",
                        MaxResults = 120
                    });
                }
                else if (snap != null && snap.ActiveConnections != null)
                {
                    historyFlows = snap.ActiveConnections;
                }

                if (historyFlows != null)
                {
                    for (int pass = 0; pass < 2 && candidateFlows.Count < 4; pass++)
                    {
                        for (int i = 0; i < historyFlows.Count && candidateFlows.Count < 4; i++)
                        {
                            ConnectionRecord c = historyFlows[i];
                            if (c == null) continue;
                            bool isBlk = string.Equals(c.Verdict, "BLOCKED", StringComparison.OrdinalIgnoreCase);
                            if ((pass == 0 && !isBlk) || (pass == 1 && isBlk)) continue;

                            bool match = isBrowser
                                ? (!string.IsNullOrEmpty(needle) && c.ProcessDisplay != null && c.ProcessDisplay.IndexOf(needle, StringComparison.OrdinalIgnoreCase) >= 0)
                                : ((targetPid > 0 && c.ProcessId == targetPid) || (!string.IsNullOrEmpty(needle) && c.ProcessDisplay != null && c.ProcessDisplay.IndexOf(needle, StringComparison.OrdinalIgnoreCase) >= 0));
                            if (!match) continue;

                            string epKey = c.DestinationEndpoint ?? c.RemoteIp;
                            if (string.IsNullOrEmpty(epKey) || !seenNet.Add(epKey)) continue;
                            candidateFlows.Add(c);
                        }
                    }
                }
            }
            catch { }

            // 2. Read Browser URL History (both targeted around blocked flow timestamps AND recent chronological log!)
            List<DateTime> targetFlowTimes = new List<DateTime>();
            for (int i = 0; i < candidateFlows.Count; i++)
            {
                ConnectionRecord cf = candidateFlows[i];
                DateTime ft = ParseFlowTimestampLocal(cf.TimestampUtcIso, cf.DateTimeLocal, cf.TimestampLocal);
                targetFlowTimes.Add(ft);
            }

            List<BrowserVisitEntry> recentVisits = isBrowser
                ? TryReadRecentBrowserVisits(exeFileName, targetFlowTimes)
                : new List<BrowserVisitEntry>();

            if (isBrowser)
            {
                EnrichBrowserRoleDescription(report, exeFileName, recentVisits);
            }

            Dictionary<string, SiteAdFrameForensics> adCacheByRoot = new Dictionary<string, SiteAdFrameForensics>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, string> websiteNodeIds = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, string> adFrameNodeIds = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, string> visitKeyToBlockedSummary = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

            string firstWebSummary = null;
            string firstTriggerSummary = null;
            string firstAdIdSummary = null;
            string firstFrameSummary = null;

            for (int i = 0; i < candidateFlows.Count; i++)
            {
                ConnectionRecord flow = candidateFlows[i];
                bool isBlk = string.Equals(flow.Verdict, "BLOCKED", StringComparison.OrdinalIgnoreCase);
                string ep = flow.DestinationEndpoint ?? flow.RemoteIp;
                string dom = (!string.IsNullOrEmpty(flow.Domain) && flow.Domain != "—") ? flow.Domain : "";
                DateTime flowLocal = ParseFlowTimestampLocal(flow.TimestampUtcIso, flow.DateTimeLocal, flow.TimestampLocal);
                bool isExternalFlow = !IsLocalOrLoopbackHost(flow.RemoteIp) && !IsLocalOrLoopbackHost(dom);

                BrowserVisitEntry matchedVisit = isBrowser
                    ? MatchOriginatingVisit(recentVisits, flowLocal, dom, isExternalFlow)
                    : null;

                string fromNodeId = targetId;
                string edgeLabel = isBlk ? "BlockedConnection" : "NetworkConnection";
                string causeDetail = flow.Reason ?? flow.ServiceLabel ?? "Direct Socket";
                int netTier = 2;

                if (matchedVisit != null)
                {
                    string vKey = matchedVisit.Url + "|" + matchedVisit.VisitLocal.ToString("yyyyMMddHHmmss");
                    string flowBadge = string.Format("{0}: {1}",
                        isBlk ? "BLOCKED" : "CONNECTED",
                        !string.IsNullOrEmpty(dom) ? (dom + " (" + ep + ")") : ep);
                    if (!visitKeyToBlockedSummary.ContainsKey(vKey) || isBlk)
                    {
                        visitKeyToBlockedSummary[vKey] = flowBadge;
                    }

                    string siteRoot = GetRegisteredDomainRoot(matchedVisit.Host);
                    SiteAdFrameForensics siteForensics = null;
                    if (!string.IsNullOrEmpty(siteRoot))
                    {
                        if (!adCacheByRoot.TryGetValue(siteRoot, out siteForensics))
                        {
                            siteForensics = TryInspectChromiumAdAndFrameCache(matchedVisit.ProfileDir, siteRoot);
                            adCacheByRoot[siteRoot] = siteForensics;
                        }
                    }

                    string wNodeId;
                    if (!websiteNodeIds.TryGetValue(matchedVisit.Host, out wNodeId))
                    {
                        wNodeId = "web_" + websiteNodeIds.Count;
                        websiteNodeIds[matchedVisit.Host] = wNodeId;
                        string webFull = string.Format(
                            "Website Host:         {0}\n" +
                            "Full URL Accessed:    {1}\n" +
                            "Webpage Title:        {2}\n" +
                            "Visit Timestamp:      {3}\n" +
                            "Browser Profile Dir:  {4}\n" +
                            "Correlated Flow:      {5}",
                            matchedVisit.Host,
                            matchedVisit.Url,
                            string.IsNullOrEmpty(matchedVisit.Title) ? "—" : matchedVisit.Title,
                            matchedVisit.VisitLocal.ToString("yyyy-MM-dd HH:mm:ss"),
                            string.IsNullOrEmpty(matchedVisit.ProfileDir) ? "Default" : matchedVisit.ProfileDir,
                            flowBadge);

                        report.GraphNodes.Add(new ForensicGraphNode
                        {
                            Id = wNodeId,
                            Kind = "Website",
                            Tier = 2,
                            Pid = 0,
                            Title = "Website: " + matchedVisit.Host,
                            Subtitle = !string.IsNullOrEmpty(matchedVisit.Title) ? TruncateEnd(matchedVisit.Title, 44) : "User Page Navigation",
                            DetailLine1 = "URL: " + TruncateEnd(matchedVisit.Url, 50),
                            DetailLine2 = "Visited: " + matchedVisit.VisitLocal.ToString("yyyy-MM-dd HH:mm:ss"),
                            Callout = "WEBSITE ACCESSED",
                            Tooltip = webFull,
                            FullDetailsText = webFull
                        });
                        report.GraphEdges.Add(new ForensicGraphEdge
                        {
                            FromId = targetId,
                            ToId = wNodeId,
                            Label = "WebsiteVisited",
                            IsDashed = false
                        });
                    }

                    string shortEdge;
                    string longCause;
                    ClassifyWebConnectionTrigger(matchedVisit.Host, dom, flow.RemoteIp, flow.CountryCode, isBlk, out shortEdge, out longCause);

                    bool isAdOrTrackerEdge = shortEdge.IndexOf("Ad", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                             shortEdge.IndexOf("Tracker", StringComparison.OrdinalIgnoreCase) >= 0;

                    if ((siteForensics != null && siteForensics.HasAdActivity && (isAdOrTrackerEdge || isBlk)) ||
                        (isBlk && isAdOrTrackerEdge && siteForensics != null && (siteForensics.DomFrames.Count > 0 || siteForensics.SubframeUrls.Count > 0)))
                    {
                        string afNodeId;
                        if (!adFrameNodeIds.TryGetValue(siteRoot, out afNodeId))
                        {
                            afNodeId = "adframe_" + adFrameNodeIds.Count;
                            adFrameNodeIds[siteRoot] = afNodeId;

                            string primaryFrame = siteForensics.SubframeUrls.Count > 0
                                ? siteForensics.SubframeUrls[0]
                                : (siteForensics.DomFrames.Count > 0 ? siteForensics.DomFrames[0] : "Embedded RTB Ad / Sync Iframe");
                            string secondaryFrame = siteForensics.DomFrames.Count > 0
                                ? ("Slot Frame: " + string.Join(", ", siteForensics.DomFrames.ToArray()))
                                : (siteForensics.SubframeUrls.Count > 1 ? ("SafeFrame: " + siteForensics.SubframeUrls[1]) : "Cross-Origin Ad / Cookie-Sync Subframe");
                            string adIdTxt = siteForensics.FormatAdIdLine();
                            string fullAdBody = siteForensics.BuildFullUntruncatedReport(
                                matchedVisit.Url,
                                matchedVisit.Title,
                                matchedVisit.VisitLocal.ToString("yyyy-MM-dd HH:mm:ss"),
                                flowBadge);

                            report.GraphNodes.Add(new ForensicGraphNode
                            {
                                Id = afNodeId,
                                Kind = "AdFrame",
                                Tier = 3,
                                Pid = 0,
                                Title = "Ad Frame: " + TruncateEnd(primaryFrame, 42),
                                Subtitle = TruncateEnd(secondaryFrame, 50),
                                DetailLine1 = "Ad ID: " + TruncateEnd(adIdTxt, 52),
                                DetailLine2 = "Page: " + matchedVisit.Host + " (Click card for all IDs & frames)",
                                Callout = "PAGE AD / IFRAME CONTAINER",
                                Tooltip = fullAdBody,
                                FullDetailsText = fullAdBody
                            });
                            report.GraphEdges.Add(new ForensicGraphEdge
                            {
                                FromId = wNodeId,
                                ToId = afNodeId,
                                Label = "AdIframeLoaded",
                                IsDashed = false
                            });
                        }
                        fromNodeId = afNodeId;
                        edgeLabel = shortEdge;
                        causeDetail = longCause;
                        netTier = 4;
                    }
                    else
                    {
                        fromNodeId = wNodeId;
                        edgeLabel = shortEdge;
                        causeDetail = longCause;
                        netTier = 3;
                    }

                    if (firstWebSummary == null || isBlk)
                    {
                        firstWebSummary = string.Format("{0} — \"{1}\" ({2})",
                            matchedVisit.Url,
                            !string.IsNullOrEmpty(matchedVisit.Title) ? TruncateEnd(matchedVisit.Title, 42) : matchedVisit.Host,
                            matchedVisit.VisitLocal.ToString("yyyy-MM-dd HH:mm:ss"));
                        firstTriggerSummary = string.Format("{0} -> {1} [{2}]",
                            longCause,
                            !string.IsNullOrEmpty(dom) ? (dom + " (" + ep + ")") : ep,
                            flow.Verdict);
                        if (siteForensics != null && (siteForensics.HasAdActivity || isAdOrTrackerEdge))
                        {
                            firstAdIdSummary = siteForensics.FormatAdIdLine();
                            firstFrameSummary = siteForensics.FormatFrameLine();
                        }
                        else if (isAdOrTrackerEdge)
                        {
                            firstAdIdSummary = "RTB Cookie-Sync Pixel (Blocked pre-TLS before payload)";
                            firstFrameSummary = "3rd-Party Ad/SSP Subresource on " + matchedVisit.Host;
                        }
                    }
                }

                string nid = "net_" + i;
                string head = !string.IsNullOrEmpty(dom) ? string.Format("{0} ({1})", dom, ep) : ep;
                string netFull = string.Format(
                    "Verdict:              {0}\n" +
                    "Destination Endpoint: {1}\n" +
                    "Domain / Hostname:    {2}\n" +
                    "Remote IP & Port:     {3}:{4}\n" +
                    "Source Endpoint:      {5}\n" +
                    "Direction & Protocol: {6} {7} ({8})\n" +
                    "Country & Region:     {9} ({10})\n" +
                    "Policy / Rule Reason: {11}\n" +
                    "Flow Timestamp:       {12}\n\n" +
                    "Causal Trigger / Attribution:\n{13}",
                    flow.Verdict,
                    ep,
                    string.IsNullOrEmpty(dom) ? "—" : dom,
                    flow.RemoteIp,
                    flow.RemotePort,
                    string.IsNullOrEmpty(flow.SourceEndpoint) ? "—" : flow.SourceEndpoint,
                    flow.Direction,
                    flow.Protocol,
                    flow.ServiceLabel ?? "—",
                    flow.CountryCode ?? "—",
                    flow.CountryName ?? "—",
                    flow.Reason ?? "—",
                    flowLocal.ToString("yyyy-MM-dd HH:mm:ss"),
                    causeDetail);

                report.GraphNodes.Add(new ForensicGraphNode
                {
                    Id = nid,
                    Kind = isBlk ? "NetBlocked" : "NetAllowed",
                    Tier = netTier,
                    Pid = 0,
                    Title = (isBlk ? "BLOCKED: " : "Endpoint: ") + head,
                    Subtitle = string.Format("{0} · {1}", flow.CountryCode ?? "NET", flow.Reason ?? flow.ServiceLabel ?? flow.Protocol),
                    DetailLine1 = "Trigger: " + TruncateEnd(causeDetail, 52),
                    DetailLine2 = string.Format("Flow: {0} {1} -> {2} @ {3}", flow.Direction, flow.Protocol, ep, flowLocal.ToString("HH:mm:ss")),
                    Callout = isBlk ? "BLOCKED DESTINATION" : "NETWORK CONNECTION",
                    Tooltip = netFull,
                    FullDetailsText = netFull
                });
                report.GraphEdges.Add(new ForensicGraphEdge
                {
                    FromId = fromNodeId,
                    ToId = nid,
                    Label = edgeLabel,
                    IsSpine = false,
                    IsDashed = isBlk,
                    IsBlocked = isBlk
                });
            }

            // 3. Populate full Browser URL History table (with correlated BLOCKED triggers pinned first!)
            if (isBrowser && recentVisits.Count > 0)
            {
                List<ForensicBrowserUrlEntry> pinnedBlocked = new List<ForensicBrowserUrlEntry>();
                List<ForensicBrowserUrlEntry> regularRows = new List<ForensicBrowserUrlEntry>();

                for (int i = 0; i < recentVisits.Count; i++)
                {
                    BrowserVisitEntry v = recentVisits[i];
                    string vKey = v.Url + "|" + v.VisitLocal.ToString("yyyyMMddHHmmss");
                    string corr;
                    bool hasCorr = visitKeyToBlockedSummary.TryGetValue(vKey, out corr);
                    bool isBlkCorr = hasCorr && corr.StartsWith("BLOCKED", StringComparison.OrdinalIgnoreCase);

                    if (!isBlkCorr && !hasCorr && regularRows.Count >= 75)
                    {
                        continue;
                    }

                    string root = GetRegisteredDomainRoot(v.Host);
                    SiteAdFrameForensics sf = null;
                    if (!string.IsNullOrEmpty(root) && !IsLocalOrLoopbackHost(v.Host))
                    {
                        if (!adCacheByRoot.TryGetValue(root, out sf) && (hasCorr || adCacheByRoot.Count < 6))
                        {
                            sf = TryInspectChromiumAdAndFrameCache(v.ProfileDir, root);
                            adCacheByRoot[root] = sf;
                        }
                    }

                    string adSummary = "—";
                    string frameSummary = IsLocalOrLoopbackHost(v.Host) ? "Local Loopback Tab" : "Top-Level Document";
                    if (sf != null && sf.HasAdActivity)
                    {
                        adSummary = "YES (Ad/RTB) · " + sf.FormatAdIdLine();
                        frameSummary = sf.FormatFrameLine();
                    }

                    ForensicBrowserUrlEntry entry = new ForensicBrowserUrlEntry
                    {
                        VisitTimeLocal = v.VisitLocal.ToString("yyyy-MM-dd HH:mm:ss"),
                        StatusBadge = isBlkCorr ? "INITIATED BLOCK" : (hasCorr ? "ACTIVE FLOW" : "URL VISITED"),
                        Url = v.Url,
                        Host = v.Host,
                        PageTitle = !string.IsNullOrEmpty(v.Title) ? v.Title : v.Host,
                        AdAndIdSummary = adSummary,
                        PageFrameSummary = frameSummary,
                        CorrelatedEndpoint = hasCorr ? corr : "—"
                    };

                    if (isBlkCorr)
                    {
                        pinnedBlocked.Add(entry);
                        report.ExecutionHistory.Insert(0, new ForensicHistoryEntry
                        {
                            TimestampLocal = entry.VisitTimeLocal,
                            Source = "Browser URL -> Block",
                            Detail = string.Format("Visited {0} -> {1} | Ad ID: {2} | Frame: {3}",
                                v.Url, corr, TruncateEnd(adSummary, 55), TruncateEnd(frameSummary, 55))
                        });
                    }
                    else
                    {
                        regularRows.Add(entry);
                    }
                }

                report.BrowserUrlHistory.AddRange(pinnedBlocked);
                report.BrowserUrlHistory.AddRange(regularRows);

                if (candidateFlows.Count == 0)
                {
                    BrowserVisitEntry topVisit = recentVisits[0];
                    string webId = "web_0";
                    report.GraphNodes.Add(new ForensicGraphNode
                    {
                        Id = webId,
                        Kind = "Website",
                        Tier = 2,
                        Pid = 0,
                        Title = "Website: " + topVisit.Host,
                        Subtitle = !string.IsNullOrEmpty(topVisit.Title) ? TruncateEnd(topVisit.Title, 44) : "Browser Navigation",
                        DetailLine1 = "URL: " + TruncateEnd(topVisit.Url, 48),
                        DetailLine2 = "Visited: " + topVisit.VisitLocal.ToString("yyyy-MM-dd HH:mm:ss"),
                        Callout = "WEBSITE VISITED",
                        Tooltip = string.Format("Website Visited: {0}\nTitle: {1}\nTime: {2}", topVisit.Url, topVisit.Title, topVisit.VisitLocal.ToString("yyyy-MM-dd HH:mm:ss"))
                    });
                    report.GraphEdges.Add(new ForensicGraphEdge
                    {
                        FromId = targetId,
                        ToId = webId,
                        Label = "WebsiteAccessed",
                        IsDashed = false
                    });
                }
            }

            if (!string.IsNullOrEmpty(firstWebSummary))
            {
                report.WebsiteVisitedSummary = firstWebSummary;
                report.WebTriggerSummary = firstTriggerSummary;
                report.AdIdSummary = firstAdIdSummary ?? "—";
                report.PageFrameSummary = firstFrameSummary ?? "Top-Level Document Frame";
                report.ServiceDescription = string.Format("Website Accessed: {0}\nTrigger: {1}\nAd ID: {2}\nFrame: {3}",
                    firstWebSummary, firstTriggerSummary, report.AdIdSummary, report.PageFrameSummary);
            }
            else if (isBrowser && recentVisits.Count > 0)
            {
                BrowserVisitEntry latest = recentVisits[0];
                for (int i = 0; i < recentVisits.Count; i++)
                {
                    if (!IsLocalOrLoopbackHost(recentVisits[i].Host))
                    {
                        latest = recentVisits[i];
                        break;
                    }
                }
                report.WebsiteVisitedSummary = string.Format("{0} — \"{1}\" ({2})",
                    latest.Url,
                    !string.IsNullOrEmpty(latest.Title) ? TruncateEnd(latest.Title, 42) : latest.Host,
                    latest.VisitLocal.ToString("yyyy-MM-dd HH:mm:ss"));
                report.WebTriggerSummary = "Browser URL history loaded (" + report.BrowserUrlHistory.Count + " URLs)";
                string lRoot = GetRegisteredDomainRoot(latest.Host);
                SiteAdFrameForensics lSf;
                if (!string.IsNullOrEmpty(lRoot) && adCacheByRoot.TryGetValue(lRoot, out lSf) && lSf.HasAdActivity)
                {
                    report.AdIdSummary = lSf.FormatAdIdLine();
                    report.PageFrameSummary = lSf.FormatFrameLine();
                }
                else
                {
                    report.AdIdSummary = "—";
                    report.PageFrameSummary = "Top-Level Document Frame";
                }
            }
        }

        private static bool IsWebBrowserExecutable(string exeFileName)
        {
            if (string.IsNullOrEmpty(exeFileName)) return false;
            string l = exeFileName.ToLowerInvariant();
            return l == "chrome.exe" || l == "msedge.exe" || l == "brave.exe" ||
                   l == "vivaldi.exe" || l == "opera.exe" || l == "firefox.exe";
        }

        private static void EnrichBrowserRoleDescription(ProcessForensicReport report, string exeFileName, List<BrowserVisitEntry> visits)
        {
            string browserLabel = "Web Browser";
            string low = (exeFileName ?? "").ToLowerInvariant();
            if (low == "chrome.exe") browserLabel = "Google Chrome";
            else if (low == "msedge.exe") browserLabel = "Microsoft Edge";
            else if (low == "brave.exe") browserLabel = "Brave Browser";
            else if (low == "firefox.exe") browserLabel = "Mozilla Firefox";

            string cmd = report.CommandLine ?? "";
            string role = "Main Browser UI Process";
            if (cmd.IndexOf("network.mojom.NetworkService", StringComparison.OrdinalIgnoreCase) >= 0)
                role = "Network Service Socket Process (handles all tab HTTP/TLS connections)";
            else if (cmd.IndexOf("--type=renderer", StringComparison.OrdinalIgnoreCase) >= 0)
                role = "Sandboxed Tab Renderer Process";
            else if (cmd.IndexOf("--type=gpu-process", StringComparison.OrdinalIgnoreCase) >= 0)
                role = "GPU Compositor Process";
            else if (cmd.IndexOf("--type=utility", StringComparison.OrdinalIgnoreCase) >= 0)
                role = "Browser Utility Subprocess";

            if (report.AssociatedService == null || report.AssociatedService.StartsWith("None", StringComparison.OrdinalIgnoreCase))
            {
                report.AssociatedService = browserLabel + " — " + role;
                report.ServiceDescription = visits != null && visits.Count > 0
                    ? ("Latest Website Accessed: " + visits[0].Url + (!string.IsNullOrEmpty(visits[0].Title) ? (" (\"" + TruncateEnd(visits[0].Title, 48) + "\")") : ""))
                    : (browserLabel + " user-mode application (" + role + ").");
            }
        }

        private static List<BrowserVisitEntry> TryReadRecentBrowserVisits(string exeFileName, List<DateTime> targetFlowLocals)
        {
            List<BrowserVisitEntry> visits = new List<BrowserVisitEntry>();
            string low = (exeFileName ?? "").ToLowerInvariant();

            List<string> candidateDbPaths = new List<string>();
            List<string> localAppDirs = new List<string>();
            List<string> roamingAppDirs = new List<string>();

            string curLocal = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (!string.IsNullOrEmpty(curLocal) && Directory.Exists(curLocal)) localAppDirs.Add(curLocal);

            string curRoaming = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            if (!string.IsNullOrEmpty(curRoaming) && Directory.Exists(curRoaming)) roamingAppDirs.Add(curRoaming);

            try
            {
                string usersDir = Path.GetDirectoryName(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile));
                if (string.IsNullOrEmpty(usersDir) || !Directory.Exists(usersDir)) usersDir = @"C:\Users";
                if (Directory.Exists(usersDir))
                {
                    string[] userFolders = Directory.GetDirectories(usersDir);
                    for (int i = 0; i < userFolders.Length; i++)
                    {
                        string la = Path.Combine(userFolders[i], @"AppData\Local");
                        if (Directory.Exists(la) && !localAppDirs.Contains(la)) localAppDirs.Add(la);
                        string ra = Path.Combine(userFolders[i], @"AppData\Roaming");
                        if (Directory.Exists(ra) && !roamingAppDirs.Contains(ra)) roamingAppDirs.Add(ra);
                    }
                }
            }
            catch { }

            bool isFirefox = (low == "firefox.exe");
            if (!isFirefox)
            {
                string relUserData = @"Google\Chrome\User Data";
                if (low == "msedge.exe") relUserData = @"Microsoft\Edge\User Data";
                else if (low == "brave.exe") relUserData = @"BraveSoftware\Brave-Browser\User Data";
                else if (low == "vivaldi.exe") relUserData = @"Vivaldi\User Data";

                for (int i = 0; i < localAppDirs.Count; i++)
                {
                    string ud = Path.Combine(localAppDirs[i], relUserData);
                    if (!Directory.Exists(ud)) continue;
                    string defHist = Path.Combine(ud, @"Default\History");
                    if (File.Exists(defHist)) candidateDbPaths.Add(defHist);
                    try
                    {
                        string[] profs = Directory.GetDirectories(ud, "Profile *");
                        for (int p = 0; p < profs.Length; p++)
                        {
                            string ph = Path.Combine(profs[p], "History");
                            if (File.Exists(ph)) candidateDbPaths.Add(ph);
                        }
                    }
                    catch { }
                }
            }
            else
            {
                for (int i = 0; i < roamingAppDirs.Count; i++)
                {
                    string ffProfs = Path.Combine(roamingAppDirs[i], @"Mozilla\Firefox\Profiles");
                    if (!Directory.Exists(ffProfs)) continue;
                    try
                    {
                        string[] dirs = Directory.GetDirectories(ffProfs);
                        for (int d = 0; d < dirs.Length; d++)
                        {
                            string places = Path.Combine(dirs[d], "places.sqlite");
                            if (File.Exists(places)) candidateDbPaths.Add(places);
                        }
                    }
                    catch { }
                }
            }

            if (candidateDbPaths.Count == 0) return visits;

            candidateDbPaths.Sort(delegate(string a, string b)
            {
                DateTime ta = DateTime.MinValue, tb = DateTime.MinValue;
                try { ta = File.GetLastWriteTimeUtc(a); } catch { }
                try { tb = File.GetLastWriteTimeUtc(b); } catch { }
                return tb.CompareTo(ta);
            });

            HashSet<string> dedupUrlSec = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            int maxProfs = Math.Min(candidateDbPaths.Count, 3);

            for (int pIdx = 0; pIdx < maxProfs; pIdx++)
            {
                string dbPath = candidateDbPaths[pIdx];
                string profDir = Path.GetDirectoryName(dbPath);
                string tempCopy = Path.Combine(Path.GetTempPath(), "wspc_hist_" + Guid.NewGuid().ToString("N") + ".sqlite");
                try
                {
                    using (FileStream src = new FileStream(dbPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                    using (FileStream dst = new FileStream(tempCopy, FileMode.Create, FileAccess.Write, FileShare.None))
                    {
                        src.CopyTo(dst);
                    }

                    IntPtr db = IntPtr.Zero;
                    byte[] pathUtf8 = Encoding.UTF8.GetBytes(tempCopy + "\0");
                    if (sqlite3_open_v2(pathUtf8, out db, SQLITE_OPEN_READONLY, IntPtr.Zero) == 0 && db != IntPtr.Zero)
                    {
                        try
                        {
                            // A. Targeted time-window queries around every blocked/alerted flow timestamp so historical blocks (e.g. news-portal.example.com -> rtb-pixel.example.ru) are ALWAYS found!
                            if (targetFlowLocals != null)
                            {
                                for (int t = 0; t < targetFlowLocals.Count; t++)
                                {
                                    DateTime winStartUtc = targetFlowLocals[t].ToUniversalTime().AddMinutes(-25);
                                    DateTime winEndUtc = targetFlowLocals[t].ToUniversalTime().AddMinutes(2);
                                    string winSql;
                                    if (isFirefox)
                                    {
                                        long ff0 = (winStartUtc.Ticks - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc).Ticks) / 10L;
                                        long ff1 = (winEndUtc.Ticks - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc).Ticks) / 10L;
                                        winSql = string.Format(CultureInfo.InvariantCulture,
                                            "SELECT p.url, p.title, h.visit_date FROM moz_historyvisits h JOIN moz_places p ON h.place_id = p.id WHERE h.visit_date BETWEEN {0} AND {1} ORDER BY h.visit_date DESC LIMIT 60;",
                                            ff0, ff1);
                                    }
                                    else
                                    {
                                        long cr0 = winStartUtc.ToFileTimeUtc() / 10L;
                                        long cr1 = winEndUtc.ToFileTimeUtc() / 10L;
                                        winSql = string.Format(CultureInfo.InvariantCulture,
                                            "SELECT u.url, u.title, v.visit_time FROM visits v JOIN urls u ON v.url = u.id WHERE v.visit_time BETWEEN {0} AND {1} ORDER BY v.visit_time DESC LIMIT 60;",
                                            cr0, cr1);
                                    }
                                    ExecuteHistorySqlIntoList(db, winSql, isFirefox, profDir, dedupUrlSec, visits, 200);
                                }
                            }

                            // B. Recent chronological external + general URL history log (primary active profile)
                            if (pIdx == 0)
                            {
                                string extSql = isFirefox
                                    ? "SELECT p.url, p.title, h.visit_date FROM moz_historyvisits h JOIN moz_places p ON h.place_id = p.id WHERE p.url NOT LIKE 'http://127.0.0.1%' AND p.url NOT LIKE 'http://localhost%' ORDER BY h.visit_date DESC LIMIT 80;"
                                    : "SELECT u.url, u.title, v.visit_time FROM visits v JOIN urls u ON v.url = u.id WHERE u.url NOT LIKE 'http://127.0.0.1%' AND u.url NOT LIKE 'http://localhost%' ORDER BY v.visit_time DESC LIMIT 80;";
                                ExecuteHistorySqlIntoList(db, extSql, isFirefox, profDir, dedupUrlSec, visits, 220);

                                string recentSql = isFirefox
                                    ? "SELECT p.url, p.title, h.visit_date FROM moz_historyvisits h JOIN moz_places p ON h.place_id = p.id ORDER BY h.visit_date DESC LIMIT 60;"
                                    : "SELECT u.url, u.title, v.visit_time FROM visits v JOIN urls u ON v.url = u.id ORDER BY v.visit_time DESC LIMIT 60;";
                                ExecuteHistorySqlIntoList(db, recentSql, isFirefox, profDir, dedupUrlSec, visits, 260);
                            }
                        }
                        finally
                        {
                            sqlite3_close(db);
                        }
                    }
                }
                catch { }
                finally
                {
                    try { if (File.Exists(tempCopy)) File.Delete(tempCopy); } catch { }
                }
            }

            visits.Sort(delegate(BrowserVisitEntry a, BrowserVisitEntry b)
            {
                return b.VisitLocal.CompareTo(a.VisitLocal);
            });
            return visits;
        }

        private static void ExecuteHistorySqlIntoList(
            IntPtr db,
            string sql,
            bool isFirefox,
            string profDir,
            HashSet<string> dedupUrlSec,
            List<BrowserVisitEntry> sink,
            int cap)
        {
            if (sink.Count >= cap) return;
            IntPtr stmt = IntPtr.Zero;
            IntPtr tail;
            byte[] sqlUtf8 = Encoding.UTF8.GetBytes(sql + "\0");
            if (sqlite3_prepare_v2(db, sqlUtf8, sqlUtf8.Length - 1, out stmt, out tail) != 0 || stmt == IntPtr.Zero)
                return;

            try
            {
                while (sqlite3_step(stmt) == SQLITE_ROW && sink.Count < cap)
                {
                    string url = ReadUtf8Ptr(sqlite3_column_text(stmt, 0));
                    string title = ReadUtf8Ptr(sqlite3_column_text(stmt, 1));
                    long rawTime = sqlite3_column_int64(stmt, 2);

                    if (string.IsNullOrEmpty(url)) continue;
                    if (!url.StartsWith("http://", StringComparison.OrdinalIgnoreCase) &&
                        !url.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    Uri uri;
                    if (!Uri.TryCreate(url, UriKind.Absolute, out uri) || string.IsNullOrEmpty(uri.Host))
                        continue;

                    DateTime visitLocal = isFirefox
                        ? new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc).AddTicks(rawTime * 10L).ToLocalTime()
                        : DateTime.FromFileTimeUtc(rawTime * 10L).ToLocalTime();

                    string dedupKey = url + "|" + visitLocal.ToString("yyyyMMddHHmmss");
                    if (!dedupUrlSec.Add(dedupKey)) continue;

                    sink.Add(new BrowserVisitEntry
                    {
                        Url = url,
                        Host = uri.Host,
                        Title = title ?? "",
                        VisitLocal = visitLocal,
                        ProfileDir = profDir
                    });
                }
            }
            finally
            {
                sqlite3_finalize(stmt);
            }
        }

        private static BrowserVisitEntry MatchOriginatingVisit(
            List<BrowserVisitEntry> visits,
            DateTime flowLocal,
            string flowDomain,
            bool isExternalFlow)
        {
            if (visits == null || visits.Count == 0) return null;

            // 1. Exact/root domain match within 30 minutes
            string flowRoot = GetRegisteredDomainRoot(flowDomain);
            if (!string.IsNullOrEmpty(flowRoot))
            {
                for (int i = 0; i < visits.Count; i++)
                {
                    BrowserVisitEntry v = visits[i];
                    if (string.Equals(GetRegisteredDomainRoot(v.Host), flowRoot, StringComparison.OrdinalIgnoreCase) &&
                        Math.Abs((flowLocal - v.VisitLocal).TotalMinutes) <= 30)
                    {
                        return v;
                    }
                }
            }

            // 2. Closest preceding external page visit within [flowLocal - 15m .. flowLocal + 10s]
            //    (Skip 127.0.0.1/localhost tabs & intermediate consent redirect bounces when attributing external internet callouts!)
            BrowserVisitEntry best = null;
            double bestScoreSec = double.MaxValue;
            for (int i = 0; i < visits.Count; i++)
            {
                BrowserVisitEntry v = visits[i];
                if (isExternalFlow && IsLocalOrLoopbackHost(v.Host)) continue;
                if (v.Host.StartsWith("guce.", StringComparison.OrdinalIgnoreCase) ||
                    v.Host.StartsWith("consent.", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                double deltaSec = (flowLocal - v.VisitLocal).TotalSeconds;
                if (deltaSec >= -8 && deltaSec <= 900)
                {
                    double score = Math.Abs(deltaSec);
                    if (score < bestScoreSec)
                    {
                        bestScoreSec = score;
                        best = v;
                    }
                }
            }

            if (best != null) return best;

            for (int i = 0; i < visits.Count; i++)
            {
                if (!isExternalFlow || !IsLocalOrLoopbackHost(visits[i].Host))
                {
                    return visits[i];
                }
            }
            return visits[0];
        }

        private static SiteAdFrameForensics TryInspectChromiumAdAndFrameCache(string profileDir, string siteRoot)
        {
            SiteAdFrameForensics res = new SiteAdFrameForensics();
            if (string.IsNullOrEmpty(profileDir) || string.IsNullOrEmpty(siteRoot)) return res;

            string cacheDir = Path.Combine(profileDir, @"Cache\Cache_Data");
            if (!Directory.Exists(cacheDir)) return res;

            HashSet<string> seenIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            HashSet<string> seenDomFrames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            HashSet<string> seenSubframes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            string needle1 = "_dk_https://" + siteRoot.ToLowerInvariant() + " ";
            string needle2 = "_dk_s_https://" + siteRoot.ToLowerInvariant() + " ";

            for (int d = 1; d <= 3; d++)
            {
                string blockFile = Path.Combine(cacheDir, "data_" + d);
                if (!File.Exists(blockFile)) continue;

                try
                {
                    byte[] raw;
                    using (FileStream fs = new FileStream(blockFile, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                    {
                        int maxRead = (int)Math.Min(fs.Length, 16 * 1024 * 1024);
                        raw = new byte[maxRead];
                        fs.Read(raw, 0, maxRead);
                    }

                    string ascii = Encoding.ASCII.GetString(raw);
                    ScanDoubleKeyEntries(ascii, needle1, false, res, seenIds, seenDomFrames, seenSubframes);
                    ScanDoubleKeyEntries(ascii, needle2, true, res, seenIds, seenDomFrames, seenSubframes);
                }
                catch { }
            }

            return res;
        }

        private static void ScanDoubleKeyEntries(
            string ascii,
            string needle,
            bool isSubframeKey,
            SiteAdFrameForensics res,
            HashSet<string> seenIds,
            HashSet<string> seenDomFrames,
            HashSet<string> seenSubframes)
        {
            int pos = 0;
            while ((pos = ascii.IndexOf(needle, pos, StringComparison.OrdinalIgnoreCase)) >= 0)
            {
                int start = pos + needle.Length;
                int end = start;
                int maxEnd = Math.Min(ascii.Length, pos + 720);
                while (end < maxEnd)
                {
                    char ch = ascii[end];
                    if (ch < 32 || ch > 126) break;
                    end++;
                }

                string rest = ascii.Substring(start, end - start);
                pos = end;

                int spaceIdx = rest.IndexOf(' ');
                if (spaceIdx <= 0 || spaceIdx + 1 >= rest.Length) continue;

                string frameOrigin = rest.Substring(0, spaceIdx).Trim();
                string resUrl = rest.Substring(spaceIdx + 1).Trim();
                string lowUrl = resUrl.ToLowerInvariant();

                bool looksLikeAd =
                    lowUrl.Contains("prebid") || lowUrl.Contains("safeframe") || lowUrl.Contains("opus-frame") ||
                    lowUrl.Contains("gampad/ads") || lowUrl.Contains("adsrvr.org") || lowUrl.Contains("doubleclick.net") ||
                    lowUrl.Contains("googlesyndication.com") || lowUrl.Contains("adsafeprotected.com") ||
                    lowUrl.Contains("pubmatic") || lowUrl.Contains("onetag") || lowUrl.Contains("rubicon") ||
                    lowUrl.Contains("criteo") || lowUrl.Contains("trustedstack") || lowUrl.Contains("cootlogix") ||
                    lowUrl.Contains("adnxs.com") || lowUrl.Contains("taboola.com") || lowUrl.Contains("yieldmo.com") ||
                    lowUrl.Contains("2mdn.net");

                if (!looksLikeAd) continue;
                res.HasAdActivity = true;

                // 1. Subframe (_dk_s_) HTML / SafeFrame / Prebid Cookie-Sync Iframes (Keep FULL untruncated URLs too!)
                if (isSubframeKey || lowUrl.Contains("safeframe") || lowUrl.Contains("opus-frame") || lowUrl.Contains("syncframe") || lowUrl.Contains("usync"))
                {
                    Uri u;
                    if (Uri.TryCreate(resUrl, UriKind.Absolute, out u))
                    {
                        string compactSub = u.Host + u.AbsolutePath;
                        if (!compactSub.EndsWith(".js", StringComparison.OrdinalIgnoreCase) &&
                            !compactSub.EndsWith(".css", StringComparison.OrdinalIgnoreCase) &&
                            !compactSub.EndsWith(".png", StringComparison.OrdinalIgnoreCase) &&
                            !compactSub.EndsWith(".jpg", StringComparison.OrdinalIgnoreCase) &&
                            seenSubframes.Add(compactSub) && res.SubframeUrls.Count < 24)
                        {
                            if (compactSub.IndexOf("opus-frame", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                compactSub.IndexOf("safeframe", StringComparison.OrdinalIgnoreCase) >= 0)
                            {
                                res.SubframeUrls.Insert(0, compactSub);
                                res.FullSubframeUrls.Insert(0, "[Frame Origin: " + frameOrigin + "]  " + resUrl);
                            }
                            else
                            {
                                res.SubframeUrls.Add(compactSub);
                                res.FullSubframeUrls.Add("[Frame Origin: " + frameOrigin + "]  " + resUrl);
                            }
                        }
                    }
                }

                if (res.SampleAdRequests.Count < 18 &&
                    (lowUrl.Contains("gampad/ads") || lowUrl.Contains("adsrvr.org") || lowUrl.Contains("adsafeprotected.com") ||
                     lowUrl.Contains("opus-frame") || lowUrl.Contains("safeframe") || lowUrl.Contains("prebid") ||
                     lowUrl.Contains("usync") || lowUrl.Contains("checksync") || lowUrl.Contains("pbs-iframe")))
                {
                    string sampleLine = "[" + frameOrigin + "] " + resUrl;
                    if (!res.SampleAdRequests.Contains(sampleLine))
                    {
                        res.SampleAdRequests.Add(sampleLine);
                    }
                }

                // 2. Extract DOM Ad Slot Iframe IDs (dids=sda-LREC3-iframe_1024~sda-LREC4-iframe_1024 & iu_parts=...)
                string didsVal = ExtractQueryToken(resUrl, "dids=");
                if (!string.IsNullOrEmpty(didsVal))
                {
                    string decodedDids = Uri.UnescapeDataString(didsVal);
                    string[] parts = decodedDids.Split('~', ',');
                    for (int k = 0; k < parts.Length; k++)
                    {
                        string slot = parts[k].Trim();
                        if (!string.IsNullOrEmpty(slot) && seenDomFrames.Add(slot) && res.DomFrames.Count < 16)
                        {
                            res.DomFrames.Add(slot);
                        }
                    }
                }
                string iuVal = ExtractQueryToken(resUrl, "iu_parts=");
                if (!string.IsNullOrEmpty(iuVal))
                {
                    string decodedIu = "/" + Uri.UnescapeDataString(iuVal).Replace(',', '/');
                    if (seenDomFrames.Add("AdUnit: " + decodedIu) && res.DomFrames.Count < 16)
                    {
                        res.DomFrames.Add("AdUnit: " + decodedIu);
                    }
                }

                // 3. Extract Full Untruncated Ad / Creative / Impression / Campaign / BidSwitch & Taboola Sync IDs
                AddExtractedId(resUrl, "crid=", "Creative ID (crid)=", res, seenIds);
                AddExtractedId(resUrl, "iid=", "Auction/Imp ID (iid)=", res, seenIds);
                AddExtractedId(resUrl, "ias_impId=", "IAS Impression ID=", res, seenIds);
                AddExtractedId(resUrl, "ias_campId=", "Campaign ID (ias_campId)=", res, seenIds);
                AddExtractedId(resUrl, "ias_placementId=", "Placement ID (ias_placementId)=", res, seenIds);
                AddExtractedId(resUrl, "ias_pubId=", "Publisher ID (ias_pubId)=", res, seenIds);
                AddExtractedId(resUrl, "ias_chanId=", "SSP Channel (ias_chanId)=", res, seenIds);
                AddExtractedId(resUrl, "dc_trk_aid=", "DoubleClick Ad ID (dc_trk_aid)=", res, seenIds);
                AddExtractedId(resUrl, "dc_trk_cid=", "DoubleClick Creative ID (dc_trk_cid)=", res, seenIds);
                AddExtractedId(resUrl, "bsw_param=", "BidSwitch Sync ID (bsw_param)=", res, seenIds);
                AddExtractedId(resUrl, "tbla_id=", "Taboola Sync ID (tbla_id)=", res, seenIds);
                AddExtractedId(resUrl, "pvsid=", "GAM PageView Session (pvsid)=", res, seenIds);
                AddExtractedId(resUrl, "correlator=", "GAM Correlator=", res, seenIds);
            }
        }

        private static void AddExtractedId(
            string url,
            string paramKey,
            string labelPrefix,
            SiteAdFrameForensics res,
            HashSet<string> seenIds)
        {
            if (res.AdIds.Count >= 32) return;
            string raw = ExtractQueryToken(url, paramKey);
            if (string.IsNullOrEmpty(raw) || raw == "-1" || raw.StartsWith("$", StringComparison.Ordinal) || raw.StartsWith("%24", StringComparison.OrdinalIgnoreCase))
                return;
            string val = Uri.UnescapeDataString(raw).Trim();
            if (string.IsNullOrEmpty(val)) return;
            string formatted = labelPrefix + val;
            if (seenIds.Add(formatted))
            {
                res.AdIds.Add(formatted);
            }
        }

        private static string ExtractQueryToken(string url, string keyWithEquals)
        {
            if (string.IsNullOrEmpty(url)) return null;
            int idx = url.IndexOf("?" + keyWithEquals, StringComparison.OrdinalIgnoreCase);
            if (idx < 0) idx = url.IndexOf("&" + keyWithEquals, StringComparison.OrdinalIgnoreCase);
            if (idx < 0) idx = url.IndexOf(";" + keyWithEquals, StringComparison.OrdinalIgnoreCase);
            if (idx < 0) return null;
            int valStart = idx + 1 + keyWithEquals.Length;
            if (valStart >= url.Length) return null;
            int valEnd = valStart;
            while (valEnd < url.Length)
            {
                char c = url[valEnd];
                if (c == '&' || c == ';' || c == '#' || c == ' ' || c == '"' || c == '\'') break;
                valEnd++;
            }
            return valEnd > valStart ? url.Substring(valStart, valEnd - valStart) : null;
        }

        private static void ClassifyWebConnectionTrigger(
            string visitedHost,
            string flowDomain,
            string flowIp,
            string countryCode,
            bool isBlocked,
            out string shortEdgeLabel,
            out string detailedCause)
        {
            string domLow = (flowDomain ?? "").ToLowerInvariant();
            string vRoot = GetRegisteredDomainRoot(visitedHost);
            string fRoot = GetRegisteredDomainRoot(flowDomain);

            if (!string.IsNullOrEmpty(vRoot) && string.Equals(vRoot, fRoot, StringComparison.OrdinalIgnoreCase))
            {
                shortEdgeLabel = "DirectPageLoad";
                detailedCause = "First-party page load / API request on " + visitedHost;
                return;
            }

            string[] adRtbTokens = new string[]
            {
                "ssp", "rtb", "adsystem", "doubleclick", "googlesyndication", "adnxs", "rubicon",
                "pubmatic", "criteo", "openx", "taboola", "outbrain", "adsrvr", "bidswitch",
                "adfox", "adriver", "mgid", "popads", "propeller", "adform", "casalemedia",
                "smartadserver", "mediamath", "indexww", "3lift", "moatads", "adsafeprotected"
            };
            for (int i = 0; i < adRtbTokens.Length; i++)
            {
                if (domLow.Contains(adRtbTokens[i]))
                {
                    shortEdgeLabel = "Ad-Exchange / RTB Pixel";
                    detailedCause = "Embedded RTB Ad-Exchange / Cookie-Sync Pixel on " + visitedHost;
                    return;
                }
            }

            string[] trackerTokens = new string[]
            {
                "mc.yandex", "analytics", "telemetry", "metrics", "clarity", "pixel", "hotjar",
                "scorecardresearch", "quantserve", "demdex", "krxd", "bluekai", "omtrdc"
            };
            for (int i = 0; i < trackerTokens.Length; i++)
            {
                if (domLow.Contains(trackerTokens[i]))
                {
                    shortEdgeLabel = "3rd-Party Tracker Script";
                    detailedCause = "Embedded 3rd-Party Analytics / Tracking Beacon on " + visitedHost;
                    return;
                }
            }

            string[] cdnTokens = new string[]
            {
                "cdn", "cloudfront", "akamai", "fastly", "gstatic", "ytimg", "fbcdn", "static", "assets"
            };
            for (int i = 0; i < cdnTokens.Length; i++)
            {
                if (domLow.Contains(cdnTokens[i]))
                {
                    shortEdgeLabel = "CDN / Subresource";
                    detailedCause = "Embedded CDN / Media Subresource loaded by " + visitedHost;
                    return;
                }
            }

            if (isBlocked)
            {
                shortEdgeLabel = "3rd-Party Ad / Script Callout";
                detailedCause = string.Format("Cross-origin 3rd-party ad/script callout from {0} to {1} region",
                    visitedHost, !string.IsNullOrEmpty(countryCode) ? countryCode : "blocked");
            }
            else
            {
                shortEdgeLabel = "3rd-Party Subresource";
                detailedCause = "Cross-origin 3rd-party subresource requested while viewing " + visitedHost;
            }
        }

        private static string GetRegisteredDomainRoot(string host)
        {
            if (string.IsNullOrEmpty(host)) return "";
            string clean = host.Trim().TrimEnd('.').ToLowerInvariant();
            string[] parts = clean.Split('.');
            if (parts.Length <= 2) return clean;
            return parts[parts.Length - 2] + "." + parts[parts.Length - 1];
        }

        private static string ReadUtf8Ptr(IntPtr ptr)
        {
            if (ptr == IntPtr.Zero) return "";
            int len = 0;
            while (Marshal.ReadByte(ptr, len) != 0 && len < 4096) len++;
            if (len == 0) return "";
            byte[] buf = new byte[len];
            Marshal.Copy(ptr, buf, 0, len);
            return Encoding.UTF8.GetString(buf);
        }

        private static string TryQueryWmiCommandLine(int pid)
        {
            if (pid <= 4) return "";
            try
            {
                using (ManagementObjectSearcher s = new ManagementObjectSearcher("SELECT CommandLine FROM Win32_Process WHERE ProcessId = " + pid))
                using (ManagementObjectCollection cols = s.Get())
                {
                    foreach (ManagementObject mo in cols)
                    {
                        using (mo)
                        {
                            if (mo["CommandLine"] != null) return mo["CommandLine"].ToString().Trim();
                        }
                    }
                }
            }
            catch { }
            return "";
        }

        private static string TruncateMiddle(string s, int maxLen)
        {
            if (string.IsNullOrEmpty(s) || s.Length <= maxLen) return s ?? "";
            int head = (maxLen - 3) / 2;
            int tail = maxLen - 3 - head;
            return s.Substring(0, head) + "..." + s.Substring(s.Length - tail);
        }

        private static string TruncateEnd(string s, int maxLen)
        {
            if (string.IsNullOrEmpty(s) || s.Length <= maxLen) return s ?? "";
            return s.Substring(0, maxLen - 3) + "...";
        }

        private static void TryCollectHistoricalChildProcesses(int targetPid, string exeFileName, List<SnapProc> sink)
        {
            // Optional read-only check of Sysmon Event 1 or Security 4688 for exited child processes spawned by targetPid
            string[] channels = new string[] { "Microsoft-Windows-Sysmon/Operational", "Security" };
            int[] eventIds = new int[] { 1, 4688 };

            for (int ch = 0; ch < channels.Length && sink.Count < 3; ch++)
            {
                try
                {
                    string xpath = "*[System[(EventID=" + eventIds[ch] + ")]]";
                    EventLogQuery eq = new EventLogQuery(channels[ch], PathType.LogName, xpath);
                    eq.ReverseDirection = true;
                    using (EventLogReader rdr = new EventLogReader(eq))
                    {
                        int scanned = 0;
                        string hexPid = "0x" + targetPid.ToString("x");
                        string decPidTag = ">" + targetPid.ToString() + "<";
                        for (EventRecord ev = rdr.ReadEvent(); ev != null && scanned < 120 && sink.Count < 3; ev = rdr.ReadEvent(), scanned++)
                        {
                            using (ev)
                            {
                                string xml = "";
                                try { xml = ev.ToXml(); } catch { }
                                if (string.IsNullOrEmpty(xml)) continue;

                                if (xml.IndexOf(hexPid, StringComparison.OrdinalIgnoreCase) < 0 &&
                                    xml.IndexOf(decPidTag, StringComparison.Ordinal) < 0)
                                {
                                    continue;
                                }

                                // Extract NewProcessName or Image
                                string childImg = ExtractXmlDataField(xml, ch == 0 ? "Image" : "NewProcessName");
                                string parentField = ExtractXmlDataField(xml, ch == 0 ? "ParentProcessId" : "ProcessId");
                                if (string.IsNullOrEmpty(childImg) || string.IsNullOrEmpty(parentField)) continue;

                                int parsedParent = 0;
                                if (parentField.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
                                    int.TryParse(parentField.Substring(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out parsedParent);
                                else
                                    int.TryParse(parentField, out parsedParent);

                                if (parsedParent == targetPid)
                                {
                                    string childLeaf = Path.GetFileName(childImg);
                                    bool dup = false;
                                    for (int k = 0; k < sink.Count; k++)
                                    {
                                        if (string.Equals(sink[k].ExeName, childLeaf, StringComparison.OrdinalIgnoreCase))
                                        {
                                            dup = true;
                                            break;
                                        }
                                    }
                                    if (!dup)
                                    {
                                        sink.Add(new SnapProc { Pid = 0, ParentPid = targetPid, ExeName = childLeaf });
                                    }
                                }
                            }
                        }
                    }
                }
                catch { }
            }
        }

        private static string ExtractXmlDataField(string xml, string fieldName)
        {
            string marker = "Name='" + fieldName + "'>";
            int idx = xml.IndexOf(marker, StringComparison.OrdinalIgnoreCase);
            if (idx < 0)
            {
                marker = "Name=\"" + fieldName + "\">";
                idx = xml.IndexOf(marker, StringComparison.OrdinalIgnoreCase);
            }
            if (idx < 0) return null;
            int start = idx + marker.Length;
            int end = xml.IndexOf('<', start);
            if (end <= start) return null;
            return xml.Substring(start, end - start).Trim();
        }

        private static string CompactCommandLineForNode(string procName, string cmdLine)
        {
            string baseName = !string.IsNullOrEmpty(procName) ? procName : "process.exe";
            if (string.IsNullOrEmpty(cmdLine) || cmdLine == "—") return baseName;
            string clean = cmdLine.Trim();
            // Strip leading quoted full path down to executable name + arguments (just like the reference diagram!)
            if (clean.StartsWith("\"", StringComparison.Ordinal))
            {
                int endQ = clean.IndexOf('"', 1);
                if (endQ > 1)
                {
                    string args = clean.Substring(endQ + 1).Trim();
                    clean = baseName + (args.Length > 0 ? (" " + args) : "");
                }
            }
            else
            {
                int sp = clean.IndexOf(' ');
                if (sp > 0 && clean.Substring(0, sp).Contains("\\"))
                {
                    clean = baseName + clean.Substring(sp);
                }
                else if (clean.Contains("\\") && sp < 0)
                {
                    clean = baseName;
                }
            }
            if (clean.Length > 62) clean = clean.Substring(0, 59) + "...";
            return clean;
        }

        private static void PopulateWmiProcessLineage(ProcessForensicReport report, int pid, ref DateTime? liveStartLocal)
        {
            try
            {
                string q = "SELECT Name, ExecutablePath, CommandLine, ParentProcessId, CreationDate FROM Win32_Process WHERE ProcessId = " + pid;
                using (ManagementObjectSearcher searcher = new ManagementObjectSearcher(q))
                using (ManagementObjectCollection results = searcher.Get())
                {
                    foreach (ManagementObject mo in results)
                    {
                        using (mo)
                        {
                            object nameObj = mo["Name"];
                            if (nameObj != null && (string.IsNullOrEmpty(report.ProcessName) || report.ProcessName.StartsWith("PID-")))
                                report.ProcessName = nameObj.ToString();

                            object pathObj = mo["ExecutablePath"];
                            if (pathObj != null && string.IsNullOrEmpty(report.ExecutablePath))
                                report.ExecutablePath = pathObj.ToString();

                            object cmdObj = mo["CommandLine"];
                            if (cmdObj != null && !string.IsNullOrWhiteSpace(cmdObj.ToString()))
                                report.CommandLine = cmdObj.ToString().Trim();

                            object ppidObj = mo["ParentProcessId"];
                            if (ppidObj != null && report.ParentProcessId <= 0)
                            {
                                int wmiPpid;
                                if (int.TryParse(ppidObj.ToString(), out wmiPpid))
                                    report.ParentProcessId = wmiPpid;
                            }

                            if (!liveStartLocal.HasValue)
                            {
                                object cdObj = mo["CreationDate"];
                                if (cdObj != null)
                                {
                                    try { liveStartLocal = ManagementDateTimeConverter.ToDateTime(cdObj.ToString()).ToLocalTime(); } catch { }
                                }
                            }
                        }
                    }
                }
            }
            catch { }
        }

        private static string TryQueryLimitedProcessPath(int pid)
        {
            IntPtr h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
            if (h == IntPtr.Zero) return null;
            try
            {
                StringBuilder sb = new StringBuilder(1024);
                int cap = sb.Capacity;
                if (QueryFullProcessImageName(h, 0, sb, ref cap) && cap > 0)
                    return sb.ToString(0, cap);
            }
            catch { }
            finally
            {
                CloseHandle(h);
            }
            return null;
        }

        private static string TryResolveProcessNameOnly(int pid)
        {
            if (pid == 0) return "System Idle";
            if (pid == 4) return "System";
            string p = TryQueryLimitedProcessPath(pid);
            if (!string.IsNullOrEmpty(p)) return Path.GetFileName(p);
            try
            {
                using (Process proc = Process.GetProcessById(pid))
                {
                    return proc.ProcessName + ".exe";
                }
            }
            catch { return null; }
        }

        private static string TryResolveExePathByName(string procName)
        {
            string exe = EnsureExeSuffix(CleanProcessName(procName));
            if (string.IsNullOrEmpty(exe)) return null;

            try
            {
                using (RegistryKey appPaths = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\" + exe, false))
                {
                    if (appPaths != null)
                    {
                        object defVal = appPaths.GetValue("");
                        if (defVal != null)
                        {
                            string p = NormalizeFilePath(defVal.ToString());
                            if (!string.IsNullOrEmpty(p) && File.Exists(p)) return p;
                        }
                    }
                }
            }
            catch { }

            string sys32 = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), exe);
            if (File.Exists(sys32)) return sys32;

            string winDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), exe);
            if (File.Exists(winDir)) return winDir;

            return null;
        }

        private static void PopulateBinaryMetadata(ProcessForensicReport report, string exePath)
        {
            try
            {
                FileVersionInfo fvi = FileVersionInfo.GetVersionInfo(exePath);
                string ver = !string.IsNullOrEmpty(fvi.FileVersion) ? fvi.FileVersion : fvi.ProductVersion;
                string comp = fvi.CompanyName;
                if (!string.IsNullOrEmpty(ver) && !string.IsNullOrEmpty(comp))
                    report.FileVersion = ver.Trim() + " (" + comp.Trim() + ")";
                else if (!string.IsNullOrEmpty(ver))
                    report.FileVersion = ver.Trim();
            }
            catch { }

            try
            {
                using (FileStream fs = new FileStream(exePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                using (SHA256 sha = SHA256.Create())
                {
                    byte[] hash = sha.ComputeHash(fs);
                    StringBuilder sb = new StringBuilder(64);
                    for (int i = 0; i < hash.Length; i++) sb.Append(hash[i].ToString("x2"));
                    report.Sha256Hash = sb.ToString();
                }
            }
            catch { }

            try
            {
                X509Certificate cert = X509Certificate.CreateFromSignedFile(exePath);
                X509Certificate2 cert2 = new X509Certificate2(cert);
                string subj = cert2.GetNameInfo(X509NameType.SimpleName, false);
                report.SignatureSummary = "Signed · " + (!string.IsNullOrEmpty(subj) ? subj : cert2.Subject);
            }
            catch
            {
                string win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
                if (!string.IsNullOrEmpty(win) && exePath.StartsWith(win, StringComparison.OrdinalIgnoreCase))
                    report.SignatureSummary = "OS Catalog Binary (Windows)";
                else
                    report.SignatureSummary = "Unsigned / No Embedded Authenticode";
            }
        }

        private static void PopulateAssociatedServices(
            ProcessForensicReport report,
            int pid,
            string exePath,
            string exeFileName,
            List<string> matchedServiceNames)
        {
            List<string> svcHeaders = new List<string>();
            List<string> svcDescs = new List<string>();
            bool isGenericHost = string.Equals(exeFileName, "svchost.exe", StringComparison.OrdinalIgnoreCase);

            try
            {
                using (ManagementObjectSearcher searcher = new ManagementObjectSearcher(
                    "SELECT Name, DisplayName, Description, State, StartMode, StartName, PathName, ProcessId FROM Win32_Service"))
                using (ManagementObjectCollection cols = searcher.Get())
                {
                    foreach (ManagementObject mo in cols)
                    {
                        using (mo)
                        {
                            int svcPid = 0;
                            if (mo["ProcessId"] != null) int.TryParse(mo["ProcessId"].ToString(), out svcPid);
                            string pathName = mo["PathName"] != null ? mo["PathName"].ToString() : "";

                            bool matched = (pid > 0 && svcPid == pid);
                            if (!matched && !isGenericHost && !IsWebBrowserExecutable(exeFileName) && !string.IsNullOrEmpty(pathName) && pid <= 0)
                            {
                                string svcLeaf = ExtractExecutableLeafFromCommand(pathName);
                                if (!string.IsNullOrEmpty(svcLeaf) && string.Equals(svcLeaf, exeFileName, StringComparison.OrdinalIgnoreCase))
                                {
                                    matched = true;
                                }
                            }

                            if (!matched) continue;

                            string sName = mo["Name"] != null ? mo["Name"].ToString() : "";
                            string dName = mo["DisplayName"] != null ? mo["DisplayName"].ToString() : sName;
                            string state = mo["State"] != null ? mo["State"].ToString() : "Unknown";
                            string mode = mo["StartMode"] != null ? mo["StartMode"].ToString() : "";
                            string acct = mo["StartName"] != null ? mo["StartName"].ToString() : "";
                            string desc = mo["Description"] != null ? mo["Description"].ToString().Trim() : "";

                            if (!string.IsNullOrEmpty(sName) && !matchedServiceNames.Contains(sName))
                            {
                                matchedServiceNames.Add(sName);
                            }

                            svcHeaders.Add(string.Format("{0} ({1}) [{2} · {3}{4}]",
                                sName,
                                dName,
                                state,
                                mode,
                                !string.IsNullOrEmpty(acct) ? (" · " + acct) : ""));

                            if (!string.IsNullOrEmpty(desc))
                            {
                                svcDescs.Add(matchedServiceNames.Count > 1 ? (sName + ": " + desc) : desc);
                            }
                        }
                    }
                }
            }
            catch { }

            if (svcHeaders.Count > 0)
            {
                report.AssociatedService = string.Join(" ; ", svcHeaders.ToArray());
                report.ServiceDescription = svcDescs.Count > 0
                    ? string.Join("\n", svcDescs.ToArray())
                    : "Service registered in SCM without a description text.";
            }
        }

        private static string ExtractExecutableLeafFromCommand(string rawCmd)
        {
            if (string.IsNullOrEmpty(rawCmd)) return "";
            string s = rawCmd.Trim();
            if (s.StartsWith("\"", StringComparison.Ordinal))
            {
                int q = s.IndexOf('"', 1);
                if (q > 1) return Path.GetFileName(s.Substring(1, q - 1));
            }
            int exeIdx = s.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
            if (exeIdx > 0)
            {
                return Path.GetFileName(s.Substring(0, exeIdx + 4));
            }
            return "";
        }

        private static void PopulateRegistryArtifacts(
            ProcessForensicReport report,
            string exeFileName,
            string exePath,
            List<string> matchedServiceNames,
            out string uninstallProductName,
            out string uninstallDateRaw,
            out DateTime? uninstallKeyWriteLocal)
        {
            uninstallProductName = null;
            uninstallDateRaw = null;
            uninstallKeyWriteLocal = null;

            string normExePath = (!string.IsNullOrEmpty(exePath) && File.Exists(exePath)) ? exePath : null;
            string exeDir = !string.IsNullOrEmpty(normExePath) ? Path.GetDirectoryName(normExePath) : null;

            // A. Service Registry Keys
            for (int i = 0; i < matchedServiceNames.Count; i++)
            {
                string svc = matchedServiceNames[i];
                string sub = @"SYSTEM\CurrentControlSet\Services\" + svc;
                try
                {
                    using (RegistryKey rk = Registry.LocalMachine.OpenSubKey(sub, false))
                    {
                        if (rk != null)
                        {
                            string mod = FormatRegKeyLastWrite(rk);
                            object img = rk.GetValue("ImagePath");
                            report.RegistryEntries.Add(new ForensicRegistryEntry
                            {
                                Category = "Windows Service",
                                RegistryPath = @"HKLM\" + sub,
                                ValueName = "ImagePath",
                                ValueData = img != null ? img.ToString() : "(Default)",
                                LastModifiedLocal = mod
                            });

                            using (RegistryKey paramKey = rk.OpenSubKey("Parameters", false))
                            {
                                if (paramKey != null)
                                {
                                    object dll = paramKey.GetValue("ServiceDll");
                                    if (dll != null)
                                    {
                                        report.RegistryEntries.Add(new ForensicRegistryEntry
                                        {
                                            Category = "Service DLL",
                                            RegistryPath = @"HKLM\" + sub + @"\Parameters",
                                            ValueName = "ServiceDll",
                                            ValueData = dll.ToString(),
                                            LastModifiedLocal = FormatRegKeyLastWrite(paramKey)
                                        });
                                    }
                                }
                            }
                        }
                    }
                }
                catch { }
            }

            // B. Standard Autorun Keys (HKLM, WOW6432Node, HKCU, and HKEY_USERS interactive SIDs)
            string[] hklmAutoruns = new string[]
            {
                @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
                @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
                @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce"
            };
            for (int i = 0; i < hklmAutoruns.Length; i++)
            {
                ScanAutorunValues(Registry.LocalMachine, "HKLM", hklmAutoruns[i], exeFileName, normExePath, report.RegistryEntries);
            }

            ScanAutorunValues(Registry.CurrentUser, "HKCU", @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", exeFileName, normExePath, report.RegistryEntries);
            ScanAutorunValues(Registry.CurrentUser, "HKCU", @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", exeFileName, normExePath, report.RegistryEntries);

            try
            {
                string[] userSids = Registry.Users.GetSubKeyNames();
                for (int i = 0; i < userSids.Length; i++)
                {
                    string sid = userSids[i];
                    if (sid.Length < 12 || sid.EndsWith("_Classes", StringComparison.OrdinalIgnoreCase)) continue;
                    ScanAutorunValues(Registry.Users, "HKU\\" + sid, sid + @"\Software\Microsoft\Windows\CurrentVersion\Run", exeFileName, normExePath, report.RegistryEntries);
                }
            }
            catch { }

            // C. App Paths & Image File Execution Options
            if (!string.IsNullOrEmpty(exeFileName))
            {
                string appPathSub = @"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\" + exeFileName;
                try
                {
                    using (RegistryKey ak = Registry.LocalMachine.OpenSubKey(appPathSub, false))
                    {
                        if (ak != null)
                        {
                            object v = ak.GetValue("");
                            report.RegistryEntries.Add(new ForensicRegistryEntry
                            {
                                Category = "App Paths",
                                RegistryPath = @"HKLM\" + appPathSub,
                                ValueName = "(Default)",
                                ValueData = v != null ? v.ToString() : "",
                                LastModifiedLocal = FormatRegKeyLastWrite(ak)
                            });
                        }
                    }
                }
                catch { }

                string ifeoSub = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\" + exeFileName;
                try
                {
                    using (RegistryKey ik = Registry.LocalMachine.OpenSubKey(ifeoSub, false))
                    {
                        if (ik != null)
                        {
                            object dbg = ik.GetValue("Debugger");
                            if (dbg != null)
                            {
                                report.RegistryEntries.Add(new ForensicRegistryEntry
                                {
                                    Category = "IFEO Debugger",
                                    RegistryPath = @"HKLM\" + ifeoSub,
                                    ValueName = "Debugger",
                                    ValueData = dbg.ToString(),
                                    LastModifiedLocal = FormatRegKeyLastWrite(ik)
                                });
                            }
                        }
                    }
                }
                catch { }
            }

            // D. Uninstall Registry Keys (Application Install Provenance)
            string[] uninstRoots = new string[]
            {
                @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"
            };
            for (int r = 0; r < uninstRoots.Length; r++)
            {
                ScanUninstallHive(Registry.LocalMachine, "HKLM", uninstRoots[r], exeFileName, normExePath, exeDir, report.RegistryEntries, ref uninstallProductName, ref uninstallDateRaw, ref uninstallKeyWriteLocal);
            }
            ScanUninstallHive(Registry.CurrentUser, "HKCU", @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", exeFileName, normExePath, exeDir, report.RegistryEntries, ref uninstallProductName, ref uninstallDateRaw, ref uninstallKeyWriteLocal);
        }

        private static void ScanAutorunValues(RegistryKey root, string rootLabel, string subPath, string exeFileName, string normExePath, List<ForensicRegistryEntry> sink)
        {
            try
            {
                using (RegistryKey rk = root.OpenSubKey(subPath, false))
                {
                    if (rk == null) return;
                    string[] names = rk.GetValueNames();
                    for (int i = 0; i < names.Length; i++)
                    {
                        object valObj = rk.GetValue(names[i]);
                        string val = valObj != null ? valObj.ToString() : "";
                        if (string.IsNullOrEmpty(val)) continue;

                        bool match = (!string.IsNullOrEmpty(normExePath) && val.IndexOf(normExePath, StringComparison.OrdinalIgnoreCase) >= 0) ||
                                     (!string.IsNullOrEmpty(exeFileName) && val.IndexOf(exeFileName, StringComparison.OrdinalIgnoreCase) >= 0);
                        if (!match) continue;

                        string displayKey = rootLabel.StartsWith("HKU\\")
                            ? ("HKU\\" + subPath)
                            : (rootLabel + "\\" + subPath);
                        bool exists = false;
                        for (int k = 0; k < sink.Count; k++)
                        {
                            if (string.Equals(sink[k].ValueName, names[i], StringComparison.OrdinalIgnoreCase) &&
                                string.Equals(sink[k].ValueData, val, StringComparison.OrdinalIgnoreCase))
                            {
                                exists = true;
                                break;
                            }
                        }
                        if (!exists)
                        {
                            sink.Add(new ForensicRegistryEntry
                            {
                                Category = "Autorun (Run)",
                                RegistryPath = displayKey,
                                ValueName = names[i],
                                ValueData = val,
                                LastModifiedLocal = FormatRegKeyLastWrite(rk)
                            });
                        }
                    }
                }
            }
            catch { }
        }

        private static void ScanUninstallHive(
            RegistryKey root,
            string rootLabel,
            string uninstallBase,
            string exeFileName,
            string normExePath,
            string exeDir,
            List<ForensicRegistryEntry> sink,
            ref string productName,
            ref string installDateRaw,
            ref DateTime? keyWriteLocal)
        {
            if (string.IsNullOrEmpty(exeFileName)) return;
            if (string.Equals(exeFileName, "svchost.exe", StringComparison.OrdinalIgnoreCase)) return;

            try
            {
                using (RegistryKey baseKey = root.OpenSubKey(uninstallBase, false))
                {
                    if (baseKey == null) return;
                    string[] subs = baseKey.GetSubKeyNames();
                    for (int i = 0; i < subs.Length; i++)
                    {
                        try
                        {
                            using (RegistryKey sk = baseKey.OpenSubKey(subs[i], false))
                            {
                                if (sk == null) continue;
                                string loc = sk.GetValue("InstallLocation") as string ?? "";
                                string ico = sk.GetValue("DisplayIcon") as string ?? "";
                                string uninst = sk.GetValue("UninstallString") as string ?? "";

                                bool hit = false;
                                if (!string.IsNullOrEmpty(normExePath) &&
                                    (ico.IndexOf(normExePath, StringComparison.OrdinalIgnoreCase) >= 0 ||
                                     uninst.IndexOf(normExePath, StringComparison.OrdinalIgnoreCase) >= 0))
                                {
                                    hit = true;
                                }
                                else if (!string.IsNullOrEmpty(exeDir) && !string.IsNullOrEmpty(loc))
                                {
                                    string cleanLoc = loc.Trim().Trim('"').TrimEnd('\\');
                                    if (cleanLoc.Length > 6 && exeDir.StartsWith(cleanLoc, StringComparison.OrdinalIgnoreCase))
                                        hit = true;
                                }
                                else if (ico.IndexOf(exeFileName, StringComparison.OrdinalIgnoreCase) >= 0)
                                {
                                    hit = true;
                                }

                                if (!hit) continue;

                                string dName = sk.GetValue("DisplayName") as string ?? subs[i];
                                string iDate = sk.GetValue("InstallDate") as string;
                                DateTime? kw = TryGetRegKeyLastWriteLocal(sk);

                                if (string.IsNullOrEmpty(productName)) productName = dName;
                                if (string.IsNullOrEmpty(installDateRaw) && !string.IsNullOrEmpty(iDate)) installDateRaw = iDate;
                                if (!keyWriteLocal.HasValue && kw.HasValue) keyWriteLocal = kw;

                                sink.Add(new ForensicRegistryEntry
                                {
                                    Category = "Installed Software",
                                    RegistryPath = rootLabel + "\\" + uninstallBase + "\\" + subs[i],
                                    ValueName = "DisplayName",
                                    ValueData = dName + (!string.IsNullOrEmpty(iDate) ? (" (InstallDate: " + iDate + ")") : ""),
                                    LastModifiedLocal = kw.HasValue ? kw.Value.ToString("yyyy-MM-dd HH:mm:ss") : "—"
                                });
                                break;
                            }
                        }
                        catch { }
                    }
                }
            }
            catch { }
        }

        private static DateTime? TryGetRegKeyLastWriteLocal(RegistryKey rk)
        {
            if (rk == null) return null;
            try
            {
                long ft;
                int rc = RegQueryInfoKey(
                    rk.Handle.DangerousGetHandle(),
                    null, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero,
                    IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero,
                    out ft);
                if (rc == 0 && ft > 0)
                {
                    return DateTime.FromFileTimeUtc(ft).ToLocalTime();
                }
            }
            catch { }
            return null;
        }

        private static string FormatRegKeyLastWrite(RegistryKey rk)
        {
            DateTime? dt = TryGetRegKeyLastWriteLocal(rk);
            return dt.HasValue ? dt.Value.ToString("yyyy-MM-dd HH:mm:ss") : "—";
        }

        private static void CollectPrefetchHistory(string exeFileName, List<ForensicHistoryEntry> sink, out int totalPrefetchRuns, ref DateTime latestRun)
        {
            totalPrefetchRuns = 0;
            if (string.IsNullOrEmpty(exeFileName)) return;

            try
            {
                string pfDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Prefetch");
                if (!Directory.Exists(pfDir)) return;

                string prefix = exeFileName.ToUpperInvariant() + "-";
                string[] files = Directory.GetFiles(pfDir, prefix + "*.pf");
                for (int i = 0; i < files.Length; i++)
                {
                    byte[] raw = File.ReadAllBytes(files[i]);
                    byte[] scca = DecompressPrefetchIfNeeded(raw);
                    if (scca == null || scca.Length < 0xDC) continue;

                    int ver = BitConverter.ToInt32(scca, 0);
                    string sig = Encoding.ASCII.GetString(scca, 4, 4);
                    if (sig != "SCCA") continue;

                    int pfRuns = 0;
                    if (ver == 30)
                    {
                        // Win10 1903+ / Win11 uses 0xC8; older Win10 uses 0xD0
                        int c8 = BitConverter.ToInt32(scca, 0xC8);
                        int d0 = BitConverter.ToInt32(scca, 0xD0);
                        int validTimes = 0;
                        for (int slot = 0; slot < 8; slot++)
                        {
                            long ft = BitConverter.ToInt64(scca, 0x80 + (slot * 8));
                            if (IsPlausibleFileTime(ft))
                            {
                                validTimes++;
                                DateTime local = DateTime.FromFileTimeUtc(ft).ToLocalTime();
                                if (local > latestRun) latestRun = local;
                                sink.Add(new ForensicHistoryEntry
                                {
                                    TimestampLocal = local.ToString("yyyy-MM-dd HH:mm:ss"),
                                    Source = "Windows Prefetch",
                                    Detail = Path.GetFileName(files[i]) + (slot == 0 ? " (Most Recent Execution)" : " (Prior Execution)")
                                });
                            }
                        }

                        if (c8 >= validTimes && c8 > 0 && c8 < 10000000) pfRuns = c8;
                        else if (d0 >= validTimes && d0 > 0 && d0 < 10000000) pfRuns = d0;
                        else pfRuns = validTimes;
                    }
                    else if (ver == 26 && scca.Length >= 0x9C)
                    {
                        pfRuns = Math.Max(0, BitConverter.ToInt32(scca, 0x98));
                        long ft = BitConverter.ToInt64(scca, 0x80);
                        if (IsPlausibleFileTime(ft))
                        {
                            DateTime local = DateTime.FromFileTimeUtc(ft).ToLocalTime();
                            if (local > latestRun) latestRun = local;
                            sink.Add(new ForensicHistoryEntry
                            {
                                TimestampLocal = local.ToString("yyyy-MM-dd HH:mm:ss"),
                                Source = "Windows Prefetch",
                                Detail = Path.GetFileName(files[i])
                            });
                        }
                    }

                    totalPrefetchRuns += pfRuns;
                }
            }
            catch { }
        }

        private static byte[] DecompressPrefetchIfNeeded(byte[] raw)
        {
            if (raw == null || raw.Length < 16) return null;
            if (raw[4] == (byte)'S' && raw[5] == (byte)'C' && raw[6] == (byte)'C' && raw[7] == (byte)'A')
                return raw;

            if (raw[0] == (byte)'M' && raw[1] == (byte)'A' && raw[2] == (byte)'M')
            {
                int uncompSize = BitConverter.ToInt32(raw, 4);
                if (uncompSize <= 0 || uncompSize > 16 * 1024 * 1024) return null;

                uint wsCompress, wsFragment;
                if (RtlGetCompressionWorkSpaceSize(COMPRESSION_FORMAT_XPRESS_HUFF, out wsCompress, out wsFragment) != 0)
                    return null;

                byte[] workspace = new byte[wsFragment];
                byte[] compSlice = new byte[raw.Length - 8];
                Buffer.BlockCopy(raw, 8, compSlice, 0, compSlice.Length);
                byte[] outBuf = new byte[uncompSize];
                int finalSize;
                if (RtlDecompressBufferEx(COMPRESSION_FORMAT_XPRESS_HUFF, outBuf, uncompSize, compSlice, compSlice.Length, out finalSize, workspace) == 0 && finalSize > 0)
                {
                    return outBuf;
                }
            }
            return null;
        }

        private static void CollectUserAssistHistory(string exeFileName, string exePath, List<ForensicHistoryEntry> sink, out int userAssistRuns, ref DateTime latestRun)
        {
            userAssistRuns = 0;
            if (string.IsNullOrEmpty(exeFileName)) return;

            ScanSingleUserAssistRoot(Registry.CurrentUser, exeFileName, exePath, sink, ref userAssistRuns, ref latestRun);
            try
            {
                string[] sids = Registry.Users.GetSubKeyNames();
                for (int i = 0; i < sids.Length; i++)
                {
                    if (sids[i].Length < 12 || sids[i].EndsWith("_Classes", StringComparison.OrdinalIgnoreCase)) continue;
                    using (RegistryKey uk = Registry.Users.OpenSubKey(sids[i], false))
                    {
                        if (uk != null)
                        {
                            ScanSingleUserAssistRoot(uk, exeFileName, exePath, sink, ref userAssistRuns, ref latestRun);
                        }
                    }
                }
            }
            catch { }
        }

        private static void ScanSingleUserAssistRoot(RegistryKey userRoot, string exeFileName, string exePath, List<ForensicHistoryEntry> sink, ref int userAssistRuns, ref DateTime latestRun)
        {
            try
            {
                using (RegistryKey uaBase = userRoot.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist", false))
                {
                    if (uaBase == null) return;
                    string[] guids = uaBase.GetSubKeyNames();
                    for (int g = 0; g < guids.Length; g++)
                    {
                        using (RegistryKey countKey = uaBase.OpenSubKey(guids[g] + @"\Count", false))
                        {
                            if (countKey == null) continue;
                            string[] valNames = countKey.GetValueNames();
                            for (int v = 0; v < valNames.Length; v++)
                            {
                                string decoded = Rot13(valNames[v]);
                                if (decoded.EndsWith("\\" + exeFileName, StringComparison.OrdinalIgnoreCase) ||
                                    string.Equals(decoded, exeFileName, StringComparison.OrdinalIgnoreCase) ||
                                    (!string.IsNullOrEmpty(exePath) && string.Equals(decoded, exePath, StringComparison.OrdinalIgnoreCase)))
                                {
                                    byte[] data = countKey.GetValue(valNames[v]) as byte[];
                                    if (data != null && data.Length >= 68)
                                    {
                                        int rc = BitConverter.ToInt32(data, 4);
                                        if (rc > userAssistRuns) userAssistRuns = rc;
                                        long ft = BitConverter.ToInt64(data, 60);
                                        if (IsPlausibleFileTime(ft))
                                        {
                                            DateTime local = DateTime.FromFileTimeUtc(ft).ToLocalTime();
                                            if (local > latestRun) latestRun = local;
                                            sink.Add(new ForensicHistoryEntry
                                            {
                                                TimestampLocal = local.ToString("yyyy-MM-dd HH:mm:ss"),
                                                Source = "Explorer UserAssist",
                                                Detail = string.Format("Interactive launch count: {0} ({1})", rc, decoded)
                                            });
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            catch { }
        }

        private static void CollectBamHistory(string exeFileName, List<ForensicHistoryEntry> sink, ref DateTime latestRun)
        {
            if (string.IsNullOrEmpty(exeFileName)) return;
            try
            {
                using (RegistryKey bam = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\bam\State\UserSettings", false))
                {
                    if (bam == null) return;
                    string[] sids = bam.GetSubKeyNames();
                    for (int i = 0; i < sids.Length; i++)
                    {
                        using (RegistryKey sk = bam.OpenSubKey(sids[i], false))
                        {
                            if (sk == null) continue;
                            string[] vals = sk.GetValueNames();
                            for (int v = 0; v < vals.Length; v++)
                            {
                                if (vals[v].EndsWith("\\" + exeFileName, StringComparison.OrdinalIgnoreCase))
                                {
                                    byte[] raw = sk.GetValue(vals[v]) as byte[];
                                    if (raw != null && raw.Length >= 8)
                                    {
                                        long ft = BitConverter.ToInt64(raw, 0);
                                        if (IsPlausibleFileTime(ft))
                                        {
                                            DateTime local = DateTime.FromFileTimeUtc(ft).ToLocalTime();
                                            if (local > latestRun) latestRun = local;
                                            sink.Add(new ForensicHistoryEntry
                                            {
                                                TimestampLocal = local.ToString("yyyy-MM-dd HH:mm:ss"),
                                                Source = "Windows BAM",
                                                Detail = "Background Activity Moderator execution (" + TranslateSidOrRaw(sids[i]) + ")"
                                            });
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            catch { }
        }

        private static void CountBamAndNetwork(
            ProcessForensicReport report,
            string exeFileName,
            int pid,
            ConnectionTrackerEngine engine,
            EventLogStore directLogStore,
            TelemetrySnapshot liveSnapshot,
            ref DateTime latestRun)
        {
            CollectBamHistory(exeFileName, report.ExecutionHistory, ref latestRun);
            CountNetworkSessions(report, engine, directLogStore, liveSnapshot, exeFileName, pid);
        }

        private static void CountNetworkSessions(
            ProcessForensicReport report,
            ConnectionTrackerEngine engine,
            EventLogStore directLogStore,
            TelemetrySnapshot liveSnapshot,
            string exeFileName,
            int pid)
        {
            if (engine == null && directLogStore == null && liveSnapshot == null) return;
            int netMatches = 0;
            int addedSamples = 0;
            string needle = StripExeSuffix(exeFileName);

            try
            {
                List<ConnectionRecord> history = null;
                if (engine != null)
                {
                    history = engine.SearchConnections(new LogSearchCriteria
                    {
                        ProcessOrQuery = needle,
                        VerdictFilter = "ALL",
                        MaxResults = 2000
                    });
                }
                else if (directLogStore != null)
                {
                    IList<ConnectionRecord> liveConns = liveSnapshot != null ? liveSnapshot.ActiveConnections : null;
                    SecurityPolicyConfig pol = liveSnapshot != null ? liveSnapshot.Policy : null;
                    history = directLogStore.SearchConnectionHistory(liveConns, pol, new LogSearchCriteria
                    {
                        ProcessOrQuery = needle,
                        VerdictFilter = "ALL",
                        MaxResults = 2000
                    });
                }
                else if (liveSnapshot != null && liveSnapshot.ActiveConnections != null)
                {
                    history = liveSnapshot.ActiveConnections;
                }

                if (history != null)
                {
                    for (int i = 0; i < history.Count; i++)
                    {
                        ConnectionRecord c = history[i];
                        if (c == null) continue;
                        bool hit = (!string.IsNullOrEmpty(needle) && c.ProcessDisplay != null && c.ProcessDisplay.IndexOf(needle, StringComparison.OrdinalIgnoreCase) >= 0) ||
                                   (pid > 0 && c.ProcessId == pid);
                        if (!hit) continue;

                        netMatches++;
                        if (addedSamples < 6)
                        {
                            addedSamples++;
                            report.ExecutionHistory.Add(new ForensicHistoryEntry
                            {
                                TimestampLocal = !string.IsNullOrEmpty(c.DateTimeLocal) ? c.DateTimeLocal : c.TimestampLocal,
                                Source = "WinSecurePC Flow Log",
                                Detail = string.Format("PID {0} -> {1} ({2}) [{3}]", c.ProcessId, c.DestinationEndpoint, !string.IsNullOrEmpty(c.Domain) ? c.Domain : c.CountryCode, c.Verdict)
                            });
                        }
                    }
                }
            }
            catch { }
            report.NetworkSessionsLogged = netMatches;
        }

        private static int CountLiveInstances(string exeFileName)
        {
            string bare = StripExeSuffix(exeFileName);
            if (string.IsNullOrEmpty(bare)) return 0;
            try
            {
                Process[] arr = Process.GetProcessesByName(bare);
                int count = arr.Length;
                for (int i = 0; i < arr.Length; i++) arr[i].Dispose();
                return count;
            }
            catch { return 0; }
        }

        private static void PopulateInstallProvenance(
            ProcessForensicReport report,
            string existingExePath,
            string exeFileName,
            string uninstallProductName,
            string uninstallDateRaw,
            DateTime? uninstallKeyWriteLocal,
            List<string> matchedServiceNames)
        {
            // 1. Check NTFS File Creation + File Owner first as baseline
            if (!string.IsNullOrEmpty(existingExePath) && File.Exists(existingExePath))
            {
                PopulateNtfsInstallFallback(report, existingExePath);
            }

            // 2. Check Uninstall Registry timestamp/date if available
            if (uninstallKeyWriteLocal.HasValue)
            {
                report.InstallDate = uninstallKeyWriteLocal.Value.ToString("yyyy-MM-dd");
                report.InstallTime = uninstallKeyWriteLocal.Value.ToString("HH:mm:ss") + " Local";
                report.InstallSourceNote = "Registry Uninstall Key (" + (uninstallProductName ?? exeFileName) + ")";
            }
            else if (!string.IsNullOrEmpty(uninstallDateRaw) && uninstallDateRaw.Length == 8)
            {
                DateTime parsedDate;
                if (DateTime.TryParseExact(uninstallDateRaw, "yyyyMMdd", CultureInfo.InvariantCulture, DateTimeStyles.None, out parsedDate))
                {
                    report.InstallDate = parsedDate.ToString("yyyy-MM-dd");
                    report.InstallSourceNote = "Registry InstallDate (" + (uninstallProductName ?? exeFileName) + ")";
                }
            }

            // 3. Check Windows Event Log: MsiInstaller (1033 / 11707) & System Service Install (7045) for exact Timestamp + Installing Account SID!
            TryMatchMsiOrScmInstallEvent(report, exeFileName, uninstallProductName, matchedServiceNames);
        }

        private static void PopulateNtfsInstallFallback(ProcessForensicReport report, string exePath)
        {
            try
            {
                FileInfo fi = new FileInfo(exePath);
                DateTime created = fi.CreationTime;
                DateTime written = fi.LastWriteTime;
                DateTime installTs = created < written ? created : created;
                report.InstallDate = installTs.ToString("yyyy-MM-dd");
                report.InstallTime = installTs.ToString("HH:mm:ss") + " Local";
                report.InstallSourceNote = "NTFS Binary Creation Metadata";
            }
            catch { }

            try
            {
                FileSecurity fs = File.GetAccessControl(exePath, AccessControlSections.Owner);
                IdentityReference owner = fs.GetOwner(typeof(NTAccount));
                if (owner != null && !string.IsNullOrEmpty(owner.Value))
                {
                    report.InstalledByAccount = owner.Value;
                }
            }
            catch
            {
                try
                {
                    FileSecurity fsSid = File.GetAccessControl(exePath, AccessControlSections.Owner);
                    IdentityReference sid = fsSid.GetOwner(typeof(SecurityIdentifier));
                    if (sid != null) report.InstalledByAccount = sid.Value;
                }
                catch { }
            }
        }

        private static void TryMatchMsiOrScmInstallEvent(
            ProcessForensicReport report,
            string exeFileName,
            string productName,
            List<string> matchedServiceNames)
        {
            string bare = StripExeSuffix(exeFileName);

            // A. Check System Event 7045 (A service was installed in the system) if associated with a service
            if (matchedServiceNames != null && matchedServiceNames.Count > 0)
            {
                try
                {
                    EventLogQuery q7045 = new EventLogQuery("System", PathType.LogName, "*[System[(EventID=7045)]]");
                    q7045.ReverseDirection = true;
                    using (EventLogReader rdr = new EventLogReader(q7045))
                    {
                        int scanned = 0;
                        for (EventRecord ev = rdr.ReadEvent(); ev != null && scanned < 250; ev = rdr.ReadEvent(), scanned++)
                        {
                            using (ev)
                            {
                                string xml = "";
                                try { xml = ev.FormatDescription() ?? ev.ToXml(); } catch { try { xml = ev.ToXml(); } catch { } }
                                if (string.IsNullOrEmpty(xml)) continue;

                                bool hit = false;
                                for (int s = 0; s < matchedServiceNames.Count; s++)
                                {
                                    if (xml.IndexOf(matchedServiceNames[s], StringComparison.OrdinalIgnoreCase) >= 0)
                                    {
                                        hit = true;
                                        break;
                                    }
                                }
                                if (!hit && !string.IsNullOrEmpty(exeFileName) && !string.Equals(exeFileName, "svchost.exe", StringComparison.OrdinalIgnoreCase) &&
                                    xml.IndexOf(exeFileName, StringComparison.OrdinalIgnoreCase) >= 0)
                                {
                                    hit = true;
                                }

                                if (hit && ev.TimeCreated.HasValue)
                                {
                                    DateTime local = ev.TimeCreated.Value.ToLocalTime();
                                    report.InstallDate = local.ToString("yyyy-MM-dd");
                                    report.InstallTime = local.ToString("HH:mm:ss") + " Local";
                                    if (ev.UserId != null)
                                    {
                                        report.InstalledByAccount = TranslateSid(ev.UserId);
                                    }
                                    report.InstallSourceNote = "Windows System Event 7045 (Service Installed)";
                                    return;
                                }
                            }
                        }
                    }
                }
                catch { }
            }

            // B. Check Application MsiInstaller Events 1033 / 11707
            if (!string.IsNullOrEmpty(productName) || (!string.IsNullOrEmpty(bare) && !string.Equals(bare, "svchost", StringComparison.OrdinalIgnoreCase)))
            {
                try
                {
                    EventLogQuery qMsi = new EventLogQuery("Application", PathType.LogName, "*[System[Provider[@Name='MsiInstaller'] and (EventID=1033 or EventID=11707)]]");
                    qMsi.ReverseDirection = true;
                    using (EventLogReader rdr = new EventLogReader(qMsi))
                    {
                        int scanned = 0;
                        for (EventRecord ev = rdr.ReadEvent(); ev != null && scanned < 300; ev = rdr.ReadEvent(), scanned++)
                        {
                            using (ev)
                            {
                                string desc = "";
                                try { desc = ev.FormatDescription() ?? ev.ToXml(); } catch { try { desc = ev.ToXml(); } catch { } }
                                if (string.IsNullOrEmpty(desc)) continue;

                                bool hit = (!string.IsNullOrEmpty(productName) && desc.IndexOf(productName, StringComparison.OrdinalIgnoreCase) >= 0) ||
                                           (!string.IsNullOrEmpty(bare) && bare.Length >= 4 && desc.IndexOf(bare, StringComparison.OrdinalIgnoreCase) >= 0);
                                if (hit && ev.TimeCreated.HasValue)
                                {
                                    DateTime local = ev.TimeCreated.Value.ToLocalTime();
                                    report.InstallDate = local.ToString("yyyy-MM-dd");
                                    report.InstallTime = local.ToString("HH:mm:ss") + " Local";
                                    if (ev.UserId != null)
                                    {
                                        report.InstalledByAccount = TranslateSid(ev.UserId);
                                    }
                                    report.InstallSourceNote = "Windows Installer (MsiInstaller Event " + ev.Id + ")";
                                    return;
                                }
                            }
                        }
                    }
                }
                catch { }
            }
        }

        private static string TranslateSid(SecurityIdentifier sid)
        {
            if (sid == null) return "Unknown";
            try
            {
                NTAccount acct = (NTAccount)sid.Translate(typeof(NTAccount));
                return acct.Value;
            }
            catch
            {
                return sid.Value;
            }
        }

        private static string TranslateSidOrRaw(string rawSid)
        {
            if (string.IsNullOrEmpty(rawSid)) return "";
            try
            {
                SecurityIdentifier sid = new SecurityIdentifier(rawSid);
                return TranslateSid(sid);
            }
            catch
            {
                return rawSid;
            }
        }

        private static bool IsPlausibleFileTime(long ft)
        {
            if (ft <= 0) return false;
            try
            {
                DateTime utc = DateTime.FromFileTimeUtc(ft);
                return utc.Year >= 2010 && utc <= DateTime.UtcNow.AddDays(2);
            }
            catch
            {
                return false;
            }
        }

        private static string Rot13(string input)
        {
            if (string.IsNullOrEmpty(input)) return "";
            char[] arr = input.ToCharArray();
            for (int i = 0; i < arr.Length; i++)
            {
                char c = arr[i];
                if (c >= 'a' && c <= 'z') arr[i] = (char)('a' + ((c - 'a' + 13) % 26));
                else if (c >= 'A' && c <= 'Z') arr[i] = (char)('A' + ((c - 'A' + 13) % 26));
            }
            return new string(arr);
        }

        private static string CleanProcessName(string raw)
        {
            if (string.IsNullOrWhiteSpace(raw)) return "";
            string s = raw.Trim();
            // Strip service bracket suffix like "svchost.exe [TokenBroker]"
            int bracket = s.IndexOf(" [", StringComparison.Ordinal);
            if (bracket > 0) s = s.Substring(0, bracket).Trim();
            return s;
        }

        private static string StripExeSuffix(string name)
        {
            if (string.IsNullOrEmpty(name)) return "";
            return name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
                ? name.Substring(0, name.Length - 4)
                : name;
        }

        private static string EnsureExeSuffix(string name)
        {
            if (string.IsNullOrEmpty(name)) return "";
            if (name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) || name.EndsWith(".sys", StringComparison.OrdinalIgnoreCase))
                return name;
            return name + ".exe";
        }

        private static string NormalizeFilePath(string raw)
        {
            if (string.IsNullOrWhiteSpace(raw)) return "";
            string s = raw.Trim().Trim('"');
            if (s == "—" || s == "System" || s == "Idle") return "";
            if (s.StartsWith(@"\??\", StringComparison.Ordinal)) s = s.Substring(4);
            return Environment.ExpandEnvironmentVariables(s);
        }
    }
}
