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
            public bool CreationTimeProbed;
        }

        private sealed class CachedDkEntry
        {
            public bool IsSubframe;
            public string Rest;
        }

        private sealed class ChromiumProfileAdCacheIndex
        {
            public string StampSignature;
            public DateTime BuiltUtc;
            public readonly Dictionary<string, List<CachedDkEntry>> EntriesBySiteRoot =
                new Dictionary<string, List<CachedDkEntry>>(StringComparer.OrdinalIgnoreCase);
        }

        private sealed class BinaryMetaCacheEntry
        {
            public string StampKey;
            public string FileVersion;
            public string Sha256Hash;
            public string SignatureSummary;
        }

        private sealed class UninstallProvenanceCacheEntry
        {
            public DateTime CachedUtc;
            public string ProductName;
            public string InstallDateRaw;
            public DateTime? KeyWriteLocal;
            public List<ForensicRegistryEntry> MatchedEntries;
        }

        private static readonly object _forensicCacheLock = new object();
        private static readonly Dictionary<string, BinaryMetaCacheEntry> _binaryMetaCache =
            new Dictionary<string, BinaryMetaCacheEntry>(StringComparer.OrdinalIgnoreCase);
        private static readonly Dictionary<string, ChromiumProfileAdCacheIndex> _chromiumAdCacheByProfile =
            new Dictionary<string, ChromiumProfileAdCacheIndex>(StringComparer.OrdinalIgnoreCase);
        private static readonly Dictionary<string, UninstallProvenanceCacheEntry> _uninstallProvenanceCache =
            new Dictionary<string, UninstallProvenanceCacheEntry>(StringComparer.OrdinalIgnoreCase);
        private static readonly Dictionary<string, string> _cmdLineByPidStampCache =
            new Dictionary<string, string>(StringComparer.Ordinal);

        private sealed class NativeScmServiceEntry
        {
            public string ServiceName;
            public string DisplayName;
            public string StateText;
            public int ProcessId;
            public string ImagePath;
            public string StartModeText;
            public string StartAccount;
            public string Description;
        }

        private static List<NativeScmServiceEntry> _cachedScmServices;
        private static DateTime _cachedScmServicesUtc = DateTime.MinValue;

        private const uint SC_MANAGER_CONNECT = 0x0001;
        private const uint SC_MANAGER_ENUMERATE_SERVICE = 0x0004;
        private const int SC_ENUM_PROCESS_INFO = 0;
        private const uint SERVICE_WIN32 = 0x00000030;
        private const uint SERVICE_STATE_ALL = 0x00000003;
        private const int ERROR_MORE_DATA = 234;

        [StructLayout(LayoutKind.Sequential)]
        private struct SERVICE_STATUS_PROCESS
        {
            public uint dwServiceType;
            public uint dwCurrentState;
            public uint dwControlsAccepted;
            public uint dwWin32ExitCode;
            public uint dwServiceSpecificExitCode;
            public uint dwCheckPoint;
            public uint dwWaitHint;
            public uint dwProcessId;
            public uint dwServiceFlags;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct ENUM_SERVICE_STATUS_PROCESSW
        {
            public IntPtr lpServiceName;
            public IntPtr lpDisplayName;
            public SERVICE_STATUS_PROCESS ServiceStatusProcess;
        }

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr OpenSCManagerW(string machineName, string databaseName, uint dwAccess);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool EnumServicesStatusExW(
            IntPtr hSCManager,
            int InfoLevel,
            uint dwServiceType,
            uint dwServiceState,
            IntPtr lpServices,
            uint cbBufSize,
            out uint pcbBytesNeeded,
            out uint lpServicesReturned,
            ref uint lpResumeHandle,
            string pszGroupName);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool CloseServiceHandle(IntPtr hSCObject);

        [DllImport("shlwapi.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern int SHLoadIndirectString(
            string pszSource,
            StringBuilder pszOutBuf,
            uint cchOutBuf,
            IntPtr ppvReserved);

        private sealed class ActiveHardwareSnapshot
        {
            public DateTime BuiltUtc;
            public readonly List<string> BluetoothAudioDevices = new List<string>();
            public readonly List<string> AudioEndpoints = new List<string>();
            public readonly List<string> UsbAndMobileDevices = new List<string>();
            public readonly List<string> ImagingDevices = new List<string>();
            public readonly List<string> SmartcardDevices = new List<string>();
        }

        private static ActiveHardwareSnapshot _cachedHardwareSnapshot;

        private static readonly HashSet<string> SharedHostExecutables = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "svchost.exe", "svchost",
            "dllhost.exe", "dllhost",
            "taskhostw.exe", "taskhostw",
            "taskhost.exe", "taskhost",
            "rundll32.exe", "rundll32",
            "conhost.exe", "conhost",
            "wmiprvse.exe", "wmiprvse",
            "backgroundtaskhost.exe", "backgroundtaskhost"
        };

        public static bool IsSharedHostExecutable(string exeFileName)
        {
            if (string.IsNullOrWhiteSpace(exeFileName)) return false;
            string leaf = Path.GetFileName(exeFileName.Trim());
            return !string.IsNullOrEmpty(leaf) && SharedHostExecutables.Contains(leaf);
        }

        public static bool DoesFlowMatchTargetProcess(
            int recordPid,
            string recordProcessDisplay,
            string exeFileName,
            int targetPid,
            IList<string> matchedServiceNames,
            bool isBrowser)
        {
            string disp = recordProcessDisplay ?? "";
            string needle = StripExeSuffix(exeFileName);

            if (isBrowser)
            {
                return !string.IsNullOrEmpty(needle) &&
                       disp.IndexOf(needle, StringComparison.OrdinalIgnoreCase) >= 0;
            }

            if (IsSharedHostExecutable(exeFileName))
            {
                if (targetPid > 0 && recordPid == targetPid)
                {
                    return true;
                }

                // Never match shared host containers (e.g. svchost.exe) by bare executable stem!
                // Only match historical flows when ProcessDisplay carries an explicit "[ServiceTag]" matching this service.
                if (matchedServiceNames != null && matchedServiceNames.Count > 0 && !string.IsNullOrEmpty(disp))
                {
                    int lb = disp.IndexOf('[');
                    int rb = lb >= 0 ? disp.IndexOf(']', lb + 1) : -1;
                    if (lb >= 0 && rb > lb + 1)
                    {
                        string tagInside = disp.Substring(lb + 1, rb - lb - 1);
                        string[] tokens = tagInside.Split(new char[] { ',', ';' }, StringSplitOptions.RemoveEmptyEntries);
                        for (int t = 0; t < tokens.Length; t++)
                        {
                            string tok = tokens[t].Trim();
                            for (int s = 0; s < matchedServiceNames.Count; s++)
                            {
                                if (!string.IsNullOrEmpty(matchedServiceNames[s]) &&
                                    string.Equals(tok, matchedServiceNames[s].Trim(), StringComparison.OrdinalIgnoreCase))
                                {
                                    return true;
                                }
                            }
                        }
                    }
                }
                return false;
            }

            return (targetPid > 0 && recordPid == targetPid) ||
                   (!string.IsNullOrEmpty(needle) && disp.IndexOf(needle, StringComparison.OrdinalIgnoreCase) >= 0);
        }

        public const string AllBrowsersTargetKey = "__ALL_BROWSERS__";
        public const string AllBrowsersDisplayTitle = "All Browsers & Chrome Accounts";
        private static string _customUsersRootForTests;

        public static void SetCustomUsersRootForTests(string customUsersRoot)
        {
            _customUsersRootForTests = customUsersRoot;
        }

        public static bool IsAllBrowsersUnifiedTarget(string rawHint)
        {
            if (string.IsNullOrWhiteSpace(rawHint)) return false;
            string s = rawHint.Trim();
            return string.Equals(s, AllBrowsersTargetKey, StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(s, AllBrowsersDisplayTitle, StringComparison.OrdinalIgnoreCase) ||
                   s.IndexOf("All Browsers", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        private sealed class BrowserVisitEntry
        {
            public string BrowserExe;
            public string BrowserDisplayName;
            public string ProfileUniqueId;
            public string ProfileFolderKey;
            public string ProfileDisplayName;
            public string ResolvedAccountEmail;
            public string ShortBadge;
            public string TableAccountDisplay;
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
        private const int SQLITE_OPEN_URI = 0x00000040;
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

        [DllImport("kernel32.dll")]
        private static extern ulong GetTickCount64();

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

        private static bool IsWithinUtcWindow(DateTime candidateUtc, DateTime? startUtcFilter, DateTime? endUtcFilter)
        {
            DateTime utc = candidateUtc.Kind == DateTimeKind.Utc
                ? candidateUtc
                : (candidateUtc.Kind == DateTimeKind.Local ? candidateUtc.ToUniversalTime() : DateTime.SpecifyKind(candidateUtc, DateTimeKind.Local).ToUniversalTime());
            if (startUtcFilter.HasValue && utc < startUtcFilter.Value) return false;
            if (endUtcFilter.HasValue && utc > endUtcFilter.Value) return false;
            return true;
        }

        public static ProcessForensicReport Analyze(
            int pid,
            string processNameHint,
            string pathHint,
            ConnectionTrackerEngine engine,
            string baseDir,
            TelemetrySnapshot liveSnapshot)
        {
            return Analyze(pid, processNameHint, pathHint, engine, baseDir, liveSnapshot, null, null);
        }

        public static ProcessForensicReport Analyze(
            int pid,
            string processNameHint,
            string pathHint,
            ConnectionTrackerEngine engine,
            string baseDir,
            TelemetrySnapshot liveSnapshot,
            DateTime? startUtcFilter,
            DateTime? endUtcFilter)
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

            if (IsAllBrowsersUnifiedTarget(processNameHint) || IsAllBrowsersUnifiedTarget(pathHint))
            {
                return AnalyzeAllBrowsersAndAccounts(engine, directLogStore, liveSnapshot, startUtcFilter, endUtcFilter);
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
                List<ConnectionRecord> kernelFlows = QueryMatchingHistoryFlowsOnce(engine, directLogStore, liveSnapshot, "NT Kernel", 450);
                CountNetworkSessions(report, kernelFlows, "NT Kernel", 4, null, false);
                report.RunCountTotal = Math.Max(1, report.RunCountTotal);
                report.RunCountSummary = "OS Kernel Session (1 active boot) · " + report.NetworkSessionsLogged + " network events logged";
                PopulateProcessFlowGraph(report, engine, directLogStore, liveSnapshot, kernelFlows, "System", 4, new List<string>(), startUtcFilter, endUtcFilter);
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

                        string queriedPath = ProcessInspector.SafeQueryFullProcessImagePath(hProc);
                        if (!string.IsNullOrEmpty(queriedPath))
                        {
                            report.ExecutablePath = queriedPath;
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

            // 4. Associated Windows Service & Service Description (skip Win32_Service WMI scan for known user-mode web browsers)
            bool isBrowserExe = IsWebBrowserExecutable(exeFileName);
            List<string> matchedServiceNames = new List<string>();
            ExtractBracketedServiceHints(processNameHint, matchedServiceNames);
            if (!isBrowserExe)
            {
                PopulateAssociatedServices(report, pid, report.ExecutablePath, exeFileName, matchedServiceNames);
            }

            // 5. Registry Persistence, Services, App Paths & Uninstall Locations
            string uninstallProductName = null;
            string uninstallDateRaw = null;
            DateTime? uninstallKeyWriteLocal = null;
            DateTime? serviceKeyWriteLocal = null;
            string primaryServiceName = null;
            PopulateRegistryArtifacts(
                report,
                exeFileName,
                report.ExecutablePath,
                matchedServiceNames,
                out uninstallProductName,
                out uninstallDateRaw,
                out uninstallKeyWriteLocal,
                out serviceKeyWriteLocal,
                out primaryServiceName);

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

            bool isSharedHost = IsSharedHostExecutable(exeFileName);
            string historyQueryToken = (isSharedHost && matchedServiceNames.Count > 0)
                ? matchedServiceNames[0]
                : StripExeSuffix(exeFileName);
            List<ConnectionRecord> sharedHistoryFlows = QueryMatchingHistoryFlowsOnce(engine, directLogStore, liveSnapshot, historyQueryToken, 500, pid);
            if (isSharedHost && pid > 0 && liveSnapshot != null && liveSnapshot.ActiveConnections != null)
            {
                if (sharedHistoryFlows == null) sharedHistoryFlows = new List<ConnectionRecord>();
                for (int lc = 0; lc < liveSnapshot.ActiveConnections.Count; lc++)
                {
                    ConnectionRecord liveRec = liveSnapshot.ActiveConnections[lc];
                    if (liveRec != null && liveRec.ProcessId == pid)
                    {
                        sharedHistoryFlows.Add(liveRec);
                    }
                }
            }

            if (!isSharedHost || matchedServiceNames.Count == 0)
            {
                CollectPrefetchHistory(exeFileName, report.ExecutionHistory, out prefetchCount, ref latestRun);
                CollectUserAssistHistory(exeFileName, report.ExecutablePath, report.ExecutionHistory, out userAssistCount, ref latestRun);
            }
            CountBamAndNetwork(report, exeFileName, pid, matchedServiceNames, isBrowserExe, sharedHistoryFlows, ref latestRun);

            int totalHostInstances = CountLiveInstances(exeFileName);
            int liveInstances = (isSharedHost && (pid > 0 || matchedServiceNames.Count > 0))
                ? (pid > 0 && report.ProcessStatus == "Running" ? 1 : (matchedServiceNames.Count > 0 ? 1 : 0))
                : totalHostInstances;
            int bestOsCount = Math.Max(prefetchCount, userAssistCount);
            if (bestOsCount == 0 && liveInstances > 0) bestOsCount = liveInstances;
            if (bestOsCount == 0 && report.ExecutionHistory.Count > 0) bestOsCount = report.ExecutionHistory.Count;
            report.RunCountTotal = bestOsCount;

            List<string> countParts = new List<string>();
            if (prefetchCount > 0) countParts.Add("Prefetch: " + prefetchCount);
            if (userAssistCount > 0) countParts.Add("UserAssist: " + userAssistCount);
            if (isSharedHost && (pid > 0 || matchedServiceNames.Count > 0))
            {
                countParts.Add(string.Format("Service Host Active: {0} ({1} total {2} containers)", liveInstances, totalHostInstances, exeFileName));
            }
            else if (liveInstances > 0)
            {
                countParts.Add("Running Now: " + liveInstances);
            }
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
            if (startUtcFilter.HasValue || endUtcFilter.HasValue)
            {
                for (int eh = report.ExecutionHistory.Count - 1; eh >= 0; eh--)
                {
                    ForensicHistoryEntry he = report.ExecutionHistory[eh];
                    DateTime heLoc;
                    if (he != null && !string.IsNullOrEmpty(he.TimestampLocal) &&
                        DateTime.TryParse(he.TimestampLocal, CultureInfo.InvariantCulture, DateTimeStyles.AssumeLocal, out heLoc))
                    {
                        if (!IsWithinUtcWindow(heLoc.ToUniversalTime(), startUtcFilter, endUtcFilter))
                        {
                            report.ExecutionHistory.RemoveAt(eh);
                        }
                    }
                }
            }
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
                serviceKeyWriteLocal,
                primaryServiceName,
                matchedServiceNames);

            // 7B. Deterministic Offline OS Forensics & Anti-Forgery Cryptographic Binary Verification (Zero LLM Required)
            PopulateDeterministicOsChecks(report, pid, exeFileName, matchedServiceNames, liveStartLocal);

            // 8. Build Parentage, Child Process Tree, Browser URL/Ad/Frame History & Network Execution Flow Graph
            PopulateProcessFlowGraph(report, engine, directLogStore, liveSnapshot, sharedHistoryFlows, exeFileName, report.ProcessId, matchedServiceNames, startUtcFilter, endUtcFilter);

            return report;
        }

        private static long EnsureSnapProcCreationTime(SnapProc sp)
        {
            if (sp == null) return 0;
            if (!sp.CreationTimeProbed)
            {
                sp.CreationTimeProbed = true;
                sp.CreationFileTime = TryGetProcessCreateFileTime(sp.Pid);
            }
            return sp.CreationFileTime;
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
                        map[p] = new SnapProc
                        {
                            Pid = p,
                            ParentPid = pp,
                            ExeName = pe.szExeFile ?? ("PID-" + p),
                            CreationFileTime = 0,
                            CreationTimeProbed = false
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
            List<ConnectionRecord> preloadedHistoryFlows,
            string exeFileName,
            int targetPid,
            List<string> matchedServiceNames,
            DateTime? startUtcFilter,
            DateTime? endUtcFilter)
        {
            Dictionary<int, SnapProc> procMap = CaptureProcessTableSnapshot();
            HashSet<int> visitedAncestors = new HashSet<int>();
            List<SnapProc> ancestors = new List<SnapProc>();

            long targetCreateFt = 0;
            SnapProc targetSnap;
            if (targetPid > 0 && procMap.TryGetValue(targetPid, out targetSnap))
            {
                targetCreateFt = EnsureSnapProcCreationTime(targetSnap);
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
                    long pFt = EnsureSnapProcCreationTime(pSnap);
                    if (childFt > 0 && pFt > 0 && pFt > childFt)
                    {
                        break;
                    }
                    ancestors.Insert(0, pSnap);
                    childFt = pFt;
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
                string pCmd = directParent.Pid > 4 ? TryQueryProcessCommandLineFast(directParent.Pid, procMap) : "";
                string grandChain = ancestors.Count > 1
                    ? string.Format("Spawned by {0} (PID {1})", ancestors[0].ExeName, ancestors[0].Pid)
                    : "Originating Parent Process";

                string ancInstalled = !string.IsNullOrEmpty(pPath) ? ResolveQuickServiceOrBinaryInstalledDisplay(null, pPath) : "";
                string ancFull = string.Format(
                    "Role:                 Originating / Parent Source Process (PPID)\n" +
                    "Process Name:         {0}\n" +
                    "Process ID (PID):     {1}\n" +
                    "Lineage Context:      {2}\n" +
                    "Executable Path:      {3}\n" +
                    "Installed Date/Time:  {4}\n" +
                    "Command Executed:     {5}",
                    directParent.ExeName,
                    directParent.Pid,
                    grandChain,
                    string.IsNullOrEmpty(pPath) ? "—" : pPath,
                    string.IsNullOrEmpty(ancInstalled) ? "—" : ancInstalled,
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
                    DetailLine3 = !string.IsNullOrEmpty(ancInstalled) ? ("Installed: " + ancInstalled) : "",
                    Callout = "SOURCE / PARENT PROCESS (PPID)",
                    Tooltip = ancFull,
                    FullDetailsText = ancFull
                });
            }

            // 2. Tier 1: Selected Process Hero Node (Exe, Command Executed, Role + Deterministic OS & Anti-Forgery Proofs)
            string targetId = "target_" + Math.Max(0, targetPid);
            string targetCallout = report.IsSignatureForged
                ? "FORGED / TAMPERED SIGNATURE ALERT"
                : (report.SignatureSummary != null && report.SignatureSummary.StartsWith("Unsigned", StringComparison.OrdinalIgnoreCase)
                    ? "UNSIGNED INVESTIGATED PROCESS"
                    : (report.AssociatedService != null && !report.AssociatedService.StartsWith("None", StringComparison.OrdinalIgnoreCase) && !report.AssociatedService.StartsWith("Browser", StringComparison.OrdinalIgnoreCase)
                        ? "INVESTIGATED SERVICE PROCESS"
                        : "INVESTIGATED PROCESS"));

            string cleanCmd = (report.CommandLine != null && report.CommandLine != "—")
                ? CompactCommandLineForNode(report.ProcessName, report.CommandLine)
                : report.ProcessName;

            string targetFull = string.Format(
                "Process Name:         {0}  [{1}]\n" +
                "Process ID (PID):     {2}\n" +
                "Parent PID (PPID):    {3}\n" +
                "Executable Path:      {4}\n" +
                "Command Executed:     {5}\n" +
                "Signature & Catalog:  {6}\n" +
                "Anti-Forgery Proof:   {7}\n" +
                "File Version:         {8}\n" +
                "SHA-256 Digest:       {9}\n" +
                "Service / App Role:   {10}\n" +
                "Hosted Payload DLL:   {11}\n" +
                "Why Running / Trigger:{12}\n" +
                "Hardware Correlation: {13}\n" +
                "Loaded DLL Integrity: {14}\n" +
                "Installed Date/Time:  {15} {16}\n" +
                "Installed By Account: {17}\n" +
                "Execution History:    {18}",
                report.ProcessName,
                report.ProcessStatus,
                targetPid,
                report.ParentProcessDisplay,
                report.ExecutablePath,
                report.CommandLine,
                report.SignatureSummary,
                !string.IsNullOrEmpty(report.BinaryTrustSummary) ? report.BinaryTrustSummary : "—",
                report.FileVersion,
                report.Sha256Hash,
                report.AssociatedService,
                !string.IsNullOrEmpty(report.HostedPayloadPath) ? (report.HostedPayloadPath + " [" + (report.HostedPayloadSignature ?? "—") + "]") : "None (Standalone Binary)",
                !string.IsNullOrEmpty(report.StartTriggerSummary) ? (" " + report.StartTriggerSummary) : " —",
                !string.IsNullOrEmpty(report.HardwareCorrelationSummary) ? report.HardwareCorrelationSummary : "—",
                !string.IsNullOrEmpty(report.LoadedModulesSummary) ? report.LoadedModulesSummary : "—",
                report.InstallDate,
                report.InstallTime,
                report.InstalledByAccount,
                report.RunCountSummary);

            string targetInstalledCardLine = FormatReportInstalledCardLine(report);
            string heroDetail2 = !string.IsNullOrEmpty(report.HostedPayloadPath)
                ? ("Payload: " + TruncateMiddle(report.HostedPayloadPath, 58))
                : ("Cmd: " + TruncateEnd(cleanCmd, 62));
            string heroDetail3 = !string.IsNullOrEmpty(targetInstalledCardLine)
                ? ("Installed: " + targetInstalledCardLine)
                : (!string.IsNullOrEmpty(report.StartTriggerSummary) ? ("Why: " + TruncateEnd(report.StartTriggerSummary, 58)) : "");

            report.GraphNodes.Add(new ForensicGraphNode
            {
                Id = targetId,
                Kind = "Target",
                Tier = 1,
                Pid = targetPid,
                Title = string.Format("{0}  (PID {1} · {2})", report.ProcessName, targetPid, report.ProcessStatus),
                Subtitle = report.SignatureSummary ?? "",
                DetailLine1 = "Exe: " + TruncateMiddle(report.ExecutablePath ?? "—", 62),
                DetailLine2 = heroDetail2,
                DetailLine3 = heroDetail3,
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

                    string regInstalledLine = (!string.IsNullOrEmpty(re.LastModifiedLocal) && re.LastModifiedLocal != "—")
                        ? ("Installed: " + UserDisplaySettings.Current.FormatRecordDateTime(null, re.LastModifiedLocal, null) + " [Reg Key]")
                        : "";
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
                        DetailLine3 = regInstalledLine,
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
            bool isBrowser = IsWebBrowserExecutable(exeFileName);
            List<SnapProc> children = new List<SnapProc>();
            if (targetPid > 4)
            {
                foreach (KeyValuePair<int, SnapProc> kv in procMap)
                {
                    SnapProc cand = kv.Value;
                    if (cand.Pid == targetPid || cand.Pid <= 4) continue;
                    if (cand.ParentPid == targetPid)
                    {
                        long candFt = EnsureSnapProcCreationTime(cand);
                        if (targetCreateFt == 0 || candFt == 0 || candFt >= targetCreateFt)
                        {
                            children.Add(cand);
                        }
                    }
                }
            }
            if (children.Count == 0 && targetPid > 4 && !isBrowser)
            {
                TryCollectHistoricalChildProcesses(targetPid, exeFileName, children);
            }
            children.Sort(delegate(SnapProc a, SnapProc b) { return a.Pid.CompareTo(b.Pid); });

            int maxChildren = Math.Min(children.Count, 3);

            // Batch-prefetch command lines for parent + up to 3 children in a single WMI round-trip (0 WMI calls on cache hit!)
            List<int> batchCmdPids = new List<int>(4);
            if (ancestors.Count > 0 && ancestors[ancestors.Count - 1].Pid > 4)
            {
                batchCmdPids.Add(ancestors[ancestors.Count - 1].Pid);
            }
            for (int bc = 0; bc < maxChildren; bc++)
            {
                if (children[bc].Pid > 4 && !batchCmdPids.Contains(children[bc].Pid))
                {
                    batchCmdPids.Add(children[bc].Pid);
                }
            }
            Dictionary<int, string> batchCmdMap = QueryProcessCommandLinesCachedBatch(batchCmdPids, procMap);
            for (int c = 0; c < maxChildren; c++)
            {
                SnapProc ch = children[c];
                string chPath = ch.Pid > 4 ? TryQueryLimitedProcessPath(ch.Pid) : "";
                string chCmd = "";
                if (ch.Pid > 4 && !batchCmdMap.TryGetValue(ch.Pid, out chCmd))
                {
                    chCmd = TryQueryProcessCommandLineFast(ch.Pid, procMap);
                }
                string chInstalled = !string.IsNullOrEmpty(chPath) ? ResolveQuickServiceOrBinaryInstalledDisplay(null, chPath) : "";
                string chFull = string.Format(
                    "Child Binary Name:    {0}\n" +
                    "Child PID:            {1}\n" +
                    "Parent PID (PPID):    {2}\n" +
                    "Status:               {3}\n" +
                    "Executable Path:      {4}\n" +
                    "Installed Date/Time:  {5}\n\n" +
                    "Full Command Executed:\n{6}",
                    ch.ExeName,
                    ch.Pid,
                    targetPid,
                    ch.Pid > 0 ? "Running" : "Historical Spawned Binary",
                    string.IsNullOrEmpty(chPath) ? ch.ExeName : chPath,
                    string.IsNullOrEmpty(chInstalled) ? "—" : chInstalled,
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
                    DetailLine3 = !string.IsNullOrEmpty(chInstalled) ? ("Installed: " + chInstalled) : "",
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

            // 4B. Unmasked Hosted Payload DLL & In-Memory Module Integrity Graph Cards
            if (!string.IsNullOrEmpty(report.HostedPayloadPath))
            {
                string dllLeaf = Path.GetFileName(report.HostedPayloadPath);
                bool dllBad = !string.IsNullOrEmpty(report.HostedPayloadSignature) &&
                              (report.HostedPayloadSignature.IndexOf("FORGED", StringComparison.OrdinalIgnoreCase) >= 0 ||
                               report.HostedPayloadSignature.IndexOf("UNSIGNED", StringComparison.OrdinalIgnoreCase) >= 0);
                string payloadFull = string.Format(
                    "Unmasked Payload:     {0}\n" +
                    "Full DLL/Target Path: {1}\n" +
                    "SHA-256 Digest:       {2}\n" +
                    "Trust & Catalog:      {3}\n" +
                    "Start Trigger:        {4}\n" +
                    "Hardware Correlation: {5}",
                    dllLeaf,
                    report.HostedPayloadPath,
                    !string.IsNullOrEmpty(report.HostedPayloadSha256) ? report.HostedPayloadSha256 : "—",
                    !string.IsNullOrEmpty(report.HostedPayloadSignature) ? report.HostedPayloadSignature : "—",
                    !string.IsNullOrEmpty(report.StartTriggerSummary) ? report.StartTriggerSummary : "—",
                    !string.IsNullOrEmpty(report.HardwareCorrelationSummary) ? report.HardwareCorrelationSummary : "—");

                string payloadNodeId = "hosted_payload_0";
                report.GraphNodes.Add(new ForensicGraphNode
                {
                    Id = payloadNodeId,
                    Kind = dllBad ? "NetBlocked" : "Website",
                    Tier = 2,
                    Pid = 0,
                    Title = "Hosted Payload: " + dllLeaf,
                    Subtitle = TruncateEnd(report.HostedPayloadSignature ?? "Unmasked Container Payload", 52),
                    DetailLine1 = "Path: " + TruncateMiddle(report.HostedPayloadPath, 48),
                    DetailLine2 = !string.IsNullOrEmpty(report.HostedPayloadSha256) ? ("SHA256: " + report.HostedPayloadSha256.Substring(0, Math.Min(24, report.HostedPayloadSha256.Length)) + "…") : "",
                    DetailLine3 = !string.IsNullOrEmpty(report.HardwareCorrelationSummary) ? TruncateEnd(report.HardwareCorrelationSummary, 50) : "",
                    Callout = dllBad ? "UNVERIFIED HOSTED PAYLOAD" : "UNMASKED CONTAINER PAYLOAD",
                    Tooltip = payloadFull,
                    FullDetailsText = payloadFull
                });
                report.GraphEdges.Add(new ForensicGraphEdge
                {
                    FromId = targetId,
                    ToId = payloadNodeId,
                    Label = "HostedPayloadDll",
                    IsDashed = false,
                    IsBlocked = dllBad
                });
            }

            if (report.SuspiciousModules != null && report.SuspiciousModules.Count > 0)
            {
                string modAlertFull = "Loaded DLL Integrity Summary:\n" + (report.LoadedModulesSummary ?? "") +
                    "\n\nFlagged Modules:\n• " + string.Join("\n• ", report.SuspiciousModules.ToArray());
                string modNodeId = "mod_alert_0";
                report.GraphNodes.Add(new ForensicGraphNode
                {
                    Id = modNodeId,
                    Kind = "NetBlocked",
                    Tier = 2,
                    Pid = 0,
                    Title = string.Format("Module Alert ({0} Flagged DLL{1})", report.SuspiciousModules.Count, report.SuspiciousModules.Count == 1 ? "" : "s"),
                    Subtitle = TruncateEnd(report.LoadedModulesSummary ?? "Suspicious in-memory module", 50),
                    DetailLine1 = TruncateMiddle(report.SuspiciousModules[0], 50),
                    DetailLine2 = report.SuspiciousModules.Count > 1 ? TruncateMiddle(report.SuspiciousModules[1], 50) : "",
                    DetailLine3 = "Click card for full loaded DLL integrity audit",
                    Callout = "IN-MEMORY DLL INTEGRITY ALERT",
                    Tooltip = modAlertFull,
                    FullDetailsText = modAlertFull
                });
                report.GraphEdges.Add(new ForensicGraphEdge
                {
                    FromId = targetId,
                    ToId = modNodeId,
                    Label = "SuspiciousModule",
                    IsBlocked = true
                });
            }

            // 5. Browser Website URL History + Chromium Double-Keyed Cache Ad/ID/Frame Attribution + Network Endpoints
            PopulateNetworkAndWebAttributionNodes(report, engine, directLogStore, liveSnapshot, preloadedHistoryFlows, exeFileName, targetPid, matchedServiceNames, targetId, isBrowser, startUtcFilter, endUtcFilter);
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
            List<ConnectionRecord> preloadedHistoryFlows,
            string exeFileName,
            int targetPid,
            List<string> matchedServiceNames,
            string targetId,
            bool isBrowser,
            DateTime? startUtcFilter,
            DateTime? endUtcFilter)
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
                bool match = DoesFlowMatchTargetProcess(b.ProcessId, b.ProcessDisplay, exeFileName, targetPid, matchedServiceNames, isBrowser);
                if (!match) continue;

                string epKey = b.DestinationEndpoint ?? b.RemoteIp;
                if (string.IsNullOrEmpty(epKey)) continue;

                DateTime bTime = ParseFlowTimestampLocal(b.TimestampUtcIso, null, b.TimestampLocal);
                if (!IsWithinUtcWindow(bTime.ToUniversalTime(), startUtcFilter, endUtcFilter)) continue;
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

            int maxFlowCap = isBrowser ? 10 : 4;
            for (int i = 0; i < orderedBlockedEps.Count && candidateFlows.Count < maxFlowCap; i++)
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
                    ProcessId = b.ProcessId,
                    ProcessDisplay = b.ProcessDisplay,
                    CountryCode = b.CountryCode,
                    CountryName = b.CountryName,
                    Verdict = "BLOCKED",
                    Reason = b.Reason
                });
            }

            // 1B. Historical & live connection flows (reusing single preloaded log query to avoid double .gz scan)
            try
            {
                List<ConnectionRecord> historyFlows = preloadedHistoryFlows ?? QueryMatchingHistoryFlowsOnce(engine, directLogStore, snap, needle, 200);

                if (historyFlows != null)
                {
                    for (int pass = 0; pass < 2 && candidateFlows.Count < maxFlowCap; pass++)
                    {
                        for (int i = 0; i < historyFlows.Count && candidateFlows.Count < maxFlowCap; i++)
                        {
                            ConnectionRecord c = historyFlows[i];
                            if (c == null) continue;
                            bool isBlk = string.Equals(c.Verdict, "BLOCKED", StringComparison.OrdinalIgnoreCase);
                            if ((pass == 0 && !isBlk) || (pass == 1 && isBlk)) continue;

                            bool match = DoesFlowMatchTargetProcess(c.ProcessId, c.ProcessDisplay, exeFileName, targetPid, matchedServiceNames, isBrowser);
                            if (!match) continue;

                            if (startUtcFilter.HasValue || endUtcFilter.HasValue)
                            {
                                DateTime cTimeLoc = ParseFlowTimestampLocal(c.TimestampUtcIso, c.DateTimeLocal, c.TimestampLocal);
                                if (!IsWithinUtcWindow(cTimeLoc.ToUniversalTime(), startUtcFilter, endUtcFilter)) continue;
                            }

                            string epKey = (c.DestinationEndpoint ?? c.RemoteIp) + (isBrowser && !string.IsNullOrEmpty(c.ProcessDisplay) ? ("|" + c.ProcessDisplay) : "");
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
            if ((startUtcFilter.HasValue || endUtcFilter.HasValue) && recentVisits.Count > 0)
            {
                for (int rv = recentVisits.Count - 1; rv >= 0; rv--)
                {
                    if (!IsWithinUtcWindow(recentVisits[rv].VisitLocal.ToUniversalTime(), startUtcFilter, endUtcFilter))
                    {
                        recentVisits.RemoveAt(rv);
                    }
                }
            }

            if (isBrowser)
            {
                EnrichBrowserRoleDescription(report, exeFileName, recentVisits);
            }

            List<BrowserProfileAccountInfo> discoveredProfiles = isBrowser
                ? BrowserSessionAccountTracker.DiscoverBrowserProfiles(exeFileName, _customUsersRootForTests)
                : new List<BrowserProfileAccountInfo>();

            Dictionary<string, SiteAdFrameForensics> adCacheByRoot = new Dictionary<string, SiteAdFrameForensics>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, string> accountNodeIds = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, string> websiteNodeIds = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, string> adFrameNodeIds = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, string> visitKeyToBlockedSummary = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

            // Pre-build profile lookup by UniqueId for account card rendering
            Dictionary<string, BrowserProfileAccountInfo> profByUid = new Dictionary<string, BrowserProfileAccountInfo>(StringComparer.OrdinalIgnoreCase);
            for (int pi = 0; pi < discoveredProfiles.Count; pi++)
            {
                profByUid[discoveredProfiles[pi].UniqueId] = discoveredProfiles[pi];
            }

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
                    ? MatchOriginatingVisitWithAccountHint(recentVisits, flow.ProcessDisplay, flowLocal, dom, isExternalFlow)
                    : null;

                string fromNodeId = targetId;
                string edgeLabel = isBlk ? "BlockedConnection" : "NetworkConnection";
                string causeDetail = flow.Reason ?? flow.ServiceLabel ?? "Direct Socket";
                int netTier = isBrowser ? 5 : 4;

                if (matchedVisit != null)
                {
                    string vKey = (matchedVisit.ProfileUniqueId ?? "") + "|" + matchedVisit.Url + "|" + matchedVisit.VisitLocal.ToString("yyyyMMddHHmmss");
                    string flowBadge = string.Format("{0}: {1}",
                        isBlk ? "BLOCKED" : "CONNECTED",
                        !string.IsNullOrEmpty(dom) ? (dom + " (" + ep + ")") : ep);
                    if (!visitKeyToBlockedSummary.ContainsKey(vKey) || isBlk)
                    {
                        visitKeyToBlockedSummary[vKey] = flowBadge;
                    }

                    string parentForWebId = EnsureBrowserAccountNode(report, targetId, matchedVisit, profByUid, recentVisits, accountNodeIds);

                    string siteRoot = GetRegisteredDomainRoot(matchedVisit.Host);
                    SiteAdFrameForensics siteForensics = null;
                    if (!string.IsNullOrEmpty(siteRoot))
                    {
                        string cacheKey = (matchedVisit.ProfileDir ?? "") + "|" + siteRoot;
                        if (!adCacheByRoot.TryGetValue(cacheKey, out siteForensics))
                        {
                            siteForensics = TryInspectChromiumAdAndFrameCache(matchedVisit.ProfileDir, siteRoot);
                            adCacheByRoot[cacheKey] = siteForensics;
                        }
                    }

                    string webKey = parentForWebId + "|" + matchedVisit.Host;
                    string wNodeId;
                    if (!websiteNodeIds.TryGetValue(webKey, out wNodeId))
                    {
                        wNodeId = "web_" + websiteNodeIds.Count;
                        websiteNodeIds[webKey] = wNodeId;
                        string acctLine = !string.IsNullOrEmpty(matchedVisit.ResolvedAccountEmail)
                            ? matchedVisit.ResolvedAccountEmail
                            : (matchedVisit.ProfileDisplayName ?? matchedVisit.ProfileFolderKey ?? "Default");
                        string webFull = string.Format(
                            "Website Host:         {0}\n" +
                            "Signed-In Account:    {1}\n" +
                            "Browser Profile:      {2} ({3})\n" +
                            "Full URL Accessed:    {4}\n" +
                            "Webpage Title:        {5}\n" +
                            "Visit Timestamp:      {6}\n" +
                            "Browser Profile Dir:  {7}\n" +
                            "Correlated Flow:      {8}",
                            matchedVisit.Host,
                            acctLine,
                            matchedVisit.ProfileDisplayName ?? "Default",
                            matchedVisit.ProfileFolderKey ?? "Default",
                            matchedVisit.Url,
                            string.IsNullOrEmpty(matchedVisit.Title) ? "—" : matchedVisit.Title,
                            matchedVisit.VisitLocal.ToString("yyyy-MM-dd HH:mm:ss"),
                            string.IsNullOrEmpty(matchedVisit.ProfileDir) ? "Default" : matchedVisit.ProfileDir,
                            flowBadge);

                        report.GraphNodes.Add(new ForensicGraphNode
                        {
                            Id = wNodeId,
                            Kind = "Website",
                            Tier = 3,
                            Pid = 0,
                            Title = "Website: " + matchedVisit.Host,
                            Subtitle = !string.IsNullOrEmpty(matchedVisit.Title) ? TruncateEnd(matchedVisit.Title, 44) : "User Page Navigation",
                            DetailLine1 = "Acct: " + TruncateEnd(acctLine, 46),
                            DetailLine2 = "URL: " + TruncateEnd(matchedVisit.Url, 48),
                            DetailLine3 = "Visited: " + matchedVisit.VisitLocal.ToString("yyyy-MM-dd HH:mm:ss"),
                            Callout = "WEBSITE ACCESSED",
                            Tooltip = webFull,
                            FullDetailsText = webFull,
                            TargetDomain = matchedVisit.Host,
                            CountryCode = flow.CountryCode ?? "",
                            CountryName = flow.CountryName ?? ""
                        });
                        report.GraphEdges.Add(new ForensicGraphEdge
                        {
                            FromId = parentForWebId,
                            ToId = wNodeId,
                            Label = "AccountVisited",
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
                        string afKey = parentForWebId + "|" + siteRoot;
                        string afNodeId;
                        if (!adFrameNodeIds.TryGetValue(afKey, out afNodeId))
                        {
                            afNodeId = "adframe_" + adFrameNodeIds.Count;
                            adFrameNodeIds[afKey] = afNodeId;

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
                                Tier = 4,
                                Pid = 0,
                                Title = "Ad Frame: " + TruncateEnd(primaryFrame, 42),
                                Subtitle = TruncateEnd(secondaryFrame, 50),
                                DetailLine1 = "Ad ID: " + TruncateEnd(adIdTxt, 52),
                                DetailLine2 = "Page: " + matchedVisit.Host + " (Click card for all IDs & frames)",
                                Callout = "PAGE AD / IFRAME CONTAINER",
                                Tooltip = fullAdBody,
                                FullDetailsText = fullAdBody,
                                CountryCode = flow.CountryCode ?? "",
                                CountryName = flow.CountryName ?? ""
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
                        netTier = 5;
                    }
                    else
                    {
                        fromNodeId = wNodeId;
                        edgeLabel = shortEdge;
                        causeDetail = longCause;
                        netTier = 5;
                    }

                    if (firstWebSummary == null || isBlk)
                    {
                        firstWebSummary = string.Format("[{0}] {1} — \"{2}\" ({3})",
                            matchedVisit.ShortBadge ?? "Default",
                            matchedVisit.Url,
                            !string.IsNullOrEmpty(matchedVisit.Title) ? TruncateEnd(matchedVisit.Title, 40) : matchedVisit.Host,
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
                    FullDetailsText = netFull,
                    TargetDomain = SecurityPolicyConfig.IsCleanTrackableDomain(dom) ? dom : "",
                    TargetIp = flow.RemoteIp ?? "",
                    CountryCode = flow.CountryCode ?? "",
                    CountryName = flow.CountryName ?? ""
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

            // 2B. Ensure EVERY discovered profile/account with visits on this browser is represented on the map (even if using QUIC without an open TCP row)
            if (isBrowser && discoveredProfiles.Count > 0)
            {
                AppendAllBrowserProfileAccountCards(report, targetId, discoveredProfiles, recentVisits, profByUid, accountNodeIds, websiteNodeIds, engine, 2);
            }

            // 3. Populate full Browser URL History table across ALL profiles & accounts (with correlated BLOCKED triggers pinned first!)
            if (isBrowser && recentVisits.Count > 0)
            {
                List<ForensicBrowserUrlEntry> pinnedBlocked = new List<ForensicBrowserUrlEntry>();
                List<ForensicBrowserUrlEntry> regularRows = new List<ForensicBrowserUrlEntry>();

                for (int i = 0; i < recentVisits.Count; i++)
                {
                    BrowserVisitEntry v = recentVisits[i];
                    string vKey = (v.ProfileUniqueId ?? "") + "|" + v.Url + "|" + v.VisitLocal.ToString("yyyyMMddHHmmss");
                    string corr;
                    bool hasCorr = visitKeyToBlockedSummary.TryGetValue(vKey, out corr);
                    bool isBlkCorr = hasCorr && corr.StartsWith("BLOCKED", StringComparison.OrdinalIgnoreCase);

                    if (!isBlkCorr && !hasCorr && regularRows.Count >= 110)
                    {
                        continue;
                    }

                    string root = GetRegisteredDomainRoot(v.Host);
                    SiteAdFrameForensics sf = null;
                    if (!string.IsNullOrEmpty(root) && !IsLocalOrLoopbackHost(v.Host))
                    {
                        string cacheKey = (v.ProfileDir ?? "") + "|" + root;
                        if (!adCacheByRoot.TryGetValue(cacheKey, out sf) && (hasCorr || adCacheByRoot.Count < 8))
                        {
                            sf = TryInspectChromiumAdAndFrameCache(v.ProfileDir, root);
                            adCacheByRoot[cacheKey] = sf;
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
                        StatusBadge = isBlkCorr ? "INITIATED BLOCK" : (hasCorr ? "ACTIVE FLOW" : (v.Title != null && v.Title.StartsWith("Active QUIC", StringComparison.OrdinalIgnoreCase) ? "QUIC / HTTP3" : "URL VISITED")),
                        AccountProfileDisplay = !string.IsNullOrEmpty(v.TableAccountDisplay) ? v.TableAccountDisplay : (v.ShortBadge ?? "Default"),
                        BrowserName = v.BrowserDisplayName ?? exeFileName,
                        ProfileKey = v.ProfileFolderKey ?? "Default",
                        AccountEmail = v.ResolvedAccountEmail ?? "",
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
                            Source = "Browser Account -> Block",
                            Detail = string.Format("[{0}] Visited {1} -> {2} | Ad ID: {3} | Frame: {4}",
                                entry.AccountProfileDisplay, v.Url, corr, TruncateEnd(adSummary, 50), TruncateEnd(frameSummary, 50))
                        });
                    }
                    else
                    {
                        regularRows.Add(entry);
                    }
                }

                report.BrowserUrlHistory.AddRange(pinnedBlocked);
                report.BrowserUrlHistory.AddRange(regularRows);

                if (candidateFlows.Count == 0 && websiteNodeIds.Count == 0)
                {
                    BrowserVisitEntry topVisit = recentVisits[0];
                    string parentForWeb = EnsureBrowserAccountNode(report, targetId, topVisit, profByUid, recentVisits, accountNodeIds);
                    string webId = "web_0";
                    websiteNodeIds[parentForWeb + "|" + topVisit.Host] = webId;
                    report.GraphNodes.Add(new ForensicGraphNode
                    {
                        Id = webId,
                        Kind = "Website",
                        Tier = 3,
                        Pid = 0,
                        Title = "Website: " + topVisit.Host,
                        Subtitle = !string.IsNullOrEmpty(topVisit.Title) ? TruncateEnd(topVisit.Title, 44) : "Browser Navigation",
                        DetailLine1 = "Acct: " + TruncateEnd(topVisit.ResolvedAccountEmail ?? topVisit.ShortBadge ?? "Default", 46),
                        DetailLine2 = "URL: " + TruncateEnd(topVisit.Url, 48),
                        DetailLine3 = "Visited: " + topVisit.VisitLocal.ToString("yyyy-MM-dd HH:mm:ss"),
                        Callout = "WEBSITE VISITED",
                        Tooltip = string.Format("Website Visited: {0}\nAccount / Profile: {1}\nTitle: {2}\nTime: {3}",
                            topVisit.Url, topVisit.TableAccountDisplay ?? "Default", topVisit.Title, topVisit.VisitLocal.ToString("yyyy-MM-dd HH:mm:ss")),
                        TargetDomain = topVisit.Host
                    });
                    report.GraphEdges.Add(new ForensicGraphEdge
                    {
                        FromId = parentForWeb,
                        ToId = webId,
                        Label = "AccountVisited",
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
            List<BrowserAttributedVisit> raw = BrowserSessionAccountTracker.ReadAttributedVisitsAcrossProfiles(
                exeFileName,
                targetFlowLocals,
                _customUsersRootForTests,
                45);
            for (int i = 0; i < raw.Count; i++)
            {
                BrowserAttributedVisit r = raw[i];
                visits.Add(new BrowserVisitEntry
                {
                    BrowserExe = r.BrowserExe,
                    BrowserDisplayName = r.BrowserDisplayName,
                    ProfileUniqueId = r.ProfileUniqueId,
                    ProfileFolderKey = r.ProfileFolderKey,
                    ProfileDisplayName = r.ProfileDisplayName,
                    ResolvedAccountEmail = r.ResolvedAccountEmail,
                    ShortBadge = r.ShortBadge,
                    TableAccountDisplay = r.TableAccountDisplay,
                    Url = r.Url,
                    Host = r.Host,
                    Title = r.Title,
                    VisitLocal = r.VisitLocal,
                    ProfileDir = r.ProfileDir
                });
            }
            return visits;
        }

        private static BrowserVisitEntry MatchOriginatingVisitWithAccountHint(
            List<BrowserVisitEntry> visits,
            string flowProcessDisplay,
            DateTime flowLocal,
            string flowDomain,
            bool isExternalFlow)
        {
            if (visits == null || visits.Count == 0) return null;

            string badgeHint = "";
            if (!string.IsNullOrEmpty(flowProcessDisplay))
            {
                int lb = flowProcessDisplay.IndexOf('[');
                int rb = lb >= 0 ? flowProcessDisplay.IndexOf(']', lb + 1) : -1;
                if (lb >= 0 && rb > lb + 1)
                {
                    badgeHint = flowProcessDisplay.Substring(lb + 1, rb - lb - 1).Trim();
                }
            }

            if (!string.IsNullOrEmpty(badgeHint))
            {
                List<BrowserVisitEntry> badgeScoped = new List<BrowserVisitEntry>();
                for (int i = 0; i < visits.Count; i++)
                {
                    BrowserVisitEntry v = visits[i];
                    if ((!string.IsNullOrEmpty(v.ShortBadge) && string.Equals(v.ShortBadge, badgeHint, StringComparison.OrdinalIgnoreCase)) ||
                        (!string.IsNullOrEmpty(v.ResolvedAccountEmail) && badgeHint.IndexOf(v.ResolvedAccountEmail, StringComparison.OrdinalIgnoreCase) >= 0) ||
                        (!string.IsNullOrEmpty(v.ProfileFolderKey) && string.Equals(v.ProfileFolderKey, badgeHint, StringComparison.OrdinalIgnoreCase)))
                    {
                        badgeScoped.Add(v);
                    }
                }
                if (badgeScoped.Count > 0)
                {
                    return MatchOriginatingVisit(badgeScoped, flowLocal, flowDomain, isExternalFlow);
                }
            }

            return MatchOriginatingVisit(visits, flowLocal, flowDomain, isExternalFlow);
        }

        private static string EnsureBrowserAccountNode(
            ProcessForensicReport report,
            string browserNodeId,
            BrowserVisitEntry visit,
            Dictionary<string, BrowserProfileAccountInfo> profByUid,
            List<BrowserVisitEntry> allVisits,
            Dictionary<string, string> accountNodeIds)
        {
            if (visit == null) return browserNodeId;
            string acctEmail = visit.ResolvedAccountEmail ?? "";
            string uid = !string.IsNullOrEmpty(visit.ProfileUniqueId)
                ? visit.ProfileUniqueId
                : ((visit.BrowserExe ?? "browser") + "|" + (visit.ProfileFolderKey ?? "Default"));
            string acctKey = uid + "|" + acctEmail;

            string existingId;
            if (accountNodeIds.TryGetValue(acctKey, out existingId))
            {
                return existingId;
            }

            BrowserProfileAccountInfo profMeta = null;
            profByUid.TryGetValue(uid, out profMeta);

            int visitCountForKey = 0;
            if (allVisits != null)
            {
                for (int i = 0; i < allVisits.Count; i++)
                {
                    BrowserVisitEntry cv = allVisits[i];
                    if (string.Equals(cv.ProfileUniqueId ?? "", visit.ProfileUniqueId ?? "", StringComparison.OrdinalIgnoreCase) &&
                        string.Equals(cv.ResolvedAccountEmail ?? "", acctEmail, StringComparison.OrdinalIgnoreCase))
                    {
                        visitCountForKey++;
                    }
                }
            }

            string nodeId = "acct_" + accountNodeIds.Count;
            accountNodeIds[acctKey] = nodeId;

            string pDisp = !string.IsNullOrEmpty(visit.ProfileDisplayName) ? visit.ProfileDisplayName : (visit.ProfileFolderKey ?? "Default");
            string pKey = !string.IsNullOrEmpty(visit.ProfileFolderKey) ? visit.ProfileFolderKey : "Default";
            string bLabel = visit.BrowserDisplayName ?? BrowserSessionAccountTracker.GetBrowserFriendlyName(visit.BrowserExe);
            string titleLine = !string.Equals(pDisp, pKey, StringComparison.OrdinalIgnoreCase)
                ? string.Format("{0} ({1})", pDisp, pKey)
                : pDisp;

            string allEmailsSummary = (profMeta != null && profMeta.AllSignedInEmails != null && profMeta.AllSignedInEmails.Count > 0)
                ? string.Join(", ", profMeta.AllSignedInEmails.ToArray())
                : (!string.IsNullOrEmpty(acctEmail) ? acctEmail : "Local Unauthenticated Browser Profile");

            string fullText = string.Format(
                "Browser Engine:       {0} ({1})\n" +
                "Profile Display Name: {2}\n" +
                "Profile Folder Key:   {3}\n" +
                "Active Session Acct:  {4}\n" +
                "All Signed-In Accts:  {5}\n" +
                "Profile Directory:    {6}\n" +
                "Attributed URLs:      {7}",
                bLabel,
                visit.BrowserExe ?? "browser.exe",
                pDisp,
                pKey,
                !string.IsNullOrEmpty(acctEmail) ? acctEmail : "No signed-in cloud account",
                allEmailsSummary,
                visit.ProfileDir ?? "—",
                visitCountForKey);

            report.GraphNodes.Add(new ForensicGraphNode
            {
                Id = nodeId,
                Kind = "BrowserAccount",
                Tier = 2,
                Pid = 0,
                Title = "Profile: " + titleLine,
                Subtitle = !string.IsNullOrEmpty(acctEmail) ? ("Account: " + acctEmail) : "Account: Local Profile (Not Signed In)",
                DetailLine1 = string.Format("{0} · {1} URLs tracked", bLabel, Math.Max(1, visitCountForKey)),
                DetailLine2 = (profMeta != null && profMeta.AllSignedInEmails != null && profMeta.AllSignedInEmails.Count > 1)
                    ? ("MultiLogin (" + profMeta.AllSignedInEmails.Count + " accts): " + TruncateEnd(allEmailsSummary, 38))
                    : ("Dir: " + TruncateMiddle(visit.ProfileDir ?? pKey, 46)),
                Callout = "BROWSER PROFILE & SIGNED-IN ACCOUNT",
                Tooltip = fullText,
                FullDetailsText = fullText
            });

            report.GraphEdges.Add(new ForensicGraphEdge
            {
                FromId = browserNodeId,
                ToId = nodeId,
                Label = "AccountSession",
                IsSpine = false,
                IsDashed = false
            });

            return nodeId;
        }

        private static void AppendAllBrowserProfileAccountCards(
            ProcessForensicReport report,
            string browserNodeId,
            List<BrowserProfileAccountInfo> profiles,
            List<BrowserVisitEntry> recentVisits,
            Dictionary<string, BrowserProfileAccountInfo> profByUid,
            Dictionary<string, string> accountNodeIds,
            Dictionary<string, string> websiteNodeIds,
            ConnectionTrackerEngine engine,
            int maxWebsitesPerProfile)
        {
            if (profiles == null) return;
            int netCounter = report.GraphNodes != null ? report.GraphNodes.Count : 0;

            for (int p = 0; p < profiles.Count; p++)
            {
                BrowserProfileAccountInfo prof = profiles[p];
                if (prof == null) continue;

                // Collect distinct visits belonging to this profile
                List<BrowserVisitEntry> pVisits = new List<BrowserVisitEntry>();
                if (recentVisits != null)
                {
                    for (int i = 0; i < recentVisits.Count; i++)
                    {
                        if (string.Equals(recentVisits[i].ProfileUniqueId, prof.UniqueId, StringComparison.OrdinalIgnoreCase))
                        {
                            pVisits.Add(recentVisits[i]);
                        }
                    }
                }

                if (pVisits.Count == 0)
                {
                    // Still render the discovered profile & signed-in account card so every Chrome profile/account is accounted for!
                    BrowserVisitEntry placeholder = new BrowserVisitEntry
                    {
                        BrowserExe = prof.BrowserExe,
                        BrowserDisplayName = prof.BrowserDisplayName,
                        ProfileUniqueId = prof.UniqueId,
                        ProfileFolderKey = prof.ProfileFolderKey,
                        ProfileDisplayName = prof.ProfileDisplayName,
                        ResolvedAccountEmail = prof.PrimaryAccountEmail,
                        ShortBadge = prof.FormatShortBadge(prof.PrimaryAccountEmail),
                        TableAccountDisplay = prof.FormatTableAccountDisplay(prof.PrimaryAccountEmail),
                        ProfileDir = prof.ProfileDir
                    };
                    EnsureBrowserAccountNode(report, browserNodeId, placeholder, profByUid, recentVisits, accountNodeIds);
                    continue;
                }

                int addedSitesForProf = 0;
                HashSet<string> seenHostInProf = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                for (int v = 0; v < pVisits.Count && addedSitesForProf < maxWebsitesPerProfile; v++)
                {
                    BrowserVisitEntry vis = pVisits[v];
                    if (IsLocalOrLoopbackHost(vis.Host)) continue;
                    string acctNodeId = EnsureBrowserAccountNode(report, browserNodeId, vis, profByUid, recentVisits, accountNodeIds);
                    if (!seenHostInProf.Add(acctNodeId + "|" + vis.Host)) continue;
                    addedSitesForProf++;

                    string webKey = acctNodeId + "|" + vis.Host;
                    string wNodeId;
                    if (!websiteNodeIds.TryGetValue(webKey, out wNodeId))
                    {
                        wNodeId = "web_" + websiteNodeIds.Count;
                        websiteNodeIds[webKey] = wNodeId;
                        string acctDisp = !string.IsNullOrEmpty(vis.ResolvedAccountEmail)
                            ? vis.ResolvedAccountEmail
                            : (vis.ProfileDisplayName ?? vis.ProfileFolderKey ?? "Default");
                        string webFull = string.Format(
                            "Website Host:         {0}\n" +
                            "Signed-In Account:    {1}\n" +
                            "Browser Profile:      {2} ({3})\n" +
                            "Full URL Accessed:    {4}\n" +
                            "Webpage Title:        {5}\n" +
                            "Visit Timestamp:      {6}\n" +
                            "Browser Profile Dir:  {7}",
                            vis.Host,
                            acctDisp,
                            vis.ProfileDisplayName ?? "Default",
                            vis.ProfileFolderKey ?? "Default",
                            vis.Url,
                            string.IsNullOrEmpty(vis.Title) ? "—" : vis.Title,
                            vis.VisitLocal.ToString("yyyy-MM-dd HH:mm:ss"),
                            vis.ProfileDir ?? "Default");

                        report.GraphNodes.Add(new ForensicGraphNode
                        {
                            Id = wNodeId,
                            Kind = "Website",
                            Tier = 3,
                            Pid = 0,
                            Title = "Website: " + vis.Host,
                            Subtitle = !string.IsNullOrEmpty(vis.Title) ? TruncateEnd(vis.Title, 44) : "User Page Navigation",
                            DetailLine1 = "Acct: " + TruncateEnd(acctDisp, 46),
                            DetailLine2 = "URL: " + TruncateEnd(vis.Url, 48),
                            DetailLine3 = "Visited: " + vis.VisitLocal.ToString("yyyy-MM-dd HH:mm:ss"),
                            Callout = "WEBSITE ACCESSED",
                            Tooltip = webFull,
                            FullDetailsText = webFull,
                            TargetDomain = vis.Host
                        });
                        report.GraphEdges.Add(new ForensicGraphEdge
                        {
                            FromId = acctNodeId,
                            ToId = wNodeId,
                            Label = "AccountVisited",
                            IsDashed = false
                        });

                        // If engine DNS cache knows the resolved IP for this QUIC/HTTPS host, attach its correlated Network Destination card (deduplicated by endpoint)!
                        if (engine != null && engine.DnsResolver != null && engine.GeoDb != null && netCounter < 10)
                        {
                            string resolvedIp = engine.DnsResolver.ResolveDomainToIpFast(vis.Host, false);
                            if (!string.IsNullOrEmpty(resolvedIp))
                            {
                                GeoLookupResult geo = engine.GeoDb.Lookup(resolvedIp);
                                string ep = resolvedIp.Contains(":") ? ("[" + resolvedIp + "]:443") : (resolvedIp + ":443");
                                string dedupNetKey = "NET_EP|" + vis.Host + "|" + ep;
                                string netId;
                                if (!websiteNodeIds.TryGetValue(dedupNetKey, out netId))
                                {
                                    netId = "qnet_" + (++netCounter);
                                    websiteNodeIds[dedupNetKey] = netId;
                                    string netFull = string.Format(
                                        "Transport:            QUIC / HTTP3 & HTTPS (Port 443)\n" +
                                        "Destination Host:     {0}\n" +
                                        "Resolved Remote IP:   {1}\n" +
                                        "Country & Provider:   {2} ({3}) · {4}\n" +
                                        "Attributed Account:   {5}",
                                        vis.Host,
                                        ep,
                                        geo.CountryCode ?? "—",
                                        geo.CountryName ?? "—",
                                        geo.ProviderOrg ?? "—",
                                        vis.TableAccountDisplay ?? acctDisp);

                                    report.GraphNodes.Add(new ForensicGraphNode
                                    {
                                        Id = netId,
                                        Kind = "NetAllowed",
                                        Tier = 5,
                                        Pid = 0,
                                        Title = string.Format("Endpoint: {0} ({1})", vis.Host, ep),
                                        Subtitle = string.Format("{0} · {1}", geo.CountryCode ?? "NET", geo.ProviderOrg ?? "QUIC/HTTPS (443)"),
                                        DetailLine1 = "Account: " + TruncateEnd(vis.ShortBadge ?? acctDisp, 46),
                                        DetailLine2 = "Flow: OUT QUIC/HTTPS -> " + ep + " @ " + vis.VisitLocal.ToString("HH:mm:ss"),
                                        Callout = "QUIC / HTTPS DESTINATION",
                                        Tooltip = netFull,
                                        FullDetailsText = netFull,
                                        TargetDomain = vis.Host,
                                        TargetIp = resolvedIp,
                                        CountryCode = geo.CountryCode ?? "",
                                        CountryName = geo.CountryName ?? ""
                                    });
                                }
                                report.GraphEdges.Add(new ForensicGraphEdge
                                {
                                    FromId = wNodeId,
                                    ToId = netId,
                                    Label = "QUIC/HTTPS (443)",
                                    IsDashed = false
                                });
                            }
                        }
                    }
                }
            }
        }

        /// <summary>
        /// Builds a single unified multi-browser, multi-profile, multi-account forensic flow graph & dossier
        /// across Google Chrome, Microsoft Edge, Brave, Vivaldi, and Mozilla Firefox.
        /// </summary>
        private static ProcessForensicReport AnalyzeAllBrowsersAndAccounts(
            ConnectionTrackerEngine engine,
            EventLogStore directLogStore,
            TelemetrySnapshot liveSnapshot,
            DateTime? startUtcFilter,
            DateTime? endUtcFilter)
        {
            List<BrowserProfileAccountInfo> rawAllProfiles = BrowserSessionAccountTracker.DiscoverBrowserProfiles(null, _customUsersRootForTests);
            // Filter out dormant 0-account first-run skeleton profiles from secondary OS user folders when active profiles exist
            bool hasSignedInAny = false;
            for (int i = 0; i < rawAllProfiles.Count; i++)
            {
                if (rawAllProfiles[i].AllSignedInEmails.Count > 0) { hasSignedInAny = true; break; }
            }
            List<BrowserProfileAccountInfo> allProfiles = new List<BrowserProfileAccountInfo>();
            for (int i = 0; i < rawAllProfiles.Count; i++)
            {
                BrowserProfileAccountInfo cand = rawAllProfiles[i];
                if (hasSignedInAny && cand.AllSignedInEmails.Count == 0 && (DateTime.UtcNow - cand.LastActivityUtc).TotalDays > 14.0)
                {
                    continue;
                }
                allProfiles.Add(cand);
            }
            if (allProfiles.Count == 0) allProfiles = rawAllProfiles;

            List<BrowserAttributedVisit> rawVisits = BrowserSessionAccountTracker.ReadAttributedVisitsFromProfileList(allProfiles, null, 35);

            List<BrowserVisitEntry> allVisits = new List<BrowserVisitEntry>(rawVisits.Count);
            for (int i = 0; i < rawVisits.Count; i++)
            {
                BrowserAttributedVisit r = rawVisits[i];
                if ((startUtcFilter.HasValue || endUtcFilter.HasValue) &&
                    !IsWithinUtcWindow(r.VisitUtc, startUtcFilter, endUtcFilter))
                {
                    continue;
                }
                allVisits.Add(new BrowserVisitEntry
                {
                    BrowserExe = r.BrowserExe,
                    BrowserDisplayName = r.BrowserDisplayName,
                    ProfileUniqueId = r.ProfileUniqueId,
                    ProfileFolderKey = r.ProfileFolderKey,
                    ProfileDisplayName = r.ProfileDisplayName,
                    ResolvedAccountEmail = r.ResolvedAccountEmail,
                    ShortBadge = r.ShortBadge,
                    TableAccountDisplay = r.TableAccountDisplay,
                    Url = r.Url,
                    Host = r.Host,
                    Title = r.Title,
                    VisitLocal = r.VisitLocal,
                    ProfileDir = r.ProfileDir
                });
            }

            TelemetrySnapshot snap = liveSnapshot;
            if (snap == null && engine != null)
            {
                try { snap = engine.GetSnapshot(); } catch { }
            }

            // Group profiles by browser executable
            List<string> browserOrder = new List<string>();
            Dictionary<string, List<BrowserProfileAccountInfo>> profilesByBrowser =
                new Dictionary<string, List<BrowserProfileAccountInfo>>(StringComparer.OrdinalIgnoreCase);
            HashSet<string> distinctAccounts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            for (int i = 0; i < allProfiles.Count; i++)
            {
                BrowserProfileAccountInfo p = allProfiles[i];
                List<BrowserProfileAccountInfo> bucket;
                if (!profilesByBrowser.TryGetValue(p.BrowserExe, out bucket))
                {
                    bucket = new List<BrowserProfileAccountInfo>();
                    profilesByBrowser[p.BrowserExe] = bucket;
                    browserOrder.Add(p.BrowserExe);
                }
                bucket.Add(p);
                for (int e = 0; e < p.AllSignedInEmails.Count; e++)
                {
                    distinctAccounts.Add(p.AllSignedInEmails[e]);
                }
            }

            // Count running browser processes
            int totalBrowserProcsRunning = 0;
            int primaryBrowserPid = 0;
            string primaryBrowserPath = "";
            Dictionary<string, int> runningCountByBrowser = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, int> mainPidByBrowser = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, string> pathByBrowser = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

            string[] probeExes = new string[] { "chrome", "msedge", "brave", "vivaldi", "firefox" };
            for (int b = 0; b < probeExes.Length; b++)
            {
                string bExe = probeExes[b] + ".exe";
                try
                {
                    Process[] procs = Process.GetProcessesByName(probeExes[b]);
                    if (procs != null && procs.Length > 0)
                    {
                        runningCountByBrowser[bExe] = procs.Length;
                        totalBrowserProcsRunning += procs.Length;
                        int pickPid = procs[0].Id;
                        mainPidByBrowser[bExe] = pickPid;
                        if (primaryBrowserPid == 0) primaryBrowserPid = pickPid;
                        string pPath = TryQueryLimitedProcessPath(pickPid) ?? TryResolveExePathByName(bExe) ?? "";
                        if (!string.IsNullOrEmpty(pPath))
                        {
                            pathByBrowser[bExe] = pPath;
                            if (string.IsNullOrEmpty(primaryBrowserPath)) primaryBrowserPath = pPath;
                        }
                        for (int k = 0; k < procs.Length; k++) procs[k].Dispose();
                        if (!profilesByBrowser.ContainsKey(bExe))
                        {
                            profilesByBrowser[bExe] = new List<BrowserProfileAccountInfo>();
                            browserOrder.Add(bExe);
                        }
                    }
                }
                catch { }
            }

            int explorerPid = 0;
            try
            {
                Process[] exps = Process.GetProcessesByName("explorer");
                if (exps != null && exps.Length > 0)
                {
                    explorerPid = exps[0].Id;
                    for (int k = 0; k < exps.Length; k++) exps[k].Dispose();
                }
            }
            catch { }

            ProcessForensicReport report = new ProcessForensicReport
            {
                ProcessId = primaryBrowserPid,
                ParentProcessId = explorerPid,
                ParentProcessDisplay = explorerPid > 0 ? ("explorer.exe (PID " + explorerPid + ")") : "Interactive Desktop Session",
                ProcessName = AllBrowsersDisplayTitle,
                ProcessStatus = totalBrowserProcsRunning > 0
                    ? string.Format("Active ({0} browser processes)", totalBrowserProcsRunning)
                    : "Offline Profile Audit",
                CommandLine = string.Format("Unified Multi-Browser & Multi-Account Map ({0} browsers · {1} profiles · {2} signed-in accounts)",
                    browserOrder.Count, allProfiles.Count, distinctAccounts.Count),
                ExecutablePath = !string.IsNullOrEmpty(primaryBrowserPath) ? primaryBrowserPath : "Multi-Browser Session",
                ExecutableExists = !string.IsNullOrEmpty(primaryBrowserPath) && File.Exists(primaryBrowserPath),
                FileVersion = "Unified Multi-Browser Telemetry",
                Sha256Hash = "—",
                SignatureSummary = string.Format("{0} Browser Engines · {1} Profiles · {2} Signed-In Accounts",
                    browserOrder.Count, allProfiles.Count, distinctAccounts.Count),
                BinaryTrustSummary = "Read-only SQLite + Local State + QUIC/HTTPS multi-account correlation",
                AssociatedService = "Unified Web Browsers & Signed-In Cloud Accounts",
                StartTriggerSummary = "Interactive User Desktop Browser Sessions (QUIC UDP/443 + HTTPS TCP/443)",
                HardwareCorrelationSummary = string.Format("{0} browser profiles mapped across local user accounts", allProfiles.Count),
                LoadedModulesSummary = "Select or double-click any individual Browser card to inspect per-PID loaded DLLs.",
                RegistryLocationSummary = "Browser User Data Local State & Profile Preferences",
                InstallDate = DateTime.Now.ToString("yyyy-MM-dd"),
                InstallTime = DateTime.Now.ToString("HH:mm:ss"),
                InstalledByAccount = (allProfiles.Count > 0 && !string.IsNullOrEmpty(allProfiles[0].WindowsUser)) ? allProfiles[0].WindowsUser : Environment.UserName,
                InstallSourceNote = "Multi-Browser Profile Discovery",
                RunCountTotal = totalBrowserProcsRunning,
                LastExecutedLocal = allVisits.Count > 0 ? allVisits[0].VisitLocal.ToString("yyyy-MM-dd HH:mm:ss") : DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"),
                InvestigatedAtLocal = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss")
            };

            // Tier 0: Host Desktop Session Root Node
            string rootSessionId = "host_browser_session_0";
            string hostFull = string.Format(
                "Host Desktop Shell:   {0}\n" +
                "Browsers Mapped:      {1}\n" +
                "Total User Profiles:  {2}\n" +
                "Signed-In Accounts:   {3}\n" +
                "Running Processes:    {4}\n" +
                "Tracked URL Visits:   {5}",
                report.ParentProcessDisplay,
                browserOrder.Count,
                allProfiles.Count,
                distinctAccounts.Count,
                totalBrowserProcsRunning,
                allVisits.Count);

            report.GraphNodes.Add(new ForensicGraphNode
            {
                Id = rootSessionId,
                Kind = "Ancestor",
                Tier = 0,
                Pid = explorerPid,
                Title = explorerPid > 0 ? string.Format("Desktop Session  (PID {0})", explorerPid) : "Desktop User Session",
                Subtitle = string.Format("{0} Browsers · {1} Profiles · {2} Accounts", browserOrder.Count, allProfiles.Count, distinctAccounts.Count),
                DetailLine1 = string.Format("Active Subprocesses: {0} · URLs: {1}", totalBrowserProcsRunning, allVisits.Count),
                DetailLine2 = "Correlating TCP/443 + QUIC/UDP 443 + MultiLogin",
                Callout = "HOST USER SESSION (ALL BROWSERS)",
                Tooltip = hostFull,
                FullDetailsText = hostFull
            });

            Dictionary<string, BrowserProfileAccountInfo> profByUid = new Dictionary<string, BrowserProfileAccountInfo>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < allProfiles.Count; i++) profByUid[allProfiles[i].UniqueId] = allProfiles[i];

            Dictionary<string, string> browserNodeIds = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, string> accountNodeIds = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, string> websiteNodeIds = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, string> adFrameNodeIds = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, SiteAdFrameForensics> adCacheByRoot = new Dictionary<string, SiteAdFrameForensics>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, string> visitKeyToFlowSummary = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

            // Tier 1: One card per Browser Engine
            for (int b = 0; b < browserOrder.Count; b++)
            {
                string bExe = browserOrder[b];
                string bFriendly = BrowserSessionAccountTracker.GetBrowserFriendlyName(bExe);
                List<BrowserProfileAccountInfo> bProfs = profilesByBrowser[bExe];
                int runCnt = 0;
                runningCountByBrowser.TryGetValue(bExe, out runCnt);
                int bPid = 0;
                mainPidByBrowser.TryGetValue(bExe, out bPid);
                string bPath = "";
                if (!pathByBrowser.TryGetValue(bExe, out bPath) || string.IsNullOrEmpty(bPath))
                {
                    bPath = TryResolveExePathByName(bExe) ?? bExe;
                }

                int bAccts = 0;
                for (int p = 0; p < bProfs.Count; p++) bAccts += bProfs[p].AllSignedInEmails.Count;

                string bNodeId = "browser_" + b;
                browserNodeIds[bExe] = bNodeId;

                string bFull = string.Format(
                    "Browser Engine:       {0} ({1})\n" +
                    "Status:               {2}\n" +
                    "Primary PID:          {3}\n" +
                    "Executable Path:      {4}\n" +
                    "Discovered Profiles:  {5}\n" +
                    "Signed-In Accounts:   {6}",
                    bFriendly,
                    bExe,
                    runCnt > 0 ? ("Running (" + runCnt + " processes)") : "Installed / Historical",
                    bPid,
                    bPath,
                    bProfs.Count,
                    bAccts);

                report.GraphNodes.Add(new ForensicGraphNode
                {
                    Id = bNodeId,
                    Kind = "Target",
                    Tier = 1,
                    Pid = bPid,
                    Title = bPid > 0 ? string.Format("{0}  (PID {1})", bFriendly, bPid) : bFriendly,
                    Subtitle = runCnt > 0
                        ? string.Format("{0} · {1} running processes", bExe, runCnt)
                        : (bExe + " · Historical Profile State"),
                    DetailLine1 = string.Format("Profiles: {0} · Signed-In Accounts: {1}", bProfs.Count, bAccts),
                    DetailLine2 = "Exe: " + TruncateMiddle(bPath, 46),
                    Callout = "BROWSER ENGINE",
                    Tooltip = bFull,
                    FullDetailsText = bFull
                });
                report.GraphEdges.Add(new ForensicGraphEdge
                {
                    FromId = rootSessionId,
                    ToId = bNodeId,
                    Label = runCnt > 0 ? "ActiveBrowser" : "InstalledBrowser",
                    IsSpine = true,
                    IsDashed = runCnt == 0
                });

                // Add Tier-2 Account/Profile cards & Tier-3 top Website for every profile of this browser
                int sitesPerProf = allProfiles.Count >= 4 ? 1 : 2;
                AppendAllBrowserProfileAccountCards(report, bNodeId, bProfs, allVisits, profByUid, accountNodeIds, websiteNodeIds, engine, sitesPerProf);
            }

            // Correlate live & logged network connections across all browsers onto their matching Account -> Website -> Destination chain!
            List<ConnectionRecord> browserFlows = new List<ConnectionRecord>();
            HashSet<string> seenFlowKey = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            if (snap != null && snap.RecentBlockedEvents != null)
            {
                for (int i = 0; i < snap.RecentBlockedEvents.Count && browserFlows.Count < 8; i++)
                {
                    FirewallEventRecord bev = snap.RecentBlockedEvents[i];
                    if (bev == null) continue;
                    string bare = CleanProcessName(bev.ProcessDisplay).ToLowerInvariant();
                    if (!IsWebBrowserExecutable(bare)) continue;
                    DateTime bLoc = ParseFlowTimestampLocal(bev.TimestampUtcIso, null, bev.TimestampLocal);
                    if (!IsWithinUtcWindow(bLoc.ToUniversalTime(), startUtcFilter, endUtcFilter)) continue;
                    string fk = bare + "|" + (bev.DestinationEndpoint ?? bev.RemoteIp) + "|BLK";
                    if (!seenFlowKey.Add(fk)) continue;
                    browserFlows.Add(new ConnectionRecord
                    {
                        TimestampUtcIso = bev.TimestampUtcIso,
                        DateTimeLocal = bLoc.ToString("yyyy-MM-dd HH:mm:ss"),
                        TimestampLocal = bLoc.ToString("HH:mm:ss"),
                        Direction = bev.Direction,
                        Protocol = bev.Protocol,
                        ServiceLabel = CountryCatalog.FormatServiceName(bev.Protocol, bev.RemotePort),
                        SourceEndpoint = bev.SourceEndpoint,
                        DestinationEndpoint = bev.DestinationEndpoint ?? bev.RemoteIp,
                        RemoteIp = bev.RemoteIp,
                        RemotePort = bev.RemotePort,
                        Domain = bev.Domain,
                        ProcessId = bev.ProcessId,
                        ProcessDisplay = bev.ProcessDisplay,
                        CountryCode = bev.CountryCode,
                        CountryName = bev.CountryName,
                        Verdict = "BLOCKED",
                        Reason = bev.Reason
                    });
                }
            }

            if (snap != null && snap.ActiveConnections != null)
            {
                // Prioritize account-attributed QUIC/HTTPS flows first, then general browser TCP sockets (capped cleanly for readable map density)
                for (int pass = 0; pass < 2 && browserFlows.Count < 10; pass++)
                {
                    for (int i = 0; i < snap.ActiveConnections.Count && browserFlows.Count < 10; i++)
                    {
                        ConnectionRecord c = snap.ActiveConnections[i];
                        if (c == null) continue;
                        bool hasAcctTag = !string.IsNullOrEmpty(c.ProcessDisplay) && c.ProcessDisplay.IndexOf('[') > 0;
                        if ((pass == 0 && !hasAcctTag) || (pass == 1 && hasAcctTag)) continue;
                        string bare = CleanProcessName(c.ProcessDisplay).ToLowerInvariant();
                        if (!IsWebBrowserExecutable(bare)) continue;
                        if (IsLocalOrLoopbackHost(c.RemoteIp)) continue;
                        string fk = (c.ProcessDisplay ?? bare) + "|" + (c.DestinationEndpoint ?? c.RemoteIp) + "|" + (c.Domain ?? "");
                        if (!seenFlowKey.Add(fk)) continue;
                        browserFlows.Add(c);
                    }
                }
            }

            report.NetworkSessionsLogged = browserFlows.Count;
            report.RunCountSummary = string.Format("{0} Browser Engines · {1} Profiles · {2} Accounts · {3} Live/Blocked Flows",
                browserOrder.Count, allProfiles.Count, distinctAccounts.Count, browserFlows.Count);

            HashSet<string> addedEdgesDedup = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < browserFlows.Count; i++)
            {
                ConnectionRecord flow = browserFlows[i];
                string bare = CleanProcessName(flow.ProcessDisplay).ToLowerInvariant();
                string bNodeId;
                if (!browserNodeIds.TryGetValue(bare, out bNodeId)) continue;

                bool isBlk = string.Equals(flow.Verdict, "BLOCKED", StringComparison.OrdinalIgnoreCase);
                string ep = flow.DestinationEndpoint ?? flow.RemoteIp;
                string dom = (!string.IsNullOrEmpty(flow.Domain) && flow.Domain != "—") ? flow.Domain : "";
                DateTime flowLocal = ParseFlowTimestampLocal(flow.TimestampUtcIso, flow.DateTimeLocal, flow.TimestampLocal);

                List<BrowserVisitEntry> scopedVisits = new List<BrowserVisitEntry>();
                for (int v = 0; v < allVisits.Count; v++)
                {
                    if (string.Equals(allVisits[v].BrowserExe, bare, StringComparison.OrdinalIgnoreCase))
                    {
                        scopedVisits.Add(allVisits[v]);
                    }
                }

                BrowserVisitEntry matched = MatchOriginatingVisitWithAccountHint(scopedVisits, flow.ProcessDisplay, flowLocal, dom, true);
                string fromId = bNodeId;
                string edgeLbl = isBlk ? "BlockedConnection" : (flow.State == "QUIC" ? "QUIC/HTTPS (443)" : "NetworkConnection");

                if (matched != null)
                {
                    string vKey = (matched.ProfileUniqueId ?? "") + "|" + matched.Url + "|" + matched.VisitLocal.ToString("yyyyMMddHHmmss");
                    string badge = (isBlk ? "BLOCKED: " : "CONNECTED: ") + (!string.IsNullOrEmpty(dom) ? (dom + " (" + ep + ")") : ep);
                    if (!visitKeyToFlowSummary.ContainsKey(vKey) || isBlk)
                    {
                        visitKeyToFlowSummary[vKey] = badge;
                    }

                    string acctId = EnsureBrowserAccountNode(report, bNodeId, matched, profByUid, allVisits, accountNodeIds);
                    string wKey = acctId + "|" + matched.Host;
                    string wId;
                    if (!websiteNodeIds.TryGetValue(wKey, out wId))
                    {
                        wId = "web_" + websiteNodeIds.Count;
                        websiteNodeIds[wKey] = wId;
                        string acctDisp = !string.IsNullOrEmpty(matched.ResolvedAccountEmail) ? matched.ResolvedAccountEmail : (matched.ShortBadge ?? "Default");
                        report.GraphNodes.Add(new ForensicGraphNode
                        {
                            Id = wId,
                            Kind = "Website",
                            Tier = 3,
                            Pid = 0,
                            Title = "Website: " + matched.Host,
                            Subtitle = !string.IsNullOrEmpty(matched.Title) ? TruncateEnd(matched.Title, 44) : "User Page Navigation",
                            DetailLine1 = "Acct: " + TruncateEnd(acctDisp, 46),
                            DetailLine2 = "URL: " + TruncateEnd(matched.Url, 48),
                            DetailLine3 = "Visited: " + matched.VisitLocal.ToString("yyyy-MM-dd HH:mm:ss"),
                            Callout = "WEBSITE ACCESSED",
                            Tooltip = matched.Url,
                            TargetDomain = matched.Host,
                            CountryCode = flow.CountryCode ?? "",
                            CountryName = flow.CountryName ?? ""
                        });
                        report.GraphEdges.Add(new ForensicGraphEdge
                        {
                            FromId = acctId,
                            ToId = wId,
                            Label = "AccountVisited",
                            IsDashed = false
                        });
                    }
                    fromId = wId;
                }

                string dedupNetKey = isBlk
                    ? ("BLK_EP|" + dom + "|" + ep)
                    : ("NET_EP|" + (!string.IsNullOrEmpty(dom) ? dom : ep) + "|" + ep);
                string nid;
                if (!websiteNodeIds.TryGetValue(dedupNetKey, out nid))
                {
                    nid = "allnet_" + i;
                    websiteNodeIds[dedupNetKey] = nid;
                    string head = !string.IsNullOrEmpty(dom) ? string.Format("{0} ({1})", dom, ep) : ep;
                    string netFull = string.Format(
                        "Verdict:              {0}\n" +
                        "Browser / Account:    {1}\n" +
                        "Destination Endpoint: {2}\n" +
                        "Protocol & Service:   {3} ({4})\n" +
                        "Country & Region:     {5} ({6})\n" +
                        "Policy Reason:        {7}",
                        flow.Verdict,
                        flow.ProcessDisplay ?? bare,
                        head,
                        flow.Protocol,
                        flow.ServiceLabel ?? "HTTPS",
                        flow.CountryCode ?? "—",
                        flow.CountryName ?? "—",
                        flow.Reason ?? "—");

                    report.GraphNodes.Add(new ForensicGraphNode
                    {
                        Id = nid,
                        Kind = isBlk ? "NetBlocked" : "NetAllowed",
                        Tier = 5,
                        Pid = 0,
                        Title = (isBlk ? "BLOCKED: " : "Endpoint: ") + head,
                        Subtitle = string.Format("{0} · {1}", flow.CountryCode ?? "NET", flow.Reason ?? flow.ServiceLabel ?? flow.Protocol),
                        DetailLine1 = "Actor: " + TruncateEnd(flow.ProcessDisplay ?? bare, 48),
                        DetailLine2 = string.Format("Flow: {0} {1} -> {2} @ {3}", flow.Direction, flow.Protocol, ep, flowLocal.ToString("HH:mm:ss")),
                        Callout = isBlk ? "BLOCKED DESTINATION" : (flow.State == "QUIC" ? "QUIC / HTTP3 CONNECTION" : "NETWORK CONNECTION"),
                        Tooltip = netFull,
                        FullDetailsText = netFull,
                        TargetDomain = SecurityPolicyConfig.IsCleanTrackableDomain(dom) ? dom : "",
                        TargetIp = flow.RemoteIp ?? "",
                        CountryCode = flow.CountryCode ?? "",
                        CountryName = flow.CountryName ?? ""
                    });
                }

                if (addedEdgesDedup.Add(fromId + "->" + nid))
                {
                    report.GraphEdges.Add(new ForensicGraphEdge
                    {
                        FromId = fromId,
                        ToId = nid,
                        Label = edgeLbl,
                        IsBlocked = isBlk,
                        IsDashed = isBlk
                    });
                }
            }

            // Populate unified BrowserUrlHistory table across all browsers & accounts
            for (int i = 0; i < allVisits.Count && report.BrowserUrlHistory.Count < 160; i++)
            {
                BrowserVisitEntry v = allVisits[i];
                string vKey = (v.ProfileUniqueId ?? "") + "|" + v.Url + "|" + v.VisitLocal.ToString("yyyyMMddHHmmss");
                string corr;
                bool hasCorr = visitKeyToFlowSummary.TryGetValue(vKey, out corr);
                bool isBlk = hasCorr && corr.StartsWith("BLOCKED", StringComparison.OrdinalIgnoreCase);

                string root = GetRegisteredDomainRoot(v.Host);
                SiteAdFrameForensics sf = null;
                if (!string.IsNullOrEmpty(root) && !IsLocalOrLoopbackHost(v.Host) && (hasCorr || adCacheByRoot.Count < 8))
                {
                    string ck = (v.ProfileDir ?? "") + "|" + root;
                    if (!adCacheByRoot.TryGetValue(ck, out sf))
                    {
                        sf = TryInspectChromiumAdAndFrameCache(v.ProfileDir, root);
                        adCacheByRoot[ck] = sf;
                    }
                }

                report.BrowserUrlHistory.Add(new ForensicBrowserUrlEntry
                {
                    VisitTimeLocal = v.VisitLocal.ToString("yyyy-MM-dd HH:mm:ss"),
                    StatusBadge = isBlk ? "INITIATED BLOCK" : (hasCorr ? "ACTIVE FLOW" : "URL VISITED"),
                    AccountProfileDisplay = v.TableAccountDisplay ?? v.ShortBadge ?? "Default",
                    BrowserName = v.BrowserDisplayName ?? v.BrowserExe,
                    ProfileKey = v.ProfileFolderKey ?? "Default",
                    AccountEmail = v.ResolvedAccountEmail ?? "",
                    Url = v.Url,
                    Host = v.Host,
                    PageTitle = !string.IsNullOrEmpty(v.Title) ? v.Title : v.Host,
                    AdAndIdSummary = (sf != null && sf.HasAdActivity) ? ("YES (Ad/RTB) · " + sf.FormatAdIdLine()) : "—",
                    PageFrameSummary = (sf != null && sf.HasAdActivity) ? sf.FormatFrameLine() : "Top-Level Document",
                    CorrelatedEndpoint = hasCorr ? corr : "—"
                });
            }

            if (allVisits.Count > 0)
            {
                BrowserVisitEntry top = allVisits[0];
                report.WebsiteVisitedSummary = string.Format("[{0}] {1}", top.TableAccountDisplay ?? "Browser", top.Url);
                report.WebTriggerSummary = string.Format("{0} profiles & {1} accounts mapped across {2} browsers",
                    allProfiles.Count, distinctAccounts.Count, browserOrder.Count);
            }
            report.ServiceDescription = string.Format(
                "Unified Multi-Browser & Multi-Account Map: {0} browsers, {1} profiles, {2} signed-in accounts, {3} URLs, {4} correlated flows.",
                browserOrder.Count, allProfiles.Count, distinctAccounts.Count, report.BrowserUrlHistory.Count, browserFlows.Count);

            return report;
        }

        private static bool TryOpenSqliteReadOnlyFast(string dbPath, out IntPtr db, out string tempCopyToDelete)
        {
            db = IntPtr.Zero;
            tempCopyToDelete = null;
            if (string.IsNullOrEmpty(dbPath) || !File.Exists(dbPath)) return false;

            // Fast path: read directly from OS page cache via SQLite immutable=1 URI without copying 100+ MB History DBs to %TEMP%
            try
            {
                string escaped = dbPath.Replace('\\', '/')
                    .Replace("%", "%25")
                    .Replace("?", "%3f")
                    .Replace("#", "%23");
                string uri = "file:///" + escaped + "?immutable=1";
                byte[] uriUtf8 = Encoding.UTF8.GetBytes(uri + "\0");
                IntPtr candidate = IntPtr.Zero;
                if (sqlite3_open_v2(uriUtf8, out candidate, SQLITE_OPEN_READONLY | SQLITE_OPEN_URI, IntPtr.Zero) == 0 &&
                    candidate != IntPtr.Zero)
                {
                    IntPtr probeStmt = IntPtr.Zero;
                    IntPtr probeTail;
                    byte[] probeSql = Encoding.UTF8.GetBytes("SELECT 1 FROM sqlite_master LIMIT 1;\0");
                    bool ok = sqlite3_prepare_v2(candidate, probeSql, probeSql.Length - 1, out probeStmt, out probeTail) == 0 &&
                              probeStmt != IntPtr.Zero;
                    if (probeStmt != IntPtr.Zero)
                    {
                        try { sqlite3_step(probeStmt); } catch { }
                        sqlite3_finalize(probeStmt);
                    }
                    if (ok)
                    {
                        db = candidate;
                        return true;
                    }
                    sqlite3_close(candidate);
                }
            }
            catch { }

            // Fallback path: shared snapshot copy to %TEMP%
            string tempCopy = Path.Combine(Path.GetTempPath(), "wspc_hist_" + Guid.NewGuid().ToString("N") + ".sqlite");
            try
            {
                using (FileStream src = new FileStream(dbPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                using (FileStream dst = new FileStream(tempCopy, FileMode.Create, FileAccess.Write, FileShare.None))
                {
                    src.CopyTo(dst);
                }
                byte[] pathUtf8 = Encoding.UTF8.GetBytes(tempCopy + "\0");
                if (sqlite3_open_v2(pathUtf8, out db, SQLITE_OPEN_READONLY, IntPtr.Zero) == 0 && db != IntPtr.Zero)
                {
                    tempCopyToDelete = tempCopy;
                    return true;
                }
            }
            catch { }

            try { if (File.Exists(tempCopy)) File.Delete(tempCopy); } catch { }
            db = IntPtr.Zero;
            return false;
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

        private static ChromiumProfileAdCacheIndex GetOrBuildChromiumProfileAdCacheIndex(string cacheDir)
        {
            StringBuilder sig = new StringBuilder(96);
            for (int d = 1; d <= 3; d++)
            {
                string bf = Path.Combine(cacheDir, "data_" + d);
                try
                {
                    if (File.Exists(bf))
                    {
                        FileInfo fi = new FileInfo(bf);
                        sig.Append(d).Append(':').Append(fi.Length).Append(':').Append(fi.LastWriteTimeUtc.Ticks).Append(';');
                    }
                }
                catch { }
            }
            string stamp = sig.ToString();
            DateTime nowUtc = DateTime.UtcNow;

            lock (_forensicCacheLock)
            {
                ChromiumProfileAdCacheIndex cached;
                if (_chromiumAdCacheByProfile.TryGetValue(cacheDir, out cached) && cached != null)
                {
                    if (string.Equals(cached.StampSignature, stamp, StringComparison.Ordinal) ||
                        (nowUtc - cached.BuiltUtc).TotalSeconds < 20.0)
                    {
                        return cached;
                    }
                }
            }

            ChromiumProfileAdCacheIndex idx = new ChromiumProfileAdCacheIndex
            {
                StampSignature = stamp,
                BuiltUtc = nowUtc
            };

            for (int d = 1; d <= 3; d++)
            {
                string blockFile = Path.Combine(cacheDir, "data_" + d);
                if (!File.Exists(blockFile)) continue;

                try
                {
                    byte[] raw;
                    int len;
                    using (FileStream fs = new FileStream(blockFile, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                    {
                        int maxRead = (int)Math.Min(fs.Length, 16 * 1024 * 1024);
                        raw = new byte[maxRead];
                        len = fs.Read(raw, 0, maxRead);
                    }

                    int limit = len - 16;
                    for (int i = 0; i <= limit; i++)
                    {
                        if (raw[i] != (byte)'_') continue;
                        byte b1 = raw[i + 1];
                        if (b1 != (byte)'d' && b1 != (byte)'D') continue;
                        byte b2 = raw[i + 2];
                        if (b2 != (byte)'k' && b2 != (byte)'K') continue;
                        if (raw[i + 3] != (byte)'_') continue;

                        int start = i + 4;
                        int maxEnd = Math.Min(len, i + 764);
                        int end = start;
                        while (end < maxEnd)
                        {
                            byte ch = raw[end];
                            if (ch < 32 || ch > 126) break;
                            end++;
                        }
                        int segLen = end - start;
                        if (segLen < 14)
                        {
                            i = end;
                            continue;
                        }

                        string afterDk = Encoding.ASCII.GetString(raw, start, segLen);
                        i = end;

                        bool isSub;
                        string tail;
                        if (afterDk.StartsWith("s_https://", StringComparison.OrdinalIgnoreCase))
                        {
                            isSub = true;
                            tail = afterDk.Substring(10);
                        }
                        else if (afterDk.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
                        {
                            isSub = false;
                            tail = afterDk.Substring(8);
                        }
                        else if (afterDk.StartsWith("s_http://", StringComparison.OrdinalIgnoreCase))
                        {
                            isSub = true;
                            tail = afterDk.Substring(9);
                        }
                        else if (afterDk.StartsWith("http://", StringComparison.OrdinalIgnoreCase))
                        {
                            isSub = false;
                            tail = afterDk.Substring(7);
                        }
                        else
                        {
                            continue;
                        }

                        int firstSp = tail.IndexOf(' ');
                        if (firstSp <= 0 || firstSp + 1 >= tail.Length) continue;
                        string topHost = tail.Substring(0, firstSp).Trim();
                        int slashIdx = topHost.IndexOf('/');
                        if (slashIdx > 0) topHost = topHost.Substring(0, slashIdx);
                        int colonIdx = topHost.IndexOf(':');
                        if (colonIdx > 0) topHost = topHost.Substring(0, colonIdx);

                        string rootKey = GetRegisteredDomainRoot(topHost);
                        if (string.IsNullOrEmpty(rootKey)) continue;

                        string rest = tail.Substring(firstSp + 1);
                        List<CachedDkEntry> list;
                        if (!idx.EntriesBySiteRoot.TryGetValue(rootKey, out list))
                        {
                            list = new List<CachedDkEntry>();
                            idx.EntriesBySiteRoot[rootKey] = list;
                        }
                        if (list.Count < 240)
                        {
                            list.Add(new CachedDkEntry { IsSubframe = isSub, Rest = rest });
                        }
                    }
                }
                catch { }
            }

            lock (_forensicCacheLock)
            {
                if (_chromiumAdCacheByProfile.Count >= 8 && !_chromiumAdCacheByProfile.ContainsKey(cacheDir))
                {
                    _chromiumAdCacheByProfile.Clear();
                }
                _chromiumAdCacheByProfile[cacheDir] = idx;
            }
            return idx;
        }

        private static SiteAdFrameForensics TryInspectChromiumAdAndFrameCache(string profileDir, string siteRoot)
        {
            SiteAdFrameForensics res = new SiteAdFrameForensics();
            if (string.IsNullOrEmpty(profileDir) || string.IsNullOrEmpty(siteRoot)) return res;

            string cacheDir = Path.Combine(profileDir, @"Cache\Cache_Data");
            if (!Directory.Exists(cacheDir)) return res;

            ChromiumProfileAdCacheIndex idx = GetOrBuildChromiumProfileAdCacheIndex(cacheDir);
            List<CachedDkEntry> entries;
            if (idx == null || !idx.EntriesBySiteRoot.TryGetValue(siteRoot, out entries) || entries == null || entries.Count == 0)
            {
                return res;
            }

            HashSet<string> seenIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            HashSet<string> seenDomFrames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            HashSet<string> seenSubframes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            for (int i = 0; i < entries.Count; i++)
            {
                CachedDkEntry entry = entries[i];
                if (entry != null && !string.IsNullOrEmpty(entry.Rest))
                {
                    ProcessSingleDoubleKeyEntryRest(entry.Rest, entry.IsSubframe, res, seenIds, seenDomFrames, seenSubframes);
                }
            }

            return res;
        }

        private static void ProcessSingleDoubleKeyEntryRest(
            string rest,
            bool isSubframeKey,
            SiteAdFrameForensics res,
            HashSet<string> seenIds,
            HashSet<string> seenDomFrames,
            HashSet<string> seenSubframes)
        {
            {
                int spaceIdx = rest.IndexOf(' ');
                if (spaceIdx <= 0 || spaceIdx + 1 >= rest.Length) return;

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

                if (!looksLikeAd) return;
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

        private static string BuildPidCreationCacheKey(int pid, long creationFt)
        {
            return pid.ToString(CultureInfo.InvariantCulture) + "|" + creationFt.ToString(CultureInfo.InvariantCulture);
        }

        private static string TryQueryProcessCommandLineFast(int pid, Dictionary<int, SnapProc> procMap)
        {
            if (pid <= 4) return "";
            long ft = 0;
            SnapProc sp;
            if (procMap != null && procMap.TryGetValue(pid, out sp))
            {
                ft = EnsureSnapProcCreationTime(sp);
            }
            else
            {
                ft = TryGetProcessCreateFileTime(pid);
            }

            string cacheKey = ft > 0 ? BuildPidCreationCacheKey(pid, ft) : "";
            if (!string.IsNullOrEmpty(cacheKey))
            {
                lock (_forensicCacheLock)
                {
                    string hit;
                    if (_cmdLineByPidStampCache.TryGetValue(cacheKey, out hit))
                    {
                        return hit ?? "";
                    }
                }
            }

            string resolved = TryQueryWmiCommandLine(pid);
            if (!string.IsNullOrEmpty(cacheKey))
            {
                lock (_forensicCacheLock)
                {
                    if (_cmdLineByPidStampCache.Count >= 512) _cmdLineByPidStampCache.Clear();
                    _cmdLineByPidStampCache[cacheKey] = resolved ?? "";
                }
            }
            return resolved;
        }

        private static Dictionary<int, string> QueryProcessCommandLinesCachedBatch(IList<int> pids, Dictionary<int, SnapProc> procMap)
        {
            Dictionary<int, string> result = new Dictionary<int, string>();
            if (pids == null || pids.Count == 0) return result;

            List<int> missing = new List<int>();
            Dictionary<int, string> keyByPid = new Dictionary<int, string>();
            lock (_forensicCacheLock)
            {
                for (int i = 0; i < pids.Count; i++)
                {
                    int pid = pids[i];
                    if (pid <= 4 || result.ContainsKey(pid)) continue;
                    long ft = 0;
                    SnapProc sp;
                    if (procMap != null && procMap.TryGetValue(pid, out sp)) ft = EnsureSnapProcCreationTime(sp);
                    else ft = TryGetProcessCreateFileTime(pid);

                    string ck = ft > 0 ? BuildPidCreationCacheKey(pid, ft) : "";
                    if (!string.IsNullOrEmpty(ck)) keyByPid[pid] = ck;

                    string cached;
                    if (!string.IsNullOrEmpty(ck) && _cmdLineByPidStampCache.TryGetValue(ck, out cached))
                    {
                        result[pid] = cached ?? "";
                    }
                    else
                    {
                        missing.Add(pid);
                    }
                }
            }

            if (missing.Count == 0) return result;

            try
            {
                StringBuilder where = new StringBuilder();
                for (int i = 0; i < missing.Count; i++)
                {
                    if (i > 0) where.Append(" OR ");
                    where.Append("ProcessId = ").Append(missing[i].ToString(CultureInfo.InvariantCulture));
                }
                using (ManagementObjectSearcher s = new ManagementObjectSearcher("SELECT ProcessId, CommandLine FROM Win32_Process WHERE " + where.ToString()))
                using (ManagementObjectCollection cols = s.Get())
                {
                    foreach (ManagementObject mo in cols)
                    {
                        using (mo)
                        {
                            int foundPid = 0;
                            if (mo["ProcessId"] != null) int.TryParse(mo["ProcessId"].ToString(), out foundPid);
                            if (foundPid > 0)
                            {
                                string cmd = mo["CommandLine"] != null ? mo["CommandLine"].ToString().Trim() : "";
                                result[foundPid] = cmd;
                            }
                        }
                    }
                }
            }
            catch { }

            lock (_forensicCacheLock)
            {
                if (_cmdLineByPidStampCache.Count >= 512) _cmdLineByPidStampCache.Clear();
                for (int i = 0; i < missing.Count; i++)
                {
                    int pid = missing[i];
                    string val;
                    if (!result.TryGetValue(pid, out val))
                    {
                        val = "";
                        result[pid] = "";
                    }
                    string ck;
                    if (keyByPid.TryGetValue(pid, out ck) && !string.IsNullOrEmpty(ck))
                    {
                        _cmdLineByPidStampCache[ck] = val;
                    }
                }
            }
            return result;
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
            long createFt = pid > 4 ? TryGetProcessCreateFileTime(pid) : 0;
            string cmdCacheKey = createFt > 0 ? BuildPidCreationCacheKey(pid, createFt) : "";
            if (!string.IsNullOrEmpty(cmdCacheKey) &&
                !string.IsNullOrEmpty(report.ProcessName) &&
                !report.ProcessName.StartsWith("PID-", StringComparison.Ordinal) &&
                !string.IsNullOrEmpty(report.ExecutablePath) &&
                report.ParentProcessId > 0 &&
                liveStartLocal.HasValue)
            {
                lock (_forensicCacheLock)
                {
                    string cachedCmd;
                    if (_cmdLineByPidStampCache.TryGetValue(cmdCacheKey, out cachedCmd) && !string.IsNullOrEmpty(cachedCmd))
                    {
                        report.CommandLine = cachedCmd;
                        return;
                    }
                }
            }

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
                            {
                                report.CommandLine = cmdObj.ToString().Trim();
                                if (!string.IsNullOrEmpty(cmdCacheKey))
                                {
                                    lock (_forensicCacheLock)
                                    {
                                        if (_cmdLineByPidStampCache.Count >= 512) _cmdLineByPidStampCache.Clear();
                                        _cmdLineByPidStampCache[cmdCacheKey] = report.CommandLine;
                                    }
                                }
                            }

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
                string queriedPath = ProcessInspector.SafeQueryFullProcessImagePath(h);
                if (!string.IsNullOrEmpty(queriedPath))
                    return queriedPath;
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
            string stampKey = null;
            try
            {
                FileInfo fi = new FileInfo(exePath);
                stampKey = exePath.ToLowerInvariant() + "|" + fi.Length + "|" + fi.LastWriteTimeUtc.Ticks + "|" + fi.CreationTimeUtc.Ticks;
                lock (_forensicCacheLock)
                {
                    BinaryMetaCacheEntry hit;
                    if (_binaryMetaCache.TryGetValue(exePath, out hit) && hit != null &&
                        string.Equals(hit.StampKey, stampKey, StringComparison.Ordinal))
                    {
                        report.FileVersion = hit.FileVersion;
                        report.Sha256Hash = hit.Sha256Hash;
                        report.SignatureSummary = hit.SignatureSummary;
                        return;
                    }
                }
            }
            catch { }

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

            if (!string.IsNullOrEmpty(stampKey))
            {
                lock (_forensicCacheLock)
                {
                    if (_binaryMetaCache.Count >= 64 && !_binaryMetaCache.ContainsKey(exePath))
                    {
                        _binaryMetaCache.Clear();
                    }
                    _binaryMetaCache[exePath] = new BinaryMetaCacheEntry
                    {
                        StampKey = stampKey,
                        FileVersion = report.FileVersion,
                        Sha256Hash = report.Sha256Hash,
                        SignatureSummary = report.SignatureSummary
                    };
                }
            }
        }

        private static List<NativeScmServiceEntry> GetOrEnumerateNativeScmServices()
        {
            lock (_forensicCacheLock)
            {
                if (_cachedScmServices != null && (DateTime.UtcNow - _cachedScmServicesUtc).TotalSeconds < 5.0)
                {
                    return _cachedScmServices;
                }
            }

            IntPtr hScm = OpenSCManagerW(null, null, SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE);
            if (hScm == IntPtr.Zero) return null;

            IntPtr buf = IntPtr.Zero;
            try
            {
                uint bytesNeeded = 0;
                uint returned = 0;
                uint resume = 0;
                EnumServicesStatusExW(
                    hScm,
                    SC_ENUM_PROCESS_INFO,
                    SERVICE_WIN32,
                    SERVICE_STATE_ALL,
                    IntPtr.Zero,
                    0,
                    out bytesNeeded,
                    out returned,
                    ref resume,
                    null);

                if (bytesNeeded == 0 || bytesNeeded > 4 * 1024 * 1024)
                {
                    return null;
                }

                uint allocBytes = bytesNeeded + 4096;
                buf = Marshal.AllocHGlobal((int)allocBytes);
                resume = 0;
                if (!EnumServicesStatusExW(
                    hScm,
                    SC_ENUM_PROCESS_INFO,
                    SERVICE_WIN32,
                    SERVICE_STATE_ALL,
                    buf,
                    allocBytes,
                    out bytesNeeded,
                    out returned,
                    ref resume,
                    null))
                {
                    return null;
                }

                int elemSize = Marshal.SizeOf(typeof(ENUM_SERVICE_STATUS_PROCESSW));
                List<NativeScmServiceEntry> list = new List<NativeScmServiceEntry>((int)returned);
                for (uint i = 0; i < returned; i++)
                {
                    IntPtr itemPtr = new IntPtr(buf.ToInt64() + (long)i * elemSize);
                    ENUM_SERVICE_STATUS_PROCESSW row = (ENUM_SERVICE_STATUS_PROCESSW)Marshal.PtrToStructure(itemPtr, typeof(ENUM_SERVICE_STATUS_PROCESSW));
                    string sName = row.lpServiceName != IntPtr.Zero ? (Marshal.PtrToStringUni(row.lpServiceName) ?? "") : "";
                    if (string.IsNullOrEmpty(sName)) continue;
                    string dName = row.lpDisplayName != IntPtr.Zero ? (Marshal.PtrToStringUni(row.lpDisplayName) ?? sName) : sName;

                    string stateTxt;
                    switch (row.ServiceStatusProcess.dwCurrentState)
                    {
                        case 4: stateTxt = "Running"; break;
                        case 1: stateTxt = "Stopped"; break;
                        case 2: stateTxt = "Start Pending"; break;
                        case 3: stateTxt = "Stop Pending"; break;
                        case 7: stateTxt = "Paused"; break;
                        default: stateTxt = "Unknown"; break;
                    }

                    list.Add(new NativeScmServiceEntry
                    {
                        ServiceName = sName,
                        DisplayName = dName,
                        StateText = stateTxt,
                        ProcessId = (int)row.ServiceStatusProcess.dwProcessId
                    });
                }

                lock (_forensicCacheLock)
                {
                    _cachedScmServices = list;
                    _cachedScmServicesUtc = DateTime.UtcNow;
                }
                return list;
            }
            catch
            {
                return null;
            }
            finally
            {
                if (buf != IntPtr.Zero) Marshal.FreeHGlobal(buf);
                CloseServiceHandle(hScm);
            }
        }

        private static void PopulateScmRegistryDetailsForService(NativeScmServiceEntry entry)
        {
            if (entry == null || string.IsNullOrEmpty(entry.ServiceName)) return;
            if (entry.StartModeText != null) return;

            entry.StartModeText = "";
            entry.StartAccount = "";
            entry.ImagePath = "";
            entry.Description = "";

            try
            {
                using (RegistryKey sk = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + entry.ServiceName, false))
                {
                    if (sk == null) return;

                    object startObj = sk.GetValue("Start");
                    if (startObj != null)
                    {
                        int st;
                        if (int.TryParse(startObj.ToString(), out st))
                        {
                            switch (st)
                            {
                                case 0: entry.StartModeText = "Boot"; break;
                                case 1: entry.StartModeText = "System"; break;
                                case 2: entry.StartModeText = "Auto"; break;
                                case 3: entry.StartModeText = "Manual"; break;
                                case 4: entry.StartModeText = "Disabled"; break;
                            }
                        }
                    }

                    object acctObj = sk.GetValue("ObjectName");
                    if (acctObj != null) entry.StartAccount = acctObj.ToString().Trim();

                    object imgObj = sk.GetValue("ImagePath");
                    if (imgObj != null) entry.ImagePath = imgObj.ToString().Trim();

                    object descObj = sk.GetValue("Description");
                    if (descObj != null)
                    {
                        string rawDesc = descObj.ToString().Trim();
                        if (rawDesc.StartsWith("@", StringComparison.Ordinal))
                        {
                            StringBuilder sb = new StringBuilder(1024);
                            if (SHLoadIndirectString(rawDesc, sb, (uint)sb.Capacity, IntPtr.Zero) == 0 && sb.Length > 0)
                            {
                                entry.Description = sb.ToString().Trim();
                            }
                        }
                        else
                        {
                            entry.Description = rawDesc;
                        }
                    }
                }
            }
            catch { }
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

            // Fast Path (< 2 ms): Native Win32 SCM EnumServicesStatusExW + read-only Registry + SHLoadIndirectString
            List<NativeScmServiceEntry> nativeServices = GetOrEnumerateNativeScmServices();
            if (nativeServices != null && nativeServices.Count > 0)
            {
                bool checkByImageLeaf = (!isGenericHost && !IsWebBrowserExecutable(exeFileName) && pid <= 0 && !string.IsNullOrEmpty(exeFileName));
                for (int i = 0; i < nativeServices.Count; i++)
                {
                    NativeScmServiceEntry entry = nativeServices[i];
                    bool matched = (pid > 0 && entry.ProcessId == pid);
                    if (!matched && matchedServiceNames != null)
                    {
                        for (int hs = 0; hs < matchedServiceNames.Count; hs++)
                        {
                            if (string.Equals(matchedServiceNames[hs], entry.ServiceName, StringComparison.OrdinalIgnoreCase))
                            {
                                matched = true;
                                break;
                            }
                        }
                    }
                    if (!matched && checkByImageLeaf)
                    {
                        PopulateScmRegistryDetailsForService(entry);
                        if (!string.IsNullOrEmpty(entry.ImagePath))
                        {
                            string svcLeaf = ExtractExecutableLeafFromCommand(entry.ImagePath);
                            if (!string.IsNullOrEmpty(svcLeaf) && string.Equals(svcLeaf, exeFileName, StringComparison.OrdinalIgnoreCase))
                            {
                                matched = true;
                            }
                        }
                    }

                    if (!matched) continue;

                    PopulateScmRegistryDetailsForService(entry);
                    if (!string.IsNullOrEmpty(entry.ServiceName) && !matchedServiceNames.Contains(entry.ServiceName))
                    {
                        matchedServiceNames.Add(entry.ServiceName);
                    }

                    svcHeaders.Add(string.Format("{0} ({1}) [{2}{3}{4}]",
                        entry.ServiceName,
                        !string.IsNullOrEmpty(entry.DisplayName) ? entry.DisplayName : entry.ServiceName,
                        entry.StateText ?? "Unknown",
                        !string.IsNullOrEmpty(entry.StartModeText) ? (" · " + entry.StartModeText) : "",
                        !string.IsNullOrEmpty(entry.StartAccount) ? (" · " + entry.StartAccount) : ""));

                    if (!string.IsNullOrEmpty(entry.Description))
                    {
                        svcDescs.Add(matchedServiceNames.Count > 1 ? (entry.ServiceName + ": " + entry.Description) : entry.Description);
                    }
                }

                if (svcHeaders.Count > 0)
                {
                    report.AssociatedService = string.Join(" ; ", svcHeaders.ToArray());
                    report.ServiceDescription = svcDescs.Count > 0
                        ? string.Join("\n", svcDescs.ToArray())
                        : "Service registered in SCM without a description text.";
                }
                return;
            }

            // Fallback Path: WMI Win32_Service (only if native OpenSCManagerW was unavailable)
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
                            string sNameProbe = mo["Name"] != null ? mo["Name"].ToString() : "";
                            if (!matched && !string.IsNullOrEmpty(sNameProbe) && matchedServiceNames != null)
                            {
                                for (int hs = 0; hs < matchedServiceNames.Count; hs++)
                                {
                                    if (string.Equals(matchedServiceNames[hs], sNameProbe, StringComparison.OrdinalIgnoreCase))
                                    {
                                        matched = true;
                                        break;
                                    }
                                }
                            }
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
            out DateTime? uninstallKeyWriteLocal,
            out DateTime? serviceKeyWriteLocal,
            out string primaryServiceName)
        {
            uninstallProductName = null;
            uninstallDateRaw = null;
            uninstallKeyWriteLocal = null;
            serviceKeyWriteLocal = null;
            primaryServiceName = null;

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
                            DateTime? svcKw = TryGetRegKeyLastWriteLocal(rk);
                            if (!serviceKeyWriteLocal.HasValue && svcKw.HasValue)
                            {
                                serviceKeyWriteLocal = svcKw;
                                primaryServiceName = svc;
                            }
                            string mod = svcKw.HasValue ? svcKw.Value.ToString("yyyy-MM-dd HH:mm:ss") : "—";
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

            // D. Uninstall Registry Keys (Application Install Provenance — cached for 60s per executable to avoid walking 500+ subkeys per click)
            string uninstCacheKey = (normExePath ?? "") + "|" + (exeFileName ?? "");
            UninstallProvenanceCacheEntry cachedUninst = null;
            lock (_forensicCacheLock)
            {
                UninstallProvenanceCacheEntry cu;
                if (_uninstallProvenanceCache.TryGetValue(uninstCacheKey, out cu) && cu != null &&
                    (DateTime.UtcNow - cu.CachedUtc).TotalSeconds < 60.0)
                {
                    cachedUninst = cu;
                }
            }

            if (cachedUninst != null)
            {
                uninstallProductName = cachedUninst.ProductName;
                uninstallDateRaw = cachedUninst.InstallDateRaw;
                uninstallKeyWriteLocal = cachedUninst.KeyWriteLocal;
                if (cachedUninst.MatchedEntries != null)
                {
                    for (int m = 0; m < cachedUninst.MatchedEntries.Count; m++)
                    {
                        report.RegistryEntries.Add(cachedUninst.MatchedEntries[m]);
                    }
                }
            }
            else
            {
                List<ForensicRegistryEntry> uninstMatches = new List<ForensicRegistryEntry>();
                string[] uninstRoots = new string[]
                {
                    @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                    @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"
                };
                for (int r = 0; r < uninstRoots.Length; r++)
                {
                    ScanUninstallHive(Registry.LocalMachine, "HKLM", uninstRoots[r], exeFileName, normExePath, exeDir, uninstMatches, ref uninstallProductName, ref uninstallDateRaw, ref uninstallKeyWriteLocal);
                }
                ScanUninstallHive(Registry.CurrentUser, "HKCU", @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", exeFileName, normExePath, exeDir, uninstMatches, ref uninstallProductName, ref uninstallDateRaw, ref uninstallKeyWriteLocal);

                for (int m = 0; m < uninstMatches.Count; m++)
                {
                    report.RegistryEntries.Add(uninstMatches[m]);
                }

                lock (_forensicCacheLock)
                {
                    if (_uninstallProvenanceCache.Count >= 64 && !_uninstallProvenanceCache.ContainsKey(uninstCacheKey))
                    {
                        _uninstallProvenanceCache.Clear();
                    }
                    _uninstallProvenanceCache[uninstCacheKey] = new UninstallProvenanceCacheEntry
                    {
                        CachedUtc = DateTime.UtcNow,
                        ProductName = uninstallProductName,
                        InstallDateRaw = uninstallDateRaw,
                        KeyWriteLocal = uninstallKeyWriteLocal,
                        MatchedEntries = uninstMatches
                    };
                }
            }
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

        private static List<ConnectionRecord> QueryMatchingHistoryFlowsOnce(
            ConnectionTrackerEngine engine,
            EventLogStore directLogStore,
            TelemetrySnapshot liveSnapshot,
            string needle,
            int maxResults,
            int targetPidOptional = 0)
        {
            try
            {
                LogSearchCriteria crit = new LogSearchCriteria
                {
                    ProcessOrQuery = needle,
                    VerdictFilter = "ALL",
                    MaxResults = maxResults,
                    FastRawLineMustContainToken = needle,
                    FastRawLineAltProcessId = targetPidOptional > 0 ? targetPidOptional : 0
                };
                if (engine != null)
                {
                    return engine.SearchConnections(crit);
                }
                if (directLogStore != null)
                {
                    IList<ConnectionRecord> liveConns = liveSnapshot != null ? liveSnapshot.ActiveConnections : null;
                    SecurityPolicyConfig pol = liveSnapshot != null ? liveSnapshot.Policy : null;
                    return directLogStore.SearchConnectionHistory(liveConns, pol, crit);
                }
                if (liveSnapshot != null && liveSnapshot.ActiveConnections != null)
                {
                    return new List<ConnectionRecord>(liveSnapshot.ActiveConnections);
                }
            }
            catch { }
            return null;
        }

        private static void CountBamAndNetwork(
            ProcessForensicReport report,
            string exeFileName,
            int pid,
            List<string> matchedServiceNames,
            bool isBrowser,
            List<ConnectionRecord> preloadedHistoryFlows,
            ref DateTime latestRun)
        {
            if (!IsSharedHostExecutable(exeFileName) || matchedServiceNames == null || matchedServiceNames.Count == 0)
            {
                CollectBamHistory(exeFileName, report.ExecutionHistory, ref latestRun);
            }
            CountNetworkSessions(report, preloadedHistoryFlows, exeFileName, pid, matchedServiceNames, isBrowser);
        }

        private static void CountNetworkSessions(
            ProcessForensicReport report,
            List<ConnectionRecord> history,
            string exeFileName,
            int pid,
            List<string> matchedServiceNames,
            bool isBrowser)
        {
            if (history == null) return;
            int netMatches = 0;
            int addedSamples = 0;

            try
            {
                for (int i = 0; i < history.Count; i++)
                {
                    ConnectionRecord c = history[i];
                    if (c == null) continue;
                    bool hit = DoesFlowMatchTargetProcess(c.ProcessId, c.ProcessDisplay, exeFileName, pid, matchedServiceNames, isBrowser);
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
            DateTime? serviceKeyWriteLocal,
            string primaryServiceName,
            List<string> matchedServiceNames)
        {
            DateTime? ntfsCreatedLocal = null;

            // 1. Check NTFS File Creation + File Owner first as baseline
            if (!string.IsNullOrEmpty(existingExePath) && File.Exists(existingExePath))
            {
                PopulateNtfsInstallFallback(report, existingExePath);
                try { ntfsCreatedLocal = new FileInfo(existingExePath).CreationTime; } catch { }
            }

            // 2. Check Windows Service Registry Key LastWriteTime (authoritative against user-mode SetFileTime binary timestomping!)
            if (serviceKeyWriteLocal.HasValue)
            {
                report.InstallDate = serviceKeyWriteLocal.Value.ToString("yyyy-MM-dd");
                report.InstallTime = serviceKeyWriteLocal.Value.ToString("HH:mm:ss") + " Local";
                report.InstallSourceNote = "Registry Service Key (" + (primaryServiceName ?? exeFileName) + ")";
            }

            // 3. Check Uninstall Registry timestamp/date if available
            if (uninstallKeyWriteLocal.HasValue)
            {
                report.InstallDate = uninstallKeyWriteLocal.Value.ToString("yyyy-MM-dd");
                report.InstallTime = uninstallKeyWriteLocal.Value.ToString("HH:mm:ss") + " Local";
                report.InstallSourceNote = "Registry Uninstall Key (" + (uninstallProductName ?? exeFileName) + ")";
            }
            else if (!serviceKeyWriteLocal.HasValue && !string.IsNullOrEmpty(uninstallDateRaw) && uninstallDateRaw.Length == 8)
            {
                DateTime parsedDate;
                if (DateTime.TryParseExact(uninstallDateRaw, "yyyyMMdd", CultureInfo.InvariantCulture, DateTimeStyles.None, out parsedDate))
                {
                    report.InstallDate = parsedDate.ToString("yyyy-MM-dd");
                    report.InstallSourceNote = "Registry InstallDate (" + (uninstallProductName ?? exeFileName) + ")";
                }
            }

            // 4. Check Windows Event Log: MsiInstaller (1033 / 11707) & System Service Install (7045) for exact Timestamp + Installing Account SID!
            if (!(IsWebBrowserExecutable(exeFileName) && (uninstallKeyWriteLocal.HasValue || !string.IsNullOrEmpty(uninstallDateRaw))))
            {
                TryMatchMsiOrScmInstallEvent(report, exeFileName, uninstallProductName, matchedServiceNames);
            }

            // 5. Anti-Timestomp Correlation: if Service/Event/Uninstall install timestamp is much newer than a non-OS binary's NTFS CreationTime, flag it!
            if (ntfsCreatedLocal.HasValue && !string.IsNullOrEmpty(existingExePath) && !string.IsNullOrEmpty(report.InstallDate) && report.InstallDate != "Unknown")
            {
                string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows) ?? @"C:\Windows";
                bool isNonOsBin = !existingExePath.StartsWith(winDir, StringComparison.OrdinalIgnoreCase);
                if (isNonOsBin && report.InstallSourceNote != null && report.InstallSourceNote.IndexOf("NTFS", StringComparison.OrdinalIgnoreCase) < 0)
                {
                    string cleanTime = (report.InstallTime ?? "").Replace(" Local", "").Trim();
                    DateTime authInstallLocal;
                    if (DateTime.TryParse(report.InstallDate + " " + cleanTime, CultureInfo.InvariantCulture, DateTimeStyles.AssumeLocal, out authInstallLocal))
                    {
                        if ((authInstallLocal - ntfsCreatedLocal.Value).TotalDays >= 7.0)
                        {
                            report.InstallSourceNote = report.InstallSourceNote + " · TIMESTOMP? NTFS=" + ntfsCreatedLocal.Value.ToString("yyyy-MM-dd");
                        }
                    }
                }
            }
        }

        private static string FormatShortInstallSourceBadge(string sourceNote)
        {
            if (string.IsNullOrEmpty(sourceNote)) return "";
            if (sourceNote.IndexOf("TIMESTOMP", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                int idx = sourceNote.IndexOf("TIMESTOMP", StringComparison.OrdinalIgnoreCase);
                return " [" + sourceNote.Substring(idx).Trim() + "]";
            }
            if (sourceNote.IndexOf("7045", StringComparison.OrdinalIgnoreCase) >= 0) return " [SCM 7045]";
            if (sourceNote.IndexOf("MsiInstaller", StringComparison.OrdinalIgnoreCase) >= 0) return " [MSI]";
            if (sourceNote.IndexOf("Service Key", StringComparison.OrdinalIgnoreCase) >= 0) return " [Svc Key]";
            if (sourceNote.IndexOf("Uninstall", StringComparison.OrdinalIgnoreCase) >= 0) return " [Uninstall]";
            if (sourceNote.IndexOf("NTFS", StringComparison.OrdinalIgnoreCase) >= 0) return " [NTFS]";
            return "";
        }

        private static string FormatReportInstalledCardLine(ProcessForensicReport report)
        {
            if (report == null || string.IsNullOrEmpty(report.InstallDate) || report.InstallDate == "Unknown")
            {
                return "";
            }
            string rawTime = (report.InstallTime ?? "").Replace(" Local", "").Trim();
            string combinedLocal = (!string.IsNullOrEmpty(rawTime) && rawTime != "Unknown")
                ? (report.InstallDate.Trim() + " " + rawTime)
                : report.InstallDate.Trim();
            string formatted = UserDisplaySettings.Current.FormatRecordDateTime(null, combinedLocal, null);
            if (string.IsNullOrEmpty(formatted) || formatted == "—")
            {
                formatted = combinedLocal;
            }
            return formatted + FormatShortInstallSourceBadge(report.InstallSourceNote);
        }

        public static string ResolveQuickServiceOrBinaryInstalledDisplay(string serviceName, string exePath)
        {
            DateTime? svcWriteLocal = null;
            DateTime? ntfsCreateLocal = null;

            if (!string.IsNullOrWhiteSpace(serviceName))
            {
                string[] candidates = serviceName.Split(new char[] { '/', ';', ',' }, StringSplitOptions.RemoveEmptyEntries);
                for (int i = 0; i < candidates.Length; i++)
                {
                    string svc = candidates[i].Trim();
                    int paren = svc.IndexOf('(');
                    if (paren > 0) svc = svc.Substring(0, paren).Trim();
                    if (string.IsNullOrEmpty(svc) || svc.IndexOf(' ') >= 0) continue;
                    try
                    {
                        using (RegistryKey rk = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + svc, false))
                        {
                            if (rk != null)
                            {
                                svcWriteLocal = TryGetRegKeyLastWriteLocal(rk);
                                if (svcWriteLocal.HasValue) break;
                            }
                        }
                    }
                    catch { }
                }
            }

            if (!string.IsNullOrWhiteSpace(exePath) && File.Exists(exePath))
            {
                try
                {
                    ntfsCreateLocal = new FileInfo(exePath).CreationTime;
                }
                catch { }
            }

            if (svcWriteLocal.HasValue)
            {
                string formatted = UserDisplaySettings.Current.FormatDateTime(svcWriteLocal.Value.ToUniversalTime());
                if (ntfsCreateLocal.HasValue && !string.IsNullOrEmpty(exePath))
                {
                    string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows) ?? @"C:\Windows";
                    if (!exePath.StartsWith(winDir, StringComparison.OrdinalIgnoreCase) &&
                        (svcWriteLocal.Value - ntfsCreateLocal.Value).TotalDays >= 7.0)
                    {
                        return formatted + " [TIMESTOMP? NTFS=" + ntfsCreateLocal.Value.ToString("yyyy-MM-dd") + "]";
                    }
                }
                return formatted + " [Svc Key]";
            }

            if (ntfsCreateLocal.HasValue)
            {
                return UserDisplaySettings.Current.FormatDateTime(ntfsCreateLocal.Value.ToUniversalTime()) + " [NTFS]";
            }
            return "";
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
                                try { xml = ev.ToXml(); } catch { }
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
                        for (EventRecord ev = rdr.ReadEvent(); ev != null && scanned < 150; ev = rdr.ReadEvent(), scanned++)
                        {
                            using (ev)
                            {
                                string desc = "";
                                try { desc = ev.ToXml(); } catch { }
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

        private static void ExtractBracketedServiceHints(string rawHint, List<string> sink)
        {
            if (string.IsNullOrWhiteSpace(rawHint) || sink == null) return;
            int lb = rawHint.IndexOf('[');
            int rb = lb >= 0 ? rawHint.IndexOf(']', lb + 1) : -1;
            if (lb >= 0 && rb > lb + 1)
            {
                string inner = rawHint.Substring(lb + 1, rb - lb - 1);
                string[] parts = inner.Split(new char[] { ',', ';' }, StringSplitOptions.RemoveEmptyEntries);
                for (int i = 0; i < parts.Length; i++)
                {
                    string tok = parts[i].Trim();
                    if (!string.IsNullOrEmpty(tok) && !sink.Contains(tok))
                    {
                        sink.Add(tok);
                    }
                }
            }
        }

        /// <summary>
        /// Executes 5 deterministic offline OS & cryptographic binary verification checks (Zero LLM required):
        /// 1. Official Windows Security Catalog (.cat) SHA-256 hash check & CERT_CHAIN_POLICY_MICROSOFT_ROOT anti-cloning verification
        /// 2. Unmasking shared host containers (svchost ServiceDll, dllhost COM AppID, rundll32 target DLL)
        /// 3. Windows Service TriggerInfo & OS boot-delta ("Why is this running?") decoder
        /// 4. Active Hardware / Bluetooth / USB / Audio PnP device-class correlation
        /// 5. In-memory loaded DLL integrity & user-writable path injection audit
        /// </summary>
        private static void PopulateDeterministicOsChecks(
            ProcessForensicReport report,
            int pid,
            string exeFileName,
            List<string> matchedServiceNames,
            DateTime? liveStartLocal)
        {
            if (report == null) return;

            // 1. Primary Executable Catalog SHA-256 + Microsoft Root Pin + CVE-2013-3900 Padding Audit
            if (report.ExecutableExists && !string.IsNullOrEmpty(report.ExecutablePath))
            {
                BinaryTrustVerdict v = BinaryTrustVerifier.VerifyFile(report.ExecutablePath, false);
                report.CatalogVerified = v.IsCatalogSigned;
                report.CatalogFileName = v.CatalogFileName ?? "";
                report.MicrosoftRootVerified = v.IsMicrosoftRootVerified;
                report.IsSignatureForged = v.IsSignatureForgedOrTampered;
                report.BinaryTrustSummary = v.SummaryLine ?? "";
                if (!string.IsNullOrEmpty(v.Sha256Hex) && (string.IsNullOrEmpty(report.Sha256Hash) || report.Sha256Hash == "—"))
                {
                    report.Sha256Hash = v.Sha256Hex;
                }
                if (v.IsSignatureForgedOrTampered)
                {
                    report.SignatureSummary = "FORGED / TAMPERED · " + v.ForgeryAlertReason;
                }
                else if (v.IsTrustedSignature && v.IsMicrosoftRootVerified)
                {
                    report.SignatureSummary = v.IsCatalogSigned
                        ? ("Signed · Microsoft Catalog SHA-256 (" + v.CatalogFileName + " · Genuine MS Root)")
                        : ("Signed · " + (!string.IsNullOrEmpty(v.SignerSubject) ? v.SignerSubject : "Microsoft") + " (Genuine MS Root)");
                }
                else if (v.IsTrustedSignature && !string.IsNullOrEmpty(v.SignerSubject))
                {
                    report.SignatureSummary = "Signed · " + v.SignerSubject;
                }
            }

            // 2. Unmask Shared Host Container Payload (svchost -> ServiceDll, dllhost -> COM AppID, rundll32 -> target DLL)
            UnmaskHostedContainerPayload(report, exeFileName, matchedServiceNames);

            // 3. Decode Service TriggerInfo + Boot-Time Delta ("Why Is This Running?")
            report.StartTriggerSummary = DecodeServiceTriggersAndBootDelta(matchedServiceNames, liveStartLocal, report.AssociatedService);

            // 4. Correlate Active Connected Hardware / Bluetooth / Audio / USB Devices
            report.HardwareCorrelationSummary = CorrelateActiveHardwareDevices(exeFileName, matchedServiceNames, report.HostedPayloadPath);

            // 5. Enumerate & Verify In-Memory Loaded DLLs for Unsigned / Forged / Temp Injection
            if (pid > 4 && string.Equals(report.ProcessStatus, "Running", StringComparison.OrdinalIgnoreCase))
            {
                ProcessModuleIntegrityReport modRep = BinaryTrustVerifier.InspectProcessModules(pid);
                report.LoadedModulesSummary = modRep.SummaryLine;
                if (modRep.SuspiciousModules != null && modRep.SuspiciousModules.Count > 0)
                {
                    report.SuspiciousModules.AddRange(modRep.SuspiciousModules);
                }
            }
            else
            {
                report.LoadedModulesSummary = "Process not currently active in RAM (offline disk & catalog checks completed).";
            }
        }

        private static void UnmaskHostedContainerPayload(
            ProcessForensicReport report,
            string exeFileName,
            List<string> matchedServiceNames)
        {
            string resolvedPayload = null;
            string payloadRoleNote = null;

            // A. svchost.exe -> HKLM\SYSTEM\CurrentControlSet\Services\<Svc>\Parameters\ServiceDll
            if (matchedServiceNames != null && matchedServiceNames.Count > 0)
            {
                for (int i = 0; i < matchedServiceNames.Count; i++)
                {
                    string svc = matchedServiceNames[i];
                    try
                    {
                        using (RegistryKey pk = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + svc + @"\Parameters", false))
                        {
                            if (pk != null)
                            {
                                object rawDll = pk.GetValue("ServiceDll");
                                if (rawDll != null)
                                {
                                    string normDll = BinaryTrustVerifier.NormalizeWin32FilePath(rawDll.ToString());
                                    if (!string.IsNullOrEmpty(normDll))
                                    {
                                        resolvedPayload = normDll;
                                        payloadRoleNote = svc + " ServiceDll";
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    catch { }
                }
            }

            // B. dllhost.exe /Processid:{APPID-GUID} -> HKCR\AppID\{GUID}
            if (string.IsNullOrEmpty(resolvedPayload) &&
                string.Equals(exeFileName, "dllhost.exe", StringComparison.OrdinalIgnoreCase) &&
                !string.IsNullOrEmpty(report.CommandLine))
            {
                int idx = report.CommandLine.IndexOf("/Processid:", StringComparison.OrdinalIgnoreCase);
                if (idx >= 0)
                {
                    string rest = report.CommandLine.Substring(idx + 11).Trim().Trim('"');
                    int sp = rest.IndexOf(' ');
                    string appId = sp > 0 ? rest.Substring(0, sp) : rest;
                    try
                    {
                        using (RegistryKey ak = Registry.ClassesRoot.OpenSubKey(@"AppID\" + appId, false))
                        {
                            if (ak != null)
                            {
                                string comName = (ak.GetValue("") as string) ?? (ak.GetValue("LocalService") as string) ?? appId;
                                string surrogate = ak.GetValue("DllSurrogate") as string;
                                if (!string.IsNullOrEmpty(surrogate) && File.Exists(BinaryTrustVerifier.NormalizeWin32FilePath(surrogate)))
                                {
                                    resolvedPayload = BinaryTrustVerifier.NormalizeWin32FilePath(surrogate);
                                }
                                payloadRoleNote = "COM Surrogate AppID " + appId + " (" + comName + ")";
                            }
                        }
                    }
                    catch { }
                }
            }

            // C. rundll32.exe <dll>,<entrypoint>
            if (string.IsNullOrEmpty(resolvedPayload) &&
                string.Equals(exeFileName, "rundll32.exe", StringComparison.OrdinalIgnoreCase) &&
                !string.IsNullOrEmpty(report.CommandLine) && report.CommandLine != "—")
            {
                string cmd = report.CommandLine.Trim();
                int rIdx = cmd.IndexOf("rundll32", StringComparison.OrdinalIgnoreCase);
                if (rIdx >= 0)
                {
                    int afterExe = cmd.IndexOf(' ', rIdx);
                    if (afterExe > 0 && afterExe + 1 < cmd.Length)
                    {
                        string argPart = cmd.Substring(afterExe + 1).Trim();
                        string dllToken;
                        if (argPart.StartsWith("\"", StringComparison.Ordinal))
                        {
                            int closeQ = argPart.IndexOf('"', 1);
                            dllToken = closeQ > 1 ? argPart.Substring(1, closeQ - 1) : argPart.Trim('"');
                        }
                        else
                        {
                            int comma = argPart.IndexOf(',');
                            int space = argPart.IndexOf(' ');
                            int cut = (comma > 0 && space > 0) ? Math.Min(comma, space) : (comma > 0 ? comma : space);
                            dllToken = cut > 0 ? argPart.Substring(0, cut) : argPart;
                        }
                        string cand = BinaryTrustVerifier.NormalizeWin32FilePath(dllToken);
                        if (!File.Exists(cand) && !Path.IsPathRooted(cand))
                        {
                            string sysCand = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), cand);
                            if (File.Exists(sysCand)) cand = sysCand;
                        }
                        if (!string.IsNullOrEmpty(cand))
                        {
                            resolvedPayload = cand;
                            payloadRoleNote = "Rundll32 Target DLL";
                        }
                    }
                }
            }

            if (!string.IsNullOrEmpty(resolvedPayload))
            {
                report.HostedPayloadPath = resolvedPayload;
                if (File.Exists(resolvedPayload))
                {
                    BinaryTrustVerdict pv = BinaryTrustVerifier.VerifyFile(resolvedPayload, false);
                    report.HostedPayloadSha256 = pv.Sha256Hex;
                    report.HostedPayloadSignature = pv.SummaryLine;
                    if (pv.IsSignatureForgedOrTampered)
                    {
                        report.IsSignatureForged = true;
                    }
                }
                else
                {
                    report.HostedPayloadSha256 = "—";
                    report.HostedPayloadSignature = "Payload file missing on disk (" + (payloadRoleNote ?? "Container") + ")";
                }
            }
            else if (!string.IsNullOrEmpty(payloadRoleNote))
            {
                report.HostedPayloadPath = payloadRoleNote;
                report.HostedPayloadSha256 = "—";
                report.HostedPayloadSignature = "COM Registration Metadata";
            }
        }

        private static string DecodeServiceTriggersAndBootDelta(
            List<string> matchedServiceNames,
            DateTime? liveStartLocal,
            string associatedServiceDisplay)
        {
            List<string> parts = new List<string>();

            // A. Compare process start timestamp against OS boot timestamp (via GetTickCount64)
            if (liveStartLocal.HasValue)
            {
                try
                {
                    ulong upMs = GetTickCount64();
                    DateTime bootLocal = DateTime.Now.AddMilliseconds(-(double)upMs);
                    TimeSpan delta = liveStartLocal.Value - bootLocal;
                    if (delta.TotalSeconds < 0) delta = TimeSpan.Zero;

                    if (delta.TotalSeconds <= 90)
                    {
                        parts.Add(string.Format("Boot-Window Launch (+{0:0}s after OS boot)", delta.TotalSeconds));
                    }
                    else if (delta.TotalHours < 1.0)
                    {
                        parts.Add(string.Format("On-Demand Trigger (+{0:0}m {1:0}s after OS boot)", Math.Floor(delta.TotalMinutes), delta.Seconds));
                    }
                    else
                    {
                        parts.Add(string.Format("On-Demand Trigger (+{0:0}h {1:0}m after OS boot)", Math.Floor(delta.TotalHours), delta.Minutes));
                    }
                }
                catch { }
            }

            // B. Decode HKLM\SYSTEM\CurrentControlSet\Services\<Svc>\TriggerInfo\0,1,...
            if (matchedServiceNames != null && matchedServiceNames.Count > 0)
            {
                HashSet<string> decodedTriggers = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                for (int i = 0; i < matchedServiceNames.Count; i++)
                {
                    string svc = matchedServiceNames[i];
                    try
                    {
                        using (RegistryKey trigBase = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + svc + @"\TriggerInfo", false))
                        {
                            if (trigBase == null) continue;
                            string[] subNames = trigBase.GetSubKeyNames();
                            for (int t = 0; t < subNames.Length && decodedTriggers.Count < 4; t++)
                            {
                                using (RegistryKey tk = trigBase.OpenSubKey(subNames[t], false))
                                {
                                    if (tk == null) continue;
                                    int trigType = Convert.ToInt32(tk.GetValue("Type", 0));
                                    int trigAction = Convert.ToInt32(tk.GetValue("Action", 1));
                                    byte[] guidBytes = tk.GetValue("GUID") as byte[];
                                    string guidStr = "";
                                    if (guidBytes != null && guidBytes.Length == 16)
                                    {
                                        try { guidStr = new Guid(guidBytes).ToString("D").ToLowerInvariant(); } catch { }
                                    }

                                    string actionVerb = trigAction == 2 ? "Stop on " : "Start on ";
                                    string label = actionVerb + DescribeTriggerTypeAndGuid(trigType, guidStr);
                                    decodedTriggers.Add(label);
                                }
                            }
                        }
                    }
                    catch { }
                }

                if (decodedTriggers.Count > 0)
                {
                    List<string> tList = new List<string>(decodedTriggers);
                    parts.Add("SCM Triggers: " + string.Join(" ; ", tList.ToArray()));
                }
                else if (!string.IsNullOrEmpty(associatedServiceDisplay) &&
                         associatedServiceDisplay.IndexOf("Auto", StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    parts.Add("SCM Auto-Start Service (No dynamic TriggerInfo subkeys)");
                }
            }

            return parts.Count > 0 ? string.Join(" · ", parts.ToArray()) : "Standard Process Execution";
        }

        private static string DescribeTriggerTypeAndGuid(int triggerType, string guidLower)
        {
            // Well-known Windows SCM Trigger GUIDs
            if (guidLower == "0000111e-0000-1000-8000-00805f9b34fb" ||
                guidLower == "0000111f-0000-1000-8000-00805f9b34fb")
            {
                return "Bluetooth Hands-Free Telephony Profile Arrival (HFP Headset/AG)";
            }
            if (guidLower == "0000110b-0000-1000-8000-00805f9b34fb" ||
                guidLower == "0000110d-0000-1000-8000-00805f9b34fb")
            {
                return "Bluetooth A2DP Stereo Audio Profile Arrival";
            }
            if (guidLower == "0850302a-b344-4fda-9be9-90576b8d46f0")
            {
                return "Bluetooth Radio Hardware Arrival";
            }
            if (guidLower == "a5dcbf10-6530-11d2-901f-00c04fb951ed")
            {
                return "USB Device Arrival";
            }
            if (guidLower == "65a9a6cf-64cd-480b-843e-32c86e1ba19f" ||
                guidLower == "4f27f2de-1f98-403e-897f-70e753f45281")
            {
                return "First IP Address Available on Network Stack";
            }
            if (guidLower == "bc90d167-9470-4139-a9ba-be0bbbf5b74d")
            {
                return "Local RPC Interface Client Call";
            }
            if (guidLower == "54fb46c8-f089-464c-b1fd-59d1b62c3b50" ||
                guidLower == "55521600-f173-4f63-bf56-951683a9660b")
            {
                return "Group Policy Update Notification";
            }

            switch (triggerType)
            {
                case 1: return "Hardware / Device Interface Arrival" + (!string.IsNullOrEmpty(guidLower) ? (" {" + guidLower.Substring(0, 8) + "…}") : "");
                case 2: return "Network IP Stack Availability";
                case 3: return "Domain Join / Leave Event";
                case 4: return "Windows Firewall Port Event";
                case 5: return "Group Policy Refresh";
                case 6: return "RPC / Network Endpoint Invocation";
                case 7:
                case 20: return "WNF / ETW System State Notification" + (!string.IsNullOrEmpty(guidLower) ? (" {" + guidLower.Substring(0, 8) + "…}") : "");
                default: return "SCM Event Trigger (Type " + triggerType + ")";
            }
        }

        private static string CorrelateActiveHardwareDevices(
            string exeFileName,
            List<string> matchedServiceNames,
            string hostedPayloadPath)
        {
            string combined = ((exeFileName ?? "") + " " +
                               (matchedServiceNames != null ? string.Join(" ", matchedServiceNames.ToArray()) : "") + " " +
                               (hostedPayloadPath ?? "")).ToLowerInvariant();

            bool wantsBluetooth = combined.Contains("phonesvc") || combined.Contains("phoneservice") ||
                                  combined.Contains("bth") || combined.Contains("btag") || combined.Contains("bluetooth");
            bool wantsAudio = combined.Contains("audiosrv") || combined.Contains("audioendpoint") || combined.Contains("audiodg");
            bool wantsCamera = combined.Contains("frameserver") || combined.Contains("stisvc") || combined.Contains("camera");
            bool wantsSmartcard = combined.Contains("scardsvr") || combined.Contains("smartcard");
            bool wantsUsb = combined.Contains("wpdbusenum") || combined.Contains("usbhub") || combined.Contains("wudf");

            if (!wantsBluetooth && !wantsAudio && !wantsCamera && !wantsSmartcard && !wantsUsb)
            {
                return "No hardware peripheral trigger class associated with this process.";
            }

            ActiveHardwareSnapshot snap = GetOrBuildActiveHardwareSnapshot();
            if (wantsBluetooth)
            {
                if (snap.BluetoothAudioDevices.Count > 0)
                {
                    return "Matched Bluetooth Hands-Free / Audio Device(s): " + string.Join(", ", snap.BluetoothAudioDevices.ToArray());
                }
                return "Bluetooth Telephony/Audio service role (no active Hands-Free device name cached)";
            }
            if (wantsAudio && snap.AudioEndpoints.Count > 0)
            {
                return "Matched Active Audio Endpoint(s): " + string.Join(", ", snap.AudioEndpoints.ToArray());
            }
            if (wantsCamera && snap.ImagingDevices.Count > 0)
            {
                return "Matched Imaging / Camera Device(s): " + string.Join(", ", snap.ImagingDevices.ToArray());
            }
            if (wantsSmartcard && snap.SmartcardDevices.Count > 0)
            {
                return "Matched Smartcard Reader(s): " + string.Join(", ", snap.SmartcardDevices.ToArray());
            }
            if (wantsUsb && snap.UsbAndMobileDevices.Count > 0)
            {
                return "Matched Portable / USB Device(s): " + string.Join(", ", snap.UsbAndMobileDevices.ToArray());
            }

            return "Peripheral-capable service (no matching active peripheral currently enumerated)";
        }

        private static ActiveHardwareSnapshot GetOrBuildActiveHardwareSnapshot()
        {
            lock (_forensicCacheLock)
            {
                if (_cachedHardwareSnapshot != null && (DateTime.UtcNow - _cachedHardwareSnapshot.BuiltUtc).TotalSeconds < 30.0)
                {
                    return _cachedHardwareSnapshot;
                }
            }

            ActiveHardwareSnapshot next = new ActiveHardwareSnapshot { BuiltUtc = DateTime.UtcNow };
            HashSet<string> btSeen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            HashSet<string> audSeen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            HashSet<string> imgSeen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            HashSet<string> scSeen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            HashSet<string> usbSeen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            try
            {
                using (ManagementObjectSearcher searcher = new ManagementObjectSearcher(
                    "SELECT Name, PNPClass, DeviceID FROM Win32_PnPEntity WHERE Status = 'OK'"))
                using (ManagementObjectCollection cols = searcher.Get())
                {
                    foreach (ManagementObject mo in cols)
                    {
                        using (mo)
                        {
                            string name = (mo["Name"] != null ? mo["Name"].ToString() : "").Trim();
                            string cls = (mo["PNPClass"] != null ? mo["PNPClass"].ToString() : "").Trim();
                            string devId = (mo["DeviceID"] != null ? mo["DeviceID"].ToString() : "").Trim();
                            if (string.IsNullOrEmpty(name)) continue;

                            if (devId.StartsWith("BTHENUM\\", StringComparison.OrdinalIgnoreCase) ||
                                devId.StartsWith("BTHLE\\", StringComparison.OrdinalIgnoreCase) ||
                                string.Equals(cls, "Bluetooth", StringComparison.OrdinalIgnoreCase) ||
                                name.IndexOf("Hands-Free", StringComparison.OrdinalIgnoreCase) >= 0)
                            {
                                if (next.BluetoothAudioDevices.Count < 6 && btSeen.Add(name))
                                {
                                    next.BluetoothAudioDevices.Add(name);
                                }
                            }
                            else if (string.Equals(cls, "AudioEndpoint", StringComparison.OrdinalIgnoreCase) ||
                                     string.Equals(cls, "MEDIA", StringComparison.OrdinalIgnoreCase))
                            {
                                if (next.AudioEndpoints.Count < 5 && audSeen.Add(name))
                                {
                                    next.AudioEndpoints.Add(name);
                                }
                            }
                            else if (string.Equals(cls, "Camera", StringComparison.OrdinalIgnoreCase) ||
                                     string.Equals(cls, "Image", StringComparison.OrdinalIgnoreCase))
                            {
                                if (next.ImagingDevices.Count < 4 && imgSeen.Add(name))
                                {
                                    next.ImagingDevices.Add(name);
                                }
                            }
                            else if (string.Equals(cls, "SmartCardReader", StringComparison.OrdinalIgnoreCase) ||
                                     string.Equals(cls, "SmartCard", StringComparison.OrdinalIgnoreCase))
                            {
                                if (next.SmartcardDevices.Count < 4 && scSeen.Add(name))
                                {
                                    next.SmartcardDevices.Add(name);
                                }
                            }
                            else if (string.Equals(cls, "WPD", StringComparison.OrdinalIgnoreCase))
                            {
                                if (next.UsbAndMobileDevices.Count < 4 && usbSeen.Add(name))
                                {
                                    next.UsbAndMobileDevices.Add(name);
                                }
                            }
                        }
                    }
                }
            }
            catch { }

            lock (_forensicCacheLock)
            {
                _cachedHardwareSnapshot = next;
            }
            return next;
        }
    }
}
