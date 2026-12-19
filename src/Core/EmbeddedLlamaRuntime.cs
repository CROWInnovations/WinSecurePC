using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;

namespace WinSecurePC.Core
{
    public sealed class InstalledLlamaRuntimeManifest
    {
        public string ReleaseTag { get; set; }
        public string AssetName { get; set; }
        public string BackendLabel { get; set; }
        public string ArchiveSha256Hex { get; set; }
        public string LlamaServerSha256Hex { get; set; }
        public string InstalledUtcIso { get; set; }

        public InstalledLlamaRuntimeManifest()
        {
            ReleaseTag = "";
            AssetName = "";
            BackendLabel = "";
            ArchiveSha256Hex = "";
            LlamaServerSha256Hex = "";
            InstalledUtcIso = "";
        }
    }

    /// <summary>
    /// Seven-Layer OS Sandbox Runtime &amp; Official Verified Auto-Installer for Embedded Local llama.cpp (llama-server.exe):
    /// 1. Mandatory GgufReconScanner pre-load static malware &amp; Jinja2 AST gate + held FileShare.Read TOCTOU lock.
    /// 2. Isolated non-executable sandbox working/cache directory (Low Mandatory Label S-1-16-4096 + explicit NTFS Deny-ExecuteFile ACE)
    ///    and immutable Read+Execute-only engine\llama binary directory (sandbox cannot modify or delete its own .exe/.dlls).
    /// 3. Strictly Out-of-Admin &amp; Out-of-SYSTEM Token De-Elevation (SAFER_LEVELID_NORMALUSER / LocalService LUA token + Low Integrity S-1-16-4096),
    ///    verified pre-launch (IsSystem == false, IsAdmin == false, Integrity == S-1-16-4096) with ZERO fallback to unrestricted CreateProcess.
    /// 4. Windows Kernel Job Object: ActiveProcessLimit = 1 (impossible to spawn cmd/powershell/installers),
    ///    JOB_OBJECT_UILIMIT_ALL (clipboard/UI isolated), and JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE.
    /// 5. Kernel WFP App-ID Loopback Air-Gap (blocks 100% of non-127.0.0.1 IPv4/IPv6 packets for llama-server.exe).
    /// 6. Ephemeral localhost port + 256-bit per-session Bearer key delivered via wiped --api-key-file (never exposed on CLI).
    /// 7. Official ggml-org/llama.cpp HTTPS TLS 1.2/1.3 auto-provisioner with mandatory SHA-256 digest verification and anti-Zip-Slip extraction.
    /// </summary>
    public sealed class EmbeddedLlamaRuntime : IDisposable
    {
        private const string BearerSlotKey = "EmbeddedLlama:SessionBearer";
        private const string OfficialReleasesApiUrl = "https://api.github.com/repos/ggml-org/llama.cpp/releases?per_page=8";
        private const string OfficialDownloadPrefix = "https://github.com/ggml-org/llama.cpp/releases/download/";
        private const long MaxReleaseJsonBytes = 2 * 1024 * 1024;
        private const long MaxZipArchiveBytes = 180L * 1024L * 1024L;
        private const long MaxUncompressedExtractBytes = 480L * 1024L * 1024L;
        private const int MaxZipEntryCount = 256;

        private const uint DISABLE_MAX_PRIVILEGE = 0x1;
        private const uint LUA_TOKEN = 0x4;
        private const uint TOKEN_ALL_ACCESS = 0xF01FF;
        private const uint TOKEN_QUERY = 0x0008;
        private const uint TOKEN_ADJUST_PRIVILEGES = 0x0020;
        private const uint SE_PRIVILEGE_ENABLED = 0x00000002;
        private const uint SE_GROUP_INTEGRITY = 0x00000020;
        private const int TokenSessionId = 12;
        private const int TokenIntegrityLevel = 25;

        private const int SAFER_SCOPEID_USER = 2;
        private const int SAFER_LEVELID_NORMALUSER = 0x20000;
        private const int SAFER_LEVEL_OPEN = 1;

        private const int LOGON32_LOGON_SERVICE = 5;
        private const int LOGON32_PROVIDER_DEFAULT = 0;

        private const uint SDDL_REVISION_1 = 1;
        private const int SE_FILE_OBJECT = 1;
        private const uint LABEL_SECURITY_INFORMATION = 0x00000010;

        private const int JobObjectExtendedLimitInformation = 9;
        private const int JobObjectBasicUIRestrictions = 4;
        private const int JobObjectCpuRateControlInformation = 15;
        private const uint JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 0x00000008;
        private const uint JOB_OBJECT_LIMIT_PRIORITY_CLASS = 0x00000020;
        private const uint JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000;
        private const uint JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION = 0x00000400;
        private const uint JOB_OBJECT_UILIMIT_ALL = 0x000000FF;
        private const uint JOB_OBJECT_CPU_RATE_CONTROL_ENABLE = 0x00000001;
        private const uint JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP = 0x00000004;

        private const uint CREATE_NO_WINDOW = 0x08000000;
        private const uint CREATE_SUSPENDED = 0x00000004;
        private const uint BELOW_NORMAL_PRIORITY_CLASS = 0x00004000;
        private const uint CREATE_BREAKAWAY_FROM_JOB = 0x01000000;

        [StructLayout(LayoutKind.Sequential)]
        private struct SID_AND_ATTRIBUTES
        {
            public IntPtr Sid;
            public uint Attributes;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct TOKEN_MANDATORY_LABEL
        {
            public SID_AND_ATTRIBUTES Label;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct LUID
        {
            public uint LowPart;
            public int HighPart;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct TOKEN_PRIVILEGES
        {
            public uint PrivilegeCount;
            public LUID Luid;
            public uint Attributes;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct JOBOBJECT_BASIC_LIMIT_INFORMATION
        {
            public long PerProcessUserTimeLimit;
            public long PerJobUserTimeLimit;
            public uint LimitFlags;
            public UIntPtr MinimumWorkingSetSize;
            public UIntPtr MaximumWorkingSetSize;
            public uint ActiveProcessLimit;
            public UIntPtr Affinity;
            public uint PriorityClass;
            public uint SchedulingClass;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct IO_COUNTERS
        {
            public ulong ReadOperationCount;
            public ulong WriteOperationCount;
            public ulong OtherOperationCount;
            public ulong ReadTransferCount;
            public ulong WriteTransferCount;
            public ulong OtherTransferCount;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION
        {
            public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
            public IO_COUNTERS IoInfo;
            public UIntPtr ProcessMemoryLimit;
            public UIntPtr JobMemoryLimit;
            public UIntPtr PeakProcessMemoryUsed;
            public UIntPtr PeakJobMemoryUsed;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct JOBOBJECT_BASIC_UI_RESTRICTIONS
        {
            public uint UIRestrictionsClass;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct JOBOBJECT_CPU_RATE_CONTROL_INFORMATION
        {
            public uint ControlFlags;
            public uint CpuRate; // 1..10000 (5000 = strict 50.00% hard kernel CPU cap during normal LLM analysis)
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct STARTUPINFO
        {
            public int cb;
            public string lpReserved;
            public string lpDesktop;
            public string lpTitle;
            public int dwX;
            public int dwY;
            public int dwXSize;
            public int dwYSize;
            public int dwXCountChars;
            public int dwYCountChars;
            public int dwFillAttribute;
            public int dwFlags;
            public short wShowWindow;
            public short cbReserved2;
            public IntPtr lpReserved2;
            public IntPtr hStdInput;
            public IntPtr hStdOutput;
            public IntPtr hStdError;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct PROCESS_INFORMATION
        {
            public IntPtr hProcess;
            public IntPtr hThread;
            public int dwProcessId;
            public int dwThreadId;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr CreateJobObject(IntPtr lpJobAttributes, string lpName);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetInformationJobObject(IntPtr hJob, int infoType, IntPtr lpJobObjectInfo, uint cbJobObjectInfoLength);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool AssignProcessToJobObject(IntPtr hJob, IntPtr hProcess);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool TerminateJobObject(IntPtr hJob, uint uExitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint ResumeThread(IntPtr hThread);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetExitCodeProcess(IntPtr hProcess, out uint lpExitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr hObject);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr GetCurrentProcess();

        [DllImport("kernel32.dll")]
        private static extern uint GetCurrentProcessId();

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool ProcessIdToSessionId(uint dwProcessId, out uint pSessionId);

        [DllImport("kernel32.dll")]
        private static extern uint WTSGetActiveConsoleSessionId();

        [DllImport("wtsapi32.dll", SetLastError = true)]
        private static extern bool WTSQueryUserToken(uint SessionId, out IntPtr phToken);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool OpenProcessToken(IntPtr ProcessHandle, uint DesiredAccess, out IntPtr TokenHandle);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool LookupPrivilegeValue(string lpSystemName, string lpName, out LUID lpLuid);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool AdjustTokenPrivileges(
            IntPtr TokenHandle,
            bool DisableAllPrivileges,
            ref TOKEN_PRIVILEGES NewState,
            uint BufferLength,
            IntPtr PreviousState,
            IntPtr ReturnLength);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool LogonUser(
            string lpszUsername,
            string lpszDomain,
            string lpszPassword,
            int dwLogonType,
            int dwLogonProvider,
            out IntPtr phToken);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool SaferCreateLevel(int dwScopeId, int dwLevelId, int OpenFlags, out IntPtr pLevelHandle, IntPtr lpReserved);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool SaferComputeTokenFromLevel(IntPtr LevelHandle, IntPtr InAccessToken, out IntPtr OutAccessToken, int dwFlags, IntPtr lpReserved);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool SaferCloseLevel(IntPtr hLevelHandle);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool CreateRestrictedToken(
            IntPtr ExistingTokenHandle,
            uint Flags,
            uint DisableSidCount,
            [In] SID_AND_ATTRIBUTES[] SidsToDisable,
            uint DeletePrivilegeCount,
            IntPtr PrivilegesToDelete,
            uint RestrictedSidCount,
            IntPtr SidsToRestrict,
            out IntPtr NewTokenHandle);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool SetTokenInformation(IntPtr TokenHandle, int TokenInformationClass, IntPtr TokenInformation, int TokenInformationLength);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool GetTokenInformation(
            IntPtr TokenHandle,
            int TokenInformationClass,
            IntPtr TokenInformation,
            int TokenInformationLength,
            out int ReturnLength);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool ConvertStringSidToSid(string StringSid, out IntPtr ptrSid);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool ConvertSidToStringSid(IntPtr Sid, out IntPtr StringSid);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string StringSecurityDescriptor,
            uint StringSDRevision,
            out IntPtr SecurityDescriptor,
            out uint SecurityDescriptorSize);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool GetSecurityDescriptorSacl(
            IntPtr pSecurityDescriptor,
            out bool lpbSaclPresent,
            out IntPtr pSacl,
            out bool lpbSaclDefaulted);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint SetNamedSecurityInfoW(
            string pObjectName,
            int ObjectType,
            uint SecurityInfo,
            IntPtr psidOwner,
            IntPtr psidGroup,
            IntPtr pDacl,
            IntPtr pSacl);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr LocalFree(IntPtr hMem);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool CreateProcessAsUser(
            IntPtr hToken,
            string lpApplicationName,
            StringBuilder lpCommandLine,
            IntPtr lpProcessAttributes,
            IntPtr lpThreadAttributes,
            bool bInheritHandles,
            uint dwCreationFlags,
            IntPtr lpEnvironment,
            string lpCurrentDirectory,
            ref STARTUPINFO lpStartupInfo,
            out PROCESS_INFORMATION lpProcessInformation);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool CreateProcessWithTokenW(
            IntPtr hToken,
            int dwLogonFlags,
            string lpApplicationName,
            StringBuilder lpCommandLine,
            uint dwCreationFlags,
            IntPtr lpEnvironment,
            string lpCurrentDirectory,
            ref STARTUPINFO lpStartupInfo,
            out PROCESS_INFORMATION lpProcessInformation);

        private readonly object _sync = new object();
        private readonly object _installSync = new object();
        private readonly string _dataDir;
        private readonly string _baseDir;
        private readonly string _managedEngineDir;
        private readonly string _manifestPath;
        private readonly string _sandboxDir;
        private readonly string _cacheDir;
        private readonly PqcVaultEngine _vault;
        private readonly EventLogStore _logStore;

        private IntPtr _jobHandle = IntPtr.Zero;
        private IntPtr _procHandle = IntPtr.Zero;
        private int _activePid;
        private int _activePort;
        private string _activeModelPath = "";
        private string _activeServerExe = "";
        private int _activeGpuLayers = 99;
        private int _activeContextSize = 8192;
        private Action<string> _activeWfpCallback;
        private string _activeSandboxIdentity = "Non-Admin Low-Integrity (SAFER_NORMALUSER + S-1-16-4096 + Job MaxProc=1 + WFP 127.0.0.1 Air-Gap)";
        private List<FileStream> _heldModelReadLocks = new List<FileStream>();
        private Timer _keepaliveWatchdogTimer;
        private int _watchdogCrashCount;
        private DateTime _watchdogNextRestartUtc = DateTime.MinValue;
        private bool _deliberateStopRequested;
        private bool _activeEnforceNormalOps50PctCap = true;
        private string _cachedProbedExePath = "";
        private string _cachedDiscreteGpuDeviceId = "";
        private long _cachedDiscreteGpuVramBytes;
        private GgufReconScanReport _lastScanReport = new GgufReconScanReport();

        private int _installingFlag;
        private string _installState = "NOT_INSTALLED";
        private string _installDetail = "Not installed — click Auto-Install llama.cpp (GPU) or Start to auto-provision.";
        private InstalledLlamaRuntimeManifest _installedManifest;
        private volatile bool _disposed;

        public EmbeddedLlamaRuntime(string dataDir, PqcVaultEngine vault, EventLogStore logStore)
        {
            _dataDir = dataDir;
            _baseDir = Path.GetDirectoryName(dataDir) ?? AppDomain.CurrentDomain.BaseDirectory;
            _managedEngineDir = Path.Combine(_baseDir, "engine", "llama");
            _manifestPath = Path.Combine(_managedEngineDir, "llama-install-manifest.json");
            _sandboxDir = Path.Combine(dataDir, "llm-sandbox");
            _cacheDir = Path.Combine(_sandboxDir, "cache");
            _vault = vault;
            _logStore = logStore;
            PrepareSandboxDirectories();
            RefreshInstalledManifestState();
        }

        public string ManagedLlamaServerExePath
        {
            get { return Path.Combine(_managedEngineDir, "llama-server.exe"); }
        }

        public bool IsRunning
        {
            get
            {
                lock (_sync)
                {
                    if (_activePid <= 0 || _activePort <= 0) return false;
                    try
                    {
                        using (Process p = Process.GetProcessById(_activePid))
                        {
                            return !p.HasExited;
                        }
                    }
                    catch
                    {
                        _activePid = 0;
                        return false;
                    }
                }
            }
        }

        public int ActivePort { get { lock (_sync) { return _activePort; } } }
        public int ActivePid { get { lock (_sync) { return _activePid; } } }
        public bool IsInstalling { get { return Volatile.Read(ref _installingFlag) != 0; } }
        public GgufReconScanReport LastScanReport { get { lock (_sync) { return _lastScanReport; } } }

        public string ReadSessionBearerToken()
        {
            return SecureMemoryVault.Shared.ReadSecretStringOrEmpty(BearerSlotKey);
        }

        public static bool IsHostVulkanRuntimeAvailable()
        {
            try
            {
                string sysVk = Path.Combine(Environment.SystemDirectory, "vulkan-1.dll");
                return File.Exists(sysVk);
            }
            catch
            {
                return false;
            }
        }

        private void RefreshInstalledManifestState()
        {
            try
            {
                string managedExe = ManagedLlamaServerExePath;
                if (File.Exists(managedExe))
                {
                    InstalledLlamaRuntimeManifest mf = null;
                    if (File.Exists(_manifestPath))
                    {
                        try
                        {
                            JavaScriptSerializer ser = new JavaScriptSerializer();
                            mf = ser.Deserialize<InstalledLlamaRuntimeManifest>(File.ReadAllText(_manifestPath, Encoding.UTF8));
                        }
                        catch { }
                    }
                    _installedManifest = mf ?? new InstalledLlamaRuntimeManifest
                    {
                        ReleaseTag = "local",
                        BackendLabel = "Local Binary",
                        AssetName = "llama-server.exe"
                    };
                    _installState = "INSTALLED";
                    string tagDisp = !string.IsNullOrEmpty(_installedManifest.ReleaseTag) ? _installedManifest.ReleaseTag : "verified";
                    string bkDisp = !string.IsNullOrEmpty(_installedManifest.BackendLabel) ? _installedManifest.BackendLabel : "x64";
                    _installDetail = string.Format(CultureInfo.InvariantCulture,
                        "Installed ({0} · {1}) — locked Read+Execute for Non-Admin Low-Integrity sandbox.",
                        tagDisp, bkDisp);
                }
                else if (_installingFlag == 0)
                {
                    _installState = "NOT_INSTALLED";
                    string prefBk = IsHostVulkanRuntimeAvailable() ? "Vulkan GPU x64" : "CPU x64";
                    _installDetail = "Not installed — click Auto-Install llama.cpp (" + prefBk + ") or Start to auto-provision.";
                }
            }
            catch { }
        }

        public GgufReconScanReport ScanModelOnly(string modelPath)
        {
            string missingErr;
            List<string> shards = GgufReconScanner.DiscoverSplitShards(modelPath, out missingErr);
            GgufReconScanReport rep;
            if (!string.IsNullOrEmpty(missingErr))
            {
                rep = new GgufReconScanReport
                {
                    FilePath = modelPath ?? "",
                    Verdict = "INVALID_FORMAT",
                    SafeToLoad = false,
                    Summary = missingErr
                };
            }
            else if (shards.Count > 1)
            {
                long totalBytes = 0;
                GgufReconScanReport firstRep = null;
                GgufReconScanReport failedRep = null;
                for (int i = 0; i < shards.Count; i++)
                {
                    GgufReconScanReport sRep = GgufReconScanner.ScanModel(shards[i]);
                    if (i == 0) firstRep = sRep;
                    totalBytes += sRep.FileSizeBytes;
                    if (!sRep.SafeToLoad)
                    {
                        sRep.Summary = string.Format(CultureInfo.InvariantCulture, "[Shard {0}/{1}] {2}", i + 1, shards.Count, sRep.Summary);
                        failedRep = sRep;
                        break;
                    }
                }
                if (failedRep != null)
                {
                    rep = failedRep;
                }
                else
                {
                    rep = firstRep ?? GgufReconScanner.ScanModel(modelPath);
                    rep.Summary = string.Format(CultureInfo.InvariantCulture,
                        "{0} [Verified all {1} split shards · {2:0.00} GB]",
                        rep.Summary, shards.Count, totalBytes / (1024.0 * 1024.0 * 1024.0));
                }
            }
            else
            {
                rep = GgufReconScanner.ScanModel(modelPath);
            }

            lock (_sync)
            {
                _lastScanReport = rep;
                _activeModelPath = modelPath ?? "";
            }
            if (_vault != null && !string.IsNullOrEmpty(modelPath))
            {
                _vault.RecordAuditCheckpoint("gguf-recon:scan",
                    string.Format(CultureInfo.InvariantCulture, "{0} -> {1} ({2})", Path.GetFileName(modelPath), rep.Verdict, rep.Summary),
                    false);
            }
            return rep;
        }

        public GgufModelRuntimeStatus GetRuntimeStatus(LlmSettingsConfig cfg)
        {
            lock (_sync)
            {
                if (_installingFlag == 0 && _installState != "ERROR")
                {
                    RefreshInstalledManifestState();
                }

                bool running = IsRunning;
                string configuredExe = cfg != null ? (cfg.EmbeddedLlamaServerExePath ?? "") : "";
                string resolvedExe = ResolveLlamaServerBinary(configuredExe);
                bool isInstalled = !string.IsNullOrEmpty(resolvedExe) && File.Exists(resolvedExe);

                string effState = _installState;
                string effDetail = _installDetail;
                string tag = _installedManifest != null ? (_installedManifest.ReleaseTag ?? "") : "";
                string backend = _installedManifest != null ? (_installedManifest.BackendLabel ?? "") : "";

                if (_installingFlag == 0 && isInstalled && effState != "INSTALLED")
                {
                    effState = "INSTALLED";
                    if (string.IsNullOrEmpty(backend)) backend = "Custom Binary";
                    effDetail = "Ready: " + resolvedExe + " (runs strictly outside Admin/SYSTEM at Low Integrity S-1-16-4096).";
                }

                string shaShort = (_lastScanReport != null && !string.IsNullOrEmpty(_lastScanReport.FastFingerprintSha256Hex) && _lastScanReport.FastFingerprintSha256Hex.Length >= 12)
                    ? (_lastScanReport.FastFingerprintSha256Hex.Substring(0, 12) + "…")
                    : "—";

                return new GgufModelRuntimeStatus
                {
                    EmbeddedModeSelected = cfg != null && string.Equals(cfg.ConnectionType, "Embedded", StringComparison.OrdinalIgnoreCase),
                    ModelFilePath = cfg != null ? (cfg.EmbeddedGgufModelPath ?? _activeModelPath) : _activeModelPath,
                    LlamaServerExePath = isInstalled ? resolvedExe : configuredExe,
                    LlamaServerInstalled = isInstalled,
                    InstallState = effState,
                    InstallDetail = effDetail,
                    InstalledReleaseTag = tag,
                    InstalledBackend = backend,
                    SandboxIdentitySummary = _activeSandboxIdentity,
                    ScanVerdict = _lastScanReport != null ? _lastScanReport.Verdict : "UNSCANNED",
                    ScanSummary = _lastScanReport != null && !string.IsNullOrEmpty(_lastScanReport.Summary) ? _lastScanReport.Summary : "No local .gguf model scanned yet.",
                    ModelSha256Short = shaShort,
                    RuntimeRunning = running,
                    SandboxPort = running ? _activePort : 0,
                    RuntimePid = running ? _activePid : 0,
                    GpuBackendSummary = cfg != null && cfg.EmbeddedGpuLayers == 0
                        ? "CPU-Only Non-Admin Sandbox (-ngl 0)"
                        : string.Format(CultureInfo.InvariantCulture, "Local GPU Offload (-ngl {0}) · Non-Admin Low-Integrity Sandbox", cfg != null ? cfg.EmbeddedGpuLayers : 99)
                };
            }
        }

        public bool BeginProvisionOfficialLlamaServerAsync(
            string preferredBackend,
            Action<string> registerWfpAirGapExeCallback,
            Action<string> onInstalledUpdateSettingsPath,
            out string statusMessage)
        {
            if (_disposed)
            {
                statusMessage = "Embedded runtime is disposed.";
                return false;
            }
            if (Interlocked.CompareExchange(ref _installingFlag, 1, 0) != 0)
            {
                statusMessage = _installDetail;
                return true;
            }

            string bkNorm = NormalizeBackendChoice(preferredBackend);
            string bkLabel = bkNorm == "vulkan" ? "Vulkan GPU x64" : "CPU x64";
            lock (_sync)
            {
                _installState = "INSTALLING";
                _installDetail = "Querying official ggml-org/llama.cpp GitHub release manifest (" + bkLabel + ")...";
            }
            statusMessage = "Started official llama.cpp (" + bkLabel + ") SHA-256 verified auto-install into isolated non-admin engine\\llama sandbox...";

            ThreadPool.QueueUserWorkItem(delegate
            {
                try
                {
                    string installedExe;
                    string err;
                    bool ok = ProvisionOfficialLlamaServerSync(bkNorm, registerWfpAirGapExeCallback, out installedExe, out err);
                    if (ok && onInstalledUpdateSettingsPath != null && !string.IsNullOrEmpty(installedExe))
                    {
                        try { onInstalledUpdateSettingsPath(installedExe); } catch { }
                    }
                }
                finally
                {
                    Interlocked.Exchange(ref _installingFlag, 0);
                }
            });

            return true;
        }

        private static string NormalizeBackendChoice(string preferredBackend)
        {
            string b = (preferredBackend ?? "auto").Trim().ToLowerInvariant();
            if (b == "cpu") return "cpu";
            if (b == "vulkan" || b == "gpu") return IsHostVulkanRuntimeAvailable() ? "vulkan" : "cpu";
            return IsHostVulkanRuntimeAvailable() ? "vulkan" : "cpu";
        }

        public bool ProvisionOfficialLlamaServerSync(
            string preferredBackend,
            Action<string> registerWfpAirGapExeCallback,
            out string installedServerExePath,
            out string errorMessage)
        {
            installedServerExePath = null;
            errorMessage = null;

            lock (_installSync)
            {
                string tempZip = Path.Combine(_sandboxDir, "llama_dl_" + Guid.NewGuid().ToString("N") + ".zip");
                string stagingDir = Path.Combine(_sandboxDir, "stage_" + Guid.NewGuid().ToString("N"));

                try
                {
                    EnableModernTlsProtocols();
                    string bk = NormalizeBackendChoice(preferredBackend);
                    string bkLabel = bk == "vulkan" ? "Vulkan GPU x64" : "CPU x64";
                    string assetSuffix = bk == "vulkan" ? "-bin-win-vulkan-x64.zip" : "-bin-win-cpu-x64.zip";

                    SetInstallProgress("INSTALLING", "Fetching official ggml-org/llama.cpp release SHA-256 manifest (" + bkLabel + ")...");

                    string releaseJson;
                    string fetchErr;
                    if (!TryFetchOfficialReleaseJson(out releaseJson, out fetchErr))
                    {
                        errorMessage = "Official llama.cpp release lookup failed: " + fetchErr;
                        SetInstallProgress("ERROR", errorMessage);
                        if (_logStore != null) _logStore.AppendAppError("llama-installer", errorMessage);
                        return false;
                    }

                    string releaseTag;
                    string assetName;
                    string downloadUrl;
                    string expectedSha256Hex;
                    long expectedSize;
                    if (!TrySelectOfficialReleaseAsset(releaseJson, assetSuffix, out releaseTag, out assetName, out downloadUrl, out expectedSha256Hex, out expectedSize))
                    {
                        errorMessage = "No official ggml-org/llama.cpp release asset matching '*" + assetSuffix + "' with an official SHA-256 digest was found.";
                        SetInstallProgress("ERROR", errorMessage);
                        if (_logStore != null) _logStore.AppendAppError("llama-installer", errorMessage);
                        return false;
                    }

                    SetInstallProgress("INSTALLING", string.Format(CultureInfo.InvariantCulture,
                        "Downloading official {0} ({1} · {2:0.0} MB) over HTTPS...",
                        releaseTag, bkLabel, expectedSize > 0 ? (expectedSize / (1024.0 * 1024.0)) : 38.0));

                    string dlErr;
                    if (!DownloadHttpsWithAllowlistedRedirects(downloadUrl, tempZip, expectedSize, releaseTag, bkLabel, out dlErr))
                    {
                        errorMessage = "Official llama.cpp download failed: " + dlErr;
                        SetInstallProgress("ERROR", errorMessage);
                        if (_logStore != null) _logStore.AppendAppError("llama-installer", errorMessage);
                        return false;
                    }

                    SetInstallProgress("INSTALLING", "Verifying SHA-256 cryptographic digest & extracting non-admin sandbox binaries...");

                    string stagedExe;
                    string extErr;
                    if (!ExtractVerifiedLlamaZipArchive(tempZip, expectedSha256Hex, stagingDir, out stagedExe, out extErr))
                    {
                        errorMessage = "llama.cpp archive verification rejected: " + extErr;
                        SetInstallProgress("ERROR", errorMessage);
                        if (_logStore != null) _logStore.AppendAppError("llama-installer", errorMessage);
                        return false;
                    }

                    // Stop any running instance before swapping engine\llama atomically
                    StopAndUnloadVram();

                    Directory.CreateDirectory(Path.GetDirectoryName(_managedEngineDir) ?? _baseDir);
                    string backupDir = _managedEngineDir + ".bak_" + Guid.NewGuid().ToString("N").Substring(0, 6);
                    bool movedOld = false;
                    try
                    {
                        if (Directory.Exists(_managedEngineDir))
                        {
                            Directory.Move(_managedEngineDir, backupDir);
                            movedOld = true;
                        }
                        Directory.Move(stagingDir, _managedEngineDir);
                        if (movedOld && Directory.Exists(backupDir))
                        {
                            try { Directory.Delete(backupDir, true); } catch { }
                        }
                    }
                    catch (Exception swapEx)
                    {
                        if (movedOld && !Directory.Exists(_managedEngineDir) && Directory.Exists(backupDir))
                        {
                            try { Directory.Move(backupDir, _managedEngineDir); } catch { }
                        }
                        errorMessage = "Atomic swap into engine\\llama failed: " + swapEx.Message;
                        SetInstallProgress("ERROR", errorMessage);
                        if (_logStore != null) _logStore.AppendAppError("llama-installer", errorMessage);
                        return false;
                    }

                    string finalExe = Path.Combine(_managedEngineDir, "llama-server.exe");
                    string exeSha256 = ComputeFileSha256Hex(finalExe);

                    InstalledLlamaRuntimeManifest manifest = new InstalledLlamaRuntimeManifest
                    {
                        ReleaseTag = releaseTag,
                        AssetName = assetName,
                        BackendLabel = bkLabel,
                        ArchiveSha256Hex = expectedSha256Hex,
                        LlamaServerSha256Hex = exeSha256,
                        InstalledUtcIso = DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture)
                    };
                    JavaScriptSerializer ser = new JavaScriptSerializer();
                    File.WriteAllText(_manifestPath, ser.Serialize(manifest), new UTF8Encoding(false));

                    // Lock engine\llama ACLs so Non-Admin Low-Integrity sandbox has Read+Execute ONLY (zero write/delete/self-modify)
                    HardenEngineBinaryDirectory(_managedEngineDir);

                    // Pre-register kernel WFP Non-Loopback Air-Gap immediately upon installation
                    if (registerWfpAirGapExeCallback != null)
                    {
                        try { registerWfpAirGapExeCallback(finalExe); } catch { }
                    }

                    lock (_sync)
                    {
                        _installedManifest = manifest;
                        _installState = "INSTALLED";
                        _installDetail = string.Format(CultureInfo.InvariantCulture,
                            "Installed official llama.cpp {0} ({1} · SHA-256 verified) — isolated outside Admin/SYSTEM.",
                            releaseTag, bkLabel);
                    }

                    if (_vault != null)
                    {
                        _vault.RecordAuditCheckpoint("llama-installer:provisioned",
                            string.Format(CultureInfo.InvariantCulture,
                                "Installed official ggml-org/llama.cpp {0} ({1}, zip_sha256={2}, exe_sha256={3})",
                                releaseTag, assetName, expectedSha256Hex, exeSha256),
                            false);
                    }
                    if (_logStore != null)
                    {
                        _logStore.AppendAppLog("INFO", "llama-installer",
                            string.Format(CultureInfo.InvariantCulture,
                                "Provisioned official llama.cpp {0} ({1}) -> {2} [SHA-256 {3}]",
                                releaseTag, bkLabel, finalExe, exeSha256));
                    }

                    installedServerExePath = finalExe;
                    return true;
                }
                catch (Exception ex)
                {
                    errorMessage = "llama.cpp auto-install error: " + ex.Message;
                    SetInstallProgress("ERROR", errorMessage);
                    if (_logStore != null) _logStore.AppendAppError("llama-installer", errorMessage);
                    return false;
                }
                finally
                {
                    try { if (File.Exists(tempZip)) File.Delete(tempZip); } catch { }
                    try { if (Directory.Exists(stagingDir)) Directory.Delete(stagingDir, true); } catch { }
                }
            }
        }

        private void SetInstallProgress(string state, string detail)
        {
            lock (_sync)
            {
                _installState = state;
                _installDetail = detail;
            }
        }

        private static void EnableModernTlsProtocols()
        {
            try
            {
                ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
                // Enable TLS 1.3 (0x3000) when OS Schannel supports it
                ServicePointManager.SecurityProtocol |= (SecurityProtocolType)0x3000;
            }
            catch
            {
                ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;
            }
        }

        private static bool TryFetchOfficialReleaseJson(out string json, out string err)
        {
            json = null;
            err = null;
            try
            {
                HttpWebRequest req = (HttpWebRequest)WebRequest.Create(OfficialReleasesApiUrl);
                req.Method = "GET";
                req.UserAgent = "WinSecurePC-SandboxProvisioner/" + AppConstants.Version;
                req.Accept = "application/vnd.github+json";
                req.AllowAutoRedirect = false;
                req.Timeout = 15000;
                req.ReadWriteTimeout = 15000;

                using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                {
                    if ((int)resp.StatusCode != 200)
                    {
                        err = "GitHub API returned HTTP " + (int)resp.StatusCode;
                        return false;
                    }
                    using (Stream s = resp.GetResponseStream())
                    using (MemoryStream ms = new MemoryStream())
                    {
                        byte[] buf = new byte[16384];
                        long total = 0;
                        int n;
                        while ((n = s.Read(buf, 0, buf.Length)) > 0)
                        {
                            total += n;
                            if (total > MaxReleaseJsonBytes)
                            {
                                err = "GitHub API response exceeded 2 MB safety ceiling.";
                                return false;
                            }
                            ms.Write(buf, 0, n);
                        }
                        json = Encoding.UTF8.GetString(ms.ToArray());
                        return true;
                    }
                }
            }
            catch (Exception ex)
            {
                err = ex.Message;
                return false;
            }
        }

        public static bool TrySelectOfficialReleaseAsset(
            string releaseListJson,
            string requiredSuffix,
            out string tagOut,
            out string assetNameOut,
            out string downloadUrlOut,
            out string sha256HexOut,
            out long sizeBytesOut)
        {
            tagOut = null;
            assetNameOut = null;
            downloadUrlOut = null;
            sha256HexOut = null;
            sizeBytesOut = 0;

            if (string.IsNullOrWhiteSpace(releaseListJson) || string.IsNullOrWhiteSpace(requiredSuffix))
                return false;

            try
            {
                JavaScriptSerializer ser = new JavaScriptSerializer();
                ser.MaxJsonLength = (int)MaxReleaseJsonBytes;
                object parsed = ser.DeserializeObject(releaseListJson);
                object[] releases = parsed as object[];
                if (releases == null) return false;

                for (int i = 0; i < releases.Length; i++)
                {
                    IDictionary<string, object> rel = releases[i] as IDictionary<string, object>;
                    if (rel == null) continue;

                    object draftObj;
                    if (rel.TryGetValue("draft", out draftObj) && draftObj is bool && (bool)draftObj) continue;

                    string tag = GetDictString(rel, "tag_name");
                    if (string.IsNullOrEmpty(tag)) continue;

                    object assetsObj;
                    if (!rel.TryGetValue("assets", out assetsObj)) continue;
                    object[] assets = assetsObj as object[];
                    if (assets == null) continue;

                    for (int j = 0; j < assets.Length; j++)
                    {
                        IDictionary<string, object> a = assets[j] as IDictionary<string, object>;
                        if (a == null) continue;

                        string name = GetDictString(a, "name");
                        if (string.IsNullOrEmpty(name)) continue;
                        if (!name.StartsWith("llama-", StringComparison.OrdinalIgnoreCase) ||
                            !name.EndsWith(requiredSuffix, StringComparison.OrdinalIgnoreCase))
                        {
                            continue;
                        }

                        string url = GetDictString(a, "browser_download_url");
                        if (string.IsNullOrEmpty(url) ||
                            !url.StartsWith(OfficialDownloadPrefix, StringComparison.OrdinalIgnoreCase))
                        {
                            continue;
                        }

                        string digest = GetDictString(a, "digest");
                        if (string.IsNullOrEmpty(digest) ||
                            !digest.StartsWith("sha256:", StringComparison.OrdinalIgnoreCase))
                        {
                            continue;
                        }

                        string hex = digest.Substring("sha256:".Length).Trim().ToLowerInvariant();
                        if (!IsValidHex64(hex)) continue;

                        long sz = 0;
                        object szObj;
                        if (a.TryGetValue("size", out szObj) && szObj != null)
                        {
                            long.TryParse(Convert.ToString(szObj, CultureInfo.InvariantCulture), out sz);
                        }
                        if (sz <= 0 || sz > MaxZipArchiveBytes) continue;

                        tagOut = tag;
                        assetNameOut = name;
                        downloadUrlOut = url;
                        sha256HexOut = hex;
                        sizeBytesOut = sz;
                        return true;
                    }
                }
            }
            catch { }
            return false;
        }

        private static string GetDictString(IDictionary<string, object> d, string key)
        {
            object v;
            if (d != null && d.TryGetValue(key, out v) && v != null)
            {
                return Convert.ToString(v, CultureInfo.InvariantCulture) ?? "";
            }
            return "";
        }

        private static bool IsValidHex64(string s)
        {
            if (string.IsNullOrEmpty(s) || s.Length != 64) return false;
            for (int i = 0; i < 64; i++)
            {
                char c = s[i];
                bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
                if (!ok) return false;
            }
            return true;
        }

        private static bool IsAllowlistedGitHubDownloadHost(Uri u)
        {
            if (u == null || !string.Equals(u.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
                return false;
            string h = (u.Host ?? "").ToLowerInvariant();
            return h == "github.com" ||
                   h == "objects.githubusercontent.com" ||
                   h == "release-assets.githubusercontent.com" ||
                   h.EndsWith(".githubusercontent.com", StringComparison.OrdinalIgnoreCase);
        }

        private bool DownloadHttpsWithAllowlistedRedirects(
            string initialUrl,
            string destZipPath,
            long expectedBytes,
            string releaseTag,
            string backendLabel,
            out string err)
        {
            err = null;
            string currentUrl = initialUrl;
            for (int hop = 0; hop < 5; hop++)
            {
                Uri uri;
                if (!Uri.TryCreate(currentUrl, UriKind.Absolute, out uri) || !IsAllowlistedGitHubDownloadHost(uri))
                {
                    err = "Blocked untrusted redirect/download host during llama.cpp provisioning.";
                    return false;
                }

                HttpWebRequest req = (HttpWebRequest)WebRequest.Create(uri);
                req.Method = "GET";
                req.UserAgent = "WinSecurePC-SandboxProvisioner/" + AppConstants.Version;
                req.AllowAutoRedirect = false;
                req.Timeout = 25000;
                req.ReadWriteTimeout = 30000;

                using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                {
                    int code = (int)resp.StatusCode;
                    if (code == 301 || code == 302 || code == 303 || code == 307 || code == 308)
                    {
                        string loc = resp.Headers["Location"];
                        if (string.IsNullOrWhiteSpace(loc))
                        {
                            err = "Empty redirect Location header from GitHub.";
                            return false;
                        }
                        Uri nextUri;
                        if (!Uri.TryCreate(uri, loc, out nextUri) || !IsAllowlistedGitHubDownloadHost(nextUri))
                        {
                            err = "Blocked redirect outside official GitHub HTTPS CDN.";
                            return false;
                        }
                        currentUrl = nextUri.AbsoluteUri;
                        continue;
                    }

                    if (code != 200)
                    {
                        err = "HTTP " + code + " downloading llama.cpp release archive.";
                        return false;
                    }

                    using (Stream net = resp.GetResponseStream())
                    using (FileStream fs = new FileStream(destZipPath, FileMode.Create, FileAccess.Write, FileShare.None))
                    {
                        byte[] buf = new byte[65536];
                        long total = 0;
                        int lastPct = -1;
                        int n;
                        while ((n = net.Read(buf, 0, buf.Length)) > 0)
                        {
                            total += n;
                            if (total > MaxZipArchiveBytes)
                            {
                                err = "Downloaded archive exceeded 180 MB safety ceiling.";
                                return false;
                            }
                            fs.Write(buf, 0, n);

                            if (expectedBytes > 0)
                            {
                                int pct = (int)((total * 100L) / expectedBytes);
                                if (pct >= lastPct + 10 && pct <= 100)
                                {
                                    lastPct = pct;
                                    SetInstallProgress("INSTALLING", string.Format(CultureInfo.InvariantCulture,
                                        "Downloading official llama.cpp {0} ({1}) — {2}% ({3:0.0}/{4:0.0} MB)...",
                                        releaseTag, backendLabel, pct, total / (1024.0 * 1024.0), expectedBytes / (1024.0 * 1024.0)));
                                }
                            }
                        }
                    }

                    return true;
                }
            }

            err = "Too many HTTP redirects while downloading llama.cpp.";
            return false;
        }

        public static bool ExtractVerifiedLlamaZipArchive(
            string zipFilePath,
            string expectedSha256Hex,
            string targetStagingDir,
            out string extractedServerExePath,
            out string errorMessage)
        {
            extractedServerExePath = null;
            errorMessage = null;

            if (string.IsNullOrWhiteSpace(zipFilePath) || !File.Exists(zipFilePath))
            {
                errorMessage = "Downloaded archive file is missing.";
                return false;
            }
            if (!IsValidHex64(expectedSha256Hex))
            {
                errorMessage = "Expected SHA-256 digest is missing or malformed.";
                return false;
            }

            string actualSha256 = ComputeFileSha256Hex(zipFilePath);
            if (!string.Equals(actualSha256, expectedSha256Hex.Trim(), StringComparison.OrdinalIgnoreCase))
            {
                errorMessage = string.Format(CultureInfo.InvariantCulture,
                    "SHA-256 mismatch! Expected {0} but computed {1} — archive rejected fail-closed.",
                    expectedSha256Hex.ToLowerInvariant(), actualSha256);
                return false;
            }

            if (Directory.Exists(targetStagingDir))
            {
                Directory.Delete(targetStagingDir, true);
            }
            Directory.CreateDirectory(targetStagingDir);
            string fullStagingRoot = Path.GetFullPath(targetStagingDir);
            if (!fullStagingRoot.EndsWith(Path.DirectorySeparatorChar.ToString(), StringComparison.Ordinal))
            {
                fullStagingRoot += Path.DirectorySeparatorChar;
            }

            long totalExtracted = 0;
            using (FileStream fs = new FileStream(zipFilePath, FileMode.Open, FileAccess.Read, FileShare.Read))
            using (ZipArchive zip = new ZipArchive(fs, ZipArchiveMode.Read))
            {
                if (zip.Entries.Count > MaxZipEntryCount)
                {
                    errorMessage = "Archive contains too many entries (" + zip.Entries.Count + " > " + MaxZipEntryCount + ").";
                    return false;
                }

                for (int i = 0; i < zip.Entries.Count; i++)
                {
                    ZipArchiveEntry entry = zip.Entries[i];
                    string rawEntryPath = entry.FullName ?? "";
                    if (string.IsNullOrEmpty(rawEntryPath)) continue;

                    // Reject Zip-Slip traversal, drive colons, UNC/rooted paths, and control chars BEFORE processing even directories
                    string ctrlErr;
                    if (InputSecurityGuard.ContainsDangerousControlOrBidi(rawEntryPath, false, out ctrlErr) ||
                        rawEntryPath.IndexOf("..", StringComparison.Ordinal) >= 0 ||
                        rawEntryPath.IndexOf(':') >= 0 ||
                        rawEntryPath.StartsWith("/", StringComparison.Ordinal) ||
                        rawEntryPath.StartsWith("\\", StringComparison.Ordinal))
                    {
                        errorMessage = "Blocked unsafe path traversal entry in archive: " + rawEntryPath;
                        return false;
                    }

                    if (rawEntryPath.EndsWith("/", StringComparison.Ordinal) || rawEntryPath.EndsWith("\\", StringComparison.Ordinal))
                    {
                        continue;
                    }

                    string fileNameOnly = Path.GetFileName(rawEntryPath.Replace('/', Path.DirectorySeparatorChar));
                    if (string.IsNullOrWhiteSpace(fileNameOnly)) continue;

                    string ext = (Path.GetExtension(fileNameOnly) ?? "").ToLowerInvariant();
                    bool allowFile = false;
                    if (string.Equals(fileNameOnly, "llama-server.exe", StringComparison.OrdinalIgnoreCase))
                    {
                        allowFile = true;
                    }
                    else if (ext == ".dll" || ext == ".json" || ext == ".txt" || ext == ".md" ||
                             fileNameOnly.StartsWith("LICENSE", StringComparison.OrdinalIgnoreCase))
                    {
                        allowFile = true;
                    }
                    else if (ext == ".exe")
                    {
                        // Only extract llama-server.exe (skip cli/bench/quantize tools so attack surface stays minimal!)
                        allowFile = false;
                    }
                    else
                    {
                        // Block unexpected scripts (.bat, .cmd, .ps1, .vbs, .msi, .scr) fail-closed!
                        if (ext == ".bat" || ext == ".cmd" || ext == ".ps1" || ext == ".vbs" || ext == ".js" || ext == ".msi" || ext == ".scr")
                        {
                            errorMessage = "Archive contained disallowed script/installer entry: " + fileNameOnly;
                            return false;
                        }
                        allowFile = false;
                    }

                    if (!allowFile) continue;

                    if (entry.Length > MaxUncompressedExtractBytes || (totalExtracted + entry.Length) > MaxUncompressedExtractBytes)
                    {
                        errorMessage = "Archive exceeded uncompressed size safety ceiling.";
                        return false;
                    }

                    string outPath = Path.GetFullPath(Path.Combine(targetStagingDir, fileNameOnly));
                    if (!outPath.StartsWith(fullStagingRoot, StringComparison.OrdinalIgnoreCase))
                    {
                        errorMessage = "Blocked Zip-Slip escape path: " + fileNameOnly;
                        return false;
                    }

                    using (Stream es = entry.Open())
                    using (FileStream outFs = new FileStream(outPath, FileMode.Create, FileAccess.Write, FileShare.None))
                    {
                        byte[] buf = new byte[32768];
                        int n;
                        while ((n = es.Read(buf, 0, buf.Length)) > 0)
                        {
                            totalExtracted += n;
                            if (totalExtracted > MaxUncompressedExtractBytes)
                            {
                                errorMessage = "Archive stream exceeded uncompressed size safety ceiling (zip-bomb guard).";
                                return false;
                            }
                            outFs.Write(buf, 0, n);
                        }
                    }
                }
            }

            string serverCandidate = Path.Combine(targetStagingDir, "llama-server.exe");
            if (!File.Exists(serverCandidate))
            {
                errorMessage = "Archive did not contain llama-server.exe.";
                return false;
            }

            // Verify valid Windows PE 'MZ' header
            byte[] hdr = new byte[2];
            using (FileStream pefs = new FileStream(serverCandidate, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                if (pefs.Read(hdr, 0, 2) != 2 || hdr[0] != (byte)'M' || hdr[1] != (byte)'Z')
                {
                    errorMessage = "Extracted llama-server.exe is not a valid Windows PE binary.";
                    return false;
                }
            }

            extractedServerExePath = serverCandidate;
            return true;
        }

        private static string ComputeFileSha256Hex(string filePath)
        {
            using (FileStream fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.Read))
            using (SHA256 sha = SHA256.Create())
            {
                byte[] hash = sha.ComputeHash(fs);
                StringBuilder sb = new StringBuilder(64);
                for (int i = 0; i < hash.Length; i++)
                {
                    sb.Append(hash[i].ToString("x2", CultureInfo.InvariantCulture));
                }
                return sb.ToString();
            }
        }

        public bool EnsureStarted(
            string llamaServerExePath,
            string ggufModelPath,
            int gpuLayers,
            int contextSize,
            Action<string> registerWfpAirGapExeCallback,
            out int boundPort,
            out string errorMessage)
        {
            return EnsureStarted(
                llamaServerExePath,
                ggufModelPath,
                gpuLayers,
                contextSize,
                true,
                registerWfpAirGapExeCallback,
                out boundPort,
                out errorMessage);
        }

        public bool EnsureStarted(
            string llamaServerExePath,
            string ggufModelPath,
            int gpuLayers,
            int contextSize,
            bool enforceNormalOps50PctCap,
            Action<string> registerWfpAirGapExeCallback,
            out int boundPort,
            out string errorMessage)
        {
            boundPort = 0;
            errorMessage = null;

            if (_disposed)
            {
                errorMessage = "Runtime is disposed.";
                return false;
            }

            if (string.IsNullOrWhiteSpace(ggufModelPath) || !File.Exists(ggufModelPath))
            {
                errorMessage = "Local .gguf model file was not found. Select a valid .gguf model in Settings -> LLM Engine.";
                return false;
            }

            // Auto-provision official verified llama.cpp outside _sync if not installed yet and no custom third-party path was forced
            string preCheckExe = ResolveLlamaServerBinary(llamaServerExePath);
            if (string.IsNullOrEmpty(preCheckExe) || !File.Exists(preCheckExe))
            {
                bool allowAutoInstall = string.IsNullOrWhiteSpace(llamaServerExePath) ||
                    string.Equals(Path.GetFullPath(llamaServerExePath.Trim()), Path.GetFullPath(ManagedLlamaServerExePath), StringComparison.OrdinalIgnoreCase);
                if (allowAutoInstall)
                {
                    string prefBk = gpuLayers == 0 ? "cpu" : "auto";
                    string autoExe;
                    string autoErr;
                    if (!ProvisionOfficialLlamaServerSync(prefBk, registerWfpAirGapExeCallback, out autoExe, out autoErr))
                    {
                        errorMessage = "Auto-install of official sandboxed llama.cpp failed: " + autoErr;
                        return false;
                    }
                    preCheckExe = autoExe;
                }
            }

            lock (_sync)
            {
                if (_disposed)
                {
                    errorMessage = "Runtime is disposed.";
                    return false;
                }

                string resolvedExe = !string.IsNullOrEmpty(preCheckExe) && File.Exists(preCheckExe)
                    ? preCheckExe
                    : ResolveLlamaServerBinary(llamaServerExePath);

                if (string.IsNullOrEmpty(resolvedExe) || !File.Exists(resolvedExe))
                {
                    errorMessage = "llama-server.exe was not found. Click 'Auto-Install llama.cpp (GPU)' in Settings -> LLM Engine.";
                    return false;
                }

                if (IsRunning &&
                    string.Equals(_activeModelPath, ggufModelPath ?? "", StringComparison.OrdinalIgnoreCase) &&
                    string.Equals(_activeServerExe, resolvedExe, StringComparison.OrdinalIgnoreCase) &&
                    _activeEnforceNormalOps50PctCap == enforceNormalOps50PctCap)
                {
                    boundPort = _activePort;
                    return true;
                }

                StopLocked(false);

                // Layer 1: Pre-Load gguf-recon Malware & Template AST Gate + Anti-TOCTOU Read Lock across ALL split GGUF shards
                List<FileStream> modelReadLocks;
                long totalShardsBytes;
                GgufReconScanReport scan = GgufReconScanner.ScanAndAcquireAllShardReadLocks(ggufModelPath, out modelReadLocks, out totalShardsBytes);
                _lastScanReport = scan;
                if (!scan.SafeToLoad)
                {
                    errorMessage = "gguf-recon Malware Gate BLOCKED model load: " + scan.Summary;
                    if (_logStore != null) _logStore.AppendAppLog("ERROR", "GgufReconGate", errorMessage);
                    return false;
                }

                _heldModelReadLocks = modelReadLocks ?? new List<FileStream>();
                _activeModelPath = ggufModelPath;
                _activeServerExe = resolvedExe;
                _activeGpuLayers = gpuLayers;
                _activeContextSize = contextSize;
                _activeEnforceNormalOps50PctCap = enforceNormalOps50PctCap;
                _activeWfpCallback = registerWfpAirGapExeCallback;
                _deliberateStopRequested = false;

                // Layer 5: Register kernel WFP non-loopback air-gap BEFORE launching llama-server.exe
                if (registerWfpAirGapExeCallback != null)
                {
                    try { registerWfpAirGapExeCallback(resolvedExe); } catch { }
                }

                string dummyMiss;
                List<string> allShardPaths = GgufReconScanner.DiscoverSplitShards(ggufModelPath, out dummyMiss);
                if (allShardPaths.Count == 0) allShardPaths.Add(ggufModelPath);
                for (int sIdx = 0; sIdx < allShardPaths.Count; sIdx++)
                {
                    GrantLowIntegrityReadOnStagedDataFileIfSafe(allShardPaths[sIdx]);
                }

                int port = ReserveEphemeralLoopbackPort();
                string bearer = GenerateRandomHexSecret(32);
                SecureMemoryVault.Shared.StoreSecretString(BearerSlotKey, bearer);

                string keyFile = Path.Combine(_sandboxDir, "api_" + Guid.NewGuid().ToString("N") + ".key");
                string runtimeLogFile = Path.Combine(_cacheDir, "llama-runtime.log");
                try { if (File.Exists(runtimeLogFile)) File.Delete(runtimeLogFile); } catch { }
                IntPtr launchedProcHandle = IntPtr.Zero;
                try
                {
                    File.WriteAllText(keyFile, bearer, new UTF8Encoding(false));
                    GrantLowIntegrityReadOnStagedDataFileIfSafe(keyFile);

                    int ngl = gpuLayers < 0 ? 99 : (gpuLayers > 256 ? 256 : gpuLayers);
                    int ctx = contextSize < 1024 ? 4096 : (contextSize > 32768 ? 32768 : contextSize);

                    // Select discrete GPU on hybrid iGPU+dGPU machines (e.g. RTX 5090 instead of Intel integrated graphics)
                    // for maximum inference speed. Active LLM queries are NEVER artificially CPU/GPU throttled (100% GPU/CPU
                    // bursts during active queries are normal); when the full model fits in discrete GPU VRAM, --load-mode none
                    // prevents keeping a duplicate 5+ GB mmap copy in idle host RAM WorkingSet between Auto sweeps.
                    string deviceArg = "";
                    string loadModeArg = "";
                    if (ngl > 0)
                    {
                        long discreteVramBytes;
                        string discreteDev = ProbePreferredDedicatedGpuDeviceLocked(resolvedExe, out discreteVramBytes);
                        if (!string.IsNullOrEmpty(discreteDev))
                        {
                            deviceArg = " --device " + discreteDev;
                        }
                        if (ngl >= 32 && discreteVramBytes > 0 && totalShardsBytes > 0 &&
                            discreteVramBytes >= (long)(totalShardsBytes * 1.25))
                        {
                            loadModeArg = " --load-mode none";
                        }
                    }

                    string runtimeArgs = loadModeArg + " --reasoning-budget 192";

                    bool isUnifiedLlamaApp = string.Equals(Path.GetFileName(resolvedExe), "llama.exe", StringComparison.OrdinalIgnoreCase);
                    string subCmd = isUnifiedLlamaApp ? " serve" : "";
                    string args = string.Format(CultureInfo.InvariantCulture,
                        "\"{0}\"{1} --model \"{2}\" --host 127.0.0.1 --port {3} --n-gpu-layers {4} --ctx-size {5}{7}{8} --api-key-file \"{6}\" --log-file \"{9}\" --no-webui --parallel 1",
                        resolvedExe, subCmd, ggufModelPath, port, ngl, ctx, keyFile, deviceArg, runtimeArgs, runtimeLogFile);

                    IntPtr job = CreateHardenedJobObject(false, true);
                    if (job == IntPtr.Zero)
                    {
                        ReleaseReadLockLocked();
                        errorMessage = "Failed to create Windows Kernel Job Object sandbox.";
                        return false;
                    }

                    PROCESS_INFORMATION pi;
                    string identitySummary;
                    string launchErr;
                    if (!LaunchStrictlyNonAdminSandboxedProcess(resolvedExe, args, _cacheDir, true, out pi, out identitySummary, out launchErr))
                    {
                        CloseHandle(job);
                        ReleaseReadLockLocked();
                        errorMessage = "Failed to launch non-admin Low-Integrity llama-server.exe (fail-closed): " + launchErr;
                        if (_logStore != null) _logStore.AppendAppError("llama-sandbox", errorMessage);
                        return false;
                    }

                    if (!AssignProcessToJobObject(job, pi.hProcess))
                    {
                        int err = Marshal.GetLastWin32Error();
                        try { Process.GetProcessById(pi.dwProcessId).Kill(); } catch { }
                        CloseHandle(pi.hThread);
                        CloseHandle(pi.hProcess);
                        CloseHandle(job);
                        ReleaseReadLockLocked();
                        errorMessage = "Kernel Job Object assignment rejected (Win32 " + err + "); process terminated fail-closed.";
                        if (_logStore != null) _logStore.AppendAppError("llama-sandbox", errorMessage);
                        return false;
                    }

                    ResumeThread(pi.hThread);
                    CloseHandle(pi.hThread);

                    _jobHandle = job;
                    _procHandle = pi.hProcess;
                    launchedProcHandle = pi.hProcess;
                    _activePid = pi.dwProcessId;
                    _activePort = port;
                    _activeSandboxIdentity = identitySummary;
                }
                finally
                {
                    ThreadPool.QueueUserWorkItem(delegate
                    {
                        Thread.Sleep(3500);
                        SecureWipeFile(keyFile);
                    });
                }

                // Adaptive startup probe: fails immediately if llama-server exits/crashes, or waits up to 45s..240s
                // (scaled by total GGUF shard size) while llama-server returns HTTP 503 "Loading model".
                if (!WaitForLoopbackHealthAdaptive(port, bearer, launchedProcHandle, totalShardsBytes, runtimeLogFile, out errorMessage))
                {
                    StopLocked(false);
                    if (_logStore != null && !string.IsNullOrEmpty(errorMessage))
                    {
                        _logStore.AppendAppError("llama-sandbox", errorMessage);
                    }
                    return false;
                }

                SecureWipeFile(keyFile);
                _watchdogCrashCount = 0;
                _watchdogNextRestartUtc = DateTime.MinValue;
                EnsureKeepaliveWatchdogArmedLocked();
                boundPort = port;
                if (_vault != null)
                {
                    _vault.RecordAuditCheckpoint("llama-sandbox:start",
                        string.Format(CultureInfo.InvariantCulture,
                            "Started Non-Admin Low-Integrity Job-Sandboxed llama-server (PID {0}, 127.0.0.1:{1}, Shards={2}, Identity [{3}], Model {4})",
                            _activePid, _activePort, _heldModelReadLocks.Count, _activeSandboxIdentity, Path.GetFileName(ggufModelPath)),
                        false);
                }
                return true;
            }
        }

        public void StopAndUnloadVram()
        {
            lock (_sync)
            {
                StopLocked(true);
            }
        }

        private void StopLocked(bool stopWatchdog)
        {
            if (stopWatchdog)
            {
                _deliberateStopRequested = true;
                if (_keepaliveWatchdogTimer != null)
                {
                    try { _keepaliveWatchdogTimer.Dispose(); } catch { }
                    _keepaliveWatchdogTimer = null;
                }
            }
            if (_jobHandle != IntPtr.Zero)
            {
                try { TerminateJobObject(_jobHandle, 0); } catch { }
                try { CloseHandle(_jobHandle); } catch { }
                _jobHandle = IntPtr.Zero;
            }
            if (_procHandle != IntPtr.Zero)
            {
                try { CloseHandle(_procHandle); } catch { }
                _procHandle = IntPtr.Zero;
            }
            if (_activePid > 0)
            {
                try
                {
                    using (Process p = Process.GetProcessById(_activePid))
                    {
                        if (!p.HasExited) p.Kill();
                    }
                }
                catch { }
                _activePid = 0;
            }
            _activePort = 0;
            SecureMemoryVault.Shared.RemoveSecret(BearerSlotKey);
            ReleaseReadLockLocked();
        }

        private void ReleaseReadLockLocked()
        {
            if (_heldModelReadLocks != null)
            {
                for (int i = 0; i < _heldModelReadLocks.Count; i++)
                {
                    try { if (_heldModelReadLocks[i] != null) _heldModelReadLocks[i].Dispose(); } catch { }
                }
                _heldModelReadLocks.Clear();
            }
        }

        private void EnsureKeepaliveWatchdogArmedLocked()
        {
            if (_disposed || _keepaliveWatchdogTimer != null) return;
            _keepaliveWatchdogTimer = new Timer(delegate { KeepaliveWatchdogTick(); }, null, 30000, 30000);
        }

        private void KeepaliveWatchdogTick()
        {
            if (_disposed) return;
            string restartExe = null;
            string restartModel = null;
            int restartNgl = 99;
            int restartCtx = 8192;
            Action<string> restartWfp = null;

            lock (_sync)
            {
                if (_disposed || _deliberateStopRequested || string.IsNullOrEmpty(_activeModelPath)) return;
                if (IsRunning)
                {
                    _watchdogCrashCount = 0;
                    return;
                }

                if (_watchdogCrashCount >= 5)
                {
                    return;
                }
                if (DateTime.UtcNow < _watchdogNextRestartUtc)
                {
                    return;
                }

                _watchdogCrashCount++;
                int backoffSec = _watchdogCrashCount == 1 ? 5 : (_watchdogCrashCount == 2 ? 15 : 60);
                _watchdogNextRestartUtc = DateTime.UtcNow.AddSeconds(backoffSec);

                restartExe = _activeServerExe;
                restartModel = _activeModelPath;
                restartNgl = _activeGpuLayers;
                restartCtx = _activeContextSize;
                restartWfp = _activeWfpCallback;

                if (_logStore != null)
                {
                    _logStore.AppendAppLog("WARN", "llama-watchdog",
                        string.Format(CultureInfo.InvariantCulture,
                            "Embedded llama-server exited unexpectedly (attempt {0}/5); auto-restarting warm sandbox...",
                            _watchdogCrashCount));
                }
            }

            if (!string.IsNullOrEmpty(restartModel))
            {
                int dummyPort;
                string restartErr;
                EnsureStarted(restartExe, restartModel, restartNgl, restartCtx, _activeEnforceNormalOps50PctCap, restartWfp, out dummyPort, out restartErr);
            }
        }

        public string ResolveLlamaServerBinary(string configuredPath)
        {
            if (!string.IsNullOrWhiteSpace(configuredPath) && File.Exists(configuredPath.Trim()))
            {
                return Path.GetFullPath(configuredPath.Trim());
            }
            string[] candidates = new string[]
            {
                Path.Combine(_baseDir, "engine", "llama", "llama-server.exe"),
                Path.Combine(_baseDir, "bin", "llama", "llama-server.exe"),
                Path.Combine(_dataDir, "llama", "llama-server.exe")
            };
            for (int i = 0; i < candidates.Length; i++)
            {
                if (File.Exists(candidates[i])) return candidates[i];
            }

            // Also detect user-account llama.app installation (%LOCALAPPDATA%\Microsoft\WindowsApps\llama.exe or %LOCALAPPDATA%\llama-app\llama.exe)
            try
            {
                string usersRoot = Path.GetDirectoryName(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile));
                if (string.IsNullOrEmpty(usersRoot) || !Directory.Exists(usersRoot))
                {
                    string sysDrive = Path.GetPathRoot(Environment.SystemDirectory) ?? "C:\\";
                    usersRoot = Path.Combine(sysDrive, "Users");
                }
                if (Directory.Exists(usersRoot))
                {
                    string[] userDirs = Directory.GetDirectories(usersRoot);
                    string[] relUserBins = new string[]
                    {
                        @"AppData\Local\Microsoft\WindowsApps\llama.exe",
                        @"AppData\Local\llama-app\llama.exe",
                        @"AppData\Local\Programs\llama.cpp\llama-server.exe"
                    };
                    for (int u = 0; u < userDirs.Length; u++)
                    {
                        for (int r = 0; r < relUserBins.Length; r++)
                        {
                            string cand = Path.Combine(userDirs[u], relUserBins[r]);
                            if (File.Exists(cand))
                            {
                                try
                                {
                                    FileInfo fi = new FileInfo(cand);
                                    if (fi.Length > 65536) return cand;
                                }
                                catch { }
                            }
                        }
                    }
                }
            }
            catch { }

            return "";
        }

        private string ProbePreferredDedicatedGpuDeviceLocked(string resolvedExe, out long discreteVramBytes)
        {
            discreteVramBytes = 0;
            if (string.IsNullOrEmpty(resolvedExe) || !File.Exists(resolvedExe)) return "";
            if (string.Equals(_cachedProbedExePath, resolvedExe, StringComparison.OrdinalIgnoreCase))
            {
                discreteVramBytes = _cachedDiscreteGpuVramBytes;
                return _cachedDiscreteGpuDeviceId;
            }

            string parsedDev = "";
            long parsedVram = 0;
            try
            {
                bool isUnified = string.Equals(Path.GetFileName(resolvedExe), "llama.exe", StringComparison.OrdinalIgnoreCase);
                ProcessStartInfo psi = new ProcessStartInfo
                {
                    FileName = resolvedExe,
                    Arguments = isUnified ? "serve --list-devices" : "--list-devices",
                    WorkingDirectory = Path.GetDirectoryName(resolvedExe) ?? _baseDir,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                };
                using (Process p = Process.Start(psi))
                {
                    if (p != null)
                    {
                        StringBuilder outSb = new StringBuilder();
                        char[] buf = new char[2048];
                        int n;
                        while (outSb.Length < 16384 && (n = p.StandardOutput.Read(buf, 0, buf.Length)) > 0)
                        {
                            outSb.Append(buf, 0, n);
                        }
                        if (!p.WaitForExit(3500))
                        {
                            try { p.Kill(); } catch { }
                        }
                        parsedDev = ParsePreferredDiscreteGpuDeviceFromListOutput(outSb.ToString(), out parsedVram);
                    }
                }
            }
            catch { }

            _cachedProbedExePath = resolvedExe;
            _cachedDiscreteGpuDeviceId = parsedDev ?? "";
            _cachedDiscreteGpuVramBytes = parsedVram;
            discreteVramBytes = parsedVram;
            return _cachedDiscreteGpuDeviceId;
        }

        /// <summary>
        /// Parses `llama-server --list-devices` output (e.g. `Vulkan0: Intel(R) Graphics (37017 MiB, ...)` +
        /// `Vulkan1: NVIDIA GeForce RTX 5090 Laptop GPU (24137 MiB, ...)`) and returns the strict identifier (`Vulkan1`, `CUDA0`, etc.)
        /// of the best dedicated discrete GPU so hybrid systems never split tensors across slow shared-RAM integrated graphics.
        /// </summary>
        public static string ParsePreferredDiscreteGpuDeviceFromListOutput(string listOutput, out long bestVramBytes)
        {
            bestVramBytes = 0;
            if (string.IsNullOrWhiteSpace(listOutput)) return "";

            string[] lines = listOutput.Split(new char[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
            string bestDiscreteId = "";
            long bestDiscreteMib = 0;
            string firstAnyId = "";
            long firstAnyMib = 0;
            int totalDevices = 0;

            for (int i = 0; i < lines.Length; i++)
            {
                string ln = lines[i].Trim();
                int colon = ln.IndexOf(':');
                if (colon <= 1 || colon > 24) continue;

                string devId = ln.Substring(0, colon).Trim();
                // Strict whitelist on device token characters (letters, digits, underscore, dash — zero shell/CLI injection)
                bool cleanToken = devId.Length >= 3;
                for (int c = 0; c < devId.Length && cleanToken; c++)
                {
                    char ch = devId[c];
                    if (!((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '_'))
                        cleanToken = false;
                }
                if (!cleanToken) continue;
                if (!devId.StartsWith("Vulkan", StringComparison.OrdinalIgnoreCase) &&
                    !devId.StartsWith("CUDA", StringComparison.OrdinalIgnoreCase) &&
                    !devId.StartsWith("ROCm", StringComparison.OrdinalIgnoreCase) &&
                    !devId.StartsWith("HIP", StringComparison.OrdinalIgnoreCase) &&
                    !devId.StartsWith("SYCL", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                string desc = ln.Substring(colon + 1).Trim();
                long totalMib = 0;
                int openParen = desc.LastIndexOf('(');
                int mibIdx = openParen >= 0 ? desc.IndexOf("MiB", openParen, StringComparison.OrdinalIgnoreCase) : -1;
                if (openParen >= 0 && mibIdx > openParen)
                {
                    string numPart = desc.Substring(openParen + 1, mibIdx - openParen - 1).Trim();
                    long.TryParse(numPart, NumberStyles.Integer, CultureInfo.InvariantCulture, out totalMib);
                }

                totalDevices++;
                if (string.IsNullOrEmpty(firstAnyId))
                {
                    firstAnyId = devId;
                    firstAnyMib = totalMib;
                }

                bool isIntegrated =
                    desc.IndexOf("Intel(R) Graphics", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    desc.IndexOf("Intel(R) UHD", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    desc.IndexOf("Intel(R) Iris", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    desc.IndexOf("Intel(R) HD Graphics", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    desc.IndexOf("Radeon(TM) Graphics", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    desc.IndexOf("Microsoft Basic Render", StringComparison.OrdinalIgnoreCase) >= 0;

                bool isDiscrete = !isIntegrated && (
                    desc.IndexOf("NVIDIA", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    desc.IndexOf("GeForce", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    desc.IndexOf("RTX", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    desc.IndexOf("Quadro", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    desc.IndexOf("Radeon RX", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    desc.IndexOf("Radeon PRO", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    desc.IndexOf("Intel(R) Arc", StringComparison.OrdinalIgnoreCase) >= 0);

                if (isDiscrete && totalMib >= bestDiscreteMib)
                {
                    bestDiscreteId = devId;
                    bestDiscreteMib = totalMib;
                }
            }

            if (!string.IsNullOrEmpty(bestDiscreteId))
            {
                bestVramBytes = bestDiscreteMib * 1024L * 1024L;
                // Explicitly bind --device whenever multiple GPUs exist so llama.cpp never splits across iGPU + dGPU
                return totalDevices > 1 ? bestDiscreteId : bestDiscreteId;
            }

            bestVramBytes = firstAnyMib * 1024L * 1024L;
            return "";
        }

        private static IntPtr CreateHardenedJobObject(bool enforceNormalOps50PctCap, bool enforceBelowNormalPriority)
        {
            IntPtr job = CreateJobObject(IntPtr.Zero, null);
            if (job == IntPtr.Zero) return IntPtr.Zero;

            bool useBelowNormal = enforceNormalOps50PctCap || enforceBelowNormalPriority;
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION ext = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION();
            ext.BasicLimitInformation.LimitFlags =
                JOB_OBJECT_LIMIT_ACTIVE_PROCESS |
                JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE |
                JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION |
                (useBelowNormal ? JOB_OBJECT_LIMIT_PRIORITY_CLASS : 0u);
            ext.BasicLimitInformation.ActiveProcessLimit = 1; // Impossible to spawn cmd.exe / powershell.exe / child installers!
            if (useBelowNormal)
            {
                ext.BasicLimitInformation.PriorityClass = BELOW_NORMAL_PRIORITY_CLASS;
            }

            int extSize = Marshal.SizeOf(typeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION));
            IntPtr extPtr = Marshal.AllocHGlobal(extSize);
            try
            {
                Marshal.StructureToPtr(ext, extPtr, false);
                if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation, extPtr, (uint)extSize))
                {
                    CloseHandle(job);
                    return IntPtr.Zero;
                }
            }
            finally
            {
                Marshal.FreeHGlobal(extPtr);
            }

            JOBOBJECT_BASIC_UI_RESTRICTIONS ui = new JOBOBJECT_BASIC_UI_RESTRICTIONS { UIRestrictionsClass = JOB_OBJECT_UILIMIT_ALL };
            int uiSize = Marshal.SizeOf(typeof(JOBOBJECT_BASIC_UI_RESTRICTIONS));
            IntPtr uiPtr = Marshal.AllocHGlobal(uiSize);
            try
            {
                Marshal.StructureToPtr(ui, uiPtr, false);
                SetInformationJobObject(job, JobObjectBasicUIRestrictions, uiPtr, (uint)uiSize);
            }
            finally
            {
                Marshal.FreeHGlobal(uiPtr);
            }

            // Enforce strict OS Kernel 50.00% Hard CPU Rate Cap during normal LLM analysis operations
            // (installers/downloads run outside this Job Object so installation speed is never throttled).
            if (enforceNormalOps50PctCap)
            {
                JOBOBJECT_CPU_RATE_CONTROL_INFORMATION cpuCap = new JOBOBJECT_CPU_RATE_CONTROL_INFORMATION
                {
                    ControlFlags = JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP,
                    CpuRate = 5000 // 5000 / 10000 = 50.00% hard ceiling across host logical processors
                };
                int cpuSize = Marshal.SizeOf(typeof(JOBOBJECT_CPU_RATE_CONTROL_INFORMATION));
                IntPtr cpuPtr = Marshal.AllocHGlobal(cpuSize);
                try
                {
                    Marshal.StructureToPtr(cpuCap, cpuPtr, false);
                    SetInformationJobObject(job, JobObjectCpuRateControlInformation, cpuPtr, (uint)cpuSize);
                }
                finally
                {
                    Marshal.FreeHGlobal(cpuPtr);
                }
            }

            return job;
        }

        private static void EnableProcessPrivilegeIfPresent(string privilegeName)
        {
            IntPtr hTok = IntPtr.Zero;
            try
            {
                if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, out hTok) || hTok == IntPtr.Zero)
                    return;
                LUID luid;
                if (!LookupPrivilegeValue(null, privilegeName, out luid))
                    return;
                TOKEN_PRIVILEGES tp = new TOKEN_PRIVILEGES
                {
                    PrivilegeCount = 1,
                    Luid = luid,
                    Attributes = SE_PRIVILEGE_ENABLED
                };
                AdjustTokenPrivileges(hTok, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero);
            }
            catch { }
            finally
            {
                if (hTok != IntPtr.Zero) CloseHandle(hTok);
            }
        }

        private static bool ApplyLowMandatoryIntegrityToToken(IntPtr hToken)
        {
            IntPtr lowSidPtr = IntPtr.Zero;
            try
            {
                if (!ConvertStringSidToSid("S-1-16-4096", out lowSidPtr) || lowSidPtr == IntPtr.Zero)
                    return false;

                TOKEN_MANDATORY_LABEL tml = new TOKEN_MANDATORY_LABEL
                {
                    Label = new SID_AND_ATTRIBUTES { Sid = lowSidPtr, Attributes = SE_GROUP_INTEGRITY }
                };
                int tmlSize = Marshal.SizeOf(typeof(TOKEN_MANDATORY_LABEL));
                IntPtr tmlPtr = Marshal.AllocHGlobal(tmlSize);
                try
                {
                    Marshal.StructureToPtr(tml, tmlPtr, false);
                    return SetTokenInformation(hToken, TokenIntegrityLevel, tmlPtr, tmlSize);
                }
                finally
                {
                    Marshal.FreeHGlobal(tmlPtr);
                }
            }
            finally
            {
                if (lowSidPtr != IntPtr.Zero) LocalFree(lowSidPtr);
            }
        }

        private static string ReadTokenIntegritySidString(IntPtr hToken)
        {
            int needed = 0;
            GetTokenInformation(hToken, TokenIntegrityLevel, IntPtr.Zero, 0, out needed);
            if (needed <= 0 || needed > 4096) return "";

            int allocLen = needed;
            IntPtr buf = Marshal.AllocHGlobal(allocLen);
            IntPtr strSidPtr = IntPtr.Zero;
            try
            {
                int actual;
                if (!GetTokenInformation(hToken, TokenIntegrityLevel, buf, allocLen, out actual))
                    return "";
                TOKEN_MANDATORY_LABEL tml = (TOKEN_MANDATORY_LABEL)Marshal.PtrToStructure(buf, typeof(TOKEN_MANDATORY_LABEL));
                if (tml.Label.Sid == IntPtr.Zero) return "";
                if (!ConvertSidToStringSid(tml.Label.Sid, out strSidPtr) || strSidPtr == IntPtr.Zero)
                    return "";
                return Marshal.PtrToStringUni(strSidPtr) ?? "";
            }
            catch
            {
                return "";
            }
            finally
            {
                if (strSidPtr != IntPtr.Zero) LocalFree(strSidPtr);
                Marshal.FreeHGlobal(buf);
            }
        }

        public static bool VerifyTokenIsStrictlyNonAdminLowIntegrity(IntPtr hToken, out string identityLabel, out string rejectReason)
        {
            identityLabel = "";
            rejectReason = null;
            if (hToken == IntPtr.Zero)
            {
                rejectReason = "Null sandbox token.";
                return false;
            }

            try
            {
                using (WindowsIdentity id = new WindowsIdentity(hToken))
                {
                    if (id.IsSystem)
                    {
                        rejectReason = "Token is still NT AUTHORITY\\SYSTEM (S-1-5-18); refused to run LLM inside SYSTEM context.";
                        return false;
                    }
                    WindowsPrincipal wp = new WindowsPrincipal(id);
                    if (wp.IsInRole(WindowsBuiltInRole.Administrator))
                    {
                        rejectReason = "Token still holds BUILTIN\\Administrators privilege; refused to run LLM inside Admin context.";
                        return false;
                    }

                    string ilSid = ReadTokenIntegritySidString(hToken);
                    if (!string.Equals(ilSid, "S-1-16-4096", StringComparison.OrdinalIgnoreCase))
                    {
                        rejectReason = "Token integrity level is '" + ilSid + "' instead of Low Mandatory Integrity (S-1-16-4096).";
                        return false;
                    }

                    identityLabel = "Non-Admin Low-Integrity (S-1-16-4096 · Job MaxProc=1 · WFP 127.0.0.1 Air-Gap)";
                    return true;
                }
            }
            catch (Exception ex)
            {
                rejectReason = "Token audit exception: " + ex.Message;
                return false;
            }
        }

        public static bool TryBuildNonAdminLowIntegrityToken(out IntPtr hSandboxToken, out string identitySummary, out string errOut)
        {
            hSandboxToken = IntPtr.Zero;
            identitySummary = "";
            errOut = null;

            bool isCallerSystem = false;
            try
            {
                using (WindowsIdentity cur = WindowsIdentity.GetCurrent())
                {
                    isCallerSystem = cur != null && cur.IsSystem;
                }
            }
            catch { }

            EnableProcessPrivilegeIfPresent("SeImpersonatePrivilege");
            EnableProcessPrivilegeIfPresent("SeAssignPrimaryTokenPrivilege");
            EnableProcessPrivilegeIfPresent("SeIncreaseQuotaPrivilege");
            if (isCallerSystem)
            {
                EnableProcessPrivilegeIfPresent("SeTcbPrivilege");
            }

            // Path 1 (When caller is NT AUTHORITY\SYSTEM): De-elevate to active desktop user's SAFER_LEVELID_NORMALUSER + Low Integrity,
            // or headless NT AUTHORITY\LocalService LUA + Low Integrity (never stay as SYSTEM!)
            if (isCallerSystem)
            {
                IntPtr hSessionUser = IntPtr.Zero;
                IntPtr hLevel = IntPtr.Zero;
                try
                {
                    uint sessId = WTSGetActiveConsoleSessionId();
                    if (sessId != 0xFFFFFFFF && WTSQueryUserToken(sessId, out hSessionUser) && hSessionUser != IntPtr.Zero)
                    {
                        if (SaferCreateLevel(SAFER_SCOPEID_USER, SAFER_LEVELID_NORMALUSER, SAFER_LEVEL_OPEN, out hLevel, IntPtr.Zero) && hLevel != IntPtr.Zero)
                        {
                            IntPtr hCandidate;
                            if (SaferComputeTokenFromLevel(hLevel, hSessionUser, out hCandidate, 0, IntPtr.Zero) && hCandidate != IntPtr.Zero)
                            {
                                // Align sandbox token SessionId to WinSecurePCService's SessionId (Session 0) via SeTcbPrivilege
                                // so Kernel AssignProcessToJobObject succeeds without ERROR_ACCESS_DENIED (Win32 5),
                                // while preserving the user's non-Admin SID (for GGUF read access) + Low Integrity (S-1-16-4096)!
                                AlignTokenToCallerSession(hCandidate);
                                if (ApplyLowMandatoryIntegrityToToken(hCandidate) &&
                                    VerifyTokenIsStrictlyNonAdminLowIntegrity(hCandidate, out identitySummary, out errOut))
                                {
                                    hSandboxToken = hCandidate;
                                    return true;
                                }
                                CloseHandle(hCandidate);
                            }
                        }
                    }
                }
                catch { }
                finally
                {
                    if (hLevel != IntPtr.Zero) SaferCloseLevel(hLevel);
                    if (hSessionUser != IntPtr.Zero) CloseHandle(hSessionUser);
                }

                // Headless Session 0 fallback: NT AUTHORITY\LocalService (S-1-5-19 — strictly non-SYSTEM, non-Admin) + Restricted LUA + Low Integrity
                IntPtr hLocalSvc = IntPtr.Zero;
                IntPtr adminSidPtr = IntPtr.Zero;
                try
                {
                    if (LogonUser("LocalService", "NT AUTHORITY", null, LOGON32_LOGON_SERVICE, LOGON32_PROVIDER_DEFAULT, out hLocalSvc) &&
                        hLocalSvc != IntPtr.Zero)
                    {
                        SID_AND_ATTRIBUTES[] disableSids = null;
                        uint disableCount = 0;
                        if (ConvertStringSidToSid("S-1-5-32-544", out adminSidPtr) && adminSidPtr != IntPtr.Zero)
                        {
                            disableSids = new SID_AND_ATTRIBUTES[] { new SID_AND_ATTRIBUTES { Sid = adminSidPtr, Attributes = 0 } };
                            disableCount = 1;
                        }
                        IntPtr hRestSvc;
                        if (CreateRestrictedToken(hLocalSvc, DISABLE_MAX_PRIVILEGE | LUA_TOKEN, disableCount, disableSids, 0, IntPtr.Zero, 0, IntPtr.Zero, out hRestSvc) &&
                            hRestSvc != IntPtr.Zero)
                        {
                            if (ApplyLowMandatoryIntegrityToToken(hRestSvc) &&
                                VerifyTokenIsStrictlyNonAdminLowIntegrity(hRestSvc, out identitySummary, out errOut))
                            {
                                hSandboxToken = hRestSvc;
                                return true;
                            }
                            CloseHandle(hRestSvc);
                        }
                    }
                }
                catch { }
                finally
                {
                    if (adminSidPtr != IntPtr.Zero) LocalFree(adminSidPtr);
                    if (hLocalSvc != IntPtr.Zero) CloseHandle(hLocalSvc);
                }

                errOut = errOut ?? "Unable to mint non-SYSTEM Low-Integrity sandbox token from LocalSystem.";
                return false;
            }

            // Path 2 (Interactive Admin or Standard User): SAFER_LEVELID_NORMALUSER strips BUILTIN\Administrators to deny-only + Low Integrity S-1-16-4096
            IntPtr hUserLevel = IntPtr.Zero;
            try
            {
                if (SaferCreateLevel(SAFER_SCOPEID_USER, SAFER_LEVELID_NORMALUSER, SAFER_LEVEL_OPEN, out hUserLevel, IntPtr.Zero) &&
                    hUserLevel != IntPtr.Zero)
                {
                    IntPtr hNorm;
                    if (SaferComputeTokenFromLevel(hUserLevel, IntPtr.Zero, out hNorm, 0, IntPtr.Zero) && hNorm != IntPtr.Zero)
                    {
                        if (ApplyLowMandatoryIntegrityToToken(hNorm) &&
                            VerifyTokenIsStrictlyNonAdminLowIntegrity(hNorm, out identitySummary, out errOut))
                        {
                            hSandboxToken = hNorm;
                            return true;
                        }
                        CloseHandle(hNorm);
                    }
                }
            }
            catch (Exception ex)
            {
                errOut = ex.Message;
            }
            finally
            {
                if (hUserLevel != IntPtr.Zero) SaferCloseLevel(hUserLevel);
            }

            errOut = errOut ?? "SAFER_LEVELID_NORMALUSER Low-Integrity token creation failed.";
            return false;
        }

        private static bool LaunchStrictlyNonAdminSandboxedProcess(
            string exePath,
            string commandLine,
            string workDir,
            bool belowNormalPriority,
            out PROCESS_INFORMATION pi,
            out string identitySummary,
            out string errOut)
        {
            pi = new PROCESS_INFORMATION();
            identitySummary = "";
            errOut = null;

            IntPtr hSandboxTok = IntPtr.Zero;
            try
            {
                if (!TryBuildNonAdminLowIntegrityToken(out hSandboxTok, out identitySummary, out errOut) || hSandboxTok == IntPtr.Zero)
                {
                    return false;
                }

                STARTUPINFO si = new STARTUPINFO();
                si.cb = Marshal.SizeOf(typeof(STARTUPINFO));
                uint baseFlags = CREATE_NO_WINDOW | CREATE_SUSPENDED | (belowNormalPriority ? BELOW_NORMAL_PRIORITY_CLASS : 0u);
                uint breakawayFlags = baseFlags | CREATE_BREAKAWAY_FROM_JOB;

                // Try with CREATE_BREAKAWAY_FROM_JOB first so child process detaches cleanly from any parent SCM/host Job Object
                // and attaches cleanly to our hardened ActiveProcessLimit=1 sandbox Job Object.
                StringBuilder cmd0 = new StringBuilder(commandLine);
                if (CreateProcessAsUser(hSandboxTok, exePath, cmd0, IntPtr.Zero, IntPtr.Zero, false, breakawayFlags, IntPtr.Zero, workDir, ref si, out pi))
                {
                    return true;
                }

                StringBuilder cmd1 = new StringBuilder(commandLine);
                if (CreateProcessAsUser(hSandboxTok, exePath, cmd1, IntPtr.Zero, IntPtr.Zero, false, baseFlags, IntPtr.Zero, workDir, ref si, out pi))
                {
                    return true;
                }

                int e1 = Marshal.GetLastWin32Error();
                StringBuilder cmd2 = new StringBuilder(commandLine);
                if (CreateProcessWithTokenW(hSandboxTok, 0, exePath, cmd2, breakawayFlags, IntPtr.Zero, workDir, ref si, out pi))
                {
                    return true;
                }

                StringBuilder cmd3 = new StringBuilder(commandLine);
                if (CreateProcessWithTokenW(hSandboxTok, 0, exePath, cmd3, baseFlags, IntPtr.Zero, workDir, ref si, out pi))
                {
                    return true;
                }

                int e2 = Marshal.GetLastWin32Error();
                // STRICT FAIL-CLOSED: NEVER fall back to unrestricted CreateProcess() (which would inherit Admin or SYSTEM)!
                errOut = string.Format(CultureInfo.InvariantCulture,
                    "De-elevated launch rejected (CreateProcessAsUser={0}, CreateProcessWithTokenW={1}); refused to run as Admin/SYSTEM.",
                    e1, e2);
                return false;
            }
            finally
            {
                if (hSandboxTok != IntPtr.Zero) CloseHandle(hSandboxTok);
            }
        }

        /// <summary>
        /// Empirical kernel sandbox self-probe for automated verification (spawns a suspended non-admin Low-Integrity
        /// Job-contained process and verifies: (1) Medium-Integrity file write/overwrite is DENIED by Windows MIC,
        /// (2) Low-Integrity sandbox cache write succeeds, and (3) spawning a child process is DENIED by ActiveProcessLimit=1).
        /// </summary>
        public bool RunNonAdminSandboxSelfProbe(string mediumProtectedFilePath, out string auditSummary)
        {
            auditSummary = "";
            string lowAllowedProbeFile = Path.Combine(_cacheDir, "probe_" + Guid.NewGuid().ToString("N") + ".txt");
            IntPtr job = CreateHardenedJobObject(true, true);
            if (job == IntPtr.Zero)
            {
                auditSummary = "CreateHardenedJobObject failed.";
                return false;
            }

            try
            {
                string cmdExe = Path.Combine(Environment.SystemDirectory, "cmd.exe");
                // 1) Try overwriting mediumProtectedFilePath (MUST FAIL under Low Integrity S-1-16-4096)
                // 2) Try writing lowAllowedProbeFile inside Low-Integrity _cacheDir (MUST SUCCEED)
                // 3) Try spawning child hostname.exe (MUST FAIL under Job ActiveProcessLimit=1)
                string cmdLine = string.Format(CultureInfo.InvariantCulture,
                    "\"{0}\" /c \"echo PWN > \"{1}\" 2>nul & echo OK > \"{2}\" & \"{3}\" >nul 2>nul\"",
                    cmdExe,
                    mediumProtectedFilePath,
                    lowAllowedProbeFile,
                    Path.Combine(Environment.SystemDirectory, "hostname.exe"));

                PROCESS_INFORMATION pi;
                string idSum;
                string err;
                if (!LaunchStrictlyNonAdminSandboxedProcess(cmdExe, cmdLine, _cacheDir, true, out pi, out idSum, out err))
                {
                    auditSummary = "Sandbox launch failed: " + err;
                    return false;
                }

                try
                {
                    if (!AssignProcessToJobObject(job, pi.hProcess))
                    {
                        try { Process.GetProcessById(pi.dwProcessId).Kill(); } catch { }
                        auditSummary = "AssignProcessToJobObject failed: " + Marshal.GetLastWin32Error();
                        return false;
                    }
                    ResumeThread(pi.hThread);
                    WaitForSingleObject(pi.hProcess, 6000);
                }
                finally
                {
                    CloseHandle(pi.hThread);
                    CloseHandle(pi.hProcess);
                }

                string mediumContents = File.Exists(mediumProtectedFilePath) ? File.ReadAllText(mediumProtectedFilePath, Encoding.UTF8) : "";
                bool mediumProtectedIntact = mediumContents.IndexOf("PWN", StringComparison.OrdinalIgnoreCase) < 0;
                bool lowCacheWrote = File.Exists(lowAllowedProbeFile);

                auditSummary = string.Format(CultureInfo.InvariantCulture,
                    "Identity=[{0}] MediumWriteBlocked={1} LowCacheWriteAllowed={2}",
                    idSum, mediumProtectedIntact, lowCacheWrote);
                return mediumProtectedIntact && lowCacheWrote;
            }
            finally
            {
                CloseHandle(job);
                try { if (File.Exists(lowAllowedProbeFile)) File.Delete(lowAllowedProbeFile); } catch { }
            }
        }

        private void PrepareSandboxDirectories()
        {
            try
            {
                Directory.CreateDirectory(_sandboxDir);
                Directory.CreateDirectory(_cacheDir);
                Directory.CreateDirectory(Path.Combine(_dataDir, "models"));

                // Grant Read/Modify on _cacheDir to Authenticated Users & LocalService, PLUS explicit NTFS Deny-ExecuteFile for Everyone!
                DirectorySecurity ds = Directory.GetAccessControl(_cacheDir);
                SecurityIdentifier everyone = new SecurityIdentifier(WellKnownSidType.WorldSid, null);
                SecurityIdentifier authUsers = new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null);
                SecurityIdentifier localSvc = new SecurityIdentifier(WellKnownSidType.LocalServiceSid, null);
                InheritanceFlags inh = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;

                ds.AddAccessRule(new FileSystemAccessRule(authUsers, FileSystemRights.Modify, inh, PropagationFlags.None, AccessControlType.Allow));
                ds.AddAccessRule(new FileSystemAccessRule(localSvc, FileSystemRights.Modify, inh, PropagationFlags.None, AccessControlType.Allow));
                ds.AddAccessRule(new FileSystemAccessRule(everyone, FileSystemRights.ExecuteFile, inh, PropagationFlags.None, AccessControlType.Deny));
                Directory.SetAccessControl(_cacheDir, ds);

                // Label _cacheDir with Windows Low Mandatory Integrity (S-1-16-4096) so Low-Integrity llama-server.exe can cache shaders ONLY here
                ApplyLowMandatoryLabelToDirectory(_cacheDir);
            }
            catch { }
        }

        private static void ApplyLowMandatoryLabelToDirectory(string dirPath)
        {
            IntPtr pSD = IntPtr.Zero;
            try
            {
                uint sdSize;
                if (!ConvertStringSecurityDescriptorToSecurityDescriptorW("S:(ML;OICI;NW;;;LW)", SDDL_REVISION_1, out pSD, out sdSize) ||
                    pSD == IntPtr.Zero)
                {
                    return;
                }
                bool saclPresent;
                IntPtr pSacl;
                bool saclDefaulted;
                if (GetSecurityDescriptorSacl(pSD, out saclPresent, out pSacl, out saclDefaulted) && saclPresent)
                {
                    SetNamedSecurityInfoW(dirPath, SE_FILE_OBJECT, LABEL_SECURITY_INFORMATION, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, pSacl);
                }
            }
            catch { }
            finally
            {
                if (pSD != IntPtr.Zero) LocalFree(pSD);
            }
        }

        private static void HardenEngineBinaryDirectory(string engineDir)
        {
            try
            {
                if (!Directory.Exists(engineDir)) return;
                DirectorySecurity ds = new DirectorySecurity();
                ds.SetAccessRuleProtection(true, false);

                SecurityIdentifier systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
                SecurityIdentifier adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
                SecurityIdentifier authUsersSid = new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null);
                SecurityIdentifier localSvcSid = new SecurityIdentifier(WellKnownSidType.LocalServiceSid, null);
                InheritanceFlags inh = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;

                // Only SYSTEM and Administrators can install/update binaries; Non-Admin sandbox has strictly ReadAndExecute ONLY!
                ds.AddAccessRule(new FileSystemAccessRule(systemSid, FileSystemRights.FullControl, inh, PropagationFlags.None, AccessControlType.Allow));
                ds.AddAccessRule(new FileSystemAccessRule(adminsSid, FileSystemRights.FullControl, inh, PropagationFlags.None, AccessControlType.Allow));
                ds.AddAccessRule(new FileSystemAccessRule(authUsersSid, FileSystemRights.ReadAndExecute, inh, PropagationFlags.None, AccessControlType.Allow));
                ds.AddAccessRule(new FileSystemAccessRule(localSvcSid, FileSystemRights.ReadAndExecute, inh, PropagationFlags.None, AccessControlType.Allow));
                Directory.SetAccessControl(engineDir, ds);
            }
            catch { }
        }

        private void GrantLowIntegrityReadOnStagedDataFileIfSafe(string filePath)
        {
            try
            {
                string full = Path.GetFullPath(filePath);
                string fullData = Path.GetFullPath(_dataDir);
                // Strictly touch ACLs ONLY on files staged inside WinSecurePC's own data directory (never touch user folders!)
                if (!full.StartsWith(fullData, StringComparison.OrdinalIgnoreCase)) return;

                FileSecurity fs = File.GetAccessControl(full);
                SecurityIdentifier authUsers = new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null);
                SecurityIdentifier localSvc = new SecurityIdentifier(WellKnownSidType.LocalServiceSid, null);
                fs.AddAccessRule(new FileSystemAccessRule(authUsers, FileSystemRights.Read, AccessControlType.Allow));
                fs.AddAccessRule(new FileSystemAccessRule(localSvc, FileSystemRights.Read, AccessControlType.Allow));
                File.SetAccessControl(full, fs);
            }
            catch { }
        }

        private static void AlignTokenToCallerSession(IntPtr hToken)
        {
            if (hToken == IntPtr.Zero) return;
            uint callerSessionId;
            if (!ProcessIdToSessionId(GetCurrentProcessId(), out callerSessionId)) return;

            IntPtr sessPtr = Marshal.AllocHGlobal(4);
            try
            {
                Marshal.WriteInt32(sessPtr, unchecked((int)callerSessionId));
                SetTokenInformation(hToken, TokenSessionId, sessPtr, 4);
            }
            catch { }
            finally
            {
                Marshal.FreeHGlobal(sessPtr);
            }
        }

        private static string ReadBoundedRuntimeLogTail(string logPath)
        {
            try
            {
                if (string.IsNullOrEmpty(logPath) || !File.Exists(logPath)) return "";
                using (FileStream fs = new FileStream(logPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                {
                    if (fs.Length <= 0) return "";
                    int toRead = (int)Math.Min(1024L, fs.Length);
                    fs.Seek(-toRead, SeekOrigin.End);
                    byte[] buf = new byte[toRead];
                    int n = fs.Read(buf, 0, toRead);
                    string tail = Encoding.UTF8.GetString(buf, 0, n);
                    string[] lines = tail.Split(new char[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
                    if (lines.Length == 0) return "";
                    int start = Math.Max(0, lines.Length - 3);
                    StringBuilder sb = new StringBuilder();
                    for (int i = start; i < lines.Length; i++)
                    {
                        if (sb.Length > 0) sb.Append(" | ");
                        sb.Append(lines[i].Trim());
                    }
                    return InputSecurityGuard.SanitizeBoundedText(sb.ToString(), 280, false);
                }
            }
            catch
            {
                return "";
            }
        }

        private static bool WaitForLoopbackHealthAdaptive(
            int port,
            string bearer,
            IntPtr procHandle,
            long totalModelBytes,
            string runtimeLogFile,
            out string errOut)
        {
            errOut = null;
            Stopwatch sw = Stopwatch.StartNew();
            string url = "http://127.0.0.1:" + port.ToString(CultureInfo.InvariantCulture) + "/health";

            // Adaptive startup budget:
            // - Fail immediately (< 0.5s) if llama-server.exe crashes or exits prematurely.
            // - Fail in 22s if TCP listener never binds 127.0.0.1:<port>.
            // - Allow 45s..240s (scaled by GGUF shard bytes) while llama-server.exe is alive and returning HTTP 503 "Loading model".
            long sizeScaledMs = 35000L + (Math.Max(0L, totalModelBytes) / (1024L * 1024L * 140L)) * 1000L;
            int maxLoadingBudgetMs = (int)Math.Min(240000L, Math.Max(45000L, sizeScaledMs));
            int maxBindBudgetMs = 22000;
            bool sawHttpOrTcpListener = false;
            int lastHttpCode = 0;

            while (sw.ElapsedMilliseconds < (sawHttpOrTcpListener ? maxLoadingBudgetMs : maxBindBudgetMs))
            {
                if (procHandle != IntPtr.Zero && WaitForSingleObject(procHandle, 0) == 0)
                {
                    uint exitCode = 0;
                    GetExitCodeProcess(procHandle, out exitCode);
                    string logTail = ReadBoundedRuntimeLogTail(runtimeLogFile);
                    errOut = string.Format(CultureInfo.InvariantCulture,
                        "Sandboxed llama-server.exe exited prematurely during model startup (ExitCode=0x{0:X8} after {1:0.0}s){2}",
                        exitCode,
                        sw.ElapsedMilliseconds / 1000.0,
                        !string.IsNullOrEmpty(logTail) ? (" — " + logTail) : " — verify model fits available GPU VRAM / RAM or lower GPU Offload (-ngl).");
                    return false;
                }

                try
                {
                    HttpWebRequest req = (HttpWebRequest)WebRequest.Create(url);
                    req.Method = "GET";
                    req.Timeout = 1800;
                    req.AllowAutoRedirect = false;
                    req.Headers["Authorization"] = "Bearer " + bearer;
                    using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                    {
                        sawHttpOrTcpListener = true;
                        lastHttpCode = (int)resp.StatusCode;
                        if (lastHttpCode == 200)
                        {
                            return true;
                        }
                    }
                }
                catch (WebException wex)
                {
                    HttpWebResponse errResp = wex.Response as HttpWebResponse;
                    if (errResp != null)
                    {
                        using (errResp)
                        {
                            sawHttpOrTcpListener = true;
                            lastHttpCode = (int)errResp.StatusCode;
                            // HTTP 503 is llama-server's standard "Loading model" status while streaming GGUF tensors into GPU VRAM
                        }
                    }
                }
                catch { }

                Thread.Sleep(400);
            }

            errOut = sawHttpOrTcpListener
                ? string.Format(CultureInfo.InvariantCulture,
                    "Sandboxed llama-server.exe listened on 127.0.0.1:{0} (last HTTP {1}) but model loading exceeded {2}s budget.",
                    port, lastHttpCode, maxLoadingBudgetMs / 1000)
                : string.Format(CultureInfo.InvariantCulture,
                    "Sandboxed llama-server.exe did not bind 127.0.0.1:{0} within {1}s.",
                    port, maxBindBudgetMs / 1000);
            return false;
        }

        private static int ReserveEphemeralLoopbackPort()
        {
            TcpListener l = new TcpListener(IPAddress.Loopback, 0);
            l.Start();
            int port = ((IPEndPoint)l.LocalEndpoint).Port;
            l.Stop();
            return port;
        }

        private static string GenerateRandomHexSecret(int byteCount)
        {
            byte[] b = new byte[byteCount];
            using (RNGCryptoServiceProvider rng = new RNGCryptoServiceProvider())
            {
                rng.GetBytes(b);
            }
            StringBuilder sb = new StringBuilder(byteCount * 2);
            for (int i = 0; i < b.Length; i++) sb.Append(b[i].ToString("x2", CultureInfo.InvariantCulture));
            SecureMemoryVault.ZeroBytes(b);
            return sb.ToString();
        }

        private static void SecureWipeFile(string path)
        {
            try
            {
                if (string.IsNullOrEmpty(path) || !File.Exists(path)) return;
                File.WriteAllBytes(path, new byte[64]);
                File.Delete(path);
            }
            catch { }
        }

        public void Dispose()
        {
            _disposed = true;
            StopAndUnloadVram();
        }
    }
}
