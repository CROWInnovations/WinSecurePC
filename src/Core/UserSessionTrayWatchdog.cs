using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace WinSecurePC.Core
{
    /// <summary>
    /// Service-side Interactive Desktop Session System Tray Watchdog.
    /// Ensures that whenever WinSecurePCService is running, every active logged-in Windows desktop session
    /// (Console or RDP, SessionId &gt; 0 with explorer.exe shell ready) keeps WinSecurePC.exe --tray running
    /// in the System Tray under that user's own standard desktop token (never LocalSystem).
    /// Respects deliberate Administrator "Exit Tray Icon (Admin)" pause per session until manual relaunch or re-login.
    /// </summary>
    public sealed class UserSessionTrayWatchdog : IDisposable
    {
        private const uint MAXIMUM_ALLOWED = 0x02000000;
        private const int SecurityImpersonation = 2;
        private const int TokenPrimary = 1;
        private const uint CREATE_UNICODE_ENVIRONMENT = 0x00000400;

        private enum WTS_CONNECTSTATE_CLASS
        {
            WTSActive = 0,
            WTSConnected = 1,
            WTSConnectQuery = 2,
            WTSShadow = 3,
            WTSDisconnected = 4,
            WTSIdle = 5,
            WTSListen = 6,
            WTSReset = 7,
            WTSDown = 8,
            WTSInit = 9
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WTS_SESSION_INFOW
        {
            public int SessionId;
            public IntPtr pWinStationName;
            public WTS_CONNECTSTATE_CLASS State;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct STARTUPINFOW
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

        [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool WTSEnumerateSessionsW(
            IntPtr hServer,
            int Reserved,
            int Version,
            out IntPtr ppSessionInfo,
            out int pCount);

        [DllImport("wtsapi32.dll")]
        private static extern void WTSFreeMemory(IntPtr pMemory);

        [DllImport("wtsapi32.dll", SetLastError = true)]
        private static extern bool WTSQueryUserToken(uint SessionId, out IntPtr phToken);

        [DllImport("kernel32.dll")]
        private static extern uint WTSGetActiveConsoleSessionId();

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool DuplicateTokenEx(
            IntPtr hExistingToken,
            uint dwDesiredAccess,
            IntPtr lpTokenAttributes,
            int ImpersonationLevel,
            int TokenType,
            out IntPtr phNewToken);

        [DllImport("userenv.dll", SetLastError = true)]
        private static extern bool CreateEnvironmentBlock(out IntPtr lpEnvironment, IntPtr hToken, bool bInherit);

        [DllImport("userenv.dll", SetLastError = true)]
        private static extern bool DestroyEnvironmentBlock(IntPtr lpEnvironment);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool CreateProcessAsUserW(
            IntPtr hToken,
            string lpApplicationName,
            StringBuilder lpCommandLine,
            IntPtr lpProcessAttributes,
            IntPtr lpThreadAttributes,
            bool bInheritHandles,
            uint dwCreationFlags,
            IntPtr lpEnvironment,
            string lpCurrentDirectory,
            ref STARTUPINFOW lpStartupInfo,
            out PROCESS_INFORMATION lpProcessInformation);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr hObject);

        private sealed class AdminPauseState
        {
            public int ExitingPid;
            public DateTime PausedUtc;
        }

        private readonly string _serviceBinDir;
        private readonly EventLogStore _logStore;
        private readonly object _stateLock = new object();
        private readonly Dictionary<int, AdminPauseState> _adminPausedSessions = new Dictionary<int, AdminPauseState>();
        private readonly Dictionary<int, DateTime> _lastSpawnAttemptUtc = new Dictionary<int, DateTime>();
        private Timer _timer;
        private int _checking;
        private volatile bool _disposed;

        public const double SpawnCooldownSeconds = 14.0;

        public UserSessionTrayWatchdog(string serviceBinDir, EventLogStore logStore)
        {
            _serviceBinDir = !string.IsNullOrEmpty(serviceBinDir) ? Path.GetFullPath(serviceBinDir) : "";
            _logStore = logStore;
        }

        public void Start()
        {
            if (_disposed || _timer != null) return;
            _timer = new Timer(OnWatchdogTick, null, 3500, 6000);
        }

        public void SetSessionAdminPaused(int sessionId, bool paused, int exitingPid)
        {
            if (sessionId <= 0) return;
            lock (_stateLock)
            {
                if (paused)
                {
                    _adminPausedSessions[sessionId] = new AdminPauseState
                    {
                        ExitingPid = exitingPid,
                        PausedUtc = DateTime.UtcNow
                    };
                }
                else
                {
                    _adminPausedSessions.Remove(sessionId);
                    _lastSpawnAttemptUtc.Remove(sessionId);
                }
            }
        }

        public bool IsSessionAdminPaused(int sessionId)
        {
            lock (_stateLock)
            {
                return _adminPausedSessions.ContainsKey(sessionId);
            }
        }

        /// <summary>
        /// Pure decision logic exposed for deterministic self-testing of session state, cooldowns, build locks, and Admin pause lifecycle.
        /// </summary>
        public bool ShouldSpawnTrayForSessionDecision(
            int sessionId,
            bool explorerShellRunning,
            IList<int> runningWinSecurePcPidsInSession,
            bool buildLockActive,
            DateTime nowUtc)
        {
            if (sessionId <= 0 || !explorerShellRunning || buildLockActive) return false;

            bool hasActiveTray = runningWinSecurePcPidsInSession != null && runningWinSecurePcPidsInSession.Count > 0;
            lock (_stateLock)
            {
                AdminPauseState pause;
                if (_adminPausedSessions.TryGetValue(sessionId, out pause) && pause != null)
                {
                    if (hasActiveTray)
                    {
                        // Clear Admin pause only when a brand-new WinSecurePC process (not the exiting PID) has been launched by the user
                        bool newInstanceDetected = false;
                        for (int i = 0; i < runningWinSecurePcPidsInSession.Count; i++)
                        {
                            int pid = runningWinSecurePcPidsInSession[i];
                            if (pid > 0 && pid != pause.ExitingPid && (nowUtc - pause.PausedUtc).TotalSeconds >= 2.0)
                            {
                                newInstanceDetected = true;
                                break;
                            }
                        }
                        if (newInstanceDetected)
                        {
                            _adminPausedSessions.Remove(sessionId);
                        }
                    }
                    return false;
                }

                if (hasActiveTray)
                {
                    return false;
                }

                DateTime lastAttempt;
                if (_lastSpawnAttemptUtc.TryGetValue(sessionId, out lastAttempt) &&
                    (nowUtc - lastAttempt).TotalSeconds < SpawnCooldownSeconds)
                {
                    return false;
                }

                _lastSpawnAttemptUtc[sessionId] = nowUtc;
                return true;
            }
        }

        public void PruneLoggedOffSessions(ISet<int> existingSessionIds)
        {
            if (existingSessionIds == null) return;
            lock (_stateLock)
            {
                List<int> stalePaused = new List<int>();
                foreach (int sid in _adminPausedSessions.Keys)
                {
                    if (!existingSessionIds.Contains(sid)) stalePaused.Add(sid);
                }
                for (int i = 0; i < stalePaused.Count; i++) _adminPausedSessions.Remove(stalePaused[i]);

                List<int> staleAttempts = new List<int>();
                foreach (int sid in _lastSpawnAttemptUtc.Keys)
                {
                    if (!existingSessionIds.Contains(sid)) staleAttempts.Add(sid);
                }
                for (int i = 0; i < staleAttempts.Count; i++) _lastSpawnAttemptUtc.Remove(staleAttempts[i]);
            }
        }

        private bool IsBuildStagingLockActive(DateTime nowUtc)
        {
            if (string.IsNullOrEmpty(_serviceBinDir)) return false;
            try
            {
                string lockFile = Path.Combine(_serviceBinDir, ".building.lock");
                if (File.Exists(lockFile))
                {
                    DateTime lw = File.GetLastWriteTimeUtc(lockFile);
                    if (Math.Abs((nowUtc - lw).TotalSeconds) < 90.0)
                    {
                        return true;
                    }
                }
            }
            catch { }
            return false;
        }

        private bool TryResolveCanonicalTrayBinary(out string canonicalExePath)
        {
            canonicalExePath = null;
            if (string.IsNullOrEmpty(_serviceBinDir) || !Directory.Exists(_serviceBinDir)) return false;
            try
            {
                FileAttributes dirAttr = File.GetAttributes(_serviceBinDir);
                if ((dirAttr & FileAttributes.ReparsePoint) != 0) return false;

                string candidate = Path.GetFullPath(Path.Combine(_serviceBinDir, "WinSecurePC.exe"));
                if (!File.Exists(candidate)) return false;

                FileAttributes fileAttr = File.GetAttributes(candidate);
                if ((fileAttr & FileAttributes.ReparsePoint) != 0) return false;

                canonicalExePath = candidate;
                return true;
            }
            catch
            {
                return false;
            }
        }

        private void OnWatchdogTick(object state)
        {
            if (_disposed) return;
            if (Interlocked.Exchange(ref _checking, 1) == 1) return;
            try
            {
                CheckAndHealInteractiveSessions();
            }
            catch
            {
            }
            finally
            {
                Interlocked.Exchange(ref _checking, 0);
            }
        }

        private void CheckAndHealInteractiveSessions()
        {
            DateTime nowUtc = DateTime.UtcNow;
            string trayExePath;
            if (!TryResolveCanonicalTrayBinary(out trayExePath)) return;

            bool buildLockActive = IsBuildStagingLockActive(nowUtc);

            List<int> activeSessionIds = new List<int>();
            HashSet<int> allPresentSessions = new HashSet<int>();
            IntPtr pSessions = IntPtr.Zero;
            int sessionCount = 0;
            try
            {
                if (WTSEnumerateSessionsW(IntPtr.Zero, 0, 1, out pSessions, out sessionCount) && pSessions != IntPtr.Zero && sessionCount > 0)
                {
                    int elemSize = Marshal.SizeOf(typeof(WTS_SESSION_INFOW));
                    for (int i = 0; i < sessionCount; i++)
                    {
                        IntPtr cur = IntPtr.Add(pSessions, i * elemSize);
                        WTS_SESSION_INFOW info = (WTS_SESSION_INFOW)Marshal.PtrToStructure(cur, typeof(WTS_SESSION_INFOW));
                        if (info.SessionId > 0)
                        {
                            allPresentSessions.Add(info.SessionId);
                            if (info.State == WTS_CONNECTSTATE_CLASS.WTSActive)
                            {
                                activeSessionIds.Add(info.SessionId);
                            }
                        }
                    }
                }
            }
            catch { }
            finally
            {
                if (pSessions != IntPtr.Zero) WTSFreeMemory(pSessions);
            }

            if (activeSessionIds.Count == 0)
            {
                uint consoleSid = WTSGetActiveConsoleSessionId();
                if (consoleSid > 0 && consoleSid != 0xFFFFFFFFu)
                {
                    int cSid = (int)consoleSid;
                    activeSessionIds.Add(cSid);
                    allPresentSessions.Add(cSid);
                }
            }

            if (allPresentSessions.Count > 0)
            {
                PruneLoggedOffSessions(allPresentSessions);
            }
            if (activeSessionIds.Count == 0 || buildLockActive) return;

            HashSet<int> sessionsWithExplorer = new HashSet<int>();
            Dictionary<int, List<int>> wspcPidsBySession = new Dictionary<int, List<int>>();

            Process[] explorers = null;
            try
            {
                explorers = Process.GetProcessesByName("explorer");
                for (int i = 0; i < explorers.Length; i++)
                {
                    try { sessionsWithExplorer.Add(explorers[i].SessionId); } catch { }
                }
            }
            catch { }
            finally
            {
                if (explorers != null)
                {
                    for (int i = 0; i < explorers.Length; i++) { try { explorers[i].Dispose(); } catch { } }
                }
            }

            Process[] runningWspc = null;
            try
            {
                runningWspc = Process.GetProcessesByName("WinSecurePC");
                for (int i = 0; i < runningWspc.Length; i++)
                {
                    try
                    {
                        int sid = runningWspc[i].SessionId;
                        int pid = runningWspc[i].Id;
                        List<int> list;
                        if (!wspcPidsBySession.TryGetValue(sid, out list))
                        {
                            list = new List<int>();
                            wspcPidsBySession[sid] = list;
                        }
                        list.Add(pid);
                    }
                    catch { }
                }
            }
            catch { }
            finally
            {
                if (runningWspc != null)
                {
                    for (int i = 0; i < runningWspc.Length; i++) { try { runningWspc[i].Dispose(); } catch { } }
                }
            }

            for (int i = 0; i < activeSessionIds.Count; i++)
            {
                int sid = activeSessionIds[i];
                bool hasExplorer = sessionsWithExplorer.Contains(sid);
                List<int> pidsInSession;
                wspcPidsBySession.TryGetValue(sid, out pidsInSession);

                if (ShouldSpawnTrayForSessionDecision(sid, hasExplorer, pidsInSession, buildLockActive, nowUtc))
                {
                    int spawnedPid;
                    if (TryLaunchTrayInUserSession(sid, trayExePath, out spawnedPid))
                    {
                        if (_logStore != null)
                        {
                            _logStore.AppendAppLog(
                                "tray-watchdog",
                                string.Format("Restored WinSecurePC System Tray guard in desktop session {0} (PID={1}).", sid, spawnedPid));
                        }
                    }
                }
            }
        }

        private bool TryLaunchTrayInUserSession(int sessionId, string canonicalTrayExePath, out int spawnedPid)
        {
            spawnedPid = 0;
            IntPtr hUserToken = IntPtr.Zero;
            IntPtr hPrimaryToken = IntPtr.Zero;
            IntPtr pEnvBlock = IntPtr.Zero;
            PROCESS_INFORMATION pi = new PROCESS_INFORMATION();

            try
            {
                if (!WTSQueryUserToken((uint)sessionId, out hUserToken) || hUserToken == IntPtr.Zero)
                {
                    return false;
                }

                if (!DuplicateTokenEx(
                    hUserToken,
                    MAXIMUM_ALLOWED,
                    IntPtr.Zero,
                    SecurityImpersonation,
                    TokenPrimary,
                    out hPrimaryToken) || hPrimaryToken == IntPtr.Zero)
                {
                    return false;
                }

                uint creationFlags = 0;
                if (CreateEnvironmentBlock(out pEnvBlock, hPrimaryToken, false) && pEnvBlock != IntPtr.Zero)
                {
                    creationFlags |= CREATE_UNICODE_ENVIRONMENT;
                }

                STARTUPINFOW si = new STARTUPINFOW();
                si.cb = Marshal.SizeOf(typeof(STARTUPINFOW));
                si.lpDesktop = "winsta0\\default";

                StringBuilder mutableCmdLine = new StringBuilder("\"" + canonicalTrayExePath + "\" --tray", canonicalTrayExePath.Length + 32);
                bool started = CreateProcessAsUserW(
                    hPrimaryToken,
                    canonicalTrayExePath,
                    mutableCmdLine,
                    IntPtr.Zero,
                    IntPtr.Zero,
                    false,
                    creationFlags,
                    pEnvBlock,
                    _serviceBinDir,
                    ref si,
                    out pi);

                if (!started)
                {
                    return false;
                }

                spawnedPid = pi.dwProcessId;
                return true;
            }
            catch
            {
                return false;
            }
            finally
            {
                if (pi.hThread != IntPtr.Zero) CloseHandle(pi.hThread);
                if (pi.hProcess != IntPtr.Zero) CloseHandle(pi.hProcess);
                if (pEnvBlock != IntPtr.Zero) DestroyEnvironmentBlock(pEnvBlock);
                if (hPrimaryToken != IntPtr.Zero) CloseHandle(hPrimaryToken);
                if (hUserToken != IntPtr.Zero) CloseHandle(hUserToken);
            }
        }

        public void Dispose()
        {
            _disposed = true;
            Timer t = Interlocked.Exchange(ref _timer, null);
            if (t != null)
            {
                try { t.Dispose(); } catch { }
            }
        }
    }
}
