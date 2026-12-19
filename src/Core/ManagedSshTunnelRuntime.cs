using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace WinSecurePC.Core
{
    /// <summary>
    /// Dynamic, Zero-Hardcoding Managed OpenSSH Port-Forwarding Keepalive Runtime.
    /// - Strictly reads whatever LocalBaseUrl (bind host/IP) and LocalPort the operator configured in LlmSettingsConfig,
    ///   together with user-configured SshTunnelHost, SshTunnelPort, SshTunnelUser, SshTunnelKeyPath, and optional remote target host/port.
    /// - Hard-blocks SSH option injection (rejects leading '-', whitespace, quotes, control chars, and ProxyCommand/LocalCommand tricks).
    /// - Adopts/coexists peacefully if an external SSH tunnel or local LLM listener is already answering on <BindHost>:<LocalPort>,
    ///   and automatically spawns or reconnects the managed OpenSSH tunnel with exponential backoff whenever the port drops.
    /// - Contains ssh.exe inside a Kill-On-Close Windows Kernel Job Object so orphaned ssh.exe processes never accumulate.
    /// </summary>
    public sealed class ManagedSshTunnelRuntime : IDisposable
    {
        private const int JobObjectExtendedLimitInformation = 9;
        private const uint JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000;
        private const uint JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 0x00000008;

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

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr CreateJobObject(IntPtr lpJobAttributes, string lpName);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetInformationJobObject(IntPtr hJob, int JobObjectInfoClass, IntPtr lpJobObjectInfo, uint cbJobObjectInfoLength);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool AssignProcessToJobObject(IntPtr hJob, IntPtr hProcess);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool TerminateJobObject(IntPtr hJob, uint uExitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr hObject);

        private readonly object _sync = new object();
        private readonly EventLogStore _logStore;

        private LlmSettingsConfig _activeConfig;
        private Process _sshProcess;
        private IntPtr _jobHandle = IntPtr.Zero;
        private string _activeBindSpec = "";
        private Timer _watchdogTimer;
        private int _consecutiveFailures;
        private DateTime _nextRetryAfterUtc = DateTime.MinValue;
        private string _statusDetail = "Disabled";
        private volatile bool _disposed;

        public string StatusDetail
        {
            get { lock (_sync) { return _statusDetail; } }
        }

        public ManagedSshTunnelRuntime(EventLogStore logStore)
        {
            _logStore = logStore;
        }

        public static string ResolveSystemOpenSshBinary()
        {
            string sysDir = Environment.SystemDirectory;
            if (!string.IsNullOrEmpty(sysDir))
            {
                string p1 = Path.Combine(sysDir, "OpenSSH", "ssh.exe");
                if (File.Exists(p1)) return p1;
            }
            string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            if (!string.IsNullOrEmpty(winDir))
            {
                string p2 = Path.Combine(winDir, "System32", "OpenSSH", "ssh.exe");
                if (File.Exists(p2)) return p2;
            }
            return "";
        }

        /// <summary>
        /// Pure validated OpenSSH argument builder (strictly derived from user's configured LocalBaseUrl, LocalPort, and SSH fields).
        /// Exposed for deterministic unit testing of non-hardcoded binding and option-injection defense.
        /// </summary>
        public static bool TryBuildValidatedSshArguments(
            LlmSettingsConfig cfg,
            out string localBindHost,
            out int localBindPort,
            out string sshArgs,
            out string validationError)
        {
            localBindHost = null;
            localBindPort = 0;
            sshArgs = null;
            validationError = null;

            if (cfg == null || !cfg.EnableManagedSshTunnel)
            {
                validationError = "Managed SSH tunnel is disabled.";
                return false;
            }

            // 1. Dynamically extract bind host and port from whatever LocalBaseUrl & LocalPort the operator configured
            string extractedHost = cfg.ExtractConfiguredLocalHost();
            if (!IsSafeHostToken(extractedHost))
            {
                validationError = "Configured Local LLM URL host '" + (extractedHost ?? "") + "' is not a valid bind address.";
                return false;
            }
            if (cfg.LocalPort < 1 || cfg.LocalPort > 65535)
            {
                validationError = "Configured Local LLM port must be between 1 and 65535.";
                return false;
            }

            // 2. Validate remote SSH server host, port, and username (strictly reject leading '-' to prevent SSH flag injection!)
            string sshHost = (cfg.SshTunnelHost ?? "").Trim();
            if (!IsSafeHostToken(sshHost))
            {
                validationError = "SSH Server Host is invalid or missing.";
                return false;
            }

            int sshPort = cfg.SshTunnelPort >= 1 && cfg.SshTunnelPort <= 65535 ? cfg.SshTunnelPort : 22;

            string sshUser = (cfg.SshTunnelUser ?? "").Trim();
            if (!IsSafeSshUserToken(sshUser))
            {
                validationError = "SSH Username is invalid or missing (letters, digits, '.', '_', '-' allowed; cannot start with '-').";
                return false;
            }

            // 3. Remote target host & port on the remote LLM server (port 0 dynamically inherits cfg.LocalPort!)
            string remoteTargetHost = string.IsNullOrWhiteSpace(cfg.SshTunnelRemoteTargetHost)
                ? "127.0.0.1"
                : cfg.SshTunnelRemoteTargetHost.Trim();
            if (!IsSafeHostToken(remoteTargetHost))
            {
                validationError = "SSH Remote Target Host is invalid.";
                return false;
            }
            int remoteTargetPort = (cfg.SshTunnelRemoteTargetPort >= 1 && cfg.SshTunnelRemoteTargetPort <= 65535)
                ? cfg.SshTunnelRemoteTargetPort
                : cfg.LocalPort;

            // 4. Optional SSH private key file path
            string keyArg = "";
            string rawKeyPath = (cfg.SshTunnelKeyPath ?? "").Trim();
            if (!string.IsNullOrEmpty(rawKeyPath))
            {
                string ctrlErr;
                if (rawKeyPath.StartsWith("-", StringComparison.Ordinal) ||
                    rawKeyPath.IndexOf('"') >= 0 ||
                    InputSecurityGuard.ContainsDangerousControlOrBidi(rawKeyPath, false, out ctrlErr))
                {
                    validationError = "SSH Key Path contains disallowed characters.";
                    return false;
                }
                if (!File.Exists(rawKeyPath))
                {
                    validationError = "Configured SSH private key file was not found: " + rawKeyPath;
                    return false;
                }
                keyArg = " -i \"" + Path.GetFullPath(rawKeyPath) + "\"";
            }

            localBindHost = extractedHost;
            localBindPort = cfg.LocalPort;

            string fmtBindHost = localBindHost.Contains(":") && !localBindHost.StartsWith("[", StringComparison.Ordinal)
                ? ("[" + localBindHost + "]")
                : localBindHost;
            string fmtRemoteTarget = remoteTargetHost.Contains(":") && !remoteTargetHost.StartsWith("[", StringComparison.Ordinal)
                ? ("[" + remoteTargetHost + "]")
                : remoteTargetHost;

            sshArgs = string.Format(CultureInfo.InvariantCulture,
                "-N -T -o BatchMode=yes -o ExitOnForwardFailure=yes -o ServerAliveInterval=20 -o ServerAliveCountMax=3 -o ConnectTimeout=8 -o StrictHostKeyChecking=accept-new -p {0}{1} -L {2}:{3}:{4}:{5} -- {6}@{7}",
                sshPort,
                keyArg,
                fmtBindHost,
                localBindPort,
                fmtRemoteTarget,
                remoteTargetPort,
                sshUser,
                sshHost);
            return true;
        }

        private static bool IsSafeHostToken(string host)
        {
            if (string.IsNullOrWhiteSpace(host) || host.Length > 253) return false;
            string h = host.Trim();
            if (h.StartsWith("-", StringComparison.Ordinal)) return false;
            for (int i = 0; i < h.Length; i++)
            {
                char c = h[i];
                bool ok = (c >= 'a' && c <= 'z') ||
                          (c >= 'A' && c <= 'Z') ||
                          (c >= '0' && c <= '9') ||
                          c == '.' || c == '-' || c == ':' || c == '[' || c == ']';
                if (!ok) return false;
            }
            return true;
        }

        private static bool IsSafeSshUserToken(string user)
        {
            if (string.IsNullOrWhiteSpace(user) || user.Length > 64) return false;
            string u = user.Trim();
            if (u.StartsWith("-", StringComparison.Ordinal)) return false;
            for (int i = 0; i < u.Length; i++)
            {
                char c = u[i];
                bool ok = (c >= 'a' && c <= 'z') ||
                          (c >= 'A' && c <= 'Z') ||
                          (c >= '0' && c <= '9') ||
                          c == '.' || c == '_' || c == '-';
                if (!ok) return false;
            }
            return true;
        }

        public void SyncConfiguration(LlmSettingsConfig cfg)
        {
            lock (_sync)
            {
                if (_disposed) return;

                bool shouldRun = cfg != null &&
                                 cfg.ActivateLlm &&
                                 string.Equals(cfg.ConnectionType, "Local", StringComparison.OrdinalIgnoreCase) &&
                                 cfg.EnableManagedSshTunnel;
                if (!shouldRun)
                {
                    StopTunnelLocked("Disabled");
                    _activeConfig = null;
                    return;
                }

                string bindHost;
                int bindPort;
                string sshArgs;
                string valErr;
                if (!TryBuildValidatedSshArguments(cfg, out bindHost, out bindPort, out sshArgs, out valErr))
                {
                    StopTunnelLocked("Misconfigured: " + valErr);
                    _activeConfig = null;
                    return;
                }

                if (!string.Equals(_activeBindSpec, sshArgs, StringComparison.Ordinal))
                {
                    StopTunnelLocked("Reconfiguring SSH tunnel...");
                    _consecutiveFailures = 0;
                    _nextRetryAfterUtc = DateTime.MinValue;
                }

                _activeConfig = cfg;
                _activeBindSpec = sshArgs;

                if (_watchdogTimer == null)
                {
                    _watchdogTimer = new Timer(delegate { WatchdogTick(); }, null, 2500, 15000);
                }
            }

            string ensureErr;
            EnsureTunnelHealthy(cfg, out ensureErr);
        }

        public bool EnsureTunnelHealthy(LlmSettingsConfig cfg, out string errorDetail)
        {
            errorDetail = null;
            if (cfg == null || !cfg.EnableManagedSshTunnel ||
                !string.Equals(cfg.ConnectionType, "Local", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            string bindHost;
            int bindPort;
            string sshArgs;
            if (!TryBuildValidatedSshArguments(cfg, out bindHost, out bindPort, out sshArgs, out errorDetail))
            {
                return false;
            }

            // 1. Fast TCP probe on user's configured <bindHost>:<bindPort>:
            // If either our managed ssh.exe OR the operator's own interactive SSH tunnel is already forwarding cleanly, succeed immediately!
            if (IsTcpEndpointListening(bindHost, bindPort, 450))
            {
                lock (_sync)
                {
                    _consecutiveFailures = 0;
                    _statusDetail = (_sshProcess != null && !SafeHasExited(_sshProcess))
                        ? string.Format(CultureInfo.InvariantCulture, "Managed SSH tunnel active on {0}:{1}", bindHost, bindPort)
                        : string.Format(CultureInfo.InvariantCulture, "External/existing listener active on {0}:{1}", bindHost, bindPort);
                }
                return true;
            }

            string sshExe = ResolveSystemOpenSshBinary();
            if (string.IsNullOrEmpty(sshExe))
            {
                errorDetail = "Windows OpenSSH client (System32\\OpenSSH\\ssh.exe) is not installed on this machine.";
                lock (_sync) { _statusDetail = errorDetail; }
                return false;
            }

            lock (_sync)
            {
                if (_disposed) return false;
                if (DateTime.UtcNow < _nextRetryAfterUtc)
                {
                    errorDetail = _statusDetail;
                    return false;
                }

                TerminateProcessOnlyLocked();

                try
                {
                    IntPtr job = CreateKillOnCloseJob();
                    ProcessStartInfo psi = new ProcessStartInfo
                    {
                        FileName = sshExe,
                        Arguments = sshArgs,
                        UseShellExecute = false,
                        CreateNoWindow = true,
                        RedirectStandardError = true,
                        RedirectStandardInput = true
                    };
                    Process proc = Process.Start(psi);
                    if (proc == null)
                    {
                        if (job != IntPtr.Zero) CloseHandle(job);
                        errorDetail = "Failed to spawn System32\\OpenSSH\\ssh.exe.";
                        RecordFailureBackoffLocked(errorDetail);
                        return false;
                    }

                    if (job != IntPtr.Zero)
                    {
                        if (!AssignProcessToJobObject(job, proc.Handle))
                        {
                            CloseHandle(job);
                            job = IntPtr.Zero;
                        }
                    }

                    _jobHandle = job;
                    _sshProcess = proc;
                }
                catch (Exception ex)
                {
                    errorDetail = "SSH tunnel start exception: " + ex.Message;
                    RecordFailureBackoffLocked(errorDetail);
                    return false;
                }
            }

            // Wait up to 4.5 seconds for ssh.exe to bind <bindHost>:<bindPort>
            Stopwatch sw = Stopwatch.StartNew();
            while (sw.ElapsedMilliseconds < 4500)
            {
                if (IsTcpEndpointListening(bindHost, bindPort, 300))
                {
                    lock (_sync)
                    {
                        _consecutiveFailures = 0;
                        _nextRetryAfterUtc = DateTime.MinValue;
                        _statusDetail = string.Format(CultureInfo.InvariantCulture,
                            "Managed SSH tunnel connected ({0}:{1} -> {2})",
                            bindHost, bindPort, cfg.SshTunnelHost);
                    }
                    if (_logStore != null)
                    {
                        _logStore.AppendAppLog("INFO", "llm-ssh-tunnel",
                            string.Format(CultureInfo.InvariantCulture,
                                "Established managed SSH keepalive tunnel on {0}:{1} via {2}@{3}:{4}",
                                bindHost, bindPort, cfg.SshTunnelUser, cfg.SshTunnelHost, cfg.SshTunnelPort));
                    }
                    return true;
                }

                Process curProc;
                lock (_sync) { curProc = _sshProcess; }
                if (curProc == null || SafeHasExited(curProc))
                {
                    string stderr = "";
                    try { if (curProc != null) stderr = (curProc.StandardError.ReadToEnd() ?? "").Trim(); } catch { }
                    errorDetail = "SSH tunnel exited before binding " + bindHost + ":" + bindPort +
                        (!string.IsNullOrEmpty(stderr) ? (": " + InputSecurityGuard.SanitizeBoundedText(stderr, 200, false)) : " (verify SSH key auth).");
                    lock (_sync) { RecordFailureBackoffLocked(errorDetail); }
                    if (_logStore != null) _logStore.AppendAppError("llm-ssh-tunnel", errorDetail);
                    return false;
                }
                Thread.Sleep(250);
            }

            if (IsTcpEndpointListening(bindHost, bindPort, 400))
            {
                return true;
            }

            errorDetail = "Timed out waiting for SSH tunnel to open local port " + bindHost + ":" + bindPort + ".";
            lock (_sync) { RecordFailureBackoffLocked(errorDetail); }
            return false;
        }

        private void WatchdogTick()
        {
            if (_disposed) return;
            LlmSettingsConfig cfg;
            lock (_sync) { cfg = _activeConfig; }
            if (cfg == null || !cfg.ActivateLlm || !cfg.EnableManagedSshTunnel) return;

            string err;
            EnsureTunnelHealthy(cfg, out err);
        }

        private void RecordFailureBackoffLocked(string reason)
        {
            _consecutiveFailures++;
            int delaySec = _consecutiveFailures <= 1 ? 5 : (_consecutiveFailures == 2 ? 15 : 45);
            _nextRetryAfterUtc = DateTime.UtcNow.AddSeconds(delaySec);
            _statusDetail = (reason ?? "SSH tunnel failed") + " (retry in " + delaySec + "s)";
            TerminateProcessOnlyLocked();
        }

        private static bool IsTcpEndpointListening(string host, int port, int timeoutMs)
        {
            try
            {
                string target = (string.IsNullOrWhiteSpace(host) || host == "0.0.0.0") ? "127.0.0.1" : host.Trim().Trim('[', ']');
                using (TcpClient client = new TcpClient())
                {
                    IAsyncResult ar = client.BeginConnect(target, port, null, null);
                    if (!ar.AsyncWaitHandle.WaitOne(timeoutMs))
                    {
                        return false;
                    }
                    client.EndConnect(ar);
                    return client.Connected;
                }
            }
            catch
            {
                return false;
            }
        }

        private static bool SafeHasExited(Process p)
        {
            try { return p == null || p.HasExited; }
            catch { return true; }
        }

        private static IntPtr CreateKillOnCloseJob()
        {
            IntPtr job = CreateJobObject(IntPtr.Zero, null);
            if (job == IntPtr.Zero) return IntPtr.Zero;

            JOBOBJECT_EXTENDED_LIMIT_INFORMATION ext = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION();
            ext.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
            ext.BasicLimitInformation.ActiveProcessLimit = 2;

            int sz = Marshal.SizeOf(typeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION));
            IntPtr ptr = Marshal.AllocHGlobal(sz);
            try
            {
                Marshal.StructureToPtr(ext, ptr, false);
                if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation, ptr, (uint)sz))
                {
                    CloseHandle(job);
                    return IntPtr.Zero;
                }
                return job;
            }
            finally
            {
                Marshal.FreeHGlobal(ptr);
            }
        }

        private void StopTunnelLocked(string statusLabel)
        {
            if (_watchdogTimer != null)
            {
                try { _watchdogTimer.Dispose(); } catch { }
                _watchdogTimer = null;
            }
            TerminateProcessOnlyLocked();
            _activeBindSpec = "";
            _statusDetail = statusLabel ?? "Stopped";
        }

        private void TerminateProcessOnlyLocked()
        {
            if (_jobHandle != IntPtr.Zero)
            {
                try { TerminateJobObject(_jobHandle, 0); } catch { }
                try { CloseHandle(_jobHandle); } catch { }
                _jobHandle = IntPtr.Zero;
            }
            if (_sshProcess != null)
            {
                try { if (!_sshProcess.HasExited) _sshProcess.Kill(); } catch { }
                try { _sshProcess.Dispose(); } catch { }
                _sshProcess = null;
            }
        }

        public void Dispose()
        {
            _disposed = true;
            lock (_sync)
            {
                StopTunnelLocked("Disposed");
            }
        }
    }
}
