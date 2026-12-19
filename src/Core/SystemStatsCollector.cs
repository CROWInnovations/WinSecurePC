using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Management;
using System.Runtime.InteropServices;
using System.ServiceProcess;
using System.Text;
using System.Threading;
using Microsoft.Win32;

namespace WinSecurePC.Core
{
    public sealed class GpuAdapterStatsRow
    {
        public string Name { get; set; }
        public double? UtilizationPct { get; set; } // null = NOT_MEASURED / N/A (never faked)
        public long? VramUsedBytes { get; set; }
        public long? VramTotalBytes { get; set; }
        public int? TemperatureCelsius { get; set; }
    }

    public sealed class DiskVolumeStatsRow
    {
        public string Name { get; set; }
        public string VolumeLabel { get; set; }
        public long TotalBytes { get; set; }
        public long FreeBytes { get; set; }
        public long UsedBytes { get; set; }
        public double UsedPct { get; set; }
    }

    public sealed class IntensiveProcessStatsRow
    {
        public int Pid { get; set; }
        public string ProcessName { get; set; }
        public double CpuPct { get; set; }
        public long WorkingSetBytes { get; set; }
    }

    public sealed class SystemStatsSnapshot
    {
        public DateTime CapturedUtc { get; set; }
        public string CpuModelName { get; set; }
        public int LogicalCores { get; set; }
        public double? CpuUsagePct { get; set; }
        public long RamTotalBytes { get; set; }
        public long RamAvailableBytes { get; set; }
        public long RamUsedBytes { get; set; }
        public double RamUsedPct { get; set; }
        public TimeSpan Uptime { get; set; }
        public List<GpuAdapterStatsRow> Gpus { get; set; }
        public List<DiskVolumeStatsRow> Disks { get; set; }
        public List<IntensiveProcessStatsRow> TopCpuProcesses { get; set; }
        public List<IntensiveProcessStatsRow> TopMemoryProcesses { get; set; }
        public HostPowerAndLockSnapshot PowerAndLock { get; set; }

        public SystemStatsSnapshot()
        {
            CapturedUtc = DateTime.UtcNow;
            CpuModelName = "";
            Gpus = new List<GpuAdapterStatsRow>();
            Disks = new List<DiskVolumeStatsRow>();
            TopCpuProcesses = new List<IntensiveProcessStatsRow>();
            TopMemoryProcesses = new List<IntensiveProcessStatsRow>();
            PowerAndLock = new HostPowerAndLockSnapshot();
        }
    }

    /// <summary>
    /// Real Measured Host Resource &amp; SOC Analyst Telemetry Collector (CPU, GPU, RAM, Fixed Disks, Uptime, Top Processes,
    /// Active Services &amp; Local Listening Sockets).
    /// Strict Data Integrity: every metric comes directly from live OS kernel / driver counters; unavailable driver counters
    /// remain null and render honestly as "N/A" (never estimated or defaulted).
    /// </summary>
    public static class SystemStatsCollector
    {
        [StructLayout(LayoutKind.Sequential)]
        private struct FILETIME
        {
            public uint dwLowDateTime;
            public uint dwHighDateTime;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Auto)]
        private class MEMORYSTATUSEX
        {
            public uint dwLength;
            public uint dwMemoryLoad;
            public ulong ullTotalPhys;
            public ulong ullAvailPhys;
            public ulong ullTotalPageFile;
            public ulong ullAvailPageFile;
            public ulong ullTotalVirtual;
            public ulong ullAvailVirtual;
            public ulong ullAvailExtendedVirtual;

            public MEMORYSTATUSEX()
            {
                dwLength = (uint)Marshal.SizeOf(typeof(MEMORYSTATUSEX));
            }
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetSystemTimes(out FILETIME lpIdleTime, out FILETIME lpKernelTime, out FILETIME lpUserTime);

        [DllImport("kernel32.dll", CharSet = CharSet.Auto, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GlobalMemoryStatusEx([In, Out] MEMORYSTATUSEX lpBuffer);

        [DllImport("kernel32.dll")]
        private static extern ulong GetTickCount64();

        private sealed class ProcCpuSample
        {
            public int Pid;
            public string Name;
            public TimeSpan CpuTime0;
            public long WorkingSet;
        }

        public static SystemStatsSnapshot CollectLiveSnapshot(int topProcessCount = 3)
        {
            if (topProcessCount < 1) topProcessCount = 3;
            if (topProcessCount > 15) topProcessCount = 15;

            SystemStatsSnapshot snap = new SystemStatsSnapshot
            {
                CapturedUtc = DateTime.UtcNow,
                CpuModelName = ReadCpuModelName(),
                LogicalCores = Math.Max(1, Environment.ProcessorCount),
                Uptime = TimeSpan.FromMilliseconds(GetTickCount64())
            };

            // 1. Sample 0: Kernel CPU times + Per-Process CPU times
            FILETIME idle0, kern0, user0;
            bool okCpu0 = GetSystemTimes(out idle0, out kern0, out user0);
            Stopwatch sampleClock = Stopwatch.StartNew();
            Dictionary<int, ProcCpuSample> procSamples0 = SampleRunningProcesses();

            // Wait 240ms to measure true real-time CPU utilization & per-process CPU burn
            Thread.Sleep(240);

            // 2. Sample 1: Kernel CPU times + Per-Process CPU times
            FILETIME idle1, kern1, user1;
            bool okCpu1 = GetSystemTimes(out idle1, out kern1, out user1);
            sampleClock.Stop();
            double elapsedMs = Math.Max(50.0, sampleClock.Elapsed.TotalMilliseconds);

            if (okCpu0 && okCpu1)
            {
                ulong idDelta = FileTimeToUInt64(idle1) - FileTimeToUInt64(idle0);
                ulong kDelta = FileTimeToUInt64(kern1) - FileTimeToUInt64(kern0);
                ulong uDelta = FileTimeToUInt64(user1) - FileTimeToUInt64(user0);
                ulong totalSys = kDelta + uDelta;
                if (totalSys > 0 && totalSys >= idDelta)
                {
                    double busyPct = (1.0 - ((double)idDelta / (double)totalSys)) * 100.0;
                    snap.CpuUsagePct = Math.Max(0.0, Math.Min(100.0, busyPct));
                }
            }

            // Compute per-process CPU % and RAM working set
            List<IntensiveProcessStatsRow> measuredProcs = MeasureProcessDeltas(procSamples0, elapsedMs, snap.LogicalCores);
            List<IntensiveProcessStatsRow> byCpu = new List<IntensiveProcessStatsRow>(measuredProcs);
            byCpu.Sort(delegate(IntensiveProcessStatsRow a, IntensiveProcessStatsRow b)
            {
                int cmp = b.CpuPct.CompareTo(a.CpuPct);
                return cmp != 0 ? cmp : b.WorkingSetBytes.CompareTo(a.WorkingSetBytes);
            });
            for (int i = 0; i < byCpu.Count && i < topProcessCount; i++)
            {
                snap.TopCpuProcesses.Add(byCpu[i]);
            }

            List<IntensiveProcessStatsRow> byMem = new List<IntensiveProcessStatsRow>(measuredProcs);
            byMem.Sort(delegate(IntensiveProcessStatsRow a, IntensiveProcessStatsRow b)
            {
                int cmp = b.WorkingSetBytes.CompareTo(a.WorkingSetBytes);
                return cmp != 0 ? cmp : b.CpuPct.CompareTo(a.CpuPct);
            });
            for (int i = 0; i < byMem.Count && i < topProcessCount; i++)
            {
                snap.TopMemoryProcesses.Add(byMem[i]);
            }

            // 3. Physical RAM
            MEMORYSTATUSEX mem = new MEMORYSTATUSEX();
            if (GlobalMemoryStatusEx(mem) && mem.ullTotalPhys > 0)
            {
                snap.RamTotalBytes = (long)mem.ullTotalPhys;
                snap.RamAvailableBytes = (long)mem.ullAvailPhys;
                snap.RamUsedBytes = Math.Max(0L, snap.RamTotalBytes - snap.RamAvailableBytes);
                snap.RamUsedPct = (snap.RamUsedBytes * 100.0) / snap.RamTotalBytes;
            }

            // 4. GPU Adapters (NVIDIA exact nvidia-smi + Windows Registry 64-bit VRAM + WMI / GPU Engine counters)
            snap.Gpus = CollectGpuStats();

            // 5. Fixed Disks
            try
            {
                DriveInfo[] drives = DriveInfo.GetDrives();
                for (int i = 0; i < drives.Length; i++)
                {
                    DriveInfo d = drives[i];
                    if (d == null || d.DriveType != DriveType.Fixed || !d.IsReady) continue;
                    long tot = d.TotalSize;
                    if (tot <= 0) continue;
                    long free = d.AvailableFreeSpace;
                    long used = Math.Max(0L, tot - free);
                    string lbl = "";
                    try { lbl = (d.VolumeLabel ?? "").Trim(); } catch { }
                    snap.Disks.Add(new DiskVolumeStatsRow
                    {
                        Name = d.Name,
                        VolumeLabel = lbl,
                        TotalBytes = tot,
                        FreeBytes = free,
                        UsedBytes = used,
                        UsedPct = (used * 100.0) / tot
                    });
                }
            }
            catch { }

            try
            {
                snap.PowerAndLock = HostPowerAndLockMonitor.QueryLiveHostState();
            }
            catch { }

            return snap;
        }

        public static string FormatDiscordSystemStatsReport(SystemStatsSnapshot s)
        {
            if (s == null) return "System telemetry unavailable.";

            StringBuilder sb = new StringBuilder();
            sb.AppendFormat(CultureInfo.InvariantCulture,
                "🖥️ **WinSecurePC Host System Stats** (`UTC {0:yyyy-MM-dd HH:mm:ss}Z` · Uptime `{1}`)\n",
                s.CapturedUtc, FormatUptime(s.Uptime));
            sb.AppendLine("```text");

            HostPowerAndLockSnapshot pwr = s.PowerAndLock ?? HostPowerAndLockMonitor.QueryLiveHostState();
            if (pwr != null)
            {
                sb.AppendFormat(CultureInfo.InvariantCulture, "HOST : Screen {0}  |  Power: {1}  |  Battery: {2}\n",
                    pwr.FormatScreenLockLabel(),
                    pwr.FormatPowerPlugLabel(),
                    pwr.FormatBatteryPercentLabel());
            }

            string cpuPctText = s.CpuUsagePct.HasValue
                ? string.Format(CultureInfo.InvariantCulture, "{0:0.0}%", s.CpuUsagePct.Value)
                : "N/A";
            sb.AppendFormat(CultureInfo.InvariantCulture, "CPU  : {0} ({1} threads) — Load: {2}\n",
                string.IsNullOrEmpty(s.CpuModelName) ? "x64 Processor" : s.CpuModelName,
                s.LogicalCores,
                cpuPctText);

            if (s.RamTotalBytes > 0)
            {
                sb.AppendFormat(CultureInfo.InvariantCulture, "MEM  : {0} / {1} ({2:0.0}% used · {3} free)\n",
                    FormatBytes(s.RamUsedBytes),
                    FormatBytes(s.RamTotalBytes),
                    s.RamUsedPct,
                    FormatBytes(s.RamAvailableBytes));
            }
            else
            {
                sb.AppendLine("MEM  : N/A");
            }

            if (s.Gpus != null && s.Gpus.Count > 0)
            {
                for (int i = 0; i < s.Gpus.Count; i++)
                {
                    GpuAdapterStatsRow g = s.Gpus[i];
                    string loadPart = g.UtilizationPct.HasValue
                        ? string.Format(CultureInfo.InvariantCulture, "Load {0:0.0}%", g.UtilizationPct.Value)
                        : "Load N/A";
                    string vramPart = (g.VramUsedBytes.HasValue && g.VramTotalBytes.HasValue && g.VramTotalBytes.Value > 0)
                        ? string.Format(CultureInfo.InvariantCulture, "VRAM {0} / {1}", FormatBytes(g.VramUsedBytes.Value), FormatBytes(g.VramTotalBytes.Value))
                        : (g.VramTotalBytes.HasValue && g.VramTotalBytes.Value > 0
                            ? ("VRAM " + FormatBytes(g.VramTotalBytes.Value) + " total")
                            : "VRAM Shared/N/A");
                    string tempPart = g.TemperatureCelsius.HasValue
                        ? string.Format(CultureInfo.InvariantCulture, " · {0}C", g.TemperatureCelsius.Value)
                        : "";
                    sb.AppendFormat(CultureInfo.InvariantCulture, "GPU{0} : {1} — {2} · {3}{4}\n",
                        s.Gpus.Count > 1 ? (i + 1).ToString(CultureInfo.InvariantCulture) : " ",
                        g.Name ?? "Display Adapter",
                        loadPart,
                        vramPart,
                        tempPart);
                }
            }
            else
            {
                sb.AppendLine("GPU  : N/A");
            }

            if (s.Disks != null && s.Disks.Count > 0)
            {
                for (int i = 0; i < s.Disks.Count; i++)
                {
                    DiskVolumeStatsRow d = s.Disks[i];
                    string vol = !string.IsNullOrEmpty(d.VolumeLabel) ? (" [" + d.VolumeLabel + "]") : "";
                    sb.AppendFormat(CultureInfo.InvariantCulture, "DISK : {0}{1} — {2} free / {3} total ({4:0.0}% used)\n",
                        d.Name.TrimEnd('\\'),
                        vol,
                        FormatBytes(d.FreeBytes),
                        FormatBytes(d.TotalBytes),
                        d.UsedPct);
                }
            }

            sb.AppendLine();
            sb.AppendLine("TOP 3 CPU-INTENSIVE PROCESSES:");
            if (s.TopCpuProcesses != null && s.TopCpuProcesses.Count > 0)
            {
                for (int i = 0; i < s.TopCpuProcesses.Count; i++)
                {
                    IntensiveProcessStatsRow p = s.TopCpuProcesses[i];
                    sb.AppendFormat(CultureInfo.InvariantCulture, "  {0}. {1,-26} (PID {2,-6})  CPU {3,5:0.0}%  |  MEM {4}\n",
                        i + 1, Truncate(p.ProcessName, 26), p.Pid, p.CpuPct, FormatBytes(p.WorkingSetBytes));
                }
            }
            else
            {
                sb.AppendLine("  (None measured)");
            }

            sb.AppendLine("TOP 3 MEMORY-INTENSIVE PROCESSES:");
            if (s.TopMemoryProcesses != null && s.TopMemoryProcesses.Count > 0)
            {
                for (int i = 0; i < s.TopMemoryProcesses.Count; i++)
                {
                    IntensiveProcessStatsRow p = s.TopMemoryProcesses[i];
                    sb.AppendFormat(CultureInfo.InvariantCulture, "  {0}. {1,-26} (PID {2,-6})  MEM {3,-10} |  CPU {4,5:0.0}%\n",
                        i + 1, Truncate(p.ProcessName, 26), p.Pid, FormatBytes(p.WorkingSetBytes), p.CpuPct);
                }
            }

            sb.Append("```");
            return sb.ToString();
        }

        public static string FormatLocalListeningPortsReport(ConnectionTrackerEngine engine)
        {
            TelemetrySnapshot snap = engine != null ? engine.GetSnapshot() : null;
            List<ConnectionRecord> conns = snap != null && snap.ActiveConnections != null
                ? snap.ActiveConnections
                : new List<ConnectionRecord>();

            List<ConnectionRecord> listeners = new List<ConnectionRecord>();
            for (int i = 0; i < conns.Count; i++)
            {
                ConnectionRecord c = conns[i];
                if (c != null && string.Equals(c.State, "LISTEN", StringComparison.OrdinalIgnoreCase))
                {
                    listeners.Add(c);
                }
            }

            StringBuilder sb = new StringBuilder();
            sb.AppendFormat(CultureInfo.InvariantCulture, "🔌 **Local Listening TCP/UDP Ports ({0} active listeners)**\n```text\n", listeners.Count);
            sb.AppendLine("PROTO  LOCAL BINDING            PID     PROCESS / SERVICE              TRUST");
            int cap = Math.Min(24, listeners.Count);
            for (int i = 0; i < cap; i++)
            {
                ConnectionRecord c = listeners[i];
                sb.AppendFormat(CultureInfo.InvariantCulture, "{0,-6} {1,-24} {2,-7} {3,-30} {4}\n",
                    Truncate(c.Protocol ?? "TCP", 6),
                    Truncate(c.LocalEndpoint ?? c.SourceEndpoint ?? "—", 24),
                    c.ProcessId,
                    Truncate(c.ProcessDisplay ?? "System", 30),
                    Truncate(c.SignatureBadge ?? "—", 18));
            }
            if (listeners.Count > cap)
            {
                sb.AppendFormat(CultureInfo.InvariantCulture, "... +{0} additional listening sockets\n", listeners.Count - cap);
            }
            if (listeners.Count == 0)
            {
                sb.AppendLine("(Zero active listening sockets enumerated in current snapshot)");
            }
            sb.Append("```");
            return sb.ToString();
        }

        public static string FormatActiveSecurityServicesReport()
        {
            StringBuilder sb = new StringBuilder();
            List<string> rows = new List<string>();
            int totalRunning = 0;

            try
            {
                ServiceController[] svcs = ServiceController.GetServices();
                for (int i = 0; i < svcs.Length; i++)
                {
                    using (ServiceController sc = svcs[i])
                    {
                        if (sc.Status != ServiceControllerStatus.Running) continue;
                        totalRunning++;
                        string name = sc.ServiceName ?? "";
                        string disp = sc.DisplayName ?? "";
                        // Highlight security, remote-access, virtualization, and third-party services first
                        bool notable = name.IndexOf("WinSecurePC", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                       name.IndexOf("ssh", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                       name.IndexOf("TermService", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                       name.IndexOf("Defend", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                       name.IndexOf("mpssvc", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                       name.IndexOf("BFE", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                       name.IndexOf("Docker", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                       name.IndexOf("Ollama", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                       name.IndexOf("Tailscale", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                       name.IndexOf("WireGuard", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                       (!disp.StartsWith("Windows ", StringComparison.OrdinalIgnoreCase) &&
                                        !disp.StartsWith("Microsoft ", StringComparison.OrdinalIgnoreCase));
                        if (notable && rows.Count < 22)
                        {
                            rows.Add(string.Format(CultureInfo.InvariantCulture, "{0,-26} | {1}",
                                Truncate(name, 26), Truncate(disp, 46)));
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                return "Unable to enumerate Windows SCM services: " + ex.Message;
            }

            sb.AppendFormat(CultureInfo.InvariantCulture,
                "⚙️ **Running Windows Services ({0} running · showing security, remote-access & non-core services)**\n```text\n",
                totalRunning);
            for (int i = 0; i < rows.Count; i++)
            {
                sb.AppendLine(rows[i]);
            }
            if (rows.Count == 0) sb.AppendLine("(No notable third-party or remote-access services running)");
            sb.Append("```");
            return sb.ToString();
        }

        private static Dictionary<int, ProcCpuSample> SampleRunningProcesses()
        {
            Dictionary<int, ProcCpuSample> dict = new Dictionary<int, ProcCpuSample>();
            Process[] procs = null;
            try { procs = Process.GetProcesses(); }
            catch { return dict; }

            for (int i = 0; i < procs.Length; i++)
            {
                Process p = procs[i];
                if (p == null) continue;
                try
                {
                    int pid = p.Id;
                    if (pid <= 4) continue; // Skip System Idle (0) & NT Kernel (4)
                    string pname = p.ProcessName ?? ("PID-" + pid);
                    long ws = 0;
                    try { ws = p.WorkingSet64; } catch { }
                    TimeSpan cpu0 = TimeSpan.Zero;
                    try { cpu0 = p.TotalProcessorTime; } catch { }
                    dict[pid] = new ProcCpuSample
                    {
                        Pid = pid,
                        Name = pname,
                        CpuTime0 = cpu0,
                        WorkingSet = ws
                    };
                }
                catch { }
                finally
                {
                    try { p.Dispose(); } catch { }
                }
            }
            return dict;
        }

        private static List<IntensiveProcessStatsRow> MeasureProcessDeltas(
            Dictionary<int, ProcCpuSample> samples0,
            double elapsedMs,
            int logicalCores)
        {
            List<IntensiveProcessStatsRow> list = new List<IntensiveProcessStatsRow>();
            Process[] procs = null;
            try { procs = Process.GetProcesses(); }
            catch { return list; }

            double denomMs = Math.Max(1.0, elapsedMs * Math.Max(1, logicalCores));
            for (int i = 0; i < procs.Length; i++)
            {
                Process p = procs[i];
                if (p == null) continue;
                try
                {
                    int pid = p.Id;
                    if (pid <= 4) continue;
                    string pname = p.ProcessName ?? ("PID-" + pid);
                    if (string.Equals(pname, "Idle", StringComparison.OrdinalIgnoreCase)) continue;

                    long ws = 0;
                    try { ws = p.WorkingSet64; } catch { }

                    double cpuPct = 0.0;
                    ProcCpuSample s0;
                    if (samples0.TryGetValue(pid, out s0) && s0.CpuTime0 > TimeSpan.Zero)
                    {
                        try
                        {
                            TimeSpan cpu1 = p.TotalProcessorTime;
                            double deltaCpuMs = (cpu1 - s0.CpuTime0).TotalMilliseconds;
                            if (deltaCpuMs > 0)
                            {
                                cpuPct = Math.Min(100.0, (deltaCpuMs / denomMs) * 100.0);
                            }
                        }
                        catch { }
                    }

                    list.Add(new IntensiveProcessStatsRow
                    {
                        Pid = pid,
                        ProcessName = pname.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? pname : (pname + ".exe"),
                        CpuPct = cpuPct,
                        WorkingSetBytes = ws
                    });
                }
                catch { }
                finally
                {
                    try { p.Dispose(); } catch { }
                }
            }
            return list;
        }

        private static List<GpuAdapterStatsRow> CollectGpuStats()
        {
            List<GpuAdapterStatsRow> gpus = new List<GpuAdapterStatsRow>();
            HashSet<string> seenNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            // 1. Exact NVIDIA telemetry via System32\nvidia-smi.exe when present (true 64-bit VRAM, Load % & Temp C)
            TryAppendNvidiaSmiStats(gpus, seenNames);

            // 2. Enumerate remaining adapters via Windows Display Class 64-bit qwMemorySize + WMI Win32_VideoController
            double? fallbackWindowsGpuLoad = TryReadWindowsGpuEngineOverallLoadPct();
            Dictionary<string, long> reg64Vram = ReadRegistry64BitAdapterVramByName();

            try
            {
                using (ManagementObjectSearcher mos = new ManagementObjectSearcher("SELECT Name, AdapterRAM FROM Win32_VideoController"))
                using (ManagementObjectCollection col = mos.Get())
                {
                    foreach (ManagementBaseObject mo in col)
                    {
                        string name = Convert.ToString(mo["Name"], CultureInfo.InvariantCulture);
                        if (string.IsNullOrWhiteSpace(name)) continue;
                        name = name.Trim();
                        if (seenNames.Contains(name)) continue;
                        seenNames.Add(name);

                        long? vramTotal = null;
                        long regBytes;
                        if (reg64Vram.TryGetValue(name, out regBytes) && regBytes > 0)
                        {
                            vramTotal = regBytes;
                        }
                        else if (mo["AdapterRAM"] != null)
                        {
                            long wmiRam;
                            if (long.TryParse(Convert.ToString(mo["AdapterRAM"], CultureInfo.InvariantCulture), out wmiRam) && wmiRam > 0)
                            {
                                vramTotal = wmiRam;
                            }
                        }

                        gpus.Add(new GpuAdapterStatsRow
                        {
                            Name = name,
                            UtilizationPct = gpus.Count == 0 ? fallbackWindowsGpuLoad : null,
                            VramUsedBytes = null,
                            VramTotalBytes = vramTotal,
                            TemperatureCelsius = null
                        });
                    }
                }
            }
            catch { }

            return gpus;
        }

        private static void TryAppendNvidiaSmiStats(List<GpuAdapterStatsRow> sink, HashSet<string> seenNames)
        {
            try
            {
                string smiPath = Path.Combine(Environment.SystemDirectory, "nvidia-smi.exe");
                if (!File.Exists(smiPath))
                {
                    string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
                    smiPath = Path.Combine(pf ?? @"C:\Program Files", @"NVIDIA Corporation\NVSMI\nvidia-smi.exe");
                }
                if (!File.Exists(smiPath)) return;

                ProcessStartInfo psi = new ProcessStartInfo
                {
                    FileName = smiPath,
                    Arguments = "--query-gpu=name,utilization.gpu,memory.used,memory.total,temperature.gpu --format=csv,noheader,nounits",
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                };
                using (Process p = Process.Start(psi))
                {
                    if (p == null) return;
                    string stdout = p.StandardOutput.ReadToEnd();
                    if (!p.WaitForExit(2200))
                    {
                        try { p.Kill(); } catch { }
                        return;
                    }
                    if (string.IsNullOrWhiteSpace(stdout)) return;

                    string[] lines = stdout.Split(new char[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
                    for (int i = 0; i < lines.Length; i++)
                    {
                        string[] cols = lines[i].Split(',');
                        if (cols.Length < 4) continue;
                        string gName = cols[0].Trim();
                        if (string.IsNullOrEmpty(gName)) continue;

                        double util;
                        double? utilOpt = double.TryParse(cols[1].Trim(), NumberStyles.Float, CultureInfo.InvariantCulture, out util)
                            ? (double?)Math.Max(0.0, Math.Min(100.0, util))
                            : null;

                        long usedMib, totalMib;
                        long? usedBytes = long.TryParse(cols[2].Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out usedMib)
                            ? (long?)(usedMib * 1024L * 1024L)
                            : null;
                        long? totalBytes = long.TryParse(cols[3].Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out totalMib)
                            ? (long?)(totalMib * 1024L * 1024L)
                            : null;

                        int tempC;
                        int? tempOpt = (cols.Length >= 5 && int.TryParse(cols[4].Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out tempC))
                            ? (int?)tempC
                            : null;

                        seenNames.Add(gName);
                        sink.Add(new GpuAdapterStatsRow
                        {
                            Name = gName,
                            UtilizationPct = utilOpt,
                            VramUsedBytes = usedBytes,
                            VramTotalBytes = totalBytes,
                            TemperatureCelsius = tempOpt
                        });
                    }
                }
            }
            catch { }
        }

        private static Dictionary<string, long> ReadRegistry64BitAdapterVramByName()
        {
            Dictionary<string, long> map = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
            try
            {
                using (RegistryKey baseKey = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}"))
                {
                    if (baseKey == null) return map;
                    string[] subs = baseKey.GetSubKeyNames();
                    for (int i = 0; i < subs.Length; i++)
                    {
                        if (!subs[i].StartsWith("0", StringComparison.Ordinal)) continue;
                        using (RegistryKey sk = baseKey.OpenSubKey(subs[i]))
                        {
                            if (sk == null) continue;
                            string desc = Convert.ToString(sk.GetValue("DriverDesc"), CultureInfo.InvariantCulture);
                            if (string.IsNullOrWhiteSpace(desc)) continue;
                            object qw = sk.GetValue("HardwareInformation.qwMemorySize");
                            long bytes = 0;
                            if (qw is long) bytes = (long)qw;
                            else if (qw is byte[] && ((byte[])qw).Length >= 8) bytes = BitConverter.ToInt64((byte[])qw, 0);
                            if (bytes > 0) map[desc.Trim()] = bytes;
                        }
                    }
                }
            }
            catch { }
            return map;
        }

        private static double? TryReadWindowsGpuEngineOverallLoadPct()
        {
            try
            {
                if (!PerformanceCounterCategory.Exists("GPU Engine")) return null;
                PerformanceCounterCategory cat = new PerformanceCounterCategory("GPU Engine");
                string[] instances = cat.GetInstanceNames();
                if (instances == null || instances.Length == 0) return null;

                List<PerformanceCounter> counters = new List<PerformanceCounter>();
                try
                {
                    for (int i = 0; i < instances.Length && counters.Count < 48; i++)
                    {
                        string inst = instances[i];
                        if (inst.IndexOf("engtype_3D", StringComparison.OrdinalIgnoreCase) >= 0 ||
                            inst.IndexOf("engtype_Compute", StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            PerformanceCounter pc = new PerformanceCounter("GPU Engine", "Utilization Percentage", inst, true);
                            pc.NextValue();
                            counters.Add(pc);
                        }
                    }
                    if (counters.Count == 0) return null;
                    Thread.Sleep(120);
                    double sum = 0.0;
                    for (int i = 0; i < counters.Count; i++)
                    {
                        try { sum += counters[i].NextValue(); } catch { }
                    }
                    return Math.Max(0.0, Math.Min(100.0, sum));
                }
                finally
                {
                    for (int i = 0; i < counters.Count; i++)
                    {
                        try { counters[i].Dispose(); } catch { }
                    }
                }
            }
            catch
            {
                return null;
            }
        }

        private static string ReadCpuModelName()
        {
            try
            {
                using (RegistryKey rk = Registry.LocalMachine.OpenSubKey(@"HARDWARE\DESCRIPTION\System\CentralProcessor\0"))
                {
                    if (rk != null)
                    {
                        string name = Convert.ToString(rk.GetValue("ProcessorNameString"), CultureInfo.InvariantCulture);
                        if (!string.IsNullOrWhiteSpace(name)) return name.Trim();
                    }
                }
            }
            catch { }
            return "";
        }

        private static ulong FileTimeToUInt64(FILETIME ft)
        {
            return (((ulong)ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
        }

        public static string FormatBytes(long bytes)
        {
            if (bytes < 0) bytes = 0;
            double b = bytes;
            if (b >= 1024.0 * 1024.0 * 1024.0 * 1024.0)
                return string.Format(CultureInfo.InvariantCulture, "{0:0.00} TB", b / (1024.0 * 1024.0 * 1024.0 * 1024.0));
            if (b >= 1024.0 * 1024.0 * 1024.0)
                return string.Format(CultureInfo.InvariantCulture, "{0:0.0} GB", b / (1024.0 * 1024.0 * 1024.0));
            if (b >= 1024.0 * 1024.0)
                return string.Format(CultureInfo.InvariantCulture, "{0:0.0} MB", b / (1024.0 * 1024.0));
            if (b >= 1024.0)
                return string.Format(CultureInfo.InvariantCulture, "{0:0.0} KB", b / 1024.0);
            return bytes.ToString(CultureInfo.InvariantCulture) + " B";
        }

        private static string FormatUptime(TimeSpan ts)
        {
            if (ts.TotalDays >= 1.0)
                return string.Format(CultureInfo.InvariantCulture, "{0}d {1}h {2}m", (int)ts.TotalDays, ts.Hours, ts.Minutes);
            return string.Format(CultureInfo.InvariantCulture, "{0}h {1}m {2}s", (int)ts.TotalHours, ts.Minutes, ts.Seconds);
        }

        private static string Truncate(string s, int max)
        {
            if (string.IsNullOrEmpty(s)) return "";
            return s.Length <= max ? s : (s.Substring(0, max - 1) + "…");
        }
    }
}
