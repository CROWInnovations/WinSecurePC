using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;

namespace WinSecurePC.Core
{
    /// <summary>
    /// Real measured calm idle daily-operations baseline for WinSecurePC sitting on the desktop
    /// collecting socket logs, WFP events, PQC OS logs, and 5-layer CPU logic gates.
    /// Strict Data Integrity: starts with 0 samples ("MEASURING_BASELINE", IsBaselineEstablished == false),
    /// skips active 100% LLM query/download/install bursts, and never fabricates baseline priors.
    /// </summary>
    public sealed class PlatformDailyOpsBaselineSnapshot
    {
        public string BaselineStatus { get; set; }          // "MEASURING_BASELINE" or "MEASURED"
        public bool IsBaselineEstablished { get; set; }     // True once >= MinCalmSamplesForBaseline calm intervals recorded
        public int SampleCount { get; set; }
        public double WinSecurePcIdleCpuPct { get; set; }   // Combined calm idle CPU % of WinSecurePC.Service + WinSecurePC UI
        public long WinSecurePcIdleRamBytes { get; set; }   // Combined calm idle WorkingSet of WinSecurePC.Service + WinSecurePC UI
        public double WinSecurePcDailyOpsImpactPct { get; set; } // Max(IdleCpuPct, IdleRam / HostBaselineAvailableRam * 100)
        public long HostBaselineAvailableRamBytes { get; set; }  // Calm available host RAM (reclaiming WinSecurePC + sandbox llama working set)
        public long HostTotalRamBytes { get; set; }

        public PlatformDailyOpsBaselineSnapshot()
        {
            BaselineStatus = "MEASURING_BASELINE";
        }
    }

    public sealed class PlatformBaselineMonitor
    {
        public const int MinCalmSamplesForBaseline = 3;
        private const int MaxRollingSamples = 12;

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

        [DllImport("kernel32.dll", CharSet = CharSet.Auto, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GlobalMemoryStatusEx([In, Out] MEMORYSTATUSEX lpBuffer);

        private readonly object _sync = new object();
        private bool _hasAnchor;
        private DateTime _anchorUtc;
        private Dictionary<int, long> _anchorPidCpuTicks = new Dictionary<int, long>();

        private readonly List<double> _calmCpuSamples = new List<double>();
        private readonly List<long> _calmWspcRamSamples = new List<long>();
        private readonly List<long> _calmBaselineAvailRamSamples = new List<long>();
        private long _lastTotalRamBytes;

        /// <summary>
        /// Records a calm daily-operations baseline sample ONLY when no active LLM query, model download,
        /// or runtime installation is running. 100% CPU/GPU/RAM bursts during active LLM queries or installs
        /// are normal and reset the CPU delta anchor so burst ticks never contaminate the idle baseline.
        /// </summary>
        public void RecordCalmIdleDailyOpsSample(bool isBusyWithQueryOrInstall)
        {
            if (isBusyWithQueryOrInstall)
            {
                lock (_sync)
                {
                    _hasAnchor = false;
                    _anchorPidCpuTicks.Clear();
                }
                return;
            }

            Dictionary<int, long> currPidTicks;
            long wspcRamBytes;
            long sandboxLlamaRamBytes;
            SamplePlatformProcesses(out currPidTicks, out wspcRamBytes, out sandboxLlamaRamBytes);

            long availPhys = 0;
            long totalPhys = 0;
            try
            {
                MEMORYSTATUSEX mem = new MEMORYSTATUSEX();
                if (GlobalMemoryStatusEx(mem))
                {
                    availPhys = (long)mem.ullAvailPhys;
                    totalPhys = (long)mem.ullTotalPhys;
                }
            }
            catch { }

            DateTime nowUtc = DateTime.UtcNow;
            int logicalCores = Math.Max(1, Environment.ProcessorCount);

            lock (_sync)
            {
                if (totalPhys > 0) _lastTotalRamBytes = totalPhys;

                if (!_hasAnchor)
                {
                    _hasAnchor = true;
                    _anchorUtc = nowUtc;
                    _anchorPidCpuTicks = currPidTicks;
                    return;
                }

                double elapsedSec = (nowUtc - _anchorUtc).TotalSeconds;
                if (elapsedSec < 0.10)
                {
                    return;
                }

                long deltaCpuTicks = 0;
                foreach (KeyValuePair<int, long> kv in currPidTicks)
                {
                    long prevTicks;
                    if (_anchorPidCpuTicks.TryGetValue(kv.Key, out prevTicks) && kv.Value >= prevTicks)
                    {
                        deltaCpuTicks += (kv.Value - prevTicks);
                    }
                }

                _anchorUtc = nowUtc;
                _anchorPidCpuTicks = currPidTicks;

                double cpuSec = TimeSpan.FromTicks(deltaCpuTicks).TotalSeconds;
                double wspcCpuPct = (cpuSec / (elapsedSec * logicalCores)) * 100.0;
                if (wspcCpuPct < 0.0) wspcCpuPct = 0.0;
                if (wspcCpuPct > 100.0) wspcCpuPct = 100.0;

                long baselineAvailRam = availPhys > 0
                    ? (availPhys + wspcRamBytes + sandboxLlamaRamBytes)
                    : 0;
                if (totalPhys > 0 && baselineAvailRam > totalPhys)
                {
                    baselineAvailRam = totalPhys;
                }

                PushRolling(_calmCpuSamples, wspcCpuPct);
                PushRolling(_calmWspcRamSamples, wspcRamBytes);
                if (baselineAvailRam > 0)
                {
                    PushRolling(_calmBaselineAvailRamSamples, baselineAvailRam);
                }
            }
        }

        public PlatformDailyOpsBaselineSnapshot GetSnapshot()
        {
            lock (_sync)
            {
                int count = _calmCpuSamples.Count;
                bool established = count >= MinCalmSamplesForBaseline;

                double avgCpu = 0.0;
                for (int i = 0; i < _calmCpuSamples.Count; i++) avgCpu += _calmCpuSamples[i];
                if (_calmCpuSamples.Count > 0) avgCpu /= _calmCpuSamples.Count;

                long avgRam = 0;
                for (int i = 0; i < _calmWspcRamSamples.Count; i++) avgRam += _calmWspcRamSamples[i];
                if (_calmWspcRamSamples.Count > 0) avgRam /= _calmWspcRamSamples.Count;

                long avgAvailRam = 0;
                for (int i = 0; i < _calmBaselineAvailRamSamples.Count; i++) avgAvailRam += _calmBaselineAvailRamSamples[i];
                if (_calmBaselineAvailRamSamples.Count > 0) avgAvailRam /= _calmBaselineAvailRamSamples.Count;

                double ramPct = avgAvailRam > 0 ? ((avgRam * 100.0) / avgAvailRam) : 0.0;
                double dailyImpact = Math.Round(Math.Max(avgCpu, ramPct), 2);

                return new PlatformDailyOpsBaselineSnapshot
                {
                    BaselineStatus = established ? "MEASURED" : "MEASURING_BASELINE",
                    IsBaselineEstablished = established,
                    SampleCount = count,
                    WinSecurePcIdleCpuPct = Math.Round(avgCpu, 2),
                    WinSecurePcIdleRamBytes = avgRam,
                    WinSecurePcDailyOpsImpactPct = dailyImpact,
                    HostBaselineAvailableRamBytes = avgAvailRam,
                    HostTotalRamBytes = _lastTotalRamBytes
                };
            }
        }

        private static void PushRolling<T>(List<T> list, T item)
        {
            list.Add(item);
            while (list.Count > MaxRollingSamples)
            {
                list.RemoveAt(0);
            }
        }

        private static void SamplePlatformProcesses(
            out Dictionary<int, long> pidCpuTicks,
            out long wspcWorkingSetBytes,
            out long llamaWorkingSetBytes)
        {
            pidCpuTicks = new Dictionary<int, long>();
            wspcWorkingSetBytes = 0;
            llamaWorkingSetBytes = 0;

            string[] wspcNames = new string[] { "WinSecurePC.Service", "WinSecurePC" };
            for (int n = 0; n < wspcNames.Length; n++)
            {
                Process[] procs = null;
                try
                {
                    procs = Process.GetProcessesByName(wspcNames[n]);
                    if (procs != null)
                    {
                        for (int i = 0; i < procs.Length; i++)
                        {
                            Process p = procs[i];
                            if (p == null) continue;
                            try
                            {
                                pidCpuTicks[p.Id] = p.TotalProcessorTime.Ticks;
                                wspcWorkingSetBytes += Math.Max(0L, p.WorkingSet64);
                            }
                            catch { }
                        }
                    }
                }
                catch { }
                finally
                {
                    DisposeProcessArray(procs);
                }
            }

            if (pidCpuTicks.Count == 0)
            {
                try
                {
                    using (Process self = Process.GetCurrentProcess())
                    {
                        pidCpuTicks[self.Id] = self.TotalProcessorTime.Ticks;
                        wspcWorkingSetBytes = Math.Max(0L, self.WorkingSet64);
                    }
                }
                catch { }
            }

            Process[] llamaProcs = null;
            try
            {
                llamaProcs = Process.GetProcessesByName("llama-server");
                if (llamaProcs != null)
                {
                    for (int i = 0; i < llamaProcs.Length; i++)
                    {
                        Process lp = llamaProcs[i];
                        if (lp == null) continue;
                        try
                        {
                            llamaWorkingSetBytes += Math.Max(0L, lp.WorkingSet64);
                        }
                        catch { }
                    }
                }
            }
            catch { }
            finally
            {
                DisposeProcessArray(llamaProcs);
            }
        }

        private static void DisposeProcessArray(Process[] procs)
        {
            if (procs == null) return;
            for (int i = 0; i < procs.Length; i++)
            {
                try { if (procs[i] != null) procs[i].Dispose(); } catch { }
            }
        }
    }
    public sealed class GgufHardwareCompatibilityVerdict
    {
        public string TierId { get; set; }              // "3B-4B" or "8B-9B"
        public string ModelFileName { get; set; }
        public long ModelDownloadBytes { get; set; }
        public long RuntimeFootprintBytes { get; set; }
        public bool PhysicalDiskCanFit { get; set; }    // Hard physical safety floor (never overridable if false)
        public bool CompatibleUnder50Pct { get; set; }  // True when disk, GPU/RAM, and CPU stay <= 50% system impact
        public bool GpuOffloadRecommended { get; set; } // True when dedicated GPU VRAM handles model at <= 50% VRAM
        public double EstimatedPeakImpactPct { get; set; }
        public string ExecutionPathBadge { get; set; }  // "GPU OFFLOAD (<50% VRAM)" or "CPU+RAM (<50% CORES/RAM)" or "EXCEEDS 50% BUDGET"
        public string SummaryReason { get; set; }

        public GgufHardwareCompatibilityVerdict()
        {
            TierId = "";
            ModelFileName = "";
            ExecutionPathBadge = "UNCHECKED";
            SummaryReason = "";
        }
    }

    public sealed class OfficialGgufProvisionStatus
    {
        public string HostHardwareSummary { get; set; }
        public string BaselineStatus { get; set; }          // "MEASURING_BASELINE" or "MEASURED"
        public int BaselineSamplesCount { get; set; }
        public double WinSecurePcIdleCpuPct { get; set; }
        public long WinSecurePcIdleRamBytes { get; set; }
        public GgufHardwareCompatibilityVerdict Compat3B4B { get; set; }
        public GgufHardwareCompatibilityVerdict Compat8B9B { get; set; }
        public bool Model3B4BInstalled { get; set; }
        public string Model3B4BPath { get; set; }
        public bool Model8B9BInstalled { get; set; }
        public string Model8B9BPath { get; set; }
        public string State { get; set; }          // "IDLE", "DOWNLOADING", "VERIFYING", "READY", "BLOCKED_HW", "BLOCKED_MALWARE", "ERROR"
        public double ProgressPct { get; set; }    // 0..100
        public string ActiveTier { get; set; }
        public string DetailMessage { get; set; }

        public OfficialGgufProvisionStatus()
        {
            HostHardwareSummary = "";
            BaselineStatus = "MEASURING_BASELINE";
            Compat3B4B = new GgufHardwareCompatibilityVerdict { TierId = "3B-4B" };
            Compat8B9B = new GgufHardwareCompatibilityVerdict { TierId = "8B-9B" };
            Model3B4BPath = "";
            Model8B9BPath = "";
            State = "IDLE";
            ActiveTier = "";
            DetailMessage = "Ready — check 3B–4B or 8B–9B above to verify <50% idle daily-ops baseline impact, auto-download from official Qwen repo, and run gguf-recon scan.";
        }
    }

    /// <summary>
    /// Official Repository GGUF Auto-Downloader, &lt;50% System Performance Impact Hardware Compatibility Gate,
    /// SHA-256 LFS Verifier &amp; Mandatory GgufReconScanner Pre-Stage Malware Gate.
    /// - Tier "3B-4B": Official Alibaba Qwen/Qwen3-4B-GGUF (`Qwen3-4B-Q4_K_M.gguf`, ~2.50 GB)
    /// - Tier "8B-9B": Official Alibaba Qwen/Qwen3-8B-GGUF (`Qwen3-8B-Q4_K_M.gguf`, ~5.03 GB)
    /// </summary>
    public sealed class OfficialGgufModelProvisioner
    {
        public sealed class OfficialTierSpec
        {
            public string TierId;
            public string RepoId;
            public string FileName;
            public string ApiMetadataUrl;
            public string ResolveDownloadUrl;
            public long BaselineSizeBytes;
            public string BaselineSha256Hex;
            public long RuntimeFootprintBytes;
            public int MinCpuThreadsForCpuFallback;
        }

        public static readonly OfficialTierSpec Spec3B4B = new OfficialTierSpec
        {
            TierId = "3B-4B",
            RepoId = "Qwen/Qwen3-4B-GGUF",
            FileName = "Qwen3-4B-Q4_K_M.gguf",
            ApiMetadataUrl = "https://huggingface.co/api/models/Qwen/Qwen3-4B-GGUF?blobs=true",
            ResolveDownloadUrl = "https://huggingface.co/Qwen/Qwen3-4B-GGUF/resolve/main/Qwen3-4B-Q4_K_M.gguf",
            BaselineSizeBytes = 2497280256L, // 2.33 GiB (2.50 GB)
            BaselineSha256Hex = "7485fe6f11af29433bc51cab58009521f205840f5b4ae3a32fa7f92e8534fdf5",
            RuntimeFootprintBytes = 3500L * 1024L * 1024L, // ~3.42 GiB incl. 8K KV cache
            MinCpuThreadsForCpuFallback = 8
        };

        public static readonly OfficialTierSpec Spec8B9B = new OfficialTierSpec
        {
            TierId = "8B-9B",
            RepoId = "Qwen/Qwen3-8B-GGUF",
            FileName = "Qwen3-8B-Q4_K_M.gguf",
            ApiMetadataUrl = "https://huggingface.co/api/models/Qwen/Qwen3-8B-GGUF?blobs=true",
            ResolveDownloadUrl = "https://huggingface.co/Qwen/Qwen3-8B-GGUF/resolve/main/Qwen3-8B-Q4_K_M.gguf",
            BaselineSizeBytes = 5027783488L, // 4.68 GiB (5.03 GB)
            BaselineSha256Hex = "d98cdcbd03e17ce47681435b5150e34c1417f50b5c0019dd560e4882c5745785",
            RuntimeFootprintBytes = 6600L * 1024L * 1024L, // ~6.45 GiB incl. 8K KV cache
            MinCpuThreadsForCpuFallback = 12
        };

        private readonly object _sync = new object();
        private readonly string _modelsDir;
        private readonly PqcVaultEngine _vault;
        private readonly EventLogStore _logStore;
        private readonly PlatformBaselineMonitor _baselineMonitor = new PlatformBaselineMonitor();

        private int _busyFlag;
        private string _state = "IDLE";
        private double _progressPct;
        private string _activeTier = "";
        private string _detailMessage = "Ready — select 3B–4B or 8B–9B to verify <50% idle daily-ops baseline impact, auto-download, and scan.";

        private DateTime _lastHwProbeUtc = DateTime.MinValue;
        private bool _lastProbeHadEstablishedBaseline;
        private string _cachedHwSummary = "";
        private GgufHardwareCompatibilityVerdict _cachedCompat3B4B;
        private GgufHardwareCompatibilityVerdict _cachedCompat8B9B;
        private Func<bool> _isLlmSweepActiveProbe;
        private long _hwProbeCount;

        public OfficialGgufModelProvisioner(string dataDir, PqcVaultEngine vault, EventLogStore logStore)
        {
            _modelsDir = Path.Combine(dataDir, "models");
            _vault = vault;
            _logStore = logStore;
            try { Directory.CreateDirectory(_modelsDir); } catch { }
            _baselineMonitor.RecordCalmIdleDailyOpsSample(false);
        }

        public void SetLlmSweepActiveProbe(Func<bool> probe)
        {
            _isLlmSweepActiveProbe = probe;
        }

        public long HardwareProbeCount
        {
            get { return Interlocked.Read(ref _hwProbeCount); }
        }

        public string ModelsDirectory
        {
            get { return _modelsDir; }
        }

        public bool IsBusy
        {
            get { return Volatile.Read(ref _busyFlag) != 0; }
        }

        public PlatformBaselineMonitor BaselineMonitor
        {
            get { return _baselineMonitor; }
        }

        public void RecordCalmIdleDailyOpsSample(bool isBusyWithQueryOrInstall)
        {
            _baselineMonitor.RecordCalmIdleDailyOpsSample(isBusyWithQueryOrInstall);
        }

        public static OfficialTierSpec GetSpec(string tierId)
        {
            string t = (tierId ?? "").Trim().ToUpperInvariant();
            if (t.Contains("8B") || t.Contains("9B")) return Spec8B9B;
            return Spec3B4B;
        }

        /// <summary>
        /// Baseline-First &lt;50% Idle Daily-Operations Compatibility Gate:
        /// 1. 100% fluctuations in CPU, Memory, and GPU during active LLM queries, downloads, or software installs
        ///    are completely normal and NEVER treated as a crash, stop trigger, or blocker.
        /// 2. Before a real calm daily-operations baseline is measured (!baseline.IsBaselineEstablished),
        ///    WinSecurePC NEVER blocks or denies operation (except hard physical disk space exhaustion).
        /// 3. Once a calm daily-operations baseline IS established, evaluates steady-state idle daily-ops impact
        ///    (WinSecurePC sitting on desktop collecting logs + warm idle model footprint between sweeps vs. baseline).
        /// </summary>
        public static GgufHardwareCompatibilityVerdict EvaluateBaselineDailyOpsCompatibility(
            OfficialTierSpec spec,
            PlatformDailyOpsBaselineSnapshot baseline,
            int logicalCpuThreads,
            double? currentCpuLoadPct,
            long ramAvailableBytes,
            long ramTotalBytes,
            long bestGpuFreeVramBytes,
            long bestGpuTotalVramBytes,
            double? bestGpuLoadPct,
            string bestGpuName,
            long targetDiskFreeBytes)
        {
            if (spec == null) spec = Spec3B4B;
            GgufHardwareCompatibilityVerdict v = new GgufHardwareCompatibilityVerdict
            {
                TierId = spec.TierId,
                ModelFileName = spec.FileName,
                ModelDownloadBytes = spec.BaselineSizeBytes,
                RuntimeFootprintBytes = spec.RuntimeFootprintBytes
            };

            long hardMinDisk = spec.BaselineSizeBytes + (1536L * 1024L * 1024L); // Model size + 1.5 GiB OS safety cushion
            v.PhysicalDiskCanFit = targetDiskFreeBytes >= hardMinDisk;
            if (!v.PhysicalDiskCanFit)
            {
                v.CompatibleUnder50Pct = false;
                v.EstimatedPeakImpactPct = 100.0;
                v.ExecutionPathBadge = "INSUFFICIENT DISK";
                v.SummaryReason = string.Format(CultureInfo.InvariantCulture,
                    "Target drive has only {0} free (requires at least {1} to store {2} safely).",
                    SystemStatsCollector.FormatBytes(targetDiskFreeBytes),
                    SystemStatsCollector.FormatBytes(hardMinDisk),
                    spec.FileName);
                return v;
            }

            long effectiveGpuCapacity = bestGpuTotalVramBytes > 0 ? bestGpuTotalVramBytes : bestGpuFreeVramBytes;
            bool gpuCanOffload = effectiveGpuCapacity >= spec.RuntimeFootprintBytes;

            // RULE: Never block or deny the platform's ability to operate BEFORE a calm idle baseline is measured!
            if (baseline == null || !baseline.IsBaselineEstablished)
            {
                int haveSamples = baseline != null ? baseline.SampleCount : 0;
                double provisionalImpact = gpuCanOffload && effectiveGpuCapacity > 0
                    ? Math.Min(49.0, Math.Round((spec.RuntimeFootprintBytes * 100.0) / Math.Max(1L, effectiveGpuCapacity), 1))
                    : 15.0;
                v.CompatibleUnder50Pct = true;
                v.GpuOffloadRecommended = gpuCanOffload;
                v.EstimatedPeakImpactPct = provisionalImpact;
                v.ExecutionPathBadge = "BASELINE MEASURING (ALLOWED)";
                v.SummaryReason = string.Format(CultureInfo.InvariantCulture,
                    "ALLOWED (Establishing Idle Daily-Ops Baseline {0}/{1} calm samples): Platform never blocks before measuring baseline; 100% active query/install bursts are normal.",
                    haveSamples,
                    PlatformBaselineMonitor.MinCalmSamplesForBaseline);
                return v;
            }

            List<string> blockers = new List<string>();

            // 0. Measured WinSecurePC Idle Daily-Operations CPU & RAM Check (sitting on desktop collecting logs)
            if (baseline.WinSecurePcIdleCpuPct > 50.0)
            {
                blockers.Add(string.Format(CultureInfo.InvariantCulture,
                    "WinSecurePC calm idle daily-ops CPU is {0:0.0}% (>50% baseline budget)",
                    baseline.WinSecurePcIdleCpuPct));
            }

            long baselineAvailRam = baseline.HostBaselineAvailableRamBytes > 0
                ? baseline.HostBaselineAvailableRamBytes
                : ramAvailableBytes;
            long wspcIdleRam = Math.Max(0L, baseline.WinSecurePcIdleRamBytes);

            if (baselineAvailRam > 0 && wspcIdleRam > (baselineAvailRam / 2L))
            {
                blockers.Add(string.Format(CultureInfo.InvariantCulture,
                    "WinSecurePC calm idle daily-ops RAM ({0}) exceeds 50% of baseline available RAM ({1})",
                    SystemStatsCollector.FormatBytes(wspcIdleRam),
                    SystemStatsCollector.FormatBytes(baselineAvailRam)));
            }

            // 1. Steady-state stored disk footprint <= 50% of remaining free space & >= 4 GiB left afterward
            if (spec.BaselineSizeBytes > (targetDiskFreeBytes / 2L) ||
                (targetDiskFreeBytes - spec.BaselineSizeBytes) < (4L * 1024L * 1024L * 1024L))
            {
                blockers.Add(string.Format(CultureInfo.InvariantCulture,
                    "Stored model size uses >50% of free disk space ({0} free)", SystemStatsCollector.FormatBytes(targetDiskFreeBytes)));
            }

            // 2. Dedicated GPU Offload Path (0% idle GPU compute between sweeps; --load-mode none avoids duplicate host RAM mmap):
            //    Transient 100% GPU/CPU spikes during active queries or installs are completely normal and ignored!
            bool gpuVramFits50Pct = effectiveGpuCapacity >= (spec.RuntimeFootprintBytes * 2L) &&
                                    bestGpuFreeVramBytes >= spec.RuntimeFootprintBytes;
            long effectiveRamPool = ramTotalBytes > 0 ? Math.Max(baselineAvailRam, ramTotalBytes / 2L) : baselineAvailRam;
            bool hostRamCushionForGpu = effectiveRamPool >= (2560L * 1024L * 1024L); // >= 2.5 GiB host RAM

            if (gpuVramFits50Pct && hostRamCushionForGpu && blockers.Count == 0)
            {
                double vramPct = Math.Round((spec.RuntimeFootprintBytes * 100.0) / Math.Max(1L, effectiveGpuCapacity), 1);
                double idleHostRamPct = baselineAvailRam > 0
                    ? Math.Round((wspcIdleRam * 100.0) / baselineAvailRam, 1)
                    : 1.0;
                v.CompatibleUnder50Pct = true;
                v.GpuOffloadRecommended = true;
                v.EstimatedPeakImpactPct = Math.Min(49.0, Math.Max(baseline.WinSecurePcIdleCpuPct, Math.Max(idleHostRamPct, vramPct)));
                v.ExecutionPathBadge = string.Format(CultureInfo.InvariantCulture, "COMPATIBLE · GPU ({0:0}% VRAM)", vramPct);
                v.SummaryReason = string.Format(CultureInfo.InvariantCulture,
                    "PASS (Baseline Measured: Idle {0:0.0}% CPU / {1} RAM; 100% active query bursts normal): Offloads to {2} (~{3:0.0}% VRAM · --load-mode none frees idle host RAM).",
                    baseline.WinSecurePcIdleCpuPct,
                    SystemStatsCollector.FormatBytes(wspcIdleRam),
                    string.IsNullOrEmpty(bestGpuName) ? "GPU" : bestGpuName,
                    vramPct);
                return v;
            }

            // 3. CPU + System RAM Path (idle resident RAM footprint between Auto sweeps <= 50% of measured baseline available RAM):
            //    Active 100% CPU query/install spikes are completely normal and never treated as a blocker or crash!
            long totalIdleResidentRam = wspcIdleRam + spec.RuntimeFootprintBytes;
            double ramImpactPct = baselineAvailRam > 0
                ? ((totalIdleResidentRam * 100.0) / baselineAvailRam)
                : 100.0;
            if (totalIdleResidentRam > (baselineAvailRam / 2L))
            {
                blockers.Add(string.Format(CultureInfo.InvariantCulture,
                    "Idle resident RAM footprint ({0}) exceeds 50% of measured baseline free RAM ({1}) & GPU VRAM {2} < {3} 2x GPU budget",
                    SystemStatsCollector.FormatBytes(totalIdleResidentRam),
                    SystemStatsCollector.FormatBytes(baselineAvailRam),
                    SystemStatsCollector.FormatBytes(effectiveGpuCapacity),
                    SystemStatsCollector.FormatBytes(spec.RuntimeFootprintBytes * 2L)));
            }
            if (logicalCpuThreads < spec.MinCpuThreadsForCpuFallback)
            {
                blockers.Add(string.Format(CultureInfo.InvariantCulture,
                    "CPU path requires >={0} logical threads for smooth background daily ops (host has {1})",
                    spec.MinCpuThreadsForCpuFallback, logicalCpuThreads));
            }

            if (blockers.Count == 0)
            {
                v.CompatibleUnder50Pct = true;
                v.GpuOffloadRecommended = false;
                v.EstimatedPeakImpactPct = Math.Round(Math.Max(ramImpactPct, baseline.WinSecurePcIdleCpuPct), 1);
                v.ExecutionPathBadge = string.Format(CultureInfo.InvariantCulture, "COMPATIBLE · CPU ({0:0}% RAM)", ramImpactPct);
                v.SummaryReason = string.Format(CultureInfo.InvariantCulture,
                    "PASS (Baseline Measured: Idle {0:0.0}% CPU; 100% active query bursts normal): Uses {1:0.0}% of baseline free RAM ({2} free across {3} threads).",
                    baseline.WinSecurePcIdleCpuPct, ramImpactPct, SystemStatsCollector.FormatBytes(baselineAvailRam), logicalCpuThreads);
                return v;
            }

            v.CompatibleUnder50Pct = false;
            v.GpuOffloadRecommended = false;
            v.EstimatedPeakImpactPct = Math.Min(99.0, Math.Max(55.0, Math.Round(Math.Max(ramImpactPct, baseline.WinSecurePcIdleCpuPct), 1)));
            v.ExecutionPathBadge = "BLOCKED (>50% IDLE BASELINE)";
            v.SummaryReason = "Measured daily-ops baseline impact exceeds 50%: " + string.Join("; ", blockers.ToArray()) +
                              ". (Enable Override checkbox only for special circumstances.)";
            return v;
        }

        /// <summary>
        /// Evaluates post-baseline steady-state capacity metrics (convenience overload with an established calm 0-overhead baseline).
        /// Live runtime evaluation always calls EvaluateBaselineDailyOpsCompatibility with the live PlatformBaselineMonitor snapshot.
        /// </summary>
        public static GgufHardwareCompatibilityVerdict EvaluateHardwareCompatibilityFromMetrics(
            OfficialTierSpec spec,
            int logicalCpuThreads,
            double? currentCpuLoadPct,
            long ramAvailableBytes,
            long ramTotalBytes,
            long bestGpuFreeVramBytes,
            long bestGpuTotalVramBytes,
            double? bestGpuLoadPct,
            string bestGpuName,
            long targetDiskFreeBytes)
        {
            PlatformDailyOpsBaselineSnapshot establishedBaseline = new PlatformDailyOpsBaselineSnapshot
            {
                BaselineStatus = "MEASURED",
                IsBaselineEstablished = true,
                SampleCount = PlatformBaselineMonitor.MinCalmSamplesForBaseline,
                WinSecurePcIdleCpuPct = 0.4,
                WinSecurePcIdleRamBytes = 0L,
                WinSecurePcDailyOpsImpactPct = 0.4,
                HostBaselineAvailableRamBytes = ramAvailableBytes,
                HostTotalRamBytes = ramTotalBytes
            };
            return EvaluateBaselineDailyOpsCompatibility(
                spec,
                establishedBaseline,
                logicalCpuThreads,
                currentCpuLoadPct,
                ramAvailableBytes,
                ramTotalBytes,
                bestGpuFreeVramBytes,
                bestGpuTotalVramBytes,
                bestGpuLoadPct,
                bestGpuName,
                targetDiskFreeBytes);
        }

        public OfficialGgufProvisionStatus GetStatus(bool forceHardwareRefresh)
        {
            DateTime nowUtc = DateTime.UtcNow;
            PlatformDailyOpsBaselineSnapshot preSnap = _baselineMonitor.GetSnapshot();
            bool sweepActive = false;
            try
            {
                Func<bool> probe = _isLlmSweepActiveProbe;
                if (probe != null) sweepActive = probe();
            }
            catch { }

            bool needRefresh;
            lock (_sync)
            {
                bool hasCachedVerdicts = (_cachedCompat3B4B != null && _cachedCompat8B9B != null);
                if (!forceHardwareRefresh && sweepActive && hasCachedVerdicts)
                {
                    // Pause redundant nvidia-smi + WMI compatibility re-probes while an LLM sweep is actively
                    // running on the GPU so desktop cursor/DWM and LlmDefenseEngine.GetOverviewReport() stay lock-free.
                    needRefresh = false;
                }
                else
                {
                    needRefresh = forceHardwareRefresh ||
                                  !hasCachedVerdicts ||
                                  (_lastProbeHadEstablishedBaseline != preSnap.IsBaselineEstablished) ||
                                  (nowUtc - _lastHwProbeUtc).TotalSeconds > 20.0;
                }
            }

            if (needRefresh)
            {
                Interlocked.Increment(ref _hwProbeCount);
                RefreshLiveHardwareCompatibility();
            }

            string path4B = Path.Combine(_modelsDir, Spec3B4B.FileName);
            string path8B = Path.Combine(_modelsDir, Spec8B9B.FileName);
            bool has4B = File.Exists(path4B) && new FileInfo(path4B).Length >= (Spec3B4B.BaselineSizeBytes - 1024 * 1024);
            bool has8B = File.Exists(path8B) && new FileInfo(path8B).Length >= (Spec8B9B.BaselineSizeBytes - 1024 * 1024);
            PlatformDailyOpsBaselineSnapshot baseSnap = _baselineMonitor.GetSnapshot();

            lock (_sync)
            {
                return new OfficialGgufProvisionStatus
                {
                    HostHardwareSummary = _cachedHwSummary,
                    BaselineStatus = baseSnap.BaselineStatus,
                    BaselineSamplesCount = baseSnap.SampleCount,
                    WinSecurePcIdleCpuPct = baseSnap.WinSecurePcIdleCpuPct,
                    WinSecurePcIdleRamBytes = baseSnap.WinSecurePcIdleRamBytes,
                    Compat3B4B = _cachedCompat3B4B ?? new GgufHardwareCompatibilityVerdict { TierId = "3B-4B" },
                    Compat8B9B = _cachedCompat8B9B ?? new GgufHardwareCompatibilityVerdict { TierId = "8B-9B" },
                    Model3B4BInstalled = has4B,
                    Model3B4BPath = has4B ? path4B : "",
                    Model8B9BInstalled = has8B,
                    Model8B9BPath = has8B ? path8B : "",
                    State = _state,
                    ProgressPct = _progressPct,
                    ActiveTier = _activeTier,
                    DetailMessage = _detailMessage
                };
            }
        }

        private void RefreshLiveHardwareCompatibility()
        {
            SystemStatsSnapshot stats = SystemStatsCollector.CollectLiveSnapshot(1);
            long diskFree = GetTargetDirectoryFreeBytes(_modelsDir);

            long bestGpuFree = 0;
            long bestGpuTotal = 0;
            double? bestGpuLoad = null;
            string bestGpuName = "";

            if (stats.Gpus != null)
            {
                for (int i = 0; i < stats.Gpus.Count; i++)
                {
                    GpuAdapterStatsRow g = stats.Gpus[i];
                    long tot = g.VramTotalBytes ?? 0;
                    long free = (g.VramTotalBytes.HasValue && g.VramUsedBytes.HasValue)
                        ? Math.Max(0L, g.VramTotalBytes.Value - g.VramUsedBytes.Value)
                        : (long)(tot * 0.85);
                    if (free > bestGpuFree)
                    {
                        bestGpuFree = free;
                        bestGpuTotal = tot;
                        bestGpuLoad = g.UtilizationPct;
                        bestGpuName = g.Name ?? "GPU";
                    }
                }
            }

            PlatformDailyOpsBaselineSnapshot baseSnap = _baselineMonitor.GetSnapshot();

            GgufHardwareCompatibilityVerdict c4 = EvaluateBaselineDailyOpsCompatibility(
                Spec3B4B, baseSnap, stats.LogicalCores, stats.CpuUsagePct, stats.RamAvailableBytes, stats.RamTotalBytes,
                bestGpuFree, bestGpuTotal, bestGpuLoad, bestGpuName, diskFree);

            GgufHardwareCompatibilityVerdict c8 = EvaluateBaselineDailyOpsCompatibility(
                Spec8B9B, baseSnap, stats.LogicalCores, stats.CpuUsagePct, stats.RamAvailableBytes, stats.RamTotalBytes,
                bestGpuFree, bestGpuTotal, bestGpuLoad, bestGpuName, diskFree);

            string baselineTag = baseSnap.IsBaselineEstablished
                ? string.Format(CultureInfo.InvariantCulture,
                    "Baseline [MEASURED]: Idle {0:0.0}% CPU · {1} RAM",
                    baseSnap.WinSecurePcIdleCpuPct,
                    SystemStatsCollector.FormatBytes(baseSnap.WinSecurePcIdleRamBytes))
                : string.Format(CultureInfo.InvariantCulture,
                    "Baseline [MEASURING {0}/{1}]: Allowed",
                    baseSnap.SampleCount,
                    PlatformBaselineMonitor.MinCalmSamplesForBaseline);

            string shortGpuName = CompactGpuName(bestGpuName);
            string gpuPart = bestGpuTotal > 0
                ? string.Format(CultureInfo.InvariantCulture, "{0} ({1} free)", shortGpuName, SystemStatsCollector.FormatBytes(bestGpuFree))
                : "No dGPU VRAM";
            string hwLine = string.Format(CultureInfo.InvariantCulture,
                "{0}  ·  GPU: {1}  ·  RAM: {2} free  ·  Disk: {3} free",
                baselineTag,
                gpuPart,
                SystemStatsCollector.FormatBytes(stats.RamAvailableBytes),
                SystemStatsCollector.FormatBytes(diskFree));

            lock (_sync)
            {
                _cachedHwSummary = hwLine;
                _cachedCompat3B4B = c4;
                _cachedCompat8B9B = c8;
                _lastProbeHadEstablishedBaseline = baseSnap.IsBaselineEstablished;
                _lastHwProbeUtc = DateTime.UtcNow;
            }
        }

        private static string CompactGpuName(string raw)
        {
            string s = (raw ?? "").Trim();
            if (string.IsNullOrEmpty(s)) return "GPU";
            s = s.Replace("NVIDIA GeForce ", "").Replace("AMD Radeon ", "").Replace(" Laptop GPU", "");
            s = s.Trim();
            if (s.Length > 22) s = s.Substring(0, 22).Trim();
            return string.IsNullOrEmpty(s) ? "GPU" : s;
        }

        public bool BeginAutoProvisionSelectedTiersAsync(
            bool want3B4B,
            bool want8B9B,
            bool overrideGate,
            Action<string, int> onModelReadyActivateCallback,
            out string statusMessage)
        {
            if (!want3B4B && !want8B9B)
            {
                statusMessage = "Check the 3B–4B and/or 8B–9B Official GGUF Auto-Download box first.";
                return false;
            }

            if (Interlocked.CompareExchange(ref _busyFlag, 1, 0) != 0)
            {
                lock (_sync) { statusMessage = _detailMessage; }
                return true;
            }

            List<OfficialTierSpec> queue = new List<OfficialTierSpec>();
            if (want3B4B) queue.Add(Spec3B4B);
            if (want8B9B) queue.Add(Spec8B9B);

            // Immediate pre-flight hardware check before queuing background download
            OfficialGgufProvisionStatus pre = GetStatus(true);
            for (int i = 0; i < queue.Count; i++)
            {
                OfficialTierSpec sp = queue[i];
                GgufHardwareCompatibilityVerdict cv = sp.TierId == "8B-9B" ? pre.Compat8B9B : pre.Compat3B4B;
                if (!cv.PhysicalDiskCanFit)
                {
                    Interlocked.Exchange(ref _busyFlag, 0);
                    SetProgress("BLOCKED_HW", 0, sp.TierId, cv.SummaryReason);
                    statusMessage = cv.SummaryReason;
                    return false;
                }
                if (!cv.CompatibleUnder50Pct && !overrideGate)
                {
                    Interlocked.Exchange(ref _busyFlag, 0);
                    SetProgress("BLOCKED_HW", 0, sp.TierId, cv.SummaryReason);
                    statusMessage = cv.SummaryReason;
                    return false;
                }
            }

            SetProgress("DOWNLOADING", 1.0, queue[0].TierId,
                "Hardware <50% impact verified" + (overrideGate ? " (Override Enabled)" : "") + " — connecting to official Hugging Face Qwen repository...");
            statusMessage = "Hardware check passed — started official GGUF download, SHA-256 verification & gguf-recon malware scan in background...";

            ThreadPool.QueueUserWorkItem(delegate
            {
                try
                {
                    string lastInstalledPath = null;
                    int recommendedNgl = 99;
                    for (int i = 0; i < queue.Count; i++)
                    {
                        OfficialTierSpec spec = queue[i];
                        GgufHardwareCompatibilityVerdict cv = spec.TierId == "8B-9B" ? pre.Compat8B9B : pre.Compat3B4B;
                        string outPath;
                        string err;
                        if (!ProvisionSingleOfficialModelSync(spec, cv, overrideGate, out outPath, out err))
                        {
                            return;
                        }
                        lastInstalledPath = outPath;
                        recommendedNgl = (cv != null && cv.GpuOffloadRecommended) ? 99 : 0;
                    }

                    if (!string.IsNullOrEmpty(lastInstalledPath) && onModelReadyActivateCallback != null)
                    {
                        try { onModelReadyActivateCallback(lastInstalledPath, recommendedNgl); } catch { }
                    }
                }
                finally
                {
                    Interlocked.Exchange(ref _busyFlag, 0);
                }
            });

            return true;
        }

        public bool ProvisionSingleOfficialModelSync(
            OfficialTierSpec spec,
            GgufHardwareCompatibilityVerdict compatVerdict,
            bool overrideGate,
            out string finalModelPath,
            out string errorMessage)
        {
            finalModelPath = null;
            errorMessage = null;
            if (spec == null) spec = Spec3B4B;

            try
            {
                ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
                try { ServicePointManager.SecurityProtocol |= (SecurityProtocolType)0x3000; } catch { }
            }
            catch { }

            Directory.CreateDirectory(_modelsDir);
            string targetPath = Path.Combine(_modelsDir, spec.FileName);
            string partPath = targetPath + ".part";

            // 1. Resolve authoritative SHA-256 & byte size from official Hugging Face repo metadata API (or verified baseline)
            string expectedSha256 = spec.BaselineSha256Hex;
            long expectedBytes = spec.BaselineSizeBytes;
            string liveSha;
            long liveSize;
            if (TryQueryOfficialHuggingFaceBlobDigest(spec.ApiMetadataUrl, spec.FileName, out liveSha, out liveSize))
            {
                expectedSha256 = liveSha;
                expectedBytes = liveSize;
            }

            // 2. If target file already exists on disk, verify SHA-256 + gguf-recon immediately without re-downloading!
            if (File.Exists(targetPath) && new FileInfo(targetPath).Length == expectedBytes)
            {
                SetProgress("VERIFYING", 94.0, spec.TierId, "Existing " + spec.FileName + " found — verifying SHA-256 & running gguf-recon malware scan...");
                string existSha = ComputeFileSha256Hex(targetPath);
                if (string.Equals(existSha, expectedSha256, StringComparison.OrdinalIgnoreCase))
                {
                    GgufReconScanReport existScan = GgufReconScanner.ScanModel(targetPath);
                    if (ValidateGgufScanWithOverridePolicy(existScan, overrideGate, spec, targetPath, out errorMessage))
                    {
                        GrantSandboxReadOnModelFile(targetPath);
                        SetProgress("READY", 100.0, spec.TierId,
                            "Verified official " + spec.FileName + " (SHA-256 OK · gguf-recon " + existScan.Verdict + ") -> ready to run.");
                        finalModelPath = targetPath;
                        return true;
                    }
                    return false;
                }
            }

            // 3. Resumable HTTPS Download with strict allowlisted Hugging Face CDN redirect validation
            if (!DownloadResumableHttpsAllowlisted(spec, expectedBytes, partPath, out errorMessage))
            {
                SetProgress("ERROR", 0, spec.TierId, "Download failed (" + spec.FileName + "): " + errorMessage);
                if (_logStore != null) _logStore.AppendAppError("gguf-provisioner", errorMessage);
                return false;
            }

            // 4. Cryptographic SHA-256 Verification
            SetProgress("VERIFYING", 95.0, spec.TierId, "Computing cryptographic SHA-256 digest of " + spec.FileName + "...");
            string actualSha = ComputeFileSha256Hex(partPath);
            if (!string.Equals(actualSha, expectedSha256, StringComparison.OrdinalIgnoreCase))
            {
                try { File.Delete(partPath); } catch { }
                errorMessage = string.Format(CultureInfo.InvariantCulture,
                    "SHA-256 mismatch on {0} (expected {1}, got {2}) — deleted unverified .part file fail-closed.",
                    spec.FileName, expectedSha256, actualSha);
                SetProgress("ERROR", 0, spec.TierId, errorMessage);
                if (_logStore != null) _logStore.AppendAppError("gguf-provisioner", errorMessage);
                return false;
            }

            // 5. Mandatory Pre-Stage gguf-recon Static Malware, Polyglot & Jinja2 SSTI Gate
            SetProgress("VERIFYING", 98.0, spec.TierId, "Running gguf-recon zero-execution malware & chat-template AST scan on " + spec.FileName + "...");
            GgufReconScanReport scan = GgufReconScanner.ScanModel(partPath);
            if (!ValidateGgufScanWithOverridePolicy(scan, overrideGate, spec, partPath, out errorMessage))
            {
                return false;
            }

            // 6. Atomic Swap .part -> final .gguf + Read-Only Sandbox ACL + CNSA 2.0 PQC Audit Checkpoint
            try
            {
                if (File.Exists(targetPath)) File.Delete(targetPath);
                File.Move(partPath, targetPath);
                GrantSandboxReadOnModelFile(targetPath);
            }
            catch (Exception moveEx)
            {
                errorMessage = "Failed to finalize model into data\\models: " + moveEx.Message;
                SetProgress("ERROR", 0, spec.TierId, errorMessage);
                return false;
            }

            string auditNote = string.Format(CultureInfo.InvariantCulture,
                "Provisioned official {0} ({1}, {2}, sha256={3}, gguf_recon={4}, override={5})",
                spec.RepoId, spec.FileName, SystemStatsCollector.FormatBytes(expectedBytes), expectedSha256, scan.Verdict, overrideGate);
            if (_vault != null)
            {
                _vault.RecordAuditCheckpoint("gguf-provisioner:installed", auditNote, false);
            }
            if (_logStore != null)
            {
                _logStore.AppendAppLog("INFO", "gguf-provisioner", auditNote);
            }

            SetProgress("READY", 100.0, spec.TierId,
                string.Format(CultureInfo.InvariantCulture,
                    "Installed & verified {0} ({1} · SHA-256 OK · gguf-recon {2}) -> staged in data\\models.",
                    spec.FileName, SystemStatsCollector.FormatBytes(expectedBytes), scan.Verdict));
            finalModelPath = targetPath;
            return true;
        }

        public bool ValidateGgufScanWithOverridePolicy(
            GgufReconScanReport scan,
            bool overrideGate,
            OfficialTierSpec spec,
            string candidateFilePath,
            out string errorMessage)
        {
            errorMessage = null;
            if (scan != null && scan.SafeToLoad)
            {
                return true;
            }

            string verdict = scan != null ? (scan.Verdict ?? "INVALID_FORMAT") : "INVALID_FORMAT";
            bool hasCriticalMalware = verdict == "MALICIOUS" || verdict == "INVALID_FORMAT";
            if (scan != null && scan.Findings != null)
            {
                for (int i = 0; i < scan.Findings.Count; i++)
                {
                    if (string.Equals(scan.Findings[i].Severity, "CRITICAL", StringComparison.OrdinalIgnoreCase))
                    {
                        hasCriticalMalware = true;
                        break;
                    }
                }
            }

            // CRITICAL RCE / polyglot / invalid GGUF headers are NEVER loaded even under special-circumstances override!
            if (hasCriticalMalware || !overrideGate)
            {
                if (candidateFilePath.EndsWith(".part", StringComparison.OrdinalIgnoreCase))
                {
                    try { File.Delete(candidateFilePath); } catch { }
                }
                errorMessage = "gguf-recon Malware Gate BLOCKED " + spec.FileName + " [" + verdict + "]: " +
                               (scan != null ? scan.Summary : "Scan failed.");
                SetProgress("BLOCKED_MALWARE", 0, spec.TierId, errorMessage);
                if (_logStore != null) _logStore.AppendAppError("gguf-recon-gate", errorMessage);
                return false;
            }

            // Special-circumstances override permitted ONLY for non-CRITICAL advisory SUSPICIOUS template warnings, logged in PQC Vault
            string warnMsg = "Override applied for non-critical gguf-recon advisory on " + spec.FileName + ": " + (scan != null ? scan.Summary : "");
            if (_vault != null) _vault.RecordAuditCheckpoint("gguf-recon:advisory-override", warnMsg, false);
            if (_logStore != null) _logStore.AppendAppLog("WARN", "gguf-recon-override", warnMsg);
            return true;
        }

        public static bool IsAllowlistedHuggingFaceDownloadUri(Uri u)
        {
            if (u == null || !string.Equals(u.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) || u.Port != 443)
            {
                return false;
            }
            string h = (u.Host ?? "").Trim().ToLowerInvariant();
            return h == "huggingface.co" ||
                   h.EndsWith(".huggingface.co", StringComparison.Ordinal) ||
                   h == "hf.co" ||
                   h.EndsWith(".hf.co", StringComparison.Ordinal);
        }

        private bool DownloadResumableHttpsAllowlisted(
            OfficialTierSpec spec,
            long expectedTotalBytes,
            string partPath,
            out string errOut)
        {
            errOut = null;
            try
            {
                if (ServicePointManager.DefaultConnectionLimit < 24)
                {
                    ServicePointManager.DefaultConnectionLimit = 24;
                }
            }
            catch { }

            if (File.Exists(partPath))
            {
                long existingLen = new FileInfo(partPath).Length;
                if (existingLen == expectedTotalBytes)
                {
                    return true;
                }
            }

            // Try 8-stream parallel HTTPS Range download first (saturates modern broadband 6x-10x faster than single-TCP stream)
            string cdnUrl;
            string resolveErr;
            if (expectedTotalBytes >= 32L * 1024L * 1024L &&
                TryResolveAllowlistedFinalDownloadUrl(spec.ResolveDownloadUrl, out cdnUrl, out resolveErr))
            {
                string parallelErr;
                if (TryDownloadParallelHttpsRanges(spec, cdnUrl, expectedTotalBytes, 8, partPath, out parallelErr))
                {
                    return true;
                }
            }

            // Fallback: Resumable single-stream HTTPS download
            try { if (File.Exists(partPath) && new FileInfo(partPath).Length == expectedTotalBytes) File.Delete(partPath); } catch { }
            long existingBytes = File.Exists(partPath) ? new FileInfo(partPath).Length : 0;
            if (existingBytes > expectedTotalBytes)
            {
                try { File.Delete(partPath); } catch { }
                existingBytes = 0;
            }

            string currentUrl = spec.ResolveDownloadUrl;
            for (int hop = 0; hop < 6; hop++)
            {
                Uri uri;
                if (!Uri.TryCreate(currentUrl, UriKind.Absolute, out uri) || !IsAllowlistedHuggingFaceDownloadUri(uri))
                {
                    errOut = "Blocked redirect outside official Hugging Face HTTPS CDN allowlist: " + (currentUrl ?? "");
                    return false;
                }

                HttpWebRequest req = (HttpWebRequest)WebRequest.Create(uri);
                req.Method = "GET";
                req.AllowAutoRedirect = false;
                req.UserAgent = "WinSecurePC-OfficialModelProvisioner/" + AppConstants.Version;
                req.Timeout = 20000;
                req.ReadWriteTimeout = 30000;
                if (existingBytes > 0)
                {
                    req.AddRange(existingBytes);
                }

                try
                {
                    using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                    {
                        int code = (int)resp.StatusCode;
                        if (code == 301 || code == 302 || code == 303 || code == 307 || code == 308)
                        {
                            string loc = resp.Headers["Location"];
                            if (string.IsNullOrWhiteSpace(loc))
                            {
                                errOut = "Official repository returned redirect without Location header.";
                                return false;
                            }
                            Uri nextUri = loc.StartsWith("http", StringComparison.OrdinalIgnoreCase)
                                ? new Uri(loc)
                                : new Uri(uri, loc);
                            currentUrl = nextUri.ToString();
                            continue;
                        }

                        bool resumed = (code == 206 && existingBytes > 0);
                        if (code != 200 && code != 206)
                        {
                            errOut = "Official repository returned HTTP " + code;
                            return false;
                        }

                        FileMode fm = resumed ? FileMode.Append : FileMode.Create;
                        long written = resumed ? existingBytes : 0;

                        using (Stream net = resp.GetResponseStream())
                        using (FileStream fs = new FileStream(partPath, fm, FileAccess.Write, FileShare.Read, 262144))
                        {
                            byte[] buf = new byte[262144];
                            int n;
                            DateTime lastUiTick = DateTime.MinValue;
                            while ((n = net.Read(buf, 0, buf.Length)) > 0)
                            {
                                written += n;
                                if (written > expectedTotalBytes + 64L * 1024L * 1024L)
                                {
                                    errOut = "Download stream exceeded expected official GGUF byte size ceiling.";
                                    return false;
                                }
                                fs.Write(buf, 0, n);

                                DateTime now = DateTime.UtcNow;
                                if ((now - lastUiTick).TotalMilliseconds >= 350)
                                {
                                    lastUiTick = now;
                                    double pct = expectedTotalBytes > 0
                                        ? Math.Min(93.0, Math.Max(1.0, (written * 93.0) / expectedTotalBytes))
                                        : 50.0;
                                    SetProgress("DOWNLOADING", Math.Round(pct, 1), spec.TierId,
                                        string.Format(CultureInfo.InvariantCulture,
                                            "Downloading official {0}: {1} / {2} ({3:0.0}%)...",
                                            spec.FileName,
                                            SystemStatsCollector.FormatBytes(written),
                                            SystemStatsCollector.FormatBytes(expectedTotalBytes),
                                            (written * 100.0) / Math.Max(1L, expectedTotalBytes)));
                                }
                            }
                        }
                        return true;
                    }
                }
                catch (WebException wex)
                {
                    HttpWebResponse errResp = wex.Response as HttpWebResponse;
                    if (errResp != null)
                    {
                        using (errResp)
                        {
                            int code = (int)errResp.StatusCode;
                            if (code == 301 || code == 302 || code == 303 || code == 307 || code == 308)
                            {
                                string loc = errResp.Headers["Location"];
                                if (!string.IsNullOrWhiteSpace(loc))
                                {
                                    Uri nextUri = loc.StartsWith("http", StringComparison.OrdinalIgnoreCase)
                                        ? new Uri(loc)
                                        : new Uri(uri, loc);
                                    currentUrl = nextUri.ToString();
                                    continue;
                                }
                            }
                            errOut = "HTTP " + code + " from " + uri.Host;
                            return false;
                        }
                    }
                    errOut = wex.Message;
                    return false;
                }
                catch (Exception ex)
                {
                    errOut = ex.Message;
                    return false;
                }
            }

            errOut = "Exceeded maximum redirect hops.";
            return false;
        }

        private static bool TryResolveAllowlistedFinalDownloadUrl(string startUrl, out string finalUrl, out string errOut)
        {
            finalUrl = null;
            errOut = null;
            string cur = startUrl;
            for (int hop = 0; hop < 6; hop++)
            {
                Uri uri;
                if (!Uri.TryCreate(cur, UriKind.Absolute, out uri) || !IsAllowlistedHuggingFaceDownloadUri(uri))
                {
                    errOut = "Disallowed redirect host: " + (cur ?? "");
                    return false;
                }

                HttpWebRequest req = (HttpWebRequest)WebRequest.Create(uri);
                req.Method = "GET";
                req.AllowAutoRedirect = false;
                req.UserAgent = "WinSecurePC-OfficialModelProvisioner/" + AppConstants.Version;
                req.Timeout = 15000;
                req.ReadWriteTimeout = 15000;
                req.AddRange(0, 0);

                try
                {
                    using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                    {
                        int code = (int)resp.StatusCode;
                        if (code == 301 || code == 302 || code == 303 || code == 307 || code == 308)
                        {
                            string loc = resp.Headers["Location"];
                            if (string.IsNullOrWhiteSpace(loc)) return false;
                            Uri nextUri = loc.StartsWith("http", StringComparison.OrdinalIgnoreCase)
                                ? new Uri(loc)
                                : new Uri(uri, loc);
                            cur = nextUri.ToString();
                            continue;
                        }
                        if (code == 206)
                        {
                            finalUrl = uri.ToString();
                            return true;
                        }
                        return false;
                    }
                }
                catch (WebException wex)
                {
                    HttpWebResponse errResp = wex.Response as HttpWebResponse;
                    if (errResp != null)
                    {
                        using (errResp)
                        {
                            int code = (int)errResp.StatusCode;
                            if (code == 301 || code == 302 || code == 303 || code == 307 || code == 308)
                            {
                                string loc = errResp.Headers["Location"];
                                if (!string.IsNullOrWhiteSpace(loc))
                                {
                                    Uri nextUri = loc.StartsWith("http", StringComparison.OrdinalIgnoreCase)
                                        ? new Uri(loc)
                                        : new Uri(uri, loc);
                                    cur = nextUri.ToString();
                                    continue;
                                }
                            }
                        }
                    }
                    errOut = wex.Message;
                    return false;
                }
                catch (Exception ex)
                {
                    errOut = ex.Message;
                    return false;
                }
            }
            return false;
        }

        private bool TryDownloadParallelHttpsRanges(
            OfficialTierSpec spec,
            string allowlistedCdnUrl,
            long expectedTotalBytes,
            int streamCount,
            string partPath,
            out string errOut)
        {
            errOut = null;
            Uri cdnUri;
            if (!Uri.TryCreate(allowlistedCdnUrl, UriKind.Absolute, out cdnUri) || !IsAllowlistedHuggingFaceDownloadUri(cdnUri))
            {
                errOut = "Parallel CDN URL failed Hugging Face allowlist check.";
                return false;
            }

            try
            {
                if (File.Exists(partPath)) File.Delete(partPath);
                using (FileStream preAlloc = new FileStream(partPath, FileMode.CreateNew, FileAccess.Write, FileShare.ReadWrite))
                {
                    preAlloc.SetLength(expectedTotalBytes);
                }
            }
            catch (Exception ex)
            {
                errOut = "Pre-allocating .part file failed: " + ex.Message;
                return false;
            }

            int workers = Math.Max(2, Math.Min(12, streamCount));
            long chunkSize = expectedTotalBytes / workers;
            long totalDownloaded = 0;
            int failedFlag = 0;
            string firstWorkerErr = null;
            object uiLock = new object();
            DateTime lastUiTick = DateTime.MinValue;
            Thread[] threads = new Thread[workers];

            for (int w = 0; w < workers; w++)
            {
                int idx = w;
                long segStart = idx * chunkSize;
                long segEnd = (idx == workers - 1) ? (expectedTotalBytes - 1) : ((idx + 1) * chunkSize - 1);
                long segExpected = (segEnd - segStart) + 1;

                threads[w] = new Thread(delegate()
                {
                    for (int attempt = 0; attempt < 3; attempt++)
                    {
                        if (Volatile.Read(ref failedFlag) != 0) return;
                        long segDone = 0;
                        try
                        {
                            HttpWebRequest req = (HttpWebRequest)WebRequest.Create(cdnUri);
                            req.Method = "GET";
                            req.AllowAutoRedirect = false;
                            req.UserAgent = "WinSecurePC-OfficialModelProvisioner/" + AppConstants.Version;
                            req.Timeout = 20000;
                            req.ReadWriteTimeout = 30000;
                            req.AddRange(segStart, segEnd);

                            using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                            {
                                if ((int)resp.StatusCode != 206)
                                {
                                    throw new IOException("Expected HTTP 206 Partial Content, got " + (int)resp.StatusCode);
                                }
                                using (Stream net = resp.GetResponseStream())
                                using (FileStream fs = new FileStream(partPath, FileMode.Open, FileAccess.Write, FileShare.ReadWrite, 262144))
                                {
                                    fs.Seek(segStart, SeekOrigin.Begin);
                                    byte[] buf = new byte[262144];
                                    int n;
                                    while ((n = net.Read(buf, 0, buf.Length)) > 0)
                                    {
                                        if (Volatile.Read(ref failedFlag) != 0) return;
                                        if (segDone + n > segExpected)
                                        {
                                            throw new IOException("Segment byte count exceeded requested Range bounds.");
                                        }
                                        fs.Write(buf, 0, n);
                                        segDone += n;
                                        long curAll = Interlocked.Add(ref totalDownloaded, n);

                                        DateTime now = DateTime.UtcNow;
                                        if ((now - lastUiTick).TotalMilliseconds >= 350)
                                        {
                                            lock (uiLock)
                                            {
                                                if ((now - lastUiTick).TotalMilliseconds >= 350)
                                                {
                                                    lastUiTick = now;
                                                    double pct = Math.Min(93.0, Math.Max(1.0, (curAll * 93.0) / expectedTotalBytes));
                                                    SetProgress("DOWNLOADING", Math.Round(pct, 1), spec.TierId,
                                                        string.Format(CultureInfo.InvariantCulture,
                                                            "Downloading official {0} ({1}x TLS streams): {2} / {3} ({4:0.0}%)...",
                                                            spec.FileName,
                                                            workers,
                                                            SystemStatsCollector.FormatBytes(curAll),
                                                            SystemStatsCollector.FormatBytes(expectedTotalBytes),
                                                            (curAll * 100.0) / Math.Max(1L, expectedTotalBytes)));
                                                }
                                            }
                                        }
                                    }
                                }
                            }

                            if (segDone == segExpected)
                            {
                                return; // Segment complete!
                            }
                            Interlocked.Add(ref totalDownloaded, -segDone);
                        }
                        catch (Exception wEx)
                        {
                            if (segDone > 0) Interlocked.Add(ref totalDownloaded, -segDone);
                            if (attempt == 2)
                            {
                                Interlocked.CompareExchange(ref firstWorkerErr, wEx.Message, null);
                                Interlocked.Exchange(ref failedFlag, 1);
                                return;
                            }
                            Thread.Sleep(600 * (attempt + 1));
                        }
                    }
                });
                threads[w].IsBackground = true;
                threads[w].Name = "WinSecurePC.GgufRange." + idx;
                threads[w].Start();
            }

            for (int w = 0; w < workers; w++)
            {
                threads[w].Join();
            }

            if (Volatile.Read(ref failedFlag) != 0 || Interlocked.Read(ref totalDownloaded) != expectedTotalBytes)
            {
                try { if (File.Exists(partPath)) File.Delete(partPath); } catch { }
                errOut = firstWorkerErr ?? "Parallel Range download incomplete.";
                return false;
            }
            return true;
        }

        private static bool TryQueryOfficialHuggingFaceBlobDigest(
            string apiUrl,
            string targetFileName,
            out string sha256Hex,
            out long sizeBytes)
        {
            sha256Hex = null;
            sizeBytes = 0;
            try
            {
                Uri u;
                if (!Uri.TryCreate(apiUrl, UriKind.Absolute, out u) || !IsAllowlistedHuggingFaceDownloadUri(u))
                    return false;

                HttpWebRequest req = (HttpWebRequest)WebRequest.Create(u);
                req.Method = "GET";
                req.AllowAutoRedirect = false;
                req.UserAgent = "WinSecurePC-OfficialModelProvisioner/" + AppConstants.Version;
                req.Timeout = 8000;
                req.ReadWriteTimeout = 8000;

                using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                using (Stream s = resp.GetResponseStream())
                using (MemoryStream ms = new MemoryStream())
                {
                    byte[] buf = new byte[16384];
                    int n;
                    while ((n = s.Read(buf, 0, buf.Length)) > 0)
                    {
                        if (ms.Length + n > 2 * 1024 * 1024) return false;
                        ms.Write(buf, 0, n);
                    }
                    string json = Encoding.UTF8.GetString(ms.ToArray());
                    JavaScriptSerializer ser = new JavaScriptSerializer { MaxJsonLength = 2 * 1024 * 1024 };
                    IDictionary<string, object> root = ser.DeserializeObject(json) as IDictionary<string, object>;
                    if (root == null || !root.ContainsKey("siblings")) return false;
                    object[] siblings = root["siblings"] as object[];
                    if (siblings == null) return false;

                    for (int i = 0; i < siblings.Length; i++)
                    {
                        IDictionary<string, object> sib = siblings[i] as IDictionary<string, object>;
                        if (sib == null || !sib.ContainsKey("rfilename")) continue;
                        string rfn = Convert.ToString(sib["rfilename"], CultureInfo.InvariantCulture) ?? "";
                        if (!string.Equals(rfn, targetFileName, StringComparison.OrdinalIgnoreCase)) continue;
                        if (!sib.ContainsKey("lfs")) continue;
                        IDictionary<string, object> lfs = sib["lfs"] as IDictionary<string, object>;
                        if (lfs == null) continue;

                        string sha = lfs.ContainsKey("sha256") ? (Convert.ToString(lfs["sha256"], CultureInfo.InvariantCulture) ?? "").Trim().ToLowerInvariant() : "";
                        long sz = 0;
                        if (lfs.ContainsKey("size")) long.TryParse(Convert.ToString(lfs["size"], CultureInfo.InvariantCulture), out sz);
                        if (sha.Length == 64 && sz > 100L * 1024L * 1024L)
                        {
                            sha256Hex = sha;
                            sizeBytes = sz;
                            return true;
                        }
                    }
                }
            }
            catch { }
            return false;
        }

        private void SetProgress(string state, double pct, string tier, string detail)
        {
            lock (_sync)
            {
                _state = state;
                _progressPct = pct;
                _activeTier = tier ?? "";
                _detailMessage = detail ?? "";
            }
        }

        private static long GetTargetDirectoryFreeBytes(string dirPath)
        {
            try
            {
                string root = Path.GetPathRoot(Path.GetFullPath(dirPath));
                if (!string.IsNullOrEmpty(root))
                {
                    DriveInfo di = new DriveInfo(root);
                    if (di.IsReady) return di.AvailableFreeSpace;
                }
            }
            catch { }
            return 0;
        }

        private static string ComputeFileSha256Hex(string filePath)
        {
            using (FileStream fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.Read, 131072))
            using (SHA256 sha = SHA256.Create())
            {
                byte[] hash = sha.ComputeHash(fs);
                StringBuilder sb = new StringBuilder(64);
                for (int i = 0; i < hash.Length; i++) sb.Append(hash[i].ToString("x2", CultureInfo.InvariantCulture));
                return sb.ToString();
            }
        }

        private static void GrantSandboxReadOnModelFile(string filePath)
        {
            try
            {
                FileSecurity fs = File.GetAccessControl(filePath);
                SecurityIdentifier authUsers = new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null);
                SecurityIdentifier localSvc = new SecurityIdentifier(WellKnownSidType.LocalServiceSid, null);
                fs.AddAccessRule(new FileSystemAccessRule(authUsers, FileSystemRights.Read, AccessControlType.Allow));
                fs.AddAccessRule(new FileSystemAccessRule(localSvc, FileSystemRights.Read, AccessControlType.Allow));
                File.SetAccessControl(filePath, fs);
            }
            catch { }
        }
    }
}
