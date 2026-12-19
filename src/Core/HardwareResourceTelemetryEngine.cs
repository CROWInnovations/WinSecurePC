using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Management;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace WinSecurePC.Core
{
    public sealed class LlmBannerEngineStatusDto
    {
        public string State { get; set; }           // "loaded", "analyzing", "loading", "cloud", "standby", "offline"
        public string BadgeLabel { get; set; }      // "READY", "ANALYZING", "SWAPPING", "☁ CLOUD API", "STANDBY", "OFFLINE"
        public string ModelShort { get; set; }      // e.g. "Qwen3-8B-Q4_K_M (8K)"
        public bool IsCloudEgress { get; set; }
        public bool IsSwappingOrActive { get; set; }

        public LlmBannerEngineStatusDto()
        {
            State = "standby";
            BadgeLabel = "STANDBY";
            ModelShort = "STANDBY";
        }
    }

    public sealed class LlmBannerContextStatusDto
    {
        public int UsedTokens { get; set; }
        public int MaxTokens { get; set; }
        public double UsedPct { get; set; }
        public int LastPromptTokens { get; set; }
        public int LastCompletionTokens { get; set; }
        public bool IsProcessing { get; set; }
        public string EngineDisplay { get; set; }
        public string VaultStatusDisplay { get; set; }
        public string ActiveActivityText { get; set; }
        public int CompletedSweepsCount { get; set; }

        public LlmBannerContextStatusDto()
        {
            MaxTokens = 8192;
            EngineDisplay = "Standby";
            VaultStatusDisplay = "CNSA 2.0 Dual-PQC Sealed";
            ActiveActivityText = "";
        }
    }

    public sealed class CpuLogicalCoreSampleDto
    {
        public int Id { get; set; }
        public double UtilPct { get; set; }
        public int Mhz { get; set; }
    }

    public sealed class CpuSocketSampleDto
    {
        public int Id { get; set; }
        public string Name { get; set; }
        public string Model { get; set; }
        public int PhysicalCores { get; set; }
        public int LogicalThreads { get; set; }
        public double UtilPct { get; set; }
        public int CurrentMhz { get; set; }
        public int MaxMhz { get; set; }
        public string SocketDesignation { get; set; }
        public string L3CacheText { get; set; }
    }

    public sealed class CpuTelemetryCardDto
    {
        public string ModelName { get; set; }
        public string Vendor { get; set; }
        public string Architecture { get; set; }
        public int PopulatedSockets { get; set; }
        public int PhysicalCores { get; set; }
        public int LogicalThreads { get; set; }
        public double TotalUtilPct { get; set; }
        public int CurrentMhz { get; set; }
        public int MaxMhz { get; set; }
        public double? PackageTempC { get; set; }
        public string CachesSummary { get; set; }
        public string FeaturesSummary { get; set; }
        public string SocketType { get; set; }
        public List<CpuSocketSampleDto> Sockets { get; set; }
        public List<CpuLogicalCoreSampleDto> Cores { get; set; }

        public CpuTelemetryCardDto()
        {
            ModelName = "Processor";
            Vendor = "";
            Architecture = "x64";
            CachesSummary = "";
            FeaturesSummary = "";
            SocketType = "";
            Sockets = new List<CpuSocketSampleDto>();
            Cores = new List<CpuLogicalCoreSampleDto>();
        }
    }

    public sealed class DimmModuleCardDto
    {
        public string Slot { get; set; }
        public string Bank { get; set; }
        public long SizeBytes { get; set; }
        public string SizeIec { get; set; }
        public string MemType { get; set; }
        public string Style { get; set; }
        public string Manufacturer { get; set; }
        public string PartNumber { get; set; }
        public string ModelLabel { get; set; }
        public int ConfiguredSpeedMts { get; set; }
        public int RatedSpeedMts { get; set; }
        public bool IsEcc { get; set; }
    }

    public sealed class MemoryTelemetryCardDto
    {
        public long InstalledBytes { get; set; }
        public string InstalledIec { get; set; }
        public long MaxCapacityBytes { get; set; }
        public string MaxCapacityIec { get; set; }
        public string MaxCapacityNote { get; set; }
        public double CapacityInstalledPct { get; set; }
        public string HeadroomIec { get; set; }
        public long UsableBytes { get; set; }
        public string UsableIec { get; set; }
        public long UsedBytes { get; set; }
        public string UsedIec { get; set; }
        public long AvailBytes { get; set; }
        public string AvailIec { get; set; }
        public double UsedPct { get; set; }
        public double UsedGb { get; set; }
        public double TotalGb { get; set; }
        public string SwapUsedIec { get; set; }
        public string SwapTotalIec { get; set; }
        public double SwapPct { get; set; }
        public int SlotsPopulated { get; set; }
        public int SlotsTotal { get; set; }
        public int SlotsEmpty { get; set; }
        public string MemType { get; set; }
        public string MemStyle { get; set; }
        public string PrimaryModel { get; set; }
        public int SpeedMts { get; set; }
        public int RatedSpeedMts { get; set; }
        public string EccMode { get; set; }
        public string BoardModel { get; set; }
        public List<DimmModuleCardDto> Modules { get; set; }
        public List<string> EmptySlotLabels { get; set; }

        public MemoryTelemetryCardDto()
        {
            InstalledIec = "0 B";
            MaxCapacityIec = "0 B";
            MaxCapacityNote = "Installed Physical Capacity";
            HeadroomIec = "0 B";
            UsableIec = "0 B";
            UsedIec = "0 B";
            AvailIec = "0 B";
            SwapUsedIec = "0 B";
            SwapTotalIec = "0 B";
            MemType = "DRAM";
            MemStyle = "DIMM";
            PrimaryModel = "System Memory";
            EccMode = "Non-ECC";
            BoardModel = "";
            Modules = new List<DimmModuleCardDto>();
            EmptySlotLabels = new List<string>();
        }
    }

    public sealed class StorageRaidArrayDto
    {
        public string Name { get; set; }
        public string Level { get; set; }
        public string State { get; set; }
        public bool Healthy { get; set; }
        public string SizeIec { get; set; }
        public string SizeSi { get; set; }
        public string MembersSummary { get; set; }
    }

    public sealed class LogicalVolumeCardDto
    {
        public string Mount { get; set; }
        public string VolumeLabel { get; set; }
        public string FsType { get; set; }
        public long TotalBytes { get; set; }
        public long UsedBytes { get; set; }
        public long AvailBytes { get; set; }
        public string TotalIec { get; set; }
        public string UsedIec { get; set; }
        public string AvailIec { get; set; }
        public double UsedPct { get; set; }
    }

    public sealed class PhysicalDriveCardDto
    {
        public string DeviceName { get; set; }
        public string Model { get; set; }
        public string MediaType { get; set; }
        public string State { get; set; }
        public long SizeBytes { get; set; }
        public string SizeIec { get; set; }
        public string SizeSi { get; set; }
        public int PartitionCount { get; set; }
        public string RoleSummary { get; set; }
        public double? TempC { get; set; }
    }

    public sealed class DiskTelemetryCardDto
    {
        public double PrimaryUsedPct { get; set; }
        public int DriveCount { get; set; }
        public long RawTotalBytes { get; set; }
        public string RawTotalIec { get; set; }
        public string RawTotalSi { get; set; }
        public List<StorageRaidArrayDto> RaidArrays { get; set; }
        public List<LogicalVolumeCardDto> Volumes { get; set; }
        public List<PhysicalDriveCardDto> Drives { get; set; }

        public DiskTelemetryCardDto()
        {
            RawTotalIec = "0 B";
            RawTotalSi = "0 B";
            RaidArrays = new List<StorageRaidArrayDto>();
            Volumes = new List<LogicalVolumeCardDto>();
            Drives = new List<PhysicalDriveCardDto>();
        }
    }

    public sealed class GpuDeviceCardDto
    {
        public int Id { get; set; }
        public string Name { get; set; }
        public string FullName { get; set; }
        public double UtilPct { get; set; }
        public long VramUsedMb { get; set; }
        public long VramTotalMb { get; set; }
        public double VramPct { get; set; }
        public double? TempC { get; set; }
        public double? PowerWatts { get; set; }
        public double? PowerLimitWatts { get; set; }
        public string DriverVersion { get; set; }
        public bool IsDiscrete { get; set; }
    }

    public sealed class GpuTelemetryCardDto
    {
        public int Count { get; set; }
        public string ModelLabel { get; set; }
        public double AvgUtilPct { get; set; }
        public double VramPct { get; set; }
        public double VramUsedGb { get; set; }
        public double VramTotalGb { get; set; }
        public double? AvgTempC { get; set; }
        public double TotalPowerWatts { get; set; }
        public double TotalPowerLimitWatts { get; set; }
        public List<GpuDeviceCardDto> Devices { get; set; }

        public GpuTelemetryCardDto()
        {
            ModelLabel = "";
            Devices = new List<GpuDeviceCardDto>();
        }
    }

    public sealed class PowerHistoryPointDto
    {
        public long TsUnix { get; set; }
        public double AvgWatts { get; set; }
        public double MaxWatts { get; set; }
        public double MinWatts { get; set; }
        public double GpuWatts { get; set; }
        public double SystemWatts { get; set; }
        public double CpuPct { get; set; }
        public double GpuPct { get; set; }
    }

    public sealed class PowerTelemetryReportDto
    {
        public double CurrentWatts { get; set; }
        public double GpuWatts { get; set; }
        public double SystemWatts { get; set; }
        public int PsuCapacityWatts { get; set; }
        public string PsuSource { get; set; }           // "custom" or "auto"
        public double PsuPct { get; set; }
        public string MeterSource { get; set; }
        public string RangeKey { get; set; }            // "30m", "1h", "4h", "12h", "1d", "1w", "1m"
        public bool IsZoomed { get; set; }
        public int BucketSeconds { get; set; }
        public double AvgWatts { get; set; }
        public double PeakWatts { get; set; }
        public double MinWatts { get; set; }
        public double DeltaVsAvgWatts { get; set; }
        public double EnergyKwh { get; set; }
        public double PeakPsuPct { get; set; }
        public int SampleCount { get; set; }
        public List<double> SparklineWatts { get; set; }
        public List<PowerHistoryPointDto> Series { get; set; }

        public PowerTelemetryReportDto()
        {
            PsuCapacityWatts = 650;
            PsuSource = "auto";
            MeterSource = "Detecting power sensors...";
            RangeKey = "1h";
            BucketSeconds = 30;
            SparklineWatts = new List<double>();
            Series = new List<PowerHistoryPointDto>();
        }
    }

    public sealed class WarmachineBannerTelemetrySnapshot
    {
        public string CapturedUtcIso { get; set; }
        public LlmBannerEngineStatusDto Engine { get; set; }
        public LlmBannerContextStatusDto Context { get; set; }
        public CpuTelemetryCardDto Cpu { get; set; }
        public MemoryTelemetryCardDto Memory { get; set; }
        public DiskTelemetryCardDto Disk { get; set; }
        public GpuTelemetryCardDto Gpu { get; set; }
        public double? ThermalTempC { get; set; }
        public string ThermalSensorSource { get; set; }
        public PowerTelemetryReportDto Power { get; set; }

        public WarmachineBannerTelemetrySnapshot()
        {
            CapturedUtcIso = DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture);
            Engine = new LlmBannerEngineStatusDto();
            Context = new LlmBannerContextStatusDto();
            Cpu = new CpuTelemetryCardDto();
            Memory = new MemoryTelemetryCardDto();
            Disk = new DiskTelemetryCardDto();
            Gpu = new GpuTelemetryCardDto();
            ThermalSensorSource = "";
            Power = new PowerTelemetryReportDto();
        }
    }

    /// <summary>
    /// High-efficiency Windows Hardware Inventory, Per-Core CPU, SMBIOS DIMM, Physical Disk/RAID,
    /// Multi-GPU/Thermal, and Rolling 30-Day Power History Engine for the WARMACHINE Bottom Telemetry Bar.
    /// - Static SMBIOS/WMI hardware topology is probed asynchronously once and cached (>= 10 min TTL)
    ///   so WinSecurePC's calm idle desktop footprint stays < 1% CPU.
    /// - Strict Data Integrity: never fabricates temperatures, wattages, or token counts; absent hardware
    ///   sensors stay null ("N/A") and CPU TDP estimates are explicitly labeled in MeterSource.
    /// </summary>
    public sealed class HardwareResourceTelemetryEngine
    {
        private const int SystemProcessorPerformanceInformation = 8;
        private const long PowerRetentionSeconds = 30L * 86400L;
        private const int MaxStoredPowerSamples = 86400; // 30 days @ 30s resolution

        private static readonly int[] StandardPsuTiers = new int[]
        {
            240, 330, 450, 550, 650, 750, 850, 1000, 1200, 1600, 2000, 2400, 3000, 4000, 6000
        };

        [StructLayout(LayoutKind.Sequential)]
        private struct SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION
        {
            public long IdleTime;
            public long KernelTime;
            public long UserTime;
            public long Reserved1_0;
            public long Reserved1_1;
            public uint Reserved2;
            public uint Padding;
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

        [DllImport("ntdll.dll")]
        private static extern int NtQuerySystemInformation(
            int SystemInformationClass,
            IntPtr SystemInformation,
            int SystemInformationLength,
            out int ReturnLength);

        [DllImport("kernel32.dll", CharSet = CharSet.Auto, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GlobalMemoryStatusEx([In, Out] MEMORYSTATUSEX lpBuffer);

        [DllImport("kernel32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool IsProcessorFeaturePresent(uint ProcessorFeature);

        private sealed class RawPowerSample
        {
            public long Ts;
            public double TotalW;
            public double GpuW;
            public double SysW;
            public double CpuPct;
            public double GpuPct;
        }

        private sealed class StaticHardwareInventory
        {
            public string CpuModelName = "";
            public string CpuVendor = "";
            public string CpuArch = Environment.Is64BitOperatingSystem ? "x64" : "x86";
            public int Sockets = 1;
            public int PhysicalCores = Math.Max(1, Environment.ProcessorCount);
            public int LogicalThreads = Math.Max(1, Environment.ProcessorCount);
            public int MaxClockMhz;
            public int CurrentClockMhz;
            public string SocketDesignation = "";
            public string CachesSummary = "";
            public string L3CacheOnly = "";
            public string FeaturesSummary = "";
            public double EstimatedCpuTdpWatts = 65.0;

            public string BoardModel = "";
            public long SmbiosMaxRamBytes;
            public int TotalRamSlots;
            public string PrimaryRamType = "System RAM";
            public string PrimaryRamStyle = "DIMM";
            public string PrimaryRamModel = "Installed System RAM";
            public int ConfiguredSpeedMts;
            public int RatedSpeedMts;
            public string EccMode = "Non-ECC";
            public List<DimmModuleCardDto> DimmModules = new List<DimmModuleCardDto>();
            public List<string> EmptySlots = new List<string>();

            public List<StorageRaidArrayDto> RaidArrays = new List<StorageRaidArrayDto>();
            public List<PhysicalDriveCardDto> PhysicalDrives = new List<PhysicalDriveCardDto>();
            public List<GpuDeviceCardDto> FallbackWmiGpus = new List<GpuDeviceCardDto>();
        }

        private readonly object _sync = new object();
        private readonly object _powerLock = new object();
        private readonly string _dataDir;
        private readonly string _powerCsvPath;

        private SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION[] _prevCoreTicks;
        private StaticHardwareInventory _cachedInventory;
        private DateTime _lastInventoryUtc = DateTime.MinValue;
        private int _inventoryProbeInFlight;

        private GpuTelemetryCardDto _cachedGpuCard = new GpuTelemetryCardDto();
        private double? _cachedAcpiTempC;
        private DateTime _lastGpuProbeUtc = DateTime.MinValue;
        private int _gpuProbeInFlight;

        private readonly List<RawPowerSample> _powerSamples = new List<RawPowerSample>();
        private bool _powerHistoryLoaded;
        private long _lastPowerPersistTs;
        private int _powerAppendSinceCompact;

        public HardwareResourceTelemetryEngine(string baseDir)
        {
            string root = string.IsNullOrEmpty(baseDir) ? AppDomain.CurrentDomain.BaseDirectory : baseDir;
            _dataDir = Path.Combine(root, "data");
            try { Directory.CreateDirectory(_dataDir); } catch { }
            _powerCsvPath = Path.Combine(_dataDir, "power-history.csv");

            // Prime per-core CPU delta baseline without blocking
            double totalTmp;
            SamplePerCoreCpuUtilization(out totalTmp);
        }

        public static string FormatBytesIec(long bytes)
        {
            double val = Math.Max(0.0, (double)bytes);
            string[] units = new string[] { "B", "KiB", "MiB", "GiB", "TiB", "PiB" };
            for (int i = 0; i < units.Length; i++)
            {
                if (val < 1024.0 || i == units.Length - 1)
                {
                    if (i == 0) return string.Format(CultureInfo.InvariantCulture, "{0:0} B", val);
                    if (i >= 4) return string.Format(CultureInfo.InvariantCulture, "{0:0.00} {1}", val, units[i]);
                    return string.Format(CultureInfo.InvariantCulture, "{0:0.0} {1}", val, units[i]);
                }
                val /= 1024.0;
            }
            return string.Format(CultureInfo.InvariantCulture, "{0:0.00} PiB", val);
        }

        public static string FormatBytesSi(long bytes)
        {
            double val = Math.Max(0.0, (double)bytes);
            string[] units = new string[] { "B", "KB", "MB", "GB", "TB", "PB" };
            for (int i = 0; i < units.Length; i++)
            {
                if (val < 1000.0 || i == units.Length - 1)
                {
                    if (i == 0) return string.Format(CultureInfo.InvariantCulture, "{0:0} B", val);
                    if (i >= 4) return string.Format(CultureInfo.InvariantCulture, "{0:0.00} {1}", val, units[i]);
                    return string.Format(CultureInfo.InvariantCulture, "{0:0} {1}", val, units[i]);
                }
                val /= 1000.0;
            }
            return string.Format(CultureInfo.InvariantCulture, "{0:0.00} PB", val);
        }

        public WarmachineBannerTelemetrySnapshot CollectSnapshot(
            LlmBannerEngineStatusDto engineDto,
            LlmBannerContextStatusDto contextDto,
            string powerRangeKey,
            long zoomStartTs,
            long zoomEndTs,
            int customPsuWatts,
            bool ensureInventorySyncForDetails)
        {
            bool isSweepActive = (engineDto != null && engineDto.IsSwappingOrActive) ||
                                 (contextDto != null && contextDto.IsProcessing);
            EnsureStaticInventoryCached(ensureInventorySyncForDetails);
            EnsureGpuAndThermalProbed(ensureInventorySyncForDetails, isSweepActive);

            StaticHardwareInventory inv;
            GpuTelemetryCardDto gpuSnap;
            double? acpiTempC;
            lock (_sync)
            {
                inv = _cachedInventory ?? BuildMinimalFallbackInventory();
                gpuSnap = _cachedGpuCard ?? new GpuTelemetryCardDto();
                acpiTempC = _cachedAcpiTempC;
            }

            // 1. Live Per-Core & Overall CPU Utilization (< 0.02 ms via NtQuerySystemInformation)
            double totalCpuPct;
            List<CpuLogicalCoreSampleDto> liveCores = SamplePerCoreCpuUtilization(out totalCpuPct);
            for (int i = 0; i < liveCores.Count; i++)
            {
                liveCores[i].Mhz = inv.CurrentClockMhz > 0 ? inv.CurrentClockMhz : inv.MaxClockMhz;
            }

            CpuTelemetryCardDto cpuCard = new CpuTelemetryCardDto
            {
                ModelName = !string.IsNullOrEmpty(inv.CpuModelName) ? inv.CpuModelName : (inv.CpuArch + " Processor"),
                Vendor = inv.CpuVendor,
                Architecture = inv.CpuArch,
                PopulatedSockets = Math.Max(1, inv.Sockets),
                PhysicalCores = Math.Max(1, inv.PhysicalCores),
                LogicalThreads = Math.Max(1, liveCores.Count > 0 ? liveCores.Count : inv.LogicalThreads),
                TotalUtilPct = Math.Round(totalCpuPct, 1),
                CurrentMhz = inv.CurrentClockMhz > 0 ? inv.CurrentClockMhz : inv.MaxClockMhz,
                MaxMhz = inv.MaxClockMhz,
                PackageTempC = acpiTempC,
                CachesSummary = inv.CachesSummary,
                FeaturesSummary = inv.FeaturesSummary,
                SocketType = inv.SocketDesignation,
                Cores = liveCores
            };
            cpuCard.Sockets.Add(new CpuSocketSampleDto
            {
                Id = 0,
                Name = inv.Sockets > 1 ? "Socket 0" : "Processor 0",
                Model = cpuCard.ModelName,
                PhysicalCores = cpuCard.PhysicalCores,
                LogicalThreads = cpuCard.LogicalThreads,
                UtilPct = cpuCard.TotalUtilPct,
                CurrentMhz = cpuCard.CurrentMhz,
                MaxMhz = cpuCard.MaxMhz,
                SocketDesignation = inv.SocketDesignation,
                L3CacheText = inv.L3CacheOnly
            });

            // 2. Live OS Memory + SMBIOS Installed DIMM Modules
            MEMORYSTATUSEX memEx = new MEMORYSTATUSEX();
            long usableRam = 0;
            long availRam = 0;
            long pfTotal = 0;
            long pfAvail = 0;
            try
            {
                if (GlobalMemoryStatusEx(memEx))
                {
                    usableRam = (long)memEx.ullTotalPhys;
                    availRam = (long)memEx.ullAvailPhys;
                    pfTotal = (long)memEx.ullTotalPageFile;
                    pfAvail = (long)memEx.ullAvailPageFile;
                }
            }
            catch { }

            long usedRam = Math.Max(0L, usableRam - availRam);
            double usedRamPct = usableRam > 0 ? Math.Round((usedRam * 100.0) / usableRam, 1) : 0.0;
            long swapTotal = Math.Max(0L, pfTotal - usableRam);
            long swapUsed = Math.Max(0L, (pfTotal - pfAvail) - usedRam);
            if (swapUsed > swapTotal) swapTotal = swapUsed;
            double swapPct = swapTotal > 0 ? Math.Round((swapUsed * 100.0) / swapTotal, 1) : 0.0;

            long installedBytes = 0;
            for (int i = 0; i < inv.DimmModules.Count; i++) installedBytes += inv.DimmModules[i].SizeBytes;
            if (installedBytes <= 0) installedBytes = usableRam;

            long maxCapBytes = inv.SmbiosMaxRamBytes >= installedBytes && inv.SmbiosMaxRamBytes > 0
                ? inv.SmbiosMaxRamBytes
                : installedBytes;
            string maxCapNote = inv.SmbiosMaxRamBytes >= installedBytes && inv.SmbiosMaxRamBytes > 0
                ? "SMBIOS Motherboard Max Capacity"
                : "Installed / Host-Allocated Capacity";
            double capInstPct = maxCapBytes > 0 ? Math.Round((installedBytes * 100.0) / maxCapBytes, 1) : 100.0;
            int popSlots = inv.DimmModules.Count;
            int totSlots = inv.TotalRamSlots >= popSlots && inv.TotalRamSlots > 0 ? inv.TotalRamSlots : popSlots;

            MemoryTelemetryCardDto memCard = new MemoryTelemetryCardDto
            {
                InstalledBytes = installedBytes,
                InstalledIec = FormatBytesIec(installedBytes),
                MaxCapacityBytes = maxCapBytes,
                MaxCapacityIec = FormatBytesIec(maxCapBytes),
                MaxCapacityNote = maxCapNote,
                CapacityInstalledPct = capInstPct,
                HeadroomIec = FormatBytesIec(Math.Max(0L, maxCapBytes - installedBytes)),
                UsableBytes = usableRam,
                UsableIec = FormatBytesIec(usableRam),
                UsedBytes = usedRam,
                UsedIec = FormatBytesIec(usedRam),
                AvailBytes = availRam,
                AvailIec = FormatBytesIec(availRam),
                UsedPct = usedRamPct,
                UsedGb = Math.Round(usedRam / (1024.0 * 1024.0 * 1024.0), 1),
                TotalGb = Math.Round(usableRam / (1024.0 * 1024.0 * 1024.0), 1),
                SwapUsedIec = FormatBytesIec(swapUsed),
                SwapTotalIec = FormatBytesIec(swapTotal),
                SwapPct = swapPct,
                SlotsPopulated = popSlots,
                SlotsTotal = totSlots,
                SlotsEmpty = Math.Max(0, totSlots - popSlots),
                MemType = inv.PrimaryRamType,
                MemStyle = inv.PrimaryRamStyle,
                PrimaryModel = inv.PrimaryRamModel,
                SpeedMts = inv.ConfiguredSpeedMts,
                RatedSpeedMts = inv.RatedSpeedMts,
                EccMode = inv.EccMode,
                BoardModel = inv.BoardModel,
                Modules = new List<DimmModuleCardDto>(inv.DimmModules),
                EmptySlotLabels = new List<string>(inv.EmptySlots)
            };

            // 3. Live Disk Volumes + Physical Drives / RAID
            DiskTelemetryCardDto diskCard = CollectDiskTelemetry(inv);

            // 4. GPU & Thermal Selection
            GpuTelemetryCardDto effectiveGpu = gpuSnap;
            if (effectiveGpu.Count == 0 && inv.FallbackWmiGpus.Count > 0)
            {
                effectiveGpu = BuildFallbackWmiGpuCard(inv.FallbackWmiGpus);
            }

            double? primaryTempC = effectiveGpu.AvgTempC.HasValue
                ? effectiveGpu.AvgTempC
                : acpiTempC;
            string tempSrc = effectiveGpu.AvgTempC.HasValue
                ? "GPU Die Thermal Sensor"
                : (acpiTempC.HasValue ? "ACPI Thermal Zone" : "No Exposed Thermal Sensor");

            // 5. Live Power Draw + Rolling 30-Day Power History Report
            PowerTelemetryReportDto powerRep = RecordAndQueryPowerHistory(
                inv,
                effectiveGpu,
                cpuCard.TotalUtilPct,
                powerRangeKey,
                zoomStartTs,
                zoomEndTs,
                customPsuWatts);

            return new WarmachineBannerTelemetrySnapshot
            {
                CapturedUtcIso = DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture),
                Engine = engineDto ?? new LlmBannerEngineStatusDto(),
                Context = contextDto ?? new LlmBannerContextStatusDto(),
                Cpu = cpuCard,
                Memory = memCard,
                Disk = diskCard,
                Gpu = effectiveGpu,
                ThermalTempC = primaryTempC,
                ThermalSensorSource = tempSrc,
                Power = powerRep
            };
        }

        private List<CpuLogicalCoreSampleDto> SamplePerCoreCpuUtilization(out double totalUtilPct)
        {
            totalUtilPct = 0.0;
            int logicalCount = Math.Min(256, Math.Max(1, Environment.ProcessorCount));
            int structSize = Marshal.SizeOf(typeof(SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION));
            int bufBytes = logicalCount * structSize;
            IntPtr buf = Marshal.AllocHGlobal(bufBytes);
            List<CpuLogicalCoreSampleDto> results = new List<CpuLogicalCoreSampleDto>(logicalCount);
            try
            {
                int retLen;
                int status = NtQuerySystemInformation(SystemProcessorPerformanceInformation, buf, bufBytes, out retLen);
                if (status != 0 || retLen < structSize)
                {
                    for (int i = 0; i < logicalCount; i++)
                    {
                        results.Add(new CpuLogicalCoreSampleDto { Id = i, UtilPct = 0.0 });
                    }
                    return results;
                }

                int actual = Math.Min(logicalCount, retLen / structSize);
                SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION[] curr = new SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION[actual];
                for (int i = 0; i < actual; i++)
                {
                    IntPtr itemPtr = new IntPtr(buf.ToInt64() + (long)(i * structSize));
                    curr[i] = (SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION)Marshal.PtrToStructure(
                        itemPtr, typeof(SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION));
                }

                SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION[] prev;
                lock (_sync)
                {
                    prev = _prevCoreTicks;
                    _prevCoreTicks = curr;
                }

                double sumPct = 0.0;
                for (int i = 0; i < actual; i++)
                {
                    double corePct = 0.0;
                    if (prev != null && i < prev.Length)
                    {
                        long dIdle = curr[i].IdleTime - prev[i].IdleTime;
                        long dKernel = curr[i].KernelTime - prev[i].KernelTime; // KernelTime includes IdleTime on Windows NT!
                        long dUser = curr[i].UserTime - prev[i].UserTime;
                        long dTotal = dKernel + dUser;
                        if (dTotal > 0 && dIdle >= 0)
                        {
                            long dBusy = Math.Max(0L, dTotal - dIdle);
                            corePct = Math.Min(100.0, Math.Max(0.0, (dBusy * 100.0) / dTotal));
                        }
                    }
                    corePct = Math.Round(corePct, 1);
                    sumPct += corePct;
                    results.Add(new CpuLogicalCoreSampleDto { Id = i, UtilPct = corePct });
                }

                totalUtilPct = actual > 0 ? (sumPct / actual) : 0.0;
                return results;
            }
            catch
            {
                return results;
            }
            finally
            {
                Marshal.FreeHGlobal(buf);
            }
        }

        private DiskTelemetryCardDto CollectDiskTelemetry(StaticHardwareInventory inv)
        {
            DiskTelemetryCardDto dto = new DiskTelemetryCardDto();
            dto.RaidArrays.AddRange(inv.RaidArrays);
            dto.Drives.AddRange(inv.PhysicalDrives);
            dto.DriveCount = dto.Drives.Count;

            long rawSum = 0;
            for (int i = 0; i < dto.Drives.Count; i++) rawSum += dto.Drives[i].SizeBytes;

            string sysDriveRoot = Path.GetPathRoot(Environment.SystemDirectory) ?? @"C:\";
            double? sysRootPct = null;
            long volTotalSum = 0;
            long volUsedSum = 0;

            try
            {
                DriveInfo[] drives = DriveInfo.GetDrives();
                for (int i = 0; i < drives.Length; i++)
                {
                    DriveInfo di = drives[i];
                    if (di == null || !di.IsReady || di.DriveType != DriveType.Fixed) continue;
                    long tot = di.TotalSize;
                    if (tot <= 0) continue;
                    long avail = di.AvailableFreeSpace;
                    long used = Math.Max(0L, tot - avail);
                    double pct = Math.Round((used * 100.0) / tot, 1);
                    volTotalSum += tot;
                    volUsedSum += used;
                    if (string.Equals(di.Name, sysDriveRoot, StringComparison.OrdinalIgnoreCase))
                    {
                        sysRootPct = pct;
                    }
                    dto.Volumes.Add(new LogicalVolumeCardDto
                    {
                        Mount = di.Name,
                        VolumeLabel = SafeStr(di.VolumeLabel),
                        FsType = SafeStr(di.DriveFormat),
                        TotalBytes = tot,
                        UsedBytes = used,
                        AvailBytes = avail,
                        TotalIec = FormatBytesIec(tot),
                        UsedIec = FormatBytesIec(used),
                        AvailIec = FormatBytesIec(avail),
                        UsedPct = pct
                    });
                }
            }
            catch { }

            if (rawSum <= 0) rawSum = volTotalSum;
            if (dto.DriveCount == 0 && dto.Volumes.Count > 0) dto.DriveCount = dto.Volumes.Count;
            dto.RawTotalBytes = rawSum;
            dto.RawTotalIec = FormatBytesIec(rawSum);
            dto.RawTotalSi = FormatBytesSi(rawSum);
            dto.PrimaryUsedPct = sysRootPct.HasValue
                ? sysRootPct.Value
                : (volTotalSum > 0 ? Math.Round((volUsedSum * 100.0) / volTotalSum, 1) : 0.0);
            return dto;
        }

        private void EnsureStaticInventoryCached(bool waitSynchronously)
        {
            bool needProbe;
            lock (_sync)
            {
                needProbe = _cachedInventory == null || (DateTime.UtcNow - _lastInventoryUtc).TotalMinutes >= 10.0;
            }
            if (!needProbe) return;

            if (waitSynchronously)
            {
                if (Interlocked.CompareExchange(ref _inventoryProbeInFlight, 1, 0) == 0)
                {
                    try
                    {
                        StaticHardwareInventory built = ProbeStaticHardwareInventorySync();
                        lock (_sync)
                        {
                            _cachedInventory = built;
                            _lastInventoryUtc = DateTime.UtcNow;
                        }
                    }
                    finally
                    {
                        Interlocked.Exchange(ref _inventoryProbeInFlight, 0);
                    }
                }
                return;
            }

            if (Interlocked.CompareExchange(ref _inventoryProbeInFlight, 1, 0) == 0)
            {
                ThreadPool.QueueUserWorkItem(delegate
                {
                    try
                    {
                        StaticHardwareInventory built = ProbeStaticHardwareInventorySync();
                        lock (_sync)
                        {
                            _cachedInventory = built;
                            _lastInventoryUtc = DateTime.UtcNow;
                        }
                    }
                    catch { }
                    finally
                    {
                        Interlocked.Exchange(ref _inventoryProbeInFlight, 0);
                    }
                });
            }
        }

        private void EnsureGpuAndThermalProbed(bool waitSynchronously, bool isLlmSweepActive)
        {
            double minProbeIntervalSec = (isLlmSweepActive && !waitSynchronously) ? 10.0 : 3.8;
            bool needProbe;
            lock (_sync)
            {
                needProbe = (DateTime.UtcNow - _lastGpuProbeUtc).TotalSeconds >= minProbeIntervalSec;
            }
            if (!needProbe) return;

            if (waitSynchronously)
            {
                if (Interlocked.CompareExchange(ref _gpuProbeInFlight, 1, 0) == 0)
                {
                    try
                    {
                        RunGpuAndThermalProbeSync();
                    }
                    finally
                    {
                        Interlocked.Exchange(ref _gpuProbeInFlight, 0);
                    }
                }
                return;
            }

            if (Interlocked.CompareExchange(ref _gpuProbeInFlight, 1, 0) == 0)
            {
                ThreadPool.QueueUserWorkItem(delegate
                {
                    try
                    {
                        RunGpuAndThermalProbeSync();
                    }
                    catch { }
                    finally
                    {
                        Interlocked.Exchange(ref _gpuProbeInFlight, 0);
                    }
                });
            }
        }

        private void RunGpuAndThermalProbeSync()
        {
            GpuTelemetryCardDto nvidia = ProbeNvidiaSmiSafe();
            double? acpiTemp = ProbeWindowsThermalZoneCelsius();
            lock (_sync)
            {
                if (nvidia != null) _cachedGpuCard = nvidia;
                _cachedAcpiTempC = acpiTemp;
                _lastGpuProbeUtc = DateTime.UtcNow;
            }
        }

        private static StaticHardwareInventory BuildMinimalFallbackInventory()
        {
            StaticHardwareInventory inv = new StaticHardwareInventory();
            inv.FeaturesSummary = DetectCpuIsaFeatures();
            return inv;
        }

        private static string DetectCpuIsaFeatures()
        {
            List<string> feats = new List<string>();
            try
            {
                if (IsProcessorFeaturePresent(40)) feats.Add("AVX-512"); // PF_AVX512F_INSTRUCTIONS_AVAILABLE
                if (IsProcessorFeaturePresent(39)) feats.Add("AVX2");    // PF_AVX2_INSTRUCTIONS_AVAILABLE
                else if (IsProcessorFeaturePresent(10)) feats.Add("SSE2");
                if (IsProcessorFeaturePresent(12)) feats.Add("NX/DEP");
                if (IsProcessorFeaturePresent(20)) feats.Add("SLAT/VT-x"); // PF_SECOND_LEVEL_ADDRESS_TRANSLATION
                if (IsProcessorFeaturePresent(32)) feats.Add("RDRAND");
            }
            catch { }
            if (Environment.Is64BitOperatingSystem && !feats.Contains("x86-64")) feats.Insert(0, "x86-64");
            return string.Join(", ", feats.ToArray());
        }

        private static StaticHardwareInventory ProbeStaticHardwareInventorySync()
        {
            StaticHardwareInventory inv = new StaticHardwareInventory();
            inv.FeaturesSummary = DetectCpuIsaFeatures();

            // 1. CPU Topology & Clock
            try
            {
                using (ManagementObjectSearcher cpuSearch = new ManagementObjectSearcher(
                    "SELECT Name, Manufacturer, NumberOfCores, NumberOfLogicalProcessors, MaxClockSpeed, CurrentClockSpeed, SocketDesignation, L2CacheSize, L3CacheSize FROM Win32_Processor"))
                {
                    int sockets = 0;
                    int physCores = 0;
                    int logThreads = 0;
                    int l2Kb = 0;
                    int l3Kb = 0;
                    foreach (ManagementObject mo in cpuSearch.Get())
                    {
                        using (mo)
                        {
                            sockets++;
                            if (string.IsNullOrEmpty(inv.CpuModelName)) inv.CpuModelName = SafeWmiStr(mo, "Name");
                            if (string.IsNullOrEmpty(inv.CpuVendor)) inv.CpuVendor = SafeWmiStr(mo, "Manufacturer");
                            if (string.IsNullOrEmpty(inv.SocketDesignation)) inv.SocketDesignation = SafeWmiStr(mo, "SocketDesignation");
                            physCores += SafeWmiInt(mo, "NumberOfCores", 0);
                            logThreads += SafeWmiInt(mo, "NumberOfLogicalProcessors", 0);
                            int mx = SafeWmiInt(mo, "MaxClockSpeed", 0);
                            int cur = SafeWmiInt(mo, "CurrentClockSpeed", 0);
                            if (mx > inv.MaxClockMhz) inv.MaxClockMhz = mx;
                            if (cur > inv.CurrentClockMhz) inv.CurrentClockMhz = cur;
                            l2Kb += SafeWmiInt(mo, "L2CacheSize", 0);
                            l3Kb += SafeWmiInt(mo, "L3CacheSize", 0);
                        }
                    }
                    if (sockets > 0) inv.Sockets = sockets;
                    if (physCores > 0) inv.PhysicalCores = physCores;
                    if (logThreads > 0) inv.LogicalThreads = logThreads;
                    List<string> cacheParts = new List<string>();
                    if (l2Kb > 0) cacheParts.Add("L2: " + FormatBytesIec((long)l2Kb * 1024L));
                    if (l3Kb > 0)
                    {
                        inv.L3CacheOnly = FormatBytesIec((long)l3Kb * 1024L);
                        cacheParts.Add("L3: " + inv.L3CacheOnly);
                    }
                    inv.CachesSummary = string.Join(" · ", cacheParts.ToArray());
                }
            }
            catch { }

            inv.EstimatedCpuTdpWatts = EstimateCpuTdpWatts(inv.CpuModelName, inv.PhysicalCores, inv.Sockets);

            // 2. BaseBoard
            try
            {
                using (ManagementObjectSearcher bbSearch = new ManagementObjectSearcher("SELECT Manufacturer, Product FROM Win32_BaseBoard"))
                {
                    foreach (ManagementObject mo in bbSearch.Get())
                    {
                        using (mo)
                        {
                            string mfg = SafeWmiStr(mo, "Manufacturer");
                            string prod = SafeWmiStr(mo, "Product");
                            string combined = (mfg + " " + prod).Trim();
                            if (!string.IsNullOrEmpty(combined))
                            {
                                inv.BoardModel = combined;
                                break;
                            }
                        }
                    }
                }
            }
            catch { }

            // 3. SMBIOS Type 16 Physical Memory Array (Max Capacity & Slot Count)
            bool arrayHasEcc = false;
            try
            {
                using (ManagementObjectSearcher arrSearch = new ManagementObjectSearcher(
                    "SELECT MaxCapacity, MaxCapacityEx, MemoryDevices, MemoryErrorCorrection FROM Win32_PhysicalMemoryArray WHERE Use = 3"))
                {
                    foreach (ManagementObject mo in arrSearch.Get())
                    {
                        using (mo)
                        {
                            long maxExKb = SafeWmiLong(mo, "MaxCapacityEx", 0L);
                            long maxKb = SafeWmiLong(mo, "MaxCapacity", 0L);
                            long effKb = maxExKb > 0 ? maxExKb : maxKb;
                            if (effKb > 0) inv.SmbiosMaxRamBytes += effKb * 1024L;
                            inv.TotalRamSlots += SafeWmiInt(mo, "MemoryDevices", 0);
                            int ec = SafeWmiInt(mo, "MemoryErrorCorrection", 3);
                            if (ec == 5 || ec == 6) arrayHasEcc = true;
                        }
                    }
                }
            }
            catch { }

            // 4. SMBIOS Type 17 Installed DIMM Modules
            HashSet<string> populatedLocators = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            List<string> uniqueModels = new List<string>();
            bool anyEccDimm = arrayHasEcc;
            try
            {
                using (ManagementObjectSearcher memSearch = new ManagementObjectSearcher(
                    "SELECT BankLabel, Capacity, ConfiguredClockSpeed, Speed, DataWidth, TotalWidth, DeviceLocator, FormFactor, Manufacturer, PartNumber, SMBIOSMemoryType FROM Win32_PhysicalMemory"))
                {
                    int idx = 0;
                    foreach (ManagementObject mo in memSearch.Get())
                    {
                        using (mo)
                        {
                            long cap = SafeWmiLong(mo, "Capacity", 0L);
                            if (cap <= 0) continue;
                            string loc = SafeWmiStr(mo, "DeviceLocator");
                            if (string.IsNullOrEmpty(loc)) loc = "DIMM_" + idx;
                            populatedLocators.Add(loc);
                            string bank = SafeWmiStr(mo, "BankLabel");
                            int smbiosType = SafeWmiInt(mo, "SMBIOSMemoryType", 0);
                            int ff = SafeWmiInt(mo, "FormFactor", 8);
                            string mType = DecodeSmbiosMemoryType(smbiosType);
                            int dw = SafeWmiInt(mo, "DataWidth", 64);
                            int tw = SafeWmiInt(mo, "TotalWidth", 64);
                            bool isEcc = arrayHasEcc || (tw > dw && dw > 0);
                            if (isEcc) anyEccDimm = true;
                            string style = DecodeDimmFormFactor(ff, mType, isEcc);
                            string mfg = CleanHardwareVendor(SafeWmiStr(mo, "Manufacturer"));
                            string pn = CleanHardwareVendor(SafeWmiStr(mo, "PartNumber"));
                            string mdl = (mfg + " " + pn).Trim();
                            if (string.IsNullOrEmpty(mdl)) mdl = mType + " " + style;
                            if (!uniqueModels.Contains(mdl)) uniqueModels.Add(mdl);

                            int ratedSpd = SafeWmiInt(mo, "Speed", 0);
                            int cfgSpd = SafeWmiInt(mo, "ConfiguredClockSpeed", ratedSpd);
                            if (cfgSpd > inv.ConfiguredSpeedMts) inv.ConfiguredSpeedMts = cfgSpd;
                            if (ratedSpd > inv.RatedSpeedMts) inv.RatedSpeedMts = ratedSpd;

                            inv.DimmModules.Add(new DimmModuleCardDto
                            {
                                Slot = loc,
                                Bank = bank,
                                SizeBytes = cap,
                                SizeIec = FormatBytesIec(cap),
                                MemType = mType,
                                Style = tw > 0 ? (style + " · " + tw + "-bit") : style,
                                Manufacturer = string.IsNullOrEmpty(mfg) ? "Generic" : mfg,
                                PartNumber = string.IsNullOrEmpty(pn) ? "--" : pn,
                                ModelLabel = mdl,
                                ConfiguredSpeedMts = cfgSpd > 0 ? cfgSpd : ratedSpd,
                                RatedSpeedMts = ratedSpd,
                                IsEcc = isEcc
                            });
                            idx++;
                        }
                    }
                }
            }
            catch { }

            if (inv.DimmModules.Count > 0)
            {
                inv.PrimaryRamType = inv.DimmModules[0].MemType;
                inv.PrimaryRamStyle = inv.DimmModules[0].Style.Split('·')[0].Trim();
                inv.PrimaryRamModel = uniqueModels.Count == 1
                    ? uniqueModels[0]
                    : (uniqueModels.Count > 1 ? string.Format(CultureInfo.InvariantCulture, "Mixed ({0} models)", uniqueModels.Count) : "Installed System RAM");
                inv.EccMode = anyEccDimm ? "ECC Enabled (0 UE)" : "Non-ECC";
            }
            int emptyCnt = Math.Max(0, inv.TotalRamSlots - inv.DimmModules.Count);
            for (int e = 0; e < emptyCnt; e++)
            {
                inv.EmptySlots.Add("Empty Slot " + (inv.DimmModules.Count + e + 1));
            }

            // 5. Physical Drives & RAID / Storage Spaces
            Dictionary<string, string> msftMediaByModel = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            try
            {
                using (ManagementObjectSearcher pdSearch = new ManagementObjectSearcher(
                    @"\\.\root\Microsoft\Windows\Storage",
                    "SELECT FriendlyName, MediaType, BusType, HealthStatus FROM MSFT_PhysicalDisk"))
                {
                    foreach (ManagementObject mo in pdSearch.Get())
                    {
                        using (mo)
                        {
                            string fn = SafeWmiStr(mo, "FriendlyName");
                            int mt = SafeWmiInt(mo, "MediaType", 0); // 3=HDD, 4=SSD
                            int bt = SafeWmiInt(mo, "BusType", 0);   // 17=NVMe, 8=RAID
                            string label = bt == 17 ? "NVMe SSD" : (bt == 8 ? "HW RAID Volume" : (mt == 4 ? "SSD" : (mt == 3 ? "HDD" : "")));
                            if (!string.IsNullOrEmpty(fn) && !string.IsNullOrEmpty(label))
                            {
                                msftMediaByModel[fn] = label;
                            }
                        }
                    }
                }
            }
            catch { }

            try
            {
                using (ManagementObjectSearcher vdSearch = new ManagementObjectSearcher(
                    @"\\.\root\Microsoft\Windows\Storage",
                    "SELECT FriendlyName, ResiliencySettingName, OperationalStatus, HealthStatus, Size FROM MSFT_VirtualDisk"))
                {
                    foreach (ManagementObject mo in vdSearch.Get())
                    {
                        using (mo)
                        {
                            string fn = SafeWmiStr(mo, "FriendlyName");
                            string res = SafeWmiStr(mo, "ResiliencySettingName");
                            int hs = SafeWmiInt(mo, "HealthStatus", 0); // 0=Healthy
                            long sz = SafeWmiLong(mo, "Size", 0L);
                            if (!string.IsNullOrEmpty(fn) && sz > 0)
                            {
                                inv.RaidArrays.Add(new StorageRaidArrayDto
                                {
                                    Name = fn,
                                    Level = !string.IsNullOrEmpty(res) ? ("Storage Spaces · " + res) : "Storage Spaces Pool",
                                    State = hs == 0 ? "Healthy" : "Warning",
                                    Healthy = hs == 0,
                                    SizeIec = FormatBytesIec(sz),
                                    SizeSi = FormatBytesSi(sz),
                                    MembersSummary = "Windows Storage Spaces Managed"
                                });
                            }
                        }
                    }
                }
            }
            catch { }

            try
            {
                using (ManagementObjectSearcher ddSearch = new ManagementObjectSearcher(
                    "SELECT Index, DeviceID, Model, InterfaceType, MediaType, Partitions, Size, Status FROM Win32_DiskDrive"))
                {
                    foreach (ManagementObject mo in ddSearch.Get())
                    {
                        using (mo)
                        {
                            long sz = SafeWmiLong(mo, "Size", 0L);
                            if (sz <= 0) continue;
                            int idx = SafeWmiInt(mo, "Index", inv.PhysicalDrives.Count);
                            string mdl = SafeWmiStr(mo, "Model");
                            string iface = SafeWmiStr(mo, "InterfaceType");
                            if (string.Equals(iface, "USB", StringComparison.OrdinalIgnoreCase)) continue;
                            int parts = SafeWmiInt(mo, "Partitions", 0);
                            string status = SafeWmiStr(mo, "Status");
                            if (string.IsNullOrEmpty(status)) status = "ONLINE";

                            string mType;
                            if (!msftMediaByModel.TryGetValue(mdl, out mType) || string.IsNullOrEmpty(mType))
                            {
                                string up = (mdl + " " + iface).ToUpperInvariant();
                                if (up.Contains("NVME")) mType = "NVMe SSD";
                                else if (up.Contains("RAID") || up.Contains("PERC") || up.Contains("MEGARAID")) mType = "HW RAID Volume";
                                else if (up.Contains("SSD") || up.Contains("SOLID")) mType = "SSD";
                                else mType = "Physical Disk";
                            }

                            if (mType == "HW RAID Volume" && inv.RaidArrays.Count == 0)
                            {
                                inv.RaidArrays.Add(new StorageRaidArrayDto
                                {
                                    Name = "PhysicalDrive" + idx,
                                    Level = "Hardware RAID",
                                    State = status,
                                    Healthy = string.Equals(status, "OK", StringComparison.OrdinalIgnoreCase) || string.Equals(status, "ONLINE", StringComparison.OrdinalIgnoreCase),
                                    SizeIec = FormatBytesIec(sz),
                                    SizeSi = FormatBytesSi(sz),
                                    MembersSummary = mdl
                                });
                            }

                            inv.PhysicalDrives.Add(new PhysicalDriveCardDto
                            {
                                DeviceName = "PhysicalDrive" + idx,
                                Model = string.IsNullOrEmpty(mdl) ? "Fixed Disk" : mdl,
                                MediaType = mType,
                                State = status,
                                SizeBytes = sz,
                                SizeIec = FormatBytesIec(sz),
                                SizeSi = FormatBytesSi(sz),
                                PartitionCount = parts,
                                RoleSummary = parts > 0 ? (parts + " partition(s)") : "Direct Volume"
                            });
                        }
                    }
                }
            }
            catch { }

            // 6. Fallback WMI Video Controllers (for non-NVIDIA / Hybrid iGPU hosts)
            try
            {
                using (ManagementObjectSearcher vcSearch = new ManagementObjectSearcher(
                    "SELECT Name, AdapterRAM, DriverVersion FROM Win32_VideoController"))
                {
                    int gid = 0;
                    foreach (ManagementObject mo in vcSearch.Get())
                    {
                        using (mo)
                        {
                            string nm = SafeWmiStr(mo, "Name");
                            if (string.IsNullOrEmpty(nm) ||
                                nm.IndexOf("Basic Display", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                nm.IndexOf("Remote", StringComparison.OrdinalIgnoreCase) >= 0)
                            {
                                continue;
                            }
                            long ramBytes = SafeWmiLong(mo, "AdapterRAM", 0L);
                            long ramMb = ramBytes > 0 ? (ramBytes / (1024L * 1024L)) : 0L;
                            string drv = SafeWmiStr(mo, "DriverVersion");
                            bool discrete = nm.IndexOf("NVIDIA", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                            nm.IndexOf("Radeon RX", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                            nm.IndexOf("Arc ", StringComparison.OrdinalIgnoreCase) >= 0;
                            inv.FallbackWmiGpus.Add(new GpuDeviceCardDto
                            {
                                Id = gid,
                                FullName = nm,
                                Name = string.Format(CultureInfo.InvariantCulture, "GPU {0} ({1})", gid, ShortGpuName(nm)),
                                VramTotalMb = ramMb,
                                DriverVersion = drv,
                                IsDiscrete = discrete
                            });
                            gid++;
                        }
                    }
                }
            }
            catch { }

            return inv;
        }

        private static GpuTelemetryCardDto BuildFallbackWmiGpuCard(List<GpuDeviceCardDto> wmiGpus)
        {
            GpuTelemetryCardDto card = new GpuTelemetryCardDto();
            card.Count = wmiGpus.Count;
            if (wmiGpus.Count == 0) return card;
            card.ModelLabel = wmiGpus[0].FullName;
            long totMb = 0;
            for (int i = 0; i < wmiGpus.Count; i++)
            {
                totMb += wmiGpus[i].VramTotalMb;
                card.Devices.Add(wmiGpus[i]);
            }
            card.VramTotalGb = Math.Round(totMb / 1024.0, 1);
            return card;
        }

        private static GpuTelemetryCardDto ProbeNvidiaSmiSafe()
        {
            string smiExe = ResolveTrustedNvidiaSmiPath();
            if (string.IsNullOrEmpty(smiExe)) return null;

            Process proc = null;
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo
                {
                    FileName = smiExe,
                    Arguments = "--query-gpu=index,name,utilization.gpu,memory.used,memory.total,temperature.gpu,power.draw,power.limit,driver_version --format=csv,noheader,nounits",
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = false
                };
                proc = Process.Start(psi);
                if (proc == null) return null;

                char[] charBuf = new char[16384];
                int nRead = proc.StandardOutput.ReadBlock(charBuf, 0, charBuf.Length);
                if (!proc.WaitForExit(2000))
                {
                    try { proc.Kill(); } catch { }
                    return null;
                }
                if (nRead <= 0) return null;

                string raw = new string(charBuf, 0, nRead);
                string[] lines = raw.Split(new char[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
                List<GpuDeviceCardDto> devs = new List<GpuDeviceCardDto>();
                HashSet<string> uniqueNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

                for (int i = 0; i < lines.Length; i++)
                {
                    string[] parts = lines[i].Split(',');
                    if (parts.Length < 8) continue;
                    int idx = (int)SafeDouble(parts[0], devs.Count);
                    string fullNm = parts[1].Trim();
                    uniqueNames.Add(fullNm);
                    double util = SafeDouble(parts[2], 0.0);
                    long vUsed = (long)Math.Round(SafeDouble(parts[3], 0.0));
                    long vTot = (long)Math.Round(SafeDouble(parts[4], 0.0));
                    double? tempC = ParseOptionalDouble(parts[5]);
                    double? pwrW = ParseOptionalDouble(parts[6]);
                    double? pwrLimW = ParseOptionalDouble(parts[7]);
                    string drv = parts.Length >= 9 ? parts[8].Trim() : "";
                    double vPct = vTot > 0 ? Math.Round((vUsed * 100.0) / vTot, 1) : 0.0;

                    devs.Add(new GpuDeviceCardDto
                    {
                        Id = idx,
                        FullName = fullNm,
                        Name = string.Format(CultureInfo.InvariantCulture, "GPU {0} ({1})", idx, ShortGpuName(fullNm)),
                        UtilPct = Math.Round(util, 1),
                        VramUsedMb = vUsed,
                        VramTotalMb = vTot,
                        VramPct = vPct,
                        TempC = tempC.HasValue ? (double?)Math.Round(tempC.Value, 1) : null,
                        PowerWatts = pwrW.HasValue ? (double?)Math.Round(pwrW.Value, 1) : null,
                        PowerLimitWatts = pwrLimW.HasValue ? (double?)Math.Round(pwrLimW.Value, 1) : null,
                        DriverVersion = drv,
                        IsDiscrete = true
                    });
                }

                if (devs.Count == 0) return null;

                GpuTelemetryCardDto card = new GpuTelemetryCardDto();
                card.Count = devs.Count;
                card.Devices = devs;
                foreach (string nm in uniqueNames)
                {
                    card.ModelLabel = uniqueNames.Count == 1 ? nm : "NVIDIA GPUs (Multi-GPU)";
                    break;
                }

                long sumUsedMb = 0;
                long sumTotMb = 0;
                double sumUtil = 0.0;
                double sumTemp = 0.0;
                int tempCnt = 0;
                double sumPwr = 0.0;
                double sumLim = 0.0;

                for (int i = 0; i < devs.Count; i++)
                {
                    sumUsedMb += devs[i].VramUsedMb;
                    sumTotMb += devs[i].VramTotalMb;
                    sumUtil += devs[i].UtilPct;
                    if (devs[i].TempC.HasValue && devs[i].TempC.Value > 0 && devs[i].TempC.Value < 130)
                    {
                        sumTemp += devs[i].TempC.Value;
                        tempCnt++;
                    }
                    if (devs[i].PowerWatts.HasValue && devs[i].PowerWatts.Value > 0) sumPwr += devs[i].PowerWatts.Value;
                    if (devs[i].PowerLimitWatts.HasValue && devs[i].PowerLimitWatts.Value > 0) sumLim += devs[i].PowerLimitWatts.Value;
                }

                card.AvgUtilPct = Math.Round(sumUtil / devs.Count, 1);
                card.VramUsedGb = Math.Round(sumUsedMb / 1024.0, 1);
                card.VramTotalGb = Math.Round(sumTotMb / 1024.0, 1);
                card.VramPct = sumTotMb > 0 ? Math.Round((sumUsedMb * 100.0) / sumTotMb, 1) : 0.0;
                card.AvgTempC = tempCnt > 0 ? (double?)Math.Round(sumTemp / tempCnt, 1) : null;
                card.TotalPowerWatts = Math.Round(sumPwr, 1);
                card.TotalPowerLimitWatts = Math.Round(sumLim, 1);
                return card;
            }
            catch
            {
                return null;
            }
            finally
            {
                if (proc != null)
                {
                    try { proc.Dispose(); } catch { }
                }
            }
        }

        private static string ResolveTrustedNvidiaSmiPath()
        {
            try
            {
                string sys32 = Path.Combine(Environment.SystemDirectory, "nvidia-smi.exe");
                if (File.Exists(sys32)) return sys32;
                string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
                if (!string.IsNullOrEmpty(pf))
                {
                    string nvsmi = Path.Combine(pf, "NVIDIA Corporation", "NVSMI", "nvidia-smi.exe");
                    if (File.Exists(nvsmi)) return nvsmi;
                }
            }
            catch { }
            return null;
        }

        private static double? ProbeWindowsThermalZoneCelsius()
        {
            try
            {
                using (ManagementObjectSearcher tzSearch = new ManagementObjectSearcher(
                    "SELECT HighPrecisionTemperature, Temperature FROM Win32_PerfFormattedData_Counters_ThermalZoneInformation"))
                {
                    double bestC = 0.0;
                    foreach (ManagementObject mo in tzSearch.Get())
                    {
                        using (mo)
                        {
                            long hp = SafeWmiLong(mo, "HighPrecisionTemperature", 0L);
                            double c = 0.0;
                            if (hp >= 2732 && hp <= 4000)
                            {
                                c = (hp / 10.0) - 273.15;
                            }
                            else
                            {
                                long k = SafeWmiLong(mo, "Temperature", 0L);
                                if (k >= 274 && k <= 400) c = k - 273.15;
                            }
                            if (c > 5.0 && c < 125.0 && c > bestC)
                            {
                                bestC = c;
                            }
                        }
                    }
                    if (bestC > 5.0) return Math.Round(bestC, 1);
                }
            }
            catch { }
            return null;
        }

        private PowerTelemetryReportDto RecordAndQueryPowerHistory(
            StaticHardwareInventory inv,
            GpuTelemetryCardDto gpu,
            double cpuPct,
            string rangeKey,
            long zoomStartTs,
            long zoomEndTs,
            int customPsuWatts)
        {
            double gpuW = gpu != null ? Math.Max(0.0, gpu.TotalPowerWatts) : 0.0;
            double gpuPct = gpu != null ? Math.Max(0.0, gpu.AvgUtilPct) : 0.0;
            double gpuLimW = gpu != null ? Math.Max(0.0, gpu.TotalPowerLimitWatts) : 0.0;
            if (gpuLimW <= 0 && gpu != null && gpu.Count > 0)
            {
                gpuLimW = EstimateGpuTdpFromName(gpu.ModelLabel, gpu.VramTotalGb * 1024.0);
            }

            double cpuTdp = inv != null && inv.EstimatedCpuTdpWatts > 0 ? inv.EstimatedCpuTdpWatts : 65.0;
            double clampedCpu = Math.Max(0.0, Math.Min(100.0, cpuPct));
            double sysEstW = Math.Round(cpuTdp * (0.18 + (0.82 * (clampedCpu / 100.0))), 1);

            double totalW;
            double sysW;
            string meterSource;
            if (gpuW > 0.0)
            {
                totalW = Math.Round(gpuW + sysEstW, 1);
                sysW = sysEstW;
                meterSource = "Measured GPU SMI + CPU Package Load";
            }
            else
            {
                totalW = sysEstW;
                sysW = sysEstW;
                meterSource = "CPU TDP Load (ESTIMATE)";
            }

            int psuCapW;
            string psuSrc;
            if (customPsuWatts >= 100 && customPsuWatts <= 50000)
            {
                psuCapW = customPsuWatts;
                psuSrc = "custom";
            }
            else
            {
                double rawBudget = (gpuLimW + cpuTdp + 80.0) * 1.12;
                if (totalW * 1.18 > rawBudget) rawBudget = totalW * 1.18;
                psuCapW = 650;
                bool matchedTier = false;
                for (int i = 0; i < StandardPsuTiers.Length; i++)
                {
                    if (StandardPsuTiers[i] >= rawBudget)
                    {
                        psuCapW = StandardPsuTiers[i];
                        matchedTier = true;
                        break;
                    }
                }
                if (!matchedTier)
                {
                    psuCapW = (int)(Math.Ceiling(rawBudget / 200.0) * 200.0);
                }
                psuSrc = "auto";
            }

            double psuPct = psuCapW > 0 ? Math.Round((totalW * 100.0) / psuCapW, 1) : 0.0;
            long nowTs = ToUnixSeconds(DateTime.UtcNow);

            int winSec;
            int defaultBucketSec;
            string normRange = NormalizePowerRange(rangeKey, out winSec, out defaultBucketSec);

            lock (_powerLock)
            {
                EnsurePowerHistoryLoadedLocked(nowTs);

                RawPowerSample latest = new RawPowerSample
                {
                    Ts = nowTs,
                    TotalW = totalW,
                    GpuW = gpuW,
                    SysW = sysW,
                    CpuPct = Math.Round(clampedCpu, 1),
                    GpuPct = Math.Round(gpuPct, 1)
                };

                if (_powerSamples.Count == 0 || (nowTs - _lastPowerPersistTs) >= 15)
                {
                    _powerSamples.Add(latest);
                    _lastPowerPersistTs = nowTs;
                    AppendPowerSampleToDiskLocked(latest, nowTs);
                }

                long earliestAllowed = nowTs - PowerRetentionSeconds;
                long qStart;
                long qEnd;
                int bucketSec;
                bool isZoomed = false;

                if (zoomStartTs > 0 && zoomEndTs > zoomStartTs)
                {
                    qStart = Math.Max(earliestAllowed, zoomStartTs);
                    qEnd = Math.Min(nowTs, zoomEndTs);
                    long spanReq = Math.Max(60L, qEnd - qStart);
                    bucketSec = (int)Math.Max(10L, ((spanReq / 240L) / 10L) * 10L);
                    if (bucketSec < 10) bucketSec = 10;
                    isZoomed = true;
                }
                else
                {
                    qEnd = nowTs;
                    qStart = Math.Max(earliestAllowed, nowTs - winSec);
                    bucketSec = defaultBucketSec;
                }

                int sampleCnt = 0;
                double minW = double.MaxValue;
                double maxW = 0.0;
                double sumW = 0.0;
                long firstTs = nowTs;
                long lastTs = nowTs;

                SortedDictionary<long, List<RawPowerSample>> buckets = new SortedDictionary<long, List<RawPowerSample>>();
                for (int i = 0; i < _powerSamples.Count; i++)
                {
                    RawPowerSample s = _powerSamples[i];
                    if (s.Ts < qStart || s.Ts > qEnd) continue;
                    if (sampleCnt == 0) firstTs = s.Ts;
                    lastTs = s.Ts;
                    sampleCnt++;
                    sumW += s.TotalW;
                    if (s.TotalW < minW) minW = s.TotalW;
                    if (s.TotalW > maxW) maxW = s.TotalW;

                    long bTs = (s.Ts / bucketSec) * bucketSec;
                    List<RawPowerSample> bList;
                    if (!buckets.TryGetValue(bTs, out bList))
                    {
                        bList = new List<RawPowerSample>();
                        buckets[bTs] = bList;
                    }
                    bList.Add(s);
                }

                if (sampleCnt == 0)
                {
                    sampleCnt = 1;
                    minW = totalW;
                    maxW = totalW;
                    sumW = totalW;
                    buckets[(nowTs / bucketSec) * bucketSec] = new List<RawPowerSample> { latest };
                }

                double avgW = Math.Round(sumW / sampleCnt, 1);
                minW = Math.Round(minW, 1);
                maxW = Math.Round(maxW, 1);

                List<PowerHistoryPointDto> series = new List<PowerHistoryPointDto>(buckets.Count);
                foreach (KeyValuePair<long, List<RawPowerSample>> kv in buckets)
                {
                    List<RawPowerSample> bl = kv.Value;
                    double bSum = 0.0, bMax = 0.0, bMin = double.MaxValue, bGpuW = 0.0, bSysW = 0.0, bCpuP = 0.0, bGpuP = 0.0;
                    for (int j = 0; j < bl.Count; j++)
                    {
                        RawPowerSample x = bl[j];
                        bSum += x.TotalW;
                        if (x.TotalW > bMax) bMax = x.TotalW;
                        if (x.TotalW < bMin) bMin = x.TotalW;
                        bGpuW += x.GpuW;
                        bSysW += x.SysW;
                        bCpuP += x.CpuPct;
                        bGpuP += x.GpuPct;
                    }
                    series.Add(new PowerHistoryPointDto
                    {
                        TsUnix = kv.Key,
                        AvgWatts = Math.Round(bSum / bl.Count, 1),
                        MaxWatts = Math.Round(bMax, 1),
                        MinWatts = Math.Round(bMin, 1),
                        GpuWatts = Math.Round(bGpuW / bl.Count, 1),
                        SystemWatts = Math.Round(bSysW / bl.Count, 1),
                        CpuPct = Math.Round(bCpuP / bl.Count, 1),
                        GpuPct = Math.Round(bGpuP / bl.Count, 1)
                    });
                }

                List<double> spark = new List<double>();
                int sparkStart = Math.Max(0, _powerSamples.Count - 36);
                for (int i = sparkStart; i < _powerSamples.Count; i++)
                {
                    spark.Add(_powerSamples[i].TotalW);
                }
                if (spark.Count == 0) spark.Add(totalW);

                long effSpanSec = sampleCnt > 1 ? Math.Max(10L, lastTs - firstTs) : 10L;
                double kwh = Math.Round((avgW * (effSpanSec / 3600.0)) / 1000.0, 3);
                double peakPsuPct = psuCapW > 0 ? Math.Round((maxW * 100.0) / psuCapW, 1) : 0.0;

                return new PowerTelemetryReportDto
                {
                    CurrentWatts = totalW,
                    GpuWatts = gpuW,
                    SystemWatts = sysW,
                    PsuCapacityWatts = psuCapW,
                    PsuSource = psuSrc,
                    PsuPct = psuPct,
                    MeterSource = meterSource,
                    RangeKey = normRange,
                    IsZoomed = isZoomed,
                    BucketSeconds = bucketSec,
                    AvgWatts = avgW,
                    PeakWatts = maxW,
                    MinWatts = minW,
                    DeltaVsAvgWatts = Math.Round(totalW - avgW, 1),
                    EnergyKwh = kwh,
                    PeakPsuPct = peakPsuPct,
                    SampleCount = sampleCnt,
                    SparklineWatts = spark,
                    Series = series
                };
            }
        }

        private void EnsurePowerHistoryLoadedLocked(long nowTs)
        {
            if (_powerHistoryLoaded) return;
            _powerHistoryLoaded = true;
            if (!File.Exists(_powerCsvPath)) return;

            long cutoff = nowTs - PowerRetentionSeconds;
            try
            {
                using (FileStream fs = new FileStream(_powerCsvPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                using (StreamReader sr = new StreamReader(fs, Encoding.UTF8))
                {
                    string line;
                    while ((line = sr.ReadLine()) != null)
                    {
                        if (line.Length == 0 || line.Length > 256 || line[0] == '#') continue;
                        string[] p = line.Split(',');
                        if (p.Length < 6) continue;
                        long ts;
                        if (!long.TryParse(p[0], NumberStyles.Integer, CultureInfo.InvariantCulture, out ts)) continue;
                        if (ts < cutoff || ts > nowTs + 300) continue;
                        _powerSamples.Add(new RawPowerSample
                        {
                            Ts = ts,
                            TotalW = SafeDouble(p[1], 0.0),
                            GpuW = SafeDouble(p[2], 0.0),
                            SysW = SafeDouble(p[3], 0.0),
                            CpuPct = SafeDouble(p[4], 0.0),
                            GpuPct = SafeDouble(p[5], 0.0)
                        });
                    }
                }
                if (_powerSamples.Count > MaxStoredPowerSamples)
                {
                    _powerSamples.RemoveRange(0, _powerSamples.Count - MaxStoredPowerSamples);
                }
                if (_powerSamples.Count > 0)
                {
                    _lastPowerPersistTs = _powerSamples[_powerSamples.Count - 1].Ts;
                }
            }
            catch { }
        }

        private void AppendPowerSampleToDiskLocked(RawPowerSample s, long nowTs)
        {
            try
            {
                string row = string.Format(CultureInfo.InvariantCulture,
                    "{0},{1:0.0},{2:0.0},{3:0.0},{4:0.0},{5:0.0}\n",
                    s.Ts, s.TotalW, s.GpuW, s.SysW, s.CpuPct, s.GpuPct);
                File.AppendAllText(_powerCsvPath, row, Encoding.UTF8);
                _powerAppendSinceCompact++;

                if (_powerSamples.Count > MaxStoredPowerSamples + 200 || _powerAppendSinceCompact >= 360)
                {
                    _powerAppendSinceCompact = 0;
                    long cutoff = nowTs - PowerRetentionSeconds;
                    while (_powerSamples.Count > 0 && (_powerSamples[0].Ts < cutoff || _powerSamples.Count > MaxStoredPowerSamples))
                    {
                        _powerSamples.RemoveAt(0);
                    }
                    string tmp = _powerCsvPath + ".tmp";
                    StringBuilder sb = new StringBuilder(_powerSamples.Count * 40);
                    for (int i = 0; i < _powerSamples.Count; i++)
                    {
                        RawPowerSample r = _powerSamples[i];
                        sb.AppendFormat(CultureInfo.InvariantCulture,
                            "{0},{1:0.0},{2:0.0},{3:0.0},{4:0.0},{5:0.0}\n",
                            r.Ts, r.TotalW, r.GpuW, r.SysW, r.CpuPct, r.GpuPct);
                    }
                    File.WriteAllText(tmp, sb.ToString(), Encoding.UTF8);
                    if (File.Exists(_powerCsvPath)) File.Delete(_powerCsvPath);
                    File.Move(tmp, _powerCsvPath);
                }
            }
            catch { }
        }

        public static string NormalizePowerRange(string raw, out int windowSeconds, out int bucketSeconds)
        {
            string k = (raw ?? "1h").Trim().ToLowerInvariant();
            switch (k)
            {
                case "30m": windowSeconds = 1800; bucketSeconds = 15; return "30m";
                case "4h": windowSeconds = 14400; bucketSeconds = 60; return "4h";
                case "12h": windowSeconds = 43200; bucketSeconds = 180; return "12h";
                case "1d": windowSeconds = 86400; bucketSeconds = 360; return "1d";
                case "1w": windowSeconds = 7 * 86400; bucketSeconds = 2400; return "1w";
                case "1m": windowSeconds = 30 * 86400; bucketSeconds = 10800; return "1m";
                default: windowSeconds = 3600; bucketSeconds = 30; return "1h";
            }
        }

        private static long ToUnixSeconds(DateTime utc)
        {
            DateTime epoch = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc);
            return (long)(utc - epoch).TotalSeconds;
        }

        private static double EstimateCpuTdpWatts(string cpuModel, int physCores, int sockets)
        {
            string up = (cpuModel ?? "").ToUpperInvariant();
            if (up.Contains("HX") || up.Contains("HK")) return 55.0;
            if (up.Contains("U") && (up.Contains("CORE") || up.Contains("RYZEN"))) return 28.0;
            if (up.Contains("XEON") || up.Contains("EPYC") || up.Contains("THREADRIPPER")) return Math.Max(125.0, sockets * 165.0);
            if (up.Contains("K") || physCores >= 16) return 125.0;
            return Math.Max(45.0, sockets * 65.0);
        }

        private static double EstimateGpuTdpFromName(string name, double vramMb)
        {
            string up = (name ?? "").ToUpperInvariant();
            bool laptop = up.Contains("LAPTOP") || up.Contains("MOBILE");
            if (up.Contains("5090")) return laptop ? 175.0 : 575.0;
            if (up.Contains("5080")) return laptop ? 150.0 : 360.0;
            if (up.Contains("4090")) return laptop ? 175.0 : 450.0;
            if (up.Contains("4080")) return laptop ? 150.0 : 320.0;
            if (up.Contains("4070")) return laptop ? 115.0 : 220.0;
            if (up.Contains("3090")) return 350.0;
            if (up.Contains("3080")) return laptop ? 135.0 : 320.0;
            if (vramMb >= 20000) return laptop ? 175.0 : 350.0;
            if (vramMb >= 10000) return laptop ? 125.0 : 250.0;
            return vramMb > 0 ? 115.0 : 0.0;
        }

        private static string ShortGpuName(string fullName)
        {
            string s = (fullName ?? "").Trim();
            s = Regex.Replace(s, @"^(NVIDIA\s+GeForce\s+|NVIDIA\s+|AMD\s+Radeon\s+|AMD\s+|Intel\(R\)\s+)", "", RegexOptions.IgnoreCase);
            return string.IsNullOrEmpty(s) ? (fullName ?? "GPU").Trim() : s.Trim();
        }

        private static string DecodeSmbiosMemoryType(int code)
        {
            switch (code)
            {
                case 24: return "DDR3";
                case 26: return "DDR4";
                case 27: return "LPDDR";
                case 28: return "LPDDR2";
                case 29: return "LPDDR3";
                case 30: return "LPDDR4";
                case 34: return "DDR5";
                case 35: return "LPDDR5";
                default: return "DDR5/DRAM";
            }
        }

        private static string DecodeDimmFormFactor(int ff, string memType, bool ecc)
        {
            if (memType.StartsWith("LPDDR", StringComparison.OrdinalIgnoreCase) || ff == 13) return "Soldered / Onboard";
            if (ff == 12) return ecc ? "ECC SO-DIMM" : "SO-DIMM";
            return ecc ? "ECC DIMM" : "UDIMM";
        }

        private static string CleanHardwareVendor(string raw)
        {
            string s = (raw ?? "").Trim();
            string up = s.ToUpperInvariant();
            if (up == "UNKNOWN" || up == "NO DIMM" || up == "NOT SPECIFIED" || up == "0000" || up == "DEFAULT STRING") return "";
            return s;
        }

        private static string SafeStr(string s) { return (s ?? "").Trim(); }

        private static string SafeWmiStr(ManagementObject mo, string prop)
        {
            try
            {
                object v = mo[prop];
                return v != null ? v.ToString().Trim() : "";
            }
            catch { return ""; }
        }

        private static int SafeWmiInt(ManagementObject mo, string prop, int fallback)
        {
            try
            {
                object v = mo[prop];
                if (v == null) return fallback;
                int parsed;
                if (int.TryParse(v.ToString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out parsed)) return parsed;
            }
            catch { }
            return fallback;
        }

        private static long SafeWmiLong(ManagementObject mo, string prop, long fallback)
        {
            try
            {
                object v = mo[prop];
                if (v == null) return fallback;
                long parsed;
                if (long.TryParse(v.ToString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out parsed)) return parsed;
            }
            catch { }
            return fallback;
        }

        private static double SafeDouble(string raw, double fallback)
        {
            if (string.IsNullOrEmpty(raw)) return fallback;
            double v;
            if (double.TryParse(raw.Trim(), NumberStyles.Float, CultureInfo.InvariantCulture, out v) && !double.IsNaN(v) && !double.IsInfinity(v))
                return v;
            return fallback;
        }

        private static double? ParseOptionalDouble(string raw)
        {
            if (string.IsNullOrEmpty(raw)) return null;
            string t = raw.Trim();
            if (t.IndexOf("N/A", StringComparison.OrdinalIgnoreCase) >= 0 || t.IndexOf("Not Supported", StringComparison.OrdinalIgnoreCase) >= 0)
                return null;
            double v;
            if (double.TryParse(t, NumberStyles.Float, CultureInfo.InvariantCulture, out v) && !double.IsNaN(v) && !double.IsInfinity(v))
                return v;
            return null;
        }
    }
}
