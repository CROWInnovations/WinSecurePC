using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Management;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace WinSecurePC.Core
{
    public sealed class PersistedSystemBaselineEnvelope
    {
        public int SchemaVersion { get; set; }
        public SystemBaselineSummary Summary { get; set; }
        public List<BaselineArtifactRecord> Artifacts { get; set; }

        public PersistedSystemBaselineEnvelope()
        {
            SchemaVersion = 1;
            Summary = new SystemBaselineSummary();
            Artifacts = new List<BaselineArtifactRecord>();
        }
    }

    /// <summary>
    /// v5.0.0 System, Fileless Persistence &amp; Bootsector/UEFI Integrity Baseline Engine.
    /// Seals baseline hashes (SHA-384 + SHA-256), timestamps, signers, startup processes/services,
    /// Registry/WMI/PowerShell persistence surfaces, and raw PhysicalDrive0 MBR/GPT/VBR + UEFI boot-chain
    /// digests inside CNSA 2.0 PqcVaultEngine (ML-DSA-87 + AES-256-GCM).
    /// </summary>
    public sealed class SystemBootBaselineEngine : IDisposable
    {
        private const string BaselineArtifactName = "threat-system-boot-baseline";
        private const uint GENERIC_READ = 0x80000000;
        private const uint FILE_SHARE_READ = 0x00000001;
        private const uint FILE_SHARE_WRITE = 0x00000002;
        private const uint OPEN_EXISTING = 3;
        private const string TrustedInstallerSid = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

        [StructLayout(LayoutKind.Sequential)]
        private struct MEMORYSTATUSEX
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
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GlobalMemoryStatusEx(ref MEMORYSTATUSEX lpBuffer);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle CreateFileW(
            string lpFileName,
            uint dwDesiredAccess,
            uint dwShareMode,
            IntPtr lpSecurityAttributes,
            uint dwCreationDisposition,
            uint dwFlagsAndAttributes,
            IntPtr hTemplateFile);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool ReadFile(
            SafeFileHandle hFile,
            byte[] lpBuffer,
            uint nNumberOfBytesToRead,
            out uint lpNumberOfBytesRead,
            IntPtr lpOverlapped);

        private static readonly string[] CriticalSystemRelativePaths = new string[]
        {
            @"System32\ntoskrnl.exe",
            @"System32\hal.dll",
            @"System32\ci.dll",
            @"System32\lsass.exe",
            @"System32\services.exe",
            @"System32\wininit.exe",
            @"System32\winlogon.exe",
            @"System32\smss.exe",
            @"System32\csrss.exe",
            @"System32\svchost.exe",
            @"System32\sihost.exe",
            @"System32\taskhostw.exe",
            @"System32\dllhost.exe",
            @"System32\spoolsv.exe",
            @"System32\conhost.exe",
            @"System32\cmd.exe",
            @"System32\rundll32.exe",
            @"System32\regsvr32.exe",
            @"System32\mshta.exe",
            @"System32\certutil.exe",
            @"System32\bcdedit.exe",
            @"System32\vssadmin.exe",
            @"System32\wbadmin.exe",
            @"System32\schtasks.exe",
            @"System32\sc.exe",
            @"System32\net.exe",
            @"System32\net1.exe",
            @"System32\netsh.exe",
            @"System32\whoami.exe",
            @"System32\ntdll.dll",
            @"System32\kernel32.dll",
            @"System32\kernelbase.dll",
            @"System32\advapi32.dll",
            @"System32\sechost.dll",
            @"System32\ws2_32.dll",
            @"System32\dnsapi.dll",
            @"System32\crypt32.dll",
            @"System32\bcrypt.dll",
            @"System32\ncrypt.dll",
            @"System32\wintrust.dll",
            @"System32\amsi.dll",
            @"System32\kerberos.dll",
            @"System32\msv1_0.dll",
            @"System32\wdigest.dll",
            @"System32\WindowsPowerShell\v1.0\powershell.exe",
            @"System32\WindowsPowerShell\v1.0\System.Management.Automation.dll",
            @"System32\drivers\tcpip.sys",
            @"System32\drivers\ntfs.sys",
            @"System32\drivers\ksecdd.sys",
            @"System32\drivers\fwpkclnt.sys",
            @"System32\drivers\ndis.sys",
            @"System32\drivers\acpi.sys",
            @"System32\drivers\disk.sys",
            @"System32\drivers\partmgr.sys",
            @"System32\drivers\volmgr.sys",
            @"System32\drivers\mountmgr.sys",
            @"System32\drivers\fltmgr.sys",
            @"System32\winload.efi",
            @"System32\winload.exe",
            @"Boot\EFI\bootmgfw.efi",
            @"Boot\EFI\bootmgr.efi",
            @"explorer.exe",
            @"SysWOW64\ntdll.dll",
            @"SysWOW64\kernel32.dll",
            @"SysWOW64\cmd.exe",
            @"SysWOW64\rundll32.exe",
            @"SysWOW64\WindowsPowerShell\v1.0\powershell.exe"
        };

        private readonly object _sync = new object();
        private readonly PqcVaultEngine _vault;
        private readonly HardwareResourceTelemetryEngine _hwTelemetry;
        private readonly EventLogStore _logStore;
        private readonly JavaScriptSerializer _json;
        private readonly Action<BaselineArtifactRecord> _onTamperDetected;

        private SystemBaselineSummary _summary = new SystemBaselineSummary();
        private readonly Dictionary<string, BaselineArtifactRecord> _artifactsByKey =
            new Dictionary<string, BaselineArtifactRecord>(StringComparer.OrdinalIgnoreCase);

        private Timer _periodicTimer;
        private int _sweeping;
        private volatile bool _disposed;
        private bool _enabled = true;
        private bool _autoAcceptVerifiedMsUpdates = true;

        public SystemBootBaselineEngine(
            PqcVaultEngine vault,
            HardwareResourceTelemetryEngine hwTelemetry,
            EventLogStore logStore,
            Action<BaselineArtifactRecord> onTamperDetected)
        {
            _vault = vault;
            _hwTelemetry = hwTelemetry;
            _logStore = logStore;
            _onTamperDetected = onTamperDetected;
            _json = new JavaScriptSerializer { MaxJsonLength = 16 * 1024 * 1024 };

            LoadSealedBaselineIfPresent();
        }

        public void ApplySettings(ThreatVaultSettingsConfig cfg)
        {
            if (cfg == null) return;
            _enabled = cfg.EnableSystemAndBootBaseline;
            _autoAcceptVerifiedMsUpdates = cfg.AutoAcceptVerifiedMicrosoftUpdates;
        }

        public void Start()
        {
            if (_disposed) return;
            if (_periodicTimer == null)
            {
                // First background baseline sweep 2.5s after launch, then lightweight incremental verification every 10 minutes
                _periodicTimer = new Timer(delegate { RunBaselineOrVerificationSweep(false); }, null, 2500, 10 * 60 * 1000);
            }
        }

        public void ForceRebuildBaselineNow()
        {
            BinaryTrustVerifier.ClearVerdictCache();
            RunBaselineOrVerificationSweep(true);
        }

        public void GetSnapshot(out SystemBaselineSummary summaryOut, out List<BaselineArtifactRecord> recordsOut)
        {
            lock (_sync)
            {
                summaryOut = CloneSummary(_summary);
                recordsOut = new List<BaselineArtifactRecord>(_artifactsByKey.Count);
                foreach (KeyValuePair<string, BaselineArtifactRecord> kv in _artifactsByKey)
                {
                    recordsOut.Add(kv.Value);
                }
            }
            recordsOut.Sort(delegate(BaselineArtifactRecord a, BaselineArtifactRecord b)
            {
                int sa = RankStatus(a.Status);
                int sb = RankStatus(b.Status);
                if (sa != sb) return sa.CompareTo(sb);
                int c = string.Compare(a.Category, b.Category, StringComparison.OrdinalIgnoreCase);
                if (c != 0) return c;
                return string.Compare(a.Name, b.Name, StringComparison.OrdinalIgnoreCase);
            });
        }

        private static int RankStatus(string st)
        {
            if (string.Equals(st, "DRIFT_TAMPER", StringComparison.OrdinalIgnoreCase)) return 0;
            if (string.Equals(st, "OS_UPDATED", StringComparison.OrdinalIgnoreCase)) return 1;
            if (string.Equals(st, "VERIFIED", StringComparison.OrdinalIgnoreCase)) return 2;
            return 3;
        }

        private void LoadSealedBaselineIfPresent()
        {
            if (_vault == null) return;
            try
            {
                string raw;
                if (_vault.TryUnsealArtifact(BaselineArtifactName, out raw) && !string.IsNullOrEmpty(raw))
                {
                    PersistedSystemBaselineEnvelope env = _json.Deserialize<PersistedSystemBaselineEnvelope>(raw);
                    if (env != null && env.Summary != null && env.Artifacts != null)
                    {
                        lock (_sync)
                        {
                            _summary = env.Summary;
                            if (_summary.BootChain == null) _summary.BootChain = new BootChainIntegritySummary();
                            _artifactsByKey.Clear();
                            int driftCnt = 0;
                            for (int i = 0; i < env.Artifacts.Count; i++)
                            {
                                BaselineArtifactRecord r = env.Artifacts[i];
                                if (r == null || string.IsNullOrEmpty(r.PathOrLocation)) continue;

                                // v5.0.1 Upgrade Self-Heal: re-verify any initial-baseline StartupProcess that was falsely flagged
                                // under v5.0.0's 0x00010000 root constant on genuine Microsoft Root CA 2011 apps (WSL/WebView2/Terminal)
                                if (r.Status == "DRIFT_TAMPER" &&
                                    r.ChangeNote == "PQC Baseline Sealed" &&
                                    File.Exists(r.PathOrLocation))
                                {
                                    BinaryTrustVerdict v = BinaryTrustVerifier.VerifyFile(r.PathOrLocation, false);
                                    if (v != null && v.IsTrustedSignature && !v.IsSignatureForgedOrTampered)
                                    {
                                        r.Status = "VERIFIED";
                                        r.SignerSummary = (!string.IsNullOrEmpty(v.TrustBadge) ? v.TrustBadge : "SIGNED") +
                                            (!string.IsNullOrEmpty(v.SignerSubject) ? (" · " + ExtractCommonName(v.SignerSubject)) : "");
                                    }
                                }
                                if (r.Status == "DRIFT_TAMPER") driftCnt++;
                                _artifactsByKey[BuildKey(r.Category, r.PathOrLocation)] = r;
                            }
                            _summary.TamperDriftAlertsCount = driftCnt;
                        }
                    }
                }
            }
            catch { }
        }

        private void PersistSealedBaseline()
        {
            if (_vault == null) return;
            try
            {
                PersistedSystemBaselineEnvelope env = new PersistedSystemBaselineEnvelope();
                lock (_sync)
                {
                    env.Summary = CloneSummary(_summary);
                    foreach (KeyValuePair<string, BaselineArtifactRecord> kv in _artifactsByKey)
                    {
                        env.Artifacts.Add(kv.Value);
                    }
                }
                string json = _json.Serialize(env);
                _vault.SealArtifactAndRecordCheckpoint(BaselineArtifactName, json, "threat-baseline:seal", false);
            }
            catch { }
        }

        public void RunBaselineOrVerificationSweep(bool forceResetBaseline)
        {
            if (_disposed || !_enabled) return;
            if (Interlocked.Exchange(ref _sweeping, 1) == 1) return;

            ThreadPriority oldPrio = Thread.CurrentThread.Priority;
            try
            {
                try { Thread.CurrentThread.Priority = ThreadPriority.BelowNormal; } catch { }

                string nowIso = DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture);
                bool isInitialEstablishment;
                lock (_sync)
                {
                    isInitialEstablishment = forceResetBaseline || _artifactsByKey.Count == 0 || string.IsNullOrEmpty(_summary.BaselineCreatedUtcIso);
                    if (forceResetBaseline)
                    {
                        _artifactsByKey.Clear();
                        _summary = new SystemBaselineSummary();
                    }
                }

                // 1. Capture CPU / RAM & Startup Process / Service counts
                double cpuPct = 0.0;
                double memUsedMb = 0.0;
                double memTotalMb = 0.0;
                CaptureCpuAndMemoryMetrics(out cpuPct, out memUsedMb, out memTotalMb);

                int procCount = 0;
                int svcRunningCount = 0;
                List<BaselineArtifactRecord> freshItems = new List<BaselineArtifactRecord>(256);

                // 2. Core System Binaries, Drivers & Bootloaders
                string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
                if (string.IsNullOrEmpty(winDir)) winDir = @"C:\Windows";

                HashSet<string> targetFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                for (int i = 0; i < CriticalSystemRelativePaths.Length; i++)
                {
                    string candidate = Path.Combine(winDir, CriticalSystemRelativePaths[i]);
                    if (File.Exists(candidate)) targetFiles.Add(candidate);
                }

                // Include currently running processes located inside C:\Windows (catches active OS services/hosts)
                try
                {
                    Process[] procs = Process.GetProcesses();
                    procCount = procs.Length;
                    for (int i = 0; i < procs.Length; i++)
                    {
                        Process p = procs[i];
                        try
                        {
                            string exePath = TryGetProcessPathSafe(p);
                            if (!string.IsNullOrEmpty(exePath) && File.Exists(exePath))
                            {
                                if (BinaryTrustVerifier.IsWindowsSystemDirectoryPath(exePath) && targetFiles.Count < 160)
                                {
                                    targetFiles.Add(exePath);
                                }
                                else if (isInitialEstablishment && !BinaryTrustVerifier.IsWindowsSystemDirectoryPath(exePath))
                                {
                                    freshItems.Add(BuildFileRecord("StartupProcess", exePath, nowIso));
                                }
                            }
                        }
                        catch { }
                        finally
                        {
                            try { p.Dispose(); } catch { }
                        }
                    }
                }
                catch { }

                int hashedSystemFiles = 0;
                foreach (string sysFile in targetFiles)
                {
                    string cat = sysFile.IndexOf(@"\drivers\", StringComparison.OrdinalIgnoreCase) >= 0
                        ? "Driver"
                        : (sysFile.EndsWith(".efi", StringComparison.OrdinalIgnoreCase) ? "BootLoader" : "SystemBinary");
                    BaselineArtifactRecord rec = BuildFileRecord(cat, sysFile, nowIso);
                    if (rec != null)
                    {
                        freshItems.Add(rec);
                        hashedSystemFiles++;
                    }
                }

                // 3. Running Windows Services
                try
                {
                    ServiceController[] svcs = ServiceController.GetServices();
                    for (int i = 0; i < svcs.Length; i++)
                    {
                        if (svcs[i].Status == ServiceControllerStatus.Running)
                        {
                            svcRunningCount++;
                        }
                        svcs[i].Dispose();
                    }
                }
                catch { }

                // 4. Fileless & Persistence Baseline (Registry Run/IFEO/Winlogon/AppInit, WMI Subscriptions, PowerShell Profiles)
                List<BaselineArtifactRecord> persistenceRecords = CollectPersistenceBaseline(nowIso);
                for (int i = 0; i < persistenceRecords.Count; i++)
                {
                    freshItems.Add(persistenceRecords[i]);
                }

                // 5. Bootsector (MBR / GPT / Partition VBR) & UEFI / Secure Boot / BCD Integrity
                BootChainIntegritySummary freshBoot = InspectBootsectorAndUefiChain(nowIso, freshItems);

                // 6. Reconcile against existing PQC-sealed baseline (OS Update verification vs Drift/Tamper)
                List<BaselineArtifactRecord> newlyTampered = new List<BaselineArtifactRecord>();
                lock (_sync)
                {
                    if (isInitialEstablishment)
                    {
                        _summary.BaselineCreatedUtcIso = nowIso;
                        _summary.BaselineIdleCpuPct = Math.Round(cpuPct, 1);
                        _summary.BaselineMemoryUsedMb = Math.Round(memUsedMb, 0);
                        _summary.BaselineMemoryTotalMb = Math.Round(memTotalMb, 0);
                        _summary.StartupProcessesCount = procCount;
                        _summary.RunningServicesCount = svcRunningCount;
                    }

                    _summary.LastSweepUtcIso = nowIso;
                    _summary.HashedSystemFilesCount = hashedSystemFiles;
                    _summary.PersistenceEntriesCount = persistenceRecords.Count;
                    if (_vault != null)
                    {
                        PqcVaultStatusInfo vst = _vault.GetStatus();
                        _summary.PqcSignatureBadge = vst != null && vst.Cnsa20Compliant
                            ? ("CNSA 2.0 " + vst.PrimarySignatureAlgorithm + " Sealed")
                            : "DPAPI + AES-256-GCM + SHA-512 Sealed";
                    }

                    for (int i = 0; i < freshItems.Count; i++)
                    {
                        BaselineArtifactRecord cur = freshItems[i];
                        if (cur == null) continue;
                        string key = BuildKey(cur.Category, cur.PathOrLocation);
                        BaselineArtifactRecord prev;
                        if (isInitialEstablishment || !_artifactsByKey.TryGetValue(key, out prev) || prev == null)
                        {
                            if (!isInitialEstablishment && IsHighRiskNewPersistence(cur))
                            {
                                cur.Status = "DRIFT_TAMPER";
                                cur.ChangeNote = "New unexpected persistence entry appeared after baseline!";
                                newlyTampered.Add(cur);
                            }
                            _artifactsByKey[key] = cur;
                            continue;
                        }

                        // Compare cryptographic SHA-384 digest
                        if (!string.IsNullOrEmpty(prev.Sha384Hex) &&
                            !string.IsNullOrEmpty(cur.Sha384Hex) &&
                            !string.Equals(prev.Sha384Hex, "UNVERIFIED", StringComparison.OrdinalIgnoreCase) &&
                            !string.Equals(cur.Sha384Hex, "UNVERIFIED", StringComparison.OrdinalIgnoreCase) &&
                            !string.Equals(prev.Sha384Hex, cur.Sha384Hex, StringComparison.OrdinalIgnoreCase))
                        {
                            if (IsSystemFileCategory(cur.Category) && _autoAcceptVerifiedMsUpdates && IsVerifiedOfficialOsUpdate(cur))
                            {
                                cur.Status = "OS_UPDATED";
                                cur.ChangeNote = string.Format("Verified Microsoft OS update ({0} -> {1})",
                                    prev.Sha384Hex.Substring(0, 10), cur.Sha384Hex.Substring(0, 10));
                                _artifactsByKey[key] = cur;
                                _summary.VerifiedOsUpdatesCount++;
                            }
                            else
                            {
                                cur.Status = "DRIFT_TAMPER";
                                cur.ChangeNote = string.Format("TAMPER ALERT: SHA-384 changed from baseline {0}… without verified TrustedInstaller signature!",
                                    prev.Sha384Hex.Substring(0, 12));
                                _artifactsByKey[key] = cur;
                                newlyTampered.Add(cur);
                            }
                        }
                        else
                        {
                            prev.LastCheckedUtcIso = nowIso;
                            if (prev.Status == "DRIFT_TAMPER")
                            {
                                // Keep active tamper alert visible until operator rebuilds baseline
                            }
                        }
                    }

                    // Boot-chain drift check
                    if (!isInitialEstablishment && _summary.BootChain != null)
                    {
                        CheckBootHashDrift(_summary.BootChain.PhysicalDrive0MbrSha384, freshBoot.PhysicalDrive0MbrSha384, "PhysicalDrive0 MBR Sector 0", nowIso, newlyTampered, ref freshBoot);
                        CheckBootHashDrift(_summary.BootChain.GptHeaderSha384, freshBoot.GptHeaderSha384, "PhysicalDrive0 GPT Partition Header", nowIso, newlyTampered, ref freshBoot);
                        CheckBootHashDrift(_summary.BootChain.PartitionVbrSha384, freshBoot.PartitionVbrSha384, "System Volume C: Boot Record (VBR)", nowIso, newlyTampered, ref freshBoot);
                        if (freshBoot.BcdTestSigningEnabled && !_summary.BootChain.BcdTestSigningEnabled)
                        {
                            freshBoot.OverallVerdict = "TAMPER_ALERT";
                            freshBoot.DetailSummary = "BCD testsigning was enabled after baseline!";
                        }
                        if (freshBoot.BcdIntegrityChecksDisabled && !_summary.BootChain.BcdIntegrityChecksDisabled)
                        {
                            freshBoot.OverallVerdict = "TAMPER_ALERT";
                            freshBoot.DetailSummary = "BCD nointegritychecks was enabled after baseline!";
                        }
                    }
                    _summary.BootChain = freshBoot;

                    int driftTotal = 0;
                    foreach (KeyValuePair<string, BaselineArtifactRecord> kv in _artifactsByKey)
                    {
                        if (string.Equals(kv.Value.Status, "DRIFT_TAMPER", StringComparison.OrdinalIgnoreCase))
                        {
                            driftTotal++;
                        }
                    }
                    _summary.TamperDriftAlertsCount = driftTotal;
                }

                PersistSealedBaseline();

                if (_onTamperDetected != null)
                {
                    for (int i = 0; i < newlyTampered.Count; i++)
                    {
                        try { _onTamperDetected(newlyTampered[i]); } catch { }
                    }
                }
            }
            catch (Exception ex)
            {
                if (_logStore != null)
                {
                    _logStore.AppendAppError("SystemBaseline", "Baseline sweep error: " + ex.Message);
                }
            }
            finally
            {
                try { Thread.CurrentThread.Priority = oldPrio; } catch { }
                Interlocked.Exchange(ref _sweeping, 0);
            }
        }

        private static void CheckBootHashDrift(
            string oldHash,
            string newHash,
            string sectorLabel,
            string nowIso,
            List<BaselineArtifactRecord> newlyTampered,
            ref BootChainIntegritySummary boot)
        {
            if (string.IsNullOrEmpty(oldHash) || string.IsNullOrEmpty(newHash)) return;
            if (oldHash.StartsWith("UNVERIFIED", StringComparison.OrdinalIgnoreCase) ||
                newHash.StartsWith("UNVERIFIED", StringComparison.OrdinalIgnoreCase)) return;

            if (!string.Equals(oldHash, newHash, StringComparison.OrdinalIgnoreCase))
            {
                boot.OverallVerdict = "TAMPER_ALERT";
                boot.DetailSummary = "BOOTSECTOR DRIFT: " + sectorLabel + " digest changed from baseline!";
                newlyTampered.Add(new BaselineArtifactRecord
                {
                    Category = "BootSector",
                    Name = sectorLabel,
                    PathOrLocation = @"\\.\PhysicalDrive0 (" + sectorLabel + ")",
                    Sha384Hex = newHash,
                    Sha256Hex = "",
                    Status = "DRIFT_TAMPER",
                    LastCheckedUtcIso = nowIso,
                    LastModifiedUtcIso = nowIso,
                    ChangeNote = "Bootsector SHA-384 changed from baseline " + oldHash.Substring(0, Math.Min(14, oldHash.Length)) + "…"
                });
            }
        }

        private static bool IsSystemFileCategory(string cat)
        {
            return string.Equals(cat, "SystemBinary", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(cat, "Driver", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(cat, "BootLoader", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(cat, "EfiSystemPartition", StringComparison.OrdinalIgnoreCase);
        }

        private static bool IsHighRiskNewPersistence(BaselineArtifactRecord rec)
        {
            if (rec == null) return false;
            return string.Equals(rec.Category, "WmiSubscription", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(rec.Category, "RegistryPersistence", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(rec.Category, "PowerShellProfile", StringComparison.OrdinalIgnoreCase);
        }

        private static bool IsVerifiedOfficialOsUpdate(BaselineArtifactRecord cur)
        {
            if (cur == null || string.IsNullOrEmpty(cur.PathOrLocation)) return false;

            // Special FAT32 EFI System Partition (\\?\GLOBALROOT\Device\HarddiskVolumeN\EFI\...) handling:
            // FAT32 has no NTFS Owner SID (File.GetAccessControl throws on FAT32), so verify genuine Microsoft Root
            // Authenticode signature AND confirm the updated .efi digest matches the NTFS TrustedInstaller staging copy!
            if (string.Equals(cur.Category, "EfiSystemPartition", StringComparison.OrdinalIgnoreCase) ||
                cur.PathOrLocation.StartsWith(@"\\?\GLOBALROOT\", StringComparison.OrdinalIgnoreCase))
            {
                string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows) ?? @"C:\Windows";
                string ntfsStageMgr = Path.Combine(winDir, @"Boot\EFI\bootmgfw.efi");
                if (!File.Exists(ntfsStageMgr)) return false;

                BinaryTrustVerdict stageVerdict = BinaryTrustVerifier.VerifyFile(ntfsStageMgr, false);
                if (stageVerdict == null || !stageVerdict.IsTrustedSignature || !stageVerdict.IsMicrosoftRootVerified || stageVerdict.IsSignatureForgedOrTampered)
                {
                    return false;
                }
                string stage384, stage256;
                ComputeStreamingHashes(ntfsStageMgr, out stage384, out stage256);
                return !string.IsNullOrEmpty(stage384) &&
                       string.Equals(stage384, cur.Sha384Hex, StringComparison.OrdinalIgnoreCase);
            }

            if (!File.Exists(cur.PathOrLocation)) return false;
            try
            {
                BinaryTrustVerdict v = BinaryTrustVerifier.VerifyFile(cur.PathOrLocation, false);
                if (v == null || !v.IsTrustedSignature || !v.IsMicrosoftRootVerified || v.IsSignatureForgedOrTampered)
                {
                    return false;
                }

                // Require NTFS file owner to be TrustedInstaller or SYSTEM (never a standard interactive user)
                FileSecurity fs = File.GetAccessControl(cur.PathOrLocation, AccessControlSections.Owner);
                IdentityReference ownerSid = fs.GetOwner(typeof(SecurityIdentifier));
                string sidVal = ownerSid != null ? ownerSid.Value : "";
                return string.Equals(sidVal, TrustedInstallerSid, StringComparison.OrdinalIgnoreCase) ||
                       string.Equals(sidVal, "S-1-5-18", StringComparison.OrdinalIgnoreCase) ||
                       string.Equals(sidVal, "S-1-5-32-544", StringComparison.OrdinalIgnoreCase);
            }
            catch
            {
                return false;
            }
        }

        private static BaselineArtifactRecord BuildFileRecord(string category, string fullPath, string nowIso)
        {
            try
            {
                FileInfo fi = new FileInfo(fullPath);
                if (!fi.Exists) return null;

                string sha384;
                string sha256;
                ComputeStreamingHashes(fullPath, out sha384, out sha256);

                string ownerDisplay = "—";
                try
                {
                    FileSecurity fs = File.GetAccessControl(fullPath, AccessControlSections.Owner);
                    IdentityReference nt = fs.GetOwner(typeof(NTAccount));
                    if (nt != null) ownerDisplay = nt.Value;
                }
                catch { }

                string signer = "—";
                string status = "VERIFIED";
                try
                {
                    BinaryTrustVerdict v = BinaryTrustVerifier.VerifyFile(fullPath, false);
                    if (v != null)
                    {
                        signer = !string.IsNullOrEmpty(v.TrustBadge) ? v.TrustBadge : "UNSIGNED";
                        if (!string.IsNullOrEmpty(v.SignerSubject))
                        {
                            signer = signer + " · " + ExtractCommonName(v.SignerSubject);
                        }
                        if (v.IsSignatureForgedOrTampered)
                        {
                            status = "DRIFT_TAMPER";
                        }
                    }
                }
                catch { }

                return new BaselineArtifactRecord
                {
                    Category = category,
                    Name = fi.Name,
                    PathOrLocation = fullPath,
                    Sha384Hex = sha384,
                    Sha256Hex = sha256,
                    SizeBytes = fi.Length,
                    CreatedUtcIso = fi.CreationTimeUtc.ToString("o", CultureInfo.InvariantCulture),
                    LastModifiedUtcIso = fi.LastWriteTimeUtc.ToString("o", CultureInfo.InvariantCulture),
                    SignerSummary = signer,
                    OwnerAccount = ownerDisplay,
                    Status = status,
                    LastCheckedUtcIso = nowIso,
                    ChangeNote = "PQC Baseline Sealed"
                };
            }
            catch
            {
                return null;
            }
        }

        public static void ComputeStreamingHashes(string filePath, out string sha384Hex, out string sha256Hex)
        {
            sha384Hex = "";
            sha256Hex = "";
            using (FileStream fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 65536))
            using (SHA384 h384 = SHA384.Create())
            using (SHA256 h256 = SHA256.Create())
            {
                byte[] buf = new byte[65536];
                int read;
                while ((read = fs.Read(buf, 0, buf.Length)) > 0)
                {
                    h384.TransformBlock(buf, 0, read, null, 0);
                    h256.TransformBlock(buf, 0, read, null, 0);
                }
                h384.TransformFinalBlock(buf, 0, 0);
                h256.TransformFinalBlock(buf, 0, 0);
                sha384Hex = BytesToHexLower(h384.Hash);
                sha256Hex = BytesToHexLower(h256.Hash);
            }
        }

        public static string ComputeBytesSha384Hex(byte[] data, int offset, int count)
        {
            if (data == null || count <= 0 || offset < 0 || offset + count > data.Length) return "";
            using (SHA384 h = SHA384.Create())
            {
                return BytesToHexLower(h.ComputeHash(data, offset, count));
            }
        }

        public static string ComputeBytesSha256Hex(byte[] data, int offset, int count)
        {
            if (data == null || count <= 0 || offset < 0 || offset + count > data.Length) return "";
            using (SHA256 h = SHA256.Create())
            {
                return BytesToHexLower(h.ComputeHash(data, offset, count));
            }
        }

        private BootChainIntegritySummary InspectBootsectorAndUefiChain(string nowIso, List<BaselineArtifactRecord> outRecords)
        {
            BootChainIntegritySummary b = new BootChainIntegritySummary();
            b.LastVerifiedUtcIso = nowIso;

            // 1. UEFI Secure Boot Registry State (fast, zero-privilege read on Windows 10/11)
            try
            {
                using (RegistryKey sbKey = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\SecureBoot\State", false))
                {
                    if (sbKey != null)
                    {
                        object val = sbKey.GetValue("UEFISecureBootEnabled");
                        if (val != null)
                        {
                            int en = Convert.ToInt32(val, CultureInfo.InvariantCulture);
                            b.BootMode = "UEFI + GPT";
                            b.SecureBootState = (en == 1) ? "ENABLED" : "DISABLED (WARNING)";
                        }
                    }
                    else
                    {
                        b.BootMode = "Legacy BIOS / MBR";
                        b.SecureBootState = "UNSUPPORTED / LEGACY";
                    }
                }
            }
            catch
            {
                b.SecureBootState = "UNVERIFIED";
            }

            // 2. Read-Only Sector-Aligned Raw Disk Bootsector Inspection (\\.\PhysicalDrive0 & \\.\C:)
            // Strictly GENERIC_READ only with exact 16,384-byte aligned buffer (zero BoF / zero disk write risk).
            byte[] diskHead;
            int diskBytesRead;
            if (TryReadAlignedDeviceSectors(@"\\.\PhysicalDrive0", 16384, out diskHead, out diskBytesRead) && diskBytesRead >= 1024)
            {
                b.PhysicalDrive0MbrSha384 = ComputeBytesSha384Hex(diskHead, 0, 512);
                b.GptHeaderSha384 = ComputeBytesSha384Hex(diskHead, 512, Math.Min(15872, diskBytesRead - 512));

                // Check "EFI PART" magic at LBA 1 (offset 512)
                if (diskHead[512] == (byte)'E' && diskHead[513] == (byte)'F' && diskHead[514] == (byte)'I' && diskHead[515] == (byte)' ')
                {
                    b.BootMode = "UEFI + GPT";
                }

                outRecords.Add(new BaselineArtifactRecord
                {
                    Category = "BootSector",
                    Name = "PhysicalDrive0 Sector 0 (Protective MBR)",
                    PathOrLocation = @"\\.\PhysicalDrive0 [LBA 0 · 512 B]",
                    Sha384Hex = b.PhysicalDrive0MbrSha384,
                    SizeBytes = 512,
                    SignerSummary = b.BootMode,
                    OwnerAccount = "Hardware Disk 0",
                    Status = "VERIFIED",
                    LastCheckedUtcIso = nowIso,
                    LastModifiedUtcIso = nowIso,
                    ChangeNote = "Read-only sector digest verified"
                });
                outRecords.Add(new BaselineArtifactRecord
                {
                    Category = "BootSector",
                    Name = "PhysicalDrive0 GPT Header & Partition Table",
                    PathOrLocation = @"\\.\PhysicalDrive0 [LBA 1..31 · 15.5 KB]",
                    Sha384Hex = b.GptHeaderSha384,
                    SizeBytes = Math.Min(15872, diskBytesRead - 512),
                    SignerSummary = b.BootMode,
                    OwnerAccount = "Hardware Disk 0",
                    Status = "VERIFIED",
                    LastCheckedUtcIso = nowIso,
                    LastModifiedUtcIso = nowIso,
                    ChangeNote = "GPT partition geometry sealed"
                });
            }
            else
            {
                b.PhysicalDrive0MbrSha384 = "UNVERIFIED (ELEVATION REQUIRED)";
                b.GptHeaderSha384 = "UNVERIFIED (ELEVATION REQUIRED)";
            }

            byte[] vbrBuf;
            int vbrRead;
            if (TryReadAlignedDeviceSectors(@"\\.\C:", 4096, out vbrBuf, out vbrRead) && vbrRead >= 512)
            {
                b.PartitionVbrSha384 = ComputeBytesSha384Hex(vbrBuf, 0, Math.Min(4096, vbrRead));
                outRecords.Add(new BaselineArtifactRecord
                {
                    Category = "BootSector",
                    Name = "Volume C: Partition Boot Record (VBR)",
                    PathOrLocation = @"\\.\C: [Sector 0..7 · 4096 B]",
                    Sha384Hex = b.PartitionVbrSha384,
                    SizeBytes = Math.Min(4096, vbrRead),
                    SignerSummary = "NTFS VBR",
                    OwnerAccount = "System Volume",
                    Status = "VERIFIED",
                    LastCheckedUtcIso = nowIso,
                    LastModifiedUtcIso = nowIso,
                    ChangeNote = "NTFS volume boot record sealed"
                });
            }
            else
            {
                b.PartitionVbrSha384 = "UNVERIFIED (ELEVATION REQUIRED)";
            }

            // 3. EFI Bootloader Digests (Live Hidden FAT32 EFI System Partition + Windows Boot Staging)
            string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows) ?? @"C:\Windows";
            string efiMgr = Path.Combine(winDir, @"Boot\EFI\bootmgfw.efi");
            string winLoad = Path.Combine(winDir, @"System32\winload.efi");
            if (File.Exists(efiMgr))
            {
                string s384, s256;
                try { ComputeStreamingHashes(efiMgr, out s384, out s256); b.EfiBootMgrSha384 = s384; } catch { }
            }
            if (File.Exists(winLoad))
            {
                string s384, s256;
                try { ComputeStreamingHashes(winLoad, out s384, out s256); b.WinLoadSha384 = s384; } catch { }
            }

            // Probe actual hidden FAT32 EFI System Partition (HarddiskVolume1..12) to detect BlackLotus / ESPecter UEFI bootkits
            // that modify live ESP bootloaders while leaving C:\Windows\Boot\EFI\bootmgfw.efi untouched!
            InspectHiddenFat32EfiSystemPartition(nowIso, ref b, outRecords);

            // 4. Non-Shell BCD Security Flags Check (testsigning / nointegritychecks)
            InspectBcdFlagsSafe(ref b);

            bool hasRawSectors = !b.PhysicalDrive0MbrSha384.StartsWith("UNVERIFIED", StringComparison.OrdinalIgnoreCase);
            if (b.BcdTestSigningEnabled || b.BcdIntegrityChecksDisabled)
            {
                b.OverallVerdict = "TAMPER_ALERT";
                b.DetailSummary = "WARNING: BCD kernel code-integrity enforcement is weakened (testsigning/nointegritychecks active).";
            }
            else if (hasRawSectors)
            {
                b.OverallVerdict = "INTACT";
                b.DetailSummary = string.Format("{0} · Secure Boot: {1} · MBR/GPT/VBR & EFI Bootloaders Verified", b.BootMode, b.SecureBootState);
            }
            else
            {
                b.OverallVerdict = "ELEVATION_REQUIRED";
                b.DetailSummary = string.Format("{0} · Secure Boot: {1} · EFI Bootloaders Verified (Run Service Elevated for Raw Sector 0)", b.BootMode, b.SecureBootState);
            }

            return b;
        }

        private static void InspectHiddenFat32EfiSystemPartition(
            string nowIso,
            ref BootChainIntegritySummary b,
            List<BaselineArtifactRecord> outRecords)
        {
            string[] efiRelFiles = new string[]
            {
                @"EFI\Microsoft\Boot\bootmgfw.efi",
                @"EFI\Boot\bootx64.efi"
            };

            for (int vol = 1; vol <= 12; vol++)
            {
                string volPrefix = @"\\?\GLOBALROOT\Device\HarddiskVolume" + vol.ToString(CultureInfo.InvariantCulture) + @"\";
                string primaryEspMgr = volPrefix + efiRelFiles[0];

                long mgrSize;
                string mgr384, mgr256;
                if (!TryHashGlobalRootFileReadOnly(primaryEspMgr, out mgrSize, out mgr384, out mgr256))
                {
                    continue;
                }

                // Found the active hidden FAT32 EFI System Partition!
                b.EfiBootMgrSha384 = mgr384;
                outRecords.Add(new BaselineArtifactRecord
                {
                    Category = "EfiSystemPartition",
                    Name = "Hidden ESP: bootmgfw.efi (Vol" + vol + ")",
                    PathOrLocation = primaryEspMgr,
                    Sha384Hex = mgr384,
                    Sha256Hex = mgr256,
                    SizeBytes = mgrSize,
                    SignerSummary = "Hidden FAT32 EFI System Partition",
                    OwnerAccount = "UEFI Firmware ESP",
                    Status = "VERIFIED",
                    LastCheckedUtcIso = nowIso,
                    LastModifiedUtcIso = nowIso,
                    ChangeNote = "Live hidden FAT32 ESP bootloader sealed (Anti-BlackLotus)"
                });

                string fallbackBootX64 = volPrefix + efiRelFiles[1];
                long bxSize;
                string bx384, bx256;
                if (TryHashGlobalRootFileReadOnly(fallbackBootX64, out bxSize, out bx384, out bx256))
                {
                    outRecords.Add(new BaselineArtifactRecord
                    {
                        Category = "EfiSystemPartition",
                        Name = "Hidden ESP: bootx64.efi (Vol" + vol + ")",
                        PathOrLocation = fallbackBootX64,
                        Sha384Hex = bx384,
                        Sha256Hex = bx256,
                        SizeBytes = bxSize,
                        SignerSummary = "Hidden FAT32 EFI Fallback Bootloader",
                        OwnerAccount = "UEFI Firmware ESP",
                        Status = "VERIFIED",
                        LastCheckedUtcIso = nowIso,
                        LastModifiedUtcIso = nowIso,
                        ChangeNote = "Live hidden FAT32 ESP fallback bootloader sealed"
                    });
                }
                break;
            }
        }

        private static bool TryHashGlobalRootFileReadOnly(
            string globalRootPath,
            out long sizeBytes,
            out string sha384Hex,
            out string sha256Hex)
        {
            sizeBytes = 0;
            sha384Hex = "";
            sha256Hex = "";
            SafeFileHandle hFile = null;
            try
            {
                hFile = CreateFileW(
                    globalRootPath,
                    GENERIC_READ,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    IntPtr.Zero,
                    OPEN_EXISTING,
                    0,
                    IntPtr.Zero);
                if (hFile == null || hFile.IsInvalid) return false;

                using (FileStream fs = new FileStream(hFile, FileAccess.Read, 65536, false))
                using (SHA384 h384 = SHA384.Create())
                using (SHA256 h256 = SHA256.Create())
                {
                    hFile = null; // FileStream now owns SafeFileHandle
                    byte[] buf = new byte[65536];
                    int r;
                    long total = 0;
                    while ((r = fs.Read(buf, 0, buf.Length)) > 0)
                    {
                        total += r;
                        if (total > 64L * 1024L * 1024L) return false;
                        h384.TransformBlock(buf, 0, r, null, 0);
                        h256.TransformBlock(buf, 0, r, null, 0);
                    }
                    if (total <= 0) return false;
                    h384.TransformFinalBlock(buf, 0, 0);
                    h256.TransformFinalBlock(buf, 0, 0);
                    sizeBytes = total;
                    sha384Hex = BytesToHexLower(h384.Hash);
                    sha256Hex = BytesToHexLower(h256.Hash);
                    return true;
                }
            }
            catch
            {
                return false;
            }
            finally
            {
                if (hFile != null)
                {
                    try { hFile.Dispose(); } catch { }
                }
            }
        }

        private static bool TryReadAlignedDeviceSectors(string devicePath, int alignedByteCount, out byte[] buffer, out int bytesRead)
        {
            buffer = null;
            bytesRead = 0;
            if (alignedByteCount <= 0 || (alignedByteCount % 512) != 0 || alignedByteCount > 65536) return false;

            SafeFileHandle hDevice = null;
            try
            {
                hDevice = CreateFileW(
                    devicePath,
                    GENERIC_READ,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    IntPtr.Zero,
                    OPEN_EXISTING,
                    0,
                    IntPtr.Zero);
                if (hDevice == null || hDevice.IsInvalid) return false;

                byte[] buf = new byte[alignedByteCount];
                uint got;
                if (!ReadFile(hDevice, buf, (uint)alignedByteCount, out got, IntPtr.Zero) || got == 0 || got > (uint)alignedByteCount)
                {
                    return false;
                }
                buffer = buf;
                bytesRead = (int)got;
                return true;
            }
            catch
            {
                return false;
            }
            finally
            {
                if (hDevice != null)
                {
                    try { hDevice.Dispose(); } catch { }
                }
            }
        }

        private static void InspectBcdFlagsSafe(ref BootChainIntegritySummary b)
        {
            try
            {
                string sysDir = Environment.GetFolderPath(Environment.SpecialFolder.System);
                if (string.IsNullOrEmpty(sysDir)) return;
                string bcdExe = Path.Combine(sysDir, "bcdedit.exe");
                if (!File.Exists(bcdExe)) return;

                ProcessStartInfo psi = new ProcessStartInfo
                {
                    FileName = bcdExe,
                    Arguments = "/enum {current}",
                    UseShellExecute = false,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    CreateNoWindow = true
                };
                using (Process p = Process.Start(psi))
                {
                    if (p == null) return;
                    StringBuilder sb = new StringBuilder(4096);
                    Thread reader = new Thread(delegate()
                    {
                        try
                        {
                            char[] cbuf = new char[1024];
                            int r;
                            while ((r = p.StandardOutput.Read(cbuf, 0, cbuf.Length)) > 0 && sb.Length < 32768)
                            {
                                sb.Append(cbuf, 0, r);
                            }
                        }
                        catch { }
                    });
                    reader.IsBackground = true;
                    reader.Start();
                    try { p.StandardError.ReadToEnd(); } catch { }

                    if (!p.WaitForExit(2500))
                    {
                        try { p.Kill(); } catch { }
                        return;
                    }
                    reader.Join(400);

                    string text = sb.ToString();
                    string[] lines = text.Split(new char[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
                    for (int i = 0; i < lines.Length; i++)
                    {
                        string ln = lines[i].Trim().ToLowerInvariant();
                        if (ln.StartsWith("testsigning", StringComparison.Ordinal) && ln.EndsWith("yes", StringComparison.Ordinal))
                        {
                            b.BcdTestSigningEnabled = true;
                        }
                        else if (ln.StartsWith("nointegritychecks", StringComparison.Ordinal) && ln.EndsWith("yes", StringComparison.Ordinal))
                        {
                            b.BcdIntegrityChecksDisabled = true;
                        }
                    }
                }
            }
            catch { }
        }

        private static List<BaselineArtifactRecord> CollectPersistenceBaseline(string nowIso)
        {
            List<BaselineArtifactRecord> list = new List<BaselineArtifactRecord>(48);

            // 1. Registry Run / RunOnce / Winlogon / AppInit_DLLs
            CollectRegistryKeyValues(Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "HKLM\\Run", nowIso, list);
            CollectRegistryKeyValues(Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM\\RunOnce", nowIso, list);
            CollectRegistryKeyValues(Registry.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "HKCU\\Run", nowIso, list);
            CollectRegistrySingleValue(Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "Shell", "HKLM\\Winlogon\\Shell", nowIso, list);
            CollectRegistrySingleValue(Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "Userinit", "HKLM\\Winlogon\\Userinit", nowIso, list);
            CollectRegistrySingleValue(Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows", "AppInit_DLLs", "HKLM\\Windows\\AppInit_DLLs", nowIso, list);

            // 2. Image File Execution Options (IFEO Debugger Hijacks)
            try
            {
                using (RegistryKey ifeo = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options", false))
                {
                    if (ifeo != null)
                    {
                        string[] subNames = ifeo.GetSubKeyNames();
                        for (int i = 0; i < subNames.Length && list.Count < 140; i++)
                        {
                            using (RegistryKey sk = ifeo.OpenSubKey(subNames[i], false))
                            {
                                if (sk == null) continue;
                                object dbg = sk.GetValue("Debugger");
                                if (dbg != null && !string.IsNullOrWhiteSpace(dbg.ToString()))
                                {
                                    string valStr = dbg.ToString();
                                    byte[] b = Encoding.UTF8.GetBytes(valStr);
                                    list.Add(new BaselineArtifactRecord
                                    {
                                        Category = "RegistryPersistence",
                                        Name = "IFEO Debugger: " + subNames[i],
                                        PathOrLocation = @"HKLM\...\Image File Execution Options\" + subNames[i] + @"\Debugger",
                                        Sha384Hex = ComputeBytesSha384Hex(b, 0, b.Length),
                                        SizeBytes = b.Length,
                                        SignerSummary = valStr,
                                        OwnerAccount = "Registry IFEO",
                                        Status = "VERIFIED",
                                        LastCheckedUtcIso = nowIso,
                                        LastModifiedUtcIso = nowIso,
                                        ChangeNote = "IFEO Debugger hook tracked"
                                    });
                                }
                            }
                        }
                    }
                }
            }
            catch { }

            // 3. WMI Event Subscriptions (Fileless Persistence in root\subscription)
            try
            {
                using (ManagementObjectSearcher mos = new ManagementObjectSearcher(@"\\.\root\subscription", "SELECT Name, Query FROM __EventFilter"))
                {
                    foreach (ManagementBaseObject mo in mos.Get())
                    {
                        string nm = Convert.ToString(mo["Name"], CultureInfo.InvariantCulture) ?? "Filter";
                        string qr = Convert.ToString(mo["Query"], CultureInfo.InvariantCulture) ?? "";
                        byte[] qb = Encoding.UTF8.GetBytes(nm + "|" + qr);
                        list.Add(new BaselineArtifactRecord
                        {
                            Category = "WmiSubscription",
                            Name = "WMI Filter: " + nm,
                            PathOrLocation = @"root\subscription:__EventFilter." + nm,
                            Sha384Hex = ComputeBytesSha384Hex(qb, 0, qb.Length),
                            SizeBytes = qb.Length,
                            SignerSummary = qr.Length > 80 ? (qr.Substring(0, 80) + "…") : qr,
                            OwnerAccount = "WMI Repository",
                            Status = "VERIFIED",
                            LastCheckedUtcIso = nowIso,
                            LastModifiedUtcIso = nowIso,
                            ChangeNote = "Fileless WMI subscription baselined"
                        });
                    }
                }
            }
            catch { }

            // 4. PowerShell Profile Scripts (AllUsers & CurrentUser)
            string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows) ?? @"C:\Windows";
            string userDocs = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments) ?? "";
            string[] psProfiles = new string[]
            {
                Path.Combine(winDir, @"System32\WindowsPowerShell\v1.0\profile.ps1"),
                Path.Combine(winDir, @"System32\WindowsPowerShell\v1.0\Microsoft.PowerShell_profile.ps1"),
                !string.IsNullOrEmpty(userDocs) ? Path.Combine(userDocs, @"WindowsPowerShell\Microsoft.PowerShell_profile.ps1") : "",
                !string.IsNullOrEmpty(userDocs) ? Path.Combine(userDocs, @"PowerShell\Microsoft.PowerShell_profile.ps1") : ""
            };
            for (int i = 0; i < psProfiles.Length; i++)
            {
                if (!string.IsNullOrEmpty(psProfiles[i]) && File.Exists(psProfiles[i]))
                {
                    BaselineArtifactRecord pr = BuildFileRecord("PowerShellProfile", psProfiles[i], nowIso);
                    if (pr != null) list.Add(pr);
                }
            }

            return list;
        }

        private static void CollectRegistryKeyValues(RegistryKey root, string subKeyPath, string shortPrefix, string nowIso, List<BaselineArtifactRecord> outList)
        {
            try
            {
                using (RegistryKey rk = root.OpenSubKey(subKeyPath, false))
                {
                    if (rk == null) return;
                    string[] names = rk.GetValueNames();
                    for (int i = 0; i < names.Length && outList.Count < 140; i++)
                    {
                        string val = Convert.ToString(rk.GetValue(names[i]), CultureInfo.InvariantCulture) ?? "";
                        byte[] raw = Encoding.UTF8.GetBytes(val);
                        outList.Add(new BaselineArtifactRecord
                        {
                            Category = "RegistryPersistence",
                            Name = shortPrefix + ": " + (string.IsNullOrEmpty(names[i]) ? "(Default)" : names[i]),
                            PathOrLocation = shortPrefix + "\\" + names[i],
                            Sha384Hex = ComputeBytesSha384Hex(raw, 0, raw.Length),
                            SizeBytes = raw.Length,
                            SignerSummary = val.Length > 72 ? (val.Substring(0, 72) + "…") : val,
                            OwnerAccount = "Registry Autorun",
                            Status = "VERIFIED",
                            LastCheckedUtcIso = nowIso,
                            LastModifiedUtcIso = nowIso,
                            ChangeNote = "Autorun persistence baselined"
                        });
                    }
                }
            }
            catch { }
        }

        private static void CollectRegistrySingleValue(RegistryKey root, string subKeyPath, string valName, string label, string nowIso, List<BaselineArtifactRecord> outList)
        {
            try
            {
                using (RegistryKey rk = root.OpenSubKey(subKeyPath, false))
                {
                    if (rk == null) return;
                    object obj = rk.GetValue(valName);
                    string val = obj != null ? Convert.ToString(obj, CultureInfo.InvariantCulture) : "";
                    byte[] raw = Encoding.UTF8.GetBytes(val ?? "");
                    if (raw.Length == 0) raw = new byte[] { 0 };
                    outList.Add(new BaselineArtifactRecord
                    {
                        Category = "RegistryPersistence",
                        Name = label,
                        PathOrLocation = label,
                        Sha384Hex = ComputeBytesSha384Hex(raw, 0, raw.Length),
                        SizeBytes = val != null ? val.Length : 0,
                        SignerSummary = string.IsNullOrEmpty(val) ? "(empty)" : val,
                        OwnerAccount = "Registry Core",
                        Status = "VERIFIED",
                        LastCheckedUtcIso = nowIso,
                        LastModifiedUtcIso = nowIso,
                        ChangeNote = "Core logon persistence baselined"
                    });
                }
            }
            catch { }
        }

        private void CaptureCpuAndMemoryMetrics(out double cpuPct, out double memUsedMb, out double memTotalMb)
        {
            cpuPct = 0.0;
            memUsedMb = 0.0;
            memTotalMb = 0.0;

            try
            {
                if (_hwTelemetry != null)
                {
                    WarmachineBannerTelemetrySnapshot snap = _hwTelemetry.CollectSnapshot(
                        new LlmBannerEngineStatusDto(),
                        new LlmBannerContextStatusDto(),
                        "30m",
                        0,
                        0,
                        0,
                        false);
                    if (snap != null && snap.Cpu != null)
                    {
                        cpuPct = snap.Cpu.TotalUtilPct;
                    }
                }
            }
            catch { }

            try
            {
                MEMORYSTATUSEX ms = new MEMORYSTATUSEX();
                ms.dwLength = (uint)Marshal.SizeOf(typeof(MEMORYSTATUSEX));
                if (GlobalMemoryStatusEx(ref ms) && ms.ullTotalPhys > 0)
                {
                    memTotalMb = ms.ullTotalPhys / (1024.0 * 1024.0);
                    memUsedMb = (ms.ullTotalPhys - ms.ullAvailPhys) / (1024.0 * 1024.0);
                }
            }
            catch { }
        }

        private static string TryGetProcessPathSafe(Process p)
        {
            try
            {
                if (p == null || p.Id <= 4) return "";
                return p.MainModule != null ? p.MainModule.FileName : "";
            }
            catch
            {
                return "";
            }
        }

        private static string ExtractCommonName(string dn)
        {
            if (string.IsNullOrEmpty(dn)) return "";
            int idx = dn.IndexOf("CN=", StringComparison.OrdinalIgnoreCase);
            if (idx < 0) return dn.Length > 36 ? dn.Substring(0, 36) : dn;
            string sub = dn.Substring(idx + 3).Trim();
            if (sub.StartsWith("\"", StringComparison.Ordinal))
            {
                int endQ = sub.IndexOf('"', 1);
                if (endQ > 1) return sub.Substring(1, endQ - 1);
            }
            int comma = sub.IndexOf(',');
            return comma > 0 ? sub.Substring(0, comma).Trim() : sub;
        }

        private static string BuildKey(string cat, string path)
        {
            return (cat ?? "") + "|" + (path ?? "");
        }

        public static string BytesToHexLower(byte[] bytes)
        {
            if (bytes == null || bytes.Length == 0) return "";
            char[] c = new char[bytes.Length * 2];
            const string hex = "0123456789abcdef";
            for (int i = 0; i < bytes.Length; i++)
            {
                int b = bytes[i];
                c[i * 2] = hex[b >> 4];
                c[i * 2 + 1] = hex[b & 0x0F];
            }
            return new string(c);
        }

        private static SystemBaselineSummary CloneSummary(SystemBaselineSummary s)
        {
            if (s == null) return new SystemBaselineSummary();
            BootChainIntegritySummary bc = s.BootChain ?? new BootChainIntegritySummary();
            return new SystemBaselineSummary
            {
                BaselineCreatedUtcIso = s.BaselineCreatedUtcIso,
                LastSweepUtcIso = s.LastSweepUtcIso,
                BaselineIdleCpuPct = s.BaselineIdleCpuPct,
                BaselineMemoryUsedMb = s.BaselineMemoryUsedMb,
                BaselineMemoryTotalMb = s.BaselineMemoryTotalMb,
                StartupProcessesCount = s.StartupProcessesCount,
                RunningServicesCount = s.RunningServicesCount,
                HashedSystemFilesCount = s.HashedSystemFilesCount,
                PersistenceEntriesCount = s.PersistenceEntriesCount,
                VerifiedOsUpdatesCount = s.VerifiedOsUpdatesCount,
                TamperDriftAlertsCount = s.TamperDriftAlertsCount,
                PqcSignatureBadge = s.PqcSignatureBadge,
                BootChain = new BootChainIntegritySummary
                {
                    BootMode = bc.BootMode,
                    SecureBootState = bc.SecureBootState,
                    PhysicalDrive0MbrSha384 = bc.PhysicalDrive0MbrSha384,
                    GptHeaderSha384 = bc.GptHeaderSha384,
                    PartitionVbrSha384 = bc.PartitionVbrSha384,
                    EfiBootMgrSha384 = bc.EfiBootMgrSha384,
                    WinLoadSha384 = bc.WinLoadSha384,
                    BcdTestSigningEnabled = bc.BcdTestSigningEnabled,
                    BcdIntegrityChecksDisabled = bc.BcdIntegrityChecksDisabled,
                    OverallVerdict = bc.OverallVerdict,
                    DetailSummary = bc.DetailSummary,
                    LastVerifiedUtcIso = bc.LastVerifiedUtcIso
                }
            };
        }

        public void Dispose()
        {
            _disposed = true;
            Timer t = Interlocked.Exchange(ref _periodicTimer, null);
            if (t != null)
            {
                try { t.Dispose(); } catch { }
            }
        }
    }
}
