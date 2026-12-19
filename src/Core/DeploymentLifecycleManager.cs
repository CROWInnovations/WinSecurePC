using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Management;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Threading;
using Microsoft.Win32;

namespace WinSecurePC.Core
{
    public sealed class ExistingInstallDetection
    {
        public bool Found { get; set; }
        public string InstallDirectory { get; set; }
        public string DetectedVersion { get; set; }
        public bool FromUninstallRegistry { get; set; }
        public bool FromWindowsService { get; set; }
        public bool IsDeveloperWorkspace { get; set; }

        public ExistingInstallDetection()
        {
            Found = false;
            InstallDirectory = "";
            DetectedVersion = "";
            FromUninstallRegistry = false;
            FromWindowsService = false;
            IsDeveloperWorkspace = false;
        }
    }

    public sealed class CommercialInstallOptions
    {
        public string TargetInstallDirectory { get; set; }
        public bool PreserveExistingUserData { get; set; }
        public bool CreateDesktopShortcut { get; set; }
        public bool CreateStartMenuShortcuts { get; set; }
        public bool LaunchAfterInstall { get; set; }
        public bool SkipWindowsServiceRegistrationForSandboxTest { get; set; }

        public CommercialInstallOptions()
        {
            TargetInstallDirectory = DeploymentLifecycleManager.GetDefaultInstallDirectory();
            PreserveExistingUserData = true;
            CreateDesktopShortcut = true;
            CreateStartMenuShortcuts = true;
            LaunchAfterInstall = true;
            SkipWindowsServiceRegistrationForSandboxTest = false;
        }
    }

    public sealed class CommercialUninstallOptions
    {
        public string InstallDirectory { get; set; }
        public bool PurgeSavedDataAndLogs { get; set; }
        public bool SkipOsServiceAndRegistryForSandboxTest { get; set; }
        public string CustomDecoyRootOverrideForTest { get; set; }

        public CommercialUninstallOptions()
        {
            InstallDirectory = "";
            PurgeSavedDataAndLogs = false;
            SkipOsServiceAndRegistryForSandboxTest = false;
            CustomDecoyRootOverrideForTest = null;
        }
    }

    public sealed class DeploymentOperationResult
    {
        public bool Success { get; set; }
        public string SummaryMessage { get; set; }
        public string InstalledDirectory { get; set; }
        public int ExtractedFilesCount { get; set; }
        public long ExtractedBytesTotal { get; set; }
        public bool PreviousVersionRemoved { get; set; }
        public bool UserDataPreserved { get; set; }

        public DeploymentOperationResult()
        {
            Success = false;
            SummaryMessage = "";
            InstalledDirectory = "";
            ExtractedFilesCount = 0;
            ExtractedBytesTotal = 0;
            PreviousVersionRemoved = false;
            UserDataPreserved = false;
        }
    }

    /// <summary>
    /// Commercial Windows Installer &amp; Uninstaller lifecycle manager for WinSecurePC.
    /// Enforces:
    /// - SHA-384 cryptographic verification of embedded payload archives before extraction
    /// - Canonical anti-Zip-Slip, anti-ReparsePoint, and bounded-byte extraction (512 MiB / 512 entries max)
    /// - Automatic previous-version detection (Uninstall registry + Windows Service ImagePath) and clean teardown
    /// - Developer-workspace safeguard (never deletes directories containing .git or src\Core)
    /// - Strict Program Files &amp; PQC directory ACLs (SYSTEM + Administrators FullControl; Users Read+Execute on binaries, zero access on keys/telemetry)
    /// - Safe %SystemRoot%\Temp Admin-DACL self-copy bounce for Uninstall.exe so zero files remain locked
    /// </summary>
    public static class DeploymentLifecycleManager
    {
        public const string UninstallRegistrySubKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\WinSecurePC";
        public const string RunRegistrySubKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
        public const string RunRegistryValueName = "WinSecurePC";
        public const string PublisherName = "CROW Innovations";
        public const string DisplayTitle = "WinSecurePC Endpoint Firewall & Threat Defense";

        public const int MaxArchiveEntries = 512;
        public const long MaxArchiveTotalUncompressedBytes = 512L * 1024L * 1024L;

        private const uint MOVEFILE_DELAY_UNTIL_REBOOT = 0x00000004;

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool MoveFileExW(string lpExistingFileName, string lpNewFileName, uint dwFlags);

        private static readonly string[] ReservedDosNames = new string[]
        {
            "CON", "PRN", "AUX", "NUL",
            "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
            "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"
        };

        private static readonly string[] StaticBundledDataFiles = new string[]
        {
            "geoip.bin",
            "geoip.manifest.json",
            "geoip-city.bin.gz",
            "world-admin1.bin.gz",
            "world-cities.bin",
            "world-countries.bin"
        };

        public static string GetDefaultInstallDirectory()
        {
            string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            if (string.IsNullOrEmpty(pf)) pf = @"C:\Program Files";
            return Path.Combine(pf, "WinSecurePC");
        }

        public static bool IsDeveloperSourceWorkspace(string directoryPath)
        {
            if (string.IsNullOrWhiteSpace(directoryPath)) return false;
            try
            {
                string full = Path.GetFullPath(directoryPath.Trim());
                if (Directory.Exists(Path.Combine(full, ".git"))) return true;
                if (File.Exists(Path.Combine(full, "build.ps1")) &&
                    Directory.Exists(Path.Combine(full, "src", "Core")))
                {
                    return true;
                }
            }
            catch { }
            return false;
        }

        public static bool IsReparsePoint(string path)
        {
            if (string.IsNullOrEmpty(path)) return false;
            try
            {
                if (!File.Exists(path) && !Directory.Exists(path)) return false;
                FileAttributes attr = File.GetAttributes(path);
                return (attr & FileAttributes.ReparsePoint) != 0;
            }
            catch
            {
                return false;
            }
        }

        public static bool HasAnyReparsePointInChain(string fullPath)
        {
            if (string.IsNullOrEmpty(fullPath)) return false;
            try
            {
                string cur = Path.GetFullPath(fullPath).TrimEnd('\\', '/');
                while (!string.IsNullOrEmpty(cur))
                {
                    string root = Path.GetPathRoot(cur);
                    if (!string.IsNullOrEmpty(root) &&
                        string.Equals(cur.TrimEnd('\\', '/'), root.TrimEnd('\\', '/'), StringComparison.OrdinalIgnoreCase))
                    {
                        break;
                    }
                    if ((Directory.Exists(cur) || File.Exists(cur)) && IsReparsePoint(cur))
                    {
                        return true;
                    }
                    DirectoryInfo parent = Directory.GetParent(cur);
                    cur = parent != null ? parent.FullName : null;
                }
            }
            catch
            {
                return true;
            }
            return false;
        }

        public static bool TryValidateInstallDirectory(string rawPath, out string canonicalPath, out string errorMessage)
        {
            canonicalPath = null;
            errorMessage = null;

            if (string.IsNullOrWhiteSpace(rawPath))
            {
                errorMessage = "Install folder path cannot be empty.";
                return false;
            }

            string trimmed = rawPath.Trim().Trim('"');
            if (trimmed.Length < 4 || trimmed.Length > 200)
            {
                errorMessage = "Install folder path must be between 4 and 200 characters.";
                return false;
            }

            string ctrlErr;
            if (InputSecurityGuard.ContainsDangerousControlOrBidi(trimmed, false, out ctrlErr))
            {
                errorMessage = "Install folder path contains illegal control characters.";
                return false;
            }

            if (trimmed.StartsWith(@"\\", StringComparison.Ordinal) ||
                trimmed.StartsWith("//", StringComparison.Ordinal))
            {
                errorMessage = "UNC network shares and Windows device pipes are not permitted as install targets.";
                return false;
            }

            if (trimmed.IndexOfAny(new char[] { '*', '?', '<', '>', '|', '"' }) >= 0)
            {
                errorMessage = "Install folder path contains invalid filename characters.";
                return false;
            }

            string full;
            try
            {
                full = Path.GetFullPath(trimmed).TrimEnd('\\', '/');
            }
            catch (Exception ex)
            {
                errorMessage = "Malformed install folder path: " + ex.Message;
                return false;
            }

            if (full.Length < 4 || full[1] != ':' || (trimmed.Length >= 2 && trimmed.IndexOf(':', 2) >= 0))
            {
                errorMessage = "Install folder must reside on a local fixed drive (e.g. C:\\Program Files\\WinSecurePC).";
                return false;
            }

            DriveInfo drive;
            try
            {
                drive = new DriveInfo(full.Substring(0, 1));
                if (drive.DriveType != DriveType.Fixed)
                {
                    errorMessage = "Install folder must be located on a local fixed disk.";
                    return false;
                }
            }
            catch
            {
                errorMessage = "Target drive is unavailable.";
                return false;
            }

            string rootPath = (Path.GetPathRoot(full) ?? "").TrimEnd('\\', '/');
            if (string.Equals(full, rootPath, StringComparison.OrdinalIgnoreCase))
            {
                errorMessage = "Cannot install directly into the root of a drive; choose a subfolder such as C:\\Program Files\\WinSecurePC.";
                return false;
            }

            // Block installing directly into critical OS container roots (subfolders under Program Files are allowed; Windows tree is completely blocked)
            string winDir = (Environment.GetFolderPath(Environment.SpecialFolder.Windows) ?? @"C:\Windows").TrimEnd('\\', '/');
            if (string.Equals(full, winDir, StringComparison.OrdinalIgnoreCase) ||
                full.StartsWith(winDir + "\\", StringComparison.OrdinalIgnoreCase))
            {
                errorMessage = "Installing inside the Windows operating system directory is prohibited.";
                return false;
            }

            string[] exactForbiddenContainers = new string[]
            {
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
                @"C:\Users"
            };

            for (int i = 0; i < exactForbiddenContainers.Length; i++)
            {
                string fb = (exactForbiddenContainers[i] ?? "").TrimEnd('\\', '/');
                if (!string.IsNullOrEmpty(fb) && string.Equals(full, fb, StringComparison.OrdinalIgnoreCase))
                {
                    errorMessage = "Select a dedicated product folder (for example: " + Path.Combine(fb, "WinSecurePC") + ") rather than a shared system container root.";
                    return false;
                }
            }

            string[] segments = full.Substring(3).Split(new char[] { '\\', '/' }, StringSplitOptions.RemoveEmptyEntries);
            if (segments.Length == 0)
            {
                errorMessage = "Install folder must include a directory name.";
                return false;
            }

            for (int i = 0; i < segments.Length; i++)
            {
                string seg = segments[i];
                if (seg == "." || seg == ".." || seg.EndsWith(".", StringComparison.Ordinal) || seg.EndsWith(" ", StringComparison.Ordinal))
                {
                    errorMessage = "Install folder path contains an invalid segment '" + seg + "'.";
                    return false;
                }

                string baseSeg = seg;
                int dotIdx = baseSeg.IndexOf('.');
                if (dotIdx >= 0) baseSeg = baseSeg.Substring(0, dotIdx);
                for (int r = 0; r < ReservedDosNames.Length; r++)
                {
                    if (string.Equals(baseSeg, ReservedDosNames[r], StringComparison.OrdinalIgnoreCase))
                    {
                        errorMessage = "Install folder path contains reserved Windows device name '" + seg + "'.";
                        return false;
                    }
                }
            }

            if (File.Exists(full))
            {
                errorMessage = "Target install path points to an existing file instead of a directory.";
                return false;
            }

            if (HasAnyReparsePointInChain(full))
            {
                errorMessage = "Install folder path traverses a symlink, junction, or cloud reparse point, which is blocked for privilege-escalation safety.";
                return false;
            }

            canonicalPath = full;
            return true;
        }

        public static string ComputeSha384Hex(byte[] data)
        {
            if (data == null) return "";
            using (SHA384 sha = SHA384.Create())
            {
                byte[] hash = sha.ComputeHash(data);
                StringBuilder sb = new StringBuilder(hash.Length * 2);
                for (int i = 0; i < hash.Length; i++)
                {
                    sb.Append(hash[i].ToString("x2", CultureInfo.InvariantCulture));
                }
                return sb.ToString();
            }
        }

        public static string ComputeSha384Hex(Stream stream)
        {
            if (stream == null) return "";
            using (SHA384 sha = SHA384.Create())
            {
                byte[] hash = sha.ComputeHash(stream);
                StringBuilder sb = new StringBuilder(hash.Length * 2);
                for (int i = 0; i < hash.Length; i++)
                {
                    sb.Append(hash[i].ToString("x2", CultureInfo.InvariantCulture));
                }
                return sb.ToString();
            }
        }

        /// <summary>
        /// Verifies the SHA-384 digest of payloadBytes and extracts entries safely into targetInstallDir
        /// with strict Zip-Slip, ReparsePoint, entry-count, and uncompressed-byte-cap protections.
        /// </summary>
        public static bool TryExtractVerifiedPayloadZip(
            byte[] payloadBytes,
            string expectedSha384Hex,
            string targetInstallDir,
            bool preserveExistingRuntimeState,
            Action<string> onProgress,
            out int extractedFilesCount,
            out long extractedBytesTotal,
            out string errorMessage)
        {
            extractedFilesCount = 0;
            extractedBytesTotal = 0;
            errorMessage = null;

            if (payloadBytes == null || payloadBytes.Length < 64)
            {
                errorMessage = "Embedded installer payload is missing or truncated.";
                return false;
            }

            if (string.IsNullOrWhiteSpace(expectedSha384Hex) || expectedSha384Hex.Trim().Length != 96)
            {
                errorMessage = "Expected SHA-384 payload digest is invalid.";
                return false;
            }

            string actualSha384 = ComputeSha384Hex(payloadBytes);
            if (!ConstantTimeAsciiEquals(actualSha384, expectedSha384Hex.Trim().ToLowerInvariant()))
            {
                errorMessage = "Installer integrity verification failed (SHA-384 mismatch). Aborting extraction.";
                return false;
            }

            string canonRoot;
            if (!TryValidateInstallDirectory(targetInstallDir, out canonRoot, out errorMessage))
            {
                return false;
            }

            Directory.CreateDirectory(canonRoot);
            if (HasAnyReparsePointInChain(canonRoot))
            {
                errorMessage = "Target directory resolved to a reparse point after creation; aborting.";
                return false;
            }

            string canonRootSlash = canonRoot + Path.DirectorySeparatorChar;

            try
            {
                using (MemoryStream ms = new MemoryStream(payloadBytes, false))
                using (ZipArchive archive = new ZipArchive(ms, ZipArchiveMode.Read, false))
                {
                    if (archive.Entries.Count == 0 || archive.Entries.Count > MaxArchiveEntries)
                    {
                        errorMessage = string.Format(
                            CultureInfo.InvariantCulture,
                            "Archive entry count ({0}) violates allowed bounds (1..{1}).",
                            archive.Entries.Count,
                            MaxArchiveEntries);
                        return false;
                    }

                    byte[] copyBuf = new byte[81920];
                    for (int i = 0; i < archive.Entries.Count; i++)
                    {
                        ZipArchiveEntry entry = archive.Entries[i];
                        string rawEntryName = entry.FullName ?? "";
                        if (string.IsNullOrWhiteSpace(rawEntryName)) continue;

                        if (rawEntryName.IndexOf('\0') >= 0 || rawEntryName.IndexOf(':') >= 0)
                        {
                            errorMessage = "Archive contains illegal path characters in entry '" + rawEntryName + "'.";
                            return false;
                        }

                        string normRel = rawEntryName.Replace('/', '\\');
                        if (normRel.StartsWith("\\", StringComparison.Ordinal))
                        {
                            errorMessage = "Archive contains rooted path entry '" + rawEntryName + "'.";
                            return false;
                        }

                        bool isDirectoryEntry = normRel.EndsWith("\\", StringComparison.Ordinal);
                        string trimmedRel = normRel.TrimEnd('\\');
                        if (string.IsNullOrEmpty(trimmedRel)) continue;

                        string[] parts = trimmedRel.Split(new char[] { '\\' }, StringSplitOptions.None);
                        for (int p = 0; p < parts.Length; p++)
                        {
                            string seg = parts[p];
                            if (string.IsNullOrEmpty(seg) || seg == "." || seg == "..")
                            {
                                errorMessage = "Archive traversal segment blocked in entry '" + rawEntryName + "'.";
                                return false;
                            }
                            string baseSeg = seg;
                            int dot = baseSeg.IndexOf('.');
                            if (dot >= 0) baseSeg = baseSeg.Substring(0, dot);
                            for (int r = 0; r < ReservedDosNames.Length; r++)
                            {
                                if (string.Equals(baseSeg, ReservedDosNames[r], StringComparison.OrdinalIgnoreCase))
                                {
                                    errorMessage = "Archive contains reserved device segment '" + seg + "'.";
                                    return false;
                                }
                            }
                        }

                        string fullDest = Path.GetFullPath(Path.Combine(canonRoot, trimmedRel));
                        if (!fullDest.StartsWith(canonRootSlash, StringComparison.OrdinalIgnoreCase))
                        {
                            errorMessage = "Archive Zip-Slip boundary violation blocked for '" + rawEntryName + "'.";
                            return false;
                        }

                        if (isDirectoryEntry)
                        {
                            if (File.Exists(fullDest) || IsReparsePoint(fullDest))
                            {
                                errorMessage = "Archive directory entry collides with file or reparse point: " + trimmedRel;
                                return false;
                            }
                            Directory.CreateDirectory(fullDest);
                            continue;
                        }

                        string parentDir = Path.GetDirectoryName(fullDest);
                        if (string.IsNullOrEmpty(parentDir) ||
                            (!string.Equals(parentDir, canonRoot, StringComparison.OrdinalIgnoreCase) &&
                             !parentDir.StartsWith(canonRootSlash, StringComparison.OrdinalIgnoreCase)))
                        {
                            errorMessage = "Archive parent directory escaped install root: " + trimmedRel;
                            return false;
                        }

                        Directory.CreateDirectory(parentDir);
                        if (HasAnyReparsePointInChain(parentDir) || IsReparsePoint(fullDest))
                        {
                            errorMessage = "Refusing to extract over a symlink/junction target: " + trimmedRel;
                            return false;
                        }

                        // Never overwrite existing live PQC configs if an archive ever contained non-static data
                        if (preserveExistingRuntimeState &&
                            trimmedRel.StartsWith(@"data\", StringComparison.OrdinalIgnoreCase) &&
                            !IsStaticBundledDataFile(Path.GetFileName(fullDest)) &&
                            File.Exists(fullDest))
                        {
                            continue;
                        }

                        if (entry.Length < 0 || entry.Length > MaxArchiveTotalUncompressedBytes)
                        {
                            errorMessage = "Archive entry exceeds maximum uncompressed size cap: " + trimmedRel;
                            return false;
                        }

                        if (File.Exists(fullDest))
                        {
                            File.SetAttributes(fullDest, FileAttributes.Normal);
                        }

                        string tmpDest = fullDest + ".inst_tmp";
                        if (IsReparsePoint(tmpDest))
                        {
                            errorMessage = "Temporary extraction target is a reparse point: " + tmpDest;
                            return false;
                        }

                        using (Stream entryStream = entry.Open())
                        using (FileStream outFs = new FileStream(tmpDest, FileMode.Create, FileAccess.Write, FileShare.None))
                        {
                            int read;
                            while ((read = entryStream.Read(copyBuf, 0, copyBuf.Length)) > 0)
                            {
                                extractedBytesTotal += read;
                                if (extractedBytesTotal > MaxArchiveTotalUncompressedBytes)
                                {
                                    outFs.Close();
                                    try { File.Delete(tmpDest); } catch { }
                                    errorMessage = "Archive exceeded 512 MiB uncompressed extraction ceiling.";
                                    return false;
                                }
                                outFs.Write(copyBuf, 0, read);
                            }
                        }

                        if (File.Exists(fullDest))
                        {
                            File.Delete(fullDest);
                        }
                        File.Move(tmpDest, fullDest);
                        extractedFilesCount++;

                        if (onProgress != null && (extractedFilesCount == 1 || (extractedFilesCount % 8) == 0))
                        {
                            onProgress("Extracted " + trimmedRel);
                        }
                    }
                }

                return true;
            }
            catch (Exception ex)
            {
                errorMessage = "Payload extraction failed: " + ex.Message;
                return false;
            }
        }

        public static bool IsStaticBundledDataFile(string fileName)
        {
            if (string.IsNullOrEmpty(fileName)) return false;
            for (int i = 0; i < StaticBundledDataFiles.Length; i++)
            {
                if (string.Equals(fileName, StaticBundledDataFiles[i], StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
            return false;
        }

        public static ExistingInstallDetection DetectExistingInstallation()
        {
            ExistingInstallDetection det = new ExistingInstallDetection();

            try
            {
                using (RegistryKey rk = Registry.LocalMachine.OpenSubKey(UninstallRegistrySubKey, false))
                {
                    if (rk != null)
                    {
                        string loc = Convert.ToString(rk.GetValue("InstallLocation")) ?? "";
                        string ver = Convert.ToString(rk.GetValue("DisplayVersion")) ?? "";
                        if (!string.IsNullOrWhiteSpace(loc))
                        {
                            det.Found = true;
                            det.FromUninstallRegistry = true;
                            det.InstallDirectory = loc.Trim().Trim('"').TrimEnd('\\', '/');
                            det.DetectedVersion = ver.Trim();
                        }
                    }
                }
            }
            catch { }

            try
            {
                string svcImagePath = QueryWindowsServiceExecutablePath(AppConstants.ServiceName);
                if (!string.IsNullOrEmpty(svcImagePath))
                {
                    string svcDir = Path.GetDirectoryName(svcImagePath) ?? "";
                    string rootCand = svcDir;
                    if (string.Equals(Path.GetFileName(svcDir), "bin", StringComparison.OrdinalIgnoreCase))
                    {
                        DirectoryInfo parent = Directory.GetParent(svcDir);
                        if (parent != null) rootCand = parent.FullName;
                    }

                    if (!string.IsNullOrEmpty(rootCand))
                    {
                        det.Found = true;
                        det.FromWindowsService = true;
                        if (string.IsNullOrEmpty(det.InstallDirectory))
                        {
                            det.InstallDirectory = rootCand.TrimEnd('\\', '/');
                        }
                        if (string.IsNullOrEmpty(det.DetectedVersion) && File.Exists(svcImagePath))
                        {
                            try
                            {
                                FileVersionInfo fvi = FileVersionInfo.GetVersionInfo(svcImagePath);
                                string candVer = fvi != null ? (fvi.ProductVersion ?? fvi.FileVersion ?? "").Trim() : "";
                                if (!string.IsNullOrEmpty(candVer) &&
                                    !string.Equals(candVer, "0.0.0.0", StringComparison.Ordinal))
                                {
                                    det.DetectedVersion = "v" + candVer.TrimStart('v', 'V');
                                }
                            }
                            catch { }
                        }
                    }
                }
            }
            catch { }

            if (det.Found && string.IsNullOrEmpty(det.DetectedVersion))
            {
                det.DetectedVersion = "Previous Build";
            }

            if (det.Found && !string.IsNullOrEmpty(det.InstallDirectory))
            {
                det.IsDeveloperWorkspace = IsDeveloperSourceWorkspace(det.InstallDirectory);
            }

            return det;
        }

        public static string QueryWindowsServiceExecutablePath(string serviceName)
        {
            if (string.IsNullOrWhiteSpace(serviceName)) return "";
            try
            {
                using (RegistryKey rk = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + serviceName, false))
                {
                    if (rk == null) return "";
                    string raw = Convert.ToString(rk.GetValue("ImagePath")) ?? "";
                    if (string.IsNullOrWhiteSpace(raw)) return "";
                    raw = Environment.ExpandEnvironmentVariables(raw.Trim());
                    if (raw.StartsWith("\"", StringComparison.Ordinal))
                    {
                        int endQ = raw.IndexOf('"', 1);
                        if (endQ > 1) return raw.Substring(1, endQ - 1);
                    }
                    int exeIdx = raw.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
                    if (exeIdx > 0) return raw.Substring(0, exeIdx + 4);
                    return raw;
                }
            }
            catch
            {
                return "";
            }
        }

        public static DeploymentOperationResult PerformCommercialInstall(
            byte[] payloadZipBytes,
            string expectedSha384Hex,
            CommercialInstallOptions options,
            Action<string> onProgress)
        {
            DeploymentOperationResult res = new DeploymentOperationResult();
            if (options == null) options = new CommercialInstallOptions();

            Action<string> log = delegate(string msg)
            {
                if (onProgress != null && !string.IsNullOrEmpty(msg)) onProgress(msg);
            };

            string targetRoot;
            string valErr;
            if (!TryValidateInstallDirectory(options.TargetInstallDirectory, out targetRoot, out valErr))
            {
                res.SummaryMessage = valErr;
                return res;
            }
            res.InstalledDirectory = targetRoot;

            if (!options.SkipWindowsServiceRegistrationForSandboxTest && !AdminPrivilegeGuard.IsCurrentProcessElevated())
            {
                res.SummaryMessage = "Windows Administrator privileges are required to install WinSecurePC.";
                return res;
            }

            ExistingInstallDetection existing = options.SkipWindowsServiceRegistrationForSandboxTest
                ? DetectSandboxExistingInstall(targetRoot)
                : DetectExistingInstallation();

            bool sameDirInstall = existing.Found &&
                string.Equals(existing.InstallDirectory, targetRoot, StringComparison.OrdinalIgnoreCase);

            // 1. Cleanly stop and remove any previous running service/processes/binaries
            if (!options.SkipWindowsServiceRegistrationForSandboxTest)
            {
                log("Checking for active WinSecurePC processes and previous installations...");
                StopAllWinSecurePcProcessesAndService(existing.InstallDirectory, targetRoot, true, log);
            }

            if (existing.Found && !string.IsNullOrEmpty(existing.InstallDirectory) && Directory.Exists(existing.InstallDirectory))
            {
                res.PreviousVersionRemoved = true;
                string oldDataDir = Path.Combine(existing.InstallDirectory, "data");
                string newDataDir = Path.Combine(targetRoot, "data");

                if (options.PreserveExistingUserData)
                {
                    res.UserDataPreserved = true;
                    if (!sameDirInstall && Directory.Exists(oldDataDir))
                    {
                        log("Migrating existing security policies and PQC vault to " + targetRoot + "...");
                        MigrateRuntimeDataDirectory(oldDataDir, newDataDir);
                    }
                }
                else
                {
                    log("Performing clean install: purging previous tripwire decoys, firewall rules, and old state...");
                    TripwireAndSandboxEngine.PurgeAllDeployedArtifactsForUninstall(oldDataDir);
                    if (!existing.IsDeveloperWorkspace)
                    {
                        SafeDeleteSubdirectoryIfNonReparse(Path.Combine(existing.InstallDirectory, "data"));
                        SafeDeleteSubdirectoryIfNonReparse(Path.Combine(existing.InstallDirectory, "logs"));
                        SafeDeleteSubdirectoryIfNonReparse(Path.Combine(existing.InstallDirectory, "reports"));
                    }
                }

                if (!existing.IsDeveloperWorkspace)
                {
                    log("Removing previous application binaries from " + existing.InstallDirectory + "...");
                    RemoveInstalledProgramFilesOnly(existing.InstallDirectory);
                    if (!sameDirInstall)
                    {
                        TryDeleteDirectoryIfEmptyAndNonReparse(existing.InstallDirectory);
                    }
                }
                else
                {
                    log("Previous service pointed to developer workspace (" + existing.InstallDirectory + "); preserved source files untouched.");
                }

                if (!options.SkipWindowsServiceRegistrationForSandboxTest)
                {
                    RemoveShortcutsAndRegistryRegistrations();
                }
            }

            // Also ensure target bin & engine directories are clean of any retired DLLs before extraction
            if (!IsDeveloperSourceWorkspace(targetRoot) && Directory.Exists(targetRoot))
            {
                RemoveInstalledProgramFilesOnly(targetRoot);
            }

            // 2. Verify SHA-384 & extract payload archive
            log("Verifying SHA-384 cryptographic payload signature and extracting files...");
            int fileCount;
            long totalBytes;
            string extractErr;
            if (!TryExtractVerifiedPayloadZip(
                payloadZipBytes,
                expectedSha384Hex,
                targetRoot,
                options.PreserveExistingUserData,
                log,
                out fileCount,
                out totalBytes,
                out extractErr))
            {
                res.SummaryMessage = extractErr;
                return res;
            }

            res.ExtractedFilesCount = fileCount;
            res.ExtractedBytesTotal = totalBytes;

            // Ensure runtime directories exist (with AI/LLM strictly OFF by default on fresh installs)
            Directory.CreateDirectory(Path.Combine(targetRoot, "data"));
            Directory.CreateDirectory(Path.Combine(targetRoot, "logs"));
            Directory.CreateDirectory(Path.Combine(targetRoot, "reports"));

            // 3. Apply hardened commercial directory ACLs
            if (!options.SkipWindowsServiceRegistrationForSandboxTest)
            {
                log("Applying hardened Windows security ACLs to binaries and PQC vault directories...");
                ApplyCommercialInstallAcls(targetRoot);

                // 4. Register & start WinSecurePCService + System Tray startup
                string svcExe = Path.Combine(targetRoot, "bin", "WinSecurePC.Service.exe");
                string widgetExe = Path.Combine(targetRoot, "bin", "WinSecurePC.exe");
                string uninstExe = Path.Combine(targetRoot, "Uninstall.exe");

                log("Installing and starting WinSecurePCService (Automatic startup + crash recovery)...");
                string svcErr;
                if (!TryInstallAndStartWindowsService(svcExe, out svcErr))
                {
                    res.SummaryMessage = svcErr;
                    return res;
                }

                log("Registering System Tray auto-start and Windows Installed Apps uninstaller...");
                RegisterStartupAndUninstallRegistry(targetRoot, widgetExe, uninstExe, totalBytes);

                if (options.CreateStartMenuShortcuts)
                {
                    log("Creating Start Menu shortcuts...");
                    CreateStartMenuShortcuts(targetRoot, widgetExe, uninstExe);
                }

                if (options.CreateDesktopShortcut)
                {
                    log("Creating Desktop shortcut...");
                    CreateDesktopShortcut(targetRoot, widgetExe);
                }

                if (options.LaunchAfterInstall && File.Exists(widgetExe))
                {
                    log("Launching WinSecurePC in current user desktop session...");
                    LaunchDeElevatedViaExplorer(widgetExe);
                }
            }

            log("Installation complete.");
            res.Success = true;
            res.SummaryMessage = string.Format(
                CultureInfo.InvariantCulture,
                "WinSecurePC v{0} installed to {1} ({2} files, {3:N1} MB). Optional AI/GGUF models remain off until enabled.",
                AppConstants.Version,
                targetRoot,
                fileCount,
                totalBytes / (1024.0 * 1024.0));
            return res;
        }

        public static DeploymentOperationResult PerformCommercialUninstall(
            CommercialUninstallOptions options,
            Action<string> onProgress)
        {
            DeploymentOperationResult res = new DeploymentOperationResult();
            if (options == null) options = new CommercialUninstallOptions();

            Action<string> log = delegate(string msg)
            {
                if (onProgress != null && !string.IsNullOrEmpty(msg)) onProgress(msg);
            };

            string installDir = (options.InstallDirectory ?? "").Trim().Trim('"').TrimEnd('\\', '/');
            if (string.IsNullOrEmpty(installDir))
            {
                ExistingInstallDetection det = DetectExistingInstallation();
                installDir = det.InstallDirectory;
            }

            if (string.IsNullOrEmpty(installDir))
            {
                res.SummaryMessage = "Could not locate an installed WinSecurePC directory.";
                return res;
            }

            string canonRoot;
            string valErr;
            if (!TryValidateInstallDirectory(installDir, out canonRoot, out valErr))
            {
                res.SummaryMessage = "Refusing to uninstall invalid path: " + valErr;
                return res;
            }
            res.InstalledDirectory = canonRoot;

            if (!options.SkipOsServiceAndRegistryForSandboxTest && !AdminPrivilegeGuard.IsCurrentProcessElevated())
            {
                res.SummaryMessage = "Windows Administrator privileges are required to uninstall WinSecurePC.";
                return res;
            }

            // 1. Stop tray, managed llama-server, and WinSecurePCService (releasing dynamic WFP kernel session)
            if (!options.SkipOsServiceAndRegistryForSandboxTest)
            {
                log("Stopping WinSecurePC desktop dashboard, embedded runtime, and Windows Service...");
                StopAllWinSecurePcProcessesAndService(canonRoot, null, true, log);
            }

            // 2. Release any Emergency Lockdown & remove all WinSecurePC Windows Firewall rules + Tripwire decoys
            string dataDir = Path.Combine(canonRoot, "data");
            if (!options.SkipOsServiceAndRegistryForSandboxTest)
            {
                log("Releasing Windows Firewall rules and removing deployed multi-profile tripwire decoys...");
                bool elev;
                int closed;
                string fwMsg;
                WfpFirewallManager.TrySetWindowsFirewallEmergencyLockdown(false, out elev, out closed, out fwMsg);
                WfpFirewallManager.TryClearWinSecurePcFirewallRules(out elev);
            }

            int purgedDecoys = TripwireAndSandboxEngine.PurgeAllDeployedArtifactsForUninstall(
                dataDir,
                options.CustomDecoyRootOverrideForTest);
            if (purgedDecoys > 0)
            {
                log("Removed " + purgedDecoys + " deployed tripwire decoy file(s).");
            }

            // 3. Remove shortcuts, startup Run entries, and Windows Installed Apps registration
            if (!options.SkipOsServiceAndRegistryForSandboxTest)
            {
                log("Removing Windows Startup entries, shortcuts, and Installed Apps registration...");
                RemoveShortcutsAndRegistryRegistrations();
            }

            // 4. Remove application files (protecting developer workspaces!)
            if (IsDeveloperSourceWorkspace(canonRoot))
            {
                log("Target path is a developer source workspace; service & shortcuts removed without deleting source files.");
            }
            else if (Directory.Exists(canonRoot))
            {
                log("Removing installed program binaries...");
                RemoveInstalledProgramFilesOnly(canonRoot);

                if (options.PurgeSavedDataAndLogs)
                {
                    log("Purging saved security policies, logs, reports, and PQC database...");
                    SafeDeleteSubdirectoryIfNonReparse(Path.Combine(canonRoot, "data"));
                    SafeDeleteSubdirectoryIfNonReparse(Path.Combine(canonRoot, "logs"));
                    SafeDeleteSubdirectoryIfNonReparse(Path.Combine(canonRoot, "reports"));

                    if (!options.SkipOsServiceAndRegistryForSandboxTest)
                    {
                        string localUserDir = Path.Combine(
                            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData) ?? "",
                            "WinSecurePC");
                        if (!string.IsNullOrEmpty(localUserDir) && Directory.Exists(localUserDir))
                        {
                            SafeDeleteSubdirectoryIfNonReparse(localUserDir);
                        }
                    }

                    TryDeleteDirectoryRecursiveNonReparse(canonRoot);
                }
                else
                {
                    res.UserDataPreserved = true;
                    // Remove static bundled GeoIP/world map binaries so only user policies/logs remain if any
                    for (int i = 0; i < StaticBundledDataFiles.Length; i++)
                    {
                        string sf = Path.Combine(dataDir, StaticBundledDataFiles[i]);
                        SafeDeleteFileIfNonReparse(sf);
                    }
                    TryDeleteDirectoryIfEmptyAndNonReparse(dataDir);
                    TryDeleteDirectoryIfEmptyAndNonReparse(Path.Combine(canonRoot, "logs"));
                    TryDeleteDirectoryIfEmptyAndNonReparse(Path.Combine(canonRoot, "reports"));
                    TryDeleteDirectoryIfEmptyAndNonReparse(canonRoot);
                }
            }

            log("Uninstallation complete.");
            res.Success = true;
            res.PreviousVersionRemoved = true;
            res.SummaryMessage = options.PurgeSavedDataAndLogs
                ? "WinSecurePC and all local data, policies, firewall rules, and tripwires have been completely removed."
                : "WinSecurePC service, binaries, shortcuts, firewall rules, and tripwires were removed (saved policies/logs retained).";
            return res;
        }

        /// <summary>
        /// Copies Uninstall.exe into an Administrator/SYSTEM-only directory inside %SystemRoot%\Temp
        /// and relaunches from there so zero files inside the installation folder remain locked during removal.
        /// </summary>
        public static bool TryBounceUninstallerToProtectedSystemTemp(string currentExePath, string installDir, string[] originalArgs)
        {
            try
            {
                if (string.IsNullOrEmpty(currentExePath) || !File.Exists(currentExePath)) return false;
                string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
                if (string.IsNullOrEmpty(winDir)) winDir = @"C:\Windows";
                string sysTempRoot = Path.Combine(winDir, "Temp");
                if (!Directory.Exists(sysTempRoot)) sysTempRoot = Path.GetTempPath();

                string bounceDir = Path.Combine(sysTempRoot, "WinSecurePC-Uninst-" + Guid.NewGuid().ToString("N").Substring(0, 12));
                DirectoryInfo di = Directory.CreateDirectory(bounceDir);
                EnforceSystemAndAdminsOnlyAcl(di.FullName);

                string bouncedExe = Path.Combine(bounceDir, "Uninstall.exe");
                File.Copy(currentExePath, bouncedExe, true);

                // Schedule cleanup of temporary bounce binary & folder on next OS reboot
                MoveFileExW(bouncedExe, null, MOVEFILE_DELAY_UNTIL_REBOOT);
                MoveFileExW(bounceDir, null, MOVEFILE_DELAY_UNTIL_REBOOT);

                StringBuilder argSb = new StringBuilder();
                argSb.Append("--bounced-install-dir ");
                argSb.Append(QuoteCliArgument(installDir));
                if (originalArgs != null)
                {
                    for (int i = 0; i < originalArgs.Length; i++)
                    {
                        if (!string.IsNullOrEmpty(originalArgs[i]))
                        {
                            argSb.Append(' ');
                            argSb.Append(QuoteCliArgument(originalArgs[i]));
                        }
                    }
                }

                ProcessStartInfo psi = new ProcessStartInfo
                {
                    FileName = bouncedExe,
                    Arguments = argSb.ToString(),
                    WorkingDirectory = sysTempRoot,
                    UseShellExecute = false
                };
                Process.Start(psi);
                return true;
            }
            catch
            {
                return false;
            }
        }

        private static ExistingInstallDetection DetectSandboxExistingInstall(string targetRoot)
        {
            ExistingInstallDetection det = new ExistingInstallDetection();
            if (Directory.Exists(targetRoot) &&
                (File.Exists(Path.Combine(targetRoot, "Uninstall.exe")) ||
                 File.Exists(Path.Combine(targetRoot, "bin", "WinSecurePC.exe"))))
            {
                det.Found = true;
                det.InstallDirectory = targetRoot;
                det.DetectedVersion = "Existing Sandbox Build";
                det.IsDeveloperWorkspace = IsDeveloperSourceWorkspace(targetRoot);
            }
            return det;
        }

        public static void StopAllWinSecurePcProcessesAndService(
            string oldInstallDir,
            string newInstallDir,
            bool deleteServiceAfterStop,
            Action<string> log)
        {
            // 1. Stop WinSecurePCService first so UserSessionTrayWatchdog does not respawn WinSecurePC.exe
            try
            {
                int svcPid = QueryServiceProcessId(AppConstants.ServiceName);
                using (ServiceController sc = new ServiceController(AppConstants.ServiceName))
                {
                    ServiceControllerStatus st = sc.Status;
                    if (st != ServiceControllerStatus.Stopped && st != ServiceControllerStatus.StopPending)
                    {
                        if (log != null) log("Stopping WinSecurePCService...");
                        sc.Stop();
                    }
                    try
                    {
                        sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(10));
                    }
                    catch { }
                }

                if (svcPid > 4)
                {
                    try
                    {
                        Process sp = Process.GetProcessById(svcPid);
                        if (!sp.WaitForExit(4000))
                        {
                            sp.Kill();
                            sp.WaitForExit(2000);
                        }
                    }
                    catch { }
                }
            }
            catch { }

            if (deleteServiceAfterStop)
            {
                string scExe = Path.Combine(Environment.SystemDirectory, "sc.exe");
                if (File.Exists(scExe))
                {
                    RunNonShellTool(scExe, "delete " + AppConstants.ServiceName, 5000);
                }
            }

            // 2. Stop running WinSecurePC UI / Service processes
            string[] ownProcNames = new string[] { "WinSecurePC", "WinSecurePC.Service" };
            int selfPid = Process.GetCurrentProcess().Id;
            for (int n = 0; n < ownProcNames.Length; n++)
            {
                try
                {
                    Process[] procs = Process.GetProcessesByName(ownProcNames[n]);
                    for (int i = 0; i < procs.Length; i++)
                    {
                        Process p = procs[i];
                        try
                        {
                            if (p.Id == selfPid) continue;
                            p.Kill();
                            p.WaitForExit(3000);
                        }
                        catch { }
                        finally { p.Dispose(); }
                    }
                }
                catch { }
            }

            // 3. Stop llama-server.exe ONLY if its executable lives inside oldInstallDir or newInstallDir
            try
            {
                Process[] llamas = Process.GetProcessesByName("llama-server");
                for (int i = 0; i < llamas.Length; i++)
                {
                    Process lp = llamas[i];
                    try
                    {
                        string lPath = "";
                        try { lPath = lp.MainModule != null ? lp.MainModule.FileName : ""; } catch { }
                        if (IsPathInsideDirectory(lPath, oldInstallDir) || IsPathInsideDirectory(lPath, newInstallDir))
                        {
                            lp.Kill();
                            lp.WaitForExit(3000);
                        }
                    }
                    catch { }
                    finally { lp.Dispose(); }
                }
            }
            catch { }

            Thread.Sleep(350);
        }

        private static int QueryServiceProcessId(string serviceName)
        {
            try
            {
                using (ManagementObjectSearcher mos = new ManagementObjectSearcher(
                    "SELECT ProcessId FROM Win32_Service WHERE Name = '" + serviceName.Replace("'", "") + "'"))
                {
                    foreach (ManagementObject mo in mos.Get())
                    {
                        object v = mo["ProcessId"];
                        if (v != null) return Convert.ToInt32(v, CultureInfo.InvariantCulture);
                    }
                }
            }
            catch { }
            return 0;
        }

        private static bool IsPathInsideDirectory(string filePath, string rootDir)
        {
            if (string.IsNullOrWhiteSpace(filePath) || string.IsNullOrWhiteSpace(rootDir)) return false;
            try
            {
                string fp = Path.GetFullPath(filePath);
                string rd = Path.GetFullPath(rootDir).TrimEnd('\\', '/') + Path.DirectorySeparatorChar;
                return fp.StartsWith(rd, StringComparison.OrdinalIgnoreCase);
            }
            catch
            {
                return false;
            }
        }

        private static void MigrateRuntimeDataDirectory(string sourceDataDir, string destDataDir)
        {
            if (!Directory.Exists(sourceDataDir) || IsReparsePoint(sourceDataDir)) return;
            Directory.CreateDirectory(destDataDir);
            CopyDirectoryRecursiveNonReparse(sourceDataDir, destDataDir, true);
        }

        private static void CopyDirectoryRecursiveNonReparse(string srcDir, string dstDir, bool skipStaticMapFiles)
        {
            if (!Directory.Exists(srcDir) || IsReparsePoint(srcDir)) return;
            Directory.CreateDirectory(dstDir);

            string[] files = Directory.GetFiles(srcDir);
            for (int i = 0; i < files.Length; i++)
            {
                string sf = files[i];
                if (IsReparsePoint(sf)) continue;
                string name = Path.GetFileName(sf);
                if (skipStaticMapFiles && IsStaticBundledDataFile(name)) continue;
                string df = Path.Combine(dstDir, name);
                try
                {
                    File.Copy(sf, df, true);
                }
                catch { }
            }

            string[] dirs = Directory.GetDirectories(srcDir);
            for (int i = 0; i < dirs.Length; i++)
            {
                string sd = dirs[i];
                if (IsReparsePoint(sd)) continue;
                string name = Path.GetFileName(sd);
                CopyDirectoryRecursiveNonReparse(sd, Path.Combine(dstDir, name), false);
            }
        }

        private static void RemoveInstalledProgramFilesOnly(string installRoot)
        {
            if (string.IsNullOrEmpty(installRoot) || !Directory.Exists(installRoot) || IsReparsePoint(installRoot)) return;
            if (IsDeveloperSourceWorkspace(installRoot)) return;

            SafeDeleteSubdirectoryIfNonReparse(Path.Combine(installRoot, "bin"));
            SafeDeleteSubdirectoryIfNonReparse(Path.Combine(installRoot, "engine"));
            SafeDeleteSubdirectoryIfNonReparse(Path.Combine(installRoot, "assets"));
            SafeDeleteSubdirectoryIfNonReparse(Path.Combine(installRoot, "ReportTemplates"));

            SafeDeleteFileIfNonReparse(Path.Combine(installRoot, "Uninstall.exe"));
            SafeDeleteFileIfNonReparse(Path.Combine(installRoot, "LICENSE"));
            SafeDeleteFileIfNonReparse(Path.Combine(installRoot, "README.md"));
            SafeDeleteFileIfNonReparse(Path.Combine(installRoot, "CHANGELOG.md"));
        }

        private static void SafeDeleteFileIfNonReparse(string filePath)
        {
            try
            {
                if (!string.IsNullOrEmpty(filePath) && File.Exists(filePath) && !IsReparsePoint(filePath))
                {
                    File.SetAttributes(filePath, FileAttributes.Normal);
                    File.Delete(filePath);
                }
            }
            catch { }
        }

        private static void SafeDeleteSubdirectoryIfNonReparse(string subDir)
        {
            if (string.IsNullOrEmpty(subDir) || !Directory.Exists(subDir) || IsReparsePoint(subDir)) return;
            TryDeleteDirectoryRecursiveNonReparse(subDir);
        }

        private static void TryDeleteDirectoryRecursiveNonReparse(string dirPath)
        {
            if (string.IsNullOrEmpty(dirPath) || !Directory.Exists(dirPath) || IsReparsePoint(dirPath)) return;
            try
            {
                string[] files = Directory.GetFiles(dirPath);
                for (int i = 0; i < files.Length; i++)
                {
                    SafeDeleteFileIfNonReparse(files[i]);
                }

                string[] subDirs = Directory.GetDirectories(dirPath);
                for (int i = 0; i < subDirs.Length; i++)
                {
                    if (IsReparsePoint(subDirs[i])) continue;
                    TryDeleteDirectoryRecursiveNonReparse(subDirs[i]);
                }

                if (Directory.GetFileSystemEntries(dirPath).Length == 0)
                {
                    File.SetAttributes(dirPath, FileAttributes.Normal);
                    Directory.Delete(dirPath, false);
                }
            }
            catch { }
        }

        private static void TryDeleteDirectoryIfEmptyAndNonReparse(string dirPath)
        {
            try
            {
                if (!string.IsNullOrEmpty(dirPath) && Directory.Exists(dirPath) && !IsReparsePoint(dirPath))
                {
                    if (Directory.GetFileSystemEntries(dirPath).Length == 0)
                    {
                        Directory.Delete(dirPath, false);
                    }
                }
            }
            catch { }
        }

        public static void ApplyCommercialInstallAcls(string targetRoot)
        {
            if (string.IsNullOrEmpty(targetRoot) || !Directory.Exists(targetRoot)) return;
            if (!AdminPrivilegeGuard.IsCurrentProcessElevated()) return;

            // Root & static/executable directories: SYSTEM + Administrators FullControl; Users ReadAndExecute
            AdminPrivilegeGuard.EnforceReadOnlyForStandardUsers(targetRoot);
            AdminPrivilegeGuard.EnforceReadOnlyForStandardUsers(Path.Combine(targetRoot, "bin"));
            AdminPrivilegeGuard.EnforceReadOnlyForStandardUsers(Path.Combine(targetRoot, "engine"));
            AdminPrivilegeGuard.EnforceReadOnlyForStandardUsers(Path.Combine(targetRoot, "assets"));
            AdminPrivilegeGuard.EnforceReadOnlyForStandardUsers(Path.Combine(targetRoot, "ReportTemplates"));
            AdminPrivilegeGuard.EnforceReadOnlyForStandardUsers(Path.Combine(targetRoot, "data"));

            // Sensitive PQC keys, telemetry vault, sandbox, and service logs: strictly SYSTEM + Administrators ONLY
            string[] privilegedDirs = new string[]
            {
                Path.Combine(targetRoot, "data", "keys"),
                Path.Combine(targetRoot, "data", "pqc-telemetry"),
                Path.Combine(targetRoot, "data", "threat-vault"),
                Path.Combine(targetRoot, "data", "llm-sandbox"),
                Path.Combine(targetRoot, "logs"),
                Path.Combine(targetRoot, "reports")
            };

            for (int i = 0; i < privilegedDirs.Length; i++)
            {
                Directory.CreateDirectory(privilegedDirs[i]);
                EnforceSystemAndAdminsOnlyAcl(privilegedDirs[i]);
            }
        }

        public static void EnforceSystemAndAdminsOnlyAcl(string directoryPath)
        {
            if (string.IsNullOrEmpty(directoryPath) || !Directory.Exists(directoryPath)) return;
            if (!AdminPrivilegeGuard.IsCurrentProcessElevated()) return;
            try
            {
                DirectoryInfo di = new DirectoryInfo(directoryPath);
                DirectorySecurity ds = new DirectorySecurity();
                ds.SetAccessRuleProtection(true, false);

                InheritanceFlags inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
                ds.AddAccessRule(new FileSystemAccessRule(
                    new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                    FileSystemRights.FullControl,
                    inherit,
                    PropagationFlags.None,
                    AccessControlType.Allow));
                ds.AddAccessRule(new FileSystemAccessRule(
                    new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                    FileSystemRights.FullControl,
                    inherit,
                    PropagationFlags.None,
                    AccessControlType.Allow));

                di.SetAccessControl(ds);
            }
            catch { }
        }

        public static bool TryInstallAndStartWindowsService(string serviceExePath, out string errorMessage)
        {
            errorMessage = null;
            if (string.IsNullOrEmpty(serviceExePath) || !File.Exists(serviceExePath))
            {
                errorMessage = "Service executable not found at: " + serviceExePath;
                return false;
            }

            string scExe = Path.Combine(Environment.SystemDirectory, "sc.exe");
            if (!File.Exists(scExe))
            {
                errorMessage = "Windows Service Controller (sc.exe) not found.";
                return false;
            }

            // Ensure any previous registration is fully gone
            RunNonShellTool(scExe, "delete " + AppConstants.ServiceName, 5000);
            Thread.Sleep(300);

            string createArgs = string.Format(
                CultureInfo.InvariantCulture,
                "create {0} binPath= \"\\\"{1}\\\"\" start= auto DisplayName= \"WinSecurePC Firewall & GeoIP Guard\"",
                AppConstants.ServiceName,
                serviceExePath);

            int createRc = RunNonShellTool(scExe, createArgs, 8000);
            if (createRc != 0)
            {
                // Retry once after brief SCM settle delay if service was marked for deletion
                Thread.Sleep(1200);
                createRc = RunNonShellTool(scExe, createArgs, 8000);
                if (createRc != 0)
                {
                    errorMessage = "Failed to register WinSecurePCService with Windows SCM (exit code " + createRc + ").";
                    return false;
                }
            }

            RunNonShellTool(
                scExe,
                "description " + AppConstants.ServiceName + " \"Enforces offline GeoIP & TLD WFP blocks, PQC telemetry protection, and Threat Vault monitoring for WinSecurePC.\"",
                5000);

            RunNonShellTool(
                scExe,
                "failure " + AppConstants.ServiceName + " reset= 86400 actions= restart/5000/restart/5000/restart/5000",
                5000);

            try
            {
                using (ServiceController sc = new ServiceController(AppConstants.ServiceName))
                {
                    sc.Start();
                    sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(12));
                }
                return true;
            }
            catch (Exception ex)
            {
                errorMessage = "WinSecurePCService registered but failed to reach Running state: " + ex.Message;
                return false;
            }
        }

        public static void RegisterStartupAndUninstallRegistry(
            string installRoot,
            string widgetExePath,
            string uninstallExePath,
            long installedBytes)
        {
            string startupCmd = "\"" + widgetExePath + "\" --startup";

            try
            {
                using (RegistryKey runLm = Registry.LocalMachine.CreateSubKey(RunRegistrySubKey))
                {
                    if (runLm != null)
                    {
                        runLm.SetValue(RunRegistryValueName, startupCmd, RegistryValueKind.String);
                    }
                }
            }
            catch { }

            // Remove duplicate HKCU Run entry so Windows does not spawn two startup instances
            try
            {
                using (RegistryKey runCu = Registry.CurrentUser.OpenSubKey(RunRegistrySubKey, true))
                {
                    if (runCu != null) runCu.DeleteValue(RunRegistryValueName, false);
                }
            }
            catch { }

            try
            {
                using (RegistryKey uninst = Registry.LocalMachine.CreateSubKey(UninstallRegistrySubKey))
                {
                    if (uninst != null)
                    {
                        int estKb = (int)Math.Max(1024L, installedBytes / 1024L);
                        uninst.SetValue("DisplayName", DisplayTitle, RegistryValueKind.String);
                        uninst.SetValue("DisplayVersion", AppConstants.Version, RegistryValueKind.String);
                        uninst.SetValue("Publisher", PublisherName, RegistryValueKind.String);
                        uninst.SetValue("DisplayIcon", widgetExePath + ",0", RegistryValueKind.String);
                        uninst.SetValue("InstallLocation", installRoot, RegistryValueKind.String);
                        uninst.SetValue("UninstallString", "\"" + uninstallExePath + "\"", RegistryValueKind.String);
                        uninst.SetValue("QuietUninstallString", "\"" + uninstallExePath + "\" --silent", RegistryValueKind.String);
                        uninst.SetValue("InstallDate", DateTime.Now.ToString("yyyyMMdd", CultureInfo.InvariantCulture), RegistryValueKind.String);
                        uninst.SetValue("EstimatedSize", estKb, RegistryValueKind.DWord);
                        uninst.SetValue("NoModify", 1, RegistryValueKind.DWord);
                        uninst.SetValue("NoRepair", 1, RegistryValueKind.DWord);
                    }
                }
            }
            catch { }
        }

        public static void RemoveShortcutsAndRegistryRegistrations()
        {
            try
            {
                using (RegistryKey runLm = Registry.LocalMachine.OpenSubKey(RunRegistrySubKey, true))
                {
                    if (runLm != null) runLm.DeleteValue(RunRegistryValueName, false);
                }
            }
            catch { }

            try
            {
                using (RegistryKey runCu = Registry.CurrentUser.OpenSubKey(RunRegistrySubKey, true))
                {
                    if (runCu != null) runCu.DeleteValue(RunRegistryValueName, false);
                }
            }
            catch { }

            try
            {
                Registry.LocalMachine.DeleteSubKeyTree(UninstallRegistrySubKey, false);
            }
            catch { }

            // Remove Start Menu & Desktop shortcuts
            try
            {
                string commonPrograms = Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms);
                if (!string.IsNullOrEmpty(commonPrograms))
                {
                    string smFolder = Path.Combine(commonPrograms, "WinSecurePC");
                    if (Directory.Exists(smFolder) && !IsReparsePoint(smFolder))
                    {
                        TryDeleteDirectoryRecursiveNonReparse(smFolder);
                    }
                    SafeDeleteFileIfNonReparse(Path.Combine(commonPrograms, "WinSecurePC.lnk"));
                }
            }
            catch { }

            try
            {
                string commonDesktop = Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory);
                if (!string.IsNullOrEmpty(commonDesktop))
                {
                    SafeDeleteFileIfNonReparse(Path.Combine(commonDesktop, "WinSecurePC.lnk"));
                }
            }
            catch { }

            try
            {
                string userDesktop = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
                if (!string.IsNullOrEmpty(userDesktop))
                {
                    SafeDeleteFileIfNonReparse(Path.Combine(userDesktop, "WinSecurePC.lnk"));
                }
            }
            catch { }

            try
            {
                string startupFolder = Environment.GetFolderPath(Environment.SpecialFolder.Startup);
                if (!string.IsNullOrEmpty(startupFolder))
                {
                    SafeDeleteFileIfNonReparse(Path.Combine(startupFolder, "WinSecurePC.lnk"));
                }
            }
            catch { }
        }

        public static void CreateStartMenuShortcuts(string installRoot, string widgetExePath, string uninstallExePath)
        {
            try
            {
                string commonPrograms = Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms);
                if (string.IsNullOrEmpty(commonPrograms)) return;

                string folder = Path.Combine(commonPrograms, "WinSecurePC");
                Directory.CreateDirectory(folder);
                string icoPath = Path.Combine(installRoot, "assets", "winsecurepc.ico");

                CreateShellShortcut(
                    Path.Combine(folder, "WinSecurePC.lnk"),
                    widgetExePath,
                    "",
                    Path.GetDirectoryName(widgetExePath),
                    "Launch WinSecurePC Endpoint Firewall & Threat Defense Dashboard",
                    File.Exists(icoPath) ? icoPath : (widgetExePath + ",0"));

                if (File.Exists(uninstallExePath))
                {
                    CreateShellShortcut(
                        Path.Combine(folder, "Uninstall WinSecurePC.lnk"),
                        uninstallExePath,
                        "",
                        installRoot,
                        "Uninstall WinSecurePC",
                        File.Exists(icoPath) ? icoPath : (uninstallExePath + ",0"));
                }
            }
            catch { }
        }

        public static void CreateDesktopShortcut(string installRoot, string widgetExePath)
        {
            try
            {
                string commonDesktop = Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory);
                if (string.IsNullOrEmpty(commonDesktop))
                {
                    commonDesktop = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
                }
                if (string.IsNullOrEmpty(commonDesktop)) return;

                string icoPath = Path.Combine(installRoot, "assets", "winsecurepc.ico");
                CreateShellShortcut(
                    Path.Combine(commonDesktop, "WinSecurePC.lnk"),
                    widgetExePath,
                    "",
                    Path.GetDirectoryName(widgetExePath),
                    "Launch WinSecurePC Endpoint Firewall & Threat Defense Dashboard",
                    File.Exists(icoPath) ? icoPath : (widgetExePath + ",0"));
            }
            catch { }
        }

        public static void CreateShellShortcut(
            string shortcutLnkPath,
            string targetExePath,
            string arguments,
            string workingDirectory,
            string description,
            string iconLocation)
        {
            if (string.IsNullOrEmpty(shortcutLnkPath) || string.IsNullOrEmpty(targetExePath)) return;
            object shell = null;
            object shortcut = null;
            try
            {
                Type shellType = Type.GetTypeFromProgID("WScript.Shell");
                if (shellType == null) return;
                shell = Activator.CreateInstance(shellType);
                shortcut = shellType.InvokeMember("CreateShortcut", BindingFlags.InvokeMethod, null, shell, new object[] { shortcutLnkPath });
                if (shortcut == null) return;

                Type scType = shortcut.GetType();
                scType.InvokeMember("TargetPath", BindingFlags.SetProperty, null, shortcut, new object[] { targetExePath });
                scType.InvokeMember("Arguments", BindingFlags.SetProperty, null, shortcut, new object[] { arguments ?? "" });
                if (!string.IsNullOrEmpty(workingDirectory))
                {
                    scType.InvokeMember("WorkingDirectory", BindingFlags.SetProperty, null, shortcut, new object[] { workingDirectory });
                }
                if (!string.IsNullOrEmpty(description))
                {
                    scType.InvokeMember("Description", BindingFlags.SetProperty, null, shortcut, new object[] { description });
                }
                if (!string.IsNullOrEmpty(iconLocation))
                {
                    scType.InvokeMember("IconLocation", BindingFlags.SetProperty, null, shortcut, new object[] { iconLocation });
                }
                scType.InvokeMember("Save", BindingFlags.InvokeMethod, null, shortcut, null);
            }
            catch { }
            finally
            {
                if (shortcut != null && Marshal.IsComObject(shortcut)) Marshal.ReleaseComObject(shortcut);
                if (shell != null && Marshal.IsComObject(shell)) Marshal.ReleaseComObject(shell);
            }
        }

        public static void LaunchDeElevatedViaExplorer(string targetExePath)
        {
            if (string.IsNullOrEmpty(targetExePath) || !File.Exists(targetExePath)) return;
            try
            {
                string explorerExe = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows) ?? @"C:\Windows", "explorer.exe");
                if (File.Exists(explorerExe))
                {
                    ProcessStartInfo psi = new ProcessStartInfo
                    {
                        FileName = explorerExe,
                        Arguments = QuoteCliArgument(targetExePath),
                        WorkingDirectory = Path.GetDirectoryName(targetExePath) ?? "",
                        UseShellExecute = false
                    };
                    Process.Start(psi);
                }
            }
            catch { }
        }

        public static string QuoteCliArgument(string arg)
        {
            if (string.IsNullOrEmpty(arg)) return "\"\"";
            return "\"" + arg.Replace("\"", "\\\"") + "\"";
        }

        private static int RunNonShellTool(string exePath, string arguments, int timeoutMs)
        {
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo
                {
                    FileName = exePath,
                    Arguments = arguments,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                };
                using (Process p = Process.Start(psi))
                {
                    if (p == null) return -1;
                    // Drain pipes asynchronously to prevent any 64 KiB pipe deadlock
                    ThreadPool.QueueUserWorkItem(delegate { try { p.StandardOutput.ReadToEnd(); } catch { } });
                    ThreadPool.QueueUserWorkItem(delegate { try { p.StandardError.ReadToEnd(); } catch { } });
                    if (!p.WaitForExit(timeoutMs))
                    {
                        try { p.Kill(); } catch { }
                        return -2;
                    }
                    return p.ExitCode;
                }
            }
            catch
            {
                return -1;
            }
        }

        private static bool ConstantTimeAsciiEquals(string a, string b)
        {
            if (a == null || b == null || a.Length != b.Length) return false;
            int diff = 0;
            for (int i = 0; i < a.Length; i++)
            {
                diff |= a[i] ^ b[i];
            }
            return diff == 0;
        }
    }
}
