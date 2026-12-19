using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace WinSecurePC.Core
{
    public sealed class BinaryTrustVerdict
    {
        public string FilePath { get; set; }
        public string FileName { get; set; }
        public bool FileExists { get; set; }
        public long FileSizeBytes { get; set; }
        public string Sha256Hex { get; set; }
        public string FileVersion { get; set; }
        public string CompanyName { get; set; }

        public bool IsTrustedSignature { get; set; }
        public bool IsEmbeddedSigned { get; set; }
        public bool IsCatalogSigned { get; set; }
        public string CatalogFileName { get; set; }
        public string CatalogFilePath { get; set; }

        public bool IsMicrosoftRootVerified { get; set; }
        public bool ClaimsMicrosoftIdentity { get; set; }
        public bool IsInWindowsSystemDirectory { get; set; }
        public bool IsUserWritablePath { get; set; }

        public bool HasCertPaddingAnomaly { get; set; }
        public bool UsesWeakDigestAlgorithm { get; set; }
        public bool IsSignatureForgedOrTampered { get; set; }
        public string ForgeryAlertReason { get; set; }

        public string SignerSubject { get; set; }
        public string SignerIssuer { get; set; }
        public string RootSubject { get; set; }
        public string SignerThumbprint { get; set; }
        public string SignatureAlgorithm { get; set; }
        public string WinVerifyTrustHex { get; set; }
        public string TrustBadge { get; set; }
        public string SummaryLine { get; set; }

        public BinaryTrustVerdict()
        {
            FilePath = "";
            FileName = "";
            Sha256Hex = "";
            FileVersion = "—";
            CompanyName = "";
            CatalogFileName = "";
            CatalogFilePath = "";
            ForgeryAlertReason = "";
            SignerSubject = "";
            SignerIssuer = "";
            RootSubject = "";
            SignerThumbprint = "";
            SignatureAlgorithm = "";
            WinVerifyTrustHex = "0x800B0100";
            TrustBadge = "UNSIGNED";
            SummaryLine = "Unverified";
        }
    }

    public sealed class ProcessModuleIntegrityReport
    {
        public int ProcessId { get; set; }
        public int TotalModules { get; set; }
        public int MicrosoftVerifiedCount { get; set; }
        public int CatalogVerifiedCount { get; set; }
        public int ThirdPartySignedCount { get; set; }
        public int UnsignedCount { get; set; }
        public int ForgedOrTamperedCount { get; set; }
        public int UserWritableModuleCount { get; set; }
        public List<string> SuspiciousModules { get; set; }
        public string SummaryLine { get; set; }

        public ProcessModuleIntegrityReport()
        {
            SuspiciousModules = new List<string>();
            SummaryLine = "No loaded modules enumerated.";
        }
    }

    /// <summary>
    /// Cryptographic Binary Integrity, Official Microsoft Security Catalog (.cat) SHA-256 Hash Checker,
    /// Anti-Cloning Microsoft Root Pin Verifier (CERT_CHAIN_POLICY_MICROSOFT_ROOT), CVE-2013-3900
    /// Authenticode Padding Inspector, and In-Memory Process Module Injection Scanner.
    /// Operates 100% deterministically without requiring an LLM connection.
    /// </summary>
    public static class BinaryTrustVerifier
    {
        private static readonly Guid WINTRUST_ACTION_GENERIC_VERIFY_V2 = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

        private const uint WTD_UI_NONE = 2;
        private const uint WTD_REVOKE_NONE = 0;
        private const uint WTD_REVOKE_WHOLECHAIN = 1;
        private const uint WTD_CHOICE_FILE = 1;
        private const uint WTD_CHOICE_CATALOG = 2;
        private const uint WTD_STATEACTION_IGNORE = 0;
        private const uint WTD_STATEACTION_VERIFY = 1;
        private const uint WTD_STATEACTION_CLOSE = 2;
        private const uint WTD_CACHE_ONLY_URL_RETRIEVAL = 0x00001000;
        private const uint WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT = 0x00000080;

        // crypt32.dll CERT_CHAIN_POLICY_MICROSOFT_ROOT = (LPCSTR)7
        // wincrypt.h: 0x00010000 = ENABLE_TEST_ROOT_FLAG (must NOT be enabled!); 0x00020000 = CHECK_APPLICATION_ROOT_FLAG (Microsoft Root CA 2011)
        private static readonly IntPtr CERT_CHAIN_POLICY_MICROSOFT_ROOT = new IntPtr(7);
        private const uint MICROSOFT_ROOT_CERT_CHAIN_POLICY_CHECK_APPLICATION_ROOT_FLAG = 0x00020000;

        private const uint TH32CS_SNAPMODULE = 0x00000008;
        private const uint TH32CS_SNAPMODULE32 = 0x00000010;

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WINTRUST_FILE_INFO
        {
            public uint cbStruct;
            public IntPtr pcwszFilePath;
            public IntPtr hFile;
            public IntPtr pgKnownSubject;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WINTRUST_CATALOG_INFO
        {
            public uint cbStruct;
            public uint dwCatalogVersion;
            public IntPtr pcwszCatalogFilePath;
            public IntPtr pcwszMemberTag;
            public IntPtr pcwszMemberFilePath;
            public IntPtr hMemberFile;
            public IntPtr pbCalculatedFileHash;
            public uint cbCalculatedFileHash;
            public IntPtr pcCatalogContext;
            public IntPtr hCatAdmin;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WINTRUST_DATA
        {
            public uint cbStruct;
            public IntPtr pPolicyCallbackData;
            public IntPtr pSIPClientData;
            public uint dwUIChoice;
            public uint fdwRevocationChecks;
            public uint dwUnionChoice;
            public IntPtr pUnionData;
            public uint dwStateAction;
            public IntPtr hWVTStateData;
            public IntPtr pwszURLReference;
            public uint dwProvFlags;
            public uint dwUIContext;
            public IntPtr pSignatureSettings;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct CATALOG_INFO
        {
            public uint cbStruct;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
            public string wszCatalogFile;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct CERT_CHAIN_POLICY_PARA
        {
            public uint cbSize;
            public uint dwFlags;
            public IntPtr pvExtraPolicyPara;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct CERT_CHAIN_POLICY_STATUS
        {
            public uint cbSize;
            public uint dwError;
            public int lChainIndex;
            public int lElementIndex;
            public IntPtr pvExtraPolicyStatus;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct MODULEENTRY32W
        {
            public uint dwSize;
            public uint th32ModuleID;
            public uint th32ProcessID;
            public uint GlblcntUsage;
            public uint ProccntUsage;
            public IntPtr modBaseAddr;
            public uint modBaseSize;
            public IntPtr hModule;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
            public string szModule;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
            public string szExePath;
        }

        [DllImport("wintrust.dll", ExactSpelling = true, PreserveSig = true, CharSet = CharSet.Unicode)]
        private static extern uint WinVerifyTrust(
            IntPtr hwnd,
            [MarshalAs(UnmanagedType.LPStruct)] Guid pgActionID,
            ref WINTRUST_DATA pWVTData);

        [DllImport("wintrust.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool CryptCATAdminAcquireContext2(
            out IntPtr phCatAdmin,
            IntPtr pgSubsystem,
            [MarshalAs(UnmanagedType.LPWStr)] string pwszHashAlgorithm,
            IntPtr pStrongHashPolicy,
            uint dwFlags);

        [DllImport("wintrust.dll", SetLastError = true)]
        private static extern bool CryptCATAdminAcquireContext(
            out IntPtr phCatAdmin,
            IntPtr pgSubsystem,
            uint dwFlags);

        [DllImport("wintrust.dll", SetLastError = true)]
        private static extern bool CryptCATAdminCalcHashFromFileHandle2(
            IntPtr hCatAdmin,
            IntPtr hFile,
            ref uint pcbHash,
            byte[] pbHash,
            uint dwFlags);

        [DllImport("wintrust.dll", SetLastError = true)]
        private static extern bool CryptCATAdminCalcHashFromFileHandle(
            IntPtr hFile,
            ref uint pcbHash,
            byte[] pbHash,
            uint dwFlags);

        [DllImport("wintrust.dll", SetLastError = true)]
        private static extern IntPtr CryptCATAdminEnumCatalogFromHash(
            IntPtr hCatAdmin,
            byte[] pbHash,
            uint cbHash,
            uint dwFlags,
            ref IntPtr phPrevCatInfo);

        [DllImport("wintrust.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool CryptCATCatalogInfoFromContext(
            IntPtr hCatInfo,
            ref CATALOG_INFO psCatInfo,
            uint dwFlags);

        [DllImport("wintrust.dll", SetLastError = true)]
        private static extern bool CryptCATAdminReleaseCatalogContext(
            IntPtr hCatAdmin,
            IntPtr hCatInfo,
            uint dwFlags);

        [DllImport("wintrust.dll", SetLastError = true)]
        private static extern bool CryptCATAdminReleaseContext(
            IntPtr hCatAdmin,
            uint dwFlags);

        [DllImport("crypt32.dll", SetLastError = true)]
        private static extern bool CertVerifyCertificateChainPolicy(
            IntPtr pszPolicyOID,
            IntPtr pChainContext,
            ref CERT_CHAIN_POLICY_PARA pPolicyPara,
            ref CERT_CHAIN_POLICY_STATUS pPolicyStatus);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr CreateToolhelp32Snapshot(uint dwFlags, uint th32ProcessID);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool Module32FirstW(IntPtr hSnapshot, ref MODULEENTRY32W lpme);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool Module32NextW(IntPtr hSnapshot, ref MODULEENTRY32W lpme);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr hObject);

        private sealed class CachedVerdictEntry
        {
            public string StampKey;
            public BinaryTrustVerdict Verdict;
        }

        private sealed class CachedCatalogChainInfo
        {
            public string StampKey;
            public string SignerSubject;
            public string SignerIssuer;
            public string RootSubject;
            public string SignerThumbprint;
            public string SignatureAlgorithm;
            public bool UsesWeakDigestAlgorithm;
            public bool IsMicrosoftRootVerified;
        }

        private const int MaxVerdictCacheEntries = 4096;
        private static readonly object CacheLock = new object();
        private static readonly Dictionary<string, CachedVerdictEntry> VerdictCache =
            new Dictionary<string, CachedVerdictEntry>(StringComparer.OrdinalIgnoreCase);
        private static readonly Queue<string> VerdictCacheOrder = new Queue<string>();
        private static readonly Dictionary<string, CachedCatalogChainInfo> CatalogChainCache =
            new Dictionary<string, CachedCatalogChainInfo>(StringComparer.OrdinalIgnoreCase);

        public static void ClearVerdictCache()
        {
            lock (CacheLock)
            {
                VerdictCache.Clear();
                VerdictCacheOrder.Clear();
                CatalogChainCache.Clear();
            }
        }

        public static string NormalizeWin32FilePath(string rawPath)
        {
            if (string.IsNullOrWhiteSpace(rawPath)) return "";
            string p = rawPath.Trim().Trim('"');
            if (p.StartsWith(@"\??\", StringComparison.Ordinal))
            {
                p = p.Substring(4);
            }
            if (p.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase))
            {
                string win = Environment.GetFolderPath(Environment.SpecialFolder.Windows) ?? @"C:\Windows";
                p = Path.Combine(win, p.Substring(12));
            }
            else if (p.IndexOf('%') >= 0)
            {
                try { p = Environment.ExpandEnvironmentVariables(p); } catch { }
            }
            return p;
        }

        public static bool IsWindowsSystemDirectoryPath(string fullPath)
        {
            if (string.IsNullOrEmpty(fullPath)) return false;
            string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            if (string.IsNullOrEmpty(winDir)) winDir = @"C:\Windows";
            string winPrefix = winDir.TrimEnd('\\') + "\\";
            if (!fullPath.StartsWith(winPrefix, StringComparison.OrdinalIgnoreCase)) return false;

            // Exclude writable staging folders inside C:\Windows such as C:\Windows\Temp or C:\Windows\Tasks
            if (fullPath.StartsWith(winPrefix + @"Temp\", StringComparison.OrdinalIgnoreCase) ||
                fullPath.StartsWith(winPrefix + @"Tasks\", StringComparison.OrdinalIgnoreCase) ||
                fullPath.StartsWith(winPrefix + @"Tracing\", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
            return true;
        }

        public static bool IsUserWritableSuspiciousPath(string fullPath)
        {
            if (string.IsNullOrEmpty(fullPath)) return false;
            string low = fullPath.ToLowerInvariant();
            if (low.Contains(@"\appdata\local\temp\") ||
                low.Contains(@"\windows\temp\") ||
                low.Contains(@"\downloads\") ||
                low.Contains(@"\users\public\") ||
                low.Contains(@"\$recycle.bin\") ||
                low.Contains(@"\perflogs\"))
            {
                return true;
            }

            string usersDir = @"c:\users\";
            if (low.StartsWith(usersDir, StringComparison.Ordinal))
            {
                // Flag executables/DLLs directly under AppData/Desktop/Documents (while allowing normal signed apps unless unsigned)
                if (low.Contains(@"\appdata\") || low.Contains(@"\desktop\") || low.Contains(@"\documents\"))
                {
                    return true;
                }
            }
            return false;
        }

        public static BinaryTrustVerdict VerifyFile(string rawFilePath)
        {
            return VerifyFile(rawFilePath, false);
        }

        public static BinaryTrustVerdict VerifyFile(string rawFilePath, bool allowOnlineRevocationCheck)
        {
            return VerifyFileCore(rawFilePath, allowOnlineRevocationCheck, true);
        }

        private static BinaryTrustVerdict VerifyFileCore(string rawFilePath, bool allowOnlineRevocationCheck, bool requireFullSha256)
        {
            string normPath = NormalizeWin32FilePath(rawFilePath);
            BinaryTrustVerdict v = new BinaryTrustVerdict
            {
                FilePath = normPath,
                FileName = !string.IsNullOrEmpty(normPath) ? Path.GetFileName(normPath) : ""
            };

            if (string.IsNullOrEmpty(normPath) || !File.Exists(normPath))
            {
                v.FileExists = false;
                v.TrustBadge = "MISSING";
                v.SummaryLine = "Binary file not found on disk.";
                return v;
            }

            string stampKey = null;
            bool computeSha = requireFullSha256;
            try
            {
                FileInfo fi = new FileInfo(normPath);
                v.FileExists = true;
                v.FileSizeBytes = fi.Length;
                if (!requireFullSha256 && fi.Length <= 25165824L) // <= 24 MiB still hashes fast in single pass
                {
                    computeSha = true;
                }
                stampKey = normPath.ToLowerInvariant() + "|" + fi.Length + "|" + fi.LastWriteTimeUtc.Ticks + "|" + (allowOnlineRevocationCheck ? "1" : "0");

                lock (CacheLock)
                {
                    CachedVerdictEntry hit;
                    if (VerdictCache.TryGetValue(normPath, out hit) && hit != null &&
                        string.Equals(hit.StampKey, stampKey, StringComparison.Ordinal) &&
                        (!requireFullSha256 || !string.IsNullOrEmpty(hit.Verdict.Sha256Hex)))
                    {
                        return CloneVerdict(hit.Verdict);
                    }
                }
            }
            catch
            {
            }

            v.IsInWindowsSystemDirectory = IsWindowsSystemDirectoryPath(normPath);
            v.IsUserWritablePath = IsUserWritableSuspiciousPath(normPath);

            // 1. Read VersionInfo & check if metadata claims Microsoft authorship
            try
            {
                FileVersionInfo fvi = FileVersionInfo.GetVersionInfo(normPath);
                string ver = !string.IsNullOrEmpty(fvi.FileVersion) ? fvi.FileVersion : fvi.ProductVersion;
                v.CompanyName = (fvi.CompanyName ?? "").Trim();
                v.FileVersion = !string.IsNullOrEmpty(ver)
                    ? (!string.IsNullOrEmpty(v.CompanyName) ? (ver.Trim() + " (" + v.CompanyName + ")") : ver.Trim())
                    : "—";
                if (v.CompanyName.IndexOf("Microsoft", StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    v.ClaimsMicrosoftIdentity = true;
                }
            }
            catch { }

            // 2. Single-pass SHA-256 + PE WIN_CERTIFICATE padding tamper audit (CVE-2013-3900)
            string paddingDetail;
            ComputeSha256AndInspectPeSecurityDirectory(normPath, v, computeSha, out paddingDetail);

            // 3. Embedded Authenticode WinVerifyTrust check
            uint embeddedStatus = VerifyEmbeddedAuthenticode(normPath, allowOnlineRevocationCheck);
            v.WinVerifyTrustHex = "0x" + embeddedStatus.ToString("X8");
            if (embeddedStatus == 0)
            {
                v.IsEmbeddedSigned = true;
                v.IsTrustedSignature = true;
            }

            // 4. Official Microsoft Windows Security Catalog (.cat) SHA-256 Hash Check (wintrust.dll CatAdmin v2)
            //    Run for OS binaries, Microsoft-claiming binaries, or any file without valid embedded Authenticode
            //    (avoids redundant multi-hundred-MB catalog hashing on third-party embedded-signed binaries like chrome.dll).
            string catPath;
            uint catTrustStatus;
            if ((!v.IsEmbeddedSigned || v.IsInWindowsSystemDirectory || v.ClaimsMicrosoftIdentity) &&
                TryVerifyAgainstWindowsSecurityCatalog(normPath, allowOnlineRevocationCheck, out catPath, out catTrustStatus))
            {
                v.IsCatalogSigned = true;
                v.IsTrustedSignature = true;
                v.CatalogFilePath = catPath ?? "";
                v.CatalogFileName = !string.IsNullOrEmpty(catPath) ? Path.GetFileName(catPath) : "Windows Security Catalog";
                if (embeddedStatus != 0)
                {
                    v.WinVerifyTrustHex = "0x" + catTrustStatus.ToString("X8");
                }
            }

            // 5. Extract Signer X.509 Certificate (from embedded PE or verified .cat catalog) & verify genuine Microsoft Root Pin!
            string certCarrierPath = v.IsEmbeddedSigned
                ? normPath
                : (v.IsCatalogSigned && !string.IsNullOrEmpty(v.CatalogFilePath) ? v.CatalogFilePath : normPath);
            InspectSignerChainAndMicrosoftRootPin(certCarrierPath, allowOnlineRevocationCheck, v);

            // 6. Anti-Forgery / Cloned Signature & Tamper Correlation
            List<string> forgeryReasons = new List<string>();
            if (v.HasCertPaddingAnomaly)
            {
                forgeryReasons.Add(!string.IsNullOrEmpty(paddingDetail)
                    ? paddingDetail
                    : "CVE-2013-3900 Authenticode WIN_CERTIFICATE unhashed trailing payload padding detected");
            }
            if (embeddedStatus == 0x80096010u) // TRUST_E_BAD_DIGEST
            {
                forgeryReasons.Add("Binary modified after signing (TRUST_E_BAD_DIGEST 0x80096010)");
            }
            else if (embeddedStatus == 0x800B010Cu) // CERT_E_REVOKED
            {
                forgeryReasons.Add("Signing certificate is REVOKED (CERT_E_REVOKED 0x800B010C)");
            }
            else if (embeddedStatus == 0x800B0109u && !v.IsCatalogSigned) // CERT_E_UNTRUSTEDROOT
            {
                forgeryReasons.Add("Untrusted or self-signed certificate root (CERT_E_UNTRUSTEDROOT 0x800B0109)");
            }

            // Cloned "Microsoft" certificate / spoofed Microsoft VersionInfo detection:
            bool signerClaimsMs = !string.IsNullOrEmpty(v.SignerSubject) &&
                                  v.SignerSubject.IndexOf("Microsoft", StringComparison.OrdinalIgnoreCase) >= 0;
            if (signerClaimsMs)
            {
                v.ClaimsMicrosoftIdentity = true;
            }

            if (signerClaimsMs && !v.IsMicrosoftRootVerified)
            {
                forgeryReasons.Add("CLONED/FAKE MICROSOFT CERT: Signer subject claims '" + v.SignerSubject +
                    "' but failed CERT_CHAIN_POLICY_MICROSOFT_ROOT root key pin check");
            }
            else if (v.ClaimsMicrosoftIdentity && v.IsTrustedSignature && !v.IsMicrosoftRootVerified)
            {
                // Note: a few third-party OEM drivers co-mention Microsoft in descriptions, so only flag if SignerSubject or Windows System32 binary claims MS without MS root
                if (v.IsInWindowsSystemDirectory)
                {
                    forgeryReasons.Add("System directory binary claims Microsoft metadata without a genuine Microsoft Root CA signature");
                }
            }
            else if (v.ClaimsMicrosoftIdentity && !v.IsTrustedSignature)
            {
                forgeryReasons.Add("SPOOFED MICROSOFT METADATA: File claims Microsoft authorship (" +
                    (!string.IsNullOrEmpty(v.CompanyName) ? v.CompanyName : v.SignerSubject) +
                    ") but lacks any valid Microsoft Catalog or Authenticode signature");
            }

            if (v.UsesWeakDigestAlgorithm && v.IsTrustedSignature)
            {
                forgeryReasons.Add("Weak legacy MD5 signature digest algorithm (" + v.SignatureAlgorithm + ") susceptible to collision forgery");
            }

            if (forgeryReasons.Count > 0)
            {
                v.IsSignatureForgedOrTampered = true;
                v.ForgeryAlertReason = string.Join(" | ", forgeryReasons.ToArray());
            }

            // 7. Build crisp TrustBadge & SummaryLine
            if (v.IsSignatureForgedOrTampered)
            {
                v.TrustBadge = "FORGED / TAMPERED";
                v.SummaryLine = "SIGNATURE ALERT — " + v.ForgeryAlertReason;
            }
            else if (v.IsTrustedSignature && v.IsMicrosoftRootVerified)
            {
                if (v.IsCatalogSigned && v.IsEmbeddedSigned)
                {
                    v.TrustBadge = "MS CATALOG + ROOT OK";
                    v.SummaryLine = string.Format("Verified Microsoft Binary (Catalog SHA-256: {0} + Embedded Authenticode · Genuine Microsoft Root CA)", v.CatalogFileName);
                }
                else if (v.IsCatalogSigned)
                {
                    v.TrustBadge = "MS CATALOG SHA-256 OK";
                    v.SummaryLine = string.Format("Verified Microsoft OS Binary (Catalog SHA-256: {0} · Genuine Microsoft Root CA)", v.CatalogFileName);
                }
                else
                {
                    v.TrustBadge = "MS AUTHENTICODE ROOT OK";
                    v.SummaryLine = string.Format("Verified Microsoft Authenticode ({0} · Genuine Microsoft Root CA)",
                        !string.IsNullOrEmpty(v.SignerSubject) ? v.SignerSubject : "Microsoft Corporation");
                }
            }
            else if (v.IsTrustedSignature)
            {
                v.TrustBadge = "SIGNED (3RD-PARTY CA)";
                v.SummaryLine = string.Format("Signed · {0} (Issuer: {1})",
                    !string.IsNullOrEmpty(v.SignerSubject) ? v.SignerSubject : "Verified Publisher",
                    !string.IsNullOrEmpty(v.SignerIssuer) ? v.SignerIssuer : "Trusted Root CA");
            }
            else
            {
                v.TrustBadge = v.IsInWindowsSystemDirectory ? "UNSIGNED IN WINDOWS DIR" : "UNSIGNED";
                v.SummaryLine = v.IsInWindowsSystemDirectory
                    ? "ALERT — Unsigned & Uncataloged binary inside Windows directory (" + v.WinVerifyTrustHex + ")"
                    : "Unsigned / Not in Windows Security Catalog (" + v.WinVerifyTrustHex + ")";
            }

            if (!string.IsNullOrEmpty(stampKey))
            {
                lock (CacheLock)
                {
                    bool isNewKey = !VerdictCache.ContainsKey(normPath);
                    if (isNewKey && VerdictCache.Count >= MaxVerdictCacheEntries)
                    {
                        // Evict oldest 512 entries rather than wiping all verified System32 DLL verdicts
                        int evicted = 0;
                        while (evicted < 512 && VerdictCacheOrder.Count > 0)
                        {
                            string oldKey = VerdictCacheOrder.Dequeue();
                            if (VerdictCache.Remove(oldKey)) evicted++;
                        }
                    }
                    if (isNewKey)
                    {
                        VerdictCacheOrder.Enqueue(normPath);
                    }
                    VerdictCache[normPath] = new CachedVerdictEntry
                    {
                        StampKey = stampKey,
                        Verdict = CloneVerdict(v)
                    };
                }
            }

            return v;
        }

        public static ProcessModuleIntegrityReport InspectProcessModules(int pid)
        {
            ProcessModuleIntegrityReport rep = new ProcessModuleIntegrityReport { ProcessId = pid };
            if (pid <= 4)
            {
                rep.SummaryLine = "Kernel / System Protected Process (Ring-0 Memory)";
                return rep;
            }

            IntPtr snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, (uint)pid);
            if (snap == IntPtr.Zero || snap == new IntPtr(-1))
            {
                // Fallback to 64-bit module flag alone
                snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, (uint)pid);
            }
            if (snap == IntPtr.Zero || snap == new IntPtr(-1))
            {
                rep.SummaryLine = "Protected / Elevated Process Memory (PPL / Access Denied to user-mode module enumeration)";
                return rep;
            }

            HashSet<string> seenPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            List<string> orderedPaths = new List<string>();
            Stopwatch budget = Stopwatch.StartNew();
            try
            {
                MODULEENTRY32W me = new MODULEENTRY32W();
                me.dwSize = (uint)Marshal.SizeOf(typeof(MODULEENTRY32W));
                if (Module32FirstW(snap, ref me))
                {
                    do
                    {
                        string modPath = NormalizeWin32FilePath(me.szExePath);
                        if (!string.IsNullOrEmpty(modPath) && seenPaths.Add(modPath))
                        {
                            orderedPaths.Add(modPath);
                        }
                    } while (Module32NextW(snap, ref me) && orderedPaths.Count < 220);
                }

                // Prioritize user-writable & non-Windows third-party modules FIRST so injected DLLs are always caught immediately
                orderedPaths.Sort(delegate(string a, string b)
                {
                    int pa = IsUserWritableSuspiciousPath(a) ? 0 : (!IsWindowsSystemDirectoryPath(a) ? 1 : 2);
                    int pb = IsUserWritableSuspiciousPath(b) ? 0 : (!IsWindowsSystemDirectoryPath(b) ? 1 : 2);
                    return pa.CompareTo(pb);
                });

                int evalCap = Math.Min(orderedPaths.Count, 160);
                // Fast pre-pass: collect any already-cached verdicts immediately; batch uncached modules across up to 4 threads within budget
                BinaryTrustVerdict[] results = new BinaryTrustVerdict[evalCap];
                int evaluatedCount = evalCap;
                if (evalCap > 1)
                {
                    int stopFlag = 0;
                    System.Threading.Tasks.ParallelOptions pOpts = new System.Threading.Tasks.ParallelOptions { MaxDegreeOfParallelism = 4 };
                    System.Threading.Tasks.Parallel.For(0, evalCap, pOpts, delegate(int idx)
                    {
                        // Always verify user-writable & third-party modules (idx < 16); apply 380ms interactive budget only to trailing OS DLLs
                        if (idx >= 16 && (System.Threading.Interlocked.CompareExchange(ref stopFlag, 0, 0) == 1 || budget.ElapsedMilliseconds > 380))
                        {
                            System.Threading.Interlocked.Exchange(ref stopFlag, 1);
                            return;
                        }
                        results[idx] = VerifyFileCore(orderedPaths[idx], false, false);
                    });
                }
                else if (evalCap == 1)
                {
                    results[0] = VerifyFileCore(orderedPaths[0], false, false);
                }

                for (int idx = 0; idx < evaluatedCount; idx++)
                {
                    BinaryTrustVerdict mv = results[idx];
                    if (mv == null) continue;
                    string modPath = orderedPaths[idx];
                    rep.TotalModules++;
                    if (mv.IsSignatureForgedOrTampered)
                    {
                        rep.ForgedOrTamperedCount++;
                        if (rep.SuspiciousModules.Count < 16)
                        {
                            rep.SuspiciousModules.Add("[FORGED/TAMPERED] " + modPath + " — " + mv.ForgeryAlertReason);
                        }
                    }
                    else if (mv.IsTrustedSignature && mv.IsMicrosoftRootVerified)
                    {
                        rep.MicrosoftVerifiedCount++;
                        if (mv.IsCatalogSigned) rep.CatalogVerifiedCount++;
                    }
                    else if (mv.IsTrustedSignature)
                    {
                        rep.ThirdPartySignedCount++;
                        if (mv.IsUserWritablePath && rep.SuspiciousModules.Count < 16)
                        {
                            rep.UserWritableModuleCount++;
                            rep.SuspiciousModules.Add("[USER-PATH SIGNED] " + modPath + " (" + mv.SignerSubject + ")");
                        }
                    }
                    else
                    {
                        rep.UnsignedCount++;
                        if (mv.IsUserWritablePath) rep.UserWritableModuleCount++;
                        if (rep.SuspiciousModules.Count < 16)
                        {
                            rep.SuspiciousModules.Add("[UNSIGNED" + (mv.IsUserWritablePath ? " · USER-WRITABLE PATH" : "") + "] " + modPath);
                        }
                    }
                }
            }
            catch
            {
            }
            finally
            {
                CloseHandle(snap);
            }

            if (rep.TotalModules == 0)
            {
                rep.SummaryLine = "No user-mode DLL modules enumerated.";
                return rep;
            }

            if (rep.ForgedOrTamperedCount > 0 || rep.UnsignedCount > 0)
            {
                rep.SummaryLine = string.Format(
                    "ALERT: {0} Forged/Tampered · {1} Unsigned · {2} User-Path DLL(s) out of {3} loaded modules ({4} Microsoft-Verified)",
                    rep.ForgedOrTamperedCount,
                    rep.UnsignedCount,
                    rep.UserWritableModuleCount,
                    rep.TotalModules,
                    rep.MicrosoftVerifiedCount);
            }
            else if (rep.ThirdPartySignedCount > 0)
            {
                rep.SummaryLine = string.Format(
                    "CLEAN: {0}/{1} Microsoft-Verified · {2} Signed 3rd-Party · 0 Unsigned · 0 Forged",
                    rep.MicrosoftVerifiedCount,
                    rep.TotalModules,
                    rep.ThirdPartySignedCount);
            }
            else
            {
                rep.SummaryLine = string.Format(
                    "CLEAN: {0}/{0} Loaded Modules Microsoft-Verified ({1} Catalog SHA-256 · 0 Unsigned · 0 Forged)",
                    rep.TotalModules,
                    rep.CatalogVerifiedCount);
            }

            return rep;
        }

        private static uint VerifyEmbeddedAuthenticode(string filePath, bool allowOnlineRevocation)
        {
            IntPtr pathPtr = IntPtr.Zero;
            IntPtr fileInfoPtr = IntPtr.Zero;
            WINTRUST_DATA wtd = new WINTRUST_DATA();
            bool verifyCalled = false;
            try
            {
                pathPtr = Marshal.StringToCoTaskMemUni(filePath);
                WINTRUST_FILE_INFO fi = new WINTRUST_FILE_INFO
                {
                    cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_FILE_INFO)),
                    pcwszFilePath = pathPtr,
                    hFile = IntPtr.Zero,
                    pgKnownSubject = IntPtr.Zero
                };
                fileInfoPtr = Marshal.AllocCoTaskMem(Marshal.SizeOf(typeof(WINTRUST_FILE_INFO)));
                Marshal.StructureToPtr(fi, fileInfoPtr, false);

                wtd = new WINTRUST_DATA
                {
                    cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_DATA)),
                    dwUIChoice = WTD_UI_NONE,
                    fdwRevocationChecks = allowOnlineRevocation ? WTD_REVOKE_WHOLECHAIN : WTD_REVOKE_NONE,
                    dwUnionChoice = WTD_CHOICE_FILE,
                    pUnionData = fileInfoPtr,
                    dwStateAction = WTD_STATEACTION_VERIFY,
                    dwProvFlags = allowOnlineRevocation
                        ? WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT
                        : WTD_CACHE_ONLY_URL_RETRIEVAL
                };

                verifyCalled = true;
                return WinVerifyTrust(IntPtr.Zero, WINTRUST_ACTION_GENERIC_VERIFY_V2, ref wtd);
            }
            catch
            {
                return 0x800B0100u;
            }
            finally
            {
                if (verifyCalled)
                {
                    try
                    {
                        wtd.dwStateAction = WTD_STATEACTION_CLOSE;
                        WinVerifyTrust(IntPtr.Zero, WINTRUST_ACTION_GENERIC_VERIFY_V2, ref wtd);
                    }
                    catch { }
                }
                if (fileInfoPtr != IntPtr.Zero) Marshal.FreeCoTaskMem(fileInfoPtr);
                if (pathPtr != IntPtr.Zero) Marshal.FreeCoTaskMem(pathPtr);
            }
        }

        private static bool TryVerifyAgainstWindowsSecurityCatalog(
            string filePath,
            bool allowOnlineRevocation,
            out string matchedCatalogPath,
            out uint catalogTrustStatus)
        {
            matchedCatalogPath = null;
            catalogTrustStatus = 0x800B0100u;

            // Try SHA-256 catalog context first (Win8/10/11+), then legacy SHA-1 CatRoot fallback for older signed drivers/packages
            string[] algAttempts = new string[] { "SHA256", null };
            for (int a = 0; a < algAttempts.Length; a++)
            {
                IntPtr hCatAdmin = IntPtr.Zero;
                bool acquired = false;
                try
                {
                    if (algAttempts[a] != null)
                    {
                        try
                        {
                            acquired = CryptCATAdminAcquireContext2(out hCatAdmin, IntPtr.Zero, algAttempts[a], IntPtr.Zero, 0);
                        }
                        catch (EntryPointNotFoundException)
                        {
                            acquired = false;
                        }
                    }
                    else
                    {
                        acquired = CryptCATAdminAcquireContext(out hCatAdmin, IntPtr.Zero, 0);
                    }

                    if (!acquired || hCatAdmin == IntPtr.Zero) continue;

                    byte[] catHash = null;
                    uint cbHash = 64;
                    byte[] initialBuf = new byte[64];

                    using (FileStream fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                    {
                        IntPtr hFile = fs.SafeFileHandle.DangerousGetHandle();
                        bool hashOk = false;
                        if (algAttempts[a] != null)
                        {
                            try
                            {
                                hashOk = CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, hFile, ref cbHash, initialBuf, 0);
                                if (!hashOk && cbHash > 64 && cbHash <= 512)
                                {
                                    uint retryLen = cbHash;
                                    byte[] larger = new byte[retryLen];
                                    hashOk = CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, hFile, ref retryLen, larger, 0);
                                    if (hashOk && retryLen > 0)
                                    {
                                        catHash = new byte[retryLen];
                                        Buffer.BlockCopy(larger, 0, catHash, 0, (int)retryLen);
                                        cbHash = retryLen;
                                    }
                                }
                                else if (hashOk && cbHash > 0 && cbHash <= 64)
                                {
                                    catHash = new byte[cbHash];
                                    Buffer.BlockCopy(initialBuf, 0, catHash, 0, (int)cbHash);
                                }
                            }
                            catch (EntryPointNotFoundException)
                            {
                                hashOk = false;
                            }
                        }
                        else
                        {
                            cbHash = 64;
                            hashOk = CryptCATAdminCalcHashFromFileHandle(hFile, ref cbHash, initialBuf, 0);
                            if (hashOk && cbHash > 0 && cbHash <= 64)
                            {
                                catHash = new byte[cbHash];
                                Buffer.BlockCopy(initialBuf, 0, catHash, 0, (int)cbHash);
                            }
                        }
                    }

                    if (catHash == null || cbHash == 0) continue;

                    IntPtr prevCat = IntPtr.Zero;
                    while (true)
                    {
                        IntPtr hCatInfo = CryptCATAdminEnumCatalogFromHash(hCatAdmin, catHash, cbHash, 0, ref prevCat);
                        if (hCatInfo == IntPtr.Zero)
                        {
                            break;
                        }

                        CATALOG_INFO ci = new CATALOG_INFO();
                        ci.cbStruct = (uint)Marshal.SizeOf(typeof(CATALOG_INFO));
                        if (CryptCATCatalogInfoFromContext(hCatInfo, ref ci, 0) &&
                            !string.IsNullOrEmpty(ci.wszCatalogFile) &&
                            File.Exists(ci.wszCatalogFile))
                        {
                            // Verify that the catalog file itself is authenticode-trusted!
                            uint catSigStatus = VerifyCatalogAndMemberTrust(ci.wszCatalogFile, filePath, catHash, hCatAdmin, allowOnlineRevocation);
                            if (catSigStatus == 0)
                            {
                                matchedCatalogPath = ci.wszCatalogFile;
                                catalogTrustStatus = 0;
                                // Must explicitly release current hCatInfo when breaking out of enumeration early
                                CryptCATAdminReleaseCatalogContext(hCatAdmin, hCatInfo, 0);
                                return true;
                            }
                            catalogTrustStatus = catSigStatus;
                        }

                        prevCat = hCatInfo;
                    }
                }
                catch
                {
                }
                finally
                {
                    if (hCatAdmin != IntPtr.Zero)
                    {
                        try { CryptCATAdminReleaseContext(hCatAdmin, 0); } catch { }
                    }
                }
            }

            return false;
        }

        private static uint VerifyCatalogAndMemberTrust(
            string catalogFilePath,
            string memberFilePath,
            byte[] memberHash,
            IntPtr hCatAdmin,
            bool allowOnlineRevocation)
        {
            // First verify via WINTRUST_CATALOG_INFO (verifies catalog signature + member hash binding);
            // if struct version differs on older OS builds, verify the signed .cat PKCS#7 file directly (hash membership was already proven by CatAdmin).
            StringBuilder tagSb = new StringBuilder(memberHash.Length * 2);
            for (int i = 0; i < memberHash.Length; i++) tagSb.Append(memberHash[i].ToString("X2"));

            IntPtr catPathPtr = IntPtr.Zero;
            IntPtr tagPtr = IntPtr.Zero;
            IntPtr memPathPtr = IntPtr.Zero;
            IntPtr hashPtr = IntPtr.Zero;
            IntPtr catInfoPtr = IntPtr.Zero;
            WINTRUST_DATA wtd = new WINTRUST_DATA();
            bool verifyCalled = false;

            try
            {
                catPathPtr = Marshal.StringToCoTaskMemUni(catalogFilePath);
                tagPtr = Marshal.StringToCoTaskMemUni(tagSb.ToString());
                memPathPtr = Marshal.StringToCoTaskMemUni(memberFilePath);
                hashPtr = Marshal.AllocCoTaskMem(memberHash.Length);
                Marshal.Copy(memberHash, 0, hashPtr, memberHash.Length);

                WINTRUST_CATALOG_INFO wci = new WINTRUST_CATALOG_INFO
                {
                    cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_CATALOG_INFO)),
                    dwCatalogVersion = 0,
                    pcwszCatalogFilePath = catPathPtr,
                    pcwszMemberTag = tagPtr,
                    pcwszMemberFilePath = memPathPtr,
                    hMemberFile = IntPtr.Zero,
                    pbCalculatedFileHash = hashPtr,
                    cbCalculatedFileHash = (uint)memberHash.Length,
                    pcCatalogContext = IntPtr.Zero,
                    hCatAdmin = hCatAdmin
                };

                catInfoPtr = Marshal.AllocCoTaskMem(Marshal.SizeOf(typeof(WINTRUST_CATALOG_INFO)));
                Marshal.StructureToPtr(wci, catInfoPtr, false);

                wtd = new WINTRUST_DATA
                {
                    cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_DATA)),
                    dwUIChoice = WTD_UI_NONE,
                    fdwRevocationChecks = allowOnlineRevocation ? WTD_REVOKE_WHOLECHAIN : WTD_REVOKE_NONE,
                    dwUnionChoice = WTD_CHOICE_CATALOG,
                    pUnionData = catInfoPtr,
                    dwStateAction = WTD_STATEACTION_VERIFY,
                    dwProvFlags = allowOnlineRevocation
                        ? WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT
                        : WTD_CACHE_ONLY_URL_RETRIEVAL
                };

                verifyCalled = true;
                uint status = WinVerifyTrust(IntPtr.Zero, WINTRUST_ACTION_GENERIC_VERIFY_V2, ref wtd);
                if (status == 0)
                {
                    return 0;
                }
            }
            catch
            {
            }
            finally
            {
                if (verifyCalled)
                {
                    try
                    {
                        wtd.dwStateAction = WTD_STATEACTION_CLOSE;
                        WinVerifyTrust(IntPtr.Zero, WINTRUST_ACTION_GENERIC_VERIFY_V2, ref wtd);
                    }
                    catch { }
                }
                if (catInfoPtr != IntPtr.Zero) Marshal.FreeCoTaskMem(catInfoPtr);
                if (hashPtr != IntPtr.Zero) Marshal.FreeCoTaskMem(hashPtr);
                if (memPathPtr != IntPtr.Zero) Marshal.FreeCoTaskMem(memPathPtr);
                if (tagPtr != IntPtr.Zero) Marshal.FreeCoTaskMem(tagPtr);
                if (catPathPtr != IntPtr.Zero) Marshal.FreeCoTaskMem(catPathPtr);
            }

            return VerifyEmbeddedAuthenticode(catalogFilePath, allowOnlineRevocation);
        }

        private static void InspectSignerChainAndMicrosoftRootPin(string signedFileOrCatalogPath, bool allowOnlineRevocation, BinaryTrustVerdict v)
        {
            if (string.IsNullOrEmpty(signedFileOrCatalogPath) || !File.Exists(signedFileOrCatalogPath)) return;

            bool isCatFile = signedFileOrCatalogPath.EndsWith(".cat", StringComparison.OrdinalIgnoreCase);
            string catStamp = null;
            if (isCatFile)
            {
                try
                {
                    FileInfo cfi = new FileInfo(signedFileOrCatalogPath);
                    catStamp = signedFileOrCatalogPath.ToLowerInvariant() + "|" + cfi.Length + "|" + cfi.LastWriteTimeUtc.Ticks + "|" + (allowOnlineRevocation ? "1" : "0");
                    lock (CacheLock)
                    {
                        CachedCatalogChainInfo hit;
                        if (CatalogChainCache.TryGetValue(signedFileOrCatalogPath, out hit) && hit != null &&
                            string.Equals(hit.StampKey, catStamp, StringComparison.Ordinal))
                        {
                            v.SignerSubject = hit.SignerSubject;
                            v.SignerIssuer = hit.SignerIssuer;
                            v.RootSubject = hit.RootSubject;
                            v.SignerThumbprint = hit.SignerThumbprint;
                            v.SignatureAlgorithm = hit.SignatureAlgorithm;
                            v.UsesWeakDigestAlgorithm = hit.UsesWeakDigestAlgorithm;
                            v.IsMicrosoftRootVerified = hit.IsMicrosoftRootVerified;
                            return;
                        }
                    }
                }
                catch { }
            }

            X509Certificate rawCert = null;
            X509Certificate2 cert2 = null;
            try
            {
                rawCert = X509Certificate.CreateFromSignedFile(signedFileOrCatalogPath);
                if (rawCert == null) return;
                cert2 = new X509Certificate2(rawCert);

                string simpleSubj = cert2.GetNameInfo(X509NameType.SimpleName, false);
                string simpleIss = cert2.GetNameInfo(X509NameType.SimpleName, true);
                v.SignerSubject = !string.IsNullOrEmpty(simpleSubj) ? simpleSubj : (cert2.Subject ?? "");
                v.SignerIssuer = !string.IsNullOrEmpty(simpleIss) ? simpleIss : (cert2.Issuer ?? "");
                v.SignerThumbprint = cert2.Thumbprint ?? "";

                if (cert2.SignatureAlgorithm != null)
                {
                    string algFriendly = cert2.SignatureAlgorithm.FriendlyName ?? "";
                    string algVal = cert2.SignatureAlgorithm.Value ?? "";
                    v.SignatureAlgorithm = !string.IsNullOrEmpty(algFriendly) ? algFriendly : algVal;
                    if (algFriendly.IndexOf("md5", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        algVal == "1.2.840.113549.1.1.4" ||
                        algVal == "1.2.840.113549.2.5")
                    {
                        v.UsesWeakDigestAlgorithm = true;
                    }
                }

                using (X509Chain chain = new X509Chain())
                {
                    chain.ChainPolicy.RevocationMode = allowOnlineRevocation
                        ? X509RevocationMode.Online
                        : X509RevocationMode.NoCheck;
                    chain.ChainPolicy.RevocationFlag = X509RevocationFlag.ExcludeRoot;
                    chain.ChainPolicy.VerificationFlags = X509VerificationFlags.AllowUnknownCertificateAuthority |
                                                          X509VerificationFlags.IgnoreNotTimeValid;
                    chain.Build(cert2);

                    if (chain.ChainElements != null && chain.ChainElements.Count > 0)
                    {
                        X509Certificate2 rootCert = chain.ChainElements[chain.ChainElements.Count - 1].Certificate;
                        if (rootCert != null)
                        {
                            string rName = rootCert.GetNameInfo(X509NameType.SimpleName, false);
                            v.RootSubject = !string.IsNullOrEmpty(rName) ? rName : (rootCert.Subject ?? "");
                        }
                    }

                    if (chain.ChainContext != IntPtr.Zero)
                    {
                        // Verify against crypt32.dll's hardcoded Microsoft Root public key pins (both OS Root & Microsoft Production/App Root)
                        v.IsMicrosoftRootVerified =
                            CheckMicrosoftRootChainPolicy(chain.ChainContext, 0) ||
                            CheckMicrosoftRootChainPolicy(chain.ChainContext, MICROSOFT_ROOT_CERT_CHAIN_POLICY_CHECK_APPLICATION_ROOT_FLAG);
                    }
                }

                if (isCatFile && !string.IsNullOrEmpty(catStamp))
                {
                    lock (CacheLock)
                    {
                        if (CatalogChainCache.Count >= 512 && !CatalogChainCache.ContainsKey(signedFileOrCatalogPath))
                        {
                            CatalogChainCache.Clear();
                        }
                        CatalogChainCache[signedFileOrCatalogPath] = new CachedCatalogChainInfo
                        {
                            StampKey = catStamp,
                            SignerSubject = v.SignerSubject,
                            SignerIssuer = v.SignerIssuer,
                            RootSubject = v.RootSubject,
                            SignerThumbprint = v.SignerThumbprint,
                            SignatureAlgorithm = v.SignatureAlgorithm,
                            UsesWeakDigestAlgorithm = v.UsesWeakDigestAlgorithm,
                            IsMicrosoftRootVerified = v.IsMicrosoftRootVerified
                        };
                    }
                }
            }
            catch
            {
            }
        }

        private static bool CheckMicrosoftRootChainPolicy(IntPtr pChainContext, uint policyFlags)
        {
            if (pChainContext == IntPtr.Zero) return false;
            try
            {
                CERT_CHAIN_POLICY_PARA para = new CERT_CHAIN_POLICY_PARA
                {
                    cbSize = (uint)Marshal.SizeOf(typeof(CERT_CHAIN_POLICY_PARA)),
                    dwFlags = policyFlags,
                    pvExtraPolicyPara = IntPtr.Zero
                };
                CERT_CHAIN_POLICY_STATUS status = new CERT_CHAIN_POLICY_STATUS
                {
                    cbSize = (uint)Marshal.SizeOf(typeof(CERT_CHAIN_POLICY_STATUS)),
                    dwError = 0xFFFFFFFFu,
                    lChainIndex = 0,
                    lElementIndex = 0,
                    pvExtraPolicyStatus = IntPtr.Zero
                };
                if (CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_MICROSOFT_ROOT, pChainContext, ref para, ref status))
                {
                    return status.dwError == 0;
                }
            }
            catch
            {
            }
            return false;
        }

        /// <summary>
        /// Computes SHA-256 of the binary AND inspects the PE IMAGE_DIRECTORY_ENTRY_SECURITY WIN_CERTIFICATE
        /// ASN.1 DER envelope to detect CVE-2013-3900 unhashed trailing-data / padding injection attacks.
        /// </summary>
        private static void ComputeSha256AndInspectPeSecurityDirectory(string filePath, BinaryTrustVerdict sink, bool computeFullSha256, out string paddingAlertDetail)
        {
            paddingAlertDetail = null;
            try
            {
                using (FileStream fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    // A. Full-stream SHA-256 (skipped only for >24 MiB secondary loaded DLLs during module sweeps)
                    if (computeFullSha256)
                    {
                        using (SHA256 sha = SHA256.Create())
                        {
                            byte[] buf = new byte[65536];
                            int r;
                            while ((r = fs.Read(buf, 0, buf.Length)) > 0)
                            {
                                sha.TransformBlock(buf, 0, r, null, 0);
                            }
                            sha.TransformFinalBlock(buf, 0, 0);
                            byte[] digest = sha.Hash;
                            StringBuilder hex = new StringBuilder(64);
                            for (int i = 0; i < digest.Length; i++) hex.Append(digest[i].ToString("x2"));
                            sink.Sha256Hex = hex.ToString();
                        }
                    }

                    // B. PE IMAGE_DIRECTORY_ENTRY_SECURITY (DataDirectory[4]) ASN.1 bounds check
                    long fileLen = fs.Length;
                    if (fileLen < 128) return;

                    fs.Position = 0;
                    byte[] dosHdr = new byte[64];
                    if (fs.Read(dosHdr, 0, 64) != 64) return;
                    if (dosHdr[0] != (byte)'M' || dosHdr[1] != (byte)'Z') return;

                    int peOffset = BitConverter.ToInt32(dosHdr, 60);
                    if (peOffset < 64 || peOffset + 264 > fileLen) return;

                    fs.Position = peOffset;
                    byte[] peHdr = new byte[264];
                    int peRead = fs.Read(peHdr, 0, peHdr.Length);
                    if (peRead < 168) return;
                    if (peHdr[0] != (byte)'P' || peHdr[1] != (byte)'E' || peHdr[2] != 0 || peHdr[3] != 0) return;

                    ushort optMagic = BitConverter.ToUInt16(peHdr, 24);
                    // PE32 (0x10B): DataDirectory starts at OptionalHeader + 96 (peHdr + 24 + 96 = 120); Security = index 4 -> +32 = 152
                    // PE32+ (0x20B): DataDirectory starts at OptionalHeader + 112 (peHdr + 24 + 112 = 136); Security = index 4 -> +32 = 168
                    int secDirOffsetInPeHdr;
                    if (optMagic == 0x010B) secDirOffsetInPeHdr = 24 + 96 + (4 * 8);
                    else if (optMagic == 0x020B) secDirOffsetInPeHdr = 24 + 112 + (4 * 8);
                    else return;

                    if (secDirOffsetInPeHdr + 8 > peRead) return;

                    uint certFileOffset = BitConverter.ToUInt32(peHdr, secDirOffsetInPeHdr);
                    uint certTableSize = BitConverter.ToUInt32(peHdr, secDirOffsetInPeHdr + 4);
                    if (certFileOffset == 0 || certTableSize == 0) return;

                    if ((long)certFileOffset + (long)certTableSize > fileLen || certTableSize < 16)
                    {
                        sink.HasCertPaddingAnomaly = true;
                        paddingAlertDetail = "Malformed PE WIN_CERTIFICATE security directory exceeds file bounds";
                        return;
                    }

                    // Check if extra unauthenticated overlay data was appended AFTER the security table
                    long afterCertTable = (long)certFileOffset + (long)certTableSize;
                    if (fileLen - afterCertTable > 16)
                    {
                        sink.HasCertPaddingAnomaly = true;
                        paddingAlertDetail = string.Format("PE overlay data appended after Authenticode certificate table (+{0} unhashed trailing bytes)", fileLen - afterCertTable);
                        return;
                    }

                    fs.Position = certFileOffset;
                    byte[] winCertHdr = new byte[16];
                    if (fs.Read(winCertHdr, 0, 16) < 16) return;

                    uint dwLength = BitConverter.ToUInt32(winCertHdr, 0);
                    ushort wCertType = BitConverter.ToUInt16(winCertHdr, 6);
                    if (dwLength < 16 || dwLength > certTableSize)
                    {
                        sink.HasCertPaddingAnomaly = true;
                        paddingAlertDetail = "Malformed WIN_CERTIFICATE dwLength header";
                        return;
                    }

                    // wCertificateType == 0x0002 -> WIN_CERT_TYPE_PKCS_SIGNED_DATA (ASN.1 DER SEQUENCE 0x30)
                    if (wCertType == 0x0002 && winCertHdr[8] == 0x30)
                    {
                        int asnHeaderLen;
                        long asnContentLen;
                        if (TryReadAsn1DerLength(winCertHdr, 8, out asnHeaderLen, out asnContentLen))
                        {
                            long asnTotal = asnHeaderLen + asnContentLen;
                            long pkcsSlotBytes = (long)dwLength - 8L;
                            long trailingPad = pkcsSlotBytes - asnTotal;

                            // Standard PE Authenticode 8-byte alignment uses 0..7 zero bytes
                            if (trailingPad < 0)
                            {
                                sink.HasCertPaddingAnomaly = true;
                                paddingAlertDetail = "Truncated ASN.1 PKCS#7 Authenticode signature block";
                                return;
                            }
                            if (trailingPad > 8)
                            {
                                // Inspect trailing bytes: CVE-2013-3900 stuffs payload/config bytes inside WIN_CERTIFICATE after ASN.1 end
                                long trailPos = (long)certFileOffset + 8L + asnTotal;
                                int checkLen = (int)Math.Min(trailingPad, 4096L);
                                fs.Position = trailPos;
                                byte[] padBytes = new byte[checkLen];
                                int got = fs.Read(padBytes, 0, checkLen);
                                bool nonZeroFound = false;
                                for (int i = 0; i < got; i++)
                                {
                                    if (padBytes[i] != 0)
                                    {
                                        nonZeroFound = true;
                                        break;
                                    }
                                }
                                if (nonZeroFound || trailingPad > 64)
                                {
                                    sink.HasCertPaddingAnomaly = true;
                                    paddingAlertDetail = string.Format(
                                        "CVE-2013-3900 Authenticode CertPadding tampering detected (+{0} extra bytes inside WIN_CERTIFICATE)",
                                        trailingPad);
                                }
                            }
                        }
                    }
                }
            }
            catch
            {
            }
        }

        private static bool TryReadAsn1DerLength(byte[] buf, int tagIndex, out int headerBytes, out long contentLength)
        {
            headerBytes = 0;
            contentLength = 0;
            if (buf == null || tagIndex + 2 > buf.Length) return false;

            byte lenByte = buf[tagIndex + 1];
            if ((lenByte & 0x80) == 0)
            {
                headerBytes = 2;
                contentLength = lenByte;
                return true;
            }

            int numLenBytes = lenByte & 0x7F;
            if (numLenBytes < 1 || numLenBytes > 4 || tagIndex + 2 + numLenBytes > buf.Length)
            {
                return false;
            }

            long val = 0;
            for (int i = 0; i < numLenBytes; i++)
            {
                val = (val << 8) | buf[tagIndex + 2 + i];
            }
            headerBytes = 2 + numLenBytes;
            contentLength = val;
            return true;
        }

        private static BinaryTrustVerdict CloneVerdict(BinaryTrustVerdict src)
        {
            if (src == null) return new BinaryTrustVerdict();
            return new BinaryTrustVerdict
            {
                FilePath = src.FilePath,
                FileName = src.FileName,
                FileExists = src.FileExists,
                FileSizeBytes = src.FileSizeBytes,
                Sha256Hex = src.Sha256Hex,
                FileVersion = src.FileVersion,
                CompanyName = src.CompanyName,
                IsTrustedSignature = src.IsTrustedSignature,
                IsEmbeddedSigned = src.IsEmbeddedSigned,
                IsCatalogSigned = src.IsCatalogSigned,
                CatalogFileName = src.CatalogFileName,
                CatalogFilePath = src.CatalogFilePath,
                IsMicrosoftRootVerified = src.IsMicrosoftRootVerified,
                ClaimsMicrosoftIdentity = src.ClaimsMicrosoftIdentity,
                IsInWindowsSystemDirectory = src.IsInWindowsSystemDirectory,
                IsUserWritablePath = src.IsUserWritablePath,
                HasCertPaddingAnomaly = src.HasCertPaddingAnomaly,
                UsesWeakDigestAlgorithm = src.UsesWeakDigestAlgorithm,
                IsSignatureForgedOrTampered = src.IsSignatureForgedOrTampered,
                ForgeryAlertReason = src.ForgeryAlertReason,
                SignerSubject = src.SignerSubject,
                SignerIssuer = src.SignerIssuer,
                RootSubject = src.RootSubject,
                SignerThumbprint = src.SignerThumbprint,
                SignatureAlgorithm = src.SignatureAlgorithm,
                WinVerifyTrustHex = src.WinVerifyTrustHex,
                TrustBadge = src.TrustBadge,
                SummaryLine = src.SummaryLine
            };
        }
    }
}
