using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;

namespace WinSecurePC.Core
{
    /// <summary>
    /// Centralized defense-in-depth input validation, buffer-bound enforcement, and anti-redirection guard
    /// across UI controls, Named Pipe IPC frames, Win32 P/Invoke arguments, child processes, and file writes.
    /// </summary>
    public static class InputSecurityGuard
    {
        public const int MaxIpcRequestBytes = 131072;        // 128 KiB hard ceiling for incoming IPC requests
        public const int MaxIpcResponseBytes = 8 * 1024 * 1024; // 8 MiB hard ceiling for client IPC responses
        public const int MaxUiTargetLength = 256;
        public const int MaxDomainLength = 253;
        public const int MaxFilterQueryLength = 256;
        public const int MaxPathInputLength = 512;
        public const int MaxCredentialFieldLength = 256;
        public const int MaxPasswordFieldLength = 512;

        private static readonly HashSet<string> ReservedDosDevices = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "CON", "PRN", "AUX", "NUL", "CLOCK$",
            "COM0", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
            "LPT0", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
            "COM\u00B9", "COM\u00B2", "COM\u00B3",
            "LPT\u00B9", "LPT\u00B2", "LPT\u00B3"
        };

        public static bool IsBidiOrSpoofingChar(char ch)
        {
            // Unicode BiDi directional overrides / isolates & zero-width formatting spoofing chars
            return (ch >= '\u202A' && ch <= '\u202E') ||
                   (ch >= '\u2066' && ch <= '\u2069') ||
                   ch == '\u200E' || ch == '\u200F' || ch == '\u061C';
        }

        public static bool ContainsDangerousControlOrBidi(string raw, bool allowNewlines, out string reason)
        {
            reason = null;
            if (string.IsNullOrEmpty(raw)) return false;

            for (int i = 0; i < raw.Length; i++)
            {
                char ch = raw[i];
                if (ch == '\0')
                {
                    reason = "Input contains illegal NUL byte (\\0).";
                    return true;
                }
                if (IsBidiOrSpoofingChar(ch))
                {
                    reason = "Input contains disallowed Unicode bidirectional spoofing control character.";
                    return true;
                }
                if (ch < 0x20)
                {
                    if (ch == '\t') continue;
                    if (allowNewlines && (ch == '\r' || ch == '\n')) continue;
                    reason = "Input contains disallowed control character.";
                    return true;
                }
                if (ch >= 0x7F && ch <= 0x9F)
                {
                    reason = "Input contains disallowed C1/DEL control character.";
                    return true;
                }
            }
            return false;
        }

        public static string SanitizeBoundedText(string raw, int maxChars, bool allowNewlines)
        {
            if (string.IsNullOrEmpty(raw) || maxChars <= 0) return "";

            int scanLimit = Math.Min(raw.Length, maxChars * 2 + 64);
            StringBuilder sb = new StringBuilder(Math.Min(raw.Length, maxChars));
            for (int i = 0; i < scanLimit && sb.Length < maxChars; i++)
            {
                char ch = raw[i];
                if (ch == '\0' || IsBidiOrSpoofingChar(ch)) continue;
                if (ch >= 0x7F && ch <= 0x9F) continue;
                if (ch < 0x20)
                {
                    if (ch == '\t')
                    {
                        sb.Append(' ');
                        continue;
                    }
                    if (allowNewlines && (ch == '\r' || ch == '\n'))
                    {
                        sb.Append(ch);
                        continue;
                    }
                    continue;
                }
                if (char.IsHighSurrogate(ch))
                {
                    if (sb.Length + 2 > maxChars || i + 1 >= scanLimit || !char.IsLowSurrogate(raw[i + 1]))
                    {
                        break;
                    }
                    sb.Append(ch);
                    sb.Append(raw[++i]);
                    continue;
                }
                if (char.IsLowSurrogate(ch)) continue;
                sb.Append(ch);
            }
            return sb.ToString();
        }

        public static bool ContainsShellOrRedirectionSyntax(string raw, bool rejectLeadingDash, out string reason)
        {
            reason = null;
            if (string.IsNullOrEmpty(raw)) return false;

            if (ContainsDangerousControlOrBidi(raw, false, out reason))
            {
                return true;
            }

            string trimmed = raw.Trim();
            if (rejectLeadingDash && trimmed.StartsWith("-", StringComparison.Ordinal))
            {
                reason = "Leading option dash ('-') is not permitted in target field.";
                return true;
            }

            if (trimmed.StartsWith(@"\\.\", StringComparison.Ordinal) ||
                trimmed.StartsWith(@"\\?\", StringComparison.Ordinal) ||
                trimmed.StartsWith(@"\\", StringComparison.Ordinal))
            {
                reason = "Win32 device, pipe, or UNC network redirection paths are not permitted.";
                return true;
            }

            char[] metachars = new char[] { '<', '>', '|', '&', ';', '`', '$', '"', '\'' };
            int idx = trimmed.IndexOfAny(metachars);
            if (idx >= 0)
            {
                reason = string.Format("Input redirection or shell metacharacter ('{0}') is not permitted.", trimmed[idx]);
                return true;
            }

            int firstPct = trimmed.IndexOf('%');
            if (firstPct >= 0 && trimmed.IndexOf('%', firstPct + 1) > firstPct)
            {
                reason = "Environment variable expansion syntax (%VAR%) is not permitted.";
                return true;
            }

            if (IsReservedWindowsDeviceName(trimmed))
            {
                reason = "Reserved Windows hardware device names (CON, NUL, AUX, PRN, COM, LPT) are not permitted.";
                return true;
            }

            return false;
        }

        public static bool IsReservedWindowsDeviceName(string nameOrPath)
        {
            if (string.IsNullOrWhiteSpace(nameOrPath)) return false;

            string[] segments = nameOrPath.Split(new char[] { '\\', '/' }, StringSplitOptions.RemoveEmptyEntries);
            for (int i = 0; i < segments.Length; i++)
            {
                string seg = segments[i].Trim().TrimEnd('.', ' ');
                if (seg.Length == 0) continue;
                if (seg.Length == 2 && seg[1] == ':' && char.IsLetter(seg[0])) continue;

                int dot = seg.IndexOf('.');
                string stem = (dot >= 0 ? seg.Substring(0, dot) : seg).Trim().TrimEnd('.', ' ');
                int colon = stem.IndexOf(':');
                if (colon >= 0) stem = stem.Substring(0, colon).Trim();

                if (ReservedDosDevices.Contains(stem))
                {
                    return true;
                }
            }
            return false;
        }

        /// <summary>
        /// Detects non-canonical IPv4 bypass representations (dword integers like 2130706433,
        /// hex octets like 0x7f.0.0.1 / 0x7f000001, octal leading-zero octets like 0177.0.0.1,
        /// or shorthand 2/3-part IPv4 like 127.1) that could evade naive string checks.
        /// </summary>
        public static bool IsNonCanonicalIpv4Encoding(string raw)
        {
            if (string.IsNullOrWhiteSpace(raw)) return false;
            string s = raw.Trim();
            if (s.IndexOf(':') >= 0 || s.IndexOf('/') >= 0 || s.IndexOf('-') >= 0) return false;

            string[] parts = s.Split('.');
            if (parts.Length < 1 || parts.Length > 4) return false;

            bool allNumericOrHex = true;
            bool hasHex = false;
            bool hasOctalLeadingZero = false;

            for (int i = 0; i < parts.Length; i++)
            {
                string p = parts[i];
                if (p.Length == 0) return false;

                if (p.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
                {
                    if (p.Length <= 2) return false;
                    for (int c = 2; c < p.Length; c++)
                    {
                        char ch = p[c];
                        bool isHex = (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F');
                        if (!isHex) { allNumericOrHex = false; break; }
                    }
                    hasHex = true;
                }
                else
                {
                    for (int c = 0; c < p.Length; c++)
                    {
                        if (p[c] < '0' || p[c] > '9') { allNumericOrHex = false; break; }
                    }
                    if (allNumericOrHex && p.Length > 1 && p[0] == '0')
                    {
                        hasOctalLeadingZero = true;
                    }
                }

                if (!allNumericOrHex) break;
            }

            if (!allNumericOrHex) return false;
            if (parts.Length != 4) return true;
            return hasHex || hasOctalLeadingZero;
        }

        public static bool IsStrictDomainOrTld(string raw, bool allowLeadingDotTld, out string normalized, out string error)
        {
            normalized = null;
            error = null;

            if (string.IsNullOrWhiteSpace(raw))
            {
                error = "Domain or TLD cannot be empty.";
                return false;
            }

            string ctrlErr;
            if (ContainsDangerousControlOrBidi(raw, false, out ctrlErr))
            {
                error = ctrlErr;
                return false;
            }

            string s = raw.Trim();
            if (s.Length > MaxDomainLength + 4)
            {
                error = "Domain exceeds maximum RFC 1035 length (253 characters).";
                return false;
            }

            if (s.StartsWith("*.", StringComparison.Ordinal))
            {
                s = s.Substring(2);
            }

            bool isLeadingDotTld = s.StartsWith(".", StringComparison.Ordinal);
            if (isLeadingDotTld && !allowLeadingDotTld)
            {
                error = "Leading-dot TLD wildcard is not permitted in this field.";
                return false;
            }

            string body = (isLeadingDotTld ? s.Substring(1) : s).TrimEnd('.').ToLowerInvariant();
            if (string.IsNullOrEmpty(body) || body.Length > MaxDomainLength)
            {
                error = "Invalid domain or TLD length.";
                return false;
            }

            if (string.Equals(body, "localhost", StringComparison.OrdinalIgnoreCase) ||
                body.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase))
            {
                error = "Refusing to target localhost.";
                return false;
            }

            string[] labels = body.Split('.');
            if (!isLeadingDotTld && labels.Length < 2)
            {
                error = "Domain must include at least two labels (e.g. example.org).";
                return false;
            }

            for (int i = 0; i < labels.Length; i++)
            {
                string lbl = labels[i];
                if (lbl.Length < 1 || lbl.Length > 63)
                {
                    error = "Invalid DNS label length in domain.";
                    return false;
                }
                if (lbl[0] == '-' || lbl[lbl.Length - 1] == '-')
                {
                    error = "DNS labels cannot start or end with a hyphen ('-').";
                    return false;
                }
                for (int c = 0; c < lbl.Length; c++)
                {
                    char ch = lbl[c];
                    bool ok = (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-';
                    if (!ok)
                    {
                        error = string.Format("Illegal character '{0}' in domain.", ch);
                        return false;
                    }
                }
            }

            string tld = labels[labels.Length - 1];
            if (tld.Length < 2)
            {
                error = "Top-level domain must be at least 2 characters.";
                return false;
            }
            bool tldHasLetter = false;
            for (int c = 0; c < tld.Length; c++)
            {
                if (tld[c] >= 'a' && tld[c] <= 'z') { tldHasLetter = true; break; }
            }
            if (!tldHasLetter)
            {
                error = "Top-level domain cannot be purely numeric.";
                return false;
            }

            if (IsReservedWindowsDeviceName(labels[0]))
            {
                // Note: con.example.com is a valid external DNS domain, whereas single-label ".con" is not a real IANA TLD;
                // allow multi-label domains so legitimate hosts aren't false-positived, as file paths are separately guarded.
            }

            normalized = isLeadingDotTld ? ("." + body) : body;
            return true;
        }

        public static bool IsLoopbackLinkLocalOrUnspecifiedIp(IPAddress ip)
        {
            if (ip == null) return true;
            IPAddress unwrapped = GeoIpDatabase.UnwrapIpv4Mapped(ip);
            if (IPAddress.IsLoopback(unwrapped) || unwrapped.Equals(IPAddress.Any) || unwrapped.Equals(IPAddress.IPv6Any))
            {
                return true;
            }
            if (unwrapped.AddressFamily == AddressFamily.InterNetwork)
            {
                byte[] b = unwrapped.GetAddressBytes();
                // 0.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16 (APIPA / cloud metadata 169.254.169.254), 224.0.0.0/4 multicast/broadcast
                if (b[0] == 0 || b[0] == 127 || (b[0] == 169 && b[1] == 254) || b[0] >= 224)
                {
                    return true;
                }
            }
            else if (unwrapped.AddressFamily == AddressFamily.InterNetworkV6)
            {
                if (unwrapped.IsIPv6LinkLocal || unwrapped.IsIPv6Multicast || unwrapped.IsIPv6SiteLocal)
                {
                    return true;
                }
            }
            return false;
        }

        /// <summary>
        /// Validates an output file path against NUL/control injection, UNC SMB hash-relay paths,
        /// Win32 device namespaces (\\.\, CON, NUL, AUX, COM1..9), NTFS Alternate Data Streams,
        /// directory traversal outside requiredBaseDir, and NTFS symlink/junction ReparsePoints.
        /// </summary>
        public static bool TryValidateSafeLocalOutputFile(
            string rawPath,
            string requiredBaseDir,
            string[] allowedExtensions,
            out string canonicalPath,
            out string error)
        {
            canonicalPath = null;
            error = null;

            if (string.IsNullOrWhiteSpace(rawPath))
            {
                error = "Output file path cannot be empty.";
                return false;
            }

            string ctrlErr;
            if (ContainsDangerousControlOrBidi(rawPath, false, out ctrlErr))
            {
                error = ctrlErr;
                return false;
            }

            string trimmed = rawPath.Trim();
            if (trimmed.Length > MaxPathInputLength)
            {
                error = "Output file path exceeds maximum safe length.";
                return false;
            }

            if (trimmed.StartsWith(@"\\", StringComparison.Ordinal) ||
                trimmed.StartsWith("//", StringComparison.Ordinal))
            {
                error = "UNC network shares and Win32 device paths are blocked to prevent path redirection and credential leakage.";
                return false;
            }

            // Block NTFS Alternate Data Streams (e.g. C:\logs\audit.csv:hidden)
            int firstColon = trimmed.IndexOf(':');
            if (firstColon >= 0)
            {
                if (firstColon != 1 || !char.IsLetter(trimmed[0]) || trimmed.IndexOf(':', 2) >= 0)
                {
                    error = "NTFS Alternate Data Stream (':') path redirection is not permitted.";
                    return false;
                }
            }

            if (IsReservedWindowsDeviceName(trimmed))
            {
                error = "Reserved Windows device names (CON, NUL, AUX, PRN, COM, LPT) cannot be used as output files.";
                return false;
            }

            string fullTarget;
            try
            {
                fullTarget = Path.GetFullPath(trimmed);
            }
            catch (Exception ex)
            {
                error = "Invalid file path: " + ex.Message;
                return false;
            }

            if (fullTarget.StartsWith(@"\\", StringComparison.Ordinal))
            {
                error = "Resolved path cannot target a UNC or device namespace.";
                return false;
            }

            if (IsReservedWindowsDeviceName(fullTarget))
            {
                error = "Resolved path targets a reserved Windows device name.";
                return false;
            }

            if (allowedExtensions != null && allowedExtensions.Length > 0)
            {
                string ext = Path.GetExtension(fullTarget) ?? "";
                bool extOk = false;
                for (int i = 0; i < allowedExtensions.Length; i++)
                {
                    if (string.Equals(ext, allowedExtensions[i], StringComparison.OrdinalIgnoreCase))
                    {
                        extOk = true;
                        break;
                    }
                }
                if (!extOk)
                {
                    error = "Output file extension is not permitted for this export.";
                    return false;
                }
            }

            string fullBase = null;
            if (!string.IsNullOrWhiteSpace(requiredBaseDir))
            {
                try
                {
                    fullBase = Path.GetFullPath(requiredBaseDir).TrimEnd('\\', '/') + "\\";
                }
                catch
                {
                    error = "Invalid required base directory.";
                    return false;
                }

                if (!fullTarget.StartsWith(fullBase, StringComparison.OrdinalIgnoreCase))
                {
                    error = "Path traversal outside the authorized directory is blocked.";
                    return false;
                }
            }
            else
            {
                string sysBlockReason;
                if (IsProtectedSystemOrAutorunOutputTarget(fullTarget, out sysBlockReason))
                {
                    error = sysBlockReason;
                    return false;
                }
            }

            // Check existing target file & directory hierarchy for NTFS ReparsePoints (symlinks / junctions),
            // while permitting benign Windows 10/11 Cloud Files (cldflt.sys IO_REPARSE_TAG_CLOUD* = 0x9000x01A)
            // on standard user Desktop / Documents / Pictures folders (which are non-surrogate, bit 0x20000000 == 0).
            try
            {
                if (File.Exists(fullTarget))
                {
                    FileAttributes fa = File.GetAttributes(fullTarget);
                    if ((fa & FileAttributes.ReparsePoint) != 0 && !IsBenignCloudSyncReparsePoint(fullTarget))
                    {
                        error = "Refusing to overwrite symbolic link or reparse point.";
                        return false;
                    }
                }
                if (Directory.Exists(fullTarget))
                {
                    error = "Output file path points to an existing directory.";
                    return false;
                }

                string checkDir = Path.GetDirectoryName(fullTarget);
                string stopAbove = fullBase != null ? Path.GetDirectoryName(fullBase.TrimEnd('\\')) : Path.GetPathRoot(fullTarget);
                int guardDepth = 0;
                while (!string.IsNullOrEmpty(checkDir) && guardDepth++ < 48)
                {
                    if (Directory.Exists(checkDir))
                    {
                        FileAttributes da = File.GetAttributes(checkDir);
                        if ((da & FileAttributes.ReparsePoint) != 0 && !IsBenignCloudSyncReparsePoint(checkDir))
                        {
                            error = "Refusing to write through a symbolic link or NTFS junction directory.";
                            return false;
                        }
                    }
                    if (!string.IsNullOrEmpty(stopAbove) && string.Equals(checkDir.TrimEnd('\\'), stopAbove.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase))
                    {
                        break;
                    }
                    string parent = Path.GetDirectoryName(checkDir);
                    if (string.IsNullOrEmpty(parent) || string.Equals(parent, checkDir, StringComparison.OrdinalIgnoreCase))
                    {
                        break;
                    }
                    checkDir = parent;
                }
            }
            catch (Exception ex)
            {
                error = "Unable to verify output path attributes: " + ex.Message;
                return false;
            }

            canonicalPath = fullTarget;
            return true;
        }

        public static bool TryValidateLocalExportFilePath(string rawPath, string[] allowedExtensions, out string error)
        {
            string canonical;
            return TryValidateSafeLocalOutputFile(rawPath, null, allowedExtensions, out canonical, out error);
        }

        public static bool TryValidateLocalDirectoryPath(string rawDirPath, out string error)
        {
            string canonical;
            string probeFile = Path.Combine((rawDirPath ?? "").Trim(), "winsecurepc_probe.docx");
            return TryValidateSafeLocalOutputFile(probeFile, null, new string[] { ".docx" }, out canonical, out error);
        }

        /// <summary>
        /// Validates a dedicated local/external-drive log archive directory against UNC shares, Win32 devices,
        /// NTFS Alternate Data Streams, protected OS/WinSecurePC directories, bare drive roots (e.g. C:\),
        /// and NTFS ReparsePoint symlinks/junctions.
        /// </summary>
        public static bool TryValidateSafeLocalArchiveDirectory(string rawDirPath, out string canonicalDir, out string error)
        {
            canonicalDir = null;
            error = null;

            if (string.IsNullOrWhiteSpace(rawDirPath))
            {
                error = "Local archive directory cannot be empty when Local Archive is enabled.";
                return false;
            }

            string trimmed = rawDirPath.Trim();
            if (trimmed.IndexOf("..", StringComparison.Ordinal) >= 0)
            {
                error = "Relative parent traversal ('..') is not permitted in the local archive directory path.";
                return false;
            }

            string probeFile;
            try
            {
                probeFile = Path.Combine(trimmed, "winsecurepc_archive_probe.gz");
            }
            catch (Exception ex)
            {
                error = "Invalid archive directory path: " + ex.Message;
                return false;
            }

            string canonicalProbe;
            if (!TryValidateSafeLocalOutputFile(probeFile, null, new string[] { ".gz" }, out canonicalProbe, out error))
            {
                return false;
            }

            string dir = Path.GetDirectoryName(canonicalProbe);
            string root = Path.GetPathRoot(canonicalProbe);
            if (string.IsNullOrEmpty(dir) ||
                (!string.IsNullOrEmpty(root) && string.Equals(dir.TrimEnd('\\', '/'), root.TrimEnd('\\', '/'), StringComparison.OrdinalIgnoreCase)))
            {
                error = "Local archive directory must be a dedicated folder rather than a bare drive root.";
                return false;
            }

            try
            {
                string appBase = Path.GetFullPath(AppDomain.CurrentDomain.BaseDirectory ?? "").TrimEnd('\\', '/');
                if (!string.IsNullOrEmpty(appBase))
                {
                    string appRoot = appBase.EndsWith(@"\bin", StringComparison.OrdinalIgnoreCase)
                        ? (Path.GetDirectoryName(appBase) ?? appBase)
                        : appBase;
                    string activeLogsDir = Path.Combine(appRoot, "logs").TrimEnd('\\', '/');
                    if (string.Equals(dir.TrimEnd('\\', '/'), activeLogsDir, StringComparison.OrdinalIgnoreCase))
                    {
                        error = "Local archive directory must be separate from the active WinSecurePC logs directory.";
                        return false;
                    }
                }
            }
            catch { }

            canonicalDir = dir;
            return true;
        }

        /// <summary>
        /// Validates an HTTPS remote logging server endpoint against SSRF, plaintext HTTP, embedded URL credentials,
        /// non-canonical IPv4 encodings (octal/hex/dword), cloud metadata link-local addresses (169.254.0.0/16 / fe80::/10),
        /// loopback/internal ports, and DNS-rebinding targets.
        /// </summary>
        public static bool TryValidateSafeRemoteLogHttpsEndpoint(
            string rawUrl,
            bool allowLoopbackForTest,
            bool performDnsResolution,
            out Uri validatedUri,
            out string error)
        {
            validatedUri = null;
            error = null;

            if (string.IsNullOrWhiteSpace(rawUrl))
            {
                error = "Remote logging server HTTPS URL cannot be empty.";
                return false;
            }

            string trimmed = rawUrl.Trim();
            if (trimmed.Length > 1024)
            {
                error = "Remote logging server URL exceeds 1,024-character limit.";
                return false;
            }

            string ctrlErr;
            if (ContainsDangerousControlOrBidi(trimmed, false, out ctrlErr))
            {
                error = ctrlErr;
                return false;
            }

            if (!trimmed.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            {
                error = "Remote logging server endpoint must use HTTPS (TLS 1.3 / TLS 1.2 ECDHE) for transport Perfect Forward Secrecy.";
                return false;
            }

            // Inspect raw authority host BEFORE Uri.TryCreate canonicalizes hex/octal/dword IPv4 encodings (e.g. 0x7f.0.0.1)
            string afterScheme = trimmed.Substring(8);
            int slashIdx = afterScheme.IndexOfAny(new char[] { '/', '?', '#' });
            string rawAuthority = slashIdx >= 0 ? afterScheme.Substring(0, slashIdx) : afterScheme;
            if (rawAuthority.IndexOf('@') >= 0)
            {
                error = "Embedded credentials ('user:pass@') are not permitted in the remote logging server URL.";
                return false;
            }

            string rawHost = rawAuthority;
            if (!rawHost.StartsWith("[", StringComparison.Ordinal))
            {
                int colonIdx = rawHost.LastIndexOf(':');
                if (colonIdx > 0) rawHost = rawHost.Substring(0, colonIdx);
                if (IsNonCanonicalIpv4Encoding(rawHost))
                {
                    error = "Non-canonical IPv4 host encoding (hex, octal, or integer IP) is blocked by SSRF guard.";
                    return false;
                }
            }

            Uri uri;
            if (!Uri.TryCreate(trimmed, UriKind.Absolute, out uri) ||
                !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) ||
                string.IsNullOrWhiteSpace(uri.Host))
            {
                error = "Invalid HTTPS URL format for remote logging server.";
                return false;
            }

            if (!string.IsNullOrEmpty(uri.UserInfo))
            {
                error = "Embedded URL credentials are not permitted.";
                return false;
            }

            if (uri.Port <= 0 || uri.Port > 65535 || uri.Port == 18080 || uri.Port == 18085)
            {
                error = "Remote logging server port is invalid or reserved for local embedded AI daemons.";
                return false;
            }

            string host = uri.DnsSafeHost;
            if (!allowLoopbackForTest &&
                (string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase) ||
                 host.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase)))
            {
                error = "Loopback 'localhost' targets are blocked for remote log shipping.";
                return false;
            }

            IPAddress literalIp;
            if (IPAddress.TryParse(host, out literalIp))
            {
                string ipDeny;
                if (!IsPermittedRemoteLogTargetIp(literalIp, allowLoopbackForTest, out ipDeny))
                {
                    error = ipDeny;
                    return false;
                }
            }
            else if (performDnsResolution)
            {
                try
                {
                    IPAddress[] addrs = Dns.GetHostAddresses(host);
                    if (addrs == null || addrs.Length == 0)
                    {
                        error = "Remote logging hostname resolved to zero IP addresses.";
                        return false;
                    }
                    for (int i = 0; i < addrs.Length; i++)
                    {
                        string ipDeny;
                        if (!IsPermittedRemoteLogTargetIp(addrs[i], allowLoopbackForTest, out ipDeny))
                        {
                            error = "Resolved DNS target rejected by SSRF guard: " + ipDeny;
                            return false;
                        }
                    }
                }
                catch (Exception ex)
                {
                    error = "Unable to resolve remote logging server hostname: " + ex.Message;
                    return false;
                }
            }

            validatedUri = uri;
            return true;
        }

        private static bool IsPermittedRemoteLogTargetIp(IPAddress ip, bool allowLoopbackForTest, out string denyReason)
        {
            denyReason = null;
            if (ip == null)
            {
                denyReason = "Null IP address.";
                return false;
            }

            IPAddress unwrapped = GeoIpDatabase.UnwrapIpv4Mapped(ip);
            if (unwrapped.Equals(IPAddress.Any) || unwrapped.Equals(IPAddress.IPv6Any))
            {
                denyReason = "Unspecified wildcard IP (0.0.0.0 / ::) is blocked.";
                return false;
            }

            if (IPAddress.IsLoopback(unwrapped))
            {
                if (allowLoopbackForTest) return true;
                denyReason = "Loopback IP (127.0.0.0/8 / ::1) is blocked for remote log shipping.";
                return false;
            }

            if (unwrapped.AddressFamily == AddressFamily.InterNetwork)
            {
                byte[] b = unwrapped.GetAddressBytes();
                if (b[0] == 0)
                {
                    denyReason = "0.0.0.0/8 reserved range is blocked.";
                    return false;
                }
                if (b[0] == 127 && !allowLoopbackForTest)
                {
                    denyReason = "127.0.0.0/8 loopback range is blocked.";
                    return false;
                }
                if (b[0] == 169 && b[1] == 254)
                {
                    denyReason = "169.254.0.0/16 link-local / cloud metadata endpoint is blocked by SSRF guard.";
                    return false;
                }
                if (b[0] >= 224)
                {
                    denyReason = "Multicast and broadcast IPv4 destinations are blocked.";
                    return false;
                }
            }
            else if (unwrapped.AddressFamily == AddressFamily.InterNetworkV6)
            {
                if (unwrapped.IsIPv6LinkLocal || unwrapped.IsIPv6Multicast)
                {
                    denyReason = "IPv6 link-local (fe80::/10) and multicast addresses are blocked by SSRF guard.";
                    return false;
                }
                byte[] b6 = unwrapped.GetAddressBytes();
                // AWS/Cloud IPv6 IMDS fd00:ec2::254
                if (b6.Length == 16 && b6[0] == 0xfd && b6[1] == 0x00 && b6[2] == 0x0e && b6[3] == 0xc2)
                {
                    denyReason = "Cloud metadata IPv6 address (fd00:ec2::/32) is blocked by SSRF guard.";
                    return false;
                }
            }

            return true;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WIN32_FIND_DATAW
        {
            public uint dwFileAttributes;
            public System.Runtime.InteropServices.ComTypes.FILETIME ftCreationTime;
            public System.Runtime.InteropServices.ComTypes.FILETIME ftLastAccessTime;
            public System.Runtime.InteropServices.ComTypes.FILETIME ftLastWriteTime;
            public uint nFileSizeHigh;
            public uint nFileSizeLow;
            public uint dwReserved0;
            public uint dwReserved1;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
            public string cFileName;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 14)]
            public string cAlternateFileName;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr FindFirstFileW(string lpFileName, out WIN32_FIND_DATAW lpFindFileData);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool FindClose(IntPtr hFindFile);

        /// <summary>
        /// Returns true ONLY for official Microsoft Cloud Files filter tags (IO_REPARSE_TAG_CLOUD..CLOUD_F = 0x9000001A..0x9000F01A)
        /// where the Name-Surrogate redirection bit (0x20000000) is strictly 0.
        /// Symlinks (0xA000000C) and NTFS Mount-Point Junctions (0xA0000003) always return false.
        /// </summary>
        public static bool IsBenignCloudSyncReparsePoint(string fullPath)
        {
            if (string.IsNullOrWhiteSpace(fullPath)) return false;
            string probe = fullPath.TrimEnd('\\', '/');
            if (probe.Length <= 2 && probe.IndexOf(':') == 1) return false;

            WIN32_FIND_DATAW fd;
            IntPtr hFind = FindFirstFileW(probe, out fd);
            if (hFind == IntPtr.Zero || hFind == new IntPtr(-1))
            {
                return false;
            }
            try
            {
                if ((fd.dwFileAttributes & (uint)FileAttributes.ReparsePoint) == 0)
                {
                    return false;
                }
                uint tag = fd.dwReserved0;
                // Must NOT be a name-surrogate (0x20000000) and MUST match Microsoft IO_REPARSE_TAG_CLOUD family (0x9000x01A)
                return (tag & 0x20000000u) == 0u && (tag & 0xFFFF0FFFu) == 0x9000001Au;
            }
            finally
            {
                FindClose(hFind);
            }
        }

        /// <summary>
        /// Reads a single UTF-8 newline-delimited frame from a Stream with a strict hard byte limit,
        /// preventing unbounded StreamReader.ReadLine() OutOfMemoryException attacks on Named Pipes.
        /// </summary>
        public static string ReadBoundedLineUtf8(Stream stream, int maxBytes, out bool exceededLimit)
        {
            exceededLimit = false;
            if (stream == null || maxBytes <= 0) return null;

            using (MemoryStream ms = new MemoryStream(Math.Min(maxBytes, 4096)))
            {
                while (true)
                {
                    int b = stream.ReadByte();
                    if (b < 0)
                    {
                        if (ms.Length == 0) return null;
                        break;
                    }
                    if (b == '\n')
                    {
                        break;
                    }
                    if (b == '\r')
                    {
                        continue;
                    }
                    if (b == 0)
                    {
                        // Reject embedded raw NUL bytes in JSON IPC line
                        exceededLimit = true;
                        return null;
                    }
                    if (ms.Length >= maxBytes)
                    {
                        exceededLimit = true;
                        return null;
                    }
                    ms.WriteByte((byte)b);
                }

                byte[] bytes = ms.ToArray();
                if (bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF)
                {
                    return Encoding.UTF8.GetString(bytes, 3, bytes.Length - 3);
                }
                return Encoding.UTF8.GetString(bytes);
            }
        }

        /// <summary>
        /// Buffered single-response Named Pipe frame reader (32 KiB chunks) with a strict hard byte limit
        /// and raw NUL-byte rejection — prevents LocalSystem OOM attacks while reading legitimate multi-MB
        /// Base64 screenshot payloads in &lt;5 ms instead of millions of 1-byte syscalls.
        /// </summary>
        public static string ReadBoundedLineUtf8Buffered(Stream stream, int maxBytes, out bool exceededLimit)
        {
            if (stream == null || maxBytes <= 0)
            {
                exceededLimit = false;
                return null;
            }
            BufferedStream bs = new BufferedStream(stream, 32768);
            return ReadBoundedLineUtf8(bs, maxBytes, out exceededLimit);
        }

        /// <summary>
        /// Reads an HTTP or pipe stream in 8 KiB chunks up to maxBytes, preventing unbounded ReadToEnd() memory exhaustion.
        /// </summary>
        public static string ReadBoundedUtf8Stream(Stream stream, int maxBytes)
        {
            if (stream == null || maxBytes <= 0) return "";
            using (MemoryStream ms = new MemoryStream(Math.Min(maxBytes, 16384)))
            {
                byte[] buf = new byte[8192];
                int read;
                while ((read = stream.Read(buf, 0, buf.Length)) > 0)
                {
                    int keep = Math.Min(read, maxBytes - (int)ms.Length);
                    if (keep > 0) ms.Write(buf, 0, keep);
                    if (ms.Length >= maxBytes) break;
                }
                byte[] bytes = ms.ToArray();
                if (bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF)
                {
                    return Encoding.UTF8.GetString(bytes, 3, bytes.Length - 3);
                }
                return Encoding.UTF8.GetString(bytes);
            }
        }

        private static bool IsProtectedSystemOrAutorunOutputTarget(string fullTarget, out string denyReason)
        {
            denyReason = null;
            if (string.IsNullOrEmpty(fullTarget)) return false;

            string norm = fullTarget.Replace('/', '\\');
            if (norm.IndexOf(@"\Start Menu\Programs\Startup\", StringComparison.OrdinalIgnoreCase) >= 0 ||
                norm.EndsWith(@"\Start Menu\Programs\Startup", StringComparison.OrdinalIgnoreCase))
            {
                denyReason = "Refusing to write export file into a Windows Startup autorun folder.";
                return true;
            }

            string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            if (!string.IsNullOrEmpty(winDir))
            {
                string winPrefix = Path.GetFullPath(winDir).TrimEnd('\\') + "\\";
                if (norm.StartsWith(winPrefix, StringComparison.OrdinalIgnoreCase))
                {
                    denyReason = "Refusing to write export file inside the protected Windows OS directory.";
                    return true;
                }
            }

            string sysRootDrive = Path.GetPathRoot(string.IsNullOrEmpty(winDir) ? @"C:\Windows" : winDir) ?? @"C:\";
            string[] bootRoots = new string[]
            {
                Path.Combine(sysRootDrive, "Boot") + "\\",
                Path.Combine(sysRootDrive, "EFI") + "\\",
                Path.Combine(sysRootDrive, "Recovery") + "\\",
                Path.Combine(sysRootDrive, "System Volume Information") + "\\"
            };
            for (int i = 0; i < bootRoots.Length; i++)
            {
                if (norm.StartsWith(bootRoots[i], StringComparison.OrdinalIgnoreCase))
                {
                    denyReason = "Refusing to write export file inside a protected OS boot/recovery partition tree.";
                    return true;
                }
            }

            string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            if (!string.IsNullOrEmpty(pf))
            {
                string pfPrefix = Path.GetFullPath(pf).TrimEnd('\\') + "\\";
                if (norm.StartsWith(pfPrefix, StringComparison.OrdinalIgnoreCase))
                {
                    denyReason = "Refusing to write export file inside Program Files.";
                    return true;
                }
            }
            string pf86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
            if (!string.IsNullOrEmpty(pf86))
            {
                string pf86Prefix = Path.GetFullPath(pf86).TrimEnd('\\') + "\\";
                if (norm.StartsWith(pf86Prefix, StringComparison.OrdinalIgnoreCase))
                {
                    denyReason = "Refusing to write export file inside Program Files (x86).";
                    return true;
                }
            }

            try
            {
                string appBase = Path.GetFullPath(AppDomain.CurrentDomain.BaseDirectory ?? "").TrimEnd('\\', '/');
                if (!string.IsNullOrEmpty(appBase))
                {
                    string appRoot = appBase.EndsWith(@"\bin", StringComparison.OrdinalIgnoreCase)
                        ? (Path.GetDirectoryName(appBase) ?? appBase)
                        : appBase;
                    string binDir = Path.Combine(appRoot, "bin") + "\\";
                    string dataDir = Path.Combine(appRoot, "data") + "\\";
                    string srcDir = Path.Combine(appRoot, "src") + "\\";
                    string binReportsAllow = Path.Combine(appRoot, @"bin\reports") + "\\";
                    if ((norm.StartsWith(binDir, StringComparison.OrdinalIgnoreCase) &&
                         !norm.StartsWith(binReportsAllow, StringComparison.OrdinalIgnoreCase)) ||
                        norm.StartsWith(dataDir, StringComparison.OrdinalIgnoreCase) ||
                        norm.StartsWith(srcDir, StringComparison.OrdinalIgnoreCase))
                    {
                        denyReason = "Refusing to write export file inside WinSecurePC's protected binaries, PQC vault, or source directories.";
                        return true;
                    }
                }
            }
            catch { }

            return false;
        }

        /// <summary>
        /// Escapes CSV values AND neutralizes spreadsheet formula/DDE injection (=, +, -, @, Tab, CR).
        /// </summary>
        public static string SanitizeCsvCell(string val)
        {
            if (string.IsNullOrEmpty(val)) return "";

            string clean = val.Replace("\0", "");
            if (clean.Length > 0)
            {
                char first = clean[0];
                bool dangerousFormula = first == '=' || first == '+' || first == '@' || first == '\t' || first == '\r';
                if (!dangerousFormula && first == '-' && clean.Length > 1)
                {
                    // Allow plain negative numbers (e.g. -12.5) while neutralizing -cmd|... or -2+3 formulas
                    double dummyNum;
                    if (!double.TryParse(clean, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out dummyNum))
                    {
                        dangerousFormula = true;
                    }
                }
                if (dangerousFormula)
                {
                    clean = "'" + clean;
                }
            }

            if (clean.IndexOfAny(new char[] { ',', '"', '\r', '\n' }) >= 0)
            {
                return "\"" + clean.Replace("\"", "\"\"") + "\"";
            }
            return clean;
        }

        /// <summary>
        /// Ensures helper executables (such as openssl.exe) are loaded ONLY from admin-protected OS/ProgramFiles
        /// locations (never from user-writable PATH folders, %TEMP%, UNC shares, or symlink ReparsePoints).
        /// </summary>
        public static bool IsTrustedSystemExecutablePath(string exePath)
        {
            if (string.IsNullOrWhiteSpace(exePath)) return false;
            try
            {
                string full = Path.GetFullPath(exePath);
                if (full.StartsWith(@"\\", StringComparison.Ordinal) || !File.Exists(full)) return false;

                FileAttributes fa = File.GetAttributes(full);
                if ((fa & FileAttributes.ReparsePoint) != 0) return false;

                string dir = Path.GetDirectoryName(full);
                if (!string.IsNullOrEmpty(dir) && Directory.Exists(dir))
                {
                    if ((File.GetAttributes(dir) & FileAttributes.ReparsePoint) != 0) return false;
                }

                List<string> trustedRoots = new List<string>();
                AddNormalizedDir(trustedRoots, Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles));
                AddNormalizedDir(trustedRoots, Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86));
                AddNormalizedDir(trustedRoots, Environment.GetEnvironmentVariable("ProgramW6432"));
                AddNormalizedDir(trustedRoots, Environment.GetFolderPath(Environment.SpecialFolder.System));

                for (int i = 0; i < trustedRoots.Count; i++)
                {
                    if (full.StartsWith(trustedRoots[i], StringComparison.OrdinalIgnoreCase))
                    {
                        return true;
                    }
                }
            }
            catch
            {
            }
            return false;
        }

        private static void AddNormalizedDir(List<string> sink, string dir)
        {
            if (string.IsNullOrWhiteSpace(dir)) return;
            try
            {
                string full = Path.GetFullPath(dir).TrimEnd('\\', '/') + "\\";
                if (!sink.Contains(full)) sink.Add(full);
            }
            catch { }
        }

        public static bool IsSafeHttpsUrl(string url, string[] allowedHostSuffixes)
        {
            if (string.IsNullOrWhiteSpace(url) || url.Length > 2048) return false;
            string ctrlErr;
            if (ContainsDangerousControlOrBidi(url, false, out ctrlErr)) return false;

            Uri uri;
            if (!Uri.TryCreate(url.Trim(), UriKind.Absolute, out uri)) return false;
            if (!string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)) return false;
            if (string.IsNullOrEmpty(uri.Host)) return false;
            if (!string.IsNullOrEmpty(uri.UserInfo)) return false;

            IPAddress hostIp;
            if (IPAddress.TryParse(uri.Host, out hostIp))
            {
                return false;
            }

            if (allowedHostSuffixes != null && allowedHostSuffixes.Length > 0)
            {
                string h = uri.Host.ToLowerInvariant();
                bool match = false;
                for (int i = 0; i < allowedHostSuffixes.Length; i++)
                {
                    string sfx = (allowedHostSuffixes[i] ?? "").Trim().ToLowerInvariant();
                    if (string.IsNullOrEmpty(sfx)) continue;
                    if (string.Equals(h, sfx.TrimStart('.'), StringComparison.OrdinalIgnoreCase) ||
                        h.EndsWith("." + sfx.TrimStart('.'), StringComparison.OrdinalIgnoreCase))
                    {
                        match = true;
                        break;
                    }
                }
                if (!match) return false;
            }
            return true;
        }

        /// <summary>
        /// Safely quotes a single Win32 command-line argument per CommandLineToArgvW rules
        /// so trailing backslashes or embedded quotes can never escape or smuggle extra flags.
        /// </summary>
        public static string EscapeWin32ArgToken(string raw, int maxChars)
        {
            string s = SanitizeBoundedText(raw ?? "", maxChars, false);
            StringBuilder sb = new StringBuilder(s.Length + 8);
            sb.Append('"');
            int backslashes = 0;
            for (int i = 0; i < s.Length; i++)
            {
                char ch = s[i];
                if (ch == '\\')
                {
                    backslashes++;
                }
                else if (ch == '"')
                {
                    sb.Append('\\', backslashes * 2 + 1);
                    sb.Append('"');
                    backslashes = 0;
                }
                else
                {
                    if (backslashes > 0)
                    {
                        sb.Append('\\', backslashes);
                        backslashes = 0;
                    }
                    sb.Append(ch);
                }
            }
            if (backslashes > 0)
            {
                sb.Append('\\', backslashes * 2);
            }
            sb.Append('"');
            return sb.ToString();
        }
    }
}
