using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace WinSecurePC.Core
{
    public sealed class TlsCertInspectionReport
    {
        public string RemoteIp { get; set; }
        public int RemotePort { get; set; }
        public string SniHostname { get; set; }
        public string DiscoveredDomain { get; set; }
        public string Badge { get; set; }
        public bool IsValid { get; set; }
        public bool IsHighRiskCa { get; set; }
        public string EngineUsed { get; set; }
        public string VerifyStatusLine { get; set; }
        public string Subject { get; set; }
        public string SubjectAltNames { get; set; }
        public string Issuer { get; set; }
        public string IssuerOrg { get; set; }
        public string IssuerCountry { get; set; }
        public string NotBefore { get; set; }
        public string NotAfter { get; set; }
        public string Sha256Fingerprint { get; set; }
        public string SerialNumber { get; set; }
        public string RawOutput { get; set; }
        public DateTime CheckedUtc { get; set; }
    }

    /// <summary>
    /// Full OpenSSL (`s_client` + `x509`) and Windows X509Chain TLS certificate validator & domain extractor.
    /// Automatically discovers peer certificate CN/SAN domains even when Windows DNS cache has expired,
    /// including process-aware SNI verification for multi-tenant CDN edges (Cloudflare/Fastly).
    /// Never connects to blocked or local private destinations.
    /// </summary>
    public sealed class TlsCertificateVerifier : IDisposable
    {
        private static readonly Regex SafeDomainRegex = new Regex(@"^[A-Za-z0-9]([A-Za-z0-9\-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9\-]{0,61}[A-Za-z0-9])?)+$", RegexOptions.Compiled);
        private static readonly TimeSpan CacheTtl = TimeSpan.FromMinutes(20);

        private readonly string _openSslExePath;
        private readonly string _openSslCaFile;
        private readonly ConcurrentDictionary<string, TlsCertInspectionReport> _cacheByEndpoint = new ConcurrentDictionary<string, TlsCertInspectionReport>(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<string, byte> _inFlight = new ConcurrentDictionary<string, byte>(StringComparer.OrdinalIgnoreCase);
        private readonly SemaphoreSlim _probeConcurrency = new SemaphoreSlim(8, 8);
        private volatile bool _disposed;

        public bool HasOpenSsl { get { return !string.IsNullOrEmpty(_openSslExePath); } }
        public string EngineSummary
        {
            get
            {
                return HasOpenSsl
                    ? ("OpenSSL CLI (" + _openSslExePath + ")")
                    : "Windows CryptoAPI / Schannel X509Chain";
            }
        }
        public int CachedCount { get { return _cacheByEndpoint.Count; } }

        public TlsCertificateVerifier()
        {
            _openSslExePath = DiscoverOpenSslBinary();
            _openSslCaFile = DiscoverOpenSslCaBundle(_openSslExePath);
        }

        public static bool IsTlsPort(int port)
        {
            return port == 443 || port == 8443 || port == 853 || port == 993 || port == 995 || port == 465 || port == 636 || port == 9443;
        }

        public TlsCertInspectionReport GetOrSchedule(
            string knownDomain,
            string processName,
            string providerOrg,
            string remoteIp,
            int remotePort,
            bool isBlockedOrLocal,
            SecurityPolicyConfig policy,
            Action<string, string> onDomainDiscovered)
        {
            if (isBlockedOrLocal)
            {
                return new TlsCertInspectionReport
                {
                    RemoteIp = remoteIp,
                    RemotePort = remotePort,
                    SniHostname = knownDomain,
                    Badge = "Blocked",
                    VerifyStatusLine = "Skipped certificate probe (blocked or local endpoint)",
                    IsValid = false,
                    CheckedUtc = DateTime.UtcNow
                };
            }

            if (!IsTlsPort(remotePort))
            {
                return new TlsCertInspectionReport
                {
                    RemoteIp = remoteIp,
                    RemotePort = remotePort,
                    SniHostname = knownDomain,
                    Badge = "Non-TLS",
                    VerifyStatusLine = "Port " + remotePort + " is not a standard TLS port",
                    IsValid = false,
                    CheckedUtc = DateTime.UtcNow
                };
            }

            string cleanDomain = NormalizeDomain(knownDomain);
            string procKey = string.IsNullOrEmpty(cleanDomain) ? (processName ?? "").Trim().ToLowerInvariant() : "";
            string cacheKey = string.Format("{0}:{1}|{2}|{3}", remoteIp, remotePort, cleanDomain, procKey);
            string ipOnlyKey = string.Format("{0}:{1}|", remoteIp, remotePort);

            TlsCertInspectionReport cached;
            if (_cacheByEndpoint.TryGetValue(cacheKey, out cached) && (DateTime.UtcNow - cached.CheckedUtc) < CacheTtl)
            {
                return cached;
            }
            if (string.IsNullOrEmpty(cleanDomain) && _cacheByEndpoint.TryGetValue(ipOnlyKey, out cached) && cached.IsValid && (DateTime.UtcNow - cached.CheckedUtc) < CacheTtl)
            {
                return cached;
            }

            if (!_disposed && _inFlight.TryAdd(cacheKey, 1))
            {
                SecurityPolicyConfig polSnap = policy;
                Thread probeThread = new Thread(delegate()
                {
                    try
                    {
                        _probeConcurrency.Wait();
                        try
                        {
                            if (_disposed) return;
                            TlsCertInspectionReport report = InspectEndpointAuto(cleanDomain, processName, providerOrg, remoteIp, remotePort, polSnap);
                            _cacheByEndpoint[cacheKey] = report;
                            if (report.IsValid)
                            {
                                _cacheByEndpoint[ipOnlyKey] = report;
                            }
                            if (!string.IsNullOrEmpty(report.DiscoveredDomain))
                            {
                                _cacheByEndpoint[string.Format("{0}:{1}|{2}|", remoteIp, remotePort, report.DiscoveredDomain)] = report;
                                if (onDomainDiscovered != null)
                                {
                                    onDomainDiscovered(remoteIp, report.DiscoveredDomain);
                                }
                            }
                        }
                        finally
                        {
                            _probeConcurrency.Release();
                        }
                    }
                    catch
                    {
                    }
                    finally
                    {
                        byte b;
                        _inFlight.TryRemove(cacheKey, out b);
                    }
                });
                probeThread.IsBackground = true;
                probeThread.Start();
            }

            return new TlsCertInspectionReport
            {
                RemoteIp = remoteIp,
                RemotePort = remotePort,
                SniHostname = cleanDomain,
                Badge = "Checking...",
                VerifyStatusLine = "Verifying TLS certificate via OpenSSL...",
                IsValid = false,
                CheckedUtc = DateTime.UtcNow
            };
        }

        private TlsCertInspectionReport InspectEndpointAuto(
            string knownDomain,
            string processName,
            string providerOrg,
            string remoteIp,
            int remotePort,
            SecurityPolicyConfig policy)
        {
            TlsCertInspectionReport rep = InspectEndpointNow(knownDomain, processName, providerOrg, remoteIp, remotePort, policy);

            // If reverse-DNS PTR (e.g. a23-6-69-24.deploy.static.akamaitechnologies.com or lb-*.github.com) caused a Host Mismatch,
            // check whether the peer X.509 certificate itself carries a valid trusted domain (e.g. storeedge.microsoft.com, github.com)!
            if (!rep.IsValid && !string.IsNullOrEmpty(knownDomain) && rep.Badge == "FAIL · Host Mismatch")
            {
                TlsCertInspectionReport peerProbe = InspectEndpointNow("", processName, providerOrg, remoteIp, remotePort, policy);
                if (peerProbe.IsValid && !string.IsNullOrEmpty(peerProbe.DiscoveredDomain))
                {
                    return peerProbe;
                }
            }
            return rep;
        }

        /// <summary>
        /// Synchronous on-demand full certificate inspection (used by the "View Cert" popup button
        /// and background worker). Resolves peer CN/SAN even if no SNI domain was initially cached!
        /// </summary>
        public TlsCertInspectionReport InspectEndpointNow(
            string sniDomain,
            string processName,
            string providerOrg,
            string remoteIp,
            int remotePort,
            SecurityPolicyConfig policy)
        {
            if (remotePort < 1 || remotePort > 65535)
            {
                return new TlsCertInspectionReport
                {
                    RemoteIp = remoteIp,
                    RemotePort = remotePort,
                    Badge = "Invalid Port",
                    VerifyStatusLine = "Invalid TCP port for TLS inspection.",
                    CheckedUtc = DateTime.UtcNow
                };
            }

            string cleanDomain = NormalizeDomain(sniDomain);
            IPAddress ip = null;
            string rawIpTrim = (remoteIp ?? "").Trim();
            bool needDnsResolve = string.IsNullOrEmpty(rawIpTrim) ||
                                  rawIpTrim == "0.0.0.0" ||
                                  rawIpTrim == "::" ||
                                  rawIpTrim == "—";

            if (!needDnsResolve)
            {
                if (InputSecurityGuard.IsNonCanonicalIpv4Encoding(rawIpTrim))
                {
                    return new TlsCertInspectionReport
                    {
                        RemoteIp = remoteIp,
                        RemotePort = remotePort,
                        Badge = "Invalid IP",
                        VerifyStatusLine = "Rejected non-canonical IPv4 encoding: " + InputSecurityGuard.SanitizeBoundedText(remoteIp, 64, false),
                        CheckedUtc = DateTime.UtcNow
                    };
                }
                if (!IPAddress.TryParse(rawIpTrim, out ip))
                {
                    // Caller passed a domain name in remoteIp (domain-only rule / historical website row)
                    string fallbackHost = NormalizeDomain(rawIpTrim);
                    if (!string.IsNullOrEmpty(fallbackHost))
                    {
                        if (string.IsNullOrEmpty(cleanDomain)) cleanDomain = fallbackHost;
                        needDnsResolve = true;
                    }
                    else
                    {
                        return new TlsCertInspectionReport
                        {
                            RemoteIp = remoteIp,
                            RemotePort = remotePort,
                            Badge = "Invalid IP",
                            VerifyStatusLine = "Invalid remote IP or domain: " + InputSecurityGuard.SanitizeBoundedText(remoteIp, 64, false),
                            CheckedUtc = DateTime.UtcNow
                        };
                    }
                }
            }

            if (needDnsResolve)
            {
                string resolveErr;
                if (!TryResolvePublicEndpointIpForDomain(cleanDomain, out ip, out resolveErr))
                {
                    return new TlsCertInspectionReport
                    {
                        RemoteIp = !string.IsNullOrEmpty(cleanDomain) ? cleanDomain : remoteIp,
                        RemotePort = remotePort,
                        SniHostname = cleanDomain,
                        Badge = "DNS / Guard",
                        VerifyStatusLine = resolveErr,
                        CheckedUtc = DateTime.UtcNow
                    };
                }
            }

            if (InputSecurityGuard.IsLoopbackLinkLocalOrUnspecifiedIp(ip))
            {
                return new TlsCertInspectionReport
                {
                    RemoteIp = ip != null ? ip.ToString() : remoteIp,
                    RemotePort = remotePort,
                    Badge = "Local Skipped",
                    VerifyStatusLine = "Refusing TLS probe against loopback, link-local, or unspecified host address.",
                    CheckedUtc = DateTime.UtcNow
                };
            }

            List<string> candidates = BuildSniCandidates(cleanDomain, processName, providerOrg);

            // 1. If we have an explicit domain, verify directly against it first.
            if (!string.IsNullOrEmpty(cleanDomain))
            {
                return RunSingleInspection(cleanDomain, ip, remotePort, policy);
            }

            // 2. Try SNI-less peer certificate discovery first (works for Microsoft, Google, GitHub, AWS, dedicated hosts).
            TlsCertInspectionReport directProbe = RunSingleInspection("", ip, remotePort, policy);
            if (!string.IsNullOrEmpty(directProbe.DiscoveredDomain))
            {
                // Re-verify strictly with -servername & -verify_hostname against the discovered certificate domain!
                string disc = NormalizeDomain(directProbe.DiscoveredDomain);
                if (!string.IsNullOrEmpty(disc))
                {
                    return RunSingleInspection(disc, ip, remotePort, policy);
                }
                return directProbe;
            }

            // 3. Multi-tenant SNI-only CDN (e.g. Cloudflare SSL alert 40): test process/provider SNI candidates
            //    and accept ONLY if OpenSSL cryptographically verifies `Verify return code: 0 (ok)`!
            for (int i = 0; i < candidates.Count; i++)
            {
                TlsCertInspectionReport candReport = RunSingleInspection(candidates[i], ip, remotePort, policy);
                if (candReport.IsValid)
                {
                    if (string.IsNullOrEmpty(candReport.DiscoveredDomain))
                        candReport.DiscoveredDomain = candidates[i];
                    return candReport;
                }
            }

            directProbe.Badge = "SNI Required";
            if (string.IsNullOrEmpty(directProbe.VerifyStatusLine) || directProbe.VerifyStatusLine.Contains("no peer"))
            {
                directProbe.VerifyStatusLine = "Multi-tenant TLS edge requires SNI hostname (enter a domain above and click Re-Verify with OpenSSL).";
            }
            return directProbe;
        }

        public static bool IsSafePublicDnsResolvedIp(IPAddress candidate)
        {
            if (candidate == null) return false;
            IPAddress unwrapped = GeoIpDatabase.UnwrapIpv4Mapped(candidate);
            if (InputSecurityGuard.IsLoopbackLinkLocalOrUnspecifiedIp(unwrapped)) return false;
            if (unwrapped.AddressFamily == AddressFamily.InterNetwork)
            {
                return !GeoIpDatabase.IsPrivateOrLoopbackV4(GeoIpDatabase.Ipv4ToUint(unwrapped));
            }
            if (unwrapped.AddressFamily == AddressFamily.InterNetworkV6)
            {
                return !GeoIpDatabase.IsPrivateOrLoopbackV6(unwrapped);
            }
            return false;
        }

        public static bool TryResolvePublicEndpointIpForDomain(string domain, out IPAddress resolvedIp, out string errorMessage)
        {
            resolvedIp = null;
            errorMessage = null;
            string strictDomain;
            string domErr;
            if (!InputSecurityGuard.IsStrictDomainOrTld(domain, false, out strictDomain, out domErr))
            {
                errorMessage = "Invalid domain for TLS inspection: " + (domErr ?? "rejected");
                return false;
            }

            try
            {
                IPAddress[] addrs = Dns.GetHostAddresses(strictDomain);
                if (addrs == null || addrs.Length == 0)
                {
                    errorMessage = "DNS returned no IP addresses for " + strictDomain + ".";
                    return false;
                }

                IPAddress firstSafeV6 = null;
                bool sawBlockedPrivateOrLocal = false;
                for (int i = 0; i < addrs.Length; i++)
                {
                    IPAddress cand = GeoIpDatabase.UnwrapIpv4Mapped(addrs[i]);
                    if (!IsSafePublicDnsResolvedIp(cand))
                    {
                        sawBlockedPrivateOrLocal = true;
                        continue;
                    }
                    if (cand.AddressFamily == AddressFamily.InterNetwork)
                    {
                        resolvedIp = cand;
                        return true;
                    }
                    if (firstSafeV6 == null && cand.AddressFamily == AddressFamily.InterNetworkV6)
                    {
                        firstSafeV6 = cand;
                    }
                }
                if (firstSafeV6 != null)
                {
                    resolvedIp = firstSafeV6;
                    return true;
                }
                errorMessage = sawBlockedPrivateOrLocal
                    ? ("Refused TLS probe: " + strictDomain + " resolved to loopback/private/link-local address (DNS-rebinding guard).")
                    : ("No routable public IP resolved for " + strictDomain + ".");
                return false;
            }
            catch (Exception ex)
            {
                errorMessage = "DNS resolution failed for " + strictDomain + ": " + ex.Message;
                return false;
            }
        }

        public TlsCertInspectionReport VerifyNow(string domain, string remoteIp, int remotePort, SecurityPolicyConfig policy)
        {
            TlsCertInspectionReport rep = InspectEndpointNow(domain, "", "", remoteIp, remotePort, policy);
            string clean = NormalizeDomain(domain);
            _cacheByEndpoint[string.Format("{0}:{1}|{2}|", remoteIp, remotePort, clean)] = rep;
            return rep;
        }

        private TlsCertInspectionReport RunSingleInspection(string sniHost, IPAddress ip, int port, SecurityPolicyConfig policy)
        {
            if (HasOpenSsl)
            {
                return InspectViaOpenSsl(sniHost, ip, port, policy);
            }
            return InspectViaSchannel(sniHost, ip, port, policy);
        }

        private TlsCertInspectionReport InspectViaOpenSsl(string sniHost, IPAddress ip, int port, SecurityPolicyConfig policy)
        {
            string connectTarget = ip.AddressFamily == AddressFamily.InterNetworkV6
                ? string.Format("[{0}]:{1}", ip, port)
                : string.Format("{0}:{1}", ip, port);

            string safeSni = NormalizeDomain(sniHost);
            StringBuilder args = new StringBuilder();
            args.Append("s_client -connect ").Append(InputSecurityGuard.EscapeWin32ArgToken(connectTarget, 80));
            if (!string.IsNullOrEmpty(safeSni) && !safeSni.StartsWith("-", StringComparison.Ordinal))
            {
                string escapedSni = InputSecurityGuard.EscapeWin32ArgToken(safeSni, InputSecurityGuard.MaxDomainLength);
                args.Append(" -servername ").Append(escapedSni);
                args.Append(" -verify_hostname ").Append(escapedSni);
            }
            if (!string.IsNullOrEmpty(_openSslCaFile) && File.Exists(_openSslCaFile))
            {
                args.Append(" -CAfile ").Append(InputSecurityGuard.EscapeWin32ArgToken(_openSslCaFile, 260));
            }

            string sClientText = RunProcessCapture(_openSslExePath, args.ToString(), "Q", 3000);
            if (string.IsNullOrEmpty(sClientText))
            {
                return new TlsCertInspectionReport
                {
                    RemoteIp = ip.ToString(),
                    RemotePort = port,
                    SniHostname = sniHost,
                    EngineUsed = "OpenSSL CLI",
                    Badge = "TLS Timeout",
                    VerifyStatusLine = "OpenSSL connection timed out (" + connectTarget + ")",
                    RawOutput = "Timeout connecting to " + connectTarget,
                    CheckedUtc = DateTime.UtcNow
                };
            }

            // Extract PEM certificate from s_client output and run `openssl x509` for full dates, SANs, serial & SHA-256 fingerprint!
            string pemCert = ExtractPemCertificate(sClientText);
            string x509Details = "";
            if (!string.IsNullOrEmpty(pemCert))
            {
                x509Details = RunProcessCapture(
                    _openSslExePath,
                    "x509 -noout -subject -issuer -dates -serial -fingerprint -sha256 -ext subjectAltName",
                    pemCert,
                    2500);
            }

            return ParseOpenSslInspection(sniHost, ip.ToString(), port, sClientText, x509Details, policy);
        }

        private TlsCertInspectionReport ParseOpenSslInspection(
            string sniHost,
            string remoteIp,
            int remotePort,
            string sClientOut,
            string x509Out,
            SecurityPolicyConfig policy)
        {
            string subjectLine = FirstNonEmpty(MatchLinePrefix(x509Out, "subject="), MatchLinePrefix(sClientOut, "subject="));
            string issuerLine = FirstNonEmpty(MatchLinePrefix(x509Out, "issuer="), MatchLinePrefix(sClientOut, "issuer="));
            string verifyCodeLine = MatchLinePrefix(sClientOut, "Verify return code:");
            string notBefore = StripPrefix(MatchLinePrefix(x509Out, "notBefore="), "notBefore=");
            string notAfter = StripPrefix(MatchLinePrefix(x509Out, "notAfter="), "notAfter=");
            string serial = StripPrefix(MatchLinePrefix(x509Out, "serial="), "serial=");
            string sha256Fp = StripPrefix(MatchLinePrefix(x509Out, "sha256 Fingerprint="), "sha256 Fingerprint=");
            if (string.IsNullOrEmpty(sha256Fp))
                sha256Fp = StripPrefix(MatchLinePrefix(x509Out, "SHA256 Fingerprint="), "SHA256 Fingerprint=");

            string sanList = ExtractSanDnsNames(x509Out);
            string subjectCn = ExtractDnField(subjectLine, "CN");
            string discovered = PickBestDomain(sniHost, subjectCn, sanList);

            if (string.IsNullOrEmpty(subjectLine) && string.IsNullOrEmpty(pemOrCertPresent(sClientOut)))
            {
                return new TlsCertInspectionReport
                {
                    RemoteIp = remoteIp,
                    RemotePort = remotePort,
                    SniHostname = sniHost,
                    EngineUsed = "OpenSSL CLI (" + _openSslExePath + ")",
                    Badge = "No Cert",
                    VerifyStatusLine = "TLS handshake returned no peer certificate (SNI required or non-TLS port)",
                    RawOutput = TrimForDisplay(sClientOut),
                    CheckedUtc = DateTime.UtcNow
                };
            }

            string issuerOrg = ExtractDnField(issuerLine, "O");
            if (string.IsNullOrEmpty(issuerOrg)) issuerOrg = ExtractDnField(issuerLine, "CN");
            if (string.IsNullOrEmpty(issuerOrg)) issuerOrg = "CA";
            string shortIssuer = ShortenIssuerLabel(issuerOrg);
            string issuerCountry = ExtractDnField(issuerLine, "C").ToUpperInvariant();

            bool okCode = verifyCodeLine.IndexOf("0 (ok)", StringComparison.OrdinalIgnoreCase) >= 0;
            bool verifyOk = (!string.IsNullOrEmpty(sniHost) && sClientOut.IndexOf("Verification: OK", StringComparison.OrdinalIgnoreCase) >= 0 && okCode) ||
                            (string.IsNullOrEmpty(sniHost) && okCode);
            bool riskyCa = !string.IsNullOrEmpty(issuerCountry) && policy != null && policy.IsCountryBlocked(issuerCountry);

            string badge;
            string statusLine;
            bool finalValid = false;

            if (verifyOk && !riskyCa)
            {
                badge = "OK · " + shortIssuer;
                statusLine = "VERIFIED OK — " + verifyCodeLine;
                finalValid = true;
            }
            else if (riskyCa)
            {
                badge = "WARN · " + issuerCountry + "-CA";
                statusLine = "WARNING: Certificate issued by CA in blocked jurisdiction (" + issuerCountry + ")";
            }
            else
            {
                string reasonShort = "Invalid";
                if (verifyCodeLine.IndexOf("expired", StringComparison.OrdinalIgnoreCase) >= 0) reasonShort = "Expired";
                else if (verifyCodeLine.IndexOf("self-signed", StringComparison.OrdinalIgnoreCase) >= 0 || verifyCodeLine.IndexOf("self signed", StringComparison.OrdinalIgnoreCase) >= 0) reasonShort = "Self-Signed";
                else if (verifyCodeLine.IndexOf("hostname mismatch", StringComparison.OrdinalIgnoreCase) >= 0 || sClientOut.IndexOf("Hostname mismatch", StringComparison.OrdinalIgnoreCase) >= 0) reasonShort = "Host Mismatch";
                else if (verifyCodeLine.IndexOf("untrusted", StringComparison.OrdinalIgnoreCase) >= 0 || verifyCodeLine.IndexOf("unable to get local issuer", StringComparison.OrdinalIgnoreCase) >= 0) reasonShort = "Untrusted CA";
                badge = "FAIL · " + reasonShort;
                statusLine = string.IsNullOrEmpty(verifyCodeLine) ? "Certificate verification failed" : verifyCodeLine;
            }

            string combinedRaw = (!string.IsNullOrEmpty(x509Out) ? (x509Out.Trim() + "\r\n\r\n--- OpenSSL Handshake ---\r\n") : "") + TrimForDisplay(sClientOut);

            return new TlsCertInspectionReport
            {
                RemoteIp = remoteIp,
                RemotePort = remotePort,
                SniHostname = string.IsNullOrEmpty(sniHost) ? discovered : sniHost,
                DiscoveredDomain = discovered,
                Badge = badge,
                IsValid = finalValid,
                IsHighRiskCa = riskyCa,
                EngineUsed = "OpenSSL CLI (" + _openSslExePath + ")",
                VerifyStatusLine = statusLine,
                Subject = StripPrefix(subjectLine, "subject="),
                SubjectAltNames = string.IsNullOrEmpty(sanList) ? subjectCn : sanList,
                Issuer = StripPrefix(issuerLine, "issuer="),
                IssuerOrg = shortIssuer,
                IssuerCountry = issuerCountry,
                NotBefore = notBefore,
                NotAfter = notAfter,
                Sha256Fingerprint = sha256Fp,
                SerialNumber = serial,
                RawOutput = combinedRaw,
                CheckedUtc = DateTime.UtcNow
            };
        }

        private TlsCertInspectionReport InspectViaSchannel(string sniHost, IPAddress ip, int port, SecurityPolicyConfig policy)
        {
            try
            {
                using (TcpClient tcp = new TcpClient(ip.AddressFamily))
                {
                    IAsyncResult ar = tcp.BeginConnect(ip, port, null, null);
                    if (!ar.AsyncWaitHandle.WaitOne(3500))
                    {
                        return new TlsCertInspectionReport
                        {
                            RemoteIp = ip.ToString(),
                            RemotePort = port,
                            SniHostname = sniHost,
                            EngineUsed = "Windows Schannel X509Chain",
                            Badge = "TLS Timeout",
                            VerifyStatusLine = "TLS connect timed out",
                            CheckedUtc = DateTime.UtcNow
                        };
                    }
                    tcp.EndConnect(ar);

                    SslPolicyErrors sslErrors = SslPolicyErrors.None;
                    X509Certificate2 leaf = null;
                    string targetHost = string.IsNullOrEmpty(sniHost) ? ip.ToString() : sniHost;

                    using (SslStream ssl = new SslStream(tcp.GetStream(), false,
                        delegate(object s, X509Certificate cert, X509Chain chain, SslPolicyErrors errs)
                        {
                            sslErrors = errs;
                            if (cert != null) leaf = new X509Certificate2(cert);
                            return true;
                        }))
                    {
                        ssl.AuthenticateAsClient(targetHost, null, SslProtocols.Tls12, false);
                    }

                    if (leaf == null)
                    {
                        return new TlsCertInspectionReport
                        {
                            RemoteIp = ip.ToString(),
                            RemotePort = port,
                            SniHostname = sniHost,
                            EngineUsed = "Windows Schannel X509Chain",
                            Badge = "No Cert",
                            VerifyStatusLine = "Peer presented no X.509 certificate",
                            CheckedUtc = DateTime.UtcNow
                        };
                    }

                    string cn = ExtractDnField(leaf.Subject, "CN");
                    string disc = PickBestDomain(sniHost, cn, "");
                    string issuerOrg = ShortenIssuerLabel(ExtractDnField(leaf.Issuer, "O"));
                    string issuerCc = ExtractDnField(leaf.Issuer, "C").ToUpperInvariant();
                    bool riskyCa = !string.IsNullOrEmpty(issuerCc) && policy != null && policy.IsCountryBlocked(issuerCc);
                    bool ok = (sslErrors == SslPolicyErrors.None || (string.IsNullOrEmpty(sniHost) && sslErrors == SslPolicyErrors.RemoteCertificateNameMismatch)) && !riskyCa;

                    return new TlsCertInspectionReport
                    {
                        RemoteIp = ip.ToString(),
                        RemotePort = port,
                        SniHostname = string.IsNullOrEmpty(sniHost) ? disc : sniHost,
                        DiscoveredDomain = disc,
                        Badge = ok ? ("OK · " + issuerOrg) : (riskyCa ? ("WARN · " + issuerCc + "-CA") : "FAIL · Cert"),
                        IsValid = ok,
                        IsHighRiskCa = riskyCa,
                        EngineUsed = "Windows Schannel X509Chain",
                        VerifyStatusLine = ok ? "VERIFIED OK (Windows X509Chain)" : ("SSL Policy Errors: " + sslErrors),
                        Subject = leaf.Subject,
                        SubjectAltNames = cn,
                        Issuer = leaf.Issuer,
                        IssuerOrg = issuerOrg,
                        IssuerCountry = issuerCc,
                        NotBefore = leaf.NotBefore.ToString("yyyy-MM-dd HH:mm:ss"),
                        NotAfter = leaf.NotAfter.ToString("yyyy-MM-dd HH:mm:ss"),
                        Sha256Fingerprint = leaf.Thumbprint,
                        SerialNumber = leaf.SerialNumber,
                        RawOutput = leaf.ToString(true),
                        CheckedUtc = DateTime.UtcNow
                    };
                }
            }
            catch (Exception ex)
            {
                return new TlsCertInspectionReport
                {
                    RemoteIp = ip.ToString(),
                    RemotePort = port,
                    SniHostname = sniHost,
                    EngineUsed = "Windows Schannel X509Chain",
                    Badge = "No Cert",
                    VerifyStatusLine = "TLS handshake failed: " + ex.Message,
                    RawOutput = ex.ToString(),
                    CheckedUtc = DateTime.UtcNow
                };
            }
        }

        private static List<string> BuildSniCandidates(string cleanDomain, string processName, string providerOrg)
        {
            List<string> list = new List<string>();
            if (!string.IsNullOrEmpty(cleanDomain))
            {
                list.Add(cleanDomain);
                return list;
            }

            string p = (processName ?? "").ToLowerInvariant();
            if (p.Contains("chatgpt"))
            {
                list.Add("chatgpt.com");
                list.Add("ab.chatgpt.com");
                list.Add("api.openai.com");
            }
            else if (p.Contains("codex"))
            {
                list.Add("api.openai.com");
                list.Add("chatgpt.com");
                list.Add("auth.openai.com");
            }
            else if (p.Contains("claude") || p.Contains("artex"))
            {
                list.Add("api.anthropic.com");
                list.Add("claude.ai");
            }
            else if (p.Contains("git"))
            {
                list.Add("github.com");
                list.Add("api.github.com");
            }
            else if (p.Contains("code"))
            {
                list.Add("marketplace.visualstudio.com");
                list.Add("update.code.visualstudio.com");
                list.Add("github.com");
            }
            else if (p.Contains("onedrive"))
            {
                list.Add("onedrive.live.com");
                list.Add("login.live.com");
            }
            else if (p.Contains("agy") || p.Contains("gemini"))
            {
                list.Add("generativelanguage.googleapis.com");
                list.Add("oauth2.googleapis.com");
                list.Add("www.google.com");
            }
            else if (p.Contains("teams"))
            {
                list.Add("teams.microsoft.com");
            }

            string org = (providerOrg ?? "").ToLowerInvariant();
            if (org.Contains("anthropic") && !list.Contains("api.anthropic.com")) list.Add("api.anthropic.com");
            if (org.Contains("github") && !list.Contains("github.com")) list.Add("github.com");
            if (org.Contains("google llc") && !list.Contains("www.google.com")) list.Add("www.google.com");
            if (org.Contains("cloudflare dns")) list.Add("cloudflare-dns.com");
            if (org.Contains("google public dns")) list.Add("dns.google");

            return list;
        }

        private static string NormalizeDomain(string domain)
        {
            string clean = (domain ?? "").Trim().TrimEnd('.').TrimStart('*', '.');
            if (string.IsNullOrEmpty(clean) || clean == "—" || clean.Contains(" ") || clean.Contains("["))
                return "";
            if (clean.EndsWith(".invalid", StringComparison.OrdinalIgnoreCase) || string.Equals(clean, "invalid", StringComparison.OrdinalIgnoreCase))
                return "";
            return SafeDomainRegex.IsMatch(clean) ? clean.ToLowerInvariant() : "";
        }

        private static string PickBestDomain(string sniHost, string subjectCn, string sanCsv)
        {
            if (!string.IsNullOrEmpty(sniHost)) return sniHost;

            // Prefer exact non-wildcard DNS names first (since *.wns.windows.com does not match bare wns.windows.com)
            string rawCn = (subjectCn ?? "").Trim();
            if (!rawCn.StartsWith("*.") && !string.IsNullOrEmpty(NormalizeDomain(rawCn)))
            {
                return NormalizeDomain(rawCn);
            }

            if (!string.IsNullOrEmpty(sanCsv))
            {
                string[] parts = sanCsv.Split(new char[] { ',', ' ' }, StringSplitOptions.RemoveEmptyEntries);
                for (int i = 0; i < parts.Length; i++)
                {
                    string rawSan = parts[i].Trim();
                    if (!rawSan.StartsWith("*.") && !string.IsNullOrEmpty(NormalizeDomain(rawSan)))
                        return NormalizeDomain(rawSan);
                }
                for (int i = 0; i < parts.Length; i++)
                {
                    string item = NormalizeDomain(parts[i]);
                    if (!string.IsNullOrEmpty(item)) return "client." + item;
                }
            }

            string fallbackCn = NormalizeDomain(rawCn);
            return !string.IsNullOrEmpty(fallbackCn) ? (rawCn.StartsWith("*.") ? ("client." + fallbackCn) : fallbackCn) : "";
        }

        private static string ExtractPemCertificate(string text)
        {
            if (string.IsNullOrEmpty(text)) return "";
            const string beginTag = "-----BEGIN CERTIFICATE-----";
            const string endTag = "-----END CERTIFICATE-----";
            int s = text.IndexOf(beginTag, StringComparison.Ordinal);
            if (s < 0) return "";
            int e = text.IndexOf(endTag, s, StringComparison.Ordinal);
            if (e < 0) return "";
            return text.Substring(s, (e + endTag.Length) - s);
        }

        private static string pemOrCertPresent(string sClientOut)
        {
            return sClientOut != null && sClientOut.IndexOf("BEGIN CERTIFICATE", StringComparison.Ordinal) >= 0 ? "yes" : "";
        }

        private static string ExtractSanDnsNames(string x509Out)
        {
            if (string.IsNullOrEmpty(x509Out)) return "";
            MatchCollection matches = Regex.Matches(x509Out, @"DNS:([A-Za-z0-9\*\.\-]+)");
            if (matches.Count == 0) return "";
            List<string> names = new List<string>();
            for (int i = 0; i < matches.Count && names.Count < 8; i++)
            {
                string d = matches[i].Groups[1].Value;
                if (!names.Contains(d)) names.Add(d);
            }
            return string.Join(", ", names.ToArray());
        }

        private static string RunProcessCapture(string exePath, string arguments, string stdinText, int timeoutMs)
        {
            ProcessStartInfo psi = new ProcessStartInfo
            {
                FileName = exePath,
                Arguments = arguments,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };

            try
            {
                using (Process proc = Process.Start(psi))
                {
                    if (!string.IsNullOrEmpty(stdinText))
                    {
                        proc.StandardInput.WriteLine(stdinText);
                    }
                    proc.StandardInput.Close();

                    StringBuilder sb = new StringBuilder();
                    object sbLock = new object();
                    DataReceivedEventHandler handler = delegate(object s, DataReceivedEventArgs e)
                    {
                        if (e.Data != null)
                        {
                            lock (sbLock)
                            {
                                if (sb.Length < 49152) sb.AppendLine(e.Data);
                            }
                        }
                    };
                    proc.OutputDataReceived += handler;
                    proc.ErrorDataReceived += handler;
                    proc.BeginOutputReadLine();
                    proc.BeginErrorReadLine();

                    if (!proc.WaitForExit(timeoutMs))
                    {
                        try { proc.Kill(); } catch { }
                        return "";
                    }
                    proc.WaitForExit();
                    lock (sbLock)
                    {
                        return sb.ToString();
                    }
                }
            }
            catch
            {
                return "";
            }
        }

        private static string TrimForDisplay(string raw)
        {
            if (string.IsNullOrEmpty(raw)) return "";
            return raw.Length > 6000 ? raw.Substring(0, 6000) + "\r\n...[truncated]" : raw;
        }

        private static string DiscoverOpenSslBinary()
        {
            string[] candidates = new string[]
            {
                @"C:\Program Files\OpenSSL-Win64\bin\openssl.exe",
                @"C:\Program Files\Git\usr\bin\openssl.exe",
                @"C:\Program Files\Git\mingw64\bin\openssl.exe",
                @"C:\Windows\System32\openssl.exe"
            };
            for (int i = 0; i < candidates.Length; i++)
            {
                if (InputSecurityGuard.IsTrustedSystemExecutablePath(candidates[i])) return candidates[i];
            }

            string pathEnv = Environment.GetEnvironmentVariable("PATH") ?? "";
            string[] dirs = pathEnv.Split(Path.PathSeparator);
            for (int i = 0; i < dirs.Length; i++)
            {
                if (string.IsNullOrWhiteSpace(dirs[i])) continue;
                try
                {
                    string p = Path.Combine(dirs[i].Trim(), "openssl.exe");
                    if (InputSecurityGuard.IsTrustedSystemExecutablePath(p)) return p;
                }
                catch { }
            }
            return "";
        }

        private static string DiscoverOpenSslCaBundle(string openSslExe)
        {
            string[] candidates = new string[]
            {
                @"C:\Program Files\Git\usr\ssl\certs\ca-bundle.crt",
                @"C:\Program Files\Git\mingw64\etc\ssl\certs\ca-bundle.crt",
                @"C:\Program Files\OpenSSL-Win64\bin\PEM\ca-bundle.crt"
            };
            for (int i = 0; i < candidates.Length; i++)
            {
                if (File.Exists(candidates[i])) return candidates[i];
            }
            if (!string.IsNullOrEmpty(openSslExe))
            {
                try
                {
                    DirectoryInfo binDir = Directory.GetParent(openSslExe);
                    if (binDir != null && binDir.Parent != null)
                    {
                        string rel = Path.Combine(binDir.Parent.FullName, "ssl", "certs", "ca-bundle.crt");
                        if (File.Exists(rel)) return rel;
                    }
                }
                catch { }
            }
            return "";
        }

        private static string FirstNonEmpty(string a, string b)
        {
            return !string.IsNullOrEmpty(a) ? a : (b ?? "");
        }

        private static string StripPrefix(string line, string prefix)
        {
            if (string.IsNullOrEmpty(line)) return "";
            return line.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)
                ? line.Substring(prefix.Length).Trim()
                : line.Trim();
        }

        private static string MatchLinePrefix(string text, string prefix)
        {
            if (string.IsNullOrEmpty(text)) return "";
            string[] lines = text.Split(new char[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
            for (int i = 0; i < lines.Length; i++)
            {
                string trimmed = lines[i].Trim();
                if (trimmed.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                    return trimmed;
            }
            return "";
        }

        private static string ExtractDnField(string dn, string key)
        {
            if (string.IsNullOrEmpty(dn)) return "";
            Match m = Regex.Match(dn, @"(?:^|[,/\s])" + Regex.Escape(key) + @"\s*=\s*(?:""([^""]+)""|([^,/]+))", RegexOptions.IgnoreCase);
            if (!m.Success) return "";
            string val = m.Groups[1].Success ? m.Groups[1].Value : m.Groups[2].Value;
            return (val ?? "").Trim();
        }

        private static string ShortenIssuerLabel(string raw)
        {
            if (string.IsNullOrEmpty(raw)) return "CA";
            string s = raw
                .Replace(" Public Trust Services", "")
                .Replace(" Trust Services LLC", "")
                .Replace(" Trust Services", "")
                .Replace(", Inc.", "")
                .Replace(" Inc.", "")
                .Replace(" Inc", "")
                .Replace(" Limited", "")
                .Replace(" Ltd", "")
                .Replace(" LLC", "")
                .Replace(" Corporation", "")
                .Trim();
            return s.Length > 16 ? s.Substring(0, 16).Trim() : s;
        }

        public void Dispose()
        {
            _disposed = true;
        }
    }
}
