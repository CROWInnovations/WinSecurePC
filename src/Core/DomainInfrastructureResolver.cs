using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;

namespace WinSecurePC.Core
{
    public sealed class AuthoritativeNsEntry
    {
        public string NameserverHost { get; set; }
        public string ResolvedIpv4 { get; set; }
        public string ResolvedIpv6 { get; set; }
        public string ProviderOrg { get; set; }
        public string CountryCode { get; set; }
        public string CountryName { get; set; }
        public string CityOrRegion { get; set; }

        public AuthoritativeNsEntry()
        {
            NameserverHost = "";
            ResolvedIpv4 = "";
            ResolvedIpv6 = "";
            ProviderOrg = "";
            CountryCode = "";
            CountryName = "";
            CityOrRegion = "";
        }
    }

    public sealed class WebHostingIpEntry
    {
        public string RecordType { get; set; } // "A", "AAAA", or "SOCKET"
        public string IpAddress { get; set; }
        public string HostingOrg { get; set; }
        public string CountryCode { get; set; }
        public string CountryName { get; set; }
        public string CityOrRegion { get; set; }
        public bool IsReverseProxyOrCdn { get; set; }
        public string CdnProviderName { get; set; }

        public WebHostingIpEntry()
        {
            RecordType = "A";
            IpAddress = "";
            HostingOrg = "";
            CountryCode = "";
            CountryName = "";
            CityOrRegion = "";
            CdnProviderName = "";
        }
    }

    public sealed class DomainInfrastructureProfile
    {
        public const int CurrentSchemaVersion = 2;

        public int SchemaVersion { get; set; }
        public string QueriedDomain { get; set; }
        public string RegistrableApexDomain { get; set; }
        public string ObservedIp { get; set; }
        public string ResolvedUtcIso { get; set; }
        public bool IsCompleteLiveLookup { get; set; }
        public bool IsPrivateOrLocal { get; set; }

        // Layer 1: Domain Registration (WHOIS / RDAP)
        public string RegistrarName { get; set; }
        public string RegistrantOrg { get; set; }
        public string RegistrantCity { get; set; }
        public string RegistrantStateProvince { get; set; }
        public string RegistrantCountry { get; set; }
        public string CreatedDate { get; set; }
        public string ExpirationDate { get; set; }

        // Layer 2: Authoritative DNS (NS Records)
        public List<AuthoritativeNsEntry> AuthoritativeNameservers { get; set; }

        // Layer 3: Web Hosting (A / AAAA Records + Reverse Proxy / CDN Detection)
        public string CnameTarget { get; set; }
        public List<WebHostingIpEntry> HostingRecords { get; set; }
        public bool IsBehindReverseProxyOrCdn { get; set; }
        public string ReverseProxyOrCdnName { get; set; }

        // Compact single-line table & map-card summaries
        public string RegistrationSummary { get; set; }
        public string AuthoritativeDnsSummary { get; set; }
        public string WebHostingSummary { get; set; }

        public DomainInfrastructureProfile()
        {
            SchemaVersion = CurrentSchemaVersion;
            QueriedDomain = "";
            RegistrableApexDomain = "";
            ObservedIp = "";
            ResolvedUtcIso = "";
            RegistrarName = "";
            RegistrantOrg = "";
            RegistrantCity = "";
            RegistrantStateProvince = "";
            RegistrantCountry = "";
            CreatedDate = "";
            ExpirationDate = "";
            AuthoritativeNameservers = new List<AuthoritativeNsEntry>();
            CnameTarget = "";
            HostingRecords = new List<WebHostingIpEntry>();
            ReverseProxyOrCdnName = "";
            RegistrationSummary = "—";
            AuthoritativeDnsSummary = "—";
            WebHostingSummary = "—";
        }

        public string FormatRegistrantCityState()
        {
            bool hasCity = !string.IsNullOrEmpty(RegistrantCity);
            bool hasState = !string.IsNullOrEmpty(RegistrantStateProvince) &&
                            !string.Equals(RegistrantCity, RegistrantStateProvince, StringComparison.OrdinalIgnoreCase);
            if (hasCity && hasState) return RegistrantCity + ", " + RegistrantStateProvince;
            if (hasCity) return RegistrantCity;
            if (!string.IsNullOrEmpty(RegistrantStateProvince)) return RegistrantStateProvince;
            return "";
        }

        public string FormatPrimaryHostingCityState()
        {
            if (HostingRecords != null)
            {
                for (int i = 0; i < HostingRecords.Count; i++)
                {
                    WebHostingIpEntry h = HostingRecords[i];
                    if (h != null && !string.IsNullOrEmpty(h.CityOrRegion))
                    {
                        return h.CityOrRegion;
                    }
                }
            }
            return "";
        }

        public string FormatPrimaryDnsCityState()
        {
            if (AuthoritativeNameservers != null)
            {
                for (int i = 0; i < AuthoritativeNameservers.Count; i++)
                {
                    AuthoritativeNsEntry ns = AuthoritativeNameservers[i];
                    if (ns != null && !string.IsNullOrEmpty(ns.CityOrRegion))
                    {
                        return ns.CityOrRegion;
                    }
                }
            }
            return "";
        }

        public string BuildFullThreeLayerReportText()
        {
            StringBuilder sb = new StringBuilder(768);
            string titleTarget = !string.IsNullOrEmpty(QueriedDomain)
                ? (!string.IsNullOrEmpty(RegistrableApexDomain) && !string.Equals(QueriedDomain, RegistrableApexDomain, StringComparison.OrdinalIgnoreCase)
                    ? (QueriedDomain + " (Apex: " + RegistrableApexDomain + ")")
                    : QueriedDomain)
                : (!string.IsNullOrEmpty(ObservedIp) ? ObservedIp : "Endpoint");

            sb.AppendLine("3-LAYER DOMAIN, AUTHORITATIVE DNS & WEB HOSTING INFRASTRUCTURE");
            sb.AppendLine("Target: " + titleTarget + (!string.IsNullOrEmpty(ObservedIp) ? ("  ·  Active IP: " + ObservedIp) : ""));
            sb.AppendLine();

            // 1. Domain Registration (WHOIS / RDAP)
            sb.AppendLine("1. Domain Registration (WHOIS / RDAP):");
            if (IsPrivateOrLocal)
            {
                sb.AppendLine("   • Scope: Private LAN / Local RFC1918 Endpoint (Not a public ICANN domain)");
            }
            else if (string.IsNullOrEmpty(RegistrableApexDomain))
            {
                sb.AppendLine("   • Domain: Direct IP connection (No domain hostname observed)");
            }
            else
            {
                sb.AppendLine("   • Apex Domain: " + RegistrableApexDomain);
                sb.AppendLine("   • Registrar: " + (!string.IsNullOrEmpty(RegistrarName) ? RegistrarName : (IsCompleteLiveLookup ? "UNRATED / Not Published" : "Resolving RDAP...")));
                string regOrg = !string.IsNullOrEmpty(RegistrantOrg) ? RegistrantOrg : (IsCompleteLiveLookup ? "REDACTED FOR PRIVACY" : "Resolving...");
                string regCityState = FormatRegistrantCityState();
                string regLoc = !string.IsNullOrEmpty(regCityState)
                    ? ("  ·  " + regCityState + (!string.IsNullOrEmpty(RegistrantCountry) ? (" [" + RegistrantCountry + "]") : ""))
                    : (!string.IsNullOrEmpty(RegistrantCountry) ? (" [" + RegistrantCountry + "]") : "");
                sb.AppendLine("   • Registrant / Location: " + regOrg + regLoc);
                string dates = (!string.IsNullOrEmpty(CreatedDate) || !string.IsNullOrEmpty(ExpirationDate))
                    ? string.Format("Created {0}  ·  Expires {1}",
                        !string.IsNullOrEmpty(CreatedDate) ? CreatedDate : "—",
                        !string.IsNullOrEmpty(ExpirationDate) ? ExpirationDate : "—")
                    : (IsCompleteLiveLookup ? "Not published by registry" : "Resolving...");
                sb.AppendLine("   • Lifecycle Dates: " + dates);
            }
            sb.AppendLine();

            // 2. Authoritative DNS (NS Records)
            sb.AppendLine("2. Authoritative DNS (NS Records):");
            if (IsPrivateOrLocal)
            {
                sb.AppendLine("   • Local LAN / Split-Horizon Resolver (No public NS delegation)");
            }
            else if (AuthoritativeNameservers != null && AuthoritativeNameservers.Count > 0)
            {
                for (int i = 0; i < AuthoritativeNameservers.Count; i++)
                {
                    AuthoritativeNsEntry ns = AuthoritativeNameservers[i];
                    if (ns == null) continue;
                    string ipPart = !string.IsNullOrEmpty(ns.ResolvedIpv4)
                        ? (!string.IsNullOrEmpty(ns.ResolvedIpv6) ? (ns.ResolvedIpv4 + ", " + ns.ResolvedIpv6) : ns.ResolvedIpv4)
                        : (!string.IsNullOrEmpty(ns.ResolvedIpv6) ? ns.ResolvedIpv6 : "Unresolved");
                    string orgPart = !string.IsNullOrEmpty(ns.ProviderOrg) ? ns.ProviderOrg : "DNS Provider";
                    string ccPart = !string.IsNullOrEmpty(ns.CityOrRegion)
                        ? (ns.CityOrRegion + (!string.IsNullOrEmpty(ns.CountryCode) ? (" [" + ns.CountryCode + "]") : ""))
                        : (!string.IsNullOrEmpty(ns.CountryName)
                            ? (ns.CountryName + " [" + ns.CountryCode + "]")
                            : (!string.IsNullOrEmpty(ns.CountryCode) ? ns.CountryCode : "UNRATED"));
                    sb.AppendLine(string.Format("   • {0} -> {1} | {2} | {3}", ns.NameserverHost, ipPart, orgPart, ccPart));
                }
            }
            else
            {
                sb.AppendLine("   • " + (string.IsNullOrEmpty(RegistrableApexDomain)
                    ? "Direct IP socket (No domain NS records)"
                    : (IsCompleteLiveLookup ? "No public NS records returned" : "Querying authoritative NS records...")));
            }
            sb.AppendLine();

            // 3. Web Hosting (A / AAAA Records & CDN / Reverse Proxy)
            sb.AppendLine("3. Web Hosting (A / AAAA Records & Origin / CDN Masking):");
            if (!string.IsNullOrEmpty(CnameTarget))
            {
                sb.AppendLine("   • CNAME Alias: " + CnameTarget);
            }
            if (HostingRecords != null && HostingRecords.Count > 0)
            {
                for (int i = 0; i < HostingRecords.Count; i++)
                {
                    WebHostingIpEntry h = HostingRecords[i];
                    if (h == null) continue;
                    string loc = !string.IsNullOrEmpty(h.CityOrRegion)
                        ? (h.CityOrRegion + ", " + (!string.IsNullOrEmpty(h.CountryCode) ? h.CountryCode : h.CountryName))
                        : (!string.IsNullOrEmpty(h.CountryName) ? (h.CountryName + " [" + h.CountryCode + "]") : (!string.IsNullOrEmpty(h.CountryCode) ? h.CountryCode : "UNRATED"));
                    string org = !string.IsNullOrEmpty(h.HostingOrg) ? h.HostingOrg : "UNRATED";
                    string cdnNote = h.IsReverseProxyOrCdn
                        ? ("Reverse Proxy / CDN (" + (!string.IsNullOrEmpty(h.CdnProviderName) ? h.CdnProviderName : "Edge Proxy") + " — Masks True Origin)")
                        : "Direct / Dedicated Hosting (No CDN Proxy Detected)";
                    sb.AppendLine(string.Format("   • [{0}] {1} -> {2} | {3} | {4}", h.RecordType, h.IpAddress, org, loc, cdnNote));
                }
            }
            else
            {
                sb.AppendLine("   • " + WebHostingSummary);
            }

            if (IsBehindReverseProxyOrCdn)
            {
                sb.AppendLine("   • Origin Masking Note: Traffic terminates at " + ReverseProxyOrCdnName + " reverse proxy / Anycast CDN edge, masking the backend origin server IP.");
            }

            return sb.ToString().TrimEnd();
        }
    }

    /// <summary>
    /// Thread-safe, non-blocking 3-Layer Domain Infrastructure Intelligence Engine:
    ///   Layer 1: Domain Registration (HTTPS RDAP + TCP/43 WHOIS fallback — Registrar, Registrant Org/Country, Created/Expires)
    ///   Layer 2: Authoritative DNS (Win32 DnsQuery_W NS records -> NS IPv4/IPv6 + DNS Provider/ASN + Offline GeoIP Country)
    ///   Layer 3: Web Hosting (Win32 DnsQuery_W CNAME + A/AAAA records -> Hosting Provider/ASN + Country/City + Reverse Proxy/CDN Origin-Masking Detection)
    /// Strictly enforces SSRF checks, bounded 64 KiB network reads, 64-bit DNS_RECORDW safety, and Global Rule 8 Data Integrity.
    /// </summary>
    public static class DomainInfrastructureResolver
    {
        private const ushort DNS_TYPE_A = 0x0001;
        private const ushort DNS_TYPE_NS = 0x0002;
        private const ushort DNS_TYPE_CNAME = 0x0005;
        private const ushort DNS_TYPE_AAAA = 0x001C;
        private const uint DNS_QUERY_STANDARD = 0x00000000;
        private const uint DNS_QUERY_CACHE_ONLY = 0x00000010;
        private const uint DNS_QUERY_NO_HOSTS_FILE = 0x00000040;
        private const int MaxHttpResponseBytes = 65536;
        private const int MaxCacheEntries = 2048;

        [DllImport("dnsapi.dll", EntryPoint = "DnsQuery_W", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern int DnsQuery(
            string pszName,
            ushort wType,
            uint options,
            IntPtr pExtra,
            out IntPtr ppQueryResults,
            IntPtr pReserved);

        [DllImport("dnsapi.dll", EntryPoint = "DnsRecordListFree", ExactSpelling = true)]
        private static extern void DnsRecordListFree(IntPtr pRecordList, int FreeType);

        public static Func<string, string, DomainInfrastructureProfile> TestResolverOverride { get; set; }

        private static readonly ConcurrentDictionary<string, DomainInfrastructureProfile> Cache =
            new ConcurrentDictionary<string, DomainInfrastructureProfile>(StringComparer.OrdinalIgnoreCase);
        private static readonly ConcurrentDictionary<string, string> IpOrgCache =
            new ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        private static readonly ConcurrentDictionary<string, string> IpRdapCityStateCache =
            new ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        private static readonly ConcurrentDictionary<string, DateTime> InFlightOrCooldown =
            new ConcurrentDictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        private static readonly SemaphoreSlim WorkerConcurrency = new SemaphoreSlim(3, 3);
        private static readonly object GeoSync = new object();
        private static readonly object DiskCacheSync = new object();

        private static GeoIpDatabase _sharedGeoDb;
        private static GeoIpCityDatabase _sharedCityDb;
        private static string _baseDir;
        private static string _diskCachePath;
        private static DateTime _lastDiskSaveUtc = DateTime.MinValue;
        private static volatile bool _initialized;

        private static readonly HashSet<string> TwoPartPublicSuffixes = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "co.uk", "org.uk", "gov.uk", "ac.uk", "net.uk",
            "com.au", "net.au", "org.au", "gov.au", "edu.au",
            "co.jp", "ne.jp", "or.jp", "go.jp", "ac.jp",
            "co.nz", "org.nz", "govt.nz",
            "com.br", "net.br", "org.br", "gov.br",
            "co.in", "net.in", "org.in", "gov.in",
            "com.cn", "net.cn", "org.cn", "gov.cn",
            "co.kr", "or.kr", "go.kr",
            "com.mx", "com.sg", "com.hk", "com.tw", "co.za", "co.il"
        };

        public static event Action InfrastructureCacheUpdated;

        public static void Initialize(string baseDir, GeoIpDatabase existingGeoDb = null)
        {
            lock (GeoSync)
            {
                if (!string.IsNullOrEmpty(baseDir))
                {
                    _baseDir = baseDir;
                    _diskCachePath = Path.Combine(baseDir, "data", "domain-infra-cache.json");
                }
                if (existingGeoDb != null)
                {
                    _sharedGeoDb = existingGeoDb;
                }
                else if (_sharedGeoDb == null && !string.IsNullOrEmpty(_baseDir))
                {
                    string geoFile = Path.Combine(_baseDir, "data", "geoip.bin");
                    if (File.Exists(geoFile))
                    {
                        try { _sharedGeoDb = GeoIpDatabase.Load(geoFile); } catch { }
                    }
                }
                if (_sharedCityDb == null && !string.IsNullOrEmpty(_baseDir))
                {
                    try { _sharedCityDb = GeoIpCityDatabase.LoadDefault(_baseDir); } catch { }
                }
                if (!_initialized)
                {
                    _initialized = true;
                    LoadDiskCache();
                }
            }
        }

        private static void EnsureLazyInitialized()
        {
            if (_initialized && _sharedGeoDb != null) return;
            string probeBase = _baseDir;
            if (string.IsNullOrEmpty(probeBase))
            {
                try
                {
                    string exeDir = Path.GetDirectoryName(typeof(DomainInfrastructureResolver).Assembly.Location);
                    if (!string.IsNullOrEmpty(exeDir))
                    {
                        string parent = Directory.GetParent(exeDir) != null ? Directory.GetParent(exeDir).FullName : exeDir;
                        probeBase = File.Exists(Path.Combine(exeDir, "data", "geoip.bin")) ? exeDir : parent;
                    }
                }
                catch { }
            }
            if (!string.IsNullOrEmpty(probeBase))
            {
                Initialize(probeBase, _sharedGeoDb);
            }
        }

        /// <summary>
        /// Ultra-fast (< 0.05 ms) non-blocking lookup safe for DataGrid row bindings and map rendering.
        /// Returns full cached 3-layer profile if available; otherwise returns instant offline GeoIP + OS DNS cache + CDN fingerprint
        /// and queues asynchronous live RDAP + NS + A/AAAA resolution in the background.
        /// </summary>
        public static DomainInfrastructureProfile GetFastOrQueueAsync(string rawDomain, string rawIp)
        {
            string cleanDomain = SanitizeDomainHostname(rawDomain);
            string cleanIp = SanitizeIpLiteral(rawIp);

            Func<string, string, DomainInfrastructureProfile> testHook = TestResolverOverride;
            if (testHook != null)
            {
                DomainInfrastructureProfile hooked = testHook(cleanDomain, cleanIp);
                if (hooked != null) return hooked;
            }

            EnsureLazyInitialized();

            if (string.IsNullOrEmpty(cleanDomain) && string.IsNullOrEmpty(cleanIp))
            {
                return new DomainInfrastructureProfile();
            }

            if (IsPrivateOrLoopbackTarget(cleanDomain, cleanIp))
            {
                return BuildPrivateLanProfile(cleanDomain, cleanIp);
            }

            string apex = ExtractRegistrableApexDomain(cleanDomain);
            string cacheKey = BuildCacheKey(cleanDomain, cleanIp);

            DomainInfrastructureProfile hit;
            if (Cache.TryGetValue(cacheKey, out hit) && hit != null)
            {
                if (!hit.IsCompleteLiveLookup)
                {
                    TryQueueBackgroundResolution(cleanDomain, apex, cleanIp, cacheKey);
                }
                return hit;
            }

            // Build instant zero-network preliminary profile from offline GeoIP + local Windows DNS cache + CDN CIDR/CNAME fingerprint
            DomainInfrastructureProfile instant = BuildInstantLocalProfile(cleanDomain, apex, cleanIp);
            if (Cache.Count < MaxCacheEntries)
            {
                Cache[cacheKey] = instant;
            }
            TryQueueBackgroundResolution(cleanDomain, apex, cleanIp, cacheKey);
            return instant;
        }

        /// <summary>
        /// Synchronous bounded 3-layer deep resolution (for background worker threads, WHOIS click modal, and forensic reports).
        /// Never invoke on the WPF UI thread; call from ThreadPool and marshal result back via Dispatcher.
        /// </summary>
        public static DomainInfrastructureProfile ResolveDeepBlocking(string rawDomain, string rawIp, int timeoutMs = 4000)
        {
            string cleanDomain = SanitizeDomainHostname(rawDomain);
            string cleanIp = SanitizeIpLiteral(rawIp);

            Func<string, string, DomainInfrastructureProfile> testHook = TestResolverOverride;
            if (testHook != null)
            {
                DomainInfrastructureProfile hooked = testHook(cleanDomain, cleanIp);
                if (hooked != null) return hooked;
            }

            EnsureLazyInitialized();

            if (string.IsNullOrEmpty(cleanDomain) && string.IsNullOrEmpty(cleanIp))
            {
                return new DomainInfrastructureProfile();
            }
            if (IsPrivateOrLoopbackTarget(cleanDomain, cleanIp))
            {
                return BuildPrivateLanProfile(cleanDomain, cleanIp);
            }

            string apex = ExtractRegistrableApexDomain(cleanDomain);
            string cacheKey = BuildCacheKey(cleanDomain, cleanIp);

            DomainInfrastructureProfile cached;
            if (Cache.TryGetValue(cacheKey, out cached) && cached != null && cached.IsCompleteLiveLookup)
            {
                return cached;
            }

            DomainInfrastructureProfile full = ExecuteThreeLayerLiveQuery(cleanDomain, apex, cleanIp, Math.Max(1200, Math.Min(timeoutMs, 8000)));
            StoreInCache(cacheKey, full);
            return full;
        }

        public static string ExtractRegistrableApexDomain(string cleanDomain)
        {
            if (string.IsNullOrEmpty(cleanDomain)) return "";
            IPAddress ipCheck;
            if (IPAddress.TryParse(cleanDomain, out ipCheck)) return "";

            string[] parts = cleanDomain.Split('.');
            if (parts.Length < 2) return "";
            if (parts.Length == 2) return cleanDomain;

            string lastTwo = parts[parts.Length - 2] + "." + parts[parts.Length - 1];
            if (TwoPartPublicSuffixes.Contains(lastTwo) && parts.Length >= 3)
            {
                return parts[parts.Length - 3] + "." + lastTwo;
            }
            return lastTwo;
        }

        public static string SanitizeDomainHostname(string rawDomain)
        {
            if (string.IsNullOrWhiteSpace(rawDomain)) return "";
            string s = rawDomain.Trim();
            if (s == "—" || s == "-" || s == "*" || s.Equals("localhost", StringComparison.OrdinalIgnoreCase)) return "";

            int schemeIdx = s.IndexOf("://", StringComparison.Ordinal);
            if (schemeIdx >= 0) s = s.Substring(schemeIdx + 3);
            int slashIdx = s.IndexOf('/');
            if (slashIdx >= 0) s = s.Substring(0, slashIdx);
            int qIdx = s.IndexOf('?');
            if (qIdx >= 0) s = s.Substring(0, qIdx);

            // Strip port if host:port (and not IPv6)
            int colonIdx = s.IndexOf(':');
            if (colonIdx > 0 && s.IndexOf(':', colonIdx + 1) < 0)
            {
                s = s.Substring(0, colonIdx);
            }

            s = s.Trim().Trim('.', '[', ']', '(', ')', '"', '\'').ToLowerInvariant();
            if (s.Length == 0 || s.Length > 253 || s[0] == '-') return "";

            IPAddress ipLit;
            if (IPAddress.TryParse(s, out ipLit)) return "";

            bool hasDot = false;
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                if (c == '.')
                {
                    hasDot = true;
                    if (i == 0 || i == s.Length - 1 || s[i - 1] == '.') return "";
                }
                else if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_'))
                {
                    return "";
                }
            }
            if (!hasDot) return "";
            if (s.EndsWith(".local", StringComparison.OrdinalIgnoreCase) ||
                s.EndsWith(".lan", StringComparison.OrdinalIgnoreCase) ||
                s.EndsWith(".internal", StringComparison.OrdinalIgnoreCase) ||
                s.EndsWith(".arpa", StringComparison.OrdinalIgnoreCase))
            {
                return "";
            }
            return s;
        }

        public static string SanitizeIpLiteral(string rawEndpointOrIp)
        {
            if (string.IsNullOrWhiteSpace(rawEndpointOrIp)) return "";
            string s = rawEndpointOrIp.Trim();
            if (s == "—" || s == "-" || s == "*") return "";

            if (s.StartsWith("[", StringComparison.Ordinal))
            {
                int close = s.IndexOf(']');
                if (close > 1) s = s.Substring(1, close - 1);
            }
            else
            {
                int firstColon = s.IndexOf(':');
                int lastColon = s.LastIndexOf(':');
                if (firstColon > 0 && firstColon == lastColon)
                {
                    s = s.Substring(0, firstColon);
                }
            }

            int space = s.IndexOf(' ');
            if (space > 0) s = s.Substring(0, space);

            IPAddress parsed;
            if (!IPAddress.TryParse(s.Trim(), out parsed)) return "";
            return GeoIpDatabase.UnwrapIpv4Mapped(parsed).ToString();
        }

        private static string BuildCacheKey(string cleanDomain, string cleanIp)
        {
            if (!string.IsNullOrEmpty(cleanDomain) && !string.IsNullOrEmpty(cleanIp))
                return cleanDomain + "|" + cleanIp;
            if (!string.IsNullOrEmpty(cleanDomain))
                return cleanDomain;
            return "ip:" + cleanIp;
        }

        private static bool IsPrivateOrLoopbackTarget(string cleanDomain, string cleanIp)
        {
            if (!string.IsNullOrEmpty(cleanIp))
            {
                IPAddress ip;
                if (IPAddress.TryParse(cleanIp, out ip))
                {
                    if (IPAddress.IsLoopback(ip)) return true;
                    if (_sharedGeoDb != null)
                    {
                        GeoLookupResult g = _sharedGeoDb.Lookup(ip);
                        if (g.IsLocalOrPrivate) return true;
                    }
                    else
                    {
                        byte[] b = ip.GetAddressBytes();
                        if (ip.AddressFamily == AddressFamily.InterNetwork && b.Length == 4)
                        {
                            if (b[0] == 10 || b[0] == 127 || (b[0] == 192 && b[1] == 168) ||
                                (b[0] == 172 && b[1] >= 16 && b[1] <= 31) || (b[0] == 169 && b[1] == 254))
                                return true;
                        }
                    }
                }
            }
            return string.IsNullOrEmpty(cleanDomain) && string.IsNullOrEmpty(cleanIp);
        }

        private static DomainInfrastructureProfile BuildPrivateLanProfile(string cleanDomain, string cleanIp)
        {
            return new DomainInfrastructureProfile
            {
                QueriedDomain = cleanDomain,
                RegistrableApexDomain = "",
                ObservedIp = cleanIp,
                IsPrivateOrLocal = true,
                IsCompleteLiveLookup = true,
                ResolvedUtcIso = DateTime.UtcNow.ToString("o"),
                RegistrationSummary = "LAN / Private RFC1918",
                AuthoritativeDnsSummary = "Local LAN / Gateway DNS",
                WebHostingSummary = !string.IsNullOrEmpty(cleanIp) ? (cleanIp + " [LAN · Local Subnet]") : "Local Subnet"
            };
        }

        private static DomainInfrastructureProfile BuildInstantLocalProfile(string cleanDomain, string apex, string cleanIp)
        {
            DomainInfrastructureProfile p = new DomainInfrastructureProfile
            {
                QueriedDomain = cleanDomain,
                RegistrableApexDomain = apex,
                ObservedIp = cleanIp,
                IsCompleteLiveLookup = false,
                ResolvedUtcIso = DateTime.UtcNow.ToString("o")
            };

            string cname = "";
            List<string> v4 = new List<string>();
            List<string> v6 = new List<string>();
            if (!string.IsNullOrEmpty(cleanDomain))
            {
                QueryDnsRecordsNative(cleanDomain, DNS_TYPE_A, true, v4, out cname, 0);
                string cname6;
                QueryDnsRecordsNative(cleanDomain, DNS_TYPE_AAAA, true, v6, out cname6, 0);
                if (string.IsNullOrEmpty(cname) && !string.IsNullOrEmpty(cname6)) cname = cname6;
            }
            p.CnameTarget = cname;

            if (!string.IsNullOrEmpty(cleanIp))
            {
                IPAddress ipObj;
                if (IPAddress.TryParse(cleanIp, out ipObj))
                {
                    if (ipObj.AddressFamily == AddressFamily.InterNetwork && !v4.Contains(cleanIp)) v4.Insert(0, cleanIp);
                    else if (ipObj.AddressFamily == AddressFamily.InterNetworkV6 && !v6.Contains(cleanIp)) v6.Insert(0, cleanIp);
                }
            }

            List<string> cachedNs = new List<string>();
            if (!string.IsNullOrEmpty(apex))
            {
                string dummyCname;
                QueryDnsRecordsNative(apex, DNS_TYPE_NS, true, cachedNs, out dummyCname, 0);
            }

            for (int i = 0; i < cachedNs.Count && i < 4; i++)
            {
                p.AuthoritativeNameservers.Add(BuildNsEntryLocal(cachedNs[i], true));
            }

            PopulateHostingEntries(p, v4, v6, cachedNs, false);
            FormatCompactSummaries(p);
            return p;
        }

        private static void TryQueueBackgroundResolution(string cleanDomain, string apex, string cleanIp, string cacheKey)
        {
            DateTime now = DateTime.UtcNow;
            DateTime prev;
            if (InFlightOrCooldown.TryGetValue(cacheKey, out prev) && (now - prev).TotalMinutes < 8)
            {
                return;
            }
            InFlightOrCooldown[cacheKey] = now;

            ThreadPool.QueueUserWorkItem(delegate
            {
                bool entered = false;
                try
                {
                    entered = WorkerConcurrency.Wait(4000);
                    if (!entered) return;

                    DomainInfrastructureProfile full = ExecuteThreeLayerLiveQuery(cleanDomain, apex, cleanIp, 3800);
                    StoreInCache(cacheKey, full);

                    Action evt = InfrastructureCacheUpdated;
                    if (evt != null)
                    {
                        try { evt(); } catch { }
                    }
                }
                catch
                {
                }
                finally
                {
                    if (entered) WorkerConcurrency.Release();
                }
            });
        }

        private static DomainInfrastructureProfile ExecuteThreeLayerLiveQuery(string cleanDomain, string apex, string cleanIp, int timeoutMs)
        {
            DomainInfrastructureProfile p = new DomainInfrastructureProfile
            {
                QueriedDomain = cleanDomain,
                RegistrableApexDomain = apex,
                ObservedIp = cleanIp,
                IsCompleteLiveLookup = true,
                ResolvedUtcIso = DateTime.UtcNow.ToString("o")
            };

            // Layer 1: Domain Registration (RDAP HTTPS JSON + Port-43 WHOIS fallback)
            if (!string.IsNullOrEmpty(apex))
            {
                PopulateDomainRegistrationRdapOrWhois(p, apex, timeoutMs);
            }

            // Layer 2: Authoritative DNS (NS Records on Apex, walking up from QueriedDomain if needed)
            List<string> nsHosts = new List<string>();
            if (!string.IsNullOrEmpty(apex))
            {
                string dummy;
                QueryDnsRecordsNative(apex, DNS_TYPE_NS, false, nsHosts, out dummy, 0);
                if (nsHosts.Count == 0 && !string.IsNullOrEmpty(cleanDomain) && !string.Equals(cleanDomain, apex, StringComparison.OrdinalIgnoreCase))
                {
                    QueryDnsRecordsNative(cleanDomain, DNS_TYPE_NS, false, nsHosts, out dummy, 0);
                }
            }
            for (int i = 0; i < nsHosts.Count && i < 5; i++)
            {
                p.AuthoritativeNameservers.Add(BuildNsEntryLocal(nsHosts[i], false));
            }

            // Layer 3: Web Hosting (CNAME + A + AAAA Records + IP RDAP/ASN + Country + Reverse Proxy/CDN Origin-Masking Detection)
            string cname = "";
            List<string> v4 = new List<string>();
            List<string> v6 = new List<string>();
            if (!string.IsNullOrEmpty(cleanDomain))
            {
                QueryDnsRecordsNative(cleanDomain, DNS_TYPE_A, false, v4, out cname, 0);
                string cname6;
                QueryDnsRecordsNative(cleanDomain, DNS_TYPE_AAAA, false, v6, out cname6, 0);
                if (string.IsNullOrEmpty(cname) && !string.IsNullOrEmpty(cname6)) cname = cname6;
            }
            p.CnameTarget = cname;

            if (!string.IsNullOrEmpty(cleanIp))
            {
                IPAddress ipObj;
                if (IPAddress.TryParse(cleanIp, out ipObj))
                {
                    if (ipObj.AddressFamily == AddressFamily.InterNetwork && !v4.Contains(cleanIp)) v4.Insert(0, cleanIp);
                    else if (ipObj.AddressFamily == AddressFamily.InterNetworkV6 && !v6.Contains(cleanIp)) v6.Insert(0, cleanIp);
                }
            }

            PopulateHostingEntries(p, v4, v6, nsHosts, true);
            FormatCompactSummaries(p);
            return p;
        }

        private static AuthoritativeNsEntry BuildNsEntryLocal(string nsHost, bool cacheOnly)
        {
            string cleanNs = (nsHost ?? "").Trim().TrimEnd('.').ToLowerInvariant();
            AuthoritativeNsEntry entry = new AuthoritativeNsEntry { NameserverHost = cleanNs };
            if (string.IsNullOrEmpty(cleanNs)) return entry;

            List<string> nsV4 = new List<string>();
            List<string> nsV6 = new List<string>();
            string dummy;
            QueryDnsRecordsNative(cleanNs, DNS_TYPE_A, cacheOnly, nsV4, out dummy, 0);
            QueryDnsRecordsNative(cleanNs, DNS_TYPE_AAAA, cacheOnly, nsV6, out dummy, 0);

            if (nsV4.Count > 0) entry.ResolvedIpv4 = nsV4[0];
            if (nsV6.Count > 0) entry.ResolvedIpv6 = nsV6[0];

            string primaryNsIp = !string.IsNullOrEmpty(entry.ResolvedIpv4) ? entry.ResolvedIpv4 : entry.ResolvedIpv6;
            if (!string.IsNullOrEmpty(primaryNsIp))
            {
                string cc;
                string cName;
                string nsCityRegion;
                LookupGeoForIp(primaryNsIp, out cc, out cName, out nsCityRegion);
                entry.CountryCode = cc;
                entry.CountryName = cName;
                entry.CityOrRegion = nsCityRegion ?? "";
            }

            string knownDnsProvider = ClassifyDnsProviderFromNsHostOrIp(cleanNs, primaryNsIp);
            if (!string.IsNullOrEmpty(knownDnsProvider))
            {
                entry.ProviderOrg = knownDnsProvider;
                if (!cacheOnly && string.IsNullOrEmpty(entry.CityOrRegion) && !string.IsNullOrEmpty(primaryNsIp))
                {
                    string rdapNsCity;
                    QueryIpOrgRdapCached(primaryNsIp, 1800, out rdapNsCity);
                    if (!string.IsNullOrEmpty(rdapNsCity)) entry.CityOrRegion = rdapNsCity;
                }
            }
            else if (!cacheOnly && !string.IsNullOrEmpty(primaryNsIp))
            {
                string rdapNsCity;
                entry.ProviderOrg = QueryIpOrgRdapCached(primaryNsIp, 2000, out rdapNsCity);
                if (string.IsNullOrEmpty(entry.CityOrRegion) && !string.IsNullOrEmpty(rdapNsCity))
                {
                    entry.CityOrRegion = rdapNsCity;
                }
            }
            return entry;
        }

        private static void PopulateHostingEntries(
            DomainInfrastructureProfile p,
            List<string> v4,
            List<string> v6,
            List<string> nsHosts,
            bool allowLiveIpRdap)
        {
            List<Tuple<string, string>> all = new List<Tuple<string, string>>();
            for (int i = 0; i < v4.Count && all.Count < 4; i++) all.Add(Tuple.Create("A", v4[i]));
            for (int i = 0; i < v6.Count && all.Count < 6; i++) all.Add(Tuple.Create("AAAA", v6[i]));

            for (int i = 0; i < all.Count; i++)
            {
                string recType = all[i].Item1;
                string ipStr = all[i].Item2;
                string cc;
                string cName;
                string cityRegion;
                LookupGeoForIp(ipStr, out cc, out cName, out cityRegion);

                bool isCdn;
                string cdnName;
                string knownOrg = ClassifyHostingAndCdn(ipStr, p.QueriedDomain, p.CnameTarget, nsHosts, out isCdn, out cdnName);
                if (allowLiveIpRdap && (string.IsNullOrEmpty(knownOrg) || string.IsNullOrEmpty(cityRegion)))
                {
                    string rdapCityState;
                    string rdapOrg = QueryIpOrgRdapCached(ipStr, 2200, out rdapCityState);
                    if (string.IsNullOrEmpty(knownOrg) && !string.IsNullOrEmpty(rdapOrg))
                    {
                        knownOrg = rdapOrg;
                        if (!isCdn)
                        {
                            DetectCdnFromOrgName(knownOrg, out isCdn, out cdnName);
                        }
                    }
                    if (string.IsNullOrEmpty(cityRegion) && !string.IsNullOrEmpty(rdapCityState))
                    {
                        cityRegion = rdapCityState;
                    }
                }
                else if (!allowLiveIpRdap && string.IsNullOrEmpty(cityRegion))
                {
                    string cachedRdapCity;
                    if (IpRdapCityStateCache.TryGetValue(ipStr, out cachedRdapCity) && !string.IsNullOrEmpty(cachedRdapCity))
                    {
                        cityRegion = cachedRdapCity;
                    }
                }

                if (isCdn && !p.IsBehindReverseProxyOrCdn)
                {
                    p.IsBehindReverseProxyOrCdn = true;
                    p.ReverseProxyOrCdnName = cdnName;
                }

                p.HostingRecords.Add(new WebHostingIpEntry
                {
                    RecordType = recType,
                    IpAddress = ipStr,
                    HostingOrg = knownOrg ?? "",
                    CountryCode = cc,
                    CountryName = cName,
                    CityOrRegion = cityRegion,
                    IsReverseProxyOrCdn = isCdn,
                    CdnProviderName = cdnName
                });
            }
        }

        public static void RefreshCompactSummaries(DomainInfrastructureProfile p)
        {
            if (p != null) FormatCompactSummaries(p);
        }

        private static void FormatCompactSummaries(DomainInfrastructureProfile p)
        {
            // 1. RegistrationSummary
            string regCityState = p.FormatRegistrantCityState();
            if (p.IsPrivateOrLocal)
            {
                p.RegistrationSummary = "LAN / Private RFC1918";
            }
            else if (string.IsNullOrEmpty(p.RegistrableApexDomain))
            {
                p.RegistrationSummary = "Direct IP (No Domain)";
            }
            else if (!string.IsNullOrEmpty(p.RegistrarName) || !string.IsNullOrEmpty(p.CreatedDate) ||
                     !string.IsNullOrEmpty(p.RegistrantOrg) || !string.IsNullOrEmpty(regCityState))
            {
                string reg = !string.IsNullOrEmpty(p.RegistrarName) ? ShortenOrg(p.RegistrarName, 24) : p.RegistrableApexDomain;
                string org = !string.IsNullOrEmpty(p.RegistrantOrg) && !IsRedactedOrPlaceholderToken(p.RegistrantOrg)
                    ? (" · " + ShortenOrg(p.RegistrantOrg, 20))
                    : "";
                string cc = !string.IsNullOrEmpty(p.RegistrantCountry) ? (" [" + p.RegistrantCountry + "]") : "";
                string loc = !string.IsNullOrEmpty(regCityState)
                    ? (" · " + ShortenCityPreservingState(regCityState, 44) + cc)
                    : cc;
                string yrs = "";
                if (!string.IsNullOrEmpty(p.CreatedDate) && p.CreatedDate.Length >= 4)
                {
                    string cYr = p.CreatedDate.Substring(0, 4);
                    string eYr = (!string.IsNullOrEmpty(p.ExpirationDate) && p.ExpirationDate.Length >= 4)
                        ? p.ExpirationDate.Substring(0, 4)
                        : "—";
                    yrs = " · " + cYr + "–" + eYr;
                }
                p.RegistrationSummary = reg + org + loc + yrs;
            }
            else
            {
                p.RegistrationSummary = p.IsCompleteLiveLookup
                    ? (p.RegistrableApexDomain + " · WHOIS Restricted")
                    : (p.RegistrableApexDomain + " · RDAP Queued...");
            }

            // 2. AuthoritativeDnsSummary
            if (p.IsPrivateOrLocal)
            {
                p.AuthoritativeDnsSummary = "Local LAN / Gateway DNS";
            }
            else if (p.AuthoritativeNameservers != null && p.AuthoritativeNameservers.Count > 0)
            {
                AuthoritativeNsEntry first = p.AuthoritativeNameservers[0];
                string nsIp = !string.IsNullOrEmpty(first.ResolvedIpv4) ? first.ResolvedIpv4 : first.ResolvedIpv6;
                string nsCc = !string.IsNullOrEmpty(first.CountryCode) ? (" [" + first.CountryCode + "]") : "";
                string nsCity = !string.IsNullOrEmpty(first.CityOrRegion) ? first.CityOrRegion : p.FormatPrimaryDnsCityState();
                string nsLoc = !string.IsNullOrEmpty(nsCity) ? (" · " + ShortenCityPreservingState(nsCity, 42) + nsCc) : nsCc;
                string nsOrg = !string.IsNullOrEmpty(first.ProviderOrg) ? (" · " + ShortenOrg(first.ProviderOrg, 18)) : "";
                string more = p.AuthoritativeNameservers.Count > 1 ? (" (+" + (p.AuthoritativeNameservers.Count - 1) + " NS)") : "";
                p.AuthoritativeDnsSummary = first.NameserverHost +
                    (!string.IsNullOrEmpty(nsIp) ? (" (" + nsIp + nsLoc + ")") : nsLoc) +
                    nsOrg + more;
            }
            else
            {
                p.AuthoritativeDnsSummary = string.IsNullOrEmpty(p.RegistrableApexDomain)
                    ? "Direct IP (No NS)"
                    : (p.IsCompleteLiveLookup ? "No Public NS" : "NS Queued...");
            }

            // 3. WebHostingSummary
            if (p.IsPrivateOrLocal)
            {
                p.WebHostingSummary = !string.IsNullOrEmpty(p.ObservedIp) ? (p.ObservedIp + " [LAN]") : "Local LAN";
            }
            else if (p.HostingRecords != null && p.HostingRecords.Count > 0)
            {
                WebHostingIpEntry h = p.HostingRecords[0];
                string ccTag = !string.IsNullOrEmpty(h.CountryCode) ? (" [" + h.CountryCode + "]") : "";
                string hostCity = !string.IsNullOrEmpty(h.CityOrRegion) ? h.CityOrRegion : p.FormatPrimaryHostingCityState();
                string locTag = !string.IsNullOrEmpty(hostCity) ? (" · " + ShortenCityPreservingState(hostCity, 44) + ccTag) : ccTag;
                string orgTag = !string.IsNullOrEmpty(h.HostingOrg) ? (" · " + ShortenOrg(h.HostingOrg, 22)) : "";
                string cdnTag = p.IsBehindReverseProxyOrCdn
                    ? (" · CDN/Proxy (" + (!string.IsNullOrEmpty(p.ReverseProxyOrCdnName) ? p.ReverseProxyOrCdnName : "Masks Origin") + ")")
                    : (p.IsCompleteLiveLookup ? " · Direct Origin" : "");
                string extraIps = p.HostingRecords.Count > 1 ? (" (+" + (p.HostingRecords.Count - 1) + " IP)") : "";
                p.WebHostingSummary = h.RecordType + ": " + h.IpAddress + locTag + orgTag + cdnTag + extraIps;
            }
            else
            {
                p.WebHostingSummary = "UNRATED";
            }
        }

        /// <summary>
        /// Fast, non-blocking endpoint City/State + Coordinates resolver for 3D World Globe traffic pins,
        /// Heatmaps, and Traffic Analysis map cards. Never fabricates data (Rule 8): resolves exact offline
        /// GeoIpCityDatabase coordinates for IPv4 sockets or resolved DNS A-record hosting IPs, and falls back
        /// to verified RDAP/WHOIS city/state text when available.
        /// </summary>
        public static bool TryResolveEndpointGeoCity(
            string rawDomain,
            string rawIp,
            out GeoCityLookupResult cityResult,
            out string fallbackCityState)
        {
            cityResult = default(GeoCityLookupResult);
            fallbackCityState = "";
            EnsureLazyInitialized();

            string cleanDomain = SanitizeDomainHostname(rawDomain);
            string cleanIp = SanitizeIpLiteral(rawIp);

            if (_sharedCityDb != null && !string.IsNullOrEmpty(cleanIp))
            {
                GeoCityLookupResult direct = _sharedCityDb.Lookup(cleanIp);
                if (direct.Found)
                {
                    cityResult = direct;
                    fallbackCityState = direct.FormatCompactCityState();
                    return true;
                }
            }

            if (!string.IsNullOrEmpty(cleanDomain) || !string.IsNullOrEmpty(cleanIp))
            {
                DomainInfrastructureProfile prof = GetFastOrQueueAsync(cleanDomain, cleanIp);
                if (prof != null && !prof.IsPrivateOrLocal)
                {
                    if (_sharedCityDb != null && prof.HostingRecords != null)
                    {
                        for (int i = 0; i < prof.HostingRecords.Count; i++)
                        {
                            WebHostingIpEntry h = prof.HostingRecords[i];
                            if (h == null) continue;
                            if (!string.IsNullOrEmpty(h.IpAddress))
                            {
                                GeoCityLookupResult hGeo = _sharedCityDb.Lookup(h.IpAddress);
                                if (hGeo.Found)
                                {
                                    cityResult = hGeo;
                                    fallbackCityState = !string.IsNullOrEmpty(h.CityOrRegion)
                                        ? h.CityOrRegion
                                        : hGeo.FormatCompactCityState();
                                    return true;
                                }
                            }
                            if (!string.IsNullOrEmpty(h.CityOrRegion))
                            {
                                GeoCityLookupResult namedHostGeo;
                                if (_sharedCityDb.TryLookupCoordinatesByCityOrRegion(h.CountryCode, h.CityOrRegion, "", out namedHostGeo) &&
                                    namedHostGeo.Found)
                                {
                                    cityResult = namedHostGeo;
                                    fallbackCityState = h.CityOrRegion;
                                    return true;
                                }
                            }
                        }
                    }

                    string hostCs = prof.FormatPrimaryHostingCityState();
                    if (!string.IsNullOrEmpty(hostCs))
                    {
                        fallbackCityState = hostCs;
                        if (_sharedCityDb != null)
                        {
                            string hostCc = (prof.HostingRecords != null && prof.HostingRecords.Count > 0)
                                ? (prof.HostingRecords[0].CountryCode ?? "")
                                : (prof.RegistrantCountry ?? "");
                            GeoCityLookupResult primaryHostGeo;
                            if (_sharedCityDb.TryLookupCoordinatesByCityOrRegion(hostCc, hostCs, "", out primaryHostGeo) &&
                                primaryHostGeo.Found)
                            {
                                cityResult = primaryHostGeo;
                                return true;
                            }
                        }
                        return false;
                    }
                    string regCs = prof.FormatRegistrantCityState();
                    if (!string.IsNullOrEmpty(regCs))
                    {
                        fallbackCityState = regCs;
                        if (_sharedCityDb != null)
                        {
                            GeoCityLookupResult regGeo;
                            if (_sharedCityDb.TryLookupCoordinatesByCityOrRegion(prof.RegistrantCountry, regCs, "", out regGeo) &&
                                regGeo.Found)
                            {
                                cityResult = regGeo;
                                return true;
                            }
                        }
                        return false;
                    }
                }
            }
            return false;
        }

        private static string ShortenCityPreservingState(string rawCityState, int maxLen)
        {
            if (string.IsNullOrWhiteSpace(rawCityState)) return "";
            string s = rawCityState.Trim();
            if (s.Length <= maxLen) return s;

            int comma = s.LastIndexOf(',');
            if (comma <= 0)
            {
                return ShortenOrg(s, maxLen);
            }

            string city = s.Substring(0, comma).Trim();
            string state = s.Substring(comma + 1).Trim();
            int paren = city.IndexOf(" (", StringComparison.Ordinal);
            if (paren > 1)
            {
                city = city.Substring(0, paren).Trim();
            }
            string combined = city + ", " + state;
            if (combined.Length <= maxLen) return combined;

            int stateReserve = Math.Min(state.Length + 2, maxLen - 6);
            if (stateReserve > 2)
            {
                string shortState = ShortenOrg(state, stateReserve - 2);
                int cityAllowance = Math.Max(4, maxLen - (shortState.Length + 2));
                return ShortenOrg(city, cityAllowance) + ", " + shortState;
            }
            return ShortenOrg(combined, maxLen);
        }

        private static string ShortenOrg(string raw, int maxLen)
        {
            if (string.IsNullOrWhiteSpace(raw)) return "";
            string s = raw.Trim();
            if (s.Length <= maxLen) return s;
            return s.Substring(0, maxLen - 1).TrimEnd() + "…";
        }

        private static void LookupGeoForIp(string ipStr, out string cc, out string countryName, out string cityOrRegion)
        {
            cc = "";
            countryName = "";
            cityOrRegion = "";
            IPAddress ip;
            if (string.IsNullOrEmpty(ipStr) || !IPAddress.TryParse(ipStr, out ip)) return;

            if (_sharedGeoDb != null)
            {
                GeoLookupResult g = _sharedGeoDb.Lookup(ip);
                if (!string.IsNullOrEmpty(g.CountryCode) && g.CountryCode != "--")
                {
                    cc = g.CountryCode;
                    countryName = g.CountryName ?? "";
                }
            }
            if (_sharedCityDb != null && ip.AddressFamily == AddressFamily.InterNetwork)
            {
                GeoCityLookupResult cg = _sharedCityDb.Lookup(ipStr);
                if (cg.Found)
                {
                    if (string.IsNullOrEmpty(cc) && !string.IsNullOrEmpty(cg.CountryCode)) cc = cg.CountryCode;
                    cityOrRegion = cg.FormatCompactCityState();
                }
            }
        }

        private static void QueryDnsRecordsNative(
            string domain,
            ushort qtype,
            bool cacheOnly,
            List<string> results,
            out string firstCname,
            int depth)
        {
            firstCname = "";
            if (string.IsNullOrEmpty(domain) || depth > 5) return;

            IntPtr records = IntPtr.Zero;
            try
            {
                uint opts = cacheOnly ? DNS_QUERY_CACHE_ONLY : DNS_QUERY_NO_HOSTS_FILE;
                int status = DnsQuery(domain, qtype, opts, IntPtr.Zero, out records, IntPtr.Zero);
                if (status != 0 || records == IntPtr.Zero) return;

                IntPtr cur = records;
                int guard = 0;
                int dataOffset = IntPtr.Size == 8 ? 32 : 24;
                while (cur != IntPtr.Zero && guard++ < 64)
                {
                    IntPtr pNext = Marshal.ReadIntPtr(cur, 0);
                    ushort recType = (ushort)Marshal.ReadInt16(cur, IntPtr.Size * 2);

                    if (recType == DNS_TYPE_A && qtype == DNS_TYPE_A)
                    {
                        int rawIp = Marshal.ReadInt32(cur, dataOffset);
                        string ip4 = new IPAddress(BitConverter.GetBytes(rawIp)).ToString();
                        if (!results.Contains(ip4)) results.Add(ip4);
                    }
                    else if (recType == DNS_TYPE_AAAA && qtype == DNS_TYPE_AAAA)
                    {
                        byte[] b6 = new byte[16];
                        Marshal.Copy(IntPtr.Add(cur, dataOffset), b6, 0, 16);
                        string ip6 = new IPAddress(b6).ToString();
                        if (!results.Contains(ip6)) results.Add(ip6);
                    }
                    else if (recType == DNS_TYPE_NS && qtype == DNS_TYPE_NS)
                    {
                        IntPtr nsPtr = Marshal.ReadIntPtr(cur, dataOffset);
                        if (nsPtr != IntPtr.Zero)
                        {
                            string ns = (Marshal.PtrToStringUni(nsPtr) ?? "").Trim().TrimEnd('.').ToLowerInvariant();
                            if (!string.IsNullOrEmpty(ns) && !results.Contains(ns)) results.Add(ns);
                        }
                    }
                    else if (recType == DNS_TYPE_CNAME)
                    {
                        IntPtr cnamePtr = Marshal.ReadIntPtr(cur, dataOffset);
                        if (cnamePtr != IntPtr.Zero)
                        {
                            string cn = (Marshal.PtrToStringUni(cnamePtr) ?? "").Trim().TrimEnd('.').ToLowerInvariant();
                            if (!string.IsNullOrEmpty(cn))
                            {
                                if (string.IsNullOrEmpty(firstCname)) firstCname = cn;
                                if (qtype == DNS_TYPE_A || qtype == DNS_TYPE_AAAA)
                                {
                                    string nestedCname;
                                    QueryDnsRecordsNative(cn, qtype, cacheOnly, results, out nestedCname, depth + 1);
                                }
                            }
                        }
                    }
                    cur = pNext;
                }
            }
            catch
            {
            }
            finally
            {
                if (records != IntPtr.Zero)
                {
                    try { DnsRecordListFree(records, 1); } catch { }
                }
            }
        }

        private static string ClassifyDnsProviderFromNsHostOrIp(string nsHost, string nsIp)
        {
            string h = (nsHost ?? "").ToLowerInvariant();
            if (h.EndsWith(".ns.cloudflare.com") || h.Contains("cloudflare")) return "Cloudflare DNS (AS13335)";
            if (h.Contains("awsdns-")) return "Amazon Route 53 (AS16509)";
            if (h.EndsWith(".azure-dns.com") || h.EndsWith(".azure-dns.net") || h.EndsWith(".azure-dns.org") || h.EndsWith(".azure-dns.info") || h.EndsWith(".msft.net")) return "Microsoft Azure DNS (AS8075)";
            if (h.EndsWith(".googledomains.com") || h.EndsWith(".google.com")) return "Google Cloud DNS (AS15169)";
            if (h.EndsWith(".nsone.net")) return "NS1 / IBM Managed DNS (AS62597)";
            if (h.EndsWith(".akam.net") || h.Contains("akamai")) return "Akamai Edge DNS (AS20940)";
            if (h.EndsWith(".domaincontrol.com")) return "GoDaddy DNS (AS26496)";
            if (h.EndsWith(".registrar-servers.com") || h.Contains("namecheap")) return "Namecheap DNS (AS22612)";
            if (h.EndsWith(".ultradns.com") || h.EndsWith(".ultradns.net") || h.EndsWith(".ultradns.org") || h.EndsWith(".ultradns.biz")) return "Vercara UltraDNS (AS12008)";
            if (h.EndsWith(".dynect.net") || h.Contains("oracle")) return "Oracle Dyn Managed DNS";
            if (h.EndsWith(".fastly.net")) return "Fastly DNS (AS54113)";
            if (h.EndsWith(".vercel-dns.com")) return "Vercel DNS";
            if (h.EndsWith(".digitalocean.com")) return "DigitalOcean DNS (AS14061)";
            if (h.EndsWith(".linode.com")) return "Akamai / Linode DNS";
            if (h.EndsWith(".ovh.net")) return "OVHcloud DNS (AS16276)";
            if (h.EndsWith(".hetzner.com") || h.EndsWith(".your-server.de")) return "Hetzner DNS (AS24940)";
            return "";
        }

        private static string ClassifyHostingAndCdn(
            string ipStr,
            string domain,
            string cnameTarget,
            List<string> nsHosts,
            out bool isCdn,
            out string cdnName)
        {
            isCdn = false;
            cdnName = "";

            string cn = (cnameTarget ?? "").ToLowerInvariant();
            string dom = (domain ?? "").ToLowerInvariant();

            // 1. Check verified IPv4 CIDR ownership for major Anycast CDNs & Cloud Hyperscalers
            IPAddress ip;
            if (!string.IsNullOrEmpty(ipStr) && IPAddress.TryParse(ipStr, out ip) && ip.AddressFamily == AddressFamily.InterNetwork)
            {
                byte[] b = ip.GetAddressBytes();
                uint u = ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];

                // Cloudflare AS13335 official IPv4 ranges
                if (InCidr(u, 0x68100000u, 12) || // 104.16.0.0/12 (104.16..104.31)
                    InCidr(u, 0xAC400000u, 13) || // 172.64.0.0/13 (172.64..172.71)
                    InCidr(u, 0xA29E0000u, 15) || // 162.158.0.0/15
                    InCidr(u, 0x6CA2C000u, 18) || // 108.162.192.0/18
                    InCidr(u, 0xC6298000u, 17) || // 198.41.128.0/17
                    InCidr(u, 0x01010100u, 24) || // 1.1.1.0/24
                    InCidr(u, 0x01000000u, 24))   // 1.0.0.0/24
                {
                    isCdn = true;
                    cdnName = "Cloudflare";
                    return "Cloudflare, Inc. (AS13335)";
                }

                // Fastly AS54113 official IPv4 ranges (151.101.0.0/16, 199.232.0.0/16, 146.75.0.0/16)
                if (InCidr(u, 0x97650000u, 16) || InCidr(u, 0xC7E80000u, 16) || InCidr(u, 0x924B0000u, 16))
                {
                    isCdn = true;
                    cdnName = "Fastly";
                    return "Fastly, Inc. (AS54113)";
                }

                // GitHub AS36459 (140.82.112.0/20, 192.30.252.0/22, 185.199.108.0/22)
                if (InCidr(u, 0x8C527000u, 20) || InCidr(u, 0xC01EFC00u, 22))
                {
                    return "GitHub, Inc. (AS36459)";
                }
                if (InCidr(u, 0xB9C76C00u, 22))
                {
                    isCdn = true;
                    cdnName = "GitHub Pages / Fastly CDN";
                    return "GitHub, Inc. / Fastly CDN (AS36459)";
                }

                // Google AS15169 (142.250.0.0/15, 172.217.0.0/16, 8.8.8.0/24, 8.8.4.0/24)
                if (InCidr(u, 0x8EFA0000u, 15) || InCidr(u, 0xACD90000u, 16) || InCidr(u, 0x08080800u, 24) || InCidr(u, 0x08080400u, 24))
                {
                    if (!dom.EndsWith("google.com") && !dom.EndsWith("googleapis.com") && !dom.EndsWith("youtube.com") && !dom.EndsWith("gstatic.com"))
                    {
                        isCdn = true;
                        cdnName = "Google Cloud CDN / Edge";
                    }
                    return "Google LLC (AS15169)";
                }

                // Anthropic AS399358 (160.79.104.0/23)
                if (InCidr(u, 0xA04F6800u, 23))
                {
                    return "Anthropic, PBC (AS399358)";
                }
            }

            // 2. Check CNAME / Edge hostname signatures for Reverse Proxies & CDNs
            if (cn.Contains("cloudflare") || cn.EndsWith(".cdn.cloudflare.net"))
            {
                isCdn = true; cdnName = "Cloudflare"; return "Cloudflare, Inc. (AS13335)";
            }
            if (cn.EndsWith(".cloudfront.net"))
            {
                isCdn = true; cdnName = "Amazon CloudFront"; return "Amazon.com, Inc. (AS16509)";
            }
            if (cn.Contains("akamai") || cn.EndsWith(".edgekey.net") || cn.EndsWith(".edgesuite.net") || cn.EndsWith(".akamaiedge.net"))
            {
                isCdn = true; cdnName = "Akamai"; return "Akamai Technologies (AS20940)";
            }
            if (cn.Contains("fastly") || cn.EndsWith(".fastly.net"))
            {
                isCdn = true; cdnName = "Fastly"; return "Fastly, Inc. (AS54113)";
            }
            if (cn.EndsWith(".azurefd.net") || cn.EndsWith(".azureedge.net") || cn.EndsWith(".trafficmanager.net"))
            {
                isCdn = true; cdnName = "Azure Front Door / CDN"; return "Microsoft Corporation (AS8075)";
            }
            if (cn.Contains("incapdns.net") || cn.Contains("imperva"))
            {
                isCdn = true; cdnName = "Imperva / Incapsula"; return "Imperva, Inc. (AS19551)";
            }
            if (cn.Contains("sucuri.net"))
            {
                isCdn = true; cdnName = "Sucuri WAF / Proxy"; return "Sucuri / GoDaddy";
            }
            if (cn.EndsWith(".vercel-dns.com") || cn.Contains("vercel"))
            {
                isCdn = true; cdnName = "Vercel Edge"; return "Vercel, Inc.";
            }
            if (cn.Contains("b-cdn.net") || cn.Contains("bunnyinfra"))
            {
                isCdn = true; cdnName = "BunnyCDN"; return "BunnyWay d.o.o. (AS200325)";
            }

            string cachedOrg;
            if (!string.IsNullOrEmpty(ipStr) && IpOrgCache.TryGetValue(ipStr, out cachedOrg) && !string.IsNullOrEmpty(cachedOrg))
            {
                DetectCdnFromOrgName(cachedOrg, out isCdn, out cdnName);
                return cachedOrg;
            }
            return "";
        }

        private static bool InCidr(uint ip, uint net, int prefixLen)
        {
            if (prefixLen <= 0) return true;
            uint mask = prefixLen >= 32 ? 0xFFFFFFFFu : (0xFFFFFFFFu << (32 - prefixLen));
            return (ip & mask) == (net & mask);
        }

        private static void DetectCdnFromOrgName(string orgName, out bool isCdn, out string cdnName)
        {
            isCdn = false;
            cdnName = "";
            if (string.IsNullOrEmpty(orgName)) return;
            string o = orgName.ToLowerInvariant();
            if (o.Contains("cloudflare")) { isCdn = true; cdnName = "Cloudflare"; }
            else if (o.Contains("akamai")) { isCdn = true; cdnName = "Akamai"; }
            else if (o.Contains("fastly")) { isCdn = true; cdnName = "Fastly"; }
            else if (o.Contains("cloudfront")) { isCdn = true; cdnName = "Amazon CloudFront"; }
            else if (o.Contains("incapsula") || o.Contains("imperva")) { isCdn = true; cdnName = "Imperva"; }
            else if (o.Contains("sucuri")) { isCdn = true; cdnName = "Sucuri"; }
            else if (o.Contains("bunny")) { isCdn = true; cdnName = "BunnyCDN"; }
            else if (o.Contains("ddos-guard")) { isCdn = true; cdnName = "DDoS-Guard"; }
        }

        private static void PopulateDomainRegistrationRdapOrWhois(DomainInfrastructureProfile p, string apex, int timeoutMs)
        {
            try
            {
                string rdapUrl = "https://rdap.org/domain/" + Uri.EscapeDataString(apex);
                string json = FetchSafeHttpsBounded(rdapUrl, Math.Min(timeoutMs, 3400));
                if (!string.IsNullOrEmpty(json))
                {
                    ParseDomainRdapJson(json, p);
                }
            }
            catch { }

            if (string.IsNullOrEmpty(p.RegistrarName) && string.IsNullOrEmpty(p.CreatedDate))
            {
                TryQueryPort43WhoisFallback(apex, p, Math.Min(timeoutMs, 2600));
            }
            else if (string.IsNullOrEmpty(p.RegistrantCity) && string.IsNullOrEmpty(p.RegistrantStateProvince))
            {
                // Some RDAP thin registries (e.g. Verisign .com/.net) omit registrant vCard while registrar/thick WHOIS publishes Registrant State/Province
                TryQueryPort43WhoisFallback(apex, p, Math.Min(timeoutMs, 1900));
            }
        }

        private static string QueryIpOrgRdapCached(string ipStr, int timeoutMs, out string cityStateOut)
        {
            cityStateOut = "";
            if (string.IsNullOrEmpty(ipStr)) return "";
            IpRdapCityStateCache.TryGetValue(ipStr, out cityStateOut);
            if (cityStateOut == null) cityStateOut = "";

            string hit;
            if (IpOrgCache.TryGetValue(ipStr, out hit)) return hit;

            string org = "";
            string parsedCityState = "";
            try
            {
                string url = "https://rdap.org/ip/" + Uri.EscapeDataString(ipStr);
                string json = FetchSafeHttpsBounded(url, timeoutMs);
                if (!string.IsNullOrEmpty(json))
                {
                    org = ParseIpRdapDetails(json, out parsedCityState);
                }
            }
            catch { }

            if (!string.IsNullOrEmpty(parsedCityState) && IpRdapCityStateCache.Count < MaxCacheEntries)
            {
                IpRdapCityStateCache[ipStr] = parsedCityState;
                cityStateOut = parsedCityState;
            }
            if (IpOrgCache.Count < MaxCacheEntries && !string.IsNullOrEmpty(org))
            {
                IpOrgCache[ipStr] = org;
            }
            return org;
        }

        private static readonly string[] AllowedRdapHostSuffixes = new string[]
        {
            "rdap.org", "verisign.com", "arin.net", "ripe.net", "apnic.net", "lacnic.net", "afrinic.net",
            "publicinterestregistry.org", "identitydigital.services", "centralnic.com", "nic.io", "nic.ai",
            "nic.co", "nic.uk", "denic.de", "iana.org", "cloudflare.com", "markmonitor.com", "godaddy.com"
        };

        private static string FetchSafeHttpsBounded(string initialUrl, int timeoutMs)
        {
            try
            {
                ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12 | (SecurityProtocolType)12288;
            }
            catch { }

            string currentUrl = initialUrl;
            for (int hop = 0; hop < 4; hop++)
            {
                if (!InputSecurityGuard.IsSafeHttpsUrl(currentUrl, AllowedRdapHostSuffixes)) return null;
                Uri u;
                if (!Uri.TryCreate(currentUrl, UriKind.Absolute, out u) ||
                    !string.Equals(u.Scheme, "https", StringComparison.OrdinalIgnoreCase) ||
                    (u.Port != 443 && !u.IsDefaultPort))
                {
                    return null;
                }

                // SSRF Anti-Rebinding Check: resolve destination IPs and block any loopback/private/link-local target
                IPAddress[] addrs = Dns.GetHostAddresses(u.DnsSafeHost);
                if (addrs == null || addrs.Length == 0) return null;
                for (int a = 0; a < addrs.Length; a++)
                {
                    IPAddress ip = GeoIpDatabase.UnwrapIpv4Mapped(addrs[a]);
                    if (IPAddress.IsLoopback(ip)) return null;
                    byte[] b = ip.GetAddressBytes();
                    if (ip.AddressFamily == AddressFamily.InterNetwork && b.Length == 4)
                    {
                        if (b[0] == 0 || b[0] == 10 || b[0] == 127 ||
                            (b[0] == 169 && b[1] == 254) ||
                            (b[0] == 172 && b[1] >= 16 && b[1] <= 31) ||
                            (b[0] == 192 && b[1] == 168) ||
                            (b[0] == 100 && b[1] >= 64 && b[1] <= 127))
                        {
                            return null;
                        }
                    }
                    else if (ip.AddressFamily == AddressFamily.InterNetworkV6)
                    {
                        if (ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal || (b.Length == 16 && (b[0] & 0xFE) == 0xFC))
                        {
                            return null;
                        }
                    }
                }

                HttpWebRequest req = (HttpWebRequest)WebRequest.Create(u);
                req.Method = "GET";
                req.Accept = "application/rdap+json, application/json";
                req.UserAgent = "WinSecurePC-Forensics/6.1";
                req.AllowAutoRedirect = false;
                req.Timeout = timeoutMs;
                req.ReadWriteTimeout = timeoutMs;

                using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                {
                    int code = (int)resp.StatusCode;
                    if (code == 301 || code == 302 || code == 303 || code == 307 || code == 308)
                    {
                        string loc = resp.Headers["Location"];
                        if (string.IsNullOrWhiteSpace(loc)) return null;
                        Uri nextUri;
                        if (!Uri.TryCreate(u, loc, out nextUri)) return null;
                        currentUrl = nextUri.AbsoluteUri;
                        continue;
                    }
                    if (code < 200 || code >= 300) return null;

                    using (Stream st = resp.GetResponseStream())
                    {
                        if (st == null) return null;
                        byte[] buf = new byte[4096];
                        using (MemoryStream ms = new MemoryStream())
                        {
                            int total = 0;
                            while (total < MaxHttpResponseBytes)
                            {
                                int got = st.Read(buf, 0, Math.Min(buf.Length, MaxHttpResponseBytes - total));
                                if (got <= 0) break;
                                ms.Write(buf, 0, got);
                                total += got;
                            }
                            return Encoding.UTF8.GetString(ms.ToArray());
                        }
                    }
                }
            }
            return null;
        }

        public static void ParseDomainRdapJsonForTesting(string json, DomainInfrastructureProfile p)
        {
            if (!string.IsNullOrEmpty(json) && p != null)
            {
                ParseDomainRdapJson(json, p);
                FormatCompactSummaries(p);
            }
        }

        public static void ParseWhoisTextForTesting(string whoisText, DomainInfrastructureProfile p)
        {
            if (!string.IsNullOrEmpty(whoisText) && p != null)
            {
                ApplyWhoisFieldsFromText(whoisText, p);
                FormatCompactSummaries(p);
            }
        }

        private static void ParseDomainRdapJson(string json, DomainInfrastructureProfile p)
        {
            JavaScriptSerializer ser = new JavaScriptSerializer { MaxJsonLength = MaxHttpResponseBytes * 2 };
            Dictionary<string, object> root = ser.DeserializeObject(json) as Dictionary<string, object>;
            if (root == null) return;

            // Events: registration / expiration
            object eventsObj;
            if (root.TryGetValue("events", out eventsObj) && eventsObj is object[])
            {
                object[] evArr = (object[])eventsObj;
                for (int i = 0; i < evArr.Length; i++)
                {
                    Dictionary<string, object> ev = evArr[i] as Dictionary<string, object>;
                    if (ev == null) continue;
                    string act = GetDictStr(ev, "eventAction").ToLowerInvariant();
                    string dt = NormalizeIsoDateShort(GetDictStr(ev, "eventDate"));
                    if (string.IsNullOrEmpty(dt)) continue;
                    if (act.Contains("registration") && string.IsNullOrEmpty(p.CreatedDate)) p.CreatedDate = dt;
                    else if (act.Contains("expiration") && string.IsNullOrEmpty(p.ExpirationDate)) p.ExpirationDate = dt;
                }
            }

            // Entities: registrar & registrant (including nested registrant sub-entities)
            object entObj;
            if (root.TryGetValue("entities", out entObj) && entObj is object[])
            {
                InspectDomainRdapEntities((object[])entObj, p, 0);
            }
        }

        private static void InspectDomainRdapEntities(object[] ents, DomainInfrastructureProfile p, int depth)
        {
            if (ents == null || p == null || depth > 2) return;
            for (int i = 0; i < ents.Length; i++)
            {
                Dictionary<string, object> ent = ents[i] as Dictionary<string, object>;
                if (ent == null) continue;
                List<string> roles = GetDictStrArray(ent, "roles");
                string fn = ExtractVCardField(ent, "fn");
                string org = ExtractVCardField(ent, "org");
                string city;
                string stateProv;
                string cc;
                ExtractVCardAddressParts(ent, out city, out stateProv, out cc);

                for (int r = 0; r < roles.Count; r++)
                {
                    string role = (roles[r] ?? "").ToLowerInvariant();
                    if (role == "registrar" && string.IsNullOrEmpty(p.RegistrarName))
                    {
                        p.RegistrarName = !string.IsNullOrEmpty(fn) ? fn : org;
                    }
                    else if (role == "registrant" || (role == "administrative" && string.IsNullOrEmpty(p.RegistrantCity) && string.IsNullOrEmpty(p.RegistrantStateProvince)))
                    {
                        if (role == "registrant" && string.IsNullOrEmpty(p.RegistrantOrg))
                        {
                            string candOrg = !string.IsNullOrEmpty(org) ? org : fn;
                            if (!string.IsNullOrEmpty(candOrg)) p.RegistrantOrg = candOrg;
                        }
                        if (string.IsNullOrEmpty(p.RegistrantCity) && !string.IsNullOrEmpty(city))
                            p.RegistrantCity = city;
                        if (string.IsNullOrEmpty(p.RegistrantStateProvince) && !string.IsNullOrEmpty(stateProv))
                            p.RegistrantStateProvince = stateProv;
                        if (string.IsNullOrEmpty(p.RegistrantCountry) && !string.IsNullOrEmpty(cc))
                            p.RegistrantCountry = cc;
                    }
                }

                object subEntObj;
                if (ent.TryGetValue("entities", out subEntObj) && subEntObj is object[])
                {
                    InspectDomainRdapEntities((object[])subEntObj, p, depth + 1);
                }
            }
        }

        private static string ParseIpRdapDetails(string json, out string cityStateOut)
        {
            cityStateOut = "";
            JavaScriptSerializer ser = new JavaScriptSerializer { MaxJsonLength = MaxHttpResponseBytes * 2 };
            Dictionary<string, object> root = ser.DeserializeObject(json) as Dictionary<string, object>;
            if (root == null) return "";

            string netName = GetDictStr(root, "name");
            string orgName = "";

            object entObj;
            if (root.TryGetValue("entities", out entObj) && entObj is object[])
            {
                object[] ents = (object[])entObj;
                for (int i = 0; i < ents.Length; i++)
                {
                    Dictionary<string, object> ent = ents[i] as Dictionary<string, object>;
                    if (ent == null) continue;
                    List<string> roles = GetDictStrArray(ent, "roles");
                    bool isAbuseOnly = roles.Count == 1 && string.Equals(roles[0], "abuse", StringComparison.OrdinalIgnoreCase);

                    string fn = ExtractVCardField(ent, "fn");
                    string org = ExtractVCardField(ent, "org");
                    string cand = !string.IsNullOrEmpty(org) ? org : fn;
                    if (!isAbuseOnly && string.IsNullOrEmpty(orgName) && !string.IsNullOrEmpty(cand))
                    {
                        orgName = cand;
                    }

                    if (!isAbuseOnly && string.IsNullOrEmpty(cityStateOut))
                    {
                        string city;
                        string stateProv;
                        string cc;
                        ExtractVCardAddressParts(ent, out city, out stateProv, out cc);
                        if (!string.IsNullOrEmpty(city) && !string.IsNullOrEmpty(stateProv) &&
                            !string.Equals(city, stateProv, StringComparison.OrdinalIgnoreCase))
                        {
                            cityStateOut = city + ", " + stateProv;
                        }
                        else if (!string.IsNullOrEmpty(city))
                        {
                            cityStateOut = city;
                        }
                        else if (!string.IsNullOrEmpty(stateProv))
                        {
                            cityStateOut = stateProv;
                        }
                    }
                }
            }

            if (!string.IsNullOrEmpty(orgName)) return orgName;
            return netName ?? "";
        }

        private static string ExtractVCardField(Dictionary<string, object> entity, string propName)
        {
            object vcObj;
            if (!entity.TryGetValue("vcardArray", out vcObj) || !(vcObj is object[])) return "";
            object[] outer = (object[])vcObj;
            if (outer.Length < 2 || !(outer[1] is object[])) return "";
            object[] props = (object[])outer[1];
            for (int i = 0; i < props.Length; i++)
            {
                object[] row = props[i] as object[];
                if (row == null || row.Length < 4) continue;
                string key = Convert.ToString(row[0], CultureInfo.InvariantCulture) ?? "";
                if (string.Equals(key, propName, StringComparison.OrdinalIgnoreCase))
                {
                    string val = Convert.ToString(row[3], CultureInfo.InvariantCulture) ?? "";
                    if (!string.IsNullOrWhiteSpace(val)) return StripUnsafeControlChars(val, 80);
                }
            }
            return "";
        }

        /// <summary>
        /// Extracts RFC 6350 jCard "adr" components:
        ///   adrParts = [pobox, ext, street, locality (City), region (State/Province), postal-code, country-name]
        /// plus optional meta["cc"] or unstructured meta["label"] fallback.
        /// Privacy-redacted or placeholder tokens are strictly filtered out (Rule 8 Data Integrity).
        /// </summary>
        private static void ExtractVCardAddressParts(
            Dictionary<string, object> entity,
            out string city,
            out string stateProv,
            out string country)
        {
            city = "";
            stateProv = "";
            country = "";
            object vcObj;
            if (entity == null || !entity.TryGetValue("vcardArray", out vcObj) || !(vcObj is object[])) return;
            object[] outer = (object[])vcObj;
            if (outer.Length < 2 || !(outer[1] is object[])) return;
            object[] props = (object[])outer[1];
            for (int i = 0; i < props.Length; i++)
            {
                object[] row = props[i] as object[];
                if (row == null || row.Length < 4) continue;
                string key = Convert.ToString(row[0], CultureInfo.InvariantCulture) ?? "";
                if (!string.Equals(key, "adr", StringComparison.OrdinalIgnoreCase)) continue;

                Dictionary<string, object> meta = row[1] as Dictionary<string, object>;
                if (meta != null)
                {
                    string cc = SanitizeCountryToken(GetDictStr(meta, "cc"));
                    if (!string.IsNullOrEmpty(cc) && string.IsNullOrEmpty(country))
                    {
                        country = cc;
                    }
                }

                if (row[3] is object[])
                {
                    object[] adrParts = (object[])row[3];
                    if (adrParts.Length > 3 && string.IsNullOrEmpty(city))
                    {
                        city = SanitizeGeoPlaceToken(Convert.ToString(adrParts[3], CultureInfo.InvariantCulture));
                    }
                    if (adrParts.Length > 4 && string.IsNullOrEmpty(stateProv))
                    {
                        stateProv = SanitizeGeoPlaceToken(Convert.ToString(adrParts[4], CultureInfo.InvariantCulture));
                    }
                    if (adrParts.Length > 6 && string.IsNullOrEmpty(country))
                    {
                        string cRaw = SanitizeCountryToken(Convert.ToString(adrParts[6], CultureInfo.InvariantCulture));
                        if (!string.IsNullOrEmpty(cRaw)) country = cRaw;
                    }
                    else if (adrParts.Length > 0 && string.IsNullOrEmpty(country))
                    {
                        string last = SanitizeCountryToken(Convert.ToString(adrParts[adrParts.Length - 1], CultureInfo.InvariantCulture));
                        if (!string.IsNullOrEmpty(last) && !string.Equals(last, city, StringComparison.OrdinalIgnoreCase) &&
                            !string.Equals(last, stateProv, StringComparison.OrdinalIgnoreCase))
                        {
                            country = last;
                        }
                    }
                }

                // ARIN IP RDAP often places multiline address in meta["label"] while leaving adrParts empty strings
                if (meta != null && string.IsNullOrEmpty(city) && string.IsNullOrEmpty(stateProv))
                {
                    string lbl = GetDictStr(meta, "label");
                    if (!string.IsNullOrEmpty(lbl))
                    {
                        TryExtractCityStateFromMultilineLabel(lbl, out city, out stateProv, ref country);
                    }
                }

                if (!string.IsNullOrEmpty(city) || !string.IsNullOrEmpty(stateProv) || !string.IsNullOrEmpty(country))
                {
                    break;
                }
            }
        }

        private static void TryExtractCityStateFromMultilineLabel(
            string rawLabel,
            out string city,
            out string stateProv,
            ref string country)
        {
            city = "";
            stateProv = "";
            if (string.IsNullOrWhiteSpace(rawLabel)) return;

            string[] rawLines = rawLabel.Split(new char[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
            List<string> lines = new List<string>();
            for (int i = 0; i < rawLines.Length; i++)
            {
                string t = StripUnsafeControlChars(rawLines[i], 80);
                if (!string.IsNullOrEmpty(t)) lines.Add(t);
            }
            if (lines.Count < 2) return;

            // Typical ARIN label format:
            //   Line 0: Street
            //   Line 1: City
            //   Line 2: StateProv (e.g. CA / VA)
            //   Line 3: PostalCode
            //   Line 4: Country (e.g. United States)
            if (lines.Count >= 4)
            {
                string lastLine = SanitizeCountryToken(lines[lines.Count - 1]);
                if (string.IsNullOrEmpty(country) && !string.IsNullOrEmpty(lastLine) && !HasDigit(lastLine))
                {
                    country = lastLine;
                }
                string maybePostal = lines[lines.Count - 2];
                if (HasDigit(maybePostal) && lines.Count >= 4)
                {
                    string maybeState = SanitizeGeoPlaceToken(lines[lines.Count - 3]);
                    string maybeCity = lines.Count >= 5 ? SanitizeGeoPlaceToken(lines[lines.Count - 4]) : "";
                    if (!string.IsNullOrEmpty(maybeState) && !HasDigit(maybeState)) stateProv = maybeState;
                    if (!string.IsNullOrEmpty(maybeCity) && !HasDigit(maybeCity)) city = maybeCity;
                }
            }
        }

        private static bool HasDigit(string s)
        {
            if (string.IsNullOrEmpty(s)) return false;
            for (int i = 0; i < s.Length; i++)
            {
                if (char.IsDigit(s[i])) return true;
            }
            return false;
        }

        public static string SanitizeGeoPlaceToken(string raw)
        {
            string clean = StripUnsafeControlChars(raw, 48);
            if (string.IsNullOrEmpty(clean)) return "";
            clean = clean.Trim(' ', ',', ';', '.', '-', '_', '/', '\\', '"', '\'');
            if (clean.Length < 2) return "";
            if (IsRedactedOrPlaceholderToken(clean)) return "";

            // Reject pure numeric/postal tokens accidentally placed into locality/region
            bool hasLetter = false;
            for (int i = 0; i < clean.Length; i++)
            {
                if (char.IsLetter(clean[i])) { hasLetter = true; break; }
            }
            if (!hasLetter) return "";
            return clean;
        }

        private static string SanitizeCountryToken(string raw)
        {
            string clean = SanitizeGeoPlaceToken(raw);
            if (string.IsNullOrEmpty(clean) || clean.Length > 32) return "";
            string resolvedIso = CountryCatalog.TryResolveIso2FromCountryName(clean);
            if (!string.IsNullOrEmpty(resolvedIso))
            {
                return resolvedIso;
            }
            if (clean.Length == 2 && char.IsLetter(clean[0]) && char.IsLetter(clean[1]))
            {
                return clean.ToUpperInvariant();
            }
            return clean;
        }

        private static bool IsRedactedOrPlaceholderToken(string s)
        {
            if (string.IsNullOrWhiteSpace(s)) return true;
            string u = s.Trim().ToUpperInvariant();
            if (u == "N/A" || u == "NA" || u == "NONE" || u == "NULL" || u == "UNKNOWN" ||
                u == "UNSPECIFIED" || u == "UNRATED" || u == "TBD" || u == "--" || u == "—")
            {
                return true;
            }
            if (u.IndexOf("REDACTED", StringComparison.Ordinal) >= 0 ||
                u.IndexOf("PRIVACY", StringComparison.Ordinal) >= 0 ||
                u.IndexOf("NOT DISCLOSED", StringComparison.Ordinal) >= 0 ||
                u.IndexOf("NON-DISCLOSED", StringComparison.Ordinal) >= 0 ||
                u.IndexOf("WITHHELD", StringComparison.Ordinal) >= 0 ||
                u.IndexOf("DATA PROTECTED", StringComparison.Ordinal) >= 0 ||
                u.IndexOf("WHOISGUARD", StringComparison.Ordinal) >= 0 ||
                u.IndexOf("DOMAINS BY PROXY", StringComparison.Ordinal) >= 0 ||
                u.IndexOf("IDENTITY PROTECT", StringComparison.Ordinal) >= 0 ||
                u.IndexOf("STATUTORY", StringComparison.Ordinal) >= 0 ||
                u.IndexOf("GDPR", StringComparison.Ordinal) >= 0 ||
                u.IndexOf("OBFUSCATED", StringComparison.Ordinal) >= 0 ||
                u.IndexOf("SELECT CONTACT", StringComparison.Ordinal) >= 0)
            {
                return true;
            }
            return false;
        }

        private static string StripUnsafeControlChars(string raw, int maxLen)
        {
            if (string.IsNullOrWhiteSpace(raw)) return "";
            StringBuilder sb = new StringBuilder(Math.Min(raw.Length, maxLen));
            bool prevSpace = false;
            for (int i = 0; i < raw.Length && sb.Length < maxLen; i++)
            {
                char c = raw[i];
                UnicodeCategory cat = CharUnicodeInfo.GetUnicodeCategory(c);
                if (char.IsControl(c) || cat == UnicodeCategory.Format || cat == UnicodeCategory.Surrogate)
                {
                    continue;
                }
                if (char.IsWhiteSpace(c))
                {
                    if (!prevSpace && sb.Length > 0)
                    {
                        sb.Append(' ');
                        prevSpace = true;
                    }
                }
                else
                {
                    sb.Append(c);
                    prevSpace = false;
                }
            }
            return sb.ToString().Trim();
        }

        private static void TryQueryPort43WhoisFallback(string apex, DomainInfrastructureProfile p, int timeoutMs)
        {
            string server = "whois.verisign-grs.com";
            if (apex.EndsWith(".org", StringComparison.OrdinalIgnoreCase)) server = "whois.pir.org";
            else if (apex.EndsWith(".io", StringComparison.OrdinalIgnoreCase)) server = "whois.nic.io";
            else if (apex.EndsWith(".ai", StringComparison.OrdinalIgnoreCase)) server = "whois.nic.ai";
            else if (apex.EndsWith(".co", StringComparison.OrdinalIgnoreCase)) server = "whois.registry.co";
            else if (!apex.EndsWith(".com", StringComparison.OrdinalIgnoreCase) && !apex.EndsWith(".net", StringComparison.OrdinalIgnoreCase))
                server = "whois.iana.org";

            string text = QueryTcpPort43Bounded(server, apex, timeoutMs);
            if (string.IsNullOrEmpty(text)) return;

            if (string.Equals(server, "whois.iana.org", StringComparison.OrdinalIgnoreCase) ||
                apex.EndsWith(".com", StringComparison.OrdinalIgnoreCase) ||
                apex.EndsWith(".net", StringComparison.OrdinalIgnoreCase))
            {
                string refer = FirstNonEmpty(
                    MatchWhoisLineValue(text, "Registrar WHOIS Server:"),
                    MatchWhoisLineValue(text, "whois:"));
                if (!string.IsNullOrEmpty(refer) && refer.IndexOf('.') > 0 && refer.Length < 128 &&
                    !string.Equals(refer, server, StringComparison.OrdinalIgnoreCase))
                {
                    string cleanRefer = SanitizeDomainHostname(refer);
                    if (!string.IsNullOrEmpty(cleanRefer))
                    {
                        string sub = QueryTcpPort43Bounded(cleanRefer, apex, timeoutMs);
                        if (!string.IsNullOrEmpty(sub))
                        {
                            ApplyWhoisFieldsFromText(sub, p);
                        }
                    }
                }
            }

            ApplyWhoisFieldsFromText(text, p);
        }

        private static void ApplyWhoisFieldsFromText(string text, DomainInfrastructureProfile p)
        {
            if (string.IsNullOrEmpty(text) || p == null) return;

            if (string.IsNullOrEmpty(p.RegistrarName))
                p.RegistrarName = StripUnsafeControlChars(FirstNonEmpty(MatchWhoisLineValue(text, "Registrar:"), MatchWhoisLineValue(text, "registrar:")), 80);
            if (string.IsNullOrEmpty(p.RegistrantOrg))
                p.RegistrantOrg = StripUnsafeControlChars(FirstNonEmpty(MatchWhoisLineValue(text, "Registrant Organization:"), MatchWhoisLineValue(text, "org:")), 80);
            if (string.IsNullOrEmpty(p.RegistrantCity))
            {
                string rawCity = FirstNonEmpty(
                    MatchWhoisLineValue(text, "Registrant City:"),
                    FirstNonEmpty(MatchWhoisLineValue(text, "Admin City:"), MatchWhoisLineValue(text, "City:")));
                p.RegistrantCity = SanitizeGeoPlaceToken(rawCity);
            }
            if (string.IsNullOrEmpty(p.RegistrantStateProvince))
            {
                string rawState = FirstNonEmpty(
                    MatchWhoisLineValue(text, "Registrant State/Province:"),
                    FirstNonEmpty(
                        MatchWhoisLineValue(text, "StateProv:"),
                        FirstNonEmpty(MatchWhoisLineValue(text, "Admin State/Province:"), MatchWhoisLineValue(text, "State:"))));
                p.RegistrantStateProvince = SanitizeGeoPlaceToken(rawState);
            }
            if (string.IsNullOrEmpty(p.RegistrantCountry))
            {
                string rawCc = FirstNonEmpty(MatchWhoisLineValue(text, "Registrant Country:"), MatchWhoisLineValue(text, "country:"));
                p.RegistrantCountry = SanitizeCountryToken(rawCc);
            }
            if (string.IsNullOrEmpty(p.CreatedDate))
                p.CreatedDate = NormalizeIsoDateShort(FirstNonEmpty(MatchWhoisLineValue(text, "Creation Date:"), MatchWhoisLineValue(text, "created:")));
            if (string.IsNullOrEmpty(p.ExpirationDate))
                p.ExpirationDate = NormalizeIsoDateShort(FirstNonEmpty(MatchWhoisLineValue(text, "Registry Expiry Date:"), MatchWhoisLineValue(text, "Registrar Registration Expiration Date:")));
        }

        private static string QueryTcpPort43Bounded(string host, string queryDomain, int timeoutMs)
        {
            if (string.IsNullOrEmpty(host) || string.IsNullOrEmpty(queryDomain)) return "";
            for (int i = 0; i < queryDomain.Length; i++)
            {
                char c = queryDomain[i];
                if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-')) return "";
            }
            try
            {
                using (TcpClient tcp = new TcpClient())
                {
                    IAsyncResult ar = tcp.BeginConnect(host, 43, null, null);
                    if (!ar.AsyncWaitHandle.WaitOne(timeoutMs)) return "";
                    tcp.EndConnect(ar);
                    tcp.ReceiveTimeout = timeoutMs;
                    tcp.SendTimeout = timeoutMs;
                    using (NetworkStream ns = tcp.GetStream())
                    {
                        byte[] q = Encoding.ASCII.GetBytes(queryDomain + "\r\n");
                        ns.Write(q, 0, q.Length);
                        byte[] buf = new byte[2048];
                        using (MemoryStream ms = new MemoryStream())
                        {
                            int total = 0;
                            while (total < 32768)
                            {
                                int got = ns.Read(buf, 0, Math.Min(buf.Length, 32768 - total));
                                if (got <= 0) break;
                                ms.Write(buf, 0, got);
                                total += got;
                            }
                            return Encoding.UTF8.GetString(ms.ToArray());
                        }
                    }
                }
            }
            catch
            {
                return "";
            }
        }

        private static string MatchWhoisLineValue(string body, string prefix)
        {
            if (string.IsNullOrEmpty(body) || string.IsNullOrEmpty(prefix)) return "";
            using (StringReader sr = new StringReader(body))
            {
                string line;
                while ((line = sr.ReadLine()) != null)
                {
                    string t = line.Trim();
                    if (t.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                    {
                        string val = t.Substring(prefix.Length).Trim();
                        if (!string.IsNullOrEmpty(val)) return val;
                    }
                }
            }
            return "";
        }

        private static string FirstNonEmpty(string a, string b)
        {
            return !string.IsNullOrEmpty(a) ? a : (b ?? "");
        }

        private static string NormalizeIsoDateShort(string rawDate)
        {
            if (string.IsNullOrWhiteSpace(rawDate)) return "";
            string s = rawDate.Trim();
            DateTime dt;
            if (DateTime.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out dt))
            {
                return dt.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
            }
            return s.Length >= 10 ? s.Substring(0, 10) : s;
        }

        private static string GetDictStr(Dictionary<string, object> d, string key)
        {
            object v;
            if (d != null && d.TryGetValue(key, out v) && v != null)
            {
                return Convert.ToString(v, CultureInfo.InvariantCulture) ?? "";
            }
            return "";
        }

        private static List<string> GetDictStrArray(Dictionary<string, object> d, string key)
        {
            List<string> list = new List<string>();
            object v;
            if (d != null && d.TryGetValue(key, out v) && v is object[])
            {
                object[] arr = (object[])v;
                for (int i = 0; i < arr.Length; i++)
                {
                    string s = Convert.ToString(arr[i], CultureInfo.InvariantCulture);
                    if (!string.IsNullOrEmpty(s)) list.Add(s);
                }
            }
            return list;
        }

        private static void StoreInCache(string cacheKey, DomainInfrastructureProfile profile)
        {
            if (string.IsNullOrEmpty(cacheKey) || profile == null) return;
            if (Cache.Count >= MaxCacheEntries)
            {
                Cache.Clear();
            }
            Cache[cacheKey] = profile;
            SaveDiskCacheIfDue();
        }

        private static void LoadDiskCache()
        {
            if (string.IsNullOrEmpty(_diskCachePath) || !File.Exists(_diskCachePath)) return;
            try
            {
                string raw = File.ReadAllText(_diskCachePath, Encoding.UTF8);
                if (string.IsNullOrWhiteSpace(raw)) return;
                JavaScriptSerializer ser = new JavaScriptSerializer { MaxJsonLength = 8 * 1024 * 1024 };
                List<DomainInfrastructureProfile> list = ser.Deserialize<List<DomainInfrastructureProfile>>(raw);
                if (list == null) return;
                DateTime cutoff = DateTime.UtcNow.AddHours(-24);
                for (int i = 0; i < list.Count && Cache.Count < MaxCacheEntries; i++)
                {
                    DomainInfrastructureProfile item = list[i];
                    if (item == null || !item.IsCompleteLiveLookup) continue;
                    DateTime ts;
                    if (!string.IsNullOrEmpty(item.ResolvedUtcIso) &&
                        DateTime.TryParse(item.ResolvedUtcIso, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out ts) &&
                        ts.ToUniversalTime() < cutoff)
                    {
                        continue;
                    }

                    // Backfill City & State/Province on legacy v1 disk-cached NS and Hosting records from offline GeoIpCityDatabase
                    if (item.AuthoritativeNameservers != null)
                    {
                        for (int n = 0; n < item.AuthoritativeNameservers.Count; n++)
                        {
                            AuthoritativeNsEntry ns = item.AuthoritativeNameservers[n];
                            if (ns != null && string.IsNullOrEmpty(ns.CityOrRegion))
                            {
                                string nsIp = !string.IsNullOrEmpty(ns.ResolvedIpv4) ? ns.ResolvedIpv4 : ns.ResolvedIpv6;
                                if (!string.IsNullOrEmpty(nsIp))
                                {
                                    string cc, cName, cityReg;
                                    LookupGeoForIp(nsIp, out cc, out cName, out cityReg);
                                    if (!string.IsNullOrEmpty(cityReg)) ns.CityOrRegion = cityReg;
                                    if (string.IsNullOrEmpty(ns.CountryCode) && !string.IsNullOrEmpty(cc)) ns.CountryCode = cc;
                                }
                            }
                        }
                    }
                    if (item.HostingRecords != null)
                    {
                        for (int h = 0; h < item.HostingRecords.Count; h++)
                        {
                            WebHostingIpEntry hr = item.HostingRecords[h];
                            if (hr != null && string.IsNullOrEmpty(hr.CityOrRegion) && !string.IsNullOrEmpty(hr.IpAddress))
                            {
                                string cc, cName, cityReg;
                                LookupGeoForIp(hr.IpAddress, out cc, out cName, out cityReg);
                                if (!string.IsNullOrEmpty(cityReg)) hr.CityOrRegion = cityReg;
                                if (string.IsNullOrEmpty(hr.CountryCode) && !string.IsNullOrEmpty(cc)) hr.CountryCode = cc;
                            }
                        }
                    }
                    item.RegistrantCity = SanitizeGeoPlaceToken(item.RegistrantCity);
                    item.RegistrantStateProvince = SanitizeGeoPlaceToken(item.RegistrantStateProvince);
                    if (item.SchemaVersion < DomainInfrastructureProfile.CurrentSchemaVersion &&
                        !item.IsPrivateOrLocal &&
                        !string.IsNullOrEmpty(item.RegistrableApexDomain))
                    {
                        // Serve backfilled NS/Hosting City+State immediately and allow one background RDAP refresh for Registrant City/State
                        item.IsCompleteLiveLookup = false;
                    }
                    item.SchemaVersion = DomainInfrastructureProfile.CurrentSchemaVersion;
                    FormatCompactSummaries(item);

                    string key = BuildCacheKey(item.QueriedDomain, item.ObservedIp);
                    Cache[key] = item;
                }
            }
            catch { }
        }

        private static void SaveDiskCacheIfDue()
        {
            if (string.IsNullOrEmpty(_diskCachePath)) return;
            if ((DateTime.UtcNow - _lastDiskSaveUtc).TotalSeconds < 12) return;
            lock (DiskCacheSync)
            {
                if ((DateTime.UtcNow - _lastDiskSaveUtc).TotalSeconds < 12) return;
                _lastDiskSaveUtc = DateTime.UtcNow;
                try
                {
                    List<DomainInfrastructureProfile> snap = new List<DomainInfrastructureProfile>();
                    foreach (KeyValuePair<string, DomainInfrastructureProfile> kv in Cache)
                    {
                        if (kv.Value != null && kv.Value.IsCompleteLiveLookup)
                        {
                            snap.Add(kv.Value);
                            if (snap.Count >= 600) break;
                        }
                    }
                    string dir = Path.GetDirectoryName(_diskCachePath);
                    if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir)) Directory.CreateDirectory(dir);
                    JavaScriptSerializer ser = new JavaScriptSerializer { MaxJsonLength = 8 * 1024 * 1024 };
                    string tmp = _diskCachePath + ".tmp";
                    File.WriteAllText(tmp, ser.Serialize(snap), Encoding.UTF8);
                    if (File.Exists(_diskCachePath)) File.Delete(_diskCachePath);
                    File.Move(tmp, _diskCachePath);
                }
                catch { }
            }
        }
    }
}
