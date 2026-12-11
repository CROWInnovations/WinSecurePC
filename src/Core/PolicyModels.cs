using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Web.Script.Serialization;

namespace WinSecurePC.Core
{
    public static class AppConstants
    {
        public const string Version = "1.4.2";
        public const string ProductName = "WinSecurePC";
        public const string ServiceName = "WinSecurePCService";
        public const string PipeName = "WinSecurePC.Control.v1";
    }

    public enum RegionGroup
    {
        China = 0,
        Russia = 1,
        Iran = 2,
        MiddleEast = 3,
        AsiaPacific = 4,
        FveyAlly = 5,
        RestOfWorld = 6,
        LocalLan = 7
    }

    public sealed class CountryMeta
    {
        public string Code { get; set; }
        public string Name { get; set; }
        public RegionGroup Group { get; set; }
        public bool DefaultBlocked { get; set; }

        public CountryMeta() { }

        public CountryMeta(string code, string name, RegionGroup group, bool defaultBlocked)
        {
            Code = code;
            Name = name;
            Group = group;
            DefaultBlocked = defaultBlocked;
        }
    }

    public static class CountryCatalog
    {
        private static readonly Dictionary<string, CountryMeta> Map;
        private static readonly List<CountryMeta> AllOrdered;
        private static readonly HashSet<string> DefaultBlockedTlds;

        static CountryCatalog()
        {
            Map = new Dictionary<string, CountryMeta>(StringComparer.OrdinalIgnoreCase);
            AllOrdered = new List<CountryMeta>();
            DefaultBlockedTlds = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            {
                ".cn", ".hk", ".mo",
                ".ru", ".su", ".xn--p1ai",
                ".ir", ".kp", ".by", ".sy"
            };

            // 1. FVEY Allies + Official US Federal Territories (Tracked-Only by default)
            Register("US", "United States", RegionGroup.FveyAlly, false);
            Register("PR", "Puerto Rico (US)", RegionGroup.FveyAlly, false);
            Register("GU", "Guam (US)", RegionGroup.FveyAlly, false);
            Register("VI", "U.S. Virgin Islands", RegionGroup.FveyAlly, false);
            Register("MP", "Northern Mariana Islands (US)", RegionGroup.FveyAlly, false);
            Register("AS", "American Samoa (US)", RegionGroup.FveyAlly, false);
            Register("UM", "U.S. Minor Outlying Islands", RegionGroup.FveyAlly, false);
            Register("CA", "Canada (FVEY)", RegionGroup.FveyAlly, false);
            Register("GB", "United Kingdom (FVEY)", RegionGroup.FveyAlly, false);
            Register("AU", "Australia (FVEY)", RegionGroup.FveyAlly, false);
            Register("NZ", "New Zealand (FVEY)", RegionGroup.FveyAlly, false);

            // 2. China + SARs (Hard-Blocked by default, including Hong Kong & Macau)
            Register("CN", "China", RegionGroup.China, true);
            Register("HK", "Hong Kong", RegionGroup.China, true);
            Register("MO", "Macau", RegionGroup.China, true);

            // 3. Russia + Belarus (Hard-Blocked by default)
            Register("RU", "Russia", RegionGroup.Russia, true);
            Register("BY", "Belarus", RegionGroup.Russia, true);

            // 4. Iran (Hard-Blocked by default)
            Register("IR", "Iran", RegionGroup.Iran, true);

            // 5. Middle East (All non-FVEY -> Hard-Blocked by default)
            Register("SY", "Syria", RegionGroup.MiddleEast, true);
            Register("IQ", "Iraq", RegionGroup.MiddleEast, true);
            Register("YE", "Yemen", RegionGroup.MiddleEast, true);
            Register("LB", "Lebanon", RegionGroup.MiddleEast, true);
            Register("JO", "Jordan", RegionGroup.MiddleEast, true);
            Register("IL", "Israel", RegionGroup.MiddleEast, true);
            Register("PS", "Palestine", RegionGroup.MiddleEast, true);
            Register("SA", "Saudi Arabia", RegionGroup.MiddleEast, true);
            Register("AE", "United Arab Emirates", RegionGroup.MiddleEast, true);
            Register("QA", "Qatar", RegionGroup.MiddleEast, true);
            Register("BH", "Bahrain", RegionGroup.MiddleEast, true);
            Register("KW", "Kuwait", RegionGroup.MiddleEast, true);
            Register("OM", "Oman", RegionGroup.MiddleEast, true);
            Register("AF", "Afghanistan", RegionGroup.MiddleEast, true);
            Register("TR", "Turkey", RegionGroup.MiddleEast, true);
            Register("EG", "Egypt", RegionGroup.MiddleEast, true);

            // 6. Asia-Pacific (All non-FVEY / non-US-Territory -> Hard-Blocked by default)
            Register("KP", "North Korea", RegionGroup.AsiaPacific, true);
            Register("JP", "Japan", RegionGroup.AsiaPacific, true);
            Register("KR", "South Korea", RegionGroup.AsiaPacific, true);
            Register("TW", "Taiwan", RegionGroup.AsiaPacific, true);
            Register("SG", "Singapore", RegionGroup.AsiaPacific, true);
            Register("IN", "India", RegionGroup.AsiaPacific, true);
            Register("PK", "Pakistan", RegionGroup.AsiaPacific, true);
            Register("BD", "Bangladesh", RegionGroup.AsiaPacific, true);
            Register("LK", "Sri Lanka", RegionGroup.AsiaPacific, true);
            Register("NP", "Nepal", RegionGroup.AsiaPacific, true);
            Register("BT", "Bhutan", RegionGroup.AsiaPacific, true);
            Register("MV", "Maldives", RegionGroup.AsiaPacific, true);
            Register("MM", "Myanmar", RegionGroup.AsiaPacific, true);
            Register("TH", "Thailand", RegionGroup.AsiaPacific, true);
            Register("LA", "Laos", RegionGroup.AsiaPacific, true);
            Register("KH", "Cambodia", RegionGroup.AsiaPacific, true);
            Register("VN", "Vietnam", RegionGroup.AsiaPacific, true);
            Register("MY", "Malaysia", RegionGroup.AsiaPacific, true);
            Register("ID", "Indonesia", RegionGroup.AsiaPacific, true);
            Register("PH", "Philippines", RegionGroup.AsiaPacific, true);
            Register("BN", "Brunei", RegionGroup.AsiaPacific, true);
            Register("TL", "Timor-Leste", RegionGroup.AsiaPacific, true);
            Register("MN", "Mongolia", RegionGroup.AsiaPacific, true);
            Register("PG", "Papua New Guinea", RegionGroup.AsiaPacific, true);
            Register("FJ", "Fiji", RegionGroup.AsiaPacific, true);
            Register("SB", "Solomon Islands", RegionGroup.AsiaPacific, true);
            Register("VU", "Vanuatu", RegionGroup.AsiaPacific, true);
            Register("WS", "Samoa", RegionGroup.AsiaPacific, true);
            Register("TO", "Tonga", RegionGroup.AsiaPacific, true);
            Register("KI", "Kiribati", RegionGroup.AsiaPacific, true);
            Register("FM", "Micronesia", RegionGroup.AsiaPacific, true);
            Register("MH", "Marshall Islands", RegionGroup.AsiaPacific, true);
            Register("PW", "Palau", RegionGroup.AsiaPacific, true);
            Register("NR", "Nauru", RegionGroup.AsiaPacific, true);
            Register("TV", "Tuvalu", RegionGroup.AsiaPacific, true);
            Register("KZ", "Kazakhstan", RegionGroup.AsiaPacific, true);
            Register("UZ", "Uzbekistan", RegionGroup.AsiaPacific, true);
            Register("TM", "Turkmenistan", RegionGroup.AsiaPacific, true);
            Register("TJ", "Tajikistan", RegionGroup.AsiaPacific, true);
            Register("KG", "Kyrgyzstan", RegionGroup.AsiaPacific, true);

            // Common Rest-of-World display names for clean UI telemetry & operator selection
            Register("DE", "Germany", RegionGroup.RestOfWorld, false);
            Register("FR", "France", RegionGroup.RestOfWorld, false);
            Register("NL", "Netherlands", RegionGroup.RestOfWorld, false);
            Register("IE", "Ireland", RegionGroup.RestOfWorld, false);
            Register("CH", "Switzerland", RegionGroup.RestOfWorld, false);
            Register("SE", "Sweden", RegionGroup.RestOfWorld, false);
            Register("NO", "Norway", RegionGroup.RestOfWorld, false);
            Register("FI", "Finland", RegionGroup.RestOfWorld, false);
            Register("DK", "Denmark", RegionGroup.RestOfWorld, false);
            Register("PL", "Poland", RegionGroup.RestOfWorld, false);
            Register("IT", "Italy", RegionGroup.RestOfWorld, false);
            Register("ES", "Spain", RegionGroup.RestOfWorld, false);
            Register("PT", "Portugal", RegionGroup.RestOfWorld, false);
            Register("BE", "Belgium", RegionGroup.RestOfWorld, false);
            Register("AT", "Austria", RegionGroup.RestOfWorld, false);
            Register("CZ", "Czechia", RegionGroup.RestOfWorld, false);
            Register("RO", "Romania", RegionGroup.RestOfWorld, false);
            Register("HU", "Hungary", RegionGroup.RestOfWorld, false);
            Register("BG", "Bulgaria", RegionGroup.RestOfWorld, false);
            Register("GR", "Greece", RegionGroup.RestOfWorld, false);
            Register("UA", "Ukraine", RegionGroup.RestOfWorld, false);
            Register("RS", "Serbia", RegionGroup.RestOfWorld, false);
            Register("IS", "Iceland", RegionGroup.RestOfWorld, false);
            Register("LU", "Luxembourg", RegionGroup.RestOfWorld, false);
            Register("BR", "Brazil", RegionGroup.RestOfWorld, false);
            Register("MX", "Mexico", RegionGroup.RestOfWorld, false);
            Register("AR", "Argentina", RegionGroup.RestOfWorld, false);
            Register("CL", "Chile", RegionGroup.RestOfWorld, false);
            Register("CO", "Colombia", RegionGroup.RestOfWorld, false);
            Register("PE", "Peru", RegionGroup.RestOfWorld, false);
            Register("VE", "Venezuela", RegionGroup.RestOfWorld, false);
            Register("CU", "Cuba", RegionGroup.RestOfWorld, false);
            Register("NI", "Nicaragua", RegionGroup.RestOfWorld, false);
            Register("PA", "Panama", RegionGroup.RestOfWorld, false);
            Register("CR", "Costa Rica", RegionGroup.RestOfWorld, false);
            Register("ZA", "South Africa", RegionGroup.RestOfWorld, false);
            Register("NG", "Nigeria", RegionGroup.RestOfWorld, false);
            Register("KE", "Kenya", RegionGroup.RestOfWorld, false);
            Register("MA", "Morocco", RegionGroup.RestOfWorld, false);
            Register("DZ", "Algeria", RegionGroup.RestOfWorld, false);
            Register("TN", "Tunisia", RegionGroup.RestOfWorld, false);
            Register("ET", "Ethiopia", RegionGroup.RestOfWorld, false);
            Register("GH", "Ghana", RegionGroup.RestOfWorld, false);
            Register("SD", "Sudan", RegionGroup.RestOfWorld, false);
            Register("LY", "Libya", RegionGroup.RestOfWorld, false);
            Register("SO", "Somalia", RegionGroup.RestOfWorld, false);
            Register("LAN", "Local Network", RegionGroup.LocalLan, false);
        }

        private static void Register(string code, string name, RegionGroup group, bool defaultBlocked)
        {
            CountryMeta m = new CountryMeta(code, name, group, defaultBlocked);
            Map[code] = m;
            AllOrdered.Add(m);
        }

        public static IList<CountryMeta> GetCatalog()
        {
            return AllOrdered.AsReadOnly();
        }

        public static bool IsBuiltInCode(string code)
        {
            return !string.IsNullOrEmpty(code) && Map.ContainsKey(code.Trim());
        }

        public static CountryMeta Lookup(string code)
        {
            if (string.IsNullOrEmpty(code))
            {
                return new CountryMeta("--", "Unknown", RegionGroup.RestOfWorld, false);
            }
            CountryMeta meta;
            if (Map.TryGetValue(code, out meta))
            {
                return meta;
            }
            return new CountryMeta(code.ToUpperInvariant(), code.ToUpperInvariant(), RegionGroup.RestOfWorld, false);
        }

        public static string GroupShortLabel(RegionGroup g)
        {
            switch (g)
            {
                case RegionGroup.China: return "CN/HK/MO";
                case RegionGroup.Russia: return "RU/BY";
                case RegionGroup.Iran: return "IR";
                case RegionGroup.MiddleEast: return "ME";
                case RegionGroup.AsiaPacific: return "APAC";
                case RegionGroup.FveyAlly: return "FVEY";
                case RegionGroup.LocalLan: return "LAN";
                default: return "ROW";
            }
        }

        public static string MatchBlockedTld(string domain)
        {
            if (string.IsNullOrWhiteSpace(domain)) return null;
            string clean = domain.Trim().TrimEnd('.').ToLowerInvariant();
            foreach (string tld in DefaultBlockedTlds)
            {
                if (clean.EndsWith(tld, StringComparison.Ordinal))
                {
                    return tld;
                }
            }
            return null;
        }

        public static string FormatServiceName(string protocol, int port)
        {
            string p = string.IsNullOrEmpty(protocol) ? "TCP" : protocol.ToUpperInvariant();
            switch (port)
            {
                case 443: return "HTTPS (443)";
                case 8443: return "HTTPS-ALT (8443)";
                case 80: return "HTTP (80)";
                case 8080: return "HTTP-ALT (8080)";
                case 53: return "DNS (53)";
                case 853: return "DoT (853)";
                case 22: return "SSH (22)";
                case 21: return "FTP (21)";
                case 25: return "SMTP (25)";
                case 465: return "SMTPS (465)";
                case 587: return "SMTP-SUB (587)";
                case 993: return "IMAPS (993)";
                case 110: return "POP3 (110)";
                case 995: return "POP3S (995)";
                case 445: return "SMB (445)";
                case 139: return "NETBIOS (139)";
                case 3389: return "RDP (3389)";
                case 5985:
                case 5986: return "WINRM (" + port + ")";
                case 1433: return "MSSQL (1433)";
                case 5432: return "POSTGRES (5432)";
                case 3306: return "MYSQL (3306)";
                case 6379: return "REDIS (6379)";
                case 123: return "NTP (123)";
                case 5228: return "GCM/PUSH (5228)";
                default:
                    return port > 0 ? (p + "/" + port) : p;
            }
        }
    }

    /// <summary>
    /// Parses and evaluates single IPs, CIDR prefixes (IPv4 & IPv6), IPv4 start-end ranges, and domains.
    /// </summary>
    public static class NetworkRuleMatcher
    {
        public static bool ClassifyQuickBlockInput(string rawInput, out string kind, out string normalizedValue, out string errorMessage)
        {
            kind = null;
            normalizedValue = null;
            errorMessage = null;

            string s = (rawInput ?? "").Trim();
            if (string.IsNullOrEmpty(s))
            {
                errorMessage = "Enter an IP address, CIDR (e.g. 203.0.113.0/24), IP range (e.g. 203.0.113.1-203.0.113.50), or domain.";
                return false;
            }

            // Strip optional http:// or https:// and path if operator pasted a URL
            if (s.StartsWith("http://", StringComparison.OrdinalIgnoreCase) || s.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            {
                Uri uri;
                if (Uri.TryCreate(s, UriKind.Absolute, out uri) && !string.IsNullOrEmpty(uri.Host))
                {
                    s = uri.Host;
                }
            }

            // 1. CIDR notation: IPv4 or IPv6 (e.g. 203.0.113.0/24 or 2001:db8:abcd::/48)
            if (s.Contains("/"))
            {
                uint low4, high4;
                byte[] low6, high6;
                string canonicalCidr;
                int cidrPrefix;
                if (TryParseIpv4CidrWithPrefix(s, out low4, out high4, out cidrPrefix, out canonicalCidr))
                {
                    if (low4 == 0 && high4 == 0xFFFFFFFFu)
                    {
                        errorMessage = "Refusing 0.0.0.0/0 wildcard block.";
                        return false;
                    }
                    if (low4 <= 0x7FFFFFFFu && high4 >= 0x7F000000u)
                    {
                        errorMessage = "Refusing CIDR overlapping 127.0.0.0/8 loopback.";
                        return false;
                    }
                    if (cidrPrefix < 16)
                    {
                        errorMessage = string.Format("Anti-lockout guard: IPv4 block CIDR /{0} is broader than minimum allowed /16.", cidrPrefix);
                        return false;
                    }
                    kind = "Cidr";
                    normalizedValue = canonicalCidr;
                    return true;
                }
                if (TryParseIpv6CidrWithPrefix(s, out low6, out high6, out cidrPrefix, out canonicalCidr))
                {
                    if (cidrPrefix < 48)
                    {
                        errorMessage = string.Format("Anti-lockout guard: IPv6 block CIDR /{0} is broader than minimum allowed /48.", cidrPrefix);
                        return false;
                    }
                    kind = "Cidr";
                    normalizedValue = canonicalCidr;
                    return true;
                }
                errorMessage = "Invalid CIDR notation (blocks require >= /16 IPv4 or >= /48 IPv6): " + s;
                return false;
            }

            // 2. Explicit IPv4 Range: startIp-endIp (e.g. 198.51.100.1-198.51.100.255)
            if (s.Contains("-"))
            {
                uint rLow, rHigh;
                string canonicalRange;
                if (TryParseIpv4Range(s, out rLow, out rHigh, out canonicalRange))
                {
                    if (rLow <= 0x7FFFFFFFu && rHigh >= 0x7F000000u)
                    {
                        errorMessage = "Refusing IP range overlapping 127.0.0.0/8 loopback.";
                        return false;
                    }
                    if (((ulong)rHigh - (ulong)rLow) > 65535UL)
                    {
                        errorMessage = "Anti-lockout guard: IPv4 block range exceeds 65,536 addresses (/16 maximum span).";
                        return false;
                    }
                    kind = "IpRange";
                    normalizedValue = canonicalRange;
                    return true;
                }
            }

            // 3. Single IPv4 / IPv6 address (strip :port if IPv4:port, and unwrap ::ffff:a.b.c.d)
            string ipCandidate = s;
            if (ipCandidate.Contains(":") && ipCandidate.IndexOf(':') == ipCandidate.LastIndexOf(':'))
            {
                int colon = ipCandidate.IndexOf(':');
                IPAddress testV4;
                if (IPAddress.TryParse(ipCandidate.Substring(0, colon), out testV4) && testV4.AddressFamily == AddressFamily.InterNetwork)
                {
                    ipCandidate = testV4.ToString();
                }
            }

            IPAddress singleIp;
            if (IPAddress.TryParse(ipCandidate.Trim('[', ']'), out singleIp))
            {
                singleIp = GeoIpDatabase.UnwrapIpv4Mapped(singleIp);
                if (IPAddress.IsLoopback(singleIp) || singleIp.Equals(IPAddress.Any) || singleIp.Equals(IPAddress.IPv6Any))
                {
                    errorMessage = "Refusing to block loopback or unspecified address (" + singleIp + ").";
                    return false;
                }
                kind = "Ip";
                normalizedValue = singleIp.ToString();
                return true;
            }

            // 4. Domain or TLD (e.g. ad-sync.example.ru, *.ad-sync.example.ru, .ru)
            string dom = s.Trim().TrimEnd('.').ToLowerInvariant();
            if (dom.StartsWith("*."))
            {
                dom = dom.Substring(2);
            }
            if (dom.StartsWith("."))
            {
                if (dom.Length < 2 || dom.Contains(" ") || dom.Contains("/"))
                {
                    errorMessage = "Invalid TLD or domain: " + s;
                    return false;
                }
                kind = "Domain";
                normalizedValue = dom;
                return true;
            }

            if (dom.Contains(".") && !dom.Contains(" ") && !dom.Contains("/") && !dom.Contains("\\"))
            {
                if (string.Equals(dom, "localhost", StringComparison.OrdinalIgnoreCase))
                {
                    errorMessage = "Refusing to block localhost.";
                    return false;
                }
                kind = "Domain";
                normalizedValue = dom;
                return true;
            }

            errorMessage = "Unrecognized IP, CIDR, IP range, or domain: " + s;
            return false;
        }

        public static bool TryParseIpv4Span(string kind, string value, out uint low, out uint high)
        {
            low = 0;
            high = 0;
            if (string.IsNullOrWhiteSpace(value)) return false;
            string v = value.Trim();

            if (string.Equals(kind, "Ip", StringComparison.OrdinalIgnoreCase) || string.IsNullOrEmpty(kind))
            {
                IPAddress ip;
                if (IPAddress.TryParse(v, out ip) && ip.AddressFamily == AddressFamily.InterNetwork)
                {
                    low = GeoIpDatabase.Ipv4ToUint(ip);
                    high = low;
                    return true;
                }
            }
            if (string.Equals(kind, "Cidr", StringComparison.OrdinalIgnoreCase) || v.Contains("/"))
            {
                string canon;
                if (TryParseIpv4Cidr(v, out low, out high, out canon)) return true;
            }
            if (string.Equals(kind, "IpRange", StringComparison.OrdinalIgnoreCase) || v.Contains("-"))
            {
                string canon;
                if (TryParseIpv4Range(v, out low, out high, out canon)) return true;
            }
            return false;
        }

        public static bool TryParseIpv6Span(string kind, string value, out byte[] low16, out byte[] high16)
        {
            low16 = null;
            high16 = null;
            if (string.IsNullOrWhiteSpace(value)) return false;
            string v = value.Trim();

            if (string.Equals(kind, "Ip", StringComparison.OrdinalIgnoreCase) || string.IsNullOrEmpty(kind))
            {
                IPAddress ip;
                if (IPAddress.TryParse(v, out ip) && ip.AddressFamily == AddressFamily.InterNetworkV6)
                {
                    low16 = ip.GetAddressBytes();
                    high16 = ip.GetAddressBytes();
                    return true;
                }
            }
            if (string.Equals(kind, "Cidr", StringComparison.OrdinalIgnoreCase) || v.Contains("/"))
            {
                string canon;
                if (TryParseIpv6Cidr(v, out low16, out high16, out canon)) return true;
            }
            return false;
        }

        public static bool IsSafeOperatorBlockSpanV4(uint low, uint high)
        {
            if (high < low) return false;
            if (low == 0 && high == 0xFFFFFFFFu) return false;
            if (low <= 0x7FFFFFFFu && high >= 0x7F000000u) return false;
            if (((ulong)high - (ulong)low) > 65535UL) return false;
            return true;
        }

        public static bool IsSafeOperatorBlockSpanV6(byte[] low16, byte[] high16)
        {
            if (low16 == null || high16 == null || low16.Length != 16 || high16.Length != 16) return false;
            if (CompareBytes16(high16, low16) < 0) return false;
            // Require at least the upper 48 bits (first 6 bytes) to match so operator blocks cannot span > /48
            for (int i = 0; i < 6; i++)
            {
                if (low16[i] != high16[i]) return false;
            }
            IPAddress lowIp = new IPAddress(low16);
            IPAddress highIp = new IPAddress(high16);
            if (IPAddress.IsLoopback(lowIp) || IPAddress.IsLoopback(highIp)) return false;
            return true;
        }

        public static bool CheckAntiLockoutConflict(
            string kind,
            string ruleValue,
            IEnumerable<string> protectedHostOrGatewayIps,
            IEnumerable<string> activeManagementPeerIps,
            out string conflictMessage)
        {
            conflictMessage = null;
            if (string.IsNullOrWhiteSpace(ruleValue) || string.Equals(kind, "Domain", StringComparison.OrdinalIgnoreCase) || string.Equals(kind, "Process", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            if (protectedHostOrGatewayIps != null)
            {
                foreach (string hostIp in protectedHostOrGatewayIps)
                {
                    if (!string.IsNullOrWhiteSpace(hostIp) && MatchesIpRule(kind, ruleValue, hostIp))
                    {
                        conflictMessage = string.Format("Anti-lockout guard: refusing to block local NIC or Default Gateway address ({0}) matched by {1}.", hostIp.Trim(), ruleValue);
                        return true;
                    }
                }
            }

            if (activeManagementPeerIps != null)
            {
                foreach (string mgmtIp in activeManagementPeerIps)
                {
                    if (!string.IsNullOrWhiteSpace(mgmtIp) && MatchesIpRule(kind, ruleValue, mgmtIp))
                    {
                        conflictMessage = string.Format("Anti-lockout guard: refusing to sever active inbound RDP (3389) / SSH (22) management session from {0} matched by {1}.", mgmtIp.Trim(), ruleValue);
                        return true;
                    }
                }
            }

            return false;
        }

        public static bool MatchesIpRule(string kind, string ruleValue, string targetIpStr)
        {
            if (string.IsNullOrEmpty(ruleValue) || string.IsNullOrEmpty(targetIpStr)) return false;
            IPAddress targetIp;
            if (!IPAddress.TryParse(targetIpStr.Trim().Trim('[', ']'), out targetIp)) return false;
            targetIp = GeoIpDatabase.UnwrapIpv4Mapped(targetIp);

            if (targetIp.AddressFamily == AddressFamily.InterNetwork)
            {
                uint t = GeoIpDatabase.Ipv4ToUint(targetIp);
                uint lo, hi;
                if (TryParseIpv4Span(kind, ruleValue, out lo, out hi))
                {
                    return t >= lo && t <= hi;
                }
            }
            else if (targetIp.AddressFamily == AddressFamily.InterNetworkV6)
            {
                byte[] lo16, hi16;
                if (TryParseIpv6Span(kind, ruleValue, out lo16, out hi16))
                {
                    byte[] tb = targetIp.GetAddressBytes();
                    return CompareBytes16(tb, lo16) >= 0 && CompareBytes16(tb, hi16) <= 0;
                }
            }
            return false;
        }

        public static bool MatchesDomainRule(string ruleValue, string targetDomain)
        {
            if (string.IsNullOrWhiteSpace(ruleValue) || string.IsNullOrWhiteSpace(targetDomain)) return false;
            string d = targetDomain.Trim().TrimEnd('.').ToLowerInvariant();
            string rv = ruleValue.Trim().TrimEnd('.').ToLowerInvariant();
            if (rv.StartsWith("*.")) rv = rv.Substring(2);
            if (rv.StartsWith("."))
            {
                return d.EndsWith(rv, StringComparison.Ordinal) || string.Equals("." + d, rv, StringComparison.Ordinal);
            }
            return string.Equals(d, rv, StringComparison.Ordinal) || d.EndsWith("." + rv, StringComparison.Ordinal);
        }

        private static bool TryParseIpv4Cidr(string s, out uint low, out uint high, out string canonical)
        {
            int dummyPrefix;
            return TryParseIpv4CidrWithPrefix(s, out low, out high, out dummyPrefix, out canonical);
        }

        private static bool TryParseIpv4CidrWithPrefix(string s, out uint low, out uint high, out int prefix, out string canonical)
        {
            low = 0;
            high = 0;
            prefix = -1;
            canonical = null;
            int slash = s.IndexOf('/');
            if (slash <= 0 || slash >= s.Length - 1) return false;

            IPAddress ip;
            if (!IPAddress.TryParse(s.Substring(0, slash).Trim(), out ip) || ip.AddressFamily != AddressFamily.InterNetwork)
                return false;
            if (!int.TryParse(s.Substring(slash + 1).Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out prefix) || prefix < 0 || prefix > 32)
                return false;

            uint addr = GeoIpDatabase.Ipv4ToUint(ip);
            uint mask = prefix == 0 ? 0u : (0xFFFFFFFFu << (32 - prefix));
            low = addr & mask;
            high = low | ~mask;

            byte[] netBytes = new byte[]
            {
                (byte)(low >> 24),
                (byte)(low >> 16),
                (byte)(low >> 8),
                (byte)low
            };
            canonical = new IPAddress(netBytes) + "/" + prefix;
            return true;
        }

        private static bool TryParseIpv6Cidr(string s, out byte[] low16, out byte[] high16, out string canonical)
        {
            int dummyPrefix;
            return TryParseIpv6CidrWithPrefix(s, out low16, out high16, out dummyPrefix, out canonical);
        }

        private static bool TryParseIpv6CidrWithPrefix(string s, out byte[] low16, out byte[] high16, out int prefix, out string canonical)
        {
            low16 = null;
            high16 = null;
            prefix = -1;
            canonical = null;
            int slash = s.IndexOf('/');
            if (slash <= 0 || slash >= s.Length - 1) return false;

            IPAddress ip;
            if (!IPAddress.TryParse(s.Substring(0, slash).Trim().Trim('[', ']'), out ip) || ip.AddressFamily != AddressFamily.InterNetworkV6)
                return false;
            if (!int.TryParse(s.Substring(slash + 1).Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out prefix) || prefix < 0 || prefix > 128)
                return false;
            if (prefix == 0) return false;

            byte[] raw = ip.GetAddressBytes();
            low16 = new byte[16];
            high16 = new byte[16];
            for (int i = 0; i < 16; i++)
            {
                int remBits = prefix - (i * 8);
                byte mask = remBits >= 8 ? (byte)0xFF : (remBits <= 0 ? (byte)0x00 : (byte)(0xFF << (8 - remBits)));
                low16[i] = (byte)(raw[i] & mask);
                high16[i] = (byte)(low16[i] | ~mask);
            }
            IPAddress netIp = new IPAddress(low16);
            if (IPAddress.IsLoopback(netIp)) return false;
            canonical = netIp + "/" + prefix;
            return true;
        }

        private static bool TryParseIpv4Range(string s, out uint low, out uint high, out string canonical)
        {
            low = 0;
            high = 0;
            canonical = null;
            int dash = s.IndexOf('-');
            if (dash <= 0 || dash >= s.Length - 1) return false;
            if (s.IndexOf('-', dash + 1) >= 0) return false;

            IPAddress ipStart, ipEnd;
            if (!IPAddress.TryParse(s.Substring(0, dash).Trim(), out ipStart) || ipStart.AddressFamily != AddressFamily.InterNetwork)
                return false;
            if (!IPAddress.TryParse(s.Substring(dash + 1).Trim(), out ipEnd) || ipEnd.AddressFamily != AddressFamily.InterNetwork)
                return false;

            uint a = GeoIpDatabase.Ipv4ToUint(ipStart);
            uint b = GeoIpDatabase.Ipv4ToUint(ipEnd);
            if (a <= b)
            {
                low = a;
                high = b;
                canonical = ipStart + "-" + ipEnd;
            }
            else
            {
                low = b;
                high = a;
                canonical = ipEnd + "-" + ipStart;
            }
            return true;
        }

        private static int CompareBytes16(byte[] a, byte[] b)
        {
            for (int i = 0; i < 16; i++)
            {
                if (a[i] != b[i]) return a[i].CompareTo(b[i]);
            }
            return 0;
        }
    }

    public sealed class AllowlistEntry
    {
        public string Id { get; set; }
        public string Kind { get; set; } // "Process", "Ip", "Cidr", "IpRange", "Domain"
        public string Value { get; set; }
        public string Note { get; set; }
        public string ExpiresUtcIso { get; set; }

        public bool IsExpired(DateTime utcNow)
        {
            if (string.IsNullOrEmpty(ExpiresUtcIso)) return false;
            DateTime exp;
            if (DateTime.TryParse(ExpiresUtcIso, null, DateTimeStyles.RoundtripKind, out exp))
            {
                return exp.ToUniversalTime() <= utcNow;
            }
            return false;
        }
    }

    /// <summary>
    /// Operator-added custom country/territory or domain/TLD block policy on the Region & FVEY Policy page.
    /// Default built-in regions cannot be deleted (only unchecked); custom entries can be unchecked OR removed.
    /// </summary>
    public sealed class CustomRegionPolicy
    {
        public string Id { get; set; }
        public string Kind { get; set; }   // "Country" (ISO-3166 2-letter) or "Tld" (e.g. ".top", ".xyz", "bad.org")
        public string Code { get; set; }   // e.g. "DE", "BR", ".xyz"
        public string Name { get; set; }   // e.g. "Block Germany (DE)" or "Block .xyz Domains"
        public bool Enabled { get; set; }
    }

    /// <summary>
    /// UI-only noise suppression rule. Mutes repetitive background telemetry from Live/Blocked views
    /// and unread alert counters while keeping 100% of kernel WFP enforcement and disk audit logging active.
    /// </summary>
    public sealed class IgnoreRuleEntry
    {
        public string Id { get; set; }
        public string Scope { get; set; }        // "Process+Target", "Domain", "IP:Port"
        public string ProcessName { get; set; }  // e.g. "msedge.exe" or "*" for Domain / IP:Port scopes
        public string TargetValue { get; set; }  // Domain, IP:Port, or IP
        public string CreatedLocal { get; set; }
        public string Note { get; set; }
        public int SuppressedCount { get; set; }
    }

    public sealed class LanPeerRecord
    {
        public string PeerIp { get; set; }
        public string MacAddress { get; set; }
        public string ScopeBadge { get; set; }     // "LAN", "CONTAINER / VM", "VPN"
        public string InterfaceName { get; set; }
        public string FirewallProfile { get; set; }
        public string NeighborState { get; set; }  // "ACTIVE SESSION", "REACHABLE", "PERMANENT", "RECENT"
        public string ActiveServices { get; set; } // e.g. "RDP (TCP/3389, UDP/3389)" or "ARP / NDP Neighbor"
        public string Direction { get; set; }
        public string ProcessSummary { get; set; }
    }

    public sealed class SecurityPolicyConfig
    {
        public bool EnforcementEnabled { get; set; }
        public string MonitorOnlyUntilUtcIso { get; set; }
        public string LastAckUtcIso { get; set; }
        public bool BlockChina { get; set; }
        public bool BlockRussia { get; set; }
        public bool BlockIran { get; set; }
        public bool BlockMiddleEast { get; set; }
        public bool BlockAsiaPacific { get; set; }
        public bool BlockDisallowedDomains { get; set; }
        public Dictionary<string, bool> CountryOverrides { get; set; }
        public List<CustomRegionPolicy> CustomRegions { get; set; }
        public List<AllowlistEntry> Allowlist { get; set; }
        public List<AllowlistEntry> Blocklist { get; set; }
        public List<IgnoreRuleEntry> IgnoredRules { get; set; }

        public SecurityPolicyConfig()
        {
            EnforcementEnabled = true;
            MonitorOnlyUntilUtcIso = null;
            LastAckUtcIso = null;
            BlockChina = true;
            BlockRussia = true;
            BlockIran = true;
            BlockMiddleEast = true;
            BlockAsiaPacific = true;
            BlockDisallowedDomains = true;
            CountryOverrides = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
            CustomRegions = new List<CustomRegionPolicy>();
            Allowlist = new List<AllowlistEntry>();
            Blocklist = new List<AllowlistEntry>();
            IgnoredRules = new List<IgnoreRuleEntry>();
        }

        public bool IsMonitorOnlyActive(DateTime utcNow)
        {
            if (!EnforcementEnabled) return true;
            if (string.IsNullOrEmpty(MonitorOnlyUntilUtcIso)) return false;
            DateTime until;
            if (DateTime.TryParse(MonitorOnlyUntilUtcIso, null, DateTimeStyles.RoundtripKind, out until))
            {
                return until.ToUniversalTime() > utcNow;
            }
            return false;
        }

        public TimeSpan GetMonitorRemaining(DateTime utcNow)
        {
            if (string.IsNullOrEmpty(MonitorOnlyUntilUtcIso)) return TimeSpan.Zero;
            DateTime until;
            if (DateTime.TryParse(MonitorOnlyUntilUtcIso, null, DateTimeStyles.RoundtripKind, out until))
            {
                TimeSpan rem = until.ToUniversalTime() - utcNow;
                return rem > TimeSpan.Zero ? rem : TimeSpan.Zero;
            }
            return TimeSpan.Zero;
        }

        public bool IsCountryBlocked(string countryCode)
        {
            if (string.IsNullOrEmpty(countryCode)) return false;
            if (string.Equals(countryCode, "LAN", StringComparison.OrdinalIgnoreCase)) return false;

            if (CustomRegions != null)
            {
                for (int i = 0; i < CustomRegions.Count; i++)
                {
                    CustomRegionPolicy cr = CustomRegions[i];
                    if (cr != null &&
                        string.Equals(cr.Kind, "Country", StringComparison.OrdinalIgnoreCase) &&
                        string.Equals(cr.Code, countryCode, StringComparison.OrdinalIgnoreCase))
                    {
                        return cr.Enabled;
                    }
                }
            }

            bool explicitVal;
            if (CountryOverrides != null && CountryOverrides.TryGetValue(countryCode, out explicitVal))
            {
                return explicitVal;
            }

            CountryMeta meta = CountryCatalog.Lookup(countryCode);
            switch (meta.Group)
            {
                case RegionGroup.FveyAlly:
                case RegionGroup.LocalLan:
                    return false;
                case RegionGroup.China:
                    return BlockChina;
                case RegionGroup.Russia:
                    return BlockRussia;
                case RegionGroup.Iran:
                    return BlockIran;
                case RegionGroup.MiddleEast:
                    return BlockMiddleEast;
                case RegionGroup.AsiaPacific:
                    return BlockAsiaPacific;
                default:
                    return meta.DefaultBlocked;
            }
        }

        public string MatchEffectiveBlockedTld(string domain)
        {
            if (string.IsNullOrWhiteSpace(domain)) return null;
            if (BlockDisallowedDomains)
            {
                string builtin = CountryCatalog.MatchBlockedTld(domain);
                if (builtin != null) return builtin;
            }
            if (CustomRegions != null)
            {
                for (int i = 0; i < CustomRegions.Count; i++)
                {
                    CustomRegionPolicy cr = CustomRegions[i];
                    if (cr != null && cr.Enabled &&
                        string.Equals(cr.Kind, "Tld", StringComparison.OrdinalIgnoreCase) &&
                        NetworkRuleMatcher.MatchesDomainRule(cr.Code, domain))
                    {
                        return cr.Code;
                    }
                }
            }
            return null;
        }

        public bool PruneExpiredRules(DateTime utcNow)
        {
            int removed = 0;
            if (Allowlist != null)
            {
                removed += Allowlist.RemoveAll(delegate(AllowlistEntry e) { return e != null && e.IsExpired(utcNow); });
            }
            if (Blocklist != null)
            {
                removed += Blocklist.RemoveAll(delegate(AllowlistEntry e) { return e != null && e.IsExpired(utcNow); });
            }
            return removed > 0;
        }

        public bool IsExplicitlyBlocked(string processPath, string processName, string remoteIp, string domain, DateTime utcNow)
        {
            return MatchesRuleList(Blocklist, processPath, processName, remoteIp, domain, utcNow);
        }

        public bool IsAllowlisted(string processPath, string processName, string remoteIp, string domain, DateTime utcNow)
        {
            return MatchesRuleList(Allowlist, processPath, processName, remoteIp, domain, utcNow);
        }

        private static bool MatchesRuleList(List<AllowlistEntry> list, string processPath, string processName, string remoteIp, string domain, DateTime utcNow)
        {
            if (list == null || list.Count == 0) return false;
            for (int i = 0; i < list.Count; i++)
            {
                AllowlistEntry e = list[i];
                if (e == null || string.IsNullOrWhiteSpace(e.Value) || e.IsExpired(utcNow)) continue;
                string v = e.Value.Trim();
                if (string.Equals(e.Kind, "Process", StringComparison.OrdinalIgnoreCase))
                {
                    if (!string.IsNullOrEmpty(processPath) && string.Equals(processPath, v, StringComparison.OrdinalIgnoreCase))
                        return true;
                    if (!string.IsNullOrEmpty(processName) && string.Equals(processName, v, StringComparison.OrdinalIgnoreCase))
                        return true;
                }
                else if (string.Equals(e.Kind, "Ip", StringComparison.OrdinalIgnoreCase) ||
                         string.Equals(e.Kind, "Cidr", StringComparison.OrdinalIgnoreCase) ||
                         string.Equals(e.Kind, "IpRange", StringComparison.OrdinalIgnoreCase))
                {
                    if (!string.IsNullOrEmpty(remoteIp) && NetworkRuleMatcher.MatchesIpRule(e.Kind, v, remoteIp))
                        return true;
                }
                else if (string.Equals(e.Kind, "Domain", StringComparison.OrdinalIgnoreCase))
                {
                    if (!string.IsNullOrEmpty(domain) && NetworkRuleMatcher.MatchesDomainRule(v, domain))
                        return true;
                }
            }
            return false;
        }

        public static bool IsCleanTrackableDomain(string domain)
        {
            if (string.IsNullOrWhiteSpace(domain)) return false;
            string d = domain.Trim();
            if (d == "—" || string.Equals(d, "local-lan.internal", StringComparison.OrdinalIgnoreCase) || d.Contains("["))
                return false;
            IPAddress ipTest;
            if (IPAddress.TryParse(d, out ipTest)) return false;
            return d.Contains(".");
        }

        public static IgnoreRuleEntry BuildIgnoreRuleForRow(int pid, string processDisplay, string remoteIp, int remotePort, string domain, string requestedScope)
        {
            string cleanProc = (processDisplay ?? "").Trim();
            bool isKernelOrSystem = pid <= 4 ||
                                    string.IsNullOrEmpty(cleanProc) ||
                                    cleanProc == "—" ||
                                    string.Equals(cleanProc, "System", StringComparison.OrdinalIgnoreCase) ||
                                    string.Equals(cleanProc, "Idle", StringComparison.OrdinalIgnoreCase) ||
                                    cleanProc.StartsWith("System (", StringComparison.OrdinalIgnoreCase);

            bool hasDom = IsCleanTrackableDomain(domain);
            string cleanDom = hasDom ? domain.Trim().TrimEnd('.').ToLowerInvariant() : "";
            string cleanIp = (remoteIp ?? "").Trim();
            string ipPort = (!string.IsNullOrEmpty(cleanIp) && remotePort > 0) ? (cleanIp + ":" + remotePort) : cleanIp;

            string scope = (requestedScope ?? "").Trim();
            if (string.IsNullOrEmpty(scope))
            {
                if (isKernelOrSystem)
                {
                    scope = hasDom ? "Domain" : "IP:Port";
                }
                else
                {
                    scope = "Process+Target";
                }
            }
            else if (string.Equals(scope, "Process+Target", StringComparison.OrdinalIgnoreCase) && isKernelOrSystem)
            {
                // Kernel PID 0 / System idle socket teardown fallback to Domain (or IP:Port if no domain)
                scope = hasDom ? "Domain" : "IP:Port";
            }

            string targetVal;
            string procVal;
            string note;
            if (string.Equals(scope, "Domain", StringComparison.OrdinalIgnoreCase) && hasDom)
            {
                scope = "Domain";
                procVal = "*";
                targetVal = cleanDom;
                note = isKernelOrSystem ? "Kernel/System socket fallback -> Domain mute" : "Muted domain UI noise (WFP + audit log active)";
            }
            else if (string.Equals(scope, "IP:Port", StringComparison.OrdinalIgnoreCase) || isKernelOrSystem)
            {
                scope = "IP:Port";
                procVal = "*";
                targetVal = !string.IsNullOrEmpty(ipPort) ? ipPort : cleanDom;
                note = "Muted endpoint UI noise (WFP + audit log active)";
            }
            else
            {
                scope = "Process+Target";
                procVal = cleanProc;
                targetVal = hasDom ? cleanDom : ipPort;
                note = "Muted process+target UI noise (WFP + audit log active)";
            }

            if (string.IsNullOrEmpty(targetVal)) return null;

            return new IgnoreRuleEntry
            {
                Id = Guid.NewGuid().ToString("N").Substring(0, 8),
                Scope = scope,
                ProcessName = procVal,
                TargetValue = targetVal,
                CreatedLocal = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"),
                Note = note
            };
        }

        public bool IsIgnored(int pid, string processDisplay, string remoteIp, int remotePort, string domain)
        {
            IgnoreRuleEntry dummy;
            return MatchesIgnoredRule(pid, processDisplay, remoteIp, remotePort, domain, out dummy);
        }

        public bool MatchesIgnoredRule(int pid, string processDisplay, string remoteIp, int remotePort, string domain, out IgnoreRuleEntry matched)
        {
            matched = null;
            if (IgnoredRules == null || IgnoredRules.Count == 0) return false;

            string cleanProc = (processDisplay ?? "").Trim();
            string cleanIp = (remoteIp ?? "").Trim();
            string ipPort = (!string.IsNullOrEmpty(cleanIp) && remotePort > 0) ? (cleanIp + ":" + remotePort) : cleanIp;
            string cleanDom = IsCleanTrackableDomain(domain) ? domain.Trim().TrimEnd('.').ToLowerInvariant() : "";

            for (int i = 0; i < IgnoredRules.Count; i++)
            {
                IgnoreRuleEntry r = IgnoredRules[i];
                if (r == null || string.IsNullOrWhiteSpace(r.TargetValue)) continue;
                string tv = r.TargetValue.Trim();

                if (string.Equals(r.Scope, "Domain", StringComparison.OrdinalIgnoreCase))
                {
                    if (!string.IsNullOrEmpty(cleanDom) && NetworkRuleMatcher.MatchesDomainRule(tv, cleanDom))
                    {
                        matched = r;
                        return true;
                    }
                }
                else if (string.Equals(r.Scope, "IP:Port", StringComparison.OrdinalIgnoreCase))
                {
                    if (string.Equals(tv, ipPort, StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(tv, cleanIp, StringComparison.OrdinalIgnoreCase))
                    {
                        matched = r;
                        return true;
                    }
                }
                else
                {
                    // Process+Target
                    bool procMatch = string.IsNullOrEmpty(r.ProcessName) ||
                                     r.ProcessName == "*" ||
                                     string.Equals(cleanProc, r.ProcessName.Trim(), StringComparison.OrdinalIgnoreCase);
                    if (!procMatch) continue;

                    bool targetMatch = (!string.IsNullOrEmpty(cleanDom) && NetworkRuleMatcher.MatchesDomainRule(tv, cleanDom)) ||
                                       string.Equals(tv, ipPort, StringComparison.OrdinalIgnoreCase) ||
                                       string.Equals(tv, cleanIp, StringComparison.OrdinalIgnoreCase);
                    if (targetMatch)
                    {
                        matched = r;
                        return true;
                    }
                }
            }
            return false;
        }

        public DateTime? GetLastAckUtc()
        {
            if (string.IsNullOrEmpty(LastAckUtcIso)) return null;
            DateTime dt;
            if (DateTime.TryParse(LastAckUtcIso, null, DateTimeStyles.RoundtripKind, out dt))
            {
                return dt.ToUniversalTime();
            }
            return null;
        }

        public static bool TryDeserializeJson(string raw, out SecurityPolicyConfig loaded)
        {
            loaded = null;
            if (string.IsNullOrWhiteSpace(raw)) return false;
            try
            {
                JavaScriptSerializer ser = new JavaScriptSerializer();
                ser.MaxJsonLength = 4 * 1024 * 1024;
                SecurityPolicyConfig parsed = ser.Deserialize<SecurityPolicyConfig>(raw);
                if (parsed == null) return false;

                // JavaScriptSerializer returns a blank default object for "{}" — ensure raw actually looks like JSON object
                string trimmed = raw.Trim();
                if (!trimmed.StartsWith("{", StringComparison.Ordinal) || !trimmed.EndsWith("}", StringComparison.Ordinal))
                    return false;

                if (parsed.CountryOverrides == null)
                    parsed.CountryOverrides = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
                else
                {
                    Dictionary<string, bool> norm = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
                    foreach (KeyValuePair<string, bool> kv in parsed.CountryOverrides)
                        norm[kv.Key] = kv.Value;
                    parsed.CountryOverrides = norm;
                }
                if (parsed.CustomRegions == null)
                    parsed.CustomRegions = new List<CustomRegionPolicy>();
                if (parsed.Allowlist == null)
                    parsed.Allowlist = new List<AllowlistEntry>();
                if (parsed.Blocklist == null)
                    parsed.Blocklist = new List<AllowlistEntry>();
                if (parsed.IgnoredRules == null)
                    parsed.IgnoredRules = new List<IgnoreRuleEntry>();

                loaded = parsed;
                return true;
            }
            catch
            {
                return false;
            }
        }

        public static bool TryLoadExisting(string path, out SecurityPolicyConfig loaded)
        {
            loaded = null;
            try
            {
                if (!File.Exists(path)) return false;
                string raw = File.ReadAllText(path);
                return TryDeserializeJson(raw, out loaded);
            }
            catch
            {
                return false;
            }
        }

        public static SecurityPolicyConfig LoadOrCreate(string path)
        {
            SecurityPolicyConfig loaded;
            if (TryLoadExisting(path, out loaded) && loaded != null)
            {
                return loaded;
            }
            SecurityPolicyConfig fresh = new SecurityPolicyConfig();
            try { fresh.Save(path); } catch { }
            return fresh;
        }

        public string ToJson()
        {
            JavaScriptSerializer ser = new JavaScriptSerializer();
            ser.MaxJsonLength = 4 * 1024 * 1024;
            return ser.Serialize(this);
        }

        public void Save(string path)
        {
            string dir = Path.GetDirectoryName(path);
            if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
            {
                Directory.CreateDirectory(dir);
            }
            string json = ToJson();
            string tmp = path + ".tmp";
            File.WriteAllText(tmp, json);
            if (File.Exists(path))
            {
                File.Delete(path);
            }
            File.Move(tmp, path);
        }
    }

    public sealed class LogSearchCriteria
    {
        public string ProcessOrQuery { get; set; }
        public string ServiceFilter { get; set; }
        public string DstFilter { get; set; }
        public string DomainFilter { get; set; }
        public string VerdictFilter { get; set; }
        public string DirectionFilter { get; set; }
        public DateTime? StartLocalInclusive { get; set; }
        public DateTime? EndLocalInclusive { get; set; }
        public int MaxResults { get; set; }
    }

    public sealed class ConnectionRecord : INotifyPropertyChanged
    {
        private string _domain;
        private string _domainDisplay;
        private bool _canViewCert;
        private string _certStatus;
        private string _tlsCertBadge;
        private string _tlsCertDetail;
        private string _state;
        private string _verdict;
        private string _reason;
        private bool _showBlockButton;
        private bool _showAllowButton;

        public event PropertyChangedEventHandler PropertyChanged;

        private void Notify(string prop)
        {
            PropertyChangedEventHandler h = PropertyChanged;
            if (h != null) h(this, new PropertyChangedEventArgs(prop));
        }

        public string Key { get; set; }
        public string TimestampUtcIso { get; set; }
        public string TimestampLocal { get; set; }
        public string DateTimeLocal { get; set; }
        public string Direction { get; set; }     // OUT or IN
        public string Protocol { get; set; }      // TCP, UDP, TCP6, UDP6
        public string ServiceLabel { get; set; }  // e.g. HTTPS (443), DNS (53), SMB (445)
        public string LocalEndpoint { get; set; }
        public string SourceEndpoint { get; set; }      // SRC IP:Port
        public string DestinationEndpoint { get; set; } // DST IP:Port
        public string RemoteIp { get; set; }
        public int RemotePort { get; set; }

        public string Domain
        {
            get { return _domain; }
            set { if (_domain != value) { _domain = value; Notify("Domain"); } }
        }
        public string DomainDisplay
        {
            get { return _domainDisplay; }
            set { if (_domainDisplay != value) { _domainDisplay = value; Notify("DomainDisplay"); } }
        }
        public bool CanViewCert
        {
            get { return _canViewCert; }
            set { if (_canViewCert != value) { _canViewCert = value; Notify("CanViewCert"); } }
        }
        public string CertStatus
        {
            get { return _certStatus; }
            set { if (_certStatus != value) { _certStatus = value; Notify("CertStatus"); } }
        }
        public string TlsCertBadge
        {
            get { return _tlsCertBadge; }
            set { if (_tlsCertBadge != value) { _tlsCertBadge = value; Notify("TlsCertBadge"); } }
        }
        public string TlsCertDetail
        {
            get { return _tlsCertDetail; }
            set { if (_tlsCertDetail != value) { _tlsCertDetail = value; Notify("TlsCertDetail"); } }
        }

        public string CountryCode { get; set; }
        public string CountryName { get; set; }
        public string RegionBadge { get; set; }
        public string ProviderOrg { get; set; }
        public int ProcessId { get; set; }
        public string ProcessDisplay { get; set; }
        public string ProcessPath { get; set; }
        public string SignatureBadge { get; set; }

        public string State
        {
            get { return _state; }
            set { if (_state != value) { _state = value; Notify("State"); } }
        }

        public string InterfaceName { get; set; }
        public string AdapterCategory { get; set; } // "LAN", "CONTAINER / VM", "VPN"
        public string FirewallProfile { get; set; }
        public string InterfaceTooltip { get; set; }
        public bool IsIgnoredNoise { get; set; }

        public string Verdict
        {
            get { return _verdict; }
            set { if (_verdict != value) { _verdict = value; Notify("Verdict"); } }
        }
        public string Reason
        {
            get { return _reason; }
            set { if (_reason != value) { _reason = value; Notify("Reason"); } }
        }
        public bool ShowBlockButton
        {
            get { return _showBlockButton; }
            set { if (_showBlockButton != value) { _showBlockButton = value; Notify("ShowBlockButton"); } }
        }
        public bool ShowAllowButton
        {
            get { return _showAllowButton; }
            set { if (_showAllowButton != value) { _showAllowButton = value; Notify("ShowAllowButton"); } }
        }

        public void CopyMutableFrom(ConnectionRecord src)
        {
            if (src == null) return;
            Domain = src.Domain;
            DomainDisplay = src.DomainDisplay;
            CanViewCert = src.CanViewCert;
            CertStatus = src.CertStatus;
            TlsCertBadge = src.TlsCertBadge;
            TlsCertDetail = src.TlsCertDetail;
            State = src.State;
            Verdict = src.Verdict;
            Reason = src.Reason;
            ShowBlockButton = src.ShowBlockButton;
            ShowAllowButton = src.ShowAllowButton;
        }
    }

    public sealed class FirewallEventRecord
    {
        public long Sequence { get; set; }
        public string TimestampUtcIso { get; set; }
        public string TimestampLocal { get; set; }
        public string Direction { get; set; }
        public string Protocol { get; set; }
        public string SourceEndpoint { get; set; }
        public string DestinationEndpoint { get; set; }
        public string RemoteIp { get; set; }
        public int RemotePort { get; set; }
        public string Domain { get; set; }
        public string CertStatus { get; set; }
        public string TlsCertBadge { get; set; }
        public string CountryCode { get; set; }
        public string CountryName { get; set; }
        public string RegionBadge { get; set; }
        public int ProcessId { get; set; }
        public string ProcessDisplay { get; set; }
        public string ProcessPath { get; set; }
        public string SignatureBadge { get; set; }
        public string InterfaceName { get; set; }
        public string AdapterCategory { get; set; } // "LAN", "CONTAINER / VM", "VPN"
        public string FirewallProfile { get; set; }
        public string InterfaceTooltip { get; set; }
        public bool IsIgnoredNoise { get; set; }
        public string Action { get; set; }
        public string Reason { get; set; }
        public bool IsOutboundBlock { get; set; }
        public bool IsAcked { get; set; }
        public bool ShowBlockButton { get; set; }
        public bool ShowAllowButton { get; set; }
    }

    public sealed class AboutSystemMetaInfo
    {
        public string LogsSizeFormatted { get; set; }
        public string LogsDetailText { get; set; }
        public string InstallDateShort { get; set; }
        public string InstallDateDetail { get; set; }
        public string LastUpdateShort { get; set; }
        public string LastUpdateDetail { get; set; }
        public string HostOsDisplay { get; set; }
        public string HostBuildDetail { get; set; }

        public AboutSystemMetaInfo()
        {
            LogsSizeFormatted = "0 B";
            LogsDetailText = "7 streams · 0 .gz archives";
            InstallDateShort = "—";
            InstallDateDetail = "Local deployment";
            LastUpdateShort = "—";
            LastUpdateDetail = "v" + AppConstants.Version;
            HostOsDisplay = "Windows x64";
            HostBuildDetail = "Native Kernel WFP";
        }
    }

    public sealed class TelemetrySnapshot
    {
        public string ServerVersion { get; set; }
        public string EngineMode { get; set; }
        public bool WfpKernelActive { get; set; }
        public string WfpStatusDetail { get; set; }
        public string FirewallProfiles { get; set; }
        public string ActiveInterfaceName { get; set; }
        public string ActiveInterfaceDescription { get; set; }
        public string ActiveInterfaceLinkSpeed { get; set; }
        public string ActiveInterfaceIp { get; set; }
        public string ActiveFirewallProfile { get; set; }
        public bool ActiveProfileFirewallOn { get; set; }
        public string DataRateRxText { get; set; }
        public string DataRateTxText { get; set; }
        public string DataSpeedSummary { get; set; }
        public bool VpnTunnelDetected { get; set; }
        public string VpnAdapterName { get; set; }
        public string GeoIpBuiltUtc { get; set; }
        public int GeoIpCountriesCount { get; set; }
        public int WfpIpv4RangesInstalled { get; set; }
        public int WfpIpv6RangesInstalled { get; set; }
        public int WfpDynamicDomainIpsBlocked { get; set; }
        public string TlsEngineSummary { get; set; }
        public int TlsVerifiedDomainsCount { get; set; }
        public int MonitorRemainingSeconds { get; set; }

        public int ActiveAllowedConnections { get; set; }
        public long TotalTrackedSession { get; set; }
        public long TotalBlockedInbound { get; set; }
        public long TotalBlockedOutbound { get; set; }
        public int UnackedBlockedInbound { get; set; }
        public int UnackedBlockedOutbound { get; set; }
        public int IgnoredActiveConnectionsCount { get; set; }
        public int IgnoredBlockedEventsCount { get; set; }
        public string LastAckUtcIso { get; set; }

        public long BlockedChina { get; set; }
        public long BlockedRussia { get; set; }
        public long BlockedIran { get; set; }
        public long BlockedMiddleEast { get; set; }
        public long BlockedAsiaPacific { get; set; }
        public long BlockedDomains { get; set; }

        public int[] AllowedSparkline { get; set; }
        public int[] BlockedSparkline { get; set; }

        public List<ConnectionRecord> ActiveConnections { get; set; }
        public List<ConnectionRecord> IgnoredConnections { get; set; }
        public List<FirewallEventRecord> RecentBlockedEvents { get; set; }
        public List<FirewallEventRecord> IgnoredBlockedEvents { get; set; }
        public List<LanPeerRecord> ActiveLanPeers { get; set; }
        public SecurityPolicyConfig Policy { get; set; }
        public PqcVaultStatusInfo PqcStatus { get; set; }
        public AboutSystemMetaInfo AboutMeta { get; set; }

        public TelemetrySnapshot()
        {
            AllowedSparkline = new int[30];
            BlockedSparkline = new int[30];
            ActiveConnections = new List<ConnectionRecord>();
            IgnoredConnections = new List<ConnectionRecord>();
            RecentBlockedEvents = new List<FirewallEventRecord>();
            IgnoredBlockedEvents = new List<FirewallEventRecord>();
            ActiveLanPeers = new List<LanPeerRecord>();
            PqcStatus = new PqcVaultStatusInfo();
            AboutMeta = new AboutSystemMetaInfo();
        }
    }

    public sealed class ForensicRegistryEntry
    {
        public string Category { get; set; }
        public string RegistryPath { get; set; }
        public string ValueName { get; set; }
        public string ValueData { get; set; }
        public string LastModifiedLocal { get; set; }
    }

    public sealed class ForensicHistoryEntry
    {
        public string TimestampLocal { get; set; }
        public string Source { get; set; }
        public string Detail { get; set; }
    }

    public sealed class ForensicBrowserUrlEntry
    {
        public string VisitTimeLocal { get; set; }
        public string StatusBadge { get; set; }
        public string Url { get; set; }
        public string Host { get; set; }
        public string PageTitle { get; set; }
        public string AdAndIdSummary { get; set; }
        public string PageFrameSummary { get; set; }
        public string CorrelatedEndpoint { get; set; }
    }

    public sealed class ForensicGraphNode
    {
        public string Id { get; set; }
        public string Kind { get; set; } // "Ancestor", "Target", "Registry", "Child", "Website", "AdFrame", "NetAllowed", "NetBlocked"
        public int Tier { get; set; }    // 0 = Top Source/Parent, 1 = Selected Source Process, 2 = Direct Children/Registry/Web, 3 = AdFrame, 4 = Triggered Destinations
        public int Pid { get; set; }
        public string Title { get; set; }
        public string Subtitle { get; set; }
        public string DetailLine1 { get; set; }
        public string DetailLine2 { get; set; }
        public string Callout { get; set; }
        public string Tooltip { get; set; }
        public string FullDetailsText { get; set; }
    }

    public sealed class ForensicGraphEdge
    {
        public string FromId { get; set; }
        public string ToId { get; set; }
        public string Label { get; set; }
        public bool IsDashed { get; set; }
        public bool IsSpine { get; set; }
        public bool IsBlocked { get; set; }
    }

    public sealed class ForensicCardPlacement
    {
        public string CardId { get; set; }
        public double X { get; set; }
        public double Y { get; set; }
        public double Width { get; set; }
        public double Height { get; set; }
        public int ZIndex { get; set; }
    }

    public static class ForensicsLayoutStore
    {
        public static string GetDefaultUserLayoutPath()
        {
            string localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (string.IsNullOrEmpty(localApp)) localApp = Path.GetTempPath();
            return Path.Combine(localApp, "WinSecurePC", "forensics-layout.json");
        }

        public static List<ForensicCardPlacement> Load(string customPath)
        {
            string path = string.IsNullOrEmpty(customPath) ? GetDefaultUserLayoutPath() : customPath;
            try
            {
                if (!File.Exists(path)) return null;
                string json = File.ReadAllText(path);
                if (string.IsNullOrWhiteSpace(json)) return null;
                JavaScriptSerializer ser = new JavaScriptSerializer();
                return ser.Deserialize<List<ForensicCardPlacement>>(json);
            }
            catch
            {
                return null;
            }
        }

        public static bool Save(List<ForensicCardPlacement> cards, string customPath)
        {
            if (cards == null) return false;
            string path = string.IsNullOrEmpty(customPath) ? GetDefaultUserLayoutPath() : customPath;
            try
            {
                string dir = Path.GetDirectoryName(path);
                if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
                {
                    Directory.CreateDirectory(dir);
                }
                JavaScriptSerializer ser = new JavaScriptSerializer();
                string json = ser.Serialize(cards);
                File.WriteAllText(path, json);
                return true;
            }
            catch
            {
                return false;
            }
        }
    }

    public sealed class ProcessForensicReport
    {
        public int ProcessId { get; set; }
        public int ParentProcessId { get; set; }
        public string ParentProcessDisplay { get; set; }
        public string ProcessName { get; set; }
        public string ProcessStatus { get; set; }
        public string CommandLine { get; set; }
        public string ExecutablePath { get; set; }
        public bool ExecutableExists { get; set; }
        public string FileVersion { get; set; }
        public string Sha256Hash { get; set; }
        public string SignatureSummary { get; set; }

        public string AssociatedService { get; set; }
        public string ServiceDescription { get; set; }
        public string WebsiteVisitedSummary { get; set; }
        public string WebTriggerSummary { get; set; }
        public string AdIdSummary { get; set; }
        public string PageFrameSummary { get; set; }

        public string RegistryLocationSummary { get; set; }
        public List<ForensicRegistryEntry> RegistryEntries { get; set; }

        public int RunCountTotal { get; set; }
        public int NetworkSessionsLogged { get; set; }
        public string RunCountSummary { get; set; }
        public string LastExecutedLocal { get; set; }

        public string InstallDate { get; set; }
        public string InstallTime { get; set; }
        public string InstalledByAccount { get; set; }
        public string InstallSourceNote { get; set; }

        public List<ForensicHistoryEntry> ExecutionHistory { get; set; }
        public List<ForensicBrowserUrlEntry> BrowserUrlHistory { get; set; }
        public List<ForensicGraphNode> GraphNodes { get; set; }
        public List<ForensicGraphEdge> GraphEdges { get; set; }
        public string InvestigatedAtLocal { get; set; }

        public ProcessForensicReport()
        {
            RegistryEntries = new List<ForensicRegistryEntry>();
            ExecutionHistory = new List<ForensicHistoryEntry>();
            BrowserUrlHistory = new List<ForensicBrowserUrlEntry>();
            GraphNodes = new List<ForensicGraphNode>();
            GraphEdges = new List<ForensicGraphEdge>();
        }
    }

    /// <summary>
    /// Internal WinSecurePC Software Log Retention & High-Efficiency Pipeline Policy (SecurePC v2.4.3 parity).
    /// Stored in data/log-policy.json.
    /// </summary>
    public sealed class SoftwareLogPolicyConfig
    {
        public int MaxSizeMb { get; set; }
        public int RetentionDays { get; set; }
        public int MaxRotations { get; set; }
        public bool CompressArchives { get; set; }
        public bool WriteJsonlMirror { get; set; }
        public bool SuppressLoopbackNoise { get; set; }

        public SoftwareLogPolicyConfig()
        {
            MaxSizeMb = 50;
            RetentionDays = 90;
            MaxRotations = 14;
            CompressArchives = true;
            WriteJsonlMirror = false;
            SuppressLoopbackNoise = true;
        }

        public void ClampValid()
        {
            if (MaxSizeMb < 5) MaxSizeMb = 5;
            if (MaxSizeMb > 1000) MaxSizeMb = 1000;
            if (RetentionDays < 7) RetentionDays = 7;
            if (RetentionDays > 3650) RetentionDays = 3650;
            if (MaxRotations < 2) MaxRotations = 2;
            if (MaxRotations > 365) MaxRotations = 365;
        }
    }

    public sealed class SoftwareLogStreamInfo
    {
        public string FileName { get; set; }
        public string Title { get; set; }
        public string Description { get; set; }
        public long ActiveBytes { get; set; }
        public string ActiveSizeText { get; set; }
        public int ArchiveCount { get; set; }
        public long ArchiveBytes { get; set; }
        public string ArchiveSummaryText { get; set; }
        public string UpdatedLocalText { get; set; }
    }

    public sealed class SoftwareLogsOverviewReport
    {
        public SoftwareLogPolicyConfig Policy { get; set; }
        public long TotalActiveBytes { get; set; }
        public long TotalArchiveBytes { get; set; }
        public int TotalArchivesCount { get; set; }
        public string TotalFootprintSummary { get; set; }
        public string SelectedFileName { get; set; }
        public string SelectedTitle { get; set; }
        public List<SoftwareLogStreamInfo> Streams { get; set; }
        public List<string> TailLines { get; set; }

        public SoftwareLogsOverviewReport()
        {
            Policy = new SoftwareLogPolicyConfig();
            Streams = new List<SoftwareLogStreamInfo>();
            TailLines = new List<string>();
        }
    }
}
