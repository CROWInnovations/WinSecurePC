using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Web.Script.Serialization;

[assembly: AssemblyTitle("WinSecurePC Core Security Engine")]
[assembly: AssemblyProduct("WinSecurePC Endpoint Firewall & Threat Defense")]
[assembly: AssemblyCompany("CROW Innovations")]
[assembly: AssemblyVersion("6.6.11.0")]
[assembly: AssemblyFileVersion("6.6.11.0")]
[assembly: AssemblyInformationalVersion("6.6.11")]

namespace WinSecurePC.Core
{
    public static class AppConstants
    {
        public const string Version = "6.6.11";
        public const string ProductName = "WinSecurePC";
        public const string ServiceName = "WinSecurePCService";
        public const string PipeName = "WinSecurePC.Control.v1";
    }

    public static class WhoisLookupHelper
    {
        private static readonly string[] AllowedWhoisHosts = new string[] { "whois.com" };

        /// <summary>
        /// Extracts and validates a routable global/public IPv4 or IPv6 address from an endpoint string
        /// (such as "2.18.67.9:443", "[2606:4700::6810:85e5]:443", or "2.18.67.9 [NL]"),
        /// rejecting private RFC1918, loopback, link-local, CGNAT, multicast, and malformed inputs.
        /// </summary>
        public static bool TryExtractPublicWhoisIp(string rawEndpointOrIp, string expectedRemoteIp, string countryCode, out string canonicalIp)
        {
            canonicalIp = null;
            if (string.IsNullOrWhiteSpace(rawEndpointOrIp)) return false;
            if (string.Equals((countryCode ?? "").Trim(), "LAN", StringComparison.OrdinalIgnoreCase)) return false;

            string ctrlErr;
            if (InputSecurityGuard.ContainsShellOrRedirectionSyntax(rawEndpointOrIp, true, out ctrlErr)) return false;

            string token = rawEndpointOrIp.Trim();

            // Strip strictly validated trailing country tag like "198.51.100.42 [US]" or "198.51.100.42 (US)"
            int spIdx = token.IndexOf(' ');
            if (spIdx > 0)
            {
                string suffix = token.Substring(spIdx + 1).Trim();
                bool validCountryTag = suffix.Length >= 3 && suffix.Length <= 8 &&
                    ((suffix[0] == '[' && suffix[suffix.Length - 1] == ']') ||
                     (suffix[0] == '(' && suffix[suffix.Length - 1] == ')'));
                if (!validCountryTag) return false;
                for (int i = 1; i < suffix.Length - 1; i++)
                {
                    char c = suffix[i];
                    if (!char.IsLetterOrDigit(c) && c != '-') return false;
                }
                token = token.Substring(0, spIdx).Trim();
            }

            // Strip [IPv6]:port or IPv4:port (requiring strict numeric port 1..65535 when present)
            if (token.StartsWith("[", StringComparison.Ordinal))
            {
                int closeBracket = token.IndexOf(']');
                if (closeBracket <= 1) return false;
                if (closeBracket + 1 < token.Length)
                {
                    if (token[closeBracket + 1] != ':') return false;
                    int portV6;
                    if (!int.TryParse(token.Substring(closeBracket + 2), NumberStyles.None, CultureInfo.InvariantCulture, out portV6) ||
                        portV6 < 1 || portV6 > 65535)
                    {
                        return false;
                    }
                }
                token = token.Substring(1, closeBracket - 1);
            }
            else
            {
                int firstColon = token.IndexOf(':');
                int lastColon = token.LastIndexOf(':');
                if (firstColon > 0 && firstColon == lastColon)
                {
                    int portV4;
                    if (!int.TryParse(token.Substring(firstColon + 1), NumberStyles.None, CultureInfo.InvariantCulture, out portV4) ||
                        portV4 < 1 || portV4 > 65535)
                    {
                        return false;
                    }
                    token = token.Substring(0, firstColon);
                }
            }

            // Strip IPv6 zone scope (%eth0 / %12) — scoped link-local addresses are non-public anyway
            if (token.IndexOf('%') >= 0) return false;

            // Reject non-canonical integer/octal/hex IPv4 forms (require '.' for IPv4 or ':' for IPv6)
            if (token.IndexOf('.') < 0 && token.IndexOf(':') < 0) return false;

            IPAddress parsed;
            if (!IPAddress.TryParse(token, out parsed) || parsed == null) return false;
            parsed = GeoIpDatabase.UnwrapIpv4Mapped(parsed);

            if (parsed.AddressFamily == AddressFamily.InterNetwork)
            {
                uint v4 = GeoIpDatabase.Ipv4ToUint(parsed);
                if (GeoIpDatabase.IsPrivateOrLoopbackV4(v4)) return false;
            }
            else if (parsed.AddressFamily == AddressFamily.InterNetworkV6)
            {
                if (GeoIpDatabase.IsPrivateOrLoopbackV6(parsed)) return false;
            }
            else
            {
                return false;
            }

            string cleanCanonical = parsed.ToString();

            // When expectedRemoteIp is provided on SRC/DST rows, show WHOIS strictly on the remote peer cell (never on local NIC cell)
            if (!string.IsNullOrWhiteSpace(expectedRemoteIp))
            {
                IPAddress remIp;
                string remToken = expectedRemoteIp.Trim().Trim('[', ']');
                if (IPAddress.TryParse(remToken, out remIp) && remIp != null)
                {
                    remIp = GeoIpDatabase.UnwrapIpv4Mapped(remIp);
                    if (!parsed.Equals(remIp)) return false;
                }
            }

            for (int i = 0; i < cleanCanonical.Length; i++)
            {
                char ch = cleanCanonical[i];
                bool ok = (ch >= '0' && ch <= '9') ||
                          (ch >= 'a' && ch <= 'f') ||
                          (ch >= 'A' && ch <= 'F') ||
                          ch == '.' || ch == ':';
                if (!ok) return false;
            }

            canonicalIp = cleanCanonical;
            return true;
        }

        public static bool TryBuildWhoisLookupUrl(string rawEndpointOrIp, string expectedRemoteIp, string countryCode, out string canonicalIp, out string httpsUrl)
        {
            httpsUrl = null;
            if (!TryExtractPublicWhoisIp(rawEndpointOrIp, expectedRemoteIp, countryCode, out canonicalIp))
            {
                return false;
            }
            string candidate = "https://www.whois.com/whois/" + Uri.EscapeDataString(canonicalIp);
            if (!InputSecurityGuard.IsSafeHttpsUrl(candidate, AllowedWhoisHosts))
            {
                canonicalIp = null;
                return false;
            }
            httpsUrl = candidate;
            return true;
        }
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

            // Full Official ISO 3166-1 Alpha-2 Country & Territory Catalog (ensures every country resolves its full English name)
            Register("AD", "Andorra", RegionGroup.RestOfWorld, false);
            Register("AG", "Antigua and Barbuda", RegionGroup.RestOfWorld, false);
            Register("AI", "Anguilla", RegionGroup.RestOfWorld, false);
            Register("AL", "Albania", RegionGroup.RestOfWorld, false);
            Register("AM", "Armenia", RegionGroup.RestOfWorld, false);
            Register("AO", "Angola", RegionGroup.RestOfWorld, false);
            Register("AQ", "Antarctica", RegionGroup.RestOfWorld, false);
            Register("AW", "Aruba", RegionGroup.RestOfWorld, false);
            Register("AX", "Åland Islands", RegionGroup.RestOfWorld, false);
            Register("AZ", "Azerbaijan", RegionGroup.RestOfWorld, false);
            Register("BA", "Bosnia and Herzegovina", RegionGroup.RestOfWorld, false);
            Register("BB", "Barbados", RegionGroup.RestOfWorld, false);
            Register("BF", "Burkina Faso", RegionGroup.RestOfWorld, false);
            Register("BI", "Burundi", RegionGroup.RestOfWorld, false);
            Register("BJ", "Benin", RegionGroup.RestOfWorld, false);
            Register("BL", "Saint Barthélemy", RegionGroup.RestOfWorld, false);
            Register("BM", "Bermuda", RegionGroup.RestOfWorld, false);
            Register("BO", "Bolivia", RegionGroup.RestOfWorld, false);
            Register("BQ", "Caribbean Netherlands", RegionGroup.RestOfWorld, false);
            Register("BS", "Bahamas", RegionGroup.RestOfWorld, false);
            Register("BV", "Bouvet Island", RegionGroup.RestOfWorld, false);
            Register("BW", "Botswana", RegionGroup.RestOfWorld, false);
            Register("BZ", "Belize", RegionGroup.RestOfWorld, false);
            Register("CC", "Cocos (Keeling) Islands", RegionGroup.RestOfWorld, false);
            Register("CD", "DR Congo", RegionGroup.RestOfWorld, false);
            Register("CF", "Central African Republic", RegionGroup.RestOfWorld, false);
            Register("CG", "Republic of the Congo", RegionGroup.RestOfWorld, false);
            Register("CI", "Côte d'Ivoire", RegionGroup.RestOfWorld, false);
            Register("CK", "Cook Islands", RegionGroup.RestOfWorld, false);
            Register("CM", "Cameroon", RegionGroup.RestOfWorld, false);
            Register("CV", "Cape Verde", RegionGroup.RestOfWorld, false);
            Register("CW", "Curaçao", RegionGroup.RestOfWorld, false);
            Register("CX", "Christmas Island", RegionGroup.RestOfWorld, false);
            Register("CY", "Cyprus", RegionGroup.RestOfWorld, false);
            Register("DJ", "Djibouti", RegionGroup.RestOfWorld, false);
            Register("DM", "Dominica", RegionGroup.RestOfWorld, false);
            Register("DO", "Dominican Republic", RegionGroup.RestOfWorld, false);
            Register("EC", "Ecuador", RegionGroup.RestOfWorld, false);
            Register("EE", "Estonia", RegionGroup.RestOfWorld, false);
            Register("EH", "Western Sahara", RegionGroup.RestOfWorld, false);
            Register("ER", "Eritrea", RegionGroup.RestOfWorld, false);
            Register("FK", "Falkland Islands", RegionGroup.RestOfWorld, false);
            Register("FO", "Faroe Islands", RegionGroup.RestOfWorld, false);
            Register("GA", "Gabon", RegionGroup.RestOfWorld, false);
            Register("GD", "Grenada", RegionGroup.RestOfWorld, false);
            Register("GE", "Georgia", RegionGroup.RestOfWorld, false);
            Register("GF", "French Guiana", RegionGroup.RestOfWorld, false);
            Register("GG", "Guernsey", RegionGroup.RestOfWorld, false);
            Register("GI", "Gibraltar", RegionGroup.RestOfWorld, false);
            Register("GL", "Greenland", RegionGroup.RestOfWorld, false);
            Register("GM", "Gambia", RegionGroup.RestOfWorld, false);
            Register("GN", "Guinea", RegionGroup.RestOfWorld, false);
            Register("GP", "Guadeloupe", RegionGroup.RestOfWorld, false);
            Register("GQ", "Equatorial Guinea", RegionGroup.RestOfWorld, false);
            Register("GS", "South Georgia", RegionGroup.RestOfWorld, false);
            Register("GT", "Guatemala", RegionGroup.RestOfWorld, false);
            Register("GW", "Guinea-Bissau", RegionGroup.RestOfWorld, false);
            Register("GY", "Guyana", RegionGroup.RestOfWorld, false);
            Register("HM", "Heard Island and McDonald Islands", RegionGroup.RestOfWorld, false);
            Register("HN", "Honduras", RegionGroup.RestOfWorld, false);
            Register("HR", "Croatia", RegionGroup.RestOfWorld, false);
            Register("HT", "Haiti", RegionGroup.RestOfWorld, false);
            Register("IM", "Isle of Man", RegionGroup.RestOfWorld, false);
            Register("IO", "British Indian Ocean Territory", RegionGroup.RestOfWorld, false);
            Register("JE", "Jersey", RegionGroup.RestOfWorld, false);
            Register("JM", "Jamaica", RegionGroup.RestOfWorld, false);
            Register("KM", "Comoros", RegionGroup.RestOfWorld, false);
            Register("KN", "Saint Kitts and Nevis", RegionGroup.RestOfWorld, false);
            Register("KY", "Cayman Islands", RegionGroup.RestOfWorld, false);
            Register("LC", "Saint Lucia", RegionGroup.RestOfWorld, false);
            Register("LI", "Liechtenstein", RegionGroup.RestOfWorld, false);
            Register("LR", "Liberia", RegionGroup.RestOfWorld, false);
            Register("LS", "Lesotho", RegionGroup.RestOfWorld, false);
            Register("LT", "Lithuania", RegionGroup.RestOfWorld, false);
            Register("LV", "Latvia", RegionGroup.RestOfWorld, false);
            Register("MC", "Monaco", RegionGroup.RestOfWorld, false);
            Register("MD", "Moldova", RegionGroup.RestOfWorld, false);
            Register("ME", "Montenegro", RegionGroup.RestOfWorld, false);
            Register("MF", "Saint Martin", RegionGroup.RestOfWorld, false);
            Register("MG", "Madagascar", RegionGroup.RestOfWorld, false);
            Register("MK", "North Macedonia", RegionGroup.RestOfWorld, false);
            Register("ML", "Mali", RegionGroup.RestOfWorld, false);
            Register("MQ", "Martinique", RegionGroup.RestOfWorld, false);
            Register("MR", "Mauritania", RegionGroup.RestOfWorld, false);
            Register("MS", "Montserrat", RegionGroup.RestOfWorld, false);
            Register("MT", "Malta", RegionGroup.RestOfWorld, false);
            Register("MU", "Mauritius", RegionGroup.RestOfWorld, false);
            Register("MW", "Malawi", RegionGroup.RestOfWorld, false);
            Register("MZ", "Mozambique", RegionGroup.RestOfWorld, false);
            Register("NA", "Namibia", RegionGroup.RestOfWorld, false);
            Register("NC", "New Caledonia", RegionGroup.RestOfWorld, false);
            Register("NE", "Niger", RegionGroup.RestOfWorld, false);
            Register("NF", "Norfolk Island", RegionGroup.RestOfWorld, false);
            Register("NU", "Niue", RegionGroup.RestOfWorld, false);
            Register("PF", "French Polynesia", RegionGroup.RestOfWorld, false);
            Register("PM", "Saint Pierre and Miquelon", RegionGroup.RestOfWorld, false);
            Register("PN", "Pitcairn Islands", RegionGroup.RestOfWorld, false);
            Register("PY", "Paraguay", RegionGroup.RestOfWorld, false);
            Register("RE", "Réunion", RegionGroup.RestOfWorld, false);
            Register("RW", "Rwanda", RegionGroup.RestOfWorld, false);
            Register("SC", "Seychelles", RegionGroup.RestOfWorld, false);
            Register("SH", "Saint Helena", RegionGroup.RestOfWorld, false);
            Register("SI", "Slovenia", RegionGroup.RestOfWorld, false);
            Register("SJ", "Svalbard and Jan Mayen", RegionGroup.RestOfWorld, false);
            Register("SK", "Slovakia", RegionGroup.RestOfWorld, false);
            Register("SL", "Sierra Leone", RegionGroup.RestOfWorld, false);
            Register("SM", "San Marino", RegionGroup.RestOfWorld, false);
            Register("SN", "Senegal", RegionGroup.RestOfWorld, false);
            Register("SR", "Suriname", RegionGroup.RestOfWorld, false);
            Register("SS", "South Sudan", RegionGroup.RestOfWorld, false);
            Register("ST", "São Tomé and Príncipe", RegionGroup.RestOfWorld, false);
            Register("SV", "El Salvador", RegionGroup.RestOfWorld, false);
            Register("SX", "Sint Maarten", RegionGroup.RestOfWorld, false);
            Register("SZ", "Eswatini", RegionGroup.RestOfWorld, false);
            Register("TC", "Turks and Caicos Islands", RegionGroup.RestOfWorld, false);
            Register("TD", "Chad", RegionGroup.RestOfWorld, false);
            Register("TF", "French Southern Lands", RegionGroup.RestOfWorld, false);
            Register("TG", "Togo", RegionGroup.RestOfWorld, false);
            Register("TK", "Tokelau", RegionGroup.RestOfWorld, false);
            Register("TT", "Trinidad and Tobago", RegionGroup.RestOfWorld, false);
            Register("TZ", "Tanzania", RegionGroup.RestOfWorld, false);
            Register("UG", "Uganda", RegionGroup.RestOfWorld, false);
            Register("UY", "Uruguay", RegionGroup.RestOfWorld, false);
            Register("VA", "Vatican City", RegionGroup.RestOfWorld, false);
            Register("VC", "Saint Vincent and the Grenadines", RegionGroup.RestOfWorld, false);
            Register("VG", "British Virgin Islands", RegionGroup.RestOfWorld, false);
            Register("WF", "Wallis and Futuna", RegionGroup.RestOfWorld, false);
            Register("XK", "Kosovo", RegionGroup.RestOfWorld, false);
            Register("YT", "Mayotte", RegionGroup.RestOfWorld, false);
            Register("ZM", "Zambia", RegionGroup.RestOfWorld, false);
            Register("ZW", "Zimbabwe", RegionGroup.RestOfWorld, false);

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

        public static string TryResolveIso2FromCountryName(string rawNameOrCode)
        {
            if (string.IsNullOrWhiteSpace(rawNameOrCode)) return "";
            string s = rawNameOrCode.Trim();
            if (s.Length == 2 && char.IsLetter(s[0]) && char.IsLetter(s[1]))
            {
                string u = s.ToUpperInvariant();
                if (u == "UK") return "GB";
                if (Map.ContainsKey(u) || u == "EU") return u;
            }
            if (string.Equals(s, "USA", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(s, "United States of America", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(s, "United States", StringComparison.OrdinalIgnoreCase))
            {
                return "US";
            }
            for (int i = 0; i < AllOrdered.Count; i++)
            {
                CountryMeta cm = AllOrdered[i];
                if (cm == null || string.IsNullOrEmpty(cm.Code) || cm.Code == "LAN") continue;
                string cleanName = StripCountryPolicySuffix(cm.Name);
                if (string.Equals(s, cleanName, StringComparison.OrdinalIgnoreCase))
                {
                    return cm.Code.ToUpperInvariant();
                }
            }
            return "";
        }

        public static CountryMeta Lookup(string code)
        {
            if (string.IsNullOrEmpty(code))
            {
                return new CountryMeta("--", "Unknown", RegionGroup.RestOfWorld, false);
            }
            string norm = code.Trim().ToUpperInvariant();
            if (norm == "UK") norm = "GB";
            CountryMeta meta;
            if (Map.TryGetValue(norm, out meta))
            {
                return meta;
            }
            if (norm == "EU") return new CountryMeta("EU", "European Union", RegionGroup.RestOfWorld, false);
            if (norm == "UN") return new CountryMeta("UN", "United Nations", RegionGroup.RestOfWorld, false);
            if (norm == "LO") return new CountryMeta("LO", "Loopback", RegionGroup.LocalLan, false);
            return new CountryMeta(norm, norm, RegionGroup.RestOfWorld, false);
        }

        /// <summary>
        /// Returns the clean full English country name for UI display (stripping internal policy tags like "(FVEY)" or "(US)").
        /// Example: "KR" -> "South Korea", "GB" -> "United Kingdom", "CA" -> "Canada", "LAN" -> "Local Network".
        /// </summary>
        public static string GetCleanFullCountryName(string code, string fallbackName = null)
        {
            string rawCode = (code ?? "").Trim().ToUpperInvariant();
            if (rawCode == "UK") rawCode = "GB";
            if (string.IsNullOrEmpty(rawCode) || rawCode == "--" || rawCode == "—")
            {
                return !string.IsNullOrWhiteSpace(fallbackName) && fallbackName != "--" && fallbackName != "Unknown"
                    ? StripCountryPolicySuffix(fallbackName)
                    : "—";
            }
            if (rawCode == "LAN") return "Local Network";
            if (rawCode == "LO") return "Loopback";
            if (rawCode == "EU") return "European Union";
            if (rawCode == "UN") return "United Nations";

            CountryMeta meta;
            if (Map.TryGetValue(rawCode, out meta) && !string.IsNullOrEmpty(meta.Name))
            {
                return StripCountryPolicySuffix(meta.Name);
            }
            if (!string.IsNullOrWhiteSpace(fallbackName) &&
                !string.Equals(fallbackName.Trim(), rawCode, StringComparison.OrdinalIgnoreCase))
            {
                return StripCountryPolicySuffix(fallbackName);
            }
            return rawCode;
        }

        private static string StripCountryPolicySuffix(string name)
        {
            if (string.IsNullOrEmpty(name)) return "";
            string s = name.Trim();
            int fveyIdx = s.IndexOf(" (FVEY)", StringComparison.OrdinalIgnoreCase);
            if (fveyIdx > 0) s = s.Substring(0, fveyIdx).Trim();
            int usIdx = s.IndexOf(" (US)", StringComparison.OrdinalIgnoreCase);
            if (usIdx > 0) s = s.Substring(0, usIdx).Trim();
            return s;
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

        private static readonly HashSet<string> CommercialGenericCcTlds = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "io", "ai", "co", "tv", "me", "gg", "sh", "fm", "to", "cc", "vc", "ws", "la", "ac", "im", "ly",
            "ms", "vg", "ky", "bm", "gi", "tc",
            "us", "gov", "mil", "edu", "com", "net", "org", "int", "arpa", "info", "biz", "name", "pro",
            "xyz", "online", "site", "tech", "store", "app", "dev", "cloud", "page", "goog", "google", "gle",
            "youtube", "local", "lan", "internal", "localhost", "invalid", "test", "example"
        };

        /// <summary>
        /// Returns true strictly for USA, US Federal Territories (PR, GU, VI, MP, AS, UM),
        /// and FVEY Allies (CA, GB, AU, NZ).
        /// </summary>
        public static bool IsTrustedUsOrFveyCountry(string code)
        {
            if (string.IsNullOrEmpty(code)) return false;
            string norm = code.Trim().ToUpperInvariant();
            if (norm == "UK") norm = "GB";
            CountryMeta meta;
            if (Map.TryGetValue(norm, out meta))
            {
                return meta.Group == RegionGroup.FveyAlly;
            }
            return false;
        }

        /// <summary>
        /// Extracts a sovereign non-US / non-FVEY country code from a domain ccTLD (ignoring generic/commercial TLDs
        /// like .com, .io, .ai, .co, .dev and ignoring US/Territory/FVEY ccTLDs). Returns "" when trusted/generic.
        /// </summary>
        public static string ExtractNonFveyDomainCountry(string domain)
        {
            if (string.IsNullOrWhiteSpace(domain)) return "";
            string clean = domain.Trim().TrimEnd('.').ToLowerInvariant();
            int sp = clean.IndexOf(' ');
            if (sp > 0) clean = clean.Substring(0, sp).Trim();
            if (clean.StartsWith("*.")) clean = clean.Substring(2);
            if (clean.IndexOf('.') < 0 || clean.EndsWith(".arpa", StringComparison.Ordinal)) return "";

            System.Net.IPAddress ipDummy;
            if (System.Net.IPAddress.TryParse(clean, out ipDummy)) return "";

            if (clean == "aliyuncs.com" || clean == "aliyun.com" || clean == "alidns.com" ||
                clean.EndsWith(".aliyuncs.com", StringComparison.Ordinal) ||
                clean.EndsWith(".aliyun.com", StringComparison.Ordinal) ||
                clean.EndsWith(".alidns.com", StringComparison.Ordinal))
            {
                return "CN";
            }

            int lastDot = clean.LastIndexOf('.');
            if (lastDot < 0 || lastDot + 1 >= clean.Length) return "";
            string tld = clean.Substring(lastDot + 1);
            if (CommercialGenericCcTlds.Contains(tld)) return "";
            if (tld == "uk") return ""; // United Kingdom = FVEY
            if (tld == "su" || tld == "xn--p1ai") return "RU";
            if (tld == "xn--fiqs8s" || tld == "xn--fiqz9s") return "CN";
            if (tld == "xn--mgba3a4f16a") return "IR";
            if (tld == "eu") return "EU";

            if (tld.Length == 2 && char.IsLetter(tld[0]) && char.IsLetter(tld[1]))
            {
                string cc = tld.ToUpperInvariant();
                if (IsTrustedUsOrFveyCountry(cc)) return "";
                return cc;
            }
            return "";
        }

        /// <summary>
        /// Medium-threat "Logged" classification: unblocked public traffic whose IP or sovereign domain
        /// is outside the USA, US Territories, and FVEY countries (or explicitly flagged MONITOR / LOGGED).
        /// </summary>
        public static bool IsMediumThreatNonFveyFlow(string countryCode, string domain, string verdict)
        {
            if (string.Equals(verdict, "BLOCKED", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(verdict, "WOULD-BLOCK", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            string cc = (countryCode ?? "").Trim().ToUpperInvariant();
            if (cc == "LAN" || Lookup(cc).Group == RegionGroup.LocalLan)
            {
                return false;
            }

            if (string.Equals(verdict, "LOGGED", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(verdict, "MONITOR", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            if (!string.IsNullOrEmpty(cc) && cc != "--" && !IsTrustedUsOrFveyCountry(cc))
            {
                return true;
            }

            if (!string.IsNullOrEmpty(ExtractNonFveyDomainCountry(domain)))
            {
                return true;
            }

            return false;
        }

        /// <summary>
        /// Reconciles historical or rolling-upgrade connection records that were previously stamped LOGGED
        /// solely due to a commercial vanity ccTLD (such as Microsoft's .ms domains on a US IP) while keeping
        /// genuine foreign-IP, high-risk CA, and monitor-alert flows marked LOGGED.
        /// </summary>
        public static void ReconcileTrustedDomainVerdict(ConnectionRecord c)
        {
            if (c == null) return;
            if (!string.Equals(c.Verdict, "LOGGED", StringComparison.OrdinalIgnoreCase)) return;
            if (!IsTrustedUsOrFveyCountry(c.CountryCode)) return;
            if (!string.IsNullOrEmpty(ExtractNonFveyDomainCountry(c.Domain))) return;

            string rsn = (c.Reason ?? "").Trim();
            if (rsn.IndexOf("Untrusted CA", StringComparison.OrdinalIgnoreCase) >= 0) return;
            if (rsn.StartsWith("Non-FVEY Domain (", StringComparison.OrdinalIgnoreCase) ||
                string.IsNullOrEmpty(rsn) ||
                string.Equals(rsn, "FVEY Ally (Trusted)", StringComparison.OrdinalIgnoreCase))
            {
                c.Verdict = "ALLOWED";
                c.Reason = "FVEY Ally (Trusted)";
            }
        }

        public static readonly string[] DefaultBlockedAdDomains = new string[]
        {
            // Google / DoubleClick Ad & Syndication Networks
            "doubleclick.net", "googlesyndication.com", "googleadservices.com",
            "adservice.google.com", "2mdn.net", "admob.com", "adsensecustomsearchads.com",
            // Programmatic RTB Exchanges & Malvertising Brokers
            "adnxs.com", "rubiconproject.com", "pubmatic.com", "criteo.com", "criteo.net",
            "openx.net", "adsrvr.org", "casalemedia.com", "indexww.com", "3lift.com",
            "smartadserver.com", "adform.net", "adform.com", "bidswitch.net", "mediamath.com",
            "mathtag.com", "sharethrough.com", "teads.tv", "yieldmo.com", "sovrn.com",
            "lijit.com", "gumgum.com", "kargo.com", "spotxchange.com", "spotx.tv",
            "fwmrm.net", "contextweb.com", "sonobi.com", "zemanta.com", "revcontent.com",
            // Native Chumbox, Pop-Under & High-Risk Ad Networks
            "taboola.com", "outbrain.com", "mgid.com", "popads.net", "popcash.net",
            "propellerads.com", "adcash.com", "exoclick.com", "trafficjunky.net", "juicyads.com",
            "hilltopads.net", "clickadu.com", "adsterra.com", "zeroredirect1.com", "tsyndicate.com",
            "adriver.ru", "adfox.ru", "yandexadexchange.net",
            // Retail, Search & Social Ad-Only Delivery Endpoints (Never blocks main sites)
            "amazon-adsystem.com", "advertising.com", "ads.yahoo.com", "adtech.de", "adtechus.com",
            "bat.bing.com", "ads.msn.com", "rad.msn.com", "ads.linkedin.com",
            "ads-api.twitter.com", "ads-twitter.com", "an.facebook.com",
            "ads.tiktok.com", "business-api.tiktok.com", "ads.pinterest.com", "ads.reddit.com",
            // Ad Verification, Beacons & Ad-Tracking Pixels
            "adsafeprotected.com", "moatads.com", "moatpixel.com", "doubleverify.com",
            "scorecardresearch.com", "quantserve.com", "quantcount.com", "krxd.net",
            "bluekai.com", "demdex.net", "everesttech.net", "serving-sys.com", "flashtalking.com",
            "innovid.com", "celtra.com", "adroll.com", "rlcdn.com", "tapad.com",
            "agkn.com", "turn.com", "eyeota.net", "lotame.com", "crwdcntrl.net",
            "mookie1.com", "adlightning.com", "confiant.com",
            // Mobile / SDK / In-App Ad Networks
            "adcolony.com", "applovin.com", "applvn.com", "vungle.com", "chartboost.com",
            "unityads.unity3d.com", "inmobi.com", "ironsrc.com", "smaato.net", "fyber.com",
            "inner-active.mobi", "mopub.com"
        };

        public static readonly string[] DefaultAdPolicyPreSeedHosts = new string[]
        {
            "doubleclick.net", "googleads.g.doubleclick.net", "stats.g.doubleclick.net",
            "ad.doubleclick.net", "cm.g.doubleclick.net", "fls.doubleclick.net",
            "googlesyndication.com", "pagead2.googlesyndication.com", "tpc.googlesyndication.com",
            "googleadservices.com", "www.googleadservices.com", "adservice.google.com",
            "2mdn.net", "s0.2mdn.net", "adnxs.com", "ib.adnxs.com",
            "rubiconproject.com", "fastlane.rubiconproject.com", "pubmatic.com", "ads.pubmatic.com",
            "criteo.com", "gum.criteo.com", "openx.net", "rtb.openx.net",
            "adsrvr.org", "match.adsrvr.org", "casalemedia.com", "as-sec.casalemedia.com",
            "taboola.com", "trc.taboola.com", "outbrain.com", "widgets.outbrain.com",
            "amazon-adsystem.com", "aax.amazon-adsystem.com", "adsafeprotected.com", "pixel.adsafeprotected.com",
            "moatads.com", "z.moatads.com", "scorecardresearch.com", "sb.scorecardresearch.com",
            "quantserve.com", "pixel.quantserve.com", "smartadserver.com", "adform.net",
            "3lift.com", "tlx.3lift.com", "teads.tv", "mgid.com",
            "popads.net", "propellerads.com", "bat.bing.com", "ads.yahoo.com", "advertising.com"
        };

        public static readonly string[] EssentialNonAdGuardHosts = new string[]
        {
            "google.com", "www.google.com", "mail.google.com", "accounts.google.com",
            "googleapis.com", "www.googleapis.com", "oauth2.googleapis.com", "gstatic.com", "www.gstatic.com",
            "youtube.com", "www.youtube.com", "dns.google",
            "microsoft.com", "www.microsoft.com", "login.microsoftonline.com", "login.live.com",
            "windowsupdate.com", "msocsp.com", "bing.com", "www.bing.com",
            "discord.com", "discordapp.com", "discord.gg", "gateway.discord.gg",
            "github.com", "api.github.com", "githubusercontent.com",
            "huggingface.co", "virustotal.com", "cloudflare-dns.com", "one.one.one.one"
        };

        public static bool IsEssentialNonAdGuardDomain(string domain)
        {
            if (string.IsNullOrWhiteSpace(domain)) return false;
            string clean = domain.Trim().TrimEnd('.').ToLowerInvariant();
            if (clean.Length < 4) return false;
            // Never classify an explicit ad subdomain (e.g. adservice.google.com, bat.bing.com) as a protected non-ad guard!
            if (MatchBlockedAdDomain(clean) != null) return false;

            for (int i = 0; i < EssentialNonAdGuardHosts.Length; i++)
            {
                string g = EssentialNonAdGuardHosts[i];
                if (string.Equals(clean, g, StringComparison.OrdinalIgnoreCase) ||
                    clean.EndsWith("." + g, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
            return false;
        }

        private static readonly HashSet<string> DefaultBlockedAdDomainsSet =
            new HashSet<string>(DefaultBlockedAdDomains, StringComparer.OrdinalIgnoreCase);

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

        /// <summary>
        /// Exact dot-boundary O(1) label-walk matcher against built-in Ad & Malvertising networks
        /// (e.g. "googleads.g.doubleclick.net" -> "doubleclick.net"; "notdoubleclick.net" -> null).
        /// </summary>
        public static string MatchBlockedAdDomain(string domain)
        {
            if (string.IsNullOrWhiteSpace(domain)) return null;
            string clean = domain.Trim().TrimEnd('.').ToLowerInvariant();
            if (clean.StartsWith(".", StringComparison.Ordinal)) clean = clean.Substring(1);
            if (clean.Length < 4 || clean.IndexOf('.') < 0) return null;

            string cursor = clean;
            while (true)
            {
                if (DefaultBlockedAdDomainsSet.Contains(cursor))
                {
                    return cursor;
                }
                int dot = cursor.IndexOf('.');
                if (dot < 0 || dot + 1 >= cursor.Length) break;
                cursor = cursor.Substring(dot + 1);
                if (cursor.IndexOf('.') < 0) break;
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
            if (s.Length > InputSecurityGuard.MaxPathInputLength)
            {
                errorMessage = string.Format("Input exceeds maximum permitted length ({0} characters).", InputSecurityGuard.MaxPathInputLength);
                return false;
            }
            string hazardReason;
            if (InputSecurityGuard.ContainsShellOrRedirectionSyntax(s, true, out hazardReason))
            {
                errorMessage = hazardReason;
                return false;
            }

            // Strip optional http:// or https:// and path if operator pasted a URL
            if (s.StartsWith("http://", StringComparison.OrdinalIgnoreCase) || s.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            {
                Uri uri;
                if (Uri.TryCreate(s, UriKind.Absolute, out uri) && !string.IsNullOrEmpty(uri.Host))
                {
                    s = uri.Host.Trim();
                }
                else
                {
                    errorMessage = "Malformed URL target.";
                    return false;
                }
            }

            if (InputSecurityGuard.IsNonCanonicalIpv4Encoding(s))
            {
                errorMessage = "Ambiguous non-canonical IPv4 encoding (octal, hex, or integer IP) is rejected for security.";
                return false;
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
            string strictDom;
            string domErr;
            if (InputSecurityGuard.IsStrictDomainOrTld(s, true, out strictDom, out domErr))
            {
                kind = "Domain";
                normalizedValue = strictDom;
                return true;
            }
            if (string.Equals(s.Trim().TrimEnd('.'), "localhost", StringComparison.OrdinalIgnoreCase))
            {
                errorMessage = "Refusing to block localhost.";
                return false;
            }

            errorMessage = "Unrecognized IP, CIDR, IP range, or domain.";
            return false;
        }

        public static bool ValidateAllowlistEntryInput(string requestedKind, string rawValue, out string normalizedKind, out string normalizedValue, out string errorMessage)
        {
            normalizedKind = null;
            normalizedValue = null;
            errorMessage = null;

            string val = (rawValue ?? "").Trim();
            if (string.IsNullOrEmpty(val))
            {
                errorMessage = "Allowlist target cannot be empty.";
                return false;
            }
            if (val.Length > InputSecurityGuard.MaxUiTargetLength)
            {
                errorMessage = "Allowlist target exceeds maximum permitted length.";
                return false;
            }
            string hazardErr;
            if (InputSecurityGuard.ContainsShellOrRedirectionSyntax(val, true, out hazardErr))
            {
                errorMessage = hazardErr;
                return false;
            }

            string k = (requestedKind ?? "Ip").Trim();
            if (string.Equals(k, "Ip", StringComparison.OrdinalIgnoreCase))
            {
                if (InputSecurityGuard.IsNonCanonicalIpv4Encoding(val))
                {
                    errorMessage = "Non-canonical IPv4 encoding (octal, hex, or integer IP) is rejected.";
                    return false;
                }
                IPAddress ip;
                if (!IPAddress.TryParse(val.Trim('[', ']'), out ip))
                {
                    errorMessage = "Invalid IPv4 or IPv6 address.";
                    return false;
                }
                ip = GeoIpDatabase.UnwrapIpv4Mapped(ip);
                if (ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any))
                {
                    errorMessage = "Refusing wildcard 0.0.0.0 / :: allowlist rule.";
                    return false;
                }
                normalizedKind = "Ip";
                normalizedValue = ip.ToString();
                return true;
            }
            if (string.Equals(k, "Cidr", StringComparison.OrdinalIgnoreCase))
            {
                uint lo4, hi4;
                int pfx4;
                string canon4;
                if (TryParseIpv4CidrWithPrefix(val, out lo4, out hi4, out pfx4, out canon4))
                {
                    if (pfx4 < 8)
                    {
                        errorMessage = "Refusing overly broad IPv4 allowlist CIDR (< /8).";
                        return false;
                    }
                    normalizedKind = "Cidr";
                    normalizedValue = canon4;
                    return true;
                }
                byte[] lo6, hi6;
                int pfx6;
                string canon6;
                if (TryParseIpv6CidrWithPrefix(val, out lo6, out hi6, out pfx6, out canon6))
                {
                    if (pfx6 < 16)
                    {
                        errorMessage = "Refusing overly broad IPv6 allowlist CIDR (< /16).";
                        return false;
                    }
                    normalizedKind = "Cidr";
                    normalizedValue = canon6;
                    return true;
                }
                errorMessage = "Invalid CIDR subnet.";
                return false;
            }
            if (string.Equals(k, "IpRange", StringComparison.OrdinalIgnoreCase))
            {
                uint rLo, rHi;
                string canonRange;
                if (!TryParseIpv4Range(val, out rLo, out rHi, out canonRange))
                {
                    errorMessage = "Invalid IPv4 start-end range.";
                    return false;
                }
                if (rLo == 0u && rHi == 0xFFFFFFFFu)
                {
                    errorMessage = "Refusing full 0.0.0.0-255.255.255.255 wildcard allowlist range.";
                    return false;
                }
                normalizedKind = "IpRange";
                normalizedValue = canonRange;
                return true;
            }
            if (string.Equals(k, "Domain", StringComparison.OrdinalIgnoreCase))
            {
                string normDom, domErr;
                if (!InputSecurityGuard.IsStrictDomainOrTld(val, true, out normDom, out domErr))
                {
                    errorMessage = domErr;
                    return false;
                }
                normalizedKind = "Domain";
                normalizedValue = normDom;
                return true;
            }
            if (string.Equals(k, "Process", StringComparison.OrdinalIgnoreCase))
            {
                if (val == "*" || val.Contains("*") || val.Contains("?"))
                {
                    errorMessage = "Wildcards are not permitted in Process allowlist rules.";
                    return false;
                }
                string fileName = Path.GetFileName(val);
                if (string.IsNullOrWhiteSpace(fileName) || InputSecurityGuard.IsReservedWindowsDeviceName(val))
                {
                    errorMessage = "Invalid process executable name or path.";
                    return false;
                }
                normalizedKind = "Process";
                normalizedValue = val;
                return true;
            }

            errorMessage = "Unsupported allowlist rule type.";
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

        [ScriptIgnore]
        public string DisplayCreated
        {
            get { return UserDisplaySettings.Current.FormatRecordDateTime(null, CreatedLocal, null); }
        }
    }

    public sealed class LanPeerRecord : INotifyPropertyChanged
    {
        private bool _isRowChecked;
        private string _verdict = "ALLOWED";

        public event PropertyChangedEventHandler PropertyChanged;

        public string PeerIp { get; set; }
        public string MacAddress { get; set; }
        public string ScopeBadge { get; set; }     // "LAN", "CONTAINER / VM", "VPN"
        public string InterfaceName { get; set; }
        public string FirewallProfile { get; set; }
        public string NeighborState { get; set; }  // "ACTIVE SESSION", "REACHABLE", "PERMANENT", "RECENT"
        public string ActiveServices { get; set; } // e.g. "RDP (TCP/3389, UDP/3389)" or "ARP / NDP Neighbor"
        public string Direction { get; set; }
        public string ProcessSummary { get; set; }
        public bool IsIgnoredNoise { get; set; }

        public string Verdict
        {
            get { return string.IsNullOrEmpty(_verdict) ? "ALLOWED" : _verdict; }
            set
            {
                string next = string.IsNullOrEmpty(value) ? "ALLOWED" : value;
                if (!string.Equals(_verdict, next, StringComparison.Ordinal))
                {
                    _verdict = next;
                    PropertyChangedEventHandler h = PropertyChanged;
                    if (h != null) h(this, new PropertyChangedEventArgs("Verdict"));
                }
            }
        }

        [ScriptIgnore]
        public bool IsRowChecked
        {
            get { return _isRowChecked; }
            set
            {
                if (_isRowChecked != value)
                {
                    _isRowChecked = value;
                    PropertyChangedEventHandler h = PropertyChanged;
                    if (h != null) h(this, new PropertyChangedEventArgs("IsRowChecked"));
                }
            }
        }

        [ScriptIgnore]
        public string SelectionKey
        {
            get { return (PeerIp ?? "") + "|" + (InterfaceName ?? ""); }
        }

        [ScriptIgnore]
        public string DomainRegistrationSummary
        {
            get { return DomainInfrastructureResolver.GetFastOrQueueAsync("", PeerIp).RegistrationSummary; }
        }

        [ScriptIgnore]
        public string AuthoritativeDnsSummary
        {
            get { return DomainInfrastructureResolver.GetFastOrQueueAsync("", PeerIp).AuthoritativeDnsSummary; }
        }

        [ScriptIgnore]
        public string WebHostingSummary
        {
            get { return DomainInfrastructureResolver.GetFastOrQueueAsync("", PeerIp).WebHostingSummary; }
        }

        [ScriptIgnore]
        public string DomainInfraTooltip
        {
            get { return DomainInfrastructureResolver.GetFastOrQueueAsync("", PeerIp).BuildFullThreeLayerReportText(); }
        }
    }

    public sealed class SecurityPolicyConfig
    {
        public bool EnforcementEnabled { get; set; }
        public bool EmergencyLockdownActive { get; set; }
        public string EmergencyLockdownSinceUtcIso { get; set; }
        public string MonitorOnlyUntilUtcIso { get; set; }
        public string LastAckUtcIso { get; set; }
        public bool BlockChina { get; set; }
        public bool BlockRussia { get; set; }
        public bool BlockIran { get; set; }
        public bool BlockMiddleEast { get; set; }
        public bool BlockAsiaPacific { get; set; }
        public bool BlockDisallowedDomains { get; set; }
        public bool BlockAdDomains { get; set; }
        public Dictionary<string, bool> CountryOverrides { get; set; }
        public List<CustomRegionPolicy> CustomRegions { get; set; }
        public List<AllowlistEntry> Allowlist { get; set; }
        public List<AllowlistEntry> Blocklist { get; set; }
        public List<IgnoreRuleEntry> IgnoredRules { get; set; }
        public bool EnableHighRiskPublicPortTripwire { get; set; }
        public List<string> HighRiskPublicPortAllowlist { get; set; }
        public string SandboxedLlamaExePath { get; set; }

        public SecurityPolicyConfig()
        {
            EnforcementEnabled = true;
            EmergencyLockdownActive = false;
            EmergencyLockdownSinceUtcIso = null;
            MonitorOnlyUntilUtcIso = null;
            LastAckUtcIso = null;
            BlockChina = true;
            BlockRussia = true;
            BlockIran = true;
            BlockMiddleEast = true;
            BlockAsiaPacific = true;
            BlockDisallowedDomains = true;
            BlockAdDomains = true;
            CountryOverrides = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
            CustomRegions = new List<CustomRegionPolicy>();
            Allowlist = new List<AllowlistEntry>();
            Blocklist = new List<AllowlistEntry>();
            IgnoredRules = new List<IgnoreRuleEntry>();
            EnableHighRiskPublicPortTripwire = true;
            HighRiskPublicPortAllowlist = new List<string>();
            SandboxedLlamaExePath = null;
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
            if (BlockAdDomains)
            {
                string adBuiltin = CountryCatalog.MatchBlockedAdDomain(domain);
                if (adBuiltin != null) return adBuiltin;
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

        public static string FormatDomainPolicyReason(string matchedRule, bool dnsSinkholeContext)
        {
            if (!string.IsNullOrEmpty(matchedRule) && CountryCatalog.MatchBlockedAdDomain(matchedRule) != null)
            {
                return "Ad Domain Policy (" + matchedRule + ")";
            }
            return (dnsSinkholeContext ? "Disallowed TLD (" : "Blocked TLD (") + (matchedRule ?? "") + ")";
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
            if (!MatchesRuleList(Blocklist, processPath, processName, remoteIp, domain, utcNow))
                return false;

            // If blocked ONLY by a broader parent Domain rule (e.g. "g.doubleclick.net" or "example.org")
            // while Allowlist contains a strictly more-specific subdomain rule (e.g. "stats.g.doubleclick.net" or "safe.example.org"),
            // honor the operator's more-specific subdomain Allow rule without deleting the parent Block rule!
            if (!string.IsNullOrWhiteSpace(domain) &&
                !MatchesNonDomainRuleList(Blocklist, processPath, processName, remoteIp, utcNow))
            {
                int maxBlockDomLen = GetMaxMatchedDomainRuleLength(Blocklist, domain, utcNow);
                int maxAllowDomLen = GetMaxMatchedDomainRuleLength(Allowlist, domain, utcNow);
                if (maxBlockDomLen > 0 && maxAllowDomLen > maxBlockDomLen)
                {
                    return false;
                }
            }
            return true;
        }

        public bool IsAllowlisted(string processPath, string processName, string remoteIp, string domain, DateTime utcNow)
        {
            return MatchesRuleList(Allowlist, processPath, processName, remoteIp, domain, utcNow);
        }

        private static bool MatchesNonDomainRuleList(List<AllowlistEntry> list, string processPath, string processName, string remoteIp, DateTime utcNow)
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
            }
            return false;
        }

        private static int GetMaxMatchedDomainRuleLength(List<AllowlistEntry> list, string domain, DateTime utcNow)
        {
            int maxLen = 0;
            if (list == null || list.Count == 0 || string.IsNullOrWhiteSpace(domain)) return 0;
            for (int i = 0; i < list.Count; i++)
            {
                AllowlistEntry e = list[i];
                if (e == null || string.IsNullOrWhiteSpace(e.Value) || e.IsExpired(utcNow)) continue;
                if (!string.Equals(e.Kind, "Domain", StringComparison.OrdinalIgnoreCase)) continue;
                string v = e.Value.Trim().TrimStart('.').TrimEnd('.');
                if (v.Length > maxLen && NetworkRuleMatcher.MatchesDomainRule(e.Value.Trim(), domain))
                {
                    maxLen = v.Length;
                }
            }
            return maxLen;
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
                if (raw.IndexOf("\"BlockAdDomains\"", StringComparison.OrdinalIgnoreCase) < 0)
                    parsed.BlockAdDomains = true;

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
        public string FastRawLineMustContainToken { get; set; }
        public int FastRawLineAltProcessId { get; set; }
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
        private bool _isRowChecked;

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

        [ScriptIgnore]
        public string DisplayTime
        {
            get { return UserDisplaySettings.Current.FormatRecordTime(TimestampUtcIso, DateTimeLocal, TimestampLocal); }
        }

        [ScriptIgnore]
        public string DisplayDateTime
        {
            get { return UserDisplaySettings.Current.FormatRecordDateTime(TimestampUtcIso, DateTimeLocal, TimestampLocal); }
        }

        public void NotifyTimestampFormatChanged()
        {
            Notify("DisplayTime");
            Notify("DisplayDateTime");
        }
        public string Direction { get; set; }     // OUT or IN
        public string Protocol { get; set; }      // TCP, UDP, TCP6, UDP6
        public string ServiceLabel { get; set; }  // e.g. HTTPS (443), DNS (53), SMB (445)
        public string LocalEndpoint { get; set; }
        public string SourceEndpoint { get; set; }      // SRC IP:Port
        public string DestinationEndpoint { get; set; } // DST IP:Port
        public string RemoteIp { get; set; }
        public int RemotePort { get; set; }

        [ScriptIgnore]
        public bool CanWhoisSource
        {
            get
            {
                string ip;
                return WhoisLookupHelper.TryExtractPublicWhoisIp(SourceEndpoint, RemoteIp, CountryCode, out ip);
            }
        }

        [ScriptIgnore]
        public bool CanWhoisDestination
        {
            get
            {
                string ip;
                return WhoisLookupHelper.TryExtractPublicWhoisIp(DestinationEndpoint, RemoteIp, CountryCode, out ip);
            }
        }

        public string Domain
        {
            get { return _domain; }
            set
            {
                if (_domain != value)
                {
                    _domain = value;
                    Notify("Domain");
                    Notify("DomainRegistrationSummary");
                    Notify("AuthoritativeDnsSummary");
                    Notify("WebHostingSummary");
                    Notify("DomainInfraTooltip");
                }
            }
        }

        [ScriptIgnore]
        public string DomainRegistrationSummary
        {
            get { return DomainInfrastructureResolver.GetFastOrQueueAsync(_domain, RemoteIp).RegistrationSummary; }
        }

        [ScriptIgnore]
        public string AuthoritativeDnsSummary
        {
            get { return DomainInfrastructureResolver.GetFastOrQueueAsync(_domain, RemoteIp).AuthoritativeDnsSummary; }
        }

        [ScriptIgnore]
        public string WebHostingSummary
        {
            get { return DomainInfrastructureResolver.GetFastOrQueueAsync(_domain, RemoteIp).WebHostingSummary; }
        }

        [ScriptIgnore]
        public string DomainInfraTooltip
        {
            get { return DomainInfrastructureResolver.GetFastOrQueueAsync(_domain, RemoteIp).BuildFullThreeLayerReportText(); }
        }

        public void NotifyDomainInfrastructureUpdated()
        {
            Notify("DomainRegistrationSummary");
            Notify("AuthoritativeDnsSummary");
            Notify("WebHostingSummary");
            Notify("DomainInfraTooltip");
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

        [ScriptIgnore]
        public bool IsRowChecked
        {
            get { return _isRowChecked; }
            set { if (_isRowChecked != value) { _isRowChecked = value; Notify("IsRowChecked"); } }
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

    public sealed class FirewallEventRecord : INotifyPropertyChanged
    {
        private bool _isRowChecked;

        public event PropertyChangedEventHandler PropertyChanged;

        private void Notify(string prop)
        {
            PropertyChangedEventHandler h = PropertyChanged;
            if (h != null) h(this, new PropertyChangedEventArgs(prop));
        }

        [ScriptIgnore]
        public bool IsRowChecked
        {
            get { return _isRowChecked; }
            set { if (_isRowChecked != value) { _isRowChecked = value; Notify("IsRowChecked"); } }
        }

        public long Sequence { get; set; }
        public string TimestampUtcIso { get; set; }
        public string TimestampLocal { get; set; }

        [ScriptIgnore]
        public string DisplayTime
        {
            get { return UserDisplaySettings.Current.FormatRecordTime(TimestampUtcIso, TimestampLocal, TimestampLocal); }
        }

        [ScriptIgnore]
        public string DisplayDateTime
        {
            get { return UserDisplaySettings.Current.FormatRecordDateTime(TimestampUtcIso, TimestampLocal, TimestampLocal); }
        }
        public string Direction { get; set; }
        public string Protocol { get; set; }
        public string SourceEndpoint { get; set; }
        public string DestinationEndpoint { get; set; }
        public string RemoteIp { get; set; }
        public int RemotePort { get; set; }

        [ScriptIgnore]
        public bool CanWhoisSource
        {
            get
            {
                string ip;
                return WhoisLookupHelper.TryExtractPublicWhoisIp(SourceEndpoint, RemoteIp, CountryCode, out ip);
            }
        }

        [ScriptIgnore]
        public bool CanWhoisDestination
        {
            get
            {
                string ip;
                return WhoisLookupHelper.TryExtractPublicWhoisIp(DestinationEndpoint, RemoteIp, CountryCode, out ip);
            }
        }
        public string Domain { get; set; }

        [ScriptIgnore]
        public string DomainRegistrationSummary
        {
            get { return DomainInfrastructureResolver.GetFastOrQueueAsync(Domain, RemoteIp).RegistrationSummary; }
        }

        [ScriptIgnore]
        public string AuthoritativeDnsSummary
        {
            get { return DomainInfrastructureResolver.GetFastOrQueueAsync(Domain, RemoteIp).AuthoritativeDnsSummary; }
        }

        [ScriptIgnore]
        public string WebHostingSummary
        {
            get { return DomainInfrastructureResolver.GetFastOrQueueAsync(Domain, RemoteIp).WebHostingSummary; }
        }

        [ScriptIgnore]
        public string DomainInfraTooltip
        {
            get { return DomainInfrastructureResolver.GetFastOrQueueAsync(Domain, RemoteIp).BuildFullThreeLayerReportText(); }
        }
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
        public int HitCount { get; set; }
        public bool ShowBlockButton { get; set; }
        public bool ShowAllowButton { get; set; }

        public FirewallEventRecord()
        {
            HitCount = 1;
        }

        public FirewallEventRecord Clone()
        {
            return new FirewallEventRecord
            {
                Sequence = Sequence,
                TimestampUtcIso = TimestampUtcIso,
                TimestampLocal = TimestampLocal,
                Direction = Direction,
                Protocol = Protocol,
                SourceEndpoint = SourceEndpoint,
                DestinationEndpoint = DestinationEndpoint,
                RemoteIp = RemoteIp,
                RemotePort = RemotePort,
                Domain = Domain,
                CertStatus = CertStatus,
                TlsCertBadge = TlsCertBadge,
                CountryCode = CountryCode,
                CountryName = CountryName,
                RegionBadge = RegionBadge,
                ProcessId = ProcessId,
                ProcessDisplay = ProcessDisplay,
                ProcessPath = ProcessPath,
                SignatureBadge = SignatureBadge,
                InterfaceName = InterfaceName,
                AdapterCategory = AdapterCategory,
                FirewallProfile = FirewallProfile,
                InterfaceTooltip = InterfaceTooltip,
                IsIgnoredNoise = IsIgnoredNoise,
                Action = Action,
                Reason = Reason,
                IsOutboundBlock = IsOutboundBlock,
                IsAcked = IsAcked,
                HitCount = HitCount < 1 ? 1 : HitCount,
                ShowBlockButton = ShowBlockButton,
                ShowAllowButton = ShowAllowButton
            };
        }

        public static string StripTrailingHitCountSuffix(string reason)
        {
            if (string.IsNullOrEmpty(reason)) return "";
            string s = reason.TrimEnd();
            int idx = s.LastIndexOf(" (×", StringComparison.Ordinal);
            if (idx < 0) idx = s.LastIndexOf(" (x", StringComparison.OrdinalIgnoreCase);
            if (idx > 0 && s.EndsWith(")", StringComparison.Ordinal))
            {
                string digits = s.Substring(idx + 3, s.Length - idx - 4);
                int parsed;
                if (int.TryParse(digits, out parsed) && parsed >= 1)
                {
                    return s.Substring(0, idx).TrimEnd();
                }
            }
            return s;
        }

        public static string FormatReasonWithHitCount(string baseReason, int hitCount)
        {
            string cleanBase = StripTrailingHitCountSuffix(baseReason);
            if (string.IsNullOrEmpty(cleanBase)) cleanBase = "Firewall Block";
            return hitCount > 1 ? (cleanBase + " (×" + hitCount + ")") : cleanBase;
        }

        public static string BuildConsolidationKey(string direction, string domain, string remoteIp)
        {
            string dir = string.IsNullOrEmpty(direction) ? "OUT" : direction.Trim().ToUpperInvariant();
            string cleanDom = (domain ?? "").Trim().TrimEnd('.').ToLowerInvariant();
            int bracket = cleanDom.IndexOf(" [", StringComparison.Ordinal);
            if (bracket > 0) cleanDom = cleanDom.Substring(0, bracket).Trim();
            IPAddress dummyIp;
            if (!string.IsNullOrEmpty(cleanDom) &&
                cleanDom != "—" &&
                cleanDom != "-" &&
                cleanDom != "local-lan.internal" &&
                !IPAddress.TryParse(cleanDom, out dummyIp))
            {
                return dir + "|DOM|" + cleanDom;
            }
            string cleanIp = (remoteIp ?? "").Trim().ToLowerInvariant();
            return dir + "|IP|" + cleanIp;
        }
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

    public sealed class NetworkInterfaceDetailInfo
    {
        public string AdapterId { get; set; }
        public int InterfaceIndex { get; set; }
        public string Name { get; set; }
        public string Description { get; set; }
        public string ConnectionType { get; set; } // Ethernet, Wi-Fi, VPN Tunnel, Container / VM
        public bool IsUp { get; set; }
        public bool IsCurrentTrafficPrimary { get; set; }
        public string StatusBadge { get; set; }    // "ACTIVE TRAFFIC", "CONNECTED", "STANDBY"
        public string MacAddress { get; set; }
        public string IpAddress { get; set; }
        public string Ipv6Address { get; set; }
        public string DefaultGateway { get; set; }
        public string LinkSpeed { get; set; }
        public string FirewallProfile { get; set; }
        public bool FirewallEnabled { get; set; }
        public double RxBytesPerSec { get; set; }
        public double TxBytesPerSec { get; set; }
        public string LiveThroughputText { get; set; }
        public long RxBytes { get; set; }
        public long TxBytes { get; set; }
        public long TotalBytes { get; set; }
        public string TotalBytesText { get; set; }

        [ScriptIgnore]
        public string IpDisplay
        {
            get { return string.IsNullOrEmpty(IpAddress) ? "No IPv4" : IpAddress; }
        }

        [ScriptIgnore]
        public string SpeedDisplay
        {
            get { return string.IsNullOrEmpty(LinkSpeed) ? "—" : LinkSpeed; }
        }

        [ScriptIgnore]
        public string FirewallDisplay
        {
            get
            {
                string prof = string.IsNullOrEmpty(FirewallProfile) ? "Public" : FirewallProfile;
                return prof + (FirewallEnabled ? " · ON" : " · OFF");
            }
        }
    }

    public sealed class LlmStatusSummaryInfo
    {
        public bool ActivateLlm { get; set; }
        public string OperatingMode { get; set; } // "Stopped", "ManualSweep", "Auto"
        public bool SweepInProgress { get; set; }
        public string ActiveAgentName { get; set; }
        public int AutoIntervalMinutes { get; set; }
        public int NextAutoSweepSeconds { get; set; }
        public string ProviderDisplay { get; set; }
        public string ModelDisplay { get; set; }
        public int SuspiciousActiveCount { get; set; }
        public int BlockedByLlmCount { get; set; }
        public int AllowedByLlmCount { get; set; }
        public int IgnoredDecisionsCount { get; set; }
        public string LastSweepUtcIso { get; set; }
        public string StatusHeadline { get; set; }

        public LlmStatusSummaryInfo()
        {
            ActivateLlm = false;
            OperatingMode = "Stopped";
            ActiveAgentName = "Idle";
            AutoIntervalMinutes = 5;
            ProviderDisplay = "Not Configured";
            ModelDisplay = "—";
            LastSweepUtcIso = "";
            StatusHeadline = "LLM Defense Disabled";
        }
    }

    public sealed class TelemetrySnapshot
    {
        public string ServerVersion { get; set; }
        public string EngineMode { get; set; }
        public bool EmergencyLockdownActive { get; set; }
        public string EmergencyLockdownSinceUtcIso { get; set; }
        public bool WfpKernelActive { get; set; }
        public string WfpStatusDetail { get; set; }
        public string FirewallProfiles { get; set; }
        public string ActiveInterfaceName { get; set; }
        public string ActiveInterfaceDescription { get; set; }
        public string ActiveConnectionType { get; set; }
        public string ActiveInterfaceMac { get; set; }
        public string ActiveInterfaceLinkSpeed { get; set; }
        public string ActiveInterfaceIp { get; set; }
        public string ActiveFirewallProfile { get; set; }
        public bool ActiveProfileFirewallOn { get; set; }
        public string DataRateRxText { get; set; }
        public string DataRateTxText { get; set; }
        public string DataSpeedSummary { get; set; }
        public long ActiveInterfaceRxBytes { get; set; }
        public long ActiveInterfaceTxBytes { get; set; }
        public long ActiveInterfaceTotalBytes { get; set; }
        public string ActiveInterfaceTotalText { get; set; }
        public bool SocketEstatsActive { get; set; }
        public bool VpnTunnelDetected { get; set; }
        public string VpnAdapterName { get; set; }
        public string PublicIp { get; set; }
        public string PublicCity { get; set; }
        public string PublicRegion { get; set; }
        public string PublicRegionCode { get; set; }
        public string PublicCountryCode { get; set; }
        public string PublicCountryName { get; set; }
        public string PublicProviderOrg { get; set; }
        public string PublicIpTrustBadge { get; set; }
        public string PublicIpTrustDetail { get; set; }
        public string GeoIpSupplyChainStatus { get; set; }
        public string GeoIpBuiltUtc { get; set; }
        public int GeoIpCountriesCount { get; set; }
        public int WfpIpv4RangesInstalled { get; set; }
        public int WfpIpv6RangesInstalled { get; set; }
        public int WfpDynamicDomainIpsBlocked { get; set; }
        public string TlsEngineSummary { get; set; }
        public int TlsVerifiedDomainsCount { get; set; }
        public int MonitorRemainingSeconds { get; set; }

        public int ActiveAllowedConnections { get; set; }
        public int ActiveLanPeerCount { get; set; }
        public int ConsolidatedBlockedRowCount { get; set; }
        public long TotalTrackedSession { get; set; }
        public long TotalFlaggedNonFvey { get; set; }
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
        public List<NetworkInterfaceDetailInfo> NetworkInterfaces { get; set; }
        public SecurityPolicyConfig Policy { get; set; }
        public PqcVaultStatusInfo PqcStatus { get; set; }
        public AboutSystemMetaInfo AboutMeta { get; set; }
        public LlmStatusSummaryInfo LlmStatus { get; set; }
        public LicenseStatusSnapshotDto LicenseStatus { get; set; }

        public TelemetrySnapshot()
        {
            AllowedSparkline = new int[30];
            BlockedSparkline = new int[30];
            ActiveConnections = new List<ConnectionRecord>();
            IgnoredConnections = new List<ConnectionRecord>();
            RecentBlockedEvents = new List<FirewallEventRecord>();
            IgnoredBlockedEvents = new List<FirewallEventRecord>();
            ActiveLanPeers = new List<LanPeerRecord>();
            NetworkInterfaces = new List<NetworkInterfaceDetailInfo>();
            PqcStatus = new PqcVaultStatusInfo();
            AboutMeta = new AboutSystemMetaInfo();
            LlmStatus = new LlmStatusSummaryInfo();
        }
    }

    public sealed class ForensicRegistryEntry
    {
        public string Category { get; set; }
        public string RegistryPath { get; set; }
        public string ValueName { get; set; }
        public string ValueData { get; set; }
        public string LastModifiedLocal { get; set; }

        [ScriptIgnore]
        public string DisplayLastModified
        {
            get { return UserDisplaySettings.Current.FormatRecordDateTime(null, LastModifiedLocal, null); }
        }
    }

    public sealed class ForensicHistoryEntry
    {
        public string TimestampLocal { get; set; }
        public string Source { get; set; }
        public string Detail { get; set; }

        [ScriptIgnore]
        public string DisplayTimestamp
        {
            get { return UserDisplaySettings.Current.FormatRecordDateTime(null, TimestampLocal, null); }
        }
    }

    public sealed class ForensicBrowserUrlEntry
    {
        public string VisitTimeLocal { get; set; }
        public string StatusBadge { get; set; }
        public string AccountProfileDisplay { get; set; }
        public string BrowserName { get; set; }
        public string ProfileKey { get; set; }
        public string AccountEmail { get; set; }
        public string Url { get; set; }
        public string Host { get; set; }
        public string PageTitle { get; set; }
        public string AdAndIdSummary { get; set; }
        public string PageFrameSummary { get; set; }
        public string CorrelatedEndpoint { get; set; }

        [ScriptIgnore]
        public string DisplayVisitTime
        {
            get { return UserDisplaySettings.Current.FormatRecordDateTime(null, VisitTimeLocal, null); }
        }

        [ScriptIgnore]
        public string DomainRegistrationSummary
        {
            get { return DomainInfrastructureResolver.GetFastOrQueueAsync(!string.IsNullOrEmpty(Host) ? Host : Url, CorrelatedEndpoint).RegistrationSummary; }
        }

        [ScriptIgnore]
        public string AuthoritativeDnsSummary
        {
            get { return DomainInfrastructureResolver.GetFastOrQueueAsync(!string.IsNullOrEmpty(Host) ? Host : Url, CorrelatedEndpoint).AuthoritativeDnsSummary; }
        }

        [ScriptIgnore]
        public string WebHostingSummary
        {
            get { return DomainInfrastructureResolver.GetFastOrQueueAsync(!string.IsNullOrEmpty(Host) ? Host : Url, CorrelatedEndpoint).WebHostingSummary; }
        }

        [ScriptIgnore]
        public string DomainInfraTooltip
        {
            get { return DomainInfrastructureResolver.GetFastOrQueueAsync(!string.IsNullOrEmpty(Host) ? Host : Url, CorrelatedEndpoint).BuildFullThreeLayerReportText(); }
        }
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
        public string DetailLine3 { get; set; }
        public string Callout { get; set; }
        public string Tooltip { get; set; }
        public string FullDetailsText { get; set; }
        public string TargetDomain { get; set; }
        public string TargetIp { get; set; }
        public string CountryCode { get; set; }
        public string CountryName { get; set; }
        public string HostedCityState { get; set; }
        public string RegisteredCityState { get; set; }
        public string DnsCityState { get; set; }

        public string FormatCardCityStateLine()
        {
            string host = (HostedCityState ?? "").Trim();
            string reg = (RegisteredCityState ?? "").Trim();
            string dns = (DnsCityState ?? "").Trim();

            if (!string.IsNullOrEmpty(host) && !string.IsNullOrEmpty(reg))
            {
                if (string.Equals(host, reg, StringComparison.OrdinalIgnoreCase))
                {
                    return "City/State: " + host + " (Reg & Hosted)";
                }
                return "Hosted: " + host + "  ·  Reg: " + reg;
            }
            if (!string.IsNullOrEmpty(host))
            {
                if (!string.IsNullOrEmpty(dns) && !string.Equals(host, dns, StringComparison.OrdinalIgnoreCase))
                {
                    return "Hosted: " + host + "  ·  DNS: " + dns;
                }
                return "Hosted: " + host;
            }
            if (!string.IsNullOrEmpty(reg))
            {
                if (!string.IsNullOrEmpty(dns) && !string.Equals(reg, dns, StringComparison.OrdinalIgnoreCase))
                {
                    return "Registered: " + reg + "  ·  DNS: " + dns;
                }
                return "Registered: " + reg;
            }
            if (!string.IsNullOrEmpty(dns))
            {
                return "DNS Loc: " + dns;
            }
            return "";
        }

        private static readonly string[] NonWebsiteBinaryExtensions = new string[]
        {
            ".exe", ".dll", ".sys", ".cat", ".drv", ".ocx", ".cpl", ".scr",
            ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".tmp", ".log", ".json", ".db"
        };

        public static bool TrySanitizeTrackableWebsiteDomain(string rawCandidate, out string cleanDomain)
        {
            cleanDomain = "";
            if (string.IsNullOrWhiteSpace(rawCandidate)) return false;
            string s = rawCandidate.Trim().Trim('"', '\'', '[', ']', '(', ')');

            if (s.StartsWith("http://", StringComparison.OrdinalIgnoreCase))
            {
                s = s.Substring(7);
            }
            else if (s.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            {
                s = s.Substring(8);
            }

            int slashIdx = s.IndexOf('/');
            if (slashIdx > 0) s = s.Substring(0, slashIdx);
            int qIdx = s.IndexOf('?');
            if (qIdx > 0) s = s.Substring(0, qIdx);
            int spaceIdx = s.IndexOf(' ');
            if (spaceIdx > 0) s = s.Substring(0, spaceIdx);
            int colonIdx = s.IndexOf(':');
            if (colonIdx > 0) s = s.Substring(0, colonIdx);

            s = s.Trim().TrimEnd('.');
            if (s.IndexOf('…') >= 0) return false;
            if (s.Length < 4 || s.IndexOf('.') < 0) return false;
            if (string.Equals(s, "local-lan.internal", StringComparison.OrdinalIgnoreCase)) return false;

            IPAddress ipTest;
            if (IPAddress.TryParse(s, out ipTest)) return false;

            for (int i = 0; i < NonWebsiteBinaryExtensions.Length; i++)
            {
                if (s.EndsWith(NonWebsiteBinaryExtensions[i], StringComparison.OrdinalIgnoreCase))
                    return false;
            }

            string normDom;
            string domErr;
            if (!InputSecurityGuard.IsStrictDomainOrTld(s, false, out normDom, out domErr) || string.IsNullOrEmpty(normDom))
                return false;

            cleanDomain = normDom;
            return true;
        }

        public static bool TryExtractWebsiteOrEndpoint(ForensicGraphNode node, out string cleanDomain, out string cleanIp)
        {
            cleanDomain = "";
            cleanIp = "";
            if (node == null) return false;

            if (!string.IsNullOrWhiteSpace(node.TargetDomain))
            {
                TrySanitizeTrackableWebsiteDomain(node.TargetDomain, out cleanDomain);
            }

            if (!string.IsNullOrWhiteSpace(node.TargetIp))
            {
                IPAddress parsedTargetIp;
                if (IPAddress.TryParse(node.TargetIp.Trim(), out parsedTargetIp) &&
                    !IPAddress.IsLoopback(parsedTargetIp))
                {
                    cleanIp = GeoIpDatabase.UnwrapIpv4Mapped(parsedTargetIp).ToString();
                }
            }

            string title = (node.Title ?? "").Trim();
            if (string.IsNullOrEmpty(cleanDomain))
            {
                if (title.StartsWith("Website:", StringComparison.OrdinalIgnoreCase))
                {
                    TrySanitizeTrackableWebsiteDomain(title.Substring("Website:".Length).Trim(), out cleanDomain);
                }
                else if (title.StartsWith("Ad Frame:", StringComparison.OrdinalIgnoreCase))
                {
                    TrySanitizeTrackableWebsiteDomain(title.Substring("Ad Frame:".Length).Trim(), out cleanDomain);
                }
                else if (title.StartsWith("Endpoint:", StringComparison.OrdinalIgnoreCase) ||
                         title.StartsWith("BLOCKED:", StringComparison.OrdinalIgnoreCase))
                {
                    int colonPos = title.IndexOf(':');
                    string rest = colonPos >= 0 ? title.Substring(colonPos + 1).Trim() : title;
                    int parenOpen = rest.IndexOf('(');
                    string hostPart = parenOpen > 0 ? rest.Substring(0, parenOpen).Trim() : rest;
                    TrySanitizeTrackableWebsiteDomain(hostPart, out cleanDomain);
                }
            }

            if (string.IsNullOrEmpty(cleanDomain) && (node.Kind == "Website" || node.Kind == "AdFrame"))
            {
                string[] lines = new string[] { node.DetailLine1, node.DetailLine2, node.Tooltip };
                for (int i = 0; i < lines.Length && string.IsNullOrEmpty(cleanDomain); i++)
                {
                    string ln = lines[i] ?? "";
                    int httpIdx = ln.IndexOf("http://", StringComparison.OrdinalIgnoreCase);
                    if (httpIdx < 0) httpIdx = ln.IndexOf("https://", StringComparison.OrdinalIgnoreCase);
                    if (httpIdx >= 0)
                    {
                        string sub = ln.Substring(httpIdx);
                        int endWs = sub.IndexOfAny(new char[] { ' ', '\r', '\n', '\t', '"' });
                        if (endWs > 0) sub = sub.Substring(0, endWs);
                        TrySanitizeTrackableWebsiteDomain(sub, out cleanDomain);
                    }
                }
            }

            if (string.IsNullOrEmpty(cleanIp) &&
                (node.Kind == "NetAllowed" || node.Kind == "NetBlocked" ||
                 title.StartsWith("Endpoint:", StringComparison.OrdinalIgnoreCase) ||
                 title.StartsWith("BLOCKED:", StringComparison.OrdinalIgnoreCase)))
            {
                int pOpen = title.LastIndexOf('(');
                int pClose = title.LastIndexOf(')');
                string epCandidate = (pOpen >= 0 && pClose > pOpen + 1)
                    ? title.Substring(pOpen + 1, pClose - pOpen - 1).Trim()
                    : "";
                if (string.IsNullOrEmpty(epCandidate) && title.Contains(":"))
                {
                    int c0 = title.IndexOf(':');
                    epCandidate = title.Substring(c0 + 1).Trim();
                }
                if (!string.IsNullOrEmpty(epCandidate))
                {
                    string ipPart = epCandidate;
                    if (ipPart.StartsWith("[", StringComparison.Ordinal))
                    {
                        int rb = ipPart.IndexOf(']');
                        if (rb > 1) ipPart = ipPart.Substring(1, rb - 1);
                    }
                    else
                    {
                        int lastCol = ipPart.LastIndexOf(':');
                        if (lastCol > 0 && ipPart.IndexOf(':') == lastCol)
                        {
                            ipPart = ipPart.Substring(0, lastCol);
                        }
                    }
                    IPAddress epIp;
                    if (IPAddress.TryParse(ipPart.Trim(), out epIp) && !IPAddress.IsLoopback(epIp))
                    {
                        cleanIp = GeoIpDatabase.UnwrapIpv4Mapped(epIp).ToString();
                    }
                }
            }

            return !string.IsNullOrEmpty(cleanDomain) || !string.IsNullOrEmpty(cleanIp);
        }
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
        public string HostedPayloadPath { get; set; }
        public string HostedPayloadSha256 { get; set; }
        public string HostedPayloadSignature { get; set; }
        public bool CatalogVerified { get; set; }
        public string CatalogFileName { get; set; }
        public bool MicrosoftRootVerified { get; set; }
        public bool IsSignatureForged { get; set; }
        public string BinaryTrustSummary { get; set; }
        public string StartTriggerSummary { get; set; }
        public string HardwareCorrelationSummary { get; set; }
        public string LoadedModulesSummary { get; set; }
        public List<string> SuspiciousModules { get; set; }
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
            SuspiciousModules = new List<string>();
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
        public bool RotatePqcCheckpoints { get; set; }
        public bool WriteJsonlMirror { get; set; }
        public bool SuppressLoopbackNoise { get; set; }

        // Hardened Local Archive Mirroring
        public bool LocalArchiveEnabled { get; set; }
        public string LocalArchiveDirectory { get; set; }

        // Remote Archive & PQC + Perfect Forward Secrecy (PFS) Remote Logging Server
        public bool RemoteLoggingEnabled { get; set; }
        public bool RemoteArchiveEnabled { get; set; }
        public string RemoteEndpointUrl { get; set; }
        public string RemoteRecipientMlKem1024PublicKeyBase64 { get; set; }
        public string RemoteRecipientX25519PublicKeyBase64 { get; set; }
        public int RemoteBatchIntervalSeconds { get; set; }
        public int RemoteMaxBatchEvents { get; set; }

        public SoftwareLogPolicyConfig()
        {
            MaxSizeMb = 50;
            RetentionDays = 90;
            MaxRotations = 14;
            CompressArchives = true;
            RotatePqcCheckpoints = true;
            WriteJsonlMirror = false;
            SuppressLoopbackNoise = true;
            LocalArchiveEnabled = false;
            LocalArchiveDirectory = "";
            RemoteLoggingEnabled = false;
            RemoteArchiveEnabled = false;
            RemoteEndpointUrl = "";
            RemoteRecipientMlKem1024PublicKeyBase64 = "";
            RemoteRecipientX25519PublicKeyBase64 = "";
            RemoteBatchIntervalSeconds = 15;
            RemoteMaxBatchEvents = 100;
        }

        public SoftwareLogPolicyConfig Clone()
        {
            SoftwareLogPolicyConfig copy = new SoftwareLogPolicyConfig
            {
                MaxSizeMb = MaxSizeMb,
                RetentionDays = RetentionDays,
                MaxRotations = MaxRotations,
                CompressArchives = CompressArchives,
                RotatePqcCheckpoints = RotatePqcCheckpoints,
                WriteJsonlMirror = WriteJsonlMirror,
                SuppressLoopbackNoise = SuppressLoopbackNoise,
                LocalArchiveEnabled = LocalArchiveEnabled,
                LocalArchiveDirectory = LocalArchiveDirectory ?? "",
                RemoteLoggingEnabled = RemoteLoggingEnabled,
                RemoteArchiveEnabled = RemoteArchiveEnabled,
                RemoteEndpointUrl = RemoteEndpointUrl ?? "",
                RemoteRecipientMlKem1024PublicKeyBase64 = RemoteRecipientMlKem1024PublicKeyBase64 ?? "",
                RemoteRecipientX25519PublicKeyBase64 = RemoteRecipientX25519PublicKeyBase64 ?? "",
                RemoteBatchIntervalSeconds = RemoteBatchIntervalSeconds,
                RemoteMaxBatchEvents = RemoteMaxBatchEvents
            };
            copy.ClampValid();
            return copy;
        }

        public void ClampValid()
        {
            if (MaxSizeMb < 5) MaxSizeMb = 5;
            if (MaxSizeMb > 1000) MaxSizeMb = 1000;
            if (RetentionDays < 7) RetentionDays = 7;
            if (RetentionDays > 3650) RetentionDays = 3650;
            if (MaxRotations < 2) MaxRotations = 2;
            if (MaxRotations > 365) MaxRotations = 365;
            if (RemoteBatchIntervalSeconds < 5) RemoteBatchIntervalSeconds = 5;
            if (RemoteBatchIntervalSeconds > 300) RemoteBatchIntervalSeconds = 300;
            if (RemoteMaxBatchEvents < 10) RemoteMaxBatchEvents = 10;
            if (RemoteMaxBatchEvents > 500) RemoteMaxBatchEvents = 500;
            LocalArchiveDirectory = (LocalArchiveDirectory ?? "").Trim();
            RemoteEndpointUrl = (RemoteEndpointUrl ?? "").Trim();
            RemoteRecipientMlKem1024PublicKeyBase64 = (RemoteRecipientMlKem1024PublicKeyBase64 ?? "").Trim();
            RemoteRecipientX25519PublicKeyBase64 = (RemoteRecipientX25519PublicKeyBase64 ?? "").Trim();
        }
    }

    public sealed class PqcRemoteLogStatusInfo
    {
        public string ProtocolSuite { get; set; }
        public string TransportSuite { get; set; }
        public string StateBadge { get; set; }
        public long BatchesSent { get; set; }
        public long ArchivesSent { get; set; }
        public long EventsSent { get; set; }
        public long FailedDeliveries { get; set; }
        public long DroppedQueueEvents { get; set; }
        public int QueuedEvents { get; set; }
        public string LastDeliveryUtcIso { get; set; }
        public string LastErrorSummary { get; set; }
        public string SenderMlDsa87PublicKeyFingerprintHex { get; set; }

        public PqcRemoteLogStatusInfo()
        {
            ProtocolSuite = "X25519-MLKEM1024-HKDF512-AES256GCM-MLDSA87 (Ephemeral Per-Batch PFS)";
            TransportSuite = "HTTPS TLS 1.3 / TLS 1.2 ECDHE (Strict Cert & No-Redirect)";
            StateBadge = "DISABLED";
            BatchesSent = 0;
            ArchivesSent = 0;
            EventsSent = 0;
            FailedDeliveries = 0;
            DroppedQueueEvents = 0;
            QueuedEvents = 0;
            LastDeliveryUtcIso = "";
            LastErrorSummary = "";
            SenderMlDsa87PublicKeyFingerprintHex = "";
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
        public string GovernanceBadgeText { get; set; }

        [ScriptIgnore]
        public string DisplayUpdatedText
        {
            get { return UserDisplaySettings.Current.FormatRecordDateTime(null, UpdatedLocalText, null); }
        }
    }

    public sealed class SoftwareLogsOverviewReport
    {
        public SoftwareLogPolicyConfig Policy { get; set; }
        public long TotalActiveBytes { get; set; }
        public long TotalArchiveBytes { get; set; }
        public int TotalArchivesCount { get; set; }
        public string TotalFootprintSummary { get; set; }
        public string LocalArchiveFootprintSummary { get; set; }
        public int LocalArchiveFilesCount { get; set; }
        public long LocalArchiveTotalBytes { get; set; }
        public string SelectedFileName { get; set; }
        public string SelectedTitle { get; set; }
        public List<SoftwareLogStreamInfo> Streams { get; set; }
        public SoftwareLogStreamInfo PqcCheckpointStream { get; set; }
        public PqcRemoteLogStatusInfo RemoteStatus { get; set; }
        public List<string> TailLines { get; set; }

        public SoftwareLogsOverviewReport()
        {
            Policy = new SoftwareLogPolicyConfig();
            LocalArchiveFootprintSummary = "Local Archive: Disabled";
            Streams = new List<SoftwareLogStreamInfo>();
            RemoteStatus = new PqcRemoteLogStatusInfo();
            TailLines = new List<string>();
        }
    }
}
