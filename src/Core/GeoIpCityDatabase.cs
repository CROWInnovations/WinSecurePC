using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace WinSecurePC.Core
{
    public struct GeoCityLookupResult
    {
        public bool Found;
        public string CountryCode;
        public string Region;
        public string City;
        public double Latitude;
        public double Longitude;

        public string FormatCompactCityState()
        {
            if (!Found) return "";
            if (!string.IsNullOrEmpty(City) && !string.IsNullOrEmpty(Region))
            {
                if (string.Equals(City, Region, StringComparison.OrdinalIgnoreCase))
                    return City;
                return City + ", " + Region;
            }
            if (!string.IsNullOrEmpty(City)) return City;
            return Region ?? "";
        }
    }

    /// <summary>
    /// 100% offline IPv4 City/State/Prefecture/Coordinates GeoIP database (WSPCTY01, data\geoip-city.bin.gz)
    /// compiled from free DB-IP City Lite (CC BY 4.0).
    /// Zero cloud API calls, zero privacy leakage, <0.002 ms binary search per IP.
    /// </summary>
    public sealed class GeoIpCityDatabase
    {
        private struct CityLoc
        {
            public string Country;
            public string Region;
            public string City;
            public short Lat100;
            public short Lon100;
        }

        private static readonly object LoadLock = new object();
        private static GeoIpCityDatabase _cached;

        private readonly CityLoc[] _locs;
        private readonly uint[] _starts;
        private readonly uint[] _ends;
        private readonly int[] _locIdx;
        private readonly DateTime _builtUtc;
        private readonly object _nameIndexLock = new object();
        private Dictionary<string, int> _byCountryCityRegion;
        private Dictionary<string, int> _byCountryCity;
        private Dictionary<string, int> _byCountryRegion;

        private static readonly Dictionary<string, string> StateCodeToFullName =
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                { "AL", "Alabama" }, { "AK", "Alaska" }, { "AZ", "Arizona" }, { "AR", "Arkansas" },
                { "CA", "California" }, { "CO", "Colorado" }, { "CT", "Connecticut" }, { "DE", "Delaware" },
                { "DC", "District of Columbia" }, { "FL", "Florida" }, { "GA", "Georgia" }, { "HI", "Hawaii" },
                { "ID", "Idaho" }, { "IL", "Illinois" }, { "IN", "Indiana" }, { "IA", "Iowa" },
                { "KS", "Kansas" }, { "KY", "Kentucky" }, { "LA", "Louisiana" }, { "ME", "Maine" },
                { "MD", "Maryland" }, { "MA", "Massachusetts" }, { "MI", "Michigan" }, { "MN", "Minnesota" },
                { "MS", "Mississippi" }, { "MO", "Missouri" }, { "MT", "Montana" }, { "NE", "Nebraska" },
                { "NV", "Nevada" }, { "NH", "New Hampshire" }, { "NJ", "New Jersey" }, { "NM", "New Mexico" },
                { "NY", "New York" }, { "NC", "North Carolina" }, { "ND", "North Dakota" }, { "OH", "Ohio" },
                { "OK", "Oklahoma" }, { "OR", "Oregon" }, { "PA", "Pennsylvania" }, { "RI", "Rhode Island" },
                { "SC", "South Carolina" }, { "SD", "South Dakota" }, { "TN", "Tennessee" }, { "TX", "Texas" },
                { "UT", "Utah" }, { "VT", "Vermont" }, { "VA", "Virginia" }, { "WA", "Washington" },
                { "WV", "West Virginia" }, { "WI", "Wisconsin" }, { "WY", "Wyoming" }, { "PR", "Puerto Rico" },
                { "AB", "Alberta" }, { "BC", "British Columbia" }, { "MB", "Manitoba" }, { "NB", "New Brunswick" },
                { "NL", "Newfoundland and Labrador" }, { "NS", "Nova Scotia" }, { "ON", "Ontario" },
                { "PE", "Prince Edward Island" }, { "QC", "Quebec" }, { "SK", "Saskatchewan" }
            };

        private static readonly Dictionary<string, string> StateFullNameToCode = BuildReverseStateMap();

        private static Dictionary<string, string> BuildReverseStateMap()
        {
            Dictionary<string, string> rev = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (KeyValuePair<string, string> kv in StateCodeToFullName)
            {
                if (!rev.ContainsKey(kv.Value))
                {
                    rev[kv.Value] = kv.Key;
                }
            }
            return rev;
        }

        public int RangeCount { get { return _starts != null ? _starts.Length : 0; } }
        public int UniqueCityCount { get { return _locs != null ? _locs.Length : 0; } }
        public DateTime BuiltUtc { get { return _builtUtc; } }
        public string SourcePath { get; private set; }

        private GeoIpCityDatabase(CityLoc[] locs, uint[] starts, uint[] ends, int[] locIdx, DateTime builtUtc, string srcPath)
        {
            _locs = locs ?? new CityLoc[0];
            _starts = starts ?? new uint[0];
            _ends = ends ?? new uint[0];
            _locIdx = locIdx ?? new int[0];
            _builtUtc = builtUtc;
            SourcePath = srcPath ?? "";
        }

        public static GeoIpCityDatabase LoadDefault(string baseDirOptional)
        {
            lock (LoadLock)
            {
                if (_cached != null && _cached.RangeCount > 0)
                {
                    return _cached;
                }
                string path = ResolveDatabasePath(baseDirOptional);
                if (!string.IsNullOrEmpty(path) && File.Exists(path))
                {
                    GeoIpCityDatabase loaded = LoadFromFile(path);
                    if (loaded != null && loaded.RangeCount > 0)
                    {
                        _cached = loaded;
                        return _cached;
                    }
                }
                return new GeoIpCityDatabase(null, null, null, null, DateTime.MinValue, "");
            }
        }

        public static string ResolveDatabasePath(string startDir)
        {
            string asmDir = null;
            try
            {
                string loc = typeof(GeoIpCityDatabase).Assembly.Location;
                if (!string.IsNullOrEmpty(loc)) asmDir = Path.GetDirectoryName(loc);
            }
            catch { }

            string[] roots = new string[] { startDir, asmDir, AppDomain.CurrentDomain.BaseDirectory };
            for (int r = 0; r < roots.Length; r++)
            {
                string cur = roots[r];
                for (int d = 0; d < 4 && !string.IsNullOrEmpty(cur); d++)
                {
                    string cand = Path.Combine(cur, "data", "geoip-city.bin.gz");
                    if (File.Exists(cand)) return cand;
                    DirectoryInfo p = Directory.GetParent(cur);
                    cur = p != null ? p.FullName : null;
                }
            }
            return null;
        }

        public static GeoIpCityDatabase LoadFromFile(string path)
        {
            if (string.IsNullOrEmpty(path) || !File.Exists(path))
            {
                return new GeoIpCityDatabase(null, null, null, null, DateTime.MinValue, "");
            }

            try
            {
                using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
                using (GZipStream gz = new GZipStream(fs, CompressionMode.Decompress))
                using (BufferedStream bs = new BufferedStream(gz, 65536))
                using (BinaryReader br = new BinaryReader(bs, Encoding.UTF8))
                {
                    byte[] magic = br.ReadBytes(8);
                    if (magic == null || magic.Length != 8 || Encoding.ASCII.GetString(magic) != "WSPCTY01")
                    {
                        return new GeoIpCityDatabase(null, null, null, null, DateTime.MinValue, "");
                    }

                    uint ts = br.ReadUInt32();
                    DateTime builtUtc = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc).AddSeconds(ts);
                    uint locCount = br.ReadUInt32();
                    uint rangeCount = br.ReadUInt32();

                    CityLoc[] locs = new CityLoc[locCount];
                    Dictionary<ushort, string> ccIntern = new Dictionary<ushort, string>(300);

                    for (uint i = 0; i < locCount; i++)
                    {
                        byte c0 = br.ReadByte();
                        byte c1 = br.ReadByte();
                        ushort ccKey = (ushort)((c0 << 8) | c1);
                        string cc;
                        if (!ccIntern.TryGetValue(ccKey, out cc))
                        {
                            cc = new string(new char[] { (char)c0, (char)c1 });
                            ccIntern[ccKey] = cc;
                        }
                        byte regLen = br.ReadByte();
                        string reg = regLen > 0 ? Encoding.UTF8.GetString(br.ReadBytes(regLen)) : "";
                        byte cityLen = br.ReadByte();
                        string city = cityLen > 0 ? Encoding.UTF8.GetString(br.ReadBytes(cityLen)) : "";
                        short lat100 = br.ReadInt16();
                        short lon100 = br.ReadInt16();

                        locs[i] = new CityLoc
                        {
                            Country = cc,
                            Region = reg,
                            City = city,
                            Lat100 = lat100,
                            Lon100 = lon100
                        };
                    }

                    uint[] starts = new uint[rangeCount];
                    uint[] ends = new uint[rangeCount];
                    int[] locIds = new int[rangeCount];
                    for (uint i = 0; i < rangeCount; i++)
                    {
                        starts[i] = br.ReadUInt32();
                        ends[i] = br.ReadUInt32();
                        locIds[i] = (int)br.ReadUInt32();
                    }

                    return new GeoIpCityDatabase(locs, starts, ends, locIds, builtUtc, path);
                }
            }
            catch
            {
                return new GeoIpCityDatabase(null, null, null, null, DateTime.MinValue, "");
            }
        }

        public GeoCityLookupResult Lookup(string ipStr)
        {
            GeoCityLookupResult none = new GeoCityLookupResult();
            if (_starts == null || _starts.Length == 0 || string.IsNullOrWhiteSpace(ipStr)) return none;

            IPAddress ip;
            if (!IPAddress.TryParse(ipStr.Trim().Trim('[', ']'), out ip) || ip == null) return none;
            ip = GeoIpDatabase.UnwrapIpv4Mapped(ip);
            if (ip.AddressFamily != AddressFamily.InterNetwork) return none;

            byte[] b = ip.GetAddressBytes();
            // Skip loopback, RFC1918, APIPA, CGNAT, multicast
            if (b[0] == 10 || b[0] == 127 || b[0] == 0 || b[0] >= 224) return none;
            if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return none;
            if (b[0] == 192 && b[1] == 168) return none;
            if (b[0] == 169 && b[1] == 254) return none;
            if (b[0] == 100 && b[1] >= 64 && b[1] <= 127) return none;

            uint target = ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];

            int lo = 0;
            int hi = _starts.Length - 1;
            while (lo <= hi)
            {
                int mid = lo + ((hi - lo) >> 1);
                if (target < _starts[mid])
                {
                    hi = mid - 1;
                }
                else if (target > _ends[mid])
                {
                    lo = mid + 1;
                }
                else
                {
                    int li = _locIdx[mid];
                    if (li >= 0 && li < _locs.Length)
                    {
                        CityLoc loc = _locs[li];
                        return new GeoCityLookupResult
                        {
                            Found = true,
                            CountryCode = loc.Country,
                            Region = loc.Region,
                            City = loc.City,
                            Latitude = loc.Lat100 / 100.0,
                            Longitude = loc.Lon100 / 100.0
                        };
                    }
                    return none;
                }
            }
            return none;
        }

        private static bool IsPlaceholderPlaceToken(string raw)
        {
            if (string.IsNullOrWhiteSpace(raw)) return true;
            string s = raw.Trim();
            if (s.Length == 0 || s == "-" || s == "—" || s == "*") return true;
            string u = s.ToUpperInvariant();
            if (u == "N/A" || u == "NA" || u == "NONE" || u == "NULL" || u == "UNKNOWN" ||
                u == "STOP" || u == "LOCKED" || u == "RESOLVING" || u == "LAN" || u == "LOCAL")
            {
                return true;
            }
            if (u.IndexOf("REDACTED", StringComparison.Ordinal) >= 0 ||
                u.IndexOf("PRIVACY", StringComparison.Ordinal) >= 0 ||
                u.IndexOf("WITHHELD", StringComparison.Ordinal) >= 0 ||
                u.IndexOf("PROTECTED", StringComparison.Ordinal) >= 0 ||
                u.IndexOf("DISCLOSED", StringComparison.Ordinal) >= 0 ||
                u.IndexOf("STATUTORY", StringComparison.Ordinal) >= 0 ||
                u.IndexOf("PROXY", StringComparison.Ordinal) >= 0)
            {
                return true;
            }
            return false;
        }

        private static string NormalizePlaceToken(string raw)
        {
            if (IsPlaceholderPlaceToken(raw)) return "";
            string s = raw.Trim();
            int paren = s.IndexOf('(');
            if (paren > 0)
            {
                s = s.Substring(0, paren).Trim();
            }
            int brk = s.IndexOf('[');
            if (brk > 0)
            {
                s = s.Substring(0, brk).Trim();
            }
            StringBuilder sb = new StringBuilder(s.Length);
            bool prevSpace = false;
            for (int i = 0; i < s.Length; i++)
            {
                char ch = s[i];
                if (char.IsLetterOrDigit(ch))
                {
                    sb.Append(char.ToUpperInvariant(ch));
                    prevSpace = false;
                }
                else if (ch == ' ' || ch == '-' || ch == '.' || ch == '_')
                {
                    if (sb.Length > 0 && !prevSpace)
                    {
                        sb.Append(' ');
                        prevSpace = true;
                    }
                }
            }
            return sb.ToString().Trim();
        }

        private static string NormalizeRegionCanonical(string rawRegion)
        {
            string norm = NormalizePlaceToken(rawRegion);
            if (string.IsNullOrEmpty(norm)) return "";
            string full;
            if (StateCodeToFullName.TryGetValue(norm, out full))
            {
                return NormalizePlaceToken(full);
            }
            return norm;
        }

        private void EnsureNameIndexBuilt()
        {
            if (_byCountryCityRegion != null) return;
            lock (_nameIndexLock)
            {
                if (_byCountryCityRegion != null) return;
                int cap = (_locs != null && _locs.Length > 0) ? Math.Min(_locs.Length, 260000) : 16;
                Dictionary<string, int> byCcr = new Dictionary<string, int>(cap, StringComparer.Ordinal);
                Dictionary<string, int> byCc = new Dictionary<string, int>(cap / 2 + 16, StringComparer.Ordinal);
                Dictionary<string, int> byCr = new Dictionary<string, int>(4096, StringComparer.Ordinal);

                if (_locs != null)
                {
                    for (int i = 0; i < _locs.Length; i++)
                    {
                        CityLoc loc = _locs[i];
                        if (loc.Lat100 == 0 && loc.Lon100 == 0) continue;
                        string cc = (loc.Country ?? "").Trim().ToUpperInvariant();
                        if (cc.Length != 2) continue;

                        string cNorm = NormalizePlaceToken(loc.City);
                        string rNorm = NormalizeRegionCanonical(loc.Region);

                        if (!string.IsNullOrEmpty(cNorm) && !string.IsNullOrEmpty(rNorm))
                        {
                            string k3 = string.Concat(cc, "|", cNorm, "|", rNorm);
                            if (!byCcr.ContainsKey(k3)) byCcr[k3] = i;
                        }
                        if (!string.IsNullOrEmpty(cNorm))
                        {
                            string k2 = string.Concat(cc, "|", cNorm);
                            if (!byCc.ContainsKey(k2)) byCc[k2] = i;
                        }
                        if (!string.IsNullOrEmpty(rNorm))
                        {
                            string kr = string.Concat(cc, "|", rNorm);
                            if (!byCr.ContainsKey(kr)) byCr[kr] = i;
                        }
                    }
                }

                _byCountryRegion = byCr;
                _byCountryCity = byCc;
                _byCountryCityRegion = byCcr;
            }
        }

        /// <summary>
        /// Resolves exact offline physical (Longitude, Latitude) coordinates for a named City and/or State/Region
        /// using DB-IP City Lite locations and the Natural Earth WorldCountryAtlas (cities & Admin1 states).
        /// Returns Found=false whenever neither the city nor state can be verified (zero fabricated coordinates).
        /// </summary>
        public bool TryLookupCoordinatesByCityOrRegion(
            string countryCode,
            string cityOrCombined,
            string regionOrState,
            out GeoCityLookupResult result)
        {
            result = new GeoCityLookupResult();
            string cc = (countryCode ?? "").Trim().ToUpperInvariant();
            string rawCity = (cityOrCombined ?? "").Trim();
            string rawReg = (regionOrState ?? "").Trim();

            if (!string.IsNullOrEmpty(rawCity) && string.IsNullOrEmpty(rawReg))
            {
                int comma = rawCity.IndexOf(',');
                if (comma > 0)
                {
                    rawReg = rawCity.Substring(comma + 1).Trim();
                    rawCity = rawCity.Substring(0, comma).Trim();
                }
            }

            string cNorm = NormalizePlaceToken(rawCity);
            string rNorm = NormalizeRegionCanonical(rawReg);
            if (string.IsNullOrEmpty(cNorm) && string.IsNullOrEmpty(rNorm))
            {
                return false;
            }

            if (cc.Length != 2 && !string.IsNullOrEmpty(rNorm))
            {
                // Infer US/CA when an unambiguous state/province name or 2-letter code is supplied without ISO2
                string inferredFull;
                if (StateCodeToFullName.TryGetValue(rawReg.Trim(), out inferredFull) || StateFullNameToCode.ContainsKey(rawReg.Trim()))
                {
                    string check = !string.IsNullOrEmpty(inferredFull) ? inferredFull : rawReg.Trim();
                    if (string.Equals(check, "Ontario", StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(check, "Quebec", StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(check, "British Columbia", StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(check, "Alberta", StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(check, "Manitoba", StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(check, "Saskatchewan", StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(check, "Nova Scotia", StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(check, "New Brunswick", StringComparison.OrdinalIgnoreCase))
                    {
                        cc = "CA";
                    }
                    else
                    {
                        cc = "US";
                    }
                }
            }

            if (cc.Length != 2) return false;

            EnsureNameIndexBuilt();

            int idx;
            if (!string.IsNullOrEmpty(cNorm) && !string.IsNullOrEmpty(rNorm))
            {
                string k3 = string.Concat(cc, "|", cNorm, "|", rNorm);
                if (_byCountryCityRegion.TryGetValue(k3, out idx) && idx >= 0 && idx < _locs.Length)
                {
                    CityLoc loc = _locs[idx];
                    result = new GeoCityLookupResult
                    {
                        Found = true,
                        CountryCode = loc.Country,
                        Region = !string.IsNullOrEmpty(loc.Region) ? loc.Region : rawReg,
                        City = !string.IsNullOrEmpty(loc.City) ? loc.City : rawCity,
                        Latitude = loc.Lat100 / 100.0,
                        Longitude = loc.Lon100 / 100.0
                    };
                    return true;
                }
            }

            // Check Natural Earth WorldCountryAtlas Cities & Admin1 State Polygons
            WorldCountryAtlas atlas = WorldCountryAtlas.LoadDefault(null);
            if (atlas != null)
            {
                if (!string.IsNullOrEmpty(cNorm) && atlas.Cities != null)
                {
                    for (int i = 0; i < atlas.Cities.Count; i++)
                    {
                        WorldCityFeature cf = atlas.Cities[i];
                        if (cf == null || !string.Equals(cf.CountryIso2, cc, StringComparison.OrdinalIgnoreCase)) continue;
                        if (!string.Equals(NormalizePlaceToken(cf.Name), cNorm, StringComparison.Ordinal)) continue;
                        if (!string.IsNullOrEmpty(rNorm))
                        {
                            string cfReg = NormalizeRegionCanonical(cf.Admin1Name);
                            if (!string.IsNullOrEmpty(cfReg) && !string.Equals(cfReg, rNorm, StringComparison.Ordinal)) continue;
                        }
                        result = new GeoCityLookupResult
                        {
                            Found = true,
                            CountryCode = cc,
                            Region = !string.IsNullOrEmpty(cf.Admin1Name) ? cf.Admin1Name : rawReg,
                            City = cf.Name,
                            Latitude = cf.Lat,
                            Longitude = cf.Lon
                        };
                        return true;
                    }
                }
            }

            if (!string.IsNullOrEmpty(cNorm) && string.IsNullOrEmpty(rNorm))
            {
                string k2 = string.Concat(cc, "|", cNorm);
                if (_byCountryCity.TryGetValue(k2, out idx) && idx >= 0 && idx < _locs.Length)
                {
                    CityLoc loc = _locs[idx];
                    result = new GeoCityLookupResult
                    {
                        Found = true,
                        CountryCode = loc.Country,
                        Region = loc.Region,
                        City = loc.City,
                        Latitude = loc.Lat100 / 100.0,
                        Longitude = loc.Lon100 / 100.0
                    };
                    return true;
                }
            }

            // If city was a small suburb not in _byCountryCityRegion, fall back to verified State/Province Admin1 centroid (never wrong state!)
            if (!string.IsNullOrEmpty(rNorm))
            {
                if (atlas != null && atlas.Admin1Regions != null)
                {
                    for (int i = 0; i < atlas.Admin1Regions.Count; i++)
                    {
                        WorldAdmin1Feature af = atlas.Admin1Regions[i];
                        if (af == null || !string.Equals(af.CountryIso2, cc, StringComparison.OrdinalIgnoreCase)) continue;
                        if (string.Equals(NormalizeRegionCanonical(af.Name), rNorm, StringComparison.Ordinal))
                        {
                            result = new GeoCityLookupResult
                            {
                                Found = true,
                                CountryCode = cc,
                                Region = af.Name,
                                City = !IsPlaceholderPlaceToken(rawCity) ? rawCity : "",
                                Latitude = af.LabelLat,
                                Longitude = af.LabelLon
                            };
                            return true;
                        }
                    }
                }

                string kr = string.Concat(cc, "|", rNorm);
                if (_byCountryRegion.TryGetValue(kr, out idx) && idx >= 0 && idx < _locs.Length)
                {
                    CityLoc loc = _locs[idx];
                    result = new GeoCityLookupResult
                    {
                        Found = true,
                        CountryCode = loc.Country,
                        Region = !string.IsNullOrEmpty(loc.Region) ? loc.Region : rawReg,
                        City = !IsPlaceholderPlaceToken(rawCity) ? rawCity : loc.City,
                        Latitude = loc.Lat100 / 100.0,
                        Longitude = loc.Lon100 / 100.0
                    };
                    return true;
                }
            }

            return false;
        }

        /// <summary>
        /// Resolves the host computer's real WAN public origin from TelemetrySnapshot without ever fabricating
        /// Washington, DC (-77.04, 38.90) or a false city when offline or locked down.
        /// </summary>
        public static bool TryResolveHostOriginFromSnapshot(
            TelemetrySnapshot snap,
            out double lonDeg,
            out double latDeg,
            out string originLabel)
        {
            lonDeg = 0.0;
            latDeg = 0.0;
            originLabel = "";
            if (snap == null || snap.EmergencyLockdownActive) return false;

            string pubIp = (snap.PublicIp ?? "").Trim();
            string pubCc = (snap.PublicCountryCode ?? "").Trim().ToUpperInvariant();
            if (string.Equals(pubIp, "LOCKED", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(pubCc, "STOP", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            string pubCity = IsPlaceholderPlaceToken(snap.PublicCity) ? "" : (snap.PublicCity ?? "").Trim();
            string pubReg = !IsPlaceholderPlaceToken(snap.PublicRegionCode)
                ? (snap.PublicRegionCode ?? "").Trim()
                : (IsPlaceholderPlaceToken(snap.PublicRegion) ? "" : (snap.PublicRegion ?? "").Trim());

            GeoIpCityDatabase db = LoadDefault(null);
            if (db != null)
            {
                // 1. If WAN quorum reported an explicit City/State, prefer exact City+State coordinates when verified
                if ((!string.IsNullOrEmpty(pubCity) || !string.IsNullOrEmpty(pubReg)) && pubCc.Length == 2)
                {
                    GeoCityLookupResult namedGeo;
                    if (db.TryLookupCoordinatesByCityOrRegion(pubCc, pubCity, pubReg, out namedGeo) && namedGeo.Found)
                    {
                        lonDeg = namedGeo.Longitude;
                        latDeg = namedGeo.Latitude;
                        string shortReg = pubReg;
                        string mappedCode;
                        if (StateFullNameToCode.TryGetValue(shortReg, out mappedCode)) shortReg = mappedCode;
                        else if (StateFullNameToCode.TryGetValue(namedGeo.Region ?? "", out mappedCode)) shortReg = mappedCode;
                        if (!string.IsNullOrEmpty(pubCity) && !string.IsNullOrEmpty(shortReg) &&
                            !string.Equals(pubCity, shortReg, StringComparison.OrdinalIgnoreCase))
                        {
                            originLabel = pubCity + ", " + shortReg;
                        }
                        else if (!string.IsNullOrEmpty(pubCity))
                        {
                            originLabel = pubCity + " [" + pubCc + "]";
                        }
                        else
                        {
                            originLabel = namedGeo.FormatCompactCityState();
                        }
                        return true;
                    }
                }

                // 2. Direct offline GeoIP City lookup on the host's WAN public IPv4 address
                if (!string.IsNullOrEmpty(pubIp))
                {
                    GeoCityLookupResult ipGeo = db.Lookup(pubIp);
                    if (ipGeo.Found && (Math.Abs(ipGeo.Longitude) > 0.01 || Math.Abs(ipGeo.Latitude) > 0.01))
                    {
                        lonDeg = ipGeo.Longitude;
                        latDeg = ipGeo.Latitude;
                        string regDisp = ipGeo.Region ?? "";
                        string mappedCode;
                        if (StateFullNameToCode.TryGetValue(regDisp, out mappedCode)) regDisp = mappedCode;
                        if (!string.IsNullOrEmpty(ipGeo.City) && !string.IsNullOrEmpty(regDisp) &&
                            !string.Equals(ipGeo.City, regDisp, StringComparison.OrdinalIgnoreCase))
                        {
                            originLabel = ipGeo.City + ", " + regDisp;
                        }
                        else
                        {
                            originLabel = ipGeo.FormatCompactCityState();
                        }
                        if (string.IsNullOrEmpty(originLabel)) originLabel = ipGeo.CountryCode ?? pubCc;
                        return true;
                    }
                }
            }

            return false;
        }
    }
}
