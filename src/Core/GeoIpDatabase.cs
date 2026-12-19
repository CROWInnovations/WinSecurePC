using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace WinSecurePC.Core
{
    public struct Ipv4Interval
    {
        public uint Start;
        public uint End;
        public string CountryCode;

        public Ipv4Interval(uint start, uint end, string cc)
        {
            Start = start;
            End = end;
            CountryCode = cc;
        }
    }

    public struct Ipv6HiInterval
    {
        public ulong StartHi;
        public ulong EndHi;
        public string CountryCode;

        public Ipv6HiInterval(ulong startHi, ulong endHi, string cc)
        {
            StartHi = startHi;
            EndHi = endHi;
            CountryCode = cc;
        }
    }

    public struct UintRange
    {
        public uint Low;
        public uint High;

        public UintRange(uint low, uint high)
        {
            Low = low;
            High = high;
        }
    }

    public struct UlongRange
    {
        public ulong LowHi;
        public ulong HighHi;

        public UlongRange(ulong lowHi, ulong highHi)
        {
            LowHi = lowHi;
            HighHi = highHi;
        }
    }

    public struct GeoLookupResult
    {
        public string CountryCode;
        public string CountryName;
        public RegionGroup Group;
        public string ProviderOrg;
        public bool IsLocalOrPrivate;
    }

    public sealed class GeoIpDatabase
    {
        private struct ProviderHint
        {
            public uint Start;
            public uint End;
            public string Label;
        }

        private readonly Ipv4Interval[] _v4;
        private readonly Ipv6HiInterval[] _v6;
        private readonly ProviderHint[] _hints;
        private readonly DateTime _builtUtc;
        private readonly int _countriesCount;
        private string _supplyChainGateStatus;

        public DateTime BuiltUtc { get { return _builtUtc; } }
        public int Ipv4Count { get { return _v4.Length; } }
        public int Ipv6Count { get { return _v6.Length; } }
        public int CountriesCount { get { return _countriesCount; } }
        public string SupplyChainGateStatus { get { return _supplyChainGateStatus ?? ""; } }

        private GeoIpDatabase(Ipv4Interval[] v4, Ipv6HiInterval[] v6, ProviderHint[] hints, DateTime builtUtc, int countriesCount)
        {
            _v4 = v4;
            _v6 = v6;
            _hints = hints;
            _builtUtc = builtUtc;
            _countriesCount = countriesCount;
        }

        public static GeoIpDatabase Load(string binPath)
        {
            if (!File.Exists(binPath))
            {
                throw new FileNotFoundException("Offline GeoIP database not found at " + binPath, binPath);
            }

            using (FileStream fs = new FileStream(binPath, FileMode.Open, FileAccess.Read, FileShare.Read))
            using (BinaryReader br = new BinaryReader(fs, Encoding.ASCII))
            {
                byte[] magic = br.ReadBytes(8);
                string magicStr = Encoding.ASCII.GetString(magic);
                if (magicStr != "WSPGEO01")
                {
                    throw new InvalidDataException("Invalid GeoIP database header: " + magicStr);
                }

                uint buildTs = br.ReadUInt32();
                uint v4Count = br.ReadUInt32();
                uint v6Count = br.ReadUInt32();
                uint hintCount = br.ReadUInt32();

                Ipv4Interval[] v4 = new Ipv4Interval[v4Count];
                HashSet<string> countries = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                // Intern common 2-letter codes so 180k intervals allocate almost zero duplicate strings.
                Dictionary<ushort, string> ccIntern = new Dictionary<ushort, string>(512);

                for (uint i = 0; i < v4Count; i++)
                {
                    uint s = br.ReadUInt32();
                    uint e = br.ReadUInt32();
                    byte b0 = br.ReadByte();
                    byte b1 = br.ReadByte();
                    ushort key = (ushort)((b0 << 8) | b1);
                    string cc;
                    if (!ccIntern.TryGetValue(key, out cc))
                    {
                        cc = new string(new char[] { (char)b0, (char)b1 });
                        ccIntern[key] = cc;
                        countries.Add(cc);
                    }
                    v4[i] = new Ipv4Interval(s, e, cc);
                }

                Ipv6HiInterval[] v6 = new Ipv6HiInterval[v6Count];
                for (uint i = 0; i < v6Count; i++)
                {
                    ulong s = br.ReadUInt64();
                    ulong e = br.ReadUInt64();
                    byte b0 = br.ReadByte();
                    byte b1 = br.ReadByte();
                    ushort key = (ushort)((b0 << 8) | b1);
                    string cc;
                    if (!ccIntern.TryGetValue(key, out cc))
                    {
                        cc = new string(new char[] { (char)b0, (char)b1 });
                        ccIntern[key] = cc;
                        countries.Add(cc);
                    }
                    v6[i] = new Ipv6HiInterval(s, e, cc);
                }

                ProviderHint[] hints = new ProviderHint[hintCount];
                for (uint i = 0; i < hintCount; i++)
                {
                    uint s = br.ReadUInt32();
                    uint e = br.ReadUInt32();
                    byte len = br.ReadByte();
                    byte[] rawLbl = br.ReadBytes(len);
                    hints[i] = new ProviderHint
                    {
                        Start = s,
                        End = e,
                        Label = Encoding.UTF8.GetString(rawLbl)
                    };
                }

                DateTime epoch = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc);
                GeoIpDatabase loaded = new GeoIpDatabase(v4, v6, hints, epoch.AddSeconds(buildTs), countries.Count);
                string gateReport;
                if (!SupplyChainTrustGate.VerifyGeoIpDatabaseSupplyChain(loaded, binPath, out gateReport))
                {
                    throw new InvalidDataException(gateReport);
                }
                loaded._supplyChainGateStatus = gateReport;
                return loaded;
            }
        }

        public static uint Ipv4ToUint(IPAddress ip)
        {
            byte[] b = ip.GetAddressBytes();
            return ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
        }

        public static ulong Ipv6ToHi64(IPAddress ip)
        {
            byte[] b = ip.GetAddressBytes();
            return ((ulong)b[0] << 56) | ((ulong)b[1] << 48) | ((ulong)b[2] << 40) | ((ulong)b[3] << 32) |
                   ((ulong)b[4] << 24) | ((ulong)b[5] << 16) | ((ulong)b[6] << 8) | b[7];
        }

        public static bool IsPrivateOrLoopbackV4(uint ip)
        {
            if ((ip & 0xFF000000u) == 0x00000000u) return true; // 0.0.0.0/8
            if ((ip & 0xFF000000u) == 0x7F000000u) return true; // 127.0.0.0/8
            if ((ip & 0xFF000000u) == 0x0A000000u) return true; // 10.0.0.0/8
            if ((ip & 0xFFF00000u) == 0xAC100000u) return true; // 172.16.0.0/12
            if ((ip & 0xFFFF0000u) == 0xC0A80000u) return true; // 192.168.0.0/16
            if ((ip & 0xFFFF0000u) == 0xA9FE0000u) return true; // 169.254.0.0/16
            if ((ip & 0xFFC00000u) == 0x64400000u) return true; // 100.64.0.0/10 (Tailscale/CGNAT)
            if ((ip & 0xF0000000u) == 0xE0000000u) return true; // 224.0.0.0/4 multicast
            if (ip == 0xFFFFFFFFu) return true;
            return false;
        }

        public static bool IsPrivateOrLoopbackV6(IPAddress ip)
        {
            if (IPAddress.IsLoopback(ip)) return true;
            byte[] b = ip.GetAddressBytes();
            if (b.Length != 16) return false;
            bool allZero = true;
            for (int i = 0; i < 16; i++)
            {
                if (b[i] != 0) { allZero = false; break; }
            }
            if (allZero) return true; // ::
            if ((b[0] & 0xFE) == 0xFC) return true; // fc00::/7 Unique Local
            if (b[0] == 0xFE && (b[1] & 0xC0) == 0x80) return true; // fe80::/10 Link-Local
            if (b[0] == 0xFF) return true; // ff00::/8 Multicast
            return false;
        }

        public GeoLookupResult Lookup(string ipString)
        {
            IPAddress ip;
            if (string.IsNullOrWhiteSpace(ipString) || !IPAddress.TryParse(ipString.Trim(), out ip))
            {
                return BuildUnknown();
            }
            return Lookup(ip);
        }

        public static IPAddress UnwrapIpv4Mapped(IPAddress ip)
        {
            if (ip != null && ip.AddressFamily == AddressFamily.InterNetworkV6)
            {
                byte[] b = ip.GetAddressBytes();
                if (b != null && b.Length == 16)
                {
                    bool v4Mapped = true;
                    for (int i = 0; i < 10; i++)
                    {
                        if (b[i] != 0) { v4Mapped = false; break; }
                    }
                    if (v4Mapped && b[10] == 0xFF && b[11] == 0xFF)
                    {
                        return new IPAddress(new byte[] { b[12], b[13], b[14], b[15] });
                    }
                }
            }
            return ip;
        }

        public GeoLookupResult Lookup(IPAddress ip)
        {
            if (ip == null) return BuildUnknown();
            ip = UnwrapIpv4Mapped(ip);

            if (ip.AddressFamily == AddressFamily.InterNetwork)
            {
                uint val = Ipv4ToUint(ip);
                string org = LookupProviderV4(val);
                if (IsPrivateOrLoopbackV4(val))
                {
                    return new GeoLookupResult
                    {
                        CountryCode = "LAN",
                        CountryName = "Local Network",
                        Group = RegionGroup.LocalLan,
                        ProviderOrg = string.IsNullOrEmpty(org) ? "Local / Private" : org,
                        IsLocalOrPrivate = true
                    };
                }

                string cc = BinarySearchV4(val);
                CountryMeta meta = CountryCatalog.Lookup(cc);
                return new GeoLookupResult
                {
                    CountryCode = meta.Code,
                    CountryName = meta.Name,
                    Group = meta.Group,
                    ProviderOrg = string.IsNullOrEmpty(org) ? (meta.Code == "--" ? "Unallocated" : meta.Name + " Network") : org,
                    IsLocalOrPrivate = false
                };
            }
            else if (ip.AddressFamily == AddressFamily.InterNetworkV6)
            {
                if (IsPrivateOrLoopbackV6(ip))
                {
                    return new GeoLookupResult
                    {
                        CountryCode = "LAN",
                        CountryName = "Local IPv6",
                        Group = RegionGroup.LocalLan,
                        ProviderOrg = "Local / Link-Local IPv6",
                        IsLocalOrPrivate = true
                    };
                }

                ulong hi = Ipv6ToHi64(ip);
                string cc = BinarySearchV6(hi);
                CountryMeta meta = CountryCatalog.Lookup(cc);
                return new GeoLookupResult
                {
                    CountryCode = meta.Code,
                    CountryName = meta.Name,
                    Group = meta.Group,
                    ProviderOrg = meta.Code == "--" ? "IPv6 Network" : meta.Name + " IPv6",
                    IsLocalOrPrivate = false
                };
            }

            return BuildUnknown();
        }

        private string BinarySearchV4(uint val)
        {
            int lo = 0;
            int hi = _v4.Length - 1;
            while (lo <= hi)
            {
                int mid = lo + ((hi - lo) >> 1);
                Ipv4Interval cur = _v4[mid];
                if (val < cur.Start)
                {
                    hi = mid - 1;
                }
                else if (val > cur.End)
                {
                    lo = mid + 1;
                }
                else
                {
                    return cur.CountryCode;
                }
            }
            return "--";
        }

        private string BinarySearchV6(ulong val)
        {
            int lo = 0;
            int hi = _v6.Length - 1;
            while (lo <= hi)
            {
                int mid = lo + ((hi - lo) >> 1);
                Ipv6HiInterval cur = _v6[mid];
                if (val < cur.StartHi)
                {
                    hi = mid - 1;
                }
                else if (val > cur.EndHi)
                {
                    lo = mid + 1;
                }
                else
                {
                    return cur.CountryCode;
                }
            }
            return "--";
        }

        private string LookupProviderV4(uint val)
        {
            for (int i = 0; i < _hints.Length; i++)
            {
                if (val >= _hints[i].Start && val <= _hints[i].End)
                {
                    return _hints[i].Label;
                }
            }
            return null;
        }

        private static GeoLookupResult BuildUnknown()
        {
            return new GeoLookupResult
            {
                CountryCode = "--",
                CountryName = "Unknown",
                Group = RegionGroup.RestOfWorld,
                ProviderOrg = "Unknown",
                IsLocalOrPrivate = false
            };
        }

        /// <summary>
        /// Compiles all blocked IPv4 intervals for the active policy and merges contiguous/overlapping
        /// ranges across countries so WFP installs minimal FWP_MATCH_RANGE kernel filters.
        /// </summary>
        public List<UintRange> CompileBlockedIpv4Ranges(SecurityPolicyConfig policy)
        {
            List<UintRange> result = new List<UintRange>(8192);
            if (policy == null || policy.IsMonitorOnlyActive(DateTime.UtcNow))
            {
                return result;
            }

            Dictionary<string, bool> ccDecisionCache = new Dictionary<string, bool>(256, StringComparer.OrdinalIgnoreCase);
            bool hasCur = false;
            uint curLow = 0;
            uint curHigh = 0;

            for (int i = 0; i < _v4.Length; i++)
            {
                Ipv4Interval item = _v4[i];
                bool blocked;
                if (!ccDecisionCache.TryGetValue(item.CountryCode, out blocked))
                {
                    blocked = policy.IsCountryBlocked(item.CountryCode);
                    ccDecisionCache[item.CountryCode] = blocked;
                }
                if (!blocked) continue;

                if (!hasCur)
                {
                    curLow = item.Start;
                    curHigh = item.End;
                    hasCur = true;
                }
                else if (item.Start <= (curHigh == uint.MaxValue ? uint.MaxValue : curHigh + 1u))
                {
                    if (item.End > curHigh) curHigh = item.End;
                }
                else
                {
                    result.Add(new UintRange(curLow, curHigh));
                    curLow = item.Start;
                    curHigh = item.End;
                }
            }

            if (hasCur)
            {
                result.Add(new UintRange(curLow, curHigh));
            }
            return result;
        }

        public List<UlongRange> CompileBlockedIpv6Ranges(SecurityPolicyConfig policy)
        {
            List<UlongRange> result = new List<UlongRange>(8192);
            if (policy == null || policy.IsMonitorOnlyActive(DateTime.UtcNow))
            {
                return result;
            }

            Dictionary<string, bool> ccDecisionCache = new Dictionary<string, bool>(256, StringComparer.OrdinalIgnoreCase);
            bool hasCur = false;
            ulong curLow = 0;
            ulong curHigh = 0;

            for (int i = 0; i < _v6.Length; i++)
            {
                Ipv6HiInterval item = _v6[i];
                bool blocked;
                if (!ccDecisionCache.TryGetValue(item.CountryCode, out blocked))
                {
                    blocked = policy.IsCountryBlocked(item.CountryCode);
                    ccDecisionCache[item.CountryCode] = blocked;
                }
                if (!blocked) continue;

                if (!hasCur)
                {
                    curLow = item.StartHi;
                    curHigh = item.EndHi;
                    hasCur = true;
                }
                else if (item.StartHi <= (curHigh == ulong.MaxValue ? ulong.MaxValue : curHigh + 1UL))
                {
                    if (item.EndHi > curHigh) curHigh = item.EndHi;
                }
                else
                {
                    result.Add(new UlongRange(curLow, curHigh));
                    curLow = item.StartHi;
                    curHigh = item.EndHi;
                }
            }

            if (hasCur)
            {
                result.Add(new UlongRange(curLow, curHigh));
            }
            return result;
        }
    }
}
