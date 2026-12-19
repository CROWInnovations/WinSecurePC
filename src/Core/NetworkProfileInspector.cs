using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Management;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace WinSecurePC.Core
{
    public sealed class AdapterEndpointMeta
    {
        public int InterfaceIndex { get; set; }
        public string AdapterId { get; set; }
        public string AdapterName { get; set; }
        public string Description { get; set; }
        public string AdapterCategory { get; set; } // "LAN", "CONTAINER / VM", "VPN"
        public string ConnectionTypeLabel { get; set; } // "Ethernet", "Wi-Fi", "VPN", "Container / VM"
        public string MacAddress { get; set; }
        public string DefaultGatewayIp { get; set; }
        public string LinkSpeedLabel { get; set; }
        public string LocalIp { get; set; }
        public uint SubnetPrefixV4 { get; set; }
        public uint SubnetMaskV4 { get; set; }
        public string FirewallProfile { get; set; } // Domain, Private, Public
        public bool FirewallEnabledForProfile { get; set; }

        public string BuildTooltip()
        {
            return string.Format("Interface: {0} [{1}] ({2})  |  Firewall Profile: {3} ({4})",
                string.IsNullOrEmpty(AdapterName) ? "System NIC" : AdapterName,
                string.IsNullOrEmpty(AdapterCategory) ? "LAN" : AdapterCategory,
                string.IsNullOrEmpty(LinkSpeedLabel) ? "Active" : LinkSpeedLabel,
                string.IsNullOrEmpty(FirewallProfile) ? "Active" : FirewallProfile,
                FirewallEnabledForProfile ? "ON" : "OFF");
        }
    }

    public sealed class LiveNetworkSummary
    {
        public string ActiveInterfaceName { get; set; }
        public string ActiveInterfaceDescription { get; set; }
        public string ActiveConnectionType { get; set; }
        public string ActiveInterfaceMac { get; set; }
        public string ActiveInterfaceLinkSpeed { get; set; }
        public string ActiveInterfaceIp { get; set; }
        public string ActiveFirewallProfile { get; set; }
        public bool ActiveProfileFirewallOn { get; set; }
        public string FirewallProfilesSummary { get; set; }
        public bool VpnDetected { get; set; }
        public string VpnAdapterName { get; set; }
        public double RxBytesPerSec { get; set; }
        public double TxBytesPerSec { get; set; }
        public string RxRateText { get; set; }
        public string TxRateText { get; set; }
        public string CombinedSpeedText { get; set; }
        public long ActiveInterfaceRxBytes { get; set; }
        public long ActiveInterfaceTxBytes { get; set; }
        public long ActiveInterfaceTotalBytes { get; set; }
        public string ActiveInterfaceTotalText { get; set; }
        public List<NetworkInterfaceDetailInfo> Interfaces { get; set; }

        public LiveNetworkSummary()
        {
            Interfaces = new List<NetworkInterfaceDetailInfo>();
        }
    }

    /// <summary>
    /// Tracks real-time active network interface link speed, live RX/TX byte-rate throughput,
    /// and per-adapter / per-connection Windows Firewall profile (`Domain`, `Private`, `Public`).
    /// </summary>
    public sealed class NetworkProfileInspector
    {
        [DllImport("iphlpapi.dll", ExactSpelling = true)]
        private static extern int GetIpNetTable(IntPtr pIpNetTable, ref int pdwSize, bool bOrder);

        [StructLayout(LayoutKind.Sequential)]
        private struct MIB_IPNETROW
        {
            public int dwIndex;
            public int dwPhysAddrLen;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 8)]
            public byte[] bPhysAddr;
            public uint dwAddr;
            public int dwType; // 1=Other, 2=Invalid, 3=Dynamic (Reachable), 4=Static (Permanent)
        }

        private sealed class PerAdapterThroughputTracker
        {
            public long PrevRx;
            public long PrevTx;
            public double LastSec;
            public double SmoothedRxBps;
            public double SmoothedTxBps;
        }

        private readonly object _lock = new object();
        private readonly Stopwatch _throughputWatch = Stopwatch.StartNew();
        private readonly Dictionary<string, PerAdapterThroughputTracker> _perNicTrackers = new Dictionary<string, PerAdapterThroughputTracker>(StringComparer.OrdinalIgnoreCase);
        private Dictionary<string, AdapterEndpointMeta> _nameToAdapter = new Dictionary<string, AdapterEndpointMeta>(StringComparer.OrdinalIgnoreCase);
        private List<AdapterEndpointMeta> _allUpAdapters = new List<AdapterEndpointMeta>();

        private DateTime _lastProfileMapRefreshUtc = DateTime.MinValue;
        private Dictionary<int, string> _ifIndexToProfile = new Dictionary<int, string>();
        private Dictionary<string, string> _aliasToProfile = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        private string _fallbackProfile = "Public";
        private bool _domFwOn = true;
        private bool _privFwOn = true;
        private bool _pubFwOn = true;
        private string _fwProfilesSummary = "All Profiles ON";

        private Dictionary<string, AdapterEndpointMeta> _ipToAdapter = new Dictionary<string, AdapterEndpointMeta>(StringComparer.OrdinalIgnoreCase);
        private Dictionary<int, AdapterEndpointMeta> _ifIndexToAdapter = new Dictionary<int, AdapterEndpointMeta>();
        private HashSet<string> _protectedHostAndGatewayIps = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private DateTime _lastNeighborRefreshUtc = DateTime.MinValue;
        private List<LanPeerRecord> _cachedArpNeighbors = new List<LanPeerRecord>();
        private AdapterEndpointMeta _primaryMeta = new AdapterEndpointMeta
        {
            AdapterName = "Active NIC",
            AdapterCategory = "LAN",
            LinkSpeedLabel = "—",
            FirewallProfile = "Public",
            FirewallEnabledForProfile = true
        };

        private LiveNetworkSummary _latestSummary = new LiveNetworkSummary
        {
            ActiveInterfaceName = "Detecting NIC...",
            ActiveInterfaceDescription = "",
            ActiveInterfaceLinkSpeed = "—",
            ActiveInterfaceIp = "",
            ActiveFirewallProfile = "Public",
            ActiveProfileFirewallOn = true,
            FirewallProfilesSummary = "All Profiles ON",
            RxRateText = "↓ 0 B/s",
            TxRateText = "↑ 0 B/s",
            CombinedSpeedText = "↓ 0 B/s  ↑ 0 B/s"
        };

        public LiveNetworkSummary GetLatestSummary()
        {
            lock (_lock)
            {
                return _latestSummary;
            }
        }

        public AdapterEndpointMeta ResolveLocalIp(string localIpRaw)
        {
            return ResolveAdapterForFlow(localIpRaw, null, null);
        }

        public AdapterEndpointMeta ResolveAdapterForFlow(string localIpRaw, string remoteIpRaw, string interfaceNameHint)
        {
            string cleanLocal = StripScopeId(localIpRaw);
            string cleanRemote = StripScopeId(remoteIpRaw);
            lock (_lock)
            {
                AdapterEndpointMeta found;
                if (!string.IsNullOrEmpty(cleanLocal) && cleanLocal != "0.0.0.0" && cleanLocal != "::" &&
                    _ipToAdapter.TryGetValue(cleanLocal, out found))
                {
                    return found;
                }
                if (!string.IsNullOrEmpty(interfaceNameHint) && _nameToAdapter.TryGetValue(interfaceNameHint.Trim(), out found))
                {
                    return found;
                }
                uint remoteU32;
                if (!string.IsNullOrEmpty(cleanRemote) && TryParseIpv4UInt32(cleanRemote, out remoteU32))
                {
                    for (int i = 0; i < _allUpAdapters.Count; i++)
                    {
                        AdapterEndpointMeta cand = _allUpAdapters[i];
                        if (cand != null && cand.SubnetMaskV4 != 0 && ((remoteU32 & cand.SubnetMaskV4) == cand.SubnetPrefixV4))
                        {
                            return cand;
                        }
                    }
                }
                return _primaryMeta;
            }
        }

        private static bool TryParseIpv4UInt32(string ipStr, out uint value)
        {
            value = 0;
            if (string.IsNullOrEmpty(ipStr)) return false;
            IPAddress addr;
            if (!IPAddress.TryParse(ipStr, out addr)) return false;
            addr = GeoIpDatabase.UnwrapIpv4Mapped(addr);
            if (addr.AddressFamily != AddressFamily.InterNetwork) return false;
            byte[] b = addr.GetAddressBytes();
            value = ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
            return true;
        }

        public List<string> GetProtectedLocalAndGatewayIps()
        {
            lock (_lock)
            {
                return new List<string>(_protectedHostAndGatewayIps);
            }
        }

        public static string ClassifyAdapterCategory(NetworkInterfaceType nicType, string descPlusName, bool isVpn)
        {
            if (isVpn) return "VPN";
            string s = descPlusName ?? "";
            if (s.IndexOf("Docker", StringComparison.OrdinalIgnoreCase) >= 0 ||
                s.IndexOf("WSL", StringComparison.OrdinalIgnoreCase) >= 0 ||
                s.IndexOf("vEthernet", StringComparison.OrdinalIgnoreCase) >= 0 ||
                s.IndexOf("Hyper-V", StringComparison.OrdinalIgnoreCase) >= 0 ||
                s.IndexOf("VMware", StringComparison.OrdinalIgnoreCase) >= 0 ||
                s.IndexOf("VirtualBox", StringComparison.OrdinalIgnoreCase) >= 0 ||
                s.IndexOf("Container", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                return "CONTAINER / VM";
            }
            return "LAN";
        }

        public static string ClassifyHardwareConnectionType(NetworkInterfaceType nicType, string descPlusName, bool isVpn)
        {
            if (isVpn) return "VPN Tunnel";
            string cat = ClassifyAdapterCategory(nicType, descPlusName, false);
            if (cat == "CONTAINER / VM") return "Container / VM";
            string s = descPlusName ?? "";
            if (nicType == NetworkInterfaceType.Wireless80211 ||
                s.IndexOf("Wi-Fi", StringComparison.OrdinalIgnoreCase) >= 0 ||
                s.IndexOf("Wireless", StringComparison.OrdinalIgnoreCase) >= 0 ||
                s.IndexOf("WLAN", StringComparison.OrdinalIgnoreCase) >= 0 ||
                s.IndexOf("802.11", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                return "Wi-Fi";
            }
            if (nicType == NetworkInterfaceType.Wwanpp || nicType == NetworkInterfaceType.Wwanpp2 ||
                s.IndexOf("Cellular", StringComparison.OrdinalIgnoreCase) >= 0 ||
                s.IndexOf("Mobile Broadband", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                return "Cellular WWAN";
            }
            return "Ethernet";
        }

        public static string FormatPhysicalMac(PhysicalAddress phys)
        {
            if (phys == null) return "—";
            byte[] b = null;
            try { b = phys.GetAddressBytes(); } catch { }
            if (b == null || b.Length < 6) return "—";
            bool allZero = true;
            for (int i = 0; i < 6; i++)
            {
                if (b[i] != 0) { allZero = false; break; }
            }
            if (allZero) return "—";
            return string.Format("{0:X2}:{1:X2}:{2:X2}:{3:X2}:{4:X2}:{5:X2}", b[0], b[1], b[2], b[3], b[4], b[5]);
        }

        public string ResolveForensicMacForFlow(string remoteIpRaw, string localIpRaw, bool isLanPeer)
        {
            string cleanRemote = StripScopeId(remoteIpRaw);
            string cleanLocal = StripScopeId(localIpRaw);
            DateTime nowUtc = DateTime.UtcNow;

            lock (_lock)
            {
                if ((nowUtc - _lastNeighborRefreshUtc).TotalSeconds >= 2.5)
                {
                    _lastNeighborRefreshUtc = nowUtc;
                    _cachedArpNeighbors = SampleArpNeighborPeersLocked();
                }

                if (!string.IsNullOrEmpty(cleanRemote))
                {
                    for (int i = 0; i < _cachedArpNeighbors.Count; i++)
                    {
                        LanPeerRecord p = _cachedArpNeighbors[i];
                        if (p != null && string.Equals(p.PeerIp, cleanRemote, StringComparison.OrdinalIgnoreCase) &&
                            !string.IsNullOrEmpty(p.MacAddress) && p.MacAddress != "—")
                        {
                            return p.MacAddress;
                        }
                    }
                }

                AdapterEndpointMeta meta = null;
                if (!string.IsNullOrEmpty(cleanLocal))
                {
                    _ipToAdapter.TryGetValue(cleanLocal, out meta);
                }
                if (meta == null) meta = _primaryMeta;

                if (!isLanPeer && meta != null && !string.IsNullOrEmpty(meta.DefaultGatewayIp))
                {
                    for (int i = 0; i < _cachedArpNeighbors.Count; i++)
                    {
                        LanPeerRecord p = _cachedArpNeighbors[i];
                        if (p != null && string.Equals(p.PeerIp, meta.DefaultGatewayIp, StringComparison.OrdinalIgnoreCase) &&
                            !string.IsNullOrEmpty(p.MacAddress) && p.MacAddress != "—")
                        {
                            return "GW " + p.MacAddress;
                        }
                    }
                }

                if (meta != null && !string.IsNullOrEmpty(meta.MacAddress) && meta.MacAddress != "—")
                {
                    return isLanPeer ? "—" : ("NIC " + meta.MacAddress);
                }
                return "—";
            }
        }

        public List<LanPeerRecord> GetActiveLanAndContainerPeers(List<ConnectionRecord> activeConnections)
        {
            DateTime nowUtc = DateTime.UtcNow;
            List<LanPeerRecord> baseNeighbors;
            lock (_lock)
            {
                if ((nowUtc - _lastNeighborRefreshUtc).TotalSeconds >= 2.5)
                {
                    _lastNeighborRefreshUtc = nowUtc;
                    _cachedArpNeighbors = SampleArpNeighborPeersLocked();
                }
                baseNeighbors = new List<LanPeerRecord>(_cachedArpNeighbors.Count);
                for (int i = 0; i < _cachedArpNeighbors.Count; i++)
                {
                    LanPeerRecord n = _cachedArpNeighbors[i];
                    baseNeighbors.Add(new LanPeerRecord
                    {
                        PeerIp = n.PeerIp,
                        MacAddress = n.MacAddress,
                        ScopeBadge = n.ScopeBadge,
                        InterfaceName = n.InterfaceName,
                        FirewallProfile = n.FirewallProfile,
                        NeighborState = n.NeighborState,
                        ActiveServices = n.ActiveServices,
                        Direction = n.Direction,
                        ProcessSummary = n.ProcessSummary
                    });
                }
            }

            Dictionary<string, LanPeerRecord> byIp = new Dictionary<string, LanPeerRecord>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < baseNeighbors.Count; i++)
            {
                LanPeerRecord p = baseNeighbors[i];
                if (!string.IsNullOrEmpty(p.PeerIp) && !byIp.ContainsKey(p.PeerIp))
                {
                    byIp[p.PeerIp] = p;
                }
            }

            if (activeConnections != null)
            {
                for (int i = 0; i < activeConnections.Count; i++)
                {
                    ConnectionRecord c = activeConnections[i];
                    if (c == null || !string.Equals(c.CountryCode, "LAN", StringComparison.OrdinalIgnoreCase)) continue;
                    if (string.IsNullOrEmpty(c.RemoteIp)) continue;
                    string cleanPeer = StripScopeId(c.RemoteIp);
                    if (string.IsNullOrEmpty(cleanPeer)) continue;

                    LanPeerRecord existing;
                    string svc = !string.IsNullOrEmpty(c.ServiceLabel) ? c.ServiceLabel : c.Protocol;
                    string cat = !string.IsNullOrEmpty(c.AdapterCategory) ? c.AdapterCategory : "LAN";
                    if (!byIp.TryGetValue(cleanPeer, out existing))
                    {
                        existing = new LanPeerRecord
                        {
                            PeerIp = cleanPeer,
                            MacAddress = "—",
                            ScopeBadge = cat,
                            InterfaceName = !string.IsNullOrEmpty(c.InterfaceName) ? c.InterfaceName : "Local NIC",
                            FirewallProfile = !string.IsNullOrEmpty(c.FirewallProfile) ? c.FirewallProfile : "Private",
                            NeighborState = "ACTIVE SESSION",
                            ActiveServices = svc,
                            Direction = c.Direction ?? "OUT",
                            ProcessSummary = c.ProcessDisplay ?? "—"
                        };
                        byIp[cleanPeer] = existing;
                        baseNeighbors.Insert(0, existing);
                    }
                    else
                    {
                        existing.NeighborState = "ACTIVE SESSION";
                        existing.Direction = string.Equals(c.Direction, "IN", StringComparison.OrdinalIgnoreCase) ? "IN" : (existing.Direction == "IN" ? "IN" : (c.Direction ?? "OUT"));
                        if (!string.IsNullOrEmpty(c.AdapterCategory)) existing.ScopeBadge = c.AdapterCategory;
                        if (existing.ActiveServices == "ARP Neighbor" || string.IsNullOrEmpty(existing.ActiveServices))
                        {
                            existing.ActiveServices = svc;
                        }
                        else if (existing.ActiveServices.IndexOf(svc, StringComparison.OrdinalIgnoreCase) < 0)
                        {
                            existing.ActiveServices = existing.ActiveServices + ", " + svc;
                        }
                        if (string.IsNullOrEmpty(existing.ProcessSummary) || existing.ProcessSummary == "—")
                        {
                            existing.ProcessSummary = c.ProcessDisplay ?? "—";
                        }
                        else if (!string.IsNullOrEmpty(c.ProcessDisplay) && existing.ProcessSummary.IndexOf(c.ProcessDisplay, StringComparison.OrdinalIgnoreCase) < 0)
                        {
                            existing.ProcessSummary = existing.ProcessSummary + ", " + c.ProcessDisplay;
                        }
                    }
                }
            }

            baseNeighbors.Sort(delegate(LanPeerRecord a, LanPeerRecord b)
            {
                int sa = a.NeighborState == "ACTIVE SESSION" ? 0 : (a.NeighborState == "GATEWAY" ? 1 : 2);
                int sb = b.NeighborState == "ACTIVE SESSION" ? 0 : (b.NeighborState == "GATEWAY" ? 1 : 2);
                if (sa != sb) return sa.CompareTo(sb);
                int ca = a.ScopeBadge == "LAN" ? 0 : 1;
                int cb = b.ScopeBadge == "LAN" ? 0 : 1;
                if (ca != cb) return ca.CompareTo(cb);
                return string.Compare(a.PeerIp, b.PeerIp, StringComparison.OrdinalIgnoreCase);
            });

            return baseNeighbors;
        }

        private List<LanPeerRecord> SampleArpNeighborPeersLocked()
        {
            List<LanPeerRecord> list = new List<LanPeerRecord>();
            int size = 0;
            GetIpNetTable(IntPtr.Zero, ref size, false);
            if (size <= 0) return list;

            IntPtr buf = Marshal.AllocHGlobal(size);
            try
            {
                if (GetIpNetTable(buf, ref size, false) != 0) return list;
                int count = Marshal.ReadInt32(buf);
                IntPtr rowPtr = IntPtr.Add(buf, 4);
                int rowSize = Marshal.SizeOf(typeof(MIB_IPNETROW));

                for (int i = 0; i < count; i++)
                {
                    MIB_IPNETROW row = (MIB_IPNETROW)Marshal.PtrToStructure(rowPtr, typeof(MIB_IPNETROW));
                    rowPtr = IntPtr.Add(rowPtr, rowSize);

                    // Only Dynamic (3 = Reachable) or Static (4 = Permanent)
                    if (row.dwType != 3 && row.dwType != 4) continue;

                    byte[] ipBytes = BitConverter.GetBytes(row.dwAddr);
                    if (ipBytes[0] == 127 || ipBytes[0] >= 224 || ipBytes[3] == 255 || ipBytes[3] == 0) continue;

                    IPAddress ipObj = new IPAddress(ipBytes);
                    uint hostVal = GeoIpDatabase.Ipv4ToUint(ipObj);
                    if (!GeoIpDatabase.IsPrivateOrLoopbackV4(hostVal)) continue;

                    string ipStr = ipObj.ToString();
                    AdapterEndpointMeta nicMeta;
                    if (!_ifIndexToAdapter.TryGetValue(row.dwIndex, out nicMeta))
                    {
                        nicMeta = _primaryMeta;
                    }

                    // Skip host's own local NIC IP if present in table, unless it is the gateway
                    if (string.Equals(nicMeta.LocalIp, ipStr, StringComparison.OrdinalIgnoreCase)) continue;

                    string mac = "—";
                    if (row.bPhysAddr != null && row.dwPhysAddrLen >= 6)
                    {
                        bool allFf = true;
                        bool allZero = true;
                        for (int m = 0; m < 6; m++)
                        {
                            if (row.bPhysAddr[m] != 0xFF) allFf = false;
                            if (row.bPhysAddr[m] != 0x00) allZero = false;
                        }
                        if (allFf || allZero) continue;
                        mac = string.Format("{0:X2}:{1:X2}:{2:X2}:{3:X2}:{4:X2}:{5:X2}",
                            row.bPhysAddr[0], row.bPhysAddr[1], row.bPhysAddr[2],
                            row.bPhysAddr[3], row.bPhysAddr[4], row.bPhysAddr[5]);
                    }

                    bool isGw = _protectedHostAndGatewayIps.Contains(ipStr);
                    list.Add(new LanPeerRecord
                    {
                        PeerIp = ipStr,
                        MacAddress = mac,
                        ScopeBadge = !string.IsNullOrEmpty(nicMeta.AdapterCategory) ? nicMeta.AdapterCategory : "LAN",
                        InterfaceName = nicMeta.AdapterName ?? "NIC",
                        FirewallProfile = nicMeta.FirewallProfile ?? "Private",
                        NeighborState = isGw ? "GATEWAY" : (row.dwType == 3 ? "REACHABLE" : "PERMANENT"),
                        ActiveServices = isGw ? "Default Gateway" : "ARP Neighbor",
                        Direction = "—",
                        ProcessSummary = "—"
                    });
                }
            }
            catch
            {
            }
            finally
            {
                Marshal.FreeHGlobal(buf);
            }
            return list;
        }

        public void SampleNow()
        {
            DateTime nowUtc = DateTime.UtcNow;
            if ((nowUtc - _lastProfileMapRefreshUtc).TotalSeconds >= 10.0)
            {
                RefreshWmiAndFirewallProfiles(nowUtc);
            }

            try
            {
                NetworkInterface[] allNics = NetworkInterface.GetAllNetworkInterfaces();
                Dictionary<string, AdapterEndpointMeta> nextIpMap = new Dictionary<string, AdapterEndpointMeta>(StringComparer.OrdinalIgnoreCase);
                Dictionary<string, AdapterEndpointMeta> nextNameMap = new Dictionary<string, AdapterEndpointMeta>(StringComparer.OrdinalIgnoreCase);
                Dictionary<int, AdapterEndpointMeta> nextIfMap = new Dictionary<int, AdapterEndpointMeta>();
                List<AdapterEndpointMeta> nextUpAdapters = new List<AdapterEndpointMeta>();
                List<NetworkInterfaceDetailInfo> allInterfaceDetails = new List<NetworkInterfaceDetailInfo>();
                HashSet<string> nextProtectedIps = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

                AdapterEndpointMeta bestGatewayMeta = null;
                NetworkInterfaceDetailInfo bestGatewayDetail = null;
                int bestGatewayScore = -1;

                AdapterEndpointMeta highestTrafficMeta = null;
                NetworkInterfaceDetailInfo highestTrafficDetail = null;
                double highestTrafficBps = 0.0;

                string vpnName = "";
                bool vpnActive = false;
                double nowSec = _throughputWatch.Elapsed.TotalSeconds;

                for (int i = 0; i < allNics.Length; i++)
                {
                    NetworkInterface nic = allNics[i];
                    if (nic == null || nic.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;

                    string descPlusName = (nic.Description ?? "") + " " + (nic.Name ?? "");
                    if (descPlusName.IndexOf("Loopback", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        descPlusName.IndexOf("QoS Packet", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        descPlusName.IndexOf("WFP ", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        descPlusName.IndexOf(" Teredo", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        descPlusName.IndexOf("ISATAP", StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        continue;
                    }

                    bool isUp = (nic.OperationalStatus == OperationalStatus.Up);
                    string nicMac = "—";
                    try { nicMac = FormatPhysicalMac(nic.GetPhysicalAddress()); } catch { }

                    bool isVpn = nic.NetworkInterfaceType == NetworkInterfaceType.Tunnel ||
                                 nic.NetworkInterfaceType == NetworkInterfaceType.Ppp ||
                                 descPlusName.IndexOf("WireGuard", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                 descPlusName.IndexOf("TAP-Windows", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                 descPlusName.IndexOf("Wintun", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                 descPlusName.IndexOf("Tailscale", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                 descPlusName.IndexOf("OpenVPN", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                 descPlusName.IndexOf("Cisco AnyConnect", StringComparison.OrdinalIgnoreCase) >= 0;

                    // Keep every interface that has a physical MAC address, plus active UP VPN tunnels
                    if (nicMac == "—" && !(isUp && isVpn))
                    {
                        continue;
                    }

                    if (isUp && isVpn && !vpnActive)
                    {
                        vpnActive = true;
                        vpnName = nic.Name;
                    }

                    bool isVirtualSwitch = descPlusName.IndexOf("Docker", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                           descPlusName.IndexOf("VMware", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                           descPlusName.IndexOf("VirtualBox", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                           descPlusName.IndexOf("vEthernet", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                           descPlusName.IndexOf("Hyper-V", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                           descPlusName.IndexOf("WSL", StringComparison.OrdinalIgnoreCase) >= 0;
                    string adapterCat = ClassifyAdapterCategory(nic.NetworkInterfaceType, descPlusName, isVpn);
                    string hwTypeLbl = ClassifyHardwareConnectionType(nic.NetworkInterfaceType, descPlusName, isVpn);

                    IPInterfaceProperties ipProps = null;
                    try { ipProps = nic.GetIPProperties(); } catch { }

                    int ifIdx = -1;
                    if (ipProps != null)
                    {
                        try
                        {
                            IPv4InterfaceProperties v4p = ipProps.GetIPv4Properties();
                            if (v4p != null) ifIdx = v4p.Index;
                        }
                        catch { }
                    }

                    bool hasRealGateway = false;
                    string primaryGwV4 = "";
                    if (ipProps != null && ipProps.GatewayAddresses != null)
                    {
                        GatewayIPAddressInformationCollection gws = ipProps.GatewayAddresses;
                        for (int g = 0; g < gws.Count; g++)
                        {
                            IPAddress gwAddr = gws[g].Address;
                            if (gwAddr != null && !gwAddr.Equals(IPAddress.Any) && !gwAddr.Equals(IPAddress.IPv6Any))
                            {
                                hasRealGateway = true;
                                IPAddress unwrappedGw = GeoIpDatabase.UnwrapIpv4Mapped(gwAddr);
                                string gwStr = StripScopeId(unwrappedGw.ToString());
                                if (!string.IsNullOrEmpty(gwStr))
                                {
                                    if (isUp) nextProtectedIps.Add(gwStr);
                                    if (unwrappedGw.AddressFamily == AddressFamily.InterNetwork && string.IsNullOrEmpty(primaryGwV4))
                                    {
                                        primaryGwV4 = gwStr;
                                    }
                                }
                            }
                        }
                    }

                    string profileName = ResolveAdapterProfileName(ifIdx, nic.Name);
                    bool profileFwOn = IsProfileFirewallEnabled(profileName);
                    string speedLbl = isUp ? FormatLinkSpeed(nic.Speed) : "Disconnected";

                    string primaryV4 = "";
                    string primaryV6 = "";
                    uint subnetPrefixV4 = 0;
                    uint subnetMaskV4 = 0;
                    UnicastIPAddressInformationCollection unicasts = ipProps != null ? ipProps.UnicastAddresses : null;
                    if (unicasts != null)
                    {
                        for (int u = 0; u < unicasts.Count; u++)
                        {
                            IPAddress uAddr = unicasts[u].Address;
                            if (uAddr == null) continue;
                            if (uAddr.AddressFamily == AddressFamily.InterNetwork && string.IsNullOrEmpty(primaryV4))
                            {
                                primaryV4 = uAddr.ToString();
                                try
                                {
                                    IPAddress maskAddr = unicasts[u].IPv4Mask;
                                    uint ipU32, maskU32;
                                    if (maskAddr != null &&
                                        TryParseIpv4UInt32(primaryV4, out ipU32) &&
                                        TryParseIpv4UInt32(maskAddr.ToString(), out maskU32) &&
                                        maskU32 != 0)
                                    {
                                        subnetMaskV4 = maskU32;
                                        subnetPrefixV4 = ipU32 & maskU32;
                                    }
                                }
                                catch { }
                            }
                            else if (uAddr.AddressFamily == AddressFamily.InterNetworkV6 && string.IsNullOrEmpty(primaryV6))
                            {
                                primaryV6 = StripScopeId(uAddr.ToString());
                            }
                        }
                    }

                    // Per-interface byte & live rate telemetry
                    long nicRxBytes = 0;
                    long nicTxBytes = 0;
                    double nicRxBps = 0.0;
                    double nicTxBps = 0.0;
                    try
                    {
                        IPInterfaceStatistics stats = nic.GetIPStatistics();
                        if (stats != null)
                        {
                            nicRxBytes = Math.Max(0L, stats.BytesReceived);
                            nicTxBytes = Math.Max(0L, stats.BytesSent);
                        }
                    }
                    catch { }

                    if (!string.IsNullOrEmpty(nic.Id))
                    {
                        lock (_lock)
                        {
                            PerAdapterThroughputTracker trk;
                            if (!_perNicTrackers.TryGetValue(nic.Id, out trk))
                            {
                                trk = new PerAdapterThroughputTracker
                                {
                                    PrevRx = nicRxBytes,
                                    PrevTx = nicTxBytes,
                                    LastSec = nowSec,
                                    SmoothedRxBps = 0.0,
                                    SmoothedTxBps = 0.0
                                };
                                _perNicTrackers[nic.Id] = trk;
                            }
                            else
                            {
                                double dt = nowSec - trk.LastSec;
                                if (dt >= 0.2)
                                {
                                    double instRx = isUp ? Math.Max(0.0, (nicRxBytes - trk.PrevRx) / dt) : 0.0;
                                    double instTx = isUp ? Math.Max(0.0, (nicTxBytes - trk.PrevTx) / dt) : 0.0;
                                    trk.SmoothedRxBps = isUp ? ((instRx * 0.75) + (trk.SmoothedRxBps * 0.25)) : 0.0;
                                    trk.SmoothedTxBps = isUp ? ((instTx * 0.75) + (trk.SmoothedTxBps * 0.25)) : 0.0;
                                    trk.PrevRx = nicRxBytes;
                                    trk.PrevTx = nicTxBytes;
                                    trk.LastSec = nowSec;
                                }
                            }
                            nicRxBps = trk.SmoothedRxBps;
                            nicTxBps = trk.SmoothedTxBps;
                        }
                    }

                    long nicTotalBytes = nicRxBytes + nicTxBytes;
                    AdapterEndpointMeta meta = new AdapterEndpointMeta
                    {
                        InterfaceIndex = ifIdx,
                        AdapterId = nic.Id,
                        AdapterName = nic.Name ?? "NIC",
                        Description = nic.Description ?? "",
                        AdapterCategory = adapterCat,
                        ConnectionTypeLabel = hwTypeLbl,
                        MacAddress = nicMac,
                        DefaultGatewayIp = primaryGwV4,
                        LinkSpeedLabel = speedLbl,
                        LocalIp = primaryV4,
                        SubnetPrefixV4 = subnetPrefixV4,
                        SubnetMaskV4 = subnetMaskV4,
                        FirewallProfile = profileName,
                        FirewallEnabledForProfile = profileFwOn
                    };

                    NetworkInterfaceDetailInfo detail = new NetworkInterfaceDetailInfo
                    {
                        AdapterId = nic.Id,
                        InterfaceIndex = ifIdx,
                        Name = nic.Name ?? "NIC",
                        Description = nic.Description ?? "",
                        ConnectionType = hwTypeLbl,
                        IsUp = isUp,
                        IsCurrentTrafficPrimary = false,
                        StatusBadge = isUp ? "CONNECTED" : "STANDBY",
                        MacAddress = nicMac,
                        IpAddress = primaryV4,
                        Ipv6Address = primaryV6,
                        DefaultGateway = primaryGwV4,
                        LinkSpeed = speedLbl,
                        FirewallProfile = profileName,
                        FirewallEnabled = profileFwOn,
                        RxBytesPerSec = nicRxBps,
                        TxBytesPerSec = nicTxBps,
                        LiveThroughputText = isUp
                            ? ("↓ " + FormatByteRate(nicRxBps) + "  ↑ " + FormatByteRate(nicTxBps))
                            : "—",
                        RxBytes = nicRxBytes,
                        TxBytes = nicTxBytes,
                        TotalBytes = nicTotalBytes,
                        TotalBytesText = ForensicTransferStore.FormatByteSize(nicTotalBytes)
                    };
                    allInterfaceDetails.Add(detail);

                    if (!string.IsNullOrEmpty(meta.AdapterName) && (isUp || !nextNameMap.ContainsKey(meta.AdapterName)))
                    {
                        nextNameMap[meta.AdapterName] = meta;
                    }

                    if (isUp)
                    {
                        if (ifIdx >= 0) nextIfMap[ifIdx] = meta;
                        nextUpAdapters.Add(meta);

                        if (unicasts != null)
                        {
                            for (int u = 0; u < unicasts.Count; u++)
                            {
                                IPAddress uAddr = unicasts[u].Address;
                                if (uAddr == null) continue;
                                string key = StripScopeId(GeoIpDatabase.UnwrapIpv4Mapped(uAddr).ToString());
                                if (!string.IsNullOrEmpty(key))
                                {
                                    nextIpMap[key] = meta;
                                    nextProtectedIps.Add(key);
                                }
                            }
                        }

                        int score = 0;
                        if (hasRealGateway) score += 1000;
                        if (!isVirtualSwitch) score += 300;
                        if (isVpn && hasRealGateway) score += 200;
                        if (!string.IsNullOrEmpty(primaryV4)) score += 50;
                        if (_ifIndexToProfile.ContainsKey(ifIdx)) score += 100;

                        if (score > bestGatewayScore)
                        {
                            bestGatewayScore = score;
                            bestGatewayMeta = meta;
                            bestGatewayDetail = detail;
                        }

                        double liveBps = nicRxBps + nicTxBps;
                        if (!isVirtualSwitch && (!string.IsNullOrEmpty(primaryV4) || hasRealGateway) && liveBps > highestTrafficBps)
                        {
                            highestTrafficBps = liveBps;
                            highestTrafficMeta = meta;
                            highestTrafficDetail = detail;
                        }
                    }
                }

                // Prefer the active interface carrying real current traffic (if a secondary NIC like Wi-Fi or LAN 2 is actively streaming),
                // defaulting cleanly to the best default-gateway interface!
                AdapterEndpointMeta chosenMeta = bestGatewayMeta ?? _primaryMeta;
                NetworkInterfaceDetailInfo chosenDetail = bestGatewayDetail;
                if (highestTrafficMeta != null && highestTrafficDetail != null && highestTrafficBps >= 1024.0)
                {
                    double gwBps = bestGatewayDetail != null ? (bestGatewayDetail.RxBytesPerSec + bestGatewayDetail.TxBytesPerSec) : 0.0;
                    if (highestTrafficBps > gwBps * 1.5)
                    {
                        chosenMeta = highestTrafficMeta;
                        chosenDetail = highestTrafficDetail;
                    }
                }

                if (chosenDetail != null)
                {
                    chosenDetail.IsCurrentTrafficPrimary = true;
                    chosenDetail.StatusBadge = "ACTIVE TRAFFIC";
                }

                allInterfaceDetails.Sort(delegate(NetworkInterfaceDetailInfo a, NetworkInterfaceDetailInfo b)
                {
                    if (a.IsCurrentTrafficPrimary != b.IsCurrentTrafficPrimary) return a.IsCurrentTrafficPrimary ? -1 : 1;
                    if (a.IsUp != b.IsUp) return a.IsUp ? -1 : 1;
                    return string.Compare(a.Name ?? "", b.Name ?? "", StringComparison.OrdinalIgnoreCase);
                });

                double rxRate = chosenDetail != null ? chosenDetail.RxBytesPerSec : 0.0;
                double txRate = chosenDetail != null ? chosenDetail.TxBytesPerSec : 0.0;
                long chosenRxBytes = chosenDetail != null ? chosenDetail.RxBytes : 0L;
                long chosenTxBytes = chosenDetail != null ? chosenDetail.TxBytes : 0L;

                string rxStr = "↓ " + FormatByteRate(rxRate);
                string txStr = "↑ " + FormatByteRate(txRate);
                long combinedBytes = chosenRxBytes + chosenTxBytes;

                LiveNetworkSummary summary = new LiveNetworkSummary
                {
                    ActiveInterfaceName = chosenMeta.AdapterName,
                    ActiveInterfaceDescription = chosenMeta.Description,
                    ActiveConnectionType = chosenMeta.ConnectionTypeLabel ?? "Ethernet",
                    ActiveInterfaceMac = chosenMeta.MacAddress ?? "—",
                    ActiveInterfaceLinkSpeed = chosenMeta.LinkSpeedLabel,
                    ActiveInterfaceIp = chosenMeta.LocalIp,
                    ActiveFirewallProfile = chosenMeta.FirewallProfile,
                    ActiveProfileFirewallOn = chosenMeta.FirewallEnabledForProfile,
                    FirewallProfilesSummary = _fwProfilesSummary,
                    VpnDetected = vpnActive,
                    VpnAdapterName = vpnName,
                    RxBytesPerSec = rxRate,
                    TxBytesPerSec = txRate,
                    RxRateText = rxStr,
                    TxRateText = txStr,
                    CombinedSpeedText = rxStr + "   " + txStr,
                    ActiveInterfaceRxBytes = chosenRxBytes,
                    ActiveInterfaceTxBytes = chosenTxBytes,
                    ActiveInterfaceTotalBytes = combinedBytes,
                    ActiveInterfaceTotalText = ForensicTransferStore.FormatByteSize(combinedBytes),
                    Interfaces = allInterfaceDetails
                };

                lock (_lock)
                {
                    _ipToAdapter = nextIpMap;
                    _nameToAdapter = nextNameMap;
                    _ifIndexToAdapter = nextIfMap;
                    _allUpAdapters = nextUpAdapters;
                    _protectedHostAndGatewayIps = nextProtectedIps;
                    _primaryMeta = chosenMeta;
                    _latestSummary = summary;
                }
            }
            catch
            {
            }
        }

        private void RefreshWmiAndFirewallProfiles(DateTime nowUtc)
        {
            _lastProfileMapRefreshUtc = nowUtc;

            // 1. Read enabled status per profile from Registry
            try
            {
                _domFwOn = ReadProfileRegistryEnabled(@"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile");
                _privFwOn = ReadProfileRegistryEnabled(@"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile");
                _pubFwOn = ReadProfileRegistryEnabled(@"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile");

                List<string> active = new List<string>();
                if (_domFwOn) active.Add("Domain");
                if (_privFwOn) active.Add("Private");
                if (_pubFwOn) active.Add("Public");
                _fwProfilesSummary = active.Count == 3
                    ? "All Profiles ON"
                    : (active.Count == 0 ? "Firewall OFF" : (string.Join("+", active.ToArray()) + " ON"));
            }
            catch { }

            // 2. Query active global firewall profile mask via HNetCfg.FwPolicy2 as fallback
            try
            {
                Type fwType = Type.GetTypeFromProgID("HNetCfg.FwPolicy2");
                if (fwType != null)
                {
                    object fwObj = Activator.CreateInstance(fwType);
                    int mask = Convert.ToInt32(fwType.InvokeMember("CurrentProfileTypes", BindingFlags.GetProperty, null, fwObj, null));
                    if ((mask & 1) != 0) _fallbackProfile = "Domain";
                    else if ((mask & 2) != 0) _fallbackProfile = "Private";
                    else if ((mask & 4) != 0) _fallbackProfile = "Public";
                }
            }
            catch { }

            // 3. Query per-interface NetworkCategory via MSFT_NetConnectionProfile (0=Public, 1=Private, 2=DomainAuthenticated)
            try
            {
                Dictionary<int, string> idxMap = new Dictionary<int, string>();
                Dictionary<string, string> aliasMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

                using (ManagementObjectSearcher mos = new ManagementObjectSearcher(
                    @"root\StandardCimv2",
                    "SELECT InterfaceIndex, InterfaceAlias, NetworkCategory FROM MSFT_NetConnectionProfile"))
                {
                    foreach (ManagementBaseObject mo in mos.Get())
                    {
                        if (mo == null) continue;
                        int idx = -1;
                        try { idx = Convert.ToInt32(mo["InterfaceIndex"]); } catch { }
                        string alias = Convert.ToString(mo["InterfaceAlias"]) ?? "";
                        int cat = 0;
                        try { cat = Convert.ToInt32(mo["NetworkCategory"]); } catch { }

                        string prof = cat == 2 ? "Domain" : (cat == 1 ? "Private" : "Public");
                        if (idx >= 0) idxMap[idx] = prof;
                        if (!string.IsNullOrEmpty(alias)) aliasMap[alias] = prof;
                    }
                }

                lock (_lock)
                {
                    _ifIndexToProfile = idxMap;
                    _aliasToProfile = aliasMap;
                }
            }
            catch
            {
            }
        }

        private string ResolveAdapterProfileName(int ifIdx, string adapterName)
        {
            lock (_lock)
            {
                string p;
                if (ifIdx >= 0 && _ifIndexToProfile.TryGetValue(ifIdx, out p)) return p;
                if (!string.IsNullOrEmpty(adapterName) && _aliasToProfile.TryGetValue(adapterName, out p)) return p;
                return _fallbackProfile;
            }
        }

        private bool IsProfileFirewallEnabled(string profileName)
        {
            if (string.Equals(profileName, "Domain", StringComparison.OrdinalIgnoreCase)) return _domFwOn;
            if (string.Equals(profileName, "Private", StringComparison.OrdinalIgnoreCase)) return _privFwOn;
            return _pubFwOn;
        }

        private static bool ReadProfileRegistryEnabled(string subKey)
        {
            using (RegistryKey rk = Registry.LocalMachine.OpenSubKey(subKey, false))
            {
                if (rk == null) return true;
                object v = rk.GetValue("EnableFirewall");
                if (v is int) return ((int)v) != 0;
                return true;
            }
        }

        private static string StripScopeId(string ip)
        {
            if (string.IsNullOrEmpty(ip)) return "";
            string s = ip.Trim().Trim('[', ']');
            int pct = s.IndexOf('%');
            return pct > 0 ? s.Substring(0, pct) : s;
        }

        public static string FormatLinkSpeed(long bitsPerSec)
        {
            if (bitsPerSec <= 0) return "Active";
            if (bitsPerSec >= 1000000000L)
            {
                double gbps = bitsPerSec / 1000000000.0;
                return gbps >= 9.95 ? string.Format("{0:0} Gbps", gbps) : string.Format("{0:0.#} Gbps", gbps);
            }
            if (bitsPerSec >= 1000000L)
            {
                return string.Format("{0:0} Mbps", bitsPerSec / 1000000.0);
            }
            if (bitsPerSec >= 1000L)
            {
                return string.Format("{0:0} Kbps", bitsPerSec / 1000.0);
            }
            return bitsPerSec + " bps";
        }

        public static string FormatByteRate(double bytesPerSec)
        {
            if (bytesPerSec < 1.0) return "0 B/s";
            if (bytesPerSec < 1024.0) return string.Format("{0:0} B/s", bytesPerSec);
            double kb = bytesPerSec / 1024.0;
            if (kb < 100.0) return string.Format("{0:0.0} KB/s", kb);
            if (kb < 1024.0) return string.Format("{0:0} KB/s", kb);
            double mb = kb / 1024.0;
            if (mb < 1024.0) return string.Format("{0:0.00} MB/s", mb);
            double gb = mb / 1024.0;
            return string.Format("{0:0.00} GB/s", gb);
        }
    }
}
