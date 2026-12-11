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
        public string LinkSpeedLabel { get; set; }
        public string LocalIp { get; set; }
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

        private readonly object _lock = new object();
        private readonly Stopwatch _throughputWatch = Stopwatch.StartNew();

        private string _trackedAdapterId;
        private long _prevRxBytes;
        private long _prevTxBytes;
        private double _lastSampleSec = -1.0;
        private double _smoothedRxBps;
        private double _smoothedTxBps;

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
            string cleanIp = StripScopeId(localIpRaw);
            lock (_lock)
            {
                AdapterEndpointMeta found;
                if (!string.IsNullOrEmpty(cleanIp) && _ipToAdapter.TryGetValue(cleanIp, out found))
                {
                    return found;
                }
                return _primaryMeta;
            }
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
                Dictionary<int, AdapterEndpointMeta> nextIfMap = new Dictionary<int, AdapterEndpointMeta>();
                HashSet<string> nextProtectedIps = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

                NetworkInterface chosenPrimary = null;
                int bestScore = -1;
                string vpnName = "";
                bool vpnActive = false;

                for (int i = 0; i < allNics.Length; i++)
                {
                    NetworkInterface nic = allNics[i];
                    if (nic == null || nic.OperationalStatus != OperationalStatus.Up) continue;
                    if (nic.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;

                    string descPlusName = (nic.Description ?? "") + " " + (nic.Name ?? "");
                    bool isVpn = nic.NetworkInterfaceType == NetworkInterfaceType.Tunnel ||
                                 nic.NetworkInterfaceType == NetworkInterfaceType.Ppp ||
                                 descPlusName.IndexOf("WireGuard", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                 descPlusName.IndexOf("TAP-Windows", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                 descPlusName.IndexOf("Wintun", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                 descPlusName.IndexOf("Tailscale", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                 descPlusName.IndexOf("OpenVPN", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                 descPlusName.IndexOf("Cisco AnyConnect", StringComparison.OrdinalIgnoreCase) >= 0;

                    if (isVpn && !vpnActive)
                    {
                        vpnActive = true;
                        vpnName = nic.Name;
                    }

                    bool isVirtualSwitch = descPlusName.IndexOf("Docker", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                           descPlusName.IndexOf("VMware", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                           descPlusName.IndexOf("VirtualBox", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                           descPlusName.IndexOf("vEthernet", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                           descPlusName.IndexOf("Hyper-V", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                           descPlusName.IndexOf("WSL", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                           descPlusName.IndexOf("Loopback", StringComparison.OrdinalIgnoreCase) >= 0;
                    string adapterCat = ClassifyAdapterCategory(nic.NetworkInterfaceType, descPlusName, isVpn);

                    IPInterfaceProperties ipProps = null;
                    try { ipProps = nic.GetIPProperties(); } catch { }
                    if (ipProps == null) continue;

                    int ifIdx = -1;
                    try
                    {
                        IPv4InterfaceProperties v4p = ipProps.GetIPv4Properties();
                        if (v4p != null) ifIdx = v4p.Index;
                    }
                    catch { }

                    bool hasRealGateway = false;
                    GatewayIPAddressInformationCollection gws = ipProps.GatewayAddresses;
                    if (gws != null)
                    {
                        for (int g = 0; g < gws.Count; g++)
                        {
                            IPAddress gwAddr = gws[g].Address;
                            if (gwAddr != null && !gwAddr.Equals(IPAddress.Any) && !gwAddr.Equals(IPAddress.IPv6Any))
                            {
                                hasRealGateway = true;
                                string gwStr = StripScopeId(GeoIpDatabase.UnwrapIpv4Mapped(gwAddr).ToString());
                                if (!string.IsNullOrEmpty(gwStr)) nextProtectedIps.Add(gwStr);
                            }
                        }
                    }

                    string profileName = ResolveAdapterProfileName(ifIdx, nic.Name);
                    bool profileFwOn = IsProfileFirewallEnabled(profileName);
                    string speedLbl = FormatLinkSpeed(nic.Speed);

                    string primaryV4 = "";
                    UnicastIPAddressInformationCollection unicasts = ipProps.UnicastAddresses;
                    if (unicasts != null)
                    {
                        for (int u = 0; u < unicasts.Count; u++)
                        {
                            IPAddress uAddr = unicasts[u].Address;
                            if (uAddr == null) continue;
                            if (uAddr.AddressFamily == AddressFamily.InterNetwork && string.IsNullOrEmpty(primaryV4))
                            {
                                primaryV4 = uAddr.ToString();
                            }
                        }
                    }

                    AdapterEndpointMeta meta = new AdapterEndpointMeta
                    {
                        InterfaceIndex = ifIdx,
                        AdapterId = nic.Id,
                        AdapterName = nic.Name ?? "NIC",
                        Description = nic.Description ?? "",
                        AdapterCategory = adapterCat,
                        LinkSpeedLabel = speedLbl,
                        LocalIp = primaryV4,
                        FirewallProfile = profileName,
                        FirewallEnabledForProfile = profileFwOn
                    };
                    if (ifIdx >= 0) nextIfMap[ifIdx] = meta;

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

                    if (score > bestScore)
                    {
                        bestScore = score;
                        chosenPrimary = nic;
                    }
                }

                double rxRate = 0.0;
                double txRate = 0.0;
                AdapterEndpointMeta chosenMeta = _primaryMeta;

                if (chosenPrimary != null)
                {
                    IPInterfaceProperties cProps = chosenPrimary.GetIPProperties();
                    int cIdx = -1;
                    try
                    {
                        IPv4InterfaceProperties cv4 = cProps.GetIPv4Properties();
                        if (cv4 != null) cIdx = cv4.Index;
                    }
                    catch { }

                    string cProf = ResolveAdapterProfileName(cIdx, chosenPrimary.Name);
                    string cIp = "";
                    foreach (UnicastIPAddressInformation ua in cProps.UnicastAddresses)
                    {
                        if (ua.Address != null && ua.Address.AddressFamily == AddressFamily.InterNetwork)
                        {
                            cIp = ua.Address.ToString();
                            break;
                        }
                    }

                    string cDesc = (chosenPrimary.Description ?? "") + " " + (chosenPrimary.Name ?? "");
                    bool cIsVpn = chosenPrimary.NetworkInterfaceType == NetworkInterfaceType.Tunnel ||
                                  chosenPrimary.NetworkInterfaceType == NetworkInterfaceType.Ppp ||
                                  cDesc.IndexOf("WireGuard", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                  cDesc.IndexOf("Tailscale", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                  cDesc.IndexOf("Wintun", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                  cDesc.IndexOf("OpenVPN", StringComparison.OrdinalIgnoreCase) >= 0;
                    chosenMeta = new AdapterEndpointMeta
                    {
                        InterfaceIndex = cIdx,
                        AdapterId = chosenPrimary.Id,
                        AdapterName = chosenPrimary.Name ?? "NIC",
                        Description = chosenPrimary.Description ?? "",
                        AdapterCategory = ClassifyAdapterCategory(chosenPrimary.NetworkInterfaceType, cDesc, cIsVpn),
                        LinkSpeedLabel = FormatLinkSpeed(chosenPrimary.Speed),
                        LocalIp = cIp,
                        FirewallProfile = cProf,
                        FirewallEnabledForProfile = IsProfileFirewallEnabled(cProf)
                    };

                    IPInterfaceStatistics stats = chosenPrimary.GetIPStatistics();
                    long curRx = stats.BytesReceived;
                    long curTx = stats.BytesSent;
                    double nowSec = _throughputWatch.Elapsed.TotalSeconds;

                    lock (_lock)
                    {
                        if (_trackedAdapterId != chosenPrimary.Id || _lastSampleSec < 0.0)
                        {
                            _trackedAdapterId = chosenPrimary.Id;
                            _prevRxBytes = curRx;
                            _prevTxBytes = curTx;
                            _lastSampleSec = nowSec;
                            _smoothedRxBps = 0.0;
                            _smoothedTxBps = 0.0;
                        }
                        else
                        {
                            double dt = nowSec - _lastSampleSec;
                            if (dt >= 0.2)
                            {
                                double instRx = Math.Max(0.0, (curRx - _prevRxBytes) / dt);
                                double instTx = Math.Max(0.0, (curTx - _prevTxBytes) / dt);
                                _smoothedRxBps = _lastSampleSec > 0 ? ((instRx * 0.75) + (_smoothedRxBps * 0.25)) : instRx;
                                _smoothedTxBps = _lastSampleSec > 0 ? ((instTx * 0.75) + (_smoothedTxBps * 0.25)) : instTx;
                                _prevRxBytes = curRx;
                                _prevTxBytes = curTx;
                                _lastSampleSec = nowSec;
                            }
                        }
                        rxRate = _smoothedRxBps;
                        txRate = _smoothedTxBps;
                    }
                }

                string rxStr = "↓ " + FormatByteRate(rxRate);
                string txStr = "↑ " + FormatByteRate(txRate);

                LiveNetworkSummary summary = new LiveNetworkSummary
                {
                    ActiveInterfaceName = chosenMeta.AdapterName,
                    ActiveInterfaceDescription = chosenMeta.Description,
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
                    CombinedSpeedText = rxStr + "   " + txStr
                };

                lock (_lock)
                {
                    _ipToAdapter = nextIpMap;
                    _ifIndexToAdapter = nextIfMap;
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
