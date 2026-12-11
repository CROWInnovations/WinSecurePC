using System;
using System.Collections;
using System.Collections.Generic;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Threading;
using Microsoft.Win32;

namespace WinSecurePC.Core
{
    public sealed class WfpFirewallManager : IDisposable
    {
        private const uint RPC_C_AUTHN_WINNT = 10;
        private const uint FWPM_SESSION_FLAG_DYNAMIC = 0x00000001;

        private const uint FWP_UINT8 = 1;
        private const uint FWP_UINT32 = 3;
        private const uint FWP_BYTE_ARRAY16_TYPE = 11;
        private const uint FWP_BYTE_BLOB_TYPE = 12;
        private const uint FWP_V4_ADDR_MASK = 256;
        private const uint FWP_RANGE_TYPE = 258;

        private const uint FWP_MATCH_EQUAL = 0;
        private const uint FWP_MATCH_RANGE = 5;

        private const uint FWP_ACTION_BLOCK = 0x00001001;
        private const uint FWP_ACTION_PERMIT = 0x00001002;

        private static readonly Guid SubLayerGuid = new Guid("7E4A9D21-5B68-4F92-9A14-8C32E10F5501");

        private static readonly Guid FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4 = new Guid("e1cd9fe7-f4b5-4273-96c0-592e487b8650");
        private static readonly Guid FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6 = new Guid("a3b42c97-9f04-4672-b87e-cee9c483257f");
        private static readonly Guid FWPM_LAYER_ALE_AUTH_CONNECT_V4 = new Guid("c38d57d1-05a7-4c33-904f-7fbceee60e82");
        private static readonly Guid FWPM_LAYER_ALE_AUTH_CONNECT_V6 = new Guid("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");

        private static readonly Guid FWPM_CONDITION_IP_REMOTE_ADDRESS = new Guid("b235ae9a-1d64-49b8-a44c-5ff3d9095045");
        private static readonly Guid FWPM_CONDITION_ALE_APP_ID = new Guid("d78e1e87-8644-4ea5-9437-d809ecefc971");

        [StructLayout(LayoutKind.Sequential)]
        private struct FWPM_DISPLAY_DATA0
        {
            public IntPtr name;
            public IntPtr description;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct FWP_BYTE_BLOB
        {
            public uint size;
            public IntPtr data;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct FWPM_SESSION0
        {
            public Guid sessionKey;
            public FWPM_DISPLAY_DATA0 displayData;
            public uint flags;
            public uint txnWaitTimeoutInMSec;
            public uint processId;
            public IntPtr sid;
            public IntPtr username;
            public int kernelMode;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct FWPM_SUBLAYER0
        {
            public Guid subLayerKey;
            public FWPM_DISPLAY_DATA0 displayData;
            public ushort flags;
            public IntPtr providerKey;
            public FWP_BYTE_BLOB providerData;
            public ushort weight;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct FWP_VALUE0
        {
            public uint type;
            public IntPtr value;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct FWP_RANGE0
        {
            public FWP_VALUE0 valueLow;
            public FWP_VALUE0 valueHigh;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct FWPM_FILTER_CONDITION0
        {
            public Guid fieldKey;
            public uint matchType;
            public FWP_VALUE0 conditionValue;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct FWPM_ACTION0
        {
            public uint type;
            public Guid filterType;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct FWPM_FILTER0
        {
            public Guid filterKey;
            public FWPM_DISPLAY_DATA0 displayData;
            public uint flags;
            public IntPtr providerKey;
            public FWP_BYTE_BLOB providerData;
            public Guid layerKey;
            public Guid subLayerKey;
            public FWP_VALUE0 weight;
            public uint numFilterConditions;
            public IntPtr filterCondition;
            public FWPM_ACTION0 action;
            public Guid rawContext;
            public IntPtr reserved;
            public ulong filterId;
            public FWP_VALUE0 effectiveWeight;
        }

        [DllImport("fwpuclnt.dll", ExactSpelling = true)]
        private static extern uint FwpmEngineOpen0(
            [MarshalAs(UnmanagedType.LPWStr)] string serverName,
            uint authnService,
            IntPtr authIdentity,
            ref FWPM_SESSION0 session,
            out IntPtr engineHandle);

        [DllImport("fwpuclnt.dll", ExactSpelling = true)]
        private static extern uint FwpmEngineClose0(IntPtr engineHandle);

        [DllImport("fwpuclnt.dll", ExactSpelling = true)]
        private static extern uint FwpmTransactionBegin0(IntPtr engineHandle, uint flags);

        [DllImport("fwpuclnt.dll", ExactSpelling = true)]
        private static extern uint FwpmTransactionCommit0(IntPtr engineHandle);

        [DllImport("fwpuclnt.dll", ExactSpelling = true)]
        private static extern uint FwpmTransactionAbort0(IntPtr engineHandle);

        [DllImport("fwpuclnt.dll", ExactSpelling = true)]
        private static extern uint FwpmSubLayerAdd0(IntPtr engineHandle, ref FWPM_SUBLAYER0 subLayer, IntPtr sd);

        [DllImport("fwpuclnt.dll", ExactSpelling = true)]
        private static extern uint FwpmFilterAdd0(IntPtr engineHandle, ref FWPM_FILTER0 filter, IntPtr sd, out ulong id);

        [DllImport("fwpuclnt.dll", ExactSpelling = true)]
        private static extern uint FwpmFilterDeleteById0(IntPtr engineHandle, ulong id);

        [DllImport("fwpuclnt.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
        private static extern uint FwpmGetAppIdFromFileName0(string fileName, out IntPtr appId);

        [DllImport("fwpuclnt.dll", ExactSpelling = true)]
        private static extern void FwpmFreeMemory0(ref IntPtr p);

        [StructLayout(LayoutKind.Sequential)]
        private struct MIB_TCPROW
        {
            public uint dwState;
            public uint dwLocalAddr;
            public uint dwLocalPort;
            public uint dwRemoteAddr;
            public uint dwRemotePort;
        }

        [DllImport("iphlpapi.dll", ExactSpelling = true)]
        private static extern uint GetTcpTable(IntPtr pTcpTable, ref int pdwSize, bool bOrder);

        [DllImport("iphlpapi.dll", ExactSpelling = true)]
        private static extern uint SetTcpEntry(ref MIB_TCPROW pTcpRow);

        private IntPtr _engineHandle = IntPtr.Zero;
        private readonly List<ulong> _installedFilterIds = new List<ulong>();
        private readonly HashSet<uint> _dynamicDomainV4 = new HashSet<uint>();
        private readonly object _sync = new object();
        private readonly object _queueLock = new object();
        private GeoIpDatabase _pendingGeoDb;
        private SecurityPolicyConfig _pendingPolicy;
        private bool _workerRunning;
        private volatile bool _disposed;

        private bool _kernelActive;
        private string _statusDetail = "Initializing";
        private int _v4RangesInstalled;
        private int _v6RangesInstalled;
        private int _localSymmetricPermitsInstalled;
        private volatile int _dynamicDomainIpsCount;

        public bool IsKernelActive { get { return _kernelActive; } }
        public string StatusDetail { get { return _statusDetail; } }
        public int Ipv4RangesInstalled { get { return _v4RangesInstalled; } }
        public int Ipv6RangesInstalled { get { return _v6RangesInstalled; } }
        public int LocalSymmetricPermitsInstalled { get { return _localSymmetricPermitsInstalled; } }
        public int DynamicDomainIpsBlocked { get { return _dynamicDomainIpsCount; } }

        public bool InitializeEngine()
        {
            lock (_sync)
            {
                if (_engineHandle != IntPtr.Zero) return _kernelActive;

                IntPtr namePtr = Marshal.StringToHGlobalUni("WinSecurePC Dynamic WFP Session");
                IntPtr descPtr = Marshal.StringToHGlobalUni("Kernel GeoIP & TLD Firewall Session (Auto-Cleaned on Exit)");
                IntPtr subNamePtr = Marshal.StringToHGlobalUni("WinSecurePC GeoIP Sublayer");
                try
                {
                    FWPM_SESSION0 session = new FWPM_SESSION0
                    {
                        sessionKey = Guid.NewGuid(),
                        displayData = new FWPM_DISPLAY_DATA0 { name = namePtr, description = descPtr },
                        flags = FWPM_SESSION_FLAG_DYNAMIC,
                        txnWaitTimeoutInMSec = 15000
                    };

                    IntPtr handle;
                    uint rc = FwpmEngineOpen0(null, RPC_C_AUTHN_WINNT, IntPtr.Zero, ref session, out handle);
                    if (rc != 0 || handle == IntPtr.Zero)
                    {
                        _kernelActive = false;
                        if (rc == 5 || rc == 0x80320005u)
                        {
                            _statusDetail = "Tracking Mode (Run as Administrator / Service for Kernel WFP Blocking)";
                        }
                        else
                        {
                            _statusDetail = string.Format("WFP unavailable (0x{0:X8})", rc);
                        }
                        return false;
                    }

                    _engineHandle = handle;

                    FWPM_SUBLAYER0 sub = new FWPM_SUBLAYER0
                    {
                        subLayerKey = SubLayerGuid,
                        displayData = new FWPM_DISPLAY_DATA0 { name = subNamePtr, description = descPtr },
                        flags = 0,
                        weight = 0x8000
                    };

                    uint src = FwpmSubLayerAdd0(_engineHandle, ref sub, IntPtr.Zero);
                    // 0x80320009 = FWP_E_ALREADY_EXISTS
                    if (src != 0 && src != 0x80320009u)
                    {
                        FwpmEngineClose0(_engineHandle);
                        _engineHandle = IntPtr.Zero;
                        _kernelActive = false;
                        if (src == 5 || src == 0x80320005u)
                        {
                            _statusDetail = "Tracking Active (Run as Admin / Install Service for Kernel WFP Blocking)";
                        }
                        else
                        {
                            _statusDetail = string.Format("WFP sublayer unavailable (0x{0:X8})", src);
                        }
                        return false;
                    }

                    _kernelActive = true;
                    _statusDetail = "WFP Kernel Sublayer Active (Dynamic Fail-Safe)";
                    return true;
                }
                catch (Exception ex)
                {
                    _kernelActive = false;
                    _statusDetail = "WFP error: " + ex.Message;
                    return false;
                }
                finally
                {
                    Marshal.FreeHGlobal(namePtr);
                    Marshal.FreeHGlobal(descPtr);
                    Marshal.FreeHGlobal(subNamePtr);
                }
            }
        }

        public void QueueApplyPolicy(GeoIpDatabase geoDb, SecurityPolicyConfig policy)
        {
            if (geoDb == null || policy == null || _disposed) return;
            lock (_queueLock)
            {
                _pendingGeoDb = geoDb;
                _pendingPolicy = policy;
                if (_workerRunning) return;
                _workerRunning = true;
            }

            Thread worker = new Thread(delegate()
            {
                while (!_disposed)
                {
                    GeoIpDatabase g;
                    SecurityPolicyConfig p;
                    lock (_queueLock)
                    {
                        g = _pendingGeoDb;
                        p = _pendingPolicy;
                        _pendingGeoDb = null;
                        _pendingPolicy = null;
                        if (g == null || p == null)
                        {
                            _workerRunning = false;
                            return;
                        }
                    }

                    try
                    {
                        ApplyPolicy(g, p);
                    }
                    catch
                    {
                    }
                }
            });
            worker.IsBackground = true;
            worker.Name = "WinSecurePC.WfpApplyWorker";
            worker.Start();
        }

        private bool ResetDynamicSessionLocked()
        {
            if (_engineHandle != IntPtr.Zero)
            {
                // Closing the FWPM_SESSION_FLAG_DYNAMIC handle atomically removes all installed filters in the kernel in O(1) time.
                FwpmEngineClose0(_engineHandle);
                _engineHandle = IntPtr.Zero;
            }
            _installedFilterIds.Clear();
            return InitializeEngine();
        }

        public void ApplyPolicy(GeoIpDatabase geoDb, SecurityPolicyConfig policy)
        {
            if (geoDb == null || policy == null || _disposed) return;

            bool monitorOnly = policy.IsMonitorOnlyActive(DateTime.UtcNow);
            List<UintRange> v4Ranges = monitorOnly ? new List<UintRange>() : geoDb.CompileBlockedIpv4Ranges(policy);
            List<UlongRange> v6Ranges = monitorOnly ? new List<UlongRange>() : geoDb.CompileBlockedIpv6Ranges(policy);

            lock (_sync)
            {
                if (_disposed) return;
                if (!_kernelActive || _engineHandle == IntPtr.Zero)
                {
                    _v4RangesInstalled = v4Ranges.Count;
                    _v6RangesInstalled = v6Ranges.Count;
                    if (monitorOnly)
                    {
                        _statusDetail = "Monitor-Only Mode (Blocking Paused — Logging Traffic)";
                    }
                    else
                    {
                        _statusDetail = "Tracking Active (Run as Admin / Install Service for Kernel WFP Blocking)";
                    }
                    return;
                }

                // O(1) kernel session reset instead of 80,000 individual FwpmFilterDeleteById0 RPC calls!
                if (_installedFilterIds.Count > 0)
                {
                    if (!ResetDynamicSessionLocked())
                    {
                        return;
                    }
                }

                if (monitorOnly)
                {
                    _v4RangesInstalled = 0;
                    _v6RangesInstalled = 0;
                    _statusDetail = "Monitor-Only Mode (WFP Block Filters Paused)";
                    return;
                }

                uint tx = FwpmTransactionBegin0(_engineHandle, 0);
                if (tx != 0)
                {
                    _statusDetail = string.Format("WFP transaction failed (0x{0:X8})", tx);
                    return;
                }

                IntPtr filterNamePtr = Marshal.StringToHGlobalUni("WinSecurePC GeoBlock");
                IntPtr permitNamePtr = Marshal.StringToHGlobalUni("WinSecurePC Permit");
                try
                {

                    // 0. Highest-weight Explicit Operator Blocklist filters (weight 16): per-connection / IP / CIDR / IP-range / process blocks
                    // Anti-lockout guard: skip any legacy or malformed entries broader than /16 (IPv4) or /48 (IPv6) or overlapping loopback.
                    DateTime nowUtc = DateTime.UtcNow;
                    int skippedUnsafeBlocks = 0;
                    if (policy.Blocklist != null)
                    {
                        for (int i = 0; i < policy.Blocklist.Count; i++)
                        {
                            AllowlistEntry be = policy.Blocklist[i];
                            if (be == null || string.IsNullOrWhiteSpace(be.Value) || be.IsExpired(nowUtc)) continue;
                            if (string.Equals(be.Kind, "Ip", StringComparison.OrdinalIgnoreCase) ||
                                string.Equals(be.Kind, "Cidr", StringComparison.OrdinalIgnoreCase) ||
                                string.Equals(be.Kind, "IpRange", StringComparison.OrdinalIgnoreCase))
                            {
                                uint lo4, hi4;
                                byte[] lo6, hi6;
                                if (NetworkRuleMatcher.TryParseIpv4Span(be.Kind, be.Value, out lo4, out hi4))
                                {
                                    if (NetworkRuleMatcher.IsSafeOperatorBlockSpanV4(lo4, hi4))
                                    {
                                        AddIpv4RangeFilter(FWPM_LAYER_ALE_AUTH_CONNECT_V4, lo4, hi4, FWP_ACTION_BLOCK, 16, filterNamePtr);
                                        AddIpv4RangeFilter(FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, lo4, hi4, FWP_ACTION_BLOCK, 16, filterNamePtr);
                                    }
                                    else
                                    {
                                        skippedUnsafeBlocks++;
                                    }
                                }
                                else if (NetworkRuleMatcher.TryParseIpv6Span(be.Kind, be.Value, out lo6, out hi6))
                                {
                                    if (NetworkRuleMatcher.IsSafeOperatorBlockSpanV6(lo6, hi6))
                                    {
                                        AddIpv6ByteSpanFilter(FWPM_LAYER_ALE_AUTH_CONNECT_V6, lo6, hi6, FWP_ACTION_BLOCK, 16, filterNamePtr);
                                        AddIpv6ByteSpanFilter(FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, lo6, hi6, FWP_ACTION_BLOCK, 16, filterNamePtr);
                                    }
                                    else
                                    {
                                        skippedUnsafeBlocks++;
                                    }
                                }
                            }
                            else if (string.Equals(be.Kind, "Process", StringComparison.OrdinalIgnoreCase))
                            {
                                AddProcessFilter(be.Value.Trim(), FWP_ACTION_BLOCK, 16, filterNamePtr);
                            }
                        }
                    }

                    // 1. Symmetric Outbound (CONNECT) + Inbound (RECV_ACCEPT) Local, Link-Local, Tailscale/CGNAT & IPv6 Local WFP Permits (weights 14..15)
                    int localPermits = InstallBuiltinSymmetricLocalPermits(permitNamePtr);

                    if (policy.Allowlist != null)
                    {
                        for (int i = 0; i < policy.Allowlist.Count; i++)
                        {
                            AllowlistEntry ae = policy.Allowlist[i];
                            if (ae == null || string.IsNullOrWhiteSpace(ae.Value) || ae.IsExpired(nowUtc)) continue;
                            if (string.Equals(ae.Kind, "Ip", StringComparison.OrdinalIgnoreCase) ||
                                string.Equals(ae.Kind, "Cidr", StringComparison.OrdinalIgnoreCase) ||
                                string.Equals(ae.Kind, "IpRange", StringComparison.OrdinalIgnoreCase))
                            {
                                uint alo4, ahi4;
                                byte[] alo6, ahi6;
                                if (NetworkRuleMatcher.TryParseIpv4Span(ae.Kind, ae.Value, out alo4, out ahi4))
                                {
                                    AddIpv4RangeFilter(FWPM_LAYER_ALE_AUTH_CONNECT_V4, alo4, ahi4, FWP_ACTION_PERMIT, 15, permitNamePtr);
                                    AddIpv4RangeFilter(FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, alo4, ahi4, FWP_ACTION_PERMIT, 15, permitNamePtr);
                                }
                                else if (NetworkRuleMatcher.TryParseIpv6Span(ae.Kind, ae.Value, out alo6, out ahi6))
                                {
                                    AddIpv6ByteSpanFilter(FWPM_LAYER_ALE_AUTH_CONNECT_V6, alo6, ahi6, FWP_ACTION_PERMIT, 15, permitNamePtr);
                                    AddIpv6ByteSpanFilter(FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, alo6, ahi6, FWP_ACTION_PERMIT, 15, permitNamePtr);
                                }
                            }
                            else if (string.Equals(ae.Kind, "Process", StringComparison.OrdinalIgnoreCase))
                            {
                                AddProcessFilter(ae.Value.Trim(), FWP_ACTION_PERMIT, 15, permitNamePtr);
                            }
                        }
                    }

                    // 2. Coalesced IPv4 Block filters (Outbound CONNECT_V4 + Inbound RECV_ACCEPT_V4, weight 10)
                    int installedV4 = 0;
                    for (int i = 0; i < v4Ranges.Count; i++)
                    {
                        if ((i & 255) == 0 && (_disposed || _pendingPolicy != null))
                        {
                            FwpmTransactionAbort0(_engineHandle);
                            _installedFilterIds.Clear();
                            return;
                        }
                        UintRange r = v4Ranges[i];
                        bool ok1 = AddIpv4RangeFilter(FWPM_LAYER_ALE_AUTH_CONNECT_V4, r.Low, r.High, FWP_ACTION_BLOCK, 10, filterNamePtr);
                        bool ok2 = AddIpv4RangeFilter(FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, r.Low, r.High, FWP_ACTION_BLOCK, 10, filterNamePtr);
                        if (ok1 || ok2) installedV4++;
                    }

                    // Dynamic disallowed-TLD / operator-blocked-domain resolved IPs
                    foreach (uint dip in _dynamicDomainV4)
                    {
                        AddIpv4RangeFilter(FWPM_LAYER_ALE_AUTH_CONNECT_V4, dip, dip, FWP_ACTION_BLOCK, 11, filterNamePtr);
                        AddIpv4RangeFilter(FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, dip, dip, FWP_ACTION_BLOCK, 11, filterNamePtr);
                    }

                    // 3. Coalesced IPv6 Block filters (Outbound CONNECT_V6 + Inbound RECV_ACCEPT_V6, weight 10)
                    int installedV6 = 0;
                    for (int i = 0; i < v6Ranges.Count; i++)
                    {
                        if ((i & 255) == 0 && (_disposed || _pendingPolicy != null))
                        {
                            FwpmTransactionAbort0(_engineHandle);
                            _installedFilterIds.Clear();
                            return;
                        }
                        UlongRange r6 = v6Ranges[i];
                        bool ok1 = AddIpv6RangeFilter(FWPM_LAYER_ALE_AUTH_CONNECT_V6, r6.LowHi, r6.HighHi, FWP_ACTION_BLOCK, 10, filterNamePtr);
                        bool ok2 = AddIpv6RangeFilter(FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, r6.LowHi, r6.HighHi, FWP_ACTION_BLOCK, 10, filterNamePtr);
                        if (ok1 || ok2) installedV6++;
                    }

                    uint commitRc = FwpmTransactionCommit0(_engineHandle);
                    if (commitRc != 0)
                    {
                        FwpmTransactionAbort0(_engineHandle);
                        _statusDetail = string.Format("WFP commit failed (0x{0:X8})", commitRc);
                        return;
                    }

                    _v4RangesInstalled = installedV4;
                    _v6RangesInstalled = installedV6;
                    _localSymmetricPermitsInstalled = localPermits;
                    _statusDetail = skippedUnsafeBlocks > 0
                        ? string.Format("Enforcing ({0:N0} IPv4 + {1:N0} IPv6 spans · {2} unsafe broad block(s) skipped)", installedV4, installedV6, skippedUnsafeBlocks)
                        : string.Format("Enforcing ({0:N0} IPv4 + {1:N0} IPv6 supernet spans)", installedV4, installedV6);
                }
                catch (Exception ex)
                {
                    FwpmTransactionAbort0(_engineHandle);
                    _statusDetail = "WFP apply error: " + ex.Message;
                }
                finally
                {
                    Marshal.FreeHGlobal(filterNamePtr);
                    Marshal.FreeHGlobal(permitNamePtr);
                }
            }
        }

        public bool RegisterDynamicBlockedDomainIp(string ipStr, SecurityPolicyConfig policy)
        {
            if (policy == null) return false;
            IPAddress ip;
            if (!IPAddress.TryParse(ipStr, out ip) || ip.AddressFamily != AddressFamily.InterNetwork) return false;
            uint val = GeoIpDatabase.Ipv4ToUint(ip);
            if (GeoIpDatabase.IsPrivateOrLoopbackV4(val)) return false;

            lock (_sync)
            {
                if (!_dynamicDomainV4.Add(val)) return false;
                _dynamicDomainIpsCount = _dynamicDomainV4.Count;
                if (_kernelActive && _engineHandle != IntPtr.Zero && !policy.IsMonitorOnlyActive(DateTime.UtcNow))
                {
                    IntPtr namePtr = Marshal.StringToHGlobalUni("WinSecurePC Blocked Domain IP");
                    try
                    {
                        if (FwpmTransactionBegin0(_engineHandle, 0) == 0)
                        {
                            AddIpv4RangeFilter(FWPM_LAYER_ALE_AUTH_CONNECT_V4, val, val, FWP_ACTION_BLOCK, 11, namePtr);
                            AddIpv4RangeFilter(FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, val, val, FWP_ACTION_BLOCK, 11, namePtr);
                            FwpmTransactionCommit0(_engineHandle);
                        }
                    }
                    finally
                    {
                        Marshal.FreeHGlobal(namePtr);
                    }
                }
                return true;
            }
        }

        public static List<UintRange> GetBuiltinLocalPermitRangesV4()
        {
            return new List<UintRange>
            {
                new UintRange(0x7F000000u, 0x7FFFFFFFu), // 127.0.0.0/8 Loopback
                new UintRange(0x0A000000u, 0x0AFFFFFFu), // 10.0.0.0/8 RFC1918
                new UintRange(0xAC100000u, 0xAC1FFFFFu), // 172.16.0.0/12 RFC1918
                new UintRange(0xC0A80000u, 0xC0A8FFFFu), // 192.168.0.0/16 RFC1918
                new UintRange(0xA9FE0000u, 0xA9FEFFFFu), // 169.254.0.0/16 Link-Local APIPA
                new UintRange(0x64400000u, 0x647FFFFFu)  // 100.64.0.0/10 Tailscale / CGNAT
            };
        }

        public static List<string> GetBuiltinLocalPermitCidrsV6()
        {
            return new List<string>
            {
                "::1/128",
                "fe80::/10",
                "fc00::/7"
            };
        }

        private int InstallBuiltinSymmetricLocalPermits(IntPtr permitNamePtr)
        {
            int count = 0;
            List<UintRange> v4Locals = GetBuiltinLocalPermitRangesV4();
            for (int i = 0; i < v4Locals.Count; i++)
            {
                UintRange r = v4Locals[i];
                byte w = (r.Low == 0x7F000000u) ? (byte)15 : (byte)14;
                if (AddIpv4RangeFilter(FWPM_LAYER_ALE_AUTH_CONNECT_V4, r.Low, r.High, FWP_ACTION_PERMIT, w, permitNamePtr)) count++;
                if (AddIpv4RangeFilter(FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, r.Low, r.High, FWP_ACTION_PERMIT, w, permitNamePtr)) count++;
            }

            // ::1/128 IPv6 Loopback (weight 15)
            byte[] v6Loop = new byte[16];
            v6Loop[15] = 1;
            if (AddIpv6ByteSpanFilter(FWPM_LAYER_ALE_AUTH_CONNECT_V6, v6Loop, v6Loop, FWP_ACTION_PERMIT, 15, permitNamePtr)) count++;
            if (AddIpv6ByteSpanFilter(FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, v6Loop, v6Loop, FWP_ACTION_PERMIT, 15, permitNamePtr)) count++;

            // fe80::/10 IPv6 Link-Local (weight 14)
            byte[] fe80Lo = new byte[16];
            byte[] fe80Hi = new byte[16];
            fe80Lo[0] = 0xFE; fe80Lo[1] = 0x80;
            fe80Hi[0] = 0xFE; fe80Hi[1] = 0xBF;
            for (int i = 2; i < 16; i++) fe80Hi[i] = 0xFF;
            if (AddIpv6ByteSpanFilter(FWPM_LAYER_ALE_AUTH_CONNECT_V6, fe80Lo, fe80Hi, FWP_ACTION_PERMIT, 14, permitNamePtr)) count++;
            if (AddIpv6ByteSpanFilter(FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, fe80Lo, fe80Hi, FWP_ACTION_PERMIT, 14, permitNamePtr)) count++;

            // fc00::/7 IPv6 Unique Local (weight 14)
            byte[] fc00Lo = new byte[16];
            byte[] fc00Hi = new byte[16];
            fc00Lo[0] = 0xFC;
            fc00Hi[0] = 0xFD;
            for (int i = 1; i < 16; i++) fc00Hi[i] = 0xFF;
            if (AddIpv6ByteSpanFilter(FWPM_LAYER_ALE_AUTH_CONNECT_V6, fc00Lo, fc00Hi, FWP_ACTION_PERMIT, 14, permitNamePtr)) count++;
            if (AddIpv6ByteSpanFilter(FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, fc00Lo, fc00Hi, FWP_ACTION_PERMIT, 14, permitNamePtr)) count++;

            return count;
        }

        private bool AddIpv4RangeFilter(Guid layer, uint low, uint high, uint actionType, byte weightVal, IntPtr namePtr)
        {
            IntPtr rangePtr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(FWP_RANGE0)));
            IntPtr condPtr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(FWPM_FILTER_CONDITION0)));
            try
            {
                FWP_RANGE0 range = new FWP_RANGE0
                {
                    valueLow = new FWP_VALUE0 { type = FWP_UINT32, value = new IntPtr(unchecked((long)low)) },
                    valueHigh = new FWP_VALUE0 { type = FWP_UINT32, value = new IntPtr(unchecked((long)high)) }
                };
                Marshal.StructureToPtr(range, rangePtr, false);

                FWPM_FILTER_CONDITION0 cond = new FWPM_FILTER_CONDITION0
                {
                    fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    matchType = FWP_MATCH_RANGE,
                    conditionValue = new FWP_VALUE0 { type = FWP_RANGE_TYPE, value = rangePtr }
                };
                Marshal.StructureToPtr(cond, condPtr, false);

                FWPM_FILTER0 filter = new FWPM_FILTER0
                {
                    filterKey = Guid.NewGuid(),
                    displayData = new FWPM_DISPLAY_DATA0 { name = namePtr, description = IntPtr.Zero },
                    layerKey = layer,
                    subLayerKey = SubLayerGuid,
                    weight = new FWP_VALUE0 { type = FWP_UINT8, value = new IntPtr(weightVal) },
                    numFilterConditions = 1,
                    filterCondition = condPtr,
                    action = new FWPM_ACTION0 { type = actionType }
                };

                ulong id;
                uint rc = FwpmFilterAdd0(_engineHandle, ref filter, IntPtr.Zero, out id);
                if (rc == 0)
                {
                    _installedFilterIds.Add(id);
                    return true;
                }
                return false;
            }
            finally
            {
                Marshal.FreeHGlobal(condPtr);
                Marshal.FreeHGlobal(rangePtr);
            }
        }

        private bool AddIpv6RangeFilter(Guid layer, ulong lowHi, ulong highHi, uint actionType, byte weightVal, IntPtr namePtr)
        {
            IntPtr lowBytesPtr = Marshal.AllocHGlobal(16);
            IntPtr highBytesPtr = Marshal.AllocHGlobal(16);
            IntPtr rangePtr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(FWP_RANGE0)));
            IntPtr condPtr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(FWPM_FILTER_CONDITION0)));
            try
            {
                byte[] lowB = new byte[16];
                byte[] highB = new byte[16];
                WriteBigEndianUInt64(lowB, 0, lowHi);
                WriteBigEndianUInt64(highB, 0, highHi);
                for (int i = 8; i < 16; i++)
                {
                    lowB[i] = 0x00;
                    highB[i] = 0xFF;
                }
                Marshal.Copy(lowB, 0, lowBytesPtr, 16);
                Marshal.Copy(highB, 0, highBytesPtr, 16);

                FWP_RANGE0 range = new FWP_RANGE0
                {
                    valueLow = new FWP_VALUE0 { type = FWP_BYTE_ARRAY16_TYPE, value = lowBytesPtr },
                    valueHigh = new FWP_VALUE0 { type = FWP_BYTE_ARRAY16_TYPE, value = highBytesPtr }
                };
                Marshal.StructureToPtr(range, rangePtr, false);

                FWPM_FILTER_CONDITION0 cond = new FWPM_FILTER_CONDITION0
                {
                    fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    matchType = FWP_MATCH_RANGE,
                    conditionValue = new FWP_VALUE0 { type = FWP_RANGE_TYPE, value = rangePtr }
                };
                Marshal.StructureToPtr(cond, condPtr, false);

                FWPM_FILTER0 filter = new FWPM_FILTER0
                {
                    filterKey = Guid.NewGuid(),
                    displayData = new FWPM_DISPLAY_DATA0 { name = namePtr, description = IntPtr.Zero },
                    layerKey = layer,
                    subLayerKey = SubLayerGuid,
                    weight = new FWP_VALUE0 { type = FWP_UINT8, value = new IntPtr(weightVal) },
                    numFilterConditions = 1,
                    filterCondition = condPtr,
                    action = new FWPM_ACTION0 { type = actionType }
                };

                ulong id;
                uint rc = FwpmFilterAdd0(_engineHandle, ref filter, IntPtr.Zero, out id);
                if (rc == 0)
                {
                    _installedFilterIds.Add(id);
                    return true;
                }
                return false;
            }
            finally
            {
                Marshal.FreeHGlobal(condPtr);
                Marshal.FreeHGlobal(rangePtr);
                Marshal.FreeHGlobal(highBytesPtr);
                Marshal.FreeHGlobal(lowBytesPtr);
            }
        }

        private bool AddIpv6ByteSpanFilter(Guid layer, byte[] low16, byte[] high16, uint actionType, byte weightVal, IntPtr namePtr)
        {
            if (low16 == null || high16 == null || low16.Length != 16 || high16.Length != 16) return false;
            IntPtr lowPtr = Marshal.AllocHGlobal(16);
            IntPtr highPtr = Marshal.AllocHGlobal(16);
            IntPtr rangePtr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(FWP_RANGE0)));
            IntPtr condPtr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(FWPM_FILTER_CONDITION0)));
            try
            {
                Marshal.Copy(low16, 0, lowPtr, 16);
                Marshal.Copy(high16, 0, highPtr, 16);
                FWP_RANGE0 range = new FWP_RANGE0
                {
                    valueLow = new FWP_VALUE0 { type = FWP_BYTE_ARRAY16_TYPE, value = lowPtr },
                    valueHigh = new FWP_VALUE0 { type = FWP_BYTE_ARRAY16_TYPE, value = highPtr }
                };
                Marshal.StructureToPtr(range, rangePtr, false);

                FWPM_FILTER_CONDITION0 cond = new FWPM_FILTER_CONDITION0
                {
                    fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    matchType = FWP_MATCH_RANGE,
                    conditionValue = new FWP_VALUE0 { type = FWP_RANGE_TYPE, value = rangePtr }
                };
                Marshal.StructureToPtr(cond, condPtr, false);

                FWPM_FILTER0 filter = new FWPM_FILTER0
                {
                    filterKey = Guid.NewGuid(),
                    displayData = new FWPM_DISPLAY_DATA0 { name = namePtr, description = IntPtr.Zero },
                    layerKey = layer,
                    subLayerKey = SubLayerGuid,
                    weight = new FWP_VALUE0 { type = FWP_UINT8, value = new IntPtr(weightVal) },
                    numFilterConditions = 1,
                    filterCondition = condPtr,
                    action = new FWPM_ACTION0 { type = actionType }
                };

                ulong id;
                uint rc = FwpmFilterAdd0(_engineHandle, ref filter, IntPtr.Zero, out id);
                if (rc == 0)
                {
                    _installedFilterIds.Add(id);
                    return true;
                }
                return false;
            }
            finally
            {
                Marshal.FreeHGlobal(condPtr);
                Marshal.FreeHGlobal(rangePtr);
                Marshal.FreeHGlobal(highPtr);
                Marshal.FreeHGlobal(lowPtr);
            }
        }

        private void AddProcessFilter(string exePath, uint actionType, byte weightVal, IntPtr namePtr)
        {
            if (string.IsNullOrEmpty(exePath) || !System.IO.File.Exists(exePath)) return;
            IntPtr appBlob = IntPtr.Zero;
            IntPtr condPtr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(FWPM_FILTER_CONDITION0)));
            try
            {
                if (FwpmGetAppIdFromFileName0(exePath, out appBlob) != 0 || appBlob == IntPtr.Zero) return;

                FWPM_FILTER_CONDITION0 cond = new FWPM_FILTER_CONDITION0
                {
                    fieldKey = FWPM_CONDITION_ALE_APP_ID,
                    matchType = FWP_MATCH_EQUAL,
                    conditionValue = new FWP_VALUE0 { type = FWP_BYTE_BLOB_TYPE, value = appBlob }
                };
                Marshal.StructureToPtr(cond, condPtr, false);

                Guid[] layers = new Guid[]
                {
                    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                    FWPM_LAYER_ALE_AUTH_CONNECT_V6
                };

                for (int i = 0; i < layers.Length; i++)
                {
                    FWPM_FILTER0 filter = new FWPM_FILTER0
                    {
                        filterKey = Guid.NewGuid(),
                        displayData = new FWPM_DISPLAY_DATA0 { name = namePtr, description = IntPtr.Zero },
                        layerKey = layers[i],
                        subLayerKey = SubLayerGuid,
                        weight = new FWP_VALUE0 { type = FWP_UINT8, value = new IntPtr(weightVal) },
                        numFilterConditions = 1,
                        filterCondition = condPtr,
                        action = new FWPM_ACTION0 { type = actionType }
                    };
                    ulong id;
                    if (FwpmFilterAdd0(_engineHandle, ref filter, IntPtr.Zero, out id) == 0)
                    {
                        _installedFilterIds.Add(id);
                    }
                }
            }
            finally
            {
                Marshal.FreeHGlobal(condPtr);
                if (appBlob != IntPtr.Zero) FwpmFreeMemory0(ref appBlob);
            }
        }

        /// <summary>
        /// Directly creates/updates Inbound + Outbound rules in Windows Defender Firewall (`HNetCfg.FwPolicy2`)
        /// and immediately terminates established TCP connections when blocking.
        /// </summary>
        public static bool TrySyncWindowsFirewallRule(
            string remoteSpec,
            bool block,
            string domain,
            string processDisplay,
            out bool needsElevation,
            out string statusMessage)
        {
            needsElevation = false;
            string kind;
            string cleanSpec;
            string parseErr;
            if (!NetworkRuleMatcher.ClassifyQuickBlockInput(remoteSpec, out kind, out cleanSpec, out parseErr) ||
                string.Equals(kind, "Domain", StringComparison.OrdinalIgnoreCase))
            {
                statusMessage = parseErr ?? ("Invalid IP/CIDR/Range for Windows Firewall rule: " + remoteSpec);
                return false;
            }

            string outRuleName = "WinSecurePC Outbound: " + cleanSpec;
            string inRuleName = "WinSecurePC Inbound: " + cleanSpec;
            string desc = string.Format("WinSecurePC operator {0} rule for {1}{2}",
                block ? "BLOCK" : "ALLOW",
                cleanSpec,
                !string.IsNullOrEmpty(domain) && domain != "—" ? (" (" + domain + ")") : "");

            try
            {
                Type policyType = Type.GetTypeFromProgID("HNetCfg.FwPolicy2");
                Type ruleType = Type.GetTypeFromProgID("HNetCfg.FwRule");
                if (policyType == null || ruleType == null)
                {
                    statusMessage = "Windows Firewall COM interface unavailable.";
                    return false;
                }

                object fwPolicy = Activator.CreateInstance(policyType);
                object rulesObj = policyType.InvokeMember("Rules", BindingFlags.GetProperty, null, fwPolicy, null);

                try { rulesObj.GetType().InvokeMember("Remove", BindingFlags.InvokeMethod, null, rulesObj, new object[] { outRuleName }); } catch { }
                try { rulesObj.GetType().InvokeMember("Remove", BindingFlags.InvokeMethod, null, rulesObj, new object[] { inRuleName }); } catch { }

                AddSingleComFirewallRule(rulesObj, ruleType, outRuleName, desc, cleanSpec, 2, block ? 0 : 1);
                AddSingleComFirewallRule(rulesObj, ruleType, inRuleName, desc, cleanSpec, 1, block ? 0 : 1);

                int closedSockets = 0;
                if (block)
                {
                    uint lo4, hi4;
                    if (NetworkRuleMatcher.TryParseIpv4Span(kind, cleanSpec, out lo4, out hi4))
                    {
                        closedSockets = TerminateEstablishedTcpSocketsInIpv4Span(lo4, hi4);
                    }
                }

                statusMessage = block
                    ? string.Format("Windows Firewall BLOCKED {0}{1} ({2} active socket(s) terminated).", cleanSpec, !string.IsNullOrEmpty(domain) ? (" [" + domain + "]") : "", closedSockets)
                    : string.Format("Windows Firewall ALLOWED {0}{1}.", cleanSpec, !string.IsNullOrEmpty(domain) ? (" [" + domain + "]") : "");
                return true;
            }
            catch (Exception ex)
            {
                Exception root = ex is TargetInvocationException && ex.InnerException != null ? ex.InnerException : ex;
                if (root is UnauthorizedAccessException || root.Message.IndexOf("0x80070005", StringComparison.OrdinalIgnoreCase) >= 0 || root.Message.IndexOf("Access is denied", StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    needsElevation = true;
                    statusMessage = "Administrator permission required to modify Windows Defender Firewall rules.";
                    return false;
                }
                statusMessage = "Windows Firewall update error: " + root.Message;
                return false;
            }
        }

        public static bool TryRemoveWindowsFirewallRuleForIp(string remoteSpec, out bool needsElevation)
        {
            needsElevation = false;
            if (string.IsNullOrWhiteSpace(remoteSpec)) return false;
            string cleanSpec = remoteSpec.Trim();
            try
            {
                Type policyType = Type.GetTypeFromProgID("HNetCfg.FwPolicy2");
                if (policyType == null) return false;
                object fwPolicy = Activator.CreateInstance(policyType);
                object rulesObj = policyType.InvokeMember("Rules", BindingFlags.GetProperty, null, fwPolicy, null);
                rulesObj.GetType().InvokeMember("Remove", BindingFlags.InvokeMethod, null, rulesObj, new object[] { "WinSecurePC Outbound: " + cleanSpec });
                rulesObj.GetType().InvokeMember("Remove", BindingFlags.InvokeMethod, null, rulesObj, new object[] { "WinSecurePC Inbound: " + cleanSpec });
                return true;
            }
            catch (Exception ex)
            {
                Exception root = ex is TargetInvocationException && ex.InnerException != null ? ex.InnerException : ex;
                if (root is UnauthorizedAccessException) needsElevation = true;
                return false;
            }
        }

        public static bool TryClearWinSecurePcFirewallRules(out bool needsElevation)
        {
            needsElevation = false;
            try
            {
                Type policyType = Type.GetTypeFromProgID("HNetCfg.FwPolicy2");
                if (policyType == null) return false;
                object fwPolicy = Activator.CreateInstance(policyType);
                object rulesObj = policyType.InvokeMember("Rules", BindingFlags.GetProperty, null, fwPolicy, null);

                List<string> toDelete = new List<string>();
                IEnumerable enumerable = rulesObj as IEnumerable;
                if (enumerable != null)
                {
                    foreach (object rule in enumerable)
                    {
                        if (rule == null) continue;
                        string rName = Convert.ToString(rule.GetType().InvokeMember("Name", BindingFlags.GetProperty, null, rule, null)) ?? "";
                        if (rName.StartsWith("WinSecurePC Outbound: ", StringComparison.OrdinalIgnoreCase) ||
                            rName.StartsWith("WinSecurePC Inbound: ", StringComparison.OrdinalIgnoreCase))
                        {
                            toDelete.Add(rName);
                        }
                    }
                }

                for (int i = 0; i < toDelete.Count; i++)
                {
                    rulesObj.GetType().InvokeMember("Remove", BindingFlags.InvokeMethod, null, rulesObj, new object[] { toDelete[i] });
                }
                return true;
            }
            catch (Exception ex)
            {
                Exception root = ex is TargetInvocationException && ex.InnerException != null ? ex.InnerException : ex;
                if (root is UnauthorizedAccessException) needsElevation = true;
                return false;
            }
        }

        public static bool QueryWindowsFirewallRuleForIp(string remoteIp, out bool isBlockAction)
        {
            isBlockAction = false;
            IPAddress ip;
            if (!IPAddress.TryParse((remoteIp ?? "").Trim(), out ip)) return false;
            try
            {
                Type policyType = Type.GetTypeFromProgID("HNetCfg.FwPolicy2");
                if (policyType == null) return false;
                object fwPolicy = Activator.CreateInstance(policyType);
                object rulesObj = policyType.InvokeMember("Rules", BindingFlags.GetProperty, null, fwPolicy, null);
                object rule = rulesObj.GetType().InvokeMember("Item", BindingFlags.InvokeMethod, null, rulesObj, new object[] { "WinSecurePC Outbound: " + ip.ToString() });
                if (rule == null) return false;
                int action = Convert.ToInt32(rule.GetType().InvokeMember("Action", BindingFlags.GetProperty, null, rule, null));
                isBlockAction = (action == 0);
                return true;
            }
            catch
            {
                return false;
            }
        }

        private static void AddSingleComFirewallRule(object rulesCollection, Type ruleType, string name, string desc, string remoteIp, int direction, int action)
        {
            object rule = Activator.CreateInstance(ruleType);
            ruleType.InvokeMember("Name", BindingFlags.SetProperty, null, rule, new object[] { name });
            ruleType.InvokeMember("Description", BindingFlags.SetProperty, null, rule, new object[] { desc });
            ruleType.InvokeMember("Grouping", BindingFlags.SetProperty, null, rule, new object[] { "WinSecurePC" });
            ruleType.InvokeMember("Direction", BindingFlags.SetProperty, null, rule, new object[] { direction });
            ruleType.InvokeMember("Action", BindingFlags.SetProperty, null, rule, new object[] { action });
            ruleType.InvokeMember("RemoteAddresses", BindingFlags.SetProperty, null, rule, new object[] { remoteIp });
            ruleType.InvokeMember("Profiles", BindingFlags.SetProperty, null, rule, new object[] { 0x7FFFFFFF });
            ruleType.InvokeMember("Enabled", BindingFlags.SetProperty, null, rule, new object[] { true });
            rulesCollection.GetType().InvokeMember("Add", BindingFlags.InvokeMethod, null, rulesCollection, new object[] { rule });
        }

        public static int TerminateEstablishedTcpSocketsToIp(IPAddress targetIp)
        {
            if (targetIp == null || targetIp.AddressFamily != AddressFamily.InterNetwork) return 0;
            uint u = GeoIpDatabase.Ipv4ToUint(targetIp);
            return TerminateEstablishedTcpSocketsInIpv4Span(u, u);
        }

        public static int TerminateEstablishedTcpSocketsInIpv4Span(uint lowHostOrder, uint highHostOrder)
        {
            int size = 0;
            GetTcpTable(IntPtr.Zero, ref size, false);
            if (size <= 0) return 0;

            int closed = 0;
            IntPtr buf = Marshal.AllocHGlobal(size);
            try
            {
                if (GetTcpTable(buf, ref size, false) != 0) return 0;
                int count = Marshal.ReadInt32(buf);
                IntPtr rowPtr = IntPtr.Add(buf, 4);
                int rowSize = Marshal.SizeOf(typeof(MIB_TCPROW));
                for (int i = 0; i < count; i++)
                {
                    MIB_TCPROW row = (MIB_TCPROW)Marshal.PtrToStructure(rowPtr, typeof(MIB_TCPROW));
                    rowPtr = IntPtr.Add(rowPtr, rowSize);
                    if (row.dwState != 2 && row.dwState != 11 && row.dwState != 12 && row.dwRemoteAddr != 0)
                    {
                        byte[] rb = BitConverter.GetBytes(row.dwRemoteAddr);
                        uint hostOrder = ((uint)rb[0] << 24) | ((uint)rb[1] << 16) | ((uint)rb[2] << 8) | rb[3];
                        if (hostOrder >= lowHostOrder && hostOrder <= highHostOrder)
                        {
                            row.dwState = 12; // MIB_TCP_STATE_DELETE_TCB
                            if (SetTcpEntry(ref row) == 0)
                            {
                                closed++;
                            }
                        }
                    }
                }
            }
            catch
            {
            }
            finally
            {
                Marshal.FreeHGlobal(buf);
            }
            return closed;
        }

        private static void WriteBigEndianUInt64(byte[] dst, int offset, ulong v)
        {
            dst[offset + 0] = (byte)(v >> 56);
            dst[offset + 1] = (byte)(v >> 48);
            dst[offset + 2] = (byte)(v >> 40);
            dst[offset + 3] = (byte)(v >> 32);
            dst[offset + 4] = (byte)(v >> 24);
            dst[offset + 5] = (byte)(v >> 16);
            dst[offset + 6] = (byte)(v >> 8);
            dst[offset + 7] = (byte)v;
        }

        public static string QueryWindowsFirewallProfilesSummary()
        {
            try
            {
                bool dom = IsProfileEnabled(@"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile");
                bool priv = IsProfileEnabled(@"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile");
                bool pub = IsProfileEnabled(@"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile");

                List<string> active = new List<string>();
                if (dom) active.Add("Domain");
                if (priv) active.Add("Private");
                if (pub) active.Add("Public");

                if (active.Count == 3) return "All Profiles ON";
                if (active.Count == 0) return "Windows Firewall OFF";
                return string.Join(" + ", active.ToArray()) + " ON";
            }
            catch
            {
                return "Active";
            }
        }

        private static bool IsProfileEnabled(string subKey)
        {
            using (RegistryKey rk = Registry.LocalMachine.OpenSubKey(subKey, false))
            {
                if (rk == null) return true;
                object v = rk.GetValue("EnableFirewall");
                if (v is int) return ((int)v) != 0;
                return true;
            }
        }

        public static bool DetectActiveVpnTunnel(out string adapterLabel)
        {
            adapterLabel = "";
            try
            {
                NetworkInterface[] nics = NetworkInterface.GetAllNetworkInterfaces();
                for (int i = 0; i < nics.Length; i++)
                {
                    NetworkInterface nic = nics[i];
                    if (nic.OperationalStatus != OperationalStatus.Up) continue;
                    string desc = (nic.Description ?? "") + " " + (nic.Name ?? "");
                    bool isTunnel = nic.NetworkInterfaceType == NetworkInterfaceType.Tunnel ||
                                    nic.NetworkInterfaceType == NetworkInterfaceType.Ppp ||
                                    desc.IndexOf("WireGuard", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                    desc.IndexOf("TAP-Windows", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                    desc.IndexOf("Wintun", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                    desc.IndexOf("Tailscale", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                    desc.IndexOf("OpenVPN", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                    desc.IndexOf("Cisco AnyConnect", StringComparison.OrdinalIgnoreCase) >= 0;
                    if (isTunnel)
                    {
                        adapterLabel = nic.Name;
                        return true;
                    }
                }
            }
            catch
            {
            }
            return false;
        }

        public void Dispose()
        {
            _disposed = true;
            lock (_sync)
            {
                if (_engineHandle != IntPtr.Zero)
                {
                    // Dynamic WFP session automatically cleans up sublayer & all filters on close.
                    FwpmEngineClose0(_engineHandle);
                    _engineHandle = IntPtr.Zero;
                }
                _installedFilterIds.Clear();
                _kernelActive = false;
            }
        }
    }
}
