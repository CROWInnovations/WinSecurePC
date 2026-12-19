using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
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
        private const uint FWP_UINT16 = 2;
        private const uint FWP_UINT32 = 3;
        private const uint FWP_BYTE_ARRAY16_TYPE = 11;
        private const uint FWP_BYTE_BLOB_TYPE = 12;
        private const uint FWP_V4_ADDR_MASK = 256;
        private const uint FWP_RANGE_TYPE = 258;

        public static readonly ushort[] HighRiskOutboundTripwirePorts = new ushort[] { 20, 21, 22, 23, 3389, 666 };

        private const uint FWP_MATCH_EQUAL = 0;
        private const uint FWP_MATCH_RANGE = 5;

        private const uint FWP_ACTION_BLOCK = 0x00001001;
        private const uint FWP_ACTION_PERMIT = 0x00001002;
        private const uint FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT = 0x00000001;

        private static readonly Guid SubLayerGuid = new Guid("7E4A9D21-5B68-4F92-9A14-8C32E10F5501");

        private static readonly Guid FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4 = new Guid("e1cd9fe7-f4b5-4273-96c0-592e487b8650");
        private static readonly Guid FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6 = new Guid("a3b42c97-9f04-4672-b87e-cee9c483257f");
        private static readonly Guid FWPM_LAYER_ALE_AUTH_CONNECT_V4 = new Guid("c38d57d1-05a7-4c33-904f-7fbceee60e82");
        private static readonly Guid FWPM_LAYER_ALE_AUTH_CONNECT_V6 = new Guid("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");

        private static readonly Guid FWPM_CONDITION_IP_REMOTE_ADDRESS = new Guid("b235ae9a-1d64-49b8-a44c-5ff3d9095045");
        private static readonly Guid FWPM_CONDITION_IP_REMOTE_PORT = new Guid("c35a604d-d22b-4e1a-91b4-68f674ee674b");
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
        private readonly Dictionary<uint, HashSet<string>> _dynamicDomainReasonsV4 = new Dictionary<uint, HashSet<string>>();
        private readonly Dictionary<string, byte[]> _dynamicDomainBytesV6 = new Dictionary<string, byte[]>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, HashSet<string>> _dynamicDomainReasonsV6 = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);
        private readonly object _sync = new object();
        private readonly object _queueLock = new object();
        private GeoIpDatabase _pendingGeoDb;
        private SecurityPolicyConfig _pendingPolicy;
        private int _pendingGeneration;
        private int _policyGeneration;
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

        private bool IsGenerationSuperseded(int expectedGeneration)
        {
            if (_disposed) return true;
            if (expectedGeneration <= 0) return false;
            return Interlocked.CompareExchange(ref _policyGeneration, 0, 0) != expectedGeneration;
        }

        public void QueueApplyPolicy(GeoIpDatabase geoDb, SecurityPolicyConfig policy)
        {
            if (geoDb == null || policy == null || _disposed) return;
            lock (_queueLock)
            {
                _pendingGeoDb = geoDb;
                _pendingPolicy = policy;
                _pendingGeneration = Interlocked.Increment(ref _policyGeneration);
                EnsureApplyWorkerRunningLocked();
            }
        }

        private void QueueApplyPolicyIfGenerationMatches(GeoIpDatabase geoDb, SecurityPolicyConfig policy, int expectedGeneration)
        {
            if (geoDb == null || policy == null || _disposed) return;
            lock (_queueLock)
            {
                if (Interlocked.CompareExchange(ref _policyGeneration, 0, 0) != expectedGeneration)
                {
                    return;
                }
                _pendingGeoDb = geoDb;
                _pendingPolicy = policy;
                _pendingGeneration = Interlocked.Increment(ref _policyGeneration);
                EnsureApplyWorkerRunningLocked();
            }
        }

        private void EnsureApplyWorkerRunningLocked()
        {
            if (_workerRunning) return;
            _workerRunning = true;

            Thread worker = new Thread(delegate()
            {
                while (!_disposed)
                {
                    GeoIpDatabase g;
                    SecurityPolicyConfig p;
                    int gen;
                    lock (_queueLock)
                    {
                        g = _pendingGeoDb;
                        p = _pendingPolicy;
                        gen = _pendingGeneration;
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
                        ApplyPolicyCore(g, p, gen);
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

        /// <summary>
        /// Preempts any in-flight 80,000-filter GeoIP load in &lt; 10 ms so STOP TRAFFIC commits its 10-filter WFP lockdown immediately,
        /// and so RESUME TRAFFIC drops the WFP lockdown session in O(1) time before rebuilding GeoIP filters asynchronously.
        /// </summary>
        public void ApplyEmergencyLockdownTransition(GeoIpDatabase geoDb, SecurityPolicyConfig policy)
        {
            if (geoDb == null || policy == null || _disposed) return;

            if (policy.EmergencyLockdownActive)
            {
                int lockGen;
                lock (_queueLock)
                {
                    _pendingGeoDb = null;
                    _pendingPolicy = null;
                    lockGen = Interlocked.Increment(ref _policyGeneration);
                }
                ApplyPolicyCore(geoDb, policy, lockGen);
                return;
            }

            int resumeGen;
            lock (_queueLock)
            {
                _pendingGeoDb = null;
                _pendingPolicy = null;
                resumeGen = Interlocked.Increment(ref _policyGeneration);
            }

            bool monitorOnly = policy.IsMonitorOnlyActive(DateTime.UtcNow);
            lock (_sync)
            {
                if (_disposed || IsGenerationSuperseded(resumeGen)) return;
                if (_kernelActive && _engineHandle != IntPtr.Zero)
                {
                    if (_installedFilterIds.Count > 0)
                    {
                        ResetDynamicSessionLocked();
                    }
                    _v4RangesInstalled = 0;
                    _v6RangesInstalled = 0;
                    _statusDetail = monitorOnly
                        ? "Monitor-Only Mode (WFP Block Filters Paused)"
                        : "Enforcing (Restoring GeoIP WFP Sublayer Filters...)";
                }
                else
                {
                    _v4RangesInstalled = 0;
                    _v6RangesInstalled = 0;
                    _statusDetail = monitorOnly
                        ? "Monitor-Only Mode (Blocking Paused — Logging Traffic)"
                        : "Tracking Active (Run as Admin / Install Service for Kernel WFP Blocking)";
                }
            }

            if (!monitorOnly)
            {
                QueueApplyPolicyIfGenerationMatches(geoDb, policy, resumeGen);
            }
        }

        public void ApplyPolicy(GeoIpDatabase geoDb, SecurityPolicyConfig policy)
        {
            if (geoDb == null || policy == null || _disposed) return;
            int gen;
            lock (_queueLock)
            {
                _pendingGeoDb = null;
                _pendingPolicy = null;
                gen = Interlocked.Increment(ref _policyGeneration);
            }
            ApplyPolicyCore(geoDb, policy, gen);
        }

        private void ApplyPolicyCore(GeoIpDatabase geoDb, SecurityPolicyConfig policy, int expectedGeneration)
        {
            if (geoDb == null || policy == null || IsGenerationSuperseded(expectedGeneration)) return;

            bool emergencyLockdown = policy.EmergencyLockdownActive;
            bool monitorOnly = !emergencyLockdown && policy.IsMonitorOnlyActive(DateTime.UtcNow);
            List<UintRange> v4Ranges = (monitorOnly || emergencyLockdown) ? new List<UintRange>() : geoDb.CompileBlockedIpv4Ranges(policy);
            if (IsGenerationSuperseded(expectedGeneration)) return;
            List<UlongRange> v6Ranges = (monitorOnly || emergencyLockdown) ? new List<UlongRange>() : geoDb.CompileBlockedIpv6Ranges(policy);
            if (IsGenerationSuperseded(expectedGeneration)) return;

            lock (_sync)
            {
                if (IsGenerationSuperseded(expectedGeneration)) return;
                if (!_kernelActive || _engineHandle == IntPtr.Zero)
                {
                    _v4RangesInstalled = emergencyLockdown ? 1 : v4Ranges.Count;
                    _v6RangesInstalled = emergencyLockdown ? 1 : v6Ranges.Count;
                    if (emergencyLockdown)
                    {
                        _statusDetail = "EMERGENCY LOCKDOWN ACTIVE — ALL WINDOWS FIREWALL TRAFFIC BLOCKED";
                    }
                    else if (monitorOnly)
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

                if (emergencyLockdown)
                {
                    uint ltx = FwpmTransactionBegin0(_engineHandle, 0);
                    if (ltx != 0)
                    {
                        _statusDetail = string.Format("WFP lockdown transaction failed (0x{0:X8})", ltx);
                        return;
                    }
                    IntPtr lockBlockPtr = Marshal.StringToHGlobalUni("WinSecurePC Emergency Lockdown Block");
                    IntPtr lockLoopPtr = Marshal.StringToHGlobalUni("WinSecurePC Loopback Permit");
                    try
                    {
                        // Strictly preserve 127.0.0.0/8, ::1/128, and ::ffff:127.0.0.0/104 local OS loopback (weight 15) so local IPC never deadlocks
                        AddIpv4RangeFilter(FWPM_LAYER_ALE_AUTH_CONNECT_V4, 0x7F000000u, 0x7FFFFFFFu, FWP_ACTION_PERMIT, 15, lockLoopPtr);
                        AddIpv4RangeFilter(FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, 0x7F000000u, 0x7FFFFFFFu, FWP_ACTION_PERMIT, 15, lockLoopPtr);
                        byte[] v6Loop = new byte[16];
                        v6Loop[15] = 1;
                        AddIpv6ByteSpanFilter(FWPM_LAYER_ALE_AUTH_CONNECT_V6, v6Loop, v6Loop, FWP_ACTION_PERMIT, 15, lockLoopPtr);
                        AddIpv6ByteSpanFilter(FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, v6Loop, v6Loop, FWP_ACTION_PERMIT, 15, lockLoopPtr);

                        byte[] v6MappedLoopLo = new byte[16];
                        byte[] v6MappedLoopHi = new byte[16];
                        v6MappedLoopLo[10] = 0xFF; v6MappedLoopLo[11] = 0xFF; v6MappedLoopLo[12] = 0x7F;
                        v6MappedLoopHi[10] = 0xFF; v6MappedLoopHi[11] = 0xFF; v6MappedLoopHi[12] = 0x7F;
                        v6MappedLoopHi[13] = 0xFF; v6MappedLoopHi[14] = 0xFF; v6MappedLoopHi[15] = 0xFF;
                        AddIpv6ByteSpanFilter(FWPM_LAYER_ALE_AUTH_CONNECT_V6, v6MappedLoopLo, v6MappedLoopHi, FWP_ACTION_PERMIT, 15, lockLoopPtr);
                        AddIpv6ByteSpanFilter(FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, v6MappedLoopLo, v6MappedLoopHi, FWP_ACTION_PERMIT, 15, lockLoopPtr);

                        // Hard-block (CLEAR_ACTION_RIGHT) 100% of external & LAN IPv4 + IPv6 Outbound & Inbound traffic at weight 14
                        AddIpv4RangeFilter(FWPM_LAYER_ALE_AUTH_CONNECT_V4, 0x00000000u, 0xFFFFFFFFu, FWP_ACTION_BLOCK, 14, lockBlockPtr, FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT);
                        AddIpv4RangeFilter(FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, 0x00000000u, 0xFFFFFFFFu, FWP_ACTION_BLOCK, 14, lockBlockPtr, FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT);
                        byte[] v6AllLo = new byte[16];
                        byte[] v6AllHi = new byte[16];
                        for (int b = 0; b < 16; b++) v6AllHi[b] = 0xFF;
                        AddIpv6ByteSpanFilter(FWPM_LAYER_ALE_AUTH_CONNECT_V6, v6AllLo, v6AllHi, FWP_ACTION_BLOCK, 14, lockBlockPtr, FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT);
                        AddIpv6ByteSpanFilter(FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, v6AllLo, v6AllHi, FWP_ACTION_BLOCK, 14, lockBlockPtr, FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT);

                        uint lCommit = FwpmTransactionCommit0(_engineHandle);
                        if (lCommit != 0)
                        {
                            FwpmTransactionAbort0(_engineHandle);
                            _statusDetail = string.Format("WFP lockdown commit failed (0x{0:X8})", lCommit);
                            return;
                        }
                        _v4RangesInstalled = 1;
                        _v6RangesInstalled = 1;
                        _localSymmetricPermitsInstalled = 2;
                        _statusDetail = "EMERGENCY LOCKDOWN ACTIVE — ALL OUTBOUND & INBOUND TRAFFIC BLOCKED";
                        return;
                    }
                    catch (Exception ex)
                    {
                        FwpmTransactionAbort0(_engineHandle);
                        _statusDetail = "WFP lockdown error: " + ex.Message;
                        return;
                    }
                    finally
                    {
                        Marshal.FreeHGlobal(lockBlockPtr);
                        Marshal.FreeHGlobal(lockLoopPtr);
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

                    // 1b. Sandboxed Embedded Local LLM (llama-server.exe) Kernel App-ID Air-Gap (weight 16):
                    // Hard-blocks all non-loopback IPv4 & IPv6 network access for llama-server.exe even on LAN or Internet.
                    if (!string.IsNullOrWhiteSpace(policy.SandboxedLlamaExePath) && System.IO.File.Exists(policy.SandboxedLlamaExePath))
                    {
                        InstallAppIdNonLoopbackAirGapFilters(policy.SandboxedLlamaExePath, filterNamePtr);
                    }

                    // 1c. Outbound High-Risk Public-IP / External-Domain Port Tripwire (20, 21, 22, 23, 3389, 666):
                    // Weight 15 permits explicit Admin Public-Host exemptions; Weight 14 above permits ALL Private LAN / Loopback / Tailscale subnets;
                    // Weight 13 blocks outbound 20, 21, 22, 23, 3389, 666 to every unexempted Public IPv4 & IPv6 destination!
                    if (policy.EnableHighRiskPublicPortTripwire)
                    {
                        InstallHighRiskPublicPortTripwireFilters(policy, permitNamePtr, filterNamePtr);
                    }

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
                        if ((i & 31) == 0 && (IsGenerationSuperseded(expectedGeneration) || _pendingPolicy != null))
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

                    // Dynamic disallowed-TLD / Ad-Policy / operator-blocked-domain resolved IPv4 & IPv6 endpoints
                    // (automatically pruned whenever a policy checkbox is unchecked or a domain is allowlisted!)
                    PruneStaleDynamicDomainIpsLocked(policy);
                    foreach (KeyValuePair<uint, HashSet<string>> kv4 in _dynamicDomainReasonsV4)
                    {
                        uint dip = kv4.Key;
                        AddIpv4RangeFilter(FWPM_LAYER_ALE_AUTH_CONNECT_V4, dip, dip, FWP_ACTION_BLOCK, 11, filterNamePtr);
                        AddIpv4RangeFilter(FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, dip, dip, FWP_ACTION_BLOCK, 11, filterNamePtr);
                    }
                    foreach (KeyValuePair<string, byte[]> kv6 in _dynamicDomainBytesV6)
                    {
                        byte[] dip6 = kv6.Value;
                        if (dip6 != null && dip6.Length == 16)
                        {
                            AddIpv6ByteSpanFilter(FWPM_LAYER_ALE_AUTH_CONNECT_V6, dip6, dip6, FWP_ACTION_BLOCK, 11, filterNamePtr);
                            AddIpv6ByteSpanFilter(FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, dip6, dip6, FWP_ACTION_BLOCK, 11, filterNamePtr);
                        }
                    }

                    // 3. Coalesced IPv6 Block filters (Outbound CONNECT_V6 + Inbound RECV_ACCEPT_V6, weight 10)
                    int installedV6 = 0;
                    for (int i = 0; i < v6Ranges.Count; i++)
                    {
                        if ((i & 31) == 0 && (IsGenerationSuperseded(expectedGeneration) || _pendingPolicy != null))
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

                    if (IsGenerationSuperseded(expectedGeneration) || _pendingPolicy != null)
                    {
                        FwpmTransactionAbort0(_engineHandle);
                        _installedFilterIds.Clear();
                        return;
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

        private static bool IsPrivateOrLocalIpv6Bytes(byte[] b)
        {
            if (b == null || b.Length != 16) return true;
            bool allZeroPrefix = true;
            for (int i = 0; i < 15; i++)
            {
                if (b[i] != 0) { allZeroPrefix = false; break; }
            }
            if (allZeroPrefix && (b[15] == 0 || b[15] == 1)) return true; // :: or ::1
            if (b[0] == 0xFE && (b[1] & 0xC0) == 0x80) return true;       // fe80::/10 link-local
            if ((b[0] & 0xFE) == 0xFC) return true;                       // fc00::/7 unique-local
            if (b[0] == 0xFF) return true;                                // ff00::/8 multicast
            return false;
        }

        private static bool AreAnyDomainsStillBlocked(HashSet<string> domains, string ipStr, SecurityPolicyConfig policy, DateTime nowUtc)
        {
            if (policy == null) return false;
            if (policy.IsAllowlisted("", "", ipStr, "", nowUtc)) return false;
            if (domains == null || domains.Count == 0)
            {
                return policy.BlockDisallowedDomains || policy.BlockAdDomains || (policy.Blocklist != null && policy.Blocklist.Count > 0);
            }
            foreach (string dom in domains)
            {
                if (string.IsNullOrEmpty(dom))
                {
                    if (policy.IsExplicitlyBlocked("", "", ipStr, "", nowUtc)) return true;
                    continue;
                }
                if (policy.IsAllowlisted("", "", ipStr, dom, nowUtc)) continue;
                if (policy.MatchEffectiveBlockedTld(dom) != null ||
                    policy.IsExplicitlyBlocked("", "", ipStr, dom, nowUtc))
                {
                    return true;
                }
            }
            return false;
        }

        private void PruneStaleDynamicDomainIpsLocked(SecurityPolicyConfig policy)
        {
            DateTime nowUtc = DateTime.UtcNow;
            List<uint> removeV4 = new List<uint>();
            foreach (KeyValuePair<uint, HashSet<string>> kv in _dynamicDomainReasonsV4)
            {
                byte[] b4 = new byte[]
                {
                    (byte)((kv.Key >> 24) & 0xFF),
                    (byte)((kv.Key >> 16) & 0xFF),
                    (byte)((kv.Key >> 8) & 0xFF),
                    (byte)(kv.Key & 0xFF)
                };
                string ipStr = new IPAddress(b4).ToString();
                if (!AreAnyDomainsStillBlocked(kv.Value, ipStr, policy, nowUtc))
                {
                    removeV4.Add(kv.Key);
                }
            }
            for (int i = 0; i < removeV4.Count; i++) _dynamicDomainReasonsV4.Remove(removeV4[i]);

            List<string> removeV6 = new List<string>();
            foreach (KeyValuePair<string, HashSet<string>> kv6 in _dynamicDomainReasonsV6)
            {
                if (!AreAnyDomainsStillBlocked(kv6.Value, kv6.Key, policy, nowUtc))
                {
                    removeV6.Add(kv6.Key);
                }
            }
            for (int i = 0; i < removeV6.Count; i++)
            {
                _dynamicDomainReasonsV6.Remove(removeV6[i]);
                _dynamicDomainBytesV6.Remove(removeV6[i]);
            }
            _dynamicDomainIpsCount = _dynamicDomainReasonsV4.Count + _dynamicDomainReasonsV6.Count;
        }

        public bool RegisterDynamicBlockedDomainIp(string ipStr, SecurityPolicyConfig policy)
        {
            return RegisterDynamicBlockedDomainIp(ipStr, "", policy);
        }

        public bool RegisterDynamicBlockedDomainIp(string ipStr, string sourceDomain, SecurityPolicyConfig policy)
        {
            if (policy == null) return false;
            IPAddress ip;
            if (!IPAddress.TryParse(ipStr, out ip)) return false;
            ip = GeoIpDatabase.UnwrapIpv4Mapped(ip);
            string cleanDom = (sourceDomain ?? "").Trim().TrimEnd('.').ToLowerInvariant();

            if (ip.AddressFamily == AddressFamily.InterNetwork)
            {
                uint val = GeoIpDatabase.Ipv4ToUint(ip);
                if (GeoIpDatabase.IsPrivateOrLoopbackV4(val)) return false;

                lock (_sync)
                {
                    HashSet<string> doms;
                    bool isNewIp = !_dynamicDomainReasonsV4.TryGetValue(val, out doms);
                    if (isNewIp)
                    {
                        doms = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                        _dynamicDomainReasonsV4[val] = doms;
                    }
                    if (!string.IsNullOrEmpty(cleanDom)) doms.Add(cleanDom);
                    _dynamicDomainIpsCount = _dynamicDomainReasonsV4.Count + _dynamicDomainReasonsV6.Count;
                    if (!isNewIp) return false;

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
            else if (ip.AddressFamily == AddressFamily.InterNetworkV6)
            {
                byte[] v6Bytes = ip.GetAddressBytes();
                if (IsPrivateOrLocalIpv6Bytes(v6Bytes)) return false;
                string normV6 = ip.ToString();

                lock (_sync)
                {
                    HashSet<string> doms6;
                    bool isNewIp6 = !_dynamicDomainReasonsV6.TryGetValue(normV6, out doms6);
                    if (isNewIp6)
                    {
                        doms6 = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                        _dynamicDomainReasonsV6[normV6] = doms6;
                        _dynamicDomainBytesV6[normV6] = v6Bytes;
                    }
                    if (!string.IsNullOrEmpty(cleanDom)) doms6.Add(cleanDom);
                    _dynamicDomainIpsCount = _dynamicDomainReasonsV4.Count + _dynamicDomainReasonsV6.Count;
                    if (!isNewIp6) return false;

                    if (_kernelActive && _engineHandle != IntPtr.Zero && !policy.IsMonitorOnlyActive(DateTime.UtcNow))
                    {
                        IntPtr namePtr = Marshal.StringToHGlobalUni("WinSecurePC Blocked Domain IPv6");
                        try
                        {
                            if (FwpmTransactionBegin0(_engineHandle, 0) == 0)
                            {
                                AddIpv6ByteSpanFilter(FWPM_LAYER_ALE_AUTH_CONNECT_V6, v6Bytes, v6Bytes, FWP_ACTION_BLOCK, 11, namePtr);
                                AddIpv6ByteSpanFilter(FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, v6Bytes, v6Bytes, FWP_ACTION_BLOCK, 11, namePtr);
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

            return false;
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

            // IPv4-mapped IPv6 (::ffff:a.b.c.d) local/private LAN permits so dual-stack sockets on private LAN (e.g. ::ffff:192.168.100.20:22)
            // always hit Weight 14..15 PERMIT and are never caught by Weight 13 Public-IP Port Tripwire filters on CONNECT_V6.
            for (int i = 0; i < v4Locals.Count; i++)
            {
                UintRange r4 = v4Locals[i];
                byte w6 = (r4.Low == 0x7F000000u) ? (byte)15 : (byte)14;
                byte[] mapLo = BuildIpv4MappedIpv6Bytes(r4.Low);
                byte[] mapHi = BuildIpv4MappedIpv6Bytes(r4.High);
                if (AddIpv6ByteSpanFilter(FWPM_LAYER_ALE_AUTH_CONNECT_V6, mapLo, mapHi, FWP_ACTION_PERMIT, w6, permitNamePtr)) count++;
                if (AddIpv6ByteSpanFilter(FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, mapLo, mapHi, FWP_ACTION_PERMIT, w6, permitNamePtr)) count++;
            }

            return count;
        }

        private static byte[] BuildIpv4MappedIpv6Bytes(uint v4)
        {
            byte[] b = new byte[16];
            b[10] = 0xFF;
            b[11] = 0xFF;
            b[12] = (byte)((v4 >> 24) & 0xFF);
            b[13] = (byte)((v4 >> 16) & 0xFF);
            b[14] = (byte)((v4 >> 8) & 0xFF);
            b[15] = (byte)(v4 & 0xFF);
            return b;
        }

        public static bool IsHighRiskOutboundTripwirePort(int port)
        {
            for (int i = 0; i < HighRiskOutboundTripwirePorts.Length; i++)
            {
                if (HighRiskOutboundTripwirePorts[i] == port) return true;
            }
            return false;
        }

        public static bool IsPublicNonLanDestination(string remoteIpStr)
        {
            if (string.IsNullOrWhiteSpace(remoteIpStr)) return false;
            IPAddress parsed;
            string clean = remoteIpStr.Trim().Trim('[', ']');
            int pct = clean.IndexOf('%');
            if (pct > 0) return false; // scoped link-local
            if (!IPAddress.TryParse(clean, out parsed) || parsed == null) return false;
            parsed = GeoIpDatabase.UnwrapIpv4Mapped(parsed);

            if (parsed.AddressFamily == AddressFamily.InterNetwork)
            {
                uint v4 = GeoIpDatabase.Ipv4ToUint(parsed);
                if (GeoIpDatabase.IsPrivateOrLoopbackV4(v4)) return false;
                // Multicast / broadcast (224.0.0.0/4+) and 0.0.0.0/8 are non-public local/control
                if (v4 < 0x01000000u || v4 >= 0xE0000000u) return false;
                return true;
            }
            if (parsed.AddressFamily == AddressFamily.InterNetworkV6)
            {
                if (GeoIpDatabase.IsPrivateOrLoopbackV6(parsed)) return false;
                byte[] b = parsed.GetAddressBytes();
                if (b.Length == 16 && b[0] == 0xFF) return false; // IPv6 multicast
                return true;
            }
            return false;
        }

        public static bool IsPublicHostPortAllowlisted(SecurityPolicyConfig policy, string remoteIpStr, string domainStr, int remotePort)
        {
            if (policy == null) return false;
            DateTime nowUtc = DateTime.UtcNow;

            if (policy.Allowlist != null)
            {
                for (int i = 0; i < policy.Allowlist.Count; i++)
                {
                    AllowlistEntry ae = policy.Allowlist[i];
                    if (ae == null || string.IsNullOrWhiteSpace(ae.Value) || ae.IsExpired(nowUtc)) continue;
                    if (string.Equals(ae.Kind, "Ip", StringComparison.OrdinalIgnoreCase) &&
                        string.Equals(ae.Value.Trim(), (remoteIpStr ?? "").Trim(), StringComparison.OrdinalIgnoreCase))
                    {
                        return true;
                    }
                    if (string.Equals(ae.Kind, "Domain", StringComparison.OrdinalIgnoreCase) &&
                        !string.IsNullOrWhiteSpace(domainStr) &&
                        (string.Equals(domainStr.Trim(), ae.Value.Trim(), StringComparison.OrdinalIgnoreCase) ||
                         domainStr.Trim().EndsWith("." + ae.Value.Trim().TrimStart('.'), StringComparison.OrdinalIgnoreCase)))
                    {
                        return true;
                    }
                }
            }

            if (policy.HighRiskPublicPortAllowlist != null)
            {
                for (int i = 0; i < policy.HighRiskPublicPortAllowlist.Count; i++)
                {
                    string raw = (policy.HighRiskPublicPortAllowlist[i] ?? "").Trim();
                    if (string.IsNullOrEmpty(raw)) continue;

                    string hostPart = raw;
                    int allowedPort = 0;
                    int colon = raw.LastIndexOf(':');
                    if (colon > 0 && raw.IndexOf(':') == colon)
                    {
                        int p;
                        if (int.TryParse(raw.Substring(colon + 1), NumberStyles.None, CultureInfo.InvariantCulture, out p))
                        {
                            hostPart = raw.Substring(0, colon).Trim();
                            allowedPort = p;
                        }
                    }
                    if (allowedPort > 0 && allowedPort != remotePort) continue;

                    if (!string.IsNullOrEmpty(remoteIpStr) &&
                        string.Equals(hostPart, remoteIpStr.Trim(), StringComparison.OrdinalIgnoreCase))
                    {
                        return true;
                    }
                    if (!string.IsNullOrEmpty(domainStr) && domainStr != "—" &&
                        (string.Equals(hostPart, domainStr.Trim(), StringComparison.OrdinalIgnoreCase) ||
                         domainStr.Trim().EndsWith("." + hostPart.TrimStart('.'), StringComparison.OrdinalIgnoreCase)))
                    {
                        return true;
                    }
                }
            }
            return false;
        }

        private void InstallHighRiskPublicPortTripwireFilters(SecurityPolicyConfig policy, IntPtr permitNamePtr, IntPtr blockNamePtr)
        {
            // Explicit Admin host:port public IP permits at Weight 15
            if (policy != null && policy.HighRiskPublicPortAllowlist != null)
            {
                for (int i = 0; i < policy.HighRiskPublicPortAllowlist.Count; i++)
                {
                    string entry = (policy.HighRiskPublicPortAllowlist[i] ?? "").Trim();
                    if (string.IsNullOrEmpty(entry)) continue;
                    string hostPart = entry;
                    ushort singlePort = 0;
                    int colon = entry.LastIndexOf(':');
                    if (colon > 0 && entry.IndexOf(':') == colon)
                    {
                        ushort parsedPort;
                        if (ushort.TryParse(entry.Substring(colon + 1), NumberStyles.None, CultureInfo.InvariantCulture, out parsedPort) && parsedPort > 0)
                        {
                            hostPart = entry.Substring(0, colon).Trim();
                            singlePort = parsedPort;
                        }
                    }

                    IPAddress ip;
                    if (IPAddress.TryParse(hostPart, out ip) && ip != null && ip.AddressFamily == AddressFamily.InterNetwork)
                    {
                        uint v4 = GeoIpDatabase.Ipv4ToUint(ip);
                        if (singlePort > 0)
                        {
                            AddIpv4PortFilter(FWPM_LAYER_ALE_AUTH_CONNECT_V4, v4, v4, singlePort, FWP_ACTION_PERMIT, 15, permitNamePtr);
                        }
                        else
                        {
                            AddIpv4RangeFilter(FWPM_LAYER_ALE_AUTH_CONNECT_V4, v4, v4, FWP_ACTION_PERMIT, 15, permitNamePtr);
                        }
                    }
                }
            }

            // Weight 13 Outbound Block on ports 20, 21, 22, 23, 3389, 666:
            // Because Weight 14..15 permits ALL Private LAN (10/8, 172.16/12, 192.168/16, 127/8, 169.254/16, 100.64/10, ::1, fe80::/10, fc00::/7, ::ffff:RFC1918),
            // Weight 13 strictly blocks ONLY Public IPv4 & Public IPv6 outbound connections on these 6 high-risk ports!
            for (int i = 0; i < HighRiskOutboundTripwirePorts.Length; i++)
            {
                ushort port = HighRiskOutboundTripwirePorts[i];
                AddRemotePortOnlyFilter(FWPM_LAYER_ALE_AUTH_CONNECT_V4, port, FWP_ACTION_BLOCK, 13, blockNamePtr);
                AddRemotePortOnlyFilter(FWPM_LAYER_ALE_AUTH_CONNECT_V6, port, FWP_ACTION_BLOCK, 13, blockNamePtr);
            }
        }

        private void AddRemotePortOnlyFilter(Guid layer, ushort port, uint actionType, byte weightVal, IntPtr namePtr)
        {
            IntPtr condPtr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(FWPM_FILTER_CONDITION0)));
            try
            {
                FWPM_FILTER_CONDITION0 cond = new FWPM_FILTER_CONDITION0
                {
                    fieldKey = FWPM_CONDITION_IP_REMOTE_PORT,
                    matchType = FWP_MATCH_EQUAL,
                    conditionValue = new FWP_VALUE0 { type = FWP_UINT16, value = new IntPtr(port) }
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
                if (FwpmFilterAdd0(_engineHandle, ref filter, IntPtr.Zero, out id) == 0)
                {
                    _installedFilterIds.Add(id);
                }
            }
            finally
            {
                Marshal.FreeHGlobal(condPtr);
            }
        }

        private void AddIpv4PortFilter(Guid layer, uint lowIp, uint highIp, ushort port, uint actionType, byte weightVal, IntPtr namePtr)
        {
            int condSize = Marshal.SizeOf(typeof(FWPM_FILTER_CONDITION0));
            IntPtr rangePtr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(FWP_RANGE0)));
            IntPtr condsPtr = Marshal.AllocHGlobal(condSize * 2);
            try
            {
                FWP_RANGE0 range = new FWP_RANGE0
                {
                    valueLow = new FWP_VALUE0 { type = FWP_UINT32, value = new IntPtr(unchecked((long)lowIp)) },
                    valueHigh = new FWP_VALUE0 { type = FWP_UINT32, value = new IntPtr(unchecked((long)highIp)) }
                };
                Marshal.StructureToPtr(range, rangePtr, false);

                FWPM_FILTER_CONDITION0 condIp = new FWPM_FILTER_CONDITION0
                {
                    fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    matchType = FWP_MATCH_RANGE,
                    conditionValue = new FWP_VALUE0 { type = FWP_RANGE_TYPE, value = rangePtr }
                };
                FWPM_FILTER_CONDITION0 condPort = new FWPM_FILTER_CONDITION0
                {
                    fieldKey = FWPM_CONDITION_IP_REMOTE_PORT,
                    matchType = FWP_MATCH_EQUAL,
                    conditionValue = new FWP_VALUE0 { type = FWP_UINT16, value = new IntPtr(port) }
                };

                Marshal.StructureToPtr(condIp, condsPtr, false);
                Marshal.StructureToPtr(condPort, IntPtr.Add(condsPtr, condSize), false);

                FWPM_FILTER0 filter = new FWPM_FILTER0
                {
                    filterKey = Guid.NewGuid(),
                    displayData = new FWPM_DISPLAY_DATA0 { name = namePtr, description = IntPtr.Zero },
                    layerKey = layer,
                    subLayerKey = SubLayerGuid,
                    weight = new FWP_VALUE0 { type = FWP_UINT8, value = new IntPtr(weightVal) },
                    numFilterConditions = 2,
                    filterCondition = condsPtr,
                    action = new FWPM_ACTION0 { type = actionType }
                };

                ulong id;
                if (FwpmFilterAdd0(_engineHandle, ref filter, IntPtr.Zero, out id) == 0)
                {
                    _installedFilterIds.Add(id);
                }
            }
            finally
            {
                Marshal.FreeHGlobal(condsPtr);
                Marshal.FreeHGlobal(rangePtr);
            }
        }

        private void InstallAppIdNonLoopbackAirGapFilters(string exePath, IntPtr blockNamePtr)
        {
            IntPtr appBlob = IntPtr.Zero;
            int condSize = Marshal.SizeOf(typeof(FWPM_FILTER_CONDITION0));
            IntPtr condsPtr = Marshal.AllocHGlobal(condSize * 2);
            IntPtr rangePtr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(FWP_RANGE0)));
            try
            {
                if (FwpmGetAppIdFromFileName0(exePath, out appBlob) != 0 || appBlob == IntPtr.Zero) return;

                // Block IPv4 0.0.0.0 - 126.255.255.255 and 128.0.0.0 - 255.255.255.255 at Weight 16 (CLEAR_ACTION_RIGHT)
                uint[] loSpans = new uint[] { 0x00000000u, 0x80000000u };
                uint[] hiSpans = new uint[] { 0x7EFFFFFFu, 0xFFFFFFFFu };
                for (int s = 0; s < 2; s++)
                {
                    FWP_RANGE0 r = new FWP_RANGE0
                    {
                        valueLow = new FWP_VALUE0 { type = FWP_UINT32, value = new IntPtr(unchecked((long)loSpans[s])) },
                        valueHigh = new FWP_VALUE0 { type = FWP_UINT32, value = new IntPtr(unchecked((long)hiSpans[s])) }
                    };
                    Marshal.StructureToPtr(r, rangePtr, false);

                    FWPM_FILTER_CONDITION0 cApp = new FWPM_FILTER_CONDITION0
                    {
                        fieldKey = FWPM_CONDITION_ALE_APP_ID,
                        matchType = FWP_MATCH_EQUAL,
                        conditionValue = new FWP_VALUE0 { type = FWP_BYTE_BLOB_TYPE, value = appBlob }
                    };
                    FWPM_FILTER_CONDITION0 cIp = new FWPM_FILTER_CONDITION0
                    {
                        fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS,
                        matchType = FWP_MATCH_RANGE,
                        conditionValue = new FWP_VALUE0 { type = FWP_RANGE_TYPE, value = rangePtr }
                    };
                    Marshal.StructureToPtr(cApp, condsPtr, false);
                    Marshal.StructureToPtr(cIp, IntPtr.Add(condsPtr, condSize), false);

                    Guid[] v4Layers = new Guid[] { FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4 };
                    for (int l = 0; l < v4Layers.Length; l++)
                    {
                        FWPM_FILTER0 f = new FWPM_FILTER0
                        {
                            filterKey = Guid.NewGuid(),
                            displayData = new FWPM_DISPLAY_DATA0 { name = blockNamePtr, description = IntPtr.Zero },
                            flags = FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT,
                            layerKey = v4Layers[l],
                            subLayerKey = SubLayerGuid,
                            weight = new FWP_VALUE0 { type = FWP_UINT8, value = new IntPtr(16) },
                            numFilterConditions = 2,
                            filterCondition = condsPtr,
                            action = new FWPM_ACTION0 { type = FWP_ACTION_BLOCK }
                        };
                        ulong fid;
                        if (FwpmFilterAdd0(_engineHandle, ref f, IntPtr.Zero, out fid) == 0)
                        {
                            _installedFilterIds.Add(fid);
                        }
                    }
                }

                // Also block all non-loopback IPv6 (::0..::0 and ::2..ffff:ffff:...) for llama-server.exe at Weight 16
                IntPtr v6LoPtr = Marshal.AllocHGlobal(16);
                IntPtr v6HiPtr = Marshal.AllocHGlobal(16);
                try
                {
                    byte[][] lo6Spans = new byte[2][];
                    byte[][] hi6Spans = new byte[2][];
                    lo6Spans[0] = new byte[16];
                    hi6Spans[0] = new byte[16];
                    lo6Spans[1] = new byte[16]; lo6Spans[1][15] = 2;
                    hi6Spans[1] = new byte[16];
                    for (int b = 0; b < 16; b++) hi6Spans[1][b] = 0xFF;

                    for (int s = 0; s < 2; s++)
                    {
                        Marshal.Copy(lo6Spans[s], 0, v6LoPtr, 16);
                        Marshal.Copy(hi6Spans[s], 0, v6HiPtr, 16);
                        FWP_RANGE0 r6 = new FWP_RANGE0
                        {
                            valueLow = new FWP_VALUE0 { type = FWP_BYTE_ARRAY16_TYPE, value = v6LoPtr },
                            valueHigh = new FWP_VALUE0 { type = FWP_BYTE_ARRAY16_TYPE, value = v6HiPtr }
                        };
                        Marshal.StructureToPtr(r6, rangePtr, false);

                        FWPM_FILTER_CONDITION0 cApp6 = new FWPM_FILTER_CONDITION0
                        {
                            fieldKey = FWPM_CONDITION_ALE_APP_ID,
                            matchType = FWP_MATCH_EQUAL,
                            conditionValue = new FWP_VALUE0 { type = FWP_BYTE_BLOB_TYPE, value = appBlob }
                        };
                        FWPM_FILTER_CONDITION0 cIp6 = new FWPM_FILTER_CONDITION0
                        {
                            fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS,
                            matchType = FWP_MATCH_RANGE,
                            conditionValue = new FWP_VALUE0 { type = FWP_RANGE_TYPE, value = rangePtr }
                        };
                        Marshal.StructureToPtr(cApp6, condsPtr, false);
                        Marshal.StructureToPtr(cIp6, IntPtr.Add(condsPtr, condSize), false);

                        Guid[] v6Layers = new Guid[] { FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6 };
                        for (int l = 0; l < v6Layers.Length; l++)
                        {
                            FWPM_FILTER0 f6 = new FWPM_FILTER0
                            {
                                filterKey = Guid.NewGuid(),
                                displayData = new FWPM_DISPLAY_DATA0 { name = blockNamePtr, description = IntPtr.Zero },
                                flags = FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT,
                                layerKey = v6Layers[l],
                                subLayerKey = SubLayerGuid,
                                weight = new FWP_VALUE0 { type = FWP_UINT8, value = new IntPtr(16) },
                                numFilterConditions = 2,
                                filterCondition = condsPtr,
                                action = new FWPM_ACTION0 { type = FWP_ACTION_BLOCK }
                            };
                            ulong fid6;
                            if (FwpmFilterAdd0(_engineHandle, ref f6, IntPtr.Zero, out fid6) == 0)
                            {
                                _installedFilterIds.Add(fid6);
                            }
                        }
                    }
                }
                finally
                {
                    Marshal.FreeHGlobal(v6HiPtr);
                    Marshal.FreeHGlobal(v6LoPtr);
                }
            }
            finally
            {
                Marshal.FreeHGlobal(rangePtr);
                Marshal.FreeHGlobal(condsPtr);
                if (appBlob != IntPtr.Zero) FwpmFreeMemory0(ref appBlob);
            }
        }

        private bool AddIpv4RangeFilter(Guid layer, uint low, uint high, uint actionType, byte weightVal, IntPtr namePtr, uint filterFlags = 0)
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
                    flags = filterFlags,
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

        private bool AddIpv6ByteSpanFilter(Guid layer, byte[] low16, byte[] high16, uint actionType, byte weightVal, IntPtr namePtr, uint filterFlags = 0)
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
                    flags = filterFlags,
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
                        string rGroup = "";
                        try { rGroup = Convert.ToString(rule.GetType().InvokeMember("Grouping", BindingFlags.GetProperty, null, rule, null)) ?? ""; } catch { }
                        if (rName.StartsWith("WinSecurePC Outbound: ", StringComparison.OrdinalIgnoreCase) ||
                            rName.StartsWith("WinSecurePC Inbound: ", StringComparison.OrdinalIgnoreCase) ||
                            string.Equals(rName, LockdownOutboundRuleName, StringComparison.OrdinalIgnoreCase) ||
                            string.Equals(rName, LockdownInboundRuleName, StringComparison.OrdinalIgnoreCase) ||
                            string.Equals(rName, "WinSecurePC Decoy Port Sandboxes", StringComparison.OrdinalIgnoreCase) ||
                            string.Equals(rGroup, "WinSecurePC", StringComparison.OrdinalIgnoreCase))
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

        public const string LockdownOutboundRuleName = "WinSecurePC EMERGENCY LOCKDOWN (Outbound)";
        public const string LockdownInboundRuleName = "WinSecurePC EMERGENCY LOCKDOWN (Inbound)";

        /// <summary>
        /// Engages or releases surgical all-profile Windows Defender Firewall lockdown rules ("*")
        /// and immediately terminates all non-loopback established TCP connections when engaging.
        /// Preserves baseline Windows Firewall profile defaults and local 127.0.0.0/8 loopback.
        /// </summary>
        public static bool TrySetWindowsFirewallEmergencyLockdown(
            bool engageLockdown,
            out bool needsElevation,
            out int closedSockets,
            out string statusMessage)
        {
            needsElevation = false;
            closedSockets = 0;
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

                try { rulesObj.GetType().InvokeMember("Remove", BindingFlags.InvokeMethod, null, rulesObj, new object[] { LockdownOutboundRuleName }); } catch { }
                try { rulesObj.GetType().InvokeMember("Remove", BindingFlags.InvokeMethod, null, rulesObj, new object[] { LockdownInboundRuleName }); } catch { }

                if (engageLockdown)
                {
                    const string NonLoopbackAllAddresses = "0.0.0.0-126.255.255.255,128.0.0.0-255.255.255.255,::-::,::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff";
                    string desc = "WinSecurePC Emergency STOP TRAFFIC Network Lockdown — blocks all external and LAN IPv4/IPv6 network traffic while preserving 127.0.0.0/8 & ::1 loopback.";
                    AddSingleComFirewallRule(rulesObj, ruleType, LockdownOutboundRuleName, desc, NonLoopbackAllAddresses, 2, 0);
                    AddSingleComFirewallRule(rulesObj, ruleType, LockdownInboundRuleName, desc, NonLoopbackAllAddresses, 1, 0);

                    // Terminate all non-loopback active IPv4 TCP connections immediately (0.0.0.1..126.255.255.255 & 128.0.0.0..255.255.255.255)
                    closedSockets += TerminateEstablishedTcpSocketsInIpv4Span(0x00000001u, 0x7EFFFFFFu);
                    closedSockets += TerminateEstablishedTcpSocketsInIpv4Span(0x80000000u, 0xFFFFFFFFu);

                    statusMessage = string.Format(
                        "EMERGENCY NETWORK LOCKDOWN ACTIVE — Windows Firewall & Kernel WFP blocking all traffic ({0} active socket(s) terminated).",
                        closedSockets);
                }
                else
                {
                    statusMessage = "Emergency Lockdown released — normal Windows Firewall & WinSecurePC GeoIP policy restored.";
                }
                return true;
            }
            catch (Exception ex)
            {
                Exception root = ex is TargetInvocationException && ex.InnerException != null ? ex.InnerException : ex;
                if (root is UnauthorizedAccessException ||
                    root.Message.IndexOf("0x80070005", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    root.Message.IndexOf("Access is denied", StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    needsElevation = true;
                    statusMessage = "Administrator permission required to lock/unlock Windows Defender Firewall.";
                    return false;
                }
                statusMessage = "Windows Firewall lockdown error: " + root.Message;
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
