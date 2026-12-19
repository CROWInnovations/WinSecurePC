using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Runtime.InteropServices;
using System.Threading;
using System.Web.Script.Serialization;

namespace WinSecurePC.Core
{
    public struct BlockedDomainSighting
    {
        public string Domain;
        public string MatchedTld;
        public string ResolvedIp;
    }

    /// <summary>
    /// Multi-layer hostname & domain resolver:
    ///   1) Local Windows DNS Client cache (`DnsGetCacheDataTable` + `DNS_QUERY_CACHE_ONLY`), persisted to disk so short 30-60s TTLs never blank out established sockets.
    ///   2) Verified X.509 certificate CN / SAN domains learned from OpenSSL handshakes.
    ///   3) Asynchronous Reverse DNS (`PTR`) lookups with negative caching.
    /// </summary>
    public sealed class DnsCacheResolver
    {
        private const ushort DNS_TYPE_A = 0x0001;
        private const ushort DNS_TYPE_AAAA = 0x001C;
        private const ushort DNS_TYPE_CNAME = 0x0005;
        private const uint DNS_QUERY_CACHE_ONLY = 0x00000010;

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct DNS_CACHE_ENTRY
        {
            public IntPtr pNext;
            public string pszName;
            public ushort wType;
            public ushort wDataLength;
            public uint dwFlags;
        }

        [DllImport("dnsapi.dll", EntryPoint = "DnsGetCacheDataTable", ExactSpelling = true)]
        private static extern int DnsGetCacheDataTable(out IntPtr ppCacheEntries);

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

        private readonly string _persistPath;
        private readonly ConcurrentDictionary<string, string> _ipToDomain = new ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<string, string> _domainToIp = new ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<string, ConcurrentDictionary<string, byte>> _allDomainsPerIp = new ConcurrentDictionary<string, ConcurrentDictionary<string, byte>>(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<string, string> _essentialProtectedIps = new ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<string, DateTime> _fwdMissCache = new ConcurrentDictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<string, byte> _fwdInFlight = new ConcurrentDictionary<string, byte>(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<string, DateTime> _ptrMissCache = new ConcurrentDictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<string, byte> _ptrInFlight = new ConcurrentDictionary<string, byte>(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<string, DateTime> _recentCacheQueryUtc = new ConcurrentDictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        private readonly SemaphoreSlim _ptrConcurrency = new SemaphoreSlim(3, 3);
        private DateTime _lastPollUtc = DateTime.MinValue;
        private DateTime _lastSaveUtc = DateTime.MinValue;
        private volatile bool _dirty;
        private readonly object _pollLock = new object();

        public DnsCacheResolver(string dataDir)
        {
            _persistPath = !string.IsNullOrEmpty(dataDir) ? Path.Combine(dataDir, "dns-history.json") : null;
            _ipToDomain["127.0.0.1"] = "localhost";
            _ipToDomain["::1"] = "localhost";
            _ipToDomain["1.1.1.1"] = "one.one.one.one";
            _ipToDomain["1.0.0.1"] = "one.one.one.one";
            _ipToDomain["8.8.8.8"] = "dns.google";
            _ipToDomain["8.8.4.4"] = "dns.google";
            _ipToDomain["9.9.9.9"] = "dns.quad9.net";
            LoadPersistedHistory();
        }

        private void TrackIpDomainAssociation(string ip, string domain)
        {
            if (string.IsNullOrEmpty(ip) || string.IsNullOrEmpty(domain)) return;
            if (CountryCatalog.IsEssentialNonAdGuardDomain(domain) && _essentialProtectedIps.Count < 2048)
            {
                _essentialProtectedIps[ip] = domain;
            }
            if (_allDomainsPerIp.Count > 4096 && !_allDomainsPerIp.ContainsKey(ip))
            {
                _allDomainsPerIp.Clear();
            }
            ConcurrentDictionary<string, byte> bag = _allDomainsPerIp.GetOrAdd(
                ip,
                delegate(string k) { return new ConcurrentDictionary<string, byte>(StringComparer.OrdinalIgnoreCase); });
            if (bag.Count < 32)
            {
                bag[domain] = 1;
            }
        }

        public void ClearTransientAssociationBagForTests()
        {
            _allDomainsPerIp.Clear();
        }

        /// <summary>
        /// Reads ONLY the local Windows kernel DNS cache (DNS_QUERY_CACHE_ONLY — zero outbound network sockets!)
        /// to pin any already-resolved Google/Microsoft/Discord/GitHub/HuggingFace IPs into the never-cleared guard set.
        /// </summary>
        public void PrimeEssentialGuardsFromLocalCacheOnly()
        {
            string[] guards = CountryCatalog.EssentialNonAdGuardHosts;
            for (int i = 0; i < guards.Length; i++)
            {
                string host = guards[i];
                try
                {
                    List<string> cached = QueryCachedIpsOnly(host);
                    for (int c = 0; c < cached.Count; c++)
                    {
                        if (!string.IsNullOrEmpty(cached[c]))
                        {
                            RecordLearnedDomain(cached[c], host);
                        }
                    }
                }
                catch { }
            }
        }

        public bool IsIpSharedWithUnblockedDomain(string ip, SecurityPolicyConfig policy, DateTime nowUtc)
        {
            if (string.IsNullOrWhiteSpace(ip) || policy == null) return false;
            string trimmedIp = ip.Trim();

            string essentialHost;
            if (_essentialProtectedIps.TryGetValue(trimmedIp, out essentialHost) &&
                !string.IsNullOrEmpty(essentialHost) &&
                !policy.IsExplicitlyBlocked("", "", trimmedIp, essentialHost, nowUtc))
            {
                return true;
            }

            ConcurrentDictionary<string, byte> bag;
            if (!_allDomainsPerIp.TryGetValue(trimmedIp, out bag) || bag == null) return false;

            foreach (KeyValuePair<string, byte> kv in bag)
            {
                string d = kv.Key;
                if (string.IsNullOrEmpty(d)) continue;
                if (policy.IsAllowlisted("", "", ip, d, nowUtc)) return true;
                bool blocked = policy.MatchEffectiveBlockedTld(d) != null ||
                               policy.IsExplicitlyBlocked("", "", ip, d, nowUtc);
                if (!blocked) return true;
            }
            return false;
        }

        public void RecordLearnedDomain(string ip, string domain)
        {
            if (string.IsNullOrWhiteSpace(ip) || string.IsNullOrWhiteSpace(domain)) return;
            string clean;
            string rejectReason;
            if (!SupplyChainTrustGate.ValidateLearnedDomainMapping(ip, domain, out clean, out rejectReason))
            {
                return;
            }

            TrackIpDomainAssociation(ip, clean);
            _domainToIp[clean] = ip;

            string existing;
            if (_ipToDomain.TryGetValue(ip, out existing))
            {
                if (string.Equals(existing, clean, StringComparison.OrdinalIgnoreCase))
                    return;
                // Do not overwrite a legitimate first-party/non-ad primary reverse label with a shared-CDN ad domain
                if (CountryCatalog.MatchBlockedAdDomain(existing) == null &&
                    CountryCatalog.MatchBlockedAdDomain(clean) != null)
                {
                    return;
                }
            }

            _ipToDomain[ip] = clean;
            _dirty = true;
            SavePersistedHistoryIfDue();
        }

        /// <summary>
        /// Resolves a domain name (e.g. from active QUIC / HTTP3 browser tabs) to a real IP address:
        ///   1) In-memory learned forward/reverse map (_domainToIp / _ipToDomain)
        ///   2) Instant Win32 DNS Client cache probe (DNS_QUERY_CACHE_ONLY, zero network wait)
        ///   3) Bounded async (or optional short-timeout sync) DNS lookup for DoH-resolved browser hosts
        /// </summary>
        public string ResolveDomainToIpFast(string domain, bool allowBoundedSyncLookup)
        {
            if (string.IsNullOrWhiteSpace(domain)) return "";
            string clean = domain.Trim().TrimEnd('.').ToLowerInvariant();
            if (clean.Length == 0 || clean == "localhost") return "";

            IPAddress literal;
            if (IPAddress.TryParse(clean, out literal))
            {
                return GeoIpDatabase.UnwrapIpv4Mapped(literal).ToString();
            }

            string hitIp;
            if (_domainToIp.TryGetValue(clean, out hitIp) && !string.IsNullOrEmpty(hitIp))
            {
                return hitIp;
            }

            foreach (KeyValuePair<string, string> kv in _ipToDomain)
            {
                if (string.Equals(kv.Value, clean, StringComparison.OrdinalIgnoreCase) && !string.IsNullOrEmpty(kv.Key))
                {
                    _domainToIp[clean] = kv.Key;
                    return kv.Key;
                }
            }

            List<string> cachedIps = QueryCachedIpsOnly(clean);
            for (int i = 0; i < cachedIps.Count; i++)
            {
                IPAddress cip;
                if (IPAddress.TryParse(cachedIps[i], out cip) && !IPAddress.IsLoopback(cip))
                {
                    string norm = GeoIpDatabase.UnwrapIpv4Mapped(cip).ToString();
                    RecordLearnedDomain(norm, clean);
                    return norm;
                }
            }

            DateTime missAt;
            if (_fwdMissCache.TryGetValue(clean, out missAt) && (DateTime.UtcNow - missAt).TotalMinutes < 5)
            {
                return "";
            }

            if (allowBoundedSyncLookup)
            {
                try
                {
                    System.Threading.Tasks.Task<IPAddress[]> dnsTask = System.Threading.Tasks.Task.Run(delegate
                    {
                        return Dns.GetHostAddresses(clean);
                    });
                    if (dnsTask.Wait(180) && dnsTask.Result != null)
                    {
                        string picked = PickPreferredResolvedIp(dnsTask.Result);
                        if (!string.IsNullOrEmpty(picked))
                        {
                            RecordLearnedDomain(picked, clean);
                            return picked;
                        }
                    }
                }
                catch { }
            }

            if (_fwdInFlight.TryAdd(clean, 1))
            {
                ThreadPool.QueueUserWorkItem(delegate
                {
                    try
                    {
                        IPAddress[] addrs = Dns.GetHostAddresses(clean);
                        string picked = PickPreferredResolvedIp(addrs);
                        if (!string.IsNullOrEmpty(picked))
                        {
                            RecordLearnedDomain(picked, clean);
                        }
                        else
                        {
                            _fwdMissCache[clean] = DateTime.UtcNow;
                        }
                    }
                    catch
                    {
                        _fwdMissCache[clean] = DateTime.UtcNow;
                    }
                    finally
                    {
                        byte dummy;
                        _fwdInFlight.TryRemove(clean, out dummy);
                    }
                });
            }

            return "";
        }

        private static string PickPreferredResolvedIp(IPAddress[] addrs)
        {
            if (addrs == null || addrs.Length == 0) return "";
            string firstV6 = "";
            for (int i = 0; i < addrs.Length; i++)
            {
                IPAddress ip = GeoIpDatabase.UnwrapIpv4Mapped(addrs[i]);
                if (IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any)) continue;
                if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
                {
                    return ip.ToString();
                }
                if (string.IsNullOrEmpty(firstV6))
                {
                    firstV6 = ip.ToString();
                }
            }
            return firstV6;
        }

        public string LookupOrScheduleDomain(string ip, bool allowPtrLookup)
        {
            if (string.IsNullOrEmpty(ip)) return "";
            string dom;
            if (_ipToDomain.TryGetValue(ip, out dom) && !string.IsNullOrEmpty(dom))
            {
                return dom;
            }

            if (allowPtrLookup)
            {
                DateTime lastMiss;
                if (!_ptrMissCache.TryGetValue(ip, out lastMiss) || (DateTime.UtcNow - lastMiss).TotalMinutes >= 15)
                {
                    if (_ptrInFlight.TryAdd(ip, 1))
                    {
                        Thread t = new Thread(delegate()
                        {
                            try
                            {
                                _ptrConcurrency.Wait();
                                try
                                {
                                    IPHostEntry he = Dns.GetHostEntry(ip);
                                    if (he != null && !string.IsNullOrWhiteSpace(he.HostName) &&
                                        !string.Equals(he.HostName, ip, StringComparison.OrdinalIgnoreCase))
                                    {
                                        RecordLearnedDomain(ip, he.HostName);
                                    }
                                    else
                                    {
                                        _ptrMissCache[ip] = DateTime.UtcNow;
                                    }
                                }
                                finally
                                {
                                    _ptrConcurrency.Release();
                                }
                            }
                            catch
                            {
                                _ptrMissCache[ip] = DateTime.UtcNow;
                            }
                            finally
                            {
                                byte b;
                                _ptrInFlight.TryRemove(ip, out b);
                            }
                        });
                        t.IsBackground = true;
                        t.Start();
                    }
                }
            }

            return "";
        }

        public List<string> FindKnownIpsMatchingDomain(string domainRule)
        {
            List<string> matched = new List<string>();
            if (string.IsNullOrWhiteSpace(domainRule)) return matched;

            foreach (KeyValuePair<string, string> kv in _ipToDomain)
            {
                if (NetworkRuleMatcher.MatchesDomainRule(domainRule, kv.Value))
                {
                    matched.Add(kv.Key);
                }
            }

            // Also probe local DNS cache directly if an exact domain (not a bare TLD) was provided
            string clean = domainRule.Trim().TrimStart('*', '.').TrimEnd('.');
            if (clean.Contains("."))
            {
                List<string> cached = QueryCachedIpsOnly(clean);
                for (int i = 0; i < cached.Count; i++)
                {
                    RecordLearnedDomain(cached[i], clean);
                    if (!matched.Contains(cached[i]))
                    {
                        matched.Add(cached[i]);
                    }
                }
            }
            return matched;
        }

        public List<BlockedDomainSighting> RefreshFromSystemCache()
        {
            return RefreshFromSystemCache(null);
        }

        public List<BlockedDomainSighting> RefreshFromSystemCache(SecurityPolicyConfig policy)
        {
            List<BlockedDomainSighting> blockedSightings = new List<BlockedDomainSighting>();
            DateTime nowUtc = DateTime.UtcNow;
            if ((nowUtc - _lastPollUtc).TotalSeconds < 6.0)
            {
                return blockedSightings;
            }

            if (!Monitor.TryEnter(_pollLock))
            {
                return blockedSightings;
            }

            IntPtr head = IntPtr.Zero;
            try
            {
                _lastPollUtc = nowUtc;
                if (_recentCacheQueryUtc.Count > 4096) _recentCacheQueryUtc.Clear();

                int ok = DnsGetCacheDataTable(out head);
                if (ok != 0 && head != IntPtr.Zero)
                {
                    HashSet<string> names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    IntPtr cur = head;
                    int guard = 0;
                    while (cur != IntPtr.Zero && guard++ < 1024)
                    {
                        DNS_CACHE_ENTRY entry = (DNS_CACHE_ENTRY)Marshal.PtrToStructure(cur, typeof(DNS_CACHE_ENTRY));
                        if (!string.IsNullOrWhiteSpace(entry.pszName))
                        {
                            names.Add(entry.pszName.Trim().TrimEnd('.'));
                        }
                        IntPtr next = entry.pNext;
                        DnsRecordListFree(cur, 0);
                        cur = next;
                    }
                    head = IntPtr.Zero;

                    int queriedThisCycle = 0;
                    foreach (string domain in names)
                    {
                        string blockedTld = policy != null
                            ? policy.MatchEffectiveBlockedTld(domain)
                            : CountryCatalog.MatchBlockedTld(domain);
                        if (blockedTld == null && policy != null && policy.IsExplicitlyBlocked("", "", "", domain, nowUtc))
                        {
                            blockedTld = domain;
                        }
                        DateTime prevQuery;
                        if (blockedTld == null && _recentCacheQueryUtc.TryGetValue(domain, out prevQuery) && (nowUtc - prevQuery).TotalSeconds < 45)
                        {
                            continue;
                        }
                        if (queriedThisCycle >= 150 && blockedTld == null)
                        {
                            continue;
                        }

                        queriedThisCycle++;
                        _recentCacheQueryUtc[domain] = nowUtc;
                        List<string> ips = QueryCachedIpsOnly(domain);
                        for (int i = 0; i < ips.Count; i++)
                        {
                            string ip = ips[i];
                            RecordLearnedDomain(ip, domain);
                            if (blockedTld != null)
                            {
                                blockedSightings.Add(new BlockedDomainSighting
                                {
                                    Domain = domain,
                                    MatchedTld = blockedTld,
                                    ResolvedIp = ip
                                });
                            }
                        }
                    }
                }

                SavePersistedHistoryIfDue();
            }
            catch
            {
            }
            finally
            {
                if (head != IntPtr.Zero)
                {
                    try { DnsRecordListFree(head, 0); } catch { }
                }
                Monitor.Exit(_pollLock);
            }

            return blockedSightings;
        }

        private void LoadPersistedHistory()
        {
            if (string.IsNullOrEmpty(_persistPath) || !File.Exists(_persistPath)) return;
            try
            {
                string raw = File.ReadAllText(_persistPath);
                JavaScriptSerializer ser = new JavaScriptSerializer();
                ser.MaxJsonLength = 4 * 1024 * 1024;
                Dictionary<string, string> loaded = ser.Deserialize<Dictionary<string, string>>(raw);
                if (loaded != null)
                {
                    foreach (KeyValuePair<string, string> kv in loaded)
                    {
                        if (!string.IsNullOrWhiteSpace(kv.Key) && !string.IsNullOrWhiteSpace(kv.Value))
                        {
                            _ipToDomain[kv.Key] = kv.Value;
                            _domainToIp[kv.Value] = kv.Key;
                            TrackIpDomainAssociation(kv.Key, kv.Value);
                        }
                    }
                }
            }
            catch
            {
            }
        }

        private void SavePersistedHistoryIfDue()
        {
            if (!_dirty || string.IsNullOrEmpty(_persistPath)) return;
            if ((DateTime.UtcNow - _lastSaveUtc).TotalSeconds < 8) return;
            try
            {
                _dirty = false;
                _lastSaveUtc = DateTime.UtcNow;
                Dictionary<string, string> snap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                int count = 0;
                foreach (KeyValuePair<string, string> kv in _ipToDomain)
                {
                    snap[kv.Key] = kv.Value;
                    if (++count >= 5000) break;
                }
                JavaScriptSerializer ser = new JavaScriptSerializer();
                ser.MaxJsonLength = 4 * 1024 * 1024;
                string tmp = _persistPath + ".tmp";
                File.WriteAllText(tmp, ser.Serialize(snap));
                if (File.Exists(_persistPath)) File.Delete(_persistPath);
                File.Move(tmp, _persistPath);
            }
            catch
            {
            }
        }

        private static List<string> QueryCachedIpsOnly(string domain)
        {
            List<string> results = new List<string>();
            QueryCachedRecordType(domain, DNS_TYPE_A, results);
            QueryCachedRecordType(domain, DNS_TYPE_AAAA, results);
            return results;
        }

        private static void QueryCachedRecordType(string domain, ushort qtype, List<string> sink)
        {
            IntPtr records = IntPtr.Zero;
            try
            {
                int status = DnsQuery(domain, qtype, DNS_QUERY_CACHE_ONLY, IntPtr.Zero, out records, IntPtr.Zero);
                if (status != 0 || records == IntPtr.Zero) return;

                IntPtr cur = records;
                int guard = 0;
                int dataOffset = IntPtr.Size == 8 ? 32 : 24;
                while (cur != IntPtr.Zero && guard++ < 64)
                {
                    IntPtr pNext = Marshal.ReadIntPtr(cur, 0);
                    ushort recType = (ushort)Marshal.ReadInt16(cur, IntPtr.Size * 2);
                    if (recType == DNS_TYPE_A)
                    {
                        int rawIp = Marshal.ReadInt32(cur, dataOffset);
                        byte[] b = BitConverter.GetBytes(rawIp);
                        sink.Add(new IPAddress(b).ToString());
                    }
                    else if (recType == DNS_TYPE_AAAA)
                    {
                        byte[] b6 = new byte[16];
                        Marshal.Copy(IntPtr.Add(cur, dataOffset), b6, 0, 16);
                        sink.Add(new IPAddress(b6).ToString());
                    }
                    else if (recType == DNS_TYPE_CNAME)
                    {
                        IntPtr cnamePtr = Marshal.ReadIntPtr(cur, dataOffset);
                        if (cnamePtr != IntPtr.Zero)
                        {
                            string cname = Marshal.PtrToStringUni(cnamePtr);
                            if (!string.IsNullOrEmpty(cname))
                            {
                                QueryCachedRecordType(cname.TrimEnd('.'), qtype, sink);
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
                    DnsRecordListFree(records, 1);
                }
            }
        }
    }
}
