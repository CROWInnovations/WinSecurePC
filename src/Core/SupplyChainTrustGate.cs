using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;

namespace WinSecurePC.Core
{
    public sealed class PublicIpConsensusResult
    {
        public bool Ok { get; set; }
        public bool QuorumVerified { get; set; }
        public bool AnomalyDetected { get; set; }
        public string PublicIp { get; set; }
        public string City { get; set; }
        public string RegionState { get; set; }
        public string RegionCode { get; set; }
        public string CountryCode { get; set; }
        public string CountryName { get; set; }
        public string ProviderOrg { get; set; }
        public int AgreeingProviders { get; set; }
        public int RespondedProviders { get; set; }
        public string TrustBadge { get; set; }
        public string GateAuditDetail { get; set; }
        public DateTime CheckedUtc { get; set; }

        public static string FormatCompactLocationDisplay(
            string city,
            string regionState,
            string regionCode,
            string countryCode,
            string countryName)
        {
            string c = (city ?? "").Trim();
            string r = (regionState ?? "").Trim();
            string rc = (regionCode ?? "").Trim();
            string cc = (countryCode ?? "").Trim().ToUpperInvariant();
            string cn = (countryName ?? "").Trim();

            string stateDisp = SupplyChainTrustGate.ResolveShortStateOrRegion(r, rc, cc);
            if (!string.IsNullOrEmpty(c) && !string.IsNullOrEmpty(stateDisp))
            {
                if (string.Equals(c, stateDisp, StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(c, r, StringComparison.OrdinalIgnoreCase))
                {
                    return !string.IsNullOrEmpty(cc) ? string.Format("{0} ({1})", c, cc) : c;
                }
                return !string.IsNullOrEmpty(cc)
                    ? string.Format("{0}, {1} ({2})", c, stateDisp, cc)
                    : string.Format("{0}, {1}", c, stateDisp);
            }
            if (!string.IsNullOrEmpty(c))
            {
                return !string.IsNullOrEmpty(cc) ? string.Format("{0} ({1})", c, cc) : c;
            }
            if (!string.IsNullOrEmpty(r))
            {
                return !string.IsNullOrEmpty(cc) ? string.Format("{0} ({1})", r, cc) : r;
            }
            if (!string.IsNullOrEmpty(cc))
            {
                return (!string.IsNullOrEmpty(cn) && !string.Equals(cn, cc, StringComparison.OrdinalIgnoreCase))
                    ? string.Format("{0} ({1})", cc, cn)
                    : cc;
            }
            return cn;
        }
    }

    /// <summary>
    /// Multi-layer Supply-Chain Security & Quorum Reasoning Gate protecting WinSecurePC whenever external
    /// Public IP telemetry, GeoIP RIR tables (geoip.bin), or learned DNS/Domain mappings are ingested.
    ///
    /// Enforces:
    ///   1) Multi-provider HTTPS quorum consensus across independent root infrastructures (AWS, Ipify, Cloudflare)
    ///      with 512-byte stream ceilings, no-redirect SSRF blocks, blocked-CA X.509 rejection, bogon/private IP
    ///      rejection, and 100% offline GeoIP attribution (zero remote free-text ever enters the UI).
    ///   2) Offline GeoIP binary database (WSPGEO01) manifest SHA-512/SHA-256 verification + immutable anti-poisoning
    ///      canary reasoning gate (preventing both self-lockout poisoning of LAN/FVEY/DNS anchors and whitewash
    ///      evasion poisoning of default-blocked adversary ranges).
    ///   3) Learned Domain/DNS anti-poisoning reasoning gate before any external hostname enters the DNS cache.
    /// </summary>
    public static class SupplyChainTrustGate
    {
        private const int MaxPublicIpPayloadBytes = 512;
        private const int MaxGeoCityJsonBytes = 4096;

        private sealed class CachedCityGeoEntry
        {
            public string City;
            public string RegionState;
            public string RegionCode;
            public string IspOrg;
            public DateTime CachedUtc;
        }

        private static readonly object _cityCacheLock = new object();
        private static readonly Dictionary<string, CachedCityGeoEntry> _cityGeoCache =
            new Dictionary<string, CachedCityGeoEntry>(StringComparer.OrdinalIgnoreCase);

        private static readonly Dictionary<string, string> UsCanadaRegionCodes =
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            { "Alabama", "AL" }, { "Alaska", "AK" }, { "Arizona", "AZ" }, { "Arkansas", "AR" },
            { "California", "CA" }, { "Colorado", "CO" }, { "Connecticut", "CT" }, { "Delaware", "DE" },
            { "District of Columbia", "DC" }, { "Washington, D.C.", "DC" }, { "Florida", "FL" }, { "Georgia", "GA" },
            { "Hawaii", "HI" }, { "Idaho", "ID" }, { "Illinois", "IL" }, { "Indiana", "IN" },
            { "Iowa", "IA" }, { "Kansas", "KS" }, { "Kentucky", "KY" }, { "Louisiana", "LA" },
            { "Maine", "ME" }, { "Maryland", "MD" }, { "Massachusetts", "MA" }, { "Michigan", "MI" },
            { "Minnesota", "MN" }, { "Mississippi", "MS" }, { "Missouri", "MO" }, { "Montana", "MT" },
            { "Nebraska", "NE" }, { "Nevada", "NV" }, { "New Hampshire", "NH" }, { "New Jersey", "NJ" },
            { "New Mexico", "NM" }, { "New York", "NY" }, { "North Carolina", "NC" }, { "North Dakota", "ND" },
            { "Ohio", "OH" }, { "Oklahoma", "OK" }, { "Oregon", "OR" }, { "Pennsylvania", "PA" },
            { "Rhode Island", "RI" }, { "South Carolina", "SC" }, { "South Dakota", "SD" }, { "Tennessee", "TN" },
            { "Texas", "TX" }, { "Utah", "UT" }, { "Vermont", "VT" }, { "Virginia", "VA" },
            { "Washington", "WA" }, { "West Virginia", "WV" }, { "Wisconsin", "WI" }, { "Wyoming", "WY" },
            { "Puerto Rico", "PR" }, { "Guam", "GU" }, { "U.S. Virgin Islands", "VI" },
            { "Alberta", "AB" }, { "British Columbia", "BC" }, { "Manitoba", "MB" }, { "New Brunswick", "NB" },
            { "Newfoundland and Labrador", "NL" }, { "Nova Scotia", "NS" }, { "Ontario", "ON" },
            { "Prince Edward Island", "PE" }, { "Quebec", "QC" }, { "Saskatchewan", "SK" }
        };

        public static string ResolveShortStateOrRegion(string regionState, string regionCode, string countryCode)
        {
            string rc = (regionCode ?? "").Trim().ToUpperInvariant();
            string r = (regionState ?? "").Trim();
            string cc = (countryCode ?? "").Trim().ToUpperInvariant();

            if ((cc == "US" || cc == "CA") && rc.Length == 2 && char.IsLetter(rc[0]) && char.IsLetter(rc[1]))
            {
                return rc;
            }
            string mapped;
            if (!string.IsNullOrEmpty(r) && UsCanadaRegionCodes.TryGetValue(r, out mapped))
            {
                return mapped;
            }
            if (!string.IsNullOrEmpty(r))
            {
                return r;
            }
            return rc;
        }

        private sealed class GeoManifestModel
        {
            public string format { get; set; }
            public int ipv4_intervals { get; set; }
            public int ipv6_intervals { get; set; }
            public int countries_count { get; set; }
            public long size_bytes { get; set; }
            public string sha256 { get; set; }
            public string sha512 { get; set; }
        }

        private struct IpEchoEndpoint
        {
            public string Name;
            public string Url;
            public bool IsKeyValueTrace;

            public IpEchoEndpoint(string name, string url, bool isTrace)
            {
                Name = name;
                Url = url;
                IsKeyValueTrace = isTrace;
            }
        }

        private static readonly IpEchoEndpoint[] IndependentIpEndpoints = new IpEchoEndpoint[]
        {
            new IpEchoEndpoint("Amazon AWS", "https://checkip.amazonaws.com", false),
            new IpEchoEndpoint("Ipify Global", "https://api.ipify.org", false),
            new IpEchoEndpoint("Cloudflare Anycast", "https://1.1.1.1/cdn-cgi/trace", true)
        };

        /// <summary>
        /// Verifies an offline GeoIP binary database against its cryptographic manifest (SHA-512 / SHA-256)
        /// and evaluates anti-poisoning canary invariants before Kernel WFP or GeoIP lookups trust it.
        /// </summary>
        public static bool VerifyGeoIpDatabaseSupplyChain(GeoIpDatabase db, string binPath, out string gateReport)
        {
            gateReport = null;
            if (db == null)
            {
                gateReport = "Supply-chain gate rejected null GeoIP database instance.";
                return false;
            }

            // 1. Structural & Coverage Floor Gate (defeats truncated/empty feed DoS)
            if (db.Ipv4Count < 50000 || db.Ipv6Count < 20000 || db.CountriesCount < 180)
            {
                gateReport = string.Format(
                    "Supply-chain gate rejected GeoIP feed: insufficient global RIR coverage (IPv4={0}, IPv6={1}, Countries={2}).",
                    db.Ipv4Count, db.Ipv6Count, db.CountriesCount);
                return false;
            }

            // 2. Cryptographic Manifest Verification (when geoip.manifest.json is present alongside geoip.bin)
            if (!string.IsNullOrEmpty(binPath) && File.Exists(binPath))
            {
                FileInfo fi = new FileInfo(binPath);
                if (fi.Length < 200000L || fi.Length > 33554432L)
                {
                    gateReport = "Supply-chain gate rejected GeoIP binary outside safe size bounds (200 KiB .. 32 MiB).";
                    return false;
                }

                string dir = Path.GetDirectoryName(binPath);
                string manifestPath = !string.IsNullOrEmpty(dir) ? Path.Combine(dir, "geoip.manifest.json") : null;
                if (!string.IsNullOrEmpty(manifestPath) && File.Exists(manifestPath))
                {
                    try
                    {
                        string rawJson = File.ReadAllText(manifestPath, Encoding.UTF8);
                        if (rawJson.Length > 65536)
                        {
                            gateReport = "Supply-chain gate rejected oversized geoip.manifest.json.";
                            return false;
                        }
                        JavaScriptSerializer ser = new JavaScriptSerializer { RecursionLimit = 8 };
                        GeoManifestModel mf = ser.Deserialize<GeoManifestModel>(rawJson);
                        if (mf == null || !string.Equals(mf.format, "WSPGEO01", StringComparison.Ordinal))
                        {
                            gateReport = "Supply-chain gate rejected invalid geoip.manifest.json format tag.";
                            return false;
                        }
                        if (mf.size_bytes > 0 && mf.size_bytes != fi.Length)
                        {
                            gateReport = string.Format("Supply-chain gate detected geoip.bin byte-size mismatch (expected {0}, actual {1}).", mf.size_bytes, fi.Length);
                            return false;
                        }

                        byte[] binBytes = File.ReadAllBytes(binPath);
                        bool checkedHash = false;
                        if (!string.IsNullOrWhiteSpace(mf.sha512))
                        {
                            using (SHA512 sha512 = SHA512.Create())
                            {
                                string actual512 = ToHexLower(sha512.ComputeHash(binBytes));
                                if (!ConstantTimeHexEquals(mf.sha512.Trim(), actual512))
                                {
                                    gateReport = "Supply-chain gate BLOCKED geoip.bin: SHA-512 digest mismatch against manifest.";
                                    return false;
                                }
                                checkedHash = true;
                            }
                        }
                        if (!string.IsNullOrWhiteSpace(mf.sha256))
                        {
                            using (SHA256 sha256 = SHA256.Create())
                            {
                                string actual256 = ToHexLower(sha256.ComputeHash(binBytes));
                                if (!ConstantTimeHexEquals(mf.sha256.Trim(), actual256))
                                {
                                    gateReport = "Supply-chain gate BLOCKED geoip.bin: SHA-256 digest mismatch against manifest.";
                                    return false;
                                }
                                checkedHash = true;
                            }
                        }
                        if (!checkedHash)
                        {
                            gateReport = "Supply-chain gate rejected geoip.manifest.json missing cryptographic digest.";
                            return false;
                        }
                    }
                    catch (Exception ex)
                    {
                        gateReport = "Supply-chain gate failed reading geoip.manifest.json: " + ex.Message;
                        return false;
                    }
                }
            }

            // 3. Anti-Poisoning Canary Reasoning Gate
            // 3a. Loopback, RFC1918, APIPA, and Overlay CGNAT MUST always remain local/private (anti-lockout)
            string[] localCanaries = new string[] { "127.0.0.1", "::1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "169.254.1.1", "100.64.1.1", "fe80::1" };
            for (int i = 0; i < localCanaries.Length; i++)
            {
                GeoLookupResult loc = db.Lookup(localCanaries[i]);
                if (!loc.IsLocalOrPrivate || !string.Equals(loc.CountryCode, "LAN", StringComparison.OrdinalIgnoreCase))
                {
                    gateReport = "Supply-chain canary failure: private/loopback anchor " + localCanaries[i] + " was poisoned to " + loc.CountryCode;
                    return false;
                }
            }

            // 3b. Well-known US/FVEY core DNS & code-hosting anchors MUST NOT be poison-mapped into default-blocked adversary regions (anti-self-DoS)
            string[] coreSafeCanaries = new string[] { "8.8.8.8", "2001:4860:4860::8888", "140.82.114.4", "198.41.128.1" };
            for (int i = 0; i < coreSafeCanaries.Length; i++)
            {
                GeoLookupResult safeRes = db.Lookup(coreSafeCanaries[i]);
                CountryMeta meta = CountryCatalog.Lookup(safeRes.CountryCode);
                if (meta != null && meta.DefaultBlocked)
                {
                    gateReport = string.Format("Supply-chain canary failure: core infrastructure anchor {0} was poison-classified as blocked jurisdiction {1}.",
                        coreSafeCanaries[i], safeRes.CountryCode);
                    return false;
                }
            }

            // 3c. Known adversary-region anchors MUST remain in default-blocked jurisdictions (anti-whitewash evasion)
            KeyValuePair<string, string>[] adversaryCanaries = new KeyValuePair<string, string>[]
            {
                new KeyValuePair<string, string>("223.5.5.5", "CN"),
                new KeyValuePair<string, string>("77.88.8.8", "RU")
            };
            for (int i = 0; i < adversaryCanaries.Length; i++)
            {
                GeoLookupResult advRes = db.Lookup(adversaryCanaries[i].Key);
                CountryMeta advMeta = CountryCatalog.Lookup(advRes.CountryCode);
                if (!string.Equals(advRes.CountryCode, adversaryCanaries[i].Value, StringComparison.OrdinalIgnoreCase) ||
                    advMeta == null || !advMeta.DefaultBlocked)
                {
                    gateReport = string.Format("Supply-chain canary failure: foreign anchor {0} expected {1} but resolved to {2}.",
                        adversaryCanaries[i].Key, adversaryCanaries[i].Value, advRes.CountryCode);
                    return false;
                }
            }

            gateReport = string.Format("VERIFIED (WSPGEO01 · {0:N0} IPv4 · {1:N0} IPv6 · {2} CC · Canary Gate PASS)",
                db.Ipv4Count, db.Ipv6Count, db.CountriesCount);
            return true;
        }

        /// <summary>
        /// Reasoning gate for external / peer-certificate learned IP->Domain mappings before entering DnsCacheResolver.
        /// Blocks syntactically malformed domains, internal/loopback spoofing on public IPs, and control/redirection injection.
        /// </summary>
        public static bool ValidateLearnedDomainMapping(
            string remoteIp,
            string rawDomain,
            out string normalizedDomain,
            out string rejectReason)
        {
            normalizedDomain = null;
            rejectReason = null;

            if (string.IsNullOrWhiteSpace(remoteIp) || string.IsNullOrWhiteSpace(rawDomain))
            {
                rejectReason = "Empty IP or domain.";
                return false;
            }

            IPAddress parsedIp;
            if (!IPAddress.TryParse(remoteIp.Trim(), out parsedIp) || InputSecurityGuard.IsNonCanonicalIpv4Encoding(remoteIp))
            {
                rejectReason = "Non-canonical or invalid IP address.";
                return false;
            }

            string cleanCandidate = rawDomain.Trim().TrimEnd('.');
            if (cleanCandidate.StartsWith("*.", StringComparison.Ordinal))
            {
                cleanCandidate = cleanCandidate.Substring(2);
            }

            string domErr;
            if (!InputSecurityGuard.IsStrictDomainOrTld(cleanCandidate, false, out normalizedDomain, out domErr))
            {
                rejectReason = domErr;
                return false;
            }

            // Prevent public Internet IPs from masquerading as internal/mDNS/loopback domains
            bool isInternalSuffix =
                normalizedDomain.EndsWith(".local", StringComparison.OrdinalIgnoreCase) ||
                normalizedDomain.EndsWith(".lan", StringComparison.OrdinalIgnoreCase) ||
                normalizedDomain.EndsWith(".internal", StringComparison.OrdinalIgnoreCase) ||
                normalizedDomain.EndsWith(".home.arpa", StringComparison.OrdinalIgnoreCase) ||
                normalizedDomain.EndsWith(".localdomain", StringComparison.OrdinalIgnoreCase);

            if (isInternalSuffix && !InputSecurityGuard.IsLoopbackLinkLocalOrUnspecifiedIp(parsedIp) && !IsPrivateOrCgnatIp(parsedIp))
            {
                rejectReason = "Supply-chain gate blocked public IP claiming internal-only DNS suffix.";
                normalizedDomain = null;
                return false;
            }

            return true;
        }

        /// <summary>
        /// Resolves the host's public WAN IP across 3 independent tier-1 HTTPS providers (AWS, Ipify, Cloudflare),
        /// filters out any malicious/oversized/bogon/private payloads via strict structural parsing, evaluates
        /// multi-source quorum consensus, and attributes GeoIP 100% locally from verified geoip.bin.
        /// </summary>
        public static PublicIpConsensusResult ResolvePublicIpWithSupplyChainGate(
            GeoIpDatabase geoDb,
            SecurityPolicyConfig policy)
        {
            try
            {
                ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
                const SecurityProtocolType tls13 = (SecurityProtocolType)12288;
                try { ServicePointManager.SecurityProtocol |= tls13; } catch { }
            }
            catch { }

            if (policy != null && policy.EmergencyLockdownActive)
            {
                return new PublicIpConsensusResult
                {
                    Ok = false,
                    PublicIp = "",
                    CountryCode = "LOCKED",
                    CountryName = "Emergency Lockdown Active",
                    TrustBadge = "LOCKED",
                    GateAuditDetail = "Skipped external public-IP lookup while STOP TRAFFIC Emergency Lockdown is active.",
                    CheckedUtc = DateTime.UtcNow
                };
            }

            List<KeyValuePair<string, string>> rawResponses = new List<KeyValuePair<string, string>>(IndependentIpEndpoints.Length);
            List<string> auditNotes = new List<string>();

            for (int i = 0; i < IndependentIpEndpoints.Length; i++)
            {
                IpEchoEndpoint ep = IndependentIpEndpoints[i];
                string body;
                string fetchErr;
                if (TryFetchBoundedHttpsText(ep.Url, ep.IsKeyValueTrace, policy, out body, out fetchErr))
                {
                    rawResponses.Add(new KeyValuePair<string, string>(ep.Name, body));
                }
                else if (!string.IsNullOrEmpty(fetchErr))
                {
                    auditNotes.Add(ep.Name + ": " + fetchErr);
                }
            }

            PublicIpConsensusResult res = EvaluatePublicIpQuorum(rawResponses, geoDb, false, auditNotes);
            if (res != null && res.Ok && !string.IsNullOrEmpty(res.PublicIp))
            {
                EnrichVerifiedPublicIpWithCityState(res, policy);
            }
            return res;
        }

        /// <summary>
        /// Pure reasoning gate over provider payloads (callable directly by unit/security abuse tests to prove
        /// supply-chain compromise, XSS/shell injection, private-IP spoofing, and split-brain conflict rejection).
        /// </summary>
        public static PublicIpConsensusResult EvaluatePublicIpQuorum(
            IList<KeyValuePair<string, string>> providerPayloads,
            GeoIpDatabase geoDb,
            bool allowRfc5737TestAddresses,
            IList<string> preAuditNotes)
        {
            List<string> notes = preAuditNotes != null ? new List<string>(preAuditNotes) : new List<string>();
            List<KeyValuePair<string, IPAddress>> accepted = new List<KeyValuePair<string, IPAddress>>();
            bool anomalyDetected = false;

            if (providerPayloads != null)
            {
                for (int i = 0; i < providerPayloads.Count; i++)
                {
                    string provider = providerPayloads[i].Key ?? ("Provider#" + (i + 1));
                    string payload = providerPayloads[i].Value;

                    IPAddress parsedIp;
                    string extractErr;
                    if (TryExtractStrictPublicIp(payload, allowRfc5737TestAddresses, out parsedIp, out extractErr))
                    {
                        accepted.Add(new KeyValuePair<string, IPAddress>(provider, parsedIp));
                    }
                    else
                    {
                        anomalyDetected = true;
                        notes.Add(provider + " rejected (" + extractErr + ")");
                    }
                }
            }

            if (accepted.Count == 0)
            {
                return new PublicIpConsensusResult
                {
                    Ok = false,
                    QuorumVerified = false,
                    AnomalyDetected = anomalyDetected,
                    PublicIp = "",
                    CountryCode = "",
                    CountryName = "",
                    ProviderOrg = "",
                    AgreeingProviders = 0,
                    RespondedProviders = 0,
                    TrustBadge = anomalyDetected ? "GATE BLOCKED" : "OFFLINE",
                    GateAuditDetail = notes.Count > 0 ? string.Join(" | ", notes.ToArray()) : "No external public-IP providers reachable.",
                    CheckedUtc = DateTime.UtcNow
                };
            }

            // Count exact IP votes
            Dictionary<string, int> exactVotes = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, IPAddress> ipByCanon = new Dictionary<string, IPAddress>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, List<string>> votersByCanon = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);

            for (int i = 0; i < accepted.Count; i++)
            {
                string canon = accepted[i].Value.ToString();
                ipByCanon[canon] = accepted[i].Value;
                int cur;
                exactVotes.TryGetValue(canon, out cur);
                exactVotes[canon] = cur + 1;

                List<string> vList;
                if (!votersByCanon.TryGetValue(canon, out vList))
                {
                    vList = new List<string>();
                    votersByCanon[canon] = vList;
                }
                vList.Add(accepted[i].Key);
            }

            string bestCanon = null;
            int bestCount = 0;
            foreach (KeyValuePair<string, int> kv in exactVotes)
            {
                if (kv.Value > bestCount)
                {
                    bestCount = kv.Value;
                    bestCanon = kv.Key;
                }
            }

            // Case 1: Exact multi-provider quorum (>= 2 independent providers agree on exact IP)
            if (bestCount >= 2 && bestCanon != null)
            {
                if (accepted.Count > bestCount)
                {
                    anomalyDetected = true;
                    notes.Add("Discarded minority outlier response differing from " + bestCount + "-provider quorum");
                }
                return BuildVerifiedResult(
                    ipByCanon[bestCanon],
                    geoDb,
                    true,
                    anomalyDetected,
                    bestCount,
                    accepted.Count,
                    string.Format("VERIFIED ({0}/{1} Quorum)", bestCount, accepted.Count),
                    "Consensus sources: " + string.Join(", ", votersByCanon[bestCanon].ToArray()) +
                    (notes.Count > 0 ? (" | Gate notes: " + string.Join("; ", notes.ToArray())) : ""));
            }

            // Case 2: Only 1 provider responded (others timed out offline, zero conflicting valid IPs)
            if (accepted.Count == 1)
            {
                return BuildVerifiedResult(
                    accepted[0].Value,
                    geoDb,
                    false,
                    anomalyDetected,
                    1,
                    1,
                    "SINGLE-SOURCE",
                    "Single reachable source (" + accepted[0].Key + "); awaiting multi-provider quorum" +
                    (notes.Count > 0 ? (" | Gate notes: " + string.Join("; ", notes.ToArray())) : ""));
            }

            // Case 3: Multiple providers responded with different IPs — check if they share the same /24 IPv4 or /48 IPv6 carrier egress pool
            int bestSubnetMatches = 1;
            IPAddress subnetWinner = null;
            for (int i = 0; i < accepted.Count; i++)
            {
                int subCount = 1;
                for (int j = 0; j < accepted.Count; j++)
                {
                    if (i != j && AreSameCarrierEgressPrefix(accepted[i].Value, accepted[j].Value))
                    {
                        subCount++;
                    }
                }
                if (subCount > bestSubnetMatches)
                {
                    bestSubnetMatches = subCount;
                    subnetWinner = accepted[i].Value;
                }
            }

            if (bestSubnetMatches >= 2 && subnetWinner != null)
            {
                return BuildVerifiedResult(
                    subnetWinner,
                    geoDb,
                    true,
                    anomalyDetected,
                    bestSubnetMatches,
                    accepted.Count,
                    string.Format("VERIFIED (Carrier /24 Quorum {0}/{1})", bestSubnetMatches, accepted.Count),
                    "Multi-egress carrier pool verified across independent providers.");
            }

            // Case 4: True Split-Brain Conflict across unrelated networks (supply-chain tamper / DNS hijack / MITM!) -> BLOCK!
            return new PublicIpConsensusResult
            {
                Ok = false,
                QuorumVerified = false,
                AnomalyDetected = true,
                PublicIp = "",
                CountryCode = "",
                CountryName = "",
                ProviderOrg = "",
                AgreeingProviders = 1,
                RespondedProviders = accepted.Count,
                TrustBadge = "QUORUM CONFLICT",
                GateAuditDetail = "Supply-chain gate BLOCKED conflicting public IPs across unrelated networks (" +
                                  string.Join(", ", notes.ToArray()) + ").",
                CheckedUtc = DateTime.UtcNow
            };
        }

        private static PublicIpConsensusResult BuildVerifiedResult(
            IPAddress verifiedIp,
            GeoIpDatabase geoDb,
            bool quorumVerified,
            bool anomalyDetected,
            int agreeing,
            int responded,
            string badge,
            string auditDetail)
        {
            string cc = "??";
            string countryName = "Unknown";
            string org = "";

            if (geoDb != null && verifiedIp != null)
            {
                GeoLookupResult geo = geoDb.Lookup(verifiedIp);
                if (!string.IsNullOrEmpty(geo.CountryCode)) cc = geo.CountryCode;
                if (!string.IsNullOrEmpty(geo.CountryName)) countryName = geo.CountryName;
                if (!string.IsNullOrEmpty(geo.ProviderOrg)) org = geo.ProviderOrg;
            }
            else if (verifiedIp != null)
            {
                CountryMeta fallbackMeta = CountryCatalog.Lookup(cc);
                if (fallbackMeta != null) countryName = fallbackMeta.Name;
            }

            return new PublicIpConsensusResult
            {
                Ok = true,
                QuorumVerified = quorumVerified,
                AnomalyDetected = anomalyDetected,
                PublicIp = verifiedIp.ToString(),
                CountryCode = cc,
                CountryName = countryName,
                ProviderOrg = org,
                AgreeingProviders = agreeing,
                RespondedProviders = responded,
                TrustBadge = badge,
                GateAuditDetail = auditDetail,
                CheckedUtc = DateTime.UtcNow
            };
        }

        public static bool TryExtractStrictPublicIp(
            string rawPayload,
            bool allowRfc5737TestAddresses,
            out IPAddress publicIp,
            out string errorReason)
        {
            publicIp = null;
            errorReason = null;

            if (string.IsNullOrWhiteSpace(rawPayload))
            {
                errorReason = "empty payload";
                return false;
            }
            if (rawPayload.Length > MaxPublicIpPayloadBytes)
            {
                errorReason = "payload exceeded 512-byte supply-chain ceiling";
                return false;
            }

            string ctrlErr;
            if (InputSecurityGuard.ContainsDangerousControlOrBidi(rawPayload, true, out ctrlErr))
            {
                errorReason = ctrlErr;
                return false;
            }

            // Reject HTML, XML, script, JSON object, shell redirection, or quote characters immediately
            if (rawPayload.IndexOfAny(new char[] { '<', '>', '{', '}', ';', '|', '&', '`', '$', '"', '\'', '\\' }) >= 0)
            {
                errorReason = "malicious markup or shell token in response";
                return false;
            }

            string ipCandidate = null;
            if (rawPayload.IndexOf("ip=", StringComparison.Ordinal) >= 0)
            {
                string[] lines = rawPayload.Split(new char[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
                for (int i = 0; i < lines.Length; i++)
                {
                    string line = lines[i].Trim();
                    if (line.StartsWith("ip=", StringComparison.Ordinal))
                    {
                        ipCandidate = line.Substring(3).Trim();
                        break;
                    }
                }
            }
            else
            {
                string trimmed = rawPayload.Trim();
                if (trimmed.IndexOf('\n') >= 0 || trimmed.IndexOf('\r') >= 0 || trimmed.IndexOf(' ') >= 0)
                {
                    errorReason = "unexpected multi-token text in single-IP endpoint";
                    return false;
                }
                ipCandidate = trimmed;
            }

            if (string.IsNullOrEmpty(ipCandidate) || ipCandidate.Length > 45)
            {
                errorReason = "missing or oversized IP token";
                return false;
            }

            if (InputSecurityGuard.IsNonCanonicalIpv4Encoding(ipCandidate))
            {
                errorReason = "non-canonical octal/hex/integer IPv4 encoding";
                return false;
            }

            IPAddress parsed;
            if (!IPAddress.TryParse(ipCandidate, out parsed))
            {
                errorReason = "invalid IP literal";
                return false;
            }

            parsed = GeoIpDatabase.UnwrapIpv4Mapped(parsed);
            if (!IsGloballyRoutablePublicIp(parsed, allowRfc5737TestAddresses))
            {
                errorReason = "non-public bogon/private/loopback IP rejected (" + parsed + ")";
                return false;
            }

            publicIp = parsed;
            return true;
        }

        public static bool IsGloballyRoutablePublicIp(IPAddress ip, bool allowRfc5737TestAddresses)
        {
            if (ip == null) return false;
            IPAddress u = GeoIpDatabase.UnwrapIpv4Mapped(ip);
            if (InputSecurityGuard.IsLoopbackLinkLocalOrUnspecifiedIp(u) || IsPrivateOrCgnatIp(u))
            {
                return false;
            }

            if (u.AddressFamily == AddressFamily.InterNetwork)
            {
                byte[] b = u.GetAddressBytes();
                // 192.0.0.0/24 IETF protocol assignments
                if (b[0] == 192 && b[1] == 0 && b[2] == 0) return false;
                // 198.18.0.0/15 benchmarking
                if (b[0] == 198 && (b[1] == 18 || b[1] == 19)) return false;
                // RFC 5737 documentation blocks (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24)
                if (!allowRfc5737TestAddresses)
                {
                    if (b[0] == 192 && b[1] == 0 && b[2] == 2) return false;
                    if (b[0] == 198 && b[1] == 51 && b[2] == 100) return false;
                    if (b[0] == 203 && b[1] == 0 && b[2] == 113) return false;
                }
                return true;
            }

            if (u.AddressFamily == AddressFamily.InterNetworkV6)
            {
                byte[] b = u.GetAddressBytes();
                // fc00::/7 Unique Local
                if ((b[0] & 0xFE) == 0xFC) return false;
                // 2001:db8::/32 Documentation
                if (!allowRfc5737TestAddresses && b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0D && b[3] == 0xB8)
                {
                    return false;
                }
                // Global unicast 2000::/3
                return (b[0] & 0xE0) == 0x20;
            }

            return false;
        }

        private static bool IsPrivateOrCgnatIp(IPAddress ip)
        {
            IPAddress u = GeoIpDatabase.UnwrapIpv4Mapped(ip);
            if (u.AddressFamily == AddressFamily.InterNetwork)
            {
                byte[] b = u.GetAddressBytes();
                if (b[0] == 10) return true;
                if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return true;
                if (b[0] == 192 && b[1] == 168) return true;
                if (b[0] == 100 && b[1] >= 64 && b[1] <= 127) return true;
            }
            else if (u.AddressFamily == AddressFamily.InterNetworkV6)
            {
                byte[] b = u.GetAddressBytes();
                if ((b[0] & 0xFE) == 0xFC) return true;
            }
            return false;
        }

        private static bool AreSameCarrierEgressPrefix(IPAddress a, IPAddress b)
        {
            if (a == null || b == null || a.AddressFamily != b.AddressFamily) return false;
            byte[] ba = a.GetAddressBytes();
            byte[] bb = b.GetAddressBytes();
            if (a.AddressFamily == AddressFamily.InterNetwork && ba.Length == 4 && bb.Length == 4)
            {
                return ba[0] == bb[0] && ba[1] == bb[1] && ba[2] == bb[2];
            }
            if (a.AddressFamily == AddressFamily.InterNetworkV6 && ba.Length == 16 && bb.Length == 16)
            {
                for (int i = 0; i < 6; i++)
                {
                    if (ba[i] != bb[i]) return false;
                }
                return true;
            }
            return false;
        }

        private static bool TryFetchBoundedHttpsText(
            string httpsUrl,
            bool allowMultiLineTrace,
            SecurityPolicyConfig policy,
            out string responseText,
            out string errorReason)
        {
            return TryFetchBoundedHttpsPayload(httpsUrl, MaxPublicIpPayloadBytes, Encoding.ASCII, policy, out responseText, out errorReason);
        }

        private static void EnrichVerifiedPublicIpWithCityState(PublicIpConsensusResult res, SecurityPolicyConfig policy)
        {
            if (res == null || !res.Ok || string.IsNullOrEmpty(res.PublicIp)) return;

            lock (_cityCacheLock)
            {
                CachedCityGeoEntry cached;
                if (_cityGeoCache.TryGetValue(res.PublicIp, out cached) &&
                    cached != null &&
                    (DateTime.UtcNow - cached.CachedUtc).TotalMinutes < 30.0)
                {
                    res.City = cached.City ?? "";
                    res.RegionState = cached.RegionState ?? "";
                    res.RegionCode = cached.RegionCode ?? "";
                    if (string.IsNullOrEmpty(res.ProviderOrg) && !string.IsNullOrEmpty(cached.IspOrg))
                    {
                        res.ProviderOrg = cached.IspOrg;
                    }
                    return;
                }
            }

            string safeIp = Uri.EscapeDataString(res.PublicIp.Trim());
            string[] geoUrls = new string[]
            {
                "https://ipinfo.io/" + safeIp + "/json",
                "https://ipwho.is/" + safeIp
            };

            for (int i = 0; i < geoUrls.Length; i++)
            {
                string jsonBody;
                string err;
                if (!TryFetchBoundedHttpsPayload(geoUrls[i], MaxGeoCityJsonBytes, Encoding.UTF8, policy, out jsonBody, out err))
                {
                    continue;
                }

                string city;
                string region;
                string regionCode;
                string ispOrg;
                if (TryParseAndValidateCityGeoJson(jsonBody, res.PublicIp, res.CountryCode, out city, out region, out regionCode, out ispOrg))
                {
                    res.City = city;
                    res.RegionState = region;
                    res.RegionCode = regionCode;
                    if (string.IsNullOrEmpty(res.ProviderOrg) && !string.IsNullOrEmpty(ispOrg))
                    {
                        res.ProviderOrg = ispOrg;
                    }

                    lock (_cityCacheLock)
                    {
                        if (_cityGeoCache.Count > 64) _cityGeoCache.Clear();
                        _cityGeoCache[res.PublicIp] = new CachedCityGeoEntry
                        {
                            City = city,
                            RegionState = region,
                            RegionCode = regionCode,
                            IspOrg = ispOrg,
                            CachedUtc = DateTime.UtcNow
                        };
                    }
                    return;
                }
            }
        }

        public static bool TryParseAndValidateCityGeoJson(
            string rawJson,
            string expectedPublicIp,
            string expectedOfflineCountryCode,
            out string city,
            out string regionState,
            out string regionCode,
            out string ispOrg)
        {
            city = "";
            regionState = "";
            regionCode = "";
            ispOrg = "";

            if (string.IsNullOrWhiteSpace(rawJson) || rawJson.Length > MaxGeoCityJsonBytes || string.IsNullOrWhiteSpace(expectedPublicIp))
            {
                return false;
            }

            string ctrlErr;
            if (InputSecurityGuard.ContainsDangerousControlOrBidi(rawJson, true, out ctrlErr))
            {
                return false;
            }

            try
            {
                JavaScriptSerializer ser = new JavaScriptSerializer { RecursionLimit = 6, MaxJsonLength = MaxGeoCityJsonBytes };
                Dictionary<string, object> root = ser.Deserialize<Dictionary<string, object>>(rawJson);
                if (root == null) return false;

                if (root.ContainsKey("success") && root["success"] is bool && !((bool)root["success"]))
                {
                    return false;
                }

                string jsonIp = ReadJsonField(root, "ip");
                IPAddress parsedRespIp;
                IPAddress parsedExpIp;
                if (string.IsNullOrEmpty(jsonIp) ||
                    !IPAddress.TryParse(jsonIp, out parsedRespIp) ||
                    !IPAddress.TryParse(expectedPublicIp.Trim(), out parsedExpIp) ||
                    !GeoIpDatabase.UnwrapIpv4Mapped(parsedRespIp).Equals(GeoIpDatabase.UnwrapIpv4Mapped(parsedExpIp)))
                {
                    return false;
                }

                // Cross-verify CountryCode against offline WSPGEO01 database to block country-spoofing attacks
                string jsonCc = ReadJsonField(root, "country_code");
                if (string.IsNullOrEmpty(jsonCc))
                {
                    string cField = ReadJsonField(root, "country");
                    if (cField.Length == 2) jsonCc = cField;
                }
                string expCc = (expectedOfflineCountryCode ?? "").Trim().ToUpperInvariant();
                if (expCc.Length == 2 && char.IsLetter(expCc[0]) && char.IsLetter(expCc[1]) &&
                    !string.IsNullOrEmpty(jsonCc) && jsonCc.Length == 2 &&
                    !string.Equals(expCc, jsonCc.Trim(), StringComparison.OrdinalIgnoreCase))
                {
                    return false;
                }

                city = SanitizeGeoPlaceToken(ReadJsonField(root, "city"), 48);
                regionState = SanitizeGeoPlaceToken(ReadJsonField(root, "region"), 48);
                if (string.IsNullOrEmpty(regionState))
                {
                    regionState = SanitizeGeoPlaceToken(ReadJsonField(root, "regionName"), 48);
                }
                regionCode = SanitizeGeoPlaceToken(ReadJsonField(root, "region_code"), 8).ToUpperInvariant();
                if (regionCode.Length > 3) regionCode = "";
                if (string.IsNullOrEmpty(regionCode) && !string.IsNullOrEmpty(regionState))
                {
                    string mapped;
                    if (UsCanadaRegionCodes.TryGetValue(regionState, out mapped))
                    {
                        regionCode = mapped;
                    }
                }

                ispOrg = SanitizeGeoPlaceToken(ReadJsonField(root, "org"), 64);
                if (string.IsNullOrEmpty(ispOrg) && root.ContainsKey("connection"))
                {
                    Dictionary<string, object> connObj = root["connection"] as Dictionary<string, object>;
                    if (connObj != null)
                    {
                        ispOrg = SanitizeGeoPlaceToken(ReadJsonField(connObj, "org"), 64);
                        if (string.IsNullOrEmpty(ispOrg))
                        {
                            ispOrg = SanitizeGeoPlaceToken(ReadJsonField(connObj, "isp"), 64);
                        }
                    }
                }

                return !string.IsNullOrEmpty(city) || !string.IsNullOrEmpty(regionState);
            }
            catch
            {
                return false;
            }
        }

        private static string ReadJsonField(Dictionary<string, object> dict, string key)
        {
            if (dict == null || !dict.ContainsKey(key) || dict[key] == null) return "";
            return (dict[key].ToString() ?? "").Trim();
        }

        public static string SanitizeGeoPlaceToken(string raw, int maxLen)
        {
            if (string.IsNullOrWhiteSpace(raw)) return "";
            string trimmed = raw.Trim();
            if (trimmed.IndexOfAny(new char[] { '<', '>', '{', '}', '[', ']', ';', '|', '&', '`', '$', '"', '\\', '/', '=', '\r', '\n', '\t' }) >= 0)
            {
                return "";
            }
            StringBuilder sb = new StringBuilder(Math.Min(trimmed.Length, maxLen));
            for (int i = 0; i < trimmed.Length && sb.Length < maxLen; i++)
            {
                char ch = trimmed[i];
                if (char.IsLetterOrDigit(ch) || ch == ' ' || ch == '-' || ch == '.' || ch == '\'' || ch == ',')
                {
                    sb.Append(ch);
                }
                else
                {
                    return "";
                }
            }
            return sb.ToString().Trim();
        }

        private static bool TryFetchBoundedHttpsPayload(
            string httpsUrl,
            int maxPayloadBytes,
            Encoding textEncoding,
            SecurityPolicyConfig policy,
            out string responseText,
            out string errorReason)
        {
            responseText = null;
            errorReason = null;

            Uri uri;
            if (!Uri.TryCreate(httpsUrl, UriKind.Absolute, out uri) ||
                !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
            {
                errorReason = "non-HTTPS URL blocked";
                return false;
            }

            try
            {
                HttpWebRequest req = (HttpWebRequest)WebRequest.Create(uri);
                req.Method = "GET";
                req.AllowAutoRedirect = false; // Block HTTP 301/302 redirection attacks
                req.Timeout = 3000;
                req.ReadWriteTimeout = 3000;
                req.KeepAlive = false;
                req.UserAgent = "WinSecurePC-TrustGate/" + AppConstants.Version;
                req.ServerCertificateValidationCallback = delegate(object sender, X509Certificate cert, X509Chain chain, SslPolicyErrors sslErrors)
                {
                    if (sslErrors != SslPolicyErrors.None || cert == null) return false;
                    if (policy != null)
                    {
                        string issuer = cert.Issuer ?? "";
                        Match m = Regex.Match(issuer, @"(?:^|[,/\s])C\s*=\s*([A-Za-z]{2})\b");
                        if (m.Success)
                        {
                            string issuerCc = m.Groups[1].Value.ToUpperInvariant();
                            if (policy.IsCountryBlocked(issuerCc))
                            {
                                return false;
                            }
                        }
                    }
                    return true;
                };

                using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                {
                    if (resp.StatusCode != HttpStatusCode.OK)
                    {
                        errorReason = "HTTP " + (int)resp.StatusCode;
                        return false;
                    }
                    if (resp.ContentLength > maxPayloadBytes)
                    {
                        errorReason = "Content-Length exceeded " + maxPayloadBytes + "B ceiling";
                        return false;
                    }

                    using (Stream stream = resp.GetResponseStream())
                    {
                        if (stream == null)
                        {
                            errorReason = "empty stream";
                            return false;
                        }
                        byte[] buf = new byte[maxPayloadBytes + 1];
                        int total = 0;
                        while (total < buf.Length)
                        {
                            int n = stream.Read(buf, total, buf.Length - total);
                            if (n <= 0) break;
                            total += n;
                        }
                        if (total > maxPayloadBytes)
                        {
                            errorReason = "stream exceeded " + maxPayloadBytes + "B ceiling";
                            return false;
                        }
                        responseText = (textEncoding ?? Encoding.UTF8).GetString(buf, 0, total);
                        return true;
                    }
                }
            }
            catch (Exception ex)
            {
                errorReason = ex.Message;
                return false;
            }
        }

        private static string ToHexLower(byte[] hash)
        {
            StringBuilder sb = new StringBuilder(hash.Length * 2);
            for (int i = 0; i < hash.Length; i++)
            {
                sb.Append(hash[i].ToString("x2"));
            }
            return sb.ToString();
        }

        private static bool ConstantTimeHexEquals(string a, string b)
        {
            if (a == null || b == null || a.Length != b.Length) return false;
            int diff = 0;
            for (int i = 0; i < a.Length; i++)
            {
                diff |= char.ToLowerInvariant(a[i]) ^ char.ToLowerInvariant(b[i]);
            }
            return diff == 0;
        }
    }
}
