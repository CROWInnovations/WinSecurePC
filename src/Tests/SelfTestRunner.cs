using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using WinSecurePC.Core;

namespace WinSecurePC.Tests
{
    internal static class SelfTestRunner
    {
        private static int Main()
        {
            try
            {
                string exeDir = Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location);
                string baseDir = Directory.GetParent(exeDir).FullName;
                string geoPath = Path.Combine(baseDir, "data", "geoip.bin");

                AssertEq("1.4.2", AppConstants.Version, "Semantic version patch bump v1.4.2");
                NetworkProfileInspector npi = new NetworkProfileInspector();
                npi.SampleNow();
                LiveNetworkSummary liveNet = npi.GetLatestSummary();
                Assert(liveNet != null && !string.IsNullOrEmpty(liveNet.ActiveInterfaceName), "Active interface name detected");
                AssertEq("CONTAINER / VM", NetworkProfileInspector.ClassifyAdapterCategory(System.Net.NetworkInformation.NetworkInterfaceType.Ethernet, "Hyper-V Virtual Ethernet Adapter vEthernet (WSL)", false), "WSL vEthernet classified as CONTAINER / VM");
                AssertEq("CONTAINER / VM", NetworkProfileInspector.ClassifyAdapterCategory(System.Net.NetworkInformation.NetworkInterfaceType.Ethernet, "DockerNAT Virtual Switch", false), "Docker classified as CONTAINER / VM");
                AssertEq("VPN", NetworkProfileInspector.ClassifyAdapterCategory(System.Net.NetworkInformation.NetworkInterfaceType.Tunnel, "Tailscale Tunnel", true), "Tunnel classified as VPN");
                AssertEq("LAN", NetworkProfileInspector.ClassifyAdapterCategory(System.Net.NetworkInformation.NetworkInterfaceType.Ethernet, "Intel(R) Ethernet Controller", false), "Physical NIC classified as LAN");
                Console.WriteLine(string.Format("[PASS] Version v{0} | Active NIC: {1} ({2}) | Virtual Switch classifier verified",
                    AppConstants.Version,
                    liveNet.ActiveInterfaceName,
                    string.IsNullOrEmpty(liveNet.ActiveInterfaceIp) ? "no-ip" : "IPv4-Active"));

                Stopwatch sw = Stopwatch.StartNew();
                GeoIpDatabase db = GeoIpDatabase.Load(geoPath);
                sw.Stop();
                Console.WriteLine(string.Format("[PASS] Loaded offline geoip.bin in {0} ms ({1:N0} IPv4, {2:N0} IPv6, {3} countries)",
                    sw.ElapsedMilliseconds, db.Ipv4Count, db.Ipv6Count, db.CountriesCount));

                Assert(db.Ipv4Count > 50000, "Expected >50k IPv4 intervals");
                Assert(db.Ipv6Count > 20000, "Expected >20k IPv6 intervals");
                Assert(db.CountriesCount >= 200, "Expected >=200 countries");

                // Verify real RIR IPv4 + IPv6 lookups
                AssertEq("US", db.Lookup("8.8.8.8").CountryCode, "Google DNS -> US");
                AssertEq("CN", db.Lookup("223.5.5.5").CountryCode, "AliDNS -> CN");
                AssertEq("RU", db.Lookup("77.88.8.8").CountryCode, "Yandex DNS -> RU");
                AssertEq("LAN", db.Lookup("192.168.1.10").CountryCode, "RFC1918 -> LAN");
                AssertEq("LAN", db.Lookup("127.0.0.1").CountryCode, "Loopback -> LAN");
                AssertEq("LAN", db.Lookup("::1").CountryCode, "IPv6 Loopback -> LAN");
                GeoLookupResult mappedLan = db.Lookup(System.Net.IPAddress.Parse("::ffff:192.168.50.15"));
                Assert(mappedLan.IsLocalOrPrivate && mappedLan.CountryCode == "LAN", "IPv4-mapped RFC1918 ::ffff:192.168.50.15 -> LAN (IsLocalOrPrivate)");
                Assert(db.Lookup("169.254.20.10").IsLocalOrPrivate && db.Lookup("169.254.20.10").CountryCode == "LAN", "Link-Local 169.254.0.0/16 -> LAN");
                Assert(db.Lookup("100.64.12.34").IsLocalOrPrivate && db.Lookup("100.64.12.34").CountryCode == "LAN", "Tailscale/CGNAT 100.64.0.0/10 -> LAN");
                Assert(db.Lookup("fe80::1").IsLocalOrPrivate && db.Lookup("fe80::1").CountryCode == "LAN", "IPv6 Link-Local fe80::/10 -> LAN");
                Assert(db.Lookup("fc00::1").IsLocalOrPrivate && db.Lookup("fc00::1").CountryCode == "LAN", "IPv6 ULA fc00::/7 -> LAN");
                AssertEq("US", db.Lookup("::ffff:8.8.8.8").CountryCode, "IPv4-mapped IPv6 -> US");
                AssertEq("US", db.Lookup("2001:4860:4860::8888").CountryCode, "Google IPv6 DNS -> US");
                Assert(WfpFirewallManager.GetBuiltinLocalPermitRangesV4().Count == 6 && WfpFirewallManager.GetBuiltinLocalPermitCidrsV6().Count == 3, "Symmetric WFP local/overlay IPv4 (6) + IPv6 (3) permit sets defined");
                Console.WriteLine("[PASS] Offline IPv4 + IPv6 + RFC1918 + APIPA + CGNAT + v4-mapped-v6 lookups verified");

                // Verify NetworkRuleMatcher: single IP, CIDR (IPv4 & IPv6), IP range, Domain, and safety guards
                string kind, norm, err;
                Assert(NetworkRuleMatcher.ClassifyQuickBlockInput("203.0.113.42", out kind, out norm, out err) && kind == "Ip" && norm == "203.0.113.42", "Single IPv4 parse");
                Assert(NetworkRuleMatcher.ClassifyQuickBlockInput("203.0.113.99/24", out kind, out norm, out err) && kind == "Cidr" && norm == "203.0.113.0/24", "IPv4 CIDR canonicalization");
                Assert(NetworkRuleMatcher.ClassifyQuickBlockInput("2001:db8:abcd::/48", out kind, out norm, out err) && kind == "Cidr", "IPv6 CIDR parse");
                Assert(NetworkRuleMatcher.ClassifyQuickBlockInput("198.51.100.10-198.51.100.50", out kind, out norm, out err) && kind == "IpRange" && norm == "198.51.100.10-198.51.100.50", "IPv4 range parse");
                Assert(NetworkRuleMatcher.ClassifyQuickBlockInput("*.ad-sync.example.org", out kind, out norm, out err) && kind == "Domain" && norm == "ad-sync.example.org", "Wildcard domain parse");
                Assert(!NetworkRuleMatcher.ClassifyQuickBlockInput("127.0.0.1", out kind, out norm, out err), "Loopback IP rejected");
                Assert(!NetworkRuleMatcher.ClassifyQuickBlockInput("127.0.0.0/8", out kind, out norm, out err), "Loopback CIDR rejected");
                Assert(!NetworkRuleMatcher.ClassifyQuickBlockInput("0.0.0.0/0", out kind, out norm, out err), "0.0.0.0/0 rejected");
                Assert(!NetworkRuleMatcher.ClassifyQuickBlockInput("::/0", out kind, out norm, out err), "::/0 rejected");
                Assert(!NetworkRuleMatcher.ClassifyQuickBlockInput("10.0.0.0/8", out kind, out norm, out err), "IPv4 /8 broad block rejected (< /16 anti-lockout)");
                Assert(!NetworkRuleMatcher.ClassifyQuickBlockInput("198.51.0.0/15", out kind, out norm, out err), "IPv4 /15 broad block rejected (< /16 anti-lockout)");
                Assert(NetworkRuleMatcher.ClassifyQuickBlockInput("198.51.0.0/16", out kind, out norm, out err) && norm == "198.51.0.0/16", "IPv4 /16 block accepted");
                Assert(!NetworkRuleMatcher.ClassifyQuickBlockInput("2001:db8::/32", out kind, out norm, out err), "IPv6 /32 broad block rejected (< /48 anti-lockout)");
                Assert(!NetworkRuleMatcher.ClassifyQuickBlockInput("198.51.0.0-198.52.0.0", out kind, out norm, out err), "IPv4 range >65,536 hosts rejected");
                Assert(!NetworkRuleMatcher.ClassifyQuickBlockInput("localhost", out kind, out norm, out err), "localhost rejected");

                // Second-order check: /8 Allowlist & Log Search CIDR parsing still works cleanly!
                uint allowLo, allowHi;
                Assert(NetworkRuleMatcher.TryParseIpv4Span("Cidr", "10.0.0.0/8", out allowLo, out allowHi) && allowLo == 0x0A000000u && allowHi == 0x0AFFFFFFu, "Allowlist / LogSearch /8 CIDR parser preserved");
                Assert(NetworkRuleMatcher.MatchesIpRule("Cidr", "192.168.50.0/24", "::ffff:192.168.50.15"), "MatchesIpRule unwraps ::ffff:192.168.50.15 against IPv4 CIDR");

                Assert(NetworkRuleMatcher.MatchesIpRule("Cidr", "203.0.113.0/24", "203.0.113.199"), "CIDR match inside /24");
                Assert(!NetworkRuleMatcher.MatchesIpRule("Cidr", "203.0.113.0/24", "203.0.114.1"), "CIDR non-match outside /24");
                Assert(NetworkRuleMatcher.MatchesIpRule("IpRange", "198.51.100.10-198.51.100.50", "198.51.100.25"), "IP range match");
                Assert(!NetworkRuleMatcher.MatchesIpRule("IpRange", "198.51.100.10-198.51.100.50", "198.51.100.99"), "IP range non-match");
                Assert(NetworkRuleMatcher.MatchesDomainRule("example.org", "sub.api.example.org"), "Subdomain match");
                Console.WriteLine("[PASS] Quick Block matcher (IP, CIDR, IP Range, Domain & Loopback guards) verified");

                // Verify strict FVEY + US Territories policy defaults
                SecurityPolicyConfig pol = new SecurityPolicyConfig();
                string[] mustTrackFvey = new string[] { "US", "PR", "GU", "VI", "MP", "AS", "UM", "CA", "GB", "AU", "NZ", "LAN" };
                for (int i = 0; i < mustTrackFvey.Length; i++)
                {
                    Assert(!pol.IsCountryBlocked(mustTrackFvey[i]), "FVEY/US Territory must be tracked-only by default: " + mustTrackFvey[i]);
                }

                string[] mustBlock = new string[] { "CN", "HK", "MO", "RU", "BY", "IR", "KP", "SY", "IQ", "IL", "SA", "AE", "JP", "KR", "TW", "SG", "IN", "VN", "PK" };
                for (int i = 0; i < mustBlock.Length; i++)
                {
                    Assert(pol.IsCountryBlocked(mustBlock[i]), "Target country must be blocked by default: " + mustBlock[i]);
                }
                Console.WriteLine("[PASS] FVEY + US Territories tracked-only & CN/HK/RU/IR/ME/APAC auto-block verified");

                // Verify TLD matcher
                AssertEq(".cn", CountryCatalog.MatchBlockedTld("api.baidu.com.cn"), ".cn match");
                AssertEq(".hk", CountryCatalog.MatchBlockedTld("portal.gov.hk"), ".hk match");
                AssertEq(".ru", CountryCatalog.MatchBlockedTld("mail.yandex.ru"), ".ru match");
                AssertEq(".ir", CountryCatalog.MatchBlockedTld("nic.ir"), ".ir match");
                Assert(CountryCatalog.MatchBlockedTld("api.anthropic.com") == null, ".com allowed");

                // Verify supernet coalescing performance & compression ratio
                sw.Restart();
                List<UintRange> v4Spans = db.CompileBlockedIpv4Ranges(pol);
                List<UlongRange> v6Spans = db.CompileBlockedIpv6Ranges(pol);
                sw.Stop();
                Console.WriteLine(string.Format("[PASS] Compiled coalesced WFP supernets in {0} ms: {1:N0} IPv4 spans, {2:N0} IPv6 spans",
                    sw.ElapsedMilliseconds, v4Spans.Count, v6Spans.Count));
                Assert(v4Spans.Count > 100 && v4Spans.Count < db.Ipv4Count, "Coalesced IPv4 spans valid");
                Assert(v6Spans.Count > 100 && v6Spans.Count < db.Ipv6Count, "Coalesced IPv6 spans valid");

                // Verify live ConnectionTrackerEngine + Admin Privilege Gate + Named Pipe IPC roundtrip
                string tempRoot = Path.Combine(Path.GetTempPath(), "WinSecurePC_Test_" + Guid.NewGuid().ToString("N").Substring(0, 8));
                Directory.CreateDirectory(Path.Combine(tempRoot, "data"));
                Directory.CreateDirectory(Path.Combine(tempRoot, "logs"));
                File.Copy(geoPath, Path.Combine(tempRoot, "data", "geoip.bin"));

                string testPipe = "WinSecurePC.SelfTest." + Guid.NewGuid().ToString("N").Substring(0, 8);
                try
                {
                    using (ConnectionTrackerEngine eng = new ConnectionTrackerEngine(tempRoot))
                    using (LocalIpcServer ipc = new LocalIpcServer(eng, testPipe, true))
                    {
                        eng.Start();
                        ipc.Start();

                        // 1. Read-only viewing & log search must work WITHOUT Administrator password!
                        IpcResponse snapResp = LocalIpcClient.TrySend(new IpcRequest { Command = "GET_SNAPSHOT" }, 1500, testPipe);
                        Assert(snapResp != null && snapResp.Ok && snapResp.Snapshot != null, "Read-only IPC GET_SNAPSHOT succeeded without admin password");
                        Assert(!string.IsNullOrEmpty(snapResp.Snapshot.ActiveInterfaceName), "ActiveInterfaceName populated: " + snapResp.Snapshot.ActiveInterfaceName);
                        Assert(!string.IsNullOrEmpty(snapResp.Snapshot.DataRateRxText) && !string.IsNullOrEmpty(snapResp.Snapshot.DataRateTxText), "Live RX/TX throughput populated");
                        Assert(!string.IsNullOrEmpty(snapResp.Snapshot.ActiveFirewallProfile), "ActiveFirewallProfile populated: " + snapResp.Snapshot.ActiveFirewallProfile);

                        // 2. Unauthenticated mutation MUST be rejected with AuthRequired == true!
                        IpcResponse deniedMutate = LocalIpcClient.TrySend(new IpcRequest { Command = "SET_REGION", Key = "CN", BoolFlag = false }, 1500, testPipe);
                        Assert(deniedMutate != null && !deniedMutate.Ok && deniedMutate.AuthRequired, "Unauthenticated SET_REGION rejected with AuthRequired");

                        IpcResponse deniedClear = LocalIpcClient.TrySend(new IpcRequest { Command = "CLEAR_LOGS" }, 1500, testPipe);
                        Assert(deniedClear != null && !deniedClear.Ok && deniedClear.AuthRequired, "Unauthenticated CLEAR_LOGS rejected with AuthRequired");

                        // 3. Issue valid Admin session ticket and verify authenticated mutations succeed!
                        string adminTicket = AdminPrivilegeGuard.IssueAdminSessionTicket("SelfTestAdmin", TimeSpan.FromMinutes(10));
                        Assert(AdminPrivilegeGuard.ValidateAdminSessionTicket(adminTicket), "Signed AdminTicket validated");

                        // 4. Verify Custom Region Policy Add / Enable-Disable / Remove + Built-in Protection
                        IpcResponse addCustomDe = LocalIpcClient.TrySend(new IpcRequest
                        {
                            Command = "ADD_CUSTOM_REGION",
                            Key = "DE",
                            Value = "Block Germany (DE)",
                            Extra = "Country",
                            AdminTicket = adminTicket
                        }, 2000, testPipe);
                        Assert(addCustomDe != null && addCustomDe.Ok && addCustomDe.Snapshot.Policy.IsCountryBlocked("DE"), "Custom region DE added and actively blocking");

                        IpcResponse disableCustomDe = LocalIpcClient.TrySend(new IpcRequest
                        {
                            Command = "TOGGLE_CUSTOM_REGION",
                            Key = "DE",
                            BoolFlag = false,
                            AdminTicket = adminTicket
                        }, 2000, testPipe);
                        Assert(disableCustomDe != null && disableCustomDe.Ok && !disableCustomDe.Snapshot.Policy.IsCountryBlocked("DE"), "Unchecking custom region DE disabled block while retaining entry");
                        Assert(disableCustomDe.Snapshot.Policy.CustomRegions.Count == 1, "Disabled custom region retained in CustomRegions list");

                        IpcResponse refuseDeleteDefault = LocalIpcClient.TrySend(new IpcRequest
                        {
                            Command = "REMOVE_CUSTOM_REGION",
                            Key = "RU",
                            AdminTicket = adminTicket
                        }, 2000, testPipe);
                        Assert(refuseDeleteDefault != null && !refuseDeleteDefault.Ok && refuseDeleteDefault.Snapshot.Policy.IsCountryBlocked("RU"), "Default built-in region RU cannot be deleted");

                        IpcResponse removeCustomDe = LocalIpcClient.TrySend(new IpcRequest
                        {
                            Command = "REMOVE_CUSTOM_REGION",
                            Key = "DE",
                            AdminTicket = adminTicket
                        }, 2000, testPipe);
                        Assert(removeCustomDe != null && removeCustomDe.Ok && removeCustomDe.Snapshot.Policy.CustomRegions.Count == 0, "Custom region DE removed cleanly");
                        Console.WriteLine("[PASS] Admin auth gate & Custom Region Add/Toggle/Remove (with protected defaults) verified");

                        // 5. Verify Quick Block (CIDR + Domain), Blocked event recording, CredUI auth rejection, & Pause Block 15m
                        IpcResponse badCredUi = LocalIpcClient.TrySend(new IpcRequest
                        {
                            Command = "AUTH_ADMIN",
                            CredUiPackage = 0,
                            CredUiBufferBase64 = Convert.ToBase64String(new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 })
                        }, 2000, testPipe);
                        Assert(badCredUi != null && !badCredUi.Ok && badCredUi.AuthRequired, "Bogus CredUI packed buffer rejected cleanly");

                        IpcResponse qbCidr = LocalIpcClient.TrySend(new IpcRequest
                        {
                            Command = "ADD_QUICK_BLOCK",
                            Value = "203.0.113.0/24",
                            AdminTicket = adminTicket
                        }, 3000, testPipe);
                        Assert(qbCidr != null && qbCidr.Ok && qbCidr.Snapshot.Policy.IsExplicitlyBlocked("", "", "203.0.113.77", "", DateTime.UtcNow), "Quick Block CIDR 203.0.113.0/24 enforced");
                        bool foundQbInBlocked = false;
                        if (qbCidr.Snapshot.RecentBlockedEvents != null)
                        {
                            for (int bi = 0; bi < qbCidr.Snapshot.RecentBlockedEvents.Count; bi++)
                            {
                                if (qbCidr.Snapshot.RecentBlockedEvents[bi].RemoteIp == "203.0.113.0/24")
                                {
                                    foundQbInBlocked = true;
                                    break;
                                }
                            }
                        }
                        Assert(foundQbInBlocked, "Quick Block CIDR immediately recorded in Blocked feed");
                        bool dummyElev;
                        WfpFirewallManager.TryRemoveWindowsFirewallRuleForIp("203.0.113.0/24", out dummyElev);

                        IpcResponse pause15 = LocalIpcClient.TrySend(new IpcRequest
                        {
                            Command = "PAUSE_BLOCK_15M",
                            Key = "203.0.113.55",
                            Value = "paused.example.ru",
                            Extra = "chrome.exe",
                            AdminTicket = adminTicket
                        }, 3000, testPipe);
                        Assert(pause15 != null && pause15.Ok && pause15.Snapshot.Policy.IsAllowlisted("", "", "203.0.113.55", "paused.example.ru", DateTime.UtcNow), "Pause Block 15m added temporary allowlist entry");

                        // 5b. Verify Anti-Lockout Active Management Session (3389/22) Guard + Ack Watermark + Ignore Noise Suppression
                        eng.SetMockProtectedManagementPeerForTests("192.168.50.15", true);
                        IpcResponse blockedRdpIp = LocalIpcClient.TrySend(new IpcRequest
                        {
                            Command = "ADD_QUICK_BLOCK",
                            Value = "192.168.50.15",
                            AdminTicket = adminTicket
                        }, 2000, testPipe);
                        Assert(blockedRdpIp != null && !blockedRdpIp.Ok && !blockedRdpIp.Snapshot.Policy.IsExplicitlyBlocked("", "", "192.168.50.15", "", DateTime.UtcNow),
                            "Anti-lockout intercepted single-IP QuickBlock targeting active 3389/22 peer 192.168.50.15");

                        IpcResponse blockedRdpSubnet = LocalIpcClient.TrySend(new IpcRequest
                        {
                            Command = "ADD_QUICK_BLOCK",
                            Value = "192.168.50.0/24",
                            AdminTicket = adminTicket
                        }, 2000, testPipe);
                        Assert(blockedRdpSubnet != null && !blockedRdpSubnet.Ok && !blockedRdpSubnet.Snapshot.Policy.IsExplicitlyBlocked("", "", "192.168.50.15", "", DateTime.UtcNow),
                            "Anti-lockout intercepted /24 subnet QuickBlock covering active 3389/22 peer 192.168.50.15");
                        eng.SetMockProtectedManagementPeerForTests("192.168.50.15", false);

                        // Verify Ack Alerts watermark clears UnackedBlockedOutbound without requiring AdminTicket and without deleting history
                        IpcResponse ackResp = LocalIpcClient.TrySend(new IpcRequest { Command = "ACK_ALERTS" }, 1500, testPipe);
                        Assert(ackResp != null && ackResp.Ok && ackResp.Snapshot != null && ackResp.Snapshot.UnackedBlockedOutbound == 0 && ackResp.Snapshot.RecentBlockedEvents.Count >= 1,
                            "ACK_ALERTS set LastAckUtc watermark and zeroed unacked counter while preserving audit history");

                        // Verify 1-Click Ignore rule (including PID 0 / System automatic fallback to Domain scope) keeps enforcement active while muting UI noise
                        IpcResponse igSys = LocalIpcClient.TrySend(new IpcRequest
                        {
                            Command = "ADD_IGNORE_RULE",
                            Minutes = 0,
                            Key = "System",
                            Value = "203.0.113.88",
                            ServiceFilter = "443",
                            DomainFilter = "noisy-telemetry.example.ru",
                            Extra = "",
                            AdminTicket = adminTicket
                        }, 2000, testPipe);
                        Assert(igSys != null && igSys.Ok && igSys.Snapshot.Policy.IgnoredRules.Count == 1 && igSys.Snapshot.Policy.IgnoredRules[0].Scope == "Domain",
                            "PID 0 / System ignore automatically fell back to Domain scope");
                        Assert(igSys.Snapshot.Policy.IsIgnored(0, "System", "203.0.113.88", 443, "sub.noisy-telemetry.example.ru"), "Domain-scoped ignore matched noisy subdomain");
                        Assert(igSys.Snapshot.Policy.MatchEffectiveBlockedTld("noisy-telemetry.example.ru") == ".ru", "100% of .ru TLD block enforcement remains active while UI noise is ignored");

                        string igId = igSys.Snapshot.Policy.IgnoredRules[0].Id;
                        IpcResponse remIg = LocalIpcClient.TrySend(new IpcRequest
                        {
                            Command = "REMOVE_IGNORE_RULE",
                            Key = igId,
                            AdminTicket = adminTicket
                        }, 2000, testPipe);
                        Assert(remIg != null && remIg.Ok && remIg.Snapshot.Policy.IgnoredRules.Count == 0, "Removed ignore rule cleanly");
                        Console.WriteLine("[PASS] Quick Block CIDR, Anti-Lockout 3389/22 Guard, Ack Watermark, Ignore Fallback & Pause 15m verified");

                        // 6. Verify OpenSSL / X509 domain certificate verifier
                        using (TlsCertificateVerifier verifier = new TlsCertificateVerifier())
                        {
                            TlsCertInspectionReport skipped = verifier.GetOrSchedule("dns.alidns.com.cn", "msedge.exe", "Alibaba", "223.5.5.5", 443, true, pol, null);
                            AssertEq("Blocked", skipped.Badge, "Blocked endpoint never probed over TLS");

                            TlsCertInspectionReport validCert = verifier.VerifyNow("github.com", "140.82.114.4", 443, pol);
                            Assert(validCert.IsValid && validCert.Badge.StartsWith("OK"), "OpenSSL verified github.com TLS cert: " + validCert.VerifyStatusLine);
                            Console.WriteLine(string.Format("[PASS] TLS certificate validation verified ({0} -> {1})", verifier.EngineSummary, validCert.Badge));
                        }

                        // 7. Verify Blue Team Logging Search (Date Range, Services, DST CIDR, DOMAIN)
                        DateTime yesterdayNoonUtc = DateTime.Today.AddDays(-1).AddHours(12).ToUniversalTime();
                        eng.LogStore.AppendTrackedConnection(new ConnectionRecord
                        {
                            TimestampUtcIso = yesterdayNoonUtc.ToString("o"),
                            DateTimeLocal = yesterdayNoonUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss"),
                            TimestampLocal = "12:00:00",
                            Direction = "OUT",
                            Protocol = "TCP",
                            ServiceLabel = "HTTPS (443)",
                            SourceEndpoint = "192.0.2.25:51001",
                            DestinationEndpoint = "198.51.100.77:443",
                            RemoteIp = "198.51.100.77",
                            RemotePort = 443,
                            Domain = "telemetry.blue-test.example",
                            DomainDisplay = "telemetry.blue-test.example",
                            CanViewCert = true,
                            CountryCode = "US",
                            ProcessId = 4242,
                            ProcessDisplay = "alpha-tester.exe",
                            Verdict = "ALLOWED"
                        });

                        string yDayStr = DateTime.Today.AddDays(-1).ToString("yyyy-MM-dd");
                        IpcResponse btSearch = LocalIpcClient.TrySend(new IpcRequest
                        {
                            Command = "SEARCH_HISTORY",
                            Key = "alpha-tester",
                            Value = "ALL",
                            ServiceFilter = "HTTPS (443)",
                            DstFilter = "198.51.100.0/24",
                            DomainFilter = "blue-test.example",
                            StartIso = yDayStr + " 11:30:00",
                            EndIso = yDayStr + " 12:30:00",
                            Minutes = 100
                        }, 1500, testPipe);
                        Assert(btSearch != null && btSearch.Ok && btSearch.SearchResults != null && btSearch.SearchResults.Count == 1, "Blue Team search matched Service + DST CIDR + Domain + Date Range");

                        IpcResponse btMiss = LocalIpcClient.TrySend(new IpcRequest
                        {
                            Command = "SEARCH_HISTORY",
                            Key = "alpha-tester",
                            Value = "ALL",
                            ServiceFilter = "SSH (22)",
                            Minutes = 100
                        }, 1500, testPipe);
                        Assert(btMiss != null && btMiss.Ok && btMiss.SearchResults.Count == 0, "Blue Team Service filter excluded non-matching service");
                        Console.WriteLine("[PASS] Blue Team Logging search (Date Range + Services + DST CIDR + Domain) verified");

                        // 8. Stress-test rapid Pause 10m <-> Resume toggles
                        sw.Restart();
                        for (int iter = 0; iter < 10; iter++)
                        {
                            IpcResponse pauseResp = LocalIpcClient.TrySend(new IpcRequest { Command = "SET_MONITOR", Minutes = 10, AdminTicket = adminTicket }, 1000, testPipe);
                            Assert(pauseResp != null && pauseResp.Ok && pauseResp.Snapshot != null, "SET_MONITOR Pause succeeded");

                            IpcResponse resumeResp = LocalIpcClient.TrySend(new IpcRequest { Command = "SET_MONITOR", Minutes = 0, AdminTicket = adminTicket }, 1000, testPipe);
                            Assert(resumeResp != null && resumeResp.Ok && resumeResp.Snapshot != null, "SET_MONITOR Resume succeeded");
                        }
                        sw.Stop();
                        Assert(sw.ElapsedMilliseconds < 2000, "20 rapid Pause/Resume toggles completed <2000ms");
                        Console.WriteLine(string.Format("[PASS] 20 rapid Pause <-> Resume toggles completed in {0} ms", sw.ElapsedMilliseconds));

                        string csvOut = Path.Combine(tempRoot, "logs", "verify.csv");
                        IpcResponse expResp = LocalIpcClient.TrySend(new IpcRequest { Command = "EXPORT_CSV", Value = csvOut }, 1500, testPipe);
                        Assert(expResp != null && expResp.Ok && File.Exists(csvOut), "Read-only CSV export succeeded without AdminTicket");

                        // 9. Verify Process Forensic Investigation (PPID, PID, Service, Registry, Install Date/Time/Account & Run History)
                        int selfPid = Process.GetCurrentProcess().Id;
                        IpcResponse forensicSelf = LocalIpcClient.TrySend(new IpcRequest
                        {
                            Command = "INVESTIGATE_PROCESS",
                            Minutes = selfPid,
                            Key = "WinSecurePC.Tests.exe",
                            Value = ""
                        }, 6000, testPipe);
                        Assert(forensicSelf != null && forensicSelf.Ok && forensicSelf.ForensicReport != null, "Read-only INVESTIGATE_PROCESS succeeded without AdminTicket");
                        Assert(forensicSelf.ForensicReport.ProcessId == selfPid, "Forensic report matched PID");
                        Assert(forensicSelf.ForensicReport.ParentProcessId > 0, "Forensic report resolved Parent Process ID (PPID)");
                        Assert(forensicSelf.ForensicReport.ExecutableExists && !string.IsNullOrEmpty(forensicSelf.ForensicReport.ExecutablePath), "Forensic report resolved Executable Path");
                        Assert(!string.IsNullOrEmpty(forensicSelf.ForensicReport.Sha256Hash) && forensicSelf.ForensicReport.Sha256Hash.Length == 64, "Forensic report computed SHA-256");
                        Assert(forensicSelf.ForensicReport.InstallDate != "Unknown" && forensicSelf.ForensicReport.InstallTime != "Unknown", "Forensic report resolved Install Date & Time");
                        Assert(forensicSelf.ForensicReport.InstalledByAccount != "Unknown", "Forensic report resolved Installing Account");
                        Assert(forensicSelf.ForensicReport.RunCountTotal >= 1, "Forensic report resolved Execution Run Count");
                        Assert(forensicSelf.ForensicReport.GraphNodes != null && forensicSelf.ForensicReport.GraphNodes.Count >= 2, "Forensic report built Parent->Target execution graph nodes");
                        Assert(forensicSelf.ForensicReport.GraphEdges != null && forensicSelf.ForensicReport.GraphEdges.Count >= 1, "Forensic report built execution graph edges");

                        // 10. Verify Reboot-Persistent Forensics Card Layout Store
                        string layoutTestFile = Path.Combine(tempRoot, "forensics-layout-test.json");
                        List<ForensicCardPlacement> savedCards = new List<ForensicCardPlacement>
                        {
                            new ForensicCardPlacement { CardId = "card_graph", X = 24, Y = 16, Width = 1120, Height = 260, ZIndex = 31 },
                            new ForensicCardPlacement { CardId = "card_history", X = 480, Y = 300, Width = 740, Height = 240, ZIndex = 32 }
                        };
                        Assert(ForensicsLayoutStore.Save(savedCards, layoutTestFile), "Saved custom Forensics card positions to disk");
                        List<ForensicCardPlacement> reloadedCards = ForensicsLayoutStore.Load(layoutTestFile);
                        Assert(reloadedCards != null && reloadedCards.Count == 2 && Math.Abs(reloadedCards[1].X - 480) < 0.01 && Math.Abs(reloadedCards[1].Width - 740) < 0.01, "Reloaded exact locked Forensics card positions after simulated reboot");

                        // 11. Verify VirusTotal Local Cryptographic Digest Baseline & Browser Attribution
                        VirusTotalReport vtLocal = VirusTotalClient.BuildLocalDigestBaseline(forensicSelf.ForensicReport.ExecutablePath);
                        Assert(vtLocal != null && vtLocal.Ok && !string.IsNullOrEmpty(vtLocal.Sha256) && vtLocal.Sha256.Length == 64 && vtLocal.Sha1.Length == 40 && vtLocal.Md5.Length == 32, "VirusTotal baseline computed SHA-256, SHA-1, and MD5 digests");

                        IpcResponse forensicChrome = LocalIpcClient.TrySend(new IpcRequest
                        {
                            Command = "INVESTIGATE_PROCESS",
                            Minutes = 0,
                            Key = "chrome.exe",
                            Value = ""
                        }, 6000, testPipe);
                        Assert(forensicChrome != null && forensicChrome.Ok && forensicChrome.ForensicReport != null, "Browser forensic lookup succeeded");
                        ProcessForensicReport realChrome = ProcessForensicsAnalyzer.Analyze(0, "chrome.exe", "", null, baseDir, null);
                        Assert(realChrome != null && realChrome.BrowserUrlHistory != null && realChrome.BrowserUrlHistory.Count > 0, "Direct Chrome URL + Ad/Frame forensic analysis recovered Chrome URL history");
                        Console.WriteLine(string.Format("[PASS] Chrome URL History ({0} URLs) | Website={1} | AdID={2} | Frame={3}",
                            realChrome.BrowserUrlHistory.Count,
                            realChrome.WebsiteVisitedSummary ?? "—",
                            realChrome.AdIdSummary ?? "—",
                            realChrome.PageFrameSummary ?? "—"));

                        IpcResponse forensicSvc = LocalIpcClient.TrySend(new IpcRequest
                        {
                            Command = "INVESTIGATE_PROCESS",
                            Minutes = 0,
                            Key = "WinSecurePC.Service.exe",
                            Value = ""
                        }, 6000, testPipe);
                        Assert(forensicSvc != null && forensicSvc.Ok && forensicSvc.ForensicReport != null, "Forensic service lookup succeeded");
                        Console.WriteLine(string.Format("[PASS] Process Forensics verified (PID={0}, PPID={1}, Installed={2} {3} by {4}, Runs={5})",
                            forensicSelf.ForensicReport.ProcessId,
                            forensicSelf.ForensicReport.ParentProcessId,
                            forensicSelf.ForensicReport.InstallDate,
                            forensicSelf.ForensicReport.InstallTime,
                            forensicSelf.ForensicReport.InstalledByAccount,
                            forensicSelf.ForensicReport.RunCountTotal));

                        // 12. Verify Multi-Engine Access Logging Topology, Daily/Hourly Timeline, Per-Viewpoint Layout Store & Read-Only IPC
                        DateTime nowLoc = DateTime.Now;
                        string nowLocStr = nowLoc.ToString("yyyy-MM-dd HH:mm:ss");
                        string nowUtcStr = nowLoc.ToUniversalTime().ToString("o");
                        List<AccessLedgerEventRow> synthHist = new List<AccessLedgerEventRow>
                        {
                            new AccessLedgerEventRow
                            {
                                RecordKey = "T1",
                                TimestampUtcIso = nowUtcStr,
                                TimestampLocal = nowLocStr,
                                VectorKind = "SSH",
                                EventCodeDisplay = "OpenSSH (publickey)",
                                SourceIp = "198.51.100.24",
                                Hostname = "bastion.corp.example",
                                AccountDisplay = "CORP\\netops-oncall",
                                PrivilegeDisplay = "SSH Shell (publickey)",
                                StatusBadge = "SSH AUTH"
                            },
                            new AccessLedgerEventRow
                            {
                                RecordKey = "T2",
                                TimestampUtcIso = nowUtcStr,
                                TimestampLocal = nowLocStr,
                                VectorKind = "Failed",
                                EventCodeDisplay = "4625 (Type 10)",
                                SourceIp = "203.0.113.77",
                                Hostname = "probe.example",
                                AccountDisplay = "Administrator",
                                PrivilegeDisplay = "DENIED",
                                StatusBadge = "FAILED AUTH"
                            },
                            new AccessLedgerEventRow
                            {
                                RecordKey = "T3",
                                TimestampUtcIso = nowUtcStr,
                                TimestampLocal = nowLocStr,
                                VectorKind = "Elevation",
                                EventCodeDisplay = "4672 (Admin)",
                                SourceIp = "Local Token Elevation",
                                Hostname = "SECOPS-HOST01",
                                AccountDisplay = "CORP\\secops-admin",
                                PrivilegeDisplay = "UAC Admin Split-Token (4672)",
                                StatusBadge = "ADMIN TOKEN"
                            }
                        };
                        List<AccessLedgerEventRow> synthLive = new List<AccessLedgerEventRow>
                        {
                            new AccessLedgerEventRow
                            {
                                RecordKey = "L1",
                                TimestampUtcIso = nowUtcStr,
                                TimestampLocal = nowLocStr,
                                VectorKind = "RDP",
                                EventCodeDisplay = "WTS Session 2",
                                SourceIp = "192.168.50.15",
                                Hostname = "admin-ws.corp.example",
                                AccountDisplay = "CORP\\secops-admin",
                                PrivilegeDisplay = "UAC Admin Split-Token (Live)",
                                StatusBadge = "● LIVE",
                                IsLive = true
                            }
                        };

                        AccessTopologyReport dailyRep = AccessTopologyEngine.BuildReportFromEvents(
                            synthHist, synthLive, DateTime.Today.AddDays(-6), nowLoc, "7d", "SECOPS-HOST01", true);
                        Assert(!dailyRep.HourlyGranularity && dailyRep.TimelineBuckets.Count == 7, "7d window built 7 daily timeline buckets");
                        Assert(dailyRep.LiveSessionsCount == 1 && dailyRep.TotalRdpEvents == 1 && dailyRep.TotalSshEvents == 1 && dailyRep.TotalFailedProbes == 1 && dailyRep.TotalElevationEvents == 1,
                            "Access topology accurately aggregated RDP, SSH, Failed, and Elevation KPIs");

                        bool hasTier0 = false, hasTier1 = false, hasTier2 = false, hasTier3 = false;
                        for (int ni = 0; ni < dailyRep.GraphNodes.Count; ni++)
                        {
                            int t = dailyRep.GraphNodes[ni].Tier;
                            if (t == 0) hasTier0 = true;
                            else if (t == 1) hasTier1 = true;
                            else if (t == 2) hasTier2 = true;
                            else if (t == 3) hasTier3 = true;
                        }
                        Assert(hasTier0 && hasTier1 && hasTier2 && hasTier3, "Access topology synthesized all 4 tiers (Sources -> Vectors -> Accounts -> Privilege Elevation)");

                        AccessTopologyReport hourlyRep = AccessTopologyEngine.BuildReportFromEvents(
                            synthHist, synthLive, nowLoc.AddHours(-23), nowLoc, "24h", "SECOPS-HOST01", true);
                        Assert(hourlyRep.HourlyGranularity && hourlyRep.TimelineBuckets.Count >= 23, "24h window switched automatically to hourly timeline buckets");

                        string accessLayoutPath = Path.Combine(tempRoot, "access-layout-test.json");
                        AccessLayoutConfigDto accDto = new AccessLayoutConfigDto { ActiveViewpoint = "HostCoreOrbit", DockWidth = 430, DockVisible = true };
                        accDto.SavedCoords.Add(new AccessSavedNodeCoord { Viewpoint = "TieredFlow", NodeId = "src_192_168_50_15", X = 40, Y = 88, Width = 260, Height = 64 });
                        accDto.SavedCoords.Add(new AccessSavedNodeCoord { Viewpoint = "HostCoreOrbit", NodeId = "src_192_168_50_15", X = 910, Y = 210, Width = 260, Height = 64 });
                        Assert(AccessViewLayoutStore.Save(accDto, accessLayoutPath), "Saved per-viewpoint Access Flow layout");
                        AccessLayoutConfigDto accReloaded = AccessViewLayoutStore.Load(accessLayoutPath);
                        Assert(accReloaded != null && accReloaded.ActiveViewpoint == "HostCoreOrbit" && accReloaded.SavedCoords.Count == 2 && Math.Abs(accReloaded.SavedCoords[1].X - 910) < 0.01,
                            "Reloaded distinct per-viewpoint coordinates cleanly");

                        IpcResponse ipcAcc = LocalIpcClient.TrySend(new IpcRequest
                        {
                            Command = "GET_ACCESS_TOPOLOGY",
                            Key = "7d",
                            BoolFlag = false
                        }, 5000, testPipe);
                        Assert(ipcAcc != null && ipcAcc.Ok && ipcAcc.AccessReport != null && ipcAcc.AccessReport.LiveSessionsCount >= 1 && ipcAcc.AccessReport.GraphNodes.Count >= 2,
                            "Read-only GET_ACCESS_TOPOLOGY IPC succeeded without AdminTicket and probed live active session");
                        Console.WriteLine(string.Format("[PASS] Access Topology 4-tier engine verified (Live={0}, Nodes={1}, Edges={2})",
                            ipcAcc.AccessReport.LiveSessionsCount,
                            ipcAcc.AccessReport.GraphNodes.Count,
                            ipcAcc.AccessReport.GraphEdges.Count));

                        // 13. Verify Caller Process Attribution (Programmatic LSA vs Physical Console) & Software Logs GZip Pipeline
                        List<AccessLedgerEventRow> callerHist = new List<AccessLedgerEventRow>
                        {
                            new AccessLedgerEventRow
                            {
                                RecordKey = "CALLER_LSA_4625",
                                TimestampUtcIso = nowUtcStr,
                                TimestampLocal = nowLocStr,
                                VectorKind = "Failed",
                                EventCodeDisplay = "4625 (Type 3 · WSPCAuth)",
                                SourceIp = "Local Process: WinSecurePC.Tests.exe",
                                Hostname = "SECOPS-HOST01",
                                AccountDisplay = "CORP\\secops-admin",
                                PrivilegeDisplay = "DENIED — 0xC000000D (Invalid Auth Buffer)",
                                StatusBadge = "FAILED AUTH",
                                CallerPid = selfPid,
                                CallerProcessName = "WinSecurePC.Tests.exe",
                                CallerProcessPath = forensicSelf.ForensicReport.ExecutablePath,
                                AssociatedService = "WinSecurePC Self-Test CredUI Probe",
                                FailureReason = "0xC000000D (Invalid Auth Buffer)"
                            }
                        };
                        AccessTopologyReport callerRep = AccessTopologyEngine.BuildReportFromEvents(
                            callerHist, synthLive, DateTime.Today.AddDays(-1), nowLoc, "24h", "SECOPS-HOST01", true);
                        bool foundCallerNode = false;
                        for (int ci = 0; ci < callerRep.GraphNodes.Count; ci++)
                        {
                            AccessGraphNode gn = callerRep.GraphNodes[ci];
                            if (gn != null && gn.CallerPid == selfPid && gn.CallerProcessName == "WinSecurePC.Tests.exe")
                            {
                                foundCallerNode = true;
                                break;
                            }
                        }
                        Assert(foundCallerNode, "Access topology carried CallerPid & CallerProcessName onto topology card for right-click Traffic Analysis pivot");
                        Assert(callerRep.IpSummaryRows.Count >= 1 && !string.IsNullOrEmpty(callerRep.EventLedgerRows[0].CallerProcessName),
                            "Access Event Ledger & IP Summary rows carry caller binary attribution");

                        // Verify High-Efficiency Software Logs Manager (Loopback suppression, GET_SOFTWARE_LOGS, SAVE_LOG_POLICY, ROTATE_LOGS_NOW GZip & .1.gz search)
                        eng.LogStore.AppendTrackedConnection(new ConnectionRecord
                        {
                            TimestampUtcIso = DateTime.UtcNow.ToString("o"),
                            DateTimeLocal = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"),
                            TimestampLocal = "12:05:00",
                            Direction = "OUT",
                            Protocol = "TCP",
                            ServiceLabel = "IPC (9000)",
                            SourceEndpoint = "127.0.0.1:55100",
                            DestinationEndpoint = "127.0.0.1:9000",
                            RemoteIp = "127.0.0.1",
                            RemotePort = 9000,
                            Domain = "localhost",
                            CountryCode = "LAN",
                            ProcessId = 1111,
                            ProcessDisplay = "loopback-chatter.exe",
                            Verdict = "ALLOWED"
                        });

                        IpcResponse loopSearch = LocalIpcClient.TrySend(new IpcRequest
                        {
                            Command = "SEARCH_HISTORY",
                            Key = "loopback-chatter",
                            Value = "ALL",
                            Minutes = 50
                        }, 1500, testPipe);
                        Assert(loopSearch != null && loopSearch.Ok && loopSearch.SearchResults.Count == 0,
                            "127.0.0.1 ALLOWED loopback chatter suppressed from disk log stream by default");

                        IpcResponse swLogsGet = LocalIpcClient.TrySend(new IpcRequest
                        {
                            Command = "GET_SOFTWARE_LOGS",
                            Key = "connections.log",
                            Minutes = 200
                        }, 2000, testPipe);
                        Assert(swLogsGet != null && swLogsGet.Ok && swLogsGet.SoftwareLogsReport != null && swLogsGet.SoftwareLogsReport.Streams.Count == 7,
                            "Read-only GET_SOFTWARE_LOGS returned all 7 categorized software log streams without AdminTicket");

                        IpcResponse deniedSavePol = LocalIpcClient.TrySend(new IpcRequest
                        {
                            Command = "SAVE_LOG_POLICY",
                            Key = "25"
                        }, 1500, testPipe);
                        Assert(deniedSavePol != null && !deniedSavePol.Ok && deniedSavePol.AuthRequired,
                            "Unauthenticated SAVE_LOG_POLICY rejected with AuthRequired");

                        IpcResponse savePolOk = LocalIpcClient.TrySend(new IpcRequest
                        {
                            Command = "SAVE_LOG_POLICY",
                            Key = "25",
                            Value = "60",
                            Extra = "10",
                            BoolFlag = true,
                            ServiceFilter = "0",
                            DirFilter = "1",
                            DomainFilter = "connections.log",
                            AdminTicket = adminTicket
                        }, 2000, testPipe);
                        Assert(savePolOk != null && savePolOk.Ok && savePolOk.SoftwareLogsReport != null &&
                               savePolOk.SoftwareLogsReport.Policy.MaxSizeMb == 25 && savePolOk.SoftwareLogsReport.Policy.RetentionDays == 60,
                            "Authenticated SAVE_LOG_POLICY persisted 25 MB / 60d / 10 archives GZip policy");

                        IpcResponse rotNow = LocalIpcClient.TrySend(new IpcRequest
                        {
                            Command = "ROTATE_LOGS_NOW",
                            Key = "connections.log",
                            AdminTicket = adminTicket
                        }, 3000, testPipe);
                        Assert(rotNow != null && rotNow.Ok && rotNow.SoftwareLogsReport != null && rotNow.SoftwareLogsReport.TotalArchivesCount >= 1,
                            "ROTATE_LOGS_NOW rotated active log streams into .1.gz compressed archives");
                        Assert(File.Exists(Path.Combine(tempRoot, "logs", "connections.log.1.gz")),
                            "connections.log.1.gz compressed GZip archive created on disk");

                        // Verify SEARCH_HISTORY transparently reads historical records inside rotated .1.gz archives!
                        IpcResponse gzSearch = LocalIpcClient.TrySend(new IpcRequest
                        {
                            Command = "SEARCH_HISTORY",
                            Key = "alpha-tester",
                            Value = "ALL",
                            ServiceFilter = "HTTPS (443)",
                            DstFilter = "198.51.100.0/24",
                            DomainFilter = "blue-test.example",
                            StartIso = yDayStr + " 11:30:00",
                            EndIso = yDayStr + " 12:30:00",
                            Minutes = 100
                        }, 2000, testPipe);
                        Assert(gzSearch != null && gzSearch.Ok && gzSearch.SearchResults != null && gzSearch.SearchResults.Count == 1,
                            "Blue Team SEARCH_HISTORY transparently decompressed and matched record inside rotated .1.gz archive");
                        Console.WriteLine(string.Format("[PASS] Software Log Policy, Loopback Filter, GZip .1.gz Rollover & Compressed Archive Search verified ({0})",
                            rotNow.SoftwareLogsReport.TotalFootprintSummary));

                        // 14. Verify CNSA 2.0 Post-Quantum Cryptography (PQC) Vault, Dual-PQC Checkpoints, Tamper Rejection & .bak Self-Healing
                        IpcResponse pqcVerifyResp = LocalIpcClient.TrySend(new IpcRequest
                        {
                            Command = "VERIFY_PQC_VAULT"
                        }, 8000, testPipe);
                        Assert(pqcVerifyResp != null && pqcVerifyResp.Ok && pqcVerifyResp.Snapshot != null && pqcVerifyResp.Snapshot.PqcStatus != null,
                            "Read-only VERIFY_PQC_VAULT succeeded over Named Pipe IPC without AdminTicket");
                        PqcVaultStatusInfo pqcInfo = pqcVerifyResp.Snapshot.PqcStatus;
                        Assert(pqcInfo.VaultVerified && pqcInfo.CheckpointsCount >= 2 && pqcInfo.SealedArtifactsCount >= 2,
                            "PQC Vault verified with hash-chained checkpoints and sealed policy + log-policy envelopes");
                        if (File.Exists(@"C:\Program Files\Git\usr\bin\openssl.exe"))
                        {
                            AssertEq("CNSA-2.0-FULL-DUAL", pqcInfo.PqcTier, "OpenSSL 3.5+ detected CNSA-2.0-FULL-DUAL (ML-KEM-1024 + ML-DSA-87 + SLH-DSA-SHA2-256f)");
                        }

                        // Test single-file corruption -> automatic .bak self-healing recovery
                        string sealedPolicyPath = Path.Combine(tempRoot, "data", "policy.json.pqc.json");
                        Assert(File.Exists(sealedPolicyPath) && File.Exists(sealedPolicyPath + ".bak"),
                            "Sealed policy.json.pqc.json and .bak shadow copy created");
                        File.WriteAllText(sealedPolicyPath, "{\"SchemaVersion\":1,\"ArtifactName\":\"policy.json\",\"CiphertextBase64\":\"AAAA\"}");
                        string recoveredPolJson;
                        Assert(eng.PqcVault.TryUnsealArtifact("policy.json", out recoveredPolJson) && !string.IsNullOrEmpty(recoveredPolJson),
                            "Corrupted primary policy.json.pqc.json self-healed from verified .bak shadow envelope");
                        Assert(eng.PqcVault.GetStatus().SelfHealRecoveriesCount >= 1, "SelfHealRecoveriesCount incremented after .bak recovery");

                        // Test dual-file cryptographic tamper rejection (corrupting BOTH primary and .bak ciphertext must fail verification!)
                        string validEnvRaw = File.ReadAllText(sealedPolicyPath);
                        string tamperedRaw = validEnvRaw.Replace("\"SchemaVersion\":1", "\"SchemaVersion\":1").Replace(
                            "\"PlaintextSha512Hex\":\"",
                            "\"PlaintextSha512Hex\":\"ffff");
                        File.WriteAllText(sealedPolicyPath, tamperedRaw);
                        File.WriteAllText(sealedPolicyPath + ".bak", tamperedRaw);
                        string shouldFailPlain;
                        Assert(!eng.PqcVault.TryUnsealArtifact("policy.json", out shouldFailPlain),
                            "Tampered PQC envelope rejected when HMAC/ML-DSA-87/SLH-DSA-256f verification fails");
                        // Restore clean envelope and verify ConnectionTrackerEngine startup self-heals deleted policy.json!
                        File.WriteAllText(sealedPolicyPath, validEnvRaw);
                        File.WriteAllText(sealedPolicyPath + ".bak", validEnvRaw);

                        Console.WriteLine(string.Format("[PASS] CNSA 2.0 Post-Quantum Vault ({0} · {1} checkpoints · .bak self-heal + tamper rejection) verified",
                            pqcInfo.PqcTier, pqcInfo.CheckpointsCount));
                    }

                    // Verify ConnectionTrackerEngine startup self-heals a deleted/corrupted policy.json from PQC Vault!
                    string rawPolFile = Path.Combine(tempRoot, "data", "policy.json");
                    File.WriteAllText(rawPolFile, "CORRUPTED_NON_JSON_DISK_SECTOR{{{");
                    using (ConnectionTrackerEngine healEng = new ConnectionTrackerEngine(tempRoot))
                    {
                        TelemetrySnapshot healedSnap = healEng.GetSnapshot();
                        Assert(healedSnap != null && healedSnap.Policy != null &&
                               healedSnap.Policy.Blocklist.Count >= 1 &&
                               healedSnap.Policy.Allowlist.Count >= 1 &&
                               healedSnap.Policy.IsExplicitlyBlocked("", "", "203.0.113.77", "", DateTime.UtcNow),
                            "ConnectionTrackerEngine startup self-healed corrupted policy.json from verified CNSA 2.0 PQC Vault envelope");
                        Console.WriteLine("[PASS] Startup policy.json self-healing recovery from CNSA 2.0 PQC Vault verified");
                    }
                }
                finally
                {
                    try { Directory.Delete(tempRoot, true); } catch { }
                }

                Console.WriteLine("ALL WINSECUREPC SELF-TESTS PASSED");
                return 0;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("[FAIL] " + ex);
                return 1;
            }
        }

        private static void Assert(bool cond, string msg)
        {
            if (!cond) throw new InvalidOperationException("Assertion failed: " + msg);
        }

        private static void AssertEq(string expected, string actual, string msg)
        {
            if (!string.Equals(expected, actual, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException(string.Format("{0}: expected '{1}', got '{2}'", msg, expected, actual));
            }
        }
    }
}
