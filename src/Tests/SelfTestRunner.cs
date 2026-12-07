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

                AssertEq("1.2.5", AppConstants.Version, "Semantic version patch bump v1.2.5");
                NetworkProfileInspector npi = new NetworkProfileInspector();
                npi.SampleNow();
                LiveNetworkSummary liveNet = npi.GetLatestSummary();
                Assert(liveNet != null && !string.IsNullOrEmpty(liveNet.ActiveInterfaceName), "Active interface name detected");
                Console.WriteLine(string.Format("[PASS] Version v{0} | Active NIC: {1} ({2})",
                    AppConstants.Version,
                    liveNet.ActiveInterfaceName,
                    string.IsNullOrEmpty(liveNet.ActiveInterfaceIp) ? "no-ip" : liveNet.ActiveInterfaceIp));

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
                AssertEq("US", db.Lookup("::ffff:8.8.8.8").CountryCode, "IPv4-mapped IPv6 -> US");
                AssertEq("US", db.Lookup("2001:4860:4860::8888").CountryCode, "Google IPv6 DNS -> US");
                Console.WriteLine("[PASS] Offline IPv4 + IPv6 + RFC1918 + v4-mapped-v6 lookups verified");

                // Verify NetworkRuleMatcher: single IP, CIDR (IPv4 & IPv6), IP range, Domain, and safety guards
                string kind, norm, err;
                Assert(NetworkRuleMatcher.ClassifyQuickBlockInput("203.0.113.42", out kind, out norm, out err) && kind == "Ip" && norm == "203.0.113.42", "Single IPv4 parse");
                Assert(NetworkRuleMatcher.ClassifyQuickBlockInput("203.0.113.99/24", out kind, out norm, out err) && kind == "Cidr" && norm == "203.0.113.0/24", "IPv4 CIDR canonicalization");
                Assert(NetworkRuleMatcher.ClassifyQuickBlockInput("2001:db8:abcd::/48", out kind, out norm, out err) && kind == "Cidr", "IPv6 CIDR parse");
                Assert(NetworkRuleMatcher.ClassifyQuickBlockInput("198.51.100.10-198.51.100.50", out kind, out norm, out err) && kind == "IpRange" && norm == "198.51.100.10-198.51.100.50", "IPv4 range parse");
                Assert(NetworkRuleMatcher.ClassifyQuickBlockInput("*.gpm-ssp.example.org", out kind, out norm, out err) && kind == "Domain" && norm == "gpm-ssp.example.org", "Wildcard domain parse");
                Assert(!NetworkRuleMatcher.ClassifyQuickBlockInput("127.0.0.1", out kind, out norm, out err), "Loopback IP rejected");
                Assert(!NetworkRuleMatcher.ClassifyQuickBlockInput("127.0.0.0/8", out kind, out norm, out err), "Loopback CIDR rejected");
                Assert(!NetworkRuleMatcher.ClassifyQuickBlockInput("0.0.0.0/0", out kind, out norm, out err), "0.0.0.0/0 rejected");
                Assert(!NetworkRuleMatcher.ClassifyQuickBlockInput("localhost", out kind, out norm, out err), "localhost rejected");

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
                        Console.WriteLine("[PASS] Quick Block CIDR & Pause Block 15m verified");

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
