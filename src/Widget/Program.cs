using System;
using System.Collections.Generic;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Windows;
using System.Windows.Threading;
using WinSecurePC.Core;

namespace WinSecurePC.Widget
{
    internal static class Program
    {
        [DllImport("kernel32.dll")]
        private static extern uint GetCurrentThreadId();

        [DllImport("user32.dll")]
        private static extern IntPtr GetThreadDesktop(uint dwThreadId);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern bool GetUserObjectInformation(IntPtr hObj, int nIndex, StringBuilder pvInfo, int nLength, out int lpnLengthNeeded);

        private static string GetCurrentDesktopTag()
        {
            try
            {
                IntPtr hDesk = GetThreadDesktop(GetCurrentThreadId());
                if (hDesk != IntPtr.Zero)
                {
                    StringBuilder sb = new StringBuilder(128);
                    int needed;
                    if (GetUserObjectInformation(hDesk, 2, sb, sb.Capacity * 2, out needed) && sb.Length > 0)
                    {
                        StringBuilder clean = new StringBuilder(sb.Length);
                        for (int i = 0; i < sb.Length; i++)
                        {
                            char ch = sb[i];
                            if (char.IsLetterOrDigit(ch) || ch == '-' || ch == '_') clean.Append(ch);
                        }
                        if (clean.Length > 0) return clean.ToString();
                    }
                }
            }
            catch { }
            return "Default";
        }

        [STAThread]
        private static int Main(string[] args)
        {
            bool trayOnlyLaunch = false;
            string verifyScreenshotsDir = null;

            if (args != null)
            {
                for (int i = 0; i < args.Length; i++)
                {
                    if (string.Equals(args[i], "--verify-admin-nonce", StringComparison.OrdinalIgnoreCase) && i + 2 < args.Length)
                    {
                        if (!AdminPrivilegeGuard.IsCurrentProcessElevated()) return 1;
                        string stampPath = args[i + 1];
                        string nonce = args[i + 2];

                        // If WinSecurePCService is running an older build on disk, seamlessly restart it onto the latest binary
                        try
                        {
                            IpcResponse pre = LocalIpcClient.TrySend(new IpcRequest { Command = "GET_SNAPSHOT" }, 600);
                            if (pre != null && pre.Snapshot != null && !string.Equals(pre.Snapshot.ServerVersion, AppConstants.Version, StringComparison.Ordinal))
                            {
                                using (System.ServiceProcess.ServiceController sc = new System.ServiceProcess.ServiceController(AppConstants.ServiceName))
                                {
                                    if (sc.Status == System.ServiceProcess.ServiceControllerStatus.Running)
                                    {
                                        sc.Stop();
                                        sc.WaitForStatus(System.ServiceProcess.ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(8));
                                        sc.Start();
                                        sc.WaitForStatus(System.ServiceProcess.ServiceControllerStatus.Running, TimeSpan.FromSeconds(8));
                                        Thread.Sleep(500);
                                    }
                                }
                            }
                        }
                        catch { }

                        string svcTicket = "";
                        IpcResponse authResp = LocalIpcClient.TrySend(new IpcRequest { Command = "AUTH_ADMIN", BoolFlag = true }, 2000);
                        if (authResp != null && authResp.Ok && !string.IsNullOrEmpty(authResp.AdminTicket))
                        {
                            svcTicket = authResp.AdminTicket;
                        }
                        File.WriteAllText(stampPath, nonce + "\n" + svcTicket, Encoding.UTF8);
                        return 0;
                    }
                    else if (string.Equals(args[i], "--apply-fw-rule", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
                    {
                        return RunElevatedFirewallCommand(args, i + 1);
                    }
                    else if (string.Equals(args[i], "--startup", StringComparison.OrdinalIgnoreCase) ||
                             string.Equals(args[i], "--tray", StringComparison.OrdinalIgnoreCase))
                    {
                        trayOnlyLaunch = true;
                    }
                    else if (string.Equals(args[i], "--verify-ui", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
                    {
                        verifyScreenshotsDir = args[i + 1];
                        i++;
                    }
                }
            }

            if (!string.IsNullOrEmpty(verifyScreenshotsDir))
            {
                trayOnlyLaunch = false;
            }

            string exeDir = Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location);
            string baseDir = ResolveProjectBaseDir(exeDir);

            // Visual verification mode runs isolated without touching the live tray mutex
            if (!string.IsNullOrEmpty(verifyScreenshotsDir))
            {
                Application verifyApp = new Application();
                verifyApp.ShutdownMode = ShutdownMode.OnExplicitShutdown;
                MainWidgetWindow verifyWin = new MainWidgetWindow(baseDir, false, true);
                verifyWin.Loaded += delegate
                {
                    RunAutomatedVisualCapture(verifyWin, verifyScreenshotsDir);
                };
                verifyApp.Run(verifyWin);
                return 0;
            }

            string deskTag = GetCurrentDesktopTag();
            string mutexName = "Local\\WinSecurePC.DesktopWidget." + AppConstants.Version + "." + deskTag;
            string showEventName = "Local\\WinSecurePC.ShowWidget." + AppConstants.Version + "." + deskTag;

            bool createdNew = true;
            Mutex singleInstance = null;
            try
            {
                System.Security.AccessControl.MutexSecurity mSec = new System.Security.AccessControl.MutexSecurity();
                mSec.AddAccessRule(new System.Security.AccessControl.MutexAccessRule(
                    new System.Security.Principal.SecurityIdentifier(System.Security.Principal.WellKnownSidType.AuthenticatedUserSid, null),
                    System.Security.AccessControl.MutexRights.FullControl,
                    System.Security.AccessControl.AccessControlType.Allow));
                singleInstance = new Mutex(true, mutexName, out createdNew, mSec);
            }
            catch (UnauthorizedAccessException)
            {
                createdNew = false;
            }
            catch
            {
                createdNew = true;
            }

            try
            {
                if (!createdNew)
                {
                    if (!trayOnlyLaunch)
                    {
                        try
                        {
                            EventWaitHandle evt = EventWaitHandle.OpenExisting(showEventName);
                            evt.Set();
                            evt.Dispose();
                            return 0;
                        }
                        catch
                        {
                            // Existing instance was elevated without shared EventWaitHandle ACL; allow read-only viewer window to open!
                        }
                    }
                    else
                    {
                        return 0;
                    }
                }

                EventWaitHandle showSignal = null;
                try
                {
                    System.Security.AccessControl.EventWaitHandleSecurity eSec = new System.Security.AccessControl.EventWaitHandleSecurity();
                    eSec.AddAccessRule(new System.Security.AccessControl.EventWaitHandleAccessRule(
                        new System.Security.Principal.SecurityIdentifier(System.Security.Principal.WellKnownSidType.AuthenticatedUserSid, null),
                        System.Security.AccessControl.EventWaitHandleRights.FullControl,
                        System.Security.AccessControl.AccessControlType.Allow));
                    bool dummyCreated;
                    showSignal = new EventWaitHandle(false, EventResetMode.AutoReset, showEventName, out dummyCreated, eSec);
                }
                catch { }

                Application app = new Application();
                app.ShutdownMode = ShutdownMode.OnExplicitShutdown;
                MainWidgetWindow win = new MainWidgetWindow(baseDir, trayOnlyLaunch);

                if (showSignal != null)
                {
                    Thread wakeListener = new Thread(delegate()
                    {
                        while (true)
                        {
                            try
                            {
                                if (showSignal.WaitOne())
                                {
                                    win.Dispatcher.BeginInvoke(new Action(delegate
                                    {
                                        win.RestoreToTaskbarAndActivate();
                                    }));
                                }
                            }
                            catch { break; }
                        }
                    });
                    wakeListener.IsBackground = true;
                    wakeListener.Name = "WinSecurePC.WakeListener";
                    wakeListener.Start();
                }

                if (trayOnlyLaunch)
                {
                    win.EnsureMessageHwndForTray();
                    app.Run();
                    return 0;
                }

                app.Run(win);
                return 0;
            }
            finally
            {
                if (singleInstance != null)
                {
                    try { singleInstance.Dispose(); } catch { }
                }
            }
        }

        private static int RunElevatedFirewallCommand(string[] args, int startIdx)
        {
            string mode = args[startIdx].ToLowerInvariant();
            bool elev;
            string msg;

            if (mode == "clear")
            {
                return WfpFirewallManager.TryClearWinSecurePcFirewallRules(out elev) ? 0 : 1;
            }
            if (mode == "remove" && startIdx + 1 < args.Length)
            {
                return WfpFirewallManager.TryRemoveWindowsFirewallRuleForIp(args[startIdx + 1], out elev) ? 0 : 1;
            }
            if ((mode == "block" || mode == "allow") && startIdx + 1 < args.Length)
            {
                string ip = args[startIdx + 1];
                string dom = startIdx + 2 < args.Length ? args[startIdx + 2] : "";
                string proc = startIdx + 3 < args.Length ? args[startIdx + 3] : "";
                return WfpFirewallManager.TrySyncWindowsFirewallRule(ip, mode == "block", dom, proc, out elev, out msg) ? 0 : 1;
            }
            return 1;
        }

        private static void RunAutomatedVisualCapture(MainWidgetWindow win, string outDir)
        {
            DispatcherTimer stepTimer = new DispatcherTimer(DispatcherPriority.ApplicationIdle, win.Dispatcher);
            int step = 0;

            TelemetrySnapshot showcase = BuildNeutralVerificationSnapshot(win);
            List<ConnectionRecord> sampleLogs = BuildNeutralSearchRows(showcase);
            DateTime sLocal = DateTime.Today.AddHours(17);
            DateTime eLocal = DateTime.Today.AddHours(18);
            CertificateDetailsWindow certWin = null;
            QuickBlockDialog qbWin = null;
            AdminPasswordDialog authWin = null;
            VirusTotalWindow vtWin = null;
            LiveMapPopoutWindow popoutWin = null;
            double preCloseW = 0;
            double preCloseH = 0;

            stepTimer.Interval = TimeSpan.FromMilliseconds(240);
            stepTimer.Tick += delegate
            {
                step++;
                if (step == 1)
                {
                    win.InjectVerificationSampleSnapshot(showcase);
                    win.SetLoggingShowcaseRows(sampleLogs, sLocal, eLocal, true);
                    preCloseW = win.Width;
                    preCloseH = win.Height;
                    win.MinimizeToAlwaysOnTopBanner();
                }
                else if (step == 2)
                {
                    if (!win.IsVisible || !win.Topmost || win.ShowInTaskbar)
                    {
                        throw new InvalidOperationException("Minimize-to-Banner mode must be visible, Always-on-Top (Topmost = true), and NOT in taskbar (ShowInTaskbar = false)!");
                    }
                    if (win.IsOutboundBlockFlashing || win.IsInboundBlockFlashing)
                    {
                        throw new InvalidOperationException("Calm minimized banner must not flash before new traffic is blocked!");
                    }
                    win.SaveRenderedPng(Path.Combine(outDir, "01-compact-securepc-banner.png"));

                    // Verify Outbound Blocked Traffic flashes Crimson Red when minimized
                    showcase.TotalBlockedOutbound = 10;
                    win.SimulateLiveSnapshotUpdateForVerification(showcase);
                    if (!win.IsOutboundBlockFlashing || win.IsInboundBlockFlashing)
                    {
                        throw new InvalidOperationException("Outbound blocked traffic while minimized must trigger Outbound Crimson flashing!");
                    }
                    string flashScratchDir = Environment.GetEnvironmentVariable("WINSECUREPC_FLASH_VERIFY_DIR");
                    if (!string.IsNullOrEmpty(flashScratchDir))
                    {
                        win.SaveRenderedPng(Path.Combine(flashScratchDir, "verify-flash-outbound-crimson.png"));
                    }

                    // Verify Inbound Blocked Traffic also triggers Inbound Amber flashing (dual alternating strobe when both active)
                    showcase.TotalBlockedInbound = 43;
                    win.SimulateLiveSnapshotUpdateForVerification(showcase);
                    if (!win.IsOutboundBlockFlashing || !win.IsInboundBlockFlashing)
                    {
                        throw new InvalidOperationException("Inbound blocked traffic while minimized must trigger Inbound Amber flashing!");
                    }
                    win.StepBannerFlashForVerification(); // phase 1 (gap)
                    win.StepBannerFlashForVerification(); // phase 2 (Amber lit)
                    if (!string.IsNullOrEmpty(flashScratchDir))
                    {
                        win.SaveRenderedPng(Path.Combine(flashScratchDir, "verify-flash-inbound-amber.png"));
                    }

                    // Restore baseline showcase counts
                    showcase.TotalBlockedOutbound = 9;
                    showcase.TotalBlockedInbound = 42;

                    // Also verify 'X' sends program to System Tray only (hidden from desktop & taskbar) and clears flash
                    win.HideToSystemTray();
                    if (win.IsVisible || win.ShowInTaskbar || win.IsOutboundBlockFlashing || win.IsInboundBlockFlashing)
                    {
                        throw new InvalidOperationException("Close ('X') must send program to System Tray only (hidden & ShowInTaskbar = false)!");
                    }

                    // Verify expanding back restores previous main window dimensions and ShowInTaskbar = true
                    win.InjectVerificationSampleSnapshot(showcase);
                    win.MinimizeToAlwaysOnTopBanner();
                    win.ExpandToMainWindow();
                    if (!win.IsVisible || win.Topmost || !win.ShowInTaskbar)
                    {
                        throw new InvalidOperationException("Expanded Main App Display must be visible with Topmost = false and ShowInTaskbar = true!");
                    }
                    if (Math.Abs(win.Width - preCloseW) > 2.0 || Math.Abs(win.Height - preCloseH) > 2.0)
                    {
                        throw new InvalidOperationException(string.Format(
                            "Restore failed to preserve previous window size: expected {0}x{1}, got {2}x{3}",
                            preCloseW, preCloseH, win.Width, win.Height));
                    }
                    win.SelectTab(0);
                }
                else if (step == 3)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "02-expanded-live-connections.png"));
                    win.SelectTab(1);
                }
                else if (step == 4)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "03-expanded-blocked.png"));
                    win.SelectTab(2);
                    win.SetLogPinShowcaseState(true, true);
                }
                else if (step == 5)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "04-logging-pinned-open.png"));
                    win.SetLogPinShowcaseState(false, false);
                }
                else if (step == 6)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "05-logging-unpinned-hidden.png"));
                    win.SetLogPinShowcaseState(true, true);
                    win.SelectTab(3);
                }
                else if (step == 7)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "06-expanded-fvey-region-policy.png"));
                    win.SelectTab(4);
                }
                else if (step == 8)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "07-expanded-allowlist-system.png"));
                    win.SelectTab(5);
                    win.InjectForensicShowcaseReport(BuildSampleForensicReport());
                }
                else if (step == 9)
                {
                    // Capture all 3 Traffic Analysis viewpoints (Tiered Flow, Waterfall, Host Core Orbit) and verify Reset to Default!
                    win.SaveRenderedPng(Path.Combine(outDir, "11-expanded-forensics.png"));

                    win.SwitchForensicsViewpointShowcase(ForensicsWorkspaceControl.ViewWaterfall);
                    if (win.ForensicsActiveViewpoint != ForensicsWorkspaceControl.ViewWaterfall)
                    {
                        throw new InvalidOperationException("Traffic Analysis failed to switch to Waterfall viewpoint!");
                    }
                    win.SaveRenderedPng(Path.Combine(outDir, "24-forensics-waterfall.png"));

                    win.SwitchForensicsViewpointShowcase(ForensicsWorkspaceControl.ViewHostCoreOrbit);
                    if (win.ForensicsActiveViewpoint != ForensicsWorkspaceControl.ViewHostCoreOrbit)
                    {
                        throw new InvalidOperationException("Traffic Analysis failed to switch to Host Core Orbit viewpoint!");
                    }
                    win.SaveRenderedPng(Path.Combine(outDir, "25-forensics-host-core-orbit.png"));

                    // Collapse legs + resize card in Orbit, then verify Reset to Default restores Tiered Flow & expands all cards!
                    win.CollapseForensicGraphLegShowcase("reg_0");
                    win.ResizeForensicGraphCardShowcase("adframe_0", 470, 88);
                    win.ResetForensicsMapShowcase();
                    if (win.ForensicsActiveViewpoint != ForensicsWorkspaceControl.ViewTieredFlow)
                    {
                        throw new InvalidOperationException("Traffic Analysis Reset to Default failed to restore TieredFlow viewpoint!");
                    }

                    // Collapse unrelated legs (reg_0, web_1 -> net_1, child_0) into chrome.exe (+4 folded),
                    // resize adframe_0 card, and save the focused news-portal.example.com -> Ad Frame -> rtb-pixel.example.ru leg as a photo!
                    win.CollapseForensicGraphLegShowcase("reg_0");
                    win.CollapseForensicGraphLegShowcase("web_1");
                    win.CollapseForensicGraphLegShowcase("child_0");
                    win.ResizeForensicGraphCardShowcase("adframe_0", 470, 88);
                    win.SaveForensicFlowGraphPhotoShowcase(Path.Combine(outDir, "15-flowgraph-collapsed-leg-photo.png"));
                    win.SaveRenderedPng(Path.Combine(outDir, "16-forensics-collapsed-leg-view.png"));
                    // Reset back cleanly before testing popup
                    win.ResetForensicsMapShowcase();
                    win.OpenForensicNodePopupShowcase("adframe_0");
                }
                else if (step == 10)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "14-forensic-node-expanded-popup.png"));
                    win.CloseForensicNodePopupShowcase();
                    win.SelectTab(6);
                }
                else if (step == 11)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "12-expanded-about-crow.png"));
                    win.SelectTab(0);
                    certWin = win.OpenCertificateInspector(showcase.ActiveConnections[1], BuildSampleCertReport());
                }
                else if (step == 12)
                {
                    if (certWin != null)
                    {
                        certWin.SaveRenderedPng(Path.Combine(outDir, "08-openssl-certificate-inspector.png"));
                        certWin.Close();
                        certWin = null;
                    }
                    qbWin = new QuickBlockDialog(win, "203.0.113.0/24");
                    qbWin.Show();
                }
                else if (step == 13)
                {
                    if (qbWin != null)
                    {
                        qbWin.SaveRenderedPng(Path.Combine(outDir, "09-quick-block-dialog.png"));
                        qbWin.Close();
                        qbWin = null;
                    }
                    authWin = new AdminPasswordDialog(win, "Quick Block Cidr: 203.0.113.0/24", null);
                    authWin.SetNeutralShowcaseUsername("secops-admin");
                    authWin.Show();
                }
                else if (step == 14)
                {
                    if (authWin != null)
                    {
                        authWin.SaveRenderedPng(Path.Combine(outDir, "10-admin-password-dialog.png"));
                        authWin.Close();
                        authWin = null;
                    }
                    vtWin = win.OpenVirusTotalShowcase(BuildSampleVirusTotalReport());
                }
                else if (step == 15)
                {
                    if (vtWin != null)
                    {
                        vtWin.SaveRenderedPng(Path.Combine(outDir, "13-virustotal-results-window.png"));
                        vtWin.Close();
                        vtWin = null;
                    }
                    win.SelectTab(7);
                }
                else if (step == 16)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "17-expanded-local-lan.png"));
                    win.SelectTab(8);
                }
                else if (step == 17)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "18-expanded-ignored-noise.png"));
                    win.DrillDownFromKpiCard(1, "OUT");
                    win.DrillDownFromKpiCard(1, "IN");
                    win.DrillDownFromKpiCard(0, "ALL");
                    win.InjectAccessTopologyShowcaseReport(BuildSampleAccessTopologyReport());
                    win.SelectTab(9);
                }
                else if (step == 18)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "19-access-tiered-flow.png"));
                    win.SwitchAccessViewpointShowcase(AccessFlowWorkspaceControl.ViewWaterfall);
                }
                else if (step == 19)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "20-access-waterfall.png"));
                    win.SwitchAccessViewpointShowcase(AccessFlowWorkspaceControl.ViewHostCoreOrbit);
                }
                else if (step == 20)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "21-access-host-core-orbit.png"));
                    win.ResetAccessMapShowcase();
                    if (win.AccessActiveViewpoint != AccessFlowWorkspaceControl.ViewTieredFlow)
                    {
                        throw new InvalidOperationException("Access Logging Reset to Default failed to restore TieredFlow viewpoint!");
                    }
                    popoutWin = win.OpenAccessPopoutShowcase();
                }
                else if (step == 21)
                {
                    if (popoutWin == null || popoutWin.Owner != null || !popoutWin.ShowInTaskbar || !popoutWin.IsVisible || !popoutWin.IsFullscreen)
                    {
                        throw new InvalidOperationException("LiveMapPopoutWindow must open in Full Screen with Owner == null, ShowInTaskbar == true, and IsVisible == true!");
                    }
                    if (!win.VerifyAccessPopoutInteractiveUnlock())
                    {
                        throw new InvalidOperationException("Access Logging Full Screen map objects must be interactive and draggable (unlocked)!");
                    }
                    popoutWin.SaveRenderedPng(Path.Combine(outDir, "22-live-map-popout-window.png"));

                    // Verify minimizing MainWidgetWindow to Always-on-Top banner leaves modeless pop-out window visible!
                    win.MinimizeToAlwaysOnTopBanner();
                    if (!popoutWin.IsVisible)
                    {
                        throw new InvalidOperationException("Minimizing MainWidgetWindow to banner must NOT hide open LiveMapPopoutWindow!");
                    }
                    popoutWin.Close();
                    popoutWin = null;
                    win.ExpandToMainWindow();

                    // Also verify Traffic Analysis Full Screen pop-out opens in Full Screen with unlocked interactive cards!
                    LiveMapPopoutWindow fPop = win.OpenForensicsPopoutShowcase();
                    if (fPop == null || !fPop.IsFullscreen || !win.VerifyForensicsPopoutInteractiveUnlock())
                    {
                        throw new InvalidOperationException("Traffic Analysis Full Screen map objects must be interactive and draggable (unlocked)!");
                    }
                    fPop.Close();

                    win.InjectSettingsShowcaseReport(BuildSampleSoftwareLogsReport());
                    win.SelectTab(10);
                }
                else if (step == 22)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "23-expanded-settings-logs.png"));
                    stepTimer.Stop();
                    win.ForceShutdownCleanly();
                }
            };
            stepTimer.Start();
        }

        private static AccessTopologyReport BuildSampleAccessTopologyReport()
        {
            DateTime nowLocal = DateTime.Today.AddHours(14).AddMinutes(25);
            List<AccessLedgerEventRow> hist = new List<AccessLedgerEventRow>();
            string[] sampleHours = new string[] { "09:12:04", "10:40:18", "11:15:52", "13:05:33", "14:18:10" };

            for (int d = 6; d >= 0; d--)
            {
                string day = DateTime.Today.AddDays(-d).ToString("yyyy-MM-dd");
                DateTime dayUtc = DateTime.Parse(day + " 11:15:00").ToUniversalTime();

                hist.Add(new AccessLedgerEventRow
                {
                    RecordKey = "DEMO:CON:" + d,
                    TimestampUtcIso = dayUtc.ToString("o"),
                    TimestampLocal = day + " " + sampleHours[d % sampleHours.Length],
                    VectorKind = "Console",
                    EventCodeDisplay = "4624 (Type 2)",
                    SourceIp = "Physical / KVM Console",
                    Hostname = "SECOPS-WORKSTATION",
                    AccountDisplay = "CORP\\secops-admin",
                    PrivilegeDisplay = "Interactive Workstation Token",
                    StatusBadge = "AUTHENTICATED",
                    Detail = "Local console interactive logon",
                    CallerPid = 864,
                    CallerProcessName = "winlogon.exe",
                    CallerProcessPath = @"C:\Windows\System32\winlogon.exe",
                    AssociatedService = "Windows Logon User Interface Host"
                });

                if (d % 2 == 0)
                {
                    hist.Add(new AccessLedgerEventRow
                    {
                        RecordKey = "DEMO:SSH:" + d,
                        TimestampUtcIso = dayUtc.AddMinutes(25).ToString("o"),
                        TimestampLocal = day + " 12:20:15",
                        VectorKind = "SSH",
                        EventCodeDisplay = "OpenSSH (publickey)",
                        SourceIp = "198.51.100.24",
                        Hostname = "bastion-01.corp.example",
                        AccountDisplay = "CORP\\netops-oncall",
                        PrivilegeDisplay = "SSH Shell (ed25519)",
                        StatusBadge = "SSH AUTH",
                        Detail = "OpenSSH publickey session from jump bastion",
                        CallerPid = 3412,
                        CallerProcessName = "sshd.exe",
                        CallerProcessPath = @"C:\Windows\System32\OpenSSH\sshd.exe",
                        AssociatedService = "sshd (OpenSSH SSH Server)"
                    });
                }

                if (d <= 3)
                {
                    hist.Add(new AccessLedgerEventRow
                    {
                        RecordKey = "DEMO:RDP:" + d,
                        TimestampUtcIso = dayUtc.AddMinutes(42).ToString("o"),
                        TimestampLocal = day + " 13:45:09",
                        VectorKind = "RDP",
                        EventCodeDisplay = "4624 (Type 10)",
                        SourceIp = "192.0.2.15",
                        Hostname = "admin-ws.corp.example",
                        AccountDisplay = "CORP\\secops-admin",
                        PrivilegeDisplay = "RemoteInteractive Session",
                        StatusBadge = "AUTHENTICATED",
                        Detail = "RDP Shortpath TLS + UDP/3389 management session",
                        CallerPid = 1924,
                        CallerProcessName = "svchost.exe",
                        CallerProcessPath = @"C:\Windows\System32\svchost.exe",
                        AssociatedService = "TermService (Remote Desktop Services)"
                    });
                }

                if (d == 4 || d == 1 || d == 0)
                {
                    hist.Add(new AccessLedgerEventRow
                    {
                        RecordKey = "DEMO:ELEV:" + d,
                        TimestampUtcIso = dayUtc.AddMinutes(55).ToString("o"),
                        TimestampLocal = day + " 14:05:22",
                        VectorKind = "Elevation",
                        EventCodeDisplay = "4672 (Admin)",
                        SourceIp = "192.0.2.15",
                        Hostname = "SECOPS-WORKSTATION",
                        AccountDisplay = "CORP\\secops-admin",
                        PrivilegeDisplay = "UAC Admin Split-Token (4672)",
                        StatusBadge = "ADMIN TOKEN",
                        Detail = "Special Administrator privileges assigned",
                        CallerPid = 748,
                        CallerProcessName = "lsass.exe",
                        CallerProcessPath = @"C:\Windows\System32\lsass.exe",
                        AssociatedService = "SamSs / LSA Security Subsystem"
                    });
                }

                if (d == 2 || d == 0)
                {
                    hist.Add(new AccessLedgerEventRow
                    {
                        RecordKey = "DEMO:FAIL:" + d,
                        TimestampUtcIso = dayUtc.AddMinutes(65).ToString("o"),
                        TimestampLocal = day + " 14:19:47",
                        VectorKind = "Failed",
                        EventCodeDisplay = "4625 (Type 10)",
                        SourceIp = "203.0.113.77",
                        Hostname = "untrusted-probe.example",
                        AccountDisplay = "Administrator",
                        PrivilegeDisplay = "DENIED — 0xC000006A (Bad Password)",
                        StatusBadge = "FAILED AUTH",
                        Detail = "Pre-auth credential probe rejected",
                        CallerPid = 1924,
                        CallerProcessName = "svchost.exe",
                        CallerProcessPath = @"C:\Windows\System32\svchost.exe",
                        AssociatedService = "TermService (Remote Desktop Services)",
                        FailureReason = "0xC000006A (Bad Password)"
                    });
                }
            }

            hist.Add(new AccessLedgerEventRow
            {
                RecordKey = "DEMO:RUNAS:0",
                TimestampUtcIso = nowLocal.ToUniversalTime().ToString("o"),
                TimestampLocal = DateTime.Today.ToString("yyyy-MM-dd") + " 14:21:10",
                VectorKind = "Elevation",
                EventCodeDisplay = "4648 (RunAs)",
                SourceIp = "198.51.100.24",
                Hostname = "bastion-01.corp.example",
                AccountDisplay = "CORP\\netops-oncall",
                PrivilegeDisplay = "RunAs Explicit Creds (4648)",
                StatusBadge = "ELEVATED",
                Detail = "Explicit maintenance credential switch"
            });

            List<AccessLedgerEventRow> live = new List<AccessLedgerEventRow>
            {
                new AccessLedgerEventRow
                {
                    RecordKey = "DEMO:LIVE:RDP",
                    TimestampUtcIso = nowLocal.ToUniversalTime().ToString("o"),
                    TimestampLocal = DateTime.Today.ToString("yyyy-MM-dd") + " 14:25:00",
                    VectorKind = "RDP",
                    EventCodeDisplay = "WTS Session 2 (UDP/3389)",
                    SourceIp = "192.0.2.15",
                    Hostname = "admin-ws.corp.example",
                    AccountDisplay = "CORP\\secops-admin",
                    PrivilegeDisplay = "UAC Admin Split-Token (Live)",
                    StatusBadge = "● LIVE",
                    Detail = "Active RDP Shortpath administrative session",
                    IsLive = true,
                    CallerPid = 1924,
                    CallerProcessName = "svchost.exe",
                    CallerProcessPath = @"C:\Windows\System32\svchost.exe",
                    AssociatedService = "TermService (Remote Desktop Services)"
                },
                new AccessLedgerEventRow
                {
                    RecordKey = "DEMO:LIVE:SSH",
                    TimestampUtcIso = nowLocal.ToUniversalTime().ToString("o"),
                    TimestampLocal = DateTime.Today.ToString("yyyy-MM-dd") + " 14:25:00",
                    VectorKind = "SSH",
                    EventCodeDisplay = "SSH (TCP/22)",
                    SourceIp = "198.51.100.24",
                    Hostname = "bastion-01.corp.example",
                    AccountDisplay = "CORP\\netops-oncall",
                    PrivilegeDisplay = "Active Socket Session",
                    StatusBadge = "● LIVE",
                    Detail = "Active OpenSSH encrypted bastion shell",
                    IsLive = true,
                    CallerPid = 3412,
                    CallerProcessName = "sshd.exe",
                    CallerProcessPath = @"C:\Windows\System32\OpenSSH\sshd.exe",
                    AssociatedService = "sshd (OpenSSH SSH Server)"
                }
            };

            return AccessTopologyEngine.BuildReportFromEvents(
                hist,
                live,
                DateTime.Today.AddDays(-6),
                nowLocal,
                "7d",
                "SECOPS-HOST01",
                true);
        }

        private static SoftwareLogsOverviewReport BuildSampleSoftwareLogsReport()
        {
            string today = DateTime.Today.ToString("yyyy-MM-dd");
            SoftwareLogsOverviewReport rep = new SoftwareLogsOverviewReport
            {
                Policy = new SoftwareLogPolicyConfig
                {
                    MaxSizeMb = 50,
                    RetentionDays = 90,
                    MaxRotations = 14,
                    CompressArchives = true,
                    WriteJsonlMirror = false,
                    SuppressLoopbackNoise = true
                },
                TotalActiveBytes = 4820416,
                TotalArchiveBytes = 1924096,
                TotalArchivesCount = 9,
                TotalFootprintSummary = "Active: 4.60 MB (7 streams) · Archives: 1.83 MB (9 .gz)",
                SelectedFileName = "blocked-alerts.log",
                SelectedTitle = "Blocked Firewall Alerts"
            };

            rep.Streams.Add(new SoftwareLogStreamInfo
            {
                FileName = "winsecurepc-app.log",
                Title = "Service & Policy Audit",
                Description = "Kernel WFP transactions, Admin authentication & policy changes",
                ActiveBytes = 148992,
                ActiveSizeText = "145.5 KB",
                ArchiveCount = 1,
                ArchiveBytes = 38912,
                ArchiveSummaryText = "1 .gz (38.0 KB)",
                UpdatedLocalText = today + " 14:25:01"
            });
            rep.Streams.Add(new SoftwareLogStreamInfo
            {
                FileName = "blocked-alerts.log",
                Title = "Blocked Firewall Alerts",
                Description = "Kernel WFP geo-block, TLD & Quick Block enforcement drops",
                ActiveBytes = 612352,
                ActiveSizeText = "598.0 KB",
                ArchiveCount = 2,
                ArchiveBytes = 245760,
                ArchiveSummaryText = "2 .gz (240.0 KB)",
                UpdatedLocalText = today + " 14:24:54"
            });
            rep.Streams.Add(new SoftwareLogStreamInfo
            {
                FileName = "non-us-traffic.log",
                Title = "Non-US & International Flows",
                Description = "Allowed & monitored non-US / FVEY international socket telemetry",
                ActiveBytes = 428032,
                ActiveSizeText = "418.0 KB",
                ArchiveCount = 1,
                ArchiveBytes = 118784,
                ArchiveSummaryText = "1 .gz (116.0 KB)",
                UpdatedLocalText = today + " 14:23:18"
            });
            rep.Streams.Add(new SoftwareLogStreamInfo
            {
                FileName = "outbound-internet.log",
                Title = "Outbound Internet Telemetry",
                Description = "Categorized external WAN TCP/UDP sessions & TLS X.509 badges",
                ActiveBytes = 1392640,
                ActiveSizeText = "1.33 MB",
                ArchiveCount = 2,
                ArchiveBytes = 589824,
                ArchiveSummaryText = "2 .gz (576.0 KB)",
                UpdatedLocalText = today + " 14:25:03"
            });
            rep.Streams.Add(new SoftwareLogStreamInfo
            {
                FileName = "private-lan.log",
                Title = "Private LAN & Virtual Switches",
                Description = "RFC1918 physical LAN, Hyper-V / WSL2 & VPN tunnel peers (loopback muted)",
                ActiveBytes = 284672,
                ActiveSizeText = "278.0 KB",
                ArchiveCount = 1,
                ArchiveBytes = 79872,
                ArchiveSummaryText = "1 .gz (78.0 KB)",
                UpdatedLocalText = today + " 14:22:40"
            });
            rep.Streams.Add(new SoftwareLogStreamInfo
            {
                FileName = "connections.log",
                Title = "Unified Master Flow Ledger",
                Description = "Indexed JSON-lines master history scanned by Blue Team Log Scanner",
                ActiveBytes = 1712128,
                ActiveSizeText = "1.63 MB",
                ArchiveCount = 2,
                ArchiveBytes = 850944,
                ArchiveSummaryText = "2 .gz (831.0 KB)",
                UpdatedLocalText = today + " 14:25:03"
            });
            rep.Streams.Add(new SoftwareLogStreamInfo
            {
                FileName = "access-audit.log",
                Title = "Host Access & Elevation Audit",
                Description = "Correlated RDP (3389), OpenSSH (22), Console & UAC 4672/4648 events",
                ActiveBytes = 241600,
                ActiveSizeText = "235.9 KB",
                ArchiveCount = 0,
                ArchiveBytes = 0,
                ArchiveSummaryText = "0 archives",
                UpdatedLocalText = today + " 14:25:00"
            });

            rep.TailLines.Add(today + " 14:18:09.114 [WFP-DROP] dir=OUT proto=TCP proc=chrome.exe(9840) src=192.0.2.25:54118 dst=198.51.100.63:443 domain=rtb-pixel.example.ru cc=RU rule=\"Disallowed TLD (.ru)\"");
            rep.TailLines.Add(today + " 14:19:02.441 [WFP-DROP] dir=IN  proto=TCP proc=System(4) src=203.0.113.77:48912 dst=192.0.2.25:3389 domain=untrusted-probe.example cc=CN rule=\"Kernel WFP Geo-Block (CN)\"");
            rep.TailLines.Add(today + " 14:20:15.802 [WFP-DROP] dir=OUT proto=TCP proc=msedge.exe(6120) src=192.0.2.25:54209 dst=198.51.100.91:443 domain=cdn-tracker.example.cn cc=CN rule=\"Kernel WFP Geo-Block (CN)\"");
            rep.TailLines.Add(today + " 14:21:38.019 [QUICK-BLK] dir=OUT proto=TCP proc=powershell.exe(7740) src=192.0.2.25:54301 dst=203.0.113.42:443 domain=c2-staging.example.org cc=IR rule=\"Operator Quick Block (203.0.113.0/24)\"");
            rep.TailLines.Add(today + " 14:22:49.553 [WFP-DROP] dir=IN  proto=UDP proc=System(4) src=198.51.100.180:51924 dst=192.0.2.25:445 domain=— cc=RU rule=\"Kernel WFP Geo-Block (RU)\"");
            rep.TailLines.Add(today + " 14:23:57.930 [WFP-DROP] dir=OUT proto=TCP proc=curl.exe(8312) src=192.0.2.25:54410 dst=203.0.113.199:8443 domain=telemetry-ingest.example.ir cc=IR rule=\"Disallowed TLD (.ir)\"");
            rep.TailLines.Add(today + " 14:24:54.217 [LOG-GUARD] stream=blocked-alerts.log buffered_handle=OPEN share=ReadWrite loopback_noise=SUPPRESSED max_mb=50 retention_days=90 gzip=ON");
            return rep;
        }

        private static ProcessForensicReport BuildSampleForensicReport()
        {
            string today = DateTime.Now.ToString("yyyy-MM-dd");
            ProcessForensicReport rep = new ProcessForensicReport
            {
                ProcessId = 9840,
                ParentProcessId = 4120,
                ParentProcessDisplay = "4120 (explorer.exe)",
                ProcessName = "chrome.exe",
                ProcessStatus = "Running",
                CommandLine = "\"C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe\" --utility-sub-type=network.mojom.NetworkService",
                ExecutablePath = "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
                ExecutableExists = true,
                FileVersion = "131.0.6778.109 (Google LLC)",
                Sha256Hash = "4e81d0a92b7f6c31850e4d29a7b13f880c62d4e19a35b708f12c94e63a8b50d2",
                SignatureSummary = "Signed · Google LLC",
                AssociatedService = "Google Chrome — Network Service Socket Process (handles all tab HTTP/TLS connections)",
                WebsiteVisitedSummary = "https://news-portal.example.com/ — \"Global News, Markets & Tech Portal\" (" + today + " 11:54:00)",
                WebTriggerSummary = "Embedded RTB Ad-Exchange / Cookie-Sync Pixel on news-portal.example.com -> rtb-pixel.example.ru (198.51.100.63:443) [BLOCKED]",
                AdIdSummary = "crid=demo_cr701 · imp=00000000-4b1b-4000-8000-010203040506 · bsw=00000000-bb5e-4000-8000-112233445566",
                PageFrameSummary = "ad-slot-LREC3-iframe_1024 + sync.ad-network.example.com/tag/sync-frame.html + 01234567...safeframe.example.net",
                ServiceDescription = "Website Accessed: https://news-portal.example.com/\nTrigger: RTB Ad-Exchange Pixel -> rtb-pixel.example.ru [BLOCKED]\nAd ID: crid=demo_cr701 · imp=00000000-4b1b-4000-8000-010203040506\nFrame: ad-slot-LREC3-iframe_1024 + sync.ad-network.example.com/tag/sync-frame.html",
                RegistryLocationSummary = "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\chrome.exe  (+1 more)",
                RunCountTotal = 68,
                NetworkSessionsLogged = 41,
                RunCountSummary = "68 OS executions (Prefetch: 68 · UserAssist: 29 · Running Now: 14 · Logged Network Flows: 41)",
                LastExecutedLocal = today + " 11:54:00",
                InstallDate = "2026-10-19",
                InstallTime = "09:18:44 Local",
                InstalledByAccount = "NT AUTHORITY\\SYSTEM",
                InstallSourceNote = "Registry Uninstall Key (Google Chrome)"
            };
            rep.RegistryEntries.Add(new ForensicRegistryEntry
            {
                Category = "App Paths",
                RegistryPath = "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\chrome.exe",
                ValueName = "(Default)",
                ValueData = "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
                LastModifiedLocal = "2026-10-19 09:18:44"
            });
            rep.RegistryEntries.Add(new ForensicRegistryEntry
            {
                Category = "Installed Software",
                RegistryPath = "HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Google Chrome",
                ValueName = "DisplayName",
                ValueData = "Google Chrome (InstallDate: 20261019)",
                LastModifiedLocal = "2026-10-19 09:18:44"
            });
            rep.ExecutionHistory.Add(new ForensicHistoryEntry
            {
                TimestampLocal = today + " 11:54:00",
                Source = "WinSecurePC Flow Log",
                Detail = "PID 9840 -> 198.51.100.63:443 (rtb-pixel.example.ru) [BLOCKED · .ru TLD]"
            });
            rep.ExecutionHistory.Add(new ForensicHistoryEntry
            {
                TimestampLocal = today + " 11:53:57",
                Source = "Active Process",
                Detail = "Visited https://news-portal.example.com/ -> Ad-Exchange pixel attempted rtb-pixel.example.ru"
            });
            rep.ExecutionHistory.Add(new ForensicHistoryEntry
            {
                TimestampLocal = today + " 08:12:04",
                Source = "Windows Prefetch",
                Detail = "CHROME.EXE-D9F9A214.pf (68 total executions)"
            });

            rep.BrowserUrlHistory.Add(new ForensicBrowserUrlEntry
            {
                VisitTimeLocal = today + " 11:54:00",
                StatusBadge = "INITIATED BLOCK",
                Url = "https://news-portal.example.com/",
                Host = "news-portal.example.com",
                PageTitle = "Global News, Markets & Tech Portal",
                AdAndIdSummary = "YES (Ad/RTB) · crid=demo_cr701 · imp=00000000-4b1b… · bsw=00000000-bb5e…",
                PageFrameSummary = "ad-slot-LREC3-iframe_1024 + sync.ad-network.example.com/tag/sync-frame.html",
                CorrelatedEndpoint = "BLOCKED: rtb-pixel.example.ru (198.51.100.63:443)"
            });
            rep.BrowserUrlHistory.Add(new ForensicBrowserUrlEntry
            {
                VisitTimeLocal = today + " 11:55:52",
                StatusBadge = "URL VISITED",
                Url = "https://github.com/",
                Host = "github.com",
                PageTitle = "GitHub",
                AdAndIdSummary = "—",
                PageFrameSummary = "Top-Level Document",
                CorrelatedEndpoint = "—"
            });

            // Top-Down Rich Flow Chart: Tier 0 (Parent) -> Tier 1 (Chrome) -> Tier 2 (Registry, Website, Child) -> Tier 3 (Ad/Iframe) -> Tier 4 (Blocked Endpoint)
            rep.GraphNodes.Add(new ForensicGraphNode
            {
                Id = "parent_4120",
                Kind = "Ancestor",
                Tier = 0,
                Pid = 4120,
                Title = "explorer.exe  (PID 4120)",
                Subtitle = "Originating Desktop Shell Process",
                DetailLine1 = "Exe: C:\\Windows\\explorer.exe",
                Callout = "SOURCE / PARENT PROCESS (PPID)"
            });
            rep.GraphNodes.Add(new ForensicGraphNode
            {
                Id = "target_9840",
                Kind = "Target",
                Tier = 1,
                Pid = 9840,
                Title = "chrome.exe  (PID 9840 · Running)",
                Subtitle = "Signed · Google LLC",
                DetailLine1 = "Exe: C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
                DetailLine2 = "Cmd: chrome.exe --utility-sub-type=network.mojom.NetworkService",
                Callout = "INVESTIGATED PROCESS"
            });
            rep.GraphNodes.Add(new ForensicGraphNode
            {
                Id = "reg_0",
                Kind = "Registry",
                Tier = 2,
                Pid = 0,
                Title = "Registry: App Paths",
                Subtitle = "HKLM\\...\\CurrentVersion\\App Paths\\chrome.exe",
                DetailLine1 = "Val: (Default)",
                DetailLine2 = "Data: C:\\Program Files\\Google\\Chrome\\...\\chrome.exe",
                Callout = "REGISTRY ENTRY"
            });
            rep.GraphNodes.Add(new ForensicGraphNode
            {
                Id = "web_0",
                Kind = "Website",
                Tier = 2,
                Pid = 0,
                Title = "Website: news-portal.example.com",
                Subtitle = "Global News, Markets & Tech Portal",
                DetailLine1 = "URL: https://news-portal.example.com/",
                DetailLine2 = "Visited: " + today + " 11:54:00",
                Callout = "WEBSITE ACCESSED"
            });
            rep.GraphNodes.Add(new ForensicGraphNode
            {
                Id = "child_0",
                Kind = "Child",
                Tier = 2,
                Pid = 11204,
                Title = "chrome.exe  (PID 11204)",
                Subtitle = "Child Tab Renderer Sandbox",
                DetailLine1 = "Exe: C:\\Program Files\\Google\\Chrome\\...\\chrome.exe",
                DetailLine2 = "Cmd: chrome.exe --type=renderer --lang=en-US",
                Callout = "EXECUTED CHILD BINARY"
            });
            rep.GraphNodes.Add(new ForensicGraphNode
            {
                Id = "adframe_0",
                Kind = "AdFrame",
                Tier = 3,
                Pid = 0,
                Title = "Ad Frame: sync.ad-network.example.com/tag/sync-frame.html",
                Subtitle = "Slot Frame: ad-slot-LREC3-iframe_1024, top_banner-frontpage_1024",
                DetailLine1 = "Ad ID: crid=demo_cr701 · imp=00000000-4b1b-4000-8000-010203040506",
                DetailLine2 = "Page: news-portal.example.com (Click card for all IDs & frames)",
                Callout = "PAGE AD / IFRAME CONTAINER",
                FullDetailsText =
                    "Originating Webpage:   https://news-portal.example.com/\n" +
                    "Webpage Title:         Global News, Markets & Tech Portal\n" +
                    "Visited Timestamp:     " + today + " 11:54:00\n" +
                    "Triggered Connection:  BLOCKED: rtb-pixel.example.ru (198.51.100.63:443)\n\n" +
                    "=== DOM Ad Slot / Iframe Containers (4) ===\n" +
                    "  • top_banner-frontpage_1024\n" +
                    "  • right_rail-frontpage_1024\n" +
                    "  • ad-slot-LREC3-iframe_1024\n" +
                    "  • AdUnit: /10000200/us/portal/main/dt_mid_right_slot\n\n" +
                    "=== Cross-Origin SafeFrame & RTB Cookie-Sync Subframes (3) ===\n" +
                    "  • [Frame Origin: https://news-portal.example.com]  https://sync.ad-network.example.com/tag/sync-frame.html?referrer=https%3A%2F%2Fnews-portal.example.com%2F\n" +
                    "  • [Frame Origin: https://safeframe.example.net]  https://0123456789abcdef0123456789abcdef.safeframe.example.net/safeframe/1-0-46/html/container.html\n" +
                    "  • [Frame Origin: https://rtb-sync.example.org]  https://rtb-sync.example.org/usync.html?gdpr=0&us_privacy=1YNN\n\n" +
                    "=== Extracted Ad, Creative, Impression, Campaign & SSP Sync IDs (6) ===\n" +
                    "  • Creative ID (crid)=demo_cr701\n" +
                    "  • Auction/Imp ID (iid)=00000000-4b1b-4000-8000-010203040506\n" +
                    "  • Campaign ID (campId)=camp_demo_204\n" +
                    "  • Placement ID (placementId)=slot_lrec3_01\n" +
                    "  • BidSwitch Sync ID (bsw_param)=00000000-bb5e-4000-8000-112233445566\n" +
                    "  • Partner Sync ID (sync_id)=00000000-0000-4000-8000-000000000001"
            });
            rep.GraphNodes.Add(new ForensicGraphNode
            {
                Id = "web_1",
                Kind = "Website",
                Tier = 2,
                Pid = 0,
                Title = "Website: github.com",
                Subtitle = "Active FVEY Web Session",
                DetailLine1 = "URL: https://github.com/",
                DetailLine2 = "Visited: " + today + " 17:37:51",
                Callout = "WEBSITE ACCESSED"
            });
            rep.GraphNodes.Add(new ForensicGraphNode
            {
                Id = "net_1",
                Kind = "NetAllowed",
                Tier = 3,
                Pid = 0,
                Title = "Endpoint: github.com (140.82.114.4:443)",
                Subtitle = "US · FVEY Ally (Tracked)",
                DetailLine1 = "Trigger: First-party page load / HTTPS session on github.com",
                DetailLine2 = "Flow: OUT TCP -> 140.82.114.4:443 @ 17:37:51",
                Callout = "NETWORK CONNECTION"
            });
            rep.GraphNodes.Add(new ForensicGraphNode
            {
                Id = "net_0",
                Kind = "NetBlocked",
                Tier = 4,
                Pid = 0,
                Title = "BLOCKED: rtb-pixel.example.ru (198.51.100.63:443)",
                Subtitle = "RU · Blocked TLD (.ru) + GeoIP Policy",
                DetailLine1 = "Trigger: Embedded RTB Ad-Exchange / Cookie-Sync Pixel on news-portal.example.com",
                DetailLine2 = "Flow: OUT TCP -> 198.51.100.63:443 @ 11:54:12",
                Callout = "BLOCKED DESTINATION"
            });

            rep.GraphEdges.Add(new ForensicGraphEdge { FromId = "parent_4120", ToId = "target_9840", Label = "SpawnedProcess", IsSpine = true });
            rep.GraphEdges.Add(new ForensicGraphEdge { FromId = "target_9840", ToId = "reg_0", Label = "RegistryAccessed", IsDashed = true });
            rep.GraphEdges.Add(new ForensicGraphEdge { FromId = "target_9840", ToId = "web_0", Label = "WebsiteVisited", IsDashed = false });
            rep.GraphEdges.Add(new ForensicGraphEdge { FromId = "target_9840", ToId = "web_1", Label = "WebsiteVisited", IsDashed = false });
            rep.GraphEdges.Add(new ForensicGraphEdge { FromId = "target_9840", ToId = "child_0", Label = "ExecutedBinary", IsDashed = false });
            rep.GraphEdges.Add(new ForensicGraphEdge { FromId = "web_0", ToId = "adframe_0", Label = "AdIframeLoaded", IsDashed = false });
            rep.GraphEdges.Add(new ForensicGraphEdge { FromId = "adframe_0", ToId = "net_0", Label = "Ad-Exchange / RTB Pixel", IsDashed = true, IsBlocked = true });
            rep.GraphEdges.Add(new ForensicGraphEdge { FromId = "web_1", ToId = "net_1", Label = "DirectPageLoad", IsDashed = false });

            return rep;
        }

        private static VirusTotalReport BuildSampleVirusTotalReport()
        {
            VirusTotalReport vt = new VirusTotalReport
            {
                Ok = true,
                FilePath = "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
                FileName = "chrome.exe",
                FileSizeBytes = 3274816,
                Sha256 = "4e81d0a92b7f6c31850e4d29a7b13f880c62d4e19a35b708f12c94e63a8b50d2",
                Sha1 = "9c3a710f4b82e15d60a3c894b712e5f0d8a4192b",
                Md5 = "7a19c302e84b1f6d95a20c4e8b31d7f0",
                SignatureSummary = "Signed · Google LLC",
                FileVersion = "131.0.6778.109 (Google LLC)",
                MaliciousCount = 0,
                SuspiciousCount = 0,
                HarmlessCount = 66,
                UndetectedCount = 6,
                TotalEngines = 72,
                Reputation = 94,
                LastAnalysisLocal = DateTime.Now.ToString("yyyy-MM-dd 11:50:12"),
                GuiReportUrl = "https://www.virustotal.com/gui/file/4e81d0a92b7f6c31850e4d29a7b13f880c62d4e19a35b708f12c94e63a8b50d2",
                GuiUploadUrl = "https://www.virustotal.com/gui/home/upload"
            };
            vt.Engines.Add(new VirusTotalEngineRow { EngineName = "Microsoft", Category = "harmless", EngineVersion = "1.1.24090.11", EngineUpdate = "20261206", Result = "Clean / Undetected" });
            vt.Engines.Add(new VirusTotalEngineRow { EngineName = "CrowdStrike Falcon", Category = "harmless", EngineVersion = "1.0", EngineUpdate = "20261206", Result = "Clean (win/malicious_confidence_0%)" });
            vt.Engines.Add(new VirusTotalEngineRow { EngineName = "SentinelOne", Category = "harmless", EngineVersion = "24.2.1.1", EngineUpdate = "20261206", Result = "Clean / Undetected" });
            vt.Engines.Add(new VirusTotalEngineRow { EngineName = "Sophos", Category = "harmless", EngineVersion = "2.5.5.0", EngineUpdate = "20261206", Result = "Clean / Undetected" });
            vt.Engines.Add(new VirusTotalEngineRow { EngineName = "ESET-NOD32", Category = "harmless", EngineVersion = "30340", EngineUpdate = "20261206", Result = "Clean / Undetected" });
            vt.Engines.Add(new VirusTotalEngineRow { EngineName = "BitDefender", Category = "harmless", EngineVersion = "7.2", EngineUpdate = "20261206", Result = "Clean / Undetected" });
            vt.Engines.Add(new VirusTotalEngineRow { EngineName = "Malwarebytes", Category = "harmless", EngineVersion = "4.5.5.54", EngineUpdate = "20261206", Result = "Clean / Undetected" });
            vt.Engines.Add(new VirusTotalEngineRow { EngineName = "Google", Category = "harmless", EngineVersion = "1733480000", EngineUpdate = "20261206", Result = "Clean / Signed Google LLC" });
            return vt;
        }

        private static TlsCertInspectionReport BuildSampleCertReport()
        {
            return new TlsCertInspectionReport
            {
                RemoteIp = "140.82.114.4",
                RemotePort = 443,
                SniHostname = "github.com",
                DiscoveredDomain = "github.com",
                Badge = "OK · Sectigo",
                IsValid = true,
                IsHighRiskCa = false,
                EngineUsed = "OpenSSL CLI (C:\\Program Files\\Git\\usr\\bin\\openssl.exe)",
                VerifyStatusLine = "VERIFIED OK — Verify return code: 0 (ok)",
                Subject = "CN=github.com",
                SubjectAltNames = "github.com, www.github.com",
                Issuer = "C=GB, ST=Greater Manchester, L=Salford, O=Sectigo Limited, CN=Sectigo ECC Domain Validation Secure Server CA",
                IssuerOrg = "Sectigo",
                IssuerCountry = "GB",
                NotBefore = "Feb  5 00:00:00 2026 GMT",
                NotAfter = "Feb  5 23:59:59 2027 GMT",
                Sha256Fingerprint = "7B:9C:3E:A4:19:50:D2:8F:0E:44:B1:83:6A:22:C9:05:71:E8:3D:A0:4B:11:9F:6C:58:2A:D4:70:1E:B3:92:08",
                RawOutput = "subject=CN = github.com\r\nissuer=C = GB, O = Sectigo Limited, CN = Sectigo ECC Domain Validation Secure Server CA\r\nnotBefore=Feb  5 00:00:00 2026 GMT\r\nnotAfter=Feb  5 23:59:59 2027 GMT\r\nX509v3 Subject Alternative Name:\r\n    DNS:github.com, DNS:www.github.com\r\n\r\n--- OpenSSL Handshake ---\r\nCONNECTED(00000194)\r\nPeer signing digest: SHA256\r\nServer Temp Key: X25519, 253 bits\r\nSSL handshake has read 3198 bytes and written 412 bytes\r\nVerification: OK\r\nVerified peername: github.com\r\nVerify return code: 0 (ok)",
                CheckedUtc = DateTime.UtcNow
            };
        }

        private static List<ConnectionRecord> BuildNeutralSearchRows(TelemetrySnapshot showcase)
        {
            List<ConnectionRecord> list = new List<ConnectionRecord>(showcase.ActiveConnections);
            string today = DateTime.Now.ToString("yyyy-MM-dd");
            list.Insert(0, new ConnectionRecord
            {
                DateTimeLocal = today + " 17:38:03",
                TimestampLocal = "17:38:03",
                Direction = "OUT",
                Protocol = "TCP",
                ServiceLabel = "HTTPS (443)",
                SourceEndpoint = "192.0.2.25:54316",
                DestinationEndpoint = "223.5.5.5:443",
                RemoteIp = "223.5.5.5",
                RemotePort = 443,
                Domain = "dns.alidns.com.cn",
                DomainDisplay = "dns.alidns.com.cn",
                CanViewCert = false,
                CertStatus = "N/A",
                CountryCode = "CN",
                RegionBadge = "CN/HK/MO",
                ProcessId = 9412,
                ProcessDisplay = "updater-helper.exe",
                InterfaceName = "Ethernet",
                FirewallProfile = "Private",
                InterfaceTooltip = "Interface: Ethernet (1 Gbps)  |  Firewall Profile: Private (ON)",
                Reason = "WFP GeoIP Block (CN) + .cn TLD",
                Verdict = "BLOCKED",
                ShowBlockButton = false,
                ShowAllowButton = true
            });
            return list;
        }

        private static TelemetrySnapshot BuildNeutralVerificationSnapshot(MainWidgetWindow win)
        {
            SecurityPolicyConfig pol = new SecurityPolicyConfig();
            pol.CustomRegions.Add(new CustomRegionPolicy
            {
                Id = "cr01de99",
                Kind = "Country",
                Code = "VE",
                Name = "Block Venezuela (VE)",
                Enabled = true
            });
            pol.CustomRegions.Add(new CustomRegionPolicy
            {
                Id = "cr02tld1",
                Kind = "Tld",
                Code = ".xyz",
                Name = "Block .xyz Domain/TLD",
                Enabled = true
            });
            pol.Blocklist.Add(new AllowlistEntry
            {
                Id = "d91c440e",
                Kind = "Cidr",
                Value = "203.0.113.0/24",
                Note = "Quick Block (Cidr)",
                ExpiresUtcIso = null
            });
            pol.Blocklist.Add(new AllowlistEntry
            {
                Id = "e72a119b",
                Kind = "Domain",
                Value = "ad-sync.example.org",
                Note = "Quick Block (Domain)",
                ExpiresUtcIso = null
            });
            pol.Allowlist.Add(new AllowlistEntry
            {
                Id = "a104f92c",
                Kind = "Domain",
                Value = "api.anthropic.com",
                Note = "Verified LLM API Endpoint",
                ExpiresUtcIso = null
            });
            pol.Allowlist.Add(new AllowlistEntry
            {
                Id = "b83e120a",
                Kind = "Process",
                Value = "C:\\Windows\\System32\\svchost.exe",
                Note = "Windows Update Temporary Check",
                ExpiresUtcIso = DateTime.UtcNow.AddMinutes(14).ToString("o")
            });
            pol.IgnoredRules.Add(new IgnoreRuleEntry
            {
                Id = "ig01edge",
                Scope = "Process+Target",
                ProcessName = "msedge.exe",
                TargetValue = "browser-telemetry.example.com",
                CreatedLocal = DateTime.Now.ToString("yyyy-MM-dd 16:40:12"),
                SuppressedCount = 24,
                Note = "Muted process+target UI noise (WFP + audit log active)"
            });
            pol.IgnoredRules.Add(new IgnoreRuleEntry
            {
                Id = "ig02sys0",
                Scope = "Domain",
                ProcessName = "*",
                TargetValue = "cdn-ping.example.net",
                CreatedLocal = DateTime.Now.ToString("yyyy-MM-dd 17:12:05"),
                SuppressedCount = 11,
                Note = "Kernel/System socket fallback -> Domain mute"
            });

            TelemetrySnapshot s = new TelemetrySnapshot
            {
                EngineMode = "ENFORCING",
                WfpKernelActive = true,
                WfpStatusDetail = "Enforcing (4,812 IPv4 + 3,190 IPv6 supernet spans · Dynamic WFP Fail-Safe)",
                FirewallProfiles = "All Profiles ON",
                ActiveInterfaceName = "Ethernet",
                ActiveInterfaceDescription = "Intel(R) Ethernet Controller I225-V",
                ActiveInterfaceLinkSpeed = "1 Gbps",
                ActiveInterfaceIp = "192.0.2.25",
                ActiveFirewallProfile = "Private",
                ActiveProfileFirewallOn = true,
                DataRateRxText = "↓ 2.48 MB/s",
                DataRateTxText = "↑ 312 KB/s",
                DataSpeedSummary = "↓ 2.48 MB/s   ↑ 312 KB/s",
                VpnTunnelDetected = false,
                VpnAdapterName = "",
                GeoIpBuiltUtc = DateTime.UtcNow.ToString("yyyy-MM-dd"),
                GeoIpCountriesCount = 239,
                WfpIpv4RangesInstalled = 4812,
                WfpIpv6RangesInstalled = 3190,
                WfpDynamicDomainIpsBlocked = 3,
                TlsEngineSummary = "OpenSSL CLI (C:\\Program Files\\Git\\usr\\bin\\openssl.exe)",
                TlsVerifiedDomainsCount = 5,
                MonitorRemainingSeconds = 0,
                ActiveAllowedConnections = 6,
                TotalTrackedSession = 148,
                TotalBlockedOutbound = 9,
                TotalBlockedInbound = 42,
                BlockedChina = 19,
                BlockedRussia = 14,
                BlockedIran = 5,
                BlockedMiddleEast = 4,
                BlockedAsiaPacific = 9,
                BlockedDomains = 3,
                AllowedSparkline = new int[] { 4, 5, 5, 6, 7, 5, 6, 8, 7, 6, 5, 6, 9, 8, 7, 6, 7, 8, 6, 5, 7, 6, 8, 7, 6, 6, 7, 6, 6, 6 },
                BlockedSparkline = new int[] { 0, 1, 0, 2, 1, 0, 0, 3, 1, 0, 1, 2, 0, 1, 4, 2, 0, 1, 0, 2, 1, 0, 3, 1, 0, 1, 2, 1, 0, 2 },
                Policy = pol
            };

            string today = DateTime.Now.ToString("yyyy-MM-dd");
            s.ActiveConnections = new List<ConnectionRecord>
            {
                new ConnectionRecord { DateTimeLocal = today + " 17:38:04", TimestampLocal = "17:38:04", Direction = "OUT", Protocol = "TCP", ServiceLabel = "HTTPS (443)", SourceEndpoint = "192.0.2.25:54318", DestinationEndpoint = "160.79.104.10:443", RemoteIp = "160.79.104.10", RemotePort = 443, Domain = "api.anthropic.com", DomainDisplay = "api.anthropic.com", CanViewCert = true, CertStatus = "OK", TlsCertBadge = "OK · Google", TlsCertDetail = "OK · Google — VERIFIED OK — Verify return code: 0 (ok)", CountryCode = "US", CountryName = "United States", RegionBadge = "FVEY", ProviderOrg = "Anthropic PBC", Reason = "FVEY Ally (Tracked)", ProcessId = 4812, ProcessDisplay = "https-client.exe", SignatureBadge = "Signed", State = "ESTABLISHED", InterfaceName = "Ethernet", FirewallProfile = "Private", InterfaceTooltip = "Interface: Ethernet (1 Gbps)  |  Firewall Profile: Private (ON)", Verdict = "ALLOWED", ShowBlockButton = true, ShowAllowButton = false },
                new ConnectionRecord { DateTimeLocal = today + " 17:38:02", TimestampLocal = "17:38:02", Direction = "OUT", Protocol = "TCP", ServiceLabel = "HTTPS (443)", SourceEndpoint = "192.0.2.25:54310", DestinationEndpoint = "140.82.114.4:443", RemoteIp = "140.82.114.4", RemotePort = 443, Domain = "github.com", DomainDisplay = "github.com", CanViewCert = true, CertStatus = "OK", TlsCertBadge = "OK · Sectigo", TlsCertDetail = "OK · Sectigo — VERIFIED OK — Verify return code: 0 (ok)", CountryCode = "US", CountryName = "United States", RegionBadge = "FVEY", ProviderOrg = "GitHub Inc", Reason = "FVEY Ally (Tracked)", ProcessId = 7120, ProcessDisplay = "git-remote-https.exe", SignatureBadge = "Signed", State = "ESTABLISHED", InterfaceName = "Ethernet", FirewallProfile = "Private", InterfaceTooltip = "Interface: Ethernet (1 Gbps)  |  Firewall Profile: Private (ON)", Verdict = "ALLOWED", ShowBlockButton = true, ShowAllowButton = false },
                new ConnectionRecord { DateTimeLocal = today + " 17:37:58", TimestampLocal = "17:37:58", Direction = "OUT", Protocol = "TCP", ServiceLabel = "HTTPS (443)", SourceEndpoint = "192.0.2.25:54294", DestinationEndpoint = "20.190.159.2:443", RemoteIp = "20.190.159.2", RemotePort = 443, Domain = "login.microsoftonline.com", DomainDisplay = "login.microsoftonline.com", CanViewCert = true, CertStatus = "OK", TlsCertBadge = "OK · Microsoft", TlsCertDetail = "OK · Microsoft — VERIFIED OK — Verify return code: 0 (ok)", CountryCode = "US", CountryName = "United States", RegionBadge = "FVEY", ProviderOrg = "Microsoft Entra ID", Reason = "FVEY Ally (Tracked)", ProcessId = 1940, ProcessDisplay = "svchost.exe [TokenBroker]", SignatureBadge = "OS-Signed", State = "ESTABLISHED", InterfaceName = "Ethernet", FirewallProfile = "Domain", InterfaceTooltip = "Interface: Ethernet (1 Gbps)  |  Firewall Profile: Domain (ON)", Verdict = "ALLOWED", ShowBlockButton = true, ShowAllowButton = false },
                new ConnectionRecord { DateTimeLocal = today + " 17:37:51", TimestampLocal = "17:37:51", Direction = "OUT", Protocol = "TCP", ServiceLabel = "HTTPS (443)", SourceEndpoint = "192.0.2.25:54280", DestinationEndpoint = "104.18.32.47:443", RemoteIp = "104.18.32.47", RemotePort = 443, Domain = "cloudflare.com", DomainDisplay = "cloudflare.com", CanViewCert = true, CertStatus = "OK", TlsCertBadge = "OK · Google", TlsCertDetail = "OK · Google — VERIFIED OK — Verify return code: 0 (ok)", CountryCode = "CA", CountryName = "Canada (FVEY)", RegionBadge = "FVEY", ProviderOrg = "Cloudflare CDN", Reason = "FVEY Ally (Tracked)", ProcessId = 6388, ProcessDisplay = "msedge.exe", SignatureBadge = "Signed", State = "ESTABLISHED", InterfaceName = "Ethernet", FirewallProfile = "Private", InterfaceTooltip = "Interface: Ethernet (1 Gbps)  |  Firewall Profile: Private (ON)", Verdict = "ALLOWED", ShowBlockButton = true, ShowAllowButton = false },
                new ConnectionRecord { DateTimeLocal = today + " 17:37:44", TimestampLocal = "17:37:44", Direction = "OUT", Protocol = "TCP", ServiceLabel = "HTTPS-ALT (8443)", SourceEndpoint = "192.0.2.25:54261", DestinationEndpoint = "198.51.100.84:8443", RemoteIp = "198.51.100.84", RemotePort = 8443, Domain = "expired-staging.example.net", DomainDisplay = "expired-staging.example.net", CanViewCert = true, CertStatus = "BAD", TlsCertBadge = "FAIL · Expired", TlsCertDetail = "FAIL · Expired — Verify return code: 10 (certificate has expired)", CountryCode = "GB", CountryName = "United Kingdom (FVEY)", RegionBadge = "FVEY", ProviderOrg = "Lab Staging Edge", Reason = "FVEY Ally (Tracked)", ProcessId = 5104, ProcessDisplay = "curl.exe", SignatureBadge = "Signed", State = "ESTABLISHED", InterfaceName = "Ethernet", FirewallProfile = "Private", InterfaceTooltip = "Interface: Ethernet (1 Gbps)  |  Firewall Profile: Private (ON)", Verdict = "ALLOWED", ShowBlockButton = true, ShowAllowButton = false },
                new ConnectionRecord { DateTimeLocal = today + " 17:37:30", TimestampLocal = "17:37:30", Direction = "OUT", Protocol = "TCP", ServiceLabel = "HTTPS (443)", SourceEndpoint = "192.0.2.25:51802", DestinationEndpoint = "1.1.1.1:443", RemoteIp = "1.1.1.1", RemotePort = 443, Domain = "cloudflare-dns.com", DomainDisplay = "cloudflare-dns.com", CanViewCert = true, CertStatus = "OK", TlsCertBadge = "OK · DigiCert", TlsCertDetail = "OK · DigiCert — VERIFIED OK — Verify return code: 0 (ok)", CountryCode = "AU", CountryName = "Australia (FVEY)", RegionBadge = "FVEY", ProviderOrg = "APNIC / Cloudflare", Reason = "FVEY Ally (Tracked)", ProcessId = 1420, ProcessDisplay = "svchost.exe [Dnscache]", SignatureBadge = "OS-Signed", State = "ESTABLISHED", InterfaceName = "Ethernet", FirewallProfile = "Private", InterfaceTooltip = "Interface: Ethernet (1 Gbps)  |  Firewall Profile: Private (ON)", Verdict = "ALLOWED", ShowBlockButton = true, ShowAllowButton = false }
            };

            s.RecentBlockedEvents = new List<FirewallEventRecord>
            {
                new FirewallEventRecord { Sequence = 51, TimestampLocal = "17:38:03", Direction = "OUT", Protocol = "TCP", SourceEndpoint = "192.0.2.25:54316", DestinationEndpoint = "223.5.5.5:443", RemoteIp = "223.5.5.5", RemotePort = 443, Domain = "dns.alidns.com.cn", CertStatus = "N/A", TlsCertBadge = "Blocked (Skipped)", CountryCode = "CN", CountryName = "China", RegionBadge = "CN/HK/MO", ProcessId = 9412, ProcessDisplay = "updater-helper.exe", SignatureBadge = "Unsigned", InterfaceName = "Ethernet", FirewallProfile = "Private", Action = "BLOCKED", Reason = "WFP GeoIP Block (CN) + .cn TLD", IsOutboundBlock = true, ShowBlockButton = false, ShowAllowButton = true },
                new FirewallEventRecord { Sequence = 50, TimestampLocal = "17:37:55", Direction = "OUT", Protocol = "TCP", SourceEndpoint = "192.0.2.25:54299", DestinationEndpoint = "77.88.55.242:443", RemoteIp = "77.88.55.242", RemotePort = 443, Domain = "mc.yandex.ru", CertStatus = "N/A", TlsCertBadge = "Blocked (Skipped)", CountryCode = "RU", CountryName = "Russia", RegionBadge = "RU/BY", ProcessId = 6388, ProcessDisplay = "msedge.exe", SignatureBadge = "Signed", InterfaceName = "Ethernet", FirewallProfile = "Private", Action = "BLOCKED", Reason = "Blocked TLD (.ru) + GeoIP (RU)", IsOutboundBlock = true, ShowBlockButton = false, ShowAllowButton = true },
                new FirewallEventRecord { Sequence = 49, TimestampLocal = "17:37:47", Direction = "IN", Protocol = "TCP", SourceEndpoint = "5.160.247.18:49812", DestinationEndpoint = "192.0.2.25:445", RemoteIp = "5.160.247.18", RemotePort = 445, Domain = "—", CertStatus = "N/A", TlsCertBadge = "Blocked (Skipped)", CountryCode = "IR", CountryName = "Iran", RegionBadge = "IR", ProcessId = 4, ProcessDisplay = "NT Kernel & System", SignatureBadge = "System", InterfaceName = "Ethernet", FirewallProfile = "Public", Action = "BLOCKED", Reason = "WFP GeoIP Block (IR)", IsOutboundBlock = false, ShowBlockButton = false, ShowAllowButton = true },
                new FirewallEventRecord { Sequence = 48, TimestampLocal = "17:37:39", Direction = "OUT", Protocol = "TCP", SourceEndpoint = "192.0.2.25:54270", DestinationEndpoint = "203.0.113.19:8443", RemoteIp = "203.0.113.19", RemotePort = 8443, Domain = "ad-sync.example.org", CertStatus = "N/A", TlsCertBadge = "Blocked (Skipped)", CountryCode = "US", CountryName = "United States", RegionBadge = "FVEY", ProcessId = 8824, ProcessDisplay = "device-sync.exe", SignatureBadge = "Unsigned", InterfaceName = "Ethernet", FirewallProfile = "Private", Action = "BLOCKED", Reason = "Quick Block CIDR (203.0.113.0/24)", IsOutboundBlock = true, ShowBlockButton = false, ShowAllowButton = true },
                new FirewallEventRecord { Sequence = 47, TimestampLocal = "17:37:22", Direction = "IN", Protocol = "TCP", SourceEndpoint = "175.45.176.14:60211", DestinationEndpoint = "192.0.2.25:22", RemoteIp = "175.45.176.14", RemotePort = 22, Domain = "—", CertStatus = "N/A", TlsCertBadge = "Blocked (Skipped)", CountryCode = "KP", CountryName = "North Korea", RegionBadge = "APAC", ProcessId = 4, ProcessDisplay = "NT Kernel & System", SignatureBadge = "System", InterfaceName = "Ethernet", FirewallProfile = "Public", Action = "BLOCKED", Reason = "WFP GeoIP Block (KP · APAC)", IsOutboundBlock = false, ShowBlockButton = false, ShowAllowButton = true }
            };

            s.ActiveLanPeers = new List<LanPeerRecord>
            {
                new LanPeerRecord { PeerIp = "192.0.2.15", MacAddress = "00:53:00:1A:42:10", ScopeBadge = "LAN", InterfaceName = "Ethernet", FirewallProfile = "Private", NeighborState = "ACTIVE SESSION", ActiveServices = "RDP (3389), UDP/3389", Direction = "IN", ProcessSummary = "svchost.exe [TermService]" },
                new LanPeerRecord { PeerIp = "192.0.2.1", MacAddress = "00:53:00:00:01:FE", ScopeBadge = "LAN", InterfaceName = "Ethernet", FirewallProfile = "Private", NeighborState = "GATEWAY", ActiveServices = "Default Gateway", Direction = "—", ProcessSummary = "—" },
                new LanPeerRecord { PeerIp = "198.51.100.12", MacAddress = "00:53:00:7C:88:04", ScopeBadge = "CONTAINER / VM", InterfaceName = "vEthernet (WSL)", FirewallProfile = "Private", NeighborState = "PERMANENT", ActiveServices = "ARP Neighbor", Direction = "—", ProcessSummary = "—" }
            };
            s.IgnoredActiveConnectionsCount = 1;
            s.IgnoredBlockedEventsCount = 2;

            s.PqcStatus = new PqcVaultStatusInfo
            {
                PqcTier = "CNSA-2.0-FULL-DUAL",
                Cnsa20Compliant = true,
                VaultVerified = true,
                KemAlgorithm = "ML-KEM-1024 + DPAPI-HKDF-SHA512",
                PrimarySignatureAlgorithm = "ML-DSA-87",
                SecondarySignatureAlgorithm = "SLH-DSA-SHA2-256f",
                SymmetricCipher = "AES-256-CBC + HMAC-SHA512",
                OpenSslVersion = "OpenSSL 3.5+ (FIPS 203/204/205)",
                DekFingerprintShort = "a7f391c08e4b2d61",
                LatestChainHashShort = "e914bc702a58f31d…",
                CheckpointsCount = 18,
                SealedArtifactsCount = 3,
                SelfHealRecoveriesCount = 0,
                LastCheckpointLocal = today + " 17:36:12",
                StatusLine = "CNSA-2.0-FULL-DUAL · FIPS 203/204/205 Active (Key a7f391c08e…)"
            };
            s.AboutMeta = new AboutSystemMetaInfo
            {
                LogsSizeFormatted = "5.84 MiB",
                LogsDetailText = "7 streams · 8 .gz archives",
                InstallDateShort = "Oct 19, 2026",
                InstallDateDetail = "2026-10-19 09:15 Local",
                LastUpdateShort = DateTime.Now.ToString("MMM dd, yyyy", System.Globalization.CultureInfo.InvariantCulture),
                LastUpdateDetail = "v" + AppConstants.Version + " · " + today + " 17:35",
                HostOsDisplay = "Windows 11 Enterprise (x64)",
                HostBuildDetail = "Build 26100 · WFP Active (8,002 spans)"
            };

            return s;
        }

        private static string ResolveProjectBaseDir(string startDir)
        {
            string cur = startDir;
            for (int i = 0; i < 4 && !string.IsNullOrEmpty(cur); i++)
            {
                if (File.Exists(Path.Combine(cur, "data", "geoip.bin")))
                {
                    return cur;
                }
                DirectoryInfo parent = Directory.GetParent(cur);
                cur = parent != null ? parent.FullName : null;
            }
            return startDir;
        }
    }
}
