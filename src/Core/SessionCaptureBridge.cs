using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Imaging;
using System.Globalization;
using System.IO;
using System.IO.Pipes;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;

namespace WinSecurePC.Core
{
    public sealed class SessionCaptureRequest
    {
        public string Mode { get; set; } // "DASHBOARD", "DESKTOP", "WEBCAM"
        public string View { get; set; } // e.g. "dashboard", "all", "live", "blocked", "forensics", "worldmap", "heatmap", "llm", "settings", "about"
    }

    public sealed class SessionCaptureResponse
    {
        public bool Ok { get; set; }
        public string ErrorMessage { get; set; }
        public string DeviceOrViewLabel { get; set; }
        public string PngBase64 { get; set; }
    }

    /// <summary>
    /// Secure Session-0 Service &lt;-&gt; Session-1 Interactive Desktop Capture Bridge.
    /// - Hosted by WinSecurePC.exe inside the logged-in user's desktop session with a strict Named Pipe ACL
    ///   permitting ONLY LocalSystem, BuiltinAdministrators, and the owning desktop user (explicitly denying NetworkSid).
    /// - Captures:
    ///   1) Real full-window WPF WinSecurePC Dashboard screenshots (current tab, any named tab, or 2x2 multi-tab overview),
    ///   2) Full physical multi-monitor Windows Desktop screenshots (DPI-aware physical monitor pixel bounds via EnumDisplayMonitors + BitBlt),
    ///   3) Live Webcam photo snapshots via native 64-bit Windows Media Foundation (preferring RGB cameras over IR sensors,
    ///      strictly gated by CommsAndAlertsConfig.EnableDiscordWebcamCapture).
    /// - Includes transient Session-1 helper fallback (WinSecurePC.exe --capture-once) when no persistent tray UI window is open.
    /// </summary>
    public sealed class SessionCaptureServer : IDisposable
    {
        public const string CapturePipeName = "WinSecurePC.SessionCapture.v1";

        private readonly Func<string, byte[]> _dashboardCaptureCallback;
        private volatile bool _running;

        public SessionCaptureServer(Func<string, byte[]> dashboardCaptureCallback)
        {
            _dashboardCaptureCallback = dashboardCaptureCallback;
        }

        public void Start()
        {
            if (_running) return;
            _running = true;
            Thread t = new Thread(AcceptLoop)
            {
                IsBackground = true,
                Name = "WinSecurePC.SessionCaptureServer"
            };
            t.Start();
        }

        private static PipeSecurity BuildStrictSessionSecurity()
        {
            PipeSecurity ps = new PipeSecurity();
            SecurityIdentifier currentOwner = WindowsIdentity.GetCurrent().User;
            if (currentOwner != null)
            {
                ps.AddAccessRule(new PipeAccessRule(currentOwner, PipeAccessRights.FullControl, AccessControlType.Allow));
            }
            ps.AddAccessRule(new PipeAccessRule(
                new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                PipeAccessRights.FullControl,
                AccessControlType.Allow));
            ps.AddAccessRule(new PipeAccessRule(
                new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                PipeAccessRights.FullControl,
                AccessControlType.Allow));
            ps.AddAccessRule(new PipeAccessRule(
                new SecurityIdentifier(WellKnownSidType.NetworkSid, null),
                PipeAccessRights.FullControl,
                AccessControlType.Deny));
            return ps;
        }

        private void AcceptLoop()
        {
            PipeSecurity sec = BuildStrictSessionSecurity();
            while (_running)
            {
                NamedPipeServerStream pipe = null;
                try
                {
                    pipe = new NamedPipeServerStream(
                        CapturePipeName,
                        PipeDirection.InOut,
                        4,
                        PipeTransmissionMode.Byte,
                        PipeOptions.Asynchronous,
                        65536,
                        65536,
                        sec);

                    IAsyncResult ar = pipe.BeginWaitForConnection(null, null);
                    while (_running && !ar.AsyncWaitHandle.WaitOne(450))
                    {
                    }
                    if (!_running)
                    {
                        pipe.Dispose();
                        break;
                    }
                    pipe.EndWaitForConnection(ar);

                    NamedPipeServerStream client = pipe;
                    pipe = null;
                    ThreadPool.QueueUserWorkItem(HandleCaptureClient, client);
                }
                catch
                {
                    if (pipe != null)
                    {
                        try { pipe.Dispose(); } catch { }
                    }
                    Thread.Sleep(300);
                }
            }
        }

        private void HandleCaptureClient(object state)
        {
            using (NamedPipeServerStream pipe = (NamedPipeServerStream)state)
            {
                try
                {
                    StreamWriter sw = new StreamWriter(pipe, new UTF8Encoding(false), 32768, true) { AutoFlush = true };
                    bool exceeded;
                    string reqLine = InputSecurityGuard.ReadBoundedLineUtf8(pipe, 8192, out exceeded);
                    if (exceeded || string.IsNullOrEmpty(reqLine)) return;

                    JavaScriptSerializer ser = new JavaScriptSerializer { MaxJsonLength = 24 * 1024 * 1024 };
                    SessionCaptureRequest req = ser.Deserialize<SessionCaptureRequest>(reqLine);
                    SessionCaptureResponse resp = ExecuteLocalSessionCapture(req);
                    sw.WriteLine(ser.Serialize(resp));
                }
                catch
                {
                }
            }
        }

        private SessionCaptureResponse ExecuteLocalSessionCapture(SessionCaptureRequest req)
        {
            if (req == null)
            {
                return new SessionCaptureResponse { Ok = false, ErrorMessage = "Empty capture request." };
            }

            string mode = (req.Mode ?? "DASHBOARD").Trim().ToUpperInvariant();
            if (mode == "DESKTOP")
            {
                string err;
                string dims;
                byte[] deskPng = DesktopScreenCaptureHelper.TryCaptureEntireDesktopPng(out dims, out err);
                if (deskPng != null && deskPng.Length > 256)
                {
                    return new SessionCaptureResponse
                    {
                        Ok = true,
                        DeviceOrViewLabel = dims,
                        PngBase64 = Convert.ToBase64String(deskPng)
                    };
                }
                return new SessionCaptureResponse { Ok = false, ErrorMessage = err ?? "Desktop capture failed." };
            }

            if (mode == "WEBCAM")
            {
                string camName;
                string camErr;
                byte[] camPng;
                if (MediaFoundationWebcamCapture.TryCaptureWebcamPhotoPng(out camPng, out camName, out camErr) &&
                    camPng != null && camPng.Length > 256)
                {
                    return new SessionCaptureResponse
                    {
                        Ok = true,
                        DeviceOrViewLabel = camName,
                        PngBase64 = Convert.ToBase64String(camPng)
                    };
                }
                return new SessionCaptureResponse { Ok = false, ErrorMessage = camErr ?? "Webcam capture failed." };
            }

            // Default: DASHBOARD
            if (_dashboardCaptureCallback == null)
            {
                return new SessionCaptureResponse { Ok = false, ErrorMessage = "Live WPF Dashboard window is not available." };
            }
            try
            {
                string view = string.IsNullOrWhiteSpace(req.View) ? "dashboard" : req.View.Trim();
                byte[] png = _dashboardCaptureCallback(view);
                if (png != null && png.Length > 256)
                {
                    return new SessionCaptureResponse
                    {
                        Ok = true,
                        DeviceOrViewLabel = view,
                        PngBase64 = Convert.ToBase64String(png)
                    };
                }
                return new SessionCaptureResponse { Ok = false, ErrorMessage = "Dashboard render returned empty bitmap." };
            }
            catch (Exception ex)
            {
                return new SessionCaptureResponse { Ok = false, ErrorMessage = "Dashboard capture exception: " + ex.Message };
            }
        }

        public void Dispose()
        {
            _running = false;
        }
    }

    public static class SessionCaptureClient
    {
        private const uint MAXIMUM_ALLOWED = 0x02000000;
        private const int SecurityImpersonation = 2;
        private const int TokenPrimary = 1;
        private const uint CREATE_UNICODE_ENVIRONMENT = 0x00000400;
        private const uint CREATE_NO_WINDOW = 0x08000000;

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct STARTUPINFOW
        {
            public int cb;
            public string lpReserved;
            public string lpDesktop;
            public string lpTitle;
            public int dwX;
            public int dwY;
            public int dwXSize;
            public int dwYSize;
            public int dwXCountChars;
            public int dwYCountChars;
            public int dwFillAttribute;
            public int dwFlags;
            public short wShowWindow;
            public short cbReserved2;
            public IntPtr lpReserved2;
            public IntPtr hStdInput;
            public IntPtr hStdOutput;
            public IntPtr hStdError;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct PROCESS_INFORMATION
        {
            public IntPtr hProcess;
            public IntPtr hThread;
            public int dwProcessId;
            public int dwThreadId;
        }

        [DllImport("kernel32.dll")]
        private static extern uint WTSGetActiveConsoleSessionId();

        [DllImport("wtsapi32.dll", SetLastError = true)]
        private static extern bool WTSQueryUserToken(uint SessionId, out IntPtr phToken);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool DuplicateTokenEx(
            IntPtr hExistingToken,
            uint dwDesiredAccess,
            IntPtr lpTokenAttributes,
            int ImpersonationLevel,
            int TokenType,
            out IntPtr phNewToken);

        [DllImport("userenv.dll", SetLastError = true)]
        private static extern bool CreateEnvironmentBlock(out IntPtr lpEnvironment, IntPtr hToken, bool bInherit);

        [DllImport("userenv.dll", SetLastError = true)]
        private static extern bool DestroyEnvironmentBlock(IntPtr lpEnvironment);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool CreateProcessAsUserW(
            IntPtr hToken,
            string lpApplicationName,
            StringBuilder lpCommandLine,
            IntPtr lpProcessAttributes,
            IntPtr lpThreadAttributes,
            bool bInheritHandles,
            uint dwCreationFlags,
            IntPtr lpEnvironment,
            string lpCurrentDirectory,
            ref STARTUPINFOW lpStartupInfo,
            out PROCESS_INFORMATION lpProcessInformation);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr hObject);

        public static bool TryCaptureFromInteractiveSession(
            string mode,
            string view,
            string baseDir,
            int timeoutMs,
            out byte[] pngBytes,
            out string labelOut,
            out string errorOut)
        {
            pngBytes = null;
            labelOut = null;
            errorOut = null;

            // 1. Primary path: ask live running WinSecurePC.exe over SessionCapture Named Pipe
            if (TryQuerySessionPipe(mode, view, timeoutMs, out pngBytes, out labelOut, out errorOut))
            {
                return true;
            }

            // 2. If caller is already inside an interactive user session (> 0), capture directly in-process for DESKTOP or WEBCAM
            int callerSession = 0;
            try { callerSession = Process.GetCurrentProcess().SessionId; } catch { }
            string upperMode = (mode ?? "DASHBOARD").Trim().ToUpperInvariant();
            if (callerSession > 0)
            {
                if (upperMode == "DESKTOP")
                {
                    pngBytes = DesktopScreenCaptureHelper.TryCaptureEntireDesktopPng(out labelOut, out errorOut);
                    return pngBytes != null && pngBytes.Length > 256;
                }
                if (upperMode == "WEBCAM")
                {
                    return MediaFoundationWebcamCapture.TryCaptureWebcamPhotoPng(out pngBytes, out labelOut, out errorOut);
                }
            }

            // 3. Fallback when running in Session 0 Service and tray UI isn't connected on the pipe:
            // Spawn transient invisible helper WinSecurePC.exe --capture-once in active user Session 1 for DESKTOP / WEBCAM!
            if (callerSession == 0 && (upperMode == "DESKTOP" || upperMode == "WEBCAM"))
            {
                string pipeErr = errorOut;
                if (TrySpawnTransientSession1Helper(upperMode, baseDir, out pngBytes, out labelOut, out errorOut))
                {
                    return true;
                }
                if (string.IsNullOrEmpty(errorOut)) errorOut = pipeErr;
            }

            return false;
        }

        private static bool TryQuerySessionPipe(
            string mode,
            string view,
            int timeoutMs,
            out byte[] pngBytes,
            out string labelOut,
            out string errorOut)
        {
            pngBytes = null;
            labelOut = null;
            errorOut = null;

            try
            {
                using (NamedPipeClientStream pipe = new NamedPipeClientStream(".", SessionCaptureServer.CapturePipeName, PipeDirection.InOut))
                {
                    pipe.Connect(Math.Max(400, Math.Min(3000, timeoutMs)));
                    JavaScriptSerializer ser = new JavaScriptSerializer { MaxJsonLength = 24 * 1024 * 1024 };
                    string reqJson = ser.Serialize(new SessionCaptureRequest
                    {
                        Mode = mode ?? "DASHBOARD",
                        View = view ?? "dashboard"
                    });

                    StreamWriter sw = new StreamWriter(pipe, new UTF8Encoding(false), 16384, true) { AutoFlush = true };
                    sw.WriteLine(reqJson);

                    bool exceededLimit;
                    string respJson = InputSecurityGuard.ReadBoundedLineUtf8Buffered(pipe, 20 * 1024 * 1024, out exceededLimit);
                    if (exceededLimit)
                    {
                        errorOut = "Interactive session capture pipe frame exceeded 20 MiB security limit.";
                        return false;
                    }
                    if (string.IsNullOrEmpty(respJson))
                    {
                        errorOut = "Interactive session capture pipe returned an empty response.";
                        return false;
                    }
                    SessionCaptureResponse resp = ser.Deserialize<SessionCaptureResponse>(respJson);
                    if (resp == null || !resp.Ok || string.IsNullOrEmpty(resp.PngBase64))
                    {
                        errorOut = (resp != null && !string.IsNullOrEmpty(resp.ErrorMessage))
                            ? resp.ErrorMessage
                            : "Interactive session capture failed.";
                        return false;
                    }
                    pngBytes = Convert.FromBase64String(resp.PngBase64);
                    labelOut = resp.DeviceOrViewLabel;
                    return pngBytes != null && pngBytes.Length > 256;
                }
            }
            catch (TimeoutException)
            {
                errorOut = "No active interactive desktop session UI responded on capture pipe.";
                return false;
            }
            catch (Exception ex)
            {
                errorOut = ex.Message;
                return false;
            }
        }

        private static bool TrySpawnTransientSession1Helper(
            string upperMode,
            string baseDir,
            out byte[] pngBytes,
            out string labelOut,
            out string errorOut)
        {
            pngBytes = null;
            labelOut = upperMode;
            errorOut = null;

            string root = !string.IsNullOrEmpty(baseDir)
                ? baseDir
                : (Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location) ?? AppDomain.CurrentDomain.BaseDirectory);
            string widgetExe = Path.Combine(root, "bin", "WinSecurePC.exe");
            if (!File.Exists(widgetExe))
            {
                widgetExe = Path.Combine(root, "WinSecurePC.exe");
            }
            if (!File.Exists(widgetExe))
            {
                errorOut = "WinSecurePC.exe capture helper binary not found.";
                return false;
            }

            uint consoleSess = WTSGetActiveConsoleSessionId();
            if (consoleSess == 0 || consoleSess == 0xFFFFFFFF)
            {
                errorOut = "No interactive user is currently logged into the Windows console desktop.";
                return false;
            }

            string captureDir = Path.Combine(root, "data", "llm-sandbox", "cache");
            try { Directory.CreateDirectory(captureDir); } catch { }
            string nonce = Guid.NewGuid().ToString("N");
            string tempPng = Path.Combine(captureDir, "cap_" + nonce + ".png");
            string tempMeta = tempPng + ".txt";

            IntPtr hUserTok = IntPtr.Zero;
            IntPtr hPrimary = IntPtr.Zero;
            IntPtr hEnv = IntPtr.Zero;
            try
            {
                if (!WTSQueryUserToken(consoleSess, out hUserTok) || hUserTok == IntPtr.Zero)
                {
                    errorOut = "No interactive logged-in user token available on Session " + consoleSess + ".";
                    return false;
                }
                if (!DuplicateTokenEx(hUserTok, MAXIMUM_ALLOWED, IntPtr.Zero, SecurityImpersonation, TokenPrimary, out hPrimary) ||
                    hPrimary == IntPtr.Zero)
                {
                    errorOut = "DuplicateTokenEx failed for Session " + consoleSess + ".";
                    return false;
                }

                uint flags = CREATE_NO_WINDOW;
                if (CreateEnvironmentBlock(out hEnv, hPrimary, false) && hEnv != IntPtr.Zero)
                {
                    flags |= CREATE_UNICODE_ENVIRONMENT;
                }

                STARTUPINFOW si = new STARTUPINFOW();
                si.cb = Marshal.SizeOf(typeof(STARTUPINFOW));
                si.lpDesktop = @"winsta0\default";

                StringBuilder cmd = new StringBuilder();
                cmd.AppendFormat(CultureInfo.InvariantCulture, "\"{0}\" --capture-once {1} \"{2}\"",
                    widgetExe, upperMode.ToLowerInvariant(), tempPng);

                PROCESS_INFORMATION pi;
                if (!CreateProcessAsUserW(
                        hPrimary,
                        widgetExe,
                        cmd,
                        IntPtr.Zero,
                        IntPtr.Zero,
                        false,
                        flags,
                        hEnv,
                        Path.GetDirectoryName(widgetExe),
                        ref si,
                        out pi))
                {
                    errorOut = "CreateProcessAsUserW failed (Win32 " + Marshal.GetLastWin32Error() + ").";
                    return false;
                }

                try
                {
                    WaitForSingleObject(pi.hProcess, 9000);
                }
                finally
                {
                    CloseHandle(pi.hThread);
                    CloseHandle(pi.hProcess);
                }

                if (File.Exists(tempMeta))
                {
                    try { labelOut = (File.ReadAllText(tempMeta, Encoding.UTF8) ?? "").Trim(); } catch { }
                }

                if (File.Exists(tempPng))
                {
                    byte[] raw = File.ReadAllBytes(tempPng);
                    if (raw != null && raw.Length > 256)
                    {
                        pngBytes = raw;
                        return true;
                    }
                }

                errorOut = !string.IsNullOrEmpty(labelOut) ? labelOut : (upperMode + " capture helper produced no image.");
                return false;
            }
            finally
            {
                if (hEnv != IntPtr.Zero) DestroyEnvironmentBlock(hEnv);
                if (hPrimary != IntPtr.Zero) CloseHandle(hPrimary);
                if (hUserTok != IntPtr.Zero) CloseHandle(hUserTok);
                SecureDeleteTempFile(tempPng);
                SecureDeleteTempFile(tempMeta);
            }
        }

        private static void SecureDeleteTempFile(string path)
        {
            try
            {
                if (!string.IsNullOrEmpty(path) && File.Exists(path))
                {
                    File.WriteAllBytes(path, new byte[32]);
                    File.Delete(path);
                }
            }
            catch { }
        }
    }

    /// <summary>
    /// True Physical-Pixel Multi-Monitor Desktop Screenshot Helper.
    /// Enumerates every active display via EnumDisplayMonitors + EnumDisplaySettingsW(ENUM_CURRENT_SETTINGS)
    /// so high-DPI (125% / 150% / 200% / 4K) desktops capture edge-to-edge without logical-pixel DPI cropping.
    /// </summary>
    public static class DesktopScreenCaptureHelper
    {
        private const int ENUM_CURRENT_SETTINGS = -1;
        private const int SRCCOPY = 0x00CC0020;
        private const int CAPTUREBLT = 0x40000000;
        private const int SM_XVIRTUALSCREEN = 76;
        private const int SM_YVIRTUALSCREEN = 77;
        private const int SM_CXVIRTUALSCREEN = 78;
        private const int SM_CYVIRTUALSCREEN = 79;

        private delegate bool MonitorEnumProc(IntPtr hMonitor, IntPtr hdcMonitor, ref RECT lprcMonitor, IntPtr dwData);

        [StructLayout(LayoutKind.Sequential)]
        private struct RECT
        {
            public int Left;
            public int Top;
            public int Right;
            public int Bottom;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct MONITORINFOEXW
        {
            public int cbSize;
            public RECT rcMonitor;
            public RECT rcWork;
            public uint dwFlags;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)]
            public string szDevice;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct DEVMODEW
        {
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)]
            public string dmDeviceName;
            public short dmSpecVersion;
            public short dmDriverVersion;
            public short dmSize;
            public short dmDriverExtra;
            public int dmFields;
            public int dmPositionX;
            public int dmPositionY;
            public int dmDisplayOrientation;
            public int dmDisplayFixedOutput;
            public short dmColor;
            public short dmDuplex;
            public short dmYResolution;
            public short dmTTOption;
            public short dmCollate;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)]
            public string dmFormName;
            public short dmLogPixels;
            public int dmBitsPerPel;
            public int dmPelsWidth;
            public int dmPelsHeight;
            public int dmDisplayFlags;
            public int dmDisplayFrequency;
            public int dmICMMethod;
            public int dmICMIntent;
            public int dmMediaType;
            public int dmDitherType;
            public int dmReserved1;
            public int dmReserved2;
            public int dmPanningWidth;
            public int dmPanningHeight;
        }

        [DllImport("user32.dll")]
        private static extern bool EnumDisplayMonitors(IntPtr hdc, IntPtr lprcClip, MonitorEnumProc lpfnEnum, IntPtr dwData);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern bool GetMonitorInfoW(IntPtr hMonitor, ref MONITORINFOEXW lpmi);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern bool EnumDisplaySettingsW(string lpszDeviceName, int iModeNum, ref DEVMODEW lpDevMode);

        [DllImport("user32.dll")]
        private static extern int GetSystemMetrics(int nIndex);

        [DllImport("user32.dll")]
        private static extern IntPtr GetDC(IntPtr hWnd);

        [DllImport("user32.dll")]
        private static extern int ReleaseDC(IntPtr hWnd, IntPtr hDC);

        [DllImport("gdi32.dll", SetLastError = true)]
        private static extern bool BitBlt(
            IntPtr hdcDest,
            int nXDest,
            int nYDest,
            int nWidth,
            int nHeight,
            IntPtr hdcSrc,
            int nXSrc,
            int nYSrc,
            int dwRop);

        public static byte[] TryCaptureEntireDesktopPng(out string dimensionsSummary, out string errorDetail)
        {
            dimensionsSummary = "";
            errorDetail = null;

            try
            {
                if (Process.GetCurrentProcess().SessionId == 0)
                {
                    errorDetail = "Cannot capture interactive desktop directly from Session 0.";
                    return null;
                }

                int minX = int.MaxValue;
                int minY = int.MaxValue;
                int maxX = int.MinValue;
                int maxY = int.MinValue;
                int monitorCount = 0;

                EnumDisplayMonitors(IntPtr.Zero, IntPtr.Zero, delegate(IntPtr hMon, IntPtr hdcMon, ref RECT rc, IntPtr data)
                {
                    MONITORINFOEXW mi = new MONITORINFOEXW();
                    mi.cbSize = Marshal.SizeOf(typeof(MONITORINFOEXW));
                    if (GetMonitorInfoW(hMon, ref mi) && !string.IsNullOrEmpty(mi.szDevice))
                    {
                        DEVMODEW dm = new DEVMODEW();
                        dm.dmSize = (short)Marshal.SizeOf(typeof(DEVMODEW));
                        if (EnumDisplaySettingsW(mi.szDevice, ENUM_CURRENT_SETTINGS, ref dm) &&
                            dm.dmPelsWidth > 0 && dm.dmPelsHeight > 0)
                        {
                            monitorCount++;
                            if (dm.dmPositionX < minX) minX = dm.dmPositionX;
                            if (dm.dmPositionY < minY) minY = dm.dmPositionY;
                            if (dm.dmPositionX + dm.dmPelsWidth > maxX) maxX = dm.dmPositionX + dm.dmPelsWidth;
                            if (dm.dmPositionY + dm.dmPelsHeight > maxY) maxY = dm.dmPositionY + dm.dmPelsHeight;
                            return true;
                        }
                    }

                    monitorCount++;
                    if (rc.Left < minX) minX = rc.Left;
                    if (rc.Top < minY) minY = rc.Top;
                    if (rc.Right > maxX) maxX = rc.Right;
                    if (rc.Bottom > maxY) maxY = rc.Bottom;
                    return true;
                }, IntPtr.Zero);

                if (monitorCount == 0 || maxX <= minX || maxY <= minY)
                {
                    minX = GetSystemMetrics(SM_XVIRTUALSCREEN);
                    minY = GetSystemMetrics(SM_YVIRTUALSCREEN);
                    int vw = GetSystemMetrics(SM_CXVIRTUALSCREEN);
                    int vh = GetSystemMetrics(SM_CYVIRTUALSCREEN);
                    maxX = minX + Math.Max(1, vw);
                    maxY = minY + Math.Max(1, vh);
                    monitorCount = 1;
                }

                int totalW = Math.Min(15360, Math.Max(320, maxX - minX));
                int totalH = Math.Min(8640, Math.Max(200, maxY - minY));

                using (Bitmap bmp = new Bitmap(totalW, totalH, PixelFormat.Format32bppArgb))
                {
                    using (Graphics g = Graphics.FromImage(bmp))
                    {
                        g.Clear(Color.Black);
                        IntPtr hdcScreen = GetDC(IntPtr.Zero);
                        if (hdcScreen == IntPtr.Zero)
                        {
                            errorDetail = "Desktop framebuffer unavailable (screen may be locked or UAC secure desktop active).";
                            return null;
                        }
                        try
                        {
                            IntPtr hdcDest = g.GetHdc();
                            try
                            {
                                if (!BitBlt(hdcDest, 0, 0, totalW, totalH, hdcScreen, minX, minY, SRCCOPY | CAPTUREBLT))
                                {
                                    errorDetail = "BitBlt desktop capture failed (Win32 " + Marshal.GetLastWin32Error() + ").";
                                    return null;
                                }
                            }
                            finally
                            {
                                g.ReleaseHdc(hdcDest);
                            }
                        }
                        finally
                        {
                            ReleaseDC(IntPtr.Zero, hdcScreen);
                        }
                    }

                    dimensionsSummary = string.Format(CultureInfo.InvariantCulture, "{0}x{1} ({2} display{3})",
                        totalW, totalH, monitorCount, monitorCount == 1 ? "" : "s");

                    using (MemoryStream ms = new MemoryStream())
                    {
                        bmp.Save(ms, ImageFormat.Png);
                        return ms.ToArray();
                    }
                }
            }
            catch (Exception ex)
            {
                errorDetail = "Desktop screenshot error: " + ex.Message;
                return null;
            }
        }
    }

    /// <summary>
    /// Native 64-bit Windows Media Foundation (mfplat.dll / mf.dll / mfreadwrite.dll) Webcam Photo Capture.
    /// - Zero external NuGet dependencies; works natively on all modern Windows 10/11 USB &amp; integrated UVC cameras.
    /// - Automatically prefers standard RGB webcams over Windows Hello IR / Infrared sensors when multiple cameras exist.
    /// - Warms up 5 frames (~250ms) so auto-exposure &amp; white-balance settle, captures crisp RGB32 frame, and immediately
    ///   calls IMFMediaSource.Shutdown() + MFShutdown() so the webcam hardware &amp; indicator LED turn off immediately.
    /// </summary>
    public static class MediaFoundationWebcamCapture
    {
        private const uint MF_VERSION = 0x00020070; // Windows 7+ Media Foundation SDK version
        private const uint MFSTARTUP_NOSOCKET = 0x1;
        private const uint MF_SOURCE_READER_FIRST_VIDEO_STREAM = 0xFFFFFFFC;

        private static readonly Guid MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE = new Guid("c60ac5fe-252a-478f-a0ef-bc8fa5f7cad3");
        private static readonly Guid MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE_VIDCAP_GUID = new Guid("8ac3587a-4ae7-42d8-99e0-0a6013eef90f");
        private static readonly Guid MF_DEVSOURCE_ATTRIBUTE_FRIENDLY_NAME = new Guid("60d0e559-52f8-4fa2-bbce-acdb34a8ec01");
        private static readonly Guid MF_SOURCE_READER_ENABLE_VIDEO_PROCESSING = new Guid("fb394f3d-ccf1-42ee-bbb3-f9b845d5681d");

        private static readonly Guid MF_MT_MAJOR_TYPE = new Guid("48eba18e-f8c9-4687-bf11-0a74c9f96a8f");
        private static readonly Guid MF_MT_SUBTYPE = new Guid("f7e34c9a-42e8-4714-b74b-cb29d72c35e5");
        private static readonly Guid MF_MT_FRAME_SIZE = new Guid("1652c33d-d6b2-4012-b834-72030849a37d");
        private static readonly Guid MF_MT_DEFAULT_STRIDE = new Guid("644b4e48-1e02-4516-b0eb-c01ca9d49ac6");

        private static readonly Guid MFMediaType_Video = new Guid("73646976-0000-0010-8000-00AA00389B71");
        private static readonly Guid MFVideoFormat_RGB32 = new Guid("00000016-0000-0010-8000-00AA00389B71");
        private static readonly Guid IID_IMFMediaSource = new Guid("279a808d-aec7-40c8-9c6b-a6b492c78a66");

        [DllImport("mfplat.dll", ExactSpelling = true)]
        private static extern int MFStartup(uint Version, uint dwFlags);

        [DllImport("mfplat.dll", ExactSpelling = true)]
        private static extern int MFShutdown();

        [DllImport("mfplat.dll", ExactSpelling = true)]
        private static extern int MFCreateAttributes(out IMFAttributes ppMFAttributes, uint cInitialSize);

        [DllImport("mfplat.dll", ExactSpelling = true)]
        private static extern int MFCreateMediaType(out IMFAttributes ppMFType);

        [DllImport("mf.dll", ExactSpelling = true)]
        private static extern int MFEnumDeviceSources(IMFAttributes pAttributes, out IntPtr pppSourceActivate, out uint pcSourceActivate);

        [DllImport("mfreadwrite.dll", ExactSpelling = true)]
        private static extern int MFCreateSourceReaderFromMediaSource(
            [MarshalAs(UnmanagedType.Interface)] IMFMediaSource pMediaSource,
            IMFAttributes pAttributes,
            out IMFSourceReader ppSourceReader);

        [ComImport, Guid("2cd2d921-c447-44a7-a13c-4adabfc247e3"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        private interface IMFAttributes
        {
            [PreserveSig] int GetItem(ref Guid guidKey, IntPtr pValue);
            [PreserveSig] int GetItemType(ref Guid guidKey, out int pType);
            [PreserveSig] int CompareItem(ref Guid guidKey, IntPtr Value, [MarshalAs(UnmanagedType.Bool)] out bool pbResult);
            [PreserveSig] int Compare(IMFAttributes pTheirs, int MatchType, [MarshalAs(UnmanagedType.Bool)] out bool pbResult);
            [PreserveSig] int GetUINT32(ref Guid guidKey, out uint punValue);
            [PreserveSig] int GetUINT64(ref Guid guidKey, out ulong punValue);
            [PreserveSig] int GetDouble(ref Guid guidKey, out double pfValue);
            [PreserveSig] int GetGUID(ref Guid guidKey, out Guid pguidValue);
            [PreserveSig] int GetStringLength(ref Guid guidKey, out uint pcchLength);
            [PreserveSig] int GetString(ref Guid guidKey, [Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pwszValue, uint cchBufSize, out uint pcchLength);
            [PreserveSig] int GetAllocatedString(ref Guid guidKey, [MarshalAs(UnmanagedType.LPWStr)] out string ppwszValue, out uint pcchLength);
            [PreserveSig] int GetBlobSize(ref Guid guidKey, out uint pcbBlobSize);
            [PreserveSig] int GetBlob(ref Guid guidKey, [Out] byte[] pBuf, uint cbBufSize, out uint pcbBlobSize);
            [PreserveSig] int GetAllocatedBlob(ref Guid guidKey, out IntPtr ppBuf, out uint pcbSize);
            [PreserveSig] int GetUnknown(ref Guid guidKey, ref Guid riid, out IntPtr ppv);
            [PreserveSig] int SetItem(ref Guid guidKey, IntPtr Value);
            [PreserveSig] int DeleteItem(ref Guid guidKey);
            [PreserveSig] int DeleteAllItems();
            [PreserveSig] int SetUINT32(ref Guid guidKey, uint unValue);
            [PreserveSig] int SetUINT64(ref Guid guidKey, ulong unValue);
            [PreserveSig] int SetDouble(ref Guid guidKey, double fValue);
            [PreserveSig] int SetGUID(ref Guid guidKey, ref Guid guidValue);
            [PreserveSig] int SetString(ref Guid guidKey, [MarshalAs(UnmanagedType.LPWStr)] string wszValue);
            [PreserveSig] int SetBlob(ref Guid guidKey, [In] byte[] pBuf, uint cbBufSize);
            [PreserveSig] int SetUnknown(ref Guid guidKey, [MarshalAs(UnmanagedType.IUnknown)] object pUnknown);
            [PreserveSig] int LockStore();
            [PreserveSig] int UnlockStore();
            [PreserveSig] int GetCount(out uint pcItems);
            [PreserveSig] int GetItemByIndex(uint unIndex, out Guid pguidKey, IntPtr pValue);
            [PreserveSig] int CopyAllItems(IMFAttributes pDest);
        }

        [ComImport, Guid("7FEE9E9A-4A89-47a6-899C-B6A53A70FB67"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        private interface IMFActivate
        {
            // Inherited IMFAttributes (30 slots)
            [PreserveSig] int GetItem(ref Guid guidKey, IntPtr pValue);
            [PreserveSig] int GetItemType(ref Guid guidKey, out int pType);
            [PreserveSig] int CompareItem(ref Guid guidKey, IntPtr Value, [MarshalAs(UnmanagedType.Bool)] out bool pbResult);
            [PreserveSig] int Compare(IMFAttributes pTheirs, int MatchType, [MarshalAs(UnmanagedType.Bool)] out bool pbResult);
            [PreserveSig] int GetUINT32(ref Guid guidKey, out uint punValue);
            [PreserveSig] int GetUINT64(ref Guid guidKey, out ulong punValue);
            [PreserveSig] int GetDouble(ref Guid guidKey, out double pfValue);
            [PreserveSig] int GetGUID(ref Guid guidKey, out Guid pguidValue);
            [PreserveSig] int GetStringLength(ref Guid guidKey, out uint pcchLength);
            [PreserveSig] int GetString(ref Guid guidKey, [Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pwszValue, uint cchBufSize, out uint pcchLength);
            [PreserveSig] int GetAllocatedString(ref Guid guidKey, [MarshalAs(UnmanagedType.LPWStr)] out string ppwszValue, out uint pcchLength);
            [PreserveSig] int GetBlobSize(ref Guid guidKey, out uint pcbBlobSize);
            [PreserveSig] int GetBlob(ref Guid guidKey, [Out] byte[] pBuf, uint cbBufSize, out uint pcbBlobSize);
            [PreserveSig] int GetAllocatedBlob(ref Guid guidKey, out IntPtr ppBuf, out uint pcbSize);
            [PreserveSig] int GetUnknown(ref Guid guidKey, ref Guid riid, out IntPtr ppv);
            [PreserveSig] int SetItem(ref Guid guidKey, IntPtr Value);
            [PreserveSig] int DeleteItem(ref Guid guidKey);
            [PreserveSig] int DeleteAllItems();
            [PreserveSig] int SetUINT32(ref Guid guidKey, uint unValue);
            [PreserveSig] int SetUINT64(ref Guid guidKey, ulong unValue);
            [PreserveSig] int SetDouble(ref Guid guidKey, double fValue);
            [PreserveSig] int SetGUID(ref Guid guidKey, ref Guid guidValue);
            [PreserveSig] int SetString(ref Guid guidKey, [MarshalAs(UnmanagedType.LPWStr)] string wszValue);
            [PreserveSig] int SetBlob(ref Guid guidKey, [In] byte[] pBuf, uint cbBufSize);
            [PreserveSig] int SetUnknown(ref Guid guidKey, [MarshalAs(UnmanagedType.IUnknown)] object pUnknown);
            [PreserveSig] int LockStore();
            [PreserveSig] int UnlockStore();
            [PreserveSig] int GetCount(out uint pcItems);
            [PreserveSig] int GetItemByIndex(uint unIndex, out Guid pguidKey, IntPtr pValue);
            [PreserveSig] int CopyAllItems(IMFAttributes pDest);

            // IMFActivate (3 slots)
            [PreserveSig] int ActivateObject(ref Guid riid, [MarshalAs(UnmanagedType.Interface)] out IMFMediaSource ppv);
            [PreserveSig] int ShutdownObject();
            [PreserveSig] int DetachObject();
        }

        [ComImport, Guid("279a808d-aec7-40c8-9c6b-a6b492c78a66"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        private interface IMFMediaSource
        {
            // Inherited IMFMediaEventGenerator (4 slots)
            [PreserveSig] int GetEvent(uint dwFlags, out IntPtr ppEvent);
            [PreserveSig] int BeginGetEvent(IntPtr pCallback, IntPtr punkState);
            [PreserveSig] int EndGetEvent(IntPtr pResult, out IntPtr ppEvent);
            [PreserveSig] int QueueEvent(uint met, ref Guid guidExtendedType, int hrStatus, IntPtr pvValue);

            // IMFMediaSource (6 slots)
            [PreserveSig] int GetCharacteristics(out uint pdwCharacteristics);
            [PreserveSig] int CreatePresentationDescriptor(out IntPtr ppPresentationDescriptor);
            [PreserveSig] int Start(IntPtr pPresentationDescriptor, IntPtr pguidTimeFormat, IntPtr pvarStartPosition);
            [PreserveSig] int Stop();
            [PreserveSig] int Pause();
            [PreserveSig] int Shutdown();
        }

        [ComImport, Guid("70ae66f2-c809-4e4f-8915-bdcb406b7993"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        private interface IMFSourceReader
        {
            [PreserveSig] int GetStreamSelection(uint dwStreamIndex, [MarshalAs(UnmanagedType.Bool)] out bool pfSelected);
            [PreserveSig] int SetStreamSelection(uint dwStreamIndex, [MarshalAs(UnmanagedType.Bool)] bool fSelected);
            [PreserveSig] int GetNativeMediaType(uint dwStreamIndex, uint dwMediaTypeIndex, out IMFAttributes ppMediaType);
            [PreserveSig] int GetCurrentMediaType(uint dwStreamIndex, out IMFAttributes ppMediaType);
            [PreserveSig] int SetCurrentMediaType(uint dwStreamIndex, IntPtr pdwReserved, IMFAttributes pMediaType);
            [PreserveSig] int SetCurrentPosition(ref Guid guidTimeFormat, IntPtr varPosition);
            [PreserveSig] int ReadSample(uint dwStreamIndex, uint dwControlFlags, out uint pdwActualStreamIndex, out uint pdwStreamFlags, out long pllTimestamp, out IMFSample ppSample);
            [PreserveSig] int Flush(uint dwStreamIndex);
            [PreserveSig] int GetServiceForStream(uint dwStreamIndex, ref Guid guidService, ref Guid riid, out IntPtr ppvObject);
            [PreserveSig] int GetPresentationAttribute(uint dwStreamIndex, ref Guid guidAttribute, IntPtr pvarAttribute);
        }

        [ComImport, Guid("c40a00f2-b93a-4d80-ae8c-5a1c634f58e4"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        private interface IMFSample
        {
            // Inherited IMFAttributes (30 slots)
            [PreserveSig] int GetItem(ref Guid guidKey, IntPtr pValue);
            [PreserveSig] int GetItemType(ref Guid guidKey, out int pType);
            [PreserveSig] int CompareItem(ref Guid guidKey, IntPtr Value, [MarshalAs(UnmanagedType.Bool)] out bool pbResult);
            [PreserveSig] int Compare(IMFAttributes pTheirs, int MatchType, [MarshalAs(UnmanagedType.Bool)] out bool pbResult);
            [PreserveSig] int GetUINT32(ref Guid guidKey, out uint punValue);
            [PreserveSig] int GetUINT64(ref Guid guidKey, out ulong punValue);
            [PreserveSig] int GetDouble(ref Guid guidKey, out double pfValue);
            [PreserveSig] int GetGUID(ref Guid guidKey, out Guid pguidValue);
            [PreserveSig] int GetStringLength(ref Guid guidKey, out uint pcchLength);
            [PreserveSig] int GetString(ref Guid guidKey, [Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pwszValue, uint cchBufSize, out uint pcchLength);
            [PreserveSig] int GetAllocatedString(ref Guid guidKey, [MarshalAs(UnmanagedType.LPWStr)] out string ppwszValue, out uint pcchLength);
            [PreserveSig] int GetBlobSize(ref Guid guidKey, out uint pcbBlobSize);
            [PreserveSig] int GetBlob(ref Guid guidKey, [Out] byte[] pBuf, uint cbBufSize, out uint pcbBlobSize);
            [PreserveSig] int GetAllocatedBlob(ref Guid guidKey, out IntPtr ppBuf, out uint pcbSize);
            [PreserveSig] int GetUnknown(ref Guid guidKey, ref Guid riid, out IntPtr ppv);
            [PreserveSig] int SetItem(ref Guid guidKey, IntPtr Value);
            [PreserveSig] int DeleteItem(ref Guid guidKey);
            [PreserveSig] int DeleteAllItems();
            [PreserveSig] int SetUINT32(ref Guid guidKey, uint unValue);
            [PreserveSig] int SetUINT64(ref Guid guidKey, ulong unValue);
            [PreserveSig] int SetDouble(ref Guid guidKey, double fValue);
            [PreserveSig] int SetGUID(ref Guid guidKey, ref Guid guidValue);
            [PreserveSig] int SetString(ref Guid guidKey, [MarshalAs(UnmanagedType.LPWStr)] string wszValue);
            [PreserveSig] int SetBlob(ref Guid guidKey, [In] byte[] pBuf, uint cbBufSize);
            [PreserveSig] int SetUnknown(ref Guid guidKey, [MarshalAs(UnmanagedType.IUnknown)] object pUnknown);
            [PreserveSig] int LockStore();
            [PreserveSig] int UnlockStore();
            [PreserveSig] int GetCount(out uint pcItems);
            [PreserveSig] int GetItemByIndex(uint unIndex, out Guid pguidKey, IntPtr pValue);
            [PreserveSig] int CopyAllItems(IMFAttributes pDest);

            // IMFSample (first 9 slots up to ConvertToContiguousBuffer)
            [PreserveSig] int GetSampleFlags(out uint pdwSampleFlags);
            [PreserveSig] int SetSampleFlags(uint dwSampleFlags);
            [PreserveSig] int GetSampleTime(out long phnsSampleTime);
            [PreserveSig] int SetSampleTime(long hnsSampleTime);
            [PreserveSig] int GetSampleDuration(out long phnsSampleDuration);
            [PreserveSig] int SetSampleDuration(long hnsSampleDuration);
            [PreserveSig] int GetBufferCount(out uint pdwBufferCount);
            [PreserveSig] int GetBufferByIndex(uint dwIndex, out IMFMediaBuffer ppBuffer);
            [PreserveSig] int ConvertToContiguousBuffer(out IMFMediaBuffer ppBuffer);
        }

        [ComImport, Guid("045FA593-8799-42b8-BC8D-8968C6453507"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        private interface IMFMediaBuffer
        {
            [PreserveSig] int Lock(out IntPtr ppbBuffer, out uint pcbMaxLength, out uint pcbCurrentLength);
            [PreserveSig] int Unlock();
            [PreserveSig] int GetCurrentLength(out uint pcbCurrentLength);
            [PreserveSig] int SetCurrentLength(uint cbCurrentLength);
            [PreserveSig] int GetMaxLength(out uint pcbMaxLength);
        }

        /// <summary>
        /// Non-invasively lists installed video capture camera names via Media Foundation WITHOUT activating any camera lens or LED.
        /// </summary>
        public static List<string> EnumerateVideoCaptureDeviceNames()
        {
            List<string> names = new List<string>();
            bool started = false;
            IMFAttributes enumAttrs = null;
            IntPtr ppDevices = IntPtr.Zero;
            uint count = 0;

            try
            {
                if (MFStartup(MF_VERSION, MFSTARTUP_NOSOCKET) < 0) return names;
                started = true;

                if (MFCreateAttributes(out enumAttrs, 1) < 0 || enumAttrs == null) return names;
                Guid kType = MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE;
                Guid vVid = MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE_VIDCAP_GUID;
                if (enumAttrs.SetGUID(ref kType, ref vVid) < 0) return names;

                if (MFEnumDeviceSources(enumAttrs, out ppDevices, out count) < 0 || count == 0 || ppDevices == IntPtr.Zero)
                {
                    return names;
                }

                Guid kName = MF_DEVSOURCE_ATTRIBUTE_FRIENDLY_NAME;
                for (uint i = 0; i < count; i++)
                {
                    IntPtr pAct = Marshal.ReadIntPtr(ppDevices, (int)(i * (uint)IntPtr.Size));
                    if (pAct == IntPtr.Zero) continue;
                    IMFActivate act = (IMFActivate)Marshal.GetObjectForIUnknown(pAct);
                    try
                    {
                        StringBuilder sb = new StringBuilder(260);
                        uint cch;
                        if (act.GetString(ref kName, sb, (uint)sb.Capacity, out cch) >= 0 && sb.Length > 0)
                        {
                            names.Add(sb.ToString());
                        }
                        else
                        {
                            names.Add("Video Capture Device #" + i);
                        }
                    }
                    finally
                    {
                        Marshal.ReleaseComObject(act);
                        Marshal.Release(pAct);
                    }
                }
            }
            catch
            {
            }
            finally
            {
                if (ppDevices != IntPtr.Zero) Marshal.FreeCoTaskMem(ppDevices);
                if (enumAttrs != null) Marshal.ReleaseComObject(enumAttrs);
                if (started) { try { MFShutdown(); } catch { } }
            }
            return names;
        }

        public static bool IsInfraredSensorName(string friendlyName)
        {
            if (string.IsNullOrWhiteSpace(friendlyName)) return false;
            string u = " " + friendlyName.Trim().ToUpperInvariant() + " ";
            return u.Contains(" IR ") || u.Contains("INFRARED") || u.Contains("WINDOWS HELLO");
        }

        public static bool TryCaptureWebcamPhotoPng(out byte[] pngBytes, out string selectedCameraName, out string errorDetail)
        {
            pngBytes = null;
            selectedCameraName = "";
            errorDetail = null;

            bool mfStarted = false;
            IMFAttributes enumAttrs = null;
            IntPtr ppDevices = IntPtr.Zero;
            uint count = 0;
            IMFActivate chosenActivate = null;
            IMFMediaSource mediaSource = null;
            IMFAttributes readerAttrs = null;
            IMFSourceReader reader = null;
            IMFAttributes reqType = null;
            IMFAttributes curType = null;

            try
            {
                int hr = MFStartup(MF_VERSION, MFSTARTUP_NOSOCKET);
                if (hr < 0)
                {
                    errorDetail = string.Format(CultureInfo.InvariantCulture, "Media Foundation startup failed (0x{0:X8}).", hr);
                    return false;
                }
                mfStarted = true;

                if (MFCreateAttributes(out enumAttrs, 1) < 0 || enumAttrs == null)
                {
                    errorDetail = "MFCreateAttributes failed.";
                    return false;
                }
                Guid kType = MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE;
                Guid vVid = MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE_VIDCAP_GUID;
                enumAttrs.SetGUID(ref kType, ref vVid);

                hr = MFEnumDeviceSources(enumAttrs, out ppDevices, out count);
                if (hr < 0 || count == 0 || ppDevices == IntPtr.Zero)
                {
                    errorDetail = "No webcam or video capture hardware was detected on this system.";
                    return false;
                }

                // Prefer standard RGB webcams over Windows Hello IR cameras
                int bestIndex = 0;
                string[] devNames = new string[count];
                IMFActivate[] activates = new IMFActivate[count];
                Guid kName = MF_DEVSOURCE_ATTRIBUTE_FRIENDLY_NAME;

                for (uint i = 0; i < count; i++)
                {
                    IntPtr pAct = Marshal.ReadIntPtr(ppDevices, (int)(i * (uint)IntPtr.Size));
                    if (pAct == IntPtr.Zero) continue;
                    activates[i] = (IMFActivate)Marshal.GetObjectForIUnknown(pAct);
                    Marshal.Release(pAct);

                    StringBuilder sb = new StringBuilder(260);
                    uint cch;
                    if (activates[i].GetString(ref kName, sb, (uint)sb.Capacity, out cch) >= 0 && sb.Length > 0)
                        devNames[i] = sb.ToString();
                    else
                        devNames[i] = "Webcam #" + i;
                }

                for (int i = 0; i < (int)count; i++)
                {
                    if (activates[i] != null && !IsInfraredSensorName(devNames[i]))
                    {
                        bestIndex = i;
                        break;
                    }
                }

                chosenActivate = activates[bestIndex];
                selectedCameraName = devNames[bestIndex] ?? "Webcam";
                for (int i = 0; i < (int)count; i++)
                {
                    if (i != bestIndex && activates[i] != null)
                    {
                        try { Marshal.ReleaseComObject(activates[i]); } catch { }
                    }
                }

                Guid iidSource = IID_IMFMediaSource;
                hr = chosenActivate.ActivateObject(ref iidSource, out mediaSource);
                if (hr < 0 || mediaSource == null)
                {
                    errorDetail = string.Format(CultureInfo.InvariantCulture,
                        "Unable to open camera '{0}' (0x{1:X8} — verify Windows Camera Privacy permissions or check if another app has exclusive lock).",
                        selectedCameraName, hr);
                    return false;
                }

                if (MFCreateAttributes(out readerAttrs, 1) >= 0 && readerAttrs != null)
                {
                    Guid kProc = MF_SOURCE_READER_ENABLE_VIDEO_PROCESSING;
                    readerAttrs.SetUINT32(ref kProc, 1);
                }

                hr = MFCreateSourceReaderFromMediaSource(mediaSource, readerAttrs, out reader);
                if (hr < 0 || reader == null)
                {
                    errorDetail = string.Format(CultureInfo.InvariantCulture, "MFCreateSourceReaderFromMediaSource failed (0x{0:X8}).", hr);
                    return false;
                }

                if (MFCreateMediaType(out reqType) < 0 || reqType == null)
                {
                    errorDetail = "MFCreateMediaType failed.";
                    return false;
                }
                Guid kMajor = MF_MT_MAJOR_TYPE;
                Guid vMajor = MFMediaType_Video;
                Guid kSub = MF_MT_SUBTYPE;
                Guid vRgb32 = MFVideoFormat_RGB32;
                reqType.SetGUID(ref kMajor, ref vMajor);
                reqType.SetGUID(ref kSub, ref vRgb32);

                hr = reader.SetCurrentMediaType(MF_SOURCE_READER_FIRST_VIDEO_STREAM, IntPtr.Zero, reqType);
                if (hr < 0)
                {
                    errorDetail = string.Format(CultureInfo.InvariantCulture,
                        "Camera '{0}' could not negotiate RGB32 video pipeline (0x{1:X8}).", selectedCameraName, hr);
                    return false;
                }

                hr = reader.GetCurrentMediaType(MF_SOURCE_READER_FIRST_VIDEO_STREAM, out curType);
                if (hr < 0 || curType == null)
                {
                    errorDetail = "Failed to query active webcam frame dimensions.";
                    return false;
                }

                Guid kSize = MF_MT_FRAME_SIZE;
                ulong packedSize;
                if (curType.GetUINT64(ref kSize, out packedSize) < 0 || packedSize == 0)
                {
                    errorDetail = "Camera reported invalid frame dimensions.";
                    return false;
                }
                int width = (int)(packedSize >> 32);
                int height = (int)(packedSize & 0xFFFFFFFFUL);
                if (width <= 0 || height <= 0 || width > 7680 || height > 4320)
                {
                    errorDetail = "Camera frame dimensions out of bounds: " + width + "x" + height;
                    return false;
                }

                int stride = width * 4;
                Guid kStride = MF_MT_DEFAULT_STRIDE;
                uint rawStride;
                if (curType.GetUINT32(ref kStride, out rawStride) >= 0 && rawStride != 0)
                {
                    stride = unchecked((int)rawStride);
                }

                // Read up to 12 attempts / ~5 non-empty warmup frames so camera auto-exposure & white-balance stabilize
                byte[] latestFrameRowBytes = null;
                int goodFrames = 0;
                for (int attempt = 0; attempt < 14 && goodFrames < 5; attempt++)
                {
                    uint streamIdx;
                    uint flags;
                    long ts;
                    IMFSample sample;
                    hr = reader.ReadSample(MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, out streamIdx, out flags, out ts, out sample);
                    if (hr < 0) break;
                    if (sample == null)
                    {
                        Thread.Sleep(45);
                        continue;
                    }

                    IMFMediaBuffer mediaBuf = null;
                    try
                    {
                        if (sample.ConvertToContiguousBuffer(out mediaBuf) >= 0 && mediaBuf != null)
                        {
                            IntPtr pData;
                            uint maxLen;
                            uint curLen;
                            if (mediaBuf.Lock(out pData, out maxLen, out curLen) >= 0 && pData != IntPtr.Zero)
                            {
                                try
                                {
                                    int absStride = Math.Abs(stride);
                                    int minExpected = absStride * (height - 1) + (width * 4);
                                    if ((int)curLen >= minExpected)
                                    {
                                        byte[] topDown = new byte[width * height * 4];
                                        for (int y = 0; y < height; y++)
                                        {
                                            IntPtr srcRow = stride >= 0
                                                ? IntPtr.Add(pData, y * stride)
                                                : IntPtr.Add(pData, (height - 1 - y) * absStride);
                                            Marshal.Copy(srcRow, topDown, y * width * 4, width * 4);
                                        }
                                        // Ensure opaque alpha channel (RGB32 leaves alpha byte at 0x00 on many UVC drivers)
                                        for (int p = 3; p < topDown.Length; p += 4)
                                        {
                                            topDown[p] = 255;
                                        }
                                        latestFrameRowBytes = topDown;
                                        goodFrames++;
                                    }
                                }
                                finally
                                {
                                    mediaBuf.Unlock();
                                }
                            }
                        }
                    }
                    finally
                    {
                        if (mediaBuf != null) Marshal.ReleaseComObject(mediaBuf);
                        Marshal.ReleaseComObject(sample);
                    }

                    if (goodFrames < 5) Thread.Sleep(45);
                }

                if (latestFrameRowBytes == null)
                {
                    errorDetail = "Camera '" + selectedCameraName + "' opened but delivered no video frames.";
                    return false;
                }

                using (Bitmap bmp = new Bitmap(width, height, PixelFormat.Format32bppArgb))
                {
                    BitmapData bd = bmp.LockBits(new Rectangle(0, 0, width, height), ImageLockMode.WriteOnly, PixelFormat.Format32bppArgb);
                    try
                    {
                        for (int y = 0; y < height; y++)
                        {
                            Marshal.Copy(latestFrameRowBytes, y * width * 4, IntPtr.Add(bd.Scan0, y * bd.Stride), width * 4);
                        }
                    }
                    finally
                    {
                        bmp.UnlockBits(bd);
                    }

                    selectedCameraName = string.Format(CultureInfo.InvariantCulture, "{0} ({1}x{2})", selectedCameraName, width, height);
                    using (MemoryStream ms = new MemoryStream())
                    {
                        bmp.Save(ms, ImageFormat.Png);
                        pngBytes = ms.ToArray();
                        return pngBytes != null && pngBytes.Length > 256;
                    }
                }
            }
            catch (Exception ex)
            {
                errorDetail = "Webcam capture exception: " + ex.Message;
                return false;
            }
            finally
            {
                if (curType != null) { try { Marshal.ReleaseComObject(curType); } catch { } }
                if (reqType != null) { try { Marshal.ReleaseComObject(reqType); } catch { } }
                if (reader != null) { try { Marshal.ReleaseComObject(reader); } catch { } }
                if (readerAttrs != null) { try { Marshal.ReleaseComObject(readerAttrs); } catch { } }
                if (mediaSource != null)
                {
                    try { mediaSource.Shutdown(); } catch { }
                    try { Marshal.ReleaseComObject(mediaSource); } catch { }
                }
                if (chosenActivate != null)
                {
                    try { chosenActivate.ShutdownObject(); } catch { }
                    try { Marshal.ReleaseComObject(chosenActivate); } catch { }
                }
                if (ppDevices != IntPtr.Zero) Marshal.FreeCoTaskMem(ppDevices);
                if (enumAttrs != null) { try { Marshal.ReleaseComObject(enumAttrs); } catch { } }
                if (mfStarted) { try { MFShutdown(); } catch { } }
            }
        }
    }
}
