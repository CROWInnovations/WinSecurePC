using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace WinSecurePC.Core
{
    public sealed class HostPowerAndLockSnapshot
    {
        public DateTime CapturedUtc { get; set; }
        public bool IsScreenLocked { get; set; }
        public int ConsoleSessionId { get; set; }
        public string ScreenLockStateLabel { get; set; } // "LOCKED", "UNLOCKED", "NO_CONSOLE_SESSION"
        public string ScreenDetectionSource { get; set; }
        public bool? IsAcPluggedIn { get; set; } // true = AC Plugged In, false = On Battery, null = Unknown
        public bool HasBattery { get; set; }
        public int? BatteryPercent { get; set; } // 0..100 when measured; null when absent/unknown (never faked)
        public bool IsCharging { get; set; }
        public int? BatteryRemainingSeconds { get; set; }

        public HostPowerAndLockSnapshot()
        {
            CapturedUtc = DateTime.UtcNow;
            ScreenLockStateLabel = "UNLOCKED";
            ScreenDetectionSource = "WTS";
        }

        public string FormatPowerSummary()
        {
            string acPart = !IsAcPluggedIn.HasValue
                ? "Power Source Unknown"
                : (IsAcPluggedIn.Value ? "Plugged In (AC Power)" : "On Battery Power (Unplugged)");

            if (!HasBattery)
            {
                return acPart + " · No Battery Installed";
            }

            string pctPart = BatteryPercent.HasValue
                ? ("Battery " + BatteryPercent.Value.ToString(CultureInfo.InvariantCulture) + "%")
                : "Battery % N/A";

            string stateNote = "";
            if (IsCharging && IsAcPluggedIn == true)
            {
                stateNote = (BatteryPercent.HasValue && BatteryPercent.Value >= 100) ? " (Full)" : " (Charging)";
            }
            else if (IsAcPluggedIn == false && BatteryRemainingSeconds.HasValue && BatteryRemainingSeconds.Value > 0)
            {
                TimeSpan rem = TimeSpan.FromSeconds(BatteryRemainingSeconds.Value);
                stateNote = rem.TotalHours >= 1.0
                    ? string.Format(CultureInfo.InvariantCulture, " (~{0}h {1}m est.)", (int)rem.TotalHours, rem.Minutes)
                    : string.Format(CultureInfo.InvariantCulture, " (~{0}m est.)", Math.Max(1, (int)Math.Round(rem.TotalMinutes)));
            }

            return acPart + " · " + pctPart + stateNote;
        }

        public string FormatScreenLockLabel()
        {
            return IsScreenLocked ? "LOCKED" : (ScreenLockStateLabel == "NO_CONSOLE_SESSION" ? "DISCONNECTED" : "UNLOCKED");
        }

        public string FormatPowerPlugLabel()
        {
            return !IsAcPluggedIn.HasValue
                ? "Power Source Unknown"
                : (IsAcPluggedIn.Value ? "Plugged In (AC Power)" : "On Battery Power (Unplugged)");
        }

        public string FormatBatteryPercentLabel()
        {
            if (!HasBattery) return "No Battery Installed";
            if (!BatteryPercent.HasValue) return "N/A";
            string note = "";
            if (IsCharging && IsAcPluggedIn == true)
            {
                note = BatteryPercent.Value >= 100 ? " (Full)" : " (Charging)";
            }
            return BatteryPercent.Value.ToString(CultureInfo.InvariantCulture) + "%" + note;
        }

        public string FormatCompactScreenAndPowerLine()
        {
            return "Screen: " + FormatScreenLockLabel() + " | " + FormatPowerSummary();
        }

        public string FormatCompactStatusLine()
        {
            return FormatCompactScreenAndPowerLine();
        }
    }

    /// <summary>
    /// Real-time OS Workstation Screen-Lock &amp; AC/Battery Power Monitor.
    /// Works deterministically inside both Session 0 (WinSecurePCService LocalSystem) and Interactive Desktop Sessions:
    /// - Queries Win32 GetSystemPowerStatus (kernel32.dll) for AC Plugged-In vs On-Battery state and exact 0..100% Battery Charge.
    /// - Queries WTSGetActiveConsoleSessionId + WTSSessionInfoEx (wtsapi32.dll) + LogonUI.exe presence on the console session
    ///   (plus OpenInputDesktop fallback when running inside the console session itself) to detect Screen Lock / Unlock transitions.
    /// - Dispatches event-driven notifications on Screen Lock/Unlock, AC Plug/Unplug, and Battery Charge milestones without spamming.
    /// </summary>
    public sealed class HostPowerAndLockMonitor : IDisposable
    {
        [StructLayout(LayoutKind.Sequential)]
        private struct SYSTEM_POWER_STATUS
        {
            public byte ACLineStatus;
            public byte BatteryFlag;
            public byte BatteryLifePercent;
            public byte SystemStatusFlag;
            public int BatteryLifeTime;
            public int BatteryFullLifeTime;
        }

        private const int WTSSessionInfoEx = 25;
        private const int WTS_SESSIONSTATE_LOCK = 0;
        private const int WTS_SESSIONSTATE_UNLOCK = 1;

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetSystemPowerStatus(out SYSTEM_POWER_STATUS sps);

        [DllImport("kernel32.dll")]
        private static extern uint WTSGetActiveConsoleSessionId();

        [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool WTSQuerySessionInformationW(
            IntPtr hServer,
            int sessionId,
            int wtsInfoClass,
            out IntPtr ppBuffer,
            out uint pBytesReturned);

        [DllImport("wtsapi32.dll")]
        private static extern void WTSFreeMemory(IntPtr pMemory);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern IntPtr OpenInputDesktop(uint dwFlags, bool fInherit, uint dwDesiredAccess);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool CloseDesktop(IntPtr hDesktop);

        [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool GetUserObjectInformationW(IntPtr hObj, int nIndex, IntPtr pvInfo, uint nLength, out uint lpnLengthNeeded);

        /// <summary>
        /// Deterministic unit-test probe hook (null in production).
        /// </summary>
        public static Func<HostPowerAndLockSnapshot> TestSnapshotOverride { get; set; }

        private static readonly int[] LowBatteryMilestones = new int[] { 50, 25, 15, 10, 5 };

        private readonly object _sync = new object();
        private readonly Func<CommsAndAlertsConfig> _configProvider;
        private readonly Action<string, string, string> _notificationSink; // (category, headline, body)
        private readonly EventLogStore _logStore;
        private Timer _pollTimer;
        private int _polling;
        private volatile bool _disposed;

        private bool _seededBaseline;
        private HostPowerAndLockSnapshot _lastSnapshot;
        private bool _lastLocked;
        private bool? _lastAcPluggedIn;
        private int _lowestNotifiedBatteryMilestone = 101;
        private bool _notifiedFullChargeOnCurrentCycle;

        public HostPowerAndLockMonitor(
            Func<CommsAndAlertsConfig> configProvider,
            Action<string, string, string> notificationSink,
            EventLogStore logStore,
            bool startBackgroundTimer)
        {
            _configProvider = configProvider;
            _notificationSink = notificationSink;
            _logStore = logStore;

            EvaluateTransitionOnce();

            if (startBackgroundTimer)
            {
                _pollTimer = new Timer(delegate { PollTick(); }, null, 4000, 4000);
            }
        }

        public HostPowerAndLockSnapshot GetLatestSnapshot()
        {
            lock (_sync)
            {
                if (_lastSnapshot != null && (DateTime.UtcNow - _lastSnapshot.CapturedUtc).TotalSeconds < 3.0)
                {
                    return _lastSnapshot;
                }
            }
            return QueryLiveHostState();
        }

        public static HostPowerAndLockSnapshot QueryLiveHostState()
        {
            Func<HostPowerAndLockSnapshot> hook = TestSnapshotOverride;
            if (hook != null)
            {
                HostPowerAndLockSnapshot simulated = hook();
                if (simulated != null) return simulated;
            }

            HostPowerAndLockSnapshot snap = new HostPowerAndLockSnapshot
            {
                CapturedUtc = DateTime.UtcNow
            };

            // 1. Measured AC Line & Battery Charge via kernel32!GetSystemPowerStatus
            try
            {
                SYSTEM_POWER_STATUS sps;
                if (GetSystemPowerStatus(out sps))
                {
                    if (sps.ACLineStatus == 1) snap.IsAcPluggedIn = true;
                    else if (sps.ACLineStatus == 0) snap.IsAcPluggedIn = false;
                    else snap.IsAcPluggedIn = null;

                    bool noBatteryFlag = (sps.BatteryFlag & 128) != 0 || sps.BatteryFlag == 255;
                    snap.HasBattery = !noBatteryFlag;
                    if (snap.HasBattery && sps.BatteryLifePercent <= 100)
                    {
                        snap.BatteryPercent = (int)sps.BatteryLifePercent;
                    }
                    snap.IsCharging = snap.HasBattery &&
                                      (((sps.BatteryFlag & 8) != 0) ||
                                       (snap.IsAcPluggedIn == true && snap.BatteryPercent.HasValue && snap.BatteryPercent.Value < 100));
                    if (sps.BatteryLifeTime > 0)
                    {
                        snap.BatteryRemainingSeconds = sps.BatteryLifeTime;
                    }
                }
            }
            catch { }

            // 2. Measured Console Workstation Screen Lock State (Session-0 & Session-1 compatible)
            try
            {
                uint rawConsoleSess = WTSGetActiveConsoleSessionId();
                if (rawConsoleSess == 0xFFFFFFFF || rawConsoleSess > 65535)
                {
                    snap.ConsoleSessionId = -1;
                    snap.IsScreenLocked = true;
                    snap.ScreenLockStateLabel = "NO_CONSOLE_SESSION";
                    snap.ScreenDetectionSource = "WTSConsoleDisconnected";
                    return snap;
                }

                int consoleSess = (int)rawConsoleSess;
                snap.ConsoleSessionId = consoleSess;

                bool logonUiPresent = IsLogonUiRunningInSession(consoleSess);
                bool? wtsLocked = TryQueryWtsSessionLockFlag(consoleSess);

                int mySession = -1;
                try { mySession = Process.GetCurrentProcess().SessionId; } catch { }
                bool? deskLocked = (mySession > 0 && mySession == consoleSess) ? TryProbeCurrentSessionDesktopLocked() : null;

                if (logonUiPresent)
                {
                    snap.IsScreenLocked = true;
                    snap.ScreenLockStateLabel = "LOCKED";
                    snap.ScreenDetectionSource = "LogonUI";
                }
                else if (deskLocked.HasValue && deskLocked.Value)
                {
                    snap.IsScreenLocked = true;
                    snap.ScreenLockStateLabel = "LOCKED";
                    snap.ScreenDetectionSource = "WinlogonDesktop";
                }
                else if (wtsLocked.HasValue && wtsLocked.Value)
                {
                    snap.IsScreenLocked = true;
                    snap.ScreenLockStateLabel = "LOCKED";
                    snap.ScreenDetectionSource = "WTSSessionInfoEx";
                }
                else
                {
                    snap.IsScreenLocked = false;
                    snap.ScreenLockStateLabel = "UNLOCKED";
                    snap.ScreenDetectionSource = wtsLocked.HasValue ? "WTSSessionInfoEx" : "ConsoleActive";
                }
            }
            catch
            {
                snap.IsScreenLocked = false;
                snap.ScreenLockStateLabel = "UNLOCKED";
            }

            return snap;
        }

        private static bool IsLogonUiRunningInSession(int targetSessionId)
        {
            Process[] procs = null;
            try
            {
                procs = Process.GetProcessesByName("LogonUI");
                if (procs == null || procs.Length == 0) return false;
                for (int i = 0; i < procs.Length; i++)
                {
                    try
                    {
                        if (procs[i] != null && procs[i].SessionId == targetSessionId)
                        {
                            return true;
                        }
                    }
                    catch
                    {
                        // Access denied on LogonUI in SYSTEM desktop while running non-elevated means LogonUI IS active!
                        return true;
                    }
                }
            }
            catch { }
            finally
            {
                if (procs != null)
                {
                    for (int i = 0; i < procs.Length; i++)
                    {
                        if (procs[i] != null)
                        {
                            try { procs[i].Dispose(); } catch { }
                        }
                    }
                }
            }
            return false;
        }

        private static bool? TryQueryWtsSessionLockFlag(int sessionId)
        {
            if (sessionId <= 0) return null;
            IntPtr buf = IntPtr.Zero;
            uint bytes = 0;
            try
            {
                if (!WTSQuerySessionInformationW(IntPtr.Zero, sessionId, WTSSessionInfoEx, out buf, out bytes) ||
                    buf == IntPtr.Zero || bytes < 24)
                {
                    return null;
                }
                // WTSINFOEXW: Level (DWORD @ 0), Reserved (DWORD @ 4), WTSINFOEX_LEVEL1_W starts @ 8:
                // SessionId (DWORD @ 8), SessionState (DWORD @ 12), SessionFlags (LONG @ 16)
                int level = Marshal.ReadInt32(buf, 0);
                if (level != 1) return null;
                int sessionFlags = Marshal.ReadInt32(buf, 16);
                // On Windows 8 / 10 / 11 / Server 2012+, WTS_SESSIONSTATE_LOCK == 0, WTS_SESSIONSTATE_UNLOCK == 1
                if (Environment.OSVersion.Version.Major > 6 ||
                    (Environment.OSVersion.Version.Major == 6 && Environment.OSVersion.Version.Minor >= 2))
                {
                    if (sessionFlags == WTS_SESSIONSTATE_LOCK) return true;
                    if (sessionFlags == WTS_SESSIONSTATE_UNLOCK) return false;
                }
            }
            catch { }
            finally
            {
                if (buf != IntPtr.Zero)
                {
                    try { WTSFreeMemory(buf); } catch { }
                }
            }
            return null;
        }

        private static bool? TryProbeCurrentSessionDesktopLocked()
        {
            IntPtr hDesk = IntPtr.Zero;
            try
            {
                hDesk = OpenInputDesktop(0, false, 0x0100);
                if (hDesk == IntPtr.Zero)
                {
                    // OpenInputDesktop fails from user process when Winlogon secure lock desktop owns input
                    return true;
                }
                uint needed = 0;
                GetUserObjectInformationW(hDesk, 2, IntPtr.Zero, 0, out needed);
                int alloc = (int)Math.Max(64u, Math.Min(1024u, needed));
                IntPtr nameBuf = Marshal.AllocHGlobal(alloc);
                try
                {
                    if (GetUserObjectInformationW(hDesk, 2, nameBuf, (uint)alloc, out needed))
                    {
                        string deskName = Marshal.PtrToStringUni(nameBuf) ?? "";
                        if (string.Equals(deskName, "Winlogon", StringComparison.OrdinalIgnoreCase))
                        {
                            return true;
                        }
                        if (string.Equals(deskName, "Default", StringComparison.OrdinalIgnoreCase))
                        {
                            return false;
                        }
                    }
                }
                finally
                {
                    Marshal.FreeHGlobal(nameBuf);
                }
            }
            catch { }
            finally
            {
                if (hDesk != IntPtr.Zero)
                {
                    try { CloseDesktop(hDesk); } catch { }
                }
            }
            return null;
        }

        private void PollTick()
        {
            if (_disposed) return;
            if (Interlocked.Exchange(ref _polling, 1) == 1) return;
            try
            {
                EvaluateTransitionOnce();
            }
            catch { }
            finally
            {
                Interlocked.Exchange(ref _polling, 0);
            }
        }

        public void EvaluateTransitionOnce()
        {
            HostPowerAndLockSnapshot cur = QueryLiveHostState();
            CommsAndAlertsConfig cfg = _configProvider != null ? _configProvider() : null;
            bool lockNotifyOn = cfg == null || cfg.EnableScreenLockNotifications;
            bool powerNotifyOn = cfg == null || cfg.EnablePowerStatusNotifications;

            List<Tuple<string, string, string>> pendingAlerts = new List<Tuple<string, string, string>>();
            string nowUtcText = cur.CapturedUtc.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture) + "Z";

            lock (_sync)
            {
                _lastSnapshot = cur;
                if (!_seededBaseline)
                {
                    _seededBaseline = true;
                    _lastLocked = cur.IsScreenLocked;
                    _lastAcPluggedIn = cur.IsAcPluggedIn;
                    if (cur.IsAcPluggedIn == false && cur.BatteryPercent.HasValue)
                    {
                        _lowestNotifiedBatteryMilestone = NextActiveMilestoneFloor(cur.BatteryPercent.Value);
                    }
                    else
                    {
                        _lowestNotifiedBatteryMilestone = 101;
                    }
                    _notifiedFullChargeOnCurrentCycle = (cur.IsAcPluggedIn == true && cur.BatteryPercent.HasValue && cur.BatteryPercent.Value >= 100);
                    return;
                }

                // 1. Screen Lock / Unlock Transition
                if (cur.IsScreenLocked != _lastLocked)
                {
                    _lastLocked = cur.IsScreenLocked;
                    string headline = cur.IsScreenLocked
                        ? "Workstation Screen LOCKED"
                        : "Workstation Screen UNLOCKED";
                    string body =
                        "Screen State:  " + (cur.IsScreenLocked ? "LOCKED" : "UNLOCKED (Active Desktop)") +
                        (cur.ConsoleSessionId >= 0 ? (" (Console Session " + cur.ConsoleSessionId + ")") : "") + "\n" +
                        "Power Status:  " + cur.FormatPowerSummary() + "\n" +
                        "Timestamp UTC: " + nowUtcText;

                    if (_logStore != null)
                    {
                        _logStore.AppendAppLog("INFO", "host-screen-lock", headline + " — " + cur.FormatPowerSummary());
                    }
                    if (lockNotifyOn)
                    {
                        pendingAlerts.Add(new Tuple<string, string, string>("SCREEN_LOCK", headline, body));
                    }
                }

                // 2. AC Power Plugged-In <-> On Battery Transition
                if (_lastAcPluggedIn.HasValue && cur.IsAcPluggedIn.HasValue && cur.IsAcPluggedIn.Value != _lastAcPluggedIn.Value)
                {
                    _lastAcPluggedIn = cur.IsAcPluggedIn;
                    bool nowAc = cur.IsAcPluggedIn.Value;
                    if (nowAc)
                    {
                        _lowestNotifiedBatteryMilestone = 101;
                        _notifiedFullChargeOnCurrentCycle = (cur.BatteryPercent.HasValue && cur.BatteryPercent.Value >= 100);
                    }
                    else
                    {
                        _notifiedFullChargeOnCurrentCycle = false;
                        _lowestNotifiedBatteryMilestone = cur.BatteryPercent.HasValue
                            ? NextActiveMilestoneFloor(cur.BatteryPercent.Value)
                            : 101;
                    }

                    string pHeadline = nowAc
                        ? ("AC Power Plugged In" + (cur.BatteryPercent.HasValue ? (" (Battery " + cur.BatteryPercent.Value + "%)") : ""))
                        : ("Running on Battery Power — AC Unplugged" + (cur.BatteryPercent.HasValue ? (" (Battery " + cur.BatteryPercent.Value + "%)") : ""));
                    string pBody =
                        "Power State:   " + cur.FormatPowerSummary() + "\n" +
                        "Screen State:  " + (cur.IsScreenLocked ? "LOCKED" : "UNLOCKED") + "\n" +
                        "Timestamp UTC: " + nowUtcText;

                    if (_logStore != null)
                    {
                        _logStore.AppendAppLog("INFO", "host-power", pHeadline);
                    }
                    if (powerNotifyOn)
                    {
                        pendingAlerts.Add(new Tuple<string, string, string>("POWER_STATE", pHeadline, pBody));
                    }
                }
                else if (!_lastAcPluggedIn.HasValue && cur.IsAcPluggedIn.HasValue)
                {
                    _lastAcPluggedIn = cur.IsAcPluggedIn;
                }

                // 3. Battery Charge % Milestones (Low-Battery steps while unplugged: 50%, 25%, 15%, 10%, 5%; Full 100% when charging)
                if (cur.HasBattery && cur.BatteryPercent.HasValue)
                {
                    int pct = cur.BatteryPercent.Value;
                    if (cur.IsAcPluggedIn == false)
                    {
                        // Evaluate from lowest (most urgent) milestone upward so a multi-milestone drop (e.g. waking from sleep at 24%)
                        // fires a single accurate notification for the lowest crossed threshold without double-firing higher thresholds on the next tick.
                        for (int i = LowBatteryMilestones.Length - 1; i >= 0; i--)
                        {
                            int ms = LowBatteryMilestones[i];
                            if (pct <= ms && _lowestNotifiedBatteryMilestone > ms)
                            {
                                _lowestNotifiedBatteryMilestone = ms;
                                string bHeadline = string.Format(CultureInfo.InvariantCulture,
                                    "Battery Charge at {0}% (On Battery Power)", pct);
                                string bBody =
                                    "Power State:   " + cur.FormatPowerSummary() + "\n" +
                                    "Threshold:     <= " + ms.ToString(CultureInfo.InvariantCulture) + "% Battery Charge\n" +
                                    "Screen State:  " + (cur.IsScreenLocked ? "LOCKED" : "UNLOCKED") + "\n" +
                                    "Timestamp UTC: " + nowUtcText;
                                if (_logStore != null)
                                {
                                    _logStore.AppendAppLog(pct <= 15 ? "WARN" : "INFO", "host-battery", bHeadline);
                                }
                                if (powerNotifyOn)
                                {
                                    pendingAlerts.Add(new Tuple<string, string, string>("BATTERY_LEVEL", bHeadline, bBody));
                                }
                                break;
                            }
                        }
                    }
                    else if (cur.IsAcPluggedIn == true)
                    {
                        if (pct >= 100 && !_notifiedFullChargeOnCurrentCycle)
                        {
                            _notifiedFullChargeOnCurrentCycle = true;
                            string fullHeadline = "Battery Fully Charged (100% · AC Power Plugged In)";
                            string fullBody =
                                "Power State:   " + cur.FormatPowerSummary() + "\n" +
                                "Screen State:  " + (cur.IsScreenLocked ? "LOCKED" : "UNLOCKED") + "\n" +
                                "Timestamp UTC: " + nowUtcText;
                            if (_logStore != null)
                            {
                                _logStore.AppendAppLog("INFO", "host-battery", fullHeadline);
                            }
                            if (powerNotifyOn)
                            {
                                pendingAlerts.Add(new Tuple<string, string, string>("BATTERY_FULL", fullHeadline, fullBody));
                            }
                        }
                        else if (pct <= 96)
                        {
                            // Hysteresis: re-arm 100% notification only after battery drops to <=96%
                            _notifiedFullChargeOnCurrentCycle = false;
                        }
                    }
                }
            }

            if (_notificationSink != null)
            {
                for (int i = 0; i < pendingAlerts.Count; i++)
                {
                    Tuple<string, string, string> item = pendingAlerts[i];
                    try { _notificationSink(item.Item1, item.Item2, item.Item3); } catch { }
                }
            }
        }

        private static int NextActiveMilestoneFloor(int currentPct)
        {
            // Prevent firing already-passed milestones on initial unplug (e.g. if unplugged at 42%, next milestone to fire is 25%, not 50%)
            for (int i = 0; i < LowBatteryMilestones.Length; i++)
            {
                if (currentPct > LowBatteryMilestones[i])
                {
                    return i == 0 ? 101 : LowBatteryMilestones[i - 1];
                }
            }
            return LowBatteryMilestones[LowBatteryMilestones.Length - 1];
        }

        public void Dispose()
        {
            _disposed = true;
            Timer t = _pollTimer;
            _pollTimer = null;
            if (t != null)
            {
                try { t.Dispose(); } catch { }
            }
        }
    }
}
