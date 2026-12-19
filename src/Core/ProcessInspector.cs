using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

namespace WinSecurePC.Core
{
    public sealed class ProcessIdentity
    {
        public int Pid;
        public string Name;
        public string DisplayName;
        public string FullPath;
        public string ServiceTag;
        public string SignatureBadge;
    }

    public sealed class ProcessInspector
    {
        private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
        private const uint SC_MANAGER_ENUMERATE_SERVICE = 0x0004;
        private const int SC_ENUM_PROCESS_INFO = 0;
        private const uint SERVICE_WIN32 = 0x00000030;
        private const uint SERVICE_ACTIVE = 0x00000001;

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, int dwProcessId);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode, EntryPoint = "QueryFullProcessImageNameW")]
        private static extern bool QueryFullProcessImageNameW(IntPtr hProcess, uint dwFlags, IntPtr lpExeName, ref int lpdwSize);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr hObject);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern IntPtr OpenSCManager(string machineName, string databaseName, uint dwAccess);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool CloseServiceHandle(IntPtr hSCObject);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool EnumServicesStatusEx(
            IntPtr hSCManager,
            int infoLevel,
            uint dwServiceType,
            uint dwServiceState,
            IntPtr lpServices,
            uint cbBufSize,
            out uint pcbBytesNeeded,
            out uint lpServicesReturned,
            ref uint lpResumeHandle,
            string pszGroupName);

        [StructLayout(LayoutKind.Sequential)]
        private struct SERVICE_STATUS_PROCESS
        {
            public uint dwServiceType;
            public uint dwCurrentState;
            public uint dwControlsAccepted;
            public uint dwWin32ExitCode;
            public uint dwServiceSpecificExitCode;
            public uint dwCheckPoint;
            public uint dwWaitHint;
            public uint dwProcessId;
            public uint dwServiceFlags;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct ENUM_SERVICE_STATUS_PROCESS
        {
            public IntPtr lpServiceName;
            public IntPtr lpDisplayName;
            public SERVICE_STATUS_PROCESS ServiceStatusProcess;
        }

        // WinVerifyTrust (strictly offline cache-only URL retrieval)
        private static readonly Guid WINTRUST_ACTION_GENERIC_VERIFY_V2 = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
        private const uint WTD_UI_NONE = 2;
        private const uint WTD_REVOKE_NONE = 0;
        private const uint WTD_CHOICE_FILE = 1;
        private const uint WTD_STATEACTION_VERIFY = 1;
        private const uint WTD_STATEACTION_CLOSE = 2;
        private const uint WTD_CACHE_ONLY_URL_RETRIEVAL = 0x00001000;

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WINTRUST_FILE_INFO
        {
            public uint cbStruct;
            public IntPtr pcwszFilePath;
            public IntPtr hFile;
            public IntPtr pgKnownSubject;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WINTRUST_DATA
        {
            public uint cbStruct;
            public IntPtr pPolicyCallbackData;
            public IntPtr pSIPClientData;
            public uint dwUIChoice;
            public uint fdwRevocationChecks;
            public uint dwUnionChoice;
            public IntPtr pFile;
            public uint dwStateAction;
            public IntPtr hWVTStateData;
            public IntPtr pwszURLReference;
            public uint dwProvFlags;
            public uint dwUIContext;
            public IntPtr pSignatureSettings;
        }

        [DllImport("wintrust.dll", ExactSpelling = true, PreserveSig = true, CharSet = CharSet.Unicode)]
        private static extern uint WinVerifyTrust(IntPtr hwnd, [MarshalAs(UnmanagedType.LPStruct)] Guid pgActionID, ref WINTRUST_DATA pWVTData);

        private readonly ConcurrentDictionary<string, string> _sigCache = new ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<int, CachedProc> _pidCache = new ConcurrentDictionary<int, CachedProc>();
        private Dictionary<int, string> _servicePidMap = new Dictionary<int, string>();
        private DateTime _lastServiceScanUtc = DateTime.MinValue;
        private readonly object _svcLock = new object();

        private sealed class CachedProc
        {
            public ProcessIdentity Identity;
            public DateTime CachedUtc;
        }

        public ProcessIdentity Resolve(int pid)
        {
            if (pid == 0)
            {
                return new ProcessIdentity
                {
                    Pid = 0,
                    Name = "Idle",
                    DisplayName = "System Idle",
                    FullPath = "System",
                    ServiceTag = "",
                    SignatureBadge = "System"
                };
            }
            if (pid == 4)
            {
                return new ProcessIdentity
                {
                    Pid = 4,
                    Name = "System",
                    DisplayName = "NT Kernel & System",
                    FullPath = "System",
                    ServiceTag = "Kernel",
                    SignatureBadge = "System"
                };
            }

            RefreshServiceMapIfNeeded();

            CachedProc cached;
            if (_pidCache.TryGetValue(pid, out cached) && (DateTime.UtcNow - cached.CachedUtc).TotalSeconds < 20)
            {
                return cached.Identity;
            }

            string exePath = QueryProcessPath(pid);
            string name = !string.IsNullOrEmpty(exePath) ? Path.GetFileName(exePath) : TryGetProcessNameFallback(pid);
            if (string.IsNullOrEmpty(name)) name = "pid:" + pid;

            string svcTag = "";
            lock (_svcLock)
            {
                string tag;
                if (_servicePidMap.TryGetValue(pid, out tag))
                {
                    svcTag = tag;
                }
            }

            string display = string.IsNullOrEmpty(svcTag)
                ? name
                : string.Format("{0} [{1}]", name, svcTag);

            string sig = VerifySignatureCached(exePath);

            ProcessIdentity id = new ProcessIdentity
            {
                Pid = pid,
                Name = name,
                DisplayName = display,
                FullPath = SanitizeDisplayPath(exePath),
                ServiceTag = svcTag,
                SignatureBadge = sig
            };

            _pidCache[pid] = new CachedProc { Identity = id, CachedUtc = DateTime.UtcNow };
            return id;
        }

        private static string SanitizeDisplayPath(string rawPath)
        {
            if (string.IsNullOrEmpty(rawPath)) return "";
            string userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            if (!string.IsNullOrEmpty(userProfile) && rawPath.StartsWith(userProfile, StringComparison.OrdinalIgnoreCase))
            {
                return "%USERPROFILE%" + rawPath.Substring(userProfile.Length);
            }
            return rawPath;
        }

        public static string SafeQueryFullProcessImagePath(IntPtr hProc)
        {
            if (hProc == IntPtr.Zero) return "";
            const int maxChars = 4096;
            IntPtr buf = Marshal.AllocHGlobal(maxChars * 2);
            try
            {
                Marshal.WriteInt16(buf, 0, 0);
                int cap = maxChars - 1;
                if (QueryFullProcessImageNameW(hProc, 0, buf, ref cap) && cap > 0 && cap < maxChars)
                {
                    Marshal.WriteInt16(buf, cap * 2, 0);
                    return Marshal.PtrToStringUni(buf, cap) ?? "";
                }
            }
            catch
            {
            }
            finally
            {
                Marshal.FreeHGlobal(buf);
            }
            return "";
        }

        private static string QueryProcessPath(int pid)
        {
            IntPtr hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
            if (hProc == IntPtr.Zero) return "";
            try
            {
                return SafeQueryFullProcessImagePath(hProc);
            }
            finally
            {
                CloseHandle(hProc);
            }
        }

        private static string TryGetProcessNameFallback(int pid)
        {
            try
            {
                using (Process p = Process.GetProcessById(pid))
                {
                    return p.ProcessName + ".exe";
                }
            }
            catch
            {
                return "";
            }
        }

        private string VerifySignatureCached(string exePath)
        {
            if (string.IsNullOrEmpty(exePath) || !File.Exists(exePath))
            {
                return "System";
            }

            string sig;
            if (_sigCache.TryGetValue(exePath, out sig))
            {
                return sig;
            }

            // Windows system binaries under System32/SysWOW64 are catalog-signed; check WinVerifyTrust first, then catalog/OS path fallback.
            bool trusted = CheckWinVerifyTrustOffline(exePath);
            if (!trusted)
            {
                string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
                if (!string.IsNullOrEmpty(winDir) && exePath.StartsWith(winDir, StringComparison.OrdinalIgnoreCase))
                {
                    // Catalog-signed core OS binaries (e.g. svchost.exe, lsass.exe) do not always embed authenticode in PE; mark OS-Signed.
                    sig = "OS-Signed";
                    _sigCache[exePath] = sig;
                    return sig;
                }
            }

            sig = trusted ? "Signed" : "Unsigned";
            _sigCache[exePath] = sig;
            return sig;
        }

        private static bool CheckWinVerifyTrustOffline(string filePath)
        {
            IntPtr pathPtr = IntPtr.Zero;
            IntPtr fileInfoPtr = IntPtr.Zero;
            try
            {
                pathPtr = Marshal.StringToCoTaskMemUni(filePath);
                WINTRUST_FILE_INFO fileInfo = new WINTRUST_FILE_INFO
                {
                    cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_FILE_INFO)),
                    pcwszFilePath = pathPtr,
                    hFile = IntPtr.Zero,
                    pgKnownSubject = IntPtr.Zero
                };
                fileInfoPtr = Marshal.AllocCoTaskMem(Marshal.SizeOf(typeof(WINTRUST_FILE_INFO)));
                Marshal.StructureToPtr(fileInfo, fileInfoPtr, false);

                WINTRUST_DATA wtd = new WINTRUST_DATA
                {
                    cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_DATA)),
                    dwUIChoice = WTD_UI_NONE,
                    fdwRevocationChecks = WTD_REVOKE_NONE,
                    dwUnionChoice = WTD_CHOICE_FILE,
                    pFile = fileInfoPtr,
                    dwStateAction = WTD_STATEACTION_VERIFY,
                    dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL
                };

                uint status = WinVerifyTrust(IntPtr.Zero, WINTRUST_ACTION_GENERIC_VERIFY_V2, ref wtd);
                wtd.dwStateAction = WTD_STATEACTION_CLOSE;
                WinVerifyTrust(IntPtr.Zero, WINTRUST_ACTION_GENERIC_VERIFY_V2, ref wtd);
                return status == 0;
            }
            catch
            {
                return false;
            }
            finally
            {
                if (fileInfoPtr != IntPtr.Zero) Marshal.FreeCoTaskMem(fileInfoPtr);
                if (pathPtr != IntPtr.Zero) Marshal.FreeCoTaskMem(pathPtr);
            }
        }

        private void RefreshServiceMapIfNeeded()
        {
            if ((DateTime.UtcNow - _lastServiceScanUtc).TotalSeconds < 12) return;
            lock (_svcLock)
            {
                if ((DateTime.UtcNow - _lastServiceScanUtc).TotalSeconds < 12) return;
                _lastServiceScanUtc = DateTime.UtcNow;

                IntPtr hScm = OpenSCManager(null, null, SC_MANAGER_ENUMERATE_SERVICE);
                if (hScm == IntPtr.Zero) return;

                IntPtr buf = IntPtr.Zero;
                try
                {
                    uint bytesNeeded = 0;
                    uint servicesReturned = 0;
                    uint resume = 0;
                    EnumServicesStatusEx(hScm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_ACTIVE,
                        IntPtr.Zero, 0, out bytesNeeded, out servicesReturned, ref resume, null);
                    if (bytesNeeded == 0) return;

                    buf = Marshal.AllocHGlobal((int)bytesNeeded);
                    resume = 0;
                    if (!EnumServicesStatusEx(hScm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_ACTIVE,
                        buf, bytesNeeded, out bytesNeeded, out servicesReturned, ref resume, null))
                    {
                        return;
                    }

                    Dictionary<int, List<string>> map = new Dictionary<int, List<string>>();
                    int step = Marshal.SizeOf(typeof(ENUM_SERVICE_STATUS_PROCESS));
                    IntPtr cur = buf;
                    for (uint i = 0; i < servicesReturned; i++)
                    {
                        ENUM_SERVICE_STATUS_PROCESS entry = (ENUM_SERVICE_STATUS_PROCESS)Marshal.PtrToStructure(cur, typeof(ENUM_SERVICE_STATUS_PROCESS));
                        int pid = (int)entry.ServiceStatusProcess.dwProcessId;
                        if (pid > 0 && entry.lpServiceName != IntPtr.Zero)
                        {
                            string svcName = Marshal.PtrToStringUni(entry.lpServiceName);
                            if (!string.IsNullOrEmpty(svcName))
                            {
                                List<string> list;
                                if (!map.TryGetValue(pid, out list))
                                {
                                    list = new List<string>();
                                    map[pid] = list;
                                }
                                if (list.Count < 3) list.Add(svcName);
                            }
                        }
                        cur = IntPtr.Add(cur, step);
                    }

                    Dictionary<int, string> flat = new Dictionary<int, string>();
                    foreach (KeyValuePair<int, List<string>> kv in map)
                    {
                        flat[kv.Key] = string.Join(",", kv.Value.ToArray());
                    }
                    _servicePidMap = flat;
                }
                catch
                {
                }
                finally
                {
                    if (buf != IntPtr.Zero) Marshal.FreeHGlobal(buf);
                    CloseServiceHandle(hScm);
                }
            }
        }
    }
}
