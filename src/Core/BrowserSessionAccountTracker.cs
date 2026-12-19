using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;
using System.Web.Script.Serialization;

namespace WinSecurePC.Core
{
    public sealed class BrowserProfileAccountInfo
    {
        public string UniqueId { get; set; }
        public string BrowserExe { get; set; }
        public string BrowserDisplayName { get; set; }
        public string WindowsUser { get; set; }
        public string UserDataDir { get; set; }
        public string ProfileDir { get; set; }
        public string ProfileFolderKey { get; set; }
        public string ProfileDisplayName { get; set; }
        public string PrimaryAccountEmail { get; set; }
        public string GaiaFullName { get; set; }
        public List<string> AllSignedInEmails { get; set; }
        public string HistoryDbPath { get; set; }
        public bool IsFirefox { get; set; }
        public DateTime LastActivityUtc { get; set; }

        public BrowserProfileAccountInfo()
        {
            AllSignedInEmails = new List<string>();
        }

        public string FormatShortBadge(string overrideEmail)
        {
            string email = !string.IsNullOrEmpty(overrideEmail) ? overrideEmail : PrimaryAccountEmail;
            string pName = !string.IsNullOrEmpty(ProfileDisplayName) ? ProfileDisplayName : ProfileFolderKey;
            if (!string.IsNullOrEmpty(email))
            {
                if (!string.IsNullOrEmpty(pName) &&
                    !string.Equals(pName, email, StringComparison.OrdinalIgnoreCase))
                {
                    return pName + " · " + email;
                }
                return email;
            }
            if (!string.IsNullOrEmpty(pName) &&
                !string.Equals(pName, ProfileFolderKey, StringComparison.OrdinalIgnoreCase))
            {
                return ProfileFolderKey + " · " + pName;
            }
            return !string.IsNullOrEmpty(ProfileFolderKey) ? ProfileFolderKey : "Default";
        }

        public string FormatTableAccountDisplay(string overrideEmail)
        {
            string shortBrowser = BrowserDisplayName ?? BrowserExe ?? "Browser";
            if (shortBrowser.StartsWith("Google ", StringComparison.OrdinalIgnoreCase))
                shortBrowser = "Chrome";
            else if (shortBrowser.StartsWith("Microsoft ", StringComparison.OrdinalIgnoreCase))
                shortBrowser = "Edge";
            else if (shortBrowser.StartsWith("Mozilla ", StringComparison.OrdinalIgnoreCase))
                shortBrowser = "Firefox";
            else if (shortBrowser.StartsWith("Brave", StringComparison.OrdinalIgnoreCase))
                shortBrowser = "Brave";

            return shortBrowser + " · " + FormatShortBadge(overrideEmail);
        }
    }

    public sealed class BrowserAttributedVisit
    {
        public string BrowserExe { get; set; }
        public string BrowserDisplayName { get; set; }
        public string ProfileUniqueId { get; set; }
        public string ProfileFolderKey { get; set; }
        public string ProfileDisplayName { get; set; }
        public string ProfileDir { get; set; }
        public string ResolvedAccountEmail { get; set; }
        public string ShortBadge { get; set; }
        public string TableAccountDisplay { get; set; }
        public string Url { get; set; }
        public string Host { get; set; }
        public string Title { get; set; }
        public DateTime VisitUtc { get; set; }
        public DateTime VisitLocal { get; set; }
        public bool IsFromQuicState { get; set; }
    }

    /// <summary>
    /// Discovers all Chromium (Chrome, Edge, Brave, Vivaldi) and Firefox profiles across all Windows user folders,
    /// maps each profile to its display name and signed-in Google / Microsoft / Firefox Sync account(s) (including
    /// /u/N/ and authuser= MultiLogin resolution), reads hot-journaled SQLite History & Network Persistent State
    /// without missing locked active windows, and correlates QUIC (UDP/443) & HTTPS browser flows per account.
    /// </summary>
    public sealed class BrowserSessionAccountTracker
    {
        private const int SQLITE_OPEN_READONLY = 0x00000001;
        private const int SQLITE_OPEN_READWRITE = 0x00000002;
        private const int SQLITE_OPEN_URI = 0x00000040;
        private const int SQLITE_ROW = 100;

        [DllImport("winsqlite3.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern int sqlite3_open_v2(byte[] filenameUtf8, out IntPtr ppDb, int flags, IntPtr zVfs);

        [DllImport("winsqlite3.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern int sqlite3_prepare_v2(IntPtr db, byte[] zSqlUtf8, int nByte, out IntPtr ppStmt, out IntPtr pzTail);

        [DllImport("winsqlite3.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern int sqlite3_step(IntPtr pStmt);

        [DllImport("winsqlite3.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern IntPtr sqlite3_column_text(IntPtr pStmt, int iCol);

        [DllImport("winsqlite3.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern long sqlite3_column_int64(IntPtr pStmt, int iCol);

        [DllImport("winsqlite3.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern int sqlite3_finalize(IntPtr pStmt);

        [DllImport("winsqlite3.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern int sqlite3_close(IntPtr db);

        private sealed class CachedPrefsEntry
        {
            public long LastWriteTicks;
            public long Length;
            public List<string> Emails;
            public string FallbackName;
        }

        private sealed class CachedLocalStateEntry
        {
            public long LastWriteTicks;
            public long Length;
            public Dictionary<string, LocalStateProfMeta> Profiles;
        }

        private sealed class LocalStateProfMeta
        {
            public string DisplayName;
            public string UserNameEmail;
            public string GaiaName;
        }

        private sealed class CachedNetPersistEntry
        {
            public long LastWriteTicks;
            public long Length;
            public DateTime FileWriteUtc;
            public List<string> QuicHosts;
        }

        private sealed class LiveProfilePollCache
        {
            public string Stamp;
            public List<BrowserAttributedVisit> RecentVisits;
            public List<string> QuicHosts;
            public DateTime NetStateWriteUtc;
        }

        private sealed class ActiveQuicWebFlow
        {
            public string BrowserExe;
            public string ProfileUniqueId;
            public string ProfileFolderKey;
            public string ShortBadge;
            public string Host;
            public DateTime FirstSeenUtc;
            public DateTime LastSeenUtc;
        }

        private sealed class CachedProfileVisitsEntry
        {
            public string Stamp;
            public string WindowKey;
            public int Limit;
            public List<BrowserAttributedVisit> Visits;
        }

        private static readonly object _staticMetaLock = new object();
        private static readonly Dictionary<string, CachedLocalStateEntry> _localStateCache =
            new Dictionary<string, CachedLocalStateEntry>(StringComparer.OrdinalIgnoreCase);
        private static readonly Dictionary<string, CachedPrefsEntry> _prefsCache =
            new Dictionary<string, CachedPrefsEntry>(StringComparer.OrdinalIgnoreCase);
        private static readonly Dictionary<string, CachedNetPersistEntry> _netPersistCache =
            new Dictionary<string, CachedNetPersistEntry>(StringComparer.OrdinalIgnoreCase);
        private static readonly Dictionary<string, CachedProfileVisitsEntry> _profileVisitsCache =
            new Dictionary<string, CachedProfileVisitsEntry>(StringComparer.OrdinalIgnoreCase);

        private readonly object _pollSync = new object();
        private DateTime _lastDiskProbeUtc = DateTime.MinValue;
        private List<BrowserProfileAccountInfo> _cachedProfiles = new List<BrowserProfileAccountInfo>();
        private readonly Dictionary<string, LiveProfilePollCache> _profilePollCache =
            new Dictionary<string, LiveProfilePollCache>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, ActiveQuicWebFlow> _activeQuicFlows =
            new Dictionary<string, ActiveQuicWebFlow>(StringComparer.OrdinalIgnoreCase);
        private string _customUsersRootOverride;

        public void SetCustomUsersRootForTests(string customUsersRoot)
        {
            lock (_pollSync)
            {
                _customUsersRootOverride = customUsersRoot;
                _lastDiskProbeUtc = DateTime.MinValue;
                _cachedProfiles.Clear();
                _profilePollCache.Clear();
                _activeQuicFlows.Clear();
            }
        }

        public static bool IsSupportedBrowserExecutable(string exeName)
        {
            if (string.IsNullOrEmpty(exeName)) return false;
            string clean = CleanBareExeName(exeName);
            return clean == "chrome.exe" ||
                   clean == "msedge.exe" ||
                   clean == "brave.exe" ||
                   clean == "vivaldi.exe" ||
                   clean == "opera.exe" ||
                   clean == "firefox.exe";
        }

        public static string GetBrowserFriendlyName(string exeName)
        {
            string clean = CleanBareExeName(exeName);
            if (clean == "chrome.exe") return "Google Chrome";
            if (clean == "msedge.exe") return "Microsoft Edge";
            if (clean == "brave.exe") return "Brave Browser";
            if (clean == "vivaldi.exe") return "Vivaldi Browser";
            if (clean == "opera.exe") return "Opera Browser";
            if (clean == "firefox.exe") return "Mozilla Firefox";
            return exeName ?? "Web Browser";
        }

        private static string CleanBareExeName(string raw)
        {
            if (string.IsNullOrWhiteSpace(raw)) return "";
            string s = raw.Trim();
            int br = s.IndexOf(" [", StringComparison.Ordinal);
            if (br > 0) s = s.Substring(0, br).Trim();
            s = Path.GetFileName(s);
            return (s ?? "").ToLowerInvariant();
        }

        /// <summary>
        /// Enumerates all Chromium & Firefox user profiles and signed-in accounts across all local user profiles.
        /// Works identically under LocalSystem (WinSecurePCService) and interactive user desktop sessions.
        /// </summary>
        public static List<BrowserProfileAccountInfo> DiscoverBrowserProfiles(string targetBrowserExeOrNull, string customUsersRoot)
        {
            List<BrowserProfileAccountInfo> results = new List<BrowserProfileAccountInfo>();
            string filterExe = string.IsNullOrEmpty(targetBrowserExeOrNull) ||
                               string.Equals(targetBrowserExeOrNull, "__ALL_BROWSERS__", StringComparison.OrdinalIgnoreCase)
                ? null
                : CleanBareExeName(targetBrowserExeOrNull);

            List<Tuple<string, string, string>> userAppRoots = CollectUserAppDataRoots(customUsersRoot);

            string[][] chromiumDefs = new string[][]
            {
                new string[] { "chrome.exe", "Google Chrome", @"Google\Chrome\User Data" },
                new string[] { "msedge.exe", "Microsoft Edge", @"Microsoft\Edge\User Data" },
                new string[] { "brave.exe", "Brave Browser", @"BraveSoftware\Brave-Browser\User Data" },
                new string[] { "vivaldi.exe", "Vivaldi Browser", @"Vivaldi\User Data" }
            };

            HashSet<string> seenProfDirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            for (int u = 0; u < userAppRoots.Count; u++)
            {
                string winUser = userAppRoots[u].Item1;
                string localAppDir = userAppRoots[u].Item2;
                string roamingAppDir = userAppRoots[u].Item3;

                if (!string.IsNullOrEmpty(localAppDir) && Directory.Exists(localAppDir))
                {
                    for (int b = 0; b < chromiumDefs.Length; b++)
                    {
                        string bExe = chromiumDefs[b][0];
                        string bDisp = chromiumDefs[b][1];
                        string relUd = chromiumDefs[b][2];
                        if (filterExe != null && !string.Equals(filterExe, bExe, StringComparison.OrdinalIgnoreCase))
                            continue;

                        string userDataDir = Path.Combine(localAppDir, relUd);
                        if (!Directory.Exists(userDataDir)) continue;

                        Dictionary<string, LocalStateProfMeta> lsMap = ReadChromiumLocalStateInfoCache(Path.Combine(userDataDir, "Local State"));
                        List<string> candidateFolders = new List<string>();
                        string defDir = Path.Combine(userDataDir, "Default");
                        if (Directory.Exists(defDir)) candidateFolders.Add(defDir);
                        try
                        {
                            string[] profDirs = Directory.GetDirectories(userDataDir, "Profile *");
                            Array.Sort(profDirs, StringComparer.OrdinalIgnoreCase);
                            for (int p = 0; p < profDirs.Length; p++)
                            {
                                candidateFolders.Add(profDirs[p]);
                            }
                        }
                        catch { }

                        // Also include any valid non-shim folder named in Local State info_cache
                        foreach (KeyValuePair<string, LocalStateProfMeta> kv in lsMap)
                        {
                            if (string.IsNullOrEmpty(kv.Key) || kv.Key.IndexOf("--", StringComparison.Ordinal) >= 0)
                                continue;
                            if (kv.Key.IndexOf("System Profile", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                kv.Key.IndexOf("Guest Profile", StringComparison.OrdinalIgnoreCase) >= 0)
                                continue;
                            string extraDir = Path.Combine(userDataDir, kv.Key);
                            if (Directory.Exists(extraDir) && !ContainsIgnoreCase(candidateFolders, extraDir))
                            {
                                candidateFolders.Add(extraDir);
                            }
                        }

                        for (int p = 0; p < candidateFolders.Count; p++)
                        {
                            string pDir = candidateFolders[p];
                            if (!seenProfDirs.Add(pDir)) continue;

                            string folderKey = Path.GetFileName(pDir);
                            string histPath = Path.Combine(pDir, "History");
                            string prefsPath = Path.Combine(pDir, "Preferences");
                            if (!File.Exists(histPath) && !File.Exists(prefsPath)) continue;

                            LocalStateProfMeta lsMeta = null;
                            lsMap.TryGetValue(folderKey, out lsMeta);

                            List<string> prefEmails;
                            string prefFallbackName;
                            ReadChromiumProfilePreferences(prefsPath, out prefEmails, out prefFallbackName);

                            List<string> mergedEmails = new List<string>();
                            if (lsMeta != null && IsValidAccountIdentifier(lsMeta.UserNameEmail))
                            {
                                AddUniqueIgnoreCase(mergedEmails, lsMeta.UserNameEmail.Trim());
                            }
                            for (int e = 0; e < prefEmails.Count; e++)
                            {
                                if (IsValidAccountIdentifier(prefEmails[e]))
                                {
                                    AddUniqueIgnoreCase(mergedEmails, prefEmails[e].Trim());
                                }
                            }

                            // Keep account_info order for /u/0/, /u/1/ MultiLogin when account_info has 2+ entries
                            List<string> orderedMultiLogin = prefEmails.Count > 0 ? new List<string>(prefEmails) : new List<string>(mergedEmails);
                            for (int e = 0; e < mergedEmails.Count; e++)
                            {
                                AddUniqueIgnoreCase(orderedMultiLogin, mergedEmails[e]);
                            }

                            string primaryEmail = mergedEmails.Count > 0 ? mergedEmails[0] : "";
                            string dispName = (lsMeta != null && !string.IsNullOrWhiteSpace(lsMeta.DisplayName))
                                ? lsMeta.DisplayName.Trim()
                                : (!string.IsNullOrWhiteSpace(prefFallbackName) ? prefFallbackName.Trim() : folderKey);

                            DateTime lastActUtc = ComputeProfileLastActivityUtc(pDir, histPath, false);

                            BrowserProfileAccountInfo info = new BrowserProfileAccountInfo
                            {
                                UniqueId = bExe + "|" + winUser + "|" + folderKey,
                                BrowserExe = bExe,
                                BrowserDisplayName = bDisp,
                                WindowsUser = winUser,
                                UserDataDir = userDataDir,
                                ProfileDir = pDir,
                                ProfileFolderKey = folderKey,
                                ProfileDisplayName = dispName,
                                PrimaryAccountEmail = primaryEmail,
                                GaiaFullName = (lsMeta != null && !string.IsNullOrEmpty(lsMeta.GaiaName)) ? lsMeta.GaiaName : "",
                                AllSignedInEmails = orderedMultiLogin,
                                HistoryDbPath = histPath,
                                IsFirefox = false,
                                LastActivityUtc = lastActUtc
                            };
                            results.Add(info);
                        }
                    }
                }

                if ((filterExe == null || string.Equals(filterExe, "firefox.exe", StringComparison.OrdinalIgnoreCase)) &&
                    !string.IsNullOrEmpty(roamingAppDir) && Directory.Exists(roamingAppDir))
                {
                    string ffProfsRoot = Path.Combine(roamingAppDir, @"Mozilla\Firefox\Profiles");
                    if (Directory.Exists(ffProfsRoot))
                    {
                        try
                        {
                            string[] ffDirs = Directory.GetDirectories(ffProfsRoot);
                            Array.Sort(ffDirs, StringComparer.OrdinalIgnoreCase);
                            for (int d = 0; d < ffDirs.Length; d++)
                            {
                                string pDir = ffDirs[d];
                                if (!seenProfDirs.Add(pDir)) continue;
                                string placesPath = Path.Combine(pDir, "places.sqlite");
                                if (!File.Exists(placesPath)) continue;

                                string folderKey = Path.GetFileName(pDir);
                                string dispName = folderKey;
                                int dotIdx = folderKey.IndexOf('.');
                                if (dotIdx > 0 && dotIdx + 1 < folderKey.Length)
                                {
                                    dispName = folderKey.Substring(dotIdx + 1);
                                }
                                string ffEmail = TryReadFirefoxSyncAccountEmail(Path.Combine(pDir, "signedInUser.json"));
                                List<string> ffEmails = new List<string>();
                                if (IsValidAccountIdentifier(ffEmail)) ffEmails.Add(ffEmail);

                                results.Add(new BrowserProfileAccountInfo
                                {
                                    UniqueId = "firefox.exe|" + winUser + "|" + folderKey,
                                    BrowserExe = "firefox.exe",
                                    BrowserDisplayName = "Mozilla Firefox",
                                    WindowsUser = winUser,
                                    UserDataDir = ffProfsRoot,
                                    ProfileDir = pDir,
                                    ProfileFolderKey = folderKey,
                                    ProfileDisplayName = dispName,
                                    PrimaryAccountEmail = ffEmail ?? "",
                                    GaiaFullName = "",
                                    AllSignedInEmails = ffEmails,
                                    HistoryDbPath = placesPath,
                                    IsFirefox = true,
                                    LastActivityUtc = ComputeProfileLastActivityUtc(pDir, placesPath, true)
                                });
                            }
                        }
                        catch { }
                    }
                }
            }

            results.Sort(delegate(BrowserProfileAccountInfo a, BrowserProfileAccountInfo b)
            {
                int cmpTime = b.LastActivityUtc.CompareTo(a.LastActivityUtc);
                if (cmpTime != 0) return cmpTime;
                return string.Compare(a.UniqueId, b.UniqueId, StringComparison.OrdinalIgnoreCase);
            });
            return results;
        }

        public static string ResolveAccountEmailForUrl(BrowserProfileAccountInfo prof, string url)
        {
            if (prof == null) return "";
            if (!string.IsNullOrEmpty(url))
            {
                // 1. Explicit authuser=email@domain or authuser=<index>
                string authUser = ExtractQueryParam(url, "authuser");
                if (!string.IsNullOrEmpty(authUser))
                {
                    string unescaped = "";
                    try { unescaped = Uri.UnescapeDataString(authUser).Trim(); } catch { unescaped = authUser.Trim(); }
                    if (unescaped.Contains("@") && IsValidAccountIdentifier(unescaped))
                    {
                        return unescaped;
                    }
                    int authIdx;
                    if (int.TryParse(unescaped, out authIdx) && authIdx >= 0 &&
                        prof.AllSignedInEmails != null && authIdx < prof.AllSignedInEmails.Count)
                    {
                        return prof.AllSignedInEmails[authIdx];
                    }
                }

                // 2. Google MultiLogin URL path segment (/u/0/, /u/1/, /mail/u/1/, /b/0/)
                int uSlot = ExtractGoogleMultiLoginSlotIndex(url);
                if (uSlot >= 0 && prof.AllSignedInEmails != null && uSlot < prof.AllSignedInEmails.Count)
                {
                    return prof.AllSignedInEmails[uSlot];
                }
            }

            if (!string.IsNullOrEmpty(prof.PrimaryAccountEmail)) return prof.PrimaryAccountEmail;
            if (prof.AllSignedInEmails != null && prof.AllSignedInEmails.Count > 0) return prof.AllSignedInEmails[0];
            return "";
        }

        private static int ExtractGoogleMultiLoginSlotIndex(string url)
        {
            if (string.IsNullOrEmpty(url)) return -1;
            int idx = url.IndexOf("/u/", StringComparison.OrdinalIgnoreCase);
            if (idx < 0) return -1;
            int numStart = idx + 3;
            if (numStart >= url.Length || !char.IsDigit(url[numStart])) return -1;
            int numEnd = numStart;
            while (numEnd < url.Length && char.IsDigit(url[numEnd]) && (numEnd - numStart) < 3)
            {
                numEnd++;
            }
            if (numEnd < url.Length && url[numEnd] != '/' && url[numEnd] != '?' && url[numEnd] != '#')
            {
                return -1;
            }
            int parsed;
            if (int.TryParse(url.Substring(numStart, numEnd - numStart), out parsed) && parsed >= 0 && parsed <= 32)
            {
                return parsed;
            }
            return -1;
        }

        private static string ExtractQueryParam(string url, string paramName)
        {
            if (string.IsNullOrEmpty(url) || string.IsNullOrEmpty(paramName)) return "";
            string key = paramName + "=";
            int qPos = url.IndexOf('?');
            if (qPos < 0 || qPos + 1 >= url.Length) return "";
            string query = url.Substring(qPos + 1);
            int hash = query.IndexOf('#');
            if (hash >= 0) query = query.Substring(0, hash);
            string[] parts = query.Split('&');
            for (int i = 0; i < parts.Length; i++)
            {
                if (parts[i].StartsWith(key, StringComparison.OrdinalIgnoreCase))
                {
                    return parts[i].Substring(key.Length);
                }
            }
            return "";
        }

        /// <summary>
        /// Reads recent and flow-window-targeted URL visits across ALL discovered profiles of a browser (or ALL browsers),
        /// copying locked SQLite -journal / -wal companions safely so live uncommitted Chrome tabs are never missed.
        /// </summary>
        public static List<BrowserAttributedVisit> ReadAttributedVisitsAcrossProfiles(
            string targetBrowserExeOrAll,
            List<DateTime> targetFlowLocals,
            string customUsersRoot,
            int perProfileRecentLimit)
        {
            List<BrowserProfileAccountInfo> profiles = DiscoverBrowserProfiles(targetBrowserExeOrAll, customUsersRoot);
            return ReadAttributedVisitsFromProfileList(profiles, targetFlowLocals, perProfileRecentLimit);
        }

        public static List<BrowserAttributedVisit> ReadAttributedVisitsFromProfileList(
            List<BrowserProfileAccountInfo> profiles,
            List<DateTime> targetFlowLocals,
            int perProfileRecentLimit)
        {
            List<BrowserAttributedVisit> allVisits = new List<BrowserAttributedVisit>();
            if (profiles == null || profiles.Count == 0) return allVisits;

            int recentCap = perProfileRecentLimit > 0 ? perProfileRecentLimit : 45;
            StringBuilder winSigSb = new StringBuilder();
            if (targetFlowLocals != null)
            {
                for (int t = 0; t < targetFlowLocals.Count; t++)
                {
                    // Bucket flow timestamps to 1-minute resolution for cache signature
                    winSigSb.Append(targetFlowLocals[t].ToUniversalTime().ToString("yyyyMMddHHmm", CultureInfo.InvariantCulture)).Append(';');
                }
            }
            string windowKey = winSigSb.ToString();
            HashSet<string> dedup = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            for (int p = 0; p < profiles.Count; p++)
            {
                BrowserProfileAccountInfo prof = profiles[p];
                if (prof == null || string.IsNullOrEmpty(prof.HistoryDbPath) || !File.Exists(prof.HistoryDbPath))
                    continue;

                string profStamp = BuildProfileChangeStamp(prof);
                List<BrowserAttributedVisit> cachedForProf = null;
                lock (_staticMetaLock)
                {
                    CachedProfileVisitsEntry hit;
                    if (_profileVisitsCache.TryGetValue(prof.UniqueId, out hit) && hit != null &&
                        string.Equals(hit.Stamp, profStamp, StringComparison.Ordinal) &&
                        string.Equals(hit.WindowKey, windowKey, StringComparison.Ordinal) &&
                        hit.Limit >= recentCap)
                    {
                        cachedForProf = hit.Visits;
                    }
                }

                if (cachedForProf != null)
                {
                    for (int cv = 0; cv < cachedForProf.Count; cv++)
                    {
                        BrowserAttributedVisit item = cachedForProf[cv];
                        string dk = prof.UniqueId + "|" + item.Url + "|" + item.VisitLocal.ToString("yyyyMMddHHmmss");
                        if (dedup.Add(dk)) allVisits.Add(item);
                    }
                    continue;
                }

                List<BrowserAttributedVisit> profVisits = new List<BrowserAttributedVisit>();
                HashSet<string> profDedup = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                string tempDb = null;
                IntPtr db = IntPtr.Zero;
                try
                {
                    if (TryOpenSqliteWithHotJournalSnapshot(prof.HistoryDbPath, prof.UniqueId, out db, out tempDb) && db != IntPtr.Zero)
                    {
                        if (targetFlowLocals != null)
                        {
                            for (int t = 0; t < targetFlowLocals.Count; t++)
                            {
                                DateTime winStartUtc = targetFlowLocals[t].ToUniversalTime().AddMinutes(-25);
                                DateTime winEndUtc = targetFlowLocals[t].ToUniversalTime().AddMinutes(2);
                                string winSql;
                                if (prof.IsFirefox)
                                {
                                    long ff0 = (winStartUtc.Ticks - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc).Ticks) / 10L;
                                    long ff1 = (winEndUtc.Ticks - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc).Ticks) / 10L;
                                    winSql = string.Format(CultureInfo.InvariantCulture,
                                        "SELECT p.url, p.title, h.visit_date FROM moz_historyvisits h JOIN moz_places p ON h.place_id = p.id WHERE h.visit_date BETWEEN {0} AND {1} ORDER BY h.visit_date DESC LIMIT 45;",
                                        ff0, ff1);
                                }
                                else
                                {
                                    long cr0 = winStartUtc.ToFileTimeUtc() / 10L;
                                    long cr1 = winEndUtc.ToFileTimeUtc() / 10L;
                                    winSql = string.Format(CultureInfo.InvariantCulture,
                                        "SELECT u.url, u.title, v.visit_time FROM visits v JOIN urls u ON v.url = u.id WHERE v.visit_time BETWEEN {0} AND {1} ORDER BY v.visit_time DESC LIMIT 45;",
                                        cr0, cr1);
                                }
                                QuerySqliteVisitsInto(db, winSql, prof, profDedup, profVisits, 260);
                            }
                        }

                        string recentExtSql = prof.IsFirefox
                            ? string.Format(CultureInfo.InvariantCulture,
                                "SELECT p.url, p.title, h.visit_date FROM moz_historyvisits h JOIN moz_places p ON h.place_id = p.id WHERE p.url NOT LIKE 'http://127.0.0.1%' AND p.url NOT LIKE 'http://localhost%' ORDER BY h.visit_date DESC LIMIT {0};",
                                recentCap)
                            : string.Format(CultureInfo.InvariantCulture,
                                "SELECT u.url, u.title, v.visit_time FROM visits v JOIN urls u ON v.url = u.id WHERE u.url NOT LIKE 'http://127.0.0.1%' AND u.url NOT LIKE 'http://localhost%' ORDER BY v.visit_time DESC LIMIT {0};",
                                recentCap);
                        QuerySqliteVisitsInto(db, recentExtSql, prof, profDedup, profVisits, 260);
                    }
                }
                catch { }
                finally
                {
                    if (db != IntPtr.Zero)
                    {
                        try { sqlite3_close(db); } catch { }
                    }
                    CleanupTempSqliteSnapshot(tempDb);
                }

                // Supplement with active QUIC/HTTP3 hosts from Network Persistent State if this profile was active in the last 30 min
                if (!prof.IsFirefox)
                {
                    DateTime netWriteUtc;
                    List<string> quicHosts = ReadRecentQuicHostsFromNetworkPersistentState(prof.ProfileDir, out netWriteUtc);
                    if (quicHosts.Count > 0 && (DateTime.UtcNow - netWriteUtc).TotalMinutes <= 45.0)
                    {
                        HashSet<string> existingProfileHosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                        for (int i = 0; i < profVisits.Count; i++)
                        {
                            existingProfileHosts.Add(profVisits[i].Host);
                        }
                        int addedQuic = 0;
                        for (int q = 0; q < quicHosts.Count && addedQuic < 6; q++)
                        {
                            string qHost = quicHosts[q];
                            if (existingProfileHosts.Contains(qHost)) continue;
                            string synthUrl = "https://" + qHost + "/";
                            string resolvedAcct = ResolveAccountEmailForUrl(prof, synthUrl);
                            string dKey = prof.UniqueId + "|QUIC|" + qHost;
                            if (!profDedup.Add(dKey)) continue;
                            existingProfileHosts.Add(qHost);
                            addedQuic++;
                            profVisits.Add(new BrowserAttributedVisit
                            {
                                BrowserExe = prof.BrowserExe,
                                BrowserDisplayName = prof.BrowserDisplayName,
                                ProfileUniqueId = prof.UniqueId,
                                ProfileFolderKey = prof.ProfileFolderKey,
                                ProfileDisplayName = prof.ProfileDisplayName,
                                ProfileDir = prof.ProfileDir,
                                ResolvedAccountEmail = resolvedAcct,
                                ShortBadge = prof.FormatShortBadge(resolvedAcct),
                                TableAccountDisplay = prof.FormatTableAccountDisplay(resolvedAcct),
                                Url = synthUrl,
                                Host = qHost,
                                Title = "Active QUIC / HTTP3 Session (" + qHost + ")",
                                VisitUtc = netWriteUtc,
                                VisitLocal = netWriteUtc.ToLocalTime(),
                                IsFromQuicState = true
                            });
                        }
                    }
                }

                lock (_staticMetaLock)
                {
                    if (_profileVisitsCache.Count > 64) _profileVisitsCache.Clear();
                    _profileVisitsCache[prof.UniqueId] = new CachedProfileVisitsEntry
                    {
                        Stamp = profStamp,
                        WindowKey = windowKey,
                        Limit = recentCap,
                        Visits = new List<BrowserAttributedVisit>(profVisits)
                    };
                }

                for (int pv = 0; pv < profVisits.Count; pv++)
                {
                    BrowserAttributedVisit item = profVisits[pv];
                    string dk = prof.UniqueId + "|" + item.Url + "|" + item.VisitLocal.ToString("yyyyMMddHHmmss");
                    if (dedup.Add(dk)) allVisits.Add(item);
                }
            }

            allVisits.Sort(delegate(BrowserAttributedVisit a, BrowserAttributedVisit b)
            {
                return b.VisitUtc.CompareTo(a.VisitUtc);
            });
            return allVisits;
        }

        /// <summary>
        /// Integrates live multi-profile browser account attribution & QUIC (UDP/443) sessions into ConnectionTrackerEngine.PollOnce().
        ///   1) Enriches existing browser TCP/TCP6 rows with [Profile · Account] when uniquely attributable.
        ///   2) Emits live UDP/443 QUIC ConnectionRecord rows for active browser profiles (with open UDP sockets) and persists
        ///      every newly discovered browser/account session to connections.log & outbound-internet.log.
        /// </summary>
        public void CollectAndEnrichLiveBrowserFlows(
            List<ConnectionRecord> activeConnections,
            Dictionary<int, int> boundUdpPortByPid,
            ProcessInspector procInspector,
            DnsCacheResolver dnsResolver,
            GeoIpDatabase geoDb,
            NetworkProfileInspector netInspector,
            SecurityPolicyConfig policy,
            bool wfpKernelActive,
            DateTime nowUtc,
            Action<ConnectionRecord> onEmitOrLogQuicSession)
        {
            if (activeConnections == null || dnsResolver == null || geoDb == null || policy == null)
                return;

            // 1. Identify which browsers are currently running and find their active socket PID + bound local UDP port
            Dictionary<string, int> browserSocketPid = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, int> browserUdpPort = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, string> browserExePath = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, string> browserSigBadge = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

            // First check existing live TCP rows for running browser socket PIDs
            for (int i = 0; i < activeConnections.Count; i++)
            {
                ConnectionRecord c = activeConnections[i];
                if (c == null || c.ProcessId <= 4) continue;
                string bare = CleanBareExeName(c.ProcessDisplay);
                if (!IsSupportedBrowserExecutable(bare)) continue;

                if (!browserSocketPid.ContainsKey(bare))
                {
                    browserSocketPid[bare] = c.ProcessId;
                    if (!string.IsNullOrEmpty(c.ProcessPath)) browserExePath[bare] = c.ProcessPath;
                    if (!string.IsNullOrEmpty(c.SignatureBadge)) browserSigBadge[bare] = c.SignatureBadge;
                }
                int uPort;
                if (boundUdpPortByPid != null && boundUdpPortByPid.TryGetValue(c.ProcessId, out uPort) && uPort > 0)
                {
                    browserSocketPid[bare] = c.ProcessId;
                    browserUdpPort[bare] = uPort;
                    if (!string.IsNullOrEmpty(c.ProcessPath)) browserExePath[bare] = c.ProcessPath;
                    if (!string.IsNullOrEmpty(c.SignatureBadge)) browserSigBadge[bare] = c.SignatureBadge;
                }
            }

            // Also inspect bound UDP owners so a browser running ONLY QUIC UDP sockets (0 TCP sockets!) is still detected!
            if (boundUdpPortByPid != null && procInspector != null)
            {
                foreach (KeyValuePair<int, int> kv in boundUdpPortByPid)
                {
                    int pid = kv.Key;
                    int lport = kv.Value;
                    if (pid <= 4 || lport <= 0) continue;
                    ProcessIdentity pId = procInspector.Resolve(pid);
                    if (pId == null) continue;
                    string bare = CleanBareExeName(pId.Name);
                    if (!IsSupportedBrowserExecutable(bare)) continue;

                    if (!browserUdpPort.ContainsKey(bare))
                    {
                        browserSocketPid[bare] = pid;
                        browserUdpPort[bare] = lport;
                        if (!string.IsNullOrEmpty(pId.FullPath)) browserExePath[bare] = pId.FullPath;
                        if (!string.IsNullOrEmpty(pId.SignatureBadge)) browserSigBadge[bare] = pId.SignatureBadge;
                    }
                }
            }

            if (browserSocketPid.Count == 0 && string.IsNullOrEmpty(_customUsersRootOverride))
            {
                return;
            }

            // 2. Refresh changed profile SQLite / JSON state at most once every 3 seconds
            List<BrowserProfileAccountInfo> profilesSnapshot;
            Dictionary<string, LiveProfilePollCache> cacheSnapshot;
            lock (_pollSync)
            {
                if ((nowUtc - _lastDiskProbeUtc).TotalSeconds >= 3.0 || _cachedProfiles.Count == 0)
                {
                    _lastDiskProbeUtc = nowUtc;
                    RefreshIncrementalProfileCachesLocked(nowUtc);
                }
                profilesSnapshot = new List<BrowserProfileAccountInfo>(_cachedProfiles);
                cacheSnapshot = new Dictionary<string, LiveProfilePollCache>(_profilePollCache, StringComparer.OrdinalIgnoreCase);
            }

            if (profilesSnapshot.Count == 0) return;

            // Build quick domain -> attributed profile badge lookup for active profiles (within last 30 minutes)
            Dictionary<string, BrowserAttributedVisit> latestVisitByBrowserAndHost =
                new Dictionary<string, BrowserAttributedVisit>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, int> distinctProfilesByBrowserAndHost =
                new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);

            for (int p = 0; p < profilesSnapshot.Count; p++)
            {
                BrowserProfileAccountInfo prof = profilesSnapshot[p];
                if (!browserSocketPid.ContainsKey(prof.BrowserExe) && string.IsNullOrEmpty(_customUsersRootOverride))
                    continue;

                LiveProfilePollCache pc;
                if (!cacheSnapshot.TryGetValue(prof.UniqueId, out pc) || pc == null || pc.RecentVisits == null)
                    continue;

                HashSet<string> seenHostsInThisProf = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                for (int v = 0; v < pc.RecentVisits.Count; v++)
                {
                    BrowserAttributedVisit vis = pc.RecentVisits[v];
                    if ((nowUtc - vis.VisitUtc).TotalMinutes > 35.0) continue;

                    string hostKey = prof.BrowserExe + "|" + vis.Host;
                    if (seenHostsInThisProf.Add(vis.Host))
                    {
                        int cnt;
                        distinctProfilesByBrowserAndHost.TryGetValue(hostKey, out cnt);
                        distinctProfilesByBrowserAndHost[hostKey] = cnt + 1;
                    }

                    BrowserAttributedVisit prev;
                    if (!latestVisitByBrowserAndHost.TryGetValue(hostKey, out prev) || vis.VisitUtc > prev.VisitUtc)
                    {
                        latestVisitByBrowserAndHost[hostKey] = vis;
                    }

                    // Also track live QUIC candidates visited within the active 6-minute window (or freshly touched Network Persistent State)
                    if ((nowUtc - vis.VisitUtc).TotalMinutes <= 6.0)
                    {
                        string flowTrackKey = prof.UniqueId + "|" + vis.Host;
                        lock (_pollSync)
                        {
                            ActiveQuicWebFlow qf;
                            if (!_activeQuicFlows.TryGetValue(flowTrackKey, out qf))
                            {
                                qf = new ActiveQuicWebFlow
                                {
                                    BrowserExe = prof.BrowserExe,
                                    ProfileUniqueId = prof.UniqueId,
                                    ProfileFolderKey = prof.ProfileFolderKey,
                                    ShortBadge = vis.ShortBadge,
                                    Host = vis.Host,
                                    FirstSeenUtc = vis.VisitUtc <= nowUtc ? vis.VisitUtc : nowUtc,
                                    LastSeenUtc = nowUtc
                                };
                                _activeQuicFlows[flowTrackKey] = qf;
                            }
                            else
                            {
                                qf.ShortBadge = vis.ShortBadge;
                                if (vis.VisitUtc > qf.LastSeenUtc) qf.LastSeenUtc = vis.VisitUtc;
                                if ((nowUtc - vis.VisitUtc).TotalMinutes <= 3.5) qf.LastSeenUtc = nowUtc;
                            }
                        }
                    }
                }
            }

            // 3. Enrich existing TCP/TCP6 rows for browsers when domain matches a specific profile/account!
            HashSet<string> coveredBrowserHostsOnTcp = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            HashSet<string> coveredBrowserIpsOnTcp = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            for (int i = 0; i < activeConnections.Count; i++)
            {
                ConnectionRecord c = activeConnections[i];
                if (c == null) continue;
                string bare = CleanBareExeName(c.ProcessDisplay);
                if (!IsSupportedBrowserExecutable(bare)) continue;

                string dom = (c.Domain ?? "").Trim();
                if (!string.IsNullOrEmpty(c.RemoteIp))
                {
                    coveredBrowserIpsOnTcp.Add(bare + "|" + c.RemoteIp);
                }
                if (!string.IsNullOrEmpty(dom))
                {
                    coveredBrowserHostsOnTcp.Add(bare + "|" + dom);
                    string hostKey = bare + "|" + dom;
                    BrowserAttributedVisit matched;
                    int profCnt;
                    if (latestVisitByBrowserAndHost.TryGetValue(hostKey, out matched) && matched != null)
                    {
                        distinctProfilesByBrowserAndHost.TryGetValue(hostKey, out profCnt);
                        if (profCnt <= 1 && c.ProcessDisplay.IndexOf('[') < 0)
                        {
                            c.ProcessDisplay = bare + " [" + matched.ShortBadge + "]";
                        }
                    }
                }
            }

            // 4. Emit active QUIC / HTTP3 (UDP 443) ConnectionRecord rows per Browser Profile & Account
            List<ActiveQuicWebFlow> liveQuicList = new List<ActiveQuicWebFlow>();
            lock (_pollSync)
            {
                List<string> expiredKeys = new List<string>();
                foreach (KeyValuePair<string, ActiveQuicWebFlow> kv in _activeQuicFlows)
                {
                    if ((nowUtc - kv.Value.LastSeenUtc).TotalMinutes > 4.0)
                    {
                        expiredKeys.Add(kv.Key);
                    }
                    else
                    {
                        liveQuicList.Add(kv.Value);
                    }
                }
                for (int i = 0; i < expiredKeys.Count; i++) _activeQuicFlows.Remove(expiredKeys[i]);
            }

            if (liveQuicList.Count == 0) return;

            string activeLocalIp = "0.0.0.0";
            AdapterEndpointMeta defaultNic = null;
            if (netInspector != null)
            {
                activeLocalIp = netInspector.GetLatestSummary().ActiveInterfaceIp ?? "0.0.0.0";
                defaultNic = netInspector.ResolveLocalIp(activeLocalIp);
            }

            int syncDnsBudget = 2;
            for (int i = 0; i < liveQuicList.Count; i++)
            {
                ActiveQuicWebFlow qf = liveQuicList[i];
                int sockPid = 0;
                if (!browserSocketPid.TryGetValue(qf.BrowserExe, out sockPid))
                {
                    if (string.IsNullOrEmpty(_customUsersRootOverride)) continue;
                    sockPid = Process.GetCurrentProcess().Id;
                }

                // Skip if an active TCP row already covers this exact browser + host AND only 1 profile is using it
                int hostProfCnt = 0;
                distinctProfilesByBrowserAndHost.TryGetValue(qf.BrowserExe + "|" + qf.Host, out hostProfCnt);
                if (hostProfCnt <= 1 && coveredBrowserHostsOnTcp.Contains(qf.BrowserExe + "|" + qf.Host))
                {
                    continue;
                }

                bool canSyncLookup = syncDnsBudget > 0;
                string remoteIp = dnsResolver.ResolveDomainToIpFast(qf.Host, canSyncLookup);
                if (string.IsNullOrEmpty(remoteIp))
                {
                    if (canSyncLookup) syncDnsBudget--;
                    continue;
                }
                if (canSyncLookup) syncDnsBudget--;

                IPAddress remoteIpObj;
                if (!IPAddress.TryParse(remoteIp, out remoteIpObj)) continue;
                remoteIpObj = GeoIpDatabase.UnwrapIpv4Mapped(remoteIpObj);
                if (IPAddress.IsLoopback(remoteIpObj)) continue;

                int localUdpPort = 0;
                if (!browserUdpPort.TryGetValue(qf.BrowserExe, out localUdpPort) || localUdpPort <= 0)
                {
                    localUdpPort = 54443;
                }

                string proto = remoteIpObj.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? "UDP6" : "UDP";
                string localEp = FormatIpPort(activeLocalIp, localUdpPort);
                string remoteEp = FormatIpPort(remoteIp, 443);

                string fullPath = "";
                browserExePath.TryGetValue(qf.BrowserExe, out fullPath);
                string sigBadge = "Signed";
                browserSigBadge.TryGetValue(qf.BrowserExe, out sigBadge);

                GeoLookupResult geo = geoDb.Lookup(remoteIpObj);
                bool explicitlyBlocked = policy.IsExplicitlyBlocked(fullPath, qf.BrowserExe, remoteIp, qf.Host, nowUtc);
                bool allowlisted = !explicitlyBlocked && policy.IsAllowlisted(fullPath, qf.BrowserExe, remoteIp, qf.Host, nowUtc);
                string matchedTld = !allowlisted ? policy.MatchEffectiveBlockedTld(qf.Host) : null;
                bool geoBlocked = !allowlisted && !geo.IsLocalOrPrivate && policy.IsCountryBlocked(geo.CountryCode);
                bool lockdownNow = policy.EmergencyLockdownActive;
                bool shouldBlock = lockdownNow || explicitlyBlocked || geoBlocked || matchedTld != null;
                bool monitorOnly = !lockdownNow && policy.IsMonitorOnlyActive(nowUtc);

                string verdict = "ALLOWED";
                string domNonFveyCc = (!geo.IsLocalOrPrivate && !allowlisted) ? CountryCatalog.ExtractNonFveyDomainCountry(qf.Host) : "";
                bool isNonFveyIp = !geo.IsLocalOrPrivate && !allowlisted && !CountryCatalog.IsTrustedUsOrFveyCountry(geo.CountryCode);
                string reason = geo.IsLocalOrPrivate
                    ? "Local Network"
                    : (allowlisted ? "Operator Allowlist" : (geo.Group == RegionGroup.FveyAlly ? "FVEY Ally (Trusted · QUIC/HTTP3)" : "Non-FVEY Medium Threat (" + geo.CountryCode + ")"));

                if (shouldBlock)
                {
                    if (lockdownNow) { verdict = "BLOCKED"; reason = "Emergency BLOCK Lockdown"; }
                    else if (explicitlyBlocked) { verdict = monitorOnly ? "MONITOR" : "BLOCKED"; reason = "Firewall Block Rule (" + qf.Host + ")"; }
                    else
                    {
                        reason = matchedTld != null
                            ? SecurityPolicyConfig.FormatDomainPolicyReason(matchedTld, false)
                            : ("Blocked Region (" + geo.CountryCode + ")");
                        verdict = (monitorOnly || !wfpKernelActive) ? "MONITOR" : "BLOCKED";
                    }
                }
                else if (isNonFveyIp || !string.IsNullOrEmpty(domNonFveyCc))
                {
                    verdict = "LOGGED";
                    reason = isNonFveyIp
                        ? ("Non-FVEY Medium Threat (" + geo.CountryCode + ")")
                        : ("Non-FVEY Domain (." + domNonFveyCc.ToLowerInvariant() + ")");
                }

                string procDisplay = qf.BrowserExe + " [" + qf.ShortBadge + "]";
                bool isIgnored = policy.IsIgnored(sockPid, procDisplay, remoteIp, 443, qf.Host) ||
                                 policy.IsIgnored(sockPid, qf.BrowserExe, remoteIp, 443, qf.Host);

                DateTime firstLocal = qf.FirstSeenUtc.ToLocalTime();
                string sessionKey = string.Format("QUIC|{0}|{1}|{2}|OUT|{3}|{4}",
                    localEp, remoteEp, sockPid, qf.ProfileFolderKey, qf.Host);

                string zoneLabel = geo.IsLocalOrPrivate && defaultNic != null && !string.IsNullOrEmpty(defaultNic.AdapterCategory) && defaultNic.AdapterCategory != "LAN"
                    ? defaultNic.AdapterCategory
                    : CountryCatalog.GroupShortLabel(geo.Group);

                ConnectionRecord rec = new ConnectionRecord
                {
                    Key = sessionKey,
                    TimestampUtcIso = qf.FirstSeenUtc.ToString("o"),
                    TimestampLocal = firstLocal.ToString("HH:mm:ss"),
                    DateTimeLocal = firstLocal.ToString("yyyy-MM-dd HH:mm:ss"),
                    Direction = "OUT",
                    Protocol = proto,
                    ServiceLabel = "QUIC/HTTPS (443)",
                    LocalEndpoint = localEp,
                    SourceEndpoint = localEp,
                    DestinationEndpoint = remoteEp,
                    RemoteIp = remoteIp,
                    RemotePort = 443,
                    Domain = qf.Host,
                    DomainDisplay = qf.Host,
                    CanViewCert = !shouldBlock && !geo.IsLocalOrPrivate,
                    CertStatus = "QUIC/TLS1.3",
                    TlsCertBadge = "QUIC/HTTP3",
                    TlsCertDetail = "QUIC/HTTP3 Encrypted Multiplexed Transport (" + qf.ShortBadge + ")",
                    CountryCode = geo.CountryCode,
                    CountryName = geo.CountryName,
                    RegionBadge = zoneLabel,
                    ProviderOrg = geo.ProviderOrg,
                    ProcessId = sockPid,
                    ProcessDisplay = procDisplay,
                    ProcessPath = fullPath ?? "",
                    SignatureBadge = string.IsNullOrEmpty(sigBadge) ? "Signed" : sigBadge,
                    State = "QUIC",
                    InterfaceName = defaultNic != null ? defaultNic.AdapterName : "Active NIC",
                    AdapterCategory = (defaultNic != null && !string.IsNullOrEmpty(defaultNic.AdapterCategory)) ? defaultNic.AdapterCategory : "LAN",
                    FirewallProfile = defaultNic != null ? defaultNic.FirewallProfile : "Private",
                    InterfaceTooltip = defaultNic != null ? defaultNic.BuildTooltip() : "QUIC / HTTP3 Browser Transport",
                    IsIgnoredNoise = isIgnored,
                    Verdict = verdict,
                    Reason = reason,
                    ShowBlockButton = !string.Equals(verdict, "BLOCKED", StringComparison.OrdinalIgnoreCase),
                    ShowAllowButton = string.Equals(verdict, "BLOCKED", StringComparison.OrdinalIgnoreCase)
                };

                activeConnections.Add(rec);
                if (onEmitOrLogQuicSession != null)
                {
                    onEmitOrLogQuicSession(rec);
                }
            }
        }

        private void RefreshIncrementalProfileCachesLocked(DateTime nowUtc)
        {
            List<BrowserProfileAccountInfo> profs = DiscoverBrowserProfiles(null, _customUsersRootOverride);
            _cachedProfiles = profs;

            for (int i = 0; i < profs.Count; i++)
            {
                BrowserProfileAccountInfo prof = profs[i];
                if (prof == null) continue;

                string stamp = BuildProfileChangeStamp(prof);
                LiveProfilePollCache existing;
                if (_profilePollCache.TryGetValue(prof.UniqueId, out existing) &&
                    existing != null &&
                    string.Equals(existing.Stamp, stamp, StringComparison.Ordinal))
                {
                    continue;
                }

                // Only inspect profiles that had disk activity within the last 12 hours to avoid touching dormant old profiles
                if ((nowUtc - prof.LastActivityUtc).TotalHours > 12.0 && existing != null)
                {
                    existing.Stamp = stamp;
                    continue;
                }

                List<BrowserProfileAccountInfo> singleList = new List<BrowserProfileAccountInfo>(1);
                singleList.Add(prof);
                List<BrowserAttributedVisit> visits = ReadAttributedVisitsFromProfileList(singleList, null, 18);

                DateTime netUtc = DateTime.MinValue;
                List<string> quicHosts = !prof.IsFirefox
                    ? ReadRecentQuicHostsFromNetworkPersistentState(prof.ProfileDir, out netUtc)
                    : new List<string>();

                _profilePollCache[prof.UniqueId] = new LiveProfilePollCache
                {
                    Stamp = stamp,
                    RecentVisits = visits,
                    QuicHosts = quicHosts,
                    NetStateWriteUtc = netUtc
                };
            }
        }

        private static string BuildProfileChangeStamp(BrowserProfileAccountInfo prof)
        {
            StringBuilder sb = new StringBuilder(128);
            AppendFileStamp(sb, prof.HistoryDbPath);
            AppendFileStamp(sb, prof.HistoryDbPath + "-journal");
            AppendFileStamp(sb, prof.HistoryDbPath + "-wal");
            if (!prof.IsFirefox)
            {
                AppendFileStamp(sb, Path.Combine(prof.ProfileDir, @"Network\Network Persistent State"));
                AppendFileStamp(sb, Path.Combine(prof.ProfileDir, "Preferences"));
            }
            return sb.ToString();
        }

        private static void AppendFileStamp(StringBuilder sb, string path)
        {
            if (string.IsNullOrEmpty(path)) return;
            try
            {
                FileInfo fi = new FileInfo(path);
                if (fi.Exists)
                {
                    sb.Append(fi.LastWriteTimeUtc.Ticks).Append(':').Append(fi.Length).Append('|');
                    return;
                }
            }
            catch { }
            sb.Append("0|");
        }

        private static DateTime ComputeProfileLastActivityUtc(string profDir, string histPath, bool isFirefox)
        {
            DateTime best = DateTime.MinValue;
            best = MaxUtc(best, SafeLastWriteUtc(histPath));
            best = MaxUtc(best, SafeLastWriteUtc(histPath + "-journal"));
            best = MaxUtc(best, SafeLastWriteUtc(histPath + "-wal"));
            if (!isFirefox && !string.IsNullOrEmpty(profDir))
            {
                best = MaxUtc(best, SafeLastWriteUtc(Path.Combine(profDir, @"Network\Network Persistent State")));
                best = MaxUtc(best, SafeLastWriteUtc(Path.Combine(profDir, "Preferences")));
            }
            return best;
        }

        private static DateTime SafeLastWriteUtc(string path)
        {
            if (string.IsNullOrEmpty(path)) return DateTime.MinValue;
            try
            {
                if (File.Exists(path)) return File.GetLastWriteTimeUtc(path);
            }
            catch { }
            return DateTime.MinValue;
        }

        private static DateTime MaxUtc(DateTime a, DateTime b)
        {
            return b > a ? b : a;
        }

        private static List<Tuple<string, string, string>> CollectUserAppDataRoots(string customUsersRoot)
        {
            List<Tuple<string, string, string>> list = new List<Tuple<string, string, string>>();
            HashSet<string> seenUsers = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            if (!string.IsNullOrEmpty(customUsersRoot) && Directory.Exists(customUsersRoot))
            {
                try
                {
                    string[] uDirs = Directory.GetDirectories(customUsersRoot);
                    for (int i = 0; i < uDirs.Length; i++)
                    {
                        string uName = Path.GetFileName(uDirs[i]);
                        string la = Path.Combine(uDirs[i], @"AppData\Local");
                        string ra = Path.Combine(uDirs[i], @"AppData\Roaming");
                        if (Directory.Exists(la) || Directory.Exists(ra))
                        {
                            seenUsers.Add(la);
                            list.Add(Tuple.Create(uName, la, ra));
                        }
                    }
                }
                catch { }
                return list;
            }

            try
            {
                string curLocal = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                string curRoaming = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
                string curProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
                string curUser = !string.IsNullOrEmpty(curProfile) ? Path.GetFileName(curProfile) : Environment.UserName;
                if (!string.IsNullOrEmpty(curLocal) && Directory.Exists(curLocal) &&
                    curLocal.IndexOf("systemprofile", StringComparison.OrdinalIgnoreCase) < 0)
                {
                    seenUsers.Add(curLocal);
                    list.Add(Tuple.Create(curUser ?? "User", curLocal, curRoaming ?? ""));
                }
            }
            catch { }

            try
            {
                string usersDir = @"C:\Users";
                if (Directory.Exists(usersDir))
                {
                    string[] userFolders = Directory.GetDirectories(usersDir);
                    for (int i = 0; i < userFolders.Length; i++)
                    {
                        string uName = Path.GetFileName(userFolders[i]);
                        if (string.Equals(uName, "Public", StringComparison.OrdinalIgnoreCase) ||
                            string.Equals(uName, "Default", StringComparison.OrdinalIgnoreCase) ||
                            string.Equals(uName, "Default User", StringComparison.OrdinalIgnoreCase) ||
                            string.Equals(uName, "All Users", StringComparison.OrdinalIgnoreCase))
                        {
                            continue;
                        }
                        string la = Path.Combine(userFolders[i], @"AppData\Local");
                        string ra = Path.Combine(userFolders[i], @"AppData\Roaming");
                        if ((Directory.Exists(la) || Directory.Exists(ra)) && seenUsers.Add(la))
                        {
                            list.Add(Tuple.Create(uName, la, ra));
                        }
                    }
                }
            }
            catch { }

            return list;
        }

        private static Dictionary<string, LocalStateProfMeta> ReadChromiumLocalStateInfoCache(string localStatePath)
        {
            Dictionary<string, LocalStateProfMeta> result = new Dictionary<string, LocalStateProfMeta>(StringComparer.OrdinalIgnoreCase);
            if (string.IsNullOrEmpty(localStatePath) || !File.Exists(localStatePath)) return result;

            try
            {
                FileInfo fi = new FileInfo(localStatePath);
                if (fi.Length <= 2 || fi.Length > 16 * 1024 * 1024) return result;

                lock (_staticMetaLock)
                {
                    CachedLocalStateEntry hit;
                    if (_localStateCache.TryGetValue(localStatePath, out hit) && hit != null &&
                        hit.LastWriteTicks == fi.LastWriteTimeUtc.Ticks && hit.Length == fi.Length)
                    {
                        return new Dictionary<string, LocalStateProfMeta>(hit.Profiles, StringComparer.OrdinalIgnoreCase);
                    }
                }

                string rawJson = ReadSharedUtf8Text(localStatePath);
                if (string.IsNullOrWhiteSpace(rawJson)) return result;

                JavaScriptSerializer ser = new JavaScriptSerializer();
                ser.MaxJsonLength = 16 * 1024 * 1024;
                Dictionary<string, object> root = ser.DeserializeObject(rawJson) as Dictionary<string, object>;
                if (root != null && root.ContainsKey("profile"))
                {
                    Dictionary<string, object> profObj = root["profile"] as Dictionary<string, object>;
                    if (profObj != null && profObj.ContainsKey("info_cache"))
                    {
                        Dictionary<string, object> ic = profObj["info_cache"] as Dictionary<string, object>;
                        if (ic != null)
                        {
                            foreach (KeyValuePair<string, object> kv in ic)
                            {
                                if (string.IsNullOrEmpty(kv.Key) || kv.Key.IndexOf("--app-id=", StringComparison.OrdinalIgnoreCase) >= 0)
                                    continue;
                                Dictionary<string, object> entry = kv.Value as Dictionary<string, object>;
                                if (entry == null) continue;

                                string name = GetDictString(entry, "name");
                                if (string.IsNullOrWhiteSpace(name)) name = GetDictString(entry, "shortcut_name");
                                string userName = GetDictString(entry, "user_name");
                                string gaiaName = GetDictString(entry, "gaia_name");

                                result[kv.Key] = new LocalStateProfMeta
                                {
                                    DisplayName = name ?? "",
                                    UserNameEmail = userName ?? "",
                                    GaiaName = gaiaName ?? ""
                                };
                            }
                        }
                    }
                }

                lock (_staticMetaLock)
                {
                    if (_localStateCache.Count > 32) _localStateCache.Clear();
                    _localStateCache[localStatePath] = new CachedLocalStateEntry
                    {
                        LastWriteTicks = fi.LastWriteTimeUtc.Ticks,
                        Length = fi.Length,
                        Profiles = new Dictionary<string, LocalStateProfMeta>(result, StringComparer.OrdinalIgnoreCase)
                    };
                }
            }
            catch { }

            return result;
        }

        private static void ReadChromiumProfilePreferences(string prefsPath, out List<string> emails, out string fallbackName)
        {
            emails = new List<string>();
            fallbackName = "";
            if (string.IsNullOrEmpty(prefsPath) || !File.Exists(prefsPath)) return;

            try
            {
                FileInfo fi = new FileInfo(prefsPath);
                if (fi.Length <= 2 || fi.Length > 16 * 1024 * 1024) return;

                lock (_staticMetaLock)
                {
                    CachedPrefsEntry hit;
                    if (_prefsCache.TryGetValue(prefsPath, out hit) && hit != null &&
                        hit.LastWriteTicks == fi.LastWriteTimeUtc.Ticks && hit.Length == fi.Length)
                    {
                        emails = new List<string>(hit.Emails);
                        fallbackName = hit.FallbackName ?? "";
                        return;
                    }
                }

                string rawJson = ReadSharedUtf8Text(prefsPath);
                if (string.IsNullOrWhiteSpace(rawJson)) return;

                JavaScriptSerializer ser = new JavaScriptSerializer();
                ser.MaxJsonLength = 16 * 1024 * 1024;
                Dictionary<string, object> root = ser.DeserializeObject(rawJson) as Dictionary<string, object>;
                if (root != null)
                {
                    if (root.ContainsKey("account_info"))
                    {
                        IEnumerable arr = root["account_info"] as IEnumerable;
                        if (arr != null)
                        {
                            foreach (object item in arr)
                            {
                                Dictionary<string, object> acct = item as Dictionary<string, object>;
                                if (acct == null) continue;
                                string em = GetDictString(acct, "email");
                                if (IsValidAccountIdentifier(em))
                                {
                                    AddUniqueIgnoreCase(emails, em.Trim());
                                }
                                if (string.IsNullOrEmpty(fallbackName))
                                {
                                    string fn = GetDictString(acct, "full_name");
                                    if (string.IsNullOrEmpty(fn)) fn = GetDictString(acct, "given_name");
                                    if (!string.IsNullOrWhiteSpace(fn)) fallbackName = fn.Trim();
                                }
                            }
                        }
                    }

                    if (root.ContainsKey("profile"))
                    {
                        Dictionary<string, object> pObj = root["profile"] as Dictionary<string, object>;
                        if (pObj != null)
                        {
                            string pName = GetDictString(pObj, "name");
                            if (!string.IsNullOrWhiteSpace(pName) && string.IsNullOrEmpty(fallbackName))
                            {
                                fallbackName = pName.Trim();
                            }
                        }
                    }

                    if (root.ContainsKey("google"))
                    {
                        Dictionary<string, object> gObj = root["google"] as Dictionary<string, object>;
                        if (gObj != null && gObj.ContainsKey("services"))
                        {
                            Dictionary<string, object> sObj = gObj["services"] as Dictionary<string, object>;
                            if (sObj != null)
                            {
                                string gUser = GetDictString(sObj, "username");
                                if (IsValidAccountIdentifier(gUser)) AddUniqueIgnoreCase(emails, gUser.Trim());
                            }
                        }
                    }
                }

                lock (_staticMetaLock)
                {
                    if (_prefsCache.Count > 64) _prefsCache.Clear();
                    _prefsCache[prefsPath] = new CachedPrefsEntry
                    {
                        LastWriteTicks = fi.LastWriteTimeUtc.Ticks,
                        Length = fi.Length,
                        Emails = new List<string>(emails),
                        FallbackName = fallbackName
                    };
                }
            }
            catch { }
        }

        private static string TryReadFirefoxSyncAccountEmail(string signedInUserPath)
        {
            if (string.IsNullOrEmpty(signedInUserPath) || !File.Exists(signedInUserPath)) return "";
            try
            {
                FileInfo fi = new FileInfo(signedInUserPath);
                if (fi.Length <= 2 || fi.Length > 2 * 1024 * 1024) return "";
                string raw = ReadSharedUtf8Text(signedInUserPath);
                if (string.IsNullOrWhiteSpace(raw)) return "";
                JavaScriptSerializer ser = new JavaScriptSerializer();
                Dictionary<string, object> root = ser.DeserializeObject(raw) as Dictionary<string, object>;
                if (root != null && root.ContainsKey("accountData"))
                {
                    Dictionary<string, object> ad = root["accountData"] as Dictionary<string, object>;
                    if (ad != null)
                    {
                        string em = GetDictString(ad, "email");
                        if (IsValidAccountIdentifier(em)) return em.Trim();
                    }
                }
            }
            catch { }
            return "";
        }

        private static List<string> ReadRecentQuicHostsFromNetworkPersistentState(string profileDir, out DateTime fileWriteUtc)
        {
            fileWriteUtc = DateTime.MinValue;
            List<string> hosts = new List<string>();
            if (string.IsNullOrEmpty(profileDir)) return hosts;

            string netPath = Path.Combine(profileDir, @"Network\Network Persistent State");
            if (!File.Exists(netPath))
            {
                netPath = Path.Combine(profileDir, "Network Persistent State");
                if (!File.Exists(netPath)) return hosts;
            }

            try
            {
                FileInfo fi = new FileInfo(netPath);
                fileWriteUtc = fi.LastWriteTimeUtc;
                if (fi.Length <= 2 || fi.Length > 8 * 1024 * 1024) return hosts;

                lock (_staticMetaLock)
                {
                    CachedNetPersistEntry hit;
                    if (_netPersistCache.TryGetValue(netPath, out hit) && hit != null &&
                        hit.LastWriteTicks == fi.LastWriteTimeUtc.Ticks && hit.Length == fi.Length)
                    {
                        fileWriteUtc = hit.FileWriteUtc;
                        return new List<string>(hit.QuicHosts);
                    }
                }

                string rawJson = ReadSharedUtf8Text(netPath);
                if (string.IsNullOrWhiteSpace(rawJson)) return hosts;

                JavaScriptSerializer ser = new JavaScriptSerializer();
                ser.MaxJsonLength = 8 * 1024 * 1024;
                Dictionary<string, object> root = ser.DeserializeObject(rawJson) as Dictionary<string, object>;
                if (root != null && root.ContainsKey("net"))
                {
                    Dictionary<string, object> netObj = root["net"] as Dictionary<string, object>;
                    if (netObj != null && netObj.ContainsKey("http_server_properties"))
                    {
                        Dictionary<string, object> props = netObj["http_server_properties"] as Dictionary<string, object>;
                        if (props != null && props.ContainsKey("servers"))
                        {
                            IEnumerable serversArr = props["servers"] as IEnumerable;
                            if (serversArr != null)
                            {
                                List<string> rawExtracted = new List<string>();
                                foreach (object item in serversArr)
                                {
                                    Dictionary<string, object> sEntry = item as Dictionary<string, object>;
                                    if (sEntry == null) continue;
                                    string srvUrl = GetDictString(sEntry, "server");
                                    if (string.IsNullOrEmpty(srvUrl)) continue;

                                    bool hasH3 = false;
                                    if (sEntry.ContainsKey("alternative_service"))
                                    {
                                        IEnumerable altArr = sEntry["alternative_service"] as IEnumerable;
                                        if (altArr != null)
                                        {
                                            foreach (object ao in altArr)
                                            {
                                                Dictionary<string, object> alt = ao as Dictionary<string, object>;
                                                if (alt != null)
                                                {
                                                    string proto = GetDictString(alt, "protocol_str");
                                                    if (string.Equals(proto, "h3", StringComparison.OrdinalIgnoreCase) ||
                                                        string.Equals(proto, "quic", StringComparison.OrdinalIgnoreCase))
                                                    {
                                                        hasH3 = true;
                                                        break;
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    if (!hasH3) continue;

                                    Uri parsedUri;
                                    if (Uri.TryCreate(srvUrl, UriKind.Absolute, out parsedUri) &&
                                        !string.IsNullOrEmpty(parsedUri.Host) &&
                                        !IsLoopbackHost(parsedUri.Host))
                                    {
                                        rawExtracted.Add(parsedUri.Host.ToLowerInvariant());
                                    }
                                }

                                // Chromium appends/MRU-orders recent entries near the tail of servers[]; take from tail first
                                HashSet<string> dedupH = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                                for (int i = rawExtracted.Count - 1; i >= 0 && hosts.Count < 16; i--)
                                {
                                    if (dedupH.Add(rawExtracted[i]))
                                    {
                                        hosts.Add(rawExtracted[i]);
                                    }
                                }
                            }
                        }
                    }
                }

                lock (_staticMetaLock)
                {
                    if (_netPersistCache.Count > 64) _netPersistCache.Clear();
                    _netPersistCache[netPath] = new CachedNetPersistEntry
                    {
                        LastWriteTicks = fi.LastWriteTimeUtc.Ticks,
                        Length = fi.Length,
                        FileWriteUtc = fileWriteUtc,
                        QuicHosts = new List<string>(hosts)
                    };
                }
            }
            catch { }

            return hosts;
        }

        private static bool TryOpenSqliteWithHotJournalSnapshot(string dbPath, string slotHint, out IntPtr db, out string tempCopyToDelete)
        {
            db = IntPtr.Zero;
            tempCopyToDelete = null;
            if (string.IsNullOrEmpty(dbPath) || !File.Exists(dbPath)) return false;

            bool hasActiveWal = HasNonEmptyFile(dbPath + "-wal");

            // Fast zero-copy path when no uncheckpointed -wal file exists (works even under Chromium PRAGMA locking_mode=EXCLUSIVE)
            if (!hasActiveWal)
            {
                try
                {
                    string escaped = dbPath.Replace('\\', '/')
                        .Replace("%", "%25")
                        .Replace("?", "%3f")
                        .Replace("#", "%23");
                    string uri = "file:///" + escaped + "?immutable=1";
                    byte[] uriUtf8 = Encoding.UTF8.GetBytes(uri + "\0");
                    IntPtr cand = IntPtr.Zero;
                    if (sqlite3_open_v2(uriUtf8, out cand, SQLITE_OPEN_READONLY | SQLITE_OPEN_URI, IntPtr.Zero) == 0 &&
                        cand != IntPtr.Zero)
                    {
                        IntPtr probeStmt = IntPtr.Zero;
                        IntPtr tail;
                        byte[] probeSql = Encoding.UTF8.GetBytes("SELECT 1 FROM sqlite_master LIMIT 1;\0");
                        bool ok = sqlite3_prepare_v2(cand, probeSql, probeSql.Length - 1, out probeStmt, out tail) == 0 &&
                                  probeStmt != IntPtr.Zero;
                        if (probeStmt != IntPtr.Zero)
                        {
                            try { sqlite3_step(probeStmt); } catch { }
                            sqlite3_finalize(probeStmt);
                        }
                        if (ok)
                        {
                            db = cand;
                            return true;
                        }
                        sqlite3_close(cand);
                    }
                }
                catch { }
            }

            // WAL / locked-DB snapshot path: copy main DB (+ -wal when present so uncheckpointed WAL commits are included!) to %TEMP%
            string tempCopy = Path.Combine(Path.GetTempPath(), "wspc_bprof_" + Guid.NewGuid().ToString("N") + ".sqlite");
            try
            {
                CopySharedFileIfExists(dbPath, tempCopy, true);
                if (hasActiveWal)
                {
                    CopySharedFileIfExists(dbPath + "-wal", tempCopy + "-wal", false);
                }

                byte[] pathUtf8 = Encoding.UTF8.GetBytes(tempCopy + "\0");
                int openFlags = hasActiveWal ? SQLITE_OPEN_READWRITE : SQLITE_OPEN_READONLY;
                if (sqlite3_open_v2(pathUtf8, out db, openFlags, IntPtr.Zero) == 0 && db != IntPtr.Zero)
                {
                    tempCopyToDelete = tempCopy;
                    return true;
                }
            }
            catch { }

            CleanupTempSqliteSnapshot(tempCopy);
            db = IntPtr.Zero;
            return false;
        }

        private static bool HasNonEmptyFile(string path)
        {
            if (string.IsNullOrEmpty(path)) return false;
            try
            {
                FileInfo fi = new FileInfo(path);
                return fi.Exists && fi.Length > 0;
            }
            catch
            {
                return false;
            }
        }

        private static void CopySharedFileIfExists(string srcPath, string dstPath, bool required)
        {
            if (!File.Exists(srcPath))
            {
                if (required) throw new FileNotFoundException("SQLite DB not found", srcPath);
                return;
            }
            try
            {
                using (FileStream src = new FileStream(srcPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                using (FileStream dst = new FileStream(dstPath, FileMode.Create, FileAccess.Write, FileShare.None))
                {
                    src.CopyTo(dst);
                }
            }
            catch
            {
                if (required) throw;
            }
        }

        private static void CleanupTempSqliteSnapshot(string tempBase)
        {
            if (string.IsNullOrEmpty(tempBase)) return;
            TryDeleteFileQuiet(tempBase);
            TryDeleteFileQuiet(tempBase + "-journal");
            TryDeleteFileQuiet(tempBase + "-wal");
            TryDeleteFileQuiet(tempBase + "-shm");
        }

        private static void TryDeleteFileQuiet(string path)
        {
            try { if (File.Exists(path)) File.Delete(path); } catch { }
        }

        private static void QuerySqliteVisitsInto(
            IntPtr db,
            string sql,
            BrowserProfileAccountInfo prof,
            HashSet<string> dedup,
            List<BrowserAttributedVisit> sink,
            int cap)
        {
            if (sink.Count >= cap) return;
            IntPtr stmt = IntPtr.Zero;
            IntPtr tail;
            byte[] sqlUtf8 = Encoding.UTF8.GetBytes(sql + "\0");
            if (sqlite3_prepare_v2(db, sqlUtf8, sqlUtf8.Length - 1, out stmt, out tail) != 0 || stmt == IntPtr.Zero)
                return;

            try
            {
                while (sqlite3_step(stmt) == SQLITE_ROW && sink.Count < cap)
                {
                    string url = ReadUtf8Ptr(sqlite3_column_text(stmt, 0));
                    string title = ReadUtf8Ptr(sqlite3_column_text(stmt, 1));
                    long rawTime = sqlite3_column_int64(stmt, 2);

                    if (string.IsNullOrEmpty(url)) continue;
                    if (!url.StartsWith("http://", StringComparison.OrdinalIgnoreCase) &&
                        !url.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    Uri uri;
                    if (!Uri.TryCreate(url, UriKind.Absolute, out uri) || string.IsNullOrEmpty(uri.Host))
                        continue;
                    if (IsLoopbackHost(uri.Host)) continue;

                    DateTime visitUtc;
                    try
                    {
                        visitUtc = prof.IsFirefox
                            ? new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc).AddTicks(rawTime * 10L)
                            : DateTime.FromFileTimeUtc(rawTime * 10L);
                    }
                    catch
                    {
                        continue;
                    }
                    if (visitUtc.Year < 2015 || visitUtc > DateTime.UtcNow.AddDays(1)) continue;

                    DateTime visitLocal = visitUtc.ToLocalTime();
                    string dedupKey = prof.UniqueId + "|" + url + "|" + visitLocal.ToString("yyyyMMddHHmmss");
                    if (!dedup.Add(dedupKey)) continue;

                    string resolvedEmail = ResolveAccountEmailForUrl(prof, url);

                    sink.Add(new BrowserAttributedVisit
                    {
                        BrowserExe = prof.BrowserExe,
                        BrowserDisplayName = prof.BrowserDisplayName,
                        ProfileUniqueId = prof.UniqueId,
                        ProfileFolderKey = prof.ProfileFolderKey,
                        ProfileDisplayName = prof.ProfileDisplayName,
                        ProfileDir = prof.ProfileDir,
                        ResolvedAccountEmail = resolvedEmail,
                        ShortBadge = prof.FormatShortBadge(resolvedEmail),
                        TableAccountDisplay = prof.FormatTableAccountDisplay(resolvedEmail),
                        Url = url,
                        Host = uri.Host.ToLowerInvariant(),
                        Title = title ?? "",
                        VisitUtc = visitUtc,
                        VisitLocal = visitLocal,
                        IsFromQuicState = false
                    });
                }
            }
            finally
            {
                sqlite3_finalize(stmt);
            }
        }

        private static string ReadUtf8Ptr(IntPtr ptr)
        {
            if (ptr == IntPtr.Zero) return "";
            int len = 0;
            while (len < 8192 && Marshal.ReadByte(ptr, len) != 0) len++;
            if (len == 0) return "";
            byte[] buf = new byte[len];
            Marshal.Copy(ptr, buf, 0, len);
            return Encoding.UTF8.GetString(buf);
        }

        private static string ReadSharedUtf8Text(string path)
        {
            using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            using (StreamReader sr = new StreamReader(fs, Encoding.UTF8))
            {
                return sr.ReadToEnd();
            }
        }

        private static string GetDictString(Dictionary<string, object> dict, string key)
        {
            if (dict == null || !dict.ContainsKey(key) || dict[key] == null) return "";
            return Convert.ToString(dict[key]) ?? "";
        }

        private static bool IsValidAccountIdentifier(string candidate)
        {
            if (string.IsNullOrWhiteSpace(candidate)) return false;
            string s = candidate.Trim();
            if (s.Length < 4 || s.Length > 160) return false;
            int at = s.IndexOf('@');
            return at > 0 && at < s.Length - 2 && s.IndexOf('.', at + 1) > at;
        }

        private static bool IsLoopbackHost(string host)
        {
            if (string.IsNullOrEmpty(host)) return true;
            string h = host.Trim().Trim('[', ']').ToLowerInvariant();
            return h == "localhost" || h == "127.0.0.1" || h == "::1" || h.StartsWith("127.", StringComparison.Ordinal);
        }

        private static string FormatIpPort(string ip, int port)
        {
            string cleanIp = string.IsNullOrEmpty(ip) ? "0.0.0.0" : ip;
            if (cleanIp.Contains(":") && !cleanIp.StartsWith("[", StringComparison.Ordinal))
            {
                return "[" + cleanIp + "]:" + port.ToString(CultureInfo.InvariantCulture);
            }
            return cleanIp + ":" + port.ToString(CultureInfo.InvariantCulture);
        }

        private static void AddUniqueIgnoreCase(List<string> list, string val)
        {
            if (list == null || string.IsNullOrWhiteSpace(val)) return;
            for (int i = 0; i < list.Count; i++)
            {
                if (string.Equals(list[i], val, StringComparison.OrdinalIgnoreCase)) return;
            }
            list.Add(val);
        }

        private static bool ContainsIgnoreCase(List<string> list, string val)
        {
            for (int i = 0; i < list.Count; i++)
            {
                if (string.Equals(list[i], val, StringComparison.OrdinalIgnoreCase)) return true;
            }
            return false;
        }
    }
}
