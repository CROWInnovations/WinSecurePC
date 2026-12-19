using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Web.Script.Serialization;

namespace WinSecurePC.Core
{
    public sealed class VirusTotalEngineRow
    {
        public string EngineName { get; set; }
        public string Category { get; set; }
        public string Result { get; set; }
        public string EngineVersion { get; set; }
        public string EngineUpdate { get; set; }
    }

    public sealed class VirusTotalReport
    {
        public bool Ok { get; set; }
        public bool NeedsApiKey { get; set; }
        public bool UploadedForAnalysis { get; set; }
        public bool AnalysisPending { get; set; }
        public string AnalysisId { get; set; }
        public string StatusMessage { get; set; }

        public string FilePath { get; set; }
        public string FileName { get; set; }
        public long FileSizeBytes { get; set; }
        public string Sha256 { get; set; }
        public string Sha1 { get; set; }
        public string Md5 { get; set; }
        public string SignatureSummary { get; set; }
        public string FileVersion { get; set; }

        public int MaliciousCount { get; set; }
        public int SuspiciousCount { get; set; }
        public int HarmlessCount { get; set; }
        public int UndetectedCount { get; set; }
        public int TotalEngines { get; set; }
        public int Reputation { get; set; }
        public string ThreatLabel { get; set; }
        public string LastAnalysisLocal { get; set; }
        public string GuiReportUrl { get; set; }
        public string GuiUploadUrl { get; set; }

        public List<VirusTotalEngineRow> Engines { get; set; }

        public VirusTotalReport()
        {
            Engines = new List<VirusTotalEngineRow>();
        }
    }

    /// <summary>
    /// Computes local cryptographic file digests (SHA-256, SHA-1, MD5) and interacts with VirusTotal v3 API
    /// (supporting instant SHA-256 hash report retrieval AND automatic binary upload + analysis polling when unknown).
    /// </summary>
    public static class VirusTotalClient
    {
        private sealed class VtConfigFile
        {
            public string ApiKey { get; set; }
        }

        private static string GetConfigFilePath()
        {
            string localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (string.IsNullOrEmpty(localApp)) localApp = Path.GetTempPath();
            return Path.Combine(localApp, "WinSecurePC", "vt-config.json");
        }

        private static string SanitizeVtApiKey(string rawKey)
        {
            if (string.IsNullOrWhiteSpace(rawKey)) return "";
            string trimmed = rawKey.Trim();
            if (trimmed.Length > 128) trimmed = trimmed.Substring(0, 128);
            StringBuilder sb = new StringBuilder(trimmed.Length);
            for (int i = 0; i < trimmed.Length; i++)
            {
                char ch = trimmed[i];
                if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_' || ch == '-')
                {
                    sb.Append(ch);
                }
            }
            return sb.ToString();
        }

        public static string LoadConfiguredApiKey()
        {
            try
            {
                string envKey = SanitizeVtApiKey(Environment.GetEnvironmentVariable("VT_API_KEY"));
                if (!string.IsNullOrEmpty(envKey)) return envKey;

                string path = GetConfigFilePath();
                if (File.Exists(path))
                {
                    JavaScriptSerializer ser = new JavaScriptSerializer();
                    VtConfigFile cfg = ser.Deserialize<VtConfigFile>(File.ReadAllText(path));
                    if (cfg != null && !string.IsNullOrWhiteSpace(cfg.ApiKey))
                    {
                        return SanitizeVtApiKey(cfg.ApiKey);
                    }
                }
            }
            catch { }
            return "";
        }

        public static void SaveApiKey(string apiKey)
        {
            try
            {
                string cleanKey = SanitizeVtApiKey(apiKey);
                string path = GetConfigFilePath();
                string dir = Path.GetDirectoryName(path);
                if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
                {
                    Directory.CreateDirectory(dir);
                }
                JavaScriptSerializer ser = new JavaScriptSerializer();
                string json = ser.Serialize(new VtConfigFile { ApiKey = cleanKey });
                File.WriteAllText(path, json, Encoding.UTF8);
            }
            catch { }
        }

        public static VirusTotalReport BuildLocalDigestBaseline(string filePath)
        {
            VirusTotalReport rep = new VirusTotalReport
            {
                FilePath = filePath ?? "",
                FileName = !string.IsNullOrEmpty(filePath) ? Path.GetFileName(filePath) : "Unknown",
                GuiUploadUrl = "https://www.virustotal.com/gui/home/upload",
                SignatureSummary = "—",
                FileVersion = "—",
                ThreatLabel = "—"
            };

            if (string.IsNullOrEmpty(filePath) || !File.Exists(filePath))
            {
                rep.Ok = false;
                rep.StatusMessage = "Executable binary does not exist on disk to submit to VirusTotal.";
                return rep;
            }

            try
            {
                FileInfo fi = new FileInfo(filePath);
                rep.FileSizeBytes = fi.Length;

                using (FileStream fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                using (SHA256 sha256 = SHA256.Create())
                using (SHA1 sha1 = SHA1.Create())
                using (MD5 md5 = MD5.Create())
                {
                    byte[] buf = new byte[65536];
                    int read;
                    while ((read = fs.Read(buf, 0, buf.Length)) > 0)
                    {
                        sha256.TransformBlock(buf, 0, read, null, 0);
                        sha1.TransformBlock(buf, 0, read, null, 0);
                        md5.TransformBlock(buf, 0, read, null, 0);
                    }
                    sha256.TransformFinalBlock(buf, 0, 0);
                    sha1.TransformFinalBlock(buf, 0, 0);
                    md5.TransformFinalBlock(buf, 0, 0);

                    rep.Sha256 = ToHex(sha256.Hash);
                    rep.Sha1 = ToHex(sha1.Hash);
                    rep.Md5 = ToHex(md5.Hash);
                }

                rep.GuiReportUrl = "https://www.virustotal.com/gui/file/" + rep.Sha256;
            }
            catch (Exception ex)
            {
                rep.Ok = false;
                rep.StatusMessage = "Unable to hash binary: " + ex.Message;
                return rep;
            }

            try
            {
                FileVersionInfo fvi = FileVersionInfo.GetVersionInfo(filePath);
                string v = !string.IsNullOrEmpty(fvi.FileVersion) ? fvi.FileVersion : fvi.ProductVersion;
                string c = fvi.CompanyName;
                rep.FileVersion = !string.IsNullOrEmpty(v)
                    ? (!string.IsNullOrEmpty(c) ? (v.Trim() + " (" + c.Trim() + ")") : v.Trim())
                    : "—";
            }
            catch { }

            try
            {
                X509Certificate cert = X509Certificate.CreateFromSignedFile(filePath);
                X509Certificate2 cert2 = new X509Certificate2(cert);
                string subj = cert2.GetNameInfo(X509NameType.SimpleName, false);
                rep.SignatureSummary = "Signed · " + (!string.IsNullOrEmpty(subj) ? subj : cert2.Subject);
            }
            catch
            {
                rep.SignatureSummary = "Unsigned / OS Catalog";
            }

            rep.Ok = true;
            return rep;
        }

        public static VirusTotalReport QueryOrUploadBinary(string filePath, string apiKey, bool autoUploadIfMissing)
        {
            // When callers explicitly pass an empty string "" (vs null), respect the explicit no-key offline baseline request;
            // pass null to auto-load the operator's saved VirusTotal API key from vt-config.json / VT_API_KEY.
            bool useSavedFallback = (apiKey == null);
            return QueryOrUploadBinary(filePath, apiKey, autoUploadIfMissing, useSavedFallback);
        }

        public static VirusTotalReport QueryOrUploadBinary(string filePath, string apiKey, bool autoUploadIfMissing, bool useSavedFallback)
        {
            EnsureTls12();
            VirusTotalReport rep = BuildLocalDigestBaseline(filePath);
            if (!rep.Ok) return rep;

            string key = !string.IsNullOrWhiteSpace(apiKey)
                ? apiKey.Trim()
                : (useSavedFallback ? LoadConfiguredApiKey() : "");
            if (string.IsNullOrEmpty(key))
            {
                rep.NeedsApiKey = true;
                rep.StatusMessage = "Local SHA-256, SHA-1 & MD5 computed. Click 'Open VirusTotal Web Report ↗' below to view in browser, or enter a VirusTotal API key above for in-window results.";
                return rep;
            }

            // 1. Query GET /api/v3/files/{sha256}
            int statusCode;
            string body = SendVtRequest("GET", "https://www.virustotal.com/api/v3/files/" + rep.Sha256, key, null, null, out statusCode);
            if (statusCode == 200 && !string.IsNullOrEmpty(body))
            {
                ParseFileReportJson(body, rep);
                rep.Ok = true;
                rep.NeedsApiKey = false;
                return rep;
            }

            if (statusCode == 401 || statusCode == 403)
            {
                rep.Ok = false;
                rep.NeedsApiKey = true;
                rep.StatusMessage = "VirusTotal rejected API key (HTTP " + statusCode + "). Verify your API key or inspect on virustotal.com.";
                return rep;
            }

            // 2. Binary not yet in VirusTotal database (HTTP 404) -> Auto-upload binary for online analysis!
            if (statusCode == 404 && autoUploadIfMissing)
            {
                return UploadBinaryToVirusTotal(filePath, key, rep);
            }

            rep.StatusMessage = statusCode == 404
                ? "Binary hash is not yet in VirusTotal's public index (HTTP 404). Click 'Upload Binary Now' to submit file bytes for scanning."
                : ("VirusTotal API returned HTTP " + statusCode + ".");
            return rep;
        }

        public static VirusTotalReport UploadBinaryToVirusTotal(string filePath, string apiKey, VirusTotalReport existingBaseline)
        {
            EnsureTls12();
            VirusTotalReport rep = existingBaseline ?? BuildLocalDigestBaseline(filePath);
            if (!rep.Ok) return rep;

            string key = !string.IsNullOrWhiteSpace(apiKey) ? apiKey.Trim() : LoadConfiguredApiKey();
            if (string.IsNullOrEmpty(key))
            {
                rep.NeedsApiKey = true;
                rep.StatusMessage = "Enter a VirusTotal API key to upload binaries directly via API, or click 'Open VirusTotal Upload Web Page ↗'.";
                return rep;
            }

            if (rep.FileSizeBytes > 200L * 1024L * 1024L)
            {
                rep.StatusMessage = "File exceeds 200 MB API upload limit. Use VirusTotal web upload.";
                return rep;
            }

            string uploadUrl = "https://www.virustotal.com/api/v3/files";
            if (rep.FileSizeBytes > 31L * 1024L * 1024L)
            {
                int urlStatus;
                string urlJson = SendVtRequest("GET", "https://www.virustotal.com/api/v3/files/upload_url", key, null, null, out urlStatus);
                if (urlStatus == 200 && !string.IsNullOrEmpty(urlJson))
                {
                    try
                    {
                        JavaScriptSerializer ser = new JavaScriptSerializer();
                        Dictionary<string, object> root = ser.Deserialize<Dictionary<string, object>>(urlJson);
                        if (root != null && root.ContainsKey("data") && root["data"] != null)
                        {
                            string candidateUrl = root["data"].ToString();
                            if (InputSecurityGuard.IsSafeHttpsUrl(candidateUrl, new string[] { "virustotal.com", "googleapis.com", "appspot.com" }))
                            {
                                uploadUrl = candidateUrl;
                            }
                        }
                    }
                    catch { }
                }
            }

            string boundary = "----WinSecurePCVT" + Guid.NewGuid().ToString("N");
            byte[] fileBytes = File.ReadAllBytes(filePath);
            string safeFileName = InputSecurityGuard.SanitizeBoundedText(Path.GetFileName(filePath), 180, false)
                .Replace("\"", "_")
                .Replace("\\", "_")
                .Replace("/", "_");
            byte[] headerBytes = Encoding.UTF8.GetBytes(
                "--" + boundary + "\r\n" +
                "Content-Disposition: form-data; name=\"file\"; filename=\"" + safeFileName + "\"\r\n" +
                "Content-Type: application/octet-stream\r\n\r\n");
            byte[] footerBytes = Encoding.UTF8.GetBytes("\r\n--" + boundary + "--\r\n");

            byte[] payload = new byte[headerBytes.Length + fileBytes.Length + footerBytes.Length];
            Buffer.BlockCopy(headerBytes, 0, payload, 0, headerBytes.Length);
            Buffer.BlockCopy(fileBytes, 0, payload, headerBytes.Length, fileBytes.Length);
            Buffer.BlockCopy(footerBytes, 0, payload, headerBytes.Length + fileBytes.Length, footerBytes.Length);

            int postStatus;
            string postResp = SendVtRequest("POST", uploadUrl, key, "multipart/form-data; boundary=" + boundary, payload, out postStatus);
            if ((postStatus == 200 || postStatus == 201) && !string.IsNullOrEmpty(postResp))
            {
                try
                {
                    JavaScriptSerializer ser = new JavaScriptSerializer();
                    Dictionary<string, object> root = ser.Deserialize<Dictionary<string, object>>(postResp);
                    Dictionary<string, object> data = root != null && root.ContainsKey("data") ? root["data"] as Dictionary<string, object> : null;
                    if (data != null && data.ContainsKey("id") && data["id"] != null)
                    {
                        rep.AnalysisId = data["id"].ToString();
                    }
                }
                catch { }

                rep.UploadedForAnalysis = true;
                rep.AnalysisPending = true;
                rep.StatusMessage = "Binary uploaded to VirusTotal — multi-engine sandbox & AV scan queued (polling live results...)";
                return rep;
            }

            rep.StatusMessage = "VirusTotal upload returned HTTP " + postStatus + ".";
            return rep;
        }

        public static VirusTotalReport PollAnalysis(string analysisId, VirusTotalReport current, string apiKey)
        {
            if (current == null || string.IsNullOrEmpty(analysisId)) return current;
            EnsureTls12();
            string key = !string.IsNullOrWhiteSpace(apiKey) ? SanitizeVtApiKey(apiKey) : LoadConfiguredApiKey();
            if (string.IsNullOrEmpty(key)) return current;
            string safeAnalysisId = SanitizeVtApiKey(analysisId.Replace("=", ""));
            if (string.IsNullOrEmpty(safeAnalysisId)) return current;

            int code;
            string body = SendVtRequest("GET", "https://www.virustotal.com/api/v3/analyses/" + Uri.EscapeDataString(analysisId.Trim()), key, null, null, out code);
            if (code == 200 && !string.IsNullOrEmpty(body))
            {
                bool completed = ParseAnalysisReportJson(body, current);
                if (completed)
                {
                    current.AnalysisPending = false;
                }
            }
            return current;
        }

        private static string SendVtRequest(string method, string url, string apiKey, string contentType, byte[] body, out int httpStatus)
        {
            httpStatus = 0;
            try
            {
                if (!InputSecurityGuard.IsSafeHttpsUrl(url, new string[] { "virustotal.com", "googleapis.com", "appspot.com" }))
                {
                    return null;
                }
                string cleanKey = SanitizeVtApiKey(apiKey);
                if (string.IsNullOrEmpty(cleanKey))
                {
                    return null;
                }
                HttpWebRequest req = (HttpWebRequest)WebRequest.Create(url);
                req.Method = method;
                req.AllowAutoRedirect = false;
                req.Headers["x-apikey"] = apiKey;
                req.Accept = "application/json";
                req.UserAgent = "WinSecurePC/" + AppConstants.Version;
                req.Timeout = body != null ? 60000 : 15000;
                req.ReadWriteTimeout = req.Timeout;

                if (body != null)
                {
                    req.ContentType = contentType;
                    req.ContentLength = body.Length;
                    using (Stream reqStream = req.GetRequestStream())
                    {
                        reqStream.Write(body, 0, body.Length);
                    }
                }

                using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                {
                    httpStatus = (int)resp.StatusCode;
                    return InputSecurityGuard.ReadBoundedUtf8Stream(resp.GetResponseStream(), 4 * 1024 * 1024);
                }
            }
            catch (WebException wex)
            {
                HttpWebResponse errResp = wex.Response as HttpWebResponse;
                if (errResp != null)
                {
                    httpStatus = (int)errResp.StatusCode;
                    try
                    {
                        return InputSecurityGuard.ReadBoundedUtf8Stream(errResp.GetResponseStream(), 65536);
                    }
                    catch { }
                }
                return null;
            }
            catch
            {
                return null;
            }
        }

        private static void ParseFileReportJson(string json, VirusTotalReport sink)
        {
            JavaScriptSerializer ser = new JavaScriptSerializer();
            ser.MaxJsonLength = 8 * 1024 * 1024;
            Dictionary<string, object> root = ser.Deserialize<Dictionary<string, object>>(json);
            Dictionary<string, object> data = root != null && root.ContainsKey("data") ? root["data"] as Dictionary<string, object> : null;
            Dictionary<string, object> attrs = data != null && data.ContainsKey("attributes") ? data["attributes"] as Dictionary<string, object> : null;
            if (attrs == null) return;

            if (attrs.ContainsKey("reputation") && attrs["reputation"] != null)
            {
                int repScore;
                if (int.TryParse(attrs["reputation"].ToString(), out repScore)) sink.Reputation = repScore;
            }

            if (attrs.ContainsKey("last_analysis_date") && attrs["last_analysis_date"] != null)
            {
                long unixSec;
                if (long.TryParse(attrs["last_analysis_date"].ToString(), out unixSec) && unixSec > 0)
                {
                    DateTime dt = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc).AddSeconds(unixSec).ToLocalTime();
                    sink.LastAnalysisLocal = dt.ToString("yyyy-MM-dd HH:mm:ss");
                }
            }

            Dictionary<string, object> popThreat = attrs.ContainsKey("popular_threat_classification")
                ? attrs["popular_threat_classification"] as Dictionary<string, object>
                : null;
            if (popThreat != null && popThreat.ContainsKey("suggested_threat_label") && popThreat["suggested_threat_label"] != null)
            {
                sink.ThreatLabel = popThreat["suggested_threat_label"].ToString();
            }

            PopulateStatsAndEngines(attrs, "last_analysis_stats", "last_analysis_results", sink);
        }

        private static bool ParseAnalysisReportJson(string json, VirusTotalReport sink)
        {
            JavaScriptSerializer ser = new JavaScriptSerializer();
            ser.MaxJsonLength = 8 * 1024 * 1024;
            Dictionary<string, object> root = ser.Deserialize<Dictionary<string, object>>(json);
            Dictionary<string, object> data = root != null && root.ContainsKey("data") ? root["data"] as Dictionary<string, object> : null;
            Dictionary<string, object> attrs = data != null && data.ContainsKey("attributes") ? data["attributes"] as Dictionary<string, object> : null;
            if (attrs == null) return false;

            string status = attrs.ContainsKey("status") && attrs["status"] != null ? attrs["status"].ToString() : "";
            PopulateStatsAndEngines(attrs, "stats", "results", sink);

            if (string.Equals(status, "completed", StringComparison.OrdinalIgnoreCase))
            {
                sink.LastAnalysisLocal = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
                return true;
            }
            sink.StatusMessage = "VirusTotal analysis status: " + status + " (" + sink.TotalEngines + " engines reported so far)...";
            return false;
        }

        private static void PopulateStatsAndEngines(Dictionary<string, object> attrs, string statsKey, string resultsKey, VirusTotalReport sink)
        {
            Dictionary<string, object> stats = attrs.ContainsKey(statsKey) ? attrs[statsKey] as Dictionary<string, object> : null;
            if (stats != null)
            {
                sink.MaliciousCount = ReadInt(stats, "malicious");
                sink.SuspiciousCount = ReadInt(stats, "suspicious");
                sink.HarmlessCount = ReadInt(stats, "harmless");
                sink.UndetectedCount = ReadInt(stats, "undetected");
            }

            Dictionary<string, object> results = attrs.ContainsKey(resultsKey) ? attrs[resultsKey] as Dictionary<string, object> : null;
            sink.Engines.Clear();
            if (results != null)
            {
                foreach (KeyValuePair<string, object> kv in results)
                {
                    Dictionary<string, object> eng = kv.Value as Dictionary<string, object>;
                    if (eng == null) continue;
                    string cat = eng.ContainsKey("category") && eng["category"] != null ? eng["category"].ToString() : "undetected";
                    string res = eng.ContainsKey("result") && eng["result"] != null ? eng["result"].ToString() : "Clean / Undetected";
                    string ver = eng.ContainsKey("engine_version") && eng["engine_version"] != null ? eng["engine_version"].ToString() : "—";
                    string upd = eng.ContainsKey("engine_update") && eng["engine_update"] != null ? eng["engine_update"].ToString() : "—";

                    sink.Engines.Add(new VirusTotalEngineRow
                    {
                        EngineName = kv.Key,
                        Category = cat,
                        Result = string.IsNullOrEmpty(res) ? "Clean / Undetected" : res,
                        EngineVersion = ver,
                        EngineUpdate = upd
                    });
                }
            }

            // Sort malicious/suspicious detections right to the top!
            sink.Engines.Sort(delegate(VirusTotalEngineRow a, VirusTotalEngineRow b)
            {
                int ra = RankCategory(a.Category);
                int rb = RankCategory(b.Category);
                if (ra != rb) return ra.CompareTo(rb);
                return string.Compare(a.EngineName, b.EngineName, StringComparison.OrdinalIgnoreCase);
            });

            sink.TotalEngines = sink.MaliciousCount + sink.SuspiciousCount + sink.HarmlessCount + sink.UndetectedCount;
            if (sink.TotalEngines == 0) sink.TotalEngines = sink.Engines.Count;

            int detections = sink.MaliciousCount + sink.SuspiciousCount;
            sink.StatusMessage = detections == 0
                ? string.Format("CLEAN — 0 / {0} security vendors flagged this binary on VirusTotal.", sink.TotalEngines)
                : string.Format("ALERT — {0} / {1} security vendors flagged this binary ({2} malicious, {3} suspicious)!",
                    detections, sink.TotalEngines, sink.MaliciousCount, sink.SuspiciousCount);
        }

        private static int RankCategory(string cat)
        {
            if (string.Equals(cat, "malicious", StringComparison.OrdinalIgnoreCase)) return 0;
            if (string.Equals(cat, "suspicious", StringComparison.OrdinalIgnoreCase)) return 1;
            if (string.Equals(cat, "undetected", StringComparison.OrdinalIgnoreCase)) return 2;
            if (string.Equals(cat, "harmless", StringComparison.OrdinalIgnoreCase)) return 3;
            return 4;
        }

        private static int ReadInt(Dictionary<string, object> dict, string key)
        {
            if (dict == null || !dict.ContainsKey(key) || dict[key] == null) return 0;
            int v;
            return int.TryParse(dict[key].ToString(), out v) ? v : 0;
        }

        private static string ToHex(byte[] bytes)
        {
            StringBuilder sb = new StringBuilder(bytes.Length * 2);
            for (int i = 0; i < bytes.Length; i++) sb.Append(bytes[i].ToString("x2"));
            return sb.ToString();
        }

        private static void EnsureTls12()
        {
            try
            {
                ServicePointManager.SecurityProtocol |= (SecurityProtocolType)3072; // Tls12
            }
            catch { }
        }
    }
}
