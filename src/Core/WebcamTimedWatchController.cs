using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.Globalization;
using System.IO;
using System.Threading;

namespace WinSecurePC.Core
{
    public sealed class WebcamBufferedFrame
    {
        public int SequenceNumber { get; set; }
        public DateTime CapturedUtc { get; set; }
        public string CameraLabel { get; set; }
        public byte[] ThumbnailPngBytes { get; set; }
    }

    public sealed class WebcamWatchStatusInfo
    {
        public bool IsActive { get; set; }
        public int IntervalSeconds { get; set; }
        public int DurationMinutes { get; set; }
        public int TotalShotsTarget { get; set; }
        public int ShotsCapturedTotal { get; set; }
        public int BufferedFramesInCurrentBatch { get; set; }
        public int BatchesUploadedCount { get; set; }
        public DateTime StartedUtc { get; set; }
        public DateTime EndsUtc { get; set; }
        public string LastCameraLabel { get; set; }
        public string LastError { get; set; }

        public string FormatSummaryLine()
        {
            if (!IsActive)
            {
                return BatchesUploadedCount > 0
                    ? string.Format(CultureInfo.InvariantCulture, "Idle (Last watch uploaded {0} batch{1})",
                        BatchesUploadedCount, BatchesUploadedCount == 1 ? "" : "es")
                    : "Idle";
            }
            int remSec = Math.Max(0, (int)Math.Round((EndsUtc - DateTime.UtcNow).TotalSeconds));
            string remText = remSec >= 60
                ? string.Format(CultureInfo.InvariantCulture, "{0}m {1}s left", remSec / 60, remSec % 60)
                : string.Format(CultureInfo.InvariantCulture, "{0}s left", remSec);
            return string.Format(CultureInfo.InvariantCulture,
                "ACTIVE: every {0}s for {1}m ({2}/{3} shots · {4} buffered for next 5m upload · {5})",
                IntervalSeconds, DurationMinutes, ShotsCapturedTotal, TotalShotsTarget, BufferedFramesInCurrentBatch, remText);
        }
    }

    /// <summary>
    /// Timed Webcam Surveillance &amp; Anti-DoS 5-Minute Contact-Sheet Batcher for Private Discord SOC Channel.
    /// - Supports strictly validated intervals: 5, 10, 30, 60, or 300 seconds.
    /// - Supports time limits from 1..60 minutes (default 5 minutes, max 1 hour).
    /// - Anti-DoS Rule: 5s, 10s, 30s, and 60s intervals capture photos on schedule in RAM (powering down the camera
    ///   between snaps) and upload ONE combined timestamped Contact-Sheet display every 5 minutes (300 seconds),
    ///   plus a final flush on completion or manual stop. 300s captures &amp; uploads 1 frame every 5 minutes.
    /// - Privacy Fail-Closed: immediately halts if EnableDiscordWebcamCapture or EnableDiscordBot is turned OFF.
    /// </summary>
    public sealed class WebcamTimedWatchController : IDisposable
    {
        public delegate bool CaptureSingleFrameDelegate(out byte[] pngBytes, out string cameraLabel, out string errorDetail);
        public delegate bool UploadBatchDisplayDelegate(string messageText, string fileName, byte[] imageBytes, out string errorDetail);

        private const int DiscordSafeMaxPngBytes = 7864320; // 7.5 MiB safety ceiling (well under Discord's 10 MiB bot limit)

        private readonly object _sync = new object();
        private readonly Func<CommsAndAlertsConfig> _configProvider;
        private readonly CaptureSingleFrameDelegate _captureFrame;
        private readonly UploadBatchDisplayDelegate _uploadDisplay;
        private readonly EventLogStore _logStore;

        private Timer _timer;
        private int _tickInFlight;
        private int _sessionGen;
        private volatile bool _disposed;

        private bool _active;
        private int _intervalSeconds = 30;
        private int _durationMinutes = 5;
        private int _shotsPerFiveMinBatch = 10;
        private int _totalShotsTarget;
        private int _shotsCapturedTotal;
        private int _batchesUploadedCount;
        private DateTime _startedUtc;
        private DateTime _endsUtc;
        private DateTime _currentBatchStartUtc;
        private string _lastCameraLabel = "";
        private string _lastError = "";
        private readonly List<WebcamBufferedFrame> _bufferedFrames = new List<WebcamBufferedFrame>();

        public WebcamTimedWatchController(
            Func<CommsAndAlertsConfig> configProvider,
            CaptureSingleFrameDelegate captureFrame,
            UploadBatchDisplayDelegate uploadDisplay,
            EventLogStore logStore)
        {
            _configProvider = configProvider;
            _captureFrame = captureFrame;
            _uploadDisplay = uploadDisplay;
            _logStore = logStore;
        }

        public WebcamWatchStatusInfo GetStatus()
        {
            lock (_sync)
            {
                return new WebcamWatchStatusInfo
                {
                    IsActive = _active,
                    IntervalSeconds = _intervalSeconds,
                    DurationMinutes = _durationMinutes,
                    TotalShotsTarget = _totalShotsTarget,
                    ShotsCapturedTotal = _shotsCapturedTotal,
                    BufferedFramesInCurrentBatch = _bufferedFrames.Count,
                    BatchesUploadedCount = _batchesUploadedCount,
                    StartedUtc = _startedUtc,
                    EndsUtc = _endsUtc,
                    LastCameraLabel = _lastCameraLabel,
                    LastError = _lastError
                };
            }
        }

        public bool StartWatch(int intervalSeconds, int durationMinutes, bool startBackgroundTimer, out string statusMessage)
        {
            CommsAndAlertsConfig cfg = _configProvider != null ? _configProvider() : null;
            if (cfg == null || !cfg.EnableDiscordWebcamCapture)
            {
                statusMessage = "Enable 'Allow Discord Webcam Capture (webcam)' in Settings -> Alerts, Discord & OS Logs first.";
                return false;
            }
            if (!cfg.EnableDiscordBot || string.IsNullOrEmpty(cfg.DiscordPrivateChannelId))
            {
                statusMessage = "Enable and configure the Private Discord Channel Bot before starting a Discord webcam watch.";
                return false;
            }
            if (!CommsAndAlertsConfig.IsSupportedWebcamIntervalSeconds(intervalSeconds))
            {
                statusMessage = "Unsupported webcam interval (" + intervalSeconds + "s). Allowed intervals: 5, 10, 30, 60, or 300 seconds.";
                return false;
            }
            if (durationMinutes < 1 || durationMinutes > 60)
            {
                statusMessage = "Webcam watch time limit must be between 1 and 60 minutes (default 5 minutes, max 1 hour).";
                return false;
            }

            // Flush any previous running session cleanly before starting the new watch
            StopWatch(true, out statusMessage);

            int gen;
            int shotsPerBatch = Math.Max(1, 300 / intervalSeconds);
            int totalShots = Math.Max(1, (durationMinutes * 60) / intervalSeconds);
            DateTime now = DateTime.UtcNow;

            lock (_sync)
            {
                _sessionGen++;
                gen = _sessionGen;
                _active = true;
                _intervalSeconds = intervalSeconds;
                _durationMinutes = durationMinutes;
                _shotsPerFiveMinBatch = shotsPerBatch;
                _totalShotsTarget = totalShots;
                _shotsCapturedTotal = 0;
                _batchesUploadedCount = 0;
                _startedUtc = now;
                _endsUtc = now.AddMinutes(durationMinutes);
                _currentBatchStartUtc = now;
                _lastError = "";
                _bufferedFrames.Clear();
            }

            if (startBackgroundTimer)
            {
                // For 5s, 10s, 30s, 60s: capture frame #1 immediately and repeat every intervalSeconds, uploading 1 contact sheet every 5m.
                // For 300s (5m): capture & upload 1 photo every 300s (first at +300s if duration == 5m, or immediate + every 300s?
                // Wait: for 300s with 5m default limit, totalShots == 1; firing at 300s delivers at the 5-minute mark, or firing at 250ms if user asked for 300s 5m delivers 1 photo right away. Let's fire at intervalSeconds * 1000ms for 300s so it uploads every 5 minutes, and at 250ms for 5/10/30/60s so all N frames fill the 5-minute contact sheet!).
                int initialDueMs = intervalSeconds >= 300 ? (300 * 1000) : 250;
                int periodMs = intervalSeconds * 1000;
                _timer = new Timer(delegate { OnTimerTick(gen); }, null, initialDueMs, periodMs);
            }

            if (_logStore != null)
            {
                _logStore.AppendAppLog("INFO", "webcam-watch", string.Format(CultureInfo.InvariantCulture,
                    "Started Timed Webcam Watch: every {0}s for {1}m ({2} frames/5m upload batch).",
                    intervalSeconds, durationMinutes, shotsPerBatch));
            }

            statusMessage = intervalSeconds < 300
                ? string.Format(CultureInfo.InvariantCulture,
                    "Started Timed Webcam Watch: capturing every {0}s for {1} minute{2} ({3} photos combined into 1 contact-sheet upload every 5 minutes to prevent Discord flooding).",
                    intervalSeconds, durationMinutes, durationMinutes == 1 ? "" : "s", shotsPerBatch)
                : string.Format(CultureInfo.InvariantCulture,
                    "Started Timed Webcam Watch: capturing & uploading 1 photo every 300s (5 minutes) for {0} minute{1}.",
                    durationMinutes, durationMinutes == 1 ? "" : "s");
            return true;
        }

        public bool StopWatch(bool flushBufferedFrames, out string statusMessage)
        {
            Timer oldTimer = null;
            List<WebcamBufferedFrame> pendingFlush = null;
            int intervalSnap = 30;
            int durationSnap = 5;
            int batchNum = 0;
            DateTime batchStartSnap = DateTime.UtcNow;
            bool wasActive = false;

            lock (_sync)
            {
                wasActive = _active;
                _active = false;
                _sessionGen++;
                oldTimer = _timer;
                _timer = null;

                if (flushBufferedFrames && _bufferedFrames.Count > 0)
                {
                    pendingFlush = new List<WebcamBufferedFrame>(_bufferedFrames);
                    intervalSnap = _intervalSeconds;
                    durationSnap = _durationMinutes;
                    batchStartSnap = _currentBatchStartUtc;
                    _batchesUploadedCount++;
                    batchNum = _batchesUploadedCount;
                }
                _bufferedFrames.Clear();
            }

            if (oldTimer != null)
            {
                try { oldTimer.Dispose(); } catch { }
            }

            bool uploadedFinal = false;
            if (pendingFlush != null && pendingFlush.Count > 0)
            {
                string err;
                uploadedFinal = ComposeAndUploadBatch(pendingFlush, intervalSnap, durationSnap, batchNum, batchStartSnap, true, out err);
            }

            if (!wasActive)
            {
                statusMessage = "No timed webcam watch was active.";
                return false;
            }

            if (_logStore != null)
            {
                _logStore.AppendAppLog("INFO", "webcam-watch", "Stopped Timed Webcam Watch" +
                    (uploadedFinal ? " (uploaded final buffered contact sheet)." : "."));
            }

            statusMessage = uploadedFinal
                ? string.Format(CultureInfo.InvariantCulture, "Stopped Timed Webcam Watch and uploaded final {0}-photo contact sheet to Discord.", pendingFlush.Count)
                : "Stopped Timed Webcam Watch.";
            return true;
        }

        public bool ExecuteSingleCaptureStepForTests()
        {
            int gen;
            lock (_sync)
            {
                if (!_active) return false;
                gen = _sessionGen;
            }
            OnTimerTick(gen);
            return true;
        }

        private void OnTimerTick(int expectedGen)
        {
            if (_disposed) return;
            if (Interlocked.Exchange(ref _tickInFlight, 1) == 1) return;

            try
            {
                int intervalSnap;
                int durationSnap;
                int shotsPerBatchSnap;
                int totalTargetSnap;
                int nextSeq;

                lock (_sync)
                {
                    if (!_active || _sessionGen != expectedGen) return;
                    intervalSnap = _intervalSeconds;
                    durationSnap = _durationMinutes;
                    shotsPerBatchSnap = _shotsPerFiveMinBatch;
                    totalTargetSnap = _totalShotsTarget;
                    nextSeq = _shotsCapturedTotal + 1;
                }

                // Live privacy fail-closed check on EVERY tick
                CommsAndAlertsConfig cfg = _configProvider != null ? _configProvider() : null;
                if (cfg == null || !cfg.EnableDiscordWebcamCapture || !cfg.EnableDiscordBot)
                {
                    string stopMsg;
                    StopWatch(false, out stopMsg);
                    return;
                }

                byte[] rawPng = null;
                string camName = null;
                string capErr = null;
                bool okCap = _captureFrame != null && _captureFrame(out rawPng, out camName, out capErr) &&
                             rawPng != null && rawPng.Length > 128;

                byte[] thumbPng = null;
                if (okCap)
                {
                    thumbPng = intervalSnap >= 300
                        ? rawPng
                        : ResizeFrameToThumbnailPng(rawPng, shotsPerBatchSnap);
                }

                List<WebcamBufferedFrame> readyBatch = null;
                int batchNum = 0;
                DateTime batchStartSnap = DateTime.UtcNow;
                bool sessionCompleted = false;

                lock (_sync)
                {
                    if (!_active || _sessionGen != expectedGen) return;

                    _shotsCapturedTotal = nextSeq;
                    if (okCap && thumbPng != null)
                    {
                        _lastCameraLabel = string.IsNullOrEmpty(camName) ? "Webcam" : camName;
                        if (_bufferedFrames.Count == 0)
                        {
                            _currentBatchStartUtc = DateTime.UtcNow;
                        }
                        _bufferedFrames.Add(new WebcamBufferedFrame
                        {
                            SequenceNumber = nextSeq,
                            CapturedUtc = DateTime.UtcNow,
                            CameraLabel = _lastCameraLabel,
                            ThumbnailPngBytes = thumbPng
                        });
                    }
                    else
                    {
                        _lastError = capErr ?? "Webcam frame capture unavailable.";
                    }

                    bool reachedTotalTarget = _shotsCapturedTotal >= totalTargetSnap;
                    bool reachedTimeLimit = DateTime.UtcNow >= _endsUtc.AddSeconds(2);
                    sessionCompleted = reachedTotalTarget || reachedTimeLimit;

                    bool fiveMinBatchFull = _bufferedFrames.Count >= shotsPerBatchSnap ||
                                            (_bufferedFrames.Count > 0 && (DateTime.UtcNow - _currentBatchStartUtc).TotalSeconds >= 299.0);

                    if ((fiveMinBatchFull || sessionCompleted) && _bufferedFrames.Count > 0)
                    {
                        readyBatch = new List<WebcamBufferedFrame>(_bufferedFrames);
                        _bufferedFrames.Clear();
                        batchStartSnap = _currentBatchStartUtc;
                        _currentBatchStartUtc = DateTime.UtcNow;
                        _batchesUploadedCount++;
                        batchNum = _batchesUploadedCount;
                    }

                    if (sessionCompleted)
                    {
                        _active = false;
                        _sessionGen++;
                        Timer t = _timer;
                        _timer = null;
                        if (t != null)
                        {
                            try { t.Dispose(); } catch { }
                        }
                    }
                }

                if (readyBatch != null && readyBatch.Count > 0)
                {
                    string upErr;
                    if (!ComposeAndUploadBatch(readyBatch, intervalSnap, durationSnap, batchNum, batchStartSnap, sessionCompleted, out upErr))
                    {
                        lock (_sync) { _lastError = upErr ?? "Discord batch upload failed."; }
                    }
                }
            }
            catch (Exception ex)
            {
                lock (_sync) { _lastError = ex.Message; }
            }
            finally
            {
                Interlocked.Exchange(ref _tickInFlight, 0);
            }
        }

        private bool ComposeAndUploadBatch(
            List<WebcamBufferedFrame> frames,
            int intervalSeconds,
            int durationMinutes,
            int batchNumber,
            DateTime batchStartUtc,
            bool isFinalBatch,
            out string errorOut)
        {
            errorOut = null;
            if (frames == null || frames.Count == 0 || _uploadDisplay == null) return false;

            string ext;
            byte[] displayBytes = BuildContactSheetImageBytes(frames, intervalSeconds, durationMinutes, batchNumber, out ext);
            if (displayBytes == null || displayBytes.Length == 0)
            {
                errorOut = "Failed to render webcam contact sheet.";
                return false;
            }

            WebcamBufferedFrame first = frames[0];
            WebcamBufferedFrame last = frames[frames.Count - 1];
            string camName = !string.IsNullOrEmpty(last.CameraLabel) ? last.CameraLabel : "Webcam";
            string fileName = string.Format(CultureInfo.InvariantCulture,
                "winsecurepc-webcam-batch{0}-{1}s{2}", batchNumber, intervalSeconds, ext);

            string msg = frames.Count == 1
                ? string.Format(CultureInfo.InvariantCulture,
                    "📷 **WinSecurePC Timed Webcam Capture (Batch #{0}{1})** — `{2}`\n" +
                    "• **Interval:** Every `{3}s` (`{4}m` watch) | **Captured:** `UTC {5:yyyy-MM-dd HH:mm:ss}Z`",
                    batchNumber,
                    isFinalBatch ? " · Watch Complete" : "",
                    camName,
                    intervalSeconds,
                    durationMinutes,
                    last.CapturedUtc)
                : string.Format(CultureInfo.InvariantCulture,
                    "📷 **WinSecurePC 5-Minute Webcam Surveillance Sheet (Batch #{0} · {1} Photos{2})** — `{3}`\n" +
                    "• **Schedule:** Every `{4}s` (Time Limit `{5}m`) — *Combined into 1 display every 5 minutes (Anti-DoS)*\n" +
                    "• **Window:** `UTC {6:HH:mm:ss}Z` → `UTC {7:HH:mm:ss}Z`",
                    batchNumber,
                    frames.Count,
                    isFinalBatch ? " · Watch Complete" : "",
                    camName,
                    intervalSeconds,
                    durationMinutes,
                    first.CapturedUtc,
                    last.CapturedUtc);

            return _uploadDisplay(msg, fileName, displayBytes, out errorOut);
        }

        public static byte[] BuildContactSheetImageBytes(
            IList<WebcamBufferedFrame> frames,
            int intervalSeconds,
            int durationMinutes,
            int batchNumber,
            out string fileExtension)
        {
            fileExtension = ".png";
            if (frames == null || frames.Count == 0) return null;

            // Single-frame fast path (e.g. 300s interval): stamp clean header or return crisp single image
            if (frames.Count == 1 && frames[0].ThumbnailPngBytes != null && intervalSeconds >= 300)
            {
                return frames[0].ThumbnailPngBytes;
            }

            int count = frames.Count;
            int cols;
            int tileW;
            int tileH;

            if (count <= 2) { cols = count; tileW = 640; tileH = 360; }
            else if (count <= 6) { cols = 3; tileW = 520; tileH = 292; }
            else if (count <= 12) { cols = 4; tileW = 420; tileH = 236; }
            else if (count <= 30) { cols = 6; tileW = 320; tileH = 180; }
            else { cols = 10; tileW = 240; tileH = 135; } // 60 frames @ 5s -> 10x6 = 2532x1010 crisp sheet!

            int rows = (count + cols - 1) / cols;
            int pad = 12;
            int labelH = 22;
            int cellH = tileH + labelH;
            int headerH = 54;
            int canvasW = pad + cols * (tileW + pad);
            int canvasH = headerH + pad + rows * (cellH + pad);

            using (Bitmap sheet = new Bitmap(canvasW, canvasH, PixelFormat.Format24bppRgb))
            using (Graphics g = Graphics.FromImage(sheet))
            {
                g.SmoothingMode = SmoothingMode.AntiAlias;
                g.InterpolationMode = InterpolationMode.HighQualityBicubic;
                g.Clear(Color.FromArgb(10, 14, 22));

                using (SolidBrush hdrBg = new SolidBrush(Color.FromArgb(16, 24, 38)))
                using (SolidBrush cellBg = new SolidBrush(Color.FromArgb(18, 26, 40)))
                using (Pen borderPen = new Pen(Color.FromArgb(45, 190, 220), 1.5f))
                using (Pen tilePen = new Pen(Color.FromArgb(44, 62, 88), 1f))
                using (SolidBrush cyanBrush = new SolidBrush(Color.FromArgb(110, 238, 248)))
                using (SolidBrush textBrush = new SolidBrush(Color.FromArgb(226, 232, 240)))
                using (SolidBrush mutedBrush = new SolidBrush(Color.FromArgb(148, 163, 184)))
                using (Font fTitle = new Font("Consolas", 13.0f, FontStyle.Bold))
                using (Font fSub = new Font("Consolas", 9.5f, FontStyle.Regular))
                using (Font fTile = new Font("Consolas", 8.5f, FontStyle.Bold))
                {
                    g.FillRectangle(hdrBg, 0, 0, canvasW, headerH);
                    g.DrawLine(borderPen, 0, headerH, canvasW, headerH);

                    WebcamBufferedFrame first = frames[0];
                    WebcamBufferedFrame last = frames[count - 1];
                    string title = string.Format(CultureInfo.InvariantCulture,
                        "WINSECUREPC v{0} — TIMED WEBCAM SURVEILLANCE SHEET  (BATCH #{1} · {2} PHOTOS @ {3}s INTERVAL)",
                        AppConstants.Version, batchNumber, count, intervalSeconds);
                    string subtitle = string.Format(CultureInfo.InvariantCulture,
                        "Camera: {0}   |   Window: UTC {1:yyyy-MM-dd HH:mm:ss}Z -> {2:HH:mm:ss}Z   |   Watch Limit: {3}m (5m Anti-DoS Batch)",
                        string.IsNullOrEmpty(last.CameraLabel) ? "Webcam" : last.CameraLabel,
                        first.CapturedUtc,
                        last.CapturedUtc,
                        durationMinutes);

                    g.DrawString(title, fTitle, cyanBrush, pad, 8);
                    g.DrawString(subtitle, fSub, mutedBrush, pad, 31);

                    for (int i = 0; i < count; i++)
                    {
                        int col = i % cols;
                        int row = i / cols;
                        int x = pad + col * (tileW + pad);
                        int y = headerH + pad + row * (cellH + pad);

                        g.FillRectangle(cellBg, x, y, tileW, cellH);

                        WebcamBufferedFrame f = frames[i];
                        if (f != null && f.ThumbnailPngBytes != null && f.ThumbnailPngBytes.Length > 0)
                        {
                            try
                            {
                                using (MemoryStream msIn = new MemoryStream(f.ThumbnailPngBytes))
                                using (Image tileImg = Image.FromStream(msIn))
                                {
                                    g.DrawImage(tileImg, new Rectangle(x, y, tileW, tileH));
                                }
                            }
                            catch { }
                        }

                        string stamp = string.Format(CultureInfo.InvariantCulture,
                            "#{0:00}  {1:HH:mm:ss}Z", f != null ? f.SequenceNumber : (i + 1), f != null ? f.CapturedUtc : DateTime.UtcNow);
                        g.DrawString(stamp, fTile, textBrush, x + 6, y + tileH + 4);
                        g.DrawRectangle(tilePen, x, y, tileW, cellH);
                    }
                }

                byte[] pngOut;
                using (MemoryStream msPng = new MemoryStream())
                {
                    sheet.Save(msPng, ImageFormat.Png);
                    pngOut = msPng.ToArray();
                }

                if (pngOut.Length <= DiscordSafeMaxPngBytes)
                {
                    fileExtension = ".png";
                    return pngOut;
                }

                // Fallback to high-clarity Quality=90 JPEG when 60-photo PNG exceeds 7.5 MiB so Discord never returns HTTP 413
                ImageCodecInfo jpgEncoder = FindJpegCodec();
                if (jpgEncoder != null)
                {
                    using (MemoryStream msJpg = new MemoryStream())
                    using (EncoderParameters ep = new EncoderParameters(1))
                    {
                        ep.Param[0] = new EncoderParameter(Encoder.Quality, 90L);
                        sheet.Save(msJpg, jpgEncoder, ep);
                        fileExtension = ".jpg";
                        return msJpg.ToArray();
                    }
                }

                return pngOut;
            }
        }

        private static byte[] ResizeFrameToThumbnailPng(byte[] rawPng, int shotsPerBatch)
        {
            if (rawPng == null || rawPng.Length == 0) return null;
            int maxW = shotsPerBatch <= 6 ? 640 : (shotsPerBatch <= 12 ? 480 : (shotsPerBatch <= 30 ? 360 : 280));
            int maxH = shotsPerBatch <= 6 ? 360 : (shotsPerBatch <= 12 ? 270 : (shotsPerBatch <= 30 ? 204 : 160));

            try
            {
                using (MemoryStream msIn = new MemoryStream(rawPng))
                using (Image src = Image.FromStream(msIn))
                {
                    if (src.Width <= maxW && src.Height <= maxH)
                    {
                        return rawPng;
                    }
                    double scale = Math.Min((double)maxW / Math.Max(1, src.Width), (double)maxH / Math.Max(1, src.Height));
                    int dstW = Math.Max(64, (int)Math.Round(src.Width * scale));
                    int dstH = Math.Max(48, (int)Math.Round(src.Height * scale));
                    using (Bitmap thumb = new Bitmap(dstW, dstH, PixelFormat.Format24bppRgb))
                    using (Graphics g = Graphics.FromImage(thumb))
                    {
                        g.InterpolationMode = InterpolationMode.HighQualityBicubic;
                        g.DrawImage(src, new Rectangle(0, 0, dstW, dstH));
                        using (MemoryStream msOut = new MemoryStream())
                        {
                            thumb.Save(msOut, ImageFormat.Png);
                            return msOut.ToArray();
                        }
                    }
                }
            }
            catch
            {
                return rawPng;
            }
        }

        private static ImageCodecInfo FindJpegCodec()
        {
            ImageCodecInfo[] codecs = ImageCodecInfo.GetImageEncoders();
            if (codecs == null) return null;
            for (int i = 0; i < codecs.Length; i++)
            {
                if (codecs[i] != null && codecs[i].FormatID == ImageFormat.Jpeg.Guid)
                {
                    return codecs[i];
                }
            }
            return null;
        }

        public void Dispose()
        {
            _disposed = true;
            string unused;
            StopWatch(false, out unused);
        }
    }
}
