using System;
using System.Collections;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.Globalization;
using System.IO;
using System.Net;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;

namespace WinSecurePC.Core
{
    public sealed class DiscordInboundMessage
    {
        public string Id { get; set; }
        public string AuthorId { get; set; }
        public string AuthorUsername { get; set; }
        public bool AuthorIsBot { get; set; }
        public string Content { get; set; }
    }

    public interface IDiscordApiTransport
    {
        List<DiscordInboundMessage> FetchChannelMessages(string botToken, string channelId, string afterMessageId, out int retryAfterSeconds, out string errorDetail);
        bool PostChannelMessage(string botToken, string channelId, string content, string attachmentFileName, byte[] attachmentBytes, out string errorDetail);
    }

    /// <summary>
    /// Hermes-style Private Discord Channel Bot Bridge for WinSecurePC v2.0.0.
    /// - Uses strictly outbound HTTPS TLS 1.3/1.2 pinned to discord.com:443 (zero inbound listening ports).
    /// - Fails closed on Channel ID + optional Allowed Discord User ID(s) and ignores all bot messages.
    /// - When an LLM is active (Local URL/Port, Embedded GGUF llama.cpp, or Cloud API), converses naturally
    ///   using live host/network/PQC context while enforcing the exact non-destructive safety gate, and
    ///   attaches requested screenshots (Dashboard, Forensics, World Map, Heatmaps, LLM) or Forensic Reports.
    /// - When NO LLM is connected, responds automatically via deterministic keywords:
    ///   status, connections, blocks, ports, screenshot / dashboard, forensics, worldmap, heatmap, report, help.
    /// </summary>
    public sealed class DiscordBotBridge : IDisposable
    {
        private readonly object _sync = new object();
        private readonly ConnectionTrackerEngine _engine;
        private readonly EmergencyAlertDispatcher _alerts;
        private readonly Func<string, byte[]> _liveUiScreenshotProvider;
        private readonly Func<string, Tuple<string, byte[]>> _reportGeneratorCallback;
        private readonly WebcamTimedWatchController _webcamWatch;

        private IDiscordApiTransport _transport;
        private Timer _pollTimer;
        private int _polling;
        private string _lastSeenMessageId = "";
        private string _activeChannelSeeded = "";
        private bool _warnedEmptyContentIntent;
        private DateTime _rateLimitResumeUtc = DateTime.MinValue;

        private string _state = "DISABLED";
        private string _detail = "Private Discord channel bot disabled.";
        private int _messagesHandled;
        private volatile bool _disposed;

        public string State { get { lock (_sync) { return _state; } } }
        public string Detail { get { lock (_sync) { return _detail; } } }
        public int MessagesHandled { get { lock (_sync) { return _messagesHandled; } } }
        public WebcamTimedWatchController WebcamWatch { get { return _webcamWatch; } }

        public DiscordBotBridge(
            ConnectionTrackerEngine engine,
            EmergencyAlertDispatcher alerts,
            Func<string, byte[]> liveUiScreenshotProvider,
            Func<string, Tuple<string, byte[]>> reportGeneratorCallback)
        {
            _engine = engine;
            _alerts = alerts;
            _liveUiScreenshotProvider = liveUiScreenshotProvider;
            _reportGeneratorCallback = reportGeneratorCallback;
            _transport = new HttpsDiscordApiTransport();
            _webcamWatch = new WebcamTimedWatchController(
                delegate
                {
                    return _alerts != null ? _alerts.GetSafeClientConfig() : new CommsAndAlertsConfig();
                },
                delegate(out byte[] framePng, out string camLabel, out string camErr)
                {
                    string baseDir = _engine != null ? _engine.BaseDir : AppDomain.CurrentDomain.BaseDirectory;
                    return SessionCaptureClient.TryCaptureFromInteractiveSession("WEBCAM", "webcam", baseDir, 8500, out framePng, out camLabel, out camErr);
                },
                delegate(string msgText, string fileName, byte[] fileBytes, out string postErr)
                {
                    postErr = null;
                    CommsAndAlertsConfig c = _alerts != null ? _alerts.GetSafeClientConfig() : null;
                    string tok = _alerts != null ? _alerts.ReadDiscordBotTokenFromSecureMemory() : "";
                    if (c == null || !c.EnableDiscordBot || string.IsNullOrEmpty(c.DiscordPrivateChannelId) || string.IsNullOrEmpty(tok))
                    {
                        postErr = "Discord Bot is disabled or missing Bot Token / Private Channel ID.";
                        return false;
                    }
                    return _transport.PostChannelMessage(tok, c.DiscordPrivateChannelId, Truncate(msgText ?? "", 1920), fileName, fileBytes, out postErr);
                },
                _engine != null ? _engine.LogStore : null);
        }

        public void SetTransportForTests(IDiscordApiTransport customTransport)
        {
            _transport = customTransport ?? new HttpsDiscordApiTransport();
        }

        public void SyncTimerState()
        {
            CommsAndAlertsConfig cfg = _alerts != null ? _alerts.GetSafeClientConfig() : new CommsAndAlertsConfig();
            string token = _alerts != null ? _alerts.ReadDiscordBotTokenFromSecureMemory() : "";

            lock (_sync)
            {
                if (_disposed || !cfg.EnableDiscordBot || string.IsNullOrEmpty(cfg.DiscordPrivateChannelId) || string.IsNullOrEmpty(token))
                {
                    if (_pollTimer != null)
                    {
                        try { _pollTimer.Dispose(); } catch { }
                        _pollTimer = null;
                    }
                    _state = cfg.EnableDiscordBot ? "MISCONFIGURED" : "DISABLED";
                    _detail = cfg.EnableDiscordBot
                        ? "Discord Bot enabled, waiting for Bot Token and numeric Private Channel ID."
                        : "Private Discord channel bot disabled.";
                    return;
                }

                if (_activeChannelSeeded != cfg.DiscordPrivateChannelId)
                {
                    _lastSeenMessageId = "";
                    _activeChannelSeeded = cfg.DiscordPrivateChannelId;
                    _warnedEmptyContentIntent = false;
                }

                if (_pollTimer == null)
                {
                    _state = "POLLING";
                    _detail = "Connected to private Discord channel " + cfg.DiscordPrivateChannelId + " over TLS.";
                    _pollTimer = new Timer(delegate { PollOnce(); }, null, 1200, 3500);
                }
            }
        }

        public bool SendTestGreeting(CommsAndAlertsConfig draftOrNull, out string statusMessage)
        {
            CommsAndAlertsConfig cfg = draftOrNull != null ? draftOrNull : (_alerts != null ? _alerts.GetSafeClientConfig() : new CommsAndAlertsConfig());
            cfg.ClampAndSanitize();

            string token = (draftOrNull != null && !string.IsNullOrEmpty(draftOrNull.DiscordBotToken) &&
                            draftOrNull.DiscordBotToken != CommsAndAlertsConfig.SecretKeepPlaceholder)
                ? draftOrNull.DiscordBotToken.Trim()
                : (_alerts != null ? _alerts.ReadDiscordBotTokenFromSecureMemory() : "");

            if (string.IsNullOrEmpty(token) || string.IsNullOrEmpty(cfg.DiscordPrivateChannelId))
            {
                statusMessage = "Enter a valid Discord Bot Token and numeric Private Channel ID first.";
                return false;
            }

            byte[] png = CaptureOrRenderDashboardPng("dashboard");
            string text = "**[WinSecurePC v" + AppConstants.Version + " — Private Discord Bot Connected]**\n" +
                          BuildCompactStatusSummary() +
                          "\nType `help` for analyst commands (`dashboard`, `dashboard all`, `desktop`, `webcam`, `webcam 30 5`, `power`, `lock`, `systemstats`, `top`, `listeners`, `services`, `logins`, `connections`, `blocks`, `report`) or chat naturally when an LLM is active.";

            string err;
            bool ok = _transport.PostChannelMessage(token, cfg.DiscordPrivateChannelId, text, "winsecurepc-dashboard.png", png, out err);
            lock (_sync)
            {
                _state = ok ? "CONNECTED" : "ERROR";
                _detail = ok ? ("Verified private channel " + cfg.DiscordPrivateChannelId + " over TLS.") : ("Discord test failed: " + err);
            }
            statusMessage = ok
                ? "Sent live status & Dashboard PNG screenshot to private Discord channel " + cfg.DiscordPrivateChannelId + "."
                : ("Discord Bot test failed: " + err);
            return ok;
        }

        public bool SendAccountSpecificRecoveryMessage(
            string accountSpecificChannelIdOptional,
            string linkedDiscordUserIdOptional,
            string headline,
            string body,
            out string detail)
        {
            detail = "";
            CommsAndAlertsConfig cfg = _alerts != null ? _alerts.GetSafeClientConfig() : null;
            string token = _alerts != null ? _alerts.ReadDiscordBotTokenFromSecureMemory() : "";

            string targetChannel = !string.IsNullOrWhiteSpace(accountSpecificChannelIdOptional)
                ? accountSpecificChannelIdOptional.Trim()
                : (cfg != null ? (cfg.DiscordPrivateChannelId ?? "").Trim() : "");

            if (string.IsNullOrEmpty(targetChannel))
            {
                detail = "Linked Discord private channel ID is not configured for this account.";
                return false;
            }
            for (int i = 0; i < targetChannel.Length; i++)
            {
                if (!char.IsDigit(targetChannel[i]))
                {
                    detail = "Invalid Discord channel ID format.";
                    return false;
                }
            }

            if (string.IsNullOrEmpty(token))
            {
                detail = "Discord Bot Token is not configured in Settings -> Emergency Alerts & Discord.";
                return false;
            }

            string mention = "";
            if (!string.IsNullOrWhiteSpace(linkedDiscordUserIdOptional))
            {
                string uid = linkedDiscordUserIdOptional.Trim();
                bool digitsOnly = uid.Length > 0;
                for (int i = 0; i < uid.Length; i++)
                {
                    if (!char.IsDigit(uid[i])) { digitsOnly = false; break; }
                }
                if (digitsOnly) mention = "<@" + uid + "> ";
            }

            string msg = mention + "🔑 **" + (headline ?? "WinSecurePC Account Password Recovery") + "**\n```text\n" +
                         Truncate(body ?? "", 1650) + "\n```";
            bool ok = _transport.PostChannelMessage(token, targetChannel, msg, null, null, out detail);
            if (ok && string.IsNullOrEmpty(detail))
            {
                detail = "Sent encrypted Discord recovery token to linked Discord channel " + targetChannel + ".";
            }
            return ok;
        }

        public void ForwardEmergencyAlertToChannel(string headline, string body)
        {
            CommsAndAlertsConfig cfg = _alerts != null ? _alerts.GetSafeClientConfig() : null;
            if (cfg == null || !cfg.EnableDiscordBot || !cfg.ForwardEmergencyAlertsToDiscord || string.IsNullOrEmpty(cfg.DiscordPrivateChannelId))
            {
                return;
            }
            string token = _alerts.ReadDiscordBotTokenFromSecureMemory();
            if (string.IsNullOrEmpty(token)) return;

            string msg = "🚨 **" + (headline ?? "WinSecurePC Emergency Alert") + "**\n```text\n" +
                         Truncate(body ?? "", 1650) + "\n```";
            string err;
            _transport.PostChannelMessage(token, cfg.DiscordPrivateChannelId, msg, null, null, out err);
        }

        public void PostHostStatusNotificationToChannel(string category, string headline, string body)
        {
            CommsAndAlertsConfig cfg = _alerts != null ? _alerts.GetSafeClientConfig() : null;
            if (cfg == null || !cfg.EnableDiscordBot || string.IsNullOrEmpty(cfg.DiscordPrivateChannelId))
            {
                return;
            }
            string token = _alerts.ReadDiscordBotTokenFromSecureMemory();
            if (string.IsNullOrEmpty(token)) return;

            string hl = headline ?? "WinSecurePC Host Status Notification";
            string catUpper = (category ?? "").ToUpperInvariant();
            string icon = "🖥️";
            if (catUpper.IndexOf("LOCK", StringComparison.Ordinal) >= 0)
            {
                icon = hl.IndexOf("UNLOCKED", StringComparison.OrdinalIgnoreCase) >= 0 ? "🔓" : "🔒";
            }
            else if (catUpper.IndexOf("POWER", StringComparison.Ordinal) >= 0 || catUpper.IndexOf("BATTERY", StringComparison.Ordinal) >= 0)
            {
                icon = (hl.IndexOf("Plugged In", StringComparison.OrdinalIgnoreCase) >= 0 || hl.IndexOf("100%", StringComparison.OrdinalIgnoreCase) >= 0)
                    ? "🔌"
                    : "🔋";
            }

            string msg = icon + " **" + hl + "**\n```text\n" +
                         Truncate(body ?? "", 1650) + "\n```";
            string err;
            _transport.PostChannelMessage(token, cfg.DiscordPrivateChannelId, msg, null, null, out err);
        }

        public void PollOnce()
        {
            if (_disposed) return;
            if (DateTime.UtcNow < _rateLimitResumeUtc) return;
            if (Interlocked.Exchange(ref _polling, 1) == 1) return;

            try
            {
                CommsAndAlertsConfig cfg = _alerts != null ? _alerts.GetSafeClientConfig() : null;
                string token = _alerts != null ? _alerts.ReadDiscordBotTokenFromSecureMemory() : "";
                if (cfg == null || !cfg.EnableDiscordBot || string.IsNullOrEmpty(cfg.DiscordPrivateChannelId) || string.IsNullOrEmpty(token))
                {
                    return;
                }

                string afterId;
                lock (_sync) { afterId = _lastSeenMessageId; }

                int retrySec;
                string err;
                List<DiscordInboundMessage> msgs = _transport.FetchChannelMessages(token, cfg.DiscordPrivateChannelId, afterId, out retrySec, out err);
                if (retrySec > 0)
                {
                    _rateLimitResumeUtc = DateTime.UtcNow.AddSeconds(Math.Min(60, retrySec));
                    return;
                }
                if (msgs == null)
                {
                    lock (_sync)
                    {
                        _state = "ERROR";
                        _detail = "Discord API: " + (err ?? "poll error");
                    }
                    return;
                }

                lock (_sync)
                {
                    _state = "CONNECTED";
                    _detail = "Listening on private channel " + cfg.DiscordPrivateChannelId + " (TLS 1.3/1.2).";
                }

                if (msgs.Count == 0) return;

                // Sort ascending by numeric Discord Snowflake ID
                msgs.Sort(CompareSnowflakes);

                // First seed poll (when afterId was empty): advance watermark to latest existing message without replaying history!
                if (string.IsNullOrEmpty(afterId))
                {
                    lock (_sync)
                    {
                        _lastSeenMessageId = msgs[msgs.Count - 1].Id;
                    }
                    return;
                }

                HashSet<string> allowedUsers = cfg.ParseAllowedDiscordUsersSet();
                for (int i = 0; i < msgs.Count; i++)
                {
                    DiscordInboundMessage m = msgs[i];
                    if (m == null || string.IsNullOrEmpty(m.Id)) continue;
                    lock (_sync) { _lastSeenMessageId = m.Id; }

                    // Hard loop & authorization guards: never process bot messages or unauthorized Discord user IDs
                    if (m.AuthorIsBot) continue;
                    if (allowedUsers.Count > 0 && !allowedUsers.Contains(m.AuthorId ?? ""))
                    {
                        if (_engine != null && _engine.LogStore != null)
                        {
                            _engine.LogStore.AppendAppLog("WARN", "DiscordAuth",
                                "Ignored Discord message in private channel from non-allowlisted User ID " + (m.AuthorId ?? "unknown"));
                        }
                        continue;
                    }

                    ProcessAuthorizedUserMessage(token, cfg.DiscordPrivateChannelId, m);
                }
            }
            catch (Exception ex)
            {
                lock (_sync)
                {
                    _state = "ERROR";
                    _detail = "Discord poll exception: " + ex.Message;
                }
            }
            finally
            {
                Interlocked.Exchange(ref _polling, 0);
            }
        }

        public void ProcessAuthorizedUserMessage(string token, string channelId, DiscordInboundMessage msg)
        {
            string raw = StripLeadingDiscordMentions((msg.Content ?? "").Trim());
            if (string.IsNullOrEmpty(raw))
            {
                if (!_warnedEmptyContentIntent)
                {
                    _warnedEmptyContentIntent = true;
                    string hintErr;
                    _transport.PostChannelMessage(
                        token,
                        channelId,
                        "ℹ️ **WinSecurePC Notice:** Received an empty message payload. Enable **Message Content Intent** under *Bot -> Privileged Gateway Intents* in the Discord Developer Portal (or `@mention` the bot) so WinSecurePC can read your commands.",
                        null,
                        null,
                        out hintErr);
                }
                return;
            }

            CommsAndAlertsConfig cfg = _alerts != null ? _alerts.GetSafeClientConfig() : new CommsAndAlertsConfig();
            string replyText;
            string attachName;
            byte[] attachBytes;
            Action postReplyDeferredAction;
            EvaluateCommandOrLlmChat(raw, cfg, msg != null ? msg.AuthorId : "", out replyText, out attachName, out attachBytes, out postReplyDeferredAction);

            string postErr;
            if (_transport.PostChannelMessage(token, channelId, Truncate(replyText, 1920), attachName, attachBytes, out postErr))
            {
                lock (_sync) { _messagesHandled++; }
            }

            if (postReplyDeferredAction != null)
            {
                try { postReplyDeferredAction(); } catch { }
            }
        }

        public void EvaluateCommandOrLlmChat(
            string userPrompt,
            out string replyText,
            out string attachmentFileName,
            out byte[] attachmentBytes)
        {
            CommsAndAlertsConfig cfg = _alerts != null ? _alerts.GetSafeClientConfig() : new CommsAndAlertsConfig();
            Action deferred;
            EvaluateCommandOrLlmChat(userPrompt, cfg, "", out replyText, out attachmentFileName, out attachmentBytes, out deferred);
            if (deferred != null)
            {
                try { deferred(); } catch { }
            }
        }

        public void EvaluateCommandOrLlmChat(
            string userPrompt,
            CommsAndAlertsConfig activeCommsCfg,
            string authorDiscordId,
            out string replyText,
            out string attachmentFileName,
            out byte[] attachmentBytes,
            out Action postReplyDeferredAction)
        {
            attachmentFileName = null;
            attachmentBytes = null;
            postReplyDeferredAction = null;

            CommsAndAlertsConfig cfg = activeCommsCfg ?? (_alerts != null ? _alerts.GetSafeClientConfig() : new CommsAndAlertsConfig());
            string cleaned = InputSecurityGuard.SanitizeBoundedText((userPrompt ?? "").Trim().TrimStart('/', '!'), 900, false);
            while (cleaned.StartsWith("--", StringComparison.Ordinal))
            {
                cleaned = cleaned.Substring(2).Trim();
            }
            string lower = cleaned.ToLowerInvariant();
            string baseDir = _engine != null ? _engine.BaseDir : AppDomain.CurrentDomain.BaseDirectory;

            // 1. Webcam Photo Capture & Timed Surveillance Watch (webcam, webcam <5|10|30|60|300> [5m..60m], webcam watch, webcam stop, webcam status)
            if (IsWebcamCaptureRequest(lower))
            {
                HandleDiscordWebcamCommand(cleaned, lower, cfg, baseDir, out replyText, out attachmentFileName, out attachmentBytes);
                return;
            }

            // 2. Entire Physical Multi-Monitor Desktop Screenshot (desktop, fullscreen, monitors, --desktop)
            bool wantsDesktop = IsDesktopCaptureRequest(lower);
            string desktopDims = null;
            string desktopErr = null;
            if (wantsDesktop)
            {
                byte[] deskPng;
                if (SessionCaptureClient.TryCaptureFromInteractiveSession("DESKTOP", "desktop", baseDir, 7500, out deskPng, out desktopDims, out desktopErr) &&
                    deskPng != null && deskPng.Length > 256)
                {
                    attachmentFileName = "winsecurepc-desktop.png";
                    attachmentBytes = deskPng;
                }
            }

            // 3. Forensic Report or Full Dashboard / Multi-Screen Overview Screenshot
            bool wantsReport = !wantsDesktop && (lower == "report" || lower.Contains("generate report") || lower.Contains("send report") || lower.Contains("forensic report"));
            string requestedView = (!wantsDesktop && !wantsReport) ? DetectScreenshotViewKeyword(lower) : null;

            if (wantsReport && _reportGeneratorCallback != null)
            {
                try
                {
                    Tuple<string, byte[]> rep = _reportGeneratorCallback(cleaned);
                    if (rep != null && rep.Item2 != null && rep.Item2.Length > 0)
                    {
                        attachmentFileName = rep.Item1;
                        attachmentBytes = rep.Item2;
                    }
                }
                catch { }
            }
            else if (!string.IsNullOrEmpty(requestedView))
            {
                attachmentBytes = CaptureOrRenderDashboardPng(requestedView);
                attachmentFileName = "winsecurepc-" + requestedView + ".png";
            }

            // 4. Deterministic Analyst & Remote Containment Commands (always instant, both with and without LLM)
            string actionReply;
            if (TryExecuteAnalystOrContainmentCommand(cleaned, lower, cfg, authorDiscordId, out actionReply, out postReplyDeferredAction))
            {
                replyText = actionReply;
                return;
            }

            if (wantsDesktop)
            {
                if (attachmentBytes != null)
                {
                    replyText = "🖥️ **WinSecurePC Entire Desktop Screenshot** (`" + (string.IsNullOrEmpty(desktopDims) ? "Full Virtual Screen" : desktopDims) + "`)\n" +
                                BuildCompactStatusSummary();
                }
                else
                {
                    replyText = "⚠️ **Desktop Screenshot Failed:** " + (string.IsNullOrEmpty(desktopErr) ? "No active unlocked interactive Windows desktop session was available." : desktopErr);
                }
                return;
            }

            bool llmConnected = IsLlmActiveAndReady();

            // 5. Standard Deterministic Keywords (mandatory fallback when no LLM is connected)
            if (!llmConnected || IsPureDeterministicKeyword(lower, requestedView))
            {
                replyText = BuildDeterministicKeywordResponse(lower, requestedView, wantsReport, llmConnected, cfg);
                if (attachmentBytes == null && (lower == "screenshot" || lower == "dashboard"))
                {
                    attachmentBytes = CaptureOrRenderDashboardPng("dashboard");
                    attachmentFileName = "winsecurepc-dashboard.png";
                }
                return;
            }

            // 6. Active LLM Conversational Analysis (air-gapped & strictly non-destructive, enriched with live systemstats!)
            string llmAnswer;
            if (_engine != null && _engine.LlmEngine != null &&
                _engine.LlmEngine.TryAnswerReadOnlyForensicChat(cleaned, BuildLiveContextBlockForLlm(), out llmAnswer) &&
                !string.IsNullOrWhiteSpace(llmAnswer))
            {
                replyText = "🛡️ **WinSecurePC LLM Analyst**\n" + llmAnswer.Trim();
                return;
            }

            // Fallback cleanly to deterministic telemetry if the LLM server timed out or was unreachable
            replyText = BuildDeterministicKeywordResponse(lower, requestedView, wantsReport, false, cfg) +
                        "\n*(Note: Active LLM endpoint did not respond in time; answered via deterministic local telemetry.)*";
        }

        private void HandleDiscordWebcamCommand(
            string cleaned,
            string lower,
            CommsAndAlertsConfig cfg,
            string baseDir,
            out string replyText,
            out string attachmentFileName,
            out byte[] attachmentBytes)
        {
            replyText = null;
            attachmentFileName = null;
            attachmentBytes = null;

            string sub = lower;
            if (sub.StartsWith("webcam", StringComparison.Ordinal))
            {
                sub = sub.Substring(6).Trim();
            }
            else if (sub.StartsWith("cam ", StringComparison.Ordinal))
            {
                sub = sub.Substring(4).Trim();
            }
            else if (sub.StartsWith("camera ", StringComparison.Ordinal))
            {
                sub = sub.Substring(7).Trim();
            }
            else
            {
                sub = "";
            }

            // Always allow checking status or stopping an active watch even if operator just flipped the switch off
            if (sub == "stop" || sub == "off" || sub == "cancel" || sub == "end")
            {
                string stopMsg = null;
                bool stopped = _webcamWatch != null && _webcamWatch.StopWatch(true, out stopMsg);
                replyText = (stopped ? "⏹️ " : "ℹ️ ") + "**Webcam Watch:** " + (stopMsg ?? "No timed webcam watch is active.");
                return;
            }

            if (sub == "status" || sub == "info")
            {
                WebcamWatchStatusInfo wst = _webcamWatch != null ? _webcamWatch.GetStatus() : new WebcamWatchStatusInfo();
                replyText = "📷 **WinSecurePC Webcam Surveillance Status**\n" +
                            "• **Policy Switch:** `" + (cfg.EnableDiscordWebcamCapture ? "ENABLED" : "DISABLED") + "`\n" +
                            "• **Configured Default:** `Every " + cfg.WebcamWatchIntervalSeconds + "s` for `" + cfg.WebcamWatchDurationMinutes + "m` (max `60m` · 5-min batch upload)\n" +
                            "• **Runtime State:** `" + wst.FormatSummaryLine() + "`";
                return;
            }

            if (!cfg.EnableDiscordWebcamCapture)
            {
                replyText = "🔒 **Webcam Capture Disabled by Operator Policy**\n" +
                            "Enable **Allow Discord Webcam Capture (`webcam`)** under `Settings -> Alerts, Discord & OS Logs` and click **Save Alerts & Discord Settings** to permit single or timed webcam captures.";
                return;
            }

            // Timed watch using saved defaults ("webcam watch" / "webcam start" / "webcam auto")
            if (sub == "watch" || sub == "start" || sub == "auto" || sub == "timer")
            {
                int defInt = CommsAndAlertsConfig.NormalizeWebcamIntervalSeconds(cfg.WebcamWatchIntervalSeconds);
                int defDur = CommsAndAlertsConfig.ClampWebcamDurationMinutes(cfg.WebcamWatchDurationMinutes);
                string startMsg = null;
                bool ok = _webcamWatch != null && _webcamWatch.StartWatch(defInt, defDur, true, out startMsg);
                replyText = (ok ? "📷 **Timed Webcam Watch Started**\n• " : "⚠️ **Timed Webcam Watch Failed:** ") + (startMsg ?? "Unavailable");
                return;
            }

            // Timed watch with explicit interval [and optional duration]: e.g. "webcam 10", "webcam 30 15", "webcam 5s 1h", "webcam every 60s for 30m"
            if (!string.IsNullOrEmpty(sub) &&
                sub != "--webcam" &&
                !lower.Contains("take a photo") &&
                !lower.Contains("webcam photo"))
            {
                int parsedIntervalSec;
                int parsedDurationMin;
                string parseErr;
                if (!TryParseWebcamWatchArguments(sub, cfg.WebcamWatchDurationMinutes, out parsedIntervalSec, out parsedDurationMin, out parseErr))
                {
                    replyText = "⚠️ **Invalid Timed Webcam Arguments:** " + parseErr + "\n" +
                                "• Usage: `webcam` *(instant photo)*, `webcam <5|10|30|60|300> [5m..60m|1h]`, `webcam watch`, `webcam status`, or `webcam stop`.";
                    return;
                }

                string startMsg = null;
                bool ok = _webcamWatch != null && _webcamWatch.StartWatch(parsedIntervalSec, parsedDurationMin, true, out startMsg);
                replyText = (ok ? "📷 **Timed Webcam Watch Started**\n• " : "⚠️ **Timed Webcam Watch Failed:** ") + (startMsg ?? "Unavailable");
                return;
            }

            // Plain "webcam" / "cam" / "camera" / "photo": instant single live photo
            byte[] camPng;
            string camLabel;
            string camErr;
            if (SessionCaptureClient.TryCaptureFromInteractiveSession("WEBCAM", "webcam", baseDir, 8500, out camPng, out camLabel, out camErr) &&
                camPng != null && camPng.Length > 256)
            {
                attachmentFileName = "winsecurepc-webcam.png";
                attachmentBytes = camPng;
                replyText = "📷 **WinSecurePC Live Webcam Capture** — `" + (string.IsNullOrEmpty(camLabel) ? "Camera" : camLabel) + "`\n" +
                            "• Timestamp: `UTC " + DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture) + "Z`";
            }
            else
            {
                replyText = "⚠️ **Webcam Capture Unavailable:** " + (string.IsNullOrEmpty(camErr) ? "No accessible camera hardware or interactive session." : camErr);
            }
        }

        private static bool TryParseWebcamWatchArguments(
            string rawArgs,
            int defaultDurationMinutes,
            out int intervalSeconds,
            out int durationMinutes,
            out string errorMessage)
        {
            intervalSeconds = 30;
            durationMinutes = CommsAndAlertsConfig.ClampWebcamDurationMinutes(defaultDurationMinutes > 0 ? defaultDurationMinutes : 5);
            errorMessage = null;

            string[] rawTokens = (rawArgs ?? "").Split(new char[] { ' ', ',', '\t' }, StringSplitOptions.RemoveEmptyEntries);
            List<string> tokens = new List<string>();
            for (int i = 0; i < rawTokens.Length; i++)
            {
                string t = rawTokens[i].Trim().TrimStart('-').ToLowerInvariant();
                if (string.IsNullOrEmpty(t) || t == "every" || t == "for" || t == "watch" || t == "start" || t == "interval" || t == "limit")
                    continue;
                tokens.Add(t);
            }

            if (tokens.Count == 0)
            {
                errorMessage = "Specify an interval of 5, 10, 30, 60, or 300 seconds.";
                return false;
            }

            // Token 0: Interval (5, 10, 30, 60, or 300 seconds; also accept 5m / 5min as 300s)
            string intTok = tokens[0];
            int parsedInt;
            if (intTok == "5m" || intTok == "5min" || intTok == "5mins")
            {
                parsedInt = 300;
            }
            else
            {
                if (intTok.EndsWith("seconds", StringComparison.Ordinal)) intTok = intTok.Substring(0, intTok.Length - 7);
                else if (intTok.EndsWith("second", StringComparison.Ordinal)) intTok = intTok.Substring(0, intTok.Length - 6);
                else if (intTok.EndsWith("secs", StringComparison.Ordinal)) intTok = intTok.Substring(0, intTok.Length - 4);
                else if (intTok.EndsWith("sec", StringComparison.Ordinal)) intTok = intTok.Substring(0, intTok.Length - 3);
                else if (intTok.EndsWith("s", StringComparison.Ordinal)) intTok = intTok.Substring(0, intTok.Length - 1);

                if (!int.TryParse(intTok.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out parsedInt))
                {
                    errorMessage = "Interval must be 5, 10, 30, 60, or 300 seconds.";
                    return false;
                }
            }

            if (!CommsAndAlertsConfig.IsSupportedWebcamIntervalSeconds(parsedInt))
            {
                errorMessage = "Unsupported interval '" + parsedInt.ToString(CultureInfo.InvariantCulture) + "s'. Supported intervals are 5, 10, 30, 60, or 300 seconds.";
                return false;
            }
            intervalSeconds = parsedInt;

            // Optional Token 1: Duration (default 5 minutes, max 60 minutes / 1 hour)
            if (tokens.Count >= 2)
            {
                string durTok = tokens[1];
                int parsedDurMin;
                if (durTok == "1h" || durTok == "1hr" || durTok == "1hour")
                {
                    parsedDurMin = 60;
                }
                else if (durTok.EndsWith("hours", StringComparison.Ordinal) || durTok.EndsWith("hour", StringComparison.Ordinal) ||
                         durTok.EndsWith("hrs", StringComparison.Ordinal) || durTok.EndsWith("hr", StringComparison.Ordinal) ||
                         durTok.EndsWith("h", StringComparison.Ordinal))
                {
                    string hNum = durTok.TrimEnd('h', 'o', 'u', 'r', 's');
                    double hoursVal;
                    if (!double.TryParse(hNum, NumberStyles.Float, CultureInfo.InvariantCulture, out hoursVal))
                    {
                        errorMessage = "Invalid time limit '" + tokens[1] + "'. Use 1 to 60 minutes (or 1h).";
                        return false;
                    }
                    parsedDurMin = (int)Math.Round(hoursVal * 60.0);
                }
                else
                {
                    if (durTok.EndsWith("minutes", StringComparison.Ordinal)) durTok = durTok.Substring(0, durTok.Length - 7);
                    else if (durTok.EndsWith("minute", StringComparison.Ordinal)) durTok = durTok.Substring(0, durTok.Length - 6);
                    else if (durTok.EndsWith("mins", StringComparison.Ordinal)) durTok = durTok.Substring(0, durTok.Length - 4);
                    else if (durTok.EndsWith("min", StringComparison.Ordinal)) durTok = durTok.Substring(0, durTok.Length - 3);
                    else if (durTok.EndsWith("m", StringComparison.Ordinal)) durTok = durTok.Substring(0, durTok.Length - 1);

                    if (!int.TryParse(durTok.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out parsedDurMin))
                    {
                        errorMessage = "Invalid time limit '" + tokens[1] + "'. Specify 1 to 60 minutes (default 5m, max 60m / 1h).";
                        return false;
                    }
                }

                if (parsedDurMin < 1 || parsedDurMin > 60)
                {
                    errorMessage = "Time limit must be between 1 and 60 minutes (up to 1 hour max).";
                    return false;
                }
                durationMinutes = parsedDurMin;
            }

            return true;
        }

        private bool IsLlmActiveAndReady()
        {
            if (_engine == null || _engine.LlmEngine == null) return false;
            LlmOverviewReport ov = _engine.LlmEngine.GetOverviewReport();
            return ov != null && ov.Settings != null && ov.Settings.ActivateLlm;
        }

        private static bool IsWebcamCaptureRequest(string lower)
        {
            return lower == "webcam" || lower == "cam" || lower == "camera" || lower == "photo" ||
                   lower == "snapcam" || lower.StartsWith("webcam ", StringComparison.Ordinal) ||
                   lower.StartsWith("cam ", StringComparison.Ordinal) || lower.StartsWith("camera ", StringComparison.Ordinal) ||
                   lower.Contains("--webcam") || lower.Contains("take a photo") || lower.Contains("webcam photo");
        }

        private static bool IsDesktopCaptureRequest(string lower)
        {
            return lower == "desktop" || lower == "fullscreen" || lower == "monitors" ||
                   lower == "desktop screenshot" || lower == "full desktop" || lower == "entire desktop" ||
                   lower.StartsWith("desktop ", StringComparison.Ordinal) || lower.Contains("--desktop");
        }

        private static bool IsPureDeterministicKeyword(string lower, string requestedView)
        {
            if (!string.IsNullOrEmpty(requestedView))
            {
                // If it's a pure view command (like "dashboard", "dashboard all", "dashboard blocked", "worldmap"), handle deterministically;
                // if it's a conversational question like "analyze the dashboard screenshot and explain suspicious flows", let LLM answer too!
                if (lower.Split(new char[] { ' ' }, StringSplitOptions.RemoveEmptyEntries).Length <= 3)
                {
                    return true;
                }
            }
            return lower == "help" || lower == "?" || lower == "commands" ||
                   lower == "status" || lower == "health" || lower == "summary" ||
                   lower == "connections" || lower == "conns" || lower == "traffic" ||
                   lower == "blocks" || lower == "blocked" || lower == "alerts" ||
                   lower == "ports" || lower == "tripwire" ||
                   lower == "screenshot" || lower == "dashboard" || lower == "forensics" ||
                   lower == "worldmap" || lower == "heatmap" || lower == "llm" || lower == "report";
        }

        private static string DetectScreenshotViewKeyword(string lower)
        {
            if (lower == "allscreens" || lower == "alltabs" || lower == "fullscreens" || lower == "overview" ||
                lower == "dashboard all" || lower == "dashboard --all" || lower == "screenshot all" || lower == "screenshot --all" ||
                lower.Contains("entire dashboard") || lower.Contains("all screens"))
            {
                return "all";
            }

            if (lower.StartsWith("dashboard ", StringComparison.Ordinal) || lower.StartsWith("screenshot ", StringComparison.Ordinal))
            {
                string[] parts = lower.Split(new char[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length >= 2)
                {
                    string arg = parts[1].TrimStart('-');
                    if (arg == "all" || arg == "full" || arg == "overview") return "all";
                    if (arg == "live" || arg == "blocked" || arg == "blocks" || arg == "logging" || arg == "logs" ||
                        arg == "policies" || arg == "regions" || arg == "geo" || arg == "allowlist" ||
                        arg == "forensics" || arg == "local" || arg == "access" || arg == "datatracker" ||
                        arg == "worldmap" || arg == "calendar" || arg == "actors" || arg == "heatmap" || arg == "exposure" ||
                        arg == "lan" || arg == "ignored" || arg == "llm" || arg == "settings" || arg == "about")
                    {
                        return arg;
                    }
                }
            }

            if (lower == "worldmap" || lower.Contains("world map") || lower.Contains("country map")) return "worldmap";
            if (lower == "calendar" || lower.Contains("calendar map")) return "calendar";
            if (lower == "heatmap" || lower.Contains("heat map") || lower.Contains("blueteam") || lower.Contains("blue team")) return "heatmap";
            if (lower == "forensics" || lower.Contains("forensic map") || lower.Contains("process map")) return "forensics";
            if (lower == "datatracker" || lower.Contains("data tracker")) return "datatracker";
            if (lower == "llm screenshot" || lower.Contains("llm page")) return "llm";
            if (lower == "screenshot" || lower == "dashboard" || lower == "dash" || lower.Contains("screenshot") || lower.Contains("dashboard")) return "dashboard";
            return null;
        }

        private bool TryExecuteAnalystOrContainmentCommand(
            string cleaned,
            string lower,
            CommsAndAlertsConfig cfg,
            string authorDiscordId,
            out string replyText,
            out Action deferredAction)
        {
            replyText = null;
            deferredAction = null;

            // 0. power / battery / lock / screen / lockstatus (Live Screen Lock + AC Plugged-In + Battery % Telemetry)
            if (lower == "power" || lower == "battery" || lower == "ac" ||
                lower == "lock" || lower == "lockstatus" || lower == "screen" || lower == "screenlock")
            {
                HostPowerAndLockSnapshot hp = HostPowerAndLockMonitor.QueryLiveHostState();
                string lifeLine = (hp.BatteryRemainingSeconds.HasValue && hp.BatteryRemainingSeconds.Value > 0 && hp.IsAcPluggedIn == false)
                    ? ("\n• **Estimated Remaining:** `" + TimeSpan.FromSeconds(hp.BatteryRemainingSeconds.Value).ToString(@"hh\:mm") + "`")
                    : "";
                replyText = "🔋 **WinSecurePC Host Screen & Power Telemetry**\n" +
                            "• **Workstation Screen:** `" + hp.FormatScreenLockLabel() + "`" +
                            (hp.ConsoleSessionId >= 0 ? (" (Console Session `" + hp.ConsoleSessionId.ToString(CultureInfo.InvariantCulture) + "`)") : "") + "\n" +
                            "• **Power Source:** `" + hp.FormatPowerPlugLabel() + "`\n" +
                            "• **Battery Charge:** `" + hp.FormatBatteryPercentLabel() + "`" + lifeLine + "\n" +
                            "• **Push Notifications:** `Lock Alerts=" + (cfg.EnableScreenLockNotifications ? "ON" : "OFF") + "` · `Power Alerts=" + (cfg.EnablePowerStatusNotifications ? "ON" : "OFF") + "`";
                return true;
            }

            // 1. systemstats / sysstats / stats / perf
            if (lower == "systemstats" || lower == "sysstats" || lower == "stats" || lower == "perf" ||
                lower.StartsWith("systemstats ", StringComparison.Ordinal) || lower.Contains("--stats"))
            {
                SystemStatsSnapshot snap = SystemStatsCollector.CollectLiveSnapshot(3);
                replyText = SystemStatsCollector.FormatDiscordSystemStatsReport(snap);
                return true;
            }

            // 2. top [N] / processes
            if (lower == "top" || lower == "processes" || lower == "procs" || lower.StartsWith("top ", StringComparison.Ordinal))
            {
                int count = 5;
                string[] parts = lower.Split(new char[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length >= 2)
                {
                    int parsed;
                    if (int.TryParse(parts[1], out parsed) && parsed >= 1 && parsed <= 12) count = parsed;
                }
                SystemStatsSnapshot snap = SystemStatsCollector.CollectLiveSnapshot(count);
                StringBuilder sb = new StringBuilder();
                sb.AppendFormat(CultureInfo.InvariantCulture, "📊 **Top {0} Resource-Intensive Host Processes**\n```text\n", count);
                sb.AppendLine("BY CPU UTILIZATION:");
                for (int i = 0; i < snap.TopCpuProcesses.Count; i++)
                {
                    IntensiveProcessStatsRow p = snap.TopCpuProcesses[i];
                    sb.AppendFormat(CultureInfo.InvariantCulture, "  {0,2}. {1,-28} PID {2,-6}  CPU {3,5:0.0}%  |  MEM {4}\n",
                        i + 1, Truncate(p.ProcessName, 28), p.Pid, p.CpuPct, SystemStatsCollector.FormatBytes(p.WorkingSetBytes));
                }
                sb.AppendLine("\nBY MEMORY WORKING SET:");
                for (int i = 0; i < snap.TopMemoryProcesses.Count; i++)
                {
                    IntensiveProcessStatsRow p = snap.TopMemoryProcesses[i];
                    sb.AppendFormat(CultureInfo.InvariantCulture, "  {0,2}. {1,-28} PID {2,-6}  MEM {3,-10} |  CPU {4,5:0.0}%\n",
                        i + 1, Truncate(p.ProcessName, 28), p.Pid, SystemStatsCollector.FormatBytes(p.WorkingSetBytes), p.CpuPct);
                }
                sb.Append("```");
                replyText = sb.ToString();
                return true;
            }

            // 3. listeners / openports
            if (lower == "listeners" || lower == "openports" || lower == "listening")
            {
                replyText = SystemStatsCollector.FormatLocalListeningPortsReport(_engine);
                return true;
            }

            // 4. services
            if (lower == "services" || lower == "svcs")
            {
                replyText = SystemStatsCollector.FormatActiveSecurityServicesReport();
                return true;
            }

            // 5. logins / sessions (Console, RDP, SSH & Failed Auth ledger)
            if (lower == "logins" || lower == "sessions" || lower == "authlog")
            {
                replyText = BuildRecentLoginsSummary();
                return true;
            }

            // 5.5. gates / logicgates / reasoning (5-Layer 0-VRAM Blue-Team Logic Gate Digest)
            if (lower == "gates" || lower == "logicgates" || lower == "reasoning")
            {
                if (_engine == null || _engine.LlmEngine == null)
                {
                    replyText = "5-Layer Blue-Team Logic Gate Engine unavailable.";
                    return true;
                }
                LogicGateSweepReport gateRep = _engine.LlmEngine.EvaluateLogicGatesNow();
                StringBuilder csb = new StringBuilder();
                csb.AppendLine("🛡️ **WinSecurePC 5-Layer CPU Blue-Team Logic Gates (`0 MB VRAM`)**");
                csb.AppendLine("```text");
                csb.AppendLine(gateRep.SixLineExecutiveDigest ?? "");
                if (gateRep.TopAssessments != null && gateRep.TopAssessments.Count > 0)
                {
                    csb.AppendLine();
                    csb.AppendLine("TOP EVALUATED ACTORS:");
                    for (int i = 0; i < gateRep.TopAssessments.Count && i < 6; i++)
                    {
                        csb.AppendLine("  • " + gateRep.TopAssessments[i].SummaryLine);
                    }
                }
                csb.Append("```");
                replyText = csb.ToString();
                return true;
            }

            // 6. llm [status|start|stop|auto]
            if (lower == "llm" || lower == "llm status" || lower == "llm start" || lower == "llm stop" || lower == "llm auto")
            {
                if (_engine == null || _engine.LlmEngine == null)
                {
                    replyText = "LLM Defense Engine is unavailable.";
                    return true;
                }
                if (lower == "llm" || lower == "llm status")
                {
                    LlmStatusSummaryInfo st = _engine.LlmEngine.GetStatusSummary();
                    replyText = string.Format(CultureInfo.InvariantCulture,
                        "🧠 **WinSecurePC LLM Defense Engine**\n" +
                        "• **Activated:** `{0}` | **Mode:** `{1}` | **Sweep Active:** `{2}`\n" +
                        "• **Provider / Model:** `{3}` / `{4}`\n" +
                        "• **Decisions:** `Blocked={5}` · `Suspicious={6}` · `Allowed={7}` · `Ignored={8}`\n" +
                        "• **Headline:** {9}",
                        st.ActivateLlm ? "YES" : "NO",
                        st.OperatingMode ?? "Stopped",
                        st.SweepInProgress ? ("YES (" + (st.ActiveAgentName ?? "Running") + ")") : "NO",
                        st.ProviderDisplay ?? "—",
                        st.ModelDisplay ?? "—",
                        st.BlockedByLlmCount,
                        st.SuspiciousActiveCount,
                        st.AllowedByLlmCount,
                        st.IgnoredDecisionsCount,
                        st.StatusHeadline ?? "");
                    return true;
                }

                if (!IsRemoteMutationAuthorized(cfg, authorDiscordId, out replyText))
                {
                    return true;
                }

                string subAct = lower.Substring(4).Trim(); // start / stop / auto
                string modeMsg;
                bool okMode = _engine.LlmEngine.SetOperatingMode(subAct, out modeMsg);
                replyText = (okMode ? "✅ " : "⚠️ ") + "**LLM Remote Control:** " + modeMsg;
                return true;
            }

            // 7. lockdown [status|on|off]
            if (lower == "lockdown" || lower == "lockdown status" || lower == "lockdown on" || lower == "lockdown off")
            {
                if (_engine == null)
                {
                    replyText = "Firewall engine unavailable.";
                    return true;
                }
                TelemetrySnapshot snap = _engine.GetSnapshot();
                if (lower == "lockdown" || lower == "lockdown status")
                {
                    replyText = "🛡️ **Emergency Network Lockdown Status:** `" +
                                (snap.EmergencyLockdownActive ? "ACTIVE (ALL TRAFFIC BLOCKED)" : "INACTIVE (Normal WFP Enforcing)") + "`";
                    return true;
                }

                if (!IsRemoteMutationAuthorized(cfg, authorDiscordId, out replyText))
                {
                    return true;
                }

                bool engage = (lower == "lockdown on");
                if (engage)
                {
                    // Send the Discord confirmation FIRST, then engage OS firewall lockdown (since full lockdown severs external HTTPS including Discord!)
                    replyText = "🚨 **Engaging Emergency Network Lockdown (`BLOCK`)** — cutting all external & LAN connections immediately.\n" +
                                "*(Note: Full host lockdown also blocks Discord traffic until released locally from the WinSecurePC BLOCK button or `WinSecurePC.exe --unlock-firewall`.)*";
                    deferredAction = delegate
                    {
                        bool dummyElev;
                        string dummyMsg;
                        _engine.SetEmergencyLockdown(true, true, out dummyElev, out dummyMsg);
                    };
                    return true;
                }
                else
                {
                    bool elev;
                    string msg;
                    bool ok = _engine.SetEmergencyLockdown(false, true, out elev, out msg);
                    replyText = (ok ? "✅ " : "⚠️ ") + "**Emergency Lockdown Release:** " + msg;
                    return true;
                }
            }

            // 8. block <ip|domain> / allow <ip|domain>
            if (lower.StartsWith("block ", StringComparison.Ordinal) || lower.StartsWith("allow ", StringComparison.Ordinal))
            {
                if (_engine == null)
                {
                    replyText = "Firewall engine unavailable.";
                    return true;
                }
                if (!IsRemoteMutationAuthorized(cfg, authorDiscordId, out replyText))
                {
                    return true;
                }

                bool isBlock = lower.StartsWith("block ", StringComparison.Ordinal);
                string rawTarget = cleaned.Substring(isBlock ? 6 : 6).Trim();
                if (isBlock)
                {
                    LlmOverviewReport ov = _engine.LlmEngine != null ? _engine.LlmEngine.GetOverviewReport() : null;
                    LlmSettingsConfig llmCfg = ov != null ? ov.Settings : null;
                    string normTarget;
                    string denyReason;
                    if (!LlmActionSafetyGate.CanBlockNetworkTarget(rawTarget, llmCfg, null, out normTarget, out denyReason))
                    {
                        replyText = "🛑 **Remote Block Rejected by Anti-Lockout Safety Gate:** " + denyReason;
                        return true;
                    }
                    bool needsElev;
                    string fwMsg;
                    bool ok = _engine.AddQuickBlockRule(normTarget, 0, out needsElev, out fwMsg);
                    replyText = (ok ? "🛑 **Remote Block Applied:** `" + normTarget + "` — " : "⚠️ **Block Failed:** ") + fwMsg;
                    return true;
                }
                else
                {
                    string normKind, normVal, allowErr;
                    if (!NetworkRuleMatcher.ValidateAllowlistEntryInput("Auto", rawTarget, out normKind, out normVal, out allowErr))
                    {
                        // Try IP or Domain specifically
                        if (!NetworkRuleMatcher.ValidateAllowlistEntryInput("Ip", rawTarget, out normKind, out normVal, out allowErr) &&
                            !NetworkRuleMatcher.ValidateAllowlistEntryInput("Domain", rawTarget, out normKind, out normVal, out allowErr))
                        {
                            replyText = "⚠️ **Invalid Allow Target:** " + (allowErr ?? "Specify a valid IPv4/IPv6 address or domain.");
                            return true;
                        }
                    }
                    if (normKind == "Ip")
                    {
                        bool needsElev;
                        string fwMsg;
                        _engine.SetConnectionFirewallRule(normVal, "", "Discord-Operator", false, out needsElev, out fwMsg);
                        replyText = "✅ **Remote Allow Applied:** `" + normVal + "` — " + fwMsg;
                    }
                    else
                    {
                        _engine.UpdatePolicy(delegate(SecurityPolicyConfig p)
                        {
                            p.Blocklist.RemoveAll(delegate(AllowlistEntry x)
                            {
                                return x != null && string.Equals(x.Kind, normKind, StringComparison.OrdinalIgnoreCase) &&
                                       string.Equals(x.Value, normVal, StringComparison.OrdinalIgnoreCase);
                            });
                            p.Allowlist.RemoveAll(delegate(AllowlistEntry x)
                            {
                                return x != null && string.Equals(x.Kind, normKind, StringComparison.OrdinalIgnoreCase) &&
                                       string.Equals(x.Value, normVal, StringComparison.OrdinalIgnoreCase);
                            });
                            p.Allowlist.Add(new AllowlistEntry
                            {
                                Id = Guid.NewGuid().ToString("N").Substring(0, 8),
                                Kind = normKind,
                                Value = normVal,
                                Note = "Allowed remotely via Discord Operator"
                            });
                        });
                        replyText = "✅ **Remote Allowlist Updated:** `" + normVal + "` (`" + normKind + "`) added to Allowlist.";
                    }
                    return true;
                }
            }

            return false;
        }

        private static bool IsRemoteMutationAuthorized(CommsAndAlertsConfig cfg, string authorDiscordId, out string denyMessage)
        {
            denyMessage = null;
            HashSet<string> allowed = cfg != null ? cfg.ParseAllowedDiscordUsersSet() : new HashSet<string>();
            if (allowed.Count == 0)
            {
                denyMessage = "🔒 **Remote Containment Requires Allowed User ID:** Configure your numeric Discord User ID in `Settings -> Alerts & Discord -> Allowed User ID(s)` before executing firewall or LLM mutations from Discord.";
                return false;
            }
            if (!string.IsNullOrEmpty(authorDiscordId) && !allowed.Contains(authorDiscordId))
            {
                denyMessage = "🔒 **Unauthorized Discord User ID.**";
                return false;
            }
            return true;
        }

        private string BuildRecentLoginsSummary()
        {
            if (_engine == null) return "Engine unavailable.";
            try
            {
                AccessTopologyReport rep = _engine.GetAccessTopology("24h", null, null, false);
                List<AccessLedgerEventRow> rows = (rep != null && rep.EventLedgerRows != null) ? rep.EventLedgerRows : new List<AccessLedgerEventRow>();
                StringBuilder sb = new StringBuilder();
                sb.AppendFormat(CultureInfo.InvariantCulture, "🔐 **Recent Host Logon & Remote Access Events (24h · {0} events)**\n```text\n", rows.Count);
                int cap = Math.Min(14, rows.Count);
                for (int i = 0; i < cap; i++)
                {
                    AccessLedgerEventRow r = rows[i];
                    sb.AppendFormat(CultureInfo.InvariantCulture, "{0} | {1,-8} | {2,-14} | {3,-20} | {4}\n",
                        r.TimestampLocal ?? "",
                        Truncate(r.VectorKind ?? "Auth", 8),
                        Truncate(r.StatusBadge ?? "—", 14),
                        Truncate(r.AccountDisplay ?? "—", 20),
                        Truncate(r.SourceIp ?? "Local", 24));
                }
                if (rows.Count == 0) sb.AppendLine("(Zero interactive/remote logon events recorded in the last 24h window)");
                sb.Append("```");
                return sb.ToString();
            }
            catch (Exception ex)
            {
                return "Unable to query access ledger: " + ex.Message;
            }
        }

        private string BuildDeterministicKeywordResponse(string lower, string requestedView, bool wantsReport, bool llmActive, CommsAndAlertsConfig cfg)
        {
            if (lower == "help" || lower == "?" || lower == "commands")
            {
                return "**WinSecurePC v" + AppConstants.Version + " — Private Discord SOC & Blue-Team Command Reference**\n" +
                       "• `status` — Firewall mode, PQC CNSA 2.0 tier, WAN GeoIP, rates & LLM state\n" +
                       "• `systemstats` (`stats`) — Real-time CPU, GPU/VRAM/Temp, RAM, Disk Space & Top 3 intensive processes\n" +
                       "• `dashboard` (`screenshot`) — Full-window PNG screenshot of the active WinSecurePC Dashboard\n" +
                       "• `dashboard all` (`allscreens`) — High-res 4-screen Full Dashboard Overview (Live + Blocked + World Map + LLM/Allowlist)\n" +
                       "• `dashboard <view>` — Full window screenshot of `live`, `blocked`, `logging`, `policies`, `allowlist`, `forensics`, `local`, `datatracker`, `worldmap`, `calendar`, `heatmap`, `lan`, `llm`, `settings`, or `about`\n" +
                       "• `desktop` (`--desktop`) — Full physical multi-monitor Windows Desktop screenshot\n" +
                       "• `webcam` (`--webcam`) — Instant live webcam photo *(requires Settings switch ON; currently " + (cfg != null && cfg.EnableDiscordWebcamCapture ? "ENABLED" : "DISABLED") + ")*\n" +
                       "• `webcam <5|10|30|60|300> [5m..60m]` / `webcam watch` / `webcam stop` / `webcam status` — Timed webcam surveillance (5–60s intervals upload 1 combined contact sheet every 5 min; default 5m, max 1h)\n" +
                       "• `power` (`battery`) / `lock` (`screen`) — Live Workstation Lock-Screen status, AC Plugged-In state & Battery `%` charge\n" +
                       "• `top [N]` / `processes` — Top CPU & Memory-intensive host processes with PID\n" +
                       "• `listeners` (`openports`) — Local listening TCP/UDP ports mapped to owning PID & signature trust\n" +
                       "• `services` — Running security, remote-access & third-party Windows services\n" +
                       "• `logins` (`sessions`) — Recent 24h Console, RDP, SSH & failed-logon events\n" +
                       "• `gates` (`logicgates`) — Run 5-Layer CPU Blue-Team Logic Gates (`0 MB VRAM`) & show stacked indicator scores\n" +
                       "• `connections` / `blocks` / `ports` — Live connections, recent blocked events & high-risk port tripwire\n" +
                       "• `llm` (`llm status`) — Inspect the Always-Ready Multi-Agent LLM Defense Engine\n" +
                       "• `block <ip|domain>` / `allow <ip|domain>` / `lockdown [status|on|off]` — Remote containment *(requires Allowed User ID)*\n" +
                       "• `report` — Generate & attach PQC-signed multi-map Forensic Assessment Report (`.docx`)\n" +
                       (llmActive
                           ? "• *Natural chat active:* Ask any defensive question to query the connected LLM."
                           : "• *Offline mode:* No LLM connected — deterministic analyst commands active.");
            }

            if (wantsReport)
            {
                return "📄 **WinSecurePC Forensic Assessment Report Generated**\n" + BuildCompactStatusSummary();
            }

            if (lower == "connections" || lower == "conns" || lower == "traffic" || lower.Contains("connection"))
            {
                return BuildConnectionsListSummary();
            }

            if (lower == "blocks" || lower == "blocked" || lower == "alerts" || lower.Contains("blocked"))
            {
                return BuildBlockedEventsSummary();
            }

            if (lower == "ports" || lower == "tripwire")
            {
                CommsAndAlertsConfig c = cfg ?? (_alerts != null ? _alerts.GetSafeClientConfig() : new CommsAndAlertsConfig());
                return "**Outbound High-Risk Public Port Tripwire (`20, 21, 22, 23, 3389, 666`)**\n" +
                       "• Enforcement: **" + (c.EnablePublicPortTripwire ? "ACTIVE (Public IPs & External Domains BLOCKED + Alerted)" : "DISABLED") + "**\n" +
                       "• Private LAN (`10/8`, `172.16/12`, `192.168/16`, `.lan`): **PERMITTED & LOGGED-ONLY**\n" +
                       "• Tripwire Blocks This Session: **" + (_alerts != null ? _alerts.TripwireBlocksCount : 0) + "**\n" +
                       "• Public Host Exemptions: `" + (string.IsNullOrEmpty(c.PublicPortAllowlistCsv) ? "(none)" : c.PublicPortAllowlistCsv) + "`";
            }

            if (!string.IsNullOrEmpty(requestedView))
            {
                string viewTitle = requestedView == "all" ? "4-Screen Full Dashboard Overview" : ("Full Dashboard — `" + requestedView + "`");
                return "📸 **WinSecurePC " + viewTitle + "**\n" + BuildCompactStatusSummary();
            }

            return "**WinSecurePC Live Status**\n" + BuildCompactStatusSummary() +
                   "\n*(Tip: Send `systemstats`, `dashboard`, `dashboard all`, `desktop`, `webcam`, `top`, `listeners`, `connections`, `blocks`, `report`, or `help`.)*";
        }

        private string BuildCompactStatusSummary()
        {
            if (_engine == null) return "• Engine: Initializing";
            TelemetrySnapshot s = _engine.GetSnapshot();
            string mode = s.EmergencyLockdownActive
                ? "STOP TRAFFIC (LOCKDOWN)"
                : (s.MonitorRemainingSeconds > 0 ? "MONITOR-ONLY" : "ENFORCING (KERNEL WFP)");
            string pqc = s.PqcStatus != null ? s.PqcStatus.PqcTier : "CNSA-2.0";
            string llm = (s.LlmStatus != null && s.LlmStatus.ActivateLlm)
                ? ("ACTIVE (" + (s.LlmStatus.OperatingMode ?? "Idle") + " · " + (s.LlmStatus.ProviderDisplay ?? "LLM") + " / " + (s.LlmStatus.ModelDisplay ?? "") + ")")
                : "OFFLINE (Keyword Auto-Responder)";
            string wanLoc = FormatWanLocation(s);
            HostPowerAndLockSnapshot hp = HostPowerAndLockMonitor.QueryLiveHostState();
            string screenPwr = hp != null ? hp.FormatCompactStatusLine() : "Screen: UNKNOWN · Power: UNKNOWN";
            WebcamWatchStatusInfo wSt = _webcamWatch != null ? _webcamWatch.GetStatus() : null;
            string camWatchLine = (wSt != null && wSt.IsActive)
                ? ("\n• **Webcam Watch:** `" + wSt.FormatSummaryLine() + "`")
                : "";

            return string.Format(CultureInfo.InvariantCulture,
                "• **Firewall Mode:** `{0}` | **PQC Vault:** `{1}`\n" +
                "• **Active Connections:** `{2}` | **Blocked (In / Out):** `{3} / {4}`\n" +
                "• **WAN IP:** `{5}` ({6}) | **Rates:** `↓ {7} / ↑ {8}`\n" +
                "• **Screen & Power:** `{9}`\n" +
                "• **LLM Analyst:** `{10}`{11}",
                mode,
                pqc,
                s.ActiveConnections != null ? s.ActiveConnections.Count : 0,
                s.TotalBlockedInbound,
                s.TotalBlockedOutbound,
                string.IsNullOrEmpty(s.PublicIp) ? "—" : s.PublicIp,
                wanLoc,
                string.IsNullOrEmpty(s.DataRateRxText) ? "0 B/s" : s.DataRateRxText,
                string.IsNullOrEmpty(s.DataRateTxText) ? "0 B/s" : s.DataRateTxText,
                screenPwr,
                llm,
                camWatchLine);
        }

        private static string FormatWanLocation(TelemetrySnapshot s)
        {
            if (s == null) return "—";
            List<string> parts = new List<string>(3);
            if (!string.IsNullOrWhiteSpace(s.PublicCity) && s.PublicCity != "—") parts.Add(s.PublicCity);
            if (!string.IsNullOrWhiteSpace(s.PublicRegionCode) && s.PublicRegionCode != "—") parts.Add(s.PublicRegionCode);
            else if (!string.IsNullOrWhiteSpace(s.PublicRegion) && s.PublicRegion != "—") parts.Add(s.PublicRegion);
            if (!string.IsNullOrWhiteSpace(s.PublicCountryCode) && s.PublicCountryCode != "—") parts.Add(s.PublicCountryCode);
            return parts.Count > 0 ? string.Join(", ", parts.ToArray()) : "—";
        }

        private string BuildConnectionsListSummary()
        {
            if (_engine == null) return "No engine attached.";
            TelemetrySnapshot s = _engine.GetSnapshot();
            List<ConnectionRecord> list = s.ActiveConnections ?? new List<ConnectionRecord>();
            StringBuilder sb = new StringBuilder();
            sb.AppendFormat(CultureInfo.InvariantCulture, "**Active Connections ({0} live)**\n```text\n", list.Count);
            int cap = list.Count > 18 ? 18 : list.Count;
            for (int i = 0; i < cap; i++)
            {
                ConnectionRecord c = list[i];
                string dom = (!string.IsNullOrEmpty(c.Domain) && c.Domain != "—") ? (" [" + Truncate(c.Domain, 28) + "]") : "";
                sb.AppendFormat(CultureInfo.InvariantCulture, "{0,-4} {1,-18} -> {2}:{3}{4} ({5})\n",
                    c.Protocol ?? "TCP",
                    Truncate((c.ProcessDisplay ?? "System") + "#" + c.ProcessId, 18),
                    c.RemoteIp ?? "—",
                    c.RemotePort,
                    dom,
                    c.CountryCode ?? "—");
            }
            if (list.Count > cap) sb.AppendFormat(CultureInfo.InvariantCulture, "... +{0} more connections\n", list.Count - cap);
            if (list.Count == 0) sb.AppendLine("(No active external connections)");
            sb.Append("```");
            return sb.ToString();
        }

        private string BuildBlockedEventsSummary()
        {
            if (_engine == null) return "No engine attached.";
            TelemetrySnapshot s = _engine.GetSnapshot();
            List<FirewallEventRecord> list = s.RecentBlockedEvents ?? new List<FirewallEventRecord>();
            StringBuilder sb = new StringBuilder();
            sb.AppendFormat(CultureInfo.InvariantCulture, "**Recent Blocked Traffic ({0} recent · In={1} Out={2})**\n```text\n",
                list.Count, s.TotalBlockedInbound, s.TotalBlockedOutbound);
            int cap = list.Count > 14 ? 14 : list.Count;
            for (int i = 0; i < cap; i++)
            {
                FirewallEventRecord b = list[i];
                sb.AppendFormat(CultureInfo.InvariantCulture, "{0} {1,-4} {2,-16} {3} ({4}) — {5}\n",
                    b.DisplayDateTime ?? "",
                    b.Direction ?? "OUT",
                    Truncate(b.ProcessDisplay ?? "Kernel", 16),
                    b.DestinationEndpoint ?? (b.RemoteIp ?? "—"),
                    b.CountryCode ?? "—",
                    Truncate(b.Reason ?? "Blocked", 34));
            }
            if (list.Count == 0) sb.AppendLine("(Zero blocked events in current window)");
            sb.Append("```");
            return sb.ToString();
        }

        private string BuildLiveContextBlockForLlm()
        {
            StringBuilder sb = new StringBuilder();
            sb.AppendLine(BuildCompactStatusSummary());
            try
            {
                SystemStatsSnapshot sys = SystemStatsCollector.CollectLiveSnapshot(3);
                sb.AppendLine(SystemStatsCollector.FormatDiscordSystemStatsReport(sys));
            }
            catch { }
            try
            {
                if (_engine != null && _engine.LlmEngine != null)
                {
                    LogicGateSweepReport gateRep = _engine.LlmEngine.EvaluateLogicGatesNow();
                    if (gateRep != null && !string.IsNullOrEmpty(gateRep.SixLineExecutiveDigest))
                    {
                        sb.AppendLine("=== 5-LAYER CPU LOGIC GATE DIGEST ===");
                        sb.AppendLine(gateRep.SixLineExecutiveDigest);
                    }
                }
            }
            catch { }
            sb.AppendLine(BuildConnectionsListSummary());
            sb.AppendLine(BuildBlockedEventsSummary());
            return sb.ToString();
        }

        /// <summary>
        /// Captures the live WPF window view when running inside the interactive UI host, or renders a crisp
        /// headless 1200x640 GDI+ tactical dashboard card when running headless inside Session 0 service.
        /// </summary>
        public byte[] CaptureOrRenderDashboardPng(string viewName)
        {
            if (_liveUiScreenshotProvider != null)
            {
                try
                {
                    byte[] livePng = _liveUiScreenshotProvider(viewName ?? "dashboard");
                    if (livePng != null && livePng.Length > 256)
                    {
                        return livePng;
                    }
                }
                catch { }
            }

            return RenderHeadlessTelemetryCardPng(viewName ?? "dashboard");
        }

        private byte[] RenderHeadlessTelemetryCardPng(string viewName)
        {
            TelemetrySnapshot snap = _engine != null ? _engine.GetSnapshot() : new TelemetrySnapshot();
            SystemStatsSnapshot sys = null;
            try { sys = SystemStatsCollector.CollectLiveSnapshot(3); } catch { }

            using (Bitmap bmp = new Bitmap(1440, 820, PixelFormat.Format32bppArgb))
            using (Graphics g = Graphics.FromImage(bmp))
            {
                g.SmoothingMode = SmoothingMode.AntiAlias;
                g.Clear(Color.FromArgb(10, 14, 22));

                using (Pen borderPen = new Pen(Color.FromArgb(40, 185, 215), 2f))
                using (Pen panelPen = new Pen(Color.FromArgb(35, 52, 74), 1f))
                using (SolidBrush hdrBrush = new SolidBrush(Color.FromArgb(16, 23, 35)))
                using (SolidBrush panelBrush = new SolidBrush(Color.FromArgb(14, 20, 31)))
                using (SolidBrush txtPrimary = new SolidBrush(Color.FromArgb(228, 234, 242)))
                using (SolidBrush txtCyan = new SolidBrush(Color.FromArgb(56, 189, 248)))
                using (SolidBrush txtEmerald = new SolidBrush(Color.FromArgb(52, 211, 153)))
                using (SolidBrush txtAmber = new SolidBrush(Color.FromArgb(251, 191, 36)))
                using (SolidBrush txtCrimson = new SolidBrush(Color.FromArgb(248, 113, 113)))
                using (SolidBrush txtMuted = new SolidBrush(Color.FromArgb(148, 163, 184)))
                using (Font fTitle = new Font("Consolas", 15.5f, FontStyle.Bold))
                using (Font fSub = new Font("Consolas", 10.2f, FontStyle.Bold))
                using (Font fRow = new Font("Consolas", 9.5f, FontStyle.Regular))
                {
                    // Outer Frame & Top Banner
                    g.FillRectangle(hdrBrush, 14, 14, 1412, 66);
                    g.DrawRectangle(borderPen, 14, 14, 1412, 792);

                    string modeBadge = snap.EmergencyLockdownActive ? "EMERGENCY BLOCK LOCKDOWN" : "ENFORCING (KERNEL WFP)";
                    g.DrawString("WINSECUREPC v" + AppConstants.Version + " — FULL HEADLESS DASHBOARD [" + (viewName ?? "DASHBOARD").ToUpperInvariant() + "]  ·  " + modeBadge,
                        fTitle, snap.EmergencyLockdownActive ? txtCrimson : txtCyan, 28, 26);
                    g.DrawString("UTC " + DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture) + "Z  ·  WAN: " +
                        (snap.PublicIp ?? "—") + " (" + FormatWanLocation(snap) + ")  ·  RATES: ↓ " + (snap.DataRateRxText ?? "0 B/s") + " / ↑ " + (snap.DataRateTxText ?? "0 B/s"),
                        fSub, txtEmerald, 28, 53);

                    // KPI Strip
                    g.FillRectangle(panelBrush, 24, 90, 1392, 36);
                    g.DrawRectangle(panelPen, 24, 90, 1392, 36);
                    string cpuSummary = (sys != null && sys.CpuUsagePct.HasValue) ? string.Format(CultureInfo.InvariantCulture, "{0:0.0}%", sys.CpuUsagePct.Value) : "N/A";
                    string ramSummary = (sys != null && sys.RamTotalBytes > 0) ? string.Format(CultureInfo.InvariantCulture, "{0:0.0}%", sys.RamUsedPct) : "N/A";
                    g.DrawString(string.Format(CultureInfo.InvariantCulture,
                        "LIVE CONNECTIONS: {0}   |   LAN PEERS: {1}   |   BLOCKED IN: {2}   |   BLOCKED OUT: {3}   |   CPU: {4}   |   RAM: {5}   |   LLM: {6}",
                        snap.ActiveConnections != null ? snap.ActiveConnections.Count : 0,
                        snap.ActiveLanPeers != null ? snap.ActiveLanPeers.Count : 0,
                        snap.TotalBlockedInbound,
                        snap.TotalBlockedOutbound,
                        cpuSummary,
                        ramSummary,
                        (snap.LlmStatus != null && snap.LlmStatus.ActivateLlm) ? (snap.LlmStatus.OperatingMode ?? "ACTIVE") : "OFFLINE"),
                        fSub, txtPrimary, 36, 100);

                    // Left Panel: Live Network Connections
                    g.FillRectangle(panelBrush, 24, 136, 910, 624);
                    g.DrawRectangle(panelPen, 24, 136, 910, 624);
                    g.DrawString("ACTIVE NETWORK CONNECTIONS", fSub, txtCyan, 36, 146);
                    g.DrawString("PROTO  PROCESS (PID)          REMOTE ENDPOINT              DOMAIN / HOST                GEO   VERDICT", fSub, txtMuted, 36, 170);

                    int y = 194;
                    List<ConnectionRecord> conns = snap.ActiveConnections ?? new List<ConnectionRecord>();
                    int maxRows = Math.Min(24, conns.Count);
                    for (int i = 0; i < maxRows; i++)
                    {
                        ConnectionRecord c = conns[i];
                        string row = string.Format(CultureInfo.InvariantCulture,
                            "{0,-6} {1,-22} {2,-28} {3,-28} {4,-5} {5}",
                            Truncate(c.Protocol ?? "TCP", 6),
                            Truncate((c.ProcessDisplay ?? "System") + " (" + c.ProcessId + ")", 22),
                            Truncate((c.RemoteIp ?? "—") + ":" + c.RemotePort, 28),
                            Truncate(c.Domain ?? "—", 28),
                            Truncate(c.CountryCode ?? "—", 5),
                            Truncate(c.Verdict ?? "ALLOWED", 12));
                        bool isBlk = (c.Verdict ?? "").IndexOf("BLOCK", StringComparison.OrdinalIgnoreCase) >= 0;
                        g.DrawString(row, fRow, isBlk ? txtCrimson : txtPrimary, 36, y);
                        y += 22;
                    }
                    if (maxRows == 0)
                    {
                        g.DrawString("(No active external network connections at capture timestamp)", fRow, txtMuted, 36, y);
                    }

                    // Top-Right Panel: Recent Blocked Events
                    g.FillRectangle(panelBrush, 946, 136, 470, 304);
                    g.DrawRectangle(panelPen, 946, 136, 470, 304);
                    g.DrawString("RECENT BLOCKED TRAFFIC & TRIPWIRES", fSub, txtCrimson, 958, 146);
                    int by = 172;
                    List<FirewallEventRecord> blks = snap.RecentBlockedEvents ?? new List<FirewallEventRecord>();
                    int maxBlk = Math.Min(11, blks.Count);
                    for (int i = 0; i < maxBlk; i++)
                    {
                        FirewallEventRecord b = blks[i];
                        g.DrawString(string.Format(CultureInfo.InvariantCulture, "{0,-4} {1,-16} {2}",
                            Truncate(b.Direction ?? "OUT", 4),
                            Truncate(b.ProcessDisplay ?? "Kernel", 16),
                            Truncate((b.RemoteIp ?? "—") + " [" + (b.CountryCode ?? "—") + "]", 28)),
                            fRow, txtCrimson, 958, by);
                        by += 22;
                    }
                    if (maxBlk == 0) g.DrawString("(Zero recent blocked events)", fRow, txtMuted, 958, by);

                    // Bottom-Right Panel: Host System Telemetry (CPU / GPU / RAM / Disk / Top 3)
                    g.FillRectangle(panelBrush, 946, 452, 470, 308);
                    g.DrawRectangle(panelPen, 946, 452, 470, 308);
                    g.DrawString("HOST SYSTEM TELEMETRY & TOP PROCESSES", fSub, txtAmber, 958, 462);
                    int sy = 488;
                    if (sys != null)
                    {
                        g.DrawString("CPU : " + Truncate(sys.CpuModelName, 36) + " (" + cpuSummary + ")", fRow, txtPrimary, 958, sy); sy += 21;
                        g.DrawString("MEM : " + SystemStatsCollector.FormatBytes(sys.RamUsedBytes) + " / " + SystemStatsCollector.FormatBytes(sys.RamTotalBytes) + " (" + ramSummary + ")", fRow, txtPrimary, 958, sy); sy += 21;
                        for (int gi = 0; gi < sys.Gpus.Count && gi < 2; gi++)
                        {
                            GpuAdapterStatsRow gpu = sys.Gpus[gi];
                            string gLoad = gpu.UtilizationPct.HasValue ? (gpu.UtilizationPct.Value.ToString("0", CultureInfo.InvariantCulture) + "%") : "N/A";
                            g.DrawString("GPU : " + Truncate(gpu.Name ?? "GPU", 32) + " (" + gLoad + ")", fRow, txtPrimary, 958, sy);
                            sy += 21;
                        }
                        for (int di = 0; di < sys.Disks.Count && di < 2; di++)
                        {
                            DiskVolumeStatsRow dsk = sys.Disks[di];
                            g.DrawString("DSK : " + dsk.Name.TrimEnd('\\') + " " + SystemStatsCollector.FormatBytes(dsk.FreeBytes) + " free / " + SystemStatsCollector.FormatBytes(dsk.TotalBytes), fRow, txtPrimary, 958, sy);
                            sy += 21;
                        }
                        sy += 6;
                        g.DrawString("TOP INTENSIVE PROCESSES:", fSub, txtMuted, 958, sy); sy += 21;
                        for (int pi = 0; pi < sys.TopCpuProcesses.Count && pi < 3; pi++)
                        {
                            IntensiveProcessStatsRow pr = sys.TopCpuProcesses[pi];
                            g.DrawString(string.Format(CultureInfo.InvariantCulture, "{0}. {1,-20} CPU {2,4:0.0}% | {3}",
                                pi + 1, Truncate(pr.ProcessName, 20), pr.CpuPct, SystemStatsCollector.FormatBytes(pr.WorkingSetBytes)),
                                fRow, txtPrimary, 958, sy);
                            sy += 20;
                        }
                    }

                    // CNSA 2.0 Footer
                    g.FillRectangle(hdrBrush, 24, 768, 1392, 28);
                    g.DrawString("PQC VAULT: " + (snap.PqcStatus != null ? snap.PqcStatus.PqcTier : "CNSA-2.0-FULL-DUAL (ML-KEM-1024 + ML-DSA-87 + SLH-DSA-256s + AES-256-GCM)") +
                                 "  ·  HEADLESS SESSION-0 RENDER",
                        fRow, txtEmerald, 36, 774);
                }

                using (MemoryStream ms = new MemoryStream())
                {
                    bmp.Save(ms, ImageFormat.Png);
                    return ms.ToArray();
                }
            }
        }

        private static string StripLeadingDiscordMentions(string text)
        {
            string s = text ?? "";
            while (s.StartsWith("<@", StringComparison.Ordinal))
            {
                int gt = s.IndexOf('>');
                if (gt < 0) break;
                s = s.Substring(gt + 1).TrimStart(' ', ':', ',');
            }
            return s;
        }

        private static int CompareSnowflakes(DiscordInboundMessage a, DiscordInboundMessage b)
        {
            string sa = a != null ? (a.Id ?? "") : "";
            string sb = b != null ? (b.Id ?? "") : "";
            if (sa.Length != sb.Length) return sa.Length.CompareTo(sb.Length);
            return string.CompareOrdinal(sa, sb);
        }

        private static string Truncate(string s, int max)
        {
            if (string.IsNullOrEmpty(s)) return "";
            return s.Length <= max ? s : (s.Substring(0, max - 1) + "…");
        }

        public void Dispose()
        {
            _disposed = true;
            if (_webcamWatch != null)
            {
                try { _webcamWatch.Dispose(); } catch { }
            }
            lock (_sync)
            {
                if (_pollTimer != null)
                {
                    try { _pollTimer.Dispose(); } catch { }
                    _pollTimer = null;
                }
            }
        }

        private sealed class HttpsDiscordApiTransport : IDiscordApiTransport
        {
            private readonly JavaScriptSerializer _json = new JavaScriptSerializer { MaxJsonLength = 8 * 1024 * 1024 };

            public List<DiscordInboundMessage> FetchChannelMessages(
                string botToken,
                string channelId,
                string afterMessageId,
                out int retryAfterSeconds,
                out string errorDetail)
            {
                retryAfterSeconds = 0;
                errorDetail = null;

                string cleanChan = CommsAndAlertsConfig.SanitizeSnowflakeDigitsOnly(channelId);
                if (string.IsNullOrEmpty(cleanChan))
                {
                    errorDetail = "Invalid numeric Discord Channel ID.";
                    return null;
                }

                string url = "https://discord.com/api/v10/channels/" + cleanChan + "/messages?limit=10";
                string cleanAfter = CommsAndAlertsConfig.SanitizeSnowflakeDigitsOnly(afterMessageId);
                if (!string.IsNullOrEmpty(cleanAfter))
                {
                    url += "&after=" + cleanAfter;
                }

                HttpWebRequest req = (HttpWebRequest)WebRequest.Create(url);
                req.Method = "GET";
                req.AllowAutoRedirect = false;
                req.Timeout = 10000;
                req.ReadWriteTimeout = 10000;
                req.Headers["Authorization"] = "Bot " + botToken;
                req.UserAgent = "DiscordBot (https://winsecurepc.local, " + AppConstants.Version + ")";

                try
                {
                    using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                    {
                        string body = InputSecurityGuard.ReadBoundedUtf8Stream(resp.GetResponseStream(), 2 * 1024 * 1024);
                        object[] arr = _json.Deserialize<object[]>(body) ?? new object[0];
                        List<DiscordInboundMessage> list = new List<DiscordInboundMessage>(arr.Length);
                        for (int i = 0; i < arr.Length; i++)
                        {
                            Dictionary<string, object> d = arr[i] as Dictionary<string, object>;
                            if (d == null) continue;
                            DiscordInboundMessage m = new DiscordInboundMessage
                            {
                                Id = GetStr(d, "id"),
                                Content = GetStr(d, "content")
                            };
                            Dictionary<string, object> auth = d.ContainsKey("author") ? d["author"] as Dictionary<string, object> : null;
                            if (auth != null)
                            {
                                m.AuthorId = GetStr(auth, "id");
                                m.AuthorUsername = GetStr(auth, "username");
                                object botObj;
                                if (auth.TryGetValue("bot", out botObj) && botObj is bool)
                                {
                                    m.AuthorIsBot = (bool)botObj;
                                }
                            }
                            list.Add(m);
                        }
                        return list;
                    }
                }
                catch (WebException wex)
                {
                    HttpWebResponse errResp = wex.Response as HttpWebResponse;
                    if (errResp != null)
                    {
                        using (errResp)
                        {
                            int code = (int)errResp.StatusCode;
                            if (code == 429)
                            {
                                int ra;
                                if (int.TryParse(errResp.Headers["Retry-After"] ?? "5", out ra) && ra > 0)
                                    retryAfterSeconds = ra;
                                else
                                    retryAfterSeconds = 5;
                            }
                            if (code == 403)
                            {
                                errorDetail = "HTTP 403 Forbidden (Bot lacks access to private channel — in Discord click Edit Channel [gear] -> Permissions -> Add WinSecurePC)";
                            }
                            else if (code == 401)
                            {
                                errorDetail = "HTTP 401 Unauthorized (Invalid or expired Discord Bot Token)";
                            }
                            else
                            {
                                errorDetail = "HTTP " + code.ToString(CultureInfo.InvariantCulture);
                            }
                            return null;
                        }
                    }
                    errorDetail = wex.Message;
                    return null;
                }
            }

            public bool PostChannelMessage(
                string botToken,
                string channelId,
                string content,
                string attachmentFileName,
                byte[] attachmentBytes,
                out string errorDetail)
            {
                errorDetail = null;
                string cleanChan = CommsAndAlertsConfig.SanitizeSnowflakeDigitsOnly(channelId);
                if (string.IsNullOrEmpty(cleanChan))
                {
                    errorDetail = "Invalid numeric Discord Channel ID.";
                    return false;
                }

                string url = "https://discord.com/api/v10/channels/" + cleanChan + "/messages";
                HttpWebRequest req = (HttpWebRequest)WebRequest.Create(url);
                req.Method = "POST";
                req.AllowAutoRedirect = false;
                req.Timeout = 18000;
                req.ReadWriteTimeout = 18000;
                req.Headers["Authorization"] = "Bot " + botToken;
                req.UserAgent = "DiscordBot (https://winsecurepc.local, " + AppConstants.Version + ")";

                string payloadJson = _json.Serialize(new Dictionary<string, object>
                {
                    { "content", content ?? "" }
                });

                try
                {
                    if (attachmentBytes == null || attachmentBytes.Length == 0 || string.IsNullOrEmpty(attachmentFileName))
                    {
                        byte[] jsonBytes = Encoding.UTF8.GetBytes(payloadJson);
                        req.ContentType = "application/json; charset=utf-8";
                        req.ContentLength = jsonBytes.Length;
                        using (Stream rs = req.GetRequestStream())
                        {
                            rs.Write(jsonBytes, 0, jsonBytes.Length);
                        }
                    }
                    else
                    {
                        string boundary = "----WinSecurePCBoundary" + Guid.NewGuid().ToString("N");
                        req.ContentType = "multipart/form-data; boundary=" + boundary;
                        using (MemoryStream ms = new MemoryStream())
                        {
                            byte[] part1 = Encoding.UTF8.GetBytes(
                                "--" + boundary + "\r\n" +
                                "Content-Disposition: form-data; name=\"payload_json\"\r\n" +
                                "Content-Type: application/json; charset=utf-8\r\n\r\n" +
                                payloadJson + "\r\n");
                            ms.Write(part1, 0, part1.Length);

                            string safeFile = Path.GetFileName(attachmentFileName).Replace("\"", "");
                            string mime = safeFile.EndsWith(".png", StringComparison.OrdinalIgnoreCase)
                                ? "image/png"
                                : (safeFile.EndsWith(".docx", StringComparison.OrdinalIgnoreCase)
                                    ? "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
                                    : "text/html; charset=utf-8");

                            byte[] part2Hdr = Encoding.UTF8.GetBytes(
                                "--" + boundary + "\r\n" +
                                "Content-Disposition: form-data; name=\"files[0]\"; filename=\"" + safeFile + "\"\r\n" +
                                "Content-Type: " + mime + "\r\n\r\n");
                            ms.Write(part2Hdr, 0, part2Hdr.Length);
                            ms.Write(attachmentBytes, 0, attachmentBytes.Length);

                            byte[] footer = Encoding.UTF8.GetBytes("\r\n--" + boundary + "--\r\n");
                            ms.Write(footer, 0, footer.Length);

                            byte[] fullBody = ms.ToArray();
                            req.ContentLength = fullBody.Length;
                            using (Stream rs = req.GetRequestStream())
                            {
                                rs.Write(fullBody, 0, fullBody.Length);
                            }
                        }
                    }

                    using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                    {
                        int code = (int)resp.StatusCode;
                        return code >= 200 && code < 300;
                    }
                }
                catch (WebException wex)
                {
                    HttpWebResponse errResp = wex.Response as HttpWebResponse;
                    if (errResp != null)
                    {
                        using (errResp)
                        {
                            int pCode = (int)errResp.StatusCode;
                            if (pCode == 403)
                            {
                                errorDetail = "HTTP 403 Forbidden (Bot lacks Send/Attach permission in private channel — in Discord click Edit Channel [gear] -> Permissions -> Add WinSecurePC)";
                            }
                            else if (pCode == 401)
                            {
                                errorDetail = "HTTP 401 Unauthorized (Invalid or expired Discord Bot Token)";
                            }
                            else
                            {
                                errorDetail = "HTTP " + pCode.ToString(CultureInfo.InvariantCulture);
                            }
                            return false;
                        }
                    }
                    errorDetail = wex.Message;
                    return false;
                }
            }

            private static string GetStr(Dictionary<string, object> d, string key)
            {
                object v;
                return (d != null && d.TryGetValue(key, out v) && v != null) ? v.ToString() : "";
            }
        }
    }
}
