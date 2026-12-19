using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;
using System.Web.Script.Serialization;

namespace WinSecurePC.Core
{
    /// <summary>
    /// Unified PQC-sealed configuration for:
    /// 1. Outbound High-Risk Public-IP/Domain Port Tripwire (20, 21, 22, 23, 3389, 666; LAN logged-only),
    /// 2. Encrypted Gmail / SMTP Emergency Email Alerts (TLS 1.3 / 1.2 mandatory; App Token sealed in PQC + CryptProtectMemory),
    /// 3. Emergency SMS &amp; Automated Voice Call to Preset Call List (Twilio / Telnyx / Encrypted Email-to-SMS Relay;
    ///    supports verified Google Voice Caller ID on automated voice calls),
    /// 4. Private Discord Channel Bot Bridge (Hermes-style chat with connected LLM, screenshot &amp; report delivery,
    ///    and deterministic keyword auto-responses when no LLM is active).
    /// </summary>
    public sealed class CommsAndAlertsConfig
    {
        public const string SecretKeepPlaceholder = "__KEEP__";

        // 1. Outbound High-Risk Public Port Tripwire (20, 21, 22, 23, 3389, 666)
        public bool EnablePublicPortTripwire { get; set; }
        public string PublicPortAllowlistCsv { get; set; } // e.g. "203.0.113.10:22, git.example.com:22"
        public int AlertCooldownMinutes { get; set; }

        // 2. Encrypted Gmail / SMTP Emergency Email (TLS Mandatory)
        public bool EnableGmailAlerts { get; set; }
        public string GmailSenderAddress { get; set; }
        public string GmailRecipientAddresses { get; set; }
        public string GmailSmtpHost { get; set; }
        public int GmailSmtpPort { get; set; } // 587 (STARTTLS) or 465 (Implicit TLS) ONLY
        public string GmailAppTokenId { get; set; }
        public bool HasGmailAppTokenId { get; set; }
        public string MaskedGmailAppTokenId { get; set; }

        // 3. Emergency SMS & Automated Voice Call (Preset Call List)
        public string PhoneAlertMode { get; set; } // "Disabled", "SmsOnly", "VoiceCallOnly", "SmsAndVoiceCall"
        public string TelephonyProvider { get; set; } // "Twilio", "Telnyx", "EmailToSmsRelay"
        public string TelephonyAccountId { get; set; } // Twilio Account SID or Telnyx Profile/Connection ID
        public string TelephonyAuthToken { get; set; }
        public bool HasTelephonyAuthToken { get; set; }
        public string MaskedTelephonyAuthToken { get; set; }
        public string OutboundFromOrGoogleVoiceCallerId { get; set; } // +1... Twilio/Telnyx number or Verified Google Voice Caller ID
        public string PresetPhoneCallAndSmsList { get; set; } // Comma/line-separated phone numbers (+1...) or Email-to-SMS addresses

        // 4. Private Discord Channel Bot Bridge (Hermes-Style)
        public bool EnableDiscordBot { get; set; }
        public string DiscordBotToken { get; set; }
        public bool HasDiscordBotToken { get; set; }
        public string MaskedDiscordBotToken { get; set; }
        public string DiscordPrivateChannelId { get; set; }
        public string AllowedDiscordUserIds { get; set; }
        public bool ForwardEmergencyAlertsToDiscord { get; set; }
        public bool EnableDiscordWebcamCapture { get; set; }
        public int WebcamWatchIntervalSeconds { get; set; } // 5, 10, 30, 60, or 300 seconds
        public int WebcamWatchDurationMinutes { get; set; } // 1..60 minutes (default 5m, max 1 hr)
        public bool EnableScreenLockNotifications { get; set; }
        public bool EnablePowerStatusNotifications { get; set; }

        public CommsAndAlertsConfig()
        {
            EnablePublicPortTripwire = true;
            PublicPortAllowlistCsv = "";
            AlertCooldownMinutes = 5;

            EnableGmailAlerts = false;
            GmailSenderAddress = "";
            GmailRecipientAddresses = "";
            GmailSmtpHost = "smtp.gmail.com";
            GmailSmtpPort = 587;
            GmailAppTokenId = "";
            MaskedGmailAppTokenId = "";

            PhoneAlertMode = "Disabled";
            TelephonyProvider = "Twilio";
            TelephonyAccountId = "";
            TelephonyAuthToken = "";
            MaskedTelephonyAuthToken = "";
            OutboundFromOrGoogleVoiceCallerId = "";
            PresetPhoneCallAndSmsList = "";

            EnableDiscordBot = false;
            DiscordBotToken = "";
            MaskedDiscordBotToken = "";
            DiscordPrivateChannelId = "";
            AllowedDiscordUserIds = "";
            ForwardEmergencyAlertsToDiscord = true;
            EnableDiscordWebcamCapture = false;
            WebcamWatchIntervalSeconds = 30;
            WebcamWatchDurationMinutes = 5;
            EnableScreenLockNotifications = true;
            EnablePowerStatusNotifications = true;
        }

        public static int NormalizeWebcamIntervalSeconds(int rawSeconds)
        {
            if (rawSeconds == 5 || rawSeconds == 10 || rawSeconds == 30 || rawSeconds == 60 || rawSeconds == 300)
            {
                return rawSeconds;
            }
            return 30;
        }

        public static bool IsSupportedWebcamIntervalSeconds(int rawSeconds)
        {
            return rawSeconds == 5 || rawSeconds == 10 || rawSeconds == 30 || rawSeconds == 60 || rawSeconds == 300;
        }

        public static int ClampWebcamDurationMinutes(int rawMinutes)
        {
            if (rawMinutes <= 0) return 5;
            if (rawMinutes > 60) return 60;
            return rawMinutes;
        }

        public void ClampAndSanitize()
        {
            PublicPortAllowlistCsv = InputSecurityGuard.SanitizeBoundedText((PublicPortAllowlistCsv ?? "").Trim(), 1024, false);
            if (AlertCooldownMinutes < 1) AlertCooldownMinutes = 1;
            if (AlertCooldownMinutes > 120) AlertCooldownMinutes = 120;

            GmailSenderAddress = SanitizeEmailToken(GmailSenderAddress, 160);
            GmailRecipientAddresses = InputSecurityGuard.SanitizeBoundedText((GmailRecipientAddresses ?? "").Trim(), 512, false);
            GmailSmtpHost = SanitizeHostname(GmailSmtpHost, "smtp.gmail.com");
            // Strictly enforce encrypted TLS ports (587 STARTTLS or 465 Implicit TLS; never plaintext 25!)
            if (GmailSmtpPort != 465 && GmailSmtpPort != 587)
            {
                GmailSmtpPort = 587;
            }

            // Google displays 16-char App Passwords in 4 groups with spaces ("xxxx xxxx xxxx xxxx"); strip spaces cleanly unless placeholder
            string rawGmailTok = (GmailAppTokenId ?? "").Trim();
            if (rawGmailTok != SecretKeepPlaceholder)
            {
                rawGmailTok = rawGmailTok.Replace(" ", "");
            }
            GmailAppTokenId = InputSecurityGuard.SanitizeBoundedText(rawGmailTok, 256, false);

            string mode = (PhoneAlertMode ?? "").Trim();
            if (!string.Equals(mode, "SmsOnly", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(mode, "VoiceCallOnly", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(mode, "SmsAndVoiceCall", StringComparison.OrdinalIgnoreCase))
            {
                PhoneAlertMode = "Disabled";
            }
            else if (string.Equals(mode, "SmsOnly", StringComparison.OrdinalIgnoreCase)) PhoneAlertMode = "SmsOnly";
            else if (string.Equals(mode, "VoiceCallOnly", StringComparison.OrdinalIgnoreCase)) PhoneAlertMode = "VoiceCallOnly";
            else PhoneAlertMode = "SmsAndVoiceCall";

            string prov = (TelephonyProvider ?? "").Trim();
            if (string.Equals(prov, "Telnyx", StringComparison.OrdinalIgnoreCase)) TelephonyProvider = "Telnyx";
            else if (string.Equals(prov, "EmailToSmsRelay", StringComparison.OrdinalIgnoreCase)) TelephonyProvider = "EmailToSmsRelay";
            else TelephonyProvider = "Twilio";

            TelephonyAccountId = InputSecurityGuard.SanitizeBoundedText((TelephonyAccountId ?? "").Trim(), 128, false);
            TelephonyAuthToken = InputSecurityGuard.SanitizeBoundedText((TelephonyAuthToken ?? "").Trim(), 256, false);
            OutboundFromOrGoogleVoiceCallerId = SanitizePhoneOrEmpty(OutboundFromOrGoogleVoiceCallerId);
            PresetPhoneCallAndSmsList = InputSecurityGuard.SanitizeBoundedText((PresetPhoneCallAndSmsList ?? "").Trim(), 1024, true);

            DiscordBotToken = InputSecurityGuard.SanitizeBoundedText((DiscordBotToken ?? "").Trim(), 256, false);
            DiscordPrivateChannelId = SanitizeSnowflakeDigitsOnly(DiscordPrivateChannelId);
            AllowedDiscordUserIds = SanitizeSnowflakeCsv(AllowedDiscordUserIds);
            WebcamWatchIntervalSeconds = NormalizeWebcamIntervalSeconds(WebcamWatchIntervalSeconds);
            WebcamWatchDurationMinutes = ClampWebcamDurationMinutes(WebcamWatchDurationMinutes);

            HasGmailAppTokenId = !string.IsNullOrEmpty(GmailAppTokenId) && GmailAppTokenId != SecretKeepPlaceholder;
            MaskedGmailAppTokenId = LlmSettingsConfig.MaskSecret(GmailAppTokenId);

            HasTelephonyAuthToken = !string.IsNullOrEmpty(TelephonyAuthToken) && TelephonyAuthToken != SecretKeepPlaceholder;
            MaskedTelephonyAuthToken = LlmSettingsConfig.MaskSecret(TelephonyAuthToken);

            HasDiscordBotToken = !string.IsNullOrEmpty(DiscordBotToken) && DiscordBotToken != SecretKeepPlaceholder;
            MaskedDiscordBotToken = LlmSettingsConfig.MaskSecret(DiscordBotToken);
        }

        public CommsAndAlertsConfig ToSafeClientCopy()
        {
            ClampAndSanitize();
            return new CommsAndAlertsConfig
            {
                EnablePublicPortTripwire = this.EnablePublicPortTripwire,
                PublicPortAllowlistCsv = this.PublicPortAllowlistCsv,
                AlertCooldownMinutes = this.AlertCooldownMinutes,
                EnableGmailAlerts = this.EnableGmailAlerts,
                GmailSenderAddress = this.GmailSenderAddress,
                GmailRecipientAddresses = this.GmailRecipientAddresses,
                GmailSmtpHost = this.GmailSmtpHost,
                GmailSmtpPort = this.GmailSmtpPort,
                GmailAppTokenId = "",
                HasGmailAppTokenId = !string.IsNullOrEmpty(this.GmailAppTokenId),
                MaskedGmailAppTokenId = LlmSettingsConfig.MaskSecret(this.GmailAppTokenId),
                PhoneAlertMode = this.PhoneAlertMode,
                TelephonyProvider = this.TelephonyProvider,
                TelephonyAccountId = this.TelephonyAccountId,
                TelephonyAuthToken = "",
                HasTelephonyAuthToken = !string.IsNullOrEmpty(this.TelephonyAuthToken),
                MaskedTelephonyAuthToken = LlmSettingsConfig.MaskSecret(this.TelephonyAuthToken),
                OutboundFromOrGoogleVoiceCallerId = this.OutboundFromOrGoogleVoiceCallerId,
                PresetPhoneCallAndSmsList = this.PresetPhoneCallAndSmsList,
                EnableDiscordBot = this.EnableDiscordBot,
                DiscordBotToken = "",
                HasDiscordBotToken = !string.IsNullOrEmpty(this.DiscordBotToken),
                MaskedDiscordBotToken = LlmSettingsConfig.MaskSecret(this.DiscordBotToken),
                DiscordPrivateChannelId = this.DiscordPrivateChannelId,
                AllowedDiscordUserIds = this.AllowedDiscordUserIds,
                ForwardEmergencyAlertsToDiscord = this.ForwardEmergencyAlertsToDiscord,
                EnableDiscordWebcamCapture = this.EnableDiscordWebcamCapture,
                WebcamWatchIntervalSeconds = NormalizeWebcamIntervalSeconds(this.WebcamWatchIntervalSeconds),
                WebcamWatchDurationMinutes = ClampWebcamDurationMinutes(this.WebcamWatchDurationMinutes),
                EnableScreenLockNotifications = this.EnableScreenLockNotifications,
                EnablePowerStatusNotifications = this.EnablePowerStatusNotifications
            };
        }

        public List<string> ParsePublicPortAllowlistEntries()
        {
            List<string> list = new List<string>();
            if (string.IsNullOrWhiteSpace(PublicPortAllowlistCsv)) return list;
            string[] parts = PublicPortAllowlistCsv.Split(new char[] { ',', ';', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
            for (int i = 0; i < parts.Length && list.Count < 64; i++)
            {
                string tok = parts[i].Trim();
                if (tok.Length == 0 || tok.Length > 128) continue;
                bool ok = true;
                for (int c = 0; c < tok.Length; c++)
                {
                    char ch = tok[c];
                    if (!char.IsLetterOrDigit(ch) && ch != '.' && ch != '-' && ch != ':')
                    {
                        ok = false;
                        break;
                    }
                }
                if (ok) list.Add(tok);
            }
            return list;
        }

        public List<string> ParseEmailRecipients()
        {
            List<string> list = new List<string>();
            string src = !string.IsNullOrWhiteSpace(GmailRecipientAddresses) ? GmailRecipientAddresses : GmailSenderAddress;
            if (string.IsNullOrWhiteSpace(src)) return list;
            string[] parts = src.Split(new char[] { ',', ';', ' ', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
            for (int i = 0; i < parts.Length && list.Count < 12; i++)
            {
                string clean = SanitizeEmailToken(parts[i], 160);
                if (!string.IsNullOrEmpty(clean) && clean.IndexOf('@') > 0)
                {
                    list.Add(clean);
                }
            }
            return list;
        }

        public List<string> ParsePresetPhoneTargets(bool allowEmailRelayAddresses)
        {
            List<string> list = new List<string>();
            if (string.IsNullOrWhiteSpace(PresetPhoneCallAndSmsList)) return list;
            string[] parts = PresetPhoneCallAndSmsList.Split(new char[] { ',', ';', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
            for (int i = 0; i < parts.Length && list.Count < 10; i++)
            {
                string raw = parts[i].Trim();
                if (allowEmailRelayAddresses && raw.IndexOf('@') > 0)
                {
                    string em = SanitizeEmailToken(raw, 160);
                    if (!string.IsNullOrEmpty(em)) list.Add(em);
                    continue;
                }
                string norm = SanitizePhoneOrEmpty(raw);
                if (!string.IsNullOrEmpty(norm))
                {
                    list.Add(norm);
                }
            }
            return list;
        }

        public HashSet<string> ParseAllowedDiscordUsersSet()
        {
            HashSet<string> set = new HashSet<string>(StringComparer.Ordinal);
            if (string.IsNullOrWhiteSpace(AllowedDiscordUserIds)) return set;
            string[] parts = AllowedDiscordUserIds.Split(new char[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries);
            for (int i = 0; i < parts.Length; i++)
            {
                string s = SanitizeSnowflakeDigitsOnly(parts[i]);
                if (!string.IsNullOrEmpty(s)) set.Add(s);
            }
            return set;
        }

        public static string SanitizePhoneOrEmpty(string raw)
        {
            if (string.IsNullOrWhiteSpace(raw)) return "";
            StringBuilder digits = new StringBuilder(20);
            bool hadPlus = false;
            string t = raw.Trim();
            for (int i = 0; i < t.Length; i++)
            {
                char c = t[i];
                if (c == '+' && digits.Length == 0 && !hadPlus)
                {
                    hadPlus = true;
                }
                else if (c >= '0' && c <= '9')
                {
                    digits.Append(c);
                }
            }
            if (digits.Length < 10 || digits.Length > 15) return "";
            if (!hadPlus && digits.Length == 10)
            {
                return "+1" + digits.ToString();
            }
            return "+" + digits.ToString();
        }

        public static string SanitizeSnowflakeDigitsOnly(string raw)
        {
            if (string.IsNullOrWhiteSpace(raw)) return "";
            string t = raw.Trim();
            StringBuilder sb = new StringBuilder(24);
            for (int i = 0; i < t.Length && sb.Length < 22; i++)
            {
                char c = t[i];
                if (c >= '0' && c <= '9') sb.Append(c);
                else return "";
            }
            return (sb.Length >= 15 && sb.Length <= 22) ? sb.ToString() : "";
        }

        private static string SanitizeSnowflakeCsv(string raw)
        {
            if (string.IsNullOrWhiteSpace(raw)) return "";
            string[] parts = raw.Split(new char[] { ',', ';', ' ', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
            List<string> valid = new List<string>();
            for (int i = 0; i < parts.Length && valid.Count < 16; i++)
            {
                string s = SanitizeSnowflakeDigitsOnly(parts[i]);
                if (!string.IsNullOrEmpty(s)) valid.Add(s);
            }
            return string.Join(", ", valid.ToArray());
        }

        private static string SanitizeEmailToken(string raw, int maxLen)
        {
            if (string.IsNullOrWhiteSpace(raw)) return "";
            string t = raw.Trim();
            if (t.Length > maxLen) t = t.Substring(0, maxLen);
            for (int i = 0; i < t.Length; i++)
            {
                char c = t[i];
                if (char.IsControl(c) || c == '\r' || c == '\n' || c == '<' || c == '>' || c == '"' || c == ' ')
                {
                    return "";
                }
            }
            int at = t.IndexOf('@');
            return (at > 0 && at < t.Length - 3 && t.IndexOf('.', at) > at + 1) ? t : "";
        }

        private static string SanitizeHostname(string raw, string fallback)
        {
            if (string.IsNullOrWhiteSpace(raw)) return fallback;
            string t = raw.Trim().ToLowerInvariant();
            if (t.Length > 128) return fallback;
            for (int i = 0; i < t.Length; i++)
            {
                char c = t[i];
                if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-'))
                {
                    return fallback;
                }
            }
            return t;
        }
    }

    public sealed class CommsAndAlertsStatusSummary
    {
        public CommsAndAlertsConfig Config { get; set; }
        public string DiscordBotState { get; set; } // "DISABLED", "CONNECTED", "POLLING", "ERROR"
        public string DiscordBotDetail { get; set; }
        public int DiscordMessagesHandled { get; set; }
        public int EmergencyAlertsSent { get; set; }
        public int TripwireBlocksCount { get; set; }
        public string LastAlertSummary { get; set; }
        public WindowsTelemetryIngestionStatus TelemetryStatus { get; set; }
        public GgufModelRuntimeStatus EmbeddedLlmStatus { get; set; }
        public OfficialGgufProvisionStatus OfficialModelStatus { get; set; }
        public LogicGateSweepReport LogicGateReport { get; set; }
        public string HostScreenPowerSummary { get; set; }
        public bool WebcamWatchActive { get; set; }
        public string WebcamWatchSummary { get; set; }

        public CommsAndAlertsStatusSummary()
        {
            Config = new CommsAndAlertsConfig();
            DiscordBotState = "DISABLED";
            DiscordBotDetail = "Private Discord channel bot disabled.";
            LastAlertSummary = "No emergency alerts triggered in this session.";
            TelemetryStatus = new WindowsTelemetryIngestionStatus();
            EmbeddedLlmStatus = new GgufModelRuntimeStatus();
            HostScreenPowerSummary = "";
            WebcamWatchActive = false;
            WebcamWatchSummary = "Idle";
        }
    }

    public sealed class GgufModelRuntimeStatus
    {
        public bool EmbeddedModeSelected { get; set; }
        public string ModelFilePath { get; set; }
        public string LlamaServerExePath { get; set; }
        public bool LlamaServerInstalled { get; set; }
        public string InstallState { get; set; } // "NOT_INSTALLED", "INSTALLING", "INSTALLED", "ERROR"
        public string InstallDetail { get; set; }
        public string InstalledReleaseTag { get; set; }
        public string InstalledBackend { get; set; }
        public string SandboxIdentitySummary { get; set; }
        public string ScanVerdict { get; set; } // "UNSCANNED", "CLEAN", "SUSPICIOUS", "QUARANTINED"
        public string ScanSummary { get; set; }
        public string ModelSha256Short { get; set; }
        public bool RuntimeRunning { get; set; }
        public int SandboxPort { get; set; }
        public int RuntimePid { get; set; }
        public string GpuBackendSummary { get; set; }

        public GgufModelRuntimeStatus()
        {
            ModelFilePath = "";
            LlamaServerExePath = "";
            LlamaServerInstalled = false;
            InstallState = "NOT_INSTALLED";
            InstallDetail = "Not installed — click Auto-Install llama.cpp (GPU) or Start to auto-provision.";
            InstalledReleaseTag = "";
            InstalledBackend = "";
            SandboxIdentitySummary = "Non-Admin Low-Integrity (SAFER_NORMALUSER + S-1-16-4096 + Job MaxProc=1 + WFP 127.0.0.1 Air-Gap)";
            ScanVerdict = "UNSCANNED";
            ScanSummary = "No local .gguf model staged.";
            ModelSha256Short = "—";
            GpuBackendSummary = "GPU Auto (Vulkan / CUDA -> CPU Fallback)";
        }
    }
}
