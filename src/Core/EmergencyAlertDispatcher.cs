using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Mail;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Web.Script.Serialization;

namespace WinSecurePC.Core
{
    public interface IEmergencyTransportOverride
    {
        bool SendEmail(string smtpHost, int port, string sender, IList<string> recipients, string subject, string body, out string detail);
        bool SendSms(string provider, string accountId, string fromNumber, string toNumber, string body, out string detail);
        bool PlaceAutomatedVoiceCall(string provider, string accountId, string callerId, string toNumber, string spokenMessage, out string detail);
    }

    /// <summary>
    /// Encrypted Emergency Email (Gmail TLS 1.3/1.2 on 587 STARTTLS or 465 Implicit TLS) +
    /// Official SMS &amp; Automated Voice Call Dispatcher (Twilio / Telnyx / Encrypted Email-to-SMS Relay)
    /// with PQC-sealed configuration, CryptProtectMemory token storage, and per-target anti-flood cooldown.
    /// </summary>
    public sealed class EmergencyAlertDispatcher
    {
        private const string ConfigArtifactName = "comms-alerts-config.json";
        private const string GmailSlotKey = "Comms:GmailAppToken";
        private const string TelephonySlotKey = "Comms:TelephonyAuthToken";
        private const string DiscordSlotKey = "Comms:DiscordBotToken";

        private readonly object _sync = new object();
        private readonly PqcVaultEngine _vault;
        private readonly EventLogStore _logStore;
        private readonly JavaScriptSerializer _json;
        private readonly Dictionary<string, DateTime> _targetCooldownUtc = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);

        private CommsAndAlertsConfig _config = new CommsAndAlertsConfig();
        private int _alertsSentCount;
        private int _tripwireBlocksCount;
        private string _lastAlertSummary = "No emergency alerts triggered in this session.";
        private IEmergencyTransportOverride _testOverride;
        private Action<string, string> _discordAlertForwarder;
        private Action<string, string, string> _discordHostStatusForwarder;

        static EmergencyAlertDispatcher()
        {
            try
            {
                // Enable TLS 1.2 (3072) + TLS 1.3 (12288); never enable SSL3/TLS1.0/TLS1.1
                ServicePointManager.SecurityProtocol |= (SecurityProtocolType)3072;
                try { ServicePointManager.SecurityProtocol |= (SecurityProtocolType)12288; } catch { }
            }
            catch { }
        }

        public EmergencyAlertDispatcher(PqcVaultEngine vault, EventLogStore logStore)
        {
            _vault = vault;
            _logStore = logStore;
            _json = new JavaScriptSerializer { MaxJsonLength = 2 * 1024 * 1024 };
            LoadPersistedConfig();
        }

        public void SetDiscordAlertForwarder(Action<string, string> forwarder)
        {
            _discordAlertForwarder = forwarder;
        }

        public void SetDiscordHostStatusForwarder(Action<string, string, string> forwarder)
        {
            _discordHostStatusForwarder = forwarder;
        }

        public void SetTestTransportOverride(IEmergencyTransportOverride testTransport)
        {
            _testOverride = testTransport;
        }

        public int EmergencyAlertsSentCount
        {
            get { lock (_sync) { return _alertsSentCount; } }
        }

        public int TripwireBlocksCount
        {
            get { lock (_sync) { return _tripwireBlocksCount; } }
        }

        public string LastAlertSummary
        {
            get { lock (_sync) { return _lastAlertSummary; } }
        }

        public CommsAndAlertsConfig GetSafeClientConfig()
        {
            lock (_sync)
            {
                CommsAndAlertsConfig safe = _config.ToSafeClientCopy();
                safe.HasGmailAppTokenId = SecureMemoryVault.Shared.HasSecret(GmailSlotKey);
                safe.HasTelephonyAuthToken = SecureMemoryVault.Shared.HasSecret(TelephonySlotKey);
                safe.HasDiscordBotToken = SecureMemoryVault.Shared.HasSecret(DiscordSlotKey);
                return safe;
            }
        }

        internal string ReadDiscordBotTokenFromSecureMemory()
        {
            return SecureMemoryVault.Shared.ReadSecretStringOrEmpty(DiscordSlotKey);
        }

        public bool SaveConfig(CommsAndAlertsConfig incoming, out string statusMessage)
        {
            if (incoming == null)
            {
                statusMessage = "Empty configuration.";
                return false;
            }

            lock (_sync)
            {
                incoming.ClampAndSanitize();

                string gmailTok = incoming.GmailAppTokenId == CommsAndAlertsConfig.SecretKeepPlaceholder
                    ? SecureMemoryVault.Shared.ReadSecretStringOrEmpty(GmailSlotKey)
                    : (incoming.GmailAppTokenId ?? "");
                string telTok = incoming.TelephonyAuthToken == CommsAndAlertsConfig.SecretKeepPlaceholder
                    ? SecureMemoryVault.Shared.ReadSecretStringOrEmpty(TelephonySlotKey)
                    : (incoming.TelephonyAuthToken ?? "");
                string discTok = incoming.DiscordBotToken == CommsAndAlertsConfig.SecretKeepPlaceholder
                    ? SecureMemoryVault.Shared.ReadSecretStringOrEmpty(DiscordSlotKey)
                    : (incoming.DiscordBotToken ?? "");

                SecureMemoryVault.Shared.StoreSecretString(GmailSlotKey, gmailTok);
                SecureMemoryVault.Shared.StoreSecretString(TelephonySlotKey, telTok);
                SecureMemoryVault.Shared.StoreSecretString(DiscordSlotKey, discTok);

                // Seal full config inside CNSA 2.0 PQC AES-256-GCM envelope on disk, then clear managed string secrets in RAM!
                incoming.GmailAppTokenId = gmailTok;
                incoming.TelephonyAuthToken = telTok;
                incoming.DiscordBotToken = discTok;
                incoming.ClampAndSanitize();

                string serialized = _json.Serialize(incoming);
                bool sealedOk = _vault != null && _vault.SealArtifactAndRecordCheckpoint(
                    ConfigArtifactName,
                    serialized,
                    "comms:save-config",
                    true);

                // Keep only masked metadata in managed heap; actual tokens live strictly inside SecureMemoryVault!
                _config = incoming.ToSafeClientCopy();
                _config.HasGmailAppTokenId = !string.IsNullOrEmpty(gmailTok);
                _config.MaskedGmailAppTokenId = LlmSettingsConfig.MaskSecret(gmailTok);
                _config.HasTelephonyAuthToken = !string.IsNullOrEmpty(telTok);
                _config.MaskedTelephonyAuthToken = LlmSettingsConfig.MaskSecret(telTok);
                _config.HasDiscordBotToken = !string.IsNullOrEmpty(discTok);
                _config.MaskedDiscordBotToken = LlmSettingsConfig.MaskSecret(discTok);

                statusMessage = sealedOk
                    ? "Emergency Alerts, Encrypted Gmail, SMS/Voice Preset List & Discord Bot settings sealed in CNSA 2.0 PQC Vault."
                    : "Settings applied in memory, but PQC disk seal returned false.";
                return sealedOk;
            }
        }

        private void LoadPersistedConfig()
        {
            if (_vault == null) return;
            try
            {
                string raw;
                if (_vault.TryUnsealArtifact(ConfigArtifactName, out raw) && !string.IsNullOrEmpty(raw))
                {
                    CommsAndAlertsConfig loaded = _json.Deserialize<CommsAndAlertsConfig>(raw);
                    if (loaded != null)
                    {
                        loaded.ClampAndSanitize();
                        SecureMemoryVault.Shared.StoreSecretString(GmailSlotKey, loaded.GmailAppTokenId ?? "");
                        SecureMemoryVault.Shared.StoreSecretString(TelephonySlotKey, loaded.TelephonyAuthToken ?? "");
                        SecureMemoryVault.Shared.StoreSecretString(DiscordSlotKey, loaded.DiscordBotToken ?? "");

                        string gMask = LlmSettingsConfig.MaskSecret(loaded.GmailAppTokenId);
                        string tMask = LlmSettingsConfig.MaskSecret(loaded.TelephonyAuthToken);
                        string dMask = LlmSettingsConfig.MaskSecret(loaded.DiscordBotToken);
                        bool hasG = !string.IsNullOrEmpty(loaded.GmailAppTokenId);
                        bool hasT = !string.IsNullOrEmpty(loaded.TelephonyAuthToken);
                        bool hasD = !string.IsNullOrEmpty(loaded.DiscordBotToken);

                        _config = loaded.ToSafeClientCopy();
                        _config.HasGmailAppTokenId = hasG;
                        _config.MaskedGmailAppTokenId = gMask;
                        _config.HasTelephonyAuthToken = hasT;
                        _config.MaskedTelephonyAuthToken = tMask;
                        _config.HasDiscordBotToken = hasD;
                        _config.MaskedDiscordBotToken = dMask;
                    }
                }
            }
            catch { }
        }

        public void NotifyPublicPortTripwireBlock(
            string processName,
            int pid,
            string remoteIp,
            string remoteDomain,
            int remotePort,
            string countryCode)
        {
            string targetKey = (remoteIp ?? "") + ":" + remotePort.ToString(CultureInfo.InvariantCulture);
            DateTime nowUtc = DateTime.UtcNow;
            CommsAndAlertsConfig cfgSnap;

            lock (_sync)
            {
                _tripwireBlocksCount++;
                cfgSnap = _config.ToSafeClientCopy();
                DateTime prevAlertUtc;
                if (_targetCooldownUtc.TryGetValue(targetKey, out prevAlertUtc))
                {
                    if ((nowUtc - prevAlertUtc).TotalMinutes < Math.Max(1, cfgSnap.AlertCooldownMinutes))
                    {
                        return;
                    }
                }
                _targetCooldownUtc[targetKey] = nowUtc;
            }

            string hostDisplay = (!string.IsNullOrWhiteSpace(remoteDomain) && remoteDomain != "—")
                ? (remoteDomain + " [" + remoteIp + "]")
                : (remoteIp ?? "Unknown");
            string procDisplay = string.Format(CultureInfo.InvariantCulture, "{0} (PID {1})",
                string.IsNullOrWhiteSpace(processName) ? "Unknown" : processName, pid);

            string subject = string.Format(CultureInfo.InvariantCulture,
                "[WinSecurePC CRITICAL] Blocked Outbound Port {0} -> {1}",
                remotePort, hostDisplay);

            string body = string.Format(CultureInfo.InvariantCulture,
                "WINSECUREPC EMERGENCY OUTBOUND PORT TRIPWIRE BLOCK\r\n" +
                "Time (UTC):   {0}\r\n" +
                "Blocked Port: TCP/UDP {1} (High-Risk Public Outbound Tripwire)\r\n" +
                "Destination:  {2} ({3})\r\n" +
                "Process:      {4}\r\n" +
                "Action Taken: Immediately BLOCKED at Windows Filtering Platform (WFP) + Active Socket Terminated.\r\n" +
                "Note:         Private LAN connections remain permitted and logged-only.",
                nowUtc.ToString("yyyy-MM-dd HH:mm:ss 'UTC'", CultureInfo.InvariantCulture),
                remotePort,
                hostDisplay,
                string.IsNullOrWhiteSpace(countryCode) ? "PUBLIC" : countryCode,
                procDisplay);

            string shortSms = string.Format(CultureInfo.InvariantCulture,
                "[WinSecurePC ALERT] BLOCKED Outbound Port {0} to {1} by {2} at {3}Z.",
                remotePort,
                hostDisplay.Length > 64 ? hostDisplay.Substring(0, 64) : hostDisplay,
                procDisplay,
                nowUtc.ToString("HH:mm:ss", CultureInfo.InvariantCulture));

            string spokenVoice = string.Format(CultureInfo.InvariantCulture,
                "WinSecure P C Critical Security Alert. Blocked outbound port {0} connection to external destination {1} initiated by process {2}.",
                remotePort,
                (!string.IsNullOrWhiteSpace(remoteDomain) && remoteDomain != "—") ? remoteDomain : (remoteIp ?? "unknown host"),
                string.IsNullOrWhiteSpace(processName) ? "unknown process" : processName);

            string dispatchSummary;
            DispatchAllConfiguredChannels(cfgSnap, subject, body, shortSms, spokenVoice, false, out dispatchSummary);
        }

        /// <summary>
        /// v5.0.0 Silent Out-of-Band Breach &amp; WhitePaper Report Dispatcher.
        /// Strictly obeys the operator's explicit approval checkboxes for Email and Discord,
        /// and never triggers any visible desktop popup or sound on the host screen.
        /// </summary>
        public bool DispatchApprovedStealthBreachReport(
            bool approveEmail,
            bool approveDiscord,
            string subject,
            string reportBody,
            out string summaryOut)
        {
            summaryOut = "";
            if (!approveEmail && !approveDiscord)
            {
                summaryOut = "External transmission skipped (Email/Discord report approval checkboxes are off).";
                return false;
            }

            CommsAndAlertsConfig cfgSnap;
            lock (_sync)
            {
                cfgSnap = _config.ToSafeClientCopy();
            }

            List<string> results = new List<string>();
            bool anyOk = false;

            if (approveEmail && cfgSnap.EnableGmailAlerts)
            {
                string gmailTok = SecureMemoryVault.Shared.ReadSecretStringOrEmpty(GmailSlotKey);
                string emMsg;
                bool emOk = SendEncryptedGmailInternal(cfgSnap, gmailTok, subject, reportBody, out emMsg);
                if (emOk) anyOk = true;
                results.Add("Stealth Email: " + emMsg);
            }
            else if (approveEmail)
            {
                results.Add("Stealth Email: Gmail alerts not configured in Comms Settings");
            }

            if (approveDiscord && cfgSnap.EnableDiscordBot && _discordAlertForwarder != null)
            {
                try
                {
                    string boundedDiscordBody = reportBody != null && reportBody.Length > 1800
                        ? (reportBody.Substring(0, 1800) + "\r\n...[Full WhitePaper in WinSecurePC Threat Vault]")
                        : (reportBody ?? "");
                    _discordAlertForwarder(subject, boundedDiscordBody);
                    anyOk = true;
                    results.Add("Stealth Discord: Sent to private channel");
                }
                catch (Exception ex)
                {
                    results.Add("Stealth Discord error: " + ex.Message);
                }
            }
            else if (approveDiscord)
            {
                results.Add("Stealth Discord: Discord Bot not active in Comms Settings");
            }

            summaryOut = results.Count > 0 ? string.Join(" | ", results.ToArray()) : "No approved stealth channels active.";
            lock (_sync)
            {
                if (anyOk) _alertsSentCount++;
                _lastAlertSummary = DateTime.UtcNow.ToString("HH:mm:ss", CultureInfo.InvariantCulture) + "Z — " + summaryOut;
            }
            if (_logStore != null)
            {
                _logStore.AppendAppLog(anyOk ? "INFO" : "WARN", "StealthDeceptionAlert", summaryOut);
            }
            return anyOk;
        }

        /// <summary>
        /// v5.4.0 Workstation Screen-Lock &amp; AC/Battery Power Notification Dispatcher.
        /// Forwards screen-lock and power/battery-% transitions immediately to the private Discord channel
        /// (and encrypted Gmail when enabled), logs to EventLogStore, and never places automated phone voice calls.
        /// </summary>
        public void NotifyHostStatusChange(string category, string headline, string body)
        {
            CommsAndAlertsConfig cfgSnap;
            lock (_sync)
            {
                cfgSnap = _config.ToSafeClientCopy();
            }

            string catUpper = (category ?? "").ToUpperInvariant();
            if (catUpper.IndexOf("LOCK", StringComparison.Ordinal) >= 0 && !cfgSnap.EnableScreenLockNotifications)
            {
                return;
            }
            if ((catUpper.IndexOf("POWER", StringComparison.Ordinal) >= 0 || catUpper.IndexOf("BATTERY", StringComparison.Ordinal) >= 0) &&
                !cfgSnap.EnablePowerStatusNotifications)
            {
                return;
            }

            List<string> sentChannels = new List<string>();
            if (cfgSnap.EnableDiscordBot && !string.IsNullOrEmpty(cfgSnap.DiscordPrivateChannelId))
            {
                try
                {
                    if (_discordHostStatusForwarder != null)
                    {
                        _discordHostStatusForwarder(category ?? "HOST", headline ?? "WinSecurePC Host Status", body ?? "");
                        sentChannels.Add("Discord");
                    }
                    else if (_discordAlertForwarder != null)
                    {
                        _discordAlertForwarder(headline ?? "WinSecurePC Host Status", body ?? "");
                        sentChannels.Add("Discord");
                    }
                }
                catch { }
            }

            if (cfgSnap.EnableGmailAlerts)
            {
                try
                {
                    string gmailTok = SecureMemoryVault.Shared.ReadSecretStringOrEmpty(GmailSlotKey);
                    string emMsg;
                    string subj = "[WinSecurePC Host " + (category ?? "Status") + "] " + (headline ?? "Status Change");
                    if (SendEncryptedGmailInternal(cfgSnap, gmailTok, subj, body ?? "", out emMsg))
                    {
                        sentChannels.Add("Email");
                    }
                }
                catch { }
            }

            string summaryLine = (headline ?? "Host Status") +
                (sentChannels.Count > 0 ? (" -> " + string.Join("+", sentChannels.ToArray())) : "");

            lock (_sync)
            {
                if (sentChannels.Count > 0) _alertsSentCount++;
                _lastAlertSummary = DateTime.UtcNow.ToString("HH:mm:ss", CultureInfo.InvariantCulture) + "Z — " + summaryLine;
            }

            try
            {
                if (_logStore != null)
                {
                    _logStore.AppendAppLog("INFO", "HostMonitor", summaryLine);
                }
            }
            catch { }
        }

        public bool SendTestAlert(string testChannel, CommsAndAlertsConfig draftOrNull, out string resultMessage)
        {
            CommsAndAlertsConfig cfg = draftOrNull != null ? draftOrNull : GetSafeClientConfig();
            cfg.ClampAndSanitize();

            string draftGmailTok = (draftOrNull != null && !string.IsNullOrEmpty(draftOrNull.GmailAppTokenId) &&
                                    draftOrNull.GmailAppTokenId != CommsAndAlertsConfig.SecretKeepPlaceholder)
                ? draftOrNull.GmailAppTokenId.Trim().Replace(" ", "")
                : SecureMemoryVault.Shared.ReadSecretStringOrEmpty(GmailSlotKey);

            string draftTelTok = (draftOrNull != null && !string.IsNullOrEmpty(draftOrNull.TelephonyAuthToken) &&
                                  draftOrNull.TelephonyAuthToken != CommsAndAlertsConfig.SecretKeepPlaceholder)
                ? draftOrNull.TelephonyAuthToken.Trim()
                : SecureMemoryVault.Shared.ReadSecretStringOrEmpty(TelephonySlotKey);

            string utcStr = DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm:ss 'UTC'", CultureInfo.InvariantCulture);
            string subject = "[WinSecurePC TEST] Encrypted Emergency Alert Verification";
            string body = "WinSecurePC v2.0.0 Encrypted Emergency Alert Test succeeded at " + utcStr + ".\r\n" +
                          "Transport: TLS Encrypted Comms Verified · CNSA 2.0 PQC Vault Active.";
            string smsText = "[WinSecurePC TEST] Emergency SMS alert channel verified at " + utcStr + ".";
            string spoken = "This is an automated test call from WinSecure P C. Your emergency preset call list alert is operational.";

            if (string.Equals(testChannel, "Email", StringComparison.OrdinalIgnoreCase))
            {
                return SendEncryptedGmailInternal(cfg, draftGmailTok, subject, body, out resultMessage);
            }
            if (string.Equals(testChannel, "Phone", StringComparison.OrdinalIgnoreCase))
            {
                return SendPhoneAlertsInternal(cfg, draftTelTok, draftGmailTok, smsText, spoken, true, out resultMessage);
            }

            return DispatchAllConfiguredChannels(cfg, subject, body, smsText, spoken, true, out resultMessage);
        }

        private bool DispatchAllConfiguredChannels(
            CommsAndAlertsConfig cfg,
            string subject,
            string emailBody,
            string smsText,
            string spokenVoice,
            bool isManualTest,
            out string summaryOut)
        {
            List<string> results = new List<string>();
            bool anyAttempted = false;
            bool anyOk = false;

            string gmailTok = SecureMemoryVault.Shared.ReadSecretStringOrEmpty(GmailSlotKey);
            string telTok = SecureMemoryVault.Shared.ReadSecretStringOrEmpty(TelephonySlotKey);

            if (cfg.EnableGmailAlerts)
            {
                anyAttempted = true;
                string emMsg;
                bool emOk = SendEncryptedGmailInternal(cfg, gmailTok, subject, emailBody, out emMsg);
                if (emOk) anyOk = true;
                results.Add("Email: " + emMsg);
            }

            if (!string.Equals(cfg.PhoneAlertMode, "Disabled", StringComparison.OrdinalIgnoreCase))
            {
                anyAttempted = true;
                string phMsg;
                bool phOk = SendPhoneAlertsInternal(cfg, telTok, gmailTok, smsText, spokenVoice, isManualTest, out phMsg);
                if (phOk) anyOk = true;
                results.Add("Phone: " + phMsg);
            }

            if (cfg.EnableDiscordBot && cfg.ForwardEmergencyAlertsToDiscord && _discordAlertForwarder != null)
            {
                anyAttempted = true;
                try
                {
                    _discordAlertForwarder(subject, emailBody);
                    anyOk = true;
                    results.Add("Discord: Posted to private channel");
                }
                catch (Exception ex)
                {
                    results.Add("Discord error: " + ex.Message);
                }
            }

            summaryOut = anyAttempted
                ? string.Join(" | ", results.ToArray())
                : "No emergency notification channels enabled in Settings.";

            lock (_sync)
            {
                if (anyOk) _alertsSentCount++;
                _lastAlertSummary = DateTime.UtcNow.ToString("HH:mm:ss", CultureInfo.InvariantCulture) + "Z — " + summaryOut;
            }

            if (_logStore != null)
            {
                _logStore.AppendAppLog(anyOk || !anyAttempted ? "INFO" : "WARN", "EmergencyAlert", summaryOut);
            }
            return anyOk;
        }

        public bool SendAccountSpecificEmail(
            string targetRecipientEmail,
            string subject,
            string body,
            out string detail)
        {
            detail = "";
            string cleanRecipient = (targetRecipientEmail ?? "").Trim();
            if (string.IsNullOrEmpty(cleanRecipient) || cleanRecipient.IndexOf('@') <= 0)
            {
                detail = "Verified recipient email address is not configured on this account.";
                return false;
            }
            string ctrlErr;
            if (InputSecurityGuard.ContainsDangerousControlOrBidi(cleanRecipient, false, out ctrlErr))
            {
                detail = "Rejected recipient email containing control characters.";
                return false;
            }

            CommsAndAlertsConfig cfg;
            lock (_sync)
            {
                cfg = _config.ToSafeClientCopy();
            }
            string appToken = SecureMemoryVault.Shared.ReadSecretStringOrEmpty(GmailSlotKey);
            List<string> singleRecipient = new List<string> { cleanRecipient };

            if (cfg.GmailSmtpPort != 587 && cfg.GmailSmtpPort != 465)
            {
                detail = "Blocked unencrypted SMTP port: only TLS port 587 (STARTTLS) or 465 (Implicit TLS) is permitted.";
                return false;
            }

            if (_testOverride != null)
            {
                string senderAddr = string.IsNullOrEmpty(cfg.GmailSenderAddress) ? "noreply@winsecurepc.local" : cfg.GmailSenderAddress;
                string smtpHost = string.IsNullOrEmpty(cfg.GmailSmtpHost) ? "smtp.gmail.com" : cfg.GmailSmtpHost;
                return _testOverride.SendEmail(smtpHost, cfg.GmailSmtpPort, senderAddr, singleRecipient, subject, body, out detail);
            }

            if (string.IsNullOrEmpty(cfg.GmailSenderAddress) || string.IsNullOrEmpty(appToken))
            {
                detail = "Encrypted SMTP sender or App Token is not configured in Settings -> Emergency Alerts.";
                return false;
            }

            try
            {
                if (cfg.GmailSmtpPort == 465)
                {
                    return SendImplicitTlsSmtp465(cfg.GmailSmtpHost, cfg.GmailSenderAddress, appToken, singleRecipient, subject, body, out detail);
                }

                using (MailMessage msg = new MailMessage())
                {
                    msg.From = new MailAddress(cfg.GmailSenderAddress, "WinSecurePC Account Security");
                    msg.To.Add(cleanRecipient);
                    msg.Subject = subject;
                    msg.Body = body;
                    msg.BodyEncoding = Encoding.UTF8;
                    msg.SubjectEncoding = Encoding.UTF8;

                    using (SmtpClient smtp = new SmtpClient(cfg.GmailSmtpHost, 587))
                    {
                        smtp.EnableSsl = true;
                        smtp.DeliveryMethod = SmtpDeliveryMethod.Network;
                        smtp.UseDefaultCredentials = false;
                        smtp.Credentials = new NetworkCredential(cfg.GmailSenderAddress, appToken);
                        smtp.Timeout = 15000;
                        smtp.Send(msg);
                    }
                }
                detail = "Sent encrypted single-account recovery email via TLS STARTTLS.";
                return true;
            }
            catch (Exception ex)
            {
                detail = "Encrypted SMTP recovery dispatch failed: " + ex.Message;
                if (_logStore != null) _logStore.AppendAppLog("ERROR", "GmailTLS", detail);
                return false;
            }
        }

        public bool IsEmailTransportConfigured()
        {
            if (_testOverride != null) return true;
            CommsAndAlertsConfig cfg;
            lock (_sync)
            {
                cfg = _config.ToSafeClientCopy();
            }
            string appToken = SecureMemoryVault.Shared.ReadSecretStringOrEmpty(GmailSlotKey);
            return !string.IsNullOrWhiteSpace(cfg.GmailSenderAddress) &&
                   !string.IsNullOrWhiteSpace(appToken) &&
                   (cfg.GmailSmtpPort == 587 || cfg.GmailSmtpPort == 465);
        }

        public bool IsPhoneTransportConfigured()
        {
            if (_testOverride != null) return true;
            CommsAndAlertsConfig cfg;
            lock (_sync)
            {
                cfg = _config.ToSafeClientCopy();
            }
            bool isEmailRelay = string.Equals(cfg.TelephonyProvider, "EmailToSmsRelay", StringComparison.OrdinalIgnoreCase);
            if (isEmailRelay)
            {
                return IsEmailTransportConfigured();
            }
            string telToken = SecureMemoryVault.Shared.ReadSecretStringOrEmpty(TelephonySlotKey);
            return !string.IsNullOrWhiteSpace(cfg.TelephonyAccountId) &&
                   !string.IsNullOrWhiteSpace(cfg.OutboundFromOrGoogleVoiceCallerId) &&
                   !string.IsNullOrWhiteSpace(telToken);
        }

        public bool SendAccountSpecificPhoneCode(
            string targetPhoneOrRelay,
            string smsText,
            string spokenVoice,
            out string detail)
        {
            detail = "";
            string cleanTarget = (targetPhoneOrRelay ?? "").Trim();
            if (string.IsNullOrEmpty(cleanTarget))
            {
                detail = "Verified phone number is not configured on this account.";
                return false;
            }
            string ctrlErr;
            if (InputSecurityGuard.ContainsDangerousControlOrBidi(cleanTarget, false, out ctrlErr))
            {
                detail = "Rejected phone target containing control characters.";
                return false;
            }

            CommsAndAlertsConfig cfg;
            lock (_sync)
            {
                cfg = _config.ToSafeClientCopy();
            }

            bool isEmailRelay = string.Equals(cfg.TelephonyProvider, "EmailToSmsRelay", StringComparison.OrdinalIgnoreCase) ||
                                cleanTarget.IndexOf('@') > 0;
            if (isEmailRelay)
            {
                if (cleanTarget.IndexOf('@') <= 0)
                {
                    detail = "Email-to-SMS Relay mode requires a carrier gateway address (e.g., 5551234567@txt.att.net) or Twilio/Telnyx telephony provider.";
                    return false;
                }
                return SendAccountSpecificEmail(cleanTarget, "WinSecurePC Security Verification Code", smsText, out detail);
            }

            // Normalize E.164 phone digits (+ and digits only, 7..18 digits)
            StringBuilder norm = new StringBuilder(20);
            int digitCount = 0;
            for (int i = 0; i < cleanTarget.Length; i++)
            {
                char ch = cleanTarget[i];
                if (ch == '+' && norm.Length == 0)
                {
                    norm.Append('+');
                }
                else if (ch >= '0' && ch <= '9')
                {
                    norm.Append(ch);
                    digitCount++;
                }
                else if (ch == ' ' || ch == '-' || ch == '(' || ch == ')' || ch == '.')
                {
                    continue;
                }
                else
                {
                    detail = "Phone number contains invalid characters (use E.164 format such as +15550192834).";
                    return false;
                }
            }
            if (digitCount < 7 || digitCount > 18)
            {
                detail = "Phone number must contain between 7 and 18 digits.";
                return false;
            }
            string e164 = norm[0] == '+' ? norm.ToString() : ("+" + norm.ToString());

            string mode = cfg.PhoneAlertMode;
            bool doVoiceOnly = string.Equals(mode, "VoiceCallOnly", StringComparison.OrdinalIgnoreCase);
            bool doBoth = string.Equals(mode, "SmsAndVoiceCall", StringComparison.OrdinalIgnoreCase);

            if (_testOverride != null)
            {
                string prov = string.IsNullOrEmpty(cfg.TelephonyProvider) ? "Twilio" : cfg.TelephonyProvider;
                string acct = string.IsNullOrEmpty(cfg.TelephonyAccountId) ? "AC_TEST" : cfg.TelephonyAccountId;
                string from = string.IsNullOrEmpty(cfg.OutboundFromOrGoogleVoiceCallerId) ? "+15550100000" : cfg.OutboundFromOrGoogleVoiceCallerId;
                if (doVoiceOnly)
                {
                    return _testOverride.PlaceAutomatedVoiceCall(prov, acct, from, e164, spokenVoice, out detail);
                }
                bool sOk = _testOverride.SendSms(prov, acct, from, e164, smsText, out detail);
                if (doBoth)
                {
                    string vDet;
                    _testOverride.PlaceAutomatedVoiceCall(prov, acct, from, e164, spokenVoice, out vDet);
                }
                return sOk;
            }

            string telToken = SecureMemoryVault.Shared.ReadSecretStringOrEmpty(TelephonySlotKey);
            if (string.IsNullOrWhiteSpace(cfg.TelephonyAccountId) ||
                string.IsNullOrWhiteSpace(cfg.OutboundFromOrGoogleVoiceCallerId) ||
                string.IsNullOrWhiteSpace(telToken))
            {
                detail = "Telephony SMS/Voice provider credentials are not configured in Settings -> Alerts & Discord.";
                return false;
            }

            if (doVoiceOnly)
            {
                return PlaceOfficialHttpsVoiceCall(cfg.TelephonyProvider, cfg.TelephonyAccountId, telToken, cfg.OutboundFromOrGoogleVoiceCallerId, e164, spokenVoice, out detail);
            }
            bool okSms = SendOfficialHttpsSms(cfg.TelephonyProvider, cfg.TelephonyAccountId, telToken, cfg.OutboundFromOrGoogleVoiceCallerId, e164, smsText, out detail);
            if (doBoth && !string.IsNullOrEmpty(spokenVoice))
            {
                string voiceDet;
                PlaceOfficialHttpsVoiceCall(cfg.TelephonyProvider, cfg.TelephonyAccountId, telToken, cfg.OutboundFromOrGoogleVoiceCallerId, e164, spokenVoice, out voiceDet);
            }
            return okSms;
        }

        private bool SendEncryptedGmailInternal(
            CommsAndAlertsConfig cfg,
            string appToken,
            string subject,
            string body,
            out string detail)
        {
            List<string> recipients = cfg.ParseEmailRecipients();
            if (string.IsNullOrEmpty(cfg.GmailSenderAddress) || recipients.Count == 0)
            {
                detail = "Gmail sender or recipient email address is not configured.";
                return false;
            }
            if (cfg.GmailSmtpPort != 587 && cfg.GmailSmtpPort != 465)
            {
                detail = "Blocked unencrypted SMTP port: only TLS port 587 (STARTTLS) or 465 (Implicit TLS) is permitted.";
                return false;
            }

            if (_testOverride != null)
            {
                return _testOverride.SendEmail(cfg.GmailSmtpHost, cfg.GmailSmtpPort, cfg.GmailSenderAddress, recipients, subject, body, out detail);
            }

            if (string.IsNullOrEmpty(appToken))
            {
                detail = "Gmail App Token ID / App Password is missing.";
                return false;
            }

            try
            {
                if (cfg.GmailSmtpPort == 465)
                {
                    return SendImplicitTlsSmtp465(cfg.GmailSmtpHost, cfg.GmailSenderAddress, appToken, recipients, subject, body, out detail);
                }

                using (MailMessage msg = new MailMessage())
                {
                    msg.From = new MailAddress(cfg.GmailSenderAddress, "WinSecurePC Defense Alert");
                    for (int i = 0; i < recipients.Count; i++)
                    {
                        msg.To.Add(recipients[i]);
                    }
                    msg.Subject = subject;
                    msg.Body = body;
                    msg.BodyEncoding = Encoding.UTF8;
                    msg.SubjectEncoding = Encoding.UTF8;

                    using (SmtpClient smtp = new SmtpClient(cfg.GmailSmtpHost, 587))
                    {
                        smtp.EnableSsl = true; // Mandatory STARTTLS encryption
                        smtp.DeliveryMethod = SmtpDeliveryMethod.Network;
                        smtp.UseDefaultCredentials = false;
                        smtp.Credentials = new NetworkCredential(cfg.GmailSenderAddress, appToken);
                        smtp.Timeout = 15000;
                        smtp.Send(msg);
                    }
                }
                detail = string.Format(CultureInfo.InvariantCulture, "Sent via encrypted STARTTLS ({0}:587) to {1} recipient(s).", cfg.GmailSmtpHost, recipients.Count);
                return true;
            }
            catch (Exception ex)
            {
                detail = "Encrypted SMTP failed: " + ex.Message;
                if (_logStore != null) _logStore.AppendAppLog("ERROR", "GmailTLS", detail);
                return false;
            }
        }

        private static bool SendImplicitTlsSmtp465(
            string host,
            string sender,
            string appToken,
            IList<string> recipients,
            string subject,
            string body,
            out string detail)
        {
            using (TcpClient tcp = new TcpClient())
            {
                tcp.ReceiveTimeout = 15000;
                tcp.SendTimeout = 15000;
                tcp.Connect(host, 465);

                using (SslStream ssl = new SslStream(tcp.GetStream(), false, ValidateStrictServerCertificate))
                {
                    SslProtocols tlsProtos = SslProtocols.Tls12;
                    try { tlsProtos |= (SslProtocols)12288; } catch { } // TLS 1.3 when OS Schannel supports it
                    ssl.AuthenticateAsClient(host, null, tlsProtos, true);

                    using (StreamReader sr = new StreamReader(ssl, Encoding.ASCII, false, 1024, true))
                    using (StreamWriter sw = new StreamWriter(ssl, new UTF8Encoding(false), 1024, true) { AutoFlush = true, NewLine = "\r\n" })
                    {
                        ExpectSmtpCode(sr, "220");
                        sw.WriteLine("EHLO winsecurepc.local");
                        ReadMultiLineSmtp(sr, "250");

                        string authPlain = Convert.ToBase64String(Encoding.UTF8.GetBytes("\0" + sender + "\0" + appToken));
                        sw.WriteLine("AUTH PLAIN " + authPlain);
                        ExpectSmtpCode(sr, "235");

                        sw.WriteLine("MAIL FROM:<" + sender + ">");
                        ExpectSmtpCode(sr, "250");
                        for (int i = 0; i < recipients.Count; i++)
                        {
                            sw.WriteLine("RCPT TO:<" + recipients[i] + ">");
                            ExpectSmtpCode(sr, "250");
                        }
                        sw.WriteLine("DATA");
                        ExpectSmtpCode(sr, "354");

                        sw.WriteLine("From: \"WinSecurePC Defense\" <" + sender + ">");
                        sw.WriteLine("To: " + string.Join(", ", recipients));
                        sw.WriteLine("Subject: " + subject.Replace("\r", "").Replace("\n", " "));
                        sw.WriteLine("Date: " + DateTime.UtcNow.ToString("R", CultureInfo.InvariantCulture));
                        sw.WriteLine("MIME-Version: 1.0");
                        sw.WriteLine("Content-Type: text/plain; charset=utf-8");
                        sw.WriteLine();

                        string[] lines = (body ?? "").Replace("\r\n", "\n").Split('\n');
                        for (int i = 0; i < lines.Length; i++)
                        {
                            string ln = lines[i];
                            if (ln.StartsWith(".", StringComparison.Ordinal)) ln = "." + ln;
                            sw.WriteLine(ln);
                        }
                        sw.WriteLine(".");
                        ExpectSmtpCode(sr, "250");
                        sw.WriteLine("QUIT");
                    }
                }
            }
            detail = string.Format(CultureInfo.InvariantCulture, "Sent via Implicit TLS ({0}:465) to {1} recipient(s).", host, recipients.Count);
            return true;
        }

        private static bool ValidateStrictServerCertificate(object sender, X509Certificate cert, X509Chain chain, SslPolicyErrors errors)
        {
            return errors == SslPolicyErrors.None;
        }

        private static void ExpectSmtpCode(StreamReader sr, string prefix)
        {
            ReadMultiLineSmtp(sr, prefix);
        }

        private static void ReadMultiLineSmtp(StreamReader sr, string expectedPrefix)
        {
            string line;
            while ((line = sr.ReadLine()) != null)
            {
                if (!line.StartsWith(expectedPrefix, StringComparison.Ordinal))
                {
                    throw new InvalidOperationException("SMTP response rejected: " + line);
                }
                if (line.Length < 4 || line[3] != '-') return;
            }
            throw new EndOfStreamException("Unexpected EOF from TLS SMTP server.");
        }

        private bool SendPhoneAlertsInternal(
            CommsAndAlertsConfig cfg,
            string telToken,
            string gmailToken,
            string smsText,
            string spokenVoice,
            bool forceIfModeDisabledOnManualTest,
            out string detail)
        {
            string mode = cfg.PhoneAlertMode;
            if (forceIfModeDisabledOnManualTest && string.Equals(mode, "Disabled", StringComparison.OrdinalIgnoreCase))
            {
                mode = "SmsOnly";
            }

            bool doSms = string.Equals(mode, "SmsOnly", StringComparison.OrdinalIgnoreCase) ||
                         string.Equals(mode, "SmsAndVoiceCall", StringComparison.OrdinalIgnoreCase);
            bool doVoice = string.Equals(mode, "VoiceCallOnly", StringComparison.OrdinalIgnoreCase) ||
                           string.Equals(mode, "SmsAndVoiceCall", StringComparison.OrdinalIgnoreCase);

            bool isEmailRelay = string.Equals(cfg.TelephonyProvider, "EmailToSmsRelay", StringComparison.OrdinalIgnoreCase);
            List<string> targets = cfg.ParsePresetPhoneTargets(isEmailRelay);
            if (targets.Count == 0)
            {
                detail = "Preset Call / SMS recipient list is empty.";
                return false;
            }

            if (isEmailRelay)
            {
                CommsAndAlertsConfig relayCfg = cfg.ToSafeClientCopy();
                relayCfg.GmailRecipientAddresses = string.Join(", ", targets.ToArray());
                return SendEncryptedGmailInternal(relayCfg, gmailToken, "WinSecurePC Alert", smsText, out detail);
            }

            int smsOk = 0;
            int callOk = 0;
            string lastErr = "";

            for (int i = 0; i < targets.Count; i++)
            {
                string toNum = targets[i];
                if (doSms)
                {
                    string d;
                    bool ok = _testOverride != null
                        ? _testOverride.SendSms(cfg.TelephonyProvider, cfg.TelephonyAccountId, cfg.OutboundFromOrGoogleVoiceCallerId, toNum, smsText, out d)
                        : SendOfficialHttpsSms(cfg.TelephonyProvider, cfg.TelephonyAccountId, telToken, cfg.OutboundFromOrGoogleVoiceCallerId, toNum, smsText, out d);
                    if (ok) smsOk++;
                    else lastErr = d;
                }
                if (doVoice)
                {
                    string d;
                    bool ok = _testOverride != null
                        ? _testOverride.PlaceAutomatedVoiceCall(cfg.TelephonyProvider, cfg.TelephonyAccountId, cfg.OutboundFromOrGoogleVoiceCallerId, toNum, spokenVoice, out d)
                        : PlaceOfficialHttpsVoiceCall(cfg.TelephonyProvider, cfg.TelephonyAccountId, telToken, cfg.OutboundFromOrGoogleVoiceCallerId, toNum, spokenVoice, out d);
                    if (ok) callOk++;
                    else lastErr = d;
                }
            }

            bool overall = (smsOk + callOk) > 0;
            detail = overall
                ? string.Format(CultureInfo.InvariantCulture, "{0} TLS delivered ({1} SMS, {2} automated voice call(s) across {3} preset number(s)).",
                    cfg.TelephonyProvider, smsOk, callOk, targets.Count)
                : ("Telephony delivery failed: " + lastErr);
            if (!overall && _logStore != null) _logStore.AppendAppLog("ERROR", "PhoneAlert", detail);
            return overall;
        }

        private static bool SendOfficialHttpsSms(
            string provider,
            string accountId,
            string authToken,
            string fromNum,
            string toNum,
            string text,
            out string detail)
        {
            if (string.IsNullOrEmpty(authToken) || string.IsNullOrEmpty(fromNum))
            {
                detail = "Telephony Auth Token or From Number is not configured.";
                return false;
            }

            try
            {
                if (string.Equals(provider, "Telnyx", StringComparison.OrdinalIgnoreCase))
                {
                    JavaScriptSerializer ser = new JavaScriptSerializer();
                    string json = ser.Serialize(new Dictionary<string, object>
                    {
                        { "from", fromNum },
                        { "to", toNum },
                        { "text", text }
                    });
                    return PostPinnedHttps("https://api.telnyx.com/v2/messages", "api.telnyx.com", "Bearer " + authToken, "application/json", json, out detail);
                }

                // Default: Twilio Programmable SMS (HTTPS :443 Basic Auth)
                if (string.IsNullOrEmpty(accountId) || !IsSafeAlphanumericToken(accountId))
                {
                    detail = "Valid Twilio Account SID is required.";
                    return false;
                }
                string url = "https://api.twilio.com/2010-04-01/Accounts/" + Uri.EscapeDataString(accountId) + "/Messages.json";
                string basic = "Basic " + Convert.ToBase64String(Encoding.ASCII.GetBytes(accountId + ":" + authToken));
                string form = "From=" + Uri.EscapeDataString(fromNum) +
                              "&To=" + Uri.EscapeDataString(toNum) +
                              "&Body=" + Uri.EscapeDataString(text ?? "");
                return PostPinnedHttps(url, "api.twilio.com", basic, "application/x-www-form-urlencoded", form, out detail);
            }
            catch (Exception ex)
            {
                detail = ex.Message;
                return false;
            }
        }

        private static bool PlaceOfficialHttpsVoiceCall(
            string provider,
            string accountId,
            string authToken,
            string callerIdOrFromNum,
            string toNum,
            string spokenMessage,
            out string detail)
        {
            if (string.IsNullOrEmpty(authToken) || string.IsNullOrEmpty(callerIdOrFromNum))
            {
                detail = "Telephony Auth Token or Verified Caller ID / From Number is not configured.";
                return false;
            }

            string xmlSafeSpeech = EscapeXml(spokenMessage ?? "WinSecure P C emergency security alert.");
            string twiml = "<Response><Pause length=\"1\"/><Say voice=\"alice\">" + xmlSafeSpeech + " Repeating alert. " + xmlSafeSpeech + "</Say></Response>";

            try
            {
                if (string.Equals(provider, "Telnyx", StringComparison.OrdinalIgnoreCase))
                {
                    if (string.IsNullOrEmpty(accountId) || !IsSafeAlphanumericToken(accountId))
                    {
                        detail = "Telnyx TeXML Application ID is required in Account / App ID.";
                        return false;
                    }
                    string txUrl = "https://api.telnyx.com/v2/texml/calls/" + Uri.EscapeDataString(accountId);
                    JavaScriptSerializer ser = new JavaScriptSerializer();
                    string payload = ser.Serialize(new Dictionary<string, object>
                    {
                        { "From", callerIdOrFromNum },
                        { "To", toNum },
                        { "Twiml", twiml }
                    });
                    return PostPinnedHttps(txUrl, "api.telnyx.com", "Bearer " + authToken, "application/json", payload, out detail);
                }

                // Default: Twilio Programmable Voice Call (supports Verified Google Voice number as Outbound Caller ID!)
                if (string.IsNullOrEmpty(accountId) || !IsSafeAlphanumericToken(accountId))
                {
                    detail = "Valid Twilio Account SID is required.";
                    return false;
                }
                string url = "https://api.twilio.com/2010-04-01/Accounts/" + Uri.EscapeDataString(accountId) + "/Calls.json";
                string basic = "Basic " + Convert.ToBase64String(Encoding.ASCII.GetBytes(accountId + ":" + authToken));
                string form = "From=" + Uri.EscapeDataString(callerIdOrFromNum) +
                              "&To=" + Uri.EscapeDataString(toNum) +
                              "&Twiml=" + Uri.EscapeDataString(twiml);
                return PostPinnedHttps(url, "api.twilio.com", basic, "application/x-www-form-urlencoded", form, out detail);
            }
            catch (Exception ex)
            {
                detail = ex.Message;
                return false;
            }
        }

        private static bool PostPinnedHttps(
            string url,
            string expectedHost,
            string authHeader,
            string contentType,
            string body,
            out string detail)
        {
            Uri uri;
            if (!Uri.TryCreate(url, UriKind.Absolute, out uri) ||
                !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) ||
                uri.Port != 443 ||
                !string.Equals(uri.Host, expectedHost, StringComparison.OrdinalIgnoreCase))
            {
                detail = "Pinned HTTPS host check rejected endpoint.";
                return false;
            }

            HttpWebRequest req = (HttpWebRequest)WebRequest.Create(uri);
            req.Method = "POST";
            req.AllowAutoRedirect = false;
            req.Timeout = 15000;
            req.ReadWriteTimeout = 15000;
            req.ContentType = contentType;
            req.Headers["Authorization"] = authHeader;
            req.UserAgent = "WinSecurePC/" + AppConstants.Version;

            byte[] bytes = Encoding.UTF8.GetBytes(body ?? "");
            req.ContentLength = bytes.Length;
            using (Stream rs = req.GetRequestStream())
            {
                rs.Write(bytes, 0, bytes.Length);
            }

            try
            {
                using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                {
                    int code = (int)resp.StatusCode;
                    detail = "HTTP " + code.ToString(CultureInfo.InvariantCulture);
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
                        detail = "HTTP " + ((int)errResp.StatusCode).ToString(CultureInfo.InvariantCulture);
                        return false;
                    }
                }
                detail = wex.Message;
                return false;
            }
        }

        private static bool IsSafeAlphanumericToken(string s)
        {
            if (string.IsNullOrEmpty(s) || s.Length > 96) return false;
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                if (!char.IsLetterOrDigit(c) && c != '-' && c != '_') return false;
            }
            return true;
        }

        private static string EscapeXml(string s)
        {
            if (string.IsNullOrEmpty(s)) return "";
            return s.Replace("&", "&amp;")
                    .Replace("<", "&lt;")
                    .Replace(">", "&gt;")
                    .Replace("\"", "&quot;")
                    .Replace("'", "&apos;");
        }
    }
}
