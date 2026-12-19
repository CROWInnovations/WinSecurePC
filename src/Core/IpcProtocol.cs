using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;

namespace WinSecurePC.Core
{
    public sealed class IpcRequest
    {
        public string Command { get; set; }
        public string Key { get; set; }
        public string Value { get; set; }
        public string Extra { get; set; }
        public string StartIso { get; set; }
        public string EndIso { get; set; }
        public string ServiceFilter { get; set; }
        public string DstFilter { get; set; }
        public string DomainFilter { get; set; }
        public string DirFilter { get; set; }
        public bool BoolFlag { get; set; }
        public int Minutes { get; set; }

        public string AdminUser { get; set; }
        public string AdminDomain { get; set; }
        public string AdminPassword { get; set; }
        public string AdminTicket { get; set; }
        public uint CredUiPackage { get; set; }
        public string CredUiBufferBase64 { get; set; }
        public string AccountSessionToken { get; set; }
        public string TargetSubscriptionId { get; set; }

        public IpcRequest Clone()
        {
            return new IpcRequest
            {
                Command = Command,
                Key = Key,
                Value = Value,
                Extra = Extra,
                StartIso = StartIso,
                EndIso = EndIso,
                ServiceFilter = ServiceFilter,
                DstFilter = DstFilter,
                DomainFilter = DomainFilter,
                DirFilter = DirFilter,
                BoolFlag = BoolFlag,
                Minutes = Minutes,
                AdminUser = AdminUser,
                AdminDomain = AdminDomain,
                AdminPassword = AdminPassword,
                AdminTicket = AdminTicket,
                CredUiPackage = CredUiPackage,
                CredUiBufferBase64 = CredUiBufferBase64,
                AccountSessionToken = AccountSessionToken,
                TargetSubscriptionId = TargetSubscriptionId
            };
        }
    }

    public sealed class IpcResponse
    {
        public bool Ok { get; set; }
        public bool AuthRequired { get; set; }
        public bool NeedsElevation { get; set; }
        public string AdminTicket { get; set; }
        public string Message { get; set; }
        public string ExtraMeta { get; set; }
        public TelemetrySnapshot Snapshot { get; set; }
        public TlsCertInspectionReport CertReport { get; set; }
        public ProcessForensicReport ForensicReport { get; set; }
        public AccessTopologyReport AccessReport { get; set; }
        public SoftwareLogsOverviewReport SoftwareLogsReport { get; set; }
        public ForensicTransferQueryReport ForensicTransferReport { get; set; }
        public ForensicHeatmapReport ForensicHeatmapReport { get; set; }
        public LlmOverviewReport LlmReport { get; set; }
        public BinaryTrustVerdict BinaryTrustReport { get; set; }
        public CommsAndAlertsStatusSummary CommsStatus { get; set; }
        public GgufReconScanReport GgufScanReport { get; set; }
        public ForensicGeneratedReportBundle GeneratedReport { get; set; }
        public WarmachineBannerTelemetrySnapshot BannerTelemetry { get; set; }
        public ThreatVaultOverviewReport ThreatVaultReport { get; set; }
        public LicenseStatusSnapshotDto LicenseStatus { get; set; }
        public ActiveAccountContextDto ActiveAccountContext { get; set; }
        public SubscriptionAdminOverviewDto SubscriptionAdminOverview { get; set; }
        public FirstLoginMfaEnrollmentChallengeDto FirstLoginMfaChallenge { get; set; }
        public SecondStepMfaChallengeDto SecondStepMfaChallenge { get; set; }
        public List<ConnectionRecord> SearchResults { get; set; }
    }

    /// <summary>
    /// Local-only Named Pipe IPC server (explicitly denies remote network SMB pipe access
    /// and enforces Administrator credential verification on all policy/log mutations).
    /// </summary>
    public sealed class LocalIpcServer : IDisposable
    {
        private readonly ConnectionTrackerEngine _engine;
        private readonly string _pipeName;
        private readonly bool _requireAdminAuth;
        private volatile bool _running;
        private Thread _acceptThread;

        public LocalIpcServer(ConnectionTrackerEngine engine)
            : this(engine, AppConstants.PipeName, true)
        {
        }

        public LocalIpcServer(ConnectionTrackerEngine engine, string pipeName)
            : this(engine, pipeName, true)
        {
        }

        public LocalIpcServer(ConnectionTrackerEngine engine, string pipeName, bool requireAdminAuth)
        {
            _engine = engine;
            _pipeName = string.IsNullOrEmpty(pipeName) ? AppConstants.PipeName : pipeName;
            _requireAdminAuth = requireAdminAuth;
        }

        public void Start()
        {
            if (_running) return;
            _running = true;
            // Maintain 10 concurrent standing acceptors (within 16 bounded server instances)
            // so fast-lane operator clicks (Ignore / Allow / Block) connect in < 1 ms even
            // while background telemetry, banner, heatmap, and LLM overview reads are in flight.
            for (int i = 0; i < 10; i++)
            {
                Thread t = new Thread(AcceptLoop);
                t.IsBackground = true;
                t.Name = "WinSecurePC.LocalIpcServer." + i;
                t.Start();
                if (i == 0) _acceptThread = t;
            }
        }

        private static PipeSecurity BuildLocalOnlySecurity()
        {
            PipeSecurity ps = new PipeSecurity();
            SecurityIdentifier currentOwner = WindowsIdentity.GetCurrent().User;
            if (currentOwner != null)
            {
                ps.AddAccessRule(new PipeAccessRule(
                    currentOwner,
                    PipeAccessRights.FullControl,
                    AccessControlType.Allow));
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
                new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
                PipeAccessRights.ReadWrite,
                AccessControlType.Allow));
            ps.AddAccessRule(new PipeAccessRule(
                new SecurityIdentifier(WellKnownSidType.NetworkSid, null),
                PipeAccessRights.FullControl,
                AccessControlType.Deny));
            return ps;
        }

        private void AcceptLoop()
        {
            PipeSecurity security = BuildLocalOnlySecurity();
            while (_running)
            {
                NamedPipeServerStream pipe = null;
                try
                {
                    pipe = new NamedPipeServerStream(
                        _pipeName,
                        PipeDirection.InOut,
                        16,
                        PipeTransmissionMode.Byte,
                        PipeOptions.Asynchronous,
                        65536,
                        65536,
                        security);

                    IAsyncResult ar = pipe.BeginWaitForConnection(null, null);
                    while (_running && !ar.AsyncWaitHandle.WaitOne(400))
                    {
                    }
                    if (!_running)
                    {
                        pipe.Dispose();
                        break;
                    }
                    pipe.EndWaitForConnection(ar);

                    NamedPipeServerStream clientPipe = pipe;
                    pipe = null;
                    ThreadPool.QueueUserWorkItem(HandleClient, clientPipe);
                }
                catch
                {
                    if (pipe != null)
                    {
                        try { pipe.Dispose(); } catch { }
                    }
                    Thread.Sleep(250);
                }
            }
        }

        private void HandleClient(object state)
        {
            using (NamedPipeServerStream pipe = (NamedPipeServerStream)state)
            {
                try
                {
                    StreamWriter sw = new StreamWriter(pipe, new UTF8Encoding(false), 16384, true);
                    sw.AutoFlush = true;

                    bool exceededLimit;
                    string reqJson = InputSecurityGuard.ReadBoundedLineUtf8(pipe, InputSecurityGuard.MaxIpcRequestBytes, out exceededLimit);
                    if (exceededLimit)
                    {
                        JavaScriptSerializer errSer = new JavaScriptSerializer();
                        sw.WriteLine(errSer.Serialize(new IpcResponse
                        {
                            Ok = false,
                            Message = "IPC request rejected: frame exceeds 128 KiB security ceiling or contains illegal NUL bytes."
                        }));
                        return;
                    }
                    if (string.IsNullOrEmpty(reqJson)) return;

                    JavaScriptSerializer ser = new JavaScriptSerializer();
                    ser.MaxJsonLength = 8 * 1024 * 1024;
                    ser.RecursionLimit = 16;
                    IpcRequest req = ser.Deserialize<IpcRequest>(reqJson);

                    bool callerPipeIsElevatedAdmin = false;
                    string callerPipeWindowsSid = "";
                    string callerPipeWindowsName = "";
                    if (req != null && IsPipeIdentityCommand(req.Command, req.BoolFlag))
                    {
                        try
                        {
                            pipe.RunAsClient(delegate
                            {
                                using (WindowsIdentity clientId = WindowsIdentity.GetCurrent(true))
                                {
                                    if (clientId != null &&
                                        (clientId.ImpersonationLevel == TokenImpersonationLevel.Impersonation ||
                                         clientId.ImpersonationLevel == TokenImpersonationLevel.Delegation ||
                                         clientId.ImpersonationLevel == TokenImpersonationLevel.Identification))
                                    {
                                        if (clientId.User != null) callerPipeWindowsSid = clientId.User.Value ?? "";
                                        callerPipeWindowsName = clientId.Name ?? "";
                                        if (clientId.ImpersonationLevel == TokenImpersonationLevel.Impersonation ||
                                            clientId.ImpersonationLevel == TokenImpersonationLevel.Delegation)
                                        {
                                            WindowsPrincipal clientPrincipal = new WindowsPrincipal(clientId);
                                            callerPipeIsElevatedAdmin = clientPrincipal.IsInRole(WindowsBuiltInRole.Administrator);
                                        }
                                    }
                                }
                            });
                        }
                        catch
                        {
                            callerPipeIsElevatedAdmin = false;
                        }
                    }

                    IpcResponse resp = ExecuteCommand(_engine, req, _requireAdminAuth, callerPipeIsElevatedAdmin, callerPipeWindowsSid, callerPipeWindowsName);
                    string respJson;
                    try
                    {
                        respJson = ser.Serialize(resp);
                    }
                    catch (Exception serEx)
                    {
                        JavaScriptSerializer fbSer = new JavaScriptSerializer();
                        respJson = fbSer.Serialize(new IpcResponse
                        {
                            Ok = false,
                            Message = "IPC response exceeded frame ceiling: " + (serEx.Message ?? "serialization limit")
                        });
                    }
                    sw.WriteLine(respJson);
                }
                catch
                {
                }
            }
        }

        public static bool IsReadOnlyCommand(string cmd)
        {
            if (string.IsNullOrEmpty(cmd)) return false;
            switch (cmd)
            {
                case "GET_SNAPSHOT":
                case "GET_LICENSE_STATUS":
                case "SEARCH_HISTORY":
                case "VERIFY_CERT":
                case "INVESTIGATE_PROCESS":
                case "GET_ACCESS_TOPOLOGY":
                case "GET_SOFTWARE_LOGS":
                case "QUERY_FORENSIC_TRANSFERS":
                case "QUERY_FORENSIC_HEATMAPS":
                case "VERIFY_PQC_VAULT":
                case "GET_LLM_OVERVIEW":
                case "TEST_LLM_CONNECTION":
                case "LLM_ANALYZE_TARGET":
                case "VERIFY_BINARY_TRUST":
                case "GET_COMMS_AND_ALERTS_STATUS":
                case "EVALUATE_LOGIC_GATES":
                case "GET_LLM_BANNER_TELEMETRY":
                case "RESET_LLM_CONTEXT_COUNTER":
                case "GET_THREAT_VAULT_OVERVIEW":
                case "EXPORT_WHITEPAPER_REPORT":
                case "SCAN_GGUF_MODEL":
                case "GENERATE_FORENSIC_REPORT":
                case "LOG_CLIENT_DIAGNOSTIC":
                case "EXPORT_CSV":
                case "ACK_ALERTS":
                case "AUTH_ADMIN":
                case "ACCOUNT_SIGN_IN":
                case "ACCOUNT_SIGN_IN_WINDOWS_SSO":
                case "ACCOUNT_STAGE_INITIAL_SETUP":
                case "ACCOUNT_COMPLETE_INITIAL_SETUP":
                case "ACCOUNT_LINK_WINDOWS_SSO":
                case "ACCOUNT_SET_OR_RESET_PASSWORD":
                case "ACCOUNT_CONFIGURE_RECOVERY_CHANNELS":
                case "ACCOUNT_REQUEST_RECOVERY_TOKEN":
                case "ACCOUNT_REDEEM_RECOVERY_TOKEN":
                case "ACCOUNT_EMERGENCY_LICENSE_RECOVERY":
                case "ACCOUNT_GET_CONTEXT":
                case "ACCOUNT_ACCEPT_INVITE":
                case "ACCOUNT_SET_OWN_CREDENTIALS":
                case "ACCOUNT_BEGIN_MFA_ENROLLMENT":
                case "ACCOUNT_CONFIRM_OR_DISABLE_MFA":
                case "ACCOUNT_LOCK_SESSION":
                case "ACCOUNT_SEND_MFA_CHANNEL_CODE":
                case "ACCOUNT_COMPLETE_FIRST_LOGIN_MFA":
                case "ACCOUNT_VERIFY_SECOND_STEP_MFA":
                case "ACCOUNT_REVOKE_SESSION":
                case "ADMIN_GET_OVERVIEW":
                case "ADMIN_CREATE_ACCOUNT":
                case "ADMIN_CONFIGURE_ACCOUNT_MFA_CHANNELS":
                case "ADMIN_CREATE_INVITE":
                case "ADMIN_CANCEL_INVITE":
                case "ADMIN_MODIFY_ACCOUNT":
                case "ADMIN_REENABLE_LOCKED_ACCOUNT":
                case "ADMIN_TRANSFER_OWNERSHIP":
                case "ADMIN_SET_PERMISSION":
                case "ADMIN_SAVE_GROUP":
                case "ADMIN_ASSIGN_GROUP":
                case "ADMIN_CONFIGURE_SECURITY":
                case "ADMIN_EXECUTE_DOWNGRADE":
                case "ADMIN_GET_LOGGING_GOVERNANCE":
                case "ADMIN_SAVE_LOGGING_GOVERNANCE":
                case "ADMIN_ROTATE_LOGS_NOW":
                case "ADMIN_GENERATE_REMOTE_LOG_PQC_KEYS":
                case "ADMIN_TEST_REMOTE_LOG_PQC_PFS":
                case "BILLING_PROCESS_EVENT":
                case "PLATFORM_OWNER_AUTH":
                case "PLATFORM_RESTRICT_MODULE":
                    return true;
                default:
                    return false;
            }
        }

        public static bool IsSubscriptionSelfManagedCommand(string cmd)
        {
            if (string.IsNullOrEmpty(cmd)) return false;
            return cmd.StartsWith("ACCOUNT_", StringComparison.Ordinal) ||
                   cmd.StartsWith("ADMIN_", StringComparison.Ordinal) ||
                   cmd.StartsWith("BILLING_", StringComparison.Ordinal) ||
                   cmd.StartsWith("PLATFORM_", StringComparison.Ordinal);
        }

        public static bool TryGetRequiredPermissionForIpcCommand(IpcRequest req, out string permissionId, out string verb)
        {
            permissionId = null;
            verb = PermissionVerbs.View;
            if (req == null || string.IsNullOrEmpty(req.Command)) return false;

            switch (req.Command)
            {
                case "GET_SNAPSHOT":
                case "GET_LICENSE_STATUS":
                case "ACTIVATE_LICENSE":
                case "AUTH_ADMIN":
                case "LOG_CLIENT_DIAGNOSTIC":
                case "SET_TRAY_WATCHDOG_PAUSE":
                    return false;

                case "SET_REGION":
                    permissionId = string.Equals(req.Key, "ADS", StringComparison.OrdinalIgnoreCase)
                        ? PermissionCatalog.FirewallAdPolicyToggle
                        : PermissionCatalog.FirewallRegionPolicyEdit;
                    verb = PermissionVerbs.Configure;
                    return true;
                case "SET_COUNTRY":
                case "ADD_CUSTOM_REGION":
                case "TOGGLE_CUSTOM_REGION":
                case "REMOVE_CUSTOM_REGION":
                case "RESET_OVERRIDES":
                case "SET_MONITOR":
                    permissionId = PermissionCatalog.FirewallRegionPolicyEdit;
                    verb = PermissionVerbs.Configure;
                    return true;
                case "QUICK_BLOCK":
                case "ADD_QUICK_BLOCK":
                case "PAUSE_BLOCKED_15M":
                case "PAUSE_BLOCK_15M":
                case "SET_CONNECTION_FIREWALL":
                    permissionId = PermissionCatalog.FirewallQuickBlock;
                    verb = PermissionVerbs.Configure;
                    return true;
                case "ADD_ALLOW":
                case "REMOVE_ALLOW":
                    permissionId = PermissionCatalog.FirewallAllowlistEdit;
                    verb = PermissionVerbs.Configure;
                    return true;
                case "ADD_IGNORE_RULE":
                case "REMOVE_IGNORE_RULE":
                    permissionId = PermissionCatalog.FirewallIgnoreRulesEdit;
                    verb = PermissionVerbs.Edit;
                    return true;
                case "EMERGENCY_STOP_TRAFFIC":
                case "RESUME_TRAFFIC":
                case "SET_EMERGENCY_LOCKDOWN":
                    permissionId = PermissionCatalog.FirewallEmergencyLockdown;
                    verb = PermissionVerbs.Execute;
                    return true;
                case "ACK_ALERTS":
                    permissionId = PermissionCatalog.AlertsAcknowledge;
                    verb = PermissionVerbs.Execute;
                    return true;
                case "EXPORT_CSV":
                    permissionId = PermissionCatalog.LogsExportCsv;
                    verb = PermissionVerbs.Export;
                    return true;
                case "SEARCH_HISTORY":
                    permissionId = PermissionCatalog.PageLogging;
                    verb = PermissionVerbs.View;
                    return true;
                case "CLEAR_LOGS":
                    permissionId = PermissionCatalog.PageLogging;
                    verb = PermissionVerbs.Delete;
                    return true;
                case "VERIFY_CERT":
                    permissionId = PermissionCatalog.CertVerifyOpenSsl;
                    verb = PermissionVerbs.Execute;
                    return true;
                case "GET_SOFTWARE_LOGS":
                case "SAVE_SOFTWARE_LOG_POLICY":
                case "SAVE_LOG_POLICY":
                case "ROTATE_LOGS_NOW":
                case "VERIFY_PQC_VAULT":
                    permissionId = PermissionCatalog.PageSettingsDisplay;
                    verb = (req.Command == "SAVE_SOFTWARE_LOG_POLICY" || req.Command == "SAVE_LOG_POLICY" || req.Command == "ROTATE_LOGS_NOW")
                        ? PermissionVerbs.Configure
                        : PermissionVerbs.View;
                    return true;

                // Tier 2 — PRO Forensics
                case "INVESTIGATE_PROCESS":
                    permissionId = PermissionCatalog.ForensicsInvestigateProcess;
                    verb = PermissionVerbs.Execute;
                    return true;
                case "GET_ACCESS_TOPOLOGY":
                    permissionId = PermissionCatalog.PageForensicsLocal;
                    verb = PermissionVerbs.View;
                    return true;
                case "QUERY_FORENSIC_TRANSFERS":
                    permissionId = PermissionCatalog.PageForensicsTracker;
                    verb = PermissionVerbs.View;
                    return true;
                case "QUERY_FORENSIC_HEATMAPS":
                    permissionId = PermissionCatalog.PageForensicsHeatmaps;
                    verb = PermissionVerbs.View;
                    return true;
                case "GENERATE_FORENSIC_REPORT":
                    permissionId = PermissionCatalog.ForensicsExportReports;
                    verb = PermissionVerbs.Export;
                    return true;
                case "ENABLE_EVENT_4688_AUDIT":
                    permissionId = PermissionCatalog.ForensicsEnableEvent4688;
                    verb = PermissionVerbs.Configure;
                    return true;
                case "VERIFY_BINARY_TRUST":
                    permissionId = PermissionCatalog.ForensicsVerifyBinaryTrust;
                    verb = PermissionVerbs.Execute;
                    return true;

                // Tier 3 — ENTERPRISE LLM
                case "GET_LLM_OVERVIEW":
                case "LLM_ANALYZE_TARGET":
                case "EVALUATE_LOGIC_GATES":
                case "GET_LLM_BANNER_TELEMETRY":
                case "RESET_LLM_CONTEXT_COUNTER":
                    permissionId = PermissionCatalog.LlmViewAndUse;
                    verb = PermissionVerbs.View;
                    return true;
                case "LLM_SET_MODE":
                    permissionId = PermissionCatalog.LlmActivateDeactivate;
                    verb = PermissionVerbs.Execute;
                    return true;
                case "TEST_LLM_CONNECTION":
                    permissionId = PermissionCatalog.LlmChangeProviderEndpoint;
                    verb = PermissionVerbs.Configure;
                    return true;
                case "LLM_OVERRIDE_DECISION":
                    permissionId = PermissionCatalog.LlmOverrideDecisions;
                    verb = PermissionVerbs.Edit;
                    return true;
                case "SCAN_GGUF_MODEL":
                case "INSTALL_EMBEDDED_LLAMA_RUNTIME":
                case "PROVISION_OFFICIAL_GGUF_MODELS":
                case "CDR_DISARM_GGUF_MODEL":
                    permissionId = PermissionCatalog.LlmEditConfigPromptsLimits;
                    verb = PermissionVerbs.Configure;
                    return true;
                case "SAVE_LLM_SETTINGS":
                    // Handled via fine-grained AuthorizeGranularLlmSettingsUpdate field-by-field diff!
                    permissionId = PermissionCatalog.LlmViewAndUse;
                    verb = PermissionVerbs.View;
                    return false;

                // Tier 3 — ENTERPRISE Comms / Discord / Threat Vault
                case "GET_COMMS_AND_ALERTS_STATUS":
                    permissionId = PermissionCatalog.CommsAlertsView;
                    verb = PermissionVerbs.View;
                    return true;
                case "SAVE_COMMS_AND_ALERTS_CONFIG":
                case "TEST_EMERGENCY_ALERT":
                case "TEST_DISCORD_BOT":
                    permissionId = PermissionCatalog.CommsAlertsConfigure;
                    verb = PermissionVerbs.Manage;
                    return true;
                case "CONTROL_WEBCAM_WATCH":
                    permissionId = PermissionCatalog.CommsWebcamWatchControl;
                    verb = PermissionVerbs.Execute;
                    return true;
                case "GET_THREAT_VAULT_OVERVIEW":
                    permissionId = PermissionCatalog.PageThreatVaultBaseline;
                    verb = PermissionVerbs.View;
                    return true;
                case "SAVE_THREAT_VAULT_CONFIG":
                case "ENABLE_EVENT_4663_AUDIT":
                    permissionId = PermissionCatalog.VaultSettingsConfigure;
                    verb = PermissionVerbs.Configure;
                    return true;
                case "REBUILD_SYSTEM_BASELINE":
                    permissionId = PermissionCatalog.VaultRebuildBaseline;
                    verb = PermissionVerbs.Execute;
                    return true;
                case "REGENERATE_TRIPWIRE_FILE":
                    permissionId = PermissionCatalog.VaultRegenerateTripwires;
                    verb = PermissionVerbs.Execute;
                    return true;
                case "RESUME_FROZEN_PROCESS":
                case "TERMINATE_FROZEN_PROCESS":
                    permissionId = PermissionCatalog.VaultManageFrozenProcesses;
                    verb = PermissionVerbs.Execute;
                    return true;
                case "QUARANTINE_FILE_TO_VAULT":
                case "EXPORT_VAULT_SPECIMEN":
                case "DELETE_VAULT_SPECIMEN":
                    permissionId = PermissionCatalog.VaultQuarantineAndDelete;
                    verb = PermissionVerbs.Delete;
                    return true;
                case "REVEAL_VAULT_SPECIMEN_PASSWORD":
                    permissionId = PermissionCatalog.VaultRevealSpecimenPassword;
                    verb = PermissionVerbs.Manage;
                    return true;
                case "ARCHIVE_VAULT_PQC_BUNDLE":
                case "RESTORE_VAULT_PQC_BUNDLE":
                    permissionId = PermissionCatalog.VaultArchiveAndRestore;
                    verb = PermissionVerbs.Import;
                    return true;
                case "EXPORT_WHITEPAPER_REPORT":
                    permissionId = PermissionCatalog.PageThreatVaultWhitepapers;
                    verb = PermissionVerbs.Export;
                    return true;
                default:
                    // Fail-closed: any unknown or unmapped command is routed through Step 2 Unregistered Permission rejection
                    permissionId = "unmapped." + req.Command;
                    verb = PermissionVerbs.Execute;
                    return true;
            }
        }

        internal static bool IsPipeIdentityCommand(string cmd, bool boolFlag)
        {
            if (string.IsNullOrEmpty(cmd)) return false;
            if (string.Equals(cmd, "AUTH_ADMIN", StringComparison.Ordinal) && boolFlag) return true;
            return string.Equals(cmd, "ACCOUNT_SIGN_IN_WINDOWS_SSO", StringComparison.Ordinal) ||
                   string.Equals(cmd, "ACCOUNT_COMPLETE_INITIAL_SETUP", StringComparison.Ordinal) ||
                   string.Equals(cmd, "ACCOUNT_LINK_WINDOWS_SSO", StringComparison.Ordinal) ||
                   string.Equals(cmd, "ACCOUNT_SET_OR_RESET_PASSWORD", StringComparison.Ordinal) ||
                   string.Equals(cmd, "ADMIN_REENABLE_LOCKED_ACCOUNT", StringComparison.Ordinal) ||
                   string.Equals(cmd, "ACCOUNT_CONFIGURE_RECOVERY_CHANNELS", StringComparison.Ordinal) ||
                   string.Equals(cmd, "ACCOUNT_CONFIRM_OR_DISABLE_MFA", StringComparison.Ordinal);
        }

        public static IpcResponse ExecuteCommand(ConnectionTrackerEngine engine, IpcRequest req)
        {
            return ExecuteCommand(engine, req, true, false, "", "");
        }

        public static IpcResponse ExecuteCommand(ConnectionTrackerEngine engine, IpcRequest req, bool requireAdminAuth, bool callerPipeIsElevatedAdmin)
        {
            return ExecuteCommand(engine, req, requireAdminAuth, callerPipeIsElevatedAdmin, "", "");
        }

        public static int GetRequiredTierForIpcCommand(string cmd)
        {
            if (string.IsNullOrEmpty(cmd)) return 1;
            switch (cmd)
            {
                // PRO Tier (Level 2): Forensics, Access Topology, Transfer Tracker, Heatmaps & .docx/.html Reports
                case "INVESTIGATE_PROCESS":
                case "GET_ACCESS_TOPOLOGY":
                case "QUERY_FORENSIC_TRANSFERS":
                case "QUERY_FORENSIC_HEATMAPS":
                case "GENERATE_FORENSIC_REPORT":
                case "ENABLE_EVENT_4688_AUDIT":
                case "VERIFY_BINARY_TRUST":
                    return 2;

                // ENTERPRISE Tier (Level 3): AI/LLM Analysis Deck & GGUF, Threat Vault/Tripwires/Port Traps & Discord/Alerts
                case "GET_LLM_OVERVIEW":
                case "SAVE_LLM_SETTINGS":
                case "TEST_LLM_CONNECTION":
                case "LLM_SET_MODE":
                case "LLM_ANALYZE_TARGET":
                case "LLM_OVERRIDE_DECISION":
                case "SCAN_GGUF_MODEL":
                case "INSTALL_EMBEDDED_LLAMA_RUNTIME":
                case "EVALUATE_LOGIC_GATES":
                case "GET_LLM_BANNER_TELEMETRY":
                case "RESET_LLM_CONTEXT_COUNTER":
                case "PROVISION_OFFICIAL_GGUF_MODELS":
                case "CDR_DISARM_GGUF_MODEL":
                case "GET_COMMS_AND_ALERTS_STATUS":
                case "SAVE_COMMS_AND_ALERTS_CONFIG":
                case "TEST_EMERGENCY_ALERT":
                case "TEST_DISCORD_BOT":
                case "CONTROL_WEBCAM_WATCH":
                case "GET_THREAT_VAULT_OVERVIEW":
                case "SAVE_THREAT_VAULT_CONFIG":
                case "REBUILD_SYSTEM_BASELINE":
                case "REGENERATE_TRIPWIRE_FILE":
                case "RESUME_FROZEN_PROCESS":
                case "TERMINATE_FROZEN_PROCESS":
                case "QUARANTINE_FILE_TO_VAULT":
                case "REVEAL_VAULT_SPECIMEN_PASSWORD":
                case "EXPORT_VAULT_SPECIMEN":
                case "DELETE_VAULT_SPECIMEN":
                case "ARCHIVE_VAULT_PQC_BUNDLE":
                case "RESTORE_VAULT_PQC_BUNDLE":
                case "ENABLE_EVENT_4663_AUDIT":
                case "EXPORT_WHITEPAPER_REPORT":
                    return 3;

                default:
                    return 1;
            }
        }

        private static bool TryValidateAndClampIpcRequest(IpcRequest req, out string rejectReason)
        {
            rejectReason = null;
            if (req == null || string.IsNullOrWhiteSpace(req.Command))
            {
                rejectReason = "Empty IPC command";
                return false;
            }
            if (req.Command.Length > 64)
            {
                rejectReason = "IPC command name exceeds maximum length.";
                return false;
            }

            string ctrlErr;
            bool allowValueMultiline = string.Equals(req.Command, "ACTIVATE_LICENSE", StringComparison.Ordinal) ||
                                       string.Equals(req.Command, "ACCOUNT_EMERGENCY_LICENSE_RECOVERY", StringComparison.Ordinal);
            bool allowExtraMultiline = string.Equals(req.Command, "ACCOUNT_EMERGENCY_LICENSE_RECOVERY", StringComparison.Ordinal);
            if (InputSecurityGuard.ContainsDangerousControlOrBidi(req.Command, false, out ctrlErr) ||
                InputSecurityGuard.ContainsDangerousControlOrBidi(req.Key, false, out ctrlErr) ||
                InputSecurityGuard.ContainsDangerousControlOrBidi(req.Value, allowValueMultiline, out ctrlErr) ||
                InputSecurityGuard.ContainsDangerousControlOrBidi(req.Extra, allowExtraMultiline, out ctrlErr) ||
                InputSecurityGuard.ContainsDangerousControlOrBidi(req.StartIso, false, out ctrlErr) ||
                InputSecurityGuard.ContainsDangerousControlOrBidi(req.EndIso, false, out ctrlErr) ||
                InputSecurityGuard.ContainsDangerousControlOrBidi(req.ServiceFilter, false, out ctrlErr) ||
                InputSecurityGuard.ContainsDangerousControlOrBidi(req.DstFilter, false, out ctrlErr) ||
                InputSecurityGuard.ContainsDangerousControlOrBidi(req.DomainFilter, false, out ctrlErr) ||
                InputSecurityGuard.ContainsDangerousControlOrBidi(req.DirFilter, false, out ctrlErr) ||
                InputSecurityGuard.ContainsDangerousControlOrBidi(req.AdminUser, false, out ctrlErr) ||
                InputSecurityGuard.ContainsDangerousControlOrBidi(req.AdminDomain, false, out ctrlErr) ||
                InputSecurityGuard.ContainsDangerousControlOrBidi(req.AdminPassword, false, out ctrlErr) ||
                InputSecurityGuard.ContainsDangerousControlOrBidi(req.AdminTicket, false, out ctrlErr) ||
                InputSecurityGuard.ContainsDangerousControlOrBidi(req.CredUiBufferBase64, false, out ctrlErr) ||
                InputSecurityGuard.ContainsDangerousControlOrBidi(req.AccountSessionToken, false, out ctrlErr) ||
                InputSecurityGuard.ContainsDangerousControlOrBidi(req.TargetSubscriptionId, false, out ctrlErr))
            {
                rejectReason = "IPC input rejected: " + ctrlErr;
                return false;
            }

            // Allow up to 8192 chars on AdminUser/AdminPassword so serialized Windows Hello / Smartcard identities never trigger a false length rejection
            bool isOsCredCommand = string.Equals(req.Command, "AUTH_ADMIN", StringComparison.Ordinal) ||
                                   string.Equals(req.Command, "ACCOUNT_SIGN_IN_WINDOWS_SSO", StringComparison.Ordinal) ||
                                   string.Equals(req.Command, "ACCOUNT_LINK_WINDOWS_SSO", StringComparison.Ordinal);
            int maxAdminUserLen = isOsCredCommand ? 8192 : InputSecurityGuard.MaxCredentialFieldLength;
            int maxAdminPassLen = isOsCredCommand ? 4096 : InputSecurityGuard.MaxPasswordFieldLength;
            int maxValueLen = (string.Equals(req.Command, "SAVE_LLM_SETTINGS", StringComparison.Ordinal) ||
                               string.Equals(req.Command, "TEST_LLM_CONNECTION", StringComparison.Ordinal) ||
                               string.Equals(req.Command, "SAVE_COMMS_AND_ALERTS_CONFIG", StringComparison.Ordinal) ||
                               string.Equals(req.Command, "SAVE_THREAT_VAULT_CONFIG", StringComparison.Ordinal) ||
                               string.Equals(req.Command, "TEST_EMERGENCY_ALERT", StringComparison.Ordinal) ||
                               string.Equals(req.Command, "TEST_DISCORD_BOT", StringComparison.Ordinal) ||
                               string.Equals(req.Command, "ACTIVATE_LICENSE", StringComparison.Ordinal) ||
                               string.Equals(req.Command, "ACCOUNT_EMERGENCY_LICENSE_RECOVERY", StringComparison.Ordinal) ||
                               string.Equals(req.Command, "ADMIN_SAVE_GROUP", StringComparison.Ordinal) ||
                               string.Equals(req.Command, "ADMIN_EXECUTE_DOWNGRADE", StringComparison.Ordinal) ||
                               string.Equals(req.Command, "ADMIN_SAVE_LOGGING_GOVERNANCE", StringComparison.Ordinal) ||
                               string.Equals(req.Command, "ADMIN_TEST_REMOTE_LOG_PQC_PFS", StringComparison.Ordinal) ||
                               string.Equals(req.Command, "ADMIN_GENERATE_REMOTE_LOG_PQC_KEYS", StringComparison.Ordinal) ||
                               string.Equals(req.Command, "BILLING_PROCESS_EVENT", StringComparison.Ordinal))
                ? 16384
                : InputSecurityGuard.MaxPathInputLength;
            int maxExtraLen = (string.Equals(req.Command, "LOG_CLIENT_DIAGNOSTIC", StringComparison.Ordinal) ||
                               string.Equals(req.Command, "LLM_ANALYZE_TARGET", StringComparison.Ordinal) ||
                               string.Equals(req.Command, "ACCOUNT_EMERGENCY_LICENSE_RECOVERY", StringComparison.Ordinal))
                ? 8192
                : InputSecurityGuard.MaxPathInputLength;
            int maxStartIsoLen = string.Equals(req.Command, "SAVE_LOG_POLICY", StringComparison.Ordinal) ? 16384 : 64;

            if ((req.Key != null && req.Key.Length > InputSecurityGuard.MaxPathInputLength) ||
                (req.Value != null && req.Value.Length > maxValueLen) ||
                (req.Extra != null && req.Extra.Length > maxExtraLen) ||
                (req.StartIso != null && req.StartIso.Length > maxStartIsoLen) ||
                (req.EndIso != null && req.EndIso.Length > 64) ||
                (req.ServiceFilter != null && req.ServiceFilter.Length > InputSecurityGuard.MaxFilterQueryLength) ||
                (req.DstFilter != null && req.DstFilter.Length > InputSecurityGuard.MaxFilterQueryLength) ||
                (req.DomainFilter != null && req.DomainFilter.Length > InputSecurityGuard.MaxFilterQueryLength) ||
                (req.DirFilter != null && req.DirFilter.Length > 64) ||
                (req.AdminUser != null && req.AdminUser.Length > maxAdminUserLen) ||
                (req.AdminDomain != null && req.AdminDomain.Length > InputSecurityGuard.MaxCredentialFieldLength) ||
                (req.AdminPassword != null && req.AdminPassword.Length > maxAdminPassLen) ||
                (req.AdminTicket != null && req.AdminTicket.Length > 1024) ||
                (req.CredUiBufferBase64 != null && req.CredUiBufferBase64.Length > 92160) ||
                (req.AccountSessionToken != null && req.AccountSessionToken.Length > 512) ||
                (req.TargetSubscriptionId != null && req.TargetSubscriptionId.Length > 128))
            {
                rejectReason = "IPC input rejected: field exceeds maximum permitted buffer length.";
                return false;
            }

            // Clamp Minutes to prevent DateTime.AddMinutes(int.MaxValue) ArgumentOutOfRangeException
            if (req.Minutes < -1) req.Minutes = -1;
            else if (req.Minutes > 525600) req.Minutes = 525600;
            return true;
        }

        public static IpcResponse ExecuteCommand(
            ConnectionTrackerEngine engine,
            IpcRequest req,
            bool requireAdminAuth,
            bool callerPipeIsElevatedAdmin,
            string callerPipeWindowsSid,
            string callerPipeWindowsName)
        {
            string rejectReason;
            if (!TryValidateAndClampIpcRequest(req, out rejectReason))
            {
                try
                {
                    if (engine != null && engine.LogStore != null)
                    {
                        engine.LogStore.AppendAppError("ipc-guard", string.Format("Rejected IPC command '{0}': {1}",
                            req != null ? (req.Command ?? "?") : "null",
                            rejectReason ?? "validation failed"));
                    }
                }
                catch { }
                return new IpcResponse { Ok = false, Message = rejectReason };
            }

            try
            {
                if (req.Command == "AUTH_ADMIN")
                {
                    if (callerPipeIsElevatedAdmin)
                    {
                        string uacTicket = AdminPrivilegeGuard.IssueAdminSessionTicket("ElevatedAdmin", TimeSpan.FromMinutes(2));
                        return new IpcResponse { Ok = true, AdminTicket = uacTicket, Message = "Administrator privileges verified." };
                    }

                    string normUser;
                    string authErr;
                    if (!string.IsNullOrEmpty(req.CredUiBufferBase64))
                    {
                        if (AdminPrivilegeGuard.ValidatePackedCredUiBuffer(req.CredUiPackage, req.CredUiBufferBase64, callerPipeWindowsName, out normUser, out authErr))
                        {
                            string pinTicket = AdminPrivilegeGuard.IssueAdminSessionTicket(normUser, TimeSpan.FromMinutes(2));
                            return new IpcResponse { Ok = true, AdminTicket = pinTicket, Message = "Administrator verified (" + normUser + ")." };
                        }
                        if (!string.IsNullOrEmpty(req.AdminUser) && !string.IsNullOrEmpty(req.AdminPassword) &&
                            AdminPrivilegeGuard.ValidateWindowsAdminCredentials(req.AdminUser, req.AdminDomain, req.AdminPassword, out normUser, out authErr))
                        {
                            string fallbackTicket = AdminPrivilegeGuard.IssueAdminSessionTicket(normUser, TimeSpan.FromMinutes(2));
                            return new IpcResponse { Ok = true, AdminTicket = fallbackTicket, Message = "Administrator verified (" + normUser + ")." };
                        }
                        return new IpcResponse { Ok = false, AuthRequired = true, Message = authErr ?? "Windows PIN / Security verification failed." };
                    }

                    if (AdminPrivilegeGuard.ValidateWindowsAdminCredentials(req.AdminUser, req.AdminDomain, req.AdminPassword, out normUser, out authErr))
                    {
                        string ticket = AdminPrivilegeGuard.IssueAdminSessionTicket(normUser, TimeSpan.FromMinutes(2));
                        return new IpcResponse { Ok = true, AdminTicket = ticket, Message = "Administrator verified (" + normUser + ")." };
                    }
                    return new IpcResponse { Ok = false, AuthRequired = true, Message = authErr ?? "Administrator password required." };
                }

                if (requireAdminAuth && !IsReadOnlyCommand(req.Command))
                {
                    bool authorized = AdminPrivilegeGuard.ValidateAdminSessionTicket(req.AdminTicket);
                    if (!authorized && !string.IsNullOrEmpty(req.AdminUser))
                    {
                        string norm;
                        string err;
                        authorized = AdminPrivilegeGuard.ValidateWindowsAdminCredentials(req.AdminUser, req.AdminDomain, req.AdminPassword, out norm, out err);
                    }
                    if (!authorized)
                    {
                        return new IpcResponse
                        {
                            Ok = false,
                            AuthRequired = true,
                            Message = "Administrator privileges password required to modify WinSecurePC data, policies, or logs."
                        };
                    }
                }

                if (req.Command == "GET_LICENSE_STATUS")
                {
                    return new IpcResponse
                    {
                        Ok = true,
                        LicenseStatus = engine.LicenseManager != null ? engine.LicenseManager.GetStatusSnapshot() : new LicenseStatusSnapshotDto()
                    };
                }

                if (req.Command == "ACTIVATE_LICENSE")
                {
                    LicenseStatusSnapshotDto updatedLic;
                    string licMsg;
                    bool licOk = engine.TryActivateCommercialLicense(req.Key, req.Extra, req.StartIso, req.Value, out updatedLic, out licMsg);
                    return new IpcResponse
                    {
                        Ok = licOk,
                        Message = licMsg,
                        LicenseStatus = updatedLic,
                        Snapshot = engine.GetSnapshot()
                    };
                }

                // Full-Lock & 3-Tier Commercial Entitlement Gate (always permit diagnostics & tray shutdown handshake)
                if (req.Command != "LOG_CLIENT_DIAGNOSTIC" &&
                    req.Command != "SET_TRAY_WATCHDOG_PAUSE" &&
                    engine.LicenseManager != null)
                {
                    if (!engine.LicenseManager.IsLicensed)
                    {
                        LicenseStatusSnapshotDto lockedStatus = engine.LicenseManager.GetStatusSnapshot();
                        if (req.Command == "GET_SNAPSHOT")
                        {
                            return new IpcResponse
                            {
                                Ok = true,
                                Snapshot = engine.GetSnapshot(),
                                LicenseStatus = lockedStatus
                            };
                        }
                        return new IpcResponse
                        {
                            Ok = false,
                            LicenseStatus = lockedStatus,
                            Message = lockedStatus.StatusSummary
                        };
                    }

                    int reqTier = GetRequiredTierForIpcCommand(req.Command);
                    if (!engine.LicenseManager.IsTierAllowed(reqTier))
                    {
                        LicenseStatusSnapshotDto curStatus = engine.LicenseManager.GetStatusSnapshot();
                        return new IpcResponse
                        {
                            Ok = false,
                            LicenseStatus = curStatus,
                            Message = "This capability requires a WinSecurePC " + PqcLicenseManager.GetTierBadgeName(reqTier) + " license (active tier: " + curStatus.TierName + ")."
                        };
                    }
                }

                // Centralized 5-Step Subscription Account & Granular Permission Authorization Gate
                if (engine != null && engine.AuthorizationEngine != null && !IsSubscriptionSelfManagedCommand(req.Command))
                {
                    string reqPermId;
                    string reqVerb;
                    if (TryGetRequiredPermissionForIpcCommand(req, out reqPermId, out reqVerb))
                    {
                        PermissionDecisionResult authDec = engine.AuthorizationEngine.EvaluateAccessForSubscription(
                            req.AccountSessionToken,
                            req.TargetSubscriptionId,
                            reqPermId,
                            reqVerb);
                        if (!authDec.Allowed)
                        {
                            return new IpcResponse
                            {
                                Ok = false,
                                Message = authDec.PlainExplanation,
                                ExtraMeta = authDec.DecisionSource,
                                ActiveAccountContext = engine.AuthorizationEngine.GetActiveAccountContext(req.AccountSessionToken)
                            };
                        }
                    }
                }

                switch (req.Command)
                {
                    case "GET_SNAPSHOT":
                        bool redactPreAuth = engine.AuthorizationEngine != null &&
                                             engine.AuthorizationEngine.ShouldRedactPreAuthSnapshot(req.AccountSessionToken);
                        return new IpcResponse
                        {
                            Ok = true,
                            Snapshot = redactPreAuth ? engine.GetPreAuthRedactedSnapshot() : engine.GetSnapshot(),
                            ActiveAccountContext = engine.AuthorizationEngine != null
                                ? engine.AuthorizationEngine.GetActiveAccountContext(req.AccountSessionToken)
                                : null
                        };

                    case "SET_REGION":
                        engine.UpdatePolicy(delegate(SecurityPolicyConfig p)
                        {
                            if (req.Key == "CN") p.BlockChina = req.BoolFlag;
                            else if (req.Key == "RU") p.BlockRussia = req.BoolFlag;
                            else if (req.Key == "IR") p.BlockIran = req.BoolFlag;
                            else if (req.Key == "ME") p.BlockMiddleEast = req.BoolFlag;
                            else if (req.Key == "APAC") p.BlockAsiaPacific = req.BoolFlag;
                            else if (req.Key == "DNS") p.BlockDisallowedDomains = req.BoolFlag;
                            else if (req.Key == "ADS") p.BlockAdDomains = req.BoolFlag;
                            else if (req.Key == "ENFORCE") p.EnforcementEnabled = req.BoolFlag;
                        });
                        return new IpcResponse { Ok = true, Snapshot = engine.GetSnapshot() };

                    case "SET_COUNTRY":
                        string ccKey = (req.Key ?? "").Trim().ToUpperInvariant();
                        if (ccKey.Length != 2 || !char.IsLetter(ccKey[0]) || !char.IsLetter(ccKey[1]))
                        {
                            return new IpcResponse { Ok = false, Message = "Country code must be a valid 2-letter ISO code.", Snapshot = engine.GetSnapshot() };
                        }
                        engine.UpdatePolicy(delegate(SecurityPolicyConfig p)
                        {
                            p.CountryOverrides[ccKey] = req.BoolFlag;
                        });
                        return new IpcResponse { Ok = true, Snapshot = engine.GetSnapshot() };

                    case "ADD_CUSTOM_REGION":
                        string addMsg = null;
                        bool addOk = false;
                        engine.UpdatePolicy(delegate(SecurityPolicyConfig p)
                        {
                            string rawCode = (req.Key ?? "").Trim();
                            string rawName = InputSecurityGuard.SanitizeBoundedText((req.Value ?? "").Trim(), 80, false);
                            string kind = (req.Extra ?? "Country").Trim();

                            if (rawCode.StartsWith(".") || string.Equals(kind, "Tld", StringComparison.OrdinalIgnoreCase))
                            {
                                string candidateTld = rawCode.Trim().TrimEnd('.').ToLowerInvariant();
                                if (!candidateTld.StartsWith(".") && !candidateTld.Contains("."))
                                    candidateTld = "." + candidateTld;
                                string domCode;
                                string domErr;
                                if (!InputSecurityGuard.IsStrictDomainOrTld(candidateTld, true, out domCode, out domErr))
                                {
                                    addMsg = domErr;
                                    return;
                                }
                                for (int i = 0; i < p.CustomRegions.Count; i++)
                                {
                                    if (string.Equals(p.CustomRegions[i].Code, domCode, StringComparison.OrdinalIgnoreCase))
                                    {
                                        p.CustomRegions[i].Enabled = true;
                                        addOk = true;
                                        addMsg = "Enabled custom domain/TLD block policy: " + domCode;
                                        return;
                                    }
                                }
                                string label = string.IsNullOrEmpty(rawName) ? ("Block " + domCode + " Domain/TLD") : rawName;
                                p.CustomRegions.Add(new CustomRegionPolicy
                                {
                                    Id = Guid.NewGuid().ToString("N").Substring(0, 8),
                                    Kind = "Tld",
                                    Code = domCode,
                                    Name = label,
                                    Enabled = true
                                });
                                addOk = true;
                                addMsg = "Added custom block policy: " + label;
                            }
                            else
                            {
                                string iso = rawCode.ToUpperInvariant();
                                if (iso.Length != 2 || !char.IsLetter(iso[0]) || !char.IsLetter(iso[1]))
                                {
                                    addMsg = "Enter a 2-letter ISO country/territory code (e.g. DE, BR, VE) or a .tld suffix.";
                                    return;
                                }
                                if (iso == "LAN")
                                {
                                    addMsg = "Cannot add Local Network (LAN) to region block policies.";
                                    return;
                                }
                                CountryMeta meta = CountryCatalog.Lookup(iso);
                                if (meta.DefaultBlocked)
                                {
                                    addMsg = meta.Name + " (" + iso + ") is already part of the default built-in block regions.";
                                    return;
                                }
                                for (int i = 0; i < p.CustomRegions.Count; i++)
                                {
                                    if (string.Equals(p.CustomRegions[i].Code, iso, StringComparison.OrdinalIgnoreCase))
                                    {
                                        p.CustomRegions[i].Enabled = true;
                                        addOk = true;
                                        addMsg = "Enabled custom region policy: " + p.CustomRegions[i].Name;
                                        return;
                                    }
                                }
                                string dispName = !string.IsNullOrEmpty(rawName)
                                    ? rawName
                                    : (meta.Name != iso ? ("Block " + meta.Name + " (" + iso + ")") : ("Block Territory " + iso));
                                p.CustomRegions.Add(new CustomRegionPolicy
                                {
                                    Id = Guid.NewGuid().ToString("N").Substring(0, 8),
                                    Kind = "Country",
                                    Code = iso,
                                    Name = dispName,
                                    Enabled = true
                                });
                                addOk = true;
                                addMsg = "Added custom region block policy: " + dispName;
                            }
                        });
                        return new IpcResponse { Ok = addOk, Message = addMsg, Snapshot = engine.GetSnapshot() };

                    case "TOGGLE_CUSTOM_REGION":
                        engine.UpdatePolicy(delegate(SecurityPolicyConfig p)
                        {
                            for (int i = 0; i < p.CustomRegions.Count; i++)
                            {
                                if (p.CustomRegions[i].Id == req.Key || string.Equals(p.CustomRegions[i].Code, req.Key, StringComparison.OrdinalIgnoreCase))
                                {
                                    p.CustomRegions[i].Enabled = req.BoolFlag;
                                }
                            }
                        });
                        return new IpcResponse { Ok = true, Snapshot = engine.GetSnapshot() };

                    case "REMOVE_CUSTOM_REGION":
                        int removedCount = 0;
                        engine.UpdatePolicy(delegate(SecurityPolicyConfig p)
                        {
                            removedCount = p.CustomRegions.RemoveAll(delegate(CustomRegionPolicy cr)
                            {
                                return cr != null && (cr.Id == req.Key || string.Equals(cr.Code, req.Key, StringComparison.OrdinalIgnoreCase));
                            });
                        });
                        if (removedCount == 0)
                        {
                            return new IpcResponse
                            {
                                Ok = false,
                                Message = "Default built-in countries/regions cannot be deleted (uncheck the region box to disable blocking).",
                                Snapshot = engine.GetSnapshot()
                            };
                        }
                        return new IpcResponse { Ok = true, Message = "Removed custom region policy.", Snapshot = engine.GetSnapshot() };

                    case "RESET_OVERRIDES":
                        engine.UpdatePolicy(delegate(SecurityPolicyConfig p)
                        {
                            p.CountryOverrides.Clear();
                            p.Blocklist.Clear();
                            p.BlockChina = true;
                            p.BlockRussia = true;
                            p.BlockIran = true;
                            p.BlockMiddleEast = true;
                            p.BlockAsiaPacific = true;
                            p.BlockDisallowedDomains = true;
                            p.BlockAdDomains = true;
                            p.EnforcementEnabled = true;
                            p.EmergencyLockdownActive = false;
                            p.EmergencyLockdownSinceUtcIso = null;
                            p.MonitorOnlyUntilUtcIso = null;
                        });
                        bool resetElev;
                        WfpFirewallManager.TryClearWinSecurePcFirewallRules(out resetElev);
                        return new IpcResponse { Ok = true, NeedsElevation = resetElev, Message = "Reset to default FVEY / GeoBlock policy", Snapshot = engine.GetSnapshot() };

                    case "SET_MONITOR":
                        engine.UpdatePolicy(delegate(SecurityPolicyConfig p)
                        {
                            if (req.Minutes > 0)
                            {
                                p.MonitorOnlyUntilUtcIso = DateTime.UtcNow.AddMinutes(req.Minutes).ToString("o");
                            }
                            else
                            {
                                p.MonitorOnlyUntilUtcIso = null;
                                p.EnforcementEnabled = true;
                            }
                        });
                        return new IpcResponse { Ok = true, Snapshot = engine.GetSnapshot() };

                    case "ADD_ALLOW":
                        string normAllowKind;
                        string normAllowVal;
                        string allowErr;
                        if (!NetworkRuleMatcher.ValidateAllowlistEntryInput(req.Key, req.Value, out normAllowKind, out normAllowVal, out allowErr))
                        {
                            return new IpcResponse { Ok = false, Message = allowErr, Snapshot = engine.GetSnapshot() };
                        }
                        string safeNote = InputSecurityGuard.SanitizeBoundedText(req.Extra ?? "", 160, false);
                        List<string> unblockedIpsForFwCleanup = new List<string>();
                        engine.UpdatePolicy(delegate(SecurityPolicyConfig p)
                        {
                            if (p.Blocklist != null)
                            {
                                string domTag = string.Equals(normAllowKind, "Domain", StringComparison.OrdinalIgnoreCase)
                                    ? ("(" + normAllowVal + ")")
                                    : "";
                                for (int bi = p.Blocklist.Count - 1; bi >= 0; bi--)
                                {
                                    AllowlistEntry x = p.Blocklist[bi];
                                    if (x == null) continue;
                                    bool exactMatch = string.Equals(x.Kind, normAllowKind, StringComparison.OrdinalIgnoreCase) &&
                                                      string.Equals((x.Value ?? "").Trim(), normAllowVal, StringComparison.OrdinalIgnoreCase);
                                    bool correlatedDomIpBlock = !string.IsNullOrEmpty(domTag) &&
                                                                string.Equals(x.Kind, "Ip", StringComparison.OrdinalIgnoreCase) &&
                                                                !string.IsNullOrEmpty(x.Note) &&
                                                                x.Note.IndexOf(domTag, StringComparison.OrdinalIgnoreCase) >= 0;
                                    if (exactMatch || correlatedDomIpBlock)
                                    {
                                        if (string.Equals(x.Kind, "Ip", StringComparison.OrdinalIgnoreCase) ||
                                            string.Equals(x.Kind, "Cidr", StringComparison.OrdinalIgnoreCase) ||
                                            string.Equals(x.Kind, "IpRange", StringComparison.OrdinalIgnoreCase))
                                        {
                                            string specIp = (x.Value ?? "").Trim();
                                            if (!string.IsNullOrEmpty(specIp) && !unblockedIpsForFwCleanup.Contains(specIp))
                                                unblockedIpsForFwCleanup.Add(specIp);
                                        }
                                        p.Blocklist.RemoveAt(bi);
                                    }
                                }
                            }
                            if (p.Allowlist != null)
                            {
                                p.Allowlist.RemoveAll(delegate(AllowlistEntry x)
                                {
                                    return x != null &&
                                           string.Equals(x.Kind, normAllowKind, StringComparison.OrdinalIgnoreCase) &&
                                           string.Equals((x.Value ?? "").Trim(), normAllowVal, StringComparison.OrdinalIgnoreCase);
                                });
                            }
                            string expIso = req.Minutes > 0 ? DateTime.UtcNow.AddMinutes(req.Minutes).ToString("o") : null;
                            p.Allowlist.Add(new AllowlistEntry
                            {
                                Id = Guid.NewGuid().ToString("N").Substring(0, 8),
                                Kind = normAllowKind,
                                Value = normAllowVal,
                                Note = safeNote,
                                ExpiresUtcIso = expIso
                            });
                        });
                        bool anyAllowFwNeedsElev = false;
                        for (int ci = 0; ci < unblockedIpsForFwCleanup.Count; ci++)
                        {
                            bool clrElev;
                            if (!WfpFirewallManager.TryRemoveWindowsFirewallRuleForIp(unblockedIpsForFwCleanup[ci], out clrElev) && clrElev)
                            {
                                anyAllowFwNeedsElev = true;
                            }
                        }
                        return new IpcResponse
                        {
                            Ok = true,
                            NeedsElevation = anyAllowFwNeedsElev,
                            ExtraMeta = unblockedIpsForFwCleanup.Count > 0 ? unblockedIpsForFwCleanup[0] : "",
                            Message = "Allowed " + normAllowKind + ": " + normAllowVal,
                            Snapshot = engine.GetSnapshot()
                        };

                    case "ADD_QUICK_BLOCK":
                        bool qbElev;
                        string qbMsg;
                        bool qbOk = engine.AddQuickBlockRule(req.Value, req.Minutes, out qbElev, out qbMsg);
                        if (!qbOk && !qbElev)
                        {
                            return new IpcResponse { Ok = false, Message = qbMsg, Snapshot = engine.GetSnapshot() };
                        }
                        return new IpcResponse
                        {
                            Ok = true,
                            NeedsElevation = qbElev && !qbOk,
                            Message = qbMsg,
                            Snapshot = engine.GetSnapshot()
                        };

                    case "PAUSE_BLOCK_15M":
                        bool pbElev;
                        string pbMsg;
                        bool pbOk = engine.PauseBlockFor15Minutes(req.Key, req.Value, req.Extra, out pbElev, out pbMsg);
                        return new IpcResponse
                        {
                            Ok = pbOk,
                            NeedsElevation = pbElev,
                            Message = pbMsg,
                            Snapshot = engine.GetSnapshot()
                        };

                    case "REMOVE_ALLOW":
                        string removedSpec = null;
                        engine.UpdatePolicy(delegate(SecurityPolicyConfig p)
                        {
                            for (int i = 0; i < p.Allowlist.Count; i++)
                            {
                                if (p.Allowlist[i].Id == req.Key &&
                                    (string.Equals(p.Allowlist[i].Kind, "Ip", StringComparison.OrdinalIgnoreCase) ||
                                     string.Equals(p.Allowlist[i].Kind, "Cidr", StringComparison.OrdinalIgnoreCase) ||
                                     string.Equals(p.Allowlist[i].Kind, "IpRange", StringComparison.OrdinalIgnoreCase)))
                                {
                                    removedSpec = p.Allowlist[i].Value;
                                }
                            }
                            for (int i = 0; i < p.Blocklist.Count; i++)
                            {
                                if (p.Blocklist[i].Id == req.Key &&
                                    (string.Equals(p.Blocklist[i].Kind, "Ip", StringComparison.OrdinalIgnoreCase) ||
                                     string.Equals(p.Blocklist[i].Kind, "Cidr", StringComparison.OrdinalIgnoreCase) ||
                                     string.Equals(p.Blocklist[i].Kind, "IpRange", StringComparison.OrdinalIgnoreCase)))
                                {
                                    removedSpec = p.Blocklist[i].Value;
                                }
                            }
                            p.Allowlist.RemoveAll(delegate(AllowlistEntry item) { return item.Id == req.Key; });
                            p.Blocklist.RemoveAll(delegate(AllowlistEntry item) { return item.Id == req.Key; });
                        });
                        bool remElev = false;
                        if (!string.IsNullOrEmpty(removedSpec))
                        {
                            WfpFirewallManager.TryRemoveWindowsFirewallRuleForIp(removedSpec, out remElev);
                        }
                        return new IpcResponse { Ok = true, NeedsElevation = remElev, Snapshot = engine.GetSnapshot() };

                    case "SET_EMERGENCY_LOCKDOWN":
                        bool ldNeedsElev;
                        string ldMsg;
                        bool applyOsFw = !string.Equals(req.Key, "SKIP_OS_FW", StringComparison.OrdinalIgnoreCase);
                        bool ldOk = engine.SetEmergencyLockdown(req.BoolFlag, applyOsFw, out ldNeedsElev, out ldMsg);
                        return new IpcResponse
                        {
                            Ok = true,
                            NeedsElevation = ldNeedsElev && !ldOk,
                            Message = ldMsg,
                            Snapshot = engine.GetSnapshot()
                        };

                    case "SET_TRAY_WATCHDOG_PAUSE":
                        int twSessionId = req.Minutes;
                        int twExitingPid = 0;
                        int.TryParse(req.Key ?? "0", out twExitingPid);
                        engine.SetTrayWatchdogAdminPaused(twSessionId, req.BoolFlag, twExitingPid);
                        return new IpcResponse
                        {
                            Ok = true,
                            Message = req.BoolFlag
                                ? ("Paused System Tray auto-relaunch for session " + twSessionId + " until next launch or login.")
                                : ("Resumed System Tray auto-relaunch for session " + twSessionId + ".")
                        };

                    case "QUERY_FORENSIC_TRANSFERS":
                        int ftCap = req.Minutes > 0 ? req.Minutes : 1500;
                        ForensicTransferQueryReport ftRep = engine.QueryForensicTransfers(req.StartIso, req.EndIso, req.Key, ftCap, req.ServiceFilter);
                        return new IpcResponse
                        {
                            Ok = true,
                            ForensicTransferReport = ftRep,
                            Message = ftRep != null ? ftRep.QueryWindowSummary : "Forensic transfer query complete"
                        };

                    case "QUERY_FORENSIC_HEATMAPS":
                        ForensicHeatmapReport hmRep = ForensicHeatmapEngine.BuildFromEngine(
                            engine,
                            req.StartIso,
                            req.EndIso,
                            req.Key,
                            req.BoolFlag);
                        return new IpcResponse
                        {
                            Ok = true,
                            ForensicHeatmapReport = hmRep,
                            Message = hmRep != null ? hmRep.WindowSummary : "Forensic heatmaps ready"
                        };

                    case "SET_CONNECTION_FIREWALL":
                        bool fwNeedsElev;
                        string fwMsg;
                        bool fwOk = engine.SetConnectionFirewallRule(req.Key, req.Value, req.Extra, req.BoolFlag, out fwNeedsElev, out fwMsg);
                        return new IpcResponse
                        {
                            Ok = true,
                            NeedsElevation = fwNeedsElev && !fwOk,
                            Message = fwMsg,
                            Snapshot = engine.GetSnapshot()
                        };

                    case "CLEAR_LOGS":
                        engine.ClearAllLogs();
                        return new IpcResponse { Ok = true, Message = "Cleared connection and blocked event logs.", Snapshot = engine.GetSnapshot() };

                    case "ACK_ALERTS":
                        string ackIso = engine.AckUnreadAlerts();
                        return new IpcResponse { Ok = true, Message = "Acknowledged unread alerts (" + DateTime.Now.ToString("HH:mm:ss") + ").", ExtraMeta = ackIso, Snapshot = engine.GetSnapshot() };

                    case "ADD_IGNORE_RULE":
                        string igMsg;
                        int igPid = req.Minutes;
                        int igPort = 0;
                        int.TryParse(req.ServiceFilter ?? "0", out igPort);
                        bool igOk = engine.AddIgnoreNoiseRule(igPid, req.Key, req.Value, igPort, req.DomainFilter, req.Extra, out igMsg);
                        return new IpcResponse { Ok = igOk, Message = igMsg, Snapshot = engine.GetSnapshot() };

                    case "REMOVE_IGNORE_RULE":
                        string remIgMsg;
                        bool remIgOk = engine.RemoveIgnoreNoiseRule(req.Key, out remIgMsg);
                        return new IpcResponse { Ok = remIgOk, Message = remIgMsg, Snapshot = engine.GetSnapshot() };

                    case "EXPORT_CSV":
                        string savedPath = engine.ExportLogsCsv(req.Value);
                        return new IpcResponse { Ok = true, Message = savedPath, Snapshot = engine.GetSnapshot() };

                    case "VERIFY_CERT":
                        int port = (req.Minutes >= 1 && req.Minutes <= 65535) ? req.Minutes : 443;
                        TlsCertInspectionReport certRep = engine.InspectDomainCertificateNow(req.Key, req.Extra, "", req.Value, port);
                        return new IpcResponse
                        {
                            Ok = true,
                            Message = certRep != null ? certRep.VerifyStatusLine : "Verification unavailable",
                            CertReport = certRep,
                            Snapshot = engine.GetSnapshot()
                        };

                    case "INVESTIGATE_PROCESS":
                        int targetPid = req.Minutes;
                        ProcessForensicReport fRep = ProcessForensicsAnalyzer.Investigate(targetPid, req.Key, req.Value, engine);
                        return new IpcResponse
                        {
                            Ok = true,
                            ForensicReport = fRep,
                            Message = "Forensic investigation completed for " + (fRep != null ? fRep.ProcessName : "process")
                        };

                    case "GET_ACCESS_TOPOLOGY":
                        AccessTopologyReport accRep = engine.GetAccessTopology(req.Key, req.StartIso, req.EndIso, req.BoolFlag);
                        return new IpcResponse
                        {
                            Ok = true,
                            AccessReport = accRep,
                            Message = accRep != null ? accRep.StatusNote : "Access topology ready"
                        };

                    case "VERIFY_PQC_VAULT":
                        string pqcMsg;
                        bool pqcOk = engine.VerifyPqcVaultNow(out pqcMsg);
                        return new IpcResponse
                        {
                            Ok = pqcOk,
                            Message = pqcMsg,
                            Snapshot = engine.GetSnapshot()
                        };

                    case "GET_SOFTWARE_LOGS":
                        SoftwareLogsOverviewReport logsOverview = engine.GetSoftwareLogsOverview(req.Key, req.Minutes > 0 ? req.Minutes : 300);
                        return new IpcResponse
                        {
                            Ok = true,
                            SoftwareLogsReport = logsOverview,
                            Message = logsOverview != null ? logsOverview.TotalFootprintSummary : "Ready"
                        };

                    case "SAVE_LOG_POLICY":
                        if (!string.IsNullOrWhiteSpace(req.AccountSessionToken) && engine.AuthorizationEngine != null)
                        {
                            string denySavePol;
                            if (!engine.AuthorizationEngine.AuthorizeLoggingGovernance(req.AccountSessionToken, true, "SAVE_LOG_POLICY", out denySavePol))
                            {
                                return new IpcResponse
                                {
                                    Ok = false,
                                    Message = denySavePol,
                                    SoftwareLogsReport = engine.GetSoftwareLogsOverview(req.DomainFilter, 300),
                                    ActiveAccountContext = engine.AuthorizationEngine.GetActiveAccountContext(req.AccountSessionToken)
                                };
                            }
                        }
                        SoftwareLogPolicyConfig incomingLogPolicy = null;
                        if (!string.IsNullOrWhiteSpace(req.StartIso) && req.StartIso.TrimStart().StartsWith("{", StringComparison.Ordinal))
                        {
                            JavaScriptSerializer logPolSer = new JavaScriptSerializer();
                            incomingLogPolicy = logPolSer.Deserialize<SoftwareLogPolicyConfig>(req.StartIso);
                        }
                        if (incomingLogPolicy == null)
                        {
                            // Preserve existing extended archive/remote fields when legacy scalar fields are submitted from Settings
                            SoftwareLogPolicyConfig curBase = engine.LogStore != null ? engine.LogStore.GetLogPolicySnapshot() : new SoftwareLogPolicyConfig();
                            int maxMb = curBase.MaxSizeMb, retDays = curBase.RetentionDays, maxRot = curBase.MaxRotations;
                            int.TryParse(req.Key ?? "50", out maxMb);
                            int.TryParse(req.Value ?? "90", out retDays);
                            int.TryParse(req.Extra ?? "14", out maxRot);
                            curBase.MaxSizeMb = maxMb;
                            curBase.RetentionDays = retDays;
                            curBase.MaxRotations = maxRot;
                            curBase.CompressArchives = req.BoolFlag;
                            curBase.WriteJsonlMirror = string.Equals(req.ServiceFilter, "1", StringComparison.Ordinal);
                            curBase.SuppressLoopbackNoise = !string.Equals(req.DirFilter, "0", StringComparison.Ordinal);
                            incomingLogPolicy = curBase;
                        }
                        SoftwareLogsOverviewReport savedPolRep;
                        string savePolStatus;
                        bool savePolOk = engine.TrySaveSoftwareLogPolicyValidated(incomingLogPolicy, req.DomainFilter, out savedPolRep, out savePolStatus);
                        return new IpcResponse
                        {
                            Ok = savePolOk,
                            SoftwareLogsReport = savedPolRep,
                            Message = savePolStatus
                        };

                    case "ROTATE_LOGS_NOW":
                        if (!string.IsNullOrWhiteSpace(req.AccountSessionToken) && engine.AuthorizationEngine != null)
                        {
                            string denyRot;
                            if (!engine.AuthorizationEngine.AuthorizeLoggingGovernance(req.AccountSessionToken, true, "ROTATE_LOGS_NOW", out denyRot))
                            {
                                return new IpcResponse
                                {
                                    Ok = false,
                                    Message = denyRot,
                                    SoftwareLogsReport = engine.GetSoftwareLogsOverview(req.Key, 300),
                                    ActiveAccountContext = engine.AuthorizationEngine.GetActiveAccountContext(req.AccountSessionToken)
                                };
                            }
                        }
                        string rotMsg;
                        SoftwareLogsOverviewReport rotRep = engine.RotateSoftwareLogsNow(req.Key, out rotMsg);
                        return new IpcResponse
                        {
                            Ok = true,
                            SoftwareLogsReport = rotRep,
                            Message = rotMsg
                        };

                    case "GET_LLM_OVERVIEW":
                        return new IpcResponse
                        {
                            Ok = true,
                            LlmReport = engine.LlmEngine != null ? engine.LlmEngine.GetOverviewReport() : new LlmOverviewReport()
                        };

                    case "SAVE_LLM_SETTINGS":
                        if (engine.LlmEngine == null)
                        {
                            return new IpcResponse { Ok = false, Message = "LLM Defense Engine unavailable." };
                        }
                        JavaScriptSerializer llmCfgSer = new JavaScriptSerializer();
                        LlmSettingsConfig incomingCfg = !string.IsNullOrEmpty(req.Value)
                            ? llmCfgSer.Deserialize<LlmSettingsConfig>(req.Value)
                            : new LlmSettingsConfig();
                        if (engine.AuthorizationEngine != null)
                        {
                            LlmOverviewReport curLlmRep = engine.LlmEngine.GetOverviewReport();
                            LlmSettingsConfig curSavedCfg = curLlmRep != null ? curLlmRep.Settings : new LlmSettingsConfig();
                            string granDenyMsg;
                            if (!engine.AuthorizationEngine.AuthorizeGranularLlmSettingsUpdate(req.AccountSessionToken, curSavedCfg, incomingCfg, out granDenyMsg))
                            {
                                return new IpcResponse
                                {
                                    Ok = false,
                                    Message = granDenyMsg,
                                    LlmReport = curLlmRep,
                                    ActiveAccountContext = engine.AuthorizationEngine.GetActiveAccountContext(req.AccountSessionToken)
                                };
                            }
                        }
                        string saveLlmMsg;
                        bool saveLlmOk = engine.LlmEngine.SaveSettings(incomingCfg, out saveLlmMsg);
                        return new IpcResponse
                        {
                            Ok = saveLlmOk,
                            Message = saveLlmMsg,
                            LlmReport = engine.LlmEngine.GetOverviewReport(),
                            Snapshot = engine.GetSnapshot()
                        };

                    case "TEST_LLM_CONNECTION":
                        if (engine.LlmEngine == null)
                        {
                            return new IpcResponse { Ok = false, Message = "LLM Defense Engine unavailable." };
                        }
                        LlmSettingsConfig testCfg = null;
                        if (!string.IsNullOrEmpty(req.Value))
                        {
                            JavaScriptSerializer testSer = new JavaScriptSerializer();
                            testCfg = testSer.Deserialize<LlmSettingsConfig>(req.Value);
                        }
                        string testLlmMsg;
                        bool testLlmOk = engine.LlmEngine.TestConnection(testCfg, out testLlmMsg);
                        return new IpcResponse
                        {
                            Ok = testLlmOk,
                            Message = testLlmMsg,
                            LlmReport = engine.LlmEngine.GetOverviewReport()
                        };

                    case "LLM_SET_MODE":
                        if (engine.LlmEngine == null)
                        {
                            return new IpcResponse { Ok = false, Message = "LLM Defense Engine unavailable." };
                        }
                        string modeMsg;
                        bool modeOk = engine.LlmEngine.SetOperatingMode(req.Key, out modeMsg);
                        return new IpcResponse
                        {
                            Ok = modeOk,
                            Message = modeMsg,
                            LlmReport = engine.LlmEngine.GetOverviewReport(),
                            Snapshot = engine.GetSnapshot()
                        };

                    case "LLM_ANALYZE_TARGET":
                        if (engine.LlmEngine == null)
                        {
                            return new IpcResponse { Ok = false, Message = "LLM Defense Engine unavailable." };
                        }
                        string anMsg;
                        bool anOk = engine.LlmEngine.RequestTargetedInvestigation(
                            req.Minutes,
                            req.Key,
                            req.DstFilter,
                            req.DomainFilter,
                            req.Extra,
                            req.BoolFlag,
                            out anMsg);
                        return new IpcResponse
                        {
                            Ok = anOk,
                            Message = anMsg,
                            LlmReport = engine.LlmEngine.GetOverviewReport(),
                            Snapshot = engine.GetSnapshot()
                        };

                    case "LLM_OVERRIDE_DECISION":
                        if (engine.LlmEngine == null)
                        {
                            return new IpcResponse { Ok = false, Message = "LLM Defense Engine unavailable." };
                        }
                        string ovMsg;
                        bool ovOk = engine.LlmEngine.ApplyUserOverride(req.Key, req.Value, out ovMsg);
                        return new IpcResponse
                        {
                            Ok = ovOk,
                            Message = ovMsg,
                            LlmReport = engine.LlmEngine.GetOverviewReport(),
                            Snapshot = engine.GetSnapshot()
                        };

                    case "VERIFY_BINARY_TRUST":
                        BinaryTrustVerdict btVerdict = BinaryTrustVerifier.VerifyFile(req.Value, req.BoolFlag);
                        return new IpcResponse
                        {
                            Ok = btVerdict != null && btVerdict.FileExists,
                            BinaryTrustReport = btVerdict,
                            Message = btVerdict != null ? btVerdict.SummaryLine : "Verification unavailable"
                        };

                    case "LOG_CLIENT_DIAGNOSTIC":
                        if (engine != null && engine.LogStore != null && !string.IsNullOrWhiteSpace(req.Extra))
                        {
                            string diagLevel = string.IsNullOrWhiteSpace(req.Key) ? "ERROR" : req.Key;
                            string diagTag = string.IsNullOrWhiteSpace(req.Value) ? "ui-client" : req.Value;
                            engine.LogStore.AppendAppLog(diagLevel, diagTag, req.Extra);
                        }
                        return new IpcResponse { Ok = true, Message = "Diagnostic logged" };

                    case "GET_COMMS_AND_ALERTS_STATUS":
                        return new IpcResponse
                        {
                            Ok = true,
                            CommsStatus = engine.GetCommsAndAlertsStatus()
                        };

                    case "SAVE_COMMS_AND_ALERTS_CONFIG":
                        JavaScriptSerializer commsSer = new JavaScriptSerializer();
                        CommsAndAlertsConfig nextComms = !string.IsNullOrEmpty(req.Value)
                            ? commsSer.Deserialize<CommsAndAlertsConfig>(req.Value)
                            : new CommsAndAlertsConfig();
                        string saveCommsMsg;
                        bool saveCommsOk = engine.SaveCommsAndAlertsConfig(nextComms, out saveCommsMsg);
                        return new IpcResponse
                        {
                            Ok = saveCommsOk,
                            Message = saveCommsMsg,
                            CommsStatus = engine.GetCommsAndAlertsStatus(),
                            Snapshot = engine.GetSnapshot()
                        };

                    case "TEST_EMERGENCY_ALERT":
                        CommsAndAlertsConfig draftAlertCfg = null;
                        if (!string.IsNullOrEmpty(req.Value))
                        {
                            JavaScriptSerializer taSer = new JavaScriptSerializer();
                            draftAlertCfg = taSer.Deserialize<CommsAndAlertsConfig>(req.Value);
                        }
                        string testAlertMsg = "Emergency Alert Dispatcher unavailable.";
                        bool testAlertOk = engine.EmergencyAlerts != null &&
                            engine.EmergencyAlerts.SendTestAlert(req.Key ?? "All", draftAlertCfg, out testAlertMsg);
                        return new IpcResponse
                        {
                            Ok = testAlertOk,
                            Message = testAlertMsg,
                            CommsStatus = engine.GetCommsAndAlertsStatus()
                        };

                    case "TEST_DISCORD_BOT":
                        CommsAndAlertsConfig draftDiscCfg = null;
                        if (!string.IsNullOrEmpty(req.Value))
                        {
                            JavaScriptSerializer tdSer = new JavaScriptSerializer();
                            draftDiscCfg = tdSer.Deserialize<CommsAndAlertsConfig>(req.Value);
                        }
                        string testDiscMsg = "Discord Bot Bridge unavailable.";
                        bool testDiscOk = engine.DiscordBot != null &&
                            engine.DiscordBot.SendTestGreeting(draftDiscCfg, out testDiscMsg);
                        return new IpcResponse
                        {
                            Ok = testDiscOk,
                            Message = testDiscMsg,
                            CommsStatus = engine.GetCommsAndAlertsStatus()
                        };

                    case "CONTROL_WEBCAM_WATCH":
                        bool startWatch = !string.Equals(req.Key, "STOP", StringComparison.OrdinalIgnoreCase);
                        int reqIntervalSec = req.Minutes > 0 ? req.Minutes : 30;
                        int reqDurationMin = 5;
                        if (!string.IsNullOrEmpty(req.Value))
                        {
                            int parsedDur;
                            if (int.TryParse(req.Value.Trim(), out parsedDur) && parsedDur > 0)
                            {
                                reqDurationMin = parsedDur;
                            }
                        }
                        string watchMsg;
                        bool watchOk = engine.ControlWebcamWatch(startWatch, reqIntervalSec, reqDurationMin, out watchMsg);
                        return new IpcResponse
                        {
                            Ok = watchOk,
                            Message = watchMsg,
                            CommsStatus = engine.GetCommsAndAlertsStatus()
                        };

                    case "SCAN_GGUF_MODEL":
                        GgufReconScanReport ggufScan = (engine.LlmEngine != null && engine.LlmEngine.EmbeddedRuntime != null)
                            ? engine.LlmEngine.EmbeddedRuntime.ScanModelOnly(req.Value)
                            : GgufReconScanner.ScanModel(req.Value);
                        return new IpcResponse
                        {
                            Ok = ggufScan != null && ggufScan.SafeToLoad,
                            Message = ggufScan != null ? ggufScan.Summary : "Scan failed",
                            GgufScanReport = ggufScan,
                            CommsStatus = engine.GetCommsAndAlertsStatus()
                        };

                    case "INSTALL_EMBEDDED_LLAMA_RUNTIME":
                        if (engine.LlmEngine == null)
                        {
                            return new IpcResponse { Ok = false, Message = "LLM Defense Engine unavailable." };
                        }
                        string instMsg;
                        bool instOk = engine.LlmEngine.BeginAutoInstallEmbeddedLlama(req.Key ?? "auto", out instMsg);
                        return new IpcResponse
                        {
                            Ok = instOk,
                            Message = instMsg,
                            CommsStatus = engine.GetCommsAndAlertsStatus()
                        };

                    case "EVALUATE_LOGIC_GATES":
                        if (engine.LlmEngine == null)
                        {
                            return new IpcResponse { Ok = false, Message = "5-Layer Logic Gates unavailable." };
                        }
                        LogicGateSweepReport gateSweep = engine.LlmEngine.EvaluateLogicGatesNow();
                        return new IpcResponse
                        {
                            Ok = true,
                            Message = gateSweep != null ? ("5-Layer Logic Gates evaluated (" + gateSweep.OverallThreatLevel + ")") : "5-Layer Logic Gates evaluated.",
                            LlmReport = engine.LlmEngine.GetOverviewReport(),
                            CommsStatus = engine.GetCommsAndAlertsStatus()
                        };

                    case "GET_LLM_BANNER_TELEMETRY":
                        long zStart = 0;
                        long zEnd = 0;
                        if (!string.IsNullOrEmpty(req.StartIso)) long.TryParse(req.StartIso, out zStart);
                        if (!string.IsNullOrEmpty(req.EndIso)) long.TryParse(req.EndIso, out zEnd);
                        int customPsu = req.Minutes > 0 ? req.Minutes : 0;
                        return new IpcResponse
                        {
                            Ok = true,
                            BannerTelemetry = engine.GetWarmachineBannerTelemetry(
                                req.Key,
                                zStart,
                                zEnd,
                                customPsu,
                                req.BoolFlag)
                        };

                    case "RESET_LLM_CONTEXT_COUNTER":
                        if (engine.LlmEngine != null)
                        {
                            engine.LlmEngine.ResetSessionContextCounter();
                        }
                        return new IpcResponse
                        {
                            Ok = true,
                            Message = "Session context token counter reset to 0.",
                            BannerTelemetry = engine.GetWarmachineBannerTelemetry("1h", 0, 0, 0, false)
                        };

                    case "PROVISION_OFFICIAL_GGUF_MODELS":
                        if (engine.LlmEngine == null)
                        {
                            return new IpcResponse { Ok = false, Message = "LLM Defense Engine unavailable." };
                        }
                        string tierSpec = (req.Key ?? "").ToUpperInvariant();
                        bool want3B4B = tierSpec.IndexOf("4B", StringComparison.Ordinal) >= 0 || tierSpec.IndexOf("3B", StringComparison.Ordinal) >= 0;
                        bool want8B9B = tierSpec.IndexOf("8B", StringComparison.Ordinal) >= 0 || tierSpec.IndexOf("9B", StringComparison.Ordinal) >= 0;
                        string provMsg;
                        bool provOk = engine.LlmEngine.BeginProvisionOfficialGgufModels(want3B4B, want8B9B, req.BoolFlag, out provMsg);
                        return new IpcResponse
                        {
                            Ok = provOk,
                            Message = provMsg,
                            LlmReport = engine.LlmEngine.GetOverviewReport(),
                            CommsStatus = engine.GetCommsAndAlertsStatus()
                        };

                    case "CDR_DISARM_GGUF_MODEL":
                        string cdrOutPath = req.Value;
                        if (string.IsNullOrWhiteSpace(cdrOutPath) && !string.IsNullOrWhiteSpace(req.Key))
                        {
                            string dir = Path.GetDirectoryName(req.Key) ?? "";
                            string stem = Path.GetFileNameWithoutExtension(req.Key);
                            cdrOutPath = Path.Combine(dir, stem + ".clean.gguf");
                        }
                        string cdrErr;
                        if (!InputSecurityGuard.TryValidateLocalExportFilePath(cdrOutPath, new string[] { ".gguf" }, out cdrErr))
                        {
                            return new IpcResponse { Ok = false, Message = "Invalid CDR output path: " + cdrErr };
                        }
                        string cdrMsg;
                        bool cdrOk = GgufReconScanner.TryDisarmModelToCleanCopy(req.Key, cdrOutPath, out cdrMsg);
                        GgufReconScanReport postCdr = cdrOk
                            ? ((engine.LlmEngine != null && engine.LlmEngine.EmbeddedRuntime != null)
                                ? engine.LlmEngine.EmbeddedRuntime.ScanModelOnly(cdrOutPath)
                                : GgufReconScanner.ScanModel(cdrOutPath))
                            : null;
                        return new IpcResponse
                        {
                            Ok = cdrOk,
                            Message = cdrMsg,
                            ExtraMeta = cdrOk ? cdrOutPath : "",
                            GgufScanReport = postCdr,
                            CommsStatus = engine.GetCommsAndAlertsStatus()
                        };

                    case "ENABLE_EVENT_4688_AUDIT":
                        string audMsg = "Telemetry ingestor unavailable.";
                        bool audOk = engine.TelemetryIngestor != null &&
                            engine.TelemetryIngestor.TryEnableProcessCreationAuditExplicitOptIn(out audMsg);
                        return new IpcResponse
                        {
                            Ok = audOk,
                            Message = audMsg,
                            CommsStatus = engine.GetCommsAndAlertsStatus()
                        };

                    case "GENERATE_FORENSIC_REPORT":
                        string outDir = req.Value;
                        if (string.IsNullOrWhiteSpace(outDir))
                        {
                            outDir = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "reports");
                        }
                        string dirErr;
                        if (!InputSecurityGuard.TryValidateLocalDirectoryPath(outDir, out dirErr))
                        {
                            return new IpcResponse { Ok = false, Message = "Report output folder rejected: " + dirErr };
                        }
                        ForensicGeneratedReportBundle bundle = ForensicReportGenerator.GenerateReport(engine, req.Key, outDir, null);
                        // Strip raw DocxBytes from Named Pipe IPC frame to keep response fast & compact; file paths are returned!
                        ForensicGeneratedReportBundle slim = new ForensicGeneratedReportBundle
                        {
                            IncidentId = bundle.IncidentId,
                            GeneratedUtcIso = bundle.GeneratedUtcIso,
                            DocxFilePath = bundle.DocxFilePath,
                            HtmlFilePath = bundle.HtmlFilePath,
                            PdfFilePath = bundle.PdfFilePath,
                            TranscriptSha512Hex = bundle.TranscriptSha512Hex,
                            MlDsa87SigShort = bundle.MlDsa87SigShort,
                            ExhibitsCount = bundle.ExhibitsCount,
                            StatusSummary = bundle.StatusSummary
                        };
                        return new IpcResponse
                        {
                            Ok = true,
                            Message = bundle.StatusSummary,
                            GeneratedReport = slim
                        };

                    case "SEARCH_HISTORY":
                        DateTime? sLocal = null;
                        DateTime? eLocal = null;
                        DateTime parsedStart;
                        if (!string.IsNullOrEmpty(req.StartIso) && DateTime.TryParse(req.StartIso, out parsedStart))
                            sLocal = parsedStart;
                        DateTime parsedEnd;
                        if (!string.IsNullOrEmpty(req.EndIso) && DateTime.TryParse(req.EndIso, out parsedEnd))
                            eLocal = parsedEnd;
                        int cap = req.Minutes > 0 ? req.Minutes : 1000;
                        List<ConnectionRecord> hits = engine.SearchConnections(new LogSearchCriteria
                        {
                            ProcessOrQuery = req.Key,
                            VerdictFilter = req.Value,
                            ServiceFilter = req.ServiceFilter,
                            DstFilter = req.DstFilter,
                            DomainFilter = req.DomainFilter,
                            DirectionFilter = req.DirFilter,
                            StartLocalInclusive = sLocal,
                            EndLocalInclusive = eLocal,
                            MaxResults = cap
                        });
                        return new IpcResponse
                        {
                            Ok = true,
                            SearchResults = hits
                        };

                    case "GET_THREAT_VAULT_OVERVIEW":
                        if (engine.ThreatVault == null)
                        {
                            return new IpcResponse { Ok = false, Message = "Threat Vault engine unavailable." };
                        }
                        return new IpcResponse
                        {
                            Ok = true,
                            ThreatVaultReport = engine.ThreatVault.BuildOverviewReport()
                        };

                    case "SAVE_THREAT_VAULT_CONFIG":
                        if (engine.ThreatVault == null)
                        {
                            return new IpcResponse { Ok = false, Message = "Threat Vault engine unavailable." };
                        }
                        JavaScriptSerializer tvSer = new JavaScriptSerializer();
                        ThreatVaultSettingsConfig tvCfg = !string.IsNullOrEmpty(req.Value)
                            ? tvSer.Deserialize<ThreatVaultSettingsConfig>(req.Value)
                            : new ThreatVaultSettingsConfig();
                        string tvSaveMsg;
                        bool tvSaveOk = engine.ThreatVault.SaveSettings(tvCfg, out tvSaveMsg);
                        return new IpcResponse
                        {
                            Ok = tvSaveOk,
                            Message = tvSaveMsg,
                            ThreatVaultReport = engine.ThreatVault.BuildOverviewReport()
                        };

                    case "REBUILD_SYSTEM_BASELINE":
                        if (engine.ThreatVault == null)
                        {
                            return new IpcResponse { Ok = false, Message = "Threat Vault engine unavailable." };
                        }
                        engine.ThreatVault.BaselineEngine.ForceRebuildBaselineNow();
                        return new IpcResponse
                        {
                            Ok = true,
                            Message = "Rebuilt and PQC-sealed System, Persistence & Bootsector Baseline.",
                            ThreatVaultReport = engine.ThreatVault.BuildOverviewReport()
                        };

                    case "REGENERATE_TRIPWIRE_FILE":
                        if (engine.ThreatVault == null)
                        {
                            return new IpcResponse { Ok = false, Message = "Threat Vault engine unavailable." };
                        }
                        string regenMsg;
                        bool regenOk = engine.ThreatVault.TripwireAndSandbox.RegenerateTripwire(req.Key, out regenMsg);
                        return new IpcResponse
                        {
                            Ok = regenOk,
                            Message = regenMsg,
                            ThreatVaultReport = engine.ThreatVault.BuildOverviewReport()
                        };

                    case "RESUME_FROZEN_PROCESS":
                        if (engine.ThreatVault == null)
                        {
                            return new IpcResponse { Ok = false, Message = "Threat Vault engine unavailable." };
                        }
                        int resPid;
                        if (!int.TryParse((req.Key ?? "").Trim(), System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out resPid) || resPid <= 4)
                        {
                            return new IpcResponse { Ok = false, Message = "Invalid frozen process PID." };
                        }
                        string resMsg;
                        bool resOk = engine.ThreatVault.TryResumeFrozenProcess(resPid, out resMsg);
                        return new IpcResponse
                        {
                            Ok = resOk,
                            Message = resMsg,
                            ThreatVaultReport = engine.ThreatVault.BuildOverviewReport()
                        };

                    case "TERMINATE_FROZEN_PROCESS":
                        if (engine.ThreatVault == null)
                        {
                            return new IpcResponse { Ok = false, Message = "Threat Vault engine unavailable." };
                        }
                        int termPid;
                        if (!int.TryParse((req.Key ?? "").Trim(), System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out termPid) || termPid <= 4)
                        {
                            return new IpcResponse { Ok = false, Message = "Invalid frozen process PID." };
                        }
                        string termMsg;
                        bool termOk = engine.ThreatVault.TryTerminateFrozenProcess(termPid, out termMsg);
                        return new IpcResponse
                        {
                            Ok = termOk,
                            Message = termMsg,
                            ThreatVaultReport = engine.ThreatVault.BuildOverviewReport()
                        };

                    case "QUARANTINE_FILE_TO_VAULT":
                        if (engine.ThreatVault == null)
                        {
                            return new IpcResponse { Ok = false, Message = "Threat Vault engine unavailable." };
                        }
                        string qPath = (req.Key ?? "").Trim();
                        if (string.IsNullOrEmpty(qPath) || !File.Exists(qPath))
                        {
                            return new IpcResponse { Ok = false, Message = "Target file does not exist on disk." };
                        }
                        if ((File.GetAttributes(qPath) & FileAttributes.ReparsePoint) != 0)
                        {
                            return new IpcResponse { Ok = false, Message = "Refused quarantine: file is a symlink/reparse point." };
                        }
                        FileInfo qFi = new FileInfo(qPath);
                        long maxSingleCapBytes = (long)engine.ThreatVault.GetSettingsSnapshot().MaxSingleSpecimenMb * 1024L * 1024L;
                        if (qFi.Length <= 0)
                        {
                            return new IpcResponse { Ok = false, Message = "Cannot quarantine empty 0-byte file." };
                        }
                        if (qFi.Length > maxSingleCapBytes)
                        {
                            return new IpcResponse
                            {
                                Ok = false,
                                Message = string.Format("Refused quarantine before reading into RAM: file size ({0:0.0} MB) exceeds single-specimen cap ({1} MB).",
                                    qFi.Length / (1024.0 * 1024.0),
                                    maxSingleCapBytes / (1024L * 1024L))
                            };
                        }
                        byte[] qBytes = File.ReadAllBytes(qPath);
                        MalwareVaultSpecimenRecord qSpec;
                        string qMsg;
                        bool qOk = engine.ThreatVault.QuarantineFileOrBytesToVault(
                            qBytes,
                            Path.GetFileName(qPath),
                            qPath,
                            "Manual Quarantine",
                            "",
                            "T1204 · Operator Quarantined Artifact",
                            out qSpec,
                            out qMsg);
                        return new IpcResponse
                        {
                            Ok = qOk,
                            Message = qMsg,
                            ThreatVaultReport = engine.ThreatVault.BuildOverviewReport()
                        };

                    case "REVEAL_VAULT_SPECIMEN_PASSWORD":
                        if (engine.ThreatVault == null)
                        {
                            return new IpcResponse { Ok = false, Message = "Threat Vault engine unavailable." };
                        }
                        string revPwd;
                        string revMsg;
                        bool revOk = engine.ThreatVault.TryRevealSpecimenPasswordAdminOnly(req.Key, out revPwd, out revMsg);
                        return new IpcResponse
                        {
                            Ok = revOk,
                            Message = revMsg,
                            ExtraMeta = revPwd
                        };

                    case "EXPORT_VAULT_SPECIMEN":
                        if (engine.ThreatVault == null)
                        {
                            return new IpcResponse { Ok = false, Message = "Threat Vault engine unavailable." };
                        }
                        string expPath;
                        string expMsg;
                        bool expOk = engine.ThreatVault.ExportPasswordEncryptedSpecimenPackage(req.Key, req.Value, out expPath, out expMsg);
                        return new IpcResponse
                        {
                            Ok = expOk,
                            Message = expMsg,
                            ExtraMeta = expPath
                        };

                    case "DELETE_VAULT_SPECIMEN":
                        if (engine.ThreatVault == null)
                        {
                            return new IpcResponse { Ok = false, Message = "Threat Vault engine unavailable." };
                        }
                        string delMsg;
                        bool delOk = engine.ThreatVault.DeleteSpecimenZeroWipe(req.Key, out delMsg);
                        return new IpcResponse
                        {
                            Ok = delOk,
                            Message = delMsg,
                            ThreatVaultReport = engine.ThreatVault.BuildOverviewReport()
                        };

                    case "ARCHIVE_VAULT_PQC_BUNDLE":
                        if (engine.ThreatVault == null)
                        {
                            return new IpcResponse { Ok = false, Message = "Threat Vault engine unavailable." };
                        }
                        string arcPath;
                        string arcMsg;
                        bool arcOk = engine.ThreatVault.ArchiveToPqcRemoteBundle(req.Key, req.Value, req.BoolFlag, out arcPath, out arcMsg);
                        return new IpcResponse
                        {
                            Ok = arcOk,
                            Message = arcMsg,
                            ExtraMeta = arcPath,
                            ThreatVaultReport = engine.ThreatVault.BuildOverviewReport()
                        };

                    case "RESTORE_VAULT_PQC_BUNDLE":
                        if (engine.ThreatVault == null)
                        {
                            return new IpcResponse { Ok = false, Message = "Threat Vault engine unavailable." };
                        }
                        int restCnt;
                        string restMsg;
                        bool restOk = engine.ThreatVault.RestoreFromPqcRemoteBundle(req.Key, req.Value, out restCnt, out restMsg);
                        return new IpcResponse
                        {
                            Ok = restOk,
                            Message = restMsg,
                            ThreatVaultReport = engine.ThreatVault.BuildOverviewReport()
                        };

                    case "ENABLE_EVENT_4663_AUDIT":
                        if (engine.TelemetryIngestor == null)
                        {
                            return new IpcResponse { Ok = false, Message = "Windows Telemetry Ingestor unavailable." };
                        }
                        string aud63Msg;
                        bool aud63Ok = engine.TelemetryIngestor.TryEnableFileSystemAuditExplicitOptIn(out aud63Msg);
                        return new IpcResponse
                        {
                            Ok = aud63Ok,
                            Message = aud63Msg,
                            ThreatVaultReport = engine.ThreatVault != null ? engine.ThreatVault.BuildOverviewReport() : null
                        };

                    case "EXPORT_WHITEPAPER_REPORT":
                        if (engine.ThreatVault == null)
                        {
                            return new IpcResponse { Ok = false, Message = "Threat Vault engine unavailable." };
                        }
                        string wpPath;
                        string wpMsg;
                        bool wpOk = engine.ThreatVault.ExportWhitePaperMarkdown(req.Key, req.Value, out wpPath, out wpMsg);
                        return new IpcResponse
                        {
                            Ok = wpOk,
                            Message = wpMsg,
                            ExtraMeta = wpPath
                        };

                    // ================================================================================
                    // SUBSCRIPTION ACCOUNTS, ROLES, GRANULAR PERMISSIONS & ADMINISTRATION IPC COMMANDS
                    // ================================================================================
                    case "ACCOUNT_GET_CONTEXT":
                        return new IpcResponse
                        {
                            Ok = true,
                            ActiveAccountContext = engine.AuthorizationEngine != null
                                ? engine.AuthorizationEngine.GetActiveAccountContext(req.AccountSessionToken)
                                : new ActiveAccountContextDto()
                        };

                    case "ACCOUNT_SIGN_IN":
                        if (engine.AuthorizationEngine == null)
                        {
                            return new IpcResponse { Ok = false, Message = "Authorization engine unavailable." };
                        }
                        string issuedSessTok;
                        ActiveAccountContextDto signedCtx;
                        FirstLoginMfaEnrollmentChallengeDto firstLoginChallenge;
                        SecondStepMfaChallengeDto secondStepChallenge;
                        string signErr;
                        bool signOk = engine.AuthorizationEngine.SignInAccount(
                            req.Key,
                            req.Value,
                            req.Extra,
                            req.BoolFlag,
                            out issuedSessTok,
                            out signedCtx,
                            out firstLoginChallenge,
                            out secondStepChallenge,
                            out signErr);
                        return new IpcResponse
                        {
                            Ok = signOk,
                            Message = signOk ? ("Signed in as " + signedCtx.Username + " (" + signedCtx.Role + ").") : signErr,
                            ExtraMeta = issuedSessTok,
                            FirstLoginMfaChallenge = firstLoginChallenge,
                            SecondStepMfaChallenge = secondStepChallenge,
                            ActiveAccountContext = signedCtx ?? engine.AuthorizationEngine.GetActiveAccountContext(req.AccountSessionToken)
                        };

                    case "ACCOUNT_VERIFY_SECOND_STEP_MFA":
                        if (engine.AuthorizationEngine == null)
                        {
                            return new IpcResponse { Ok = false, Message = "Authorization engine unavailable." };
                        }
                        string step2SessTok;
                        ActiveAccountContextDto step2Ctx;
                        string step2Err;
                        bool step2Ok = engine.AuthorizationEngine.VerifySecondStepMfaChallenge(
                            req.Key,        // challengeTicket (WSPCMFA2ND-...)
                            req.Extra,      // 6-digit MFA verification code
                            req.BoolFlag,   // setAsLocalDesktopActiveSession
                            out step2SessTok,
                            out step2Ctx,
                            out step2Err);
                        return new IpcResponse
                        {
                            Ok = step2Ok,
                            Message = step2Ok ? ("Verified MFA and signed in as " + step2Ctx.Username + " (" + step2Ctx.Role + ").") : step2Err,
                            ExtraMeta = step2SessTok,
                            ActiveAccountContext = step2Ctx ?? engine.AuthorizationEngine.GetActiveAccountContext(req.AccountSessionToken)
                        };

                    case "ACCOUNT_LOCK_SESSION":
                        if (engine.AuthorizationEngine == null)
                        {
                            return new IpcResponse { Ok = true, ActiveAccountContext = new ActiveAccountContextDto() };
                        }
                        ActiveAccountContextDto lockedCtx;
                        engine.AuthorizationEngine.LockOrSignOutActiveSession(req.AccountSessionToken, req.BoolFlag, out lockedCtx);
                        return new IpcResponse
                        {
                            Ok = true,
                            Message = "Console session locked.",
                            ActiveAccountContext = lockedCtx
                        };

                    case "ACCOUNT_SEND_MFA_CHANNEL_CODE":
                        if (engine.AuthorizationEngine == null)
                        {
                            return new IpcResponse { Ok = false, Message = "Authorization engine unavailable." };
                        }
                        string mfaCodeSummary;
                        string mfaCodeErr;
                        bool mfaCodeOk = engine.AuthorizationEngine.SendMfaLoginOrEnrollmentChannelCode(
                            req.Key,        // username or first-login enrollment ticket
                            req.BoolFlag,   // true if first-login enrollment ticket
                            req.Extra,      // "EMAIL" or "PHONE"
                            out mfaCodeSummary,
                            out mfaCodeErr);
                        return new IpcResponse
                        {
                            Ok = mfaCodeOk,
                            Message = mfaCodeOk ? mfaCodeSummary : mfaCodeErr
                        };

                    case "ACCOUNT_COMPLETE_FIRST_LOGIN_MFA":
                        if (engine.AuthorizationEngine == null)
                        {
                            return new IpcResponse { Ok = false, Message = "Authorization engine unavailable." };
                        }
                        string firstMfaSessTok;
                        ActiveAccountContextDto firstMfaCtx;
                        string firstMfaErr;
                        bool firstMfaOk = engine.AuthorizationEngine.CompleteFirstLoginMfaEnrollment(
                            req.Key,        // enrollmentTicket
                            req.DirFilter,  // chosenChannel ("TOTP", "EMAIL", "PHONE")
                            req.Extra,      // 6-digit verification code
                            req.BoolFlag,   // setAsLocalDesktopActiveSession
                            out firstMfaSessTok,
                            out firstMfaCtx,
                            out firstMfaErr);
                        return new IpcResponse
                        {
                            Ok = firstMfaOk,
                            Message = firstMfaOk ? ("Completed first-login MFA setup and signed in as " + firstMfaCtx.Username + ".") : firstMfaErr,
                            ExtraMeta = firstMfaSessTok,
                            ActiveAccountContext = firstMfaCtx ?? engine.AuthorizationEngine.GetActiveAccountContext(req.AccountSessionToken)
                        };

                    case "ACCOUNT_SET_OWN_CREDENTIALS":
                        if (engine.AuthorizationEngine == null)
                        {
                            return new IpcResponse { Ok = false, Message = "Authorization engine unavailable." };
                        }
                        string mfaHexOwn;
                        string ownCredMsg;
                        bool ownCredOk = engine.AuthorizationEngine.SetInitialSuperAdminCredentials(
                            req.AccountSessionToken,
                            req.Value,
                            req.BoolFlag,
                            out mfaHexOwn,
                            out ownCredMsg);
                        return new IpcResponse
                        {
                            Ok = ownCredOk,
                            Message = ownCredMsg,
                            ExtraMeta = mfaHexOwn,
                            ActiveAccountContext = engine.AuthorizationEngine.GetActiveAccountContext(req.AccountSessionToken)
                        };

                    case "ACCOUNT_ACCEPT_INVITE":
                        if (engine.AuthorizationEngine == null)
                        {
                            return new IpcResponse { Ok = false, Message = "Authorization engine unavailable." };
                        }
                        SubscriptionAccountRecord acceptedAcc;
                        string accInvMfaHex;
                        string accInvMsg;
                        bool accInvOk = engine.AuthorizationEngine.AcceptInvitation(req.Key, req.Extra, req.Value, out acceptedAcc, out accInvMfaHex, out accInvMsg);
                        return new IpcResponse
                        {
                            Ok = accInvOk,
                            Message = accInvMsg,
                            ExtraMeta = acceptedAcc != null
                                ? (!string.IsNullOrEmpty(accInvMfaHex) ? (acceptedAcc.AccountId + "|" + accInvMfaHex) : acceptedAcc.AccountId)
                                : ""
                        };

                    case "ACCOUNT_REVOKE_SESSION":
                        if (engine.AuthorizationEngine == null)
                        {
                            return new IpcResponse { Ok = false, Message = "Authorization engine unavailable." };
                        }
                        string revSessMsg;
                        bool revSessOk = engine.AuthorizationEngine.RevokeSession(req.AccountSessionToken, req.Key, out revSessMsg);
                        SubscriptionAdminOverviewDto ovAfterRev;
                        string unusedRev;
                        engine.AuthorizationEngine.TryBuildAdminOverview(req.AccountSessionToken, req.Extra, out ovAfterRev, out unusedRev);
                        return new IpcResponse
                        {
                            Ok = revSessOk,
                            Message = revSessMsg,
                            ActiveAccountContext = engine.AuthorizationEngine.GetActiveAccountContext(req.AccountSessionToken),
                            SubscriptionAdminOverview = ovAfterRev
                        };

                    case "ADMIN_GET_OVERVIEW":
                        if (engine.AuthorizationEngine == null)
                        {
                            return new IpcResponse { Ok = false, Message = "Authorization engine unavailable." };
                        }
                        SubscriptionAdminOverviewDto adminOv;
                        string ovDeny;
                        bool ovOk2 = engine.AuthorizationEngine.TryBuildAdminOverview(req.AccountSessionToken, req.Key, out adminOv, out ovDeny);
                        return new IpcResponse
                        {
                            Ok = ovOk2,
                            Message = ovOk2 ? "Loaded Subscription Administration Console." : ovDeny,
                            SubscriptionAdminOverview = adminOv,
                            ActiveAccountContext = engine.AuthorizationEngine.GetActiveAccountContext(req.AccountSessionToken)
                        };

                    case "ADMIN_CREATE_ACCOUNT":
                        if (engine.AuthorizationEngine == null)
                        {
                            return new IpcResponse { Ok = false, Message = "Authorization engine unavailable." };
                        }
                        SubscriptionAccountRecord newAccDto;
                        string newAccMfaHex;
                        string createAccMsg;
                        bool createAccOk = engine.AuthorizationEngine.CreateAccount(
                            req.AccountSessionToken,
                            req.Key,        // username
                            req.Extra,      // displayName
                            req.DomainFilter, // email
                            req.DirFilter,  // role
                            req.Value,      // initialPassword
                            req.BoolFlag,   // enableMfa
                            out newAccDto,
                            out newAccMfaHex,
                            out createAccMsg);
                        SubscriptionAdminOverviewDto ovCreate;
                        string unusedCr;
                        engine.AuthorizationEngine.TryBuildAdminOverview(req.AccountSessionToken, newAccDto != null ? newAccDto.AccountId : null, out ovCreate, out unusedCr);
                        return new IpcResponse
                        {
                            Ok = createAccOk,
                            Message = createAccMsg,
                            ExtraMeta = newAccDto != null ? (newAccDto.AccountId + "|" + newAccMfaHex) : "",
                            SubscriptionAdminOverview = ovCreate,
                            ActiveAccountContext = engine.AuthorizationEngine.GetActiveAccountContext(req.AccountSessionToken)
                        };

                    case "ADMIN_CREATE_INVITE":
                        if (engine.AuthorizationEngine == null)
                        {
                            return new IpcResponse { Ok = false, Message = "Authorization engine unavailable." };
                        }
                        PendingInvitationRecord invDto;
                        string rawInvTok;
                        string invMsg;
                        bool invOk = engine.AuthorizationEngine.CreateInvitation(
                            req.AccountSessionToken,
                            req.Key,        // invitedUsername
                            req.Value,      // invitedEmail
                            req.DirFilter,  // role
                            req.Minutes,    // validHours
                            out invDto,
                            out rawInvTok,
                            out invMsg);
                        SubscriptionAdminOverviewDto ovInv;
                        string unusedInv;
                        engine.AuthorizationEngine.TryBuildAdminOverview(req.AccountSessionToken, req.Extra, out ovInv, out unusedInv);
                        return new IpcResponse
                        {
                            Ok = invOk,
                            Message = invMsg,
                            ExtraMeta = rawInvTok,
                            SubscriptionAdminOverview = ovInv,
                            ActiveAccountContext = engine.AuthorizationEngine.GetActiveAccountContext(req.AccountSessionToken)
                        };

                    case "ADMIN_CANCEL_INVITE":
                        if (engine.AuthorizationEngine == null)
                        {
                            return new IpcResponse { Ok = false, Message = "Authorization engine unavailable." };
                        }
                        string canInvMsg;
                        bool canInvOk = engine.AuthorizationEngine.CancelInvitation(req.AccountSessionToken, req.Key, out canInvMsg);
                        SubscriptionAdminOverviewDto ovCan;
                        string unusedCan;
                        engine.AuthorizationEngine.TryBuildAdminOverview(req.AccountSessionToken, req.Extra, out ovCan, out unusedCan);
                        return new IpcResponse
                        {
                            Ok = canInvOk,
                            Message = canInvMsg,
                            SubscriptionAdminOverview = ovCan,
                            ActiveAccountContext = engine.AuthorizationEngine.GetActiveAccountContext(req.AccountSessionToken)
                        };

                    case "ADMIN_MODIFY_ACCOUNT":
                        if (engine.AuthorizationEngine == null)
                        {
                            return new IpcResponse { Ok = false, Message = "Authorization engine unavailable." };
                        }
                        string modAccMsg;
                        bool modAccOk = engine.AuthorizationEngine.ChangeAccountStatusOrRole(
                            req.AccountSessionToken,
                            req.Key,        // targetAccountId
                            req.Extra,      // newStatusOptional
                            req.DirFilter,  // newRoleOptional
                            req.Value,      // reauthPasswordOptional
                            out modAccMsg);
                        SubscriptionAdminOverviewDto ovMod;
                        string unusedMod;
                        engine.AuthorizationEngine.TryBuildAdminOverview(req.AccountSessionToken, req.Key, out ovMod, out unusedMod);
                        return new IpcResponse
                        {
                            Ok = modAccOk,
                            Message = modAccMsg,
                            SubscriptionAdminOverview = ovMod,
                            ActiveAccountContext = engine.AuthorizationEngine.GetActiveAccountContext(req.AccountSessionToken)
                        };

                    case "ADMIN_TRANSFER_OWNERSHIP":
                        if (engine.AuthorizationEngine == null)
                        {
                            return new IpcResponse { Ok = false, Message = "Authorization engine unavailable." };
                        }
                        string xferMsg;
                        bool xferOk = engine.AuthorizationEngine.TransferSoleSuperAdminOwnership(
                            req.AccountSessionToken,
                            req.Value,      // reauthPassword
                            req.Key,        // targetAccountId
                            req.DirFilter,  // demoteFormerSuperAdminToRole
                            out xferMsg);
                        SubscriptionAdminOverviewDto ovXfer;
                        string unusedXfer;
                        engine.AuthorizationEngine.TryBuildAdminOverview(req.AccountSessionToken, req.Key, out ovXfer, out unusedXfer);
                        return new IpcResponse
                        {
                            Ok = xferOk,
                            Message = xferMsg,
                            SubscriptionAdminOverview = ovXfer,
                            ActiveAccountContext = engine.AuthorizationEngine.GetActiveAccountContext(req.AccountSessionToken)
                        };

                    case "ADMIN_SET_PERMISSION":
                        if (engine.AuthorizationEngine == null)
                        {
                            return new IpcResponse { Ok = false, Message = "Authorization engine unavailable." };
                        }
                        string setPermMsg;
                        bool setPermOk = engine.AuthorizationEngine.SetAccountPermissionRule(
                            req.AccountSessionToken,
                            req.Key,        // targetAccountId
                            req.Value,      // permissionId
                            req.DirFilter,  // verb
                            req.Extra,      // effect (ALLOW / DENY / INHERIT)
                            req.BoolFlag,   // allowTargetToDelegate
                            out setPermMsg);
                        SubscriptionAdminOverviewDto ovPerm;
                        string unusedPerm;
                        engine.AuthorizationEngine.TryBuildAdminOverview(req.AccountSessionToken, req.Key, out ovPerm, out unusedPerm);
                        return new IpcResponse
                        {
                            Ok = setPermOk,
                            Message = setPermMsg,
                            SubscriptionAdminOverview = ovPerm,
                            ActiveAccountContext = engine.AuthorizationEngine.GetActiveAccountContext(req.AccountSessionToken)
                        };

                    case "ADMIN_SAVE_GROUP":
                        if (engine.AuthorizationEngine == null)
                        {
                            return new IpcResponse { Ok = false, Message = "Authorization engine unavailable." };
                        }
                        List<PermissionRuleEntry> grpRules = new List<PermissionRuleEntry>();
                        if (!string.IsNullOrEmpty(req.Value))
                        {
                            JavaScriptSerializer gSer = new JavaScriptSerializer();
                            List<PermissionRuleEntry> parsed = gSer.Deserialize<List<PermissionRuleEntry>>(req.Value);
                            if (parsed != null) grpRules = parsed;
                        }
                        PermissionGroupRecord savedGrp;
                        string grpMsg;
                        bool grpOk = engine.AuthorizationEngine.CreateOrUpdateGroup(
                            req.AccountSessionToken,
                            req.Key,
                            req.Extra,
                            req.DomainFilter,
                            grpRules,
                            out savedGrp,
                            out grpMsg);
                        SubscriptionAdminOverviewDto ovGrp;
                        string unusedGrp;
                        engine.AuthorizationEngine.TryBuildAdminOverview(req.AccountSessionToken, null, out ovGrp, out unusedGrp);
                        return new IpcResponse
                        {
                            Ok = grpOk,
                            Message = grpMsg,
                            ExtraMeta = savedGrp != null ? savedGrp.GroupId : "",
                            SubscriptionAdminOverview = ovGrp,
                            ActiveAccountContext = engine.AuthorizationEngine.GetActiveAccountContext(req.AccountSessionToken)
                        };

                    case "ADMIN_ASSIGN_GROUP":
                        if (engine.AuthorizationEngine == null)
                        {
                            return new IpcResponse { Ok = false, Message = "Authorization engine unavailable." };
                        }
                        string asgMsg;
                        bool asgOk = engine.AuthorizationEngine.AssignAccountToGroup(
                            req.AccountSessionToken,
                            req.Key,        // targetAccountId
                            req.Value,      // groupId
                            req.BoolFlag,   // addMembership
                            out asgMsg);
                        SubscriptionAdminOverviewDto ovAsg;
                        string unusedAsg;
                        engine.AuthorizationEngine.TryBuildAdminOverview(req.AccountSessionToken, req.Key, out ovAsg, out unusedAsg);
                        return new IpcResponse
                        {
                            Ok = asgOk,
                            Message = asgMsg,
                            SubscriptionAdminOverview = ovAsg,
                            ActiveAccountContext = engine.AuthorizationEngine.GetActiveAccountContext(req.AccountSessionToken)
                        };

                    case "ADMIN_CONFIGURE_SECURITY":
                        if (engine.AuthorizationEngine == null)
                        {
                            return new IpcResponse { Ok = false, Message = "Authorization engine unavailable." };
                        }
                        string secPolMsg;
                        bool secPolOk = engine.AuthorizationEngine.ConfigureSecurityPolicy(
                            req.AccountSessionToken,
                            req.BoolFlag,
                            string.Equals(req.Extra, "ALL_USERS_MFA", StringComparison.OrdinalIgnoreCase),
                            req.Minutes == 1,
                            out secPolMsg);
                        SubscriptionAdminOverviewDto ovSec;
                        string unusedSec;
                        engine.AuthorizationEngine.TryBuildAdminOverview(req.AccountSessionToken, null, out ovSec, out unusedSec);
                        return new IpcResponse
                        {
                            Ok = secPolOk,
                            Message = secPolMsg,
                            SubscriptionAdminOverview = ovSec,
                            ActiveAccountContext = engine.AuthorizationEngine.GetActiveAccountContext(req.AccountSessionToken)
                        };

                    case "ADMIN_CONFIGURE_ACCOUNT_MFA_CHANNELS":
                        if (engine.AuthorizationEngine == null)
                        {
                            return new IpcResponse { Ok = false, Message = "Authorization engine unavailable." };
                        }
                        bool? reqMfaOpt = null;
                        if (req.Minutes == 1) reqMfaOpt = true;
                        else if (req.Minutes == 2) reqMfaOpt = false;
                        string mfaChMsg;
                        bool mfaChOk = engine.AuthorizationEngine.AdminConfigureAccountMfaAndVerifiedChannels(
                            req.AccountSessionToken,
                            req.Value,          // callerReauthPassword
                            callerPipeWindowsSid,
                            req.Key,            // targetAccountId
                            reqMfaOpt,
                            req.DomainFilter,   // emailOptional
                            string.Equals(req.DirFilter, "TEST_EMAIL", StringComparison.OrdinalIgnoreCase) || string.Equals(req.DirFilter, "TEST_BOTH", StringComparison.OrdinalIgnoreCase),
                            req.Extra,          // phoneOptional
                            string.Equals(req.DirFilter, "TEST_PHONE", StringComparison.OrdinalIgnoreCase) || string.Equals(req.DirFilter, "TEST_BOTH", StringComparison.OrdinalIgnoreCase),
                            out mfaChMsg);
                        SubscriptionAdminOverviewDto ovMfaCh;
                        string unusedMfaCh;
                        engine.AuthorizationEngine.TryBuildAdminOverview(req.AccountSessionToken, req.Key, out ovMfaCh, out unusedMfaCh);
                        return new IpcResponse
                        {
                            Ok = mfaChOk,
                            Message = mfaChMsg,
                            SubscriptionAdminOverview = ovMfaCh,
                            ActiveAccountContext = engine.AuthorizationEngine.GetActiveAccountContext(req.AccountSessionToken)
                        };

                    case "ADMIN_EXECUTE_DOWNGRADE":
                        if (engine.AuthorizationEngine == null)
                        {
                            return new IpcResponse { Ok = false, Message = "Authorization engine unavailable." };
                        }
                        List<string> retainSubIds = null;
                        if (!string.IsNullOrWhiteSpace(req.Extra))
                        {
                            retainSubIds = new List<string>();
                            string[] split = req.Extra.Split(new char[] { ',' }, StringSplitOptions.RemoveEmptyEntries);
                            for (int i = 0; i < split.Length; i++) retainSubIds.Add(split[i].Trim());
                        }
                        string dgMsg;
                        bool dgOk = engine.AuthorizationEngine.ExecuteControlledPlanDowngrade(
                            req.AccountSessionToken,
                            req.Value,      // reauthPassword
                            req.Minutes,    // targetTierLevel
                            req.Key,        // retainedSuperAdminAccountId
                            retainSubIds,
                            out dgMsg);
                        SubscriptionAdminOverviewDto ovDg;
                        string unusedDg;
                        engine.AuthorizationEngine.TryBuildAdminOverview(req.AccountSessionToken, null, out ovDg, out unusedDg);
                        return new IpcResponse
                        {
                            Ok = dgOk,
                            Message = dgMsg,
                            SubscriptionAdminOverview = ovDg,
                            ActiveAccountContext = engine.AuthorizationEngine.GetActiveAccountContext(req.AccountSessionToken)
                        };

                    case "ADMIN_GET_LOGGING_GOVERNANCE":
                        if (engine.AuthorizationEngine != null)
                        {
                            string denyLogView;
                            if (!engine.AuthorizationEngine.AuthorizeLoggingGovernance(req.AccountSessionToken, false, null, out denyLogView))
                            {
                                return new IpcResponse
                                {
                                    Ok = false,
                                    Message = denyLogView,
                                    ActiveAccountContext = engine.AuthorizationEngine.GetActiveAccountContext(req.AccountSessionToken)
                                };
                            }
                        }
                        SoftwareLogsOverviewReport admLogRep = engine.GetSoftwareLogsOverview(req.Key, 300);
                        return new IpcResponse
                        {
                            Ok = true,
                            SoftwareLogsReport = admLogRep,
                            Message = admLogRep != null ? admLogRep.TotalFootprintSummary : "Loaded Logging Governance."
                        };

                    case "ADMIN_SAVE_LOGGING_GOVERNANCE":
                        if (engine.AuthorizationEngine != null)
                        {
                            string denyLogSave;
                            if (!engine.AuthorizationEngine.AuthorizeLoggingGovernance(req.AccountSessionToken, true, "ADMIN_SAVE_LOGGING_GOVERNANCE", out denyLogSave))
                            {
                                return new IpcResponse
                                {
                                    Ok = false,
                                    Message = denyLogSave,
                                    ActiveAccountContext = engine.AuthorizationEngine.GetActiveAccountContext(req.AccountSessionToken)
                                };
                            }
                        }
                        JavaScriptSerializer admLogSer = new JavaScriptSerializer();
                        SoftwareLogPolicyConfig admNextPol = !string.IsNullOrWhiteSpace(req.Value)
                            ? admLogSer.Deserialize<SoftwareLogPolicyConfig>(req.Value)
                            : new SoftwareLogPolicyConfig();
                        SoftwareLogsOverviewReport admSavedRep;
                        string admSaveMsg;
                        bool admSaveOk = engine.TrySaveSoftwareLogPolicyValidated(admNextPol, req.Key, out admSavedRep, out admSaveMsg);
                        SubscriptionAdminOverviewDto ovAfterLogSave = null;
                        if (engine.AuthorizationEngine != null)
                        {
                            string ignoreOv1;
                            engine.AuthorizationEngine.TryBuildAdminOverview(req.AccountSessionToken, null, out ovAfterLogSave, out ignoreOv1);
                        }
                        return new IpcResponse
                        {
                            Ok = admSaveOk,
                            Message = admSaveMsg,
                            SoftwareLogsReport = admSavedRep,
                            SubscriptionAdminOverview = ovAfterLogSave
                        };

                    case "ADMIN_ROTATE_LOGS_NOW":
                        if (engine.AuthorizationEngine != null)
                        {
                            string denyAdmRot;
                            if (!engine.AuthorizationEngine.AuthorizeLoggingGovernance(req.AccountSessionToken, true, "ADMIN_ROTATE_LOGS_NOW", out denyAdmRot))
                            {
                                return new IpcResponse
                                {
                                    Ok = false,
                                    Message = denyAdmRot,
                                    ActiveAccountContext = engine.AuthorizationEngine.GetActiveAccountContext(req.AccountSessionToken)
                                };
                            }
                        }
                        string admRotMsg;
                        SoftwareLogsOverviewReport admRotRep = engine.RotateSoftwareLogsNow(req.Key, out admRotMsg);
                        SubscriptionAdminOverviewDto ovAfterRot = null;
                        if (engine.AuthorizationEngine != null)
                        {
                            string ignoreOv2;
                            engine.AuthorizationEngine.TryBuildAdminOverview(req.AccountSessionToken, null, out ovAfterRot, out ignoreOv2);
                        }
                        return new IpcResponse
                        {
                            Ok = true,
                            Message = admRotMsg,
                            SoftwareLogsReport = admRotRep,
                            SubscriptionAdminOverview = ovAfterRot
                        };

                    case "ADMIN_GENERATE_REMOTE_LOG_PQC_KEYS":
                        if (engine.AuthorizationEngine != null)
                        {
                            string denyKeyGen;
                            if (!engine.AuthorizationEngine.AuthorizeLoggingGovernance(req.AccountSessionToken, true, "ADMIN_GENERATE_REMOTE_LOG_PQC_KEYS", out denyKeyGen))
                            {
                                return new IpcResponse
                                {
                                    Ok = false,
                                    Message = denyKeyGen,
                                    ActiveAccountContext = engine.AuthorizationEngine.GetActiveAccountContext(req.AccountSessionToken)
                                };
                            }
                        }
                        if (engine.PqcLogForwarder == null)
                        {
                            return new IpcResponse { Ok = false, Message = "PQC+PFS remote log forwarder unavailable." };
                        }
                        string genKemPub, genXPub, genMsg;
                        bool genOk = engine.PqcLogForwarder.GenerateAndExportReceiverKeyBundle(req.Value, out genKemPub, out genXPub, out genMsg);
                        return new IpcResponse
                        {
                            Ok = genOk,
                            Message = genMsg,
                            ExtraMeta = genOk ? (genKemPub + "|" + genXPub) : "",
                            SoftwareLogsReport = engine.GetSoftwareLogsOverview(req.Key, 300)
                        };

                    case "ADMIN_TEST_REMOTE_LOG_PQC_PFS":
                        if (engine.AuthorizationEngine != null)
                        {
                            string denyProbe;
                            if (!engine.AuthorizationEngine.AuthorizeLoggingGovernance(req.AccountSessionToken, true, "ADMIN_TEST_REMOTE_LOG_PQC_PFS", out denyProbe))
                            {
                                return new IpcResponse
                                {
                                    Ok = false,
                                    Message = denyProbe,
                                    ActiveAccountContext = engine.AuthorizationEngine.GetActiveAccountContext(req.AccountSessionToken)
                                };
                            }
                        }
                        if (engine.PqcLogForwarder == null)
                        {
                            return new IpcResponse { Ok = false, Message = "PQC+PFS remote log forwarder unavailable." };
                        }
                        SoftwareLogPolicyConfig probePol = null;
                        if (!string.IsNullOrWhiteSpace(req.Value))
                        {
                            JavaScriptSerializer prSer = new JavaScriptSerializer();
                            probePol = prSer.Deserialize<SoftwareLogPolicyConfig>(req.Value);
                        }
                        string probeDiag;
                        bool probeOk = engine.PqcLogForwarder.TestRemoteConnectionNow(probePol, false, out probeDiag);
                        return new IpcResponse
                        {
                            Ok = probeOk,
                            Message = probeDiag,
                            SoftwareLogsReport = engine.GetSoftwareLogsOverview(req.Key, 300)
                        };

                    case "BILLING_PROCESS_EVENT":
                        if (engine.AuthorizationEngine == null)
                        {
                            return new IpcResponse { Ok = false, Message = "Authorization engine unavailable." };
                        }
                        DateTime? paidThru = null;
                        DateTime parsedPt;
                        if (!string.IsNullOrWhiteSpace(req.EndIso) &&
                            DateTime.TryParse(req.EndIso.Trim(), System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.RoundtripKind, out parsedPt))
                        {
                            paidThru = parsedPt.ToUniversalTime();
                        }
                        List<string> retainBillingIds = null;
                        if (!string.IsNullOrWhiteSpace(req.DomainFilter))
                        {
                            retainBillingIds = new List<string>();
                            string[] spB = req.DomainFilter.Split(new char[] { ',' }, StringSplitOptions.RemoveEmptyEntries);
                            for (int i = 0; i < spB.Length; i++) retainBillingIds.Add(spB[i].Trim());
                        }
                        string billMsg;
                        bool billOk = engine.AuthorizationEngine.ProcessProviderBillingEventIdempotent(
                            req.AccountSessionToken,
                            req.Key,            // providerEventId
                            req.ServiceFilter,  // providerName
                            req.Extra,          // eventType
                            req.Minutes,        // newPlanTierLevel
                            req.DirFilter,      // billingCycle
                            req.Value,          // resultingBillingState
                            paidThru,
                            req.DstFilter,      // retainedSuperAdminIdForDowngrade
                            retainBillingIds,
                            out billMsg);
                        return new IpcResponse
                        {
                            Ok = billOk,
                            Message = billMsg,
                            ActiveAccountContext = engine.AuthorizationEngine.GetActiveAccountContext(req.AccountSessionToken)
                        };

                    case "PLATFORM_OWNER_AUTH":
                        if (engine.AuthorizationEngine == null)
                        {
                            return new IpcResponse { Ok = false, Message = "Authorization engine unavailable." };
                        }
                        string poTok;
                        string poMsg;
                        bool poOk = engine.AuthorizationEngine.EstablishPlatformOwnerSession(req.AccountSessionToken, out poTok, out poMsg);
                        return new IpcResponse
                        {
                            Ok = poOk,
                            Message = poMsg,
                            ExtraMeta = poTok
                        };

                    case "ACCOUNT_STAGE_INITIAL_SETUP":
                        if (engine.AuthorizationEngine == null)
                        {
                            return new IpcResponse { Ok = false, Message = "Authorization engine unavailable." };
                        }
                        string stgSuperUser;
                        string stg120Key;
                        string stgMfaHex;
                        string stgSampleTotp;
                        string stgMsg;
                        bool stgOk = engine.AuthorizationEngine.GeneratePendingInitialSuperAdminSetupSecrets(
                            out stgSuperUser,
                            out stg120Key,
                            out stgMfaHex,
                            out stgSampleTotp,
                            out stgMsg);
                        return new IpcResponse
                        {
                            Ok = stgOk,
                            Message = stgMsg,
                            ExtraMeta = stgOk ? (stg120Key + "|" + stgMfaHex + "|" + stgSampleTotp + "|" + stgSuperUser) : "",
                            ActiveAccountContext = engine.AuthorizationEngine.GetActiveAccountContext(req.AccountSessionToken)
                        };

                    case "ACCOUNT_COMPLETE_INITIAL_SETUP":
                        if (engine.AuthorizationEngine == null)
                        {
                            return new IpcResponse { Ok = false, Message = "Authorization engine unavailable." };
                        }
                        string initVerifiedSid = callerPipeWindowsSid;
                        string initVerifiedName = callerPipeWindowsName;
                        if (req.Minutes == 1 && string.IsNullOrEmpty(initVerifiedSid))
                        {
                            if (!string.IsNullOrEmpty(req.CredUiBufferBase64))
                            {
                                string sErr;
                                AdminPrivilegeGuard.ValidatePackedCredUiBufferForOsSso(req.CredUiPackage, req.CredUiBufferBase64, callerPipeWindowsName, out initVerifiedSid, out initVerifiedName, out sErr);
                            }
                            else if (!string.IsNullOrEmpty(req.AdminUser) && !string.IsNullOrEmpty(req.AdminPassword))
                            {
                                string sErr;
                                AdminPrivilegeGuard.ValidateWindowsOsUserCredentialsForSso(req.AdminUser, req.AdminDomain, req.AdminPassword, out initVerifiedSid, out initVerifiedName, out sErr);
                            }
                        }
                        string initSessTok;
                        ActiveAccountContextDto initCtx;
                        string initSetupMsg;
                        bool initSetupOk = engine.AuthorizationEngine.CompleteInitialSuperAdminSetup(
                            req.Key,                // chosenUsernameOptional
                            req.Value,              // newPassword
                            req.BoolFlag,           // acknowledgedRecoveryKeySaved checkbox!
                            req.Extra,              // mfaCodeOptional
                            req.Minutes == 1,       // linkCallerWindowsOsSso
                            initVerifiedSid,
                            initVerifiedName,
                            true,
                            out initSessTok,
                            out initCtx,
                            out initSetupMsg);
                        return new IpcResponse
                        {
                            Ok = initSetupOk,
                            Message = initSetupMsg,
                            ExtraMeta = initSessTok,
                            ActiveAccountContext = initCtx ?? engine.AuthorizationEngine.GetActiveAccountContext(req.AccountSessionToken)
                        };

                    case "ACCOUNT_SIGN_IN_WINDOWS_SSO":
                        if (engine.AuthorizationEngine == null)
                        {
                            return new IpcResponse { Ok = false, Message = "Authorization engine unavailable." };
                        }
                        string ssoMode = (req.DomainFilter ?? "").Trim().ToUpperInvariant();
                        string ssoSid = callerPipeWindowsSid;
                        string ssoName = callerPipeWindowsName;
                        if (string.Equals(ssoMode, "REQUIRE_WINDOWS_PASSWORD", StringComparison.Ordinal))
                        {
                            if (string.IsNullOrEmpty(req.AdminUser) ||
                                string.IsNullOrEmpty(req.AdminPassword) ||
                                req.AdminPassword.StartsWith("@@", StringComparison.Ordinal))
                            {
                                return new IpcResponse { Ok = false, Message = "Windows Login Password is required." };
                            }
                            string ssoPwErr;
                            bool pwVerified = AdminPrivilegeGuard.ValidateWindowsOsUserCredentialsForSso(
                                req.AdminUser, req.AdminDomain, req.AdminPassword, out ssoSid, out ssoName, out ssoPwErr);
                            if (!pwVerified && !string.IsNullOrEmpty(req.CredUiBufferBase64))
                            {
                                string ssoFallbackErr;
                                pwVerified = AdminPrivilegeGuard.ValidatePackedCredUiBufferForOsSso(
                                    req.CredUiPackage, req.CredUiBufferBase64, callerPipeWindowsName, out ssoSid, out ssoName, out ssoFallbackErr);
                            }
                            if (!pwVerified)
                            {
                                string mappedErr;
                                engine.AuthorizationEngine.RecordWindowsOsSsoVerificationFailure(
                                    req.Key, callerPipeWindowsSid, callerPipeWindowsName, ssoPwErr ?? "Invalid Windows Login Password.", out mappedErr);
                                return new IpcResponse
                                {
                                    Ok = false,
                                    Message = mappedErr,
                                    ActiveAccountContext = engine.AuthorizationEngine.GetActiveAccountContext(req.AccountSessionToken)
                                };
                            }
                        }
                        else if (string.Equals(ssoMode, "REQUIRE_WINDOWS_HELLO_PIN", StringComparison.Ordinal))
                        {
                            if (string.IsNullOrEmpty(req.CredUiBufferBase64))
                            {
                                return new IpcResponse { Ok = false, Message = "Windows Hello PIN verification is required." };
                            }
                            string ssoPinErr;
                            if (!AdminPrivilegeGuard.ValidatePackedCredUiBufferForOsSso(
                                req.CredUiPackage, req.CredUiBufferBase64, callerPipeWindowsName, out ssoSid, out ssoName, out ssoPinErr))
                            {
                                string mappedPinErr;
                                engine.AuthorizationEngine.RecordWindowsOsSsoVerificationFailure(
                                    req.Key, callerPipeWindowsSid, callerPipeWindowsName, ssoPinErr ?? "Incorrect Windows Hello PIN.", out mappedPinErr);
                                return new IpcResponse
                                {
                                    Ok = false,
                                    Message = mappedPinErr,
                                    ActiveAccountContext = engine.AuthorizationEngine.GetActiveAccountContext(req.AccountSessionToken)
                                };
                            }
                        }
                        else if (!string.IsNullOrEmpty(req.CredUiBufferBase64))
                        {
                            string ssoBufErr;
                            if (!AdminPrivilegeGuard.ValidatePackedCredUiBufferForOsSso(req.CredUiPackage, req.CredUiBufferBase64, callerPipeWindowsName, out ssoSid, out ssoName, out ssoBufErr))
                            {
                                string mappedBufErr;
                                engine.AuthorizationEngine.RecordWindowsOsSsoVerificationFailure(
                                    req.Key, callerPipeWindowsSid, callerPipeWindowsName, ssoBufErr ?? "Windows OS Single Sign-On verification failed.", out mappedBufErr);
                                return new IpcResponse
                                {
                                    Ok = false,
                                    Message = mappedBufErr,
                                    ActiveAccountContext = engine.AuthorizationEngine.GetActiveAccountContext(req.AccountSessionToken)
                                };
                            }
                        }
                        else if (!string.IsNullOrEmpty(req.AdminUser) && !string.IsNullOrEmpty(req.AdminPassword))
                        {
                            string ssoPwErr;
                            if (!AdminPrivilegeGuard.ValidateWindowsOsUserCredentialsForSso(req.AdminUser, req.AdminDomain, req.AdminPassword, out ssoSid, out ssoName, out ssoPwErr))
                            {
                                string mappedCredErr;
                                engine.AuthorizationEngine.RecordWindowsOsSsoVerificationFailure(
                                    req.Key, callerPipeWindowsSid, callerPipeWindowsName, ssoPwErr ?? "Windows OS Single Sign-On verification failed.", out mappedCredErr);
                                return new IpcResponse
                                {
                                    Ok = false,
                                    Message = mappedCredErr,
                                    ActiveAccountContext = engine.AuthorizationEngine.GetActiveAccountContext(req.AccountSessionToken)
                                };
                            }
                        }
                        string ssoIssuedTok;
                        ActiveAccountContextDto ssoCtx;
                        FirstLoginMfaEnrollmentChallengeDto ssoFirstLoginMfa;
                        SecondStepMfaChallengeDto ssoSecondStepMfa;
                        string ssoErr;
                        bool ssoOk = engine.AuthorizationEngine.SignInWithWindowsOsSso(
                            req.Key,        // usernameOptional
                            ssoSid,
                            ssoName,
                            req.Extra,      // mfaCodeOptional
                            req.BoolFlag,   // setAsLocalDesktopActiveSession
                            out ssoIssuedTok,
                            out ssoCtx,
                            out ssoFirstLoginMfa,
                            out ssoSecondStepMfa,
                            out ssoErr);
                        return new IpcResponse
                        {
                            Ok = ssoOk,
                            Message = ssoOk ? ("Signed in via Windows OS Single Sign-On as " + ssoCtx.Username + " (" + ssoCtx.Role + ").") : ssoErr,
                            ExtraMeta = ssoIssuedTok,
                            FirstLoginMfaChallenge = ssoFirstLoginMfa,
                            SecondStepMfaChallenge = ssoSecondStepMfa,
                            ActiveAccountContext = ssoCtx ?? engine.AuthorizationEngine.GetActiveAccountContext(req.AccountSessionToken)
                        };

                    case "ACCOUNT_LINK_WINDOWS_SSO":
                        if (engine.AuthorizationEngine == null)
                        {
                            return new IpcResponse { Ok = false, Message = "Authorization engine unavailable." };
                        }
                        string targetLinkSid = callerPipeWindowsSid;
                        string targetLinkName = callerPipeWindowsName;
                        if (!req.BoolFlag)
                        {
                            if (!string.IsNullOrEmpty(req.CredUiBufferBase64))
                            {
                                string lkErr;
                                if (!AdminPrivilegeGuard.ValidatePackedCredUiBufferForOsSso(req.CredUiPackage, req.CredUiBufferBase64, callerPipeWindowsName, out targetLinkSid, out targetLinkName, out lkErr))
                                {
                                    return new IpcResponse { Ok = false, Message = lkErr ?? "Windows OS identity verification failed." };
                                }
                            }
                            else if (!string.IsNullOrEmpty(req.AdminUser) && !string.IsNullOrEmpty(req.AdminPassword))
                            {
                                string lkErr;
                                if (!AdminPrivilegeGuard.ValidateWindowsOsUserCredentialsForSso(req.AdminUser, req.AdminDomain, req.AdminPassword, out targetLinkSid, out targetLinkName, out lkErr))
                                {
                                    return new IpcResponse { Ok = false, Message = lkErr ?? "Windows OS identity verification failed." };
                                }
                            }
                        }
                        string linkMsg;
                        bool linkOk = engine.AuthorizationEngine.LinkOrUnlinkWindowsOsSso(
                            req.AccountSessionToken,
                            req.Value,          // callerReauthPassword
                            callerPipeWindowsSid,
                            req.Key,            // targetAccountIdOptional
                            targetLinkSid,
                            targetLinkName,
                            req.BoolFlag,       // unlink
                            out linkMsg);
                        SubscriptionAdminOverviewDto ovLink;
                        string unusedLk;
                        engine.AuthorizationEngine.TryBuildAdminOverview(req.AccountSessionToken, req.Key, out ovLink, out unusedLk);
                        return new IpcResponse
                        {
                            Ok = linkOk,
                            Message = linkMsg,
                            SubscriptionAdminOverview = ovLink,
                            ActiveAccountContext = engine.AuthorizationEngine.GetActiveAccountContext(req.AccountSessionToken)
                        };

                    case "ACCOUNT_SET_OR_RESET_PASSWORD":
                        if (engine.AuthorizationEngine == null)
                        {
                            return new IpcResponse { Ok = false, Message = "Authorization engine unavailable." };
                        }
                        string refreshedSelfTok;
                        string resetPwMsg;
                        bool resetPwOk = engine.AuthorizationEngine.AdminOrSelfSetAccountPassword(
                            req.AccountSessionToken,
                            req.Extra,          // callerReauthPassword
                            callerPipeWindowsSid,
                            req.Key,            // targetAccountIdOptional
                            req.Value,          // newPassword
                            out refreshedSelfTok,
                            out resetPwMsg);
                        string effTokAfterReset = !string.IsNullOrEmpty(refreshedSelfTok) ? refreshedSelfTok : req.AccountSessionToken;
                        SubscriptionAdminOverviewDto ovPw;
                        string unusedPw;
                        engine.AuthorizationEngine.TryBuildAdminOverview(effTokAfterReset, req.Key, out ovPw, out unusedPw);
                        return new IpcResponse
                        {
                            Ok = resetPwOk,
                            Message = resetPwMsg,
                            ExtraMeta = refreshedSelfTok,
                            SubscriptionAdminOverview = ovPw,
                            ActiveAccountContext = engine.AuthorizationEngine.GetActiveAccountContext(effTokAfterReset)
                        };

                    case "ADMIN_REENABLE_LOCKED_ACCOUNT":
                        if (engine.AuthorizationEngine == null)
                        {
                            return new IpcResponse { Ok = false, Message = "Authorization engine unavailable." };
                        }
                        string reenableMsg;
                        bool reenableOk = engine.AuthorizationEngine.ReEnableBruteForceDisabledAccount(
                            req.AccountSessionToken,
                            req.Value,          // callerReauthPassword
                            callerPipeWindowsSid,
                            req.Key,            // targetAccountId
                            out reenableMsg);
                        SubscriptionAdminOverviewDto ovReen;
                        string unusedReen;
                        engine.AuthorizationEngine.TryBuildAdminOverview(req.AccountSessionToken, req.Key, out ovReen, out unusedReen);
                        return new IpcResponse
                        {
                            Ok = reenableOk,
                            Message = reenableMsg,
                            SubscriptionAdminOverview = ovReen,
                            ActiveAccountContext = engine.AuthorizationEngine.GetActiveAccountContext(req.AccountSessionToken)
                        };

                    case "ACCOUNT_CONFIGURE_RECOVERY_CHANNELS":
                        if (engine.AuthorizationEngine == null)
                        {
                            return new IpcResponse { Ok = false, Message = "Authorization engine unavailable." };
                        }
                        string chMsg;
                        bool chOk = engine.AuthorizationEngine.ConfigureAccountRecoveryChannels(
                            req.AccountSessionToken,
                            req.Value,              // callerReauthPassword
                            callerPipeWindowsSid,
                            req.Key,                // targetAccountIdOptional
                            req.DomainFilter,       // emailAddressOptional
                            req.BoolFlag,           // markEmailVerified
                            req.DstFilter,          // linkedDiscordUserIdOptional
                            req.ServiceFilter,      // linkedDiscordChannelIdOptional
                            req.Minutes == 1,       // enableDiscordRecovery
                            out chMsg);
                        SubscriptionAdminOverviewDto ovCh;
                        string unusedCh;
                        engine.AuthorizationEngine.TryBuildAdminOverview(req.AccountSessionToken, req.Key, out ovCh, out unusedCh);
                        return new IpcResponse
                        {
                            Ok = chOk,
                            Message = chMsg,
                            SubscriptionAdminOverview = ovCh,
                            ActiveAccountContext = engine.AuthorizationEngine.GetActiveAccountContext(req.AccountSessionToken)
                        };

                    case "ACCOUNT_BEGIN_MFA_ENROLLMENT":
                        if (engine.AuthorizationEngine == null)
                        {
                            return new IpcResponse { Ok = false, Message = "Authorization engine unavailable." };
                        }
                        string mfaAccUser, mfaB32, mfaManual, mfaOtpUri, mfaStgMsg;
                        bool mfaCurOn;
                        bool mfaStgOk = engine.AuthorizationEngine.BeginAuthenticatorMfaEnrollment(
                            req.AccountSessionToken,
                            out mfaAccUser,
                            out mfaB32,
                            out mfaManual,
                            out mfaOtpUri,
                            out mfaCurOn,
                            out mfaStgMsg);
                        return new IpcResponse
                        {
                            Ok = mfaStgOk,
                            Message = mfaStgMsg,
                            ExtraMeta = mfaStgOk ? (mfaAccUser + "|" + mfaB32 + "|" + mfaManual + "|" + (mfaCurOn ? "1" : "0") + "|" + mfaOtpUri) : "",
                            ActiveAccountContext = engine.AuthorizationEngine.GetActiveAccountContext(req.AccountSessionToken)
                        };

                    case "ACCOUNT_CONFIRM_OR_DISABLE_MFA":
                        if (engine.AuthorizationEngine == null)
                        {
                            return new IpcResponse { Ok = false, Message = "Authorization engine unavailable." };
                        }
                        string mfaReauthSid = callerPipeWindowsSid;
                        string mfaReauthName = callerPipeWindowsName;
                        if (!string.IsNullOrEmpty(req.CredUiBufferBase64))
                        {
                            string mfaCredErr;
                            if (!AdminPrivilegeGuard.ValidatePackedCredUiBufferForOsSso(req.CredUiPackage, req.CredUiBufferBase64, callerPipeWindowsName, out mfaReauthSid, out mfaReauthName, out mfaCredErr))
                            {
                                return new IpcResponse { Ok = false, Message = mfaCredErr ?? "Windows PIN verification failed." };
                            }
                        }
                        ActiveAccountContextDto mfaUpdCtx;
                        string mfaUpdMsg;
                        bool mfaUpdOk = engine.AuthorizationEngine.ConfirmOrDisableAuthenticatorMfa(
                            req.AccountSessionToken,
                            req.Value,          // callerReauthPassword (optional if linked Windows SID matches)
                            mfaReauthSid,
                            req.BoolFlag,       // enableMfa (true = verify 6-digit code & enable; false = disable)
                            req.Extra,          // 6-digit code from Microsoft/Google Authenticator
                            out mfaUpdCtx,
                            out mfaUpdMsg);
                        SubscriptionAdminOverviewDto ovMfa;
                        string unusedMfa;
                        engine.AuthorizationEngine.TryBuildAdminOverview(req.AccountSessionToken, null, out ovMfa, out unusedMfa);
                        return new IpcResponse
                        {
                            Ok = mfaUpdOk,
                            Message = mfaUpdMsg,
                            SubscriptionAdminOverview = ovMfa,
                            ActiveAccountContext = mfaUpdCtx ?? engine.AuthorizationEngine.GetActiveAccountContext(req.AccountSessionToken)
                        };

                    case "ACCOUNT_REQUEST_RECOVERY_TOKEN":
                        if (engine.AuthorizationEngine == null)
                        {
                            return new IpcResponse { Ok = false, Message = "Authorization engine unavailable." };
                        }
                        string delivMsg;
                        string recReqErr;
                        bool recReqOk = engine.AuthorizationEngine.RequestAccountPasswordRecoveryToken(
                            req.Key,        // usernameOrEmail
                            req.Extra,      // channel ("EMAIL" or "DISCORD")
                            out delivMsg,
                            out recReqErr);
                        return new IpcResponse
                        {
                            Ok = recReqOk,
                            Message = recReqOk ? delivMsg : recReqErr
                        };

                    case "ACCOUNT_REDEEM_RECOVERY_TOKEN":
                        if (engine.AuthorizationEngine == null)
                        {
                            return new IpcResponse { Ok = false, Message = "Authorization engine unavailable." };
                        }
                        string redeemMsg;
                        bool redeemOk = engine.AuthorizationEngine.RedeemAccountPasswordRecoveryToken(
                            req.Key,        // usernameOrEmail
                            req.Extra,      // rawRecoveryToken
                            req.Value,      // newPassword
                            out redeemMsg);
                        return new IpcResponse
                        {
                            Ok = redeemOk,
                            Message = redeemMsg
                        };

                    case "ACCOUNT_EMERGENCY_LICENSE_RECOVERY":
                        if (engine.AuthorizationEngine == null)
                        {
                            return new IpcResponse { Ok = false, Message = "Authorization engine unavailable." };
                        }
                        string emgRecMsg;
                        bool emgRecOk = engine.AuthorizationEngine.EmergencyLicenseAndOwnershipPasswordRecovery(
                            req.Key,            // targetUsername
                            req.DomainFilter,   // customerId
                            req.Value,          // activeLicenseKeyOrBundle
                            req.Extra,          // superAdmin120LetterEcRecoveryKey
                            req.AdminPassword,  // newPassword
                            out emgRecMsg);
                        return new IpcResponse
                        {
                            Ok = emgRecOk,
                            Message = emgRecMsg
                        };

                    case "PLATFORM_RESTRICT_MODULE":
                        if (engine.AuthorizationEngine == null)
                        {
                            return new IpcResponse { Ok = false, Message = "Authorization engine unavailable." };
                        }
                        string pmMsg;
                        bool pmOk = engine.AuthorizationEngine.SetPlatformOwnerGlobalModuleRestriction(req.AccountSessionToken, req.Key, req.BoolFlag, out pmMsg);
                        return new IpcResponse
                        {
                            Ok = pmOk,
                            Message = pmMsg
                        };

                    default:
                        return new IpcResponse { Ok = false, Message = "Unknown command: " + req.Command };
                }
            }
            catch (Exception ex)
            {
                try
                {
                    if (engine != null && engine.LogStore != null)
                    {
                        engine.LogStore.AppendAppError(
                            "ipc-server",
                            string.Format("IPC command '{0}' threw {1}: {2}",
                                req != null ? (req.Command ?? "?") : "null",
                                ex.GetType().Name,
                                ex.Message ?? ""));
                    }
                }
                catch { }
                return new IpcResponse { Ok = false, Message = ex.Message };
            }
        }

        public void Dispose()
        {
            _running = false;
        }
    }

    public static class LocalIpcClient
    {
        public static IpcResponse TrySend(IpcRequest req, int timeoutMs)
        {
            return TrySend(req, timeoutMs, AppConstants.PipeName);
        }

        public static IpcResponse TrySend(IpcRequest req, int timeoutMs, string pipeName)
        {
            try
            {
                string targetPipe = string.IsNullOrEmpty(pipeName) ? AppConstants.PipeName : pipeName;
                TokenImpersonationLevel impLevel = (req != null && LocalIpcServer.IsPipeIdentityCommand(req.Command, req.BoolFlag))
                    ? TokenImpersonationLevel.Impersonation
                    : TokenImpersonationLevel.Identification;
                using (NamedPipeClientStream client = new NamedPipeClientStream(".", targetPipe, PipeDirection.InOut, PipeOptions.None, impLevel))
                {
                    client.Connect(timeoutMs);
                    StreamWriter sw = new StreamWriter(client, new UTF8Encoding(false), 8192, true);
                    sw.AutoFlush = true;
                    JavaScriptSerializer ser = new JavaScriptSerializer();
                    ser.MaxJsonLength = 8 * 1024 * 1024;
                    ser.RecursionLimit = 16;
                    sw.WriteLine(ser.Serialize(req));
                    bool respTooLong;
                    string line = InputSecurityGuard.ReadBoundedLineUtf8Buffered(client, InputSecurityGuard.MaxIpcResponseBytes, out respTooLong);
                    if (respTooLong || string.IsNullOrEmpty(line)) return null;
                    return ser.Deserialize<IpcResponse>(line);
                }
            }
            catch
            {
                return null;
            }
        }
    }
}
