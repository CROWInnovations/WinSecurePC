using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using Microsoft.Win32;
using WinSecurePC.Core;

namespace WinSecurePC.Widget
{
    /// <summary>
    /// Dedicated Settings & High-Efficiency Software Logs Manager Deck (SecurePC v2.4.3 parity):
    /// - Manages WinSecurePC internal software log max file size (10..250 MB), retention timeframe (14..365 Days),
    ///   archive generations (7..90), immediate Gzip compression (.gz), optional JSONL Mirror Files, and
    ///   automatic localhost (127.0.0.1 / ::1) chatter suppression,
    /// - 1-click "Save Policy" and "↻ Rotate & Prune Now",
    /// - Interactive 7-stream inventory list + full-height live internal log viewer with instant line filtering.
    /// </summary>
    public sealed class SettingsWorkspaceControl : Grid
    {
        private sealed class OptionItem
        {
            public int Value;
            public string Label;
            public override string ToString() { return Label; }
        }

        private sealed class TimezoneOptionItem
        {
            public bool UseLocal;
            public string Label;
            public override string ToString() { return Label; }
        }

        private sealed class StringOptionItem
        {
            public string Value;
            public string Label;
            public override string ToString() { return Label; }
        }

        private readonly string _baseDir;
        private readonly Action<string> _requestLoadStream;
        private readonly Action<SoftwareLogPolicyConfig, string> _requestSavePolicy;
        private readonly Action<string> _requestRotateNow;
        private readonly Action<string> _setFooterNotice;

        private Action<LlmSettingsConfig> _requestSaveLlmSettings;
        private Action<LlmSettingsConfig> _requestTestLlmConnection;

        // v2.0.0 Callbacks: Emergency Alerts, Discord Bot, GGUF Malware Gate, Event 4688 Opt-In & Multi-Map Forensic Report
        private Action<CommsAndAlertsConfig> _requestSaveCommsConfig;
        private Action<string, CommsAndAlertsConfig> _requestTestEmergencyAlert;
        private Action<CommsAndAlertsConfig> _requestTestDiscordBot;
        private Action<string> _requestScanGgufModel;
        private Action<string> _requestCdrDisarmGgufModel;
        private Action<string> _requestAutoInstallLlama;
        private Action<bool, bool, bool> _requestProvisionOfficialGguf;
        private Action _requestEnableEvent4688Audit;
        private Action<string> _requestGenerateForensicReport;
        private Action<ThreatVaultSettingsConfig> _requestSaveThreatVaultSettings;
        private Action _requestOpenThreatVaultPage;
        private Action _requestEnableEvent4663Audit;
        private Action<bool, int, int> _requestControlWebcamWatch;
        private Func<string, string, string, string, IpcResponse> _requestActivateLicense;

        private Border _subNavBarBorder;
        private Button[] _subTabBtns;
        private string[] _subTabBaseTitles;
        private Grid[] _subPages;
        private Border[] _subPageBorders;
        private int _activeSubPageIndex;
        private int _activeLicenseTierLevel = 3;
        private Grid _displayAndLogsSubPage;
        private Grid _llmSubPage;
        private Grid _commsAlertsSubPage;
        private Grid _threatVaultSettingsSubPage;
        private SurfaceColorsSettingsEditorControl _surfaceColorsSubPage;
        private LicenseActivationControl _licenseSettingsSubPage;
        private SubscriptionAdminWorkspaceControl _subscriptionAdminSubPage;
        private LeftSidebarSettingsEditorControl _leftSidebarSubPage;
        private Func<IpcRequest, IpcResponse> _sendSubscriptionIpcSync;
        private Action<ActiveAccountContextDto> _onActiveAccountContextChanged;
        private ActiveAccountContextDto _activeAccountContext;
        private Border _settingsMfaStatusPillBorder;
        private TextBlock _settingsMfaStatusPillText;

        // v5.0.0 Threat Vault, System/Boot Baseline, Trip Wires, Decoy Port Sandboxes & Report Approval Controls
        private CheckBox _chkTvEnableBaseline;
        private CheckBox _chkTvAutoMsUpdates;
        private CheckBox _chkTvEnableTripwires;
        private CheckBox _chkTvStealthSilentMode;
        private ComboBox _tvReconWindowCombo;
        private CheckBox _chkTvEnableDecoyPorts;
        private TextBox _tvDecoyPortsCsvBox;
        private CheckBox _chkTvAutoQuarantine;
        private ComboBox _tvVaultMaxMbCombo;
        private ComboBox _tvSingleSpecimenMbCombo;
        private CheckBox _chkTvApproveEmailReports;
        private CheckBox _chkTvApproveDiscordReports;
        private CheckBox _chkTvApproveAttachWhitePaper;
        private TextBlock _tvSettingsStatusLine;
        private TextBlock _tvAudit4663BadgeText;
        private PasswordBox _tvArchiveRecoveryPassBox;
        private TextBlock _tvRecoveryPassBadgeText;
        private bool _hasSavedRecoveryPassphrase;
        private bool _clearRecoveryPassRequested;

        // Embedded Local GGUF (llama.cpp + gguf-recon) Controls
        private StackPanel _embeddedEndpointPanel;
        private TextBox _ggufModelPathBox;
        private TextBox _llamaServerExeBox;
        private Button _btnAutoInstallLlama;
        private Border _llamaInstallPillBorder;
        private TextBlock _llamaInstallPillText;
        private TextBlock _llamaInstallDetailText;
        private ComboBox _ggufGpuLayersCombo;
        private ComboBox _ggufCtxCombo;
        private Border _ggufVerdictPillBorder;
        private TextBlock _ggufVerdictPillText;
        private TextBlock _ggufScanSummaryText;

        // Encrypted Gmail, SMS/Voice Preset Call List, Public Port Tripwire & Discord Bot Controls
        private TextBlock _commsVaultStatusPillText;
        private CheckBox _chkEnableGmailAlerts;
        private TextBox _gmailSenderBox;
        private TextBox _gmailRecipientsBox;
        private PasswordBox _gmailAppTokenBox;
        private TextBlock _gmailTokenBadge;
        private Button _btnClearGmailToken;
        private TextBox _gmailHostBox;
        private ComboBox _gmailTlsPortCombo;
        private bool _hasSavedGmailToken;
        private bool _clearGmailTokenRequested;

        private CheckBox _chkEnablePortTripwire;
        private TextBox _portAllowlistBox;
        private ComboBox _alertCooldownCombo;
        private ComboBox _phoneAlertModeCombo;
        private ComboBox _telephonyProviderCombo;
        private TextBox _telephonyAccountBox;
        private PasswordBox _telephonyTokenBox;
        private TextBlock _telephonyTokenBadge;
        private Button _btnClearTelephonyToken;
        private TextBox _outboundCallerIdBox;
        private TextBox _presetPhoneListBox;
        private bool _hasSavedTelephonyToken;
        private bool _clearTelephonyTokenRequested;

        private CheckBox _chkEnableDiscordBot;
        private PasswordBox _discordTokenBox;
        private TextBlock _discordTokenBadge;
        private Button _btnClearDiscordToken;
        private TextBox _discordChannelIdBox;
        private TextBox _discordAllowedUsersBox;
        private CheckBox _chkForwardAlertsDiscord;
        private CheckBox _chkEnableDiscordWebcam;
        private ComboBox _webcamIntervalCombo;
        private ComboBox _webcamDurationCombo;
        private Button _btnToggleWebcamWatch;
        private bool _webcamWatchCurrentlyActive;
        private CheckBox _chkScreenLockAlerts;
        private CheckBox _chkPowerBatteryAlerts;
        private TextBlock _hostScreenPowerAndCamStatusText;
        private Border _discordStatePillBorder;
        private TextBlock _discordStatePillText;
        private TextBlock _discordDetailText;
        private bool _hasSavedDiscordToken;
        private bool _clearDiscordTokenRequested;
        private bool _commsConfigInitialized;

        private TextBlock _osTelemetrySummaryText;
        private TextBlock _audit4688BadgeText;
        private Button _btnEnable4688;
        private TextBlock _lastAlertReadoutText;

        // LLM Connection & Autonomous Defense Engine Controls
        private CheckBox _chkActivateLlm;
        private Border _llmStatusPillBorder;
        private TextBlock _llmStatusPillText;
        private ComboBox _llmConnTypeCombo;
        private StackPanel _localEndpointPanel;
        private TextBox _llmLocalUrlBox;
        private TextBox _llmLocalPortBox;
        private TextBox _llmLocalModelBox;
        private PasswordBox _llmLocalTokenBox;
        private TextBlock _llmLocalTokenBadge;
        private Button _btnClearLocalToken;
        private FrameworkElement _localAdvancedTunnelRow;
        private CheckBox _chkLlmManagedSshTunnel;
        private FrameworkElement _sshTunnelFieldsPanel;
        private TextBox _llmSshHostBox;
        private TextBox _llmSshPortBox;
        private TextBox _llmSshUserBox;
        private TextBox _llmSshKeyPathBox;
        private TextBox _llmTlsThumbprintBox;
        private string _persistedPreferredOperatingMode = "Stopped";
        private StackPanel _cloudEndpointPanel;
        private ComboBox _llmCloudProviderCombo;
        private TextBox _llmCloudModelBox;
        private PasswordBox _llmCloudApiKeyBox;
        private TextBlock _llmCloudKeyBadge;
        private Button _btnClearCloudKey;
        private ComboBox _llmAutoIntervalCombo;
        private CheckBox _chkLlmAutoBlock;
        private CheckBox _chkLlmAutoKill;
        private CheckBox _chkLlmMsCatalog;
        private CheckBox _chkLlmVtVerify;
        private PasswordBox _llmVtApiKeyBox;
        private TextBlock _llmVtKeyBadge;
        private Button _btnClearVtKey;
        private bool _suppressLlmSync;
        private bool _hasSavedLocalToken;
        private bool _hasSavedCloudKey;
        private bool _hasSavedVtKey;
        private bool _clearLocalTokenRequested;
        private bool _clearCloudKeyRequested;
        private bool _clearVtKeyRequested;
        private string _lastAutoCloudProvider = "OpenAI (ChatGPT)";

        // 5-Layer CPU Blue-Team Logic Gates & Official 3B-4B / 8B-9B GGUF Auto-Provisioner Controls
        private CheckBox _chkEnableLogicGates;
        private CheckBox _chkLogicGateAutoContain;
        private CheckBox _chkLogicGateSmart8020;
        private Border _logicGateStatusPillBorder;
        private TextBlock _logicGateStatusPillText;
        private TextBlock _logicGateDigestSummaryText;

        private TextBlock _officialHwSummaryText;
        private CheckBox _chkAutoDownload3B4B;
        private Border _pillCompat3B4BBorder;
        private TextBlock _pillCompat3B4BText;
        private CheckBox _chkAutoDownload8B9B;
        private Border _pillCompat8B9BBorder;
        private TextBlock _pillCompat8B9BText;
        private CheckBox _chkOverrideHwAndScanGate;
        private Button _btnProvisionOfficialGguf;
        private ColumnDefinition _officialDlFillCol;
        private ColumnDefinition _officialDlRemCol;
        private TextBlock _officialProvisionDetailText;

        private TextBlock _appFontReadoutText;
        private TextBlock _tabFontReadoutText;
        private ComboBox _timezoneCombo;
        private ComboBox _dateFormatCombo;
        private TextBlock _liveDateTimePreviewBadge;
        private Slider _sldDashboardBright;
        private TextBlock _lblDashboardBrightVal;
        private Slider _sldTopRowBright;
        private TextBlock _lblTopRowBrightVal;
        private Slider _sldMinBannerBright;
        private TextBlock _lblMinBannerBrightVal;
        private Slider _sldGreenBright;
        private TextBlock _lblGreenBrightVal;
        private Slider _sldRedBright;
        private TextBlock _lblRedBrightVal;
        private Slider _sldAmberBright;
        private TextBlock _lblAmberBrightVal;
        private Slider _sldCyanBright;
        private TextBlock _lblCyanBrightVal;
        private Slider _sldNeutralBright;
        private TextBlock _lblNeutralBrightVal;
        private bool _suppressDisplaySync;

        private TextBlock _policySummaryBadge;
        private TextBlock _footprintSummaryText;
        private ComboBox _maxMbCombo;
        private ComboBox _retentionDaysCombo;
        private ComboBox _rotationsCombo;
        private CheckBox _chkCompress;
        private CheckBox _chkJsonlMirror;
        private CheckBox _chkSuppressLoopback;

        private StackPanel _streamListStack;
        private TextBlock _viewerFileTitle;
        private TextBlock _viewerFileSub;
        private TextBox _lineFilterBox;
        private TextBox _logViewerBox;

        private string _selectedStreamFile = "winsecurepc-app.log";
        private List<string> _rawTailLines = new List<string>();
        private bool _suppressPolicySync;

        public static readonly int[] VisualSubTabOrder = new int[] { 6, 3, 1, 2, 5, 0, 4, 7 };

        public string SelectedStreamFile
        {
            get { return _selectedStreamFile; }
        }

        public int ActiveSubPageIndex
        {
            get { return _activeSubPageIndex; }
        }

        public SettingsWorkspaceControl(
            string baseDir,
            Action<string> requestLoadStream,
            Action<SoftwareLogPolicyConfig, string> requestSavePolicy,
            Action<string> requestRotateNow,
            Action<string> setFooterNotice)
        {
            _baseDir = string.IsNullOrEmpty(baseDir) ? AppDomain.CurrentDomain.BaseDirectory : baseDir;
            _requestLoadStream = requestLoadStream;
            _requestSavePolicy = requestSavePolicy;
            _requestRotateNow = requestRotateNow;
            _setFooterNotice = setFooterNotice;

            RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            BuildTopSettingsSubNavigationBar();

            _displayAndLogsSubPage = new Grid();
            _displayAndLogsSubPage.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            _displayAndLogsSubPage.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            _displayAndLogsSubPage.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            _displayAndLogsSubPage.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star), MinHeight = 165 });

            _llmSubPage = new Grid();
            _llmSubPage.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            _llmSubPage.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            _commsAlertsSubPage = BuildCommsAlertsAndDiscordSubPage();
            _threatVaultSettingsSubPage = BuildThreatVaultAndDeceptionSubPage();
            _surfaceColorsSubPage = new SurfaceColorsSettingsEditorControl(_setFooterNotice);
            _licenseSettingsSubPage = new LicenseActivationControl(
                false,
                delegate(string cust, string tier, string exp, string key)
                {
                    if (_requestActivateLicense != null)
                    {
                        return _requestActivateLicense(cust, tier, exp, key);
                    }
                    return new IpcResponse { Ok = false, Message = "License activation backend unavailable." };
                });
            _subscriptionAdminSubPage = new SubscriptionAdminWorkspaceControl(
                delegate(IpcRequest r)
                {
                    return _sendSubscriptionIpcSync != null
                        ? _sendSubscriptionIpcSync(r)
                        : new IpcResponse { Ok = false, Message = "Subscription Administration backend unavailable." };
                },
                delegate(ActiveAccountContextDto ctx)
                {
                    if (_onActiveAccountContextChanged != null) _onActiveAccountContextChanged(ctx);
                },
                _setFooterNotice);
            _leftSidebarSubPage = new LeftSidebarSettingsEditorControl(_setFooterNotice);

            BuildUserDisplayPreferencesCard();
            BuildLlmDefenseAndGgufGridSubPage();
            BuildSectionHeader();
            BuildPolicyToolbar();
            BuildSplitStreamsAndViewer();

            Grid stage = new Grid();
            _subPages = new Grid[] { _displayAndLogsSubPage, _llmSubPage, _commsAlertsSubPage, _threatVaultSettingsSubPage, _surfaceColorsSubPage, _licenseSettingsSubPage, _subscriptionAdminSubPage, _leftSidebarSubPage };
            _subPageBorders = new Border[_subPages.Length];
            for (int i = 0; i < _subPages.Length; i++)
            {
                Border wrap = new Border
                {
                    CornerRadius = new CornerRadius(0, 0, 6, 6),
                    BorderThickness = new Thickness(1.7),
                    Padding = new Thickness(8, 7, 8, 7),
                    Visibility = i == 0 ? Visibility.Visible : Visibility.Collapsed,
                    Child = _subPages[i]
                };
                SurfaceThemePalette.ApplyShadedSurfaceToContainer(wrap, wrap, SurfaceColorCatalog.GetSettingsSubTabSurfaceKey(i));
                _subPageBorders[i] = wrap;
                stage.Children.Add(wrap);
            }
            SetRow(stage, 1);
            Children.Add(stage);
            SwitchSubPage(ResolveFirstVisibleSubPageIndex(), false);

            SyncDisplayControlsFromCurrentSettings();
            UserDisplaySettings.SettingsChanged += delegate
            {
                Dispatcher.BeginInvoke(System.Windows.Threading.DispatcherPriority.Background, new Action(delegate
                {
                    SyncDisplayControlsFromCurrentSettings();
                    SwitchSubPage(_activeSubPageIndex, false);
                }));
            };
        }

        public void ConfigureCommsAndSecurityHandlers(
            Action<CommsAndAlertsConfig> onSaveComms,
            Action<string, CommsAndAlertsConfig> onTestEmergencyAlert,
            Action<CommsAndAlertsConfig> onTestDiscordBot,
            Action<string> onScanGguf,
            Action<string> onCdrDisarmGguf,
            Action onEnableEvent4688,
            Action<string> onGenerateForensicReport)
        {
            _requestSaveCommsConfig = onSaveComms;
            _requestTestEmergencyAlert = onTestEmergencyAlert;
            _requestTestDiscordBot = onTestDiscordBot;
            _requestScanGgufModel = onScanGguf;
            _requestCdrDisarmGgufModel = onCdrDisarmGguf;
            _requestEnableEvent4688Audit = onEnableEvent4688;
            _requestGenerateForensicReport = onGenerateForensicReport;
        }

        public void SetAutoInstallLlamaHandler(Action<string> onAutoInstallLlama)
        {
            _requestAutoInstallLlama = onAutoInstallLlama;
        }

        public void SetProvisionOfficialGgufHandler(Action<bool, bool, bool> onProvisionOfficialGguf)
        {
            _requestProvisionOfficialGguf = onProvisionOfficialGguf;
        }

        public void SetThreatVaultSettingsHandlers(
            Action<ThreatVaultSettingsConfig> onSaveThreatVaultSettings,
            Action onOpenThreatVaultPage,
            Action onEnableEvent4663Audit = null)
        {
            _requestSaveThreatVaultSettings = onSaveThreatVaultSettings;
            _requestOpenThreatVaultPage = onOpenThreatVaultPage;
            _requestEnableEvent4663Audit = onEnableEvent4663Audit;
        }

        public void SetControlWebcamWatchHandler(Action<bool, int, int> onControlWebcamWatch)
        {
            _requestControlWebcamWatch = onControlWebcamWatch;
        }

        public void ConfigureLicenseHandler(Func<string, string, string, string, IpcResponse> onActivateLicense)
        {
            _requestActivateLicense = onActivateLicense;
        }

        public void ConfigureSubscriptionAdminHandlers(
            Func<IpcRequest, IpcResponse> sendSubscriptionIpcSync,
            Action<ActiveAccountContextDto> onActiveAccountContextChanged)
        {
            _sendSubscriptionIpcSync = sendSubscriptionIpcSync;
            _onActiveAccountContextChanged = onActiveAccountContextChanged;
        }

        public SubscriptionAdminWorkspaceControl SubscriptionAdminWorkspace
        {
            get { return _subscriptionAdminSubPage; }
        }

        public LeftSidebarSettingsEditorControl LeftSidebarEditor
        {
            get { return _leftSidebarSubPage; }
        }

        public void SyncAccountPermissions(ActiveAccountContextDto ctx)
        {
            _activeAccountContext = ctx;
            SyncSettingsMfaStatusBadge();
            RefreshSubTabVisibilityAndGranularFieldLocks();
        }

        private void SyncSettingsMfaStatusBadge()
        {
            if (_settingsMfaStatusPillText == null || _settingsMfaStatusPillBorder == null) return;
            bool mfaOn = (_activeAccountContext != null && _activeAccountContext.MfaEnabled);
            bool mfaReq = (_activeAccountContext != null && _activeAccountContext.MfaRequired);
            string method = (_activeAccountContext != null && !string.IsNullOrEmpty(_activeAccountContext.ActiveMfaMethod))
                ? _activeAccountContext.ActiveMfaMethod
                : "6-DIGIT TOTP";
            if (mfaOn)
            {
                _settingsMfaStatusPillText.Text = mfaReq ? ("MFA: REQUIRED · " + method) : ("MFA: ENABLED (" + method + ")");
                _settingsMfaStatusPillText.Foreground = WidgetTheme.BrushEmerald;
                _settingsMfaStatusPillBorder.Background = WidgetTheme.BrushEmeraldDim;
                _settingsMfaStatusPillBorder.BorderBrush = WidgetTheme.BrushEmerald;
            }
            else if (mfaReq)
            {
                _settingsMfaStatusPillText.Text = "MFA: REQUIRED BY ADMIN";
                _settingsMfaStatusPillText.Foreground = WidgetTheme.BrushAmberBright;
                _settingsMfaStatusPillBorder.Background = WidgetTheme.BrushAmberDim;
                _settingsMfaStatusPillBorder.BorderBrush = WidgetTheme.BrushAmber;
            }
            else
            {
                _settingsMfaStatusPillText.Text = "MFA: OPTIONAL · OFF";
                _settingsMfaStatusPillText.Foreground = WidgetTheme.BrushTextSecondary;
                _settingsMfaStatusPillBorder.Background = WidgetTheme.BrushCardAltBg;
                _settingsMfaStatusPillBorder.BorderBrush = WidgetTheme.BrushBorder;
            }
        }

        private bool IsSettingPermAllowed(string permId)
        {
            if (_activeAccountContext == null || !_activeAccountContext.IsAuthenticated) return true;
            if (_activeAccountContext.IsPlatformOwner) return true;
            if (_activeAccountContext.AllowedPermissionIds == null) return false;
            for (int i = 0; i < _activeAccountContext.AllowedPermissionIds.Count; i++)
            {
                if (string.Equals(_activeAccountContext.AllowedPermissionIds[i], permId, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
            return false;
        }

        private void RefreshSubTabVisibilityAndGranularFieldLocks()
        {
            if (_subTabBtns != null && _subTabBaseTitles != null)
            {
                for (int i = 0; i < _subTabBtns.Length && i < _subTabBaseTitles.Length; i++)
                {
                    if (_subTabBtns[i] == null) continue;
                    int reqTier = PqcLicenseManager.GetRequiredTierForSettingsSubPage(i);
                    bool hiddenForTier = (_activeLicenseTierLevel > 0 && _activeLicenseTierLevel < reqTier);
                    bool allowedByAccount = true;
                    if (i == 6)
                    {
                        allowedByAccount = (_activeAccountContext == null)
                            ? !hiddenForTier
                            : _activeAccountContext.CanOpenAdminConsole;
                    }
                    else
                    {
                        allowedByAccount = IsSettingPermAllowed(PermissionCatalog.GetPermissionForSettingsSubTab(i));
                    }
                    _subTabBtns[i].Content = _subTabBaseTitles[i];
                    _subTabBtns[i].Visibility = (hiddenForTier || !allowedByAccount) ? Visibility.Collapsed : Visibility.Visible;
                }
            }

            // Granular Individual-Setting Locks on LLM Sub-Page (Section 4: allow Activate LLM while locking Provider/Credentials/Prompts!)
            bool canAct = IsSettingPermAllowed(PermissionCatalog.LlmActivateDeactivate);
            bool canModel = IsSettingPermAllowed(PermissionCatalog.LlmSelectApprovedModel);
            bool canProvider = IsSettingPermAllowed(PermissionCatalog.LlmChangeProviderEndpoint);
            bool canCreds = IsSettingPermAllowed(PermissionCatalog.LlmManageApiCredentials);
            bool canConfig = IsSettingPermAllowed(PermissionCatalog.LlmEditConfigPromptsLimits);

            if (_chkActivateLlm != null) _chkActivateLlm.IsEnabled = canAct;
            if (_llmLocalModelBox != null) _llmLocalModelBox.IsEnabled = canModel;
            if (_llmCloudModelBox != null) _llmCloudModelBox.IsEnabled = canModel;

            if (_llmConnTypeCombo != null) _llmConnTypeCombo.IsEnabled = canProvider;
            if (_llmLocalUrlBox != null) _llmLocalUrlBox.IsEnabled = canProvider;
            if (_llmLocalPortBox != null) _llmLocalPortBox.IsEnabled = canProvider;
            if (_chkLlmManagedSshTunnel != null) _chkLlmManagedSshTunnel.IsEnabled = canProvider;
            if (_llmSshHostBox != null) _llmSshHostBox.IsEnabled = canProvider;
            if (_llmSshPortBox != null) _llmSshPortBox.IsEnabled = canProvider;
            if (_llmSshUserBox != null) _llmSshUserBox.IsEnabled = canProvider;
            if (_llmSshKeyPathBox != null) _llmSshKeyPathBox.IsEnabled = canProvider;
            if (_llmTlsThumbprintBox != null) _llmTlsThumbprintBox.IsEnabled = canProvider;
            if (_llmCloudProviderCombo != null) _llmCloudProviderCombo.IsEnabled = canProvider;

            if (_llmLocalTokenBox != null) _llmLocalTokenBox.IsEnabled = canCreds;
            if (_llmCloudApiKeyBox != null) _llmCloudApiKeyBox.IsEnabled = canCreds;
            if (_btnClearCloudKey != null) _btnClearCloudKey.IsEnabled = canCreds;
            if (_llmVtApiKeyBox != null) _llmVtApiKeyBox.IsEnabled = canCreds;
            if (_btnClearVtKey != null) _btnClearVtKey.IsEnabled = canCreds;

            if (_llmAutoIntervalCombo != null) _llmAutoIntervalCombo.IsEnabled = canConfig;
            if (_chkLlmAutoBlock != null) _chkLlmAutoBlock.IsEnabled = canConfig;
            if (_chkLlmAutoKill != null) _chkLlmAutoKill.IsEnabled = canConfig;
            if (_chkLlmMsCatalog != null) _chkLlmMsCatalog.IsEnabled = canConfig;
            if (_chkLlmVtVerify != null) _chkLlmVtVerify.IsEnabled = canConfig;
            if (_chkEnableLogicGates != null) _chkEnableLogicGates.IsEnabled = canConfig;
            if (_chkLogicGateAutoContain != null) _chkLogicGateAutoContain.IsEnabled = canConfig;
            if (_chkLogicGateSmart8020 != null) _chkLogicGateSmart8020.IsEnabled = canConfig;
            if (_chkAutoDownload3B4B != null) _chkAutoDownload3B4B.IsEnabled = canConfig;
            if (_chkAutoDownload8B9B != null) _chkAutoDownload8B9B.IsEnabled = canConfig;
            if (_chkOverrideHwAndScanGate != null) _chkOverrideHwAndScanGate.IsEnabled = canConfig;
            if (_btnProvisionOfficialGguf != null) _btnProvisionOfficialGguf.IsEnabled = canConfig;

            if (_subTabBtns != null &&
                _activeSubPageIndex >= 0 &&
                _activeSubPageIndex < _subTabBtns.Length &&
                _subTabBtns[_activeSubPageIndex] != null &&
                _subTabBtns[_activeSubPageIndex].Visibility != Visibility.Visible)
            {
                SwitchSubPage(ResolveFirstVisibleSubPageIndex(), false);
            }
        }

        private int ResolveFirstVisibleSubPageIndex()
        {
            if (_subTabBtns != null)
            {
                for (int vi = 0; vi < VisualSubTabOrder.Length; vi++)
                {
                    int cand = VisualSubTabOrder[vi];
                    if (cand >= 0 && cand < _subTabBtns.Length && _subTabBtns[cand] != null && _subTabBtns[cand].Visibility == Visibility.Visible)
                    {
                        return cand;
                    }
                }
            }
            return 0;
        }

        public Button[] SubTabButtons { get { return _subTabBtns; } }
        public Border InternalSubNavBarBorder { get { return _subNavBarBorder; } }
        public SurfaceColorsSettingsEditorControl SurfaceColorsEditor { get { return _surfaceColorsSubPage; } }
        public Action OnSubPageChanged { get; set; }

        public void SyncLicenseStatus(LicenseStatusSnapshotDto lic)
        {
            if (lic != null)
            {
                _activeLicenseTierLevel = lic.IsLicensed ? lic.TierLevel : 0;
                if (_licenseSettingsSubPage != null)
                {
                    _licenseSettingsSubPage.SyncFromLicenseStatus(lic);
                }
            }

            if (_surfaceColorsSubPage != null)
            {
                _surfaceColorsSubPage.SetActiveLicenseTierLevel(_activeLicenseTierLevel);
            }
            RefreshSubTabVisibilityAndGranularFieldLocks();
        }

        private void BuildTopSettingsSubNavigationBar()
        {
            Border bar = new Border
            {
                BorderThickness = new Thickness(1.6, 1.6, 1.6, 0),
                CornerRadius = new CornerRadius(6, 6, 0, 0),
                Padding = new Thickness(10, 5, 10, 0),
                Margin = new Thickness(0)
            };
            _subNavBarBorder = bar;
            SurfaceThemePalette.ApplyTabBannerStrip(bar, "banner.sub_tabs");

            Grid g = new Grid();
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            StackPanel tabs = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Bottom };
            string[] titles = new string[]
            {
                "⚙ Display & Logs",
                "◈ LLM",
                "🚨 Alerts & Discord",
                "🛡 Threat Vault",
                "🎨 Page & Menu Colors",
                "🔑 License",
                "👥 Accounts",
                "◧ Sidebar"
            };
            string[] tabTips = new string[]
            {
                "Display Preferences & Software Logs",
                "LLM Engine & Autonomous Defense",
                "Emergency Alerts, Discord Bot & OS Logs",
                "Threat Vault, Trip Wires & Port Traps",
                "Page, Sub-Page & Menu Colors",
                "Commercial License & Annual Renewal",
                "Subscription Accounts, Role Seats, Granular Permissions & Audit History (Tier 2+ PRO & Enterprise)",
                "Customize Sidebar Position (Left / Right) & 3 Independent Button Sections (Font, Standout, Alignment, Distribution, Spacing, Glow, Box, Shading & Clone)"
            };
            _subTabBaseTitles = titles;
            // Accounts, Threat Vault, LLM first; button & page modification tabs (Display & Logs, Page & Menu Colors, Sidebar) on the far right
            int[] visualOrder = VisualSubTabOrder;
            _subTabBtns = new Button[titles.Length];
            for (int vi = 0; vi < visualOrder.Length; vi++)
            {
                int captured = visualOrder[vi];
                Button b = WidgetTheme.MakeCardDeckTabButton(
                    titles[captured],
                    WidgetTheme.BrushTextSecondary,
                    Brushes.Transparent,
                    Brushes.Transparent,
                    new Thickness(6.5, 5, 6.5, 5));
                b.FontSize = 11.1;
                b.ToolTip = tabTips[captured];
                b.Click += delegate { SwitchSubPage(captured); };
                _subTabBtns[captured] = b;
                tabs.Children.Add(b);
            }
            SetColumn(tabs, 0);
            g.Children.Add(tabs);

            TextBlock hint = WidgetTheme.MakeSingleLineText(
                "CNSA 2.0 PQC Vault · CryptProtectMemory",
                9.8,
                FontWeights.SemiBold,
                WidgetTheme.BrushEmerald,
                WidgetTheme.FontMono);
            Border hintPill = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(7, 2, 7, 2),
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(8, 0, 2, 4),
                ToolTip = "CNSA 2.0 PQC Vault (AES-256-GCM + ML-KEM-1024 + ML-DSA-87) · CryptProtectMemory Active",
                Child = hint
            };
            SetColumn(hintPill, 2);
            g.Children.Add(hintPill);

            bar.Child = g;
            SetRow(bar, 0);
            Children.Add(bar);
        }

        public void SwitchSubPage(int subIndex)
        {
            SwitchSubPage(subIndex, true);
        }

        public void SwitchSubPage(int subIndex, bool triggerDataRefresh)
        {
            if (_subPages == null || _subPages.Length == 0) return;
            UiReentrancyGuard.ScopeToken subGuard;
            if (!UiReentrancyGuard.TryEnter("ui.settings.switch_subpage", 2, out subGuard))
            {
                return;
            }
            using (subGuard)
            {
                if (subIndex < 0 || subIndex >= _subPages.Length) subIndex = 0;

                int reqTier = PqcLicenseManager.GetRequiredTierForSettingsSubPage(subIndex);
                if (_activeLicenseTierLevel > 0 && _activeLicenseTierLevel < reqTier)
                {
                    subIndex = 5;
                    if (_licenseSettingsSubPage != null)
                    {
                        _licenseSettingsSubPage.SetFeedback(
                            "That Settings section requires a WinSecurePC " + PqcLicenseManager.GetTierBadgeName(reqTier) + " license. Enter an upgrade key below.",
                            true);
                    }
                }
                if (subIndex == 6 && (_activeLicenseTierLevel == 1 || (_activeAccountContext != null && !_activeAccountContext.CanOpenAdminConsole)))
                {
                    subIndex = 0;
                }
                else if (_activeAccountContext != null && _activeAccountContext.IsAuthenticated && subIndex != 6 &&
                         !IsSettingPermAllowed(PermissionCatalog.GetPermissionForSettingsSubTab(subIndex)))
                {
                    subIndex = 0;
                }
                _activeSubPageIndex = subIndex;

                if (_subNavBarBorder != null)
                {
                    SurfaceThemePalette.ApplyTabBannerStrip(_subNavBarBorder, "banner.sub_tabs");
                }

                for (int i = 0; i < _subPages.Length; i++)
                {
                    bool active = (i == subIndex);
                    _subPages[i].Visibility = active ? Visibility.Visible : Visibility.Collapsed;
                    string subKey = SurfaceColorCatalog.GetSettingsSubTabSurfaceKey(i);
                    if (_subPageBorders != null && i < _subPageBorders.Length && _subPageBorders[i] != null)
                    {
                        _subPageBorders[i].Visibility = active ? Visibility.Visible : Visibility.Collapsed;
                        SurfaceThemePalette.ApplyShadedSurfaceToContainer(_subPageBorders[i], _subPageBorders[i], subKey);
                    }
                    if (_subTabBtns != null && i < _subTabBtns.Length && _subTabBtns[i] != null)
                    {
                        SurfaceThemePalette.StyleNavigationTabButton(_subTabBtns[i], subKey, active, true);
                    }
                }
                if (triggerDataRefresh)
                {
                    if (subIndex == 4 && _surfaceColorsSubPage != null)
                    {
                        _surfaceColorsSubPage.SyncFromSettings();
                    }
                    else if (subIndex == 7 && _leftSidebarSubPage != null)
                    {
                        _leftSidebarSubPage.SyncFromSettings();
                    }
                    else if (subIndex == 6 && _subscriptionAdminSubPage != null && !_subscriptionAdminSubPage.IsRefreshingOverview)
                    {
                        _subscriptionAdminSubPage.RequestRefreshOverview(null);
                    }
                }
                if (OnSubPageChanged != null) OnSubPageChanged();
            }
        }

        /// <summary>
        /// Ultra-fast (<1 ms) refresh path for live HSV Color Wheel / Tab Banner drags:
        /// updates the Settings Sub-Page Tab Banner, Sub-Page tabs, active Sub-Page outline/background,
        /// and Category Strip without clobbering active wheel/slider gestures or walking hidden pages.
        /// </summary>
        public void RefreshSurfaceColorsFast()
        {
            if (_subNavBarBorder != null)
            {
                SurfaceThemePalette.ApplyTabBannerStrip(_subNavBarBorder, "banner.sub_tabs");
            }
            if (_subTabBtns != null)
            {
                for (int i = 0; i < _subTabBtns.Length; i++)
                {
                    if (_subTabBtns[i] == null) continue;
                    string subKey = SurfaceColorCatalog.GetSettingsSubTabSurfaceKey(i);
                    SurfaceThemePalette.StyleNavigationTabButton(_subTabBtns[i], subKey, i == _activeSubPageIndex, true);
                }
            }
            if (_subPageBorders != null && _activeSubPageIndex >= 0 && _activeSubPageIndex < _subPageBorders.Length && _subPageBorders[_activeSubPageIndex] != null)
            {
                string activeSubKey = SurfaceColorCatalog.GetSettingsSubTabSurfaceKey(_activeSubPageIndex);
                SurfaceThemePalette.ApplyShadedSurfaceToContainer(_subPageBorders[_activeSubPageIndex], _subPageBorders[_activeSubPageIndex], activeSubKey);
            }
            if (_surfaceColorsSubPage != null)
            {
                _surfaceColorsSubPage.RefreshBannerAndCategoryChromeOnly();
            }
        }

        private void BuildUserDisplayPreferencesCard()
        {
            Border card = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(12, 8, 12, 8),
                Margin = new Thickness(0, 0, 0, 8)
            };

            StackPanel outer = new StackPanel();

            Grid hdrGrid = new Grid { Margin = new Thickness(0, 0, 0, 6) };
            hdrGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            hdrGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            hdrGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            TextBlock titleTb = WidgetTheme.MakeSingleLineText(
                "USER DISPLAY, PAGE TAB FONT & TIME / DATE PREFERENCES",
                10.8,
                FontWeights.Bold,
                WidgetTheme.BrushEmerald,
                WidgetTheme.FontMono);
            titleTb.VerticalAlignment = VerticalAlignment.Center;
            SetColumn(titleTb, 0);
            hdrGrid.Children.Add(titleTb);

            TextBlock subTb = WidgetTheme.MakeSingleLineText(
                "Auto-saved per Windows user (survives restarts & OS reboots)",
                10.2,
                FontWeights.Normal,
                WidgetTheme.BrushTextMuted,
                WidgetTheme.FontUi);
            subTb.Margin = new Thickness(10, 0, 10, 0);
            subTb.VerticalAlignment = VerticalAlignment.Center;
            SetColumn(subTb, 1);
            hdrGrid.Children.Add(subTb);

            Border previewPill = new Border
            {
                Background = WidgetTheme.BrushCyanDim,
                BorderBrush = WidgetTheme.BrushCyan,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(8, 2, 8, 2),
                VerticalAlignment = VerticalAlignment.Center
            };
            _liveDateTimePreviewBadge = WidgetTheme.MakeSingleLineText(
                "Preview: " + UserDisplaySettings.Current.FormatDateTime(DateTime.UtcNow),
                10.1,
                FontWeights.Bold,
                WidgetTheme.BrushCyan,
                WidgetTheme.FontMono);
            previewPill.Child = _liveDateTimePreviewBadge;
            SetColumn(previewPill, 2);
            hdrGrid.Children.Add(previewPill);
            outer.Children.Add(hdrGrid);

            WrapPanel controlsRow = new WrapPanel { VerticalAlignment = VerticalAlignment.Center };

            // 0. Entire App Font Size (- / Readout / + / Default) — excludes top banner
            controlsRow.Children.Add(MakeFieldLabel("App Font:"));

            Button decAppFontBtn = WidgetTheme.MakeTacticalButton("A−", WidgetTheme.BrushTextPrimary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(9, 2.5, 9, 2.5));
            decAppFontBtn.MinHeight = 25;
            decAppFontBtn.Margin = new Thickness(0, 0, 4, 0);
            decAppFontBtn.ToolTip = "Decrease entire app font size (-1 px; top banner stays fixed)";
            decAppFontBtn.Click += delegate
            {
                AdjustAppFontSize(-UserDisplaySettings.AppFontStep);
            };
            controlsRow.Children.Add(decAppFontBtn);

            Border appFontBadge = new Border
            {
                Background = WidgetTheme.BrushInputBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(8, 3, 8, 3),
                Margin = new Thickness(0, 0, 4, 0),
                MinHeight = 25,
                VerticalAlignment = VerticalAlignment.Center
            };
            _appFontReadoutText = WidgetTheme.MakeSingleLineText(
                string.Format("{0:0.0} px", UserDisplaySettings.Current.AppFontSize),
                11.5,
                FontWeights.Bold,
                WidgetTheme.BrushCyan,
                WidgetTheme.FontMono);
            appFontBadge.Child = _appFontReadoutText;
            controlsRow.Children.Add(appFontBadge);

            Button incAppFontBtn = WidgetTheme.MakeTacticalButton("A+", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushCyan, new Thickness(9, 2.5, 9, 2.5));
            incAppFontBtn.MinHeight = 25;
            incAppFontBtn.Margin = new Thickness(0, 0, 5, 0);
            incAppFontBtn.ToolTip = "Increase entire app font size (+1 px; top banner stays fixed)";
            incAppFontBtn.Click += delegate
            {
                AdjustAppFontSize(UserDisplaySettings.AppFontStep);
            };
            controlsRow.Children.Add(incAppFontBtn);

            Button rstAppFontBtn = WidgetTheme.MakeTacticalButton("Default", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(8, 2.5, 8, 2.5));
            rstAppFontBtn.MinHeight = 25;
            rstAppFontBtn.Margin = new Thickness(0, 0, 16, 0);
            rstAppFontBtn.ToolTip = string.Format("Reset entire app font size to default ({0:0.0} px)", UserDisplaySettings.DefaultAppFontSize);
            rstAppFontBtn.Click += delegate
            {
                UserDisplaySettings.UpdateAndPersist(delegate(UserDisplaySettings s)
                {
                    s.AppFontSize = UserDisplaySettings.DefaultAppFontSize;
                });
                if (_setFooterNotice != null)
                {
                    _setFooterNotice(string.Format("App font size reset to {0:0.0} px (saved for current user).", UserDisplaySettings.Current.AppFontSize));
                }
            };
            controlsRow.Children.Add(rstAppFontBtn);

            // 1. Page Tab Font Size (- / Readout / + / Default)
            controlsRow.Children.Add(MakeFieldLabel("Page Tab Font:"));

            Button decFontBtn = WidgetTheme.MakeTacticalButton("A−", WidgetTheme.BrushTextPrimary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(9, 2.5, 9, 2.5));
            decFontBtn.MinHeight = 25;
            decFontBtn.Margin = new Thickness(0, 0, 4, 0);
            decFontBtn.ToolTip = "Decrease top navigation Page Tab font size (-1 px)";
            decFontBtn.Click += delegate
            {
                AdjustPageTabFontSize(-UserDisplaySettings.PageTabFontStep);
            };
            controlsRow.Children.Add(decFontBtn);

            Border fontBadge = new Border
            {
                Background = WidgetTheme.BrushInputBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(8, 3, 8, 3),
                Margin = new Thickness(0, 0, 4, 0),
                MinHeight = 25,
                VerticalAlignment = VerticalAlignment.Center
            };
            _tabFontReadoutText = WidgetTheme.MakeSingleLineText(
                string.Format("{0:0.0} px", UserDisplaySettings.Current.PageTabFontSize),
                11.0,
                FontWeights.Bold,
                WidgetTheme.BrushEmerald,
                WidgetTheme.FontMono);
            fontBadge.Child = _tabFontReadoutText;
            controlsRow.Children.Add(fontBadge);

            Button incFontBtn = WidgetTheme.MakeTacticalButton("A+", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(9, 2.5, 9, 2.5));
            incFontBtn.MinHeight = 25;
            incFontBtn.Margin = new Thickness(0, 0, 5, 0);
            incFontBtn.ToolTip = "Increase top navigation Page Tab font size (+1 px)";
            incFontBtn.Click += delegate
            {
                AdjustPageTabFontSize(UserDisplaySettings.PageTabFontStep);
            };
            controlsRow.Children.Add(incFontBtn);

            Button rstFontBtn = WidgetTheme.MakeTacticalButton("Default", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(8, 2.5, 8, 2.5));
            rstFontBtn.MinHeight = 25;
            rstFontBtn.Margin = new Thickness(0, 0, 16, 0);
            rstFontBtn.ToolTip = string.Format("Reset Page Tab font size to default ({0:0.0} px)", UserDisplaySettings.DefaultPageTabFontSize);
            rstFontBtn.Click += delegate
            {
                UserDisplaySettings.UpdateAndPersist(delegate(UserDisplaySettings s)
                {
                    s.PageTabFontSize = UserDisplaySettings.DefaultPageTabFontSize;
                });
                if (_setFooterNotice != null)
                {
                    _setFooterNotice(string.Format("Page Tab font size reset to {0:0.0} px (saved for current user).", UserDisplaySettings.Current.PageTabFontSize));
                }
            };
            controlsRow.Children.Add(rstFontBtn);

            // 2. Timezone Selector (Zulu / UTC Default vs Local Timezone)
            controlsRow.Children.Add(MakeFieldLabel("Time Zone:"));
            _timezoneCombo = WidgetTheme.MakeDarkComboBox(false, "Display all console timestamps in Zulu (UTC) or Local Timezone");
            _timezoneCombo.Width = 235;
            _timezoneCombo.MinHeight = 25;
            _timezoneCombo.Margin = new Thickness(0, 0, 16, 0);
            _timezoneCombo.Items.Add(new TimezoneOptionItem { UseLocal = false, Label = "Zulu / UTC (Default · HH:mm:ssZ)" });
            _timezoneCombo.Items.Add(new TimezoneOptionItem { UseLocal = true, Label = "Local Timezone (" + TimeZoneInfo.Local.StandardName + ")" });
            _timezoneCombo.SelectionChanged += delegate
            {
                if (_suppressDisplaySync) return;
                TimezoneOptionItem sel = _timezoneCombo.SelectedItem as TimezoneOptionItem;
                if (sel == null) return;
                UserDisplaySettings.UpdateAndPersist(delegate(UserDisplaySettings s)
                {
                    s.UseLocalTimezone = sel.UseLocal;
                });
                if (_setFooterNotice != null)
                {
                    _setFooterNotice("Updated console timezone to " + UserDisplaySettings.Current.TimezoneShortBadge + " (persisted across reboots).");
                }
            };
            controlsRow.Children.Add(_timezoneCombo);

            // 3. Date Display Format Selector
            controlsRow.Children.Add(MakeFieldLabel("Date Format:"));
            _dateFormatCombo = WidgetTheme.MakeDarkComboBox(false, "Choose date display format across all tables, logs, and forensic queries");
            _dateFormatCombo.Width = 380;
            _dateFormatCombo.MinHeight = 25;
            _dateFormatCombo.Margin = new Thickness(0, 0, 6, 0);
            IList<DateFormatPreset> presets = UserDisplaySettings.GetDateFormatPresets();
            for (int i = 0; i < presets.Count; i++)
            {
                _dateFormatCombo.Items.Add(presets[i]);
            }
            _dateFormatCombo.SelectionChanged += delegate
            {
                if (_suppressDisplaySync) return;
                DateFormatPreset selFmt = _dateFormatCombo.SelectedItem as DateFormatPreset;
                if (selFmt == null) return;
                UserDisplaySettings.UpdateAndPersist(delegate(UserDisplaySettings s)
                {
                    s.DateFormatPattern = selFmt.Pattern;
                });
                if (_setFooterNotice != null)
                {
                    _setFooterNotice("Updated date display format to " + selFmt.CodeLabel + " — Preview: " + UserDisplaySettings.Current.FormatDateTime(DateTime.UtcNow));
                }
            };
            controlsRow.Children.Add(_dateFormatCombo);

            outer.Children.Add(controlsRow);
            outer.Children.Add(BuildBrightnessControlsSection());
            outer.Children.Add(BuildSettingsOptionalAuthenticatorMfaStrip());
            card.Child = outer;
            SetRow(card, 0);
            _displayAndLogsSubPage.Children.Add(card);
        }

        private UIElement BuildSettingsOptionalAuthenticatorMfaStrip()
        {
            Border divider = new Border
            {
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(0, 1, 0, 0),
                Margin = new Thickness(0, 7, 0, 0),
                Padding = new Thickness(0, 6, 0, 0)
            };

            Grid row = new Grid();
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            TextBlock lbl = WidgetTheme.MakeSingleLineText(
                "MULTIFACTOR AUTHENTICATION (MICROSOFT / GOOGLE AUTHENTICATOR)",
                10.4,
                FontWeights.Bold,
                WidgetTheme.BrushCyan,
                WidgetTheme.FontMono);
            lbl.VerticalAlignment = VerticalAlignment.Center;
            SetColumn(lbl, 0);
            row.Children.Add(lbl);

            _settingsMfaStatusPillText = WidgetTheme.MakeSingleLineText(
                "MFA: OPTIONAL · OFF",
                9.6,
                FontWeights.Bold,
                WidgetTheme.BrushTextSecondary,
                WidgetTheme.FontMono);
            _settingsMfaStatusPillBorder = new Border
            {
                Background = WidgetTheme.BrushCardAltBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(8, 2, 8, 2),
                Margin = new Thickness(10, 0, 10, 0),
                VerticalAlignment = VerticalAlignment.Center,
                Child = _settingsMfaStatusPillText
            };
            SetColumn(_settingsMfaStatusPillBorder, 1);
            row.Children.Add(_settingsMfaStatusPillBorder);

            TextBlock sub = WidgetTheme.MakeSingleLineText(
                "Optional 6-digit TOTP via QR code for Microsoft Authenticator or Google Authenticator (off by default)",
                10.0,
                FontWeights.Normal,
                WidgetTheme.BrushTextMuted,
                WidgetTheme.FontUi);
            sub.VerticalAlignment = VerticalAlignment.Center;
            SetColumn(sub, 2);
            row.Children.Add(sub);

            Button btnMfaQr = WidgetTheme.MakeTacticalButton(
                "📱 Setup / Manage Authenticator QR Code...",
                WidgetTheme.BrushCyan,
                WidgetTheme.BrushCyanDim,
                WidgetTheme.BrushCyan,
                new Thickness(10, 4, 10, 4));
            btnMfaQr.Height = 32;
            btnMfaQr.Margin = new Thickness(10, 0, 0, 0);
            btnMfaQr.Click += delegate
            {
                Window hostWin = Window.GetWindow(this);
                AuthenticatorMfaQrWindow dlg = new AuthenticatorMfaQrWindow(
                    hostWin,
                    _activeAccountContext,
                    delegate(IpcRequest req)
                    {
                        return _sendSubscriptionIpcSync != null
                            ? _sendSubscriptionIpcSync(req)
                            : new IpcResponse { Ok = false, Message = "Account security backend unavailable." };
                    },
                    delegate(ActiveAccountContextDto updated)
                    {
                        _activeAccountContext = updated;
                        SyncSettingsMfaStatusBadge();
                        if (_onActiveAccountContextChanged != null) _onActiveAccountContextChanged(updated);
                    });
                dlg.ShowDialog();
            };
            SetColumn(btnMfaQr, 3);
            row.Children.Add(btnMfaQr);

            divider.Child = row;
            return divider;
        }

        private UIElement BuildBrightnessControlsSection()
        {
            Border divider = new Border
            {
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(0, 1, 0, 0),
                Margin = new Thickness(0, 7, 0, 0),
                Padding = new Thickness(0, 6, 0, 0)
            };

            StackPanel stack = new StackPanel();

            Grid hdr = new Grid { Margin = new Thickness(0, 0, 0, 5) };
            hdr.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            hdr.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            hdr.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            TextBlock title = WidgetTheme.MakeSingleLineText(
                "COLOR BRIGHTNESS & ZONE DIMMING",
                10.4,
                FontWeights.Bold,
                WidgetTheme.BrushCyan,
                WidgetTheme.FontMono);
            SetColumn(title, 0);
            hdr.Children.Add(title);

            TextBlock sub = WidgetTheme.MakeSingleLineText(
                string.Format("3-Column Grouped Controls · Dim down ({0:0}% safe floor — never disappears) or brighten (up to {1:0}%) per zone or color channel",
                    UserDisplaySettings.MinBrightnessPct,
                    UserDisplaySettings.MaxBrightnessPct),
                10.0,
                FontWeights.Normal,
                WidgetTheme.BrushTextMuted,
                WidgetTheme.FontUi);
            sub.Margin = new Thickness(10, 0, 10, 0);
            SetColumn(sub, 1);
            hdr.Children.Add(sub);

            StackPanel colorShortcutBtns = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };

            Button openSidebarBtn = WidgetTheme.MakeTacticalButton(
                "◧ Sidebar (3 Sections)...",
                WidgetTheme.BrushCyan,
                WidgetTheme.BrushCyanDim,
                WidgetTheme.BrushCyan,
                new Thickness(9, 2.5, 9, 2.5));
            openSidebarBtn.MinHeight = 23;
            openSidebarBtn.Margin = new Thickness(0, 0, 6, 0);
            openSidebarBtn.ToolTip = "Customize Sidebar Position (Left / Right) and the 3 Sidebar button sections separately or together";
            openSidebarBtn.Click += delegate
            {
                SwitchSubPage(7);
            };
            colorShortcutBtns.Children.Add(openSidebarBtn);

            Button openBannersBtn = WidgetTheme.MakeTacticalButton(
                "🌤 Button Banner Backgrounds...",
                SurfaceThemePalette.Resolve("banner.main_tabs").AccentForeground,
                SurfaceThemePalette.Resolve("banner.main_tabs").ActiveTabFillBrush,
                SurfaceThemePalette.Resolve("banner.main_tabs").ActiveTabOutlineBrush,
                new Thickness(9, 2.5, 9, 2.5));
            openBannersBtn.MinHeight = 23;
            openBannersBtn.Margin = new Thickness(0, 0, 6, 0);
            openBannersBtn.ToolTip = "Customize the Lighter Sky-Blue Tab Button Banner backgrounds across Main Pages, Sub-Pages, and Sub-Sub-Pages";
            openBannersBtn.Click += delegate
            {
                SwitchSubPage(4);
                if (_surfaceColorsSubPage != null)
                {
                    _surfaceColorsSubPage.SelectCategoryFilter(SurfaceColorCatalog.CategoryTabBanner);
                }
            };
            colorShortcutBtns.Children.Add(openBannersBtn);

            Button openWheelBtn = WidgetTheme.MakeTacticalButton(
                "🎨 Page, Sub-Page & Menu Color Wheel...",
                SurfaceThemePalette.Resolve("sub.settings.colors").AccentForeground,
                SurfaceThemePalette.Resolve("sub.settings.colors").ActiveTabFillBrush,
                SurfaceThemePalette.Resolve("sub.settings.colors").ActiveTabOutlineBrush,
                new Thickness(10, 2.5, 10, 2.5));
            openWheelBtn.MinHeight = 23;
            openWheelBtn.ToolTip = "Open the HSV Color Wheel, Shading, Opacity & Per-Page Brightness editor for all 51 Banners, Main Pages, Sub-Pages, Sub-Sub-Pages, and Menu sections";
            openWheelBtn.Click += delegate
            {
                SwitchSubPage(4);
                if (_surfaceColorsSubPage != null)
                {
                    _surfaceColorsSubPage.SelectCategoryFilter("ALL");
                }
            };
            colorShortcutBtns.Children.Add(openWheelBtn);

            SetColumn(colorShortcutBtns, 2);
            hdr.Children.Add(colorShortcutBtns);
            stack.Children.Add(hdr);

            // 3-Column Categorized Stack (Col 0: Display Zones | Col 1: Status & Alert Channels | Col 2: Telemetry, Text & Reset)
            Grid colsGrid = new Grid();
            colsGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            colsGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(10) });
            colsGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            colsGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(10) });
            colsGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            // Column 0: Display Zones (Global & Banners)
            StackPanel col0Stack;
            Border col0Box = MakeBrightnessCategoryColumn("1 · DISPLAY ZONES (GLOBAL & BANNERS)", WidgetTheme.BrushTextSecondary, out col0Stack);
            col0Stack.Children.Add(BuildBrightnessSliderCell(
                "All Colors (Global)",
                WidgetTheme.BrushTextPrimary,
                UserDisplaySettings.Current.DashboardBrightnessPct,
                "Scale brightness of all colors across the entire dashboard",
                true,
                new Thickness(0, 0, 0, 4),
                out _sldDashboardBright,
                out _lblDashboardBrightVal,
                delegate(double v)
                {
                    ApplyBrightnessField("All Colors brightness", v,
                        delegate(UserDisplaySettings s) { return s.DashboardBrightnessPct; },
                        delegate(UserDisplaySettings s, double nv) { s.DashboardBrightnessPct = nv; });
                }));
            col0Stack.Children.Add(BuildBrightnessSliderCell(
                "Dashboard Top Row",
                WidgetTheme.BrushCyan,
                UserDisplaySettings.Current.TopBannerBrightnessPct,
                "Brighten or dim only the Dashboard Top Row banner independently",
                true,
                new Thickness(0, 0, 0, 4),
                out _sldTopRowBright,
                out _lblTopRowBrightVal,
                delegate(double v)
                {
                    ApplyBrightnessField("Dashboard Top Row brightness", v,
                        delegate(UserDisplaySettings s) { return s.TopBannerBrightnessPct; },
                        delegate(UserDisplaySettings s, double nv) { s.TopBannerBrightnessPct = nv; });
                }));
            col0Stack.Children.Add(BuildBrightnessSliderCell(
                "Minimized Banner",
                WidgetTheme.BrushEmerald,
                UserDisplaySettings.Current.MinimizedBannerBrightnessPct,
                "Brighten or dim only the Minimized Always-on-Top Banner independently",
                true,
                new Thickness(0),
                out _sldMinBannerBright,
                out _lblMinBannerBrightVal,
                delegate(double v)
                {
                    ApplyBrightnessField("Minimized Banner brightness", v,
                        delegate(UserDisplaySettings s) { return s.MinimizedBannerBrightnessPct; },
                        delegate(UserDisplaySettings s, double nv) { s.MinimizedBannerBrightnessPct = nv; });
                }));
            SetColumn(col0Box, 0);
            colsGrid.Children.Add(col0Box);

            // Column 1: Status & Alert Color Channels
            StackPanel col1Stack;
            Border col1Box = MakeBrightnessCategoryColumn("2 · STATUS & ALERT CHANNELS", WidgetTheme.BrushEmerald, out col1Stack);
            col1Stack.Children.Add(BuildBrightnessSliderCell(
                "● Green (Live / Allow)",
                WidgetTheme.BrushEmerald,
                UserDisplaySettings.Current.GreenBrightnessPct,
                "Adjust Green (Live / Allowed / Active) brightness",
                true,
                new Thickness(0, 0, 0, 4),
                out _sldGreenBright,
                out _lblGreenBrightVal,
                delegate(double v)
                {
                    ApplyBrightnessField("Green color brightness", v,
                        delegate(UserDisplaySettings s) { return s.GreenBrightnessPct; },
                        delegate(UserDisplaySettings s, double nv) { s.GreenBrightnessPct = nv; });
                }));
            col1Stack.Children.Add(BuildBrightnessSliderCell(
                "● Red (Blocked / Alert)",
                WidgetTheme.BrushCrimsonBright,
                UserDisplaySettings.Current.RedBrightnessPct,
                "Adjust Red (Blocked / Forensics / Alerts) brightness",
                true,
                new Thickness(0, 0, 0, 4),
                out _sldRedBright,
                out _lblRedBrightVal,
                delegate(double v)
                {
                    ApplyBrightnessField("Red color brightness", v,
                        delegate(UserDisplaySettings s) { return s.RedBrightnessPct; },
                        delegate(UserDisplaySettings s, double nv) { s.RedBrightnessPct = nv; });
                }));
            col1Stack.Children.Add(BuildBrightnessSliderCell(
                "● Yellow / Amber",
                WidgetTheme.BrushAmberBright,
                UserDisplaySettings.Current.AmberBrightnessPct,
                "Adjust Yellow / Amber (Logged / Warnings) brightness",
                true,
                new Thickness(0),
                out _sldAmberBright,
                out _lblAmberBrightVal,
                delegate(double v)
                {
                    ApplyBrightnessField("Yellow / Amber color brightness", v,
                        delegate(UserDisplaySettings s) { return s.AmberBrightnessPct; },
                        delegate(UserDisplaySettings s, double nv) { s.AmberBrightnessPct = nv; });
                }));
            SetColumn(col1Box, 2);
            colsGrid.Children.Add(col1Box);

            // Column 2: Telemetry, Text & Reset Controls
            StackPanel col2Stack;
            Border col2Box = MakeBrightnessCategoryColumn("3 · TELEMETRY & TEXT CHANNELS", WidgetTheme.BrushCyan, out col2Stack);
            col2Stack.Children.Add(BuildBrightnessSliderCell(
                "● Blue / Cyan (Data)",
                WidgetTheme.BrushCyan,
                UserDisplaySettings.Current.CyanBrightnessPct,
                "Adjust Blue / Cyan (Speeds / Data / Certs / WHOIS) brightness",
                true,
                new Thickness(0, 0, 0, 4),
                out _sldCyanBright,
                out _lblCyanBrightVal,
                delegate(double v)
                {
                    ApplyBrightnessField("Blue / Cyan color brightness", v,
                        delegate(UserDisplaySettings s) { return s.CyanBrightnessPct; },
                        delegate(UserDisplaySettings s, double nv) { s.CyanBrightnessPct = nv; });
                }));
            col2Stack.Children.Add(BuildBrightnessSliderCell(
                "● Grey / Text & UI",
                WidgetTheme.BrushSlateGreyBright,
                UserDisplaySettings.Current.NeutralBrightnessPct,
                "Adjust Grey / Slate & Text (LAN / Labels / Borders) brightness",
                true,
                new Thickness(0, 0, 0, 4),
                out _sldNeutralBright,
                out _lblNeutralBrightVal,
                delegate(double v)
                {
                    ApplyBrightnessField("Grey / Text brightness", v,
                        delegate(UserDisplaySettings s) { return s.NeutralBrightnessPct; },
                        delegate(UserDisplaySettings s, double nv) { s.NeutralBrightnessPct = nv; });
                }));

            // Row 3 of Column 2: Aligned Range Floor & Reset Brightness Defaults cell
            Border resetCell = new Border
            {
                Background = WidgetTheme.BrushInputBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(8, 2.5, 6, 2.5),
                MinHeight = 26
            };
            Grid resetGrid = new Grid { VerticalAlignment = VerticalAlignment.Center };
            resetGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            resetGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            TextBlock floorNote = WidgetTheme.MakeSingleLineText(
                string.Format("Range: {0:0}% – {1:0}% (5% steps)", UserDisplaySettings.MinBrightnessPct, UserDisplaySettings.MaxBrightnessPct),
                9.9,
                FontWeights.Normal,
                WidgetTheme.BrushTextMuted,
                WidgetTheme.FontMono);
            floorNote.VerticalAlignment = VerticalAlignment.Center;
            SetColumn(floorNote, 0);
            resetGrid.Children.Add(floorNote);

            Button resetBrightBtn = WidgetTheme.MakeTacticalButton(
                "Reset Brightness Defaults",
                WidgetTheme.BrushTextPrimary,
                WidgetTheme.BrushCardAltBg,
                WidgetTheme.BrushBorderBright,
                new Thickness(9, 2, 9, 2));
            resetBrightBtn.MinHeight = 21;
            resetBrightBtn.ToolTip = "Restore all dashboard, banner zone, and individual color brightness sliders to default preset";
            resetBrightBtn.Click += delegate
            {
                UserDisplaySettings.UpdateAndPersist(delegate(UserDisplaySettings s)
                {
                    s.ResetBrightnessDefaults();
                });
                if (_setFooterNotice != null)
                {
                    _setFooterNotice("Restored all color and banner brightness controls to default preset.");
                }
            };
            SetColumn(resetBrightBtn, 1);
            resetGrid.Children.Add(resetBrightBtn);
            resetCell.Child = resetGrid;
            col2Stack.Children.Add(resetCell);

            SetColumn(col2Box, 4);
            colsGrid.Children.Add(col2Box);

            stack.Children.Add(colsGrid);
            divider.Child = stack;
            return divider;
        }

        private static Border MakeBrightnessCategoryColumn(string headerTitle, Brush accentBrush, out StackPanel innerStack)
        {
            Border box = new Border
            {
                Background = WidgetTheme.BrushCardAltBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(5),
                Padding = new Thickness(7, 5, 7, 6)
            };
            StackPanel sp = new StackPanel();
            TextBlock hdr = WidgetTheme.MakeSingleLineText(headerTitle, 9.5, FontWeights.Bold, accentBrush, WidgetTheme.FontMono);
            hdr.Margin = new Thickness(2, 0, 0, 4);
            sp.Children.Add(hdr);
            innerStack = sp;
            box.Child = sp;
            return box;
        }

        private Border BuildBrightnessSliderCell(
            string label,
            Brush labelBrush,
            double initPct,
            string tooltip,
            bool includeStepButtons,
            Thickness margin,
            out Slider sliderOut,
            out TextBlock valTextOut,
            Action<double> onChanged)
        {
            Border cell = new Border
            {
                Background = WidgetTheme.BrushInputBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(7, 2.5, 7, 2.5),
                MinHeight = 26,
                Margin = margin,
                ToolTip = tooltip
            };

            Grid g = new Grid { VerticalAlignment = VerticalAlignment.Center };
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(146) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star), MinWidth = 64 });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(40) });

            TextBlock lbl = WidgetTheme.MakeSingleLineText(label, 10.2, FontWeights.SemiBold, labelBrush, WidgetTheme.FontUi);
            lbl.Margin = new Thickness(0, 0, 5, 0);
            lbl.VerticalAlignment = VerticalAlignment.Center;
            SetColumn(lbl, 0);
            g.Children.Add(lbl);

            Slider sld = new Slider
            {
                Minimum = UserDisplaySettings.MinBrightnessPct,
                Maximum = UserDisplaySettings.MaxBrightnessPct,
                Value = WidgetTheme.ClampSafe(initPct, UserDisplaySettings.MinBrightnessPct, UserDisplaySettings.MaxBrightnessPct),
                TickFrequency = UserDisplaySettings.BrightnessStepPct,
                SmallChange = UserDisplaySettings.BrightnessStepPct,
                LargeChange = 10.0,
                IsSnapToTickEnabled = true,
                IsMoveToPointEnabled = true,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(3, 0, 3, 0),
                Cursor = Cursors.Hand
            };

            if (includeStepButtons)
            {
                Button minusBtn = WidgetTheme.MakeTacticalButton("−", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(5.5, 0.5, 5.5, 0.5));
                minusBtn.MinHeight = 19;
                minusBtn.Margin = new Thickness(0, 0, 2, 0);
                minusBtn.Click += delegate
                {
                    sld.Value = WidgetTheme.ClampSafe(sld.Value - UserDisplaySettings.BrightnessStepPct, UserDisplaySettings.MinBrightnessPct, UserDisplaySettings.MaxBrightnessPct);
                };
                SetColumn(minusBtn, 1);
                g.Children.Add(minusBtn);

                Button plusBtn = WidgetTheme.MakeTacticalButton("+", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(5.5, 0.5, 5.5, 0.5));
                plusBtn.MinHeight = 19;
                plusBtn.Margin = new Thickness(2, 0, 4, 0);
                plusBtn.Click += delegate
                {
                    sld.Value = WidgetTheme.ClampSafe(sld.Value + UserDisplaySettings.BrightnessStepPct, UserDisplaySettings.MinBrightnessPct, UserDisplaySettings.MaxBrightnessPct);
                };
                SetColumn(plusBtn, 3);
                g.Children.Add(plusBtn);
            }

            SetColumn(sld, 2);
            g.Children.Add(sld);

            TextBlock valTb = WidgetTheme.MakeSingleLineText(
                string.Format("{0:0}%", sld.Value),
                10.4,
                FontWeights.Bold,
                labelBrush,
                WidgetTheme.FontMono);
            valTb.TextAlignment = TextAlignment.Right;
            valTb.VerticalAlignment = VerticalAlignment.Center;
            SetColumn(valTb, 4);
            g.Children.Add(valTb);

            TextBlock capturedValTb = valTb;
            sld.ValueChanged += delegate(object sender, RoutedPropertyChangedEventArgs<double> e)
            {
                double rounded = Math.Round(e.NewValue, 0);
                capturedValTb.Text = string.Format("{0:0}%", rounded);
                if (_suppressDisplaySync) return;
                if (onChanged != null) onChanged(rounded);
            };

            sliderOut = sld;
            valTextOut = valTb;
            cell.Child = g;
            return cell;
        }

        private void ApplyBrightnessField(
            string label,
            double nextPct,
            Func<UserDisplaySettings, double> getter,
            Action<UserDisplaySettings, double> setter)
        {
            double clamped = WidgetTheme.ClampSafe(Math.Round(nextPct, 0), UserDisplaySettings.MinBrightnessPct, UserDisplaySettings.MaxBrightnessPct);
            if (Math.Abs(getter(UserDisplaySettings.Current) - clamped) < 0.5) return;
            UserDisplaySettings.UpdateAndPersist(delegate(UserDisplaySettings s)
            {
                setter(s, clamped);
            });
            if (_setFooterNotice != null)
            {
                _setFooterNotice(string.Format("{0} set to {1:0}% (saved for current user across reboots).", label, clamped));
            }
        }

        private void AdjustAppFontSize(double delta)
        {
            UserDisplaySettings.UpdateAndPersist(delegate(UserDisplaySettings s)
            {
                s.AppFontSize = s.AppFontSize + delta;
            });
            if (_setFooterNotice != null)
            {
                _setFooterNotice(string.Format("App font size set to {0:0.0} px (saved for current user across reboots).", UserDisplaySettings.Current.AppFontSize));
            }
        }

        private void AdjustPageTabFontSize(double delta)
        {
            UserDisplaySettings.UpdateAndPersist(delegate(UserDisplaySettings s)
            {
                s.PageTabFontSize = s.PageTabFontSize + delta;
                for (int sec = 0; sec < 3; sec++)
                {
                    LeftSidebarSectionStyleConfig c = s.GetLeftSidebarSection(sec);
                    if (c != null) c.FontSize = c.FontSize + delta;
                }
            });
            if (_setFooterNotice != null)
            {
                _setFooterNotice(string.Format("Page Tab & Sidebar font size adjusted ({0:0.0} px; per-section tuning available in Settings → Sidebar).", UserDisplaySettings.Current.PageTabFontSize));
            }
        }

        private void SyncDisplayControlsFromCurrentSettings()
        {
            UserDisplaySettings cur = UserDisplaySettings.Current;
            _suppressDisplaySync = true;
            try
            {
                if (_appFontReadoutText != null)
                {
                    _appFontReadoutText.Text = string.Format("{0:0.0} px", cur.AppFontSize);
                }
                if (_tabFontReadoutText != null)
                {
                    _tabFontReadoutText.Text = string.Format("{0:0.0} px", cur.PageTabFontSize);
                }
                if (_timezoneCombo != null)
                {
                    _timezoneCombo.SelectedIndex = cur.UseLocalTimezone ? 1 : 0;
                }
                if (_dateFormatCombo != null)
                {
                    int matchIdx = 0;
                    for (int i = 0; i < _dateFormatCombo.Items.Count; i++)
                    {
                        DateFormatPreset p = _dateFormatCombo.Items[i] as DateFormatPreset;
                        if (p != null && string.Equals(p.Pattern, cur.DateFormatPattern, StringComparison.Ordinal))
                        {
                            matchIdx = i;
                            break;
                        }
                    }
                    _dateFormatCombo.SelectedIndex = matchIdx;
                }
                if (_liveDateTimePreviewBadge != null)
                {
                    _liveDateTimePreviewBadge.Text = "Preview: " + cur.FormatDateTime(DateTime.UtcNow) + "  ·  " + cur.TimezoneShortBadge;
                }
                SyncBrightnessSlider(_sldDashboardBright, _lblDashboardBrightVal, cur.DashboardBrightnessPct);
                SyncBrightnessSlider(_sldTopRowBright, _lblTopRowBrightVal, cur.TopBannerBrightnessPct);
                SyncBrightnessSlider(_sldMinBannerBright, _lblMinBannerBrightVal, cur.MinimizedBannerBrightnessPct);
                SyncBrightnessSlider(_sldGreenBright, _lblGreenBrightVal, cur.GreenBrightnessPct);
                SyncBrightnessSlider(_sldRedBright, _lblRedBrightVal, cur.RedBrightnessPct);
                SyncBrightnessSlider(_sldAmberBright, _lblAmberBrightVal, cur.AmberBrightnessPct);
                SyncBrightnessSlider(_sldCyanBright, _lblCyanBrightVal, cur.CyanBrightnessPct);
                SyncBrightnessSlider(_sldNeutralBright, _lblNeutralBrightVal, cur.NeutralBrightnessPct);
                if (_leftSidebarSubPage != null)
                {
                    _leftSidebarSubPage.SyncFromSettings();
                }
            }
            finally
            {
                _suppressDisplaySync = false;
            }
        }

        private static void SyncBrightnessSlider(Slider sld, TextBlock valTb, double pct)
        {
            double clamped = WidgetTheme.ClampSafe(Math.Round(pct, 0), UserDisplaySettings.MinBrightnessPct, UserDisplaySettings.MaxBrightnessPct);
            if (sld != null && Math.Abs(sld.Value - clamped) >= 0.5)
            {
                sld.Value = clamped;
            }
            if (valTb != null)
            {
                valTb.Text = string.Format("{0:0}%", clamped);
            }
        }

        private void BuildSectionHeader()
        {
            Border hdrBar = new Border
            {
                Background = WidgetTheme.BrushHeaderBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(0, 0, 0, 1),
                Padding = new Thickness(10, 6, 10, 6),
                Margin = new Thickness(0, 0, 0, 6)
            };

            Grid g = new Grid();
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            TextBlock titleTb = WidgetTheme.MakeSingleLineText(
                "WINSECUREPC SOFTWARE LOGS & RETENTION POLICY",
                10.8,
                FontWeights.Bold,
                WidgetTheme.BrushCyan,
                WidgetTheme.FontMono);
            titleTb.VerticalAlignment = VerticalAlignment.Center;
            SetColumn(titleTb, 0);
            g.Children.Add(titleTb);

            TextBlock sub = WidgetTheme.MakeSingleLineText(
                "Internal WinSecurePC logs (excludes OS Event Logs)",
                10.3,
                FontWeights.Normal,
                WidgetTheme.BrushTextMuted,
                WidgetTheme.FontUi);
            sub.VerticalAlignment = VerticalAlignment.Center;
            sub.Margin = new Thickness(10, 0, 14, 0);
            SetColumn(sub, 1);
            g.Children.Add(sub);

            _footprintSummaryText = WidgetTheme.MakeSingleLineText(
                "",
                10.1,
                FontWeights.SemiBold,
                WidgetTheme.BrushTextSecondary,
                WidgetTheme.FontMono);
            _footprintSummaryText.VerticalAlignment = VerticalAlignment.Center;
            _footprintSummaryText.Margin = new Thickness(0, 0, 10, 0);
            SetColumn(_footprintSummaryText, 2);
            g.Children.Add(_footprintSummaryText);

            Border polPill = new Border
            {
                Background = WidgetTheme.BrushEmeraldDim,
                BorderBrush = WidgetTheme.BrushEmerald,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(8, 2, 8, 2),
                VerticalAlignment = VerticalAlignment.Center
            };
            _policySummaryBadge = WidgetTheme.MakeSingleLineText(
                "MAX 50 MB · 90-DAY ROLLOVER · 14 ARCHIVES",
                9.8,
                FontWeights.Bold,
                WidgetTheme.BrushEmerald,
                WidgetTheme.FontMono);
            polPill.Child = _policySummaryBadge;
            SetColumn(polPill, 3);
            g.Children.Add(polPill);

            hdrBar.Child = g;
            SetRow(hdrBar, 1);
            _displayAndLogsSubPage.Children.Add(hdrBar);
        }

        public void ConfigureLlmSettingsHandlers(
            Action<LlmSettingsConfig> onSaveLlmSettings,
            Action<LlmSettingsConfig> onTestLlmConnection)
        {
            _requestSaveLlmSettings = onSaveLlmSettings;
            _requestTestLlmConnection = onTestLlmConnection;
        }

        private void BuildLlmDefenseAndGgufGridSubPage()
        {
            // Row 0: Master Control & Status Bar (Activate LLM + Title + Status Pill + Test Connection + Save LLM Settings)
            Border masterBar = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(12, 7, 12, 7),
                Margin = new Thickness(0, 0, 0, 8)
            };

            Grid hdrGrid = new Grid();
            hdrGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            hdrGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            hdrGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            hdrGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            Border activateBox = new Border
            {
                Background = WidgetTheme.BrushCardAltBg,
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(5),
                Padding = new Thickness(8, 3, 10, 3),
                Margin = new Thickness(0, 0, 12, 0),
                VerticalAlignment = VerticalAlignment.Center
            };
            _chkActivateLlm = WidgetTheme.MakeColoredCheckBox(
                "Activate LLM",
                WidgetTheme.BrushEmerald,
                WidgetTheme.BrushEmeraldDim,
                WidgetTheme.BrushTextPrimary);
            _chkActivateLlm.FontWeight = FontWeights.Bold;
            _chkActivateLlm.IsChecked = false;
            _chkActivateLlm.ToolTip = "Master switch: when ON, LLM Defense runs automatically on schedule and stays always-ready for on-demand forensic analysis; when OFF, no LLM connections are made and the LLM page remains hidden (5-Layer CPU Logic Gates still run 24/7). Click Save LLM Settings to apply.";
            _chkActivateLlm.Checked += delegate { OnActivateLlmToggledInForm(); };
            _chkActivateLlm.Unchecked += delegate { OnActivateLlmToggledInForm(); };
            activateBox.Child = _chkActivateLlm;
            SetColumn(activateBox, 0);
            hdrGrid.Children.Add(activateBox);

            TextBlock titleTb = WidgetTheme.MakeSingleLineText(
                "LLM ENGINE, 5-LAYER LOGIC GATES & OFFICIAL GGUF PROVISIONING",
                10.8,
                FontWeights.Bold,
                WidgetTheme.BrushCyan,
                WidgetTheme.FontMono);
            titleTb.VerticalAlignment = VerticalAlignment.Center;
            SetColumn(titleTb, 1);
            hdrGrid.Children.Add(titleTb);

            TextBlock subTb = WidgetTheme.MakeSingleLineText(
                "5-Layer CPU Logic Gates run 24/7 at 0 MB VRAM · Enabling Activate LLM runs Always-Ready Auto Defense",
                10.0,
                FontWeights.Normal,
                WidgetTheme.BrushTextMuted,
                WidgetTheme.FontUi);
            subTb.Margin = new Thickness(10, 0, 10, 0);
            subTb.VerticalAlignment = VerticalAlignment.Center;
            SetColumn(subTb, 2);
            hdrGrid.Children.Add(subTb);

            StackPanel hdrActions = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                VerticalAlignment = VerticalAlignment.Center
            };

            _llmStatusPillBorder = new Border
            {
                Background = WidgetTheme.BrushCardAltBg,
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(8, 2, 8, 2),
                Margin = new Thickness(0, 0, 8, 0),
                VerticalAlignment = VerticalAlignment.Center
            };
            _llmStatusPillText = WidgetTheme.MakeSingleLineText(
                "DEACTIVATED (UI HIDDEN)",
                9.8,
                FontWeights.Bold,
                WidgetTheme.BrushTextSecondary,
                WidgetTheme.FontMono);
            _llmStatusPillBorder.Child = _llmStatusPillText;
            hdrActions.Children.Add(_llmStatusPillBorder);

            Button testBtn = WidgetTheme.MakeTacticalButton(
                "⚡ Test Connection",
                WidgetTheme.BrushCyan,
                WidgetTheme.BrushCyanDim,
                WidgetTheme.BrushCyan,
                new Thickness(10, 3, 10, 3));
            testBtn.MinHeight = 26;
            testBtn.Margin = new Thickness(0, 0, 6, 0);
            testBtn.ToolTip = "Verify connectivity and JSON response against the configured Local LLM URL/Port, Sandboxed GGUF, or Cloud API Key";
            testBtn.Click += delegate
            {
                if (_requestTestLlmConnection != null)
                {
                    _requestTestLlmConnection(BuildLlmSettingsFromControls());
                }
            };
            hdrActions.Children.Add(testBtn);

            Button saveLlmBtn = WidgetTheme.MakeTacticalButton(
                "Save LLM Settings",
                WidgetTheme.BrushEmerald,
                WidgetTheme.BrushEmeraldDim,
                WidgetTheme.BrushEmerald,
                new Thickness(11, 3, 11, 3));
            saveLlmBtn.MinHeight = 26;
            saveLlmBtn.ToolTip = "Seal LLM, 5-Layer Logic Gate & Official GGUF Auto-Download settings into PQC vault (data/llm-config.pqc.json)";
            saveLlmBtn.Click += delegate
            {
                if (_requestSaveLlmSettings != null)
                {
                    _requestSaveLlmSettings(BuildLlmSettingsFromControls());
                }
            };
            hdrActions.Children.Add(saveLlmBtn);

            SetColumn(hdrActions, 3);
            hdrGrid.Children.Add(hdrActions);
            masterBar.Child = hdrGrid;
            SetRow(masterBar, 0);
            _llmSubPage.Children.Add(masterBar);

            // Row 1: Scrollable 2-Column × 2-Row Structured Settings Matrix
            ScrollViewer scroller = new ScrollViewer
            {
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled
            };

            Grid matrix = new Grid();
            matrix.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            matrix.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(10) });
            matrix.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            matrix.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            matrix.RowDefinitions.Add(new RowDefinition { Height = new GridLength(10) });
            matrix.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            // =========================================================================
            // CARD 1 (Row 0, Col 0): 1. CONNECTION ENDPOINT & OPTIONAL SSH TUNNEL
            // =========================================================================
            Border connCard = MakeLlmGridCard();
            StackPanel connStack = new StackPanel();
            connStack.Children.Add(MakeLlmCardHeader(
                "1 · CONNECTION ENDPOINT & OPTIONAL SSH TUNNEL",
                "Local URL/Port, Sandboxed GGUF, or Cloud TLS 1.3 API",
                WidgetTheme.BrushCyan,
                null));

            // Row A: Connection Type
            Grid modeRow = MakeFormLabelFieldRow("Connection Mode", 104, new Thickness(0, 0, 0, 6));
            _llmConnTypeCombo = WidgetTheme.MakeDarkComboBox(false, "Choose Local LLM server (URL & Port), Sandboxed Embedded GGUF (llama.cpp + gguf-recon), or Cloud LLM API Key");
            _llmConnTypeCombo.MinHeight = 25;
            _llmConnTypeCombo.HorizontalAlignment = HorizontalAlignment.Stretch;
            _llmConnTypeCombo.Items.Add(new StringOptionItem { Value = "Local", Label = "Local LLM Server (URL & TCP Port)" });
            _llmConnTypeCombo.Items.Add(new StringOptionItem { Value = "Embedded", Label = "Embedded Local GGUF (Sandboxed llama.cpp)" });
            _llmConnTypeCombo.Items.Add(new StringOptionItem { Value = "Cloud", Label = "Cloud LLM Provider (TLS 1.3 API Key)" });
            _llmConnTypeCombo.SelectedIndex = 0;
            _llmConnTypeCombo.SelectionChanged += delegate { SyncConnectionPanelVisibility(); };
            SetColumn(_llmConnTypeCombo, 1);
            modeRow.Children.Add(_llmConnTypeCombo);
            connStack.Children.Add(modeRow);

            // Local Endpoint Panel (Structured 2-Column Rows)
            _localEndpointPanel = new StackPanel();

            Grid locRow1 = new Grid { Margin = new Thickness(0, 0, 0, 6) };
            locRow1.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(104) });
            locRow1.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            locRow1.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            locRow1.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(76) });

            TextBlock lblUrl = MakeAlignedRowLabel("Base URL");
            SetColumn(lblUrl, 0);
            locRow1.Children.Add(lblUrl);
            _llmLocalUrlBox = MakeStretchLlmTextBox("http://127.0.0.1", 256, "Local or LAN LLM base URL (e.g. http://127.0.0.1 or https://llm.lan)");
            _llmLocalUrlBox.Margin = new Thickness(0, 0, 10, 0);
            SetColumn(_llmLocalUrlBox, 1);
            locRow1.Children.Add(_llmLocalUrlBox);

            TextBlock lblPort = MakeAlignedRowLabel("Port");
            lblPort.Margin = new Thickness(0, 0, 6, 0);
            SetColumn(lblPort, 2);
            locRow1.Children.Add(lblPort);
            _llmLocalPortBox = MakeStretchLlmTextBox("11434", 6, "Local LLM TCP port (e.g. 11434 for Ollama, 1234 for LM Studio, 8000 for vLLM)");
            SetColumn(_llmLocalPortBox, 3);
            locRow1.Children.Add(_llmLocalPortBox);
            _localEndpointPanel.Children.Add(locRow1);

            Grid locRow2 = new Grid { Margin = new Thickness(0, 0, 0, 6) };
            locRow2.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(104) });
            locRow2.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            locRow2.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            locRow2.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            locRow2.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            TextBlock lblLocMod = MakeAlignedRowLabel("Model Tag");
            SetColumn(lblLocMod, 0);
            locRow2.Children.Add(lblLocMod);
            _llmLocalModelBox = MakeStretchLlmTextBox("llama3.1:8b", 128, "Local model tag (e.g. llama3.1:8b, qwen3:4b, qwen3:8b)");
            _llmLocalModelBox.Margin = new Thickness(0, 0, 10, 0);
            SetColumn(_llmLocalModelBox, 1);
            locRow2.Children.Add(_llmLocalModelBox);

            TextBlock lblLocTok = MakeAlignedRowLabel("Token (Opt)");
            lblLocTok.Margin = new Thickness(0, 0, 6, 0);
            SetColumn(lblLocTok, 2);
            locRow2.Children.Add(lblLocTok);
            _llmLocalTokenBox = MakeStretchLlmPasswordBox(512, "Optional Bearer token for local servers that require auth (OpenWebUI / vLLM)");
            SetColumn(_llmLocalTokenBox, 3);
            locRow2.Children.Add(_llmLocalTokenBox);

            StackPanel locTokRight = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            _llmLocalTokenBadge = WidgetTheme.MakeSingleLineText("", 9.6, FontWeights.Bold, WidgetTheme.BrushEmerald, WidgetTheme.FontMono);
            _llmLocalTokenBadge.VerticalAlignment = VerticalAlignment.Center;
            _llmLocalTokenBadge.Margin = new Thickness(5, 0, 4, 0);
            _llmLocalTokenBadge.Visibility = Visibility.Collapsed;
            locTokRight.Children.Add(_llmLocalTokenBadge);

            _btnClearLocalToken = WidgetTheme.MakeTacticalButton("Clear", WidgetTheme.BrushAmber, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(6, 1, 6, 1));
            _btnClearLocalToken.MinHeight = 22;
            _btnClearLocalToken.Visibility = Visibility.Collapsed;
            _btnClearLocalToken.ToolTip = "Clear saved local auth token on next Save LLM Settings";
            _btnClearLocalToken.Click += delegate
            {
                _clearLocalTokenRequested = true;
                _hasSavedLocalToken = false;
                _llmLocalTokenBox.Password = "";
                _llmLocalTokenBadge.Text = "Clear on Save";
                _llmLocalTokenBadge.Foreground = WidgetTheme.BrushAmber;
                _llmLocalTokenBadge.Visibility = Visibility.Visible;
                _btnClearLocalToken.Visibility = Visibility.Collapsed;
            };
            locTokRight.Children.Add(_btnClearLocalToken);
            SetColumn(locTokRight, 4);
            locRow2.Children.Add(locTokRight);
            _localEndpointPanel.Children.Add(locRow2);
            connStack.Children.Add(_localEndpointPanel);

            // Optional Dynamic Managed SSH Tunnel & Self-Signed TLS Pin Section (Local Mode)
            StackPanel advLocalStack = new StackPanel();
            Grid pinAndSshToggleRow = new Grid { Margin = new Thickness(0, 0, 0, 4) };
            pinAndSshToggleRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(104) });
            pinAndSshToggleRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            pinAndSshToggleRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            TextBlock lblPin = MakeAlignedRowLabel("TLS Pin (Opt)");
            SetColumn(lblPin, 0);
            pinAndSshToggleRow.Children.Add(lblPin);

            _llmTlsThumbprintBox = MakeStretchLlmTextBox("", 96, "Optional SHA-256 (64-hex) or SHA-1 (40-hex) certificate thumbprint to trust a self-signed HTTPS Local/LAN LLM server");
            _llmTlsThumbprintBox.Margin = new Thickness(0, 0, 10, 0);
            SetColumn(_llmTlsThumbprintBox, 1);
            pinAndSshToggleRow.Children.Add(_llmTlsThumbprintBox);

            _chkLlmManagedSshTunnel = WidgetTheme.MakeColoredCheckBox(
                "Managed SSH Tunnel Keepalive",
                WidgetTheme.BrushCyan,
                WidgetTheme.BrushCyanDim,
                WidgetTheme.BrushTextSecondary);
            _chkLlmManagedSshTunnel.IsChecked = false;
            _chkLlmManagedSshTunnel.VerticalAlignment = VerticalAlignment.Center;
            _chkLlmManagedSshTunnel.ToolTip = "Optional: Automatically maintain & reconnect an OpenSSH port-forward from your entered Base URL & Port above to a remote SSH LLM server (zero hardcoded IPs/ports)";
            _chkLlmManagedSshTunnel.Checked += delegate { SyncSshTunnelFieldsVisibility(); };
            _chkLlmManagedSshTunnel.Unchecked += delegate { SyncSshTunnelFieldsVisibility(); };
            SetColumn(_chkLlmManagedSshTunnel, 2);
            pinAndSshToggleRow.Children.Add(_chkLlmManagedSshTunnel);
            advLocalStack.Children.Add(pinAndSshToggleRow);

            Border sshBox = new Border
            {
                Background = WidgetTheme.BrushCardAltBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(5),
                Padding = new Thickness(8, 6, 8, 6),
                Margin = new Thickness(0, 2, 0, 0),
                Visibility = Visibility.Collapsed
            };
            StackPanel sshStack = new StackPanel();
            Grid sshRow1 = new Grid { Margin = new Thickness(0, 0, 0, 5) };
            sshRow1.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(76) });
            sshRow1.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            sshRow1.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            sshRow1.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(58) });
            sshRow1.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            sshRow1.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(105) });

            TextBlock lblSshHost = MakeAlignedRowLabel("SSH Host");
            SetColumn(lblSshHost, 0);
            sshRow1.Children.Add(lblSshHost);
            _llmSshHostBox = MakeStretchLlmTextBox("", 253, "Remote SSH server hostname or IP (forwards your configured Local URL:Port -> remote 127.0.0.1:Port)");
            _llmSshHostBox.Margin = new Thickness(0, 0, 8, 0);
            SetColumn(_llmSshHostBox, 1);
            sshRow1.Children.Add(_llmSshHostBox);

            TextBlock lblSshPort = MakeAlignedRowLabel("Port");
            lblSshPort.Margin = new Thickness(0, 0, 5, 0);
            SetColumn(lblSshPort, 2);
            sshRow1.Children.Add(lblSshPort);
            _llmSshPortBox = MakeStretchLlmTextBox("22", 5, "Remote SSH server TCP port (default 22)");
            _llmSshPortBox.Margin = new Thickness(0, 0, 8, 0);
            SetColumn(_llmSshPortBox, 3);
            sshRow1.Children.Add(_llmSshPortBox);

            TextBlock lblSshUsr = MakeAlignedRowLabel("User");
            lblSshUsr.Margin = new Thickness(0, 0, 5, 0);
            SetColumn(lblSshUsr, 4);
            sshRow1.Children.Add(lblSshUsr);
            _llmSshUserBox = MakeStretchLlmTextBox("", 64, "Remote SSH username for key-authenticated port forwarding");
            SetColumn(_llmSshUserBox, 5);
            sshRow1.Children.Add(_llmSshUserBox);
            sshStack.Children.Add(sshRow1);

            Grid sshRow2 = new Grid();
            sshRow2.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(76) });
            sshRow2.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            sshRow2.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            TextBlock lblSshKey = MakeAlignedRowLabel("Key (Opt)");
            SetColumn(lblSshKey, 0);
            sshRow2.Children.Add(lblSshKey);
            _llmSshKeyPathBox = MakeStretchLlmTextBox("", 512, "Optional path to SSH private key file (e.g. id_ed25519); leave blank to use default user ~/.ssh key");
            _llmSshKeyPathBox.Margin = new Thickness(0, 0, 6, 0);
            SetColumn(_llmSshKeyPathBox, 1);
            sshRow2.Children.Add(_llmSshKeyPathBox);

            Button browseSshKeyBtn = WidgetTheme.MakeTacticalButton("Browse Key…", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardBg, WidgetTheme.BrushBorder, new Thickness(8, 2, 8, 2));
            browseSshKeyBtn.MinHeight = 24;
            browseSshKeyBtn.ToolTip = "Select local OpenSSH private key file for non-interactive tunnel keepalive";
            browseSshKeyBtn.Click += delegate
            {
                OpenFileDialog dlg = new OpenFileDialog
                {
                    Title = "Select OpenSSH Private Key File",
                    Filter = "SSH Keys (id_ed25519;id_rsa;*.pem;*.key;*.*)|*.*",
                    CheckFileExists = true
                };
                if (dlg.ShowDialog() == true)
                {
                    _llmSshKeyPathBox.Text = dlg.FileName;
                }
            };
            SetColumn(browseSshKeyBtn, 2);
            sshRow2.Children.Add(browseSshKeyBtn);
            sshStack.Children.Add(sshRow2);

            sshBox.Child = sshStack;
            _sshTunnelFieldsPanel = sshBox;
            advLocalStack.Children.Add(sshBox);
            _localAdvancedTunnelRow = advLocalStack;
            connStack.Children.Add(advLocalStack);

            // Cloud Endpoint Panel (Structured Rows)
            _cloudEndpointPanel = new StackPanel { Visibility = Visibility.Collapsed };
            Grid cldRow1 = new Grid { Margin = new Thickness(0, 0, 0, 6) };
            cldRow1.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(104) });
            cldRow1.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            cldRow1.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            cldRow1.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            TextBlock lblProv = MakeAlignedRowLabel("Cloud Provider");
            SetColumn(lblProv, 0);
            cldRow1.Children.Add(lblProv);
            _llmCloudProviderCombo = WidgetTheme.MakeDarkComboBox(false, "Select major Cloud LLM provider (HTTPS TLS 1.3 only)");
            _llmCloudProviderCombo.MinHeight = 25;
            _llmCloudProviderCombo.Margin = new Thickness(0, 0, 10, 0);
            string[] providers = LlmSettingsConfig.GetSupportedCloudProviders();
            for (int i = 0; i < providers.Length; i++)
            {
                _llmCloudProviderCombo.Items.Add(providers[i]);
            }
            _llmCloudProviderCombo.SelectedIndex = 0;
            _llmCloudProviderCombo.SelectionChanged += delegate { OnCloudProviderSelectionChanged(); };
            SetColumn(_llmCloudProviderCombo, 1);
            cldRow1.Children.Add(_llmCloudProviderCombo);

            TextBlock lblCldMod = MakeAlignedRowLabel("Model");
            lblCldMod.Margin = new Thickness(0, 0, 6, 0);
            SetColumn(lblCldMod, 2);
            cldRow1.Children.Add(lblCldMod);
            _llmCloudModelBox = MakeStretchLlmTextBox("gpt-4o", 128, "Cloud model identifier (e.g. gpt-4o, claude-sonnet-4-20250514, gemini-2.5-pro)");
            SetColumn(_llmCloudModelBox, 3);
            cldRow1.Children.Add(_llmCloudModelBox);
            _cloudEndpointPanel.Children.Add(cldRow1);

            Grid cldRow2 = new Grid();
            cldRow2.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(104) });
            cldRow2.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            cldRow2.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            TextBlock lblApiKey = MakeAlignedRowLabel("Cloud API Key");
            SetColumn(lblApiKey, 0);
            cldRow2.Children.Add(lblApiKey);
            _llmCloudApiKeyBox = MakeStretchLlmPasswordBox(512, "Cloud API Key (encrypted at rest via PQC vault; leave blank to keep existing saved key)");
            SetColumn(_llmCloudApiKeyBox, 1);
            cldRow2.Children.Add(_llmCloudApiKeyBox);

            StackPanel cldKeyRight = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            _llmCloudKeyBadge = WidgetTheme.MakeSingleLineText("", 9.6, FontWeights.Bold, WidgetTheme.BrushEmerald, WidgetTheme.FontMono);
            _llmCloudKeyBadge.VerticalAlignment = VerticalAlignment.Center;
            _llmCloudKeyBadge.Margin = new Thickness(6, 0, 4, 0);
            _llmCloudKeyBadge.Visibility = Visibility.Collapsed;
            cldKeyRight.Children.Add(_llmCloudKeyBadge);

            _btnClearCloudKey = WidgetTheme.MakeTacticalButton("Clear", WidgetTheme.BrushAmber, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(6, 1, 6, 1));
            _btnClearCloudKey.MinHeight = 22;
            _btnClearCloudKey.Visibility = Visibility.Collapsed;
            _btnClearCloudKey.ToolTip = "Clear saved Cloud API key on next Save LLM Settings";
            _btnClearCloudKey.Click += delegate
            {
                _clearCloudKeyRequested = true;
                _hasSavedCloudKey = false;
                _llmCloudApiKeyBox.Password = "";
                _llmCloudKeyBadge.Text = "Clear on Save";
                _llmCloudKeyBadge.Foreground = WidgetTheme.BrushAmber;
                _llmCloudKeyBadge.Visibility = Visibility.Visible;
                _btnClearCloudKey.Visibility = Visibility.Collapsed;
            };
            cldKeyRight.Children.Add(_btnClearCloudKey);
            SetColumn(cldKeyRight, 2);
            cldRow2.Children.Add(cldKeyRight);
            _cloudEndpointPanel.Children.Add(cldRow2);
            connStack.Children.Add(_cloudEndpointPanel);

            // Embedded Mode Note Panel
            _embeddedEndpointPanel = new StackPanel { Visibility = Visibility.Collapsed };
            Border embInfoBox = new Border
            {
                Background = WidgetTheme.BrushEmeraldDim,
                BorderBrush = WidgetTheme.BrushEmerald,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(5),
                Padding = new Thickness(9, 6, 9, 6)
            };
            TextBlock embHint = new TextBlock
            {
                Text = "Sandboxed Local GGUF Mode Active — auto-download an official 3B–4B or 8B–9B model in Section 3 below or select any local .gguf in Section 4. Runs strictly outside Admin/SYSTEM at Low-Integrity (S-1-16-4096) with 127.0.0.1 WFP Air-Gap.",
                FontFamily = WidgetTheme.FontUi,
                FontSize = 10.2,
                Foreground = WidgetTheme.BrushTextPrimary,
                TextWrapping = TextWrapping.Wrap
            };
            embInfoBox.Child = embHint;
            _embeddedEndpointPanel.Children.Add(embInfoBox);
            connStack.Children.Add(_embeddedEndpointPanel);

            connCard.Child = connStack;
            SetRow(connCard, 0);
            SetColumn(connCard, 0);
            matrix.Children.Add(connCard);

            // =========================================================================
            // CARD 2 (Row 0, Col 1): 2. 5-LAYER CPU LOGIC GATES & AUTONOMOUS POLICY
            // =========================================================================
            Border logicGateCard = MakeLlmGridCard();
            StackPanel logicGateStack = new StackPanel();

            _logicGateStatusPillBorder = new Border
            {
                Background = WidgetTheme.BrushEmeraldDim,
                BorderBrush = WidgetTheme.BrushEmerald,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(8, 2, 8, 2),
                VerticalAlignment = VerticalAlignment.Center
            };
            _logicGateStatusPillText = WidgetTheme.MakeSingleLineText("LOGIC GATES: ACTIVE · 0 MB VRAM", 9.6, FontWeights.Bold, WidgetTheme.BrushEmerald, WidgetTheme.FontMono);
            _logicGateStatusPillBorder.Child = _logicGateStatusPillText;

            logicGateStack.Children.Add(MakeLlmCardHeader(
                "2 · 5-LAYER CPU LOGIC GATES & AUTONOMOUS POLICY",
                "Cumulative OS/Process/Traffic Clue Stacking + Safety Invariants",
                WidgetTheme.BrushEmerald,
                _logicGateStatusPillBorder));

            // 2-Column × 3-Row Policy Checkbox Grid
            Grid chkMatrix = new Grid { Margin = new Thickness(0, 0, 0, 6) };
            chkMatrix.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            chkMatrix.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(8) });
            chkMatrix.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            chkMatrix.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            chkMatrix.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            chkMatrix.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            _chkEnableLogicGates = WidgetTheme.MakeColoredCheckBox(
                "5-Layer CPU Logic Gates (0 MB VRAM)",
                WidgetTheme.BrushEmerald,
                WidgetTheme.BrushEmeraldDim,
                WidgetTheme.BrushTextPrimary);
            _chkEnableLogicGates.IsChecked = true;
            _chkEnableLogicGates.Margin = new Thickness(0, 2, 0, 5);
            _chkEnableLogicGates.ToolTip = "Always-on C# deterministic reasoning cascade: stacks independent clues across Event Logs, services, processes, signatures, and network flows in <15ms with 0 MB GPU VRAM";
            SetRow(_chkEnableLogicGates, 0);
            SetColumn(_chkEnableLogicGates, 0);
            chkMatrix.Children.Add(_chkEnableLogicGates);

            _chkLogicGateAutoContain = WidgetTheme.MakeColoredCheckBox(
                "Auto-Contain Stacked Threats (≥75 pt)",
                WidgetTheme.BrushCrimsonBright,
                WidgetTheme.BrushCrimsonDim,
                WidgetTheme.BrushTextPrimary);
            _chkLogicGateAutoContain.IsChecked = true;
            _chkLogicGateAutoContain.Margin = new Thickness(0, 2, 0, 5);
            _chkLogicGateAutoContain.ToolTip = "Automatically block external C2/tripwire targets when 3+ stacked Logic Gate clues reach ≥75/100 RULE_GATE_SCORE (enforced through LlmActionSafetyGate)";
            SetRow(_chkLogicGateAutoContain, 0);
            SetColumn(_chkLogicGateAutoContain, 2);
            chkMatrix.Children.Add(_chkLogicGateAutoContain);

            _chkLogicGateSmart8020 = WidgetTheme.MakeColoredCheckBox(
                "80/20 Smart Auto Escalation (Save GPU)",
                WidgetTheme.BrushCyan,
                WidgetTheme.BrushCyanDim,
                WidgetTheme.BrushTextPrimary);
            _chkLogicGateSmart8020.IsChecked = false;
            _chkLogicGateSmart8020.Margin = new Thickness(0, 2, 0, 5);
            _chkLogicGateSmart8020.ToolTip = "Pareto 80/20 Gate: when checked, periodic Auto sweeps skip waking the LLM while 5-Layer Logic Gates confirm 100% clean traffic, and wake the LLM immediately when stacked clues reach ≥50 pts or LOLBin conflict";
            SetRow(_chkLogicGateSmart8020, 1);
            SetColumn(_chkLogicGateSmart8020, 0);
            chkMatrix.Children.Add(_chkLogicGateSmart8020);

            _chkLlmAutoBlock = WidgetTheme.MakeColoredCheckBox(
                "Auto-Block Malicious IPs & Ad/C2 Domains",
                WidgetTheme.BrushCrimsonBright,
                WidgetTheme.BrushCrimsonDim,
                WidgetTheme.BrushTextPrimary);
            _chkLlmAutoBlock.IsChecked = true;
            _chkLlmAutoBlock.Margin = new Thickness(0, 2, 0, 5);
            _chkLlmAutoBlock.ToolTip = "Allow Director Agent to block confirmed malicious remote IPs/domains (never blocks loopback, LAN, Microsoft, VirusTotal, or operator-Allowed targets)";
            SetRow(_chkLlmAutoBlock, 1);
            SetColumn(_chkLlmAutoBlock, 2);
            chkMatrix.Children.Add(_chkLlmAutoBlock);

            _chkLlmAutoKill = WidgetTheme.MakeColoredCheckBox(
                "Auto-Stop/Kill Threats (OS-Protected)",
                WidgetTheme.BrushAmberBright,
                WidgetTheme.BrushAmberDim,
                WidgetTheme.BrushTextSecondary);
            _chkLlmAutoKill.IsChecked = false;
            _chkLlmAutoKill.Margin = new Thickness(0, 2, 0, 4);
            _chkLlmAutoKill.ToolTip = "Allow Director Agent to stop/kill verified non-system malicious services/processes (hard-blocked from touching Windows system binaries, SSH/RDP, or WinSecurePC)";
            SetRow(_chkLlmAutoKill, 2);
            SetColumn(_chkLlmAutoKill, 0);
            chkMatrix.Children.Add(_chkLlmAutoKill);

            _chkLlmMsCatalog = WidgetTheme.MakeColoredCheckBox(
                "Microsoft .cat Hash & Anti-Clone Sig",
                WidgetTheme.BrushCyan,
                WidgetTheme.BrushCyanDim,
                WidgetTheme.BrushTextPrimary);
            _chkLlmMsCatalog.IsChecked = true;
            _chkLlmMsCatalog.Margin = new Thickness(0, 2, 0, 4);
            _chkLlmMsCatalog.ToolTip = "Verify Windows binaries against official Microsoft Security Catalogs (.cat SHA-256) and CERT_CHAIN_POLICY_MICROSOFT_ROOT to detect cloned or padded fake signatures";
            SetRow(_chkLlmMsCatalog, 2);
            SetColumn(_chkLlmMsCatalog, 2);
            chkMatrix.Children.Add(_chkLlmMsCatalog);
            logicGateStack.Children.Add(chkMatrix);

            // Divider + Auto Sweep Interval & VirusTotal Verification Row
            Border polDivider = new Border
            {
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(0, 1, 0, 0),
                Margin = new Thickness(0, 2, 0, 5),
                Padding = new Thickness(0, 6, 0, 0)
            };
            Grid sweepVtRow = new Grid();
            sweepVtRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            sweepVtRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(134) });
            sweepVtRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            sweepVtRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            sweepVtRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            sweepVtRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            TextBlock lblSweep = MakeAlignedRowLabel("Auto Sweep");
            lblSweep.Margin = new Thickness(0, 0, 6, 0);
            SetColumn(lblSweep, 0);
            sweepVtRow.Children.Add(lblSweep);

            _llmAutoIntervalCombo = MakeOptionCombo(new OptionItem[]
            {
                new OptionItem { Value = 1, Label = "1 Minute" },
                new OptionItem { Value = 2, Label = "2 Minutes" },
                new OptionItem { Value = 3, Label = "3 Minutes" },
                new OptionItem { Value = 5, Label = "5 Min (Default)" },
                new OptionItem { Value = 10, Label = "10 Minutes" },
                new OptionItem { Value = 15, Label = "15 Minutes" },
                new OptionItem { Value = 30, Label = "30 Minutes" },
                new OptionItem { Value = 60, Label = "60 Minutes" }
            }, 126, "How often Auto mode queries the Director & Sub-Agents");
            _llmAutoIntervalCombo.Margin = new Thickness(0, 0, 8, 0);
            SelectComboValue(_llmAutoIntervalCombo, 5);
            SetColumn(_llmAutoIntervalCombo, 1);
            sweepVtRow.Children.Add(_llmAutoIntervalCombo);

            _chkLlmVtVerify = WidgetTheme.MakeColoredCheckBox(
                "VT Verify",
                WidgetTheme.BrushEmerald,
                WidgetTheme.BrushEmeraldDim,
                WidgetTheme.BrushTextPrimary);
            _chkLlmVtVerify.IsChecked = true;
            _chkLlmVtVerify.VerticalAlignment = VerticalAlignment.Center;
            _chkLlmVtVerify.Margin = new Thickness(0, 0, 10, 0);
            _chkLlmVtVerify.ToolTip = "Query VirusTotal SHA-256 reputation (and upload unknown suspicious non-Microsoft binaries when VT API Key is configured)";
            SetColumn(_chkLlmVtVerify, 2);
            sweepVtRow.Children.Add(_chkLlmVtVerify);

            TextBlock lblVtKey = MakeAlignedRowLabel("VT Key");
            lblVtKey.Margin = new Thickness(0, 0, 5, 0);
            SetColumn(lblVtKey, 3);
            sweepVtRow.Children.Add(lblVtKey);

            _llmVtApiKeyBox = MakeStretchLlmPasswordBox(160, "Optional VirusTotal v3 API Key (sealed in PQC vault; leave blank to keep existing saved key)");
            SetColumn(_llmVtApiKeyBox, 4);
            sweepVtRow.Children.Add(_llmVtApiKeyBox);

            StackPanel vtRight = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            _llmVtKeyBadge = WidgetTheme.MakeSingleLineText("", 9.5, FontWeights.Bold, WidgetTheme.BrushEmerald, WidgetTheme.FontMono);
            _llmVtKeyBadge.VerticalAlignment = VerticalAlignment.Center;
            _llmVtKeyBadge.Margin = new Thickness(5, 0, 4, 0);
            _llmVtKeyBadge.Visibility = Visibility.Collapsed;
            vtRight.Children.Add(_llmVtKeyBadge);

            _btnClearVtKey = WidgetTheme.MakeTacticalButton("Clear", WidgetTheme.BrushAmber, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(6, 1, 6, 1));
            _btnClearVtKey.MinHeight = 22;
            _btnClearVtKey.Visibility = Visibility.Collapsed;
            _btnClearVtKey.ToolTip = "Clear saved VirusTotal API key on next Save LLM Settings";
            _btnClearVtKey.Click += delegate
            {
                _clearVtKeyRequested = true;
                _hasSavedVtKey = false;
                _llmVtApiKeyBox.Password = "";
                _llmVtKeyBadge.Text = "Clear on Save";
                _llmVtKeyBadge.Foreground = WidgetTheme.BrushAmber;
                _llmVtKeyBadge.Visibility = Visibility.Visible;
                _btnClearVtKey.Visibility = Visibility.Collapsed;
            };
            vtRight.Children.Add(_btnClearVtKey);
            SetColumn(vtRight, 5);
            sweepVtRow.Children.Add(vtRight);

            polDivider.Child = sweepVtRow;
            logicGateStack.Children.Add(polDivider);

            _logicGateDigestSummaryText = WidgetTheme.MakeSingleLineText(
                "5-Layer Logic Cascade: Standing by — evaluates OS Event Logs, services, processes, binary trust & socket flows every 10s.",
                9.9,
                FontWeights.Normal,
                WidgetTheme.BrushTextSecondary,
                WidgetTheme.FontMono);
            logicGateStack.Children.Add(_logicGateDigestSummaryText);

            logicGateCard.Child = logicGateStack;
            SetRow(logicGateCard, 0);
            SetColumn(logicGateCard, 2);
            matrix.Children.Add(logicGateCard);

            // =========================================================================
            // CARD 3 (Row 1, Col 0): 3. OFFICIAL GGUF AUTO-DOWNLOAD, <50% IMPACT CHECK & MALWARE SCAN
            // =========================================================================
            Border dlCard = MakeLlmGridCard();
            StackPanel dlStack = new StackPanel();

            _btnProvisionOfficialGguf = MakeDynamicLabelTacticalButton(
                "⬇ Download & Scan Checked",
                WidgetTheme.BrushCyan,
                WidgetTheme.BrushCyanDim,
                WidgetTheme.BrushCyan,
                new Thickness(10, 2.5, 10, 2.5));
            _btnProvisionOfficialGguf.MinHeight = 25;
            _btnProvisionOfficialGguf.ToolTip = "Confirm <50% host performance impact (Disk, GPU VRAM, CPU & Free RAM), download checked official Qwen3 GGUF model(s) over TLS, verify SHA-256, and run gguf-recon malware scan";
            _btnProvisionOfficialGguf.Click += delegate
            {
                bool want4B = _chkAutoDownload3B4B != null && _chkAutoDownload3B4B.IsChecked == true;
                bool want8B = _chkAutoDownload8B9B != null && _chkAutoDownload8B9B.IsChecked == true;
                bool ovr = _chkOverrideHwAndScanGate != null && _chkOverrideHwAndScanGate.IsChecked == true;
                if (!want4B && !want8B)
                {
                    const string msg = "Check 3B–4B and/or 8B–9B below first, then click Download & Scan Checked (or Save LLM Settings).";
                    if (_officialProvisionDetailText != null)
                    {
                        _officialProvisionDetailText.Text = msg;
                        _officialProvisionDetailText.Foreground = WidgetTheme.BrushAmberBright;
                    }
                    if (_setFooterNotice != null) _setFooterNotice(msg);
                    return;
                }
                if (_requestProvisionOfficialGguf != null)
                {
                    _requestProvisionOfficialGguf(want4B, want8B, ovr);
                }
            };

            dlStack.Children.Add(MakeLlmCardHeader(
                "3 · OFFICIAL GGUF AUTO-DOWNLOAD & <50% DAILY-OPS BASELINE GATE",
                "Baseline-First Idle Daily Ops ≤50% (100% Active LLM Query & Install Bursts Normal) · SHA-256 + gguf-recon",
                WidgetTheme.BrushCyan,
                _btnProvisionOfficialGguf));

            // Measured Hardware & Idle Daily-Ops Baseline Bar
            Border hwBar = new Border
            {
                Background = WidgetTheme.BrushCardAltBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(8, 4, 8, 4),
                Margin = new Thickness(0, 0, 0, 6)
            };
            _officialHwSummaryText = WidgetTheme.MakeSingleLineText(
                "Baseline [MEASURING]: Measuring calm WinSecurePC daily-ops CPU & RAM (100% active LLM query bursts normal)...",
                9.9,
                FontWeights.SemiBold,
                WidgetTheme.BrushCyan,
                WidgetTheme.FontMono);
            hwBar.Child = _officialHwSummaryText;
            dlStack.Children.Add(hwBar);

            // Tier Row 1: Official 3B-4B GGUF (Qwen3-4B-Q4_K_M.gguf)
            dlStack.Children.Add(BuildOfficialModelTierRow(
                "Auto-Download & Malware-Scan 3B–4B GGUF",
                "Qwen/Qwen3-4B-GGUF · 2.50 GB",
                "Official Alibaba Qwen3-4B-Q4_K_M.gguf (~2.50 GB download, ~3.42 GiB runtime w/ 8K KV). Auto-downloaded only after confirming ≤50% Disk/GPU/CPU/RAM impact, SHA-256 verified, and scanned by gguf-recon.",
                new Thickness(0, 0, 0, 5),
                out _chkAutoDownload3B4B,
                out _pillCompat3B4BBorder,
                out _pillCompat3B4BText));

            // Tier Row 2: Official 8B-9B GGUF (Qwen3-8B-Q4_K_M.gguf)
            dlStack.Children.Add(BuildOfficialModelTierRow(
                "Auto-Download & Malware-Scan 8B–9B GGUF",
                "Qwen/Qwen3-8B-GGUF · 5.03 GB",
                "Official Alibaba Qwen3-8B-Q4_K_M.gguf (~5.03 GB download, ~6.45 GiB runtime w/ 8K KV). Auto-downloaded only after confirming ≤50% Disk/GPU/CPU/RAM impact, SHA-256 verified, and scanned by gguf-recon.",
                new Thickness(0, 0, 0, 6),
                out _chkAutoDownload8B9B,
                out _pillCompat8B9BBorder,
                out _pillCompat8B9BText));

            // Special-Circumstances Override Checkbox Row
            Border ovrBox = new Border
            {
                Background = WidgetTheme.BrushInputBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(8, 4, 8, 4),
                Margin = new Thickness(0, 0, 0, 6)
            };
            _chkOverrideHwAndScanGate = WidgetTheme.MakeColoredCheckBox(
                "Override <50% Performance & Advisory Scan Gate (Special Circumstances)",
                WidgetTheme.BrushAmberBright,
                WidgetTheme.BrushAmberDim,
                WidgetTheme.BrushTextSecondary);
            _chkOverrideHwAndScanGate.IsChecked = false;
            _chkOverrideHwAndScanGate.ToolTip = "Special circumstances override: permits downloading/staging when estimated GPU/CPU/RAM impact exceeds 50% or non-critical advisory warnings occur. Never bypasses physical disk-full safety or CRITICAL gguf-recon malware/RCE/polyglot blocks.";
            ovrBox.Child = _chkOverrideHwAndScanGate;
            dlStack.Children.Add(ovrBox);

            // Thin 4px Progress Track + Live Provision Detail Line
            Border dlTrack = new Border
            {
                Height = 4,
                Background = WidgetTheme.BrushInputBg,
                CornerRadius = new CornerRadius(2),
                Margin = new Thickness(0, 0, 0, 4),
                ClipToBounds = true
            };
            Grid dlFillGrid = new Grid();
            _officialDlFillCol = new ColumnDefinition { Width = new GridLength(0.0, GridUnitType.Star) };
            _officialDlRemCol = new ColumnDefinition { Width = new GridLength(1.0, GridUnitType.Star) };
            dlFillGrid.ColumnDefinitions.Add(_officialDlFillCol);
            dlFillGrid.ColumnDefinitions.Add(_officialDlRemCol);
            Border dlFill = new Border { Background = WidgetTheme.BrushCyan, CornerRadius = new CornerRadius(2) };
            SetColumn(dlFill, 0);
            dlFillGrid.Children.Add(dlFill);
            dlTrack.Child = dlFillGrid;
            dlStack.Children.Add(dlTrack);

            _officialProvisionDetailText = WidgetTheme.MakeSingleLineText(
                "Ready — check 3B–4B or 8B–9B to confirm <50% host impact, auto-download from official Qwen repo, and malware-scan.",
                9.9,
                FontWeights.Normal,
                WidgetTheme.BrushTextSecondary,
                WidgetTheme.FontMono);
            dlStack.Children.Add(_officialProvisionDetailText);

            dlCard.Child = dlStack;
            SetRow(dlCard, 2);
            SetColumn(dlCard, 0);
            matrix.Children.Add(dlCard);

            // =========================================================================
            // CARD 4 (Row 1, Col 1): 4. EMBEDDED LLAMA.CPP GPU SANDBOX & GGUF-RECON GATE
            // =========================================================================
            Border embCard = MakeLlmGridCard();
            StackPanel embStack = new StackPanel();

            _ggufVerdictPillBorder = new Border
            {
                Background = WidgetTheme.BrushCardAltBg,
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(8, 2, 8, 2),
                VerticalAlignment = VerticalAlignment.Center
            };
            _ggufVerdictPillText = WidgetTheme.MakeSingleLineText("GGUF-RECON: UNSCANNED", 9.6, FontWeights.Bold, WidgetTheme.BrushTextSecondary, WidgetTheme.FontMono);
            _ggufVerdictPillBorder.Child = _ggufVerdictPillText;

            embStack.Children.Add(MakeLlmCardHeader(
                "4 · EMBEDDED LLAMA.CPP SANDBOX & GGUF-RECON GATE",
                "Non-Admin Low-Integrity (S-1-16-4096) · Job MaxProc=1 · 127.0.0.1 Air-Gap",
                WidgetTheme.BrushEmerald,
                _ggufVerdictPillBorder));

            // Row 1: Local .gguf Model Path + Browse / Scan / CDR Buttons
            Grid ggufRow = new Grid { Margin = new Thickness(0, 0, 0, 6) };
            ggufRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(96) });
            ggufRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            ggufRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            TextBlock lblGguf = MakeAlignedRowLabel("Local .gguf");
            SetColumn(lblGguf, 0);
            ggufRow.Children.Add(lblGguf);

            _ggufModelPathBox = MakeStretchLlmTextBox("", 512, "Full path to local .gguf model file (scanned statically by gguf-recon before llama-server.exe can open it)");
            _ggufModelPathBox.Margin = new Thickness(0, 0, 6, 0);
            SetColumn(_ggufModelPathBox, 1);
            ggufRow.Children.Add(_ggufModelPathBox);

            StackPanel ggufBtns = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            Button browseGgufBtn = WidgetTheme.MakeTacticalButton("Browse", WidgetTheme.BrushTextPrimary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(8, 2.5, 8, 2.5));
            browseGgufBtn.MinHeight = 25;
            browseGgufBtn.Margin = new Thickness(0, 0, 4, 0);
            browseGgufBtn.ToolTip = "Browse for a local .gguf neural model file";
            browseGgufBtn.Click += delegate
            {
                OpenFileDialog dlg = new OpenFileDialog
                {
                    Title = "Select Local GGUF Model for gguf-recon Security Scan",
                    Filter = "GGUF Neural Model (*.gguf)|*.gguf|All Files (*.*)|*.*",
                    CheckFileExists = true
                };
                if (dlg.ShowDialog() == true)
                {
                    _ggufModelPathBox.Text = dlg.FileName;
                    if (_requestScanGgufModel != null) _requestScanGgufModel(dlg.FileName);
                }
            };
            ggufBtns.Children.Add(browseGgufBtn);

            Button scanBtn = WidgetTheme.MakeTacticalButton("🛡 Scan GGUF", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushCyan, new Thickness(8, 2.5, 8, 2.5));
            scanBtn.MinHeight = 25;
            scanBtn.Margin = new Thickness(0, 0, 4, 0);
            scanBtn.ToolTip = "Run static zero-execution gguf-recon audit (header bounds, duplicate keys, Jinja2 SSTI/prompt-hijack AST, EOF/slack polyglots)";
            scanBtn.Click += delegate
            {
                if (_requestScanGgufModel != null) _requestScanGgufModel((_ggufModelPathBox.Text ?? "").Trim());
            };
            ggufBtns.Children.Add(scanBtn);

            Button cdrBtn = WidgetTheme.MakeTacticalButton("✨ CDR Clean Copy", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(8, 2.5, 8, 2.5));
            cdrBtn.MinHeight = 25;
            cdrBtn.ToolTip = "Create a disarmed .clean.gguf copy stripping trailing EOF overlays and neutralizing dangerous chat_template gadgets while preserving 100% of tensor weights";
            cdrBtn.Click += delegate
            {
                if (_requestCdrDisarmGgufModel != null) _requestCdrDisarmGgufModel((_ggufModelPathBox.Text ?? "").Trim());
            };
            ggufBtns.Children.Add(cdrBtn);
            SetColumn(ggufBtns, 2);
            ggufRow.Children.Add(ggufBtns);
            embStack.Children.Add(ggufRow);

            // Row 2: llama-server.exe Path + Browse / Auto-Install / Status Pill
            Grid exeRow = new Grid { Margin = new Thickness(0, 0, 0, 6) };
            exeRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(96) });
            exeRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            exeRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            TextBlock lblExe = MakeAlignedRowLabel("llama-server");
            SetColumn(lblExe, 0);
            exeRow.Children.Add(lblExe);

            _llamaServerExeBox = MakeStretchLlmTextBox("", 512, "Path to local llama.cpp llama-server.exe binary (leave blank or click Auto-Install to provision into engine\\llama\\)");
            _llamaServerExeBox.Margin = new Thickness(0, 0, 6, 0);
            SetColumn(_llamaServerExeBox, 1);
            exeRow.Children.Add(_llamaServerExeBox);

            StackPanel exeBtns = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            Button browseExeBtn = WidgetTheme.MakeTacticalButton("Browse", WidgetTheme.BrushTextPrimary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(8, 2.5, 8, 2.5));
            browseExeBtn.MinHeight = 25;
            browseExeBtn.Margin = new Thickness(0, 0, 4, 0);
            browseExeBtn.ToolTip = "Select local llama-server.exe binary";
            browseExeBtn.Click += delegate
            {
                OpenFileDialog dlg = new OpenFileDialog
                {
                    Title = "Select Local llama.cpp Server Binary (llama-server.exe or llama.app llama.exe)",
                    Filter = "llama.cpp Server (llama-server.exe;llama.exe;*.exe)|llama-server.exe;llama.exe;*.exe",
                    CheckFileExists = true
                };
                if (dlg.ShowDialog() == true)
                {
                    _llamaServerExeBox.Text = dlg.FileName;
                }
            };
            exeBtns.Children.Add(browseExeBtn);

            _btnAutoInstallLlama = MakeDynamicLabelTacticalButton(
                "⬇ Auto-Install llama.cpp (GPU)",
                WidgetTheme.BrushEmerald,
                WidgetTheme.BrushEmeraldDim,
                WidgetTheme.BrushEmerald,
                new Thickness(9, 2.5, 9, 2.5));
            _btnAutoInstallLlama.MinHeight = 25;
            _btnAutoInstallLlama.Margin = new Thickness(0, 0, 5, 0);
            _btnAutoInstallLlama.ToolTip = "Download, SHA-256 verify, and install official ggml-org/llama.cpp (Vulkan GPU x64) into isolated Read+Execute non-admin sandbox";
            _btnAutoInstallLlama.Click += delegate
            {
                if (_requestAutoInstallLlama != null)
                {
                    int selNgl = GetSelectedComboValue(_ggufGpuLayersCombo, 99);
                    _requestAutoInstallLlama(selNgl == 0 ? "cpu" : "auto");
                }
            };
            exeBtns.Children.Add(_btnAutoInstallLlama);

            _llamaInstallPillBorder = new Border
            {
                Background = WidgetTheme.BrushAmberDim,
                BorderBrush = WidgetTheme.BrushAmber,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(6, 2, 6, 2),
                VerticalAlignment = VerticalAlignment.Center
            };
            _llamaInstallPillText = WidgetTheme.MakeSingleLineText("NOT INSTALLED", 9.4, FontWeights.Bold, WidgetTheme.BrushAmberBright, WidgetTheme.FontMono);
            _llamaInstallPillBorder.Child = _llamaInstallPillText;
            exeBtns.Children.Add(_llamaInstallPillBorder);

            SetColumn(exeBtns, 2);
            exeRow.Children.Add(exeBtns);
            embStack.Children.Add(exeRow);

            // Row 3: 2-Column GPU Offload & Context Window
            Grid gpuCtxRow = new Grid { Margin = new Thickness(0, 0, 0, 6) };
            gpuCtxRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(96) });
            gpuCtxRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            gpuCtxRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            gpuCtxRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            TextBlock lblGpu = MakeAlignedRowLabel("GPU Offload");
            SetColumn(lblGpu, 0);
            gpuCtxRow.Children.Add(lblGpu);

            _ggufGpuLayersCombo = MakeOptionCombo(new OptionItem[]
            {
                new OptionItem { Value = 99, Label = "Full Local GPU (-ngl 99)" },
                new OptionItem { Value = 48, Label = "Hybrid GPU (-ngl 48)" },
                new OptionItem { Value = 24, Label = "Light GPU (-ngl 24)" },
                new OptionItem { Value = 0,  Label = "CPU Only (-ngl 0 · ≤50% Cores)" }
            }, 168, "Transformer layers offloaded to local GPU VRAM (CPU fallback automatically caps threads to ≤50% logical cores)");
            _ggufGpuLayersCombo.Width = double.NaN;
            _ggufGpuLayersCombo.HorizontalAlignment = HorizontalAlignment.Stretch;
            _ggufGpuLayersCombo.Margin = new Thickness(0, 0, 10, 0);
            SetColumn(_ggufGpuLayersCombo, 1);
            gpuCtxRow.Children.Add(_ggufGpuLayersCombo);

            TextBlock lblCtx = MakeAlignedRowLabel("Context");
            lblCtx.Margin = new Thickness(0, 0, 6, 0);
            SetColumn(lblCtx, 2);
            gpuCtxRow.Children.Add(lblCtx);

            _ggufCtxCombo = MakeOptionCombo(new OptionItem[]
            {
                new OptionItem { Value = 4096, Label = "4,096 Tokens" },
                new OptionItem { Value = 8192, Label = "8,192 Tokens (Default)" },
                new OptionItem { Value = 16384, Label = "16,384 Tokens" }
            }, 154, "Context window allocated inside sandboxed llama-server.exe");
            _ggufCtxCombo.Width = double.NaN;
            _ggufCtxCombo.HorizontalAlignment = HorizontalAlignment.Stretch;
            _ggufCtxCombo.Margin = new Thickness(0);
            SelectComboValue(_ggufCtxCombo, 8192);
            SetColumn(_ggufCtxCombo, 3);
            gpuCtxRow.Children.Add(_ggufCtxCombo);
            embStack.Children.Add(gpuCtxRow);

            _llamaInstallDetailText = WidgetTheme.MakeSingleLineText(
                "llama.cpp Sandbox Runtime: Not installed — click 'Auto-Install llama.cpp (GPU)' above (or Start) to provision official SHA-256 verified runtime.",
                9.9,
                FontWeights.Normal,
                WidgetTheme.BrushTextSecondary,
                WidgetTheme.FontMono);
            _llamaInstallDetailText.Margin = new Thickness(0, 0, 0, 3);
            embStack.Children.Add(_llamaInstallDetailText);

            _ggufScanSummaryText = WidgetTheme.MakeSingleLineText(
                "Select or auto-download a local .gguf model to verify tensor bounds, EOF overlays, and chat-template safety via gguf-recon.",
                9.9,
                FontWeights.Normal,
                WidgetTheme.BrushTextSecondary,
                WidgetTheme.FontMono);
            embStack.Children.Add(_ggufScanSummaryText);

            embCard.Child = embStack;
            SetRow(embCard, 2);
            SetColumn(embCard, 2);
            matrix.Children.Add(embCard);

            scroller.Content = matrix;
            SetRow(scroller, 1);
            _llmSubPage.Children.Add(scroller);
        }

        private static Border MakeLlmGridCard()
        {
            return new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(12, 9, 12, 9)
            };
        }

        private static Grid MakeLlmCardHeader(string titleText, string subtitleText, Brush accentBrush, UIElement rightElement)
        {
            Grid hdr = new Grid { Margin = new Thickness(0, 0, 0, 7) };
            hdr.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            hdr.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            StackPanel titleCol = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
            TextBlock t = WidgetTheme.MakeSingleLineText(titleText, 10.4, FontWeights.Bold, accentBrush, WidgetTheme.FontMono);
            titleCol.Children.Add(t);
            if (!string.IsNullOrEmpty(subtitleText))
            {
                TextBlock s = WidgetTheme.MakeSingleLineText(subtitleText, 9.8, FontWeights.Normal, WidgetTheme.BrushTextMuted, WidgetTheme.FontUi);
                s.Margin = new Thickness(0, 1, 8, 0);
                titleCol.Children.Add(s);
            }
            SetColumn(titleCol, 0);
            hdr.Children.Add(titleCol);

            if (rightElement != null)
            {
                SetColumn(rightElement, 1);
                hdr.Children.Add(rightElement);
            }
            return hdr;
        }

        private static Grid MakeFormLabelFieldRow(string labelText, double labelColWidth, Thickness margin)
        {
            Grid g = new Grid { Margin = margin };
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(labelColWidth) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            TextBlock lbl = MakeAlignedRowLabel(labelText);
            SetColumn(lbl, 0);
            g.Children.Add(lbl);
            return g;
        }

        private static TextBlock MakeAlignedRowLabel(string text)
        {
            TextBlock tb = WidgetTheme.MakeSingleLineText(text, 10.4, FontWeights.SemiBold, WidgetTheme.BrushTextSecondary, WidgetTheme.FontUi);
            tb.VerticalAlignment = VerticalAlignment.Center;
            return tb;
        }

        private static TextBox MakeStretchLlmTextBox(string defaultText, int maxLen, string tooltip)
        {
            TextBox tb = new TextBox
            {
                Text = defaultText ?? "",
                MinHeight = 25,
                HorizontalAlignment = HorizontalAlignment.Stretch,
                Background = WidgetTheme.BrushInputBg,
                Foreground = WidgetTheme.BrushTextPrimary,
                CaretBrush = WidgetTheme.BrushCyan,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(6, 2, 6, 2),
                FontFamily = WidgetTheme.FontMono,
                FontSize = 10.9,
                VerticalContentAlignment = VerticalAlignment.Center,
                ToolTip = tooltip
            };
            WidgetTheme.HardenTextInput(tb, maxLen);
            return tb;
        }

        private static PasswordBox MakeStretchLlmPasswordBox(int maxLen, string tooltip)
        {
            PasswordBox pb = new PasswordBox
            {
                MinHeight = 25,
                HorizontalAlignment = HorizontalAlignment.Stretch,
                Background = WidgetTheme.BrushInputBg,
                Foreground = WidgetTheme.BrushTextPrimary,
                CaretBrush = WidgetTheme.BrushCyan,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(6, 2, 6, 2),
                FontFamily = WidgetTheme.FontMono,
                FontSize = 10.9,
                VerticalContentAlignment = VerticalAlignment.Center,
                ToolTip = tooltip
            };
            WidgetTheme.HardenPasswordInput(pb, maxLen);
            return pb;
        }

        private static Border BuildOfficialModelTierRow(
            string checkboxLabel,
            string repoMetaLabel,
            string tooltip,
            Thickness margin,
            out CheckBox chkOut,
            out Border pillBorderOut,
            out TextBlock pillTextOut)
        {
            Border rowBox = new Border
            {
                Background = WidgetTheme.BrushInputBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(5),
                Padding = new Thickness(8, 5, 8, 5),
                Margin = margin,
                ToolTip = tooltip
            };

            Grid g = new Grid { VerticalAlignment = VerticalAlignment.Center };
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            CheckBox chk = WidgetTheme.MakeColoredCheckBox(
                checkboxLabel,
                WidgetTheme.BrushCyan,
                WidgetTheme.BrushCyanDim,
                WidgetTheme.BrushTextPrimary);
            chk.FontWeight = FontWeights.SemiBold;
            chk.VerticalAlignment = VerticalAlignment.Center;
            SetColumn(chk, 0);
            g.Children.Add(chk);

            TextBlock meta = WidgetTheme.MakeSingleLineText(
                repoMetaLabel,
                9.8,
                FontWeights.Normal,
                WidgetTheme.BrushTextMuted,
                WidgetTheme.FontMono);
            meta.VerticalAlignment = VerticalAlignment.Center;
            meta.Margin = new Thickness(8, 0, 8, 0);
            SetColumn(meta, 1);
            g.Children.Add(meta);

            Border pillBd = new Border
            {
                Background = WidgetTheme.BrushCardAltBg,
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(7, 2, 7, 2),
                VerticalAlignment = VerticalAlignment.Center
            };
            TextBlock pillTb = WidgetTheme.MakeSingleLineText(
                "CHECKING <50%...",
                9.4,
                FontWeights.Bold,
                WidgetTheme.BrushTextSecondary,
                WidgetTheme.FontMono);
            pillBd.Child = pillTb;
            SetColumn(pillBd, 2);
            g.Children.Add(pillBd);

            chkOut = chk;
            pillBorderOut = pillBd;
            pillTextOut = pillTb;
            rowBox.Child = g;
            return rowBox;
        }

        private static TextBox MakeLlmTextBox(string defaultText, double width, int maxLen, string tooltip)
        {
            TextBox tb = new TextBox
            {
                Text = defaultText ?? "",
                Width = width,
                MinHeight = 25,
                Background = WidgetTheme.BrushInputBg,
                Foreground = WidgetTheme.BrushTextPrimary,
                CaretBrush = WidgetTheme.BrushCyan,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(6, 2, 6, 2),
                Margin = new Thickness(0, 2, 10, 2),
                FontFamily = WidgetTheme.FontMono,
                FontSize = 11.0,
                VerticalContentAlignment = VerticalAlignment.Center,
                ToolTip = tooltip
            };
            WidgetTheme.HardenTextInput(tb, maxLen);
            return tb;
        }

        private static PasswordBox MakeLlmPasswordBox(double width, int maxLen, string tooltip)
        {
            PasswordBox pb = new PasswordBox
            {
                Width = width,
                MinHeight = 25,
                Background = WidgetTheme.BrushInputBg,
                Foreground = WidgetTheme.BrushTextPrimary,
                CaretBrush = WidgetTheme.BrushCyan,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(6, 2, 6, 2),
                Margin = new Thickness(0, 2, 6, 2),
                FontFamily = WidgetTheme.FontMono,
                FontSize = 11.0,
                VerticalContentAlignment = VerticalAlignment.Center,
                ToolTip = tooltip
            };
            WidgetTheme.HardenPasswordInput(pb, maxLen);
            return pb;
        }

        private void OnActivateLlmToggledInForm()
        {
            if (_suppressLlmSync) return;
            bool isChecked = _chkActivateLlm != null && _chkActivateLlm.IsChecked == true;
            if (_llmStatusPillText != null)
            {
                _llmStatusPillText.Text = isChecked
                    ? "UNSAVED -> CLICK SAVE LLM SETTINGS"
                    : "DEACTIVATING -> CLICK SAVE LLM SETTINGS";
                _llmStatusPillText.Foreground = WidgetTheme.BrushAmberBright;
                _llmStatusPillBorder.Background = WidgetTheme.BrushAmberDim;
                _llmStatusPillBorder.BorderBrush = WidgetTheme.BrushAmberBright;
            }
        }

        private void SyncConnectionPanelVisibility()
        {
            StringOptionItem sel = _llmConnTypeCombo != null ? _llmConnTypeCombo.SelectedItem as StringOptionItem : null;
            string mode = sel != null ? (sel.Value ?? "Local") : "Local";
            bool isCloud = string.Equals(mode, "Cloud", StringComparison.OrdinalIgnoreCase);
            bool isEmb = string.Equals(mode, "Embedded", StringComparison.OrdinalIgnoreCase);
            bool isLocal = !isCloud && !isEmb;
            if (_localEndpointPanel != null)
            {
                _localEndpointPanel.Visibility = isLocal ? Visibility.Visible : Visibility.Collapsed;
            }
            if (_localAdvancedTunnelRow != null)
            {
                _localAdvancedTunnelRow.Visibility = isLocal ? Visibility.Visible : Visibility.Collapsed;
            }
            if (_cloudEndpointPanel != null)
            {
                _cloudEndpointPanel.Visibility = isCloud ? Visibility.Visible : Visibility.Collapsed;
            }
            if (_embeddedEndpointPanel != null)
            {
                _embeddedEndpointPanel.Visibility = isEmb ? Visibility.Visible : Visibility.Collapsed;
            }
            SyncSshTunnelFieldsVisibility();
        }

        private void SyncSshTunnelFieldsVisibility()
        {
            if (_sshTunnelFieldsPanel != null)
            {
                bool showSsh = _chkLlmManagedSshTunnel != null && _chkLlmManagedSshTunnel.IsChecked == true;
                _sshTunnelFieldsPanel.Visibility = showSsh ? Visibility.Visible : Visibility.Collapsed;
            }
        }

        private void OnCloudProviderSelectionChanged()
        {
            if (_suppressLlmSync || _llmCloudProviderCombo == null || _llmCloudModelBox == null) return;
            string nextProv = (_llmCloudProviderCombo.SelectedItem as string) ?? "OpenAI (ChatGPT)";
            string curModel = (_llmCloudModelBox.Text ?? "").Trim();
            string prevDefault = LlmSettingsConfig.GetDefaultModelForProvider(_lastAutoCloudProvider);
            if (string.IsNullOrEmpty(curModel) || string.Equals(curModel, prevDefault, StringComparison.OrdinalIgnoreCase))
            {
                _llmCloudModelBox.Text = LlmSettingsConfig.GetDefaultModelForProvider(nextProv);
            }
            _lastAutoCloudProvider = nextProv;
        }

        public LlmSettingsConfig BuildLlmSettingsFromControls()
        {
            StringOptionItem connOpt = _llmConnTypeCombo != null ? _llmConnTypeCombo.SelectedItem as StringOptionItem : null;
            string connType = "Local";
            if (connOpt != null && string.Equals(connOpt.Value, "Cloud", StringComparison.OrdinalIgnoreCase))
                connType = "Cloud";
            else if (connOpt != null && string.Equals(connOpt.Value, "Embedded", StringComparison.OrdinalIgnoreCase))
                connType = "Embedded";

            int parsedPort;
            if (!int.TryParse((_llmLocalPortBox != null ? _llmLocalPortBox.Text : "11434").Trim(), out parsedPort) ||
                parsedPort < 1 || parsedPort > 65535)
            {
                parsedPort = 11434;
            }

            string typedLocalTok = (_llmLocalTokenBox != null ? _llmLocalTokenBox.Password : "").Trim();
            string localTokOut = !string.IsNullOrEmpty(typedLocalTok)
                ? typedLocalTok
                : ((_hasSavedLocalToken && !_clearLocalTokenRequested) ? LlmSettingsConfig.SecretKeepPlaceholder : "");

            string typedCloudKey = (_llmCloudApiKeyBox != null ? _llmCloudApiKeyBox.Password : "").Trim();
            string cloudKeyOut = !string.IsNullOrEmpty(typedCloudKey)
                ? typedCloudKey
                : ((_hasSavedCloudKey && !_clearCloudKeyRequested) ? LlmSettingsConfig.SecretKeepPlaceholder : "");

            string typedVtKey = (_llmVtApiKeyBox != null ? _llmVtApiKeyBox.Password : "").Trim();
            string vtKeyOut = !string.IsNullOrEmpty(typedVtKey)
                ? typedVtKey
                : ((_hasSavedVtKey && !_clearVtKeyRequested) ? LlmSettingsConfig.SecretKeepPlaceholder : "");

            int parsedSshPort;
            if (!int.TryParse((_llmSshPortBox != null ? _llmSshPortBox.Text : "22").Trim(), out parsedSshPort) ||
                parsedSshPort < 1 || parsedSshPort > 65535)
            {
                parsedSshPort = 22;
            }

            LlmSettingsConfig cfg = new LlmSettingsConfig
            {
                ActivateLlm = _chkActivateLlm != null && _chkActivateLlm.IsChecked == true,
                ConnectionType = connType,
                EmbeddedGgufModelPath = (_ggufModelPathBox != null ? _ggufModelPathBox.Text : "").Trim(),
                EmbeddedLlamaServerExePath = (_llamaServerExeBox != null ? _llamaServerExeBox.Text : "").Trim(),
                EmbeddedGpuLayers = GetSelectedComboValue(_ggufGpuLayersCombo, 99),
                EmbeddedContextSize = GetSelectedComboValue(_ggufCtxCombo, 8192),
                AutoDownload3B4BGguf = _chkAutoDownload3B4B != null && _chkAutoDownload3B4B.IsChecked == true,
                AutoDownload8B9BGguf = _chkAutoDownload8B9B != null && _chkAutoDownload8B9B.IsChecked == true,
                OverrideHardwareAndAdvisoryGate = _chkOverrideHwAndScanGate != null && _chkOverrideHwAndScanGate.IsChecked == true,
                EnableBlueTeamLogicGates = _chkEnableLogicGates == null || _chkEnableLogicGates.IsChecked == true,
                LogicGateAutoContainHighConfidence = _chkLogicGateAutoContain == null || _chkLogicGateAutoContain.IsChecked == true,
                LogicGateSmart8020EscalationOnly = _chkLogicGateSmart8020 != null && _chkLogicGateSmart8020.IsChecked == true,
                LocalBaseUrl = (_llmLocalUrlBox != null ? _llmLocalUrlBox.Text : "http://127.0.0.1").Trim(),
                LocalPort = parsedPort,
                LocalModelName = (_llmLocalModelBox != null ? _llmLocalModelBox.Text : "llama3.1:8b").Trim(),
                LocalAuthToken = localTokOut,
                PinnedTlsCertThumbprint = (_llmTlsThumbprintBox != null ? _llmTlsThumbprintBox.Text : "").Trim(),
                EnableManagedSshTunnel = _chkLlmManagedSshTunnel != null && _chkLlmManagedSshTunnel.IsChecked == true,
                SshTunnelHost = (_llmSshHostBox != null ? _llmSshHostBox.Text : "").Trim(),
                SshTunnelPort = parsedSshPort,
                SshTunnelUser = (_llmSshUserBox != null ? _llmSshUserBox.Text : "").Trim(),
                SshTunnelKeyPath = (_llmSshKeyPathBox != null ? _llmSshKeyPathBox.Text : "").Trim(),
                SshTunnelRemoteTargetHost = "127.0.0.1",
                SshTunnelRemoteTargetPort = 0,
                CloudProvider = (_llmCloudProviderCombo != null && _llmCloudProviderCombo.SelectedItem is string)
                    ? (string)_llmCloudProviderCombo.SelectedItem
                    : "OpenAI (ChatGPT)",
                CloudModelName = (_llmCloudModelBox != null ? _llmCloudModelBox.Text : "gpt-4o").Trim(),
                CloudApiKey = cloudKeyOut,
                PreferredOperatingMode = _persistedPreferredOperatingMode,
                AutoIntervalMinutes = GetSelectedComboValue(_llmAutoIntervalCombo, 5),
                RequestTimeoutSeconds = 45,
                AutoBlockMaliciousTraffic = _chkLlmAutoBlock != null && _chkLlmAutoBlock.IsChecked == true,
                AutoStopKillMaliciousProcesses = _chkLlmAutoKill != null && _chkLlmAutoKill.IsChecked == true,
                EnableMicrosoftCatalogHashChecks = _chkLlmMsCatalog != null && _chkLlmMsCatalog.IsChecked == true,
                EnableVirusTotalVerification = _chkLlmVtVerify != null && _chkLlmVtVerify.IsChecked == true,
                EnableVirusTotalAutoUpload = _chkLlmVtVerify != null && _chkLlmVtVerify.IsChecked == true,
                VirusTotalApiKey = vtKeyOut
            };
            cfg.ClampAndSanitize();
            return cfg;
        }

        public void ApplyLlmSettings(LlmSettingsConfig cfg, LlmStatusSummaryInfo status)
        {
            if (cfg == null) return;
            _suppressLlmSync = true;
            try
            {
                _chkActivateLlm.IsChecked = cfg.ActivateLlm;
                bool isCloud = string.Equals(cfg.ConnectionType, "Cloud", StringComparison.OrdinalIgnoreCase);
                bool isEmbedded = string.Equals(cfg.ConnectionType, "Embedded", StringComparison.OrdinalIgnoreCase);
                _llmConnTypeCombo.SelectedIndex = isCloud ? 2 : (isEmbedded ? 1 : 0);
                SyncConnectionPanelVisibility();

                if (_ggufModelPathBox != null) _ggufModelPathBox.Text = cfg.EmbeddedGgufModelPath ?? "";
                if (_llamaServerExeBox != null) _llamaServerExeBox.Text = cfg.EmbeddedLlamaServerExePath ?? "";
                SelectComboValue(_ggufGpuLayersCombo, cfg.EmbeddedGpuLayers);
                SelectComboValue(_ggufCtxCombo, cfg.EmbeddedContextSize > 0 ? cfg.EmbeddedContextSize : 8192);
                if (_chkAutoDownload3B4B != null) _chkAutoDownload3B4B.IsChecked = cfg.AutoDownload3B4BGguf;
                if (_chkAutoDownload8B9B != null) _chkAutoDownload8B9B.IsChecked = cfg.AutoDownload8B9BGguf;
                if (_chkOverrideHwAndScanGate != null) _chkOverrideHwAndScanGate.IsChecked = cfg.OverrideHardwareAndAdvisoryGate;
                if (_chkEnableLogicGates != null) _chkEnableLogicGates.IsChecked = cfg.EnableBlueTeamLogicGates;
                if (_chkLogicGateAutoContain != null) _chkLogicGateAutoContain.IsChecked = cfg.LogicGateAutoContainHighConfidence;
                if (_chkLogicGateSmart8020 != null) _chkLogicGateSmart8020.IsChecked = cfg.LogicGateSmart8020EscalationOnly;

                _llmLocalUrlBox.Text = !string.IsNullOrEmpty(cfg.LocalBaseUrl) ? cfg.LocalBaseUrl : "http://127.0.0.1";
                _llmLocalPortBox.Text = (cfg.LocalPort >= 1 && cfg.LocalPort <= 65535 ? cfg.LocalPort : 11434).ToString();
                _llmLocalModelBox.Text = !string.IsNullOrEmpty(cfg.LocalModelName) ? cfg.LocalModelName : "llama3.1:8b";
                if (_llmTlsThumbprintBox != null) _llmTlsThumbprintBox.Text = cfg.PinnedTlsCertThumbprint ?? "";
                if (_chkLlmManagedSshTunnel != null) _chkLlmManagedSshTunnel.IsChecked = cfg.EnableManagedSshTunnel;
                if (_llmSshHostBox != null) _llmSshHostBox.Text = cfg.SshTunnelHost ?? "";
                if (_llmSshPortBox != null) _llmSshPortBox.Text = (cfg.SshTunnelPort >= 1 && cfg.SshTunnelPort <= 65535 ? cfg.SshTunnelPort : 22).ToString();
                if (_llmSshUserBox != null) _llmSshUserBox.Text = cfg.SshTunnelUser ?? "";
                if (_llmSshKeyPathBox != null) _llmSshKeyPathBox.Text = cfg.SshTunnelKeyPath ?? "";
                _persistedPreferredOperatingMode = !string.IsNullOrEmpty(cfg.PreferredOperatingMode) ? cfg.PreferredOperatingMode : "Stopped";
                SyncSshTunnelFieldsVisibility();

                string targetProv = !string.IsNullOrEmpty(cfg.CloudProvider) ? cfg.CloudProvider : "OpenAI (ChatGPT)";
                int provIdx = 0;
                for (int i = 0; i < _llmCloudProviderCombo.Items.Count; i++)
                {
                    string itemStr = _llmCloudProviderCombo.Items[i] as string;
                    if (string.Equals(itemStr, targetProv, StringComparison.OrdinalIgnoreCase))
                    {
                        provIdx = i;
                        break;
                    }
                }
                _llmCloudProviderCombo.SelectedIndex = provIdx;
                _lastAutoCloudProvider = (_llmCloudProviderCombo.SelectedItem as string) ?? "OpenAI (ChatGPT)";
                _llmCloudModelBox.Text = !string.IsNullOrEmpty(cfg.CloudModelName)
                    ? cfg.CloudModelName
                    : LlmSettingsConfig.GetDefaultModelForProvider(_lastAutoCloudProvider);

                _hasSavedLocalToken = cfg.HasLocalAuthToken;
                _clearLocalTokenRequested = false;
                _llmLocalTokenBox.Password = "";
                _llmLocalTokenBadge.Text = _hasSavedLocalToken ? "✓ Sealed" : "";
                _llmLocalTokenBadge.Foreground = WidgetTheme.BrushEmerald;
                _llmLocalTokenBadge.Visibility = _hasSavedLocalToken ? Visibility.Visible : Visibility.Collapsed;
                _btnClearLocalToken.Visibility = _hasSavedLocalToken ? Visibility.Visible : Visibility.Collapsed;

                _hasSavedCloudKey = cfg.HasCloudApiKey;
                _clearCloudKeyRequested = false;
                _llmCloudApiKeyBox.Password = "";
                _llmCloudKeyBadge.Text = _hasSavedCloudKey
                    ? ("✓ Sealed" + (!string.IsNullOrEmpty(cfg.MaskedCloudApiKey) ? (" (" + cfg.MaskedCloudApiKey + ")") : ""))
                    : "";
                _llmCloudKeyBadge.Foreground = WidgetTheme.BrushEmerald;
                _llmCloudKeyBadge.Visibility = _hasSavedCloudKey ? Visibility.Visible : Visibility.Collapsed;
                _btnClearCloudKey.Visibility = _hasSavedCloudKey ? Visibility.Visible : Visibility.Collapsed;

                _hasSavedVtKey = cfg.HasVirusTotalApiKey;
                _clearVtKeyRequested = false;
                _llmVtApiKeyBox.Password = "";
                _llmVtKeyBadge.Text = _hasSavedVtKey
                    ? ("✓ Sealed" + (!string.IsNullOrEmpty(cfg.MaskedVirusTotalApiKey) ? (" (" + cfg.MaskedVirusTotalApiKey + ")") : ""))
                    : "";
                _llmVtKeyBadge.Foreground = WidgetTheme.BrushEmerald;
                _llmVtKeyBadge.Visibility = _hasSavedVtKey ? Visibility.Visible : Visibility.Collapsed;
                _btnClearVtKey.Visibility = _hasSavedVtKey ? Visibility.Visible : Visibility.Collapsed;

                SelectComboValue(_llmAutoIntervalCombo, cfg.AutoIntervalMinutes > 0 ? cfg.AutoIntervalMinutes : 5);
                _chkLlmAutoBlock.IsChecked = cfg.AutoBlockMaliciousTraffic;
                _chkLlmAutoKill.IsChecked = cfg.AutoStopKillMaliciousProcesses;
                _chkLlmMsCatalog.IsChecked = cfg.EnableMicrosoftCatalogHashChecks;
                _chkLlmVtVerify.IsChecked = cfg.EnableVirusTotalVerification;

                if (cfg.ActivateLlm)
                {
                    string modeTxt = (status != null && !string.IsNullOrEmpty(status.OperatingMode))
                        ? status.OperatingMode.ToUpperInvariant()
                        : "ACTIVE";
                    int pIdx = _lastAutoCloudProvider.IndexOf('(');
                    string shortProv = pIdx > 0 ? _lastAutoCloudProvider.Substring(0, pIdx).Trim() : _lastAutoCloudProvider;
                    string epShort = isCloud
                        ? shortProv
                        : (isEmbedded ? "Sandboxed GGUF" : ("Local :" + _llmLocalPortBox.Text));
                    _llmStatusPillText.Text = string.Format("● {0} · {1}", modeTxt, epShort);
                    _llmStatusPillBorder.ToolTip = isCloud
                        ? (_lastAutoCloudProvider + " · " + _llmCloudModelBox.Text)
                        : (isEmbedded ? ("Embedded llama.cpp · " + (_ggufModelPathBox != null ? _ggufModelPathBox.Text : "")) : (_llmLocalUrlBox.Text + ":" + _llmLocalPortBox.Text + " · " + _llmLocalModelBox.Text));
                    _llmStatusPillText.Foreground = WidgetTheme.BrushEmerald;
                    _llmStatusPillBorder.Background = WidgetTheme.BrushEmeraldDim;
                    _llmStatusPillBorder.BorderBrush = WidgetTheme.BrushEmerald;
                }
                else
                {
                    _llmStatusPillText.Text = "DEACTIVATED (UI HIDDEN)";
                    _llmStatusPillText.Foreground = WidgetTheme.BrushTextSecondary;
                    _llmStatusPillBorder.Background = WidgetTheme.BrushCardAltBg;
                    _llmStatusPillBorder.BorderBrush = WidgetTheme.BrushBorderBright;
                }
            }
            finally
            {
                _suppressLlmSync = false;
            }
        }

        private void BuildPolicyToolbar()
        {
            Border polBar = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(5),
                Padding = new Thickness(10, 6, 10, 6),
                Margin = new Thickness(0, 0, 0, 7)
            };

            Grid g = new Grid();
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            WrapPanel leftOpts = new WrapPanel { VerticalAlignment = VerticalAlignment.Center };

            leftOpts.Children.Add(MakeFieldLabel("Max File Size"));
            _maxMbCombo = MakeOptionCombo(new OptionItem[]
            {
                new OptionItem { Value = 10, Label = "10 MB" },
                new OptionItem { Value = 25, Label = "25 MB" },
                new OptionItem { Value = 50, Label = "50 MB (Default)" },
                new OptionItem { Value = 100, Label = "100 MB" },
                new OptionItem { Value = 250, Label = "250 MB" }
            }, 122, "Proactive in-daemon file size rollover threshold per log stream");
            leftOpts.Children.Add(_maxMbCombo);

            leftOpts.Children.Add(MakeFieldLabel("Rollover Timeframe"));
            _retentionDaysCombo = MakeOptionCombo(new OptionItem[]
            {
                new OptionItem { Value = 14, Label = "14 Days" },
                new OptionItem { Value = 30, Label = "30 Days" },
                new OptionItem { Value = 60, Label = "60 Days" },
                new OptionItem { Value = 90, Label = "90 Days (Default)" },
                new OptionItem { Value = 180, Label = "180 Days" },
                new OptionItem { Value = 365, Label = "365 Days" }
            }, 130, "Automatically prune rotated log archives older than this retention window");
            leftOpts.Children.Add(_retentionDaysCombo);

            leftOpts.Children.Add(MakeFieldLabel("Archive Generations"));
            _rotationsCombo = MakeOptionCombo(new OptionItem[]
            {
                new OptionItem { Value = 7, Label = "7 Archives" },
                new OptionItem { Value = 14, Label = "14 Archives" },
                new OptionItem { Value = 30, Label = "30 Archives" },
                new OptionItem { Value = 90, Label = "90 Archives" }
            }, 106, "Maximum rotated archive files retained per stream");
            leftOpts.Children.Add(_rotationsCombo);

            _chkCompress = WidgetTheme.MakeColoredCheckBox("Gzip Archives", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushTextPrimary);
            _chkCompress.IsChecked = true;
            _chkCompress.Margin = new Thickness(6, 2, 12, 2);
            _chkCompress.ToolTip = "Immediately compress rotated WinSecurePC log archives with GZip (.gz) (~95% storage savings)";
            leftOpts.Children.Add(_chkCompress);

            _chkJsonlMirror = WidgetTheme.MakeColoredCheckBox("JSONL Mirror Files", WidgetTheme.BrushAmber, WidgetTheme.BrushAmberDim, WidgetTheme.BrushTextSecondary);
            _chkJsonlMirror.IsChecked = false;
            _chkJsonlMirror.Margin = new Thickness(0, 2, 12, 2);
            _chkJsonlMirror.ToolTip = "Also write duplicate .mirror.jsonl category files alongside compact .log streams (off by default to prevent 2x write amplification)";
            leftOpts.Children.Add(_chkJsonlMirror);

            _chkSuppressLoopback = WidgetTheme.MakeColoredCheckBox("Filter Loopback", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushTextSecondary);
            _chkSuppressLoopback.IsChecked = true;
            _chkSuppressLoopback.Margin = new Thickness(0, 2, 6, 2);
            _chkSuppressLoopback.ToolTip = "Filter internal 127.0.0.1 / ::1 loopback chatter out of connection streams unless BLOCKED";
            leftOpts.Children.Add(_chkSuppressLoopback);

            SetColumn(leftOpts, 0);
            g.Children.Add(leftOpts);

            StackPanel actions = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                VerticalAlignment = VerticalAlignment.Center
            };

            Button saveBtn = WidgetTheme.MakeTacticalButton("Save Policy", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(10, 3, 10, 3));
            saveBtn.Margin = new Thickness(6, 0, 5, 0);
            saveBtn.ToolTip = "Persist log retention, Gzip & mirror policy to data/log-policy.json";
            saveBtn.Click += delegate { OnSavePolicyClicked(); };
            actions.Children.Add(saveBtn);

            Button rotateBtn = WidgetTheme.MakeTacticalButton("↻ Rotate & Prune Now", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushCyan, new Thickness(10, 3, 10, 3));
            rotateBtn.Margin = new Thickness(0, 0, 5, 0);
            rotateBtn.ToolTip = "Execute immediate software log rollover, Gzip compression, and expired archive pruning";
            rotateBtn.Click += delegate
            {
                if (_requestRotateNow != null) _requestRotateNow(_selectedStreamFile);
            };
            actions.Children.Add(rotateBtn);

            Button openFolderBtn = WidgetTheme.MakeTacticalButton("Open Folder", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(9, 3, 9, 3));
            openFolderBtn.ToolTip = "Open local WinSecurePC logs directory in Explorer";
            openFolderBtn.Click += delegate
            {
                string logDir = Path.Combine(_baseDir, "logs");
                WidgetTheme.OpenDirectoryInExplorerSafe(logDir);
            };
            actions.Children.Add(openFolderBtn);

            SetColumn(actions, 1);
            g.Children.Add(actions);

            polBar.Child = g;
            SetRow(polBar, 2);
            _displayAndLogsSubPage.Children.Add(polBar);
        }

        private void BuildSplitStreamsAndViewer()
        {
            Grid split = new Grid();
            split.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(350), MinWidth = 260 });
            split.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(8) });
            split.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star), MinWidth = 340 });

            // Left: 7-Stream Inventory List
            Border listCard = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(5),
                ClipToBounds = true
            };
            ScrollViewer listScroll = new ScrollViewer
            {
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled
            };
            _streamListStack = new StackPanel();
            listScroll.Content = _streamListStack;
            listCard.Child = listScroll;
            SetColumn(listCard, 0);
            split.Children.Add(listCard);

            // Right: Live Internal Log Tail Viewer
            Border viewerCard = new Border
            {
                Background = WidgetTheme.BrushInputBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(5),
                ClipToBounds = true
            };

            Grid vGrid = new Grid();
            vGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            vGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            Border vHdr = new Border
            {
                Background = WidgetTheme.BrushHeaderBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(0, 0, 0, 1),
                Padding = new Thickness(10, 5, 10, 5)
            };
            Grid vhGrid = new Grid();
            vhGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            vhGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            StackPanel titleRow = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            _viewerFileTitle = WidgetTheme.MakeSingleLineText("winsecurepc-app.log", 11.2, FontWeights.Bold, WidgetTheme.BrushCyan, WidgetTheme.FontMono);
            titleRow.Children.Add(_viewerFileTitle);

            _viewerFileSub = WidgetTheme.MakeSingleLineText("Internal App & Service Events", 10.5, FontWeights.Normal, WidgetTheme.BrushTextMuted, WidgetTheme.FontUi);
            _viewerFileSub.Margin = new Thickness(8, 0, 0, 0);
            titleRow.Children.Add(_viewerFileSub);
            SetColumn(titleRow, 0);
            vhGrid.Children.Add(titleRow);

            StackPanel toolsRow = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            _lineFilterBox = new TextBox
            {
                Width = 175,
                MinHeight = 23,
                Background = WidgetTheme.BrushInputBg,
                Foreground = WidgetTheme.BrushTextPrimary,
                CaretBrush = WidgetTheme.BrushCyan,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(6, 2, 6, 2),
                Margin = new Thickness(0, 0, 5, 0),
                FontFamily = WidgetTheme.FontUi,
                FontSize = 11.0,
                VerticalContentAlignment = VerticalAlignment.Center,
                ToolTip = "Filter displayed log lines in real time..."
            };
            WidgetTheme.HardenTextInput(_lineFilterBox, InputSecurityGuard.MaxFilterQueryLength);
            _lineFilterBox.TextChanged += delegate { RenderFilteredTailLines(); };
            toolsRow.Children.Add(_lineFilterBox);

            Button copyBtn = WidgetTheme.MakeTacticalButton("Copy", WidgetTheme.BrushTextSecondary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(8, 2, 8, 2));
            copyBtn.Margin = new Thickness(0, 0, 4, 0);
            copyBtn.Click += delegate
            {
                try
                {
                    Clipboard.SetText(_logViewerBox.Text ?? "");
                    if (_setFooterNotice != null) _setFooterNotice("Copied visible " + _selectedStreamFile + " lines to clipboard.");
                }
                catch { }
            };
            toolsRow.Children.Add(copyBtn);

            Button refreshBtn = WidgetTheme.MakeTacticalButton("Refresh", WidgetTheme.BrushTextPrimary, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(8, 2, 8, 2));
            refreshBtn.Click += delegate
            {
                if (_requestLoadStream != null) _requestLoadStream(_selectedStreamFile);
            };
            toolsRow.Children.Add(refreshBtn);

            SetColumn(toolsRow, 1);
            vhGrid.Children.Add(toolsRow);
            vHdr.Child = vhGrid;
            SetRow(vHdr, 0);
            vGrid.Children.Add(vHdr);

            _logViewerBox = new TextBox
            {
                IsReadOnly = true,
                BorderThickness = new Thickness(0),
                Background = Brushes.Transparent,
                Foreground = WidgetTheme.BrushTextPrimary,
                CaretBrush = WidgetTheme.BrushCyan,
                FontFamily = WidgetTheme.FontMono,
                FontSize = 11.2,
                Padding = new Thickness(10, 8, 10, 8),
                TextWrapping = TextWrapping.Wrap,
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled
            };
            SetRow(_logViewerBox, 1);
            vGrid.Children.Add(_logViewerBox);

            viewerCard.Child = vGrid;
            SetColumn(viewerCard, 2);
            split.Children.Add(viewerCard);

            SetRow(split, 3);
            _displayAndLogsSubPage.Children.Add(split);
        }

        private static Button MakeDynamicLabelTacticalButton(string initialLabel, Brush accentFg, Brush bgBrush, Brush borderBrush, Thickness padding)
        {
            Button btn = new Button
            {
                Content = initialLabel,
                Cursor = Cursors.Hand,
                Foreground = accentFg ?? WidgetTheme.BrushTextPrimary,
                Background = bgBrush ?? WidgetTheme.BrushCardAltBg,
                BorderBrush = borderBrush ?? WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                Padding = padding,
                MinHeight = 23,
                VerticalAlignment = VerticalAlignment.Center
            };

            FrameworkElementFactory borderFactory = new FrameworkElementFactory(typeof(Border));
            borderFactory.Name = "Bd";
            borderFactory.SetValue(Border.BackgroundProperty, new TemplateBindingExtension(Control.BackgroundProperty));
            borderFactory.SetValue(Border.BorderBrushProperty, new TemplateBindingExtension(Control.BorderBrushProperty));
            borderFactory.SetValue(Border.BorderThicknessProperty, new TemplateBindingExtension(Control.BorderThicknessProperty));
            borderFactory.SetValue(Border.CornerRadiusProperty, new CornerRadius(4));
            borderFactory.SetValue(Border.PaddingProperty, new TemplateBindingExtension(Control.PaddingProperty));

            FrameworkElementFactory presenterFactory = new FrameworkElementFactory(typeof(ContentPresenter));
            presenterFactory.SetValue(FrameworkElement.HorizontalAlignmentProperty, HorizontalAlignment.Center);
            presenterFactory.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
            btn.FontFamily = WidgetTheme.FontUi;
            btn.FontSize = 11.1;
            btn.FontWeight = FontWeights.SemiBold;

            borderFactory.AppendChild(presenterFactory);
            ControlTemplate tmpl = new ControlTemplate(typeof(Button));
            tmpl.VisualTree = borderFactory;

            Trigger hover = new Trigger { Property = UIElement.IsMouseOverProperty, Value = true };
            hover.Setters.Add(new Setter(Border.BorderBrushProperty, WidgetTheme.BrushEmerald, "Bd"));
            tmpl.Triggers.Add(hover);

            btn.Template = tmpl;
            return btn;
        }

        private static StackPanel MakeLabeledPair(string labelText, params UIElement[] controls)
        {
            StackPanel sp = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 2, 4, 2)
            };
            sp.Children.Add(MakeFieldLabel(labelText));
            if (controls != null)
            {
                for (int i = 0; i < controls.Length; i++)
                {
                    if (controls[i] != null) sp.Children.Add(controls[i]);
                }
            }
            return sp;
        }

        private static Border MakeSanitizedSetupGuideBox(string title, Brush accentBrush, string instructionsBody, ScrollViewer parentScroller)
        {
            Border box = new Border
            {
                Background = WidgetTheme.BrushCardAltBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(2.5, 1, 1, 1),
                CornerRadius = new CornerRadius(5),
                Padding = new Thickness(10, 6, 10, 6),
                Margin = new Thickness(0, 7, 0, 0)
            };

            StackPanel sp = new StackPanel();
            TextBlock hdr = WidgetTheme.MakeSingleLineText(
                title,
                9.8,
                FontWeights.Bold,
                accentBrush,
                WidgetTheme.FontMono);
            hdr.Margin = new Thickness(0, 0, 0, 3);
            sp.Children.Add(hdr);

            TextBox readOnlyGuide = new TextBox
            {
                Text = instructionsBody ?? "",
                IsReadOnly = true,
                IsReadOnlyCaretVisible = false,
                Background = Brushes.Transparent,
                Foreground = WidgetTheme.BrushTextSecondary,
                SelectionBrush = WidgetTheme.BrushCyan,
                BorderThickness = new Thickness(0),
                Padding = new Thickness(0),
                FontFamily = WidgetTheme.FontMono,
                FontSize = 10.1,
                TextWrapping = TextWrapping.Wrap,
                AcceptsReturn = true,
                Cursor = Cursors.IBeam,
                ToolTip = "Highlight any URL or template and press Ctrl+C (or Right-Click -> Copy) to paste into your signed-in browser profile"
            };

            // Forward mouse-wheel events to parent Settings ScrollViewer so scrolling never gets trapped inside the read-only TextBox
            readOnlyGuide.PreviewMouseWheel += delegate(object sender, MouseWheelEventArgs e)
            {
                if (parentScroller != null && !e.Handled)
                {
                    e.Handled = true;
                    MouseWheelEventArgs forwarded = new MouseWheelEventArgs(e.MouseDevice, e.Timestamp, e.Delta)
                    {
                        RoutedEvent = UIElement.MouseWheelEvent,
                        Source = sender
                    };
                    parentScroller.RaiseEvent(forwarded);
                }
            };

            ContextMenu cm = WidgetTheme.MakeBlueTeamContextMenu();
            cm.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("Copy Selected Text / URL", WidgetTheme.BrushCyan, true, delegate
            {
                string sel = !string.IsNullOrEmpty(readOnlyGuide.SelectedText) ? readOnlyGuide.SelectedText : readOnlyGuide.Text;
                if (!string.IsNullOrEmpty(sel)) Clipboard.SetText(sel.Trim());
            }));
            cm.Items.Add(WidgetTheme.MakeBlueTeamMenuItem("Copy Full Setup Guide", WidgetTheme.BrushTextPrimary, true, delegate
            {
                if (!string.IsNullOrEmpty(readOnlyGuide.Text)) Clipboard.SetText(readOnlyGuide.Text);
            }));
            readOnlyGuide.ContextMenu = cm;

            sp.Children.Add(readOnlyGuide);
            box.Child = sp;
            return box;
        }

        private Grid BuildCommsAlertsAndDiscordSubPage()
        {
            Grid root = new Grid();
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            // Top Action & PQC Status Toolbar
            Border topBar = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(12, 7, 12, 7),
                Margin = new Thickness(0, 0, 0, 8)
            };
            Grid tg = new Grid();
            tg.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            tg.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            StackPanel leftInfo = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            _commsVaultStatusPillText = WidgetTheme.MakeSingleLineText(
                "PQC VAULT SEALED · TLS ENCRYPTED COMMS ENFORCED",
                10.4,
                FontWeights.Bold,
                WidgetTheme.BrushEmerald,
                WidgetTheme.FontMono);
            leftInfo.Children.Add(_commsVaultStatusPillText);

            _lastAlertReadoutText = WidgetTheme.MakeSingleLineText(
                "  ·  No emergency alerts triggered in this session.",
                10.1,
                FontWeights.Normal,
                WidgetTheme.BrushTextMuted,
                WidgetTheme.FontUi);
            leftInfo.Children.Add(_lastAlertReadoutText);
            SetColumn(leftInfo, 0);
            tg.Children.Add(leftInfo);

            StackPanel topBtns = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            Button exportRepBtn = WidgetTheme.MakeTacticalButton(
                "📄 Export Multi-Map Report (.docx/.html)",
                WidgetTheme.BrushCyan,
                WidgetTheme.BrushCyanDim,
                WidgetTheme.BrushCyan,
                new Thickness(11, 4, 11, 4));
            exportRepBtn.MinHeight = 27;
            exportRepBtn.Margin = new Thickness(0, 0, 8, 0);
            exportRepBtn.ToolTip = "Generate a PQC-signed Forensic & Containment Report (.docx + .html + .pdf) embedding Process Flow, World Heatmap, and Blue-Team Matrix screenshots";
            exportRepBtn.Click += delegate
            {
                Window ownerWin = Window.GetWindow(this);
                IntPtr hwnd = ownerWin != null ? new System.Windows.Interop.WindowInteropHelper(ownerWin).Handle : IntPtr.Zero;
                string chosenDir = NativeExplorerFolderPicker.ShowSelectFolderDialog(
                    hwnd,
                    "Select Folder for Forensic Assessment Report (.docx / .html)",
                    Path.Combine(_baseDir, "reports"));
                if (!string.IsNullOrWhiteSpace(chosenDir) && _requestGenerateForensicReport != null)
                {
                    _requestGenerateForensicReport(chosenDir);
                }
            };
            topBtns.Children.Add(exportRepBtn);

            Button saveAllCommsBtn = WidgetTheme.MakeTacticalButton(
                "Save Alerts & Discord Settings",
                WidgetTheme.BrushEmerald,
                WidgetTheme.BrushEmeraldDim,
                WidgetTheme.BrushEmerald,
                new Thickness(12, 4, 12, 4));
            saveAllCommsBtn.MinHeight = 27;
            saveAllCommsBtn.ToolTip = "Seal Gmail App Token, SMS/Voice Auth Token, Public Port Tripwire, and Discord Bot settings into CNSA 2.0 PQC Vault + CryptProtectMemory";
            saveAllCommsBtn.Click += delegate
            {
                if (_requestSaveCommsConfig != null)
                {
                    _requestSaveCommsConfig(BuildCommsConfigFromControls());
                }
            };
            topBtns.Children.Add(saveAllCommsBtn);
            SetColumn(topBtns, 1);
            tg.Children.Add(topBtns);
            topBar.Child = tg;
            SetRow(topBar, 0);
            root.Children.Add(topBar);

            ScrollViewer scroller = new ScrollViewer
            {
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled
            };
            StackPanel cards = new StackPanel();

            // CARD 1: Encrypted Gmail / SMTP Emergency Email Alerts
            Border gmailCard = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(12, 9, 12, 9),
                Margin = new Thickness(0, 0, 0, 8)
            };
            StackPanel gmailStack = new StackPanel();
            Grid gmailHdr = new Grid { Margin = new Thickness(0, 0, 0, 6) };
            gmailHdr.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            gmailHdr.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            gmailHdr.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            TextBlock gmTitle = WidgetTheme.MakeSingleLineText(
                "1. ENCRYPTED GMAIL / SMTP EMERGENCY EMAIL ALERTS (TLS 1.3 / 1.2 MANDATORY)",
                10.7, FontWeights.Bold, WidgetTheme.BrushCyan, WidgetTheme.FontMono);
            SetColumn(gmTitle, 0);
            gmailHdr.Children.Add(gmTitle);

            TextBlock gmSub = WidgetTheme.MakeSingleLineText(
                "Uses Google 16-char App Token ID over mandatory STARTTLS (587) or Implicit TLS (465) · Plaintext SMTP permanently disabled",
                10.0, FontWeights.Normal, WidgetTheme.BrushTextMuted, WidgetTheme.FontUi);
            gmSub.Margin = new Thickness(10, 0, 10, 0);
            SetColumn(gmSub, 1);
            gmailHdr.Children.Add(gmSub);

            Button testEmailBtn = WidgetTheme.MakeTacticalButton("✉ Test Encrypted Email", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushCyan, new Thickness(10, 3, 10, 3));
            testEmailBtn.MinHeight = 25;
            testEmailBtn.Click += delegate
            {
                if (_requestTestEmergencyAlert != null) _requestTestEmergencyAlert("Email", BuildCommsConfigFromControls());
            };
            SetColumn(testEmailBtn, 2);
            gmailHdr.Children.Add(testEmailBtn);
            gmailStack.Children.Add(gmailHdr);

            WrapPanel gmRow = new WrapPanel { VerticalAlignment = VerticalAlignment.Center };
            _chkEnableGmailAlerts = WidgetTheme.MakeColoredCheckBox("Enable Gmail Alerts", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushTextPrimary);
            _chkEnableGmailAlerts.Margin = new Thickness(0, 2, 14, 2);
            gmRow.Children.Add(_chkEnableGmailAlerts);

            _gmailSenderBox = MakeLlmTextBox("", 188, 160, "Your Google / Gmail sender address (e.g. you@gmail.com)");
            gmRow.Children.Add(MakeLabeledPair("Gmail Address", _gmailSenderBox));

            _gmailRecipientsBox = MakeLlmTextBox("", 205, 512, "Alert recipient email(s), comma-separated (defaults to Gmail Address if left blank)");
            gmRow.Children.Add(MakeLabeledPair("Recipient Email(s)", _gmailRecipientsBox));

            _gmailAppTokenBox = MakeLlmPasswordBox(148, 256, "Google 16-character App Password / Token ID (spaces auto-stripped; sealed in PQC Vault + CryptProtectMemory)");
            _gmailTokenBadge = WidgetTheme.MakeSingleLineText("", 9.8, FontWeights.Bold, WidgetTheme.BrushEmerald, WidgetTheme.FontMono);
            _gmailTokenBadge.VerticalAlignment = VerticalAlignment.Center;
            _gmailTokenBadge.Margin = new Thickness(0, 0, 4, 0);
            _gmailTokenBadge.Visibility = Visibility.Collapsed;

            _btnClearGmailToken = WidgetTheme.MakeTacticalButton("Clear", WidgetTheme.BrushAmber, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(6, 1, 6, 1));
            _btnClearGmailToken.MinHeight = 22;
            _btnClearGmailToken.Margin = new Thickness(0, 0, 8, 0);
            _btnClearGmailToken.Visibility = Visibility.Collapsed;
            _btnClearGmailToken.Click += delegate
            {
                _clearGmailTokenRequested = true;
                _hasSavedGmailToken = false;
                _gmailAppTokenBox.Password = "";
                _gmailTokenBadge.Text = "Will clear on Save";
                _gmailTokenBadge.Foreground = WidgetTheme.BrushAmber;
                _gmailTokenBadge.Visibility = Visibility.Visible;
                _btnClearGmailToken.Visibility = Visibility.Collapsed;
            };
            gmRow.Children.Add(MakeLabeledPair("App Token ID", _gmailAppTokenBox, _gmailTokenBadge, _btnClearGmailToken));

            _gmailHostBox = MakeLlmTextBox("smtp.gmail.com", 128, 128, "TLS SMTP server hostname (default smtp.gmail.com)");
            gmRow.Children.Add(MakeLabeledPair("SMTP Host", _gmailHostBox));

            _gmailTlsPortCombo = MakeOptionCombo(new OptionItem[]
            {
                new OptionItem { Value = 587, Label = "587 STARTTLS (Default)" },
                new OptionItem { Value = 465, Label = "465 Implicit SSL/TLS" }
            }, 158, "Mandatory TLS-encrypted SMTP transport port");
            gmRow.Children.Add(MakeLabeledPair("TLS Port", _gmailTlsPortCombo));
            gmailStack.Children.Add(gmRow);

            string gmailGuideText =
                "1) Turn ON 2-Step Verification (e.g. Google Authenticator) on your Google account:  https://myaccount.google.com/security\n" +
                "2) Open Google App Passwords (unlocked once 2-Step Verification is active):         https://myaccount.google.com/apppasswords\n" +
                "3) Enter app name 'WinSecurePC' -> click Create -> copy the 16-character App Password (e.g. abcd efgh ijkl mnop; spaces strip automatically).\n" +
                "4) Enter Gmail Address (e.g. you@example.com) + Recipient Email(s), paste the 16-char code into App Token ID -> Save Alerts & Discord Settings -> Test Encrypted Email.\n" +
                "   Note: Google SMTP rejects 6-digit rotating Authenticator codes directly; use the 16-character App Password generated above.";
            gmailStack.Children.Add(MakeSanitizedSetupGuideBox(
                "GOOGLE APP TOKEN ID SETUP GUIDE  (HIGHLIGHT ANY URL & PRESS CTRL+C TO COPY)",
                WidgetTheme.BrushCyan,
                gmailGuideText,
                scroller));

            gmailCard.Child = gmailStack;
            cards.Children.Add(gmailCard);

            // CARD 2: SMS, Automated Voice Call (Preset Call List) & Public Outbound Port Tripwire
            Border phoneCard = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(12, 9, 12, 9),
                Margin = new Thickness(0, 0, 0, 8)
            };
            StackPanel phoneStack = new StackPanel();
            Grid phHdr = new Grid { Margin = new Thickness(0, 0, 0, 6) };
            phHdr.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            phHdr.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            phHdr.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            TextBlock phTitle = WidgetTheme.MakeSingleLineText(
                "2. SMS, AUTOMATED VOICE CALL (PRESET CALL LIST) & PUBLIC PORT TRIPWIRE (20, 21, 22, 23, 3389, 666)",
                10.7, FontWeights.Bold, WidgetTheme.BrushAmberBright, WidgetTheme.FontMono);
            SetColumn(phTitle, 0);
            phHdr.Children.Add(phTitle);

            TextBlock phSub = WidgetTheme.MakeSingleLineText(
                "Blocks outbound Public IP/Domain on 20,21,22,23,3389,666 (Private LAN logged-only) · Supports Verified Google Voice Caller ID on Automated Voice Calls",
                10.0, FontWeights.Normal, WidgetTheme.BrushTextMuted, WidgetTheme.FontUi);
            phSub.Margin = new Thickness(10, 0, 10, 0);
            SetColumn(phSub, 1);
            phHdr.Children.Add(phSub);

            Button testPhoneBtn = WidgetTheme.MakeTacticalButton("📞 Test SMS / Automated Call", WidgetTheme.BrushAmberBright, WidgetTheme.BrushAmberDim, WidgetTheme.BrushAmberBright, new Thickness(10, 3, 10, 3));
            testPhoneBtn.MinHeight = 25;
            testPhoneBtn.Click += delegate
            {
                if (_requestTestEmergencyAlert != null) _requestTestEmergencyAlert("Phone", BuildCommsConfigFromControls());
            };
            SetColumn(testPhoneBtn, 2);
            phHdr.Children.Add(testPhoneBtn);
            phoneStack.Children.Add(phHdr);

            WrapPanel tripRow = new WrapPanel { VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 0, 5) };
            _chkEnablePortTripwire = WidgetTheme.MakeColoredCheckBox(
                "Block Public IP / External Domain Outbound Ports 20, 21, 22, 23, 3389, 666 + Alert (Private LAN Logged-Only)",
                WidgetTheme.BrushCrimsonBright, WidgetTheme.BrushCrimsonDim, WidgetTheme.BrushTextPrimary);
            _chkEnablePortTripwire.IsChecked = true;
            _chkEnablePortTripwire.Margin = new Thickness(0, 2, 14, 2);
            tripRow.Children.Add(_chkEnablePortTripwire);

            _portAllowlistBox = MakeLlmTextBox("", 225, 1024, "Optional comma-separated public host:port exemptions (e.g. 203.0.113.10:22, git.example.com:22); Private LAN IPs are already permitted & logged-only");
            tripRow.Children.Add(MakeLabeledPair("Public Host Allowlist", _portAllowlistBox));

            _alertCooldownCombo = MakeOptionCombo(new OptionItem[]
            {
                new OptionItem { Value = 1, Label = "1 Minute" },
                new OptionItem { Value = 5, Label = "5 Min (Default)" },
                new OptionItem { Value = 15, Label = "15 Minutes" },
                new OptionItem { Value = 30, Label = "30 Minutes" }
            }, 126, "Per-destination cooldown to prevent alert storms while blocking continues");
            SelectComboValue(_alertCooldownCombo, 5);
            tripRow.Children.Add(MakeLabeledPair("Alert Cooldown", _alertCooldownCombo));
            phoneStack.Children.Add(tripRow);

            WrapPanel phRow = new WrapPanel { VerticalAlignment = VerticalAlignment.Center };
            _phoneAlertModeCombo = WidgetTheme.MakeDarkComboBox(false, "Choose SMS text, Automated TTS Voice Call to Preset Call List, or Both");
            _phoneAlertModeCombo.Width = 184;
            _phoneAlertModeCombo.MinHeight = 25;
            _phoneAlertModeCombo.Margin = new Thickness(0, 2, 10, 2);
            _phoneAlertModeCombo.Items.Add(new StringOptionItem { Value = "Disabled", Label = "Disabled" });
            _phoneAlertModeCombo.Items.Add(new StringOptionItem { Value = "SmsOnly", Label = "SMS Text Only" });
            _phoneAlertModeCombo.Items.Add(new StringOptionItem { Value = "VoiceCallOnly", Label = "Automated Voice Call List" });
            _phoneAlertModeCombo.Items.Add(new StringOptionItem { Value = "SmsAndVoiceCall", Label = "SMS + Automated Voice Call" });
            _phoneAlertModeCombo.SelectedIndex = 0;
            phRow.Children.Add(MakeLabeledPair("Phone Mode", _phoneAlertModeCombo));

            _telephonyProviderCombo = WidgetTheme.MakeDarkComboBox(false, "Official HTTPS TLS telephony gateway (Twilio supports displaying your Verified Google Voice number as Outbound Voice Caller ID)");
            _telephonyProviderCombo.Width = 174;
            _telephonyProviderCombo.MinHeight = 25;
            _telephonyProviderCombo.Margin = new Thickness(0, 2, 10, 2);
            _telephonyProviderCombo.Items.Add(new StringOptionItem { Value = "Twilio", Label = "Twilio (SMS + Voice Call)" });
            _telephonyProviderCombo.Items.Add(new StringOptionItem { Value = "Telnyx", Label = "Telnyx (SMS + Voice Call)" });
            _telephonyProviderCombo.Items.Add(new StringOptionItem { Value = "EmailToSmsRelay", Label = "Encrypted Email-to-SMS" });
            _telephonyProviderCombo.SelectedIndex = 0;
            phRow.Children.Add(MakeLabeledPair("Gateway", _telephonyProviderCombo));

            _telephonyAccountBox = MakeLlmTextBox("", 136, 128, "Twilio Account SID (AC...) or Telnyx TeXML App ID");
            phRow.Children.Add(MakeLabeledPair("Account SID / ID", _telephonyAccountBox));

            _telephonyTokenBox = MakeLlmPasswordBox(126, 256, "Telephony API Auth Token (sealed in PQC Vault + CryptProtectMemory)");
            _telephonyTokenBadge = WidgetTheme.MakeSingleLineText("", 9.8, FontWeights.Bold, WidgetTheme.BrushEmerald, WidgetTheme.FontMono);
            _telephonyTokenBadge.VerticalAlignment = VerticalAlignment.Center;
            _telephonyTokenBadge.Margin = new Thickness(0, 0, 4, 0);
            _telephonyTokenBadge.Visibility = Visibility.Collapsed;

            _btnClearTelephonyToken = WidgetTheme.MakeTacticalButton("Clear", WidgetTheme.BrushAmber, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(6, 1, 6, 1));
            _btnClearTelephonyToken.MinHeight = 22;
            _btnClearTelephonyToken.Margin = new Thickness(0, 0, 8, 0);
            _btnClearTelephonyToken.Visibility = Visibility.Collapsed;
            _btnClearTelephonyToken.Click += delegate
            {
                _clearTelephonyTokenRequested = true;
                _hasSavedTelephonyToken = false;
                _telephonyTokenBox.Password = "";
                _telephonyTokenBadge.Text = "Will clear on Save";
                _telephonyTokenBadge.Foreground = WidgetTheme.BrushAmber;
                _telephonyTokenBadge.Visibility = Visibility.Visible;
                _btnClearTelephonyToken.Visibility = Visibility.Collapsed;
            };
            phRow.Children.Add(MakeLabeledPair("Auth Token", _telephonyTokenBox, _telephonyTokenBadge, _btnClearTelephonyToken));

            _outboundCallerIdBox = MakeLlmTextBox("", 122, 32, "Gateway number or Verified Google Voice Caller ID (+1...) shown on automated calls");
            phRow.Children.Add(MakeLabeledPair("From / GV Caller ID", _outboundCallerIdBox));

            _presetPhoneListBox = MakeLlmTextBox("", 260, 1024, "Comma-separated T-Mobile / preset call list numbers (+15550101234, +15550109999)");
            phRow.Children.Add(MakeLabeledPair("Preset Call / SMS List", _presetPhoneListBox));
            phoneStack.Children.Add(phRow);
            phoneCard.Child = phoneStack;
            cards.Children.Add(phoneCard);

            // CARD 3: Private Discord Channel Bot Bridge (Hermes-Style)
            Border discCard = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorderBright,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(12, 9, 12, 9),
                Margin = new Thickness(0, 0, 0, 8)
            };
            StackPanel discStack = new StackPanel();
            Grid dcHdr = new Grid { Margin = new Thickness(0, 0, 0, 6) };
            dcHdr.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            dcHdr.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            dcHdr.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            TextBlock dcTitle = WidgetTheme.MakeSingleLineText(
                "3. PRIVATE DISCORD CHANNEL BOT (HERMES-STYLE LLM CHAT, SCREENSHOTS, REPORTS & OFFLINE KEYWORDS)",
                10.7, FontWeights.Bold, WidgetTheme.BrushEmerald, WidgetTheme.FontMono);
            SetColumn(dcTitle, 0);
            dcHdr.Children.Add(dcTitle);

            _discordDetailText = WidgetTheme.MakeSingleLineText(
                "Chat with active LLM + receive full Dashboard, 4-Screen Overview, Desktop & Webcam PNGs, systemstats & .docx reports",
                10.0, FontWeights.Normal, WidgetTheme.BrushTextMuted, WidgetTheme.FontUi);
            _discordDetailText.Margin = new Thickness(10, 0, 10, 0);
            SetColumn(_discordDetailText, 1);
            dcHdr.Children.Add(_discordDetailText);

            StackPanel dcRight = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            _discordStatePillBorder = new Border
            {
                Background = WidgetTheme.BrushCardAltBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(8, 2, 8, 2),
                Margin = new Thickness(0, 0, 8, 0)
            };
            _discordStatePillText = WidgetTheme.MakeSingleLineText("DISABLED", 9.8, FontWeights.Bold, WidgetTheme.BrushTextSecondary, WidgetTheme.FontMono);
            _discordStatePillBorder.Child = _discordStatePillText;
            dcRight.Children.Add(_discordStatePillBorder);

            Button testDiscBtn = WidgetTheme.MakeTacticalButton("💬 Test Discord & Send Dashboard PNG", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushEmerald, new Thickness(10, 3, 10, 3));
            testDiscBtn.MinHeight = 25;
            testDiscBtn.Click += delegate
            {
                if (_requestTestDiscordBot != null) _requestTestDiscordBot(BuildCommsConfigFromControls());
            };
            dcRight.Children.Add(testDiscBtn);
            SetColumn(dcRight, 2);
            dcHdr.Children.Add(dcRight);
            discStack.Children.Add(dcHdr);

            WrapPanel dcRow = new WrapPanel { VerticalAlignment = VerticalAlignment.Center };
            _chkEnableDiscordBot = WidgetTheme.MakeColoredCheckBox("Enable Private Discord Bot", WidgetTheme.BrushEmerald, WidgetTheme.BrushEmeraldDim, WidgetTheme.BrushTextPrimary);
            _chkEnableDiscordBot.Margin = new Thickness(0, 2, 14, 2);
            dcRow.Children.Add(_chkEnableDiscordBot);

            _discordTokenBox = MakeLlmPasswordBox(175, 256, "Discord Bot Token (sealed in PQC Vault + CryptProtectMemory; enable Message Content Intent in Discord Developer Portal)");
            _discordTokenBadge = WidgetTheme.MakeSingleLineText("", 9.8, FontWeights.Bold, WidgetTheme.BrushEmerald, WidgetTheme.FontMono);
            _discordTokenBadge.VerticalAlignment = VerticalAlignment.Center;
            _discordTokenBadge.Margin = new Thickness(0, 0, 4, 0);
            _discordTokenBadge.Visibility = Visibility.Collapsed;

            _btnClearDiscordToken = WidgetTheme.MakeTacticalButton("Clear", WidgetTheme.BrushAmber, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(6, 1, 6, 1));
            _btnClearDiscordToken.MinHeight = 22;
            _btnClearDiscordToken.Margin = new Thickness(0, 0, 8, 0);
            _btnClearDiscordToken.Visibility = Visibility.Collapsed;
            _btnClearDiscordToken.Click += delegate
            {
                _clearDiscordTokenRequested = true;
                _hasSavedDiscordToken = false;
                _discordTokenBox.Password = "";
                _discordTokenBadge.Text = "Will clear on Save";
                _discordTokenBadge.Foreground = WidgetTheme.BrushAmber;
                _discordTokenBadge.Visibility = Visibility.Visible;
                _btnClearDiscordToken.Visibility = Visibility.Collapsed;
            };
            dcRow.Children.Add(MakeLabeledPair("Bot Token", _discordTokenBox, _discordTokenBadge, _btnClearDiscordToken));

            _discordChannelIdBox = MakeLlmTextBox("", 156, 24, "Numeric 17..20 digit Discord Private Channel ID (right-click channel -> Copy Channel ID)");
            dcRow.Children.Add(MakeLabeledPair("Private Channel ID", _discordChannelIdBox));

            _discordAllowedUsersBox = MakeLlmTextBox("", 172, 256, "Recommended: Your numeric Discord User ID(s) so only your account can query the bot");
            dcRow.Children.Add(MakeLabeledPair("Allowed User ID(s)", _discordAllowedUsersBox));

            _chkForwardAlertsDiscord = WidgetTheme.MakeColoredCheckBox("Forward Emergency Alerts to Channel", WidgetTheme.BrushCyan, WidgetTheme.BrushCyanDim, WidgetTheme.BrushTextPrimary);
            _chkForwardAlertsDiscord.IsChecked = true;
            _chkForwardAlertsDiscord.Margin = new Thickness(4, 2, 12, 2);
            dcRow.Children.Add(_chkForwardAlertsDiscord);

            _chkEnableDiscordWebcam = WidgetTheme.MakeColoredCheckBox("Allow Discord Webcam Capture (webcam)", WidgetTheme.BrushAmberBright, WidgetTheme.BrushAmberDim, WidgetTheme.BrushTextPrimary);
            _chkEnableDiscordWebcam.IsChecked = false;
            _chkEnableDiscordWebcam.Margin = new Thickness(0, 2, 6, 2);
            _chkEnableDiscordWebcam.ToolTip = "Privacy switch (OFF by default): permits single 'webcam' snapshots and timed 'webcam <5|10|30|60|300> [5m..60m]' 5-minute contact-sheet watches";
            dcRow.Children.Add(_chkEnableDiscordWebcam);
            discStack.Children.Add(dcRow);

            // v5.4.0 Compact Sub-Row: Timed Webcam Watch (5/10/30/60/300s · 5-Min Sheet Batching) + Screen-Lock & Battery/Power Alerts
            Border watchAndHostBar = new Border
            {
                Background = WidgetTheme.BrushCardAltBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(5),
                Padding = new Thickness(9, 5, 9, 5),
                Margin = new Thickness(0, 6, 0, 0)
            };
            Grid whGrid = new Grid();
            whGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            whGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            WrapPanel whControls = new WrapPanel { VerticalAlignment = VerticalAlignment.Center };

            _webcamIntervalCombo = MakeOptionCombo(new OptionItem[]
            {
                new OptionItem { Value = 5, Label = "Every 5s (5m Sheet)" },
                new OptionItem { Value = 10, Label = "Every 10s (5m Sheet)" },
                new OptionItem { Value = 30, Label = "Every 30s (Default)" },
                new OptionItem { Value = 60, Label = "Every 60s (5m Sheet)" },
                new OptionItem { Value = 300, Label = "Every 300s (5 Min)" }
            }, 148, "Webcam capture interval: 5s, 10s, 30s, and 60s photos are composited and uploaded in one contact-sheet display every 5 minutes to prevent Discord rate-limit / DoS");
            SelectComboValue(_webcamIntervalCombo, 30);
            whControls.Children.Add(MakeLabeledPair("Webcam Watch", _webcamIntervalCombo));

            _webcamDurationCombo = MakeOptionCombo(new OptionItem[]
            {
                new OptionItem { Value = 5, Label = "5 Min (Default)" },
                new OptionItem { Value = 10, Label = "10 Minutes" },
                new OptionItem { Value = 15, Label = "15 Minutes" },
                new OptionItem { Value = 30, Label = "30 Minutes" },
                new OptionItem { Value = 45, Label = "45 Minutes" },
                new OptionItem { Value = 60, Label = "60 Min (1 Hr Max)" }
            }, 136, "Total duration for timed webcam watch (default 5 minutes, maximum 60 minutes / 1 hour)");
            SelectComboValue(_webcamDurationCombo, 5);
            whControls.Children.Add(MakeLabeledPair("Time Limit", _webcamDurationCombo));

            _btnToggleWebcamWatch = MakeDynamicLabelTacticalButton(
                "📷 Start Watch",
                WidgetTheme.BrushAmberBright,
                WidgetTheme.BrushAmberDim,
                WidgetTheme.BrushAmberBright,
                new Thickness(9, 2.5, 9, 2.5));
            _btnToggleWebcamWatch.MinHeight = 24;
            _btnToggleWebcamWatch.Margin = new Thickness(0, 1, 12, 1);
            _btnToggleWebcamWatch.ToolTip = "Start or stop a timed webcam watch using the selected interval and time limit (requires Allow Discord Webcam Capture ON)";
            _btnToggleWebcamWatch.Click += delegate
            {
                if (_requestControlWebcamWatch != null)
                {
                    int selInt = GetSelectedComboValue(_webcamIntervalCombo, 30);
                    int selDur = GetSelectedComboValue(_webcamDurationCombo, 5);
                    _requestControlWebcamWatch(!_webcamWatchCurrentlyActive, selInt, selDur);
                }
            };
            whControls.Children.Add(_btnToggleWebcamWatch);

            _chkScreenLockAlerts = WidgetTheme.MakeColoredCheckBox(
                "Lock Screen Alerts",
                WidgetTheme.BrushCyan,
                WidgetTheme.BrushCyanDim,
                WidgetTheme.BrushTextPrimary);
            _chkScreenLockAlerts.IsChecked = true;
            _chkScreenLockAlerts.Margin = new Thickness(0, 2, 12, 2);
            _chkScreenLockAlerts.ToolTip = "Notify your private Discord channel (and encrypted Email if enabled) when the workstation screen locks or unlocks, including live Battery % and AC plug status";
            whControls.Children.Add(_chkScreenLockAlerts);

            _chkPowerBatteryAlerts = WidgetTheme.MakeColoredCheckBox(
                "Power & Battery % Alerts",
                WidgetTheme.BrushEmerald,
                WidgetTheme.BrushEmeraldDim,
                WidgetTheme.BrushTextPrimary);
            _chkPowerBatteryAlerts.IsChecked = true;
            _chkPowerBatteryAlerts.Margin = new Thickness(0, 2, 10, 2);
            _chkPowerBatteryAlerts.ToolTip = "Notify your private Discord channel (and encrypted Email if enabled) when AC power is unplugged/restored or battery reaches 50%, 25%, 15%, 10%, 5%, or 100%";
            whControls.Children.Add(_chkPowerBatteryAlerts);

            SetColumn(whControls, 0);
            whGrid.Children.Add(whControls);

            _hostScreenPowerAndCamStatusText = WidgetTheme.MakeSingleLineText(
                "Screen: UNLOCKED · AC Power",
                9.8,
                FontWeights.SemiBold,
                WidgetTheme.BrushCyan,
                WidgetTheme.FontMono);
            _hostScreenPowerAndCamStatusText.VerticalAlignment = VerticalAlignment.Center;
            _hostScreenPowerAndCamStatusText.HorizontalAlignment = HorizontalAlignment.Right;
            _hostScreenPowerAndCamStatusText.Margin = new Thickness(8, 0, 0, 0);
            SetColumn(_hostScreenPowerAndCamStatusText, 1);
            whGrid.Children.Add(_hostScreenPowerAndCamStatusText);

            watchAndHostBar.Child = whGrid;
            discStack.Children.Add(watchAndHostBar);

            string discordGuideText =
                "1) Enable Discord Developer Mode (Discord User Settings -> Advanced -> Developer Mode ON), then right-click your Server -> Copy Server ID (YOUR_SERVER_ID),\n" +
                "   right-click your Private Channel -> Copy Channel ID (e.g. 123456789012345678), and right-click your Username -> Copy User ID (Allowed User ID).\n" +
                "2) Create Bot App:   https://discord.com/developers/applications  -> New Application -> name 'WinSecurePC' -> copy Application ID (YOUR_APPLICATION_ID).\n" +
                "3) Enable Intent & Token: Open 'Bot' tab (left menu) -> turn ON 'Message Content Intent' under Privileged Gateway Intents -> Save Changes ->\n" +
                "   click Reset Token (complete Discord 2FA / CAPTCHA) -> copy the Bot Token.\n" +
                "4) Invite Bot to Server (paste in the browser profile signed into Discord, replacing YOUR_APPLICATION_ID and YOUR_SERVER_ID; 101376 = View/Send/Attach/History):\n" +
                "   https://discord.com/oauth2/authorize?client_id=YOUR_APPLICATION_ID&scope=bot&permissions=101376&guild_id=YOUR_SERVER_ID&disable_guild_select=true\n" +
                "5) Analyst Commands: dashboard, dashboard all, dashboard <tab>, desktop, webcam, webcam <5|10|30|60|300> [5m..60m], webcam stop, power, lock, systemstats, top, listeners, services, logins, connections, blocks, report, help.";
            discStack.Children.Add(MakeSanitizedSetupGuideBox(
                "DISCORD PRIVATE CHANNEL BOT SETUP GUIDE  (HIGHLIGHT ANY URL & PRESS CTRL+C TO COPY)",
                WidgetTheme.BrushEmerald,
                discordGuideText,
                scroller));

            discCard.Child = discStack;
            cards.Children.Add(discCard);

            // CARD 4: Holistic Windows Event Log PQC Database Status
            Border osCard = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(12, 8, 12, 8)
            };
            Grid osGrid = new Grid();
            osGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            osGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            osGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            TextBlock osTitle = WidgetTheme.MakeSingleLineText(
                "4. HOLISTIC WINDOWS EVENT LOG PQC DATABASE (AES-256-GCM)",
                10.6, FontWeights.Bold, WidgetTheme.BrushCyan, WidgetTheme.FontMono);
            osTitle.VerticalAlignment = VerticalAlignment.Center;
            SetColumn(osTitle, 0);
            osGrid.Children.Add(osTitle);

            _osTelemetrySummaryText = WidgetTheme.MakeSingleLineText(
                "Ingesting Security, System/SCM, Application, PowerShell, Defender AV, CodeIntegrity, RDP, OpenSSH & Sysmon into hash-chained PQC segments.",
                10.1, FontWeights.Normal, WidgetTheme.BrushTextSecondary, WidgetTheme.FontMono);
            _osTelemetrySummaryText.Margin = new Thickness(12, 0, 12, 0);
            _osTelemetrySummaryText.VerticalAlignment = VerticalAlignment.Center;
            SetColumn(_osTelemetrySummaryText, 1);
            osGrid.Children.Add(_osTelemetrySummaryText);

            StackPanel auditRight = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            _audit4688BadgeText = WidgetTheme.MakeSingleLineText("Event 4688: CHECKING", 9.9, FontWeights.Bold, WidgetTheme.BrushTextMuted, WidgetTheme.FontMono);
            _audit4688BadgeText.VerticalAlignment = VerticalAlignment.Center;
            _audit4688BadgeText.Margin = new Thickness(0, 0, 8, 0);
            auditRight.Children.Add(_audit4688BadgeText);

            _btnEnable4688 = WidgetTheme.MakeTacticalButton("Enable Event 4688 Audit (Opt-In)", WidgetTheme.BrushCyan, WidgetTheme.BrushCardAltBg, WidgetTheme.BrushBorder, new Thickness(9, 2.5, 9, 2.5));
            _btnEnable4688.MinHeight = 24;
            _btnEnable4688.ToolTip = "Explicit Administrator opt-in: enables Windows Security Event 4688 Process Creation auditing via auditpol.exe";
            _btnEnable4688.Click += delegate
            {
                if (_requestEnableEvent4688Audit != null) _requestEnableEvent4688Audit();
            };
            auditRight.Children.Add(_btnEnable4688);
            SetColumn(auditRight, 2);
            osGrid.Children.Add(auditRight);

            osCard.Child = osGrid;
            cards.Children.Add(osCard);

            scroller.Content = cards;
            SetRow(scroller, 1);
            root.Children.Add(scroller);
            return root;
        }

        public CommsAndAlertsConfig BuildCommsConfigFromControls()
        {
            string typedGm = (_gmailAppTokenBox != null ? _gmailAppTokenBox.Password : "").Trim();
            string gmOut = !string.IsNullOrEmpty(typedGm)
                ? typedGm
                : ((_hasSavedGmailToken && !_clearGmailTokenRequested) ? CommsAndAlertsConfig.SecretKeepPlaceholder : "");

            string typedTel = (_telephonyTokenBox != null ? _telephonyTokenBox.Password : "").Trim();
            string telOut = !string.IsNullOrEmpty(typedTel)
                ? typedTel
                : ((_hasSavedTelephonyToken && !_clearTelephonyTokenRequested) ? CommsAndAlertsConfig.SecretKeepPlaceholder : "");

            string typedDc = (_discordTokenBox != null ? _discordTokenBox.Password : "").Trim();
            string dcOut = !string.IsNullOrEmpty(typedDc)
                ? typedDc
                : ((_hasSavedDiscordToken && !_clearDiscordTokenRequested) ? CommsAndAlertsConfig.SecretKeepPlaceholder : "");

            StringOptionItem phMode = _phoneAlertModeCombo != null ? _phoneAlertModeCombo.SelectedItem as StringOptionItem : null;
            StringOptionItem phProv = _telephonyProviderCombo != null ? _telephonyProviderCombo.SelectedItem as StringOptionItem : null;

            CommsAndAlertsConfig cfg = new CommsAndAlertsConfig
            {
                EnablePublicPortTripwire = _chkEnablePortTripwire != null && _chkEnablePortTripwire.IsChecked == true,
                PublicPortAllowlistCsv = (_portAllowlistBox != null ? _portAllowlistBox.Text : "").Trim(),
                AlertCooldownMinutes = GetSelectedComboValue(_alertCooldownCombo, 5),

                EnableGmailAlerts = _chkEnableGmailAlerts != null && _chkEnableGmailAlerts.IsChecked == true,
                GmailSenderAddress = (_gmailSenderBox != null ? _gmailSenderBox.Text : "").Trim(),
                GmailRecipientAddresses = (_gmailRecipientsBox != null ? _gmailRecipientsBox.Text : "").Trim(),
                GmailSmtpHost = (_gmailHostBox != null ? _gmailHostBox.Text : "smtp.gmail.com").Trim(),
                GmailSmtpPort = GetSelectedComboValue(_gmailTlsPortCombo, 587),
                GmailAppTokenId = gmOut,

                PhoneAlertMode = phMode != null ? phMode.Value : "Disabled",
                TelephonyProvider = phProv != null ? phProv.Value : "Twilio",
                TelephonyAccountId = (_telephonyAccountBox != null ? _telephonyAccountBox.Text : "").Trim(),
                TelephonyAuthToken = telOut,
                OutboundFromOrGoogleVoiceCallerId = (_outboundCallerIdBox != null ? _outboundCallerIdBox.Text : "").Trim(),
                PresetPhoneCallAndSmsList = (_presetPhoneListBox != null ? _presetPhoneListBox.Text : "").Trim(),

                EnableDiscordBot = _chkEnableDiscordBot != null && _chkEnableDiscordBot.IsChecked == true,
                DiscordBotToken = dcOut,
                DiscordPrivateChannelId = (_discordChannelIdBox != null ? _discordChannelIdBox.Text : "").Trim(),
                AllowedDiscordUserIds = (_discordAllowedUsersBox != null ? _discordAllowedUsersBox.Text : "").Trim(),
                ForwardEmergencyAlertsToDiscord = _chkForwardAlertsDiscord != null && _chkForwardAlertsDiscord.IsChecked == true,
                EnableDiscordWebcamCapture = _chkEnableDiscordWebcam != null && _chkEnableDiscordWebcam.IsChecked == true,
                WebcamWatchIntervalSeconds = GetSelectedComboValue(_webcamIntervalCombo, 30),
                WebcamWatchDurationMinutes = GetSelectedComboValue(_webcamDurationCombo, 5),
                EnableScreenLockNotifications = _chkScreenLockAlerts == null || _chkScreenLockAlerts.IsChecked == true,
                EnablePowerStatusNotifications = _chkPowerBatteryAlerts == null || _chkPowerBatteryAlerts.IsChecked == true
            };
            cfg.ClampAndSanitize();
            return cfg;
        }

        public bool IsCommsConfigInitialized
        {
            get { return _commsConfigInitialized; }
        }

        public void ShowCommsActionFeedback(bool ok, string message)
        {
            if (_commsVaultStatusPillText != null && !string.IsNullOrEmpty(message))
            {
                _commsVaultStatusPillText.Text = ok
                    ? ("✓ " + message)
                    : ("⚠ " + message);
                _commsVaultStatusPillText.Foreground = ok ? WidgetTheme.BrushEmerald : WidgetTheme.BrushAmberBright;
            }
        }

        public void ApplyCommsAndAlertsStatus(CommsAndAlertsStatusSummary status)
        {
            if (status == null) return;
            _commsConfigInitialized = true;
            CommsAndAlertsConfig c = status.Config ?? new CommsAndAlertsConfig();

            if (_chkEnablePortTripwire != null) _chkEnablePortTripwire.IsChecked = c.EnablePublicPortTripwire;
            if (_portAllowlistBox != null) _portAllowlistBox.Text = c.PublicPortAllowlistCsv ?? "";
            SelectComboValue(_alertCooldownCombo, c.AlertCooldownMinutes > 0 ? c.AlertCooldownMinutes : 5);

            if (_chkEnableGmailAlerts != null) _chkEnableGmailAlerts.IsChecked = c.EnableGmailAlerts;
            if (_gmailSenderBox != null) _gmailSenderBox.Text = c.GmailSenderAddress ?? "";
            if (_gmailRecipientsBox != null) _gmailRecipientsBox.Text = c.GmailRecipientAddresses ?? "";
            if (_gmailHostBox != null) _gmailHostBox.Text = !string.IsNullOrEmpty(c.GmailSmtpHost) ? c.GmailSmtpHost : "smtp.gmail.com";
            SelectComboValue(_gmailTlsPortCombo, c.GmailSmtpPort == 465 ? 465 : 587);

            _hasSavedGmailToken = c.HasGmailAppTokenId;
            _clearGmailTokenRequested = false;
            if (_gmailAppTokenBox != null) _gmailAppTokenBox.Password = _hasSavedGmailToken ? CommsAndAlertsConfig.SecretKeepPlaceholder : "";
            if (_gmailTokenBadge != null)
            {
                _gmailTokenBadge.Text = _hasSavedGmailToken ? "✓ Sealed" : "";
                _gmailTokenBadge.Foreground = WidgetTheme.BrushEmerald;
                _gmailTokenBadge.Visibility = _hasSavedGmailToken ? Visibility.Visible : Visibility.Collapsed;
            }
            if (_btnClearGmailToken != null) _btnClearGmailToken.Visibility = _hasSavedGmailToken ? Visibility.Visible : Visibility.Collapsed;

            SelectStringOptionCombo(_phoneAlertModeCombo, c.PhoneAlertMode ?? "Disabled");
            SelectStringOptionCombo(_telephonyProviderCombo, c.TelephonyProvider ?? "Twilio");
            if (_telephonyAccountBox != null) _telephonyAccountBox.Text = c.TelephonyAccountId ?? "";
            if (_outboundCallerIdBox != null) _outboundCallerIdBox.Text = c.OutboundFromOrGoogleVoiceCallerId ?? "";
            if (_presetPhoneListBox != null) _presetPhoneListBox.Text = c.PresetPhoneCallAndSmsList ?? "";

            _hasSavedTelephonyToken = c.HasTelephonyAuthToken;
            _clearTelephonyTokenRequested = false;
            if (_telephonyTokenBox != null) _telephonyTokenBox.Password = _hasSavedTelephonyToken ? CommsAndAlertsConfig.SecretKeepPlaceholder : "";
            if (_telephonyTokenBadge != null)
            {
                _telephonyTokenBadge.Text = _hasSavedTelephonyToken ? "✓ Sealed" : "";
                _telephonyTokenBadge.Foreground = WidgetTheme.BrushEmerald;
                _telephonyTokenBadge.Visibility = _hasSavedTelephonyToken ? Visibility.Visible : Visibility.Collapsed;
            }
            if (_btnClearTelephonyToken != null) _btnClearTelephonyToken.Visibility = _hasSavedTelephonyToken ? Visibility.Visible : Visibility.Collapsed;

            if (_chkEnableDiscordBot != null) _chkEnableDiscordBot.IsChecked = c.EnableDiscordBot;
            if (_discordChannelIdBox != null) _discordChannelIdBox.Text = c.DiscordPrivateChannelId ?? "";
            if (_discordAllowedUsersBox != null) _discordAllowedUsersBox.Text = c.AllowedDiscordUserIds ?? "";
            if (_chkForwardAlertsDiscord != null) _chkForwardAlertsDiscord.IsChecked = c.ForwardEmergencyAlertsToDiscord;
            if (_chkEnableDiscordWebcam != null) _chkEnableDiscordWebcam.IsChecked = c.EnableDiscordWebcamCapture;
            SelectComboValue(_webcamIntervalCombo, CommsAndAlertsConfig.NormalizeWebcamIntervalSeconds(c.WebcamWatchIntervalSeconds));
            SelectComboValue(_webcamDurationCombo, MapDurationToNearestComboPreset(c.WebcamWatchDurationMinutes));
            if (_chkScreenLockAlerts != null) _chkScreenLockAlerts.IsChecked = c.EnableScreenLockNotifications;
            if (_chkPowerBatteryAlerts != null) _chkPowerBatteryAlerts.IsChecked = c.EnablePowerStatusNotifications;

            _hasSavedDiscordToken = c.HasDiscordBotToken;
            _clearDiscordTokenRequested = false;
            if (_discordTokenBox != null) _discordTokenBox.Password = _hasSavedDiscordToken ? CommsAndAlertsConfig.SecretKeepPlaceholder : "";
            if (_discordTokenBadge != null)
            {
                _discordTokenBadge.Text = _hasSavedDiscordToken ? "✓ Sealed" : "";
                _discordTokenBadge.Foreground = WidgetTheme.BrushEmerald;
                _discordTokenBadge.Visibility = _hasSavedDiscordToken ? Visibility.Visible : Visibility.Collapsed;
            }
            if (_btnClearDiscordToken != null) _btnClearDiscordToken.Visibility = _hasSavedDiscordToken ? Visibility.Visible : Visibility.Collapsed;

            ApplyCommsRuntimeStatusOnly(status);
        }

        /// <summary>
        /// Updates ONLY live runtime telemetry badges (Discord connection pill, alert counters, OS event DB counters)
        /// without touching or wiping any TextBox, PasswordBox, CheckBox, or ComboBox the operator is editing!
        /// </summary>
        public void ApplyCommsRuntimeStatusOnly(CommsAndAlertsStatusSummary status)
        {
            if (status == null) return;

            if (_discordStatePillText != null && _discordStatePillBorder != null)
            {
                string st = (status.DiscordBotState ?? "DISABLED").ToUpperInvariant();
                _discordStatePillText.Text = st + (status.DiscordMessagesHandled > 0 ? (" · " + status.DiscordMessagesHandled + " msg") : "");
                bool ok = st == "CONNECTED" || st == "POLLING";
                bool err = st == "ERROR" || st == "MISCONFIGURED";
                _discordStatePillText.Foreground = ok ? WidgetTheme.BrushEmerald : (err ? WidgetTheme.BrushAmberBright : WidgetTheme.BrushTextSecondary);
                _discordStatePillBorder.Background = ok ? WidgetTheme.BrushEmeraldDim : (err ? WidgetTheme.BrushAmberDim : WidgetTheme.BrushCardAltBg);
                _discordStatePillBorder.BorderBrush = ok ? WidgetTheme.BrushEmerald : (err ? WidgetTheme.BrushAmberBright : WidgetTheme.BrushBorder);
            }
            if (_discordDetailText != null && !string.IsNullOrEmpty(status.DiscordBotDetail))
            {
                _discordDetailText.Text = status.DiscordBotDetail;
            }
            if (_lastAlertReadoutText != null)
            {
                _lastAlertReadoutText.Text = string.Format("  ·  Tripwire Blocks: {0}  ·  Alerts Sent: {1}  ·  {2}",
                    status.TripwireBlocksCount,
                    status.EmergencyAlertsSent,
                    status.LastAlertSummary ?? "");
            }

            _webcamWatchCurrentlyActive = status.WebcamWatchActive;
            if (_btnToggleWebcamWatch != null)
            {
                _btnToggleWebcamWatch.Content = _webcamWatchCurrentlyActive ? "⏹ Stop Watch" : "📷 Start Watch";
                _btnToggleWebcamWatch.Foreground = _webcamWatchCurrentlyActive ? WidgetTheme.BrushCrimsonBright : WidgetTheme.BrushAmberBright;
                _btnToggleWebcamWatch.BorderBrush = _webcamWatchCurrentlyActive ? WidgetTheme.BrushCrimsonBright : WidgetTheme.BrushAmberBright;
                _btnToggleWebcamWatch.Background = _webcamWatchCurrentlyActive ? WidgetTheme.BrushCrimsonDim : WidgetTheme.BrushAmberDim;
            }
            if (_hostScreenPowerAndCamStatusText != null)
            {
                string hpPart = !string.IsNullOrEmpty(status.HostScreenPowerSummary)
                    ? status.HostScreenPowerSummary
                    : "Screen: UNLOCKED · AC Power";
                string camPart = status.WebcamWatchActive && !string.IsNullOrEmpty(status.WebcamWatchSummary)
                    ? ("  ·  " + status.WebcamWatchSummary)
                    : "";
                _hostScreenPowerAndCamStatusText.Text = hpPart + camPart;
                _hostScreenPowerAndCamStatusText.Foreground = status.WebcamWatchActive
                    ? WidgetTheme.BrushAmberBright
                    : WidgetTheme.BrushCyan;
                _hostScreenPowerAndCamStatusText.ToolTip = hpPart +
                    (!string.IsNullOrEmpty(status.WebcamWatchSummary) ? (" | " + status.WebcamWatchSummary) : "");
            }

            if (status.TelemetryStatus != null && _osTelemetrySummaryText != null)
            {
                WindowsTelemetryIngestionStatus ts = status.TelemetryStatus;
                PqcTelemetryDbStatus db = ts.DatabaseStatus ?? new PqcTelemetryDbStatus();
                _osTelemetrySummaryText.Text = string.Format(
                    "Sealed Segments: {0} ({1} OS events · Chain {2})  ·  Session Pulled: {3}  ·  {4}",
                    db.SealedSegmentsCount,
                    db.TotalPersistedEvents,
                    db.LatestSegmentChainShort ?? "genesis",
                    ts.TotalSessionIngested,
                    db.ActiveCipher ?? "AES-256-GCM");

                if (_audit4688BadgeText != null)
                {
                    _audit4688BadgeText.Text = "Event 4688: " + (ts.ProcessCreation4688Status ?? "NOT_MEASURED");
                    _audit4688BadgeText.Foreground = ts.ProcessCreation4688Enabled ? WidgetTheme.BrushEmerald : WidgetTheme.BrushAmberBright;
                }
                if (_btnEnable4688 != null)
                {
                    _btnEnable4688.Visibility = ts.ProcessCreation4688Enabled ? Visibility.Collapsed : Visibility.Visible;
                }
            }

            if (status.EmbeddedLlmStatus != null)
            {
                UpdateEmbeddedLlamaInstallVisual(status.EmbeddedLlmStatus);
                UpdateGgufBadgeVisual(status.EmbeddedLlmStatus.ScanVerdict, status.EmbeddedLlmStatus.ScanSummary);
            }
            if (status.OfficialModelStatus != null)
            {
                UpdateOfficialModelProvisionVisual(status.OfficialModelStatus);
            }
            if (status.LogicGateReport != null)
            {
                UpdateLogicGatesVisual(status.LogicGateReport);
            }
        }

        public void UpdateOfficialModelProvisionVisual(OfficialGgufProvisionStatus st)
        {
            if (st == null) return;

            if (_officialHwSummaryText != null && !string.IsNullOrEmpty(st.HostHardwareSummary))
            {
                bool hasBaselinePrefix = st.HostHardwareSummary.StartsWith("Baseline [", StringComparison.OrdinalIgnoreCase);
                _officialHwSummaryText.Text = hasBaselinePrefix
                    ? st.HostHardwareSummary
                    : ("Baseline [MEASURED]: " + st.HostHardwareSummary);
            }

            ApplySingleTierCompatBadge(_pillCompat3B4BBorder, _pillCompat3B4BText, st.Compat3B4B, st.Model3B4BInstalled);
            ApplySingleTierCompatBadge(_pillCompat8B9BBorder, _pillCompat8B9BText, st.Compat8B9B, st.Model8B9BInstalled);

            // Auto-fill _ggufModelPathBox when empty and an official GGUF model is verified on disk
            if (_ggufModelPathBox != null && string.IsNullOrWhiteSpace(_ggufModelPathBox.Text))
            {
                string readyPath = (_chkAutoDownload8B9B != null && _chkAutoDownload8B9B.IsChecked == true && st.Model8B9BInstalled)
                    ? st.Model8B9BPath
                    : (st.Model3B4BInstalled ? st.Model3B4BPath : (st.Model8B9BInstalled ? st.Model8B9BPath : ""));
                if (!string.IsNullOrWhiteSpace(readyPath))
                {
                    _ggufModelPathBox.Text = readyPath;
                }
            }

            string state = (st.State ?? "IDLE").ToUpperInvariant();
            bool busy = (state == "DOWNLOADING" || state == "VERIFYING");
            if (_btnProvisionOfficialGguf != null)
            {
                _btnProvisionOfficialGguf.IsEnabled = !busy;
                _btnProvisionOfficialGguf.Content = busy
                    ? string.Format("⏳ {0} {1:0}%", !string.IsNullOrEmpty(st.ActiveTier) ? st.ActiveTier : "Working", st.ProgressPct)
                    : "⬇ Download & Scan Checked";
            }

            double pct = WidgetTheme.ClampSafe(st.ProgressPct / 100.0, 0.0, 1.0);
            if (!busy && (state == "READY" || st.Model3B4BInstalled || st.Model8B9BInstalled) && pct <= 0.0)
            {
                pct = 1.0;
            }
            if (_officialDlFillCol != null && _officialDlRemCol != null)
            {
                _officialDlFillCol.Width = new GridLength(pct, GridUnitType.Star);
                _officialDlRemCol.Width = new GridLength(Math.Max(0.0, 1.0 - pct), GridUnitType.Star);
            }

            if (_officialProvisionDetailText != null && !string.IsNullOrEmpty(st.DetailMessage))
            {
                _officialProvisionDetailText.Text = st.DetailMessage;
                if (state == "BLOCKED_MALWARE" || state == "ERROR")
                    _officialProvisionDetailText.Foreground = WidgetTheme.BrushCrimsonBright;
                else if (state == "BLOCKED_HW")
                    _officialProvisionDetailText.Foreground = WidgetTheme.BrushAmberBright;
                else if (state == "READY" || busy)
                    _officialProvisionDetailText.Foreground = state == "READY" ? WidgetTheme.BrushEmerald : WidgetTheme.BrushCyan;
                else
                    _officialProvisionDetailText.Foreground = WidgetTheme.BrushTextSecondary;
            }
        }

        private static void ApplySingleTierCompatBadge(Border pillBd, TextBlock pillTb, GgufHardwareCompatibilityVerdict v, bool alreadyInstalled)
        {
            if (pillBd == null || pillTb == null) return;
            if (alreadyInstalled)
            {
                string imp = (v != null && v.EstimatedPeakImpactPct > 0.1)
                    ? string.Format(" · {0:0}% IMPACT", v.EstimatedPeakImpactPct)
                    : "";
                pillTb.Text = "✓ READY & SCANNED" + imp;
                pillTb.Foreground = WidgetTheme.BrushEmerald;
                pillBd.Background = WidgetTheme.BrushEmeraldDim;
                pillBd.BorderBrush = WidgetTheme.BrushEmerald;
                if (v != null && !string.IsNullOrEmpty(v.SummaryReason)) pillBd.ToolTip = v.SummaryReason;
                return;
            }
            if (v == null)
            {
                pillTb.Text = "UNCHECKED";
                pillTb.Foreground = WidgetTheme.BrushTextSecondary;
                pillBd.Background = WidgetTheme.BrushCardAltBg;
                pillBd.BorderBrush = WidgetTheme.BrushBorder;
                return;
            }

            pillBd.ToolTip = v.SummaryReason;
            if (!v.PhysicalDiskCanFit)
            {
                pillTb.Text = "✖ LOW DISK SPACE";
                pillTb.Foreground = WidgetTheme.BrushCrimsonBright;
                pillBd.Background = WidgetTheme.BrushCrimsonDim;
                pillBd.BorderBrush = WidgetTheme.BrushCrimsonBright;
            }
            else if (v.CompatibleUnder50Pct)
            {
                bool measuringBaseline = !string.IsNullOrEmpty(v.ExecutionPathBadge) &&
                                         v.ExecutionPathBadge.IndexOf("BASELINE MEASURING", StringComparison.OrdinalIgnoreCase) >= 0;
                if (measuringBaseline)
                {
                    pillTb.Text = "✓ BASELINE MEASURING";
                }
                else
                {
                    string modeTag = v.GpuOffloadRecommended ? "GPU" : "CPU/RAM";
                    pillTb.Text = string.Format("✓ <50% OK ({0} {1:0}%)", modeTag, v.EstimatedPeakImpactPct);
                }
                pillTb.Foreground = WidgetTheme.BrushEmerald;
                pillBd.Background = WidgetTheme.BrushEmeraldDim;
                pillBd.BorderBrush = WidgetTheme.BrushEmerald;
            }
            else
            {
                pillTb.Text = string.Format("⚠ {0:0}% IMPACT (>50%)", v.EstimatedPeakImpactPct);
                pillTb.Foreground = WidgetTheme.BrushAmberBright;
                pillBd.Background = WidgetTheme.BrushAmberDim;
                pillBd.BorderBrush = WidgetTheme.BrushAmberBright;
            }
        }

        public void UpdateLogicGatesVisual(LogicGateSweepReport rep)
        {
            if (rep == null) return;
            string lvl = (rep.OverallThreatLevel ?? "CLEAN").ToUpperInvariant();
            if (_logicGateStatusPillBorder != null && _logicGateStatusPillText != null)
            {
                _logicGateStatusPillText.Text = string.Format("GATES: {0} · {1:0.0}ms · 0 MB VRAM", lvl, rep.DurationMs);
                bool high = (lvl == "CRITICAL" || lvl == "HIGH");
                bool med = (lvl == "MEDIUM");
                _logicGateStatusPillText.Foreground = high ? WidgetTheme.BrushCrimsonBright : (med ? WidgetTheme.BrushAmberBright : WidgetTheme.BrushEmerald);
                _logicGateStatusPillBorder.Background = high ? WidgetTheme.BrushCrimsonDim : (med ? WidgetTheme.BrushAmberDim : WidgetTheme.BrushEmeraldDim);
                _logicGateStatusPillBorder.BorderBrush = high ? WidgetTheme.BrushCrimsonBright : (med ? WidgetTheme.BrushAmberBright : WidgetTheme.BrushEmerald);
            }
            if (_logicGateDigestSummaryText != null)
            {
                _logicGateDigestSummaryText.Text = string.Format(
                    "Logic Gates Latest Sweep: {0} actors evaluated ({1} fast-path clean · {2} escalated ≥50 pt · {3} auto-contained ≥75 pt).",
                    rep.ActorsEvaluated,
                    rep.FastPathCleanCount,
                    rep.EscalatedActorsCount,
                    rep.AutoContainedCount);
            }
        }

        public void UpdateEmbeddedLlamaInstallVisual(GgufModelRuntimeStatus st)
        {
            if (st == null) return;
            string state = (st.InstallState ?? (st.LlamaServerInstalled ? "INSTALLED" : "NOT_INSTALLED")).ToUpperInvariant();

            if (st.LlamaServerInstalled && _llamaServerExeBox != null && string.IsNullOrWhiteSpace(_llamaServerExeBox.Text) &&
                !string.IsNullOrWhiteSpace(st.LlamaServerExePath))
            {
                _llamaServerExeBox.Text = st.LlamaServerExePath;
            }

            if (_llamaInstallPillText != null && _llamaInstallPillBorder != null)
            {
                if (state == "INSTALLING")
                {
                    _llamaInstallPillText.Text = "INSTALLING...";
                    _llamaInstallPillText.Foreground = WidgetTheme.BrushCyan;
                    _llamaInstallPillBorder.Background = WidgetTheme.BrushCyanDim;
                    _llamaInstallPillBorder.BorderBrush = WidgetTheme.BrushCyan;
                }
                else if (state == "INSTALLED" || st.LlamaServerInstalled)
                {
                    string tagDisp = !string.IsNullOrEmpty(st.InstalledReleaseTag) ? (" · " + st.InstalledReleaseTag) : "";
                    _llamaInstallPillText.Text = "✓ NON-ADMIN SANDBOX" + tagDisp;
                    _llamaInstallPillText.Foreground = WidgetTheme.BrushEmerald;
                    _llamaInstallPillBorder.Background = WidgetTheme.BrushEmeraldDim;
                    _llamaInstallPillBorder.BorderBrush = WidgetTheme.BrushEmerald;
                }
                else if (state == "ERROR")
                {
                    _llamaInstallPillText.Text = "INSTALL ERROR";
                    _llamaInstallPillText.Foreground = WidgetTheme.BrushCrimsonBright;
                    _llamaInstallPillBorder.Background = WidgetTheme.BrushCrimsonDim;
                    _llamaInstallPillBorder.BorderBrush = WidgetTheme.BrushCrimsonBright;
                }
                else
                {
                    _llamaInstallPillText.Text = "NOT INSTALLED";
                    _llamaInstallPillText.Foreground = WidgetTheme.BrushAmberBright;
                    _llamaInstallPillBorder.Background = WidgetTheme.BrushAmberDim;
                    _llamaInstallPillBorder.BorderBrush = WidgetTheme.BrushAmber;
                }
            }

            if (_btnAutoInstallLlama != null)
            {
                bool busy = (state == "INSTALLING");
                _btnAutoInstallLlama.IsEnabled = !busy;
                _btnAutoInstallLlama.Content = busy
                    ? "⏳ Installing..."
                    : ((state == "INSTALLED" || st.LlamaServerInstalled) ? "↻ Update llama.cpp" : "⬇ Auto-Install llama.cpp (GPU)");
            }

            if (_llamaInstallDetailText != null && !string.IsNullOrEmpty(st.InstallDetail))
            {
                _llamaInstallDetailText.Text = "llama.cpp Sandbox Runtime: " + st.InstallDetail;
                _llamaInstallDetailText.Foreground = (state == "INSTALLING")
                    ? WidgetTheme.BrushCyan
                    : ((state == "INSTALLED" || st.LlamaServerInstalled)
                        ? WidgetTheme.BrushEmerald
                        : (state == "ERROR" ? WidgetTheme.BrushCrimsonBright : WidgetTheme.BrushTextSecondary));
            }
        }

        public void ApplyGgufScanReport(GgufReconScanReport rep)
        {
            if (rep == null) return;
            UpdateGgufBadgeVisual(rep.Verdict, rep.Summary);
        }

        private void UpdateGgufBadgeVisual(string verdict, string summary)
        {
            string v = (verdict ?? "UNSCANNED").ToUpperInvariant();
            if (_ggufVerdictPillText != null && _ggufVerdictPillBorder != null)
            {
                _ggufVerdictPillText.Text = "GGUF-RECON: " + v;
                if (v == "CLEAN")
                {
                    _ggufVerdictPillText.Foreground = WidgetTheme.BrushEmerald;
                    _ggufVerdictPillBorder.Background = WidgetTheme.BrushEmeraldDim;
                    _ggufVerdictPillBorder.BorderBrush = WidgetTheme.BrushEmerald;
                }
                else if (v == "MALICIOUS" || v == "SUSPICIOUS")
                {
                    _ggufVerdictPillText.Foreground = WidgetTheme.BrushCrimsonBright;
                    _ggufVerdictPillBorder.Background = WidgetTheme.BrushCrimsonDim;
                    _ggufVerdictPillBorder.BorderBrush = WidgetTheme.BrushCrimsonBright;
                }
                else
                {
                    _ggufVerdictPillText.Foreground = WidgetTheme.BrushTextSecondary;
                    _ggufVerdictPillBorder.Background = WidgetTheme.BrushCardAltBg;
                    _ggufVerdictPillBorder.BorderBrush = WidgetTheme.BrushBorderBright;
                }
            }
            if (_ggufScanSummaryText != null && !string.IsNullOrEmpty(summary))
            {
                _ggufScanSummaryText.Text = summary;
            }
        }

        private static void SelectStringOptionCombo(ComboBox cb, string value)
        {
            if (cb == null) return;
            for (int i = 0; i < cb.Items.Count; i++)
            {
                StringOptionItem opt = cb.Items[i] as StringOptionItem;
                if (opt != null && string.Equals(opt.Value, value, StringComparison.OrdinalIgnoreCase))
                {
                    cb.SelectedIndex = i;
                    return;
                }
            }
        }

        private static TextBlock MakeFieldLabel(string text)
        {
            TextBlock tb = WidgetTheme.MakeSingleLineText(text, 10.6, FontWeights.SemiBold, WidgetTheme.BrushTextSecondary, WidgetTheme.FontUi);
            tb.Margin = new Thickness(0, 0, 5, 0);
            return tb;
        }

        private static ComboBox MakeOptionCombo(OptionItem[] options, double width, string tooltip)
        {
            ComboBox cb = WidgetTheme.MakeDarkComboBox(false, tooltip);
            cb.Width = width;
            cb.MinHeight = 24;
            cb.Margin = new Thickness(0, 0, 10, 0);
            for (int i = 0; i < options.Length; i++)
            {
                cb.Items.Add(options[i]);
            }
            cb.SelectedIndex = 0;
            return cb;
        }

        private static void SelectComboValue(ComboBox cb, int value)
        {
            if (cb == null) return;
            for (int i = 0; i < cb.Items.Count; i++)
            {
                OptionItem opt = cb.Items[i] as OptionItem;
                if (opt != null && opt.Value == value)
                {
                    cb.SelectedIndex = i;
                    return;
                }
            }
        }

        private static int GetSelectedComboValue(ComboBox cb, int fallback)
        {
            if (cb == null) return fallback;
            OptionItem opt = cb.SelectedItem as OptionItem;
            return opt != null ? opt.Value : fallback;
        }

        private static int MapDurationToNearestComboPreset(int minutes)
        {
            int m = CommsAndAlertsConfig.ClampWebcamDurationMinutes(minutes);
            int[] presets = new int[] { 5, 10, 15, 30, 45, 60 };
            int best = 5;
            int bestDist = int.MaxValue;
            for (int i = 0; i < presets.Length; i++)
            {
                int d = Math.Abs(presets[i] - m);
                if (d < bestDist)
                {
                    bestDist = d;
                    best = presets[i];
                }
            }
            return best;
        }

        private void OnSavePolicyClicked()
        {
            if (_suppressPolicySync || _requestSavePolicy == null) return;
            SoftwareLogPolicyConfig cfg = new SoftwareLogPolicyConfig
            {
                MaxSizeMb = GetSelectedComboValue(_maxMbCombo, 50),
                RetentionDays = GetSelectedComboValue(_retentionDaysCombo, 90),
                MaxRotations = GetSelectedComboValue(_rotationsCombo, 14),
                CompressArchives = _chkCompress.IsChecked == true,
                WriteJsonlMirror = _chkJsonlMirror.IsChecked == true,
                SuppressLoopbackNoise = _chkSuppressLoopback.IsChecked == true
            };
            _requestSavePolicy(cfg, _selectedStreamFile);
        }

        public void ApplyReport(SoftwareLogsOverviewReport rep)
        {
            if (rep == null) return;
            _suppressPolicySync = true;
            try
            {
                SoftwareLogPolicyConfig p = rep.Policy ?? new SoftwareLogPolicyConfig();
                _policySummaryBadge.Text = string.Format("MAX {0} MB · {1}-DAY ROLLOVER · {2} ARCHIVES",
                    p.MaxSizeMb, p.RetentionDays, p.MaxRotations);
                _footprintSummaryText.Text = rep.TotalFootprintSummary ?? "";

                SelectComboValue(_maxMbCombo, p.MaxSizeMb);
                SelectComboValue(_retentionDaysCombo, p.RetentionDays);
                SelectComboValue(_rotationsCombo, p.MaxRotations);
                _chkCompress.IsChecked = p.CompressArchives;
                _chkJsonlMirror.IsChecked = p.WriteJsonlMirror;
                _chkSuppressLoopback.IsChecked = p.SuppressLoopbackNoise;
            }
            finally
            {
                _suppressPolicySync = false;
            }

            if (!string.IsNullOrEmpty(rep.SelectedFileName))
            {
                _selectedStreamFile = rep.SelectedFileName;
            }

            RebuildStreamInventory(rep.Streams ?? new List<SoftwareLogStreamInfo>(), rep.Policy != null ? rep.Policy.MaxSizeMb : 50);

            _rawTailLines = rep.TailLines ?? new List<string>();
            _viewerFileTitle.Text = rep.SelectedFileName ?? _selectedStreamFile;
            _viewerFileSub.Text = string.Format("{0} ({1} line{2})",
                rep.SelectedTitle ?? "Log Stream",
                _rawTailLines.Count,
                _rawTailLines.Count == 1 ? "" : "s");
            RenderFilteredTailLines();
        }

        private void RebuildStreamInventory(List<SoftwareLogStreamInfo> streams, int maxMbCap)
        {
            _streamListStack.Children.Clear();
            long maxBytes = Math.Max(1024L * 1024L, (long)maxMbCap * 1024L * 1024L);

            for (int i = 0; i < streams.Count; i++)
            {
                SoftwareLogStreamInfo s = streams[i];
                bool isSelected = string.Equals(s.FileName, _selectedStreamFile, StringComparison.OrdinalIgnoreCase);

                Border item = new Border
                {
                    Background = isSelected ? WidgetTheme.BrushRowSelectBg : Brushes.Transparent,
                    BorderBrush = isSelected ? WidgetTheme.BrushCyan : WidgetTheme.BrushBorder,
                    BorderThickness = isSelected ? new Thickness(3, 0, 0, 1) : new Thickness(0, 0, 0, 1),
                    Padding = new Thickness(isSelected ? 8 : 11, 7, 10, 7),
                    Cursor = Cursors.Hand,
                    ToolTip = s.Description
                };

                string capturedFile = s.FileName;
                item.MouseLeftButtonDown += delegate(object sender, MouseButtonEventArgs e)
                {
                    e.Handled = true;
                    _selectedStreamFile = capturedFile;
                    if (_requestLoadStream != null) _requestLoadStream(capturedFile);
                };

                StackPanel col = new StackPanel();

                Grid topRow = new Grid();
                topRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                topRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

                StackPanel nameRow = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 10, 0) };
                nameRow.Children.Add(WidgetTheme.MakeSingleLineText(s.Title, 11.3, FontWeights.Bold, WidgetTheme.BrushTextPrimary, WidgetTheme.FontUi));
                TextBlock fnTxt = WidgetTheme.MakeSingleLineText(" " + s.FileName, 10.1, FontWeights.Normal, WidgetTheme.BrushTextMuted, WidgetTheme.FontMono);
                fnTxt.MaxWidth = 115;
                nameRow.Children.Add(fnTxt);
                SetColumn(nameRow, 0);
                topRow.Children.Add(nameRow);

                TextBlock sizeTxt = WidgetTheme.MakeSingleLineText(s.ActiveSizeText, 10.6, FontWeights.Bold, WidgetTheme.BrushEmerald, WidgetTheme.FontMono);
                SetColumn(sizeTxt, 1);
                topRow.Children.Add(sizeTxt);
                col.Children.Add(topRow);

                // Thin proportional fill bar
                double ratio = WidgetTheme.ClampSafe(s.ActiveBytes / (double)maxBytes, 0.015, 1.0);
                Border barTrack = new Border
                {
                    Height = 3.5,
                    Background = WidgetTheme.BrushInputBg,
                    CornerRadius = new CornerRadius(2),
                    Margin = new Thickness(0, 4, 0, 4),
                    ClipToBounds = true
                };
                Grid barFillGrid = new Grid();
                barFillGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(ratio, GridUnitType.Star) });
                barFillGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(Math.Max(0.0, 1.0 - ratio), GridUnitType.Star) });
                Border fill = new Border { Background = WidgetTheme.BrushEmerald, CornerRadius = new CornerRadius(2) };
                SetColumn(fill, 0);
                barFillGrid.Children.Add(fill);
                barTrack.Child = barFillGrid;
                col.Children.Add(barTrack);

                Grid subRow = new Grid();
                subRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                subRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

                TextBlock archTxt = WidgetTheme.MakeSingleLineText(s.ArchiveSummaryText, 9.8, FontWeights.Normal, WidgetTheme.BrushTextMuted, WidgetTheme.FontMono);
                SetColumn(archTxt, 0);
                subRow.Children.Add(archTxt);

                TextBlock updTxt = WidgetTheme.MakeSingleLineText(s.DisplayUpdatedText, 9.8, FontWeights.Normal, WidgetTheme.BrushTextMuted, WidgetTheme.FontMono);
                SetColumn(updTxt, 1);
                subRow.Children.Add(updTxt);
                col.Children.Add(subRow);

                item.Child = col;
                _streamListStack.Children.Add(item);
            }
        }

        private void RenderFilteredTailLines()
        {
            string q = (_lineFilterBox != null ? _lineFilterBox.Text : "") ?? "";
            q = q.Trim();

            StringBuilder sb = new StringBuilder();
            int shown = 0;
            for (int i = 0; i < _rawTailLines.Count; i++)
            {
                string line = _rawTailLines[i] ?? "";
                if (!string.IsNullOrEmpty(q) && line.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0)
                {
                    continue;
                }
                sb.AppendLine(line);
                shown++;
            }
            _logViewerBox.Text = sb.Length > 0
                ? sb.ToString().TrimEnd()
                : "(No matching log lines)";
            try
            {
                _logViewerBox.ScrollToEnd();
            }
            catch { }
        }

        // ============================================================================================
        // v5.0.0 SUB-PAGE 3: THREAT VAULT, SYSTEM/BOOT BASELINE, TRIP WIRES, DECOY SANDBOX & APPROVALS
        // ============================================================================================

        private Grid BuildThreatVaultAndDeceptionSubPage()
        {
            Grid outer = new Grid();
            ScrollViewer sv = new ScrollViewer
            {
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled
            };

            StackPanel page = new StackPanel { Orientation = Orientation.Vertical, Margin = new Thickness(0, 0, 4, 4) };

            // Top Compact Action Header
            Border hdr = new Border
            {
                Background = WidgetTheme.BrushHeaderBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(12, 8, 12, 8),
                Margin = new Thickness(0, 0, 0, 8)
            };
            Grid hg = new Grid();
            hg.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            hg.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            StackPanel hTitles = new StackPanel { Orientation = Orientation.Vertical };
            hTitles.Children.Add(WidgetTheme.MakeSingleLineText(
                "THREAT VAULT · SYSTEM/BOOT BASELINE · MULTI-PROFILE TRIP WIRES · ISOLATED DECOY SANDBOXES",
                12.2,
                FontWeights.Bold,
                WidgetTheme.BrushTextPrimary,
                WidgetTheme.FontUi));
            _tvSettingsStatusLine = WidgetTheme.MakeSingleLineText(
                "Event-driven kernel SACL (0% idle CPU) · Unique PQC-DB-only specimen passwords · Explicit Email & Discord report approval",
                10.6,
                FontWeights.Normal,
                WidgetTheme.BrushEmerald,
                WidgetTheme.FontMono);
            _tvSettingsStatusLine.Margin = new Thickness(0, 2, 0, 0);
            hTitles.Children.Add(_tvSettingsStatusLine);
            SetColumn(hTitles, 0);
            hg.Children.Add(hTitles);

            StackPanel hBtns = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            Button btnOpenVault = WidgetTheme.MakeTacticalButton(
                "↗ Open Threat Vault Page",
                WidgetTheme.BrushCyan,
                WidgetTheme.BrushCyanDim,
                WidgetTheme.BrushCyan,
                new Thickness(11, 5, 11, 5));
            btnOpenVault.FontSize = 11.4;
            btnOpenVault.Margin = new Thickness(0, 0, 8, 0);
            btnOpenVault.Click += delegate
            {
                if (_requestOpenThreatVaultPage != null) _requestOpenThreatVaultPage();
            };
            hBtns.Children.Add(btnOpenVault);

            Button btnSaveTv = WidgetTheme.MakeTacticalButton(
                "💾 Save Threat Vault Settings",
                WidgetTheme.BrushEmerald,
                WidgetTheme.BrushEmeraldDim,
                WidgetTheme.BrushEmerald,
                new Thickness(12, 5, 12, 5));
            btnSaveTv.FontSize = 11.5;
            btnSaveTv.Click += delegate { EmitSaveThreatVaultSettings(); };
            hBtns.Children.Add(btnSaveTv);
            SetColumn(hBtns, 1);
            hg.Children.Add(hBtns);
            hdr.Child = hg;
            page.Children.Add(hdr);

            // Clean 2-Column Compact Settings Deck (Zero Bulky Hero Boxes)
            Grid cols = new Grid();
            cols.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            cols.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(10) });
            cols.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.06, GridUnitType.Star) });

            // LEFT COLUMN: System/Bootsector Baseline & Trip Wire Decoys
            Border leftCard = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(12, 10, 12, 10)
            };
            StackPanel leftStack = new StackPanel { Orientation = Orientation.Vertical };
            leftStack.Children.Add(WidgetTheme.MakeSingleLineText(
                "1. SYSTEM, FILELESS PERSISTENCE & BOOTSECTOR BASELINE",
                11.3,
                FontWeights.Bold,
                WidgetTheme.BrushEmerald,
                WidgetTheme.FontMono));

            _chkTvEnableBaseline = WidgetTheme.MakeColoredCheckBox(
                "Enable System Binaries, Drivers, Startup, WMI/Registry Persistence & Bootsector/UEFI Baseline",
                WidgetTheme.BrushEmerald,
                WidgetTheme.BrushEmeraldDim,
                WidgetTheme.BrushTextPrimary);
            _chkTvEnableBaseline.IsChecked = true;
            _chkTvEnableBaseline.Margin = new Thickness(0, 6, 0, 3);
            leftStack.Children.Add(_chkTvEnableBaseline);

            _chkTvAutoMsUpdates = WidgetTheme.MakeColoredCheckBox(
                "Auto-Sync Baseline Digests ONLY on Verified Microsoft Root + TrustedInstaller OS Updates",
                WidgetTheme.BrushCyan,
                WidgetTheme.BrushCyanDim,
                WidgetTheme.BrushTextSecondary);
            _chkTvAutoMsUpdates.IsChecked = true;
            _chkTvAutoMsUpdates.Margin = new Thickness(0, 3, 0, 10);
            leftStack.Children.Add(_chkTvAutoMsUpdates);

            Border sep1 = new Border { Height = 1, Background = WidgetTheme.BrushBorder, Margin = new Thickness(0, 2, 0, 10) };
            leftStack.Children.Add(sep1);

            leftStack.Children.Add(WidgetTheme.MakeSingleLineText(
                "2. TRIP WIRE HONEYTOKEN DECOYS & STEALTH CONTAINMENT",
                11.3,
                FontWeights.Bold,
                WidgetTheme.BrushAmberBright,
                WidgetTheme.FontMono));

            _chkTvEnableTripwires = WidgetTheme.MakeColoredCheckBox(
                "Plant Realistic Fake SSH/Cloud/PKI/K8s/DB Trip Wires Across ALL Real User Profiles + Public + System",
                WidgetTheme.BrushAmberBright,
                WidgetTheme.BrushAmberDim,
                WidgetTheme.BrushTextPrimary);
            _chkTvEnableTripwires.IsChecked = true;
            _chkTvEnableTripwires.Margin = new Thickness(0, 6, 0, 3);
            leftStack.Children.Add(_chkTvEnableTripwires);

            _chkTvStealthSilentMode = WidgetTheme.MakeColoredCheckBox(
                "Stealth Silent Breach Mode (Zero Desktop Popups or Sounds So Attacker Screenshots See Nothing)",
                WidgetTheme.BrushEmerald,
                WidgetTheme.BrushEmeraldDim,
                WidgetTheme.BrushTextPrimary);
            _chkTvStealthSilentMode.IsChecked = true;
            _chkTvStealthSilentMode.Margin = new Thickness(0, 3, 0, 6);
            leftStack.Children.Add(_chkTvStealthSilentMode);

            // Windows Kernel File-Read Audit (Event 4663) Status & Explicit Admin Opt-In Row
            Grid audit4663Row = new Grid { Margin = new Thickness(0, 0, 0, 7) };
            audit4663Row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            audit4663Row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            _tvAudit4663BadgeText = WidgetTheme.MakeSingleLineText(
                "Kernel File-Read Audit (Event 4663): NOT_ENABLED (Opt-in required to catch silent read-only copies)",
                10.8,
                FontWeights.SemiBold,
                WidgetTheme.BrushAmberBright,
                WidgetTheme.FontMono);
            SetColumn(_tvAudit4663BadgeText, 0);
            audit4663Row.Children.Add(_tvAudit4663BadgeText);

            Button btnEnable4663 = WidgetTheme.MakeTacticalButton(
                "Enable File-Read Audit (4663)",
                WidgetTheme.BrushAmberBright,
                WidgetTheme.BrushAmberDim,
                WidgetTheme.BrushAmberBright,
                new Thickness(9, 4, 9, 4));
            btnEnable4663.FontSize = 11.1;
            btnEnable4663.Margin = new Thickness(8, 0, 0, 0);
            btnEnable4663.Click += delegate
            {
                if (_requestEnableEvent4663Audit != null) _requestEnableEvent4663Audit();
            };
            SetColumn(btnEnable4663, 1);
            audit4663Row.Children.Add(btnEnable4663);
            leftStack.Children.Add(audit4663Row);

            Grid reconRow = new Grid { Margin = new Thickness(0, 2, 0, 4) };
            reconRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            reconRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            TextBlock reconLbl = WidgetTheme.MakeSingleLineText(
                "Contained Recon Window (Ransomware Circuit-Breaker Always Instant):",
                11.4,
                FontWeights.SemiBold,
                WidgetTheme.BrushTextSecondary,
                WidgetTheme.FontUi);
            reconLbl.Margin = new Thickness(0, 0, 10, 0);
            SetColumn(reconLbl, 0);
            reconRow.Children.Add(reconLbl);

            _tvReconWindowCombo = WidgetTheme.MakeDarkComboBox(false, "Recon duration before suspending suspicious local culprit process");
            _tvReconWindowCombo.Items.Add(new OptionItem { Value = 0, Label = "0s (Immediate Process Freeze)" });
            _tvReconWindowCombo.Items.Add(new OptionItem { Value = 30, Label = "30 Seconds Fenced Recon" });
            _tvReconWindowCombo.Items.Add(new OptionItem { Value = 45, Label = "45 Seconds Fenced Recon (Recommended)" });
            _tvReconWindowCombo.Items.Add(new OptionItem { Value = 60, Label = "60 Seconds Fenced Recon" });
            _tvReconWindowCombo.Items.Add(new OptionItem { Value = 90, Label = "90 Seconds Fenced Recon" });
            _tvReconWindowCombo.SelectedIndex = 2;
            SetColumn(_tvReconWindowCombo, 1);
            reconRow.Children.Add(_tvReconWindowCombo);
            leftStack.Children.Add(reconRow);

            TextBlock relayNote = WidgetTheme.MakeSingleLineText(
                "Note: Remote domains & IPs are logged as IOCs without auto-blocking so cloud/CDN relays aren't disrupted.",
                10.5,
                FontWeights.Normal,
                WidgetTheme.BrushTextMuted,
                WidgetTheme.FontUi);
            relayNote.Margin = new Thickness(0, 6, 0, 0);
            leftStack.Children.Add(relayNote);

            leftCard.Child = leftStack;
            SetColumn(leftCard, 0);
            cols.Children.Add(leftCard);

            // RIGHT COLUMN: Inbound Decoy Port Traps, Malware Vault Caps & Explicit Report Approval Checkboxes
            Border rightCard = new Border
            {
                Background = WidgetTheme.BrushCardBg,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(12, 10, 12, 10)
            };
            StackPanel rightStack = new StackPanel { Orientation = Orientation.Vertical };
            rightStack.Children.Add(WidgetTheme.MakeSingleLineText(
                "3. ISOLATED INBOUND DECOY PORT SANDBOX & MALWARE VAULT",
                11.3,
                FontWeights.Bold,
                WidgetTheme.BrushCyan,
                WidgetTheme.FontMono));

            _chkTvEnableDecoyPorts = WidgetTheme.MakeColoredCheckBox(
                "Enable Zero-Host-Access Inbound Decoy Port Sandbox Listeners (Auto-Skips Host Ports in Use)",
                WidgetTheme.BrushCyan,
                WidgetTheme.BrushCyanDim,
                WidgetTheme.BrushTextPrimary);
            _chkTvEnableDecoyPorts.IsChecked = true;
            _chkTvEnableDecoyPorts.Margin = new Thickness(0, 6, 0, 6);
            rightStack.Children.Add(_chkTvEnableDecoyPorts);

            Grid portsRow = new Grid { Margin = new Thickness(0, 0, 0, 6) };
            portsRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            portsRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            TextBlock pLbl = WidgetTheme.MakeSingleLineText("Decoy Sandbox TCP Ports (CSV):", 11.4, FontWeights.SemiBold, WidgetTheme.BrushTextSecondary, WidgetTheme.FontUi);
            pLbl.Margin = new Thickness(0, 0, 10, 0);
            SetColumn(pLbl, 0);
            portsRow.Children.Add(pLbl);

            _tvDecoyPortsCsvBox = new TextBox
            {
                Text = "2222, 2323, 8088, 4445",
                MinHeight = 27,
                Background = WidgetTheme.BrushInputBg,
                Foreground = WidgetTheme.BrushTextPrimary,
                CaretBrush = WidgetTheme.BrushCyan,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(8, 4, 8, 4),
                FontFamily = WidgetTheme.FontMono,
                FontSize = 11.5
            };
            WidgetTheme.HardenTextInput(_tvDecoyPortsCsvBox, 120);
            SetColumn(_tvDecoyPortsCsvBox, 1);
            portsRow.Children.Add(_tvDecoyPortsCsvBox);
            rightStack.Children.Add(portsRow);

            _chkTvAutoQuarantine = WidgetTheme.MakeColoredCheckBox(
                "Auto-Encrypt Captured Tools/Payloads with Unique Dashboard-Only Password (PQC Sealed DB)",
                WidgetTheme.BrushEmerald,
                WidgetTheme.BrushEmeraldDim,
                WidgetTheme.BrushTextPrimary);
            _chkTvAutoQuarantine.IsChecked = true;
            _chkTvAutoQuarantine.Margin = new Thickness(0, 2, 0, 6);
            rightStack.Children.Add(_chkTvAutoQuarantine);

            Grid capRow = new Grid { Margin = new Thickness(0, 0, 0, 10) };
            capRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            capRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            capRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            capRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            TextBlock c1Lbl = WidgetTheme.MakeSingleLineText("Vault Disk Cap:", 11.3, FontWeights.SemiBold, WidgetTheme.BrushTextSecondary, WidgetTheme.FontUi);
            c1Lbl.Margin = new Thickness(0, 0, 8, 0);
            SetColumn(c1Lbl, 0);
            capRow.Children.Add(c1Lbl);

            _tvVaultMaxMbCombo = WidgetTheme.MakeDarkComboBox(false, "Maximum total Malware Vault storage before requiring PQC Archive or Delete");
            _tvVaultMaxMbCombo.Items.Add(new OptionItem { Value = 128, Label = "128 MB" });
            _tvVaultMaxMbCombo.Items.Add(new OptionItem { Value = 256, Label = "256 MB" });
            _tvVaultMaxMbCombo.Items.Add(new OptionItem { Value = 512, Label = "512 MB (Default)" });
            _tvVaultMaxMbCombo.Items.Add(new OptionItem { Value = 1024, Label = "1024 MB (1 GB)" });
            _tvVaultMaxMbCombo.Items.Add(new OptionItem { Value = 2048, Label = "2048 MB (2 GB)" });
            _tvVaultMaxMbCombo.SelectedIndex = 2;
            SetColumn(_tvVaultMaxMbCombo, 1);
            capRow.Children.Add(_tvVaultMaxMbCombo);

            TextBlock c2Lbl = WidgetTheme.MakeSingleLineText("Max Single File:", 11.3, FontWeights.SemiBold, WidgetTheme.BrushTextSecondary, WidgetTheme.FontUi);
            c2Lbl.Margin = new Thickness(12, 0, 8, 0);
            SetColumn(c2Lbl, 2);
            capRow.Children.Add(c2Lbl);

            _tvSingleSpecimenMbCombo = WidgetTheme.MakeDarkComboBox(false, "Maximum single captured payload size");
            _tvSingleSpecimenMbCombo.Items.Add(new OptionItem { Value = 5, Label = "5 MB" });
            _tvSingleSpecimenMbCombo.Items.Add(new OptionItem { Value = 15, Label = "15 MB (Default)" });
            _tvSingleSpecimenMbCombo.Items.Add(new OptionItem { Value = 25, Label = "25 MB" });
            _tvSingleSpecimenMbCombo.Items.Add(new OptionItem { Value = 50, Label = "50 MB" });
            _tvSingleSpecimenMbCombo.SelectedIndex = 1;
            SetColumn(_tvSingleSpecimenMbCombo, 3);
            capRow.Children.Add(_tvSingleSpecimenMbCombo);
            rightStack.Children.Add(capRow);

            // Optional Cross-PC Portable Archive Recovery Passphrase Row
            Grid recPassRow = new Grid { Margin = new Thickness(0, 0, 0, 9) };
            recPassRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            recPassRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            recPassRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            recPassRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            TextBlock rpLbl = WidgetTheme.MakeSingleLineText("Cross-PC Archive Passphrase:", 11.2, FontWeights.SemiBold, WidgetTheme.BrushTextSecondary, WidgetTheme.FontUi);
            rpLbl.Margin = new Thickness(0, 0, 8, 0);
            SetColumn(rpLbl, 0);
            recPassRow.Children.Add(rpLbl);

            _tvArchiveRecoveryPassBox = new PasswordBox
            {
                MinHeight = 26,
                Background = WidgetTheme.BrushInputBg,
                Foreground = WidgetTheme.BrushTextPrimary,
                BorderBrush = WidgetTheme.BrushBorder,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(7, 3, 7, 3),
                ToolTip = "Optional passphrase allowing .wspc-pqc remote archives to be unlocked on a different forensic PC"
            };
            WidgetTheme.HardenPasswordInput(_tvArchiveRecoveryPassBox, 128);
            SetColumn(_tvArchiveRecoveryPassBox, 1);
            recPassRow.Children.Add(_tvArchiveRecoveryPassBox);

            _tvRecoveryPassBadgeText = WidgetTheme.MakeSingleLineText("OPTIONAL", 10.2, FontWeights.Bold, WidgetTheme.BrushTextMuted, WidgetTheme.FontMono);
            _tvRecoveryPassBadgeText.Margin = new Thickness(8, 0, 6, 0);
            SetColumn(_tvRecoveryPassBadgeText, 2);
            recPassRow.Children.Add(_tvRecoveryPassBadgeText);

            Button btnClearRecPass = WidgetTheme.MakeTacticalButton(
                "Clear",
                WidgetTheme.BrushTextSecondary,
                WidgetTheme.BrushCardAltBg,
                WidgetTheme.BrushBorder,
                new Thickness(8, 3, 8, 3));
            btnClearRecPass.FontSize = 10.8;
            btnClearRecPass.Click += delegate
            {
                _tvArchiveRecoveryPassBox.Password = "";
                _clearRecoveryPassRequested = true;
                _tvRecoveryPassBadgeText.Text = "WILL CLEAR ON SAVE";
                _tvRecoveryPassBadgeText.Foreground = WidgetTheme.BrushAmberBright;
            };
            SetColumn(btnClearRecPass, 3);
            recPassRow.Children.Add(btnClearRecPass);
            rightStack.Children.Add(recPassRow);

            Border sep2 = new Border { Height = 1, Background = WidgetTheme.BrushBorder, Margin = new Thickness(0, 0, 0, 9) };
            rightStack.Children.Add(sep2);

            rightStack.Children.Add(WidgetTheme.MakeSingleLineText(
                "4. EXTERNAL REPORT TRANSMISSION APPROVAL (OPT-IN CHECKBOXES)",
                11.3,
                FontWeights.Bold,
                WidgetTheme.BrushCrimsonBright,
                WidgetTheme.FontMono));

            _chkTvApproveEmailReports = WidgetTheme.MakeColoredCheckBox(
                "Approve Sending Stealth Trip-Wire & Sandbox Alerts/Reports to Encrypted Email",
                WidgetTheme.BrushAmberBright,
                WidgetTheme.BrushAmberDim,
                WidgetTheme.BrushTextPrimary);
            _chkTvApproveEmailReports.IsChecked = false;
            _chkTvApproveEmailReports.Margin = new Thickness(0, 6, 0, 3);
            rightStack.Children.Add(_chkTvApproveEmailReports);

            _chkTvApproveDiscordReports = WidgetTheme.MakeColoredCheckBox(
                "Approve Sending Stealth Trip-Wire & Sandbox Alerts/Reports to Private Discord Channel",
                WidgetTheme.BrushCyan,
                WidgetTheme.BrushCyanDim,
                WidgetTheme.BrushTextPrimary);
            _chkTvApproveDiscordReports.IsChecked = false;
            _chkTvApproveDiscordReports.Margin = new Thickness(0, 3, 0, 3);
            rightStack.Children.Add(_chkTvApproveDiscordReports);

            _chkTvApproveAttachWhitePaper = WidgetTheme.MakeColoredCheckBox(
                "Include Full 5W1H WhitePaper & IOC Breakdown in Approved Outbound Reports (Vault Passwords Never Sent)",
                WidgetTheme.BrushEmerald,
                WidgetTheme.BrushEmeraldDim,
                WidgetTheme.BrushTextSecondary);
            _chkTvApproveAttachWhitePaper.IsChecked = false;
            _chkTvApproveAttachWhitePaper.Margin = new Thickness(0, 3, 0, 0);
            rightStack.Children.Add(_chkTvApproveAttachWhitePaper);

            rightCard.Child = rightStack;
            SetColumn(rightCard, 2);
            cols.Children.Add(rightCard);

            page.Children.Add(cols);
            sv.Content = page;
            outer.Children.Add(sv);
            return outer;
        }

        public void ApplyThreatVaultSettings(ThreatVaultSettingsConfig cfg, string audit4663Status = null, bool audit4663Enabled = false)
        {
            if (cfg == null || _chkTvEnableBaseline == null) return;
            _chkTvEnableBaseline.IsChecked = cfg.EnableSystemAndBootBaseline;
            _chkTvAutoMsUpdates.IsChecked = cfg.AutoAcceptVerifiedMicrosoftUpdates;
            _chkTvEnableTripwires.IsChecked = cfg.EnableTripwireDecoys;
            _chkTvStealthSilentMode.IsChecked = cfg.EnableStealthBreachMode;
            SelectOptionCombo(_tvReconWindowCombo, cfg.ContainedReconWindowSeconds);

            _chkTvEnableDecoyPorts.IsChecked = cfg.EnableInboundDecoyPortTraps;
            _tvDecoyPortsCsvBox.Text = cfg.DecoyPortsCsv ?? "2222, 2323, 8088, 4445";
            _chkTvAutoQuarantine.IsChecked = cfg.AutoQuarantineSuspiciousBinaries;
            SelectOptionCombo(_tvVaultMaxMbCombo, cfg.MaxVaultStorageMb);
            SelectOptionCombo(_tvSingleSpecimenMbCombo, cfg.MaxSingleSpecimenMb);

            _chkTvApproveEmailReports.IsChecked = cfg.ApproveEmailBreachAlerts;
            _chkTvApproveDiscordReports.IsChecked = cfg.ApproveDiscordBreachAlerts;
            _chkTvApproveAttachWhitePaper.IsChecked = cfg.ApproveAttachWhitePaperToReports;

            _hasSavedRecoveryPassphrase = cfg.HasArchiveRecoveryPassphrase;
            _clearRecoveryPassRequested = false;
            if (_tvArchiveRecoveryPassBox != null)
            {
                _tvArchiveRecoveryPassBox.Password = "";
            }
            if (_tvRecoveryPassBadgeText != null)
            {
                _tvRecoveryPassBadgeText.Text = _hasSavedRecoveryPassphrase ? "SAVED IN PQC DB" : "OPTIONAL";
                _tvRecoveryPassBadgeText.Foreground = _hasSavedRecoveryPassphrase ? WidgetTheme.BrushEmerald : WidgetTheme.BrushTextMuted;
            }
            if (_tvAudit4663BadgeText != null && !string.IsNullOrEmpty(audit4663Status))
            {
                _tvAudit4663BadgeText.Text = "Kernel File-Read Audit (Event 4663): " + audit4663Status;
                _tvAudit4663BadgeText.Foreground = audit4663Enabled ? WidgetTheme.BrushEmerald : WidgetTheme.BrushAmberBright;
            }
        }

        private void EmitSaveThreatVaultSettings()
        {
            if (_requestSaveThreatVaultSettings == null) return;
            string typedPass = _tvArchiveRecoveryPassBox != null ? (_tvArchiveRecoveryPassBox.Password ?? "").Trim() : "";
            string outPass = !string.IsNullOrEmpty(typedPass)
                ? typedPass
                : (_hasSavedRecoveryPassphrase && !_clearRecoveryPassRequested ? ThreatVaultSettingsConfig.SecretKeepPlaceholder : "");

            ThreatVaultSettingsConfig cfg = new ThreatVaultSettingsConfig
            {
                EnableSystemAndBootBaseline = _chkTvEnableBaseline.IsChecked == true,
                AutoAcceptVerifiedMicrosoftUpdates = _chkTvAutoMsUpdates.IsChecked == true,
                EnableTripwireDecoys = _chkTvEnableTripwires.IsChecked == true,
                EnableStealthBreachMode = _chkTvStealthSilentMode.IsChecked == true,
                ContainedReconWindowSeconds = ReadOptionCombo(_tvReconWindowCombo, 45),
                EnableInboundDecoyPortTraps = _chkTvEnableDecoyPorts.IsChecked == true,
                DecoyPortsCsv = (_tvDecoyPortsCsvBox.Text ?? "").Trim(),
                AutoQuarantineSuspiciousBinaries = _chkTvAutoQuarantine.IsChecked == true,
                MaxVaultStorageMb = ReadOptionCombo(_tvVaultMaxMbCombo, 512),
                MaxSingleSpecimenMb = ReadOptionCombo(_tvSingleSpecimenMbCombo, 15),
                ApproveEmailBreachAlerts = _chkTvApproveEmailReports.IsChecked == true,
                ApproveDiscordBreachAlerts = _chkTvApproveDiscordReports.IsChecked == true,
                ApproveAttachWhitePaperToReports = _chkTvApproveAttachWhitePaper.IsChecked == true,
                ArchiveRecoveryPassphrase = outPass,
                ClearArchiveRecoveryPassphrase = _clearRecoveryPassRequested
            };
            cfg.ClampAndSanitize();
            _requestSaveThreatVaultSettings(cfg);
        }

        private static void SelectOptionCombo(ComboBox cb, int val)
        {
            if (cb == null) return;
            for (int i = 0; i < cb.Items.Count; i++)
            {
                OptionItem oi = cb.Items[i] as OptionItem;
                if (oi != null && oi.Value == val)
                {
                    cb.SelectedIndex = i;
                    return;
                }
            }
        }

        private static int ReadOptionCombo(ComboBox cb, int fallback)
        {
            OptionItem oi = cb != null ? (cb.SelectedItem as OptionItem) : null;
            return oi != null ? oi.Value : fallback;
        }
    }
}
